package integration

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/otp/otptest"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func endSessionAsAdmin(t *testing.T, adminToken string, sessionID int64) {
	t.Helper()
	deleteURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/user-sessions/" + strconv.FormatInt(sessionID, 10)
	resp := makeAPIRequest(t, http.MethodDelete, deleteURL, adminToken, nil)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode, "admin session termination must succeed")
}

// Issue #945 scenario 1: a user signed in at level 1 starts a level 3 sign-in and waits on the
// authenticator setup page; their session is ended before they submit a code (or reload the page).
// The setup page and its form both restart from the password, and no authenticator or recovery
// codes are stored.
func TestAuthOTPSetup_SessionEndedWhileWaitingRestartsAndEnrolsNothing(t *testing.T) {
	adminToken, _ := createAdminClientWithToken(t)

	startStepUpToSetup := func(t *testing.T) (*http.Client, *record.User, *record.UserSession, *http.Response, string) {
		t.Helper()
		httpClient, client, redirectURI, user := createSessionWithACRLevel1(t)

		userSessions, err := database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
		require.NoError(t, err)
		require.Len(t, userSessions, 1)

		destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
			"&redirect_uri=" + url.QueryEscape(redirectURI.URI) +
			"&response_type=code" +
			"&code_challenge_method=S256" +
			"&code_challenge=" + randomCodeChallenge() +
			"&scope=" + url.QueryEscape("openid profile email") +
			"&state=" + fake.LetterN(8) +
			"&nonce=" + fake.LetterN(8) +
			"&acr_values=" + record.ACRLevel2Mandatory.String()

		resp, err := httpClient.Get(destURL)
		require.NoError(t, err)
		defer func(r *http.Response) { _ = r.Body.Close() }(resp)

		loc := assertRedirect(t, resp, "/auth/level1completed")
		resp = loadPage(t, httpClient, loc)
		defer func(r *http.Response) { _ = r.Body.Close() }(resp)

		loc = assertRedirect(t, resp, "/auth/level2")
		resp = loadPage(t, httpClient, loc)
		defer func(r *http.Response) { _ = r.Body.Close() }(resp)

		otpURL := assertRedirect(t, resp, "/auth/otp")
		setupPage := loadPage(t, httpClient, otpURL)
		require.Equal(t, http.StatusOK, setupPage.StatusCode)
		return httpClient, user, &userSessions[0], setupPage, otpURL
	}

	t.Run("submitting a right setup code restarts and stores nothing", func(t *testing.T) {
		httpClient, user, userSession, setupPage, otpURL := startStepUpToSetup(t)
		defer func() { _ = setupPage.Body.Close() }()

		secret := getOTPSecretFromEnrollmentPage(t, setupPage)
		require.NotEmpty(t, secret)
		code := otptest.Code(t, secret, time.Now())

		endSessionAsAdmin(t, adminToken, userSession.ID)

		beforeUser, err := database.GetUserByID(context.Background(), nil, user.ID)
		require.NoError(t, err)
		require.False(t, beforeUser.OTPEnabled)
		require.Empty(t, beforeUser.OTPSecretEncrypted)
		beforeRecoveryCodes := unusedRecoveryCodesForTest(t, user.ID)
		require.Equal(t, 0, beforeRecoveryCodes)

		resp := authenticateWithOTP(t, httpClient, otpURL, setupPage, code)
		defer func(r *http.Response) { _ = r.Body.Close() }(resp)

		assert.Equal(t, http.StatusSeeOther, resp.StatusCode, "POST /auth/otp restart must be 303")
		level1URL := assertRedirect(t, resp, "/auth/level1")
		level1Resp := loadPage(t, httpClient, level1URL)
		defer func() { _ = level1Resp.Body.Close() }()
		assertRedirect(t, level1Resp, "/auth/pwd")

		afterUser, err := database.GetUserByID(context.Background(), nil, user.ID)
		require.NoError(t, err)
		assert.False(t, afterUser.OTPEnabled, "no authenticator may be enabled")
		assert.Empty(t, afterUser.OTPSecretEncrypted, "no authenticator secret may be stored")
		assert.Equal(t, beforeUser.OTPConfigGeneration, afterUser.OTPConfigGeneration)
		assert.Equal(t, beforeRecoveryCodes, unusedRecoveryCodesForTest(t, user.ID), "no recovery codes may be stored")

		sessionsAfter, err := database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
		require.NoError(t, err)
		assert.Empty(t, sessionsAfter)
	})

	t.Run("reloading the setup page restarts with 302 and draws no secret", func(t *testing.T) {
		httpClient, user, userSession, setupPage, otpURL := startStepUpToSetup(t)
		_ = setupPage.Body.Close()

		endSessionAsAdmin(t, adminToken, userSession.ID)

		reloaded := loadPage(t, httpClient, otpURL)
		defer func() { _ = reloaded.Body.Close() }()

		assert.Equal(t, http.StatusFound, reloaded.StatusCode, "GET /auth/otp restart must be 302")
		level1URL := assertRedirect(t, reloaded, "/auth/level1")
		level1Resp := loadPage(t, httpClient, level1URL)
		defer func() { _ = level1Resp.Body.Close() }()
		assertRedirect(t, level1Resp, "/auth/pwd")

		afterUser, err := database.GetUserByID(context.Background(), nil, user.ID)
		require.NoError(t, err)
		assert.False(t, afterUser.OTPEnabled)
		assert.Equal(t, 0, unusedRecoveryCodesForTest(t, user.ID))
	})
}

// Issue #945 scenario 2: a sign-in enters the password and waits on the authenticator setup page;
// the user changes their password via the account page meanwhile. Submitting a right code for the
// shown key restarts from the password and stores no authenticator or recovery codes.
func TestAuthOTPSetup_PasswordChangedWhileWaitingRestartsAndEnrolsNothing(t *testing.T) {
	accessToken, user := getUserAccessTokenWithAccountScope(t)
	currentPassword := fake.Password(12)
	setUserPassword(t, user, currentPassword)

	client, redirectURI := createPublicClientAt(t, record.ACRLevel2Mandatory)

	// Separate browser enters the password and lands on the authenticator setup page.
	httpClient, setupPage, otpURL := startOTPCeremony(t, client, redirectURI, user, currentPassword, "")
	defer func() { _ = setupPage.Body.Close() }()

	secret := getOTPSecretFromEnrollmentPage(t, setupPage)
	require.NotEmpty(t, secret)
	code := otptest.Code(t, secret, time.Now())

	// User changes their password as the account page changes it.
	changeResp := makeAPIRequest(t, http.MethodPut, appConfig.AuthServer.BaseURL+"/api/v1/account/password",
		accessToken, api.UpdateAccountPasswordRequest{
			CurrentPassword: currentPassword,
			NewPassword:     fake.Password(20),
		})
	defer func() { _ = changeResp.Body.Close() }()
	require.Equal(t, http.StatusOK, changeResp.StatusCode)

	beforeUser, err := database.GetUserByID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	require.False(t, beforeUser.OTPEnabled)
	require.Empty(t, beforeUser.OTPSecretEncrypted)
	beforeRecoveryCodes := unusedRecoveryCodesForTest(t, user.ID)
	require.Equal(t, 0, beforeRecoveryCodes)

	resp := authenticateWithOTP(t, httpClient, otpURL, setupPage, code)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusSeeOther, resp.StatusCode)
	level1URL := assertRedirect(t, resp, "/auth/level1")
	level1Resp := loadPage(t, httpClient, level1URL)
	defer func() { _ = level1Resp.Body.Close() }()
	assertRedirect(t, level1Resp, "/auth/pwd")

	afterUser, err := database.GetUserByID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	assert.False(t, afterUser.OTPEnabled, "no authenticator may be enabled after password change")
	assert.Empty(t, afterUser.OTPSecretEncrypted, "no authenticator secret may be stored")
	assert.Equal(t, beforeUser.OTPConfigGeneration, afterUser.OTPConfigGeneration)
	assert.Equal(t, beforeRecoveryCodes, unusedRecoveryCodesForTest(t, user.ID), "no recovery codes may be stored")
}

// A session ended while a step-up waits on the code page leaves the submission unused: submitting a
// wrong code restarts from the password and does not move the authenticator's wrong-code count.
func TestAuthOTPCode_SessionEndedWhileWaitingRestartsWithoutCountingWrongCode(t *testing.T) {
	adminToken, _ := createAdminClientWithToken(t)
	httpClient, client, redirectURI, user := createSessionWithACRLevel1(t)

	otpSecret := newOTPSecretForTest(t, user.Email)
	user.OTPEnabled = true
	user.OTPSecretEncrypted = encryptOTPSecretForTest(t, otpSecret)
	require.NoError(t, database.UpdateUser(context.Background(), nil, user))

	userSessions, err := database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	require.Len(t, userSessions, 1)

	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(redirectURI.URI) +
		"&response_type=code" +
		"&code_challenge_method=S256" +
		"&code_challenge=" + randomCodeChallenge() +
		"&scope=" + url.QueryEscape("openid profile email") +
		"&state=" + fake.LetterN(8) +
		"&nonce=" + fake.LetterN(8) +
		"&acr_values=" + record.ACRLevel2Mandatory.String()

	resp, err := httpClient.Get(destURL)
	require.NoError(t, err)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	loc := assertRedirect(t, resp, "/auth/level1completed")
	resp = loadPage(t, httpClient, loc)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	loc = assertRedirect(t, resp, "/auth/level2")
	resp = loadPage(t, httpClient, loc)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	otpURL := assertRedirect(t, resp, "/auth/otp")
	otpPage := loadPage(t, httpClient, otpURL)
	defer func() { _ = otpPage.Body.Close() }()

	endSessionAsAdmin(t, adminToken, userSessions[0].ID)

	beforeUser, err := database.GetUserByID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	require.Equal(t, int64(0), beforeUser.OTPConsecutiveFailures)

	postResp := authenticateWithOTP(t, httpClient, otpURL, otpPage, wrongOTPCodeFor(t, otpSecret))
	defer func() { _ = postResp.Body.Close() }()

	assert.Equal(t, http.StatusSeeOther, postResp.StatusCode)
	level1URL := assertRedirect(t, postResp, "/auth/level1")
	level1Resp := loadPage(t, httpClient, level1URL)
	defer func() { _ = level1Resp.Body.Close() }()
	assertRedirect(t, level1Resp, "/auth/pwd")

	afterUser, err := database.GetUserByID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	assert.Equal(t, beforeUser.OTPConsecutiveFailures, afterUser.OTPConsecutiveFailures,
		"a wrong code on a restarted sign-in must not count against the authenticator")
}

// Disabling an account while a password-backed sign-in waits on the setup page ends the sign-in
// with access_denied sent to the client and stores no authenticator.
func TestAuthOTPSetup_AccountDisabledWhileWaitingAnswersAccessDenied(t *testing.T) {
	adminToken, _ := createAdminClientWithToken(t)
	client, redirectURI, user, password, _ := createLevel2MandatoryUser(t, false)

	httpClient, setupPage, otpURL := startOTPCeremony(t, client, redirectURI, user, password, "")
	defer func() { _ = setupPage.Body.Close() }()

	secret := getOTPSecretFromEnrollmentPage(t, setupPage)
	require.NotEmpty(t, secret)
	code := otptest.Code(t, secret, time.Now())

	disableURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/" + strconv.FormatInt(user.ID, 10) + "/enabled"
	disableResp := makeAPIRequest(t, http.MethodPut, disableURL, adminToken, api.UpdateUserEnabledRequest{Enabled: false})
	defer func() { _ = disableResp.Body.Close() }()
	require.Equal(t, http.StatusOK, disableResp.StatusCode)

	resp := authenticateWithOTP(t, httpClient, otpURL, setupPage, code)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusSeeOther, resp.StatusCode)
	loc, err := url.Parse(resp.Header.Get("Location"))
	require.NoError(t, err)
	expectedRedirect, err := url.Parse(redirectURI.URI)
	require.NoError(t, err)
	assert.Equal(t, expectedRedirect.Host, loc.Host)
	assert.Equal(t, expectedRedirect.Path, loc.Path)
	assert.Equal(t, "access_denied", loc.Query().Get("error"))
	assert.Equal(t, "The user account is disabled.", loc.Query().Get("error_description"))

	afterUser, err := database.GetUserByID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	assert.False(t, afterUser.OTPEnabled, "no authenticator may be enabled for a disabled account")
	assert.Equal(t, 0, unusedRecoveryCodesForTest(t, user.ID))
}
