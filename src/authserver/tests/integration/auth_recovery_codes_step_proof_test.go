package integration

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/otp/otptest"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A session ended after an authenticator is set up and before the recovery codes page is loaded
// restarts the sign-in from the password: the codes are never shown (neither on that request nor
// later), and the stored authenticator and recovery codes stay exactly as the setup left them.
func TestAuthRecoveryCodes_SessionEndedBeforePageRestartsAndNeverShowsCodes(t *testing.T) {
	adminToken, _ := createAdminClientWithToken(t)
	httpClient, client, redirectURI, user, password := createSessionWithACRLevel1AndPassword(t)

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
	defer func() { _ = setupPage.Body.Close() }()
	require.Equal(t, http.StatusOK, setupPage.StatusCode)

	secret := getOTPSecretFromEnrollmentPage(t, setupPage)
	require.NotEmpty(t, secret)
	accepted := authenticateWithOTP(t, httpClient, otpURL, setupPage, otptest.PreviousStepCode(t, secret))
	defer func() { _ = accepted.Body.Close() }()

	codesLocation := assertRedirect(t, accepted, "/auth/recovery-codes")

	// Snapshot what the setup stored before the session is ended.
	beforeUser, err := database.GetUserByID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	require.True(t, beforeUser.OTPEnabled, "the setup stored the authenticator")
	require.NotEmpty(t, beforeUser.OTPSecretEncrypted)
	beforeRecoveryCodes := unusedRecoveryCodesForTest(t, user.ID)
	require.Equal(t, 10, beforeRecoveryCodes, "the setup stored ten recovery codes")

	// End the level 1 session before the browser loads /auth/recovery-codes.
	endSessionAsAdmin(t, adminToken, userSessions[0].ID)

	// Loading /auth/recovery-codes restarts from the password and shows no codes.
	codesResp := loadPage(t, httpClient, codesLocation)
	defer func() { _ = codesResp.Body.Close() }()
	assert.Equal(t, http.StatusFound, codesResp.StatusCode, "GET /auth/recovery-codes restart must be 302")
	assert.Empty(t, recoveryCodesOnPage(t, codesResp), "restarted recovery codes page must list no codes")
	level1URL := assertRedirect(t, codesResp, "/auth/level1")

	level1Resp := loadPage(t, httpClient, level1URL)
	defer func() { _ = level1Resp.Body.Close() }()
	pwdURL := assertRedirect(t, level1Resp, "/auth/pwd")
	pwdPage := loadPage(t, httpClient, pwdURL)
	defer func() { _ = pwdPage.Body.Close() }()
	require.Equal(t, http.StatusOK, pwdPage.StatusCode)

	// Trying /auth/recovery-codes again later never shows the codes either.
	laterCodes := loadPage(t, httpClient, codesLocation)
	defer func() { _ = laterCodes.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, laterCodes.StatusCode)
	assert.Empty(t, recoveryCodesOnPage(t, laterCodes))

	// Stored authenticator and recovery codes stay exactly as the setup left them.
	afterRestartUser, err := database.GetUserByID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	assert.Equal(t, beforeUser.OTPEnabled, afterRestartUser.OTPEnabled)
	assert.Equal(t, beforeUser.OTPSecretEncrypted, afterRestartUser.OTPSecretEncrypted)
	assert.Equal(t, beforeUser.OTPConfigGeneration, afterRestartUser.OTPConfigGeneration)
	assert.Equal(t, beforeRecoveryCodes, unusedRecoveryCodesForTest(t, user.ID))

	// Completing the restarted sign-in from the password verifies the enrolled authenticator and
	// finishes without ever reaching /auth/recovery-codes.
	pwdSubmit := authenticateWithPassword(t, httpClient, pwdURL, pwdPage, user.Email, password)
	defer func() { _ = pwdSubmit.Body.Close() }()
	loc = assertRedirect(t, pwdSubmit, "/auth/level1completed")

	l1c := loadPage(t, httpClient, loc)
	defer func() { _ = l1c.Body.Close() }()
	loc = assertRedirect(t, l1c, "/auth/level2")

	l2 := loadPage(t, httpClient, loc)
	defer func() { _ = l2.Body.Close() }()
	otpURL2 := assertRedirect(t, l2, "/auth/otp")
	otpPage2 := loadPage(t, httpClient, otpURL2)
	defer func() { _ = otpPage2.Body.Close() }()
	require.Equal(t, http.StatusOK, otpPage2.StatusCode)

	otpSubmit := authenticateWithOTP(t, httpClient, otpURL2, otpPage2, otptest.Code(t, secret, time.Now()))
	defer func() { _ = otpSubmit.Body.Close() }()
	// Goes straight to /auth/completed, never back to /auth/recovery-codes.
	loc = assertRedirect(t, otpSubmit, "/auth/completed")

	completed := loadPage(t, httpClient, loc)
	defer func() { _ = completed.Body.Close() }()
	loc = assertRedirect(t, completed, "/auth/issue")

	issued := loadPage(t, httpClient, loc)
	defer func() { _ = issued.Body.Close() }()
	codeVal, _ := getCodeAndStateFromURL(t, issued)
	assert.NotEmpty(t, codeVal)

	// Re-checking after sign-in: authenticator and recovery codes remain unchanged.
	finalUser, err := database.GetUserByID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	assert.Equal(t, beforeUser.OTPEnabled, finalUser.OTPEnabled)
	assert.Equal(t, beforeUser.OTPSecretEncrypted, finalUser.OTPSecretEncrypted)
	assert.Equal(t, beforeUser.OTPConfigGeneration, finalUser.OTPConfigGeneration)
	assert.Equal(t, beforeRecoveryCodes, unusedRecoveryCodesForTest(t, user.ID))
}

// Ending the session while waiting on the recovery codes page causes Continue (POST
// /auth/recovery-codes) to restart with 303 to /auth/level1 instead of advancing to /auth/completed,
// leaving the stored authenticator and recovery codes intact.
func TestAuthRecoveryCodes_SessionEndedBeforeContinueRestartsWith303(t *testing.T) {
	adminToken, _ := createAdminClientWithToken(t)
	httpClient, client, redirectURI, user, _ := createSessionWithACRLevel1AndPassword(t)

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
	defer func() { _ = setupPage.Body.Close() }()

	secret := getOTPSecretFromEnrollmentPage(t, setupPage)
	accepted := authenticateWithOTP(t, httpClient, otpURL, setupPage, otptest.Code(t, secret, time.Now()))
	defer func() { _ = accepted.Body.Close() }()

	codesLocation := assertRedirect(t, accepted, "/auth/recovery-codes")
	codesPage := loadPage(t, httpClient, codesLocation)
	defer func() { _ = codesPage.Body.Close() }()
	require.Equal(t, http.StatusOK, codesPage.StatusCode)
	require.Len(t, recoveryCodesOnPage(t, codesPage), 10)

	beforeUser, err := database.GetUserByID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	beforeRecoveryCodes := unusedRecoveryCodesForTest(t, user.ID)

	// End the session while the user sits on the recovery codes page, before clicking Continue.
	endSessionAsAdmin(t, adminToken, userSessions[0].ID)

	continued := continuePastRecoveryCodes(t, httpClient, codesPage)
	defer func() {
		_, _ = io.Copy(io.Discard, continued.Body)
		_ = continued.Body.Close()
	}()
	assert.Equal(t, http.StatusSeeOther, continued.StatusCode, "POST /auth/recovery-codes restart must be 303")
	level1URL := assertRedirect(t, continued, "/auth/level1")

	level1Resp := loadPage(t, httpClient, level1URL)
	defer func() { _ = level1Resp.Body.Close() }()
	assertRedirect(t, level1Resp, "/auth/pwd")

	afterUser, err := database.GetUserByID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	assert.Equal(t, beforeUser.OTPEnabled, afterUser.OTPEnabled)
	assert.Equal(t, beforeUser.OTPSecretEncrypted, afterUser.OTPSecretEncrypted)
	assert.Equal(t, beforeUser.OTPConfigGeneration, afterUser.OTPConfigGeneration)
	assert.Equal(t, beforeRecoveryCodes, unusedRecoveryCodesForTest(t, user.ID))
}
