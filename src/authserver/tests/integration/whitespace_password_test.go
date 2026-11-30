package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/otp/otptest"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fifteenSpaces is a 15-character password made only of spaces, the minimum length the nist
// password policy allows (#719).
const fifteenSpaces = "               "

// fourteenSpaces is one space short of fifteenSpaces, used as a wrong whitespace-only guess.
const fourteenSpaces = "              "

// createWhitespaceSignInClient creates a confidential authorization-code client with no consent
// screen and level 1 default ACR, so a fresh browser sign-in exercises POST /auth/pwd and returns
// an authorization code.
func createWhitespaceSignInClient(t *testing.T) (*record.Client, string, string) {
	t.Helper()

	clientSecret := fake.Password(32)
	clientSecretEncrypted, err := dataCipher.Encrypt(clientSecret)
	require.NoError(t, err)

	client := &record.Client{
		ClientIdentifier:         "ws-pwd-client-" + fake.LetterN(8),
		Enabled:                  true,
		ConsentRequired:          false,
		IsPublic:                 false,
		ClientSecretEncrypted:    clientSecretEncrypted,
		AuthorizationCodeEnabled: true,
		DefaultACRLevel:          record.ACRLevel1,
	}
	require.NoError(t, database.CreateClient(context.Background(), nil, client))

	redirectURI := fake.URL()
	require.NoError(t, database.CreateRedirectURI(context.Background(), nil, &record.RedirectURI{
		ClientID: client.ID,
		URI:      redirectURI,
	}))

	return client, clientSecret, redirectURI
}

// assertFreshBrowserSignInAndROPC starts a fresh browser sign-in (with its own empty cookie jar,
// independent of registration or password reset) that posts a wrong whitespace-only password and
// then the right 15-space password to POST /auth/pwd, exchanges the authorization code for tokens,
// and then obtains tokens for the same user through the password grant (#719).
func assertFreshBrowserSignInAndROPC(t *testing.T, email, expectedSubject, wrongPassword, rightPassword string) {
	t.Helper()

	authClient, clientSecret, redirectURI := createWhitespaceSignInClient(t)
	state := fake.LetterN(16)
	nonce := fake.LetterN(16)
	browser := createHTTPClient(t)

	resp, err := browser.Get(appConfig.AuthServer.BaseURL + "/auth/authorize?" + url.Values{
		"client_id":             {authClient.ClientIdentifier},
		"redirect_uri":          {redirectURI},
		"response_type":         {"code"},
		"code_challenge_method": {"S256"},
		"code_challenge":        {oauth.GeneratePKCECodeChallenge(testCodeVerifier)},
		"state":                 {state},
		"nonce":                 {nonce},
		"scope":                 {"openid"},
	}.Encode())
	require.NoError(t, err)
	location := assertRedirect(t, resp, "/auth/level1")
	_ = resp.Body.Close()

	resp = loadPage(t, browser, location)
	pwdURL := assertRedirect(t, resp, "/auth/pwd")
	_ = resp.Body.Close()

	pwdPage := loadPage(t, browser, pwdURL)
	require.Equal(t, http.StatusOK, pwdPage.StatusCode)

	// A wrong whitespace-only password is checked and answered as failed authentication, not as
	// missing.
	wrongResp := authenticateWithPassword(t, browser, pwdURL, pwdPage, email, wrongPassword)
	_ = pwdPage.Body.Close()
	require.Equal(t, http.StatusOK, wrongResp.StatusCode)
	// getCeremonyIDFromPage restores wrongResp.Body, so read the body after it or pass wrongResp
	// straight to the next submission after reading.
	_ = getCeremonyIDFromPage(t, wrongResp)
	wrongBody := bodyString(t, wrongResp)
	_ = wrongResp.Body.Close()
	assert.Contains(t, wrongBody, "Authentication failed.")
	assert.NotContains(t, wrongBody, "Password is required.")

	// Re-load /auth/pwd on the same ceremony (or start a fresh browser sign-in) and submit the
	// right 15-space password. Starting from a fresh GET /auth/pwd on the same ceremony verifies
	// that POST /auth/pwd accepts the 15-space password directly.
	retryPage := loadPage(t, browser, pwdURL)
	require.Equal(t, http.StatusOK, retryPage.StatusCode)
	rightResp := authenticateWithPassword(t, browser, pwdURL, retryPage, email, rightPassword)
	_ = retryPage.Body.Close()
	location = assertRedirect(t, rightResp, "/auth/level1completed")
	_ = rightResp.Body.Close()

	resp = loadPage(t, browser, location)
	location = assertRedirect(t, resp, "/auth/completed")
	_ = resp.Body.Close()

	resp = loadPage(t, browser, location)
	location = assertRedirect(t, resp, "/auth/issue")
	_ = resp.Body.Close()

	resp = loadPage(t, browser, location)
	defer func() { _ = resp.Body.Close() }()
	code, returnedState := getCodeAndStateFromURL(t, resp)
	require.Equal(t, state, returnedState)

	tokens := postToTokenEndpoint(t, browser, appConfig.AuthServer.BaseURL+"/auth/token/", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {authClient.ClientIdentifier},
		"client_secret": {clientSecret},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {testCodeVerifier},
	})
	accessToken, ok := tokens["access_token"].(string)
	require.True(t, ok, "authorization code exchange must return access_token: %v", tokens)
	assert.NotEmpty(t, accessToken)
	idToken, ok := tokens["id_token"].(string)
	require.True(t, ok, "authorization code exchange must return id_token: %v", tokens)
	assert.Equal(t, expectedSubject, decodeJWTPayload(t, idToken)["sub"])

	// Password grant with the same 15-space password also issues tokens, and refuses the wrong
	// whitespace-only password.
	ropcClient := createROPCClient(t, "", true)
	tokenURL := appConfig.AuthServer.BaseURL + "/auth/token/"

	ropcWrong := postToTokenEndpoint(t, createHTTPClient(t), tokenURL, url.Values{
		"grant_type": {"password"},
		"client_id":  {ropcClient.ClientIdentifier},
		"username":   {email},
		"password":   {wrongPassword},
		"scope":      {"openid"},
	})
	assert.Equal(t, "invalid_grant", ropcWrong["error"])

	ropcRight := postToTokenEndpoint(t, createHTTPClient(t), tokenURL, url.Values{
		"grant_type": {"password"},
		"client_id":  {ropcClient.ClientIdentifier},
		"username":   {email},
		"password":   {rightPassword},
		"scope":      {"openid"},
	})
	ropcAccessToken, ok := ropcRight["access_token"].(string)
	require.True(t, ok, "password grant must return access_token: %v", ropcRight)
	assert.NotEmpty(t, ropcAccessToken)
	ropcIDToken, ok := ropcRight["id_token"].(string)
	require.True(t, ok, "password grant must return id_token: %v", ropcRight)
	assert.Equal(t, "Bearer", ropcRight["token_type"])
	assert.Equal(t, expectedSubject, decodeJWTPayload(t, ropcIDToken)["sub"])
}

// TestWhitespacePassword_RegistrationThenSignInAndPasswordGrant verifies that a user who registers
// with a 15-space password under the nist policy can sign in through a fresh browser sign-in
// (posting the spaces to POST /auth/pwd) and obtain tokens through the password grant (#719).
func TestWhitespacePassword_RegistrationThenSignInAndPasswordGrant(t *testing.T) {
	changeSettings(t, func(settings *record.Settings) {
		settings.PasswordPolicy = record.PasswordPolicyNist
		settings.SelfRegistrationEnabled = true
		settings.SelfRegistrationRequiresEmailVerification = false
		settings.SMTPEnabled = false
		settings.ResourceOwnerPasswordCredentialsEnabled = true
	})

	regBrowser := createHTTPClient(t)
	loadRegisterPage(t, regBrowser)

	email := fake.Email()
	resp := postRegister(t, regBrowser, email, fifteenSpaces, fifteenSpaces)
	body := bodyString(t, resp)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Contains(t, body, "Your account is ready.")

	user, err := database.GetUserByEmail(context.Background(), nil, email)
	require.NoError(t, err)
	require.NotNil(t, user)

	assertFreshBrowserSignInAndROPC(t, email, user.Subject, fourteenSpaces, fifteenSpaces)
}

// TestWhitespacePassword_ResetThenSignInAndPasswordGrant verifies that a user who resets their
// password to 15 spaces under the nist policy can sign in through a fresh browser sign-in
// (posting the spaces to POST /auth/pwd) and obtain tokens through the password grant (#719).
func TestWhitespacePassword_ResetThenSignInAndPasswordGrant(t *testing.T) {
	useMailpitSMTP(t)
	changeSettings(t, func(settings *record.Settings) {
		settings.PasswordPolicy = record.PasswordPolicyNist
		settings.ResourceOwnerPasswordCredentialsEnabled = true
	})

	email := fake.Email()
	user, _ := createResetTestUser(t, email)

	resetBrowser := createHTTPClient(t)
	requestPasswordReset(t, resetBrowser, email)
	link := latestResetLink(t, email)
	cleanURL := followResetLink(t, resetBrowser, link)
	continuationID := loadResetForm(t, resetBrowser, cleanURL)

	resp := postCleanReset(t, resetBrowser, cleanURL, fifteenSpaces, continuationID)
	body := bodyString(t, resp)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Contains(t, body, resetSucceededText)

	assertFreshBrowserSignInAndROPC(t, email, user.Subject, fourteenSpaces, fifteenSpaces)
}

// TestWhitespacePassword_AccountPasswordAndEmailChanges verifies that a user with a 15-space
// password can change their password (including to another whitespace-only password carrying a tab
// and CRLF over JSON) and change their email address through the Account API, while a wrong
// whitespace-only password is refused AUTHENTICATION_FAILED and an empty password keeps its
// VALIDATION_ERROR answer (#719).
func TestWhitespacePassword_AccountPasswordAndEmailChanges(t *testing.T) {
	changeSettings(t, func(settings *record.Settings) {
		settings.PasswordPolicy = record.PasswordPolicyNist
	})

	accessToken, user := consoleAccountUser(t, fifteenSpaces)
	passwordURL := appConfig.AuthServer.BaseURL + "/api/v1/account/password"
	emailURL := appConfig.AuthServer.BaseURL + "/api/v1/account/email"

	// Empty passwords are still VALIDATION_ERROR.
	resp := makeAPIRequest(t, http.MethodPut, passwordURL, accessToken, api.UpdateAccountPasswordRequest{
		CurrentPassword: "", NewPassword: fifteenSpaces,
	})
	var errResp api.ErrorResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&errResp))
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assert.Equal(t, "VALIDATION_ERROR", errResp.ErrorCode)
	assert.Equal(t, "Current password is required.", errResp.ErrorDescription)

	resp = makeAPIRequest(t, http.MethodPut, passwordURL, accessToken, api.UpdateAccountPasswordRequest{
		CurrentPassword: fifteenSpaces, NewPassword: "",
	})
	errResp = api.ErrorResponse{}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&errResp))
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assert.Equal(t, "VALIDATION_ERROR", errResp.ErrorCode)
	assert.Equal(t, "New password is required.", errResp.ErrorDescription)

	// Wrong whitespace-only current password is AUTHENTICATION_FAILED.
	resp = makeAPIRequest(t, http.MethodPut, passwordURL, accessToken, api.UpdateAccountPasswordRequest{
		CurrentPassword: fourteenSpaces, NewPassword: fifteenSpaces,
	})
	errResp = api.ErrorResponse{}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&errResp))
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assert.Equal(t, "AUTHENTICATION_FAILED", errResp.ErrorCode)

	// Whitespace-only new password too short for nist is refused by the policy.
	resp = makeAPIRequest(t, http.MethodPut, passwordURL, accessToken, api.UpdateAccountPasswordRequest{
		CurrentPassword: fifteenSpaces, NewPassword: fourteenSpaces,
	})
	errResp = api.ErrorResponse{}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&errResp))
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assert.Equal(t, "Use at least 15 characters for the password.", errResp.ErrorDescription)

	// Change from 15 spaces to a 15-character whitespace password carrying a tab and CRLF via JSON.
	const mixedWhitespace = "      \t\r\n      "
	require.Len(t, mixedWhitespace, 15)
	resp = makeAPIRequest(t, http.MethodPut, passwordURL, accessToken, api.UpdateAccountPasswordRequest{
		CurrentPassword: fifteenSpaces, NewPassword: mixedWhitespace,
	})
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	updated, err := database.GetUserByID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	assert.True(t, passwordhash.Verify(updated.PasswordHash, mixedWhitespace))

	// Change back using the CRLF/tab password as currentPassword.
	resp = makeAPIRequest(t, http.MethodPut, passwordURL, accessToken, api.UpdateAccountPasswordRequest{
		CurrentPassword: mixedWhitespace, NewPassword: fifteenSpaces,
	})
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	// Email change with wrong whitespace-only password is AUTHENTICATION_FAILED.
	newEmail := strings.ToLower(fake.LetterN(8)) + "@example.com"
	resp = makeAPIRequest(t, http.MethodPut, emailURL, accessToken, api.UpdateAccountEmailRequest{
		Email: newEmail, CurrentPassword: fourteenSpaces,
	})
	errResp = api.ErrorResponse{}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&errResp))
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assert.Equal(t, "AUTHENTICATION_FAILED", errResp.ErrorCode)

	// Email change with the right 15-space password succeeds.
	resp = makeAPIRequest(t, http.MethodPut, emailURL, accessToken, api.UpdateAccountEmailRequest{
		Email: newEmail, CurrentPassword: fifteenSpaces,
	})
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	updated, err = database.GetUserByID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	assert.Equal(t, newEmail, updated.Email)
}

// TestWhitespacePassword_AccountOTPAndRecoveryCodes verifies that a user with a 15-space password
// can turn two-factor authentication on, create a new set of recovery codes, and turn two-factor
// authentication off through the Account API (#719).
func TestWhitespacePassword_AccountOTPAndRecoveryCodes(t *testing.T) {
	accessToken, user := consoleAccountUser(t, fifteenSpaces)

	// Enrol and enable OTP.
	secret := getOTPEnrollment(t, accessToken).SecretKey
	code := otptest.Code(t, secret, time.Now())

	// Wrong whitespace-only password on enable is AUTHENTICATION_FAILED.
	status, raw := putAccountOTP(t, accessToken, api.UpdateAccountOTPRequest{
		Enabled: true, Password: fourteenSpaces, OTPCode: code,
	})
	require.Equal(t, http.StatusBadRequest, status, raw)
	var errResp api.ErrorResponse
	require.NoError(t, json.Unmarshal([]byte(raw), &errResp))
	assert.Equal(t, "AUTHENTICATION_FAILED", errResp.ErrorCode)

	// Right 15-space password enables OTP.
	status, raw = putAccountOTP(t, accessToken, api.UpdateAccountOTPRequest{
		Enabled: true, Password: fifteenSpaces, OTPCode: code,
	})
	require.Equal(t, http.StatusOK, status, raw)
	var enabled api.UpdateAccountOTPResponse
	require.NoError(t, json.Unmarshal([]byte(raw), &enabled))
	assert.True(t, enabled.User.OTPEnabled)
	assert.Len(t, enabled.RecoveryCodes, 10)

	// Recovery codes: wrong whitespace-only password is AUTHENTICATION_FAILED, right 15 spaces succeeds.
	rcStatus, rcBody := postRecoveryCodes(t, accessToken, fourteenSpaces)
	require.Equal(t, http.StatusBadRequest, rcStatus, string(rcBody))
	errResp = api.ErrorResponse{}
	require.NoError(t, json.Unmarshal(rcBody, &errResp))
	assert.Equal(t, "AUTHENTICATION_FAILED", errResp.ErrorCode)

	rcStatus, rcBody = postRecoveryCodes(t, accessToken, fifteenSpaces)
	require.Equal(t, http.StatusOK, rcStatus, string(rcBody))
	var created api.CreateAccountRecoveryCodesResponse
	require.NoError(t, json.Unmarshal(rcBody, &created))
	assert.Len(t, created.RecoveryCodes, 10)

	// Disable OTP: wrong whitespace-only password is AUTHENTICATION_FAILED, right 15 spaces succeeds.
	status, raw = putAccountOTP(t, accessToken, api.UpdateAccountOTPRequest{
		Enabled: false, Password: fourteenSpaces,
	})
	require.Equal(t, http.StatusBadRequest, status, raw)
	errResp = api.ErrorResponse{}
	require.NoError(t, json.Unmarshal([]byte(raw), &errResp))
	assert.Equal(t, "AUTHENTICATION_FAILED", errResp.ErrorCode)

	status, raw = putAccountOTP(t, accessToken, api.UpdateAccountOTPRequest{
		Enabled: false, Password: fifteenSpaces,
	})
	require.Equal(t, http.StatusOK, status, raw)
	persisted, err := database.GetUserByID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	assert.False(t, persisted.OTPEnabled)
}

// TestWhitespacePassword_AccountDeletion verifies that a user with a 15-space password can delete
// their own account through POST /api/v1/account/deletion, while a wrong whitespace-only password
// is refused AUTHENTICATION_FAILED (#719).
func TestWhitespacePassword_AccountDeletion(t *testing.T) {
	changeSettings(t, func(settings *record.Settings) {
		settings.AccountDeletionEnabled = true
	})

	accessToken, user := consoleAccountUser(t, fifteenSpaces)

	status, body, _ := deleteAccount(t, accessToken, api.DeleteAccountRequest{Password: fourteenSpaces})
	require.Equal(t, http.StatusBadRequest, status, "body: %v", body)
	assert.Equal(t, "AUTHENTICATION_FAILED", body["error_code"])
	assert.True(t, userExists(t, user.ID))

	status, body, _ = deleteAccount(t, accessToken, api.DeleteAccountRequest{Password: fifteenSpaces})
	require.Equal(t, http.StatusOK, status, "body: %v", body)
	assert.False(t, userExists(t, user.ID))
}
