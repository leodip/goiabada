package integration

import (
	"context"
	"net/http"
	"net/url"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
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
