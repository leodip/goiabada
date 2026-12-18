package integration

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// =============================================================================
// Core OIDC Conformance Tests
// =============================================================================

func TestPromptNone_NoSession_ReturnsLoginRequired(t *testing.T) {
	client, redirectURI := createTestClientAndRedirectURI(t)

	// Create fresh HTTP client (no session)
	httpClient := createHTTPClient(t)

	requestState := fake.LetterN(8)
	requestCodeChallenge := randomCodeChallenge()
	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(redirectURI.URI) +
		"&response_type=code" +
		"&code_challenge_method=S256" +
		"&code_challenge=" + requestCodeChallenge +
		"&scope=" + url.QueryEscape("openid profile") +
		"&state=" + requestState +
		"&prompt=none"

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()

	// Should redirect to client with error
	assert.Equal(t, http.StatusFound, resp.StatusCode)

	errorCode, errorDescription, state := getErrorFromURL(t, resp)

	assert.Equal(t, "login_required", errorCode)
	assert.Equal(t, requestState, state)
	assert.NotEmpty(t, errorDescription)
}

func TestPromptNone_ValidSession_SilentCodeIssuance(t *testing.T) {
	httpClient, client, redirectURI, user := createSessionWithACRLevel1(t)

	// Backdate the session's auth_time to a known earlier whole second so silent issuance
	// mistakenly stamping now would produce an observably different Unix second.
	userSessions, err := database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	require.Len(t, userSessions, 1)
	originalSession := userSessions[0]
	originalAuthTime := time.Now().UTC().Truncate(time.Second).Add(-5 * time.Minute)
	originalSession.Started = originalAuthTime
	originalSession.AuthTime = originalAuthTime
	require.NoError(t, database.UpdateUserSession(context.Background(), nil, &originalSession))

	requestState := fake.LetterN(8)
	requestNonce := fake.LetterN(8)
	requestCodeChallenge := randomCodeChallenge()
	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(redirectURI.URI) +
		"&response_type=code" +
		"&code_challenge_method=S256" +
		"&code_challenge=" + requestCodeChallenge +
		"&scope=" + url.QueryEscape("openid profile") +
		"&state=" + requestState +
		"&nonce=" + requestNonce +
		"&prompt=none"

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	// prompt=none redirects to /auth/issue, then to client with code
	redirectLocation := assertRedirect(t, resp, "/auth/issue")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func() { _ = resp.Body.Close() }()

	// Now we should have the final redirect to the client with the code
	assert.Equal(t, http.StatusFound, resp.StatusCode)

	location := resp.Header.Get("Location")
	redirectURL, err := url.Parse(location)
	if err != nil {
		t.Fatal(err)
	}

	// Should have code and state, no error
	codeVal := redirectURL.Query().Get("code")
	stateVal := redirectURL.Query().Get("state")
	errorVal := redirectURL.Query().Get("error")

	assert.NotEmpty(t, codeVal, "code should be present")
	assert.Equal(t, requestState, stateVal, "state should match")
	assert.Empty(t, errorVal, "error should not be present")

	// Load the code and verify auth_time is preserved from session
	code := loadCodeFromDatabase(t, codeVal)
	assert.Equal(t, user.ID, code.User.ID)
	assert.Equal(t, client.ClientIdentifier, code.Client.ClientIdentifier)

	// Auth time should match the original session's auth time (preserved, not new)
	assert.Equal(t, originalAuthTime.Unix(), code.AuthenticatedAt.Unix(), "auth_time should be preserved from session")
}

func TestPromptLogin_WithSession_ForcesReAuth(t *testing.T) {
	httpClient, client, redirectURI, user, password := createSessionWithACRLevel1AndPassword(t)

	// Get original session
	userSessions, err := database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	require.Len(t, userSessions, 1)
	userSession1 := userSessions[0]
	userSession1.LastAccessed = userSession1.LastAccessed.Add(-time.Minute)
	userSession1.AuthTime = userSession1.AuthTime.Add(-time.Minute)
	require.NoError(t, database.UpdateUserSession(context.Background(), nil, &userSession1))
	originalSessionAuthTime := userSession1.AuthTime

	requestState := fake.LetterN(8)
	requestNonce := fake.LetterN(8)
	requestCodeChallenge := randomCodeChallenge()
	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(redirectURI.URI) +
		"&response_type=code" +
		"&code_challenge_method=S256" +
		"&code_challenge=" + requestCodeChallenge +
		"&scope=" + url.QueryEscape("openid profile") +
		"&state=" + requestState +
		"&nonce=" + requestNonce +
		"&prompt=login"

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	// Should redirect to level1 (forcing re-auth, not using existing session)
	redirectLocation := assertRedirect(t, resp, "/auth/level1")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/pwd")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	// Re-authenticate
	resp = authenticateWithPassword(t, httpClient, redirectLocation, resp, user.Email, password)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/level1completed")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/completed")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/issue")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func() { _ = resp.Body.Close() }()

	codeVal, stateVal := getCodeAndStateFromURL(t, resp)
	assert.Equal(t, requestState, stateVal)

	// Verify code has NEW auth_time (not the original session's)
	code := loadCodeFromDatabase(t, codeVal)
	assert.Equal(t, user.ID, code.User.ID)

	// Auth time should be NEWER than the original session (re-authenticated)
	assert.True(t, code.AuthenticatedAt.After(originalSessionAuthTime),
		"auth_time should be newer than original session (was: %v, got: %v)",
		originalSessionAuthTime, code.AuthenticatedAt)
}

// =============================================================================
// Validation Tests
// =============================================================================

func TestPrompt_InvalidValue(t *testing.T) {
	client, redirectURI := createTestClientAndRedirectURI(t)
	httpClient := createAuthenticatedHTTPClient(t)

	requestState := fake.LetterN(8)
	requestCodeChallenge := randomCodeChallenge()
	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(redirectURI.URI) +
		"&response_type=code" +
		"&code_challenge_method=S256" +
		"&code_challenge=" + requestCodeChallenge +
		"&scope=" + url.QueryEscape("openid profile") +
		"&state=" + requestState +
		"&prompt=foo"

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusFound, resp.StatusCode)

	errorCode, errorDescription, state := getErrorFromURL(t, resp)

	assert.Equal(t, "invalid_request", errorCode)
	assert.Equal(t, requestState, state)
	assert.Contains(t, strings.ToLower(errorDescription), "invalid prompt value")
}

func TestPrompt_ConflictNoneLogin(t *testing.T) {
	client, redirectURI := createTestClientAndRedirectURI(t)
	httpClient := createHTTPClient(t)

	requestState := fake.LetterN(8)
	requestCodeChallenge := randomCodeChallenge()
	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(redirectURI.URI) +
		"&response_type=code" +
		"&code_challenge_method=S256" +
		"&code_challenge=" + requestCodeChallenge +
		"&scope=" + url.QueryEscape("openid profile") +
		"&state=" + requestState +
		"&prompt=none%20login" // URL encoded space

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusFound, resp.StatusCode)

	errorCode, _, state := getErrorFromURL(t, resp)

	// Should be invalid_request (validation error), NOT login_required
	assert.Equal(t, "invalid_request", errorCode)
	assert.Equal(t, requestState, state)
}

// select_account is a value OIDC Core defines and this server cannot honour, so it is answered
// account_selection_required and not as an unknown value (#244, decision 20).
func TestPrompt_SelectAccountIsKnownButNotSupported(t *testing.T) {
	client, redirectURI := createTestClientAndRedirectURI(t)
	httpClient := createAuthenticatedHTTPClient(t)

	requestState := fake.LetterN(8)
	requestCodeChallenge := randomCodeChallenge()
	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(redirectURI.URI) +
		"&response_type=code" +
		"&code_challenge_method=S256" +
		"&code_challenge=" + requestCodeChallenge +
		"&scope=" + url.QueryEscape("openid profile") +
		"&state=" + requestState +
		"&prompt=select_account"

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusFound, resp.StatusCode)

	errorCode, description, state := getErrorFromURL(t, resp)

	assert.Equal(t, "account_selection_required", errorCode)
	assert.Equal(t, "prompt=select_account is not supported: the authorization server cannot ask the end user to select an account.", description)
	assert.Equal(t, requestState, state)
}

// A prompt of spaces alone used to be trimmed and read as absent. Since #244 it is malformed (OIDC
// Core 1.0 3.1.2.1 makes prompt space delimited, and spaces alone are no values separated by single
// spaces), so it is refused invalid_request. A browser with a valid session is answered at once
// (#213), which puts the refusal on the redirect itself; an empty prompt is the control, and reaches
// the client as an issued code's route.
func TestPrompt_WhitespaceOnlyParameter(t *testing.T) {
	httpClient, client, redirectURI, _, _ := createSessionWithACRLevel1AndPassword(t)

	request := func(prompt string) *http.Response {
		t.Helper()
		destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
			"&redirect_uri=" + url.QueryEscape(redirectURI.URI) +
			"&response_type=code" +
			"&code_challenge_method=S256" +
			"&code_challenge=" + randomCodeChallenge() +
			"&scope=" + url.QueryEscape("openid profile") +
			"&state=" + fake.LetterN(8) +
			"&prompt=" + prompt
		resp, err := httpClient.Get(destURL)
		require.NoError(t, err)
		return resp
	}

	t.Run("spaces alone are malformed", func(t *testing.T) {
		resp := request("%20%20%20")
		defer func() { _ = resp.Body.Close() }()

		require.Equal(t, http.StatusFound, resp.StatusCode)
		location, err := url.Parse(resp.Header.Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, redirectURI.URI, location.Scheme+"://"+location.Host+location.Path)
		assert.Equal(t, "invalid_request", location.Query().Get("error"))
		assert.Equal(t, "The 'prompt' parameter is malformed. Separate its values with a single space, with no space before the first value or after the last.",
			location.Query().Get("error_description"))
	})

	t.Run("an empty prompt is absent", func(t *testing.T) {
		resp := request("")
		defer func() { _ = resp.Body.Close() }()

		assertRedirect(t, resp, "/auth/level1completed")
	})
}
