package integration

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Helper function to extract tokens from fragment response
func getTokensFromFragment(t *testing.T, resp *http.Response) map[string]string {
	redirectLocation, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}

	// Parse fragment parameters
	fragment := redirectLocation.Fragment
	values, err := url.ParseQuery(fragment)
	if err != nil {
		t.Fatal(err)
	}

	result := make(map[string]string)
	for key, vals := range values {
		if len(vals) > 0 {
			result[key] = vals[0]
		}
	}
	return result
}

// Helper function to get error from fragment
func getErrorFromFragment(t *testing.T, resp *http.Response) (errorCode string, errorDescription string, state string) {
	redirectLocation, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}

	fragment := redirectLocation.Fragment
	values, err := url.ParseQuery(fragment)
	if err != nil {
		t.Fatal(err)
	}

	return values.Get("error"), values.Get("error_description"), values.Get("state")
}

// createImplicitFlowClient creates a client configured for implicit flow
func createImplicitFlowClient(t *testing.T, implicitEnabled *bool) (*record.Client, *record.RedirectURI) {
	client := &record.Client{
		ClientIdentifier:         "implicit-test-client-" + fake.LetterN(8),
		Enabled:                  true,
		AuthorizationCodeEnabled: false, // Disable auth code to test implicit-only
		ImplicitGrantEnabled:     implicitEnabled,
		ConsentRequired:          false,
		DefaultACRLevel:          record.ACRLevel1,
	}

	err := database.CreateClient(context.Background(), nil, client)
	if err != nil {
		t.Fatal(err)
	}

	redirectURI := &record.RedirectURI{
		ClientID: client.ID,
		URI:      "https://example.com/callback",
	}

	err = database.CreateRedirectURI(context.Background(), nil, redirectURI)
	if err != nil {
		t.Fatal(err)
	}

	return client, redirectURI
}

// createTestUser creates a user for testing
func createTestUserForImplicit(t *testing.T) (*record.User, string) {
	password := fake.Password(8)
	passwordHashed := hashTestPassword(t, password)

	user := &record.User{
		Subject:      fake.UUID(),
		Enabled:      true,
		Email:        fake.Email(),
		PasswordHash: passwordHashed,
	}

	err := database.CreateUser(context.Background(), nil, user)
	if err != nil {
		t.Fatal(err)
	}

	return user, password
}

// TestImplicitFlow_TokenResponseType tests the basic implicit flow with response_type=token
func TestImplicitFlow_TokenResponseType(t *testing.T) {
	// Enable implicit flow globally for this test
	changeSettings(t, func(settings *record.Settings) { settings.ImplicitFlowEnabled = true })

	client, redirectURI := createImplicitFlowClient(t, nil)
	user, password := createTestUserForImplicit(t)

	requestState := fake.LetterN(16)
	requestScope := "openid"

	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(redirectURI.URI) +
		"&response_type=token" +
		"&scope=" + url.QueryEscape(requestScope) +
		"&state=" + requestState

	httpClient := createHTTPClient(t)

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	// Follow redirects through auth flow
	redirectLocation := assertRedirect(t, resp, "/auth/level1")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/pwd")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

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

	// Verify redirect to client with tokens in fragment
	assert.Equal(t, http.StatusFound, resp.StatusCode)
	location := resp.Header.Get("Location")
	assert.True(t, strings.HasPrefix(location, redirectURI.URI+"#"), "Should redirect to client with fragment")

	tokens := getTokensFromFragment(t, resp)

	// Verify access token is present
	assert.NotEmpty(t, tokens["access_token"], "access_token should be present")
	assert.Equal(t, "Bearer", tokens["token_type"], "token_type should be Bearer")
	assert.NotEmpty(t, tokens["expires_in"], "expires_in should be present")
	assert.Equal(t, requestState, tokens["state"], "state should match")

	// Verify NO id_token (we only requested token)
	assert.Empty(t, tokens["id_token"], "id_token should NOT be present for response_type=token")

	// Verify NO refresh token (implicit flow never issues refresh tokens)
	assert.Empty(t, tokens["refresh_token"], "refresh_token should NOT be present in implicit flow")

	// An RFC 9068 access token naming its client, and no grant, since nothing refreshes it (#676).
	assert.Equal(t, "at+jwt", decodeJWTHeader(t, tokens["access_token"])["typ"])
	claims := decodeJWTPayload(t, tokens["access_token"])
	assert.Equal(t, client.ClientIdentifier, claims["client_id"])
	assert.NotContains(t, claims, "grant_id")
	assertUserinfoAdmits(t, tokens["access_token"], user.Subject)
}

// TestImplicitFlow_IDTokenResponseType tests implicit flow with response_type=id_token
func TestImplicitFlow_IDTokenResponseType(t *testing.T) {
	changeSettings(t, func(settings *record.Settings) { settings.ImplicitFlowEnabled = true })

	client, redirectURI := createImplicitFlowClient(t, nil)
	user, password := createTestUserForImplicit(t)

	requestState := fake.LetterN(16)
	requestNonce := fake.LetterN(16) // Required for id_token
	requestScope := "openid"

	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(redirectURI.URI) +
		"&response_type=id_token" +
		"&scope=" + url.QueryEscape(requestScope) +
		"&state=" + requestState +
		"&nonce=" + requestNonce

	httpClient := createHTTPClient(t)

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	// Follow auth flow
	redirectLocation := assertRedirect(t, resp, "/auth/level1")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/pwd")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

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

	assert.Equal(t, http.StatusFound, resp.StatusCode)
	location := resp.Header.Get("Location")
	assert.True(t, strings.HasPrefix(location, redirectURI.URI+"#"), "Should redirect to client with fragment")

	tokens := getTokensFromFragment(t, resp)

	// Verify id_token is present
	assert.NotEmpty(t, tokens["id_token"], "id_token should be present")
	assert.Equal(t, requestState, tokens["state"], "state should match")

	// Verify NO access_token (we only requested id_token)
	assert.Empty(t, tokens["access_token"], "access_token should NOT be present for response_type=id_token")

	// Parse and validate id_token
	idToken := tokens["id_token"]
	parts := strings.Split(idToken, ".")
	assert.Len(t, parts, 3, "id_token should be a valid JWT with 3 parts")

	// Decode payload
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	assert.Contains(t, string(payload), requestNonce, "id_token should contain the nonce")
	assert.Contains(t, string(payload), user.Subject, "id_token should contain user subject")

	// RFC 9700 section 4.4.2.1: an ID token from the authorization endpoint names the discovery issuer.
	idTokenClaims := decodeJWTPayload(t, idToken)
	assert.Equal(t, discoveryIssuer(t), idTokenClaims["iss"], "id_token issuer must match discovery")
	assert.Equal(t, client.ClientIdentifier, idTokenClaims["aud"], "id_token audience should be client identifier")
}

// TestImplicitFlow_IDTokenTokenResponseType tests implicit flow with response_type=id_token token
func TestImplicitFlow_IDTokenTokenResponseType(t *testing.T) {
	changeSettings(t, func(settings *record.Settings) { settings.ImplicitFlowEnabled = true })

	client, redirectURI := createImplicitFlowClient(t, nil)
	user, password := createTestUserForImplicit(t)

	requestState := fake.LetterN(16)
	requestNonce := fake.LetterN(16)
	requestScope := "openid profile email"

	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(redirectURI.URI) +
		"&response_type=" + url.QueryEscape("id_token token") +
		"&scope=" + url.QueryEscape(requestScope) +
		"&state=" + requestState +
		"&nonce=" + requestNonce

	httpClient := createHTTPClient(t)

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	// Follow auth flow
	redirectLocation := assertRedirect(t, resp, "/auth/level1")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/pwd")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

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

	assert.Equal(t, http.StatusFound, resp.StatusCode)
	location := resp.Header.Get("Location")
	assert.True(t, strings.HasPrefix(location, redirectURI.URI+"#"), "Should redirect to client with fragment")

	tokens := getTokensFromFragment(t, resp)

	// Verify both tokens are present
	assert.NotEmpty(t, tokens["access_token"], "access_token should be present")
	assert.NotEmpty(t, tokens["id_token"], "id_token should be present")
	assert.Equal(t, "Bearer", tokens["token_type"], "token_type should be Bearer")
	assert.NotEmpty(t, tokens["expires_in"], "expires_in should be present")
	assert.Equal(t, requestState, tokens["state"], "state should match")

	// Verify id_token contains at_hash claim (OIDC Core 3.2.2.10)
	idToken := tokens["id_token"]
	parts := strings.Split(idToken, ".")
	assert.Len(t, parts, 3, "id_token should be a valid JWT")

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	assert.Contains(t, string(payload), "at_hash", "id_token should contain at_hash when access_token is also issued")
	assert.Contains(t, string(payload), requestNonce, "id_token should contain the nonce")
}

// TestImplicitFlow_Disabled_GlobalSetting tests that implicit flow is rejected when disabled globally
func TestImplicitFlow_Disabled_GlobalSetting(t *testing.T) {
	changeSettings(t, func(settings *record.Settings) { settings.ImplicitFlowEnabled = false })

	client, redirectURI := createImplicitFlowClient(t, nil) // nil means inherit from global

	requestState := fake.LetterN(16)

	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(redirectURI.URI) +
		"&response_type=token" +
		"&scope=openid" +
		"&state=" + requestState

	httpClient := createAuthenticatedHTTPClient(t)

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()

	// Should redirect with error in fragment (implicit flow uses fragment for errors)
	assert.Equal(t, http.StatusFound, resp.StatusCode)

	errorCode, errorDescription, state := getErrorFromFragment(t, resp)
	assert.Equal(t, "unauthorized_client", errorCode)
	assert.Contains(t, errorDescription, "implicit")
	assert.Equal(t, requestState, state)
}

// TestImplicitFlow_ClientOverride_Enabled tests client-level implicit flow enable
func TestImplicitFlow_ClientOverride_Enabled(t *testing.T) {
	// Disable globally
	changeSettings(t, func(settings *record.Settings) { settings.ImplicitFlowEnabled = false })

	// Create client with explicit enable
	implicitEnabled := true
	client, redirectURI := createImplicitFlowClient(t, &implicitEnabled)
	user, password := createTestUserForImplicit(t)

	requestState := fake.LetterN(16)

	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(redirectURI.URI) +
		"&response_type=token" +
		"&scope=openid" +
		"&state=" + requestState

	httpClient := createHTTPClient(t)

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	// Should proceed with auth flow (client override enabled)
	redirectLocation := assertRedirect(t, resp, "/auth/level1")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/pwd")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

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

	// Should succeed with tokens
	tokens := getTokensFromFragment(t, resp)
	assert.NotEmpty(t, tokens["access_token"], "Should issue access token when client override enables implicit flow")
}

// TestImplicitFlow_ClientOverride_Disabled tests client-level implicit flow disable
func TestImplicitFlow_ClientOverride_Disabled(t *testing.T) {
	// Enable globally
	changeSettings(t, func(settings *record.Settings) { settings.ImplicitFlowEnabled = true })

	// Create client with explicit disable
	implicitDisabled := false
	client, redirectURI := createImplicitFlowClient(t, &implicitDisabled)

	requestState := fake.LetterN(16)

	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(redirectURI.URI) +
		"&response_type=token" +
		"&scope=openid" +
		"&state=" + requestState

	httpClient := createAuthenticatedHTTPClient(t)

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()

	// Should redirect with error
	assert.Equal(t, http.StatusFound, resp.StatusCode)

	errorCode, _, _ := getErrorFromFragment(t, resp)
	assert.Equal(t, "unauthorized_client", errorCode)
}

// TestImplicitFlow_MissingNonce_IDToken tests that nonce is required for id_token
func TestImplicitFlow_MissingNonce_IDToken(t *testing.T) {
	changeSettings(t, func(settings *record.Settings) { settings.ImplicitFlowEnabled = true })

	client, redirectURI := createImplicitFlowClient(t, nil)

	requestState := fake.LetterN(16)

	// No nonce parameter
	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(redirectURI.URI) +
		"&response_type=id_token" +
		"&scope=openid" +
		"&state=" + requestState

	httpClient := createAuthenticatedHTTPClient(t)

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusFound, resp.StatusCode)

	errorCode, errorDescription, _ := getErrorFromFragment(t, resp)
	assert.Equal(t, "invalid_request", errorCode)
	assert.Contains(t, strings.ToLower(errorDescription), "nonce")
}

// TestImplicitFlow_AtHashValidation tests that at_hash is correctly calculated per OIDC Core 3.2.2.10
func TestImplicitFlow_AtHashValidation(t *testing.T) {
	changeSettings(t, func(settings *record.Settings) { settings.ImplicitFlowEnabled = true })

	client, redirectURI := createImplicitFlowClient(t, nil)
	user, password := createTestUserForImplicit(t)

	requestState := fake.LetterN(16)
	requestNonce := fake.LetterN(16)
	requestScope := "openid"

	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(redirectURI.URI) +
		"&response_type=" + url.QueryEscape("id_token token") +
		"&scope=" + url.QueryEscape(requestScope) +
		"&state=" + requestState +
		"&nonce=" + requestNonce

	httpClient := createHTTPClient(t)

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	// Complete auth flow
	redirectLocation := assertRedirect(t, resp, "/auth/level1")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/pwd")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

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

	tokens := getTokensFromFragment(t, resp)
	accessToken := tokens["access_token"]
	idToken := tokens["id_token"]

	assert.NotEmpty(t, accessToken)
	assert.NotEmpty(t, idToken)

	// Parse id_token to extract at_hash
	idTokenParts := strings.Split(idToken, ".")
	assert.Len(t, idTokenParts, 3)

	payload, err := base64.RawURLEncoding.DecodeString(idTokenParts[1])
	require.NoError(t, err)

	// Verify at_hash is present
	assert.Contains(t, string(payload), "at_hash")

	// Parse id_token claims
	token, _, err := new(jwt.Parser).ParseUnverified(idToken, jwt.MapClaims{})
	require.NoError(t, err)
	claims := token.Claims.(jwt.MapClaims)

	atHashFromToken := claims["at_hash"].(string)
	assert.NotEmpty(t, atHashFromToken)

	// Manually calculate expected at_hash per OIDC Core 3.2.2.10
	// at_hash = base64url(left_half(SHA256(access_token)))
	hash := sha256.Sum256([]byte(accessToken))
	leftHalf := hash[:len(hash)/2]
	expectedAtHash := base64.RawURLEncoding.EncodeToString(leftHalf)

	assert.Equal(t, expectedAtHash, atHashFromToken, "at_hash should match OIDC spec calculation")
}

// TestImplicitFlow_NoRefreshTokenInResponse tests that refresh tokens are NEVER issued in implicit flow
// Per RFC 6749 Section 4.2.2: The authorization server MUST NOT issue a refresh token for implicit grant
func TestImplicitFlow_NoRefreshTokenInResponse(t *testing.T) {
	changeSettings(t, func(settings *record.Settings) { settings.ImplicitFlowEnabled = true })

	client, redirectURI := createImplicitFlowClient(t, nil)
	user, password := createTestUserForImplicit(t)

	requestState := fake.LetterN(16)
	requestNonce := fake.LetterN(16)
	// Request multiple scopes to verify no refresh token is issued
	requestScope := "openid profile email"

	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(redirectURI.URI) +
		"&response_type=" + url.QueryEscape("id_token token") +
		"&scope=" + url.QueryEscape(requestScope) +
		"&state=" + requestState +
		"&nonce=" + requestNonce

	httpClient := createHTTPClient(t)

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	// Complete auth flow
	redirectLocation := assertRedirect(t, resp, "/auth/level1")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/pwd")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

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

	tokens := getTokensFromFragment(t, resp)

	// Verify tokens are issued
	assert.NotEmpty(t, tokens["access_token"], "access_token should be present")
	assert.NotEmpty(t, tokens["id_token"], "id_token should be present")

	// Verify NO refresh token - this is the key assertion per RFC 6749 4.2.2
	assert.Empty(t, tokens["refresh_token"], "refresh_token should NEVER be present in implicit flow per RFC 6749 4.2.2")
}

// TestImplicitFlow_AudienceInTokens tests that audience claims are correct in tokens
func TestImplicitFlow_AudienceInTokens(t *testing.T) {
	changeSettings(t, func(settings *record.Settings) { settings.ImplicitFlowEnabled = true })

	client, redirectURI := createImplicitFlowClient(t, nil)
	user, password := createTestUserForImplicit(t)

	requestNonce := fake.LetterN(16)
	requestState := fake.LetterN(16)

	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(redirectURI.URI) +
		"&response_type=" + url.QueryEscape("id_token token") +
		"&scope=openid" +
		"&state=" + requestState +
		"&nonce=" + requestNonce

	httpClient := createHTTPClient(t)

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	// Complete auth flow
	redirectLocation := assertRedirect(t, resp, "/auth/level1")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/pwd")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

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

	tokens := getTokensFromFragment(t, resp)

	// Parse access_token
	accessToken, _, err := new(jwt.Parser).ParseUnverified(tokens["access_token"], jwt.MapClaims{})
	require.NoError(t, err)
	accessTokenClaims := accessToken.Claims.(jwt.MapClaims)

	// Access token audience should be the resource server (authserver for OIDC scopes)
	accessTokenAud := accessTokenClaims["aud"]
	assert.NotNil(t, accessTokenAud, "access_token should have aud claim")

	// Parse id_token
	idToken, _, err := new(jwt.Parser).ParseUnverified(tokens["id_token"], jwt.MapClaims{})
	require.NoError(t, err)
	idTokenClaims := idToken.Claims.(jwt.MapClaims)

	// ID token audience and issuer (RFC 9700 section 4.4.2.1)
	idTokenAud := idTokenClaims["aud"].(string)
	assert.Equal(t, client.ClientIdentifier, idTokenAud, "id_token audience should be client identifier")
	assert.Equal(t, discoveryIssuer(t), idTokenClaims["iss"], "id_token issuer must match discovery")
}
