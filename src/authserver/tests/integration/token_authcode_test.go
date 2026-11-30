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

func TestToken_AuthCode_MissingCode(t *testing.T) {
	// The client authenticates, so the refusal is the grant's: a wrong or missing secret is answered
	// before it (#905).
	clientSecret := fake.LetterN(32)
	httpClient, code := createAuthCode(t, clientSecret, "openid profile email")

	destURL := appConfig.AuthServer.BaseURL + "/auth/token/"

	formData := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {code.Client.ClientIdentifier},
		"client_secret": {clientSecret},
		"redirect_uri":  {code.RedirectURI},
		"code_verifier": {fake.LetterN(43)},
	}

	data := postToTokenEndpoint(t, httpClient, destURL, formData)

	assert.Equal(t, "invalid_request", data["error"])
	assert.Equal(t, "Missing required code parameter.", data["error_description"])
}

func TestToken_AuthCode_MissingRedirectURI(t *testing.T) {
	// The client authenticates, so the refusal is the grant's: a wrong or missing secret is answered
	// before it (#905).
	clientSecret := fake.LetterN(32)
	httpClient, code := createAuthCode(t, clientSecret, "openid profile email")

	destURL := appConfig.AuthServer.BaseURL + "/auth/token/"

	formData := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {code.Client.ClientIdentifier},
		"client_secret": {clientSecret},
		"code":          {code.Code},
		"code_verifier": {fake.LetterN(43)},
	}

	data := postToTokenEndpoint(t, httpClient, destURL, formData)

	assert.Equal(t, "invalid_request", data["error"])
	assert.Equal(t, "Missing required redirect_uri parameter.", data["error_description"])
}

func TestToken_AuthCode_MissingCodeVerifier(t *testing.T) {
	clientSecret := fake.LetterN(32)
	httpClient, code := createAuthCode(t, clientSecret, "openid profile email")

	destURL := appConfig.AuthServer.BaseURL + "/auth/token/"

	formData := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {code.Client.ClientIdentifier},
		"code":          {code.Code},
		"redirect_uri":  {code.RedirectURI},
		"client_secret": {clientSecret},
	}

	data := postToTokenEndpoint(t, httpClient, destURL, formData)

	assert.Equal(t, "invalid_request", data["error"])
	assert.Equal(t, "Missing required code_verifier parameter.", data["error_description"])
}

func TestToken_AuthCode_ClientDoesNotExist(t *testing.T) {
	httpClient, code := createAuthCode(t, fake.LetterN(32), "openid profile email")

	destURL := appConfig.AuthServer.BaseURL + "/auth/token/"

	formData := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {"non-existent-client"},
		"code":          {code.Code},
		"redirect_uri":  {code.RedirectURI},
		"code_verifier": {fake.LetterN(43)},
	}

	data := postToTokenEndpoint(t, httpClient, destURL, formData)

	assert.Equal(t, "invalid_client", data["error"])
	assert.Equal(t, "Client does not exist.", data["error_description"])
}

func TestToken_AuthCode_CodeIsInvalid(t *testing.T) {
	// The client authenticates, so the refusal is the grant's: a wrong or missing secret is answered
	// before it (#905).
	clientSecret := fake.LetterN(32)
	httpClient, code := createAuthCode(t, clientSecret, "openid profile email")

	destURL := appConfig.AuthServer.BaseURL + "/auth/token/"

	formData := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {code.Client.ClientIdentifier},
		"client_secret": {clientSecret},
		"code":          {"invalid_code"},
		"redirect_uri":  {code.RedirectURI},
		"code_verifier": {fake.LetterN(43)},
	}

	data := postToTokenEndpoint(t, httpClient, destURL, formData)

	assert.Equal(t, "invalid_grant", data["error"])
	assert.Equal(t, "Code is invalid.", data["error_description"])
}

func TestToken_AuthCode_RedirectURIIsInvalid(t *testing.T) {
	// The client authenticates, so the refusal is the grant's: a wrong or missing secret is answered
	// before it (#905).
	clientSecret := fake.LetterN(32)
	httpClient, code := createAuthCode(t, clientSecret, "openid profile email")

	destURL := appConfig.AuthServer.BaseURL + "/auth/token/"

	formData := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {code.Client.ClientIdentifier},
		"client_secret": {clientSecret},
		"code":          {code.Code},
		"redirect_uri":  {"https://invalid-redirect-uri.com"},
		"code_verifier": {fake.LetterN(43)},
	}

	data := postToTokenEndpoint(t, httpClient, destURL, formData)

	assert.Equal(t, "invalid_grant", data["error"])
	assert.Equal(t, "Invalid redirect_uri.", data["error_description"])
}

func TestToken_AuthCode_WrongClient(t *testing.T) {
	httpClient, code := createAuthCode(t, fake.LetterN(32), "openid profile email")

	// Create a new client to use as the wrong client. It authenticates, so the refusal is the
	// code's: a wrong or missing secret is answered before it (#905).
	wrongClientSecret := fake.LetterN(32)
	wrongClientSecretEncrypted, err := dataCipher.Encrypt(wrongClientSecret)
	require.NoError(t, err)
	wrongClient := &record.Client{
		ClientIdentifier:         "wrong-client-" + fake.LetterN(8),
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		ConsentRequired:          false,
		DefaultACRLevel:          record.ACRLevel2Optional,
		ClientSecretEncrypted:    wrongClientSecretEncrypted,
	}
	err = database.CreateClient(context.Background(), nil, wrongClient)
	require.NoError(t, err)

	destURL := appConfig.AuthServer.BaseURL + "/auth/token/"

	formData := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {wrongClient.ClientIdentifier}, // Use the wrong client ID
		"client_secret": {wrongClientSecret},
		"code":          {code.Code},
		"redirect_uri":  {code.RedirectURI},
		"code_verifier": {fake.LetterN(43)},
	}

	data := postToTokenEndpoint(t, httpClient, destURL, formData)

	assert.Equal(t, "invalid_grant", data["error"])
	assert.Equal(t, "The client_id provided does not match the client_id from code.", data["error_description"])
}

func TestToken_AuthCode_ConfidentialClient_NoClientSecret(t *testing.T) {
	httpClient, code := createAuthCode(t, fake.LetterN(32), "openid profile email")

	// Ensure the client is not public (confidential)
	code.Client.IsPublic = false
	err := database.UpdateClient(context.Background(), nil, &code.Client)
	require.NoError(t, err)

	destURL := appConfig.AuthServer.BaseURL + "/auth/token/"

	formData := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {code.Client.ClientIdentifier},
		"code":          {code.Code},
		"redirect_uri":  {code.RedirectURI},
		"code_verifier": {fake.LetterN(43)},
	}

	data := postToTokenEndpoint(t, httpClient, destURL, formData)

	// RFC 6749 Section 5.2: invalid_client for missing client credentials
	assert.Equal(t, "invalid_client", data["error"])
	assert.Equal(t, "This client is configured as confidential (not public), which means a client_secret is required for authentication. Please provide a valid client_secret to proceed.", data["error_description"])
}

func TestToken_AuthCode_ConfidentialClient_ClientAuthFailed(t *testing.T) {
	clientSecret := fake.LetterN(32)
	httpClient, code := createAuthCode(t, clientSecret, "openid profile email")

	// Ensure the client is confidential (not public)
	code.Client.IsPublic = false
	err := database.UpdateClient(context.Background(), nil, &code.Client)
	require.NoError(t, err)

	destURL := appConfig.AuthServer.BaseURL + "/auth/token/"

	formData := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {code.Client.ClientIdentifier},
		"code":          {code.Code},
		"redirect_uri":  {code.RedirectURI},
		"code_verifier": {fake.LetterN(43)},
		"client_secret": {"incorrect_secret"}, // Provide an incorrect client secret
	}

	data := postToTokenEndpoint(t, httpClient, destURL, formData)

	// RFC 6749 Section 5.2: invalid_client for failed client authentication
	assert.Equal(t, "invalid_client", data["error"])
	assert.Equal(t, "Client authentication failed. Please review your client_secret.", data["error_description"])
}

func TestToken_AuthCode_InvalidCodeVerifier(t *testing.T) {
	clientSecret := fake.LetterN(32)
	httpClient, code := createAuthCode(t, clientSecret, "openid profile email")

	code.Client.IsPublic = false
	err := database.UpdateClient(context.Background(), nil, &code.Client)
	require.NoError(t, err)

	destURL := appConfig.AuthServer.BaseURL + "/auth/token/"

	formData := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {code.Client.ClientIdentifier},
		"client_secret": {clientSecret},
		"code":          {code.Code},
		"redirect_uri":  {code.RedirectURI},
		"code_verifier": {testCodeVerifier + "-invalid"}, // Using an invalid code verifier
	}

	data := postToTokenEndpoint(t, httpClient, destURL, formData)

	assert.Equal(t, "invalid_grant", data["error"])
	assert.Equal(t, "Invalid code_verifier (PKCE).", data["error_description"])
}

func TestToken_AuthCode_SuccessPath(t *testing.T) {
	clientSecret := fake.LetterN(32)
	httpClient, code := createAuthCode(t, clientSecret, "openid profile email")

	destURL := appConfig.AuthServer.BaseURL + "/auth/token/"

	formData := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {code.Client.ClientIdentifier},
		"code":          {code.Code},
		"redirect_uri":  {code.RedirectURI},
		"code_verifier": {testCodeVerifier},
		"client_secret": {clientSecret},
	}

	data := postToTokenEndpoint(t, httpClient, destURL, formData)

	assert.NotNil(t, data["access_token"])
	assert.NotNil(t, data["token_type"])
	assert.Equal(t, "Bearer", data["token_type"])
	assert.NotNil(t, data["expires_in"])
	assert.NotNil(t, data["id_token"])

	// Verify that the code has been marked as used
	usedCode, err := database.GetCodeByID(context.Background(), nil, code.ID)
	require.NoError(t, err)
	assert.True(t, usedCode.Used)
}

// RFC 6749 Section 4.1.2: a previously used authorization code MUST be rejected.
// First exchange succeeds; replaying the same code returns invalid_grant.
func TestToken_AuthCode_CodeReuse_ReturnsInvalidGrant(t *testing.T) {
	clientSecret := fake.LetterN(32)
	httpClient, code := createAuthCode(t, clientSecret, "openid profile email")

	destURL := appConfig.AuthServer.BaseURL + "/auth/token/"

	formData := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {code.Client.ClientIdentifier},
		"code":          {code.Code},
		"redirect_uri":  {code.RedirectURI},
		"code_verifier": {testCodeVerifier},
		"client_secret": {clientSecret},
	}

	first := postToTokenEndpoint(t, httpClient, destURL, formData)
	assert.NotNil(t, first["access_token"])

	// Replay the same code.
	second := postToTokenEndpoint(t, httpClient, destURL, formData)
	assert.Equal(t, "invalid_grant", second["error"])
	assert.Equal(t, "Code is invalid.", second["error_description"])

	// Code remains marked as used.
	stored, err := database.GetCodeByID(context.Background(), nil, code.ID)
	require.NoError(t, err)
	assert.True(t, stored.Used)
}

// RFC 6749 Section 4.1.2: when a code is replayed, the authorization server SHOULD
// revoke any tokens previously issued from that code. This pins the refresh-token
// half of that requirement.
func TestToken_AuthCode_CodeReuse_RevokesRefreshToken(t *testing.T) {
	clientSecret := fake.LetterN(32)
	httpClient, code := createAuthCode(t, clientSecret, "openid profile email")

	destURL := appConfig.AuthServer.BaseURL + "/auth/token/"

	formData := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {code.Client.ClientIdentifier},
		"code":          {code.Code},
		"redirect_uri":  {code.RedirectURI},
		"code_verifier": {testCodeVerifier},
		"client_secret": {clientSecret},
	}

	first := postToTokenEndpoint(t, httpClient, destURL, formData)
	refreshToken, ok := first["refresh_token"].(string)
	assert.True(t, ok)
	assert.NotEmpty(t, refreshToken)

	// Replay the code to trigger the reuse path.
	second := postToTokenEndpoint(t, httpClient, destURL, formData)
	assert.Equal(t, "invalid_grant", second["error"])

	// The refresh token issued from the reused code must no longer work.
	refreshForm := url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {code.Client.ClientIdentifier},
		"client_secret": {clientSecret},
		"refresh_token": {refreshToken},
	}
	refreshResp := postToTokenEndpoint(t, httpClient, destURL, refreshForm)
	assert.Equal(t, "invalid_grant", refreshResp["error"])
}

// RFC 6749 Section 4.1.2 + RFC 6750: an access token issued from a replayed code
// must no longer be accepted at protected endpoints. This pins the access-token
// half of the revocation requirement (covers the OIDC conformance scenario
// oidcc-codereuse-30seconds, which calls /userinfo after replaying a code).
func TestToken_AuthCode_CodeReuse_AccessTokenNoLongerWorks(t *testing.T) {
	clientSecret := fake.LetterN(32)
	httpClient, code := createAuthCode(t, clientSecret, "openid profile email")

	destURL := appConfig.AuthServer.BaseURL + "/auth/token/"

	formData := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {code.Client.ClientIdentifier},
		"code":          {code.Code},
		"redirect_uri":  {code.RedirectURI},
		"code_verifier": {testCodeVerifier},
		"client_secret": {clientSecret},
	}

	first := postToTokenEndpoint(t, httpClient, destURL, formData)
	accessToken, ok := first["access_token"].(string)
	assert.True(t, ok)
	assert.NotEmpty(t, accessToken)

	// Sanity check: the access token works against /userinfo before reuse.
	userinfoURL := appConfig.AuthServer.BaseURL + "/userinfo"
	req, err := http.NewRequest(http.MethodGet, userinfoURL, nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	// Replay the code.
	second := postToTokenEndpoint(t, httpClient, destURL, formData)
	assert.Equal(t, "invalid_grant", second["error"])

	// The access token issued from the reused code must now be rejected.
	req2, err := http.NewRequest(http.MethodGet, userinfoURL, nil)
	require.NoError(t, err)
	req2.Header.Set("Authorization", "Bearer "+accessToken)
	resp2, err := httpClient.Do(req2)
	require.NoError(t, err)
	_ = resp2.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, resp2.StatusCode)
}

// TestToken_Refresh_DownScopeSeparators holds a refresh's down-scope to the scope grammar: one space
// (U+0020) between each two scopes, none at either end (RFC 6749 section 3.3).
//
// A tab-separated down-scope used to be normalized and granted, and before that answered 500
// because the issuer split on spaces alone. Since #244 a tab separates nothing, so "openid<TAB>
// profile" is one scope the original grant does not hold, refused invalid_scope; a run of spaces is
// refused as malformed. Neither refusal spends the refresh token: the single-space down-scope that
// follows them, the control both vary from, is still granted with the same token.
//
// Deliberately thin, because the grammar's exhaustive table is core/oauth's; this asserts only that
// the refresh grant reads it.
func TestToken_Refresh_DownScopeSeparators(t *testing.T) {
	clientSecret := fake.LetterN(32)

	// Not offline_access: it routes the flow through /auth/consent, which createAuthCode does not
	// walk, and the auth code grant returns a refresh token with these scopes anyway.
	httpClient, code := createAuthCode(t, clientSecret, "openid profile email")

	destURL := appConfig.AuthServer.BaseURL + "/auth/token/"

	first := postToTokenEndpoint(t, httpClient, destURL, url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {code.Client.ClientIdentifier},
		"code":          {code.Code},
		"redirect_uri":  {code.RedirectURI},
		"code_verifier": {testCodeVerifier},
		"client_secret": {clientSecret},
	})

	refreshToken, ok := first["refresh_token"].(string)
	assert.True(t, ok, "expected a refresh token: %v", first)

	refresh := func(scope string) map[string]interface{} {
		return postToTokenEndpoint(t, httpClient, destURL, url.Values{
			"grant_type":    {"refresh_token"},
			"client_id":     {code.Client.ClientIdentifier},
			"client_secret": {clientSecret},
			"refresh_token": {refreshToken},
			"scope":         {scope},
		})
	}

	// Down-scope to a subset of the original grant, separated by a TAB: one scope it does not hold.
	refused := refresh("openid\tprofile")
	assert.Equal(t, "invalid_scope", refused["error"], "%v", refused)
	assert.Contains(t, refused["error_description"], "is not recognized. The original access token does not grant")
	assert.NotContains(t, refused, "access_token")

	// The same two scopes with two spaces between them.
	refused = refresh("openid  profile")
	assert.Equal(t, "invalid_scope", refused["error"], "%v", refused)
	assert.Equal(t, "The 'scope' parameter is malformed. Separate its values with a single space, with no space before the first value or after the last.",
		refused["error_description"])
	assert.NotContains(t, refused, "access_token")

	// The control, with the same refresh token: neither refusal spent it.
	refreshed := refresh("openid profile")

	assert.Nil(t, refreshed["error"], "the refresh should succeed: %v", refreshed)

	newAccessToken, ok := refreshed["access_token"].(string)
	assert.True(t, ok, "expected a reissued access token: %v", refreshed)

	claims := decodeJWTPayload(t, newAccessToken)
	scopeClaim, ok := claims["scope"].(string)
	assert.True(t, ok, "the reissued token should carry a scope claim")

	// Matched with production's own matcher, not string equality.
	jwtToken := oauth.JWTToken{Claims: claims}
	assert.True(t, jwtToken.HasScope("openid"), "HasScope should match openid in %q", scopeClaim)
	assert.True(t, jwtToken.HasScope("profile"), "HasScope should match profile in %q", scopeClaim)
}
