package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// createUserAccessTokenWithScope issues an access token for a user making sure requested
// custom scopes are granted to that user before the flow. Returns (accessToken, *user).
func createUserAccessTokenWithScope(t *testing.T, scope string) (string, *record.User) {
	data, code, _, _ := userTokenResponseWithScope(t, scope, nil)
	accessToken, ok := data["access_token"].(string)
	assert.True(t, ok)
	assert.NotEmpty(t, accessToken)
	return accessToken, &code.User
}

// createTrustedFirstPartyClient creates an enabled authorization-code client marked Trusted
// First-Party with DefaultACRLevel=level2_optional and ConsentRequired=false, plus one redirect
// URI. For confidential clients (isPublic=false), clientSecret is non-empty.
func createTrustedFirstPartyClient(t *testing.T, isPublic bool) (*record.Client, string, string) {
	t.Helper()
	ctx := context.Background()
	var clientSecret string
	var clientSecretEncrypted []byte
	if !isPublic {
		clientSecret = fake.LetterN(32)
		var err error
		clientSecretEncrypted, err = dataCipher.Encrypt(clientSecret)
		require.NoError(t, err)
	}
	client := &record.Client{
		ClientIdentifier:         "tfp-client-" + fake.LetterN(10),
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		IsPublic:                 isPublic,
		ConsentRequired:          false,
		DefaultACRLevel:          record.ACRLevel2Optional,
		ClientSecretEncrypted:    clientSecretEncrypted,
	}
	require.NoError(t, database.CreateClient(ctx, nil, client))
	require.NoError(t, database.SetClientTrustedFirstParty(ctx, nil, client.ID, true))
	client.TrustedFirstParty = true
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })

	redirectURI := &record.RedirectURI{ClientID: client.ID, URI: fake.URL()}
	require.NoError(t, database.CreateRedirectURI(ctx, nil, redirectURI))
	return client, clientSecret, redirectURI.URI
}

// trustedFirstPartyAccountToken signs user in with password through a fresh confidential Trusted
// First-Party client at urn:goiabada:level2_optional for authserver:manage-account and returns
// the issued access token.
func trustedFirstPartyAccountToken(t *testing.T, user *record.User, password string) string {
	t.Helper()
	client, secret, redirectURI := createTrustedFirstPartyClient(t, false)
	return trustedFirstPartyAccountTokenWithClient(t, client, secret, redirectURI, user, password,
		"openid "+builtin.AuthServerResourceIdentifier+":"+builtin.ManageAccountPermissionIdentifier)
}

// trustedFirstPartyAccountTokenWithClient signs user in with password through client for scope
// and returns the issued access token.
func trustedFirstPartyAccountTokenWithClient(t *testing.T, client *record.Client, clientSecret, redirectURI string, user *record.User, password, scope string) string {
	t.Helper()
	tokens := trustedFirstPartyAccountTokenResponseWithClient(t, client, clientSecret, redirectURI, user, password, scope)
	accessToken, ok := tokens["access_token"].(string)
	require.True(t, ok, "trusted first-party client is issued an access token: %v", tokens)
	return accessToken
}

// trustedFirstPartyAccountTokenResponseWithClient signs user in with password through client for
// scope and returns the full token endpoint JSON response.
func trustedFirstPartyAccountTokenResponseWithClient(t *testing.T, client *record.Client, clientSecret, redirectURI string, user *record.User, password, scope string) map[string]interface{} {
	t.Helper()
	state := fake.LetterN(16)
	browser := createHTTPClient(t)
	resp, err := browser.Get(appConfig.AuthServer.BaseURL + "/auth/authorize?" + url.Values{
		"client_id":             {client.ClientIdentifier},
		"redirect_uri":          {redirectURI},
		"response_type":         {"code"},
		"code_challenge_method": {"S256"},
		"code_challenge":        {oauth.GeneratePKCECodeChallenge(testCodeVerifier)},
		"state":                 {state},
		"nonce":                 {fake.LetterN(16)},
		"scope":                 {scope},
	}.Encode())
	require.NoError(t, err)
	location := assertRedirect(t, resp, "/auth/level1")
	_ = resp.Body.Close()
	resp = loadPage(t, browser, location)
	location = assertRedirect(t, resp, "/auth/pwd")
	_ = resp.Body.Close()
	pwdPage := loadPage(t, browser, location)
	resp = authenticateWithPassword(t, browser, location, pwdPage, user.Email, password)
	_ = pwdPage.Body.Close()
	location = assertRedirect(t, resp, "/auth/level1completed")
	_ = resp.Body.Close()
	resp = loadPage(t, browser, location)
	for strings.Contains(resp.Header.Get("Location"), "/auth/level2") {
		location = resp.Header.Get("Location")
		_ = resp.Body.Close()
		resp = loadPage(t, browser, location)
	}
	location = assertRedirect(t, resp, "/auth/completed")
	_ = resp.Body.Close()
	resp = loadPage(t, browser, location)
	location = assertRedirect(t, resp, "/auth/issue")
	_ = resp.Body.Close()
	resp = loadPage(t, browser, location)
	defer func() { _ = resp.Body.Close() }()
	code, returnedState := getCodeAndStateFromURL(t, resp)
	require.Equal(t, state, returnedState)

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {client.ClientIdentifier},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {testCodeVerifier},
	}
	if !client.IsPublic {
		form.Set("client_secret", clientSecret)
	}
	return postToTokenEndpoint(t, browser, appConfig.AuthServer.BaseURL+"/auth/token/", form)
}

// createTrustedFirstPartyUserAndToken creates a fresh non-admin user with authserver:manage-account
// and signs them in through a confidential Trusted First-Party client at urn:goiabada:level2_optional.
func createTrustedFirstPartyUserAndToken(t *testing.T) (string, *record.User, string) {
	t.Helper()
	return createTrustedFirstPartyUserAndTokenWithScope(t,
		"openid profile email "+builtin.AuthServerResourceIdentifier+":"+builtin.ManageAccountPermissionIdentifier)
}

// createTrustedFirstPartyUserAndTokenWithScope creates a fresh non-admin user with
// authserver:manage-account and signs them in through a confidential Trusted First-Party client
// for scope.
func createTrustedFirstPartyUserAndTokenWithScope(t *testing.T, scope string) (string, *record.User, string) {
	t.Helper()
	password := fake.Password(12) + "A1!"
	user := &record.User{
		Subject:       fake.UUID(),
		Enabled:       true,
		Email:         fake.Email(),
		EmailVerified: true,
		PasswordHash:  hashTestPassword(t, password),
	}
	require.NoError(t, database.CreateUser(context.Background(), nil, user))
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, user.ID) })
	assignPermissionToUser(t, user.ID, authServerPermissionID(t, builtin.ManageAccountPermissionIdentifier))
	client, secret, redirectURI := createTrustedFirstPartyClient(t, false)
	token := trustedFirstPartyAccountTokenWithClient(t, client, secret, redirectURI, user, password, scope)
	return token, user, password
}

// consoleAccessTokenWithScope signs user in with password through the admin console's own client
// for scope and returns the issued access token.
func consoleAccessTokenWithScope(t *testing.T, user *record.User, password, scope string) string {
	t.Helper()
	ctx := context.Background()
	console, err := database.GetClientByClientIdentifier(ctx, nil, builtin.AdminConsoleClientIdentifier)
	require.NoError(t, err)
	require.NotNil(t, console)
	secret, err := dataCipher.Decrypt(console.ClientSecretEncrypted)
	require.NoError(t, err)

	redirectURI := appConfig.AdminConsole.BaseURL + "/auth/callback"
	state := fake.LetterN(16)
	browser := createHTTPClient(t)
	resp, err := browser.Get(appConfig.AuthServer.BaseURL + "/auth/authorize?" + url.Values{
		"client_id":             {builtin.AdminConsoleClientIdentifier},
		"redirect_uri":          {redirectURI},
		"response_type":         {"code"},
		"code_challenge_method": {"S256"},
		"code_challenge":        {oauth.GeneratePKCECodeChallenge(testCodeVerifier)},
		"state":                 {state},
		"nonce":                 {fake.LetterN(16)},
		"scope":                 {scope},
	}.Encode())
	require.NoError(t, err)
	location := assertRedirect(t, resp, "/auth/level1")
	_ = resp.Body.Close()
	resp = loadPage(t, browser, location)
	location = assertRedirect(t, resp, "/auth/pwd")
	_ = resp.Body.Close()
	pwdPage := loadPage(t, browser, location)
	resp = authenticateWithPassword(t, browser, location, pwdPage, user.Email, password)
	_ = pwdPage.Body.Close()
	location = assertRedirect(t, resp, "/auth/level1completed")
	_ = resp.Body.Close()
	resp = loadPage(t, browser, location)
	for strings.Contains(resp.Header.Get("Location"), "/auth/level2") {
		location = resp.Header.Get("Location")
		_ = resp.Body.Close()
		resp = loadPage(t, browser, location)
	}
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
		"client_id":     {builtin.AdminConsoleClientIdentifier},
		"client_secret": {secret},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {testCodeVerifier},
	})
	accessToken, ok := tokens["access_token"].(string)
	require.True(t, ok, "the console's client is issued an access token: %v", tokens)
	return accessToken
}

// userTokenResponseWithScope is createUserAccessTokenWithScope for a caller that needs the whole
// token response, the code it redeemed, and the client to refresh with. beforeExchange, when set,
// runs on the user after the code is issued and before it is redeemed, so a fixture can seed
// claim data (such as group memberships or attributes, which issuance reads at the exchange when
// the scope includes groups or attributes) before redemption.
func userTokenResponseWithScope(t *testing.T, scope string, beforeExchange func(user *record.User)) (
	map[string]interface{}, *record.Code, *http.Client, string) {
	clientSecret := fake.LetterN(32)
	httpClient, code := createAuthCodeEnsuringUserScope(t, clientSecret, scope)
	if beforeExchange != nil {
		beforeExchange(&code.User)
	}

	// Exchange code for tokens
	tokenEndpoint := appConfig.AuthServer.BaseURL + "/auth/token/"
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {code.Client.ClientIdentifier},
		"client_secret": {clientSecret},
		"code":          {code.Code},
		"redirect_uri":  {code.RedirectURI},
		"code_verifier": {testCodeVerifier},
	}
	data := postToTokenEndpoint(t, httpClient, tokenEndpoint, form)
	return data, code, httpClient, clientSecret
}

// postToTokenEndpoint sends a form-encoded POST request to the token endpoint and returns its JSON
// body.
//
// When the JSON carries a token (access_token, id_token, or refresh_token), it requires HTTP 200,
// Cache-Control containing no-store, Pragma containing no-cache, and a Content-Type media type of
// application/json (RFC 6749 section 5.1).
//
// When the JSON carries error, it requires only that the HTTP status is not 200 (RFC 6749
// section 5.2). That refusal check is deliberately limited: it holds neither the exact status
// (400, or 401 with a WWW-Authenticate challenge when client authentication through the
// Authorization header fails), nor the challenge, nor a refusal's headers, so a refusal answered
// with a 500 passes it. Tests that assert a refusal's exact status, challenge, or headers must
// inspect the *http.Response directly.
//
// An answer carrying neither a token nor error is checked only as a JSON object.
func postToTokenEndpoint(t *testing.T, client *http.Client, url string, formData url.Values) map[string]interface{} {
	t.Helper()
	return doPostToTokenEndpoint(t, client, url, formData, nil)
}

// postToTokenEndpointWithBasicAuth sends a POST request to the token endpoint using HTTP Basic
// authentication and enforces the same response status, cache-header, and Content-Type checks as
// postToTokenEndpoint (including the same deliberately limited refusal check: non-200 only, not
// the exact 400/401 status, WWW-Authenticate challenge, or refusal headers).
func postToTokenEndpointWithBasicAuth(t *testing.T, client *http.Client, url string, formData url.Values, clientID, clientSecret string) map[string]interface{} {
	t.Helper()
	return doPostToTokenEndpoint(t, client, url, formData, func(req *http.Request) {
		req.SetBasicAuth(clientID, clientSecret)
	})
}

func doPostToTokenEndpoint(t *testing.T, client *http.Client, url string, formData url.Values, configure func(*http.Request)) map[string]interface{} {
	t.Helper()
	formDataString := formData.Encode()
	requestBody := strings.NewReader(formDataString)
	request, err := http.NewRequest("POST", url, requestBody)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Referer", url)
	request.Header.Set("Origin", appConfig.AuthServer.BaseURL)
	if configure != nil {
		configure(request)
	}

	resp, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}

	var data map[string]interface{}
	err = json.Unmarshal(body, &data)
	if err != nil || data == nil {
		// Include the status and the body: the token endpoint renders an HTML
		// error page on an internal failure, and the bare json error ("invalid
		// character '<'") says nothing about what actually went wrong.
		t.Fatalf("token endpoint did not return JSON object: %v (status %d, body: %s)",
			err, resp.StatusCode, string(body))
	}

	assertTokenEndpointResponse(t, resp, data)
	return data
}

func assertTokenEndpointResponse(t *testing.T, resp *http.Response, data map[string]interface{}) {
	t.Helper()

	if responseCarriesToken(data) {
		require.Equal(t, http.StatusOK, resp.StatusCode,
			"token response must return HTTP 200")
		require.True(t, headerHasDirective(resp.Header.Values("Cache-Control"), "no-store"),
			"token response must carry Cache-Control: no-store (RFC 6749 section 5.1), got %q",
			resp.Header.Values("Cache-Control"))
		require.True(t, headerHasDirective(resp.Header.Values("Pragma"), "no-cache"),
			"token response must carry Pragma: no-cache (RFC 6749 section 5.1), got %q",
			resp.Header.Values("Pragma"))
		mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
		require.NoError(t, err, "token response must carry a valid Content-Type header, got %q",
			resp.Header.Get("Content-Type"))
		require.Equal(t, "application/json", mediaType,
			"token response Content-Type must be application/json (RFC 6749 section 5.1)")
	}

	if responseHasNonEmptyField(data, "error") {
		require.NotEqual(t, http.StatusOK, resp.StatusCode,
			"token error response must not return HTTP 200 (RFC 6749 section 5.2)")
	}
}

func responseCarriesToken(data map[string]interface{}) bool {
	for _, key := range []string{"access_token", "id_token", "refresh_token"} {
		if responseHasNonEmptyField(data, key) {
			return true
		}
	}
	return false
}

func responseHasNonEmptyField(data map[string]interface{}, key string) bool {
	v, ok := data[key]
	if !ok || v == nil {
		return false
	}
	if s, ok := v.(string); ok {
		return s != ""
	}
	return true
}

func headerHasDirective(values []string, directive string) bool {
	for _, raw := range values {
		for _, part := range strings.Split(raw, ",") {
			if strings.EqualFold(strings.TrimSpace(part), directive) {
				return true
			}
		}
	}
	return false
}

func dumpResponseBody(t *testing.T, response *http.Response) {
	t.Log("Response body:")
	byteArr, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	response.Body = io.NopCloser(bytes.NewReader(byteArr))
	content := string(byteArr)
	t.Log(content)
}

// createAdminClientWithToken creates a client with admin permissions and returns an access token
func createAdminClientWithToken(t *testing.T) (string, *record.Client) {
	accessToken, client, _ := createAdminClientWithTokenAndSecret(t)
	return accessToken, client
}

// createAdminClientWithTokenAndSecret is createAdminClientWithToken, with the client's secret too,
// for a test that authenticates as the client again.
func createAdminClientWithTokenAndSecret(t *testing.T) (string, *record.Client, string) {
	// Generate client secret
	clientSecret := fake.Password(32)
	clientSecretEncrypted, err := dataCipher.Encrypt(clientSecret)
	require.NoError(t, err)

	// Create client with admin permissions
	client := &record.Client{
		ClientIdentifier:         "admin-test-client-" + fake.LetterN(8),
		Enabled:                  true,
		ClientCredentialsEnabled: true,
		IsPublic:                 false,
		ClientSecretEncrypted:    clientSecretEncrypted,
	}
	err = database.CreateClient(context.Background(), nil, client)
	require.NoError(t, err)

	// Get authserver resource and permission
	authServerResource, err := database.GetResourceByResourceIdentifier(context.Background(), nil, builtin.AuthServerResourceIdentifier)
	require.NoError(t, err)

	permissions, err := database.GetPermissionsByResourceID(context.Background(), nil, authServerResource.ID)
	require.NoError(t, err)

	var adminPermission *record.Permission
	for idx, permission := range permissions {
		if permission.PermissionIdentifier == builtin.ManagePermissionIdentifier {
			adminPermission = &permissions[idx]
			break
		}
	}
	assert.NotNil(t, adminPermission, "Should find manage permission")

	// Assign admin permission to client
	err = database.CreateClientPermission(context.Background(), nil, &record.ClientPermission{
		ClientID:     client.ID,
		PermissionID: adminPermission.ID,
	})
	require.NoError(t, err)

	// Get access token using client credentials flow
	httpClient := createHTTPClient(t)
	destURL := appConfig.AuthServer.BaseURL + "/auth/token/"

	formData := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {client.ClientIdentifier},
		"client_secret": {clientSecret},
		"scope":         {builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier},
	}

	data := postToTokenEndpoint(t, httpClient, destURL, formData)
	accessToken, ok := data["access_token"].(string)
	assert.True(t, ok, "access_token should be a string")
	assert.NotEmpty(t, accessToken, "access_token should not be empty")

	return accessToken, client, clientSecret
}

// makeAPIRequest makes an authenticated API request
// The error checks below are require, not assert: a non-fatal assert would let
// the helper return a nil *http.Response, and the caller then dereferences it,
// turning a plain connectivity failure into a SIGSEGV that aborts the whole
// package. require stops at the real cause.
func makeAPIRequest(t *testing.T, method, url, accessToken string, body interface{}) *http.Response {
	var reqBody *bytes.Reader
	if body != nil {
		jsonBody, err := json.Marshal(body)
		require.NoError(t, err)
		reqBody = bytes.NewReader(jsonBody)
	} else {
		reqBody = bytes.NewReader([]byte{})
	}

	req, err := http.NewRequest(method, url, reqBody)
	require.NoError(t, err)

	req.Header.Set("Authorization", "Bearer "+accessToken)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	httpClient := createHTTPClient(t)
	resp, err := httpClient.Do(req)
	require.NoError(t, err)

	return resp
}
