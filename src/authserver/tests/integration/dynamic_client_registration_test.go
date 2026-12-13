package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDCR_Disabled_Returns403 verifies that DCR returns 403 when feature is disabled (RFC 7591 §3)
func TestDCR_Disabled_Returns403(t *testing.T) {
	// Ensure DCR is disabled
	changeSettings(t, func(settings *record.Settings) { settings.DynamicClientRegistrationEnabled = false })

	// Attempt to register a client
	reqBody := oidc.DynamicClientRegistrationRequest{
		RedirectURIs: []string{"http://localhost:3000/callback"},
		ClientName:   "Test Client",
	}

	resp := makeDCRRequest(t, reqBody)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusForbidden, resp.StatusCode)

	var errorResp oidc.DynamicClientRegistrationError
	err := json.NewDecoder(resp.Body).Decode(&errorResp)
	require.NoError(t, err)
	assert.Equal(t, "access_denied", errorResp.Error)
	assert.Contains(t, errorResp.ErrorDescription, "not enabled")
}

// TestDCR_PublicClient_MCP_UseCase_Success tests the happy path for MCP public clients (RFC 7591 §3)
func TestDCR_PublicClient_MCP_UseCase_Success(t *testing.T) {
	enableDCR(t)

	// MCP client registration request
	reqBody := oidc.DynamicClientRegistrationRequest{
		RedirectURIs:            []string{"http://localhost:8080/callback"},
		TokenEndpointAuthMethod: "none", // Public client
		GrantTypes:              []string{"authorization_code", "refresh_token"},
		ClientName:              "MCP Remote Client",
	}

	resp := makeDCRRequest(t, reqBody)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusCreated, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
	assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
	assert.Equal(t, "no-cache", resp.Header.Get("Pragma"))

	var response oidc.DynamicClientRegistrationResponse
	err := json.NewDecoder(resp.Body).Decode(&response)
	require.NoError(t, err)

	// Verify response (RFC 7591 §3.2.1)
	assert.NotEmpty(t, response.ClientID)
	assert.True(t, strings.HasPrefix(response.ClientID, "dcr_"))
	assert.Empty(t, response.ClientSecret, "Public clients should not receive a client_secret")
	assert.Positive(t, response.ClientIDIssuedAt)
	assert.Equal(t, int64(0), response.ClientSecretExpiresAt, "Secret never expires")
	assert.Equal(t, reqBody.RedirectURIs, response.RedirectURIs)
	assert.Equal(t, "none", response.TokenEndpointAuthMethod)
	assert.Equal(t, []string{"authorization_code", "refresh_token"}, response.GrantTypes)
	assert.Equal(t, []string{"code"}, response.ResponseTypes)
	assert.Equal(t, "MCP Remote Client", response.ClientName)

	// Verify database state
	client, err := database.GetClientByClientIdentifier(context.Background(), nil, response.ClientID)
	require.NoError(t, err)
	assert.NotNil(t, client)
	assert.Equal(t, "MCP Remote Client", client.Description)
	assert.True(t, client.IsPublic)
	assert.True(t, client.Enabled)
	assert.True(t, client.ConsentRequired, "A self-registered client asks the user before it receives their authority (#108)")
	assert.True(t, client.CreatedViaDCR, "Registration is the only thing that sets this column (#108)")
	assert.True(t, client.AuthorizationCodeEnabled)
	assert.False(t, client.ClientCredentialsEnabled)
	assert.Nil(t, client.ClientSecretEncrypted)

	// Verify redirect URIs saved
	redirectURIs, err := database.GetRedirectURIsByClientID(context.Background(), nil, client.ID)
	require.NoError(t, err)
	assert.Len(t, redirectURIs, 1)
	assert.Equal(t, "http://localhost:8080/callback", redirectURIs[0].URI)
}

// TestDCR_ConfidentialClient_Success tests confidential client registration with client_secret
func TestDCR_ConfidentialClient_Success(t *testing.T) {
	enableDCR(t)

	reqBody := oidc.DynamicClientRegistrationRequest{
		RedirectURIs:            []string{"https://app.example.com/callback"},
		TokenEndpointAuthMethod: "client_secret_post",
		GrantTypes:              []string{"authorization_code", "client_credentials", "refresh_token"},
		ClientName:              "Confidential App",
	}

	resp := makeDCRRequest(t, reqBody)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusCreated, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
	assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
	assert.Equal(t, "no-cache", resp.Header.Get("Pragma"))

	var response oidc.DynamicClientRegistrationResponse
	err := json.NewDecoder(resp.Body).Decode(&response)
	require.NoError(t, err)

	// Confidential clients MUST receive a client_secret (RFC 7591 §3.2.1)
	assert.NotEmpty(t, response.ClientSecret)
	assert.Greater(t, len(response.ClientSecret), 30, "Secret should be sufficiently long")
	assert.Equal(t, "client_secret_post", response.TokenEndpointAuthMethod)
	// The stored client's grants, in the discovery document's order, not the request's.
	assert.Equal(t, []string{"authorization_code", "refresh_token", "client_credentials"}, response.GrantTypes)
	assert.Equal(t, []string{"code"}, response.ResponseTypes)

	// Verify database state
	client, err := database.GetClientByClientIdentifier(context.Background(), nil, response.ClientID)
	require.NoError(t, err)
	assert.False(t, client.IsPublic)
	assert.True(t, client.AuthorizationCodeEnabled)
	assert.True(t, client.ClientCredentialsEnabled)
	assert.NotNil(t, client.ClientSecretEncrypted)

	// Verify secret can be decrypted and matches
	decryptedSecret, err := dataCipher.Decrypt(client.ClientSecretEncrypted)
	require.NoError(t, err)
	assert.Equal(t, response.ClientSecret, decryptedSecret)
}

// TestDCR_DefaultValues_Applied tests RFC 7591 §2 default values
func TestDCR_DefaultValues_Applied(t *testing.T) {
	enableDCR(t)

	// Minimal request - no token_endpoint_auth_method, no grant_types
	reqBody := oidc.DynamicClientRegistrationRequest{
		RedirectURIs: []string{"https://app.example.com/callback"},
		ClientName:   "Minimal Client",
	}

	resp := makeDCRRequest(t, reqBody)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusCreated, resp.StatusCode)

	var response oidc.DynamicClientRegistrationResponse
	err := json.NewDecoder(resp.Body).Decode(&response)
	require.NoError(t, err)

	// Verify defaults (RFC 7591 §2)
	assert.Equal(t, "client_secret_basic", response.TokenEndpointAuthMethod, "Default auth method")
	assert.Equal(t, []string{"authorization_code", "refresh_token"}, response.GrantTypes,
		"the default grant type, with the refresh token every redeemed code comes with")
	assert.Equal(t, []string{"code"}, response.ResponseTypes)
	assert.NotEmpty(t, response.ClientSecret, "Confidential client receives secret")

	// Verify database
	client, err := database.GetClientByClientIdentifier(context.Background(), nil, response.ClientID)
	require.NoError(t, err)
	assert.False(t, client.IsPublic)
	assert.True(t, client.AuthorizationCodeEnabled)
	assert.False(t, client.ClientCredentialsEnabled)

	// Registration stamps both columns, and it is the only thing that does. Consent on means
	// the client reaches /auth/consent rather than /auth/issue, and created_via_dcr is what the
	// consent screen's unverified marking and the refusal interstitial read (#108).
	assert.True(t, client.ConsentRequired, "Self-registered clients require consent by default")
	assert.True(t, client.CreatedViaDCR, "Self-registration is recorded in a column, not in the identifier prefix")
	assert.False(t, client.AllowRememberedBrowser, "Self-registered clients start with remembered browser disallowed (#1168)")
}

// TestDCR_RedirectURI_Validation tests RFC 7591 §5 redirect URI validation
func TestDCR_RedirectURI_Validation(t *testing.T) {
	enableDCR(t)

	testCases := []struct {
		name           string
		authMethod     string
		redirectURIs   []string
		grantTypes     []string
		expectedStatus int
		expectedError  string
	}{
		{
			name:           "Public client - localhost HTTP allowed",
			authMethod:     "none",
			redirectURIs:   []string{"http://localhost:3000/callback"},
			grantTypes:     []string{"authorization_code"},
			expectedStatus: http.StatusCreated,
		},
		{
			name:           "Public client - 127.0.0.1 HTTP allowed",
			authMethod:     "none",
			redirectURIs:   []string{"http://127.0.0.1:8080/callback"},
			grantTypes:     []string{"authorization_code"},
			expectedStatus: http.StatusCreated,
		},
		{
			name:           "Public client - IPv6 localhost allowed",
			authMethod:     "none",
			redirectURIs:   []string{"http://[::1]:9000/callback"},
			grantTypes:     []string{"authorization_code"},
			expectedStatus: http.StatusCreated,
		},
		{
			name:           "Public client - custom scheme allowed",
			authMethod:     "none",
			redirectURIs:   []string{"myapp://callback"},
			grantTypes:     []string{"authorization_code"},
			expectedStatus: http.StatusCreated,
		},
		{
			name:           "Public client - HTTPS rejected (security)",
			authMethod:     "none",
			redirectURIs:   []string{"https://app.example.com/callback"},
			grantTypes:     []string{"authorization_code"},
			expectedStatus: http.StatusBadRequest,
			expectedError:  oidc.DCRErrorInvalidRedirectURI,
		},
		{
			name:           "Public client - non-localhost HTTP rejected",
			authMethod:     "none",
			redirectURIs:   []string{"http://example.com/callback"},
			grantTypes:     []string{"authorization_code"},
			expectedStatus: http.StatusBadRequest,
			expectedError:  oidc.DCRErrorInvalidRedirectURI,
		},
		{
			name:           "Confidential client - HTTPS allowed",
			authMethod:     "client_secret_post",
			redirectURIs:   []string{"https://app.example.com/callback"},
			grantTypes:     []string{"authorization_code"},
			expectedStatus: http.StatusCreated,
		},
		{
			name:           "Confidential client - localhost HTTP allowed",
			authMethod:     "client_secret_post",
			redirectURIs:   []string{"http://localhost:3000/callback"},
			grantTypes:     []string{"authorization_code"},
			expectedStatus: http.StatusCreated,
		},
		{
			name:           "Confidential client - non-localhost HTTP rejected",
			authMethod:     "client_secret_post",
			redirectURIs:   []string{"http://example.com/callback"},
			grantTypes:     []string{"authorization_code"},
			expectedStatus: http.StatusBadRequest,
			expectedError:  oidc.DCRErrorInvalidRedirectURI,
		},
		// Issue #105: the loopback host check was a prefix match, so any host merely
		// starting with a loopback name was accepted. Both client types are covered here
		// because the defect was duplicated across the two branches.
		//
		// Deliberately thin: the exhaustive table lives with the function itself, in
		// internal/handlers/handler_dynamic_client_registration_test.go. These two rows
		// prove only that the HTTP endpoint reaches it.
		{
			name:           "Public client - host with a loopback prefix rejected",
			authMethod:     "none",
			redirectURIs:   []string{"http://localhost.attacker.com/callback"},
			grantTypes:     []string{"authorization_code"},
			expectedStatus: http.StatusBadRequest,
			expectedError:  oidc.DCRErrorInvalidRedirectURI,
		},
		{
			name:           "Confidential client - host with a loopback prefix rejected",
			authMethod:     "client_secret_post",
			redirectURIs:   []string{"http://localhost.attacker.com/callback"},
			grantTypes:     []string{"authorization_code"},
			expectedStatus: http.StatusBadRequest,
			expectedError:  oidc.DCRErrorInvalidRedirectURI,
		},
		{
			name:           "Missing redirect_uris for authorization_code",
			authMethod:     "client_secret_post",
			redirectURIs:   []string{},
			grantTypes:     []string{"authorization_code"},
			expectedStatus: http.StatusBadRequest,
			expectedError:  oidc.DCRErrorInvalidRedirectURI,
		},
		{
			name:           "Client credentials - no redirect_uris required",
			authMethod:     "client_secret_post",
			redirectURIs:   []string{},
			grantTypes:     []string{"client_credentials"},
			expectedStatus: http.StatusCreated,
		},
		{
			name:           "Invalid URI format",
			authMethod:     "client_secret_post",
			redirectURIs:   []string{"not a valid uri"},
			grantTypes:     []string{"authorization_code"},
			expectedStatus: http.StatusBadRequest,
			expectedError:  oidc.DCRErrorInvalidRedirectURI,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			reqBody := oidc.DynamicClientRegistrationRequest{
				RedirectURIs:            tc.redirectURIs,
				TokenEndpointAuthMethod: tc.authMethod,
				GrantTypes:              tc.grantTypes,
				ClientName:              tc.name,
			}

			resp := makeDCRRequest(t, reqBody)
			defer func() { _ = resp.Body.Close() }()

			assert.Equal(t, tc.expectedStatus, resp.StatusCode)

			if tc.expectedStatus == http.StatusBadRequest {
				var errorResp oidc.DynamicClientRegistrationError
				err := json.NewDecoder(resp.Body).Decode(&errorResp)
				require.NoError(t, err)
				assert.Equal(t, tc.expectedError, errorResp.Error)
			}
		})
	}
}

// The registration answer describes the client the server stored, as it behaves (RFC 7591 section
// 3.2.1, #708): grant_types is authorization_code with refresh_token for a client with the
// authorization code flow and client_credentials for one with that grant, whatever the request
// named, and response_types is always present, code or empty. The body is read as raw JSON, so an
// absent response_types is not mistaken for an empty one.
func TestDCR_TheAnswerDescribesTheStoredClient(t *testing.T) {
	enableDCR(t)

	testCases := []struct {
		name              string
		authMethod        string
		redirectURIs      []string
		grantTypes        []string
		wantGrantTypes    string
		wantResponseTypes string
	}{
		{
			name:              "authorization_code alone",
			redirectURIs:      []string{"https://app.example.com/callback"},
			grantTypes:        []string{"authorization_code"},
			wantGrantTypes:    `["authorization_code","refresh_token"]`,
			wantResponseTypes: `["code"]`,
		},
		{
			name:              "a public client's default",
			authMethod:        "none",
			redirectURIs:      []string{"http://127.0.0.1:8765/callback"},
			wantGrantTypes:    `["authorization_code","refresh_token"]`,
			wantResponseTypes: `["code"]`,
		},
		{
			name:              "client_credentials alone",
			grantTypes:        []string{"client_credentials"},
			wantGrantTypes:    `["client_credentials"]`,
			wantResponseTypes: `[]`,
		},
		{
			name:              "client_credentials and refresh_token",
			grantTypes:        []string{"client_credentials", "refresh_token"},
			wantGrantTypes:    `["client_credentials"]`,
			wantResponseTypes: `[]`,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			reqMap := map[string]any{
				"client_name": tc.name,
				// Attempted opt-in via unsupported metadata: RFC 7591 section 2 ignores unknown
				// metadata, never advertises the private policy choice in the response, and stores
				// allow_remembered_browser false for both public and confidential registrations (#1168).
				"allow_remembered_browser": true,
				"allowRememberedBrowser":   true,
			}
			if len(tc.redirectURIs) > 0 {
				reqMap["redirect_uris"] = tc.redirectURIs
			}
			if tc.authMethod != "" {
				reqMap["token_endpoint_auth_method"] = tc.authMethod
			}
			if len(tc.grantTypes) > 0 {
				reqMap["grant_types"] = tc.grantTypes
			}
			payload, err := json.Marshal(reqMap)
			require.NoError(t, err)

			status, raw := postDCRBody(t, string(payload))
			require.Equal(t, http.StatusCreated, status, "%v", raw)
			assert.JSONEq(t, tc.wantGrantTypes, string(raw["grant_types"]))
			require.Contains(t, raw, "response_types", "response_types is always present")
			assert.JSONEq(t, tc.wantResponseTypes, string(raw["response_types"]))
			assert.NotContains(t, raw, "allow_remembered_browser",
				"DCR response must not advertise allow_remembered_browser")
			assert.NotContains(t, raw, "allowRememberedBrowser",
				"DCR response must not advertise allowRememberedBrowser")

			var clientID string
			require.NoError(t, json.Unmarshal(raw["client_id"], &clientID))
			require.NotEmpty(t, clientID)
			stored, err := database.GetClientByClientIdentifier(context.Background(), nil, clientID)
			require.NoError(t, err)
			require.NotNil(t, stored)
			t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, stored.ID) })
			assert.False(t, stored.AllowRememberedBrowser,
				"self-registered client %q must stay strict even when registration attempts opt-in", tc.name)
		})
	}
}

// A registration naming refresh_token alone would create a client with no flow, which could never
// get a token, so it is refused invalid_client_metadata and nothing is created (RFC 7591 section
// 2.1, #708 decision 4).
func TestDCR_ARegistrationThatEnablesNoFlowIsRefused(t *testing.T) {
	enableDCR(t)

	before, err := database.GetAllClients(context.Background(), nil)
	require.NoError(t, err)

	resp := makeDCRRequest(t, oidc.DynamicClientRegistrationRequest{
		RedirectURIs: []string{"https://app.example.com/callback"},
		GrantTypes:   []string{"refresh_token"},
		ClientName:   "Refresh token alone",
	})
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var errorResp oidc.DynamicClientRegistrationError
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&errorResp))
	assert.Equal(t, "invalid_client_metadata", errorResp.Error)
	assert.Equal(t,
		"grant_types enables no flow: refresh_token alone cannot get a token. Include authorization_code or client_credentials",
		errorResp.ErrorDescription)

	after, err := database.GetAllClients(context.Background(), nil)
	require.NoError(t, err)
	assert.Len(t, after, len(before), "a refused registration creates no client")
}

// TestDCR_ConfidentialClient_DefaultACRLevel tests that DCR clients get sensible defaults
func TestDCR_ConfidentialClient_DefaultACRLevel(t *testing.T) {
	enableDCR(t)

	reqBody := oidc.DynamicClientRegistrationRequest{
		RedirectURIs:            []string{"https://app.example.com/callback"},
		TokenEndpointAuthMethod: "client_secret_post",
		GrantTypes:              []string{"authorization_code"},
		ClientName:              "Default ACR Test",
	}

	resp := makeDCRRequest(t, reqBody)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusCreated, resp.StatusCode)

	var response oidc.DynamicClientRegistrationResponse
	err := json.NewDecoder(resp.Body).Decode(&response)
	require.NoError(t, err)

	// Verify database defaults
	client, err := database.GetClientByClientIdentifier(context.Background(), nil, response.ClientID)
	require.NoError(t, err)

	assert.Equal(t, record.ACRLevel2Optional, client.DefaultACRLevel, "Should default to level 2 optional")

	// Verify token expiration uses global settings
	settings, err := database.GetSettingsByID(context.Background(), nil, 1)
	require.NoError(t, err)
	assert.Equal(t, settings.TokenExpirationInSeconds, client.TokenExpirationInSeconds)
	assert.Equal(t, settings.RefreshTokenOfflineIdleTimeoutInSeconds, client.RefreshTokenOfflineIdleTimeoutInSeconds)
	assert.Equal(t, settings.RefreshTokenOfflineMaxLifetimeInSeconds, client.RefreshTokenOfflineMaxLifetimeInSeconds)
}

// Helper functions

// makeDCRRequest makes a DCR POST request without authentication (open registration)
// require, not assert: returning a nil response here would surface as a SIGSEGV
// in the caller instead of the real connectivity error.
func makeDCRRequest(t *testing.T, body oidc.DynamicClientRegistrationRequest) *http.Response {
	jsonBody, err := json.Marshal(body)
	require.NoError(t, err)

	url := appConfig.AuthServer.BaseURL + "/connect/register"
	req, err := http.NewRequest("POST", url, bytes.NewReader(jsonBody))
	require.NoError(t, err)

	req.Header.Set("Content-Type", "application/json")

	httpClient := createHTTPClient(t)
	resp, err := httpClient.Do(req)
	require.NoError(t, err)

	return resp
}

// registerDCRClient registers a client through POST /connect/register and returns the persisted
// row. Going through the endpoint rather than calling database.CreateClient is the point: a test
// about how a self-registered client behaves has to get its defaults from the registration
// handler, or it is asserting against defaults the test itself chose (#108).
//
// The caller owns the setting: call enableDCR before.
func registerDCRClient(t *testing.T, clientName string, redirectURI string) *record.Client {
	resp := makeDCRRequest(t, oidc.DynamicClientRegistrationRequest{
		RedirectURIs: []string{redirectURI},
		ClientName:   clientName,
	})
	defer func() { _ = resp.Body.Close() }()

	require.Equal(t, http.StatusCreated, resp.StatusCode)

	var response oidc.DynamicClientRegistrationResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&response))

	client, err := database.GetClientByClientIdentifier(context.Background(), nil, response.ClientID)
	require.NoError(t, err)
	require.NotNil(t, client)

	return client
}

// enableDCR enables Dynamic Client Registration until the test ends.
func enableDCR(t *testing.T) {
	t.Helper()
	changeSettings(t, func(settings *record.Settings) { settings.DynamicClientRegistrationEnabled = true })
}

// TestDCR_PublicClient_PKCERequiredIsWrittenExplicitly covers the one creation path that makes a
// client public FROM INCEPTION (#245). Migration 000033 repairs rows that already exist and cannot
// reach one registered afterwards, so without this write a self-registered public client keeps a
// NULL column.
//
// The server enforces PKCE for it either way, so nothing here is about enforcement. What a NULL
// costs is truthfulness: the admin API hands the raw pointer back in ClientResponse and the admin
// console hands it raw to the template, where it renders as "inherit from the global setting", so
// under a global-off deployment both would report the opposite of what the server does.
//
// Read back through the ADMIN RESPONSE rather than off the row, because the response is the
// surface that would tell the lie, and a column assertion would pass with ToClientResponse
// dropping the field entirely.
func TestDCR_PublicClient_PKCERequiredIsWrittenExplicitly(t *testing.T) {
	enableDCR(t)

	adminToken, _ := createAdminClientWithToken(t)

	register := func(t *testing.T, authMethod string, redirectURI string) *api.ClientResponse {
		t.Helper()

		resp := makeDCRRequest(t, oidc.DynamicClientRegistrationRequest{
			RedirectURIs:            []string{redirectURI},
			TokenEndpointAuthMethod: authMethod,
			GrantTypes:              []string{"authorization_code"},
			ClientName:              "PKCE column " + authMethod,
		})
		defer func() { _ = resp.Body.Close() }()
		require.Equal(t, http.StatusCreated, resp.StatusCode)

		var registered oidc.DynamicClientRegistrationResponse
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&registered))

		client, err := database.GetClientByClientIdentifier(context.Background(), nil, registered.ClientID)
		require.NoError(t, err)
		require.NotNil(t, client)
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })

		detailURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" +
			strconv.FormatInt(client.ID, 10)
		detail := makeAPIRequest(t, "GET", detailURL, adminToken, nil)
		defer func() { _ = detail.Body.Close() }()
		require.Equal(t, http.StatusOK, detail.StatusCode)

		var body api.GetClientResponse
		require.NoError(t, json.NewDecoder(detail.Body).Decode(&body))
		return &body.Client
	}

	t.Run("public", func(t *testing.T) {
		// Loopback http, because that is the only redirect a public client may register
		// (#105) and the MCP case this path exists for.
		client := register(t, "none", "http://localhost:8080/callback")
		require.True(t, client.IsPublic)
		require.NotNil(t, client.PKCERequired,
			"a self-registered public client must not be left inheriting the global setting")
		assert.True(t, *client.PKCERequired)
	})

	t.Run("confidential", func(t *testing.T) {
		// The negative control, and the reason the write is on the public path only: a
		// confidential client inheriting the global is what the global setting is for, and
		// pinning it here would quietly remove that.
		client := register(t, "client_secret_post", "https://app.example.com/callback")
		require.False(t, client.IsPublic)
		assert.Nil(t, client.PKCERequired,
			"a confidential client must keep inheriting the global setting")
	})
}

// countClients is how many client rows exist in the database. Refused registration tests compare
// this count before and after (in a serial test) to prove nothing — even a nameless or partly
// written client — was persisted, without paying GET /api/v1/admin/clients's 3N+1 child-table
// queries over every client left by earlier tests (#1056).
func countClients(t *testing.T) int {
	t.Helper()
	clients, err := database.GetAllClients(context.Background(), nil)
	require.NoError(t, err)
	return len(clients)
}

// httpsRedirectURIOfBytes is a confidential client's https redirect URI of exactly n bytes.
func httpsRedirectURIOfBytes(t *testing.T, host string, n int) string {
	t.Helper()
	prefix := "https://" + host + "/callback/"
	uri := prefix + strings.Repeat("a", n-len(prefix))
	require.Len(t, uri, n)
	return uri
}

// The registration refusals #428 adds, over HTTP: each answers its RFC 7591 section 3.2.2 code and
// leaves the client list as it was.
func TestDCR_RefusalsForBoundsAndInconsistentGrantsCreateNothing(t *testing.T) {
	enableDCR(t)

	tooMany := make([]string, record.RedirectURIsMaxPerClient+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("https://dcr-bounds.example.com/callback/%d", i)
	}

	testCases := []struct {
		name    string
		request oidc.DynamicClientRegistrationRequest
		code    string
	}{
		{"a public client asking for client_credentials", oidc.DynamicClientRegistrationRequest{
			RedirectURIs:            []string{"http://localhost:3000/callback"},
			TokenEndpointAuthMethod: "none",
			GrantTypes:              []string{"authorization_code", "client_credentials"},
		}, oidc.DCRErrorInvalidClientMetadata},
		{"61 redirect URIs", oidc.DynamicClientRegistrationRequest{
			RedirectURIs: tooMany,
		}, oidc.DCRErrorInvalidRedirectURI},
		{"a redirect URI of 2049 bytes", oidc.DynamicClientRegistrationRequest{
			RedirectURIs: []string{httpsRedirectURIOfBytes(t, "dcr-bounds.example.com", record.RedirectURIMaxBytes+1)},
		}, oidc.DCRErrorInvalidRedirectURI},
		{"a redirect URI listed twice", oidc.DynamicClientRegistrationRequest{
			RedirectURIs: []string{"https://dcr-bounds.example.com/cb", "https://dcr-bounds.example.com/cb"},
		}, oidc.DCRErrorInvalidRedirectURI},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			before := countClients(t)

			tc.request.ClientName = "Refused Registration"
			resp := makeDCRRequest(t, tc.request)
			defer func() { _ = resp.Body.Close() }()

			assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
			var errorResp oidc.DynamicClientRegistrationError
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&errorResp))
			assert.Equal(t, tc.code, errorResp.Error)

			assert.Equal(t, before, countClients(t), "a refused registration creates no client")
		})
	}
}

// Both bounds met at once: 60 redirect URIs, one of them exactly 2048 bytes, are registered and read
// back whole through the admin API.
func TestDCR_ARegistrationAtTheBoundsIsStoredWhole(t *testing.T) {
	enableDCR(t)

	adminToken, _ := createAdminClientWithToken(t)

	uris := make([]string, record.RedirectURIsMaxPerClient)
	uris[0] = httpsRedirectURIOfBytes(t, "dcr-bounds.example.com", record.RedirectURIMaxBytes)
	for i := 1; i < len(uris); i++ {
		uris[i] = fmt.Sprintf("https://dcr-bounds.example.com/callback/%d", i)
	}

	resp := makeDCRRequest(t, oidc.DynamicClientRegistrationRequest{
		ClientName:   "At The Bounds",
		RedirectURIs: uris,
	})
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusCreated, resp.StatusCode)

	var registered oidc.DynamicClientRegistrationResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&registered))

	client, err := database.GetClientByClientIdentifier(context.Background(), nil, registered.ClientID)
	require.NoError(t, err)
	require.NotNil(t, client)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })

	detail := makeAPIRequest(t, "GET", appConfig.AuthServer.BaseURL+"/api/v1/admin/clients/"+
		strconv.FormatInt(client.ID, 10), adminToken, nil)
	defer func() { _ = detail.Body.Close() }()
	require.Equal(t, http.StatusOK, detail.StatusCode)

	var body api.GetClientResponse
	require.NoError(t, json.NewDecoder(detail.Body).Decode(&body))
	stored := make([]string, 0, len(body.Client.RedirectURIs))
	for _, uri := range body.Client.RedirectURIs {
		stored = append(stored, uri.URI)
	}
	assert.ElementsMatch(t, uris, stored)
}

// A redirect URI at the bound is usable, not merely storable: issuance copies it into
// codes.redirect_uri verbatim and the token request must repeat it identically (RFC 6749 section
// 4.1.3), so a client registered with a 2048-byte URI completes authorize, code issuance and
// redemption. CI runs this against both widened columns on every engine (#428).
func TestDCR_ARedirectURIOfTheMaximumLengthCompletesTheAuthorizationCodeFlow(t *testing.T) {
	enableDCR(t)

	redirectURI := httpsRedirectURIOfBytes(t, "dcr-long.example.com", record.RedirectURIMaxBytes)

	resp := makeDCRRequest(t, oidc.DynamicClientRegistrationRequest{
		ClientName:              "Long Callback",
		RedirectURIs:            []string{redirectURI},
		TokenEndpointAuthMethod: "client_secret_post",
		GrantTypes:              []string{"authorization_code"},
	})
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusCreated, resp.StatusCode)

	var registered oidc.DynamicClientRegistrationResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&registered))
	require.NotEmpty(t, registered.ClientSecret)

	client, err := database.GetClientByClientIdentifier(context.Background(), nil, registered.ClientID)
	require.NoError(t, err)
	require.NotNil(t, client)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })

	user, password := createCeremonyUser(t)
	httpClient := createHTTPClient(t)

	codeVerifier := fake.LetterN(64)
	state := fake.LetterN(8)
	authorizeURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + registered.ClientID +
		"&redirect_uri=" + url.QueryEscape(redirectURI) +
		"&response_type=code" +
		"&code_challenge_method=S256" +
		"&code_challenge=" + oauth.GeneratePKCECodeChallenge(codeVerifier) +
		"&scope=" + url.QueryEscape("openid profile") +
		"&state=" + state +
		"&nonce=" + fake.LetterN(8)

	page, err := httpClient.Get(authorizeURL)
	require.NoError(t, err)
	defer func(r *http.Response) { _ = r.Body.Close() }(page)

	location := assertRedirect(t, page, "/auth/level1")
	page = loadPage(t, httpClient, location)
	defer func(r *http.Response) { _ = r.Body.Close() }(page)

	location = assertRedirect(t, page, "/auth/pwd")
	page = loadPage(t, httpClient, location)
	defer func(r *http.Response) { _ = r.Body.Close() }(page)

	page = authenticateWithPassword(t, httpClient, location, page, user.Email, password)
	defer func(r *http.Response) { _ = r.Body.Close() }(page)

	location = assertRedirect(t, page, "/auth/level1completed")
	page = loadPage(t, httpClient, location)
	defer func(r *http.Response) { _ = r.Body.Close() }(page)

	// A self-registered client is registered at level2_optional and this user has no OTP, so
	// level 2 falls straight through.
	location = assertRedirect(t, page, "/auth/level2")
	page = loadPage(t, httpClient, location)
	defer func(r *http.Response) { _ = r.Body.Close() }(page)

	location = assertRedirect(t, page, "/auth/completed")
	page = loadPage(t, httpClient, location)
	defer func(r *http.Response) { _ = r.Body.Close() }(page)

	location = assertRedirect(t, page, "/auth/consent")
	page = loadPage(t, httpClient, location)
	defer func(r *http.Response) { _ = r.Body.Close() }(page)

	page = postConsent(t, httpClient, location, page, []int{0, 1})
	defer func(r *http.Response) { _ = r.Body.Close() }(page)

	location = assertRedirect(t, page, "/auth/issue")
	page = loadPage(t, httpClient, location)
	defer func() { _ = page.Body.Close() }()

	require.True(t, strings.HasPrefix(page.Header.Get("Location"), redirectURI+"?"),
		"the code is delivered to the registered 2048-byte redirect URI")
	codeVal, stateVal := getCodeAndStateFromURL(t, page)
	assert.Equal(t, state, stateVal)
	assert.Equal(t, redirectURI, loadCodeFromDatabase(t, codeVal).RedirectURI,
		"the code row holds the whole redirect URI")

	tokens := postToTokenEndpoint(t, httpClient, appConfig.AuthServer.BaseURL+"/auth/token/", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {registered.ClientID},
		"client_secret": {registered.ClientSecret},
		"code":          {codeVal},
		"redirect_uri":  {redirectURI},
		"code_verifier": {codeVerifier},
	})
	require.Nil(t, tokens["error"], "the redemption was refused: %v", tokens["error_description"])
	assert.NotEmpty(t, tokens["access_token"])
}

// A registration's post_logout_redirect_uris are stored on the new client as its sign-out redirect
// URIs, apart from its redirect URIs, and echoed in the answer (#147 decision 7). Read back through
// the admin API, which is where an administrator sees them.
func TestDCR_SignOutRedirectURIsAreStoredAndEchoed(t *testing.T) {
	enableDCR(t)

	adminToken, _ := createAdminClientWithToken(t)

	resp := makeDCRRequest(t, oidc.DynamicClientRegistrationRequest{
		ClientName:             "Sign-out Registration",
		RedirectURIs:           []string{"https://dcr-sign-out.example.com/callback"},
		PostLogoutRedirectURIs: []string{"https://dcr-sign-out.example.com/signed-out", "https://dcr-sign-out.example.com/bye?state=fixed"},
	})
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusCreated, resp.StatusCode)

	var registered oidc.DynamicClientRegistrationResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&registered))
	assert.Equal(t, []string{"https://dcr-sign-out.example.com/signed-out", "https://dcr-sign-out.example.com/bye?state=fixed"},
		registered.PostLogoutRedirectURIs)
	assert.Equal(t, []string{"https://dcr-sign-out.example.com/callback"}, registered.RedirectURIs)

	client, err := database.GetClientByClientIdentifier(context.Background(), nil, registered.ClientID)
	require.NoError(t, err)
	require.NotNil(t, client)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })

	detail := makeAPIRequest(t, "GET", appConfig.AuthServer.BaseURL+"/api/v1/admin/clients/"+
		strconv.FormatInt(client.ID, 10), adminToken, nil)
	defer func() { _ = detail.Body.Close() }()
	require.Equal(t, http.StatusOK, detail.StatusCode)

	var body api.GetClientResponse
	require.NoError(t, json.NewDecoder(detail.Body).Decode(&body))
	signOut := make([]string, 0, len(body.Client.PostLogoutRedirectURIs))
	for _, uri := range body.Client.PostLogoutRedirectURIs {
		signOut = append(signOut, uri.URI)
	}
	assert.ElementsMatch(t, []string{"https://dcr-sign-out.example.com/signed-out", "https://dcr-sign-out.example.com/bye?state=fixed"}, signOut)
	redirect := make([]string, 0, len(body.Client.RedirectURIs))
	for _, uri := range body.Client.RedirectURIs {
		redirect = append(redirect, uri.URI)
	}
	assert.Equal(t, []string{"https://dcr-sign-out.example.com/callback"}, redirect, "a sign-out redirect URI never becomes a redirect URI")
}

// A sign-out redirect URI the registration refuses is invalid_client_metadata, naming the field and
// the value, and leaves the client list as it was. A public client's https entry is the case
// decision 7 singles out: it is refused here as it is in redirect_uris.
func TestDCR_ARefusedSignOutRedirectURICreatesNothing(t *testing.T) {
	enableDCR(t)

	before := countClients(t)

	resp := makeDCRRequest(t, oidc.DynamicClientRegistrationRequest{
		ClientName:              "Refused Sign-out Registration",
		RedirectURIs:            []string{"http://127.0.0.1:8765/callback"},
		PostLogoutRedirectURIs:  []string{"https://dcr-sign-out.example.com/signed-out"},
		TokenEndpointAuthMethod: "none",
	})
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var errorResp oidc.DynamicClientRegistrationError
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&errorResp))
	assert.Equal(t, "invalid_client_metadata", errorResp.Error)
	assert.Contains(t, errorResp.ErrorDescription, "post_logout_redirect_uris")
	assert.Contains(t, errorResp.ErrorDescription, "https://dcr-sign-out.example.com/signed-out")

	assert.Equal(t, before, countClients(t), "a refused registration creates no client")
}

// A registration cannot choose its own client_id (RFC 9700 sections 2.6 and 4.15.1 SHOULD NOT):
// allowing a client to pick an identifier shaped like a user's subject would let a client
// credentials token carry that subject and impersonate a resource owner. The server ignores any
// client_id member in the request and assigns its own.
func TestDCR_RegistrationCannotChooseClientID(t *testing.T) {
	enableDCR(t)

	testCases := []struct {
		name string
		body func(chosen string) string
	}{
		{
			name: "confidential authorization_code",
			body: func(chosen string) string {
				return fmt.Sprintf(`{"client_id":%q,"client_name":"Chosen ID confidential","redirect_uris":["https://app.example.com/callback"],"token_endpoint_auth_method":"client_secret_basic"}`, chosen)
			},
		},
		{
			name: "public authorization_code",
			body: func(chosen string) string {
				return fmt.Sprintf(`{"client_id":%q,"client_name":"Chosen ID public","redirect_uris":["http://127.0.0.1:8765/callback"],"token_endpoint_auth_method":"none"}`, chosen)
			},
		},
		{
			name: "confidential client_credentials",
			body: func(chosen string) string {
				return fmt.Sprintf(`{"client_id":%q,"client_name":"Chosen ID client_credentials","grant_types":["client_credentials"],"token_endpoint_auth_method":"client_secret_basic"}`, chosen)
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// Shaped like a user's subject, which is what would make a chosen client_id dangerous.
			chosen := fake.UUID()

			status, members := postDCRBody(t, tc.body(chosen))
			require.Equal(t, http.StatusCreated, status, "%v", members)

			var assigned string
			require.NoError(t, json.Unmarshal(members["client_id"], &assigned))
			require.NotEmpty(t, assigned)
			assert.NotEqual(t, chosen, assigned, "the server must assign client_id rather than honoring the caller's choice")
			assert.NotContains(t, assigned, chosen, "the caller's chosen client_id must not influence the assigned identifier")

			client, err := database.GetClientByClientIdentifier(context.Background(), nil, assigned)
			require.NoError(t, err)
			require.NotNil(t, client)
			t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })

			byChosen, err := database.GetClientByClientIdentifier(context.Background(), nil, chosen)
			require.NoError(t, err)
			assert.Nil(t, byChosen, "no client may be stored under the caller's chosen client_id")
		})
	}
}
