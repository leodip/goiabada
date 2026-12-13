package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAPIClientCreate_Success(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	ident := "client-" + strings.ToLower(fake.LetterN(8))
	reqBody := api.CreateClientRequest{
		ClientIdentifier:         ident,
		Description:              "  Test client  ",
		AuthorizationCodeEnabled: true,
		ClientCredentialsEnabled: false,
	}
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients"
	resp := makeAPIRequest(t, "POST", url, accessToken, reqBody)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusCreated, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))

	// Decode generically to avoid tight coupling
	var response map[string]interface{}
	err := json.NewDecoder(resp.Body).Decode(&response)
	require.NoError(t, err)
	client := response["client"].(map[string]interface{})
	assert.Equal(t, reqBody.ClientIdentifier, client["clientIdentifier"])
	assert.Equal(t, true, client["enabled"])
	assert.Equal(t, reqBody.AuthorizationCodeEnabled, client["authorizationCodeEnabled"])
	assert.Equal(t, reqBody.ClientCredentialsEnabled, client["clientCredentialsEnabled"])
	assert.Equal(t, "Test client", client["description"]) // sanitized trimming
	assert.Contains(t, client, "displayName")
	assert.Empty(t, client["displayName"])
	assert.Equal(t, false, client["showDisplayName"])
	// Both "Include OpenID Connect claims" choices follow the global setting, as one of the three
	// values the Tokens tab offers; the ID token choice was answered "" (#562).
	assert.Equal(t, "default", client["includeOpenIDConnectClaimsInAccessToken"])
	assert.Equal(t, "default", client["includeOpenIDConnectClaimsInIdToken"])
	assert.Equal(t, true, client["allowRememberedBrowser"])

	stored, err := database.GetClientByClientIdentifier(context.Background(), nil, ident)
	require.NoError(t, err)
	require.NotNil(t, stored)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, stored.ID) })
	assert.True(t, stored.AllowRememberedBrowser,
		"new clients created through the Admin API must default allow_remembered_browser to true (#1168)")

	// Admin creation defaults to allow even when the preference is dormant (authorization code off).
	dormantIdent := "client-dormant-" + strings.ToLower(fake.LetterN(8))
	dormantResp := makeAPIRequest(t, "POST", url, accessToken, api.CreateClientRequest{
		ClientIdentifier:         dormantIdent,
		Description:              "Dormant remembered browser client",
		AuthorizationCodeEnabled: false,
		ClientCredentialsEnabled: true,
	})
	defer func() { _ = dormantResp.Body.Close() }()
	require.Equal(t, http.StatusCreated, dormantResp.StatusCode)

	storedDormant, err := database.GetClientByClientIdentifier(context.Background(), nil, dormantIdent)
	require.NoError(t, err)
	require.NotNil(t, storedDormant)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, storedDormant.ID) })
	assert.True(t, storedDormant.AllowRememberedBrowser,
		"admin creation must default allow_remembered_browser to true even when authorization code flow is off (#1168)")
}

func TestAPIClientCreate_AllowRememberedBrowserOverrideAndAudit(t *testing.T) {
	requireDatabaseAuditLogs(t)
	accessToken, adminClient := createAdminClientWithToken(t)

	ident := "client-rb-off-" + strings.ToLower(fake.LetterN(8))
	resp, requestID := sendAdmin(t, accessToken, http.MethodPost, "/api/v1/admin/clients", map[string]any{
		"clientIdentifier":         ident,
		"description":              "Opted out at creation",
		"authorizationCodeEnabled": true,
		"allowRememberedBrowser":   false,
	})
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusCreated, resp.StatusCode)

	var created struct {
		Client map[string]any `json:"client"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&created))
	assert.Equal(t, false, created.Client["allowRememberedBrowser"])

	stored, err := database.GetClientByClientIdentifier(context.Background(), nil, ident)
	require.NoError(t, err)
	require.NotNil(t, stored)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, stored.ID) })
	assert.False(t, stored.AllowRememberedBrowser)

	// Verify list response also carries allowRememberedBrowser=false for this client.
	listResp := makeAPIRequest(t, http.MethodGet, appConfig.AuthServer.BaseURL+"/api/v1/admin/clients", accessToken, nil)
	defer func() { _ = listResp.Body.Close() }()
	require.Equal(t, http.StatusOK, listResp.StatusCode)
	var listBody struct {
		Clients []map[string]any `json:"clients"`
	}
	require.NoError(t, json.NewDecoder(listResp.Body).Decode(&listBody))
	found := false
	for _, c := range listBody.Clients {
		if c["clientIdentifier"] == ident {
			found = true
			assert.Equal(t, false, c["allowRememberedBrowser"])
		}
	}
	assert.True(t, found, "created client must appear in GET /api/v1/admin/clients")

	assert.Equal(t, []map[string]any{{
		"client_id":                float64(stored.ID),
		"client_identifier":        ident,
		"allow_remembered_browser": false,
		"logged_in_user":           adminClient.ClientIdentifier,
	}}, auditRows(t, accessToken, "created_client", requestID))
}

func TestAPIClientCreate_Validation(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients"

	testCases := []struct {
		name           string
		requestData    map[string]interface{}
		expectedStatus int
		expectedError  string
	}{
		{
			name: "Empty client identifier",
			requestData: map[string]interface{}{
				"clientIdentifier":         "",
				"description":              "Test Description",
				"authorizationCodeEnabled": true,
				"clientCredentialsEnabled": false,
			},
			expectedStatus: http.StatusBadRequest,
			expectedError:  "Client identifier is required",
		},
		{
			name: "Client identifier too short",
			requestData: map[string]interface{}{
				"clientIdentifier":         "ab",
				"description":              "Test Description",
				"authorizationCodeEnabled": true,
				"clientCredentialsEnabled": false,
			},
			expectedStatus: http.StatusBadRequest,
			expectedError:  "at least 3 characters",
		},
		{
			name: "Client identifier too long",
			requestData: map[string]interface{}{
				"clientIdentifier":         strings.Repeat("a", 39),
				"description":              "Test Description",
				"authorizationCodeEnabled": true,
				"clientCredentialsEnabled": false,
			},
			expectedStatus: http.StatusBadRequest,
			expectedError:  "maximum length of 38 characters",
		},
		{
			name: "Invalid client identifier characters",
			requestData: map[string]interface{}{
				"clientIdentifier":         "invalid@client!",
				"description":              "Test Description",
				"authorizationCodeEnabled": true,
				"clientCredentialsEnabled": false,
			},
			expectedStatus: http.StatusBadRequest,
			expectedError:  "Invalid identifier format",
		},
		{
			name: "Description too long",
			requestData: map[string]interface{}{
				"clientIdentifier":         "valid-client",
				"description":              strings.Repeat("a", 101),
				"authorizationCodeEnabled": true,
				"clientCredentialsEnabled": false,
			},
			expectedStatus: http.StatusBadRequest,
			expectedError:  "maximum length of 100 characters",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			resp := makeAPIRequest(t, "POST", url, accessToken, tc.requestData)
			defer func() { _ = resp.Body.Close() }()
			assert.Equal(t, tc.expectedStatus, resp.StatusCode)

			var response map[string]interface{}
			err := json.NewDecoder(resp.Body).Decode(&response)
			require.NoError(t, err)
			assert.Contains(t, response["error_description"].(string), tc.expectedError)
		})
	}
}

func TestAPIClientCreate_Duplicate(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	ident := "client-" + strings.ToLower(fake.LetterN(8))
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients"

	first := api.CreateClientRequest{ClientIdentifier: ident, Description: "first"}
	resp := makeAPIRequest(t, "POST", url, accessToken, first)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)
	assert.Equal(t, http.StatusCreated, resp.StatusCode)

	// Try again with same identifier
	second := api.CreateClientRequest{ClientIdentifier: ident, Description: "second"}
	resp = makeAPIRequest(t, "POST", url, accessToken, second)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var errResp map[string]interface{}
	err := json.NewDecoder(resp.Body).Decode(&errResp)
	require.NoError(t, err)
	assert.Equal(t, "handler.client.identifier_in_use", errResp["error_code"])
	assert.Contains(t, errResp["error_description"].(string), "already in use")
}

func TestAPIClientCreate_Unauthorized(t *testing.T) {
	reqBody := api.CreateClientRequest{ClientIdentifier: "unauth-client", Description: "x"}
	b, err := json.Marshal(reqBody)
	require.NoError(t, err)

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients"
	httpClient := createHTTPClient(t)
	req, err := http.NewRequest("POST", url, bytes.NewBuffer(b))
	require.NoError(t, err)
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

func TestAPIClientCreate_InsufficientScope(t *testing.T) {
	// A valid token whose only scope is one no route grants, so the route answers 403
	accessToken := createClientCredentialsTokenWithoutRouteScope(t)

	// Attempt to create client with token lacking required scope
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients"
	reqBody := api.CreateClientRequest{ClientIdentifier: "noadmin-" + strings.ToLower(fake.LetterN(8)), Description: "x"}
	resp := makeAPIRequest(t, "POST", url, accessToken, reqBody)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
}

func TestAPIClientCreate_DisplayNameTooLong(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	ident := "client-" + strings.ToLower(fake.LetterN(8))
	reqBody := api.CreateClientRequest{
		ClientIdentifier:         ident,
		DisplayName:              strings.Repeat("a", 101),
		AuthorizationCodeEnabled: true,
		ClientCredentialsEnabled: false,
	}
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients"
	resp := makeAPIRequest(t, "POST", url, accessToken, reqBody)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)

	var response map[string]interface{}
	err := json.NewDecoder(resp.Body).Decode(&response)
	require.NoError(t, err)
	assert.Contains(t, response["error_description"].(string), "maximum length of 100 characters")
}

func TestAPIClientCreate_DisplayNameTrimmed(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	ident := "client-" + strings.ToLower(fake.LetterN(8))
	reqBody := api.CreateClientRequest{
		ClientIdentifier:         ident,
		DisplayName:              "  My App  ",
		AuthorizationCodeEnabled: true,
		ClientCredentialsEnabled: false,
	}
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients"
	resp := makeAPIRequest(t, "POST", url, accessToken, reqBody)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusCreated, resp.StatusCode)

	var response map[string]interface{}
	err := json.NewDecoder(resp.Body).Decode(&response)
	require.NoError(t, err)
	client := response["client"].(map[string]interface{})
	assert.Equal(t, "My App", client["displayName"])
	assert.Equal(t, true, client["showDisplayName"])
}

// TestAPIClientCreate_AngleBracketsRejected pins that a display name or a description holding "<"
// or ">" is refused rather than rewritten. This used to store "<script>alert(1)</script>" as the
// empty string and create the client anyway, which is the silent rewrite #275 removed.
func TestAPIClientCreate_AngleBracketsRejected(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients"

	cases := []struct {
		name     string
		body     api.CreateClientRequest
		wantCode string
	}{
		{"display name", api.CreateClientRequest{
			ClientIdentifier:         "client-" + strings.ToLower(fake.LetterN(8)),
			DisplayName:              "<script>alert(1)</script>",
			AuthorizationCodeEnabled: true,
		}, "validator.display_name.angle_brackets"},
		{"description", api.CreateClientRequest{
			ClientIdentifier:         "client-" + strings.ToLower(fake.LetterN(8)),
			Description:              "a > b",
			AuthorizationCodeEnabled: true,
		}, "validator.description.angle_brackets"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := makeAPIRequest(t, "POST", url, accessToken, tc.body)
			defer func() { _ = resp.Body.Close() }()

			assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
			var errResp api.ErrorResponse
			_ = json.NewDecoder(resp.Body).Decode(&errResp)
			assert.Equal(t, tc.wantCode, errResp.ErrorCode)

			// Nothing was created.
			stored, err := database.GetClientByClientIdentifier(context.Background(), nil, tc.body.ClientIdentifier)
			require.NoError(t, err)
			assert.Nil(t, stored)
		})
	}
}

// TestAPIClientCreate_AmpersandsAndQuotesStoredVerbatim is the accepted twin of the case above:
// what is not refused is stored exactly as it was sent.
func TestAPIClientCreate_AmpersandsAndQuotesStoredVerbatim(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	ident := "client-" + strings.ToLower(fake.LetterN(8))
	reqBody := api.CreateClientRequest{
		ClientIdentifier:         ident,
		Description:              `Tom & Jerry said "hi"`,
		DisplayName:              `AT&T "Wireless"`,
		AuthorizationCodeEnabled: true,
		ClientCredentialsEnabled: false,
	}
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients"
	resp := makeAPIRequest(t, "POST", url, accessToken, reqBody)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusCreated, resp.StatusCode)

	var response map[string]interface{}
	err := json.NewDecoder(resp.Body).Decode(&response)
	require.NoError(t, err)
	client := response["client"].(map[string]interface{})
	assert.Equal(t, `Tom & Jerry said "hi"`, client["description"])
	assert.Equal(t, `AT&T "Wireless"`, client["displayName"])
	assert.Equal(t, true, client["showDisplayName"])

	stored, err := database.GetClientByClientIdentifier(context.Background(), nil, ident)
	require.NoError(t, err)
	assert.NotNil(t, stored)
	assert.Equal(t, `Tom & Jerry said "hi"`, stored.Description)
	assert.Equal(t, `AT&T "Wireless"`, stored.DisplayName)
	_ = database.DeleteClient(context.Background(), nil, stored.ID)
}

// A client identifier may not name a resource either, for the same reason a resource identifier
// may not name a client: the string would live in both namespaces, making the two token
// audiences indistinguishable to anything resolving aud through the client table (#151, found
// during #109). The cleanup looks the row up rather than trusting the refusal, so a red run of
// this test on a tree that lacks the check leaves no client row in the shared database.
func TestAPIClientCreate_ClashingWithAResourceIdentifier(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	identifier := "clash-resource-" + strings.ToLower(fake.LetterN(8))
	existing := createTestResource(t, identifier, "Holds the identifier")
	defer func() { _ = database.DeleteResource(context.Background(), nil, existing.ID) }()
	defer func() {
		if stored, err := database.GetClientByClientIdentifier(context.Background(), nil, identifier); err == nil && stored != nil {
			_ = database.DeleteClient(context.Background(), nil, stored.ID)
		}
	}()

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients"
	resp := makeAPIRequest(t, "POST", url, accessToken, api.CreateClientRequest{
		ClientIdentifier:         identifier,
		Description:              "Named like the resource",
		AuthorizationCodeEnabled: true,
		ClientCredentialsEnabled: false,
	})
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var errResp api.ErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errResp)
	assert.Equal(t, "The client identifier is already in use by a resource.", errResp.ErrorDescription)
}

// RFC 6749 section 10.10: generated client secrets must carry at least 128 bits of entropy
// (>= 22 printable VSCHAR characters from a 64-character alphabet; Goiabada generates 60) and
// must not repeat across clients.
func TestAPIClientCreate_GeneratedSecretIsLongAndDistinct(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)
	createURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients"

	createAndReadSecret := func() string {
		ident := "secret-ent-" + strings.ToLower(fake.LetterN(8))
		resp := makeAPIRequest(t, "POST", createURL, accessToken, api.CreateClientRequest{
			ClientIdentifier:         ident,
			AuthorizationCodeEnabled: true,
		})
		defer func() { _ = resp.Body.Close() }()
		require.Equal(t, http.StatusCreated, resp.StatusCode)

		var created struct {
			Client struct {
				ID int64 `json:"id"`
			} `json:"client"`
		}
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&created))
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, created.Client.ID) })

		secretResp, secretBody, _ := readClientSecret(t, accessToken, created.Client.ID)
		defer func() { _ = secretResp.Body.Close() }()
		require.Equal(t, http.StatusOK, secretResp.StatusCode)
		secret, ok := secretBody["clientSecret"].(string)
		require.True(t, ok)
		return secret
	}

	first := createAndReadSecret()
	second := createAndReadSecret()

	for _, secret := range []string{first, second} {
		assert.GreaterOrEqual(t, len(secret), 22, "client secret must be at least 22 VSCHAR characters (128 bits)")
		for i := 0; i < len(secret); i++ {
			assert.True(t, secret[i] >= 0x21 && secret[i] <= 0x7E, "client secret byte %d (%q) must be VSCHAR", i, secret[i])
		}
	}
	assert.NotEqual(t, first, second, "distinct clients must receive distinct generated secrets")
}
