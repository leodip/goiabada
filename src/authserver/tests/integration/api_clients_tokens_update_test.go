package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAPIClientTokensPut_Success verifies token settings update works and persists
func TestAPIClientTokensPut_Success(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	client := createTestClientUnique(t, true)
	defer func() { _ = database.DeleteClient(context.Background(), nil, client.ID) }()

	req := api.UpdateClientTokensRequest{
		TokenExpirationInSeconds:                3600,
		RefreshTokenOfflineIdleTimeoutInSeconds: 1000,
		RefreshTokenOfflineMaxLifetimeInSeconds: 2000,
		IncludeOpenIDConnectClaimsInAccessToken: "on",
		IncludeOpenIDConnectClaimsInIDToken:     "off",
	}

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10) + "/tokens"
	resp := makeAPIRequest(t, "PUT", url, accessToken, req)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))

	var updateResp api.UpdateClientResponse
	err := json.NewDecoder(resp.Body).Decode(&updateResp)
	require.NoError(t, err)

	assert.Equal(t, req.TokenExpirationInSeconds, updateResp.Client.TokenExpirationInSeconds)
	assert.Equal(t, req.RefreshTokenOfflineIdleTimeoutInSeconds, updateResp.Client.RefreshTokenOfflineIdleTimeoutInSeconds)
	assert.Equal(t, req.RefreshTokenOfflineMaxLifetimeInSeconds, updateResp.Client.RefreshTokenOfflineMaxLifetimeInSeconds)
	assert.Equal(t, req.IncludeOpenIDConnectClaimsInAccessToken, updateResp.Client.IncludeOpenIDConnectClaimsInAccessToken)
	assert.Equal(t, req.IncludeOpenIDConnectClaimsInIDToken, updateResp.Client.IncludeOpenIDConnectClaimsInIDToken)

	refreshed, err2 := database.GetClientByID(context.Background(), nil, client.ID)
	require.NoError(t, err2)
	assert.NotNil(t, refreshed)
	assert.Equal(t, req.TokenExpirationInSeconds, refreshed.TokenExpirationInSeconds)
	assert.Equal(t, req.RefreshTokenOfflineIdleTimeoutInSeconds, refreshed.RefreshTokenOfflineIdleTimeoutInSeconds)
	assert.Equal(t, req.RefreshTokenOfflineMaxLifetimeInSeconds, refreshed.RefreshTokenOfflineMaxLifetimeInSeconds)
	assert.Equal(t, req.IncludeOpenIDConnectClaimsInAccessToken, refreshed.IncludeOpenIDConnectClaimsInAccessToken)
	assert.Equal(t, req.IncludeOpenIDConnectClaimsInIDToken, refreshed.IncludeOpenIDConnectClaimsInIDToken)
}

func TestAPIClientTokensPut_ValidationErrors(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	client := createTestClientUnique(t, true)
	defer func() { _ = database.DeleteClient(context.Background(), nil, client.ID) }()

	baseURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10) + "/tokens"

	// Too large values
	tooLarge := 160000001
	cases := []struct {
		name string
		req  api.UpdateClientTokensRequest
		want string
	}{
		{"token_exp_too_large", api.UpdateClientTokensRequest{TokenExpirationInSeconds: tooLarge, RefreshTokenOfflineIdleTimeoutInSeconds: 1, RefreshTokenOfflineMaxLifetimeInSeconds: 2, IncludeOpenIDConnectClaimsInAccessToken: "default", IncludeOpenIDConnectClaimsInIDToken: "default"}, "Token lifetime must be between 0 and"},
		{"idle_too_large", api.UpdateClientTokensRequest{TokenExpirationInSeconds: 1, RefreshTokenOfflineIdleTimeoutInSeconds: tooLarge, RefreshTokenOfflineMaxLifetimeInSeconds: tooLarge, IncludeOpenIDConnectClaimsInAccessToken: "default", IncludeOpenIDConnectClaimsInIDToken: "default"}, "Offline idle timeout must be between 0 and"},
		{"maxlife_too_large", api.UpdateClientTokensRequest{TokenExpirationInSeconds: 1, RefreshTokenOfflineIdleTimeoutInSeconds: 1, RefreshTokenOfflineMaxLifetimeInSeconds: tooLarge, IncludeOpenIDConnectClaimsInAccessToken: "default", IncludeOpenIDConnectClaimsInIDToken: "default"}, "Offline maximum lifetime must be between 0 and"},
		{"idle_gt_maxlife", api.UpdateClientTokensRequest{TokenExpirationInSeconds: 1, RefreshTokenOfflineIdleTimeoutInSeconds: 5, RefreshTokenOfflineMaxLifetimeInSeconds: 4, IncludeOpenIDConnectClaimsInAccessToken: "default", IncludeOpenIDConnectClaimsInIDToken: "default"}, "idle timeout can't be longer than the offline maximum lifetime"},
		{"invalid_three_state_access", api.UpdateClientTokensRequest{TokenExpirationInSeconds: 1, RefreshTokenOfflineIdleTimeoutInSeconds: 1, RefreshTokenOfflineMaxLifetimeInSeconds: 2, IncludeOpenIDConnectClaimsInAccessToken: "invalid", IncludeOpenIDConnectClaimsInIDToken: "default"}, "Invalid value for includeOpenIDConnectClaimsInAccessToken"},
		{"invalid_three_state_id", api.UpdateClientTokensRequest{TokenExpirationInSeconds: 1, RefreshTokenOfflineIdleTimeoutInSeconds: 1, RefreshTokenOfflineMaxLifetimeInSeconds: 2, IncludeOpenIDConnectClaimsInAccessToken: "default", IncludeOpenIDConnectClaimsInIDToken: "invalid"}, "Invalid value for includeOpenIDConnectClaimsInIdToken"},
		{"negatives_rejected", api.UpdateClientTokensRequest{TokenExpirationInSeconds: -1, RefreshTokenOfflineIdleTimeoutInSeconds: -1, RefreshTokenOfflineMaxLifetimeInSeconds: -1, IncludeOpenIDConnectClaimsInAccessToken: "default", IncludeOpenIDConnectClaimsInIDToken: "default"}, "must be between 0 and"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := makeAPIRequest(t, "PUT", baseURL, accessToken, tc.req)
			defer func() { _ = resp.Body.Close() }()
			assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
			var body map[string]interface{}
			_ = json.NewDecoder(resp.Body).Decode(&body)
			if body["error_description"] != nil {
				msg := body["error_description"].(string)
				assert.Contains(t, strings.ToLower(msg), strings.ToLower(tc.want))
			} else {
				t.Fatalf("expected JSON error body")
			}
		})
	}
}

func TestAPIClientTokensPut_NotFoundAndInvalidID(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	// Not found
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/999999/tokens"
	resp := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateClientTokensRequest{TokenExpirationInSeconds: 1, RefreshTokenOfflineIdleTimeoutInSeconds: 1, RefreshTokenOfflineMaxLifetimeInSeconds: 2, IncludeOpenIDConnectClaimsInAccessToken: "default", IncludeOpenIDConnectClaimsInIDToken: "default"})
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	var body map[string]interface{}
	_ = json.NewDecoder(resp.Body).Decode(&body)
	if body["error_description"] != nil {
		msg := body["error_description"].(string)
		assert.Contains(t, msg, "Client not found")
	}

	// Invalid id format
	badURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/abc/tokens"
	resp2 := makeAPIRequest(t, "PUT", badURL, accessToken, api.UpdateClientTokensRequest{TokenExpirationInSeconds: 1, RefreshTokenOfflineIdleTimeoutInSeconds: 1, RefreshTokenOfflineMaxLifetimeInSeconds: 2, IncludeOpenIDConnectClaimsInAccessToken: "default", IncludeOpenIDConnectClaimsInIDToken: "default"})
	defer func() { _ = resp2.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp2.StatusCode)
	var body2 map[string]interface{}
	_ = json.NewDecoder(resp2.Body).Decode(&body2)
	if body2["error_description"] != nil {
		msg := body2["error_description"].(string)
		assert.Contains(t, msg, "Invalid client ID")
	}
}

func TestAPIClientTokensPut_SystemLevelClientAllowed(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	// Find admin-console-client id via list
	listURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients"
	resp := makeAPIRequest(t, "GET", listURL, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	var listResp api.GetClientsResponse
	err := json.NewDecoder(resp.Body).Decode(&listResp)
	require.NoError(t, err)

	var sysID int64
	for _, c := range listResp.Clients {
		if c.ClientIdentifier == builtin.AdminConsoleClientIdentifier {
			sysID = c.ID
			break
		}
	}
	if sysID == 0 {
		t.Skip("system-level client not found")
	}

	// Every test in this tier shares the console client, and the values below would leave it issuing
	// one-second tokens, so its settings go back as they were.
	clientURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(sysID, 10)
	getResp := makeAPIRequest(t, "GET", clientURL, accessToken, nil)
	defer func() { _ = getResp.Body.Close() }()
	require.Equal(t, http.StatusOK, getResp.StatusCode)
	var seeded api.GetClientResponse
	require.NoError(t, json.NewDecoder(getResp.Body).Decode(&seeded))
	t.Cleanup(func() {
		restore := makeAPIRequest(t, "PUT", clientURL+"/tokens", accessToken, api.UpdateClientTokensRequest{
			TokenExpirationInSeconds:                seeded.Client.TokenExpirationInSeconds,
			RefreshTokenOfflineIdleTimeoutInSeconds: seeded.Client.RefreshTokenOfflineIdleTimeoutInSeconds,
			RefreshTokenOfflineMaxLifetimeInSeconds: seeded.Client.RefreshTokenOfflineMaxLifetimeInSeconds,
			IncludeOpenIDConnectClaimsInAccessToken: seeded.Client.IncludeOpenIDConnectClaimsInAccessToken,
			IncludeOpenIDConnectClaimsInIDToken:     seeded.Client.IncludeOpenIDConnectClaimsInIDToken,
		})
		defer func() { _ = restore.Body.Close() }()
		assert.Equal(t, http.StatusOK, restore.StatusCode)
	})

	// Update token settings (should succeed)
	url := clientURL + "/tokens"
	resp2 := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateClientTokensRequest{TokenExpirationInSeconds: 1, RefreshTokenOfflineIdleTimeoutInSeconds: 1, RefreshTokenOfflineMaxLifetimeInSeconds: 2, IncludeOpenIDConnectClaimsInAccessToken: "default", IncludeOpenIDConnectClaimsInIDToken: "default"})
	defer func() { _ = resp2.Body.Close() }()
	assert.Equal(t, http.StatusOK, resp2.StatusCode)
}

func TestAPIClientTokensPut_InvalidRequestBodyAndUnauthorized(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	client := createTestClientUnique(t, true)
	defer func() { _ = database.DeleteClient(context.Background(), nil, client.ID) }()

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10) + "/tokens"

	// Invalid body (nil/empty)
	req, err := http.NewRequest("PUT", url, nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Content-Type", "application/json")
	httpClient := createHTTPClient(t)
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var body map[string]interface{}
	_ = json.NewDecoder(resp.Body).Decode(&body)
	if body["error_description"] != nil {
		msg := body["error_description"].(string)
		assert.Contains(t, msg, "Invalid request body")
	}

	// Unauthorized (no Authorization header)
	req2, err := http.NewRequest("PUT", url, nil)
	require.NoError(t, err)
	resp2, err := httpClient.Do(req2)
	require.NoError(t, err)
	defer func() { _ = resp2.Body.Close() }()
	assert.Equal(t, http.StatusUnauthorized, resp2.StatusCode)
}

func TestAPIClientTokensPut_InsufficientScope(t *testing.T) {
	// A valid token whose only scope is one no route grants, so the route answers 403
	accessToken := createClientCredentialsTokenWithoutRouteScope(t)

	// Create a target client to attempt updating
	target := createTestClientUnique(t, true)
	defer func() { _ = database.DeleteClient(context.Background(), nil, target.ID) }()

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(target.ID, 10) + "/tokens"
	reqBody := api.UpdateClientTokensRequest{TokenExpirationInSeconds: 1, RefreshTokenOfflineIdleTimeoutInSeconds: 1, RefreshTokenOfflineMaxLifetimeInSeconds: 2, IncludeOpenIDConnectClaimsInAccessToken: "default"}
	resp := makeAPIRequest(t, "PUT", url, accessToken, reqBody)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
}

func TestAPIClientTokensPut_OfflineIdleTimeoutWithInheritedMaxLifetime(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	settingsURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/settings/tokens"
	getSettingsResp := makeAPIRequest(t, "GET", settingsURL, accessToken, nil)
	defer func() { _ = getSettingsResp.Body.Close() }()
	require.Equal(t, http.StatusOK, getSettingsResp.StatusCode)
	var global api.SettingsTokensResponse
	require.NoError(t, json.NewDecoder(getSettingsResp.Body).Decode(&global))
	require.Greater(t, global.RefreshTokenOfflineMaxLifetimeInSeconds, 1)
	require.Less(t, global.RefreshTokenOfflineMaxLifetimeInSeconds, 160000000)

	client := createTestClientUnique(t, true)
	defer func() { _ = database.DeleteClient(context.Background(), nil, client.ID) }()
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10) + "/tokens"

	t.Run("mixed pair under global maximum is saved with maximum kept at 0", func(t *testing.T) {
		idle := global.RefreshTokenOfflineMaxLifetimeInSeconds - 1
		if idle > 604800 {
			idle = 604800
		}
		resp := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateClientTokensRequest{
			TokenExpirationInSeconds:                0,
			RefreshTokenOfflineIdleTimeoutInSeconds: idle,
			RefreshTokenOfflineMaxLifetimeInSeconds: 0,
			IncludeOpenIDConnectClaimsInAccessToken: "default",
			IncludeOpenIDConnectClaimsInIDToken:     "default",
		})
		defer func() { _ = resp.Body.Close() }()
		require.Equal(t, http.StatusOK, resp.StatusCode)

		var updateResp api.UpdateClientResponse
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&updateResp))
		assert.Equal(t, idle, updateResp.Client.RefreshTokenOfflineIdleTimeoutInSeconds)
		assert.Equal(t, 0, updateResp.Client.RefreshTokenOfflineMaxLifetimeInSeconds)

		stored, err := database.GetClientByID(context.Background(), nil, client.ID)
		require.NoError(t, err)
		require.NotNil(t, stored)
		assert.Equal(t, idle, stored.RefreshTokenOfflineIdleTimeoutInSeconds)
		assert.Equal(t, 0, stored.RefreshTokenOfflineMaxLifetimeInSeconds)
	})

	t.Run("idle timeout above inherited global maximum is refused naming global maximum", func(t *testing.T) {
		before, err := database.GetClientByID(context.Background(), nil, client.ID)
		require.NoError(t, err)

		resp := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateClientTokensRequest{
			TokenExpirationInSeconds:                0,
			RefreshTokenOfflineIdleTimeoutInSeconds: global.RefreshTokenOfflineMaxLifetimeInSeconds + 1,
			RefreshTokenOfflineMaxLifetimeInSeconds: 0,
			IncludeOpenIDConnectClaimsInAccessToken: "default",
			IncludeOpenIDConnectClaimsInIDToken:     "default",
		})
		defer func() { _ = resp.Body.Close() }()
		require.Equal(t, http.StatusBadRequest, resp.StatusCode)

		var body map[string]any
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
		assert.Equal(t, "handler.client_tokens.offline_idle_timeout_above_global_max_lifetime", body["error_code"])
		assert.Equal(t,
			fmt.Sprintf("The offline idle timeout can't be longer than the global offline maximum lifetime of %d seconds, which this client uses.", global.RefreshTokenOfflineMaxLifetimeInSeconds),
			body["error_description"])

		after, err := database.GetClientByID(context.Background(), nil, client.ID)
		require.NoError(t, err)
		assert.Equal(t, before.RefreshTokenOfflineIdleTimeoutInSeconds, after.RefreshTokenOfflineIdleTimeoutInSeconds)
		assert.Equal(t, before.RefreshTokenOfflineMaxLifetimeInSeconds, after.RefreshTokenOfflineMaxLifetimeInSeconds)
	})

	t.Run("next save follows a lowered global maximum", func(t *testing.T) {
		t.Cleanup(func() {
			restore := makeAPIRequest(t, "PUT", settingsURL, accessToken, api.UpdateSettingsTokensRequest(global))
			defer func() { _ = restore.Body.Close() }()
			assert.Equal(t, http.StatusOK, restore.StatusCode)
		})

		loweredResp := makeAPIRequest(t, "PUT", settingsURL, accessToken, api.UpdateSettingsTokensRequest{
			TokenExpirationInSeconds:                global.TokenExpirationInSeconds,
			RefreshTokenOfflineIdleTimeoutInSeconds: 3600,
			RefreshTokenOfflineMaxLifetimeInSeconds: 7200,
			IncludeOpenIDConnectClaimsInAccessToken: global.IncludeOpenIDConnectClaimsInAccessToken,
			IncludeOpenIDConnectClaimsInIDToken:     global.IncludeOpenIDConnectClaimsInIDToken,
		})
		defer func() { _ = loweredResp.Body.Close() }()
		require.Equal(t, http.StatusOK, loweredResp.StatusCode)

		refused := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateClientTokensRequest{
			TokenExpirationInSeconds:                0,
			RefreshTokenOfflineIdleTimeoutInSeconds: 7201,
			RefreshTokenOfflineMaxLifetimeInSeconds: 0,
			IncludeOpenIDConnectClaimsInAccessToken: "default",
			IncludeOpenIDConnectClaimsInIDToken:     "default",
		})
		defer func() { _ = refused.Body.Close() }()
		require.Equal(t, http.StatusBadRequest, refused.StatusCode)
		var body map[string]any
		require.NoError(t, json.NewDecoder(refused.Body).Decode(&body))
		assert.Equal(t, "handler.client_tokens.offline_idle_timeout_above_global_max_lifetime", body["error_code"])
		assert.Equal(t,
			"The offline idle timeout can't be longer than the global offline maximum lifetime of 7200 seconds, which this client uses.",
			body["error_description"])

		accepted := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateClientTokensRequest{
			TokenExpirationInSeconds:                0,
			RefreshTokenOfflineIdleTimeoutInSeconds: 7200,
			RefreshTokenOfflineMaxLifetimeInSeconds: 0,
			IncludeOpenIDConnectClaimsInAccessToken: "default",
			IncludeOpenIDConnectClaimsInIDToken:     "default",
		})
		defer func() { _ = accepted.Body.Close() }()
		require.Equal(t, http.StatusOK, accepted.StatusCode)
		stored, err := database.GetClientByID(context.Background(), nil, client.ID)
		require.NoError(t, err)
		assert.Equal(t, 7200, stored.RefreshTokenOfflineIdleTimeoutInSeconds)
		assert.Equal(t, 0, stored.RefreshTokenOfflineMaxLifetimeInSeconds)
	})
}
