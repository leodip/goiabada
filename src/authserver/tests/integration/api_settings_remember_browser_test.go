package integration

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func boolPtr(v bool) *bool { return &v }

// GET and PUT /api/v1/admin/settings/remember-browser: authenticated read, full replacement read
// back through GET and storage, and updated_remember_browser_settings audit payload.
func TestAPISettingsRememberBrowser_GetPutAndAudit(t *testing.T) {
	changeSettings(t, func(settings *record.Settings) {
		settings.AuditLogsInDatabaseEnabled = true
		settings.RememberBrowserEnabled = true
		settings.RememberBrowserLifetimeDays = 30
	})
	accessToken, adminClient := createAdminClientWithToken(t)
	endpoint := appConfig.AuthServer.BaseURL + "/api/v1/admin/settings/remember-browser"

	// Authenticated GET returns stored policy.
	getResp := makeAPIRequest(t, http.MethodGet, endpoint, accessToken, nil)
	defer func() { _ = getResp.Body.Close() }()
	require.Equal(t, http.StatusOK, getResp.StatusCode)
	assert.Equal(t, "application/json", getResp.Header.Get("Content-Type"))

	var initial api.SettingsRememberBrowserResponse
	require.NoError(t, json.NewDecoder(getResp.Body).Decode(&initial))
	assert.True(t, initial.Enabled)
	assert.Equal(t, 30, initial.LifetimeDays)

	// Authenticated PUT updates both values, returns committed row, and records audit event.
	putResp, requestID := sendAdmin(t, accessToken, http.MethodPut, "/api/v1/admin/settings/remember-browser", api.UpdateSettingsRememberBrowserRequest{
		Enabled:      boolPtr(false),
		LifetimeDays: intPtr(14),
	})
	putBody, err := io.ReadAll(putResp.Body)
	_ = putResp.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, putResp.StatusCode, string(putBody))
	assert.Equal(t, "application/json", putResp.Header.Get("Content-Type"))

	var updated api.SettingsRememberBrowserResponse
	require.NoError(t, json.Unmarshal(putBody, &updated))
	assert.False(t, updated.Enabled)
	assert.Equal(t, 14, updated.LifetimeDays)

	// Read back through GET and DB.
	readBackResp := makeAPIRequest(t, http.MethodGet, endpoint, accessToken, nil)
	defer func() { _ = readBackResp.Body.Close() }()
	require.Equal(t, http.StatusOK, readBackResp.StatusCode)
	var readBack api.SettingsRememberBrowserResponse
	require.NoError(t, json.NewDecoder(readBackResp.Body).Decode(&readBack))
	assert.False(t, readBack.Enabled)
	assert.Equal(t, 14, readBack.LifetimeDays)

	stored := settingsRow(t)
	assert.False(t, stored.RememberBrowserEnabled)
	assert.Equal(t, 14, stored.RememberBrowserLifetimeDays)

	assert.Equal(t, []map[string]any{{
		"logged_in_user": adminClient.ClientIdentifier,
		"old": map[string]any{
			"enabled":       true,
			"lifetime_days": float64(30),
		},
		"new": map[string]any{
			"enabled":       false,
			"lifetime_days": float64(14),
		},
	}}, auditRows(t, accessToken, "updated_remember_browser_settings", requestID))
}

// Missing/invalid authorization, insufficient scope, read-only boundary, and settings-administrator
// write access through real routes.
func TestAPISettingsRememberBrowser_AuthorizationAndScopeBoundaries(t *testing.T) {
	restoreSettings(t)
	endpoint := appConfig.AuthServer.BaseURL + "/api/v1/admin/settings/remember-browser"
	httpClient := createHTTPClient(t)

	// Missing Authorization header on GET and PUT -> 401.
	for _, method := range []string{http.MethodGet, http.MethodPut} {
		t.Run("missing auth "+method, func(t *testing.T) {
			req, err := http.NewRequest(method, endpoint, nil)
			require.NoError(t, err)
			resp, err := httpClient.Do(req)
			require.NoError(t, err)
			defer func() { _ = resp.Body.Close() }()
			assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
			bodyBytes, _ := io.ReadAll(resp.Body)
			assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
			assert.Contains(t, string(bodyBytes), "Access token required.")
		})
	}

	// Invalid token -> 401.
	invResp := makeAPIRequest(t, http.MethodGet, endpoint, "invalid-token", nil)
	defer func() { _ = invResp.Body.Close() }()
	assert.Equal(t, http.StatusUnauthorized, invResp.StatusCode)

	// Unrelated scope -> 403 on GET and PUT.
	unrelatedToken := createClientCredentialsTokenWithoutRouteScope(t)
	for _, method := range []string{http.MethodGet, http.MethodPut} {
		t.Run("insufficient scope "+method, func(t *testing.T) {
			var payload any
			if method == http.MethodPut {
				payload = api.UpdateSettingsRememberBrowserRequest{Enabled: boolPtr(false), LifetimeDays: intPtr(7)}
			}
			resp := makeAPIRequest(t, method, endpoint, unrelatedToken, payload)
			defer func() { _ = resp.Body.Close() }()
			assert.Equal(t, http.StatusForbidden, resp.StatusCode)
			bodyBytes, _ := io.ReadAll(resp.Body)
			assert.Contains(t, string(bodyBytes), "Insufficient scope.")
		})
	}

	// Read-only scopes (read-settings, admin-read): GET 200, PUT 403 with nothing written.
	for _, perm := range []string{builtin.ReadSettingsPermissionIdentifier, builtin.AdminReadPermissionIdentifier} {
		t.Run("read-only "+perm, func(t *testing.T) {
			tok, caller := createClientWithGranularScope(t, perm)
			t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, caller.ID) })

			getResp := makeAPIRequest(t, http.MethodGet, endpoint, tok, nil)
			defer func() { _ = getResp.Body.Close() }()
			assert.Equal(t, http.StatusOK, getResp.StatusCode)

			before := settingsRow(t)
			putResp := makeAPIRequest(t, http.MethodPut, endpoint, tok, api.UpdateSettingsRememberBrowserRequest{
				Enabled:      boolPtr(!before.RememberBrowserEnabled),
				LifetimeDays: intPtr(15),
			})
			defer func() { _ = putResp.Body.Close() }()
			assert.Equal(t, http.StatusForbidden, putResp.StatusCode)
			assert.Empty(t, settingsChanges(before, settingsRow(t)), "refused write must leave settings unchanged")
		})
	}

	// Settings administrator (manage-settings): GET 200 and PUT 200 with no ceiling refusal.
	t.Run("manage-settings can read and write", func(t *testing.T) {
		tok, caller := createClientWithGranularScope(t, builtin.ManageSettingsPermissionIdentifier)
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, caller.ID) })

		getResp := makeAPIRequest(t, http.MethodGet, endpoint, tok, nil)
		defer func() { _ = getResp.Body.Close() }()
		require.Equal(t, http.StatusOK, getResp.StatusCode)

		putResp := makeAPIRequest(t, http.MethodPut, endpoint, tok, api.UpdateSettingsRememberBrowserRequest{
			Enabled:      boolPtr(false),
			LifetimeDays: intPtr(45),
		})
		defer func() { _ = putResp.Body.Close() }()
		require.Equal(t, http.StatusOK, putResp.StatusCode)

		var got api.SettingsRememberBrowserResponse
		require.NoError(t, json.NewDecoder(putResp.Body).Decode(&got))
		assert.False(t, got.Enabled)
		assert.Equal(t, 45, got.LifetimeDays)
	})
}
