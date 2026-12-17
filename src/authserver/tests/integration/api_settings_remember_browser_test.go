package integration

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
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
	assert.Equal(t, "trust", initial.AdminVerification)
	assert.True(t, initial.Enabled)
	assert.Equal(t, 30, initial.LifetimeDays)

	// Authenticated PUT updates both values, returns committed row, and records audit event.
	policy := "selective"
	putResp, requestID := sendAdmin(t, accessToken, http.MethodPut, "/api/v1/admin/settings/remember-browser", api.UpdateSettingsRememberBrowserRequest{
		AdminVerification: &policy,
		Enabled:           boolPtr(false),
		LifetimeDays:      intPtr(14),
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
	assert.Equal(t, "selective", readBack.AdminVerification)
	assert.False(t, readBack.Enabled)
	assert.Equal(t, 14, readBack.LifetimeDays)

	stored := settingsRow(t)
	assert.False(t, stored.RememberBrowserEnabled)
	assert.Equal(t, 14, stored.RememberBrowserLifetimeDays)

	assert.Equal(t, []map[string]any{{
		"logged_in_user": adminClient.ClientIdentifier,
		"old": map[string]any{
			"enabled":            true,
			"lifetime_days":      float64(30),
			"admin_verification": "trust",
		},
		"new": map[string]any{
			"enabled":            false,
			"lifetime_days":      float64(14),
			"admin_verification": "selective",
		},
	}}, auditRows(t, accessToken, "updated_remember_browser_settings", requestID))
}

// Missing/invalid authorization, insufficient scope, read-only boundary, and settings-administrator
// read access through real routes.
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
			assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
			var refusal api.ErrorResponse
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&refusal))
			assert.Equal(t, "ACCESS_TOKEN_REQUIRED", refusal.ErrorCode)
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
			var refusal api.ErrorResponse
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&refusal))
			assert.Equal(t, "INSUFFICIENT_SCOPE", refusal.ErrorCode)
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

	// Settings administrator (manage-settings): GET 200; PUT is exercised by
	// TestSettingsCeiling_ManageSettingsStillChangesTheOtherSettings.
	t.Run("manage-settings can read", func(t *testing.T) {
		tok, caller := createClientWithGranularScope(t, builtin.ManageSettingsPermissionIdentifier)
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, caller.ID) })

		getResp := makeAPIRequest(t, http.MethodGet, endpoint, tok, nil)
		defer func() { _ = getResp.Body.Close() }()
		require.Equal(t, http.StatusOK, getResp.StatusCode)
	})
}

// PUT /api/v1/admin/settings/remember-browser enlists rememberedbrowser.ApplyPolicyTransitionTx in
// the same AcquireSettingsRow transaction: shortening permanently caps surviving entries without
// extending earlier deadlines, increasing cannot extend or revive them, and switching off deletes
// all remembered_browsers rows while preserving associated user_sessions (#1168, #1169 decision 4).
func TestAPISettingsRememberBrowser_PolicySaveAppliesStorageEffectsAtomically(t *testing.T) {
	holdOffCleanupSweep(t)
	changeSettings(t, func(settings *record.Settings) {
		settings.RememberBrowserEnabled = true
		settings.RememberBrowserLifetimeDays = 30
	})
	accessToken, _ := createAdminClientWithToken(t)
	endpoint := appConfig.AuthServer.BaseURL + "/api/v1/admin/settings/remember-browser"
	ctx := context.Background()

	user, _ := createTestUserWithPassword(t)
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, user.ID) })

	createdAt := time.Date(2026, 6, 1, 12, 0, 0, 123_456_000, time.UTC)
	longEntry := &record.RememberedBrowser{
		UserID:              user.ID,
		ManagementID:        strings.ReplaceAll(fake.UUID(), "-", ""),
		BrowserName:         "Firefox 132",
		BrowserOS:           "Linux",
		CreatedAt:           createdAt,
		ExpiresAt:           createdAt.Add(30 * 24 * time.Hour),
		AuthStateGeneration: user.AuthStateGeneration,
		Level2Generation:    user.Level2Generation,
	}
	require.NoError(t, database.CreateRememberedBrowser(ctx, nil, longEntry, rememberedbrowser.MintSecret().Digest()))

	earlierDeadline := createdAt.Add(3 * 24 * time.Hour)
	shortEntry := &record.RememberedBrowser{
		UserID:              user.ID,
		ManagementID:        strings.ReplaceAll(fake.UUID(), "-", ""),
		BrowserName:         "Chrome 132",
		BrowserOS:           "macOS",
		CreatedAt:           createdAt,
		ExpiresAt:           earlierDeadline,
		AuthStateGeneration: user.AuthStateGeneration,
		Level2Generation:    user.Level2Generation,
	}
	require.NoError(t, database.CreateRememberedBrowser(ctx, nil, shortEntry, rememberedbrowser.MintSecret().Digest()))

	session := createTestUserSession(t, user.ID, fake.UUID())
	t.Cleanup(func() { _ = database.DeleteUserSession(context.Background(), nil, session.ID) })
	require.NoError(t, database.RunInTransaction(ctx, func(tx *sql.Tx) error {
		ok, setErr := database.SetUserSessionRememberedBrowserManagementID(ctx, tx, session.ID, user.ID, longEntry.ManagementID)
		require.NoError(t, setErr)
		require.True(t, ok)
		return nil
	}))

	// 1. Shorten 30 -> 7 days: longEntry is capped to createdAt + 7d; shortEntry stays at +3d.
	putShorten := makeAPIRequest(t, http.MethodPut, endpoint, accessToken, api.UpdateSettingsRememberBrowserRequest{
		Enabled:      boolPtr(true),
		LifetimeDays: intPtr(7),
	})
	_ = putShorten.Body.Close()
	require.Equal(t, http.StatusOK, putShorten.StatusCode)

	getResp := makeAPIRequest(t, http.MethodGet, endpoint, accessToken, nil)
	var afterShorten api.SettingsRememberBrowserResponse
	require.NoError(t, json.NewDecoder(getResp.Body).Decode(&afterShorten))
	_ = getResp.Body.Close()
	assert.True(t, afterShorten.Enabled)
	assert.Equal(t, 7, afterShorten.LifetimeDays)

	wantLongCap := createdAt.Add(7 * 24 * time.Hour)
	gotLong, err := database.GetRememberedBrowserByID(ctx, nil, longEntry.ID)
	require.NoError(t, err)
	require.NotNil(t, gotLong)
	assert.True(t, wantLongCap.Equal(gotLong.ExpiresAt), "long entry must be capped to +7d: got %v want %v", gotLong.ExpiresAt, wantLongCap)

	gotShort, err := database.GetRememberedBrowserByID(ctx, nil, shortEntry.ID)
	require.NoError(t, err)
	require.NotNil(t, gotShort)
	assert.True(t, earlierDeadline.Equal(gotShort.ExpiresAt), "earlier deadline must not increase: got %v want %v", gotShort.ExpiresAt, earlierDeadline)

	// 2. Increase 7 -> 60 days: capped deadlines stay unchanged.
	putIncrease := makeAPIRequest(t, http.MethodPut, endpoint, accessToken, api.UpdateSettingsRememberBrowserRequest{
		Enabled:      boolPtr(true),
		LifetimeDays: intPtr(60),
	})
	_ = putIncrease.Body.Close()
	require.Equal(t, http.StatusOK, putIncrease.StatusCode)

	gotLongAfterInc, err := database.GetRememberedBrowserByID(ctx, nil, longEntry.ID)
	require.NoError(t, err)
	require.NotNil(t, gotLongAfterInc)
	assert.True(t, wantLongCap.Equal(gotLongAfterInc.ExpiresAt), "increasing policy must not extend capped deadline")

	// 3. Switch off: physically deletes all entries while keeping the associated user session intact.
	putDisable := makeAPIRequest(t, http.MethodPut, endpoint, accessToken, api.UpdateSettingsRememberBrowserRequest{
		Enabled:      boolPtr(false),
		LifetimeDays: intPtr(60),
	})
	_ = putDisable.Body.Close()
	require.Equal(t, http.StatusOK, putDisable.StatusCode)

	remaining, err := database.GetRememberedBrowsersByUserID(ctx, nil, user.ID)
	require.NoError(t, err)
	assert.Empty(t, remaining, "disabling global policy must delete all remembered browsers")

	reloadedSession, err := database.GetUserSessionByID(ctx, nil, session.ID)
	require.NoError(t, err)
	require.NotNil(t, reloadedSession, "disabling global policy must preserve user sessions")

	// 4. Re-enabling cannot revive deleted entries, and GET/settingsRow reflect the saved policy.
	putReenable := makeAPIRequest(t, http.MethodPut, endpoint, accessToken, api.UpdateSettingsRememberBrowserRequest{
		Enabled:      boolPtr(true),
		LifetimeDays: intPtr(30),
	})
	_ = putReenable.Body.Close()
	require.Equal(t, http.StatusOK, putReenable.StatusCode)

	remainingAfterReenable, err := database.GetRememberedBrowsersByUserID(ctx, nil, user.ID)
	require.NoError(t, err)
	assert.Empty(t, remainingAfterReenable, "re-enabling global policy must not revive deleted entries")

	stored := settingsRow(t)
	assert.True(t, stored.RememberBrowserEnabled)
	assert.Equal(t, 30, stored.RememberBrowserLifetimeDays)
}
