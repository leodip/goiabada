package integration

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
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

func enableOTPForRememberedBrowserUser(t *testing.T, user *record.User) *record.User {
	t.Helper()
	ctx := context.Background()
	u, err := database.GetUserByID(ctx, nil, user.ID)
	require.NoError(t, err)
	require.NotNil(t, u)
	u.OTPEnabled = true
	u.OTPSecretEncrypted = []byte("encrypted-otp-secret")
	u.OTPConsecutiveFailures = 0
	require.NoError(t, database.UpdateUser(ctx, nil, u))
	reloaded, err := database.GetUserByID(ctx, nil, user.ID)
	require.NoError(t, err)
	require.NotNil(t, reloaded)
	return reloaded
}

func seedRememberedBrowserEntry(t *testing.T, user *record.User, browserName, browserOS string, createdAt, expiresAt time.Time, lastUsedAt sql.NullTime, authGen, otpGen int64) *record.RememberedBrowser {
	t.Helper()
	entry := &record.RememberedBrowser{
		UserID:              user.ID,
		ManagementID:        strings.ReplaceAll(fake.UUID(), "-", ""),
		BrowserName:         browserName,
		BrowserOS:           browserOS,
		CreatedAt:           createdAt.UTC().Truncate(time.Microsecond),
		LastUsedAt:          lastUsedAt,
		ExpiresAt:           expiresAt.UTC().Truncate(time.Microsecond),
		AuthStateGeneration: authGen,
		OTPConfigGeneration: otpGen,
	}
	require.NoError(t, database.CreateRememberedBrowser(context.Background(), nil, entry, rememberedbrowser.MintSecret().Digest()))
	return entry
}

func decodeRememberedBrowsersWire(t *testing.T, resp *http.Response) []map[string]any {
	t.Helper()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	var envelope map[string]any
	require.NoError(t, json.Unmarshal(body, &envelope), "body: %s", string(body))
	require.Len(t, envelope, 1, "response envelope must contain only rememberedBrowsers: %s", string(body))
	rawList, exists := envelope["rememberedBrowsers"]
	require.True(t, exists, "rememberedBrowsers key must be present: %s", string(body))
	require.NotNil(t, rawList, "rememberedBrowsers must be an array, not null: %s", string(body))
	arr, ok := rawList.([]any)
	require.True(t, ok, "rememberedBrowsers must be a JSON array: %s", string(body))
	items := make([]map[string]any, len(arr))
	for i, elem := range arr {
		m, ok := elem.(map[string]any)
		require.True(t, ok, "item %d must be a JSON object", i)
		items[i] = m
	}
	return items
}

func assertExactRememberedBrowserKeys(t *testing.T, item map[string]any) {
	t.Helper()
	wantKeys := []string{"managementId", "browserName", "browserOS", "createdAt", "lastUsedAt", "expiresAt"}
	gotKeys := make([]string, 0, len(item))
	for k := range item {
		gotKeys = append(gotKeys, k)
	}
	assert.ElementsMatch(t, wantKeys, gotKeys, "remembered browser entry must expose only the 6 safe fields")
}

// GET /api/v1/account/remembered-browsers: authentication, scope, non-user token refusal,
// Cache-Control: no-store, and challenges (#1170 decisions 2 and 3).
func TestAPIAccountRememberedBrowsers_UnauthorizedAndScope(t *testing.T) {
	url := appConfig.AuthServer.BaseURL + "/api/v1/account/remembered-browsers"
	httpClient := createHTTPClient(t)

	// Missing token -> 401 with Bearer challenge and no-store.
	req, err := http.NewRequest(http.MethodGet, url, nil)
	require.NoError(t, err)
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
	assert.Contains(t, resp.Header.Get("Cache-Control"), "no-store")
	assert.Contains(t, resp.Header.Get("WWW-Authenticate"), "Bearer")
	var refusal1 api.ErrorResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&refusal1))
	assert.Equal(t, "ACCESS_TOKEN_REQUIRED", refusal1.ErrorCode)

	// Invalid token -> 401 with invalid_token challenge and no-store.
	resp2 := makeAPIRequest(t, http.MethodGet, url, "invalid-token", nil)
	defer func() { _ = resp2.Body.Close() }()
	assert.Equal(t, http.StatusUnauthorized, resp2.StatusCode)
	assert.Contains(t, resp2.Header.Get("Cache-Control"), "no-store")
	assert.Contains(t, resp2.Header.Get("WWW-Authenticate"), "invalid_token")

	// Machine (client_credentials) token carrying manage-account is refused because Account API
	// requires a user-bound token (#1170 decision 3).
	machineManageAcct, machineClient := createClientWithGranularScope(t, builtin.ManageAccountPermissionIdentifier)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, machineClient.ID) })
	respMachine := makeAPIRequest(t, http.MethodGet, url, machineManageAcct, nil)
	defer func() { _ = respMachine.Body.Close() }()
	assert.Equal(t, http.StatusForbidden, respMachine.StatusCode)
	assert.Contains(t, respMachine.Header.Get("Cache-Control"), "no-store")
	var machineRefusal api.ErrorResponse
	require.NoError(t, json.NewDecoder(respMachine.Body).Decode(&machineRefusal))
	assert.Equal(t, "USER_CONTEXT_REQUIRED", machineRefusal.ErrorCode)

	// User token lacking authserver:manage-account -> 403 INSUFFICIENT_SCOPE with scope challenge.
	userNoScopeTok, noScopeUser := createUserAccessTokenWithScope(t, "openid profile email")
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, noScopeUser.ID) })
	respNoScope := makeAPIRequest(t, http.MethodGet, url, userNoScopeTok, nil)
	defer func() { _ = respNoScope.Body.Close() }()
	assert.Equal(t, http.StatusForbidden, respNoScope.StatusCode)
	assert.Contains(t, respNoScope.Header.Get("Cache-Control"), "no-store")
	assert.Contains(t, respNoScope.Header.Get("WWW-Authenticate"), "insufficient_scope")
	var noScopeRefusal api.ErrorResponse
	require.NoError(t, json.NewDecoder(respNoScope.Body).Decode(&noScopeRefusal))
	assert.Equal(t, "INSUFFICIENT_SCOPE", noScopeRefusal.ErrorCode)
}

// GET /api/v1/account/remembered-browsers: returns only the verified owner's active entries
// (ordered newest creation then highest ID, with effective policy cap, exact 6 fields, explicit
// null lastUsedAt, and no-store), works for any permitted client, ignores substituted inputs,
// excludes stale entries and other owners' entries, and resolves only the caller even for an
// administrator (#1170 decisions 2, 3, and 6).
func TestAPIAccountRememberedBrowsersGet_ActiveFilteringOrderingAndOwnerIsolation(t *testing.T) {
	holdOffCleanupSweep(t)
	changeSettings(t, func(settings *record.Settings) {
		settings.RememberBrowserEnabled = true
		settings.RememberBrowserLifetimeDays = 10
	})

	// Owner A gets a user-bound manage-account token from a non-console permitted client.
	tokenA, userA := getUserAccessTokenWithAccountScope(t)
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, userA.ID) })
	userA = enableOTPForRememberedBrowserUser(t, userA)

	// Grant owner A authserver:manage as well to prove Account API still resolves only A.
	assignPermissionToUser(t, userA.ID, authServerPermissionID(t, builtin.ManagePermissionIdentifier))

	// Owner B has their own active entry that must never appear on A's Account API response.
	userB, _ := createTestUserWithPassword(t)
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, userB.ID) })
	userB = enableOTPForRememberedBrowserUser(t, userB)

	now := time.Now().UTC().Truncate(time.Microsecond)
	olderCreated := now.Add(-3 * time.Hour)
	newerCreated := now.Add(-1 * time.Hour)
	lastUsed := now.Add(-15 * time.Minute)

	// Active entries for A:
	// 1. olderEntry: stored expiresAt 30d from creation -> capped to 10d by current policy; never used (null).
	olderEntry := seedRememberedBrowserEntry(t, userA, "Firefox 132", "Linux",
		olderCreated, olderCreated.Add(30*24*time.Hour), sql.NullTime{},
		userA.AuthStateGeneration, userA.OTPConfigGeneration)
	// 2 & 3. Two entries sharing exact newerCreated timestamp: higher ID must sort first.
	tieLowID := seedRememberedBrowserEntry(t, userA, "Chrome 131", "macOS",
		newerCreated, newerCreated.Add(5*24*time.Hour), sql.NullTime{Time: lastUsed, Valid: true},
		userA.AuthStateGeneration, userA.OTPConfigGeneration)
	tieHighID := seedRememberedBrowserEntry(t, userA, "Safari 18", "iOS",
		newerCreated, newerCreated.Add(4*24*time.Hour), sql.NullTime{},
		userA.AuthStateGeneration, userA.OTPConfigGeneration)

	// Stale entries for A that must be excluded:
	_ = seedRememberedBrowserEntry(t, userA, "Expired Browser", "Windows",
		now.Add(-48*time.Hour), now.Add(-1*time.Minute), sql.NullTime{},
		userA.AuthStateGeneration, userA.OTPConfigGeneration)
	_ = seedRememberedBrowserEntry(t, userA, "Wrong Auth Gen", "Linux",
		newerCreated, newerCreated.Add(5*24*time.Hour), sql.NullTime{},
		userA.AuthStateGeneration+1, userA.OTPConfigGeneration)
	_ = seedRememberedBrowserEntry(t, userA, "Wrong OTP Gen", "Linux",
		newerCreated, newerCreated.Add(5*24*time.Hour), sql.NullTime{},
		userA.AuthStateGeneration, userA.OTPConfigGeneration+1)

	// Active entry for owner B.
	entryB := seedRememberedBrowserEntry(t, userB, "Owner B Browser", "Windows",
		newerCreated, newerCreated.Add(5*24*time.Hour), sql.NullTime{},
		userB.AuthStateGeneration, userB.OTPConfigGeneration)

	// Substituted userId query parameter must be ignored; only verified owner A is read.
	url := appConfig.AuthServer.BaseURL + "/api/v1/account/remembered-browsers?userId=" + strconv.FormatInt(userB.ID, 10)
	resp := makeAPIRequest(t, http.MethodGet, url, tokenA, nil)
	defer func() { _ = resp.Body.Close() }()

	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
	assert.Contains(t, resp.Header.Get("Cache-Control"), "no-store")

	items := decodeRememberedBrowsersWire(t, resp)
	require.Len(t, items, 3, "only owner A's 3 active entries must be returned")

	for _, item := range items {
		assertExactRememberedBrowserKeys(t, item)
		assert.NotEqual(t, entryB.ManagementID, item["managementId"], "owner B entry must never leak")
	}

	// Order: tieHighID (same newest createdAt, higher ID), then tieLowID, then olderEntry.
	assert.Equal(t, tieHighID.ManagementID, items[0]["managementId"])
	assert.Equal(t, "Safari 18", items[0]["browserName"])
	assert.Equal(t, "iOS", items[0]["browserOS"])
	assert.Equal(t, newerCreated.Format(time.RFC3339Nano), items[0]["createdAt"])
	assert.Nil(t, items[0]["lastUsedAt"], "never-used entry must serialize lastUsedAt as explicit null")
	assert.Equal(t, newerCreated.Add(4*24*time.Hour).Format(time.RFC3339Nano), items[0]["expiresAt"])

	assert.Equal(t, tieLowID.ManagementID, items[1]["managementId"])
	assert.Equal(t, "Chrome 131", items[1]["browserName"])
	assert.Equal(t, "macOS", items[1]["browserOS"])
	assert.Equal(t, lastUsed.Format(time.RFC3339Nano), items[1]["lastUsedAt"])
	assert.Equal(t, newerCreated.Add(5*24*time.Hour).Format(time.RFC3339Nano), items[1]["expiresAt"])

	assert.Equal(t, olderEntry.ManagementID, items[2]["managementId"])
	assert.Equal(t, "Firefox 132", items[2]["browserName"])
	assert.Equal(t, "Linux", items[2]["browserOS"])
	assert.Nil(t, items[2]["lastUsedAt"])
	assert.Equal(t, olderCreated.Add(10*24*time.Hour).Format(time.RFC3339Nano), items[2]["expiresAt"],
		"effective expiresAt must be capped by current 10-day policy")
}

// GET /api/v1/admin/users/{id}/remembered-browsers: authorization, scope boundaries (both machine
// and user-bound grants), administrator target readability, 400/404 handling, active filtering,
// disabled policy empty array, and Cache-Control: no-store (#1170 decisions 2, 3, and 6).
func TestAPIUserRememberedBrowsersGet_AuthorizationScopesAndActiveProjection(t *testing.T) {
	holdOffCleanupSweep(t)
	changeSettings(t, func(settings *record.Settings) {
		settings.RememberBrowserEnabled = true
		settings.RememberBrowserLifetimeDays = 14
	})

	// Seed an ordinary target user and an administrator target user, each with an active entry.
	ordinaryTarget, _ := createTestUserWithPassword(t)
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, ordinaryTarget.ID) })
	ordinaryTarget = enableOTPForRememberedBrowserUser(t, ordinaryTarget)

	adminTargetID := administratorUser(t, builtin.ManagePermissionIdentifier, false)
	adminTarget, err := database.GetUserByID(context.Background(), nil, adminTargetID)
	require.NoError(t, err)
	adminTarget = enableOTPForRememberedBrowserUser(t, adminTarget)

	now := time.Now().UTC().Truncate(time.Microsecond)
	created := now.Add(-2 * time.Hour)
	ordinaryEntry := seedRememberedBrowserEntry(t, ordinaryTarget, "Firefox 132", "Linux",
		created, created.Add(30*24*time.Hour), sql.NullTime{},
		ordinaryTarget.AuthStateGeneration, ordinaryTarget.OTPConfigGeneration)
	adminEntry := seedRememberedBrowserEntry(t, adminTarget, "Chrome 131", "macOS",
		created, created.Add(7*24*time.Hour), sql.NullTime{},
		adminTarget.AuthStateGeneration, adminTarget.OTPConfigGeneration)

	ordinaryURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/" + strconv.FormatInt(ordinaryTarget.ID, 10) + "/remembered-browsers"
	adminURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/" + strconv.FormatInt(adminTarget.ID, 10) + "/remembered-browsers"
	httpClient := createHTTPClient(t)

	// 1. Unauthenticated -> 401 + Bearer challenge + no-store.
	req, err := http.NewRequest(http.MethodGet, ordinaryURL, nil)
	require.NoError(t, err)
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	assert.Contains(t, resp.Header.Get("Cache-Control"), "no-store")
	assert.Contains(t, resp.Header.Get("WWW-Authenticate"), "Bearer")

	// 2. Wrong scope (manage-clients, read-settings, grant-permissions) -> 403 INSUFFICIENT_SCOPE.
	for _, perm := range []string{
		builtin.ManageClientsPermissionIdentifier,
		builtin.ReadSettingsPermissionIdentifier,
		builtin.GrantPermissionsPermissionIdentifier,
	} {
		t.Run("refused scope "+perm, func(t *testing.T) {
			tok, client := createClientWithGranularScope(t, perm)
			t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })
			r := makeAPIRequest(t, http.MethodGet, ordinaryURL, tok, nil)
			defer func() { _ = r.Body.Close() }()
			assert.Equal(t, http.StatusForbidden, r.StatusCode)
			assert.Contains(t, r.Header.Get("Cache-Control"), "no-store")
			assert.Contains(t, r.Header.Get("WWW-Authenticate"), "insufficient_scope")
			var refusal api.ErrorResponse
			require.NoError(t, json.NewDecoder(r.Body).Decode(&refusal))
			assert.Equal(t, "INSUFFICIENT_SCOPE", refusal.ErrorCode)
		})
	}

	// 3. Machine grants with every UsersSessionsRead scope can list BOTH ordinary and administrator targets.
	for _, perm := range []string{
		builtin.AdminReadPermissionIdentifier,
		builtin.ReadUsersPermissionIdentifier,
		builtin.SupportUsersPermissionIdentifier,
		builtin.ManageUsersPermissionIdentifier,
		builtin.ManagePermissionIdentifier,
	} {
		t.Run("machine scope "+perm, func(t *testing.T) {
			tok, client := createClientWithGranularScope(t, perm)
			t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })

			rOrd := makeAPIRequest(t, http.MethodGet, ordinaryURL, tok, nil)
			defer func() { _ = rOrd.Body.Close() }()
			require.Equal(t, http.StatusOK, rOrd.StatusCode)
			assert.Contains(t, rOrd.Header.Get("Cache-Control"), "no-store")
			ordItems := decodeRememberedBrowsersWire(t, rOrd)
			require.Len(t, ordItems, 1)
			assertExactRememberedBrowserKeys(t, ordItems[0])
			assert.Equal(t, ordinaryEntry.ManagementID, ordItems[0]["managementId"])
			assert.Equal(t, created.Add(14*24*time.Hour).Format(time.RFC3339Nano), ordItems[0]["expiresAt"])

			rAdm := makeAPIRequest(t, http.MethodGet, adminURL, tok, nil)
			defer func() { _ = rAdm.Body.Close() }()
			require.Equal(t, http.StatusOK, rAdm.StatusCode)
			admItems := decodeRememberedBrowsersWire(t, rAdm)
			require.Len(t, admItems, 1)
			assert.Equal(t, adminEntry.ManagementID, admItems[0]["managementId"])
		})
	}

	// 4. Live user-bound grant with read-users can list an administrator target too (#1170 decision 3).
	t.Run("user-bound read-users can list administrator target", func(t *testing.T) {
		readerUser, readerPassword := createTestUserWithPassword(t)
		t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, readerUser.ID) })
		assignPermissionToUser(t, readerUser.ID, authServerPermissionID(t, builtin.ReadUsersPermissionIdentifier))

		readerToken := consoleAccessTokenWithScope(t, readerUser, readerPassword,
			"openid "+builtin.AuthServerResourceIdentifier+":"+builtin.ReadUsersPermissionIdentifier)
		r := makeAPIRequest(t, http.MethodGet, adminURL, readerToken, nil)
		defer func() { _ = r.Body.Close() }()
		require.Equal(t, http.StatusOK, r.StatusCode)
		items := decodeRememberedBrowsersWire(t, r)
		require.Len(t, items, 1)
		assert.Equal(t, adminEntry.ManagementID, items[0]["managementId"])
	})

	// 5. Invalid admin user IDs -> 400; absent user -> 404.
	adminToken, _ := createAdminClientWithToken(t)
	for _, badID := range []string{"abc", "0", "-5"} {
		t.Run("invalid user id "+badID, func(t *testing.T) {
			r := makeAPIRequest(t, http.MethodGet,
				appConfig.AuthServer.BaseURL+"/api/v1/admin/users/"+badID+"/remembered-browsers", adminToken, nil)
			defer func() { _ = r.Body.Close() }()
			assert.Equal(t, http.StatusBadRequest, r.StatusCode)
			var refusal api.ErrorResponse
			require.NoError(t, json.NewDecoder(r.Body).Decode(&refusal))
			assert.Equal(t, "VALIDATION_ERROR", refusal.ErrorCode)
		})
	}

	t.Run("absent user returns 404 even when feature disabled", func(t *testing.T) {
		r := makeAPIRequest(t, http.MethodGet,
			appConfig.AuthServer.BaseURL+"/api/v1/admin/users/99999999/remembered-browsers", adminToken, nil)
		defer func() { _ = r.Body.Close() }()
		assert.Equal(t, http.StatusNotFound, r.StatusCode)
		var refusal api.ErrorResponse
		require.NoError(t, json.NewDecoder(r.Body).Decode(&refusal))
		assert.Equal(t, "NOT_FOUND", refusal.ErrorCode)
	})

	// 6. Disabled policy returns empty [] (not null) for an existing user, and still 404 for absent user.
	t.Run("disabled policy returns empty array for existing user and 404 for absent user", func(t *testing.T) {
		changeSettings(t, func(settings *record.Settings) {
			settings.RememberBrowserEnabled = false
		})

		rOrd := makeAPIRequest(t, http.MethodGet, ordinaryURL, adminToken, nil)
		defer func() { _ = rOrd.Body.Close() }()
		require.Equal(t, http.StatusOK, rOrd.StatusCode)
		items := decodeRememberedBrowsersWire(t, rOrd)
		assert.Empty(t, items)

		rMissing := makeAPIRequest(t, http.MethodGet,
			appConfig.AuthServer.BaseURL+"/api/v1/admin/users/99999999/remembered-browsers", adminToken, nil)
		defer func() { _ = rMissing.Body.Close() }()
		assert.Equal(t, http.StatusNotFound, rMissing.StatusCode)
	})
}
