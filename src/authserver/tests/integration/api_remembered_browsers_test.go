package integration

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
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
	// Callers seed expired, stale-generation, or non-OTP rows and expect them to stay stored until
	// the action under test runs; keep the background cleanup worker's startup sweep
	// (DeleteExpiredOrInvalidatedRememberedBrowsers) from deleting them mid-fixture.
	holdOffCleanupSweep(t)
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

func assertSuccessWireResponse(t *testing.T, resp *http.Response) {
	t.Helper()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(body))
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
	assert.Contains(t, resp.Header.Get("Cache-Control"), "no-store")
	assert.JSONEq(t, `{"success":true}`, string(body))
}

// Account and Admin forget write authentication, scope, non-user token refusal, refusal precedence
// over malformed/no-op IDs, omitted ID / collection DELETE rejection, Cache-Control: no-store,
// and WWW-Authenticate challenges (#1170 decisions 2 and 3).
func TestAPIRememberedBrowsersWrites_AuthScopeRefusalPrecedenceAndCollectionDelete(t *testing.T) {
	holdOffCleanupSweep(t)
	changeSettings(t, func(settings *record.Settings) {
		settings.AuditLogsInDatabaseEnabled = true
		settings.RememberBrowserEnabled = true
		settings.RememberBrowserLifetimeDays = 30
	})

	httpClient := createHTTPClient(t)
	ordinaryTarget, _ := createTestUserWithPassword(t)
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, ordinaryTarget.ID) })
	ordinaryTarget = enableOTPForRememberedBrowserUser(t, ordinaryTarget)

	now := time.Now().UTC().Truncate(time.Microsecond)
	seeded := seedRememberedBrowserEntry(t, ordinaryTarget, "Firefox 132", "Linux",
		now.Add(-time.Hour), now.Add(10*24*time.Hour), sql.NullTime{},
		ordinaryTarget.AuthStateGeneration, ordinaryTarget.OTPConfigGeneration)

	acctOneURL := appConfig.AuthServer.BaseURL + "/api/v1/account/remembered-browsers/not-a-valid-hex"
	acctAllURL := appConfig.AuthServer.BaseURL + "/api/v1/account/remembered-browsers/forget-all"
	adminBase := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/" + strconv.FormatInt(ordinaryTarget.ID, 10) + "/remembered-browsers"
	adminOneURL := adminBase + "/not-a-valid-hex"
	adminAllURL := adminBase + "/forget-all"

	// 1. Account writes: missing auth (401), invalid token (401), machine token (403 USER_CONTEXT_REQUIRED),
	//    missing manage-account scope (403 INSUFFICIENT_SCOPE), all BEFORE answering no-op even on malformed ID.
	machineManageAcct, machineClient := createClientWithGranularScope(t, builtin.ManageAccountPermissionIdentifier)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, machineClient.ID) })
	userNoScopeTok, noScopeUser := createUserAccessTokenWithScope(t, "openid profile email")
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, noScopeUser.ID) })

	for _, ep := range []struct {
		name, method, url string
	}{
		{"account forget one (malformed)", http.MethodDelete, acctOneURL},
		{"account forget all", http.MethodPost, acctAllURL},
	} {
		t.Run(ep.name+"/missing auth", func(t *testing.T) {
			req, err := http.NewRequest(ep.method, ep.url, nil)
			require.NoError(t, err)
			resp, err := httpClient.Do(req)
			require.NoError(t, err)
			defer func() { _ = resp.Body.Close() }()
			assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
			assert.Contains(t, resp.Header.Get("Cache-Control"), "no-store")
			assert.Contains(t, resp.Header.Get("WWW-Authenticate"), "Bearer")
		})
		t.Run(ep.name+"/invalid token", func(t *testing.T) {
			resp := makeAPIRequest(t, ep.method, ep.url, "invalid-token", nil)
			defer func() { _ = resp.Body.Close() }()
			assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
			assert.Contains(t, resp.Header.Get("Cache-Control"), "no-store")
			assert.Contains(t, resp.Header.Get("WWW-Authenticate"), "invalid_token")
		})
		t.Run(ep.name+"/machine token refused USER_CONTEXT_REQUIRED", func(t *testing.T) {
			resp := makeAPIRequest(t, ep.method, ep.url, machineManageAcct, nil)
			defer func() { _ = resp.Body.Close() }()
			assert.Equal(t, http.StatusForbidden, resp.StatusCode)
			assert.Contains(t, resp.Header.Get("Cache-Control"), "no-store")
			var errResp api.ErrorResponse
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&errResp))
			assert.Equal(t, "USER_CONTEXT_REQUIRED", errResp.ErrorCode)
		})
		t.Run(ep.name+"/wrong scope refused INSUFFICIENT_SCOPE", func(t *testing.T) {
			resp := makeAPIRequest(t, ep.method, ep.url, userNoScopeTok, nil)
			defer func() { _ = resp.Body.Close() }()
			assert.Equal(t, http.StatusForbidden, resp.StatusCode)
			assert.Contains(t, resp.Header.Get("Cache-Control"), "no-store")
			assert.Contains(t, resp.Header.Get("WWW-Authenticate"), "insufficient_scope")
			var errResp api.ErrorResponse
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&errResp))
			assert.Equal(t, "INSUFFICIENT_SCOPE", errResp.ErrorCode)
		})
	}

	// 2. Admin writes: reader-only & unrelated scopes (403 INSUFFICIENT_SCOPE), invalid user ID
	//    (400), and absent user (404), all BEFORE answering no-op even on malformed ID (missing
	//    authentication is covered by TestAdminRoutes_ScopeTable).
	for _, perm := range []string{
		builtin.AdminReadPermissionIdentifier,
		builtin.ReadUsersPermissionIdentifier,
		builtin.ManageClientsPermissionIdentifier,
		builtin.ReadSettingsPermissionIdentifier,
	} {
		t.Run("admin write refused for scope "+perm, func(t *testing.T) {
			tok, client := createClientWithGranularScope(t, perm)
			t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })
			for _, ep := range []struct{ method, url string }{
				{http.MethodDelete, adminOneURL},
				{http.MethodPost, adminAllURL},
			} {
				resp := makeAPIRequest(t, ep.method, ep.url, tok, nil)
				defer func() { _ = resp.Body.Close() }()
				assert.Equal(t, http.StatusForbidden, resp.StatusCode)
				assert.Contains(t, resp.Header.Get("Cache-Control"), "no-store")
				assert.Contains(t, resp.Header.Get("WWW-Authenticate"), "insufficient_scope")
				var errResp api.ErrorResponse
				require.NoError(t, json.NewDecoder(resp.Body).Decode(&errResp))
				assert.Equal(t, "INSUFFICIENT_SCOPE", errResp.ErrorCode)
			}
		})
	}

	adminToken, _ := createAdminClientWithToken(t)
	for _, badID := range []string{"abc", "0", "-5"} {
		t.Run("admin invalid user id "+badID, func(t *testing.T) {
			for _, ep := range []struct{ method, path string }{
				{http.MethodDelete, "/api/v1/admin/users/" + badID + "/remembered-browsers/" + seeded.ManagementID},
				{http.MethodPost, "/api/v1/admin/users/" + badID + "/remembered-browsers/forget-all"},
			} {
				resp := makeAPIRequest(t, ep.method, appConfig.AuthServer.BaseURL+ep.path, adminToken, nil)
				defer func() { _ = resp.Body.Close() }()
				assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
				var errResp api.ErrorResponse
				require.NoError(t, json.NewDecoder(resp.Body).Decode(&errResp))
				assert.Equal(t, "VALIDATION_ERROR", errResp.ErrorCode)
			}
		})
	}
	for _, ep := range []struct{ name, method, path string }{
		{"absent user forget one (malformed)", http.MethodDelete, "/api/v1/admin/users/99999999/remembered-browsers/not-hex"},
		{"absent user forget all", http.MethodPost, "/api/v1/admin/users/99999999/remembered-browsers/forget-all"},
	} {
		t.Run(ep.name, func(t *testing.T) {
			resp := makeAPIRequest(t, ep.method, appConfig.AuthServer.BaseURL+ep.path, adminToken, nil)
			defer func() { _ = resp.Body.Close() }()
			assert.Equal(t, http.StatusNotFound, resp.StatusCode)
			var errResp api.ErrorResponse
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&errResp))
			assert.Equal(t, "NOT_FOUND", errResp.ErrorCode)
		})
	}

	// 3. Collection DELETE (omitted ID with or without trailing slash) must be rejected (405) on both APIs
	//    and leave stored remembered browsers intact.
	acctTok, acctUser := getUserAccessTokenWithAccountScope(t)
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, acctUser.ID) })
	acctUser = enableOTPForRememberedBrowserUser(t, acctUser)
	acctEntry := seedRememberedBrowserEntry(t, acctUser, "Chrome 131", "macOS",
		now.Add(-time.Hour), now.Add(10*24*time.Hour), sql.NullTime{},
		acctUser.AuthStateGeneration, acctUser.OTPConfigGeneration)

	for _, tc := range []struct {
		name  string
		url   string
		token string
	}{
		{"account without trailing slash", appConfig.AuthServer.BaseURL + "/api/v1/account/remembered-browsers", acctTok},
		{"account with trailing slash", appConfig.AuthServer.BaseURL + "/api/v1/account/remembered-browsers/", acctTok},
		{"admin without trailing slash", adminBase, adminToken},
		{"admin with trailing slash", adminBase + "/", adminToken},
	} {
		t.Run("collection DELETE rejected/"+tc.name, func(t *testing.T) {
			resp := makeAPIRequest(t, http.MethodDelete, tc.url, tc.token, nil)
			defer func() { _ = resp.Body.Close() }()
			assert.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode)
		})
	}

	// Confirm both owners' entries survived every rejected collection DELETE.
	rowsOrd, err := database.GetRememberedBrowsersByUserID(context.Background(), nil, ordinaryTarget.ID)
	require.NoError(t, err)
	require.Len(t, rowsOrd, 1)
	assert.Equal(t, seeded.ManagementID, rowsOrd[0].ManagementID)

	rowsAcct, err := database.GetRememberedBrowsersByUserID(context.Background(), nil, acctUser.ID)
	require.NoError(t, err)
	require.Len(t, rowsAcct, 1)
	assert.Equal(t, acctEntry.ManagementID, rowsAcct[0].ManagementID)
}

// Wired list-to-revocation isolation on the Account API: two owners A and B, active + stale entries,
// live sessions and refresh token survival, remote forget without a cookie, uniform 200 {"success":true}
// across successful/foreign/missing/malformed/repeated/empty outcomes, DELETE .../forget-all does not
// invoke bulk, and persisted audit attribution without sensitive browser metadata (#1170 decisions 2, 3, 5 and 12).
func TestAPIAccountRememberedBrowsers_WiredListToRevocationIsolationAndAudit(t *testing.T) {
	holdOffCleanupSweep(t)
	changeSettings(t, func(settings *record.Settings) {
		settings.AuditLogsInDatabaseEnabled = true
		settings.RememberBrowserEnabled = true
		settings.RememberBrowserLifetimeDays = 30
	})

	adminAuditToken, _ := createAdminClientWithToken(t)

	// Owner A gets a live session, access token, and refresh token through a non-console permitted client.
	scope := "openid profile email " + builtin.AuthServerResourceIdentifier + ":" + builtin.ManageAccountPermissionIdentifier
	tokenDataA, codeA, _, clientSecretA := userTokenResponseWithScope(t, scope, nil)
	userA := &codeA.User
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, userA.ID) })
	tokenA, _ := tokenDataA["access_token"].(string)
	refreshTokenA, _ := tokenDataA["refresh_token"].(string)
	require.NotEmpty(t, tokenA)
	require.NotEmpty(t, refreshTokenA)
	userA = enableOTPForRememberedBrowserUser(t, userA)

	// Owner B has their own active entry and live session.
	tokenB, userB := getUserAccessTokenWithAccountScope(t)
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, userB.ID) })
	userB = enableOTPForRememberedBrowserUser(t, userB)

	now := time.Now().UTC().Truncate(time.Microsecond)
	entryA1 := seedRememberedBrowserEntry(t, userA, "Firefox 132", "Linux",
		now.Add(-2*time.Hour), now.Add(15*24*time.Hour), sql.NullTime{},
		userA.AuthStateGeneration, userA.OTPConfigGeneration)
	entryA2 := seedRememberedBrowserEntry(t, userA, "Chrome 131", "macOS",
		now.Add(-1*time.Hour), now.Add(15*24*time.Hour), sql.NullTime{},
		userA.AuthStateGeneration, userA.OTPConfigGeneration)
	// Stale row for A (expired): hidden from list, but bulk forget-all must physically delete it too.
	_ = seedRememberedBrowserEntry(t, userA, "Expired Browser", "Windows",
		now.Add(-48*time.Hour), now.Add(-1*time.Minute), sql.NullTime{},
		userA.AuthStateGeneration, userA.OTPConfigGeneration)

	entryB1 := seedRememberedBrowserEntry(t, userB, "Owner B Safari", "iOS",
		now.Add(-1*time.Hour), now.Add(15*24*time.Hour), sql.NullTime{},
		userB.AuthStateGeneration, userB.OTPConfigGeneration)

	// Verify initial list for A shows only A's 2 active entries.
	listResp := makeAPIRequest(t, http.MethodGet, appConfig.AuthServer.BaseURL+"/api/v1/account/remembered-browsers", tokenA, nil)
	defer func() { _ = listResp.Body.Close() }()
	require.Equal(t, http.StatusOK, listResp.StatusCode)
	listedA := decodeRememberedBrowsersWire(t, listResp)
	require.Len(t, listedA, 2)

	// 1. DELETE .../forget-all hits the POST-only bulk route and is rejected (405), never invoking bulk or auditing.
	respDelForgetAll, reqIDDelForgetAll := sendAdmin(t, tokenA, http.MethodDelete, "/api/v1/account/remembered-browsers/forget-all", nil)
	assert.Equal(t, http.StatusMethodNotAllowed, respDelForgetAll.StatusCode)
	_ = respDelForgetAll.Body.Close()
	assert.Empty(t, auditRows(t, adminAuditToken, audit.EventRememberedBrowserForgotten, reqIDDelForgetAll))

	// 2. Forget one of A's entries remotely (no cookie): deletes only entryA1, preserves entryA2, stale row, and B.
	respOne, reqIDOne := sendAdmin(t, tokenA, http.MethodDelete, "/api/v1/account/remembered-browsers/"+entryA1.ManagementID, nil)
	assertSuccessWireResponse(t, respOne)
	_ = respOne.Body.Close()

	// Check persisted audit for single forget: self actor, affected_count 1, reason forgotten, NO managementId.
	oneEvents := auditRows(t, adminAuditToken, audit.EventRememberedBrowserForgotten, reqIDOne)
	require.Equal(t, []map[string]any{{
		"user_id":        float64(userA.ID),
		"reason":         audit.RememberedBrowserReasonForgotten,
		"affected_count": float64(1),
		"actor_source":   audit.RememberedBrowserActorSourceSelf,
		"logged_in_user": userA.Subject,
	}}, oneEvents)

	// Verify A's list now shows only entryA2.
	listAfterOne := makeAPIRequest(t, http.MethodGet, appConfig.AuthServer.BaseURL+"/api/v1/account/remembered-browsers", tokenA, nil)
	defer func() { _ = listAfterOne.Body.Close() }()
	require.Equal(t, http.StatusOK, listAfterOne.StatusCode)
	itemsAfterOne := decodeRememberedBrowsersWire(t, listAfterOne)
	require.Len(t, itemsAfterOne, 1)
	assert.Equal(t, entryA2.ManagementID, itemsAfterOne[0]["managementId"])

	// 3. Uniform 200 {"success":true} with ZERO audit and ZERO deletion for foreign (B's ID), missing canonical,
	//    malformed, and repeated (entryA1 again) IDs.
	for _, tc := range []struct {
		name string
		id   string
	}{
		{"foreign owner B entry", entryB1.ManagementID},
		{"missing canonical id", "00000000000000000000000000000000"},
		{"malformed uppercase hex", strings.ToUpper(entryA2.ManagementID)},
		{"repeated already-forgotten id", entryA1.ManagementID},
	} {
		t.Run("no-op/"+tc.name, func(t *testing.T) {
			respNoop, reqIDNoop := sendAdmin(t, tokenA, http.MethodDelete, "/api/v1/account/remembered-browsers/"+tc.id, nil)
			assertSuccessWireResponse(t, respNoop)
			_ = respNoop.Body.Close()
			assert.Empty(t, auditRows(t, adminAuditToken, audit.EventRememberedBrowserForgotten, reqIDNoop))
		})
	}

	// B's entry must still exist!
	listB := makeAPIRequest(t, http.MethodGet, appConfig.AuthServer.BaseURL+"/api/v1/account/remembered-browsers", tokenB, nil)
	defer func() { _ = listB.Body.Close() }()
	require.Equal(t, http.StatusOK, listB.StatusCode)
	itemsB := decodeRememberedBrowsersWire(t, listB)
	require.Len(t, itemsB, 1)
	assert.Equal(t, entryB1.ManagementID, itemsB[0]["managementId"])

	// 4. Forget all for A: physically deletes BOTH remaining active (entryA2) AND stale rows (2 rows total).
	respAll, reqIDAll := sendAdmin(t, tokenA, http.MethodPost, "/api/v1/account/remembered-browsers/forget-all", nil)
	assertSuccessWireResponse(t, respAll)
	_ = respAll.Body.Close()

	allEvents := auditRows(t, adminAuditToken, audit.EventRememberedBrowserForgotten, reqIDAll)
	require.Equal(t, []map[string]any{{
		"user_id":        float64(userA.ID),
		"reason":         audit.RememberedBrowserReasonForgottenAll,
		"affected_count": float64(2),
		"actor_source":   audit.RememberedBrowserActorSourceSelf,
		"logged_in_user": userA.Subject,
	}}, allEvents)

	// Confirm zero rows remain for A in DB (stale included), while B's entry is untouched.
	rowsAInDB, err := database.GetRememberedBrowsersByUserID(context.Background(), nil, userA.ID)
	require.NoError(t, err)
	assert.Empty(t, rowsAInDB)
	rowsBInDB, err := database.GetRememberedBrowsersByUserID(context.Background(), nil, userB.ID)
	require.NoError(t, err)
	assert.Len(t, rowsBInDB, 1)

	// 5. Repeat forget-all on empty state -> 200 {"success":true}, zero audit.
	respAllEmpty, reqIDAllEmpty := sendAdmin(t, tokenA, http.MethodPost, "/api/v1/account/remembered-browsers/forget-all", nil)
	assertSuccessWireResponse(t, respAllEmpty)
	_ = respAllEmpty.Body.Close()
	assert.Empty(t, auditRows(t, adminAuditToken, audit.EventRememberedBrowserForgotten, reqIDAllEmpty))

	// 6. Prove A's live session AND refresh token survive forgetting remembered browsers.
	sessionsResp := makeAPIRequest(t, http.MethodGet, appConfig.AuthServer.BaseURL+"/api/v1/account/sessions", tokenA, nil)
	defer func() { _ = sessionsResp.Body.Close() }()
	require.Equal(t, http.StatusOK, sessionsResp.StatusCode)
	var sessionsBody api.GetUserSessionsResponse
	require.NoError(t, json.NewDecoder(sessionsResp.Body).Decode(&sessionsBody))
	assert.NotEmpty(t, sessionsBody.Sessions, "A's live session must survive forgetting remembered browsers")

	refreshForm := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshTokenA},
		"client_id":     {codeA.Client.ClientIdentifier},
		"client_secret": {clientSecretA},
	}
	httpClient := createHTTPClient(t)
	refreshResp, err := httpClient.PostForm(appConfig.AuthServer.BaseURL+"/auth/token/", refreshForm)
	require.NoError(t, err)
	defer func() { _ = refreshResp.Body.Close() }()
	require.Equal(t, http.StatusOK, refreshResp.StatusCode, "A's refresh grant must survive forgetting remembered browsers")
}

// Admin API forget writes: granular support-users vs full authserver:manage, user-bound vs machine
// grants, target ceiling on administrator targets (including self-target for support-users),
// full manage self-target emitting administrator actor_source, and live session survival (#1170
// decisions 2, 3, 5 and 12).
func TestAPIUserRememberedBrowsersWrites_SupportCeilingFullManageAndAuditAttribution(t *testing.T) {
	holdOffCleanupSweep(t)
	changeSettings(t, func(settings *record.Settings) {
		settings.AuditLogsInDatabaseEnabled = true
		settings.RememberBrowserEnabled = true
		settings.RememberBrowserLifetimeDays = 30
	})

	adminAuditToken, _ := createAdminClientWithToken(t)

	// Ordinary target user with 3 entries (2 active + 1 stale) and a live session.
	ordTok, ordUser := getUserAccessTokenWithAccountScope(t)
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, ordUser.ID) })
	ordUser = enableOTPForRememberedBrowserUser(t, ordUser)

	now := time.Now().UTC().Truncate(time.Microsecond)
	ordEntry1 := seedRememberedBrowserEntry(t, ordUser, "Firefox 132", "Linux",
		now.Add(-2*time.Hour), now.Add(15*24*time.Hour), sql.NullTime{},
		ordUser.AuthStateGeneration, ordUser.OTPConfigGeneration)
	ordEntry2 := seedRememberedBrowserEntry(t, ordUser, "Chrome 131", "macOS",
		now.Add(-1*time.Hour), now.Add(15*24*time.Hour), sql.NullTime{},
		ordUser.AuthStateGeneration, ordUser.OTPConfigGeneration)
	_ = seedRememberedBrowserEntry(t, ordUser, "Stale", "Windows",
		now.Add(-48*time.Hour), now.Add(-1*time.Minute), sql.NullTime{},
		ordUser.AuthStateGeneration, ordUser.OTPConfigGeneration)

	// User-bound support-users caller (is an administrator themselves, because support-users is administrative!).
	supportUser, supportPassword := createTestUserWithPassword(t)
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, supportUser.ID) })
	assignPermissionToUser(t, supportUser.ID, authServerPermissionID(t, builtin.SupportUsersPermissionIdentifier))
	supportUserTok := consoleAccessTokenWithScope(t, supportUser, supportPassword,
		"openid "+builtin.AuthServerResourceIdentifier+":"+builtin.SupportUsersPermissionIdentifier)
	supportUser = enableOTPForRememberedBrowserUser(t, supportUser)
	supportSelfEntry := seedRememberedBrowserEntry(t, supportUser, "Support Laptop", "Linux",
		now.Add(-time.Hour), now.Add(10*24*time.Hour), sql.NullTime{},
		supportUser.AuthStateGeneration, supportUser.OTPConfigGeneration)

	// Machine support-users caller.
	supportMachineTok, supportMachineClient := createClientWithGranularScope(t, builtin.SupportUsersPermissionIdentifier)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, supportMachineClient.ID) })

	// User-bound full manage caller (also holds a remembered browser to test Admin self-forget).
	manageUser, managePassword := createTestUserWithPassword(t)
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, manageUser.ID) })
	assignPermissionToUser(t, manageUser.ID, authServerPermissionID(t, builtin.ManagePermissionIdentifier))
	manageUserTok := consoleAccessTokenWithScope(t, manageUser, managePassword,
		"openid "+builtin.AuthServerResourceIdentifier+":"+builtin.ManagePermissionIdentifier)
	manageUser = enableOTPForRememberedBrowserUser(t, manageUser)
	manageSelfEntry := seedRememberedBrowserEntry(t, manageUser, "Admin Laptop", "macOS",
		now.Add(-time.Hour), now.Add(10*24*time.Hour), sql.NullTime{},
		manageUser.AuthStateGeneration, manageUser.OTPConfigGeneration)

	ordIDStr := strconv.FormatInt(ordUser.ID, 10)
	supportSelfIDStr := strconv.FormatInt(supportUser.ID, 10)
	manageSelfIDStr := strconv.FormatInt(manageUser.ID, 10)

	// 1. User-bound support-users forgets one on ordinary target -> 200, actor_source: "administrator".
	resp1, reqID1 := sendAdmin(t, supportUserTok, http.MethodDelete,
		"/api/v1/admin/users/"+ordIDStr+"/remembered-browsers/"+ordEntry1.ManagementID, nil)
	assertSuccessWireResponse(t, resp1)
	_ = resp1.Body.Close()
	assert.Equal(t, []map[string]any{{
		"user_id":        float64(ordUser.ID),
		"reason":         audit.RememberedBrowserReasonForgotten,
		"affected_count": float64(1),
		"actor_source":   audit.RememberedBrowserActorSourceAdministrator,
		"logged_in_user": supportUser.Subject,
	}}, auditRows(t, adminAuditToken, audit.EventRememberedBrowserForgotten, reqID1))

	// 2. Machine support-users forgets all remaining on ordinary target (1 active + 1 stale = 2) -> 200, actor_source: "client".
	resp2, reqID2 := sendAdmin(t, supportMachineTok, http.MethodPost,
		"/api/v1/admin/users/"+ordIDStr+"/remembered-browsers/forget-all", nil)
	assertSuccessWireResponse(t, resp2)
	_ = resp2.Body.Close()
	assert.Equal(t, []map[string]any{{
		"user_id":        float64(ordUser.ID),
		"reason":         audit.RememberedBrowserReasonForgottenAll,
		"affected_count": float64(2),
		"actor_source":   audit.RememberedBrowserActorSourceClient,
		"logged_in_user": supportMachineClient.ClientIdentifier,
	}}, auditRows(t, adminAuditToken, audit.EventRememberedBrowserForgotten, reqID2))
	_ = ordEntry2

	// Confirm ordinary target's live session survived both Admin forgets.
	ordSessionsResp := makeAPIRequest(t, http.MethodGet, appConfig.AuthServer.BaseURL+"/api/v1/account/sessions", ordTok, nil)
	defer func() { _ = ordSessionsResp.Body.Close() }()
	require.Equal(t, http.StatusOK, ordSessionsResp.StatusCode)
	var ordSessions api.GetUserSessionsResponse
	require.NoError(t, json.NewDecoder(ordSessionsResp.Body).Decode(&ordSessions))
	assert.NotEmpty(t, ordSessions.Sessions, "ordinary target's live session must survive Admin forgets")

	// 3. Support-users (both user-bound targeting SELF and machine targeting admin) refused 403 MANAGE_SCOPE_REQUIRED
	//    with administrator_change_refused audit, even on malformed managementId!
	for _, tc := range []struct {
		name, tok, method, path string
		targetID                int64
	}{
		{"support-users self forget one (valid id)", supportUserTok, http.MethodDelete, "/api/v1/admin/users/" + supportSelfIDStr + "/remembered-browsers/" + supportSelfEntry.ManagementID, supportUser.ID},
		{"support-users self forget one (malformed id)", supportUserTok, http.MethodDelete, "/api/v1/admin/users/" + supportSelfIDStr + "/remembered-browsers/not-hex", supportUser.ID},
		{"support-users self forget all", supportUserTok, http.MethodPost, "/api/v1/admin/users/" + supportSelfIDStr + "/remembered-browsers/forget-all", supportUser.ID},
		{"machine support-users admin target forget all", supportMachineTok, http.MethodPost, "/api/v1/admin/users/" + manageSelfIDStr + "/remembered-browsers/forget-all", manageUser.ID},
	} {
		t.Run("ceiling refused/"+tc.name, func(t *testing.T) {
			resp, reqID := sendAdmin(t, tc.tok, tc.method, tc.path, nil)
			defer func() { _ = resp.Body.Close() }()
			assert.Equal(t, http.StatusForbidden, resp.StatusCode)
			assert.Contains(t, resp.Header.Get("Cache-Control"), "no-store")
			assert.Contains(t, resp.Header.Get("WWW-Authenticate"), "insufficient_scope")
			var errResp api.ErrorResponse
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&errResp))
			assert.Equal(t, "MANAGE_SCOPE_REQUIRED", errResp.ErrorCode)
			refusals := auditRows(t, adminAuditToken, audit.EventAdministratorChangeRefused, reqID)
			require.Len(t, refusals, 1)
			assert.Equal(t, "target", refusals[0]["ceiling"])
			assert.Equal(t, "user", refusals[0]["target_kind"])
			assert.EqualValues(t, tc.targetID, refusals[0]["target_id"])
		})
	}

	// Confirm both admin targets' entries survived the ceiling refusals.
	rowsSup, err := database.GetRememberedBrowsersByUserID(context.Background(), nil, supportUser.ID)
	require.NoError(t, err)
	assert.Len(t, rowsSup, 1)
	rowsMgr, err := database.GetRememberedBrowsersByUserID(context.Background(), nil, manageUser.ID)
	require.NoError(t, err)
	assert.Len(t, rowsMgr, 1)

	// 4. Full manage user-bound caller forgets their OWN browser through Admin API -> 200,
	//    actor_source is "administrator" (even on oneself!), and forgets supportUser's browser too.
	respSelfAdmin, reqIDSelfAdmin := sendAdmin(t, manageUserTok, http.MethodDelete,
		"/api/v1/admin/users/"+manageSelfIDStr+"/remembered-browsers/"+manageSelfEntry.ManagementID, nil)
	assertSuccessWireResponse(t, respSelfAdmin)
	_ = respSelfAdmin.Body.Close()
	assert.Equal(t, []map[string]any{{
		"user_id":        float64(manageUser.ID),
		"reason":         audit.RememberedBrowserReasonForgotten,
		"affected_count": float64(1),
		"actor_source":   audit.RememberedBrowserActorSourceAdministrator,
		"logged_in_user": manageUser.Subject,
	}}, auditRows(t, adminAuditToken, audit.EventRememberedBrowserForgotten, reqIDSelfAdmin))

	respOtherAdmin, reqIDOtherAdmin := sendAdmin(t, manageUserTok, http.MethodPost,
		"/api/v1/admin/users/"+supportSelfIDStr+"/remembered-browsers/forget-all", nil)
	assertSuccessWireResponse(t, respOtherAdmin)
	_ = respOtherAdmin.Body.Close()
	assert.Equal(t, []map[string]any{{
		"user_id":        float64(supportUser.ID),
		"reason":         audit.RememberedBrowserReasonForgottenAll,
		"affected_count": float64(1),
		"actor_source":   audit.RememberedBrowserActorSourceAdministrator,
		"logged_in_user": manageUser.Subject,
	}}, auditRows(t, adminAuditToken, audit.EventRememberedBrowserForgotten, reqIDOtherAdmin))
}
