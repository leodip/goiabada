package integration

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Real-server integration tests for #1278 Account API Tier 1/2 split, live Trusted First-Party
// switch enforcement, administrator Tier-2 refusal, ROPC level1 refusal on Tier 2b, confidential vs
// public manage-account consent exemption + refresh invalid_grant after toggle-off, and the
// manage-clients target ceiling. (The exhaustive 32-route middleware matrix lives in
// internal/server/routes_account_tiers_test.go.)

func TestAPIAccountTiers_LiveSwitchToggleRevokesTier2Access(t *testing.T) {
	requireDatabaseAuditLogs(t)
	adminToken, _ := createAdminClientWithToken(t)

	// admin-console-client can never be marked Trusted First-Party.
	consoleRow, err := database.GetClientByClientIdentifier(context.Background(), nil, builtin.AdminConsoleClientIdentifier)
	require.NoError(t, err)
	refusedConsoleResp, _ := sendAdmin(t, adminToken, http.MethodPut,
		"/api/v1/admin/clients/"+strconv.FormatInt(consoleRow.ID, 10)+"/trusted-first-party",
		api.UpdateClientTrustedFirstPartyRequest{TrustedFirstParty: boolPtr(true)})
	refusedConsoleBody, _ := io.ReadAll(refusedConsoleResp.Body)
	_ = refusedConsoleResp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, refusedConsoleResp.StatusCode, string(refusedConsoleBody))

	// Create a Trusted First-Party confidential client and issue a fresh level2_optional token.
	user := consoleSignInUser(t, "en")
	client, secret, redirectURI := createTrustedFirstPartyClient(t, false)
	token := trustedFirstPartyAccountTokenWithClient(t, client, secret, redirectURI, user, deletionUserPassword,
		"openid "+builtin.AuthServerResourceIdentifier+":"+builtin.ManageAccountPermissionIdentifier)

	// While TrustedFirstParty is on, Tier 2a and Tier 2b both work.
	sessResp := makeAPIRequest(t, http.MethodGet, appConfig.AuthServer.BaseURL+"/api/v1/account/sessions", token, nil)
	_ = sessResp.Body.Close()
	require.Equal(t, http.StatusOK, sessResp.StatusCode)

	// Toggle TrustedFirstParty off via Admin API and verify audit event.
	toggleResp, toggleReqID := sendAdmin(t, adminToken, http.MethodPut,
		"/api/v1/admin/clients/"+strconv.FormatInt(client.ID, 10)+"/trusted-first-party",
		api.UpdateClientTrustedFirstPartyRequest{TrustedFirstParty: boolPtr(false)})
	toggleBody, _ := io.ReadAll(toggleResp.Body)
	_ = toggleResp.Body.Close()
	require.Equal(t, http.StatusOK, toggleResp.StatusCode, string(toggleBody))
	var updated api.UpdateClientResponse
	require.NoError(t, json.Unmarshal(toggleBody, &updated))
	assert.False(t, updated.Client.TrustedFirstParty)
	assert.Len(t, auditRows(t, adminToken, audit.EventUpdatedClientTrustedFirstParty, toggleReqID), 1)

	// The already-issued token is immediately refused 403 CLIENT_NOT_ALLOWED on Tier 2a & Tier 2b,
	// while Tier 1 (GET /profile) remains allowed.
	for _, tc := range []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/v1/account/sessions", nil},
		{http.MethodPut, "/api/v1/account/password", api.UpdateAccountPasswordRequest{NewPassword: fake.Password(20)}},
	} {
		resp := makeAPIRequest(t, tc.method, appConfig.AuthServer.BaseURL+tc.path, token, tc.body)
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusForbidden, resp.StatusCode, "%s %s: %s", tc.method, tc.path, string(raw))
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(raw, &errResp))
		assert.Equal(t, "CLIENT_NOT_ALLOWED", errResp.ErrorCode)
	}

	profResp := makeAPIRequest(t, http.MethodGet, appConfig.AuthServer.BaseURL+"/api/v1/account/profile", token, nil)
	_ = profResp.Body.Close()
	assert.Equal(t, http.StatusOK, profResp.StatusCode, "Tier 1 stays open after TFP is turned off")
}

func TestAPIAccountTiers_AdministratorAccountRefusedOnTier2AllowedOnTier1(t *testing.T) {
	ctx := context.Background()
	supportPerm := authServerPermissionID(t, builtin.SupportUsersPermissionIdentifier)

	cases := []struct {
		name  string
		grant func(t *testing.T, userID int64)
	}{
		{
			name: "direct grant",
			grant: func(t *testing.T, userID int64) {
				assignPermissionToUser(t, userID, supportPerm)
			},
		},
		{
			name: "via role",
			grant: func(t *testing.T, userID int64) {
				role := createTestRoleWithPermissions(t, supportPerm)
				require.NoError(t, database.CreateUserRole(ctx, nil, &record.UserRole{UserID: userID, RoleID: role.ID}))
			},
		},
		{
			name: "via group role",
			grant: func(t *testing.T, userID int64) {
				group := createTestGroup(t)
				t.Cleanup(func() { _ = database.DeleteGroup(context.Background(), nil, group.ID) })
				role := createTestRoleWithPermissions(t, supportPerm)
				require.NoError(t, database.CreateGroupRole(ctx, nil, &record.GroupRole{GroupID: group.ID, RoleID: role.ID}))
				require.NoError(t, database.CreateUserGroup(ctx, nil, &record.UserGroup{UserID: userID, GroupID: group.ID}))
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			user := consoleSignInUser(t, "en")
			tc.grant(t, user.ID)
			token := trustedFirstPartyAccountToken(t, user, deletionUserPassword)

			// Tier 1 stays allowed for administrators.
			for _, path := range []string{"/api/v1/account/profile", "/api/v1/account/recovery-codes"} {
				resp := makeAPIRequest(t, http.MethodGet, appConfig.AuthServer.BaseURL+path, token, nil)
				_ = resp.Body.Close()
				assert.Equal(t, http.StatusOK, resp.StatusCode, "Tier 1 %s", path)
			}

			// Tier 2a and Tier 2b refuse administrators with 403 ADMIN_ACCOUNT_NOT_ALLOWED.
			for _, req := range []struct {
				method string
				path   string
				body   any
			}{
				{http.MethodGet, "/api/v1/account/sessions", nil},
				{http.MethodPut, "/api/v1/account/password", api.UpdateAccountPasswordRequest{NewPassword: fake.Password(20)}},
			} {
				resp := makeAPIRequest(t, req.method, appConfig.AuthServer.BaseURL+req.path, token, req.body)
				raw, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				assert.Equal(t, http.StatusForbidden, resp.StatusCode, "%s %s: %s", req.method, req.path, string(raw))
				var errResp api.ErrorResponse
				require.NoError(t, json.Unmarshal(raw, &errResp))
				assert.Equal(t, "ADMIN_ACCOUNT_NOT_ALLOWED", errResp.ErrorCode)
			}
		})
	}
}

func TestAPIAccountTiers_ROPCTokenAtLevel1RefusedOnTier2b(t *testing.T) {
	enableROPCGlobally(t)
	user := consoleSignInUser(t, "en")
	secret := fake.Password(32)
	ropcClient := createROPCClient(t, secret, false)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, ropcClient.ID) })
	require.NoError(t, database.SetClientTrustedFirstParty(context.Background(), nil, ropcClient.ID, true))

	status, body := passwordGrant(t, ropcClient, secret, user, deletionUserPassword,
		"openid "+builtin.AuthServerResourceIdentifier+":"+builtin.ManageAccountPermissionIdentifier)
	require.Equal(t, http.StatusOK, status, "%v", body)
	accessToken, ok := body["access_token"].(string)
	require.True(t, ok)
	assert.Equal(t, "urn:goiabada:level1", claimString(t, accessToken, "acr"))

	// Tier 2a admits the TFP ROPC token.
	sessResp := makeAPIRequest(t, http.MethodGet, appConfig.AuthServer.BaseURL+"/api/v1/account/sessions", accessToken, nil)
	_ = sessResp.Body.Close()
	assert.Equal(t, http.StatusOK, sessResp.StatusCode)

	// Tier 2b refuses level1 ROPC token with 401 INSUFFICIENT_USER_AUTHENTICATION.
	pwdResp := makeAPIRequest(t, http.MethodPut, appConfig.AuthServer.BaseURL+"/api/v1/account/password", accessToken,
		api.UpdateAccountPasswordRequest{NewPassword: fake.Password(20)})
	assertAPIStepUpRefusal(t, pwdResp)
	assertStepUpRefusal(t, getAccountExport(t, accessToken, ""))
}

func TestAPIAccountTiers_ManageAccountConsentExemptionAndRefreshAfterToggleOff(t *testing.T) {
	ctx := context.Background()
	adminToken, _ := createAdminClientWithToken(t)

	t.Run("confidential TFP skips manage-account consent and toggling off invalidates refresh until consented", func(t *testing.T) {
		user := consoleSignInUser(t, "en")
		client, secret, redirectURI := createTrustedFirstPartyClient(t, false)
		scope := "openid " + builtin.AuthServerResourceIdentifier + ":" + builtin.ManageAccountPermissionIdentifier

		// Sign in without any stored UserConsent -> no consent screen shown, no UserConsent written.
		tokens := trustedFirstPartyAccountTokenResponseWithClient(t, client, secret, redirectURI, user, deletionUserPassword, scope)
		refreshTok, ok := tokens["refresh_token"].(string)
		require.True(t, ok, "refresh token issued: %v", tokens)

		storedConsent, err := database.GetConsentByUserIDAndClientID(ctx, nil, user.ID, client.ID)
		require.NoError(t, err)
		assert.Nil(t, storedConsent, "confidential TFP client skips mandatory manage-account consent")

		// Refresh works while TrustedFirstParty is on.
		st1, b1 := postRefreshTokenRequest(t, client.ClientIdentifier, secret, refreshTok)
		require.Equal(t, http.StatusOK, st1, "%v", b1)
		nextRefresh, ok := b1["refresh_token"].(string)
		require.True(t, ok)

		// Toggle TrustedFirstParty off via Admin API.
		offResp, _ := sendAdmin(t, adminToken, http.MethodPut,
			"/api/v1/admin/clients/"+strconv.FormatInt(client.ID, 10)+"/trusted-first-party",
			api.UpdateClientTrustedFirstPartyRequest{TrustedFirstParty: boolPtr(false)})
		_ = offResp.Body.Close()
		require.Equal(t, http.StatusOK, offResp.StatusCode)

		// Refreshing for authserver:manage-account now fails with invalid_grant because consent is owed.
		st2, b2 := postRefreshTokenRequest(t, client.ClientIdentifier, secret, nextRefresh)
		assertRefusedAsInvalidGrant(t, st2, b2, "refresh renewing manage-account after TFP toggled off without consent")

		// Once the user grants consent, refreshing succeeds again.
		require.NoError(t, database.CreateUserConsent(ctx, nil, &record.UserConsent{
			UserID: user.ID, ClientID: client.ID, Scope: scope,
		}))
		st3, b3 := postRefreshTokenRequest(t, client.ClientIdentifier, secret, nextRefresh)
		require.Equal(t, http.StatusOK, st3, "refresh succeeds once consent is stored: %v", b3)
	})

	t.Run("public TFP client still owes mandatory manage-account consent", func(t *testing.T) {
		user := consoleSignInUser(t, "en")
		pubClient, _, redirectURI := createTrustedFirstPartyClient(t, true)
		browser := createHTTPClient(t)
		state := fake.LetterN(16)
		scope := "openid " + builtin.AuthServerResourceIdentifier + ":" + builtin.ManageAccountPermissionIdentifier

		resp, err := browser.Get(appConfig.AuthServer.BaseURL + "/auth/authorize?" + url.Values{
			"client_id":             {pubClient.ClientIdentifier},
			"redirect_uri":          {redirectURI},
			"response_type":         {"code"},
			"code_challenge_method": {"S256"},
			"code_challenge":        {oauth.GeneratePKCECodeChallenge(testCodeVerifier)},
			"state":                 {state},
			"nonce":                 {fake.LetterN(16)},
			"scope":                 {scope},
		}.Encode())
		require.NoError(t, err)
		loc := assertRedirect(t, resp, "/auth/level1")
		_ = resp.Body.Close()
		resp = loadPage(t, browser, loc)
		loc = assertRedirect(t, resp, "/auth/pwd")
		_ = resp.Body.Close()
		pwdPage := loadPage(t, browser, loc)
		resp = authenticateWithPassword(t, browser, loc, pwdPage, user.Email, deletionUserPassword)
		_ = pwdPage.Body.Close()
		loc = assertRedirect(t, resp, "/auth/level1completed")
		_ = resp.Body.Close()
		resp = loadPage(t, browser, loc)
		for strings.Contains(resp.Header.Get("Location"), "/auth/level2") {
			loc = resp.Header.Get("Location")
			_ = resp.Body.Close()
			resp = loadPage(t, browser, loc)
		}
		loc = assertRedirect(t, resp, "/auth/completed")
		_ = resp.Body.Close()
		resp = loadPage(t, browser, loc)
		consentLoc := assertRedirect(t, resp, "/auth/consent")
		_ = resp.Body.Close()

		consentPage := loadPage(t, browser, consentLoc)
		defer func() { _ = consentPage.Body.Close() }()
		require.Equal(t, http.StatusOK, consentPage.StatusCode)
		assert.Equal(t, []string{"openid", "authserver:manage-account"}, scopesOnScreen(t, consentPage))
	})
}

func TestAPIAccountTiers_AdminTargetCeilingOnTrustedFirstParty(t *testing.T) {
	manageToken, _ := createAdminClientWithToken(t)
	manageClientsToken, manageClientsClient := createClientWithGranularScope(t, builtin.ManageClientsPermissionIdentifier)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, manageClientsClient.ID) })

	ordinary := &record.Client{
		ClientIdentifier:         "ceiling-tfp-" + fake.LetterN(8),
		Enabled:                  true,
		IsPublic:                 true,
		AuthorizationCodeEnabled: true,
		DefaultACRLevel:          record.ACRLevel2Optional,
	}
	require.NoError(t, database.CreateClient(context.Background(), nil, ordinary))
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, ordinary.ID) })
	idStr := strconv.FormatInt(ordinary.ID, 10)

	// manage-clients cannot toggle TrustedFirstParty, and GET reports switchTrustedFirstParty: false.
	getMC := makeAPIRequest(t, http.MethodGet, appConfig.AuthServer.BaseURL+"/api/v1/admin/clients/"+idStr, manageClientsToken, nil)
	var getMCResp api.GetClientResponse
	require.NoError(t, json.NewDecoder(getMC.Body).Decode(&getMCResp))
	_ = getMC.Body.Close()
	require.Equal(t, http.StatusOK, getMC.StatusCode)
	assert.False(t, getMCResp.CallerCan.SwitchTrustedFirstParty)

	toggleMC, _ := sendAdmin(t, manageClientsToken, http.MethodPut,
		"/api/v1/admin/clients/"+idStr+"/trusted-first-party",
		api.UpdateClientTrustedFirstPartyRequest{TrustedFirstParty: boolPtr(true)})
	_ = toggleMC.Body.Close()
	assert.Equal(t, http.StatusForbidden, toggleMC.StatusCode)

	// Full authserver:manage sees switchTrustedFirstParty: true and can turn it on.
	getFull := makeAPIRequest(t, http.MethodGet, appConfig.AuthServer.BaseURL+"/api/v1/admin/clients/"+idStr, manageToken, nil)
	var getFullResp api.GetClientResponse
	require.NoError(t, json.NewDecoder(getFull.Body).Decode(&getFullResp))
	_ = getFull.Body.Close()
	require.Equal(t, http.StatusOK, getFull.StatusCode)
	assert.True(t, getFullResp.CallerCan.SwitchTrustedFirstParty)

	toggleFull, _ := sendAdmin(t, manageToken, http.MethodPut,
		"/api/v1/admin/clients/"+idStr+"/trusted-first-party",
		api.UpdateClientTrustedFirstPartyRequest{TrustedFirstParty: boolPtr(true)})
	_ = toggleFull.Body.Close()
	require.Equal(t, http.StatusOK, toggleFull.StatusCode)

	// Once TrustedFirstParty is on, manage-clients sees callerCan.change == false and hits the
	// target ceiling (403 MANAGE_SCOPE_REQUIRED) when trying to edit it.
	getMCAfter := makeAPIRequest(t, http.MethodGet, appConfig.AuthServer.BaseURL+"/api/v1/admin/clients/"+idStr, manageClientsToken, nil)
	var getMCAfterResp api.GetClientResponse
	require.NoError(t, json.NewDecoder(getMCAfter.Body).Decode(&getMCAfterResp))
	_ = getMCAfter.Body.Close()
	require.Equal(t, http.StatusOK, getMCAfter.StatusCode)
	assert.False(t, getMCAfterResp.CallerCan.Change)

	editMC, _ := sendAdmin(t, manageClientsToken, http.MethodPut,
		"/api/v1/admin/clients/"+idStr,
		api.UpdateClientSettingsRequest{
			ClientIdentifier: ordinary.ClientIdentifier,
			Description:      "blocked by ceiling",
			Enabled:          true,
			DefaultACRLevel:  record.ACRLevel2Optional.String(),
			ExpectedSettings: expectedSettingsFromClient(ordinary),
		})
	editMCBody, _ := io.ReadAll(editMC.Body)
	_ = editMC.Body.Close()
	assert.Equal(t, http.StatusForbidden, editMC.StatusCode, string(editMCBody))
	assert.Contains(t, string(editMCBody), "MANAGE_SCOPE_REQUIRED")
}
