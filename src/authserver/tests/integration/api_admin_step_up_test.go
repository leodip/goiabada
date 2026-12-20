package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/otp/otptest"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func consoleAdminSignInClient(t *testing.T, permIdentifiers ...string) signInClient {
	t.Helper()
	client := consoleSignInClient(t)
	scopes := make([]string, 0, 1+len(permIdentifiers))
	scopes = append(scopes, "openid")
	for _, perm := range permIdentifiers {
		scopes = append(scopes, builtin.AuthServerResourceIdentifier+":"+perm)
	}
	client.scope = strings.Join(scopes, " ")
	return client
}

func grantAuthServerPermissions(t *testing.T, userID int64, permIdentifiers ...string) {
	t.Helper()
	ctx := context.Background()
	for _, ident := range permIdentifiers {
		permID := authServerPermissionID(t, ident)
		require.NoError(t, database.CreateUserPermission(ctx, nil, &record.UserPermission{
			UserID:       userID,
			PermissionID: permID,
		}))
	}
}

func assertNoAuditEventForRequest(t *testing.T, readerToken, eventType, requestID string) {
	t.Helper()
	logs := requireAuditLogs(t, readerToken,
		"auditEvent="+url.QueryEscape(eventType)+"&requestId="+url.QueryEscape(requestID))
	assert.Empty(t, logs.AuditLogs, "expected no %s audit event for request %s", eventType, requestID)
}

// TestAPIAdmin_StepUpEnforcement proves end-to-end Admin API step-up enforcement on the real HTTP
// server, router, token signer, and database (#1171 decision 4):
//   - authorized direct self-targeted admin change (with real prompt=login + OTP recovery);
//   - support action for another user;
//   - ability-before-step-up and step-up-before-target-ceiling for an insufficient administrator;
//   - indirect grants (user permissions, group membership, role permissions, client administrative
//     scopes, and general settings);
//   - both sensitive reads (client secret and user export);
//   - pure preview exceptions and ordinary reads staying open under remembered_browser;
//   - machine client_credentials grants passing protected writes and sensitive reads;
//   - #1168's remember-browser policy PUT and ordinary GET exercised from independent route
//     evidence whenever registered.
func TestAPIAdmin_StepUpEnforcement(t *testing.T) {
	requireDatabaseAuditLogs(t)
	ctx := context.Background()
	auditReaderToken, _ := createAdminClientWithToken(t)
	changeSettings(t, func(s *record.Settings) { s.AdminVerification = record.AdminSelective })

	t.Run("default trusts remembered grants for routine work and audited secret reads", func(t *testing.T) {
		changeSettings(t, func(s *record.Settings) { s.AdminVerification = record.AdminTrust })
		user := consoleSignInUser(t, "en")
		grantAuthServerPermissions(t, user.ID, builtin.ManagePermissionIdentifier)
		token, _ := issueRememberedBrowserGrant(t, createHTTPClient(t), consoleAdminSignInClient(t, builtin.ManagePermissionIdentifier), user, nil)
		target := newTargetClient(t)
		path := fmt.Sprintf("/api/v1/admin/clients/%d/secret", target.clientID)
		resp, id := sendAdmin(t, token, http.MethodGet, path, nil)
		defer func() { _ = resp.Body.Close() }()
		require.Equal(t, http.StatusOK, resp.StatusCode)
		require.Len(t, auditRows(t, auditReaderToken, audit.EventViewedClientSecret, id), 1)
		resp2, _ := sendAdmin(t, token, http.MethodPut, fmt.Sprintf("/api/v1/admin/users/%d/profile", user.ID), api.UpdateUserProfileRequest{Username: user.Username, GivenName: "Updated"})
		_ = resp2.Body.Close()
		require.Equal(t, http.StatusOK, resp2.StatusCode)
		for _, action := range []string{"password", "otp", "email"} {
			refusal, _ := sendAdmin(t, token, http.MethodPut, fmt.Sprintf("/api/v1/admin/users/%d/%s", user.ID, action), nil)
			require.Equal(t, http.StatusForbidden, refusal.StatusCode)
			require.Equal(t, "SELF_CHANGE_REQUIRES_ACCOUNT", errorCodeOf(t, refusal))
		}
		self, _ := sendAdmin(t, token, http.MethodPost, fmt.Sprintf("/api/v1/admin/users/%d/email/verification-code", user.ID), nil)
		require.Equal(t, http.StatusForbidden, self.StatusCode)
		require.Equal(t, "SELF_CHANGE_REQUIRES_ACCOUNT", errorCodeOf(t, self))
	})

	t.Run("authorized direct self-targeted admin change", func(t *testing.T) {
		changeSettings(t, func(s *record.Settings) { s.AdminVerification = record.AdminVerifyAtEntry })
		adminUser := consoleSignInUser(t, "en")
		grantAuthServerPermissions(t, adminUser.ID, builtin.ManagePermissionIdentifier)

		// Give the admin an authenticator so we prove real prompt=login + OTP step-up on the same
		// live browser session without hitting TOTP step replay.
		secret := giveAuthenticator(t, adminUser)

		adminClient := consoleAdminSignInClient(t, builtin.ManagePermissionIdentifier)
		browser := createHTTPClient(t)
		markedToken, _ := issueRememberedBrowserGrant(t, browser, adminClient, adminUser,
			func() string { return otptest.PreviousStepCode(t, secret) })

		origGivenName := adminUser.GivenName
		newGivenName := "SelfEdited-" + fake.LetterN(6)
		path := fmt.Sprintf("/api/v1/admin/users/%d/profile", adminUser.ID)

		resp, reqID := sendAdmin(t, markedToken, http.MethodPut, path, api.UpdateUserProfileRequest{
			Username:  adminUser.Username,
			GivenName: newGivenName,
		})
		assertAPIStepUpRefusal(t, resp)

		stored, err := database.GetUserByID(ctx, nil, adminUser.ID)
		require.NoError(t, err)
		assert.Equal(t, origGivenName, stored.GivenName, "self-targeted admin write must not mutate before step-up")
		assertNoAuditEventForRequest(t, auditReaderToken, audit.EventUpdatedUserProfile, reqID)

		// Step up with prompt=login + acr_values=urn:goiabada:level2_optional on the same browser.
		fresh := signInOn(t, browser, adminClient, adminUser,
			func() string { return otptest.Code(t, secret, time.Now()) },
			url.Values{
				"prompt":     {"login"},
				"acr_values": {record.ACRLevel2Optional.String()},
			})
		require.True(t, fresh.askedPassword)
		require.True(t, fresh.askedCode)

		okResp, _ := sendAdmin(t, fresh.accessToken(t), http.MethodPut, path, api.UpdateUserProfileRequest{
			Username:  adminUser.Username,
			GivenName: newGivenName,
		})
		defer func() { _ = okResp.Body.Close() }()
		require.Equal(t, http.StatusOK, okResp.StatusCode)

		after, err := database.GetUserByID(ctx, nil, adminUser.ID)
		require.NoError(t, err)
		assert.Equal(t, newGivenName, after.GivenName)
	})

	t.Run("support action for another user", func(t *testing.T) {
		changeSettings(t, func(s *record.Settings) { s.AdminVerification = record.AdminVerifyAtEntry })
		supportUser := consoleSignInUser(t, "en")
		grantAuthServerPermissions(t, supportUser.ID, builtin.SupportUsersPermissionIdentifier)
		targetUser := consoleSignInUser(t, "en")

		supportClient := consoleAdminSignInClient(t, builtin.SupportUsersPermissionIdentifier)
		markedToken, _ := issueRememberedBrowserGrant(t, createHTTPClient(t), supportClient, supportUser, nil)

		// The extra ability for annotated searches takes precedence over entry verification.
		for _, mark := range []string{"annotateGroupMembership", "annotatePermissionId"} {
			search, _ := sendAdmin(t, markedToken, http.MethodGet, "/api/v1/admin/users/search?"+mark+"=1", nil)
			require.Equal(t, http.StatusForbidden, search.StatusCode)
			assert.Equal(t, "INSUFFICIENT_SCOPE", errorCodeOf(t, search))
		}

		path := fmt.Sprintf("/api/v1/admin/users/%d/enabled", targetUser.ID)
		resp, _ := sendAdmin(t, markedToken, http.MethodPut, path, api.UpdateUserEnabledRequest{Enabled: false})
		assertAPIStepUpRefusal(t, resp)

		stored, err := database.GetUserByID(ctx, nil, targetUser.ID)
		require.NoError(t, err)
		assert.True(t, stored.Enabled, "target user must remain enabled after marked refusal")

		fresh := signInOn(t, createHTTPClient(t), supportClient, supportUser, nil, url.Values{
			"prompt":     {"login"},
			"acr_values": {record.ACRLevel2Optional.String()},
		})
		okResp, _ := sendAdmin(t, fresh.accessToken(t), http.MethodPut, path, api.UpdateUserEnabledRequest{Enabled: false})
		defer func() { _ = okResp.Body.Close() }()
		require.Equal(t, http.StatusOK, okResp.StatusCode)

		after, err := database.GetUserByID(ctx, nil, targetUser.ID)
		require.NoError(t, err)
		assert.False(t, after.Enabled)
	})

	t.Run("ability before step-up and continuing target ceiling for insufficient administrator", func(t *testing.T) {
		changeSettings(t, func(s *record.Settings) { s.AdminVerification = record.AdminVerifyAtEntry })
		// 1. Under-scoped caller with remembered_browser gets 403 INSUFFICIENT_SCOPE first.
		readOnlyUser := consoleSignInUser(t, "en")
		grantAuthServerPermissions(t, readOnlyUser.ID, builtin.AdminReadPermissionIdentifier)
		ordinaryTarget := consoleSignInUser(t, "en")

		readOnlyClient := consoleAdminSignInClient(t, builtin.AdminReadPermissionIdentifier)
		markedReadToken, _ := issueRememberedBrowserGrant(t, createHTTPClient(t), readOnlyClient, readOnlyUser, nil)

		underScopedResp, _ := sendAdmin(t, markedReadToken, http.MethodPut,
			fmt.Sprintf("/api/v1/admin/users/%d/profile", ordinaryTarget.ID),
			api.UpdateUserProfileRequest{Username: ordinaryTarget.Username, GivenName: "ShouldFailScope"})
		assert.Equal(t, http.StatusForbidden, underScopedResp.StatusCode)
		assert.Equal(t, "INSUFFICIENT_SCOPE", errorCodeOf(t, underScopedResp))

		// 2. Scope-qualified caller (manage-users, not manage) targeting an administrator faces
		//    step-up first under remembered_browser, then still hits 403 MANAGE_SCOPE_REQUIRED
		//    after fresh unmarked proof.
		userAdmin := consoleSignInUser(t, "en")
		grantAuthServerPermissions(t, userAdmin.ID, builtin.ManageUsersPermissionIdentifier)
		adminTarget := consoleSignInUser(t, "en")
		grantAuthServerPermissions(t, adminTarget.ID, builtin.AdminReadPermissionIdentifier)

		userAdminClient := consoleAdminSignInClient(t, builtin.ManageUsersPermissionIdentifier)
		markedUserAdminToken, _ := issueRememberedBrowserGrant(t, createHTTPClient(t), userAdminClient, userAdmin, nil)

		targetPath := fmt.Sprintf("/api/v1/admin/users/%d/profile", adminTarget.ID)
		origGiven := adminTarget.GivenName
		markedResp, markedReqID := sendAdmin(t, markedUserAdminToken, http.MethodPut, targetPath,
			api.UpdateUserProfileRequest{Username: adminTarget.Username, GivenName: "BlockedAdminEdit"})
		assertAPIStepUpRefusal(t, markedResp)
		assert.Empty(t, refusalRows(t, auditReaderToken, markedReqID),
			"step-up refusal runs ahead of target ceiling so no administrator_change_refused is recorded")

		fresh := signInOn(t, createHTTPClient(t), userAdminClient, userAdmin, nil, url.Values{
			"prompt":     {"login"},
			"acr_values": {record.ACRLevel2Optional.String()},
		})
		ceilingResp, ceilingReqID := sendAdmin(t, fresh.accessToken(t), http.MethodPut, targetPath,
			api.UpdateUserProfileRequest{Username: adminTarget.Username, GivenName: "BlockedAdminEdit"})
		assert.Equal(t, http.StatusForbidden, ceilingResp.StatusCode)
		assert.Equal(t, "MANAGE_SCOPE_REQUIRED", errorCodeOf(t, ceilingResp))
		assert.Len(t, refusalRows(t, auditReaderToken, ceilingReqID), 1,
			"target ceiling must still refuse the replacement grant and audit administrator_change_refused")

		storedTarget, err := database.GetUserByID(ctx, nil, adminTarget.ID)
		require.NoError(t, err)
		assert.Equal(t, origGiven, storedTarget.GivenName)
	})

	t.Run("selective allows routine changes and checks the administrator being reset", func(t *testing.T) {
		actor := consoleSignInUser(t, "en")
		grantAuthServerPermissions(t, actor.ID, builtin.ManagePermissionIdentifier)
		token, _ := issueRememberedBrowserGrant(t, createHTTPClient(t), consoleAdminSignInClient(t, builtin.ManagePermissionIdentifier), actor, nil)
		target := consoleSignInUser(t, "en")
		giveAuthenticator(t, target)
		path := fmt.Sprintf("/api/v1/admin/users/%d", target.ID)
		checkHint := func(want bool) {
			resp, _ := sendAdmin(t, token, http.MethodGet, path, nil)
			defer func() { _ = resp.Body.Close() }()
			require.Equal(t, http.StatusOK, resp.StatusCode)
			var result api.GetUserResponse
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&result))
			assert.Equal(t, want, result.CallerCan.CredentialVerificationRequired)
		}
		checkHint(false)
		// Ordinary email edits remain available. Promotion changes the check for
		// both an address change and a change to just its verification status.
		email := api.UpdateUserEmailRequest{Email: uniqueEmail("updated@account.test"), EmailVerified: true}
		ordinary, _ := sendAdmin(t, token, http.MethodPut, path+"/email", email)
		_ = ordinary.Body.Close()
		require.Equal(t, http.StatusOK, ordinary.StatusCode)
		grantAuthServerPermissions(t, target.ID, builtin.ManagePermissionIdentifier)
		checkHint(true)
		resp, _ := sendAdmin(t, token, http.MethodPut, path+"/profile", api.UpdateUserProfileRequest{Username: target.Username, GivenName: "Routine"})
		_ = resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)
		for route, body := range map[string]any{
			"password": api.UpdateUserPasswordRequest{NewPassword: "newSecurePassword123!"},
			"otp":      api.UpdateUserOTPRequest{Enabled: false},
			"email":    api.UpdateUserEmailRequest{Email: email.Email, EmailVerified: false},
		} {
			refused, _ := sendAdmin(t, token, http.MethodPut, path+"/"+route, body)
			assertSelectiveRefusal(t, refused)
		}
		codes, _ := sendAdmin(t, token, http.MethodDelete, path+"/recovery-codes", nil)
		assertSelectiveRefusal(t, codes)
		change := api.UpdateUserEmailRequest{Email: uniqueEmail("new@account.test")}
		refused, requestID := sendAdmin(t, token, http.MethodPut, path+"/email", change)
		assertSelectiveRefusal(t, refused)
		assertNoAuditEventForRequest(t, auditReaderToken, audit.EventUpdatedUserEmail, requestID)
		stored, err := database.GetUserByID(ctx, nil, target.ID)
		require.NoError(t, err)
		require.NotNil(t, stored)
		assert.Equal(t, email.Email, stored.Email)
		assert.True(t, stored.EmailVerified)

		fresh := signInOn(t, createHTTPClient(t), consoleAdminSignInClient(t, builtin.ManagePermissionIdentifier), actor, nil, url.Values{"prompt": {"login"}})
		saved, _ := sendAdmin(t, fresh.accessToken(t), http.MethodPut, path+"/email", change)
		_ = saved.Body.Close()
		require.Equal(t, http.StatusOK, saved.StatusCode)
		self, _ := sendAdmin(t, fresh.accessToken(t), http.MethodPut, fmt.Sprintf("/api/v1/admin/users/%d/email", actor.ID), email)
		require.Equal(t, http.StatusForbidden, self.StatusCode)
		assert.Equal(t, "SELF_CHANGE_REQUIRES_ACCOUNT", errorCodeOf(t, self))
		selfCodes, _ := sendAdmin(t, fresh.accessToken(t), http.MethodDelete, fmt.Sprintf("/api/v1/admin/users/%d/recovery-codes", actor.ID), nil)
		require.Equal(t, http.StatusForbidden, selfCodes.StatusCode)
		assert.Equal(t, "SELF_CHANGE_REQUIRES_ACCOUNT", errorCodeOf(t, selfCodes))
	})

	t.Run("selective protects administrator email verification code issuance", func(t *testing.T) {
		actor := consoleSignInUser(t, "en")
		grantAuthServerPermissions(t, actor.ID, builtin.ManagePermissionIdentifier)
		client := consoleAdminSignInClient(t, builtin.ManagePermissionIdentifier)
		token, _ := issueRememberedBrowserGrant(t, createHTTPClient(t), client, actor, nil)
		issue := func(token string, id int64) (*http.Response, string) {
			return sendAdmin(t, token, http.MethodPost, fmt.Sprintf("/api/v1/admin/users/%d/email/verification-code", id), nil)
		}
		ordinary, _ := issue(token, consoleSignInUser(t, "en").ID)
		_ = ordinary.Body.Close()
		require.Equal(t, http.StatusOK, ordinary.StatusCode)

		target := consoleSignInUser(t, "en")
		grantAuthServerPermissions(t, target.ID, builtin.ManagePermissionIdentifier)
		pending := uniqueEmail("pending@account.test")
		code, err := dataCipher.Encrypt("ABCD1234")
		require.NoError(t, err)
		saved, _, err := database.TryStorePendingEmailChange(ctx, nil, target.ID, target.Email, target.EmailVerified,
			target.PasswordHash, target.PendingEmail, nil, pending, code, time.Now().UTC())
		require.NoError(t, err)
		require.True(t, saved)

		refused, requestID := issue(token, target.ID)
		assertSelectiveRefusal(t, refused)
		assertNoAuditEventForRequest(t, auditReaderToken, audit.EventGeneratedEmailVerificationCode, requestID)
		stored, err := database.GetUserByID(ctx, nil, target.ID)
		require.NoError(t, err)
		require.NotNil(t, stored)
		assert.True(t, stored.EmailVerified)
		assert.Equal(t, pending, stored.PendingEmail.String)
		assert.Equal(t, code, stored.EmailVerificationCodeEncrypted)

		fresh := signInOn(t, createHTTPClient(t), client, actor, nil, url.Values{"prompt": {"login"}})
		issued, _ := issue(fresh.accessToken(t), target.ID)
		_ = issued.Body.Close()
		require.Equal(t, http.StatusOK, issued.StatusCode)
		self, _ := issue(fresh.accessToken(t), actor.ID)
		require.Equal(t, http.StatusForbidden, self.StatusCode)
		assert.Equal(t, "SELF_CHANGE_REQUIRES_ACCOUNT", errorCodeOf(t, self))
	})

	t.Run("selective distinguishes presentation and policy on the same client settings route", func(t *testing.T) {
		actor := consoleSignInUser(t, "en")
		grantAuthServerPermissions(t, actor.ID, builtin.ManagePermissionIdentifier)
		token, _ := issueRememberedBrowserGrant(t, createHTTPClient(t), consoleAdminSignInClient(t, builtin.ManagePermissionIdentifier), actor, nil)
		id := newTargetClient(t).clientID
		path := fmt.Sprintf("/api/v1/admin/clients/%d", id)
		current := expectedSettingsFromClientByID(t, id)
		update := api.UpdateClientSettingsRequest{
			ClientIdentifier: current.ClientIdentifier, Enabled: current.Enabled,
			ConsentRequired: current.ConsentRequired, Description: "New description", ExpectedSettings: current,
		}
		resp, _ := sendAdmin(t, token, http.MethodPut, path, update)
		_ = resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)
		update.ExpectedSettings = expectedSettingsFromClientByID(t, id)
		require.Equal(t, update.Description, update.ExpectedSettings.Description)
		update.ConsentRequired = !current.ConsentRequired
		refused, _ := sendAdmin(t, token, http.MethodPut, path, update)
		assertSelectiveRefusal(t, refused)
		assert.Equal(t, current.ConsentRequired, storedClient(t, id).ConsentRequired)
	})

	t.Run("indirect grants and settings writes", func(t *testing.T) {
		adminUser := consoleSignInUser(t, "en")
		grantAuthServerPermissions(t, adminUser.ID, builtin.ManagePermissionIdentifier)
		adminClient := consoleAdminSignInClient(t, builtin.ManagePermissionIdentifier)

		markedToken, _ := issueRememberedBrowserGrant(t, createHTTPClient(t), adminClient, adminUser, nil)
		fresh := signInOn(t, createHTTPClient(t), adminClient, adminUser, nil, url.Values{
			"prompt":     {"login"},
			"acr_values": {record.ACRLevel2Optional.String()},
		})
		freshToken := fresh.accessToken(t)

		// Create a custom resource + permission, ordinary user, ordinary group, ordinary role, and target client.
		res := createResource(t)
		perm := &record.Permission{
			ResourceID:           res.ID,
			PermissionIdentifier: "stepup-perm-" + strings.ToLower(fake.LetterN(6)),
			Description:          "Step-up test permission",
		}
		require.NoError(t, database.CreatePermission(ctx, nil, perm))
		t.Cleanup(func() { _ = database.DeletePermission(ctx, nil, perm.ID) })

		targetUser := consoleSignInUser(t, "en")
		manageAccountID := authServerPermissionID(t, builtin.ManageAccountPermissionIdentifier)
		groupID := newGroupHolding(t)

		role := &record.Role{
			RoleIdentifier: "stepup-role-" + strings.ToLower(fake.LetterN(6)),
			Description:    "Step-up test role",
		}
		require.NoError(t, database.CreateRole(ctx, nil, role))
		t.Cleanup(func() { _ = database.DeleteRole(ctx, nil, role.ID) })

		targetClient := newTargetClient(t)

		// 1. PUT /api/v1/admin/users/{id}/permissions
		userPermsPath := fmt.Sprintf("/api/v1/admin/users/%d/permissions", targetUser.ID)
		userPermsBody := api.UpdateUserPermissionsRequest{
			PermissionIDs:         []int64{manageAccountID, perm.ID},
			ExpectedPermissionIDs: []int64{manageAccountID},
		}
		resp, _ := sendAdmin(t, markedToken, http.MethodPut, userPermsPath, userPermsBody)
		assertSelectiveRefusal(t, resp)
		permsBefore, err := database.GetUserPermissionsByUserID(ctx, nil, targetUser.ID)
		require.NoError(t, err)
		assert.Len(t, permsBefore, 1, "user permissions unchanged after marked refusal")

		okResp, _ := sendAdmin(t, freshToken, http.MethodPut, userPermsPath, userPermsBody)
		require.Equal(t, http.StatusOK, okResp.StatusCode)
		_ = okResp.Body.Close()
		permsAfter, err := database.GetUserPermissionsByUserID(ctx, nil, targetUser.ID)
		require.NoError(t, err)
		assert.Len(t, permsAfter, 2)

		// 2. POST /api/v1/admin/groups/{id}/members
		groupMembersPath := fmt.Sprintf("/api/v1/admin/groups/%d/members", groupID)
		addMemberBody := api.AddGroupMemberRequest{UserID: targetUser.ID}
		resp, _ = sendAdmin(t, markedToken, http.MethodPost, groupMembersPath, addMemberBody)
		assertSelectiveRefusal(t, resp)
		ugBefore, err := database.GetUserGroupByUserIDAndGroupID(ctx, nil, targetUser.ID, groupID)
		require.NoError(t, err)
		assert.Nil(t, ugBefore, "group membership unchanged after marked refusal")

		okResp, _ = sendAdmin(t, freshToken, http.MethodPost, groupMembersPath, addMemberBody)
		require.Equal(t, http.StatusCreated, okResp.StatusCode)
		_ = okResp.Body.Close()
		ugAfter, err := database.GetUserGroupByUserIDAndGroupID(ctx, nil, targetUser.ID, groupID)
		require.NoError(t, err)
		assert.NotNil(t, ugAfter)

		// 3. PUT /api/v1/admin/roles/{id}/permissions
		rolePermsPath := fmt.Sprintf("/api/v1/admin/roles/%d/permissions", role.ID)
		rolePermsBody := api.UpdateRolePermissionsRequest{
			PermissionIDs:         []int64{perm.ID},
			ExpectedPermissionIDs: []int64{},
			ExpectedUserCount:     intPtr(0),
			ExpectedGroupCount:    intPtr(0),
			ExpectedClientCount:   intPtr(0),
		}
		resp, _ = sendAdmin(t, markedToken, http.MethodPut, rolePermsPath, rolePermsBody)
		assertSelectiveRefusal(t, resp)
		rpBefore, err := database.GetRolePermissionsByRoleID(ctx, nil, role.ID)
		require.NoError(t, err)
		assert.Empty(t, rpBefore, "role permissions unchanged after marked refusal")

		okResp, _ = sendAdmin(t, freshToken, http.MethodPut, rolePermsPath, rolePermsBody)
		require.Equal(t, http.StatusOK, okResp.StatusCode)
		_ = okResp.Body.Close()
		rpAfter, err := database.GetRolePermissionsByRoleID(ctx, nil, role.ID)
		require.NoError(t, err)
		assert.Len(t, rpAfter, 1)

		// 4. PUT /api/v1/admin/clients/{id}/administrative-scopes
		adminScopesPath := fmt.Sprintf("/api/v1/admin/clients/%d/administrative-scopes", targetClient.clientID)
		resp, _ = sendAdmin(t, markedToken, http.MethodPut, adminScopesPath, map[string]any{"allowed": true})
		assertSelectiveRefusal(t, resp)
		assert.False(t, storedClient(t, targetClient.clientID).AdministrativeScopesAllowed)

		okResp, _ = sendAdmin(t, freshToken, http.MethodPut, adminScopesPath, map[string]any{"allowed": true})
		require.Equal(t, http.StatusOK, okResp.StatusCode)
		_ = okResp.Body.Close()
		assert.True(t, storedClient(t, targetClient.clientID).AdministrativeScopesAllowed)

		// 5. PUT /api/v1/admin/settings/general (restores shared settings row in cleanup)
		origSettings, err := database.GetSettingsByID(ctx, nil, 1)
		require.NoError(t, err)
		t.Cleanup(func() {
			_ = database.UpdateSettings(context.Background(), nil, origSettings)
		})

		newAppName := "Goiabada-StepUp-" + fake.LetterN(5)
		generalBody := api.UpdateSettingsGeneralRequest{
			AppName:                 newAppName,
			Issuer:                  origSettings.Issuer,
			SelfRegistrationEnabled: origSettings.SelfRegistrationEnabled,
			SelfRegistrationRequiresEmailVerification: origSettings.SelfRegistrationRequiresEmailVerification,
			DynamicClientRegistrationEnabled:          origSettings.DynamicClientRegistrationEnabled,
			PasswordPolicy:                            origSettings.PasswordPolicy.String(),
			PKCERequired:                              origSettings.PKCERequired,
			ImplicitFlowEnabled:                       origSettings.ImplicitFlowEnabled,
			ResourceOwnerPasswordCredentialsEnabled:   origSettings.ResourceOwnerPasswordCredentialsEnabled,
			AccountDeletionEnabled:                    &origSettings.AccountDeletionEnabled,
			AccountHubEnabled:                         &origSettings.AccountHubEnabled,
		}
		resp, _ = sendAdmin(t, markedToken, http.MethodPut, "/api/v1/admin/settings/general", generalBody)
		assertSelectiveRefusal(t, resp)
		afterMarkedSettings, err := database.GetSettingsByID(ctx, nil, 1)
		require.NoError(t, err)
		assert.Equal(t, origSettings.AppName, afterMarkedSettings.AppName, "settings must not change on marked refusal")

		okResp, _ = sendAdmin(t, freshToken, http.MethodPut, "/api/v1/admin/settings/general", generalBody)
		require.Equal(t, http.StatusOK, okResp.StatusCode)
		_ = okResp.Body.Close()
		afterFreshSettings, err := database.GetSettingsByID(ctx, nil, 1)
		require.NoError(t, err)
		assert.Equal(t, newAppName, afterFreshSettings.AppName)
	})

	t.Run("sensitive reads: client secret and user export", func(t *testing.T) {
		manageUser := consoleSignInUser(t, "en")
		grantAuthServerPermissions(t, manageUser.ID, builtin.ManagePermissionIdentifier)
		manageClient := consoleAdminSignInClient(t, builtin.ManagePermissionIdentifier)

		clientAdmin := consoleSignInUser(t, "en")
		grantAuthServerPermissions(t, clientAdmin.ID, builtin.ManageClientsPermissionIdentifier)
		clientAdminApp := consoleAdminSignInClient(t, builtin.ManageClientsPermissionIdentifier)

		readOnlyUser := consoleSignInUser(t, "en")
		grantAuthServerPermissions(t, readOnlyUser.ID, builtin.AdminReadPermissionIdentifier)
		readOnlyApp := consoleAdminSignInClient(t, builtin.AdminReadPermissionIdentifier)

		ordinaryClient := newTargetClient(t)
		adminTargetClient := newTargetClient(t, authServerPermissionID(t, builtin.ManageUsersPermissionIdentifier))
		exportTarget := consoleSignInUser(t, "en")

		markedManageToken, _ := issueRememberedBrowserGrant(t, createHTTPClient(t), manageClient, manageUser, nil)
		freshManage := signInOn(t, createHTTPClient(t), manageClient, manageUser, nil, url.Values{
			"prompt":     {"login"},
			"acr_values": {record.ACRLevel2Optional.String()},
		})

		markedReadOnlyToken, _ := issueRememberedBrowserGrant(t, createHTTPClient(t), readOnlyApp, readOnlyUser, nil)

		// GET /api/v1/admin/clients/{id}/secret
		secretPath := fmt.Sprintf("/api/v1/admin/clients/%d/secret", ordinaryClient.clientID)

		// Under-scoped remembered_browser token gets 403 INSUFFICIENT_SCOPE first.
		readOnlySecretResp, _ := sendAdmin(t, markedReadOnlyToken, http.MethodGet, secretPath, nil)
		assert.Equal(t, http.StatusForbidden, readOnlySecretResp.StatusCode)
		assert.Equal(t, "INSUFFICIENT_SCOPE", errorCodeOf(t, readOnlySecretResp))

		// Scoped remembered_browser token gets 401 step-up, with no secret disclosed and no audit.
		markedSecretResp, markedSecretReqID := sendAdmin(t, markedManageToken, http.MethodGet, secretPath, nil)
		assertSelectiveRefusal(t, markedSecretResp)
		assertNoAuditEventForRequest(t, auditReaderToken, audit.EventViewedClientSecret, markedSecretReqID)

		// Insufficient administrator (manage-clients) on an admin client: step-up first, then target ceiling.
		adminClientSecretPath := fmt.Sprintf("/api/v1/admin/clients/%d/secret", adminTargetClient.clientID)
		markedClientAdminToken, _ := issueRememberedBrowserGrant(t, createHTTPClient(t), clientAdminApp, clientAdmin, nil)
		resp, reqID := sendAdmin(t, markedClientAdminToken, http.MethodGet, adminClientSecretPath, nil)
		assertSelectiveRefusal(t, resp)
		assert.Empty(t, refusalRows(t, auditReaderToken, reqID))

		freshClientAdmin := signInOn(t, createHTTPClient(t), clientAdminApp, clientAdmin, nil, url.Values{
			"prompt":     {"login"},
			"acr_values": {record.ACRLevel2Optional.String()},
		})
		ceilingResp, ceilingReqID := sendAdmin(t, freshClientAdmin.accessToken(t), http.MethodGet, adminClientSecretPath, nil)
		assert.Equal(t, http.StatusForbidden, ceilingResp.StatusCode)
		assert.Equal(t, "MANAGE_SCOPE_REQUIRED", errorCodeOf(t, ceilingResp))
		assert.Len(t, refusalRows(t, auditReaderToken, ceilingReqID), 1)

		// Fresh unmarked authserver:manage grant discloses the client secret.
		okSecretResp, _ := sendAdmin(t, freshManage.accessToken(t), http.MethodGet, secretPath, nil)
		defer func() { _ = okSecretResp.Body.Close() }()
		require.Equal(t, http.StatusOK, okSecretResp.StatusCode)
		var secretBody map[string]any
		require.NoError(t, json.NewDecoder(okSecretResp.Body).Decode(&secretBody))
		assert.NotEmpty(t, secretBody["clientSecret"])

		// GET /api/v1/admin/users/{id}/export
		exportPath := fmt.Sprintf("/api/v1/admin/users/%d/export", exportTarget.ID)
		markedExportResp, markedExportReqID := sendAdmin(t, markedManageToken, http.MethodGet, exportPath, nil)
		assertSelectiveRefusal(t, markedExportResp)
		assertNoAuditEventForRequest(t, auditReaderToken, audit.EventExportedUserData, markedExportReqID)

		// admin-read with remembered_browser is also challenged.
		markedReadExportResp, _ := sendAdmin(t, markedReadOnlyToken, http.MethodGet, exportPath, nil)
		assertSelectiveRefusal(t, markedReadExportResp)

		// Fresh unmarked grant downloads the user export.
		okExportResp, _ := sendAdmin(t, freshManage.accessToken(t), http.MethodGet, exportPath, nil)
		defer func() { _ = okExportResp.Body.Close() }()
		require.Equal(t, http.StatusOK, okExportResp.StatusCode)
		exportBytes, err := io.ReadAll(okExportResp.Body)
		require.NoError(t, err)
		assert.Contains(t, string(exportBytes), exportTarget.Email)

		// The window cannot outlive its session, even on a previously authorized client.
		grant := freshManage.accessToken(t)
		session, err := database.GetUserSessionBySessionIdentifier(ctx, nil, extractSidClaim(t, grant))
		require.NoError(t, err)
		require.NotNil(t, session)
		require.NoError(t, database.DeleteUserSession(ctx, nil, session.ID))
		ended, requestID := sendAdmin(t, grant, http.MethodGet, secretPath, nil)
		require.Equal(t, http.StatusUnauthorized, ended.StatusCode)
		assert.Equal(t, "INVALID_TOKEN", errorCodeOf(t, ended))
		assertNoAuditEventForRequest(t, auditReaderToken, audit.EventViewedClientSecret, requestID)
	})

	t.Run("preview exceptions and ordinary reads stay open under remembered_browser", func(t *testing.T) {
		adminUser := consoleSignInUser(t, "en")
		grantAuthServerPermissions(t, adminUser.ID,
			builtin.ManageLegalDocumentsPermissionIdentifier,
			builtin.ReadSettingsPermissionIdentifier,
			builtin.AdminReadPermissionIdentifier,
		)
		adminClient := consoleAdminSignInClient(t,
			builtin.ManageLegalDocumentsPermissionIdentifier,
			builtin.ReadSettingsPermissionIdentifier,
			builtin.AdminReadPermissionIdentifier,
		)
		markedToken, _ := issueRememberedBrowserGrant(t, createHTTPClient(t), adminClient, adminUser, nil)

		// 1. POST /api/v1/admin/legal-documents/preview
		legalResp, _ := sendAdmin(t, markedToken, http.MethodPost, "/api/v1/admin/legal-documents/preview",
			api.PreviewLegalDocumentRequest{Markdown: "# Terms\n\nHello world."})
		defer func() { _ = legalResp.Body.Close() }()
		require.Equal(t, http.StatusOK, legalResp.StatusCode)

		// 2. POST /api/v1/admin/email-templates/{email}/{language}/preview
		emailResp, _ := sendAdmin(t, markedToken, http.MethodPost, "/api/v1/admin/email-templates/password_reset_link/en/preview",
			api.PreviewEmailTemplateRequest{
				Subject:     "Reset for {{app_name}}",
				ButtonLabel: "Reset",
				Body:        "Hi {{name}}, use {{link}} within {{expiry}}.\n\n{{button}}",
			})
		defer func() { _ = emailResp.Body.Close() }()
		require.Equal(t, http.StatusOK, emailResp.StatusCode)

		// 3. Ordinary reads stay open under remembered_browser.
		targetClient := newTargetClient(t)
		for _, readPath := range []string{
			fmt.Sprintf("/api/v1/admin/users/%d", adminUser.ID),
			fmt.Sprintf("/api/v1/admin/clients/%d", targetClient.clientID),
			"/api/v1/admin/settings/general",
		} {
			readResp, _ := sendAdmin(t, markedToken, http.MethodGet, readPath, nil)
			bodyBytes, err := io.ReadAll(readResp.Body)
			_ = readResp.Body.Close()
			require.NoError(t, err)
			assert.Equal(t, http.StatusOK, readResp.StatusCode, "GET %s body=%s", readPath, string(bodyBytes))
		}
	})

	t.Run("machine grants pass protected admin writes and sensitive reads", func(t *testing.T) {
		machineToken, _ := createAdminClientWithToken(t)
		targetUser := consoleSignInUser(t, "en")
		targetClient := newTargetClient(t)

		newName := "MachineUpdated-" + fake.LetterN(5)
		putResp, _ := sendAdmin(t, machineToken, http.MethodPut,
			fmt.Sprintf("/api/v1/admin/users/%d/profile", targetUser.ID),
			api.UpdateUserProfileRequest{Username: targetUser.Username, GivenName: newName})
		defer func() { _ = putResp.Body.Close() }()
		require.Equal(t, http.StatusOK, putResp.StatusCode)

		secretResp, _ := sendAdmin(t, machineToken, http.MethodGet,
			fmt.Sprintf("/api/v1/admin/clients/%d/secret", targetClient.clientID), nil)
		defer func() { _ = secretResp.Body.Close() }()
		require.Equal(t, http.StatusOK, secretResp.StatusCode)

		exportResp, _ := sendAdmin(t, machineToken, http.MethodGet,
			fmt.Sprintf("/api/v1/admin/users/%d/export", targetUser.ID), nil)
		defer func() { _ = exportResp.Body.Close() }()
		require.Equal(t, http.StatusOK, exportResp.StatusCode)
	})

	t.Run("remember-browser settings policy routes selected from independent OpenAPI route evidence", func(t *testing.T) {
		// Independent route evidence from the live served OpenAPI document: never check for the
		// guard or tolerate a failed request to decide inclusion (#1171 decision 4).
		specResp, err := createHTTPClient(t).Get(appConfig.AuthServer.BaseURL + "/openapi.yaml")
		require.NoError(t, err)
		defer func() { _ = specResp.Body.Close() }()
		require.Equal(t, http.StatusOK, specResp.StatusCode)
		rawSpec, err := io.ReadAll(specResp.Body)
		require.NoError(t, err)

		var doc struct {
			Paths map[string]map[string]any `yaml:"paths"`
		}
		require.NoError(t, yaml.Unmarshal(rawSpec, &doc))

		policyPath := "/api/v1/admin/settings/remember-browser"
		methods := doc.Paths[policyPath]
		_, hasGet := methods["get"]
		_, hasPut := methods["put"]
		require.Equal(t, hasGet, hasPut,
			"if either GET or PUT %s is registered, both must be registered", policyPath)

		if !hasGet {
			return
		}

		// Combined build (#1168 present): exercise the real GET and PUT, restoring settings in cleanup.
		origSettings, err := database.GetSettingsByID(ctx, nil, 1)
		require.NoError(t, err)
		t.Cleanup(func() {
			_ = database.UpdateSettings(context.Background(), nil, origSettings)
		})

		adminUser := consoleSignInUser(t, "en")
		grantAuthServerPermissions(t, adminUser.ID, builtin.ManagePermissionIdentifier)
		adminClient := consoleAdminSignInClient(t, builtin.ManagePermissionIdentifier)
		markedToken, _ := issueRememberedBrowserGrant(t, createHTTPClient(t), adminClient, adminUser, nil)

		// Ordinary GET still works under remembered_browser.
		getResp, _ := sendAdmin(t, markedToken, http.MethodGet, policyPath, nil)
		getBody, err := io.ReadAll(getResp.Body)
		_ = getResp.Body.Close()
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, getResp.StatusCode, "GET %s body=%s", policyPath, string(getBody))

		var beforeMap map[string]any
		require.NoError(t, json.Unmarshal(getBody, &beforeMap))

		// Build a mutated payload by flipping a boolean policy field when present.
		putPayload := make(map[string]any, len(beforeMap))
		for k, v := range beforeMap {
			putPayload[k] = v
		}
		for k, v := range beforeMap {
			if b, ok := v.(bool); ok {
				putPayload[k] = !b
				break
			}
		}

		// Real PUT challenges remembered_browser before making any change.
		putResp, _ := sendAdmin(t, markedToken, http.MethodPut, policyPath, putPayload)
		assertSelectiveRefusal(t, putResp)

		afterMarkedGet, _ := sendAdmin(t, markedToken, http.MethodGet, policyPath, nil)
		afterMarkedBody, err := io.ReadAll(afterMarkedGet.Body)
		_ = afterMarkedGet.Body.Close()
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, afterMarkedGet.StatusCode)
		assert.JSONEq(t, string(getBody), string(afterMarkedBody),
			"remember-browser policy must remain unchanged after marked PUT refusal")

		// Real PUT succeeds on an unmarked replacement grant.
		fresh := signInOn(t, createHTTPClient(t), adminClient, adminUser, nil, url.Values{
			"prompt":     {"login"},
			"acr_values": {record.ACRLevel2Optional.String()},
		})
		okPut, _ := sendAdmin(t, fresh.accessToken(t), http.MethodPut, policyPath, putPayload)
		okBody, err := io.ReadAll(okPut.Body)
		_ = okPut.Body.Close()
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, okPut.StatusCode, "unmarked PUT %s body=%s", policyPath, string(okBody))
	})

	t.Run("sign-in-methods settings PUT requires selective verification and succeeds after fresh sign-in", func(t *testing.T) {
		origSettings, err := database.GetSettingsByID(ctx, nil, 1)
		require.NoError(t, err)
		t.Cleanup(func() {
			_ = database.UpdateSettings(context.Background(), nil, origSettings)
		})

		policyPath := "/api/v1/admin/settings/sign-in-methods"
		adminUser := consoleSignInUser(t, "en")
		grantAuthServerPermissions(t, adminUser.ID, builtin.ManageSettingsPermissionIdentifier)
		adminClient := consoleAdminSignInClient(t, builtin.ManageSettingsPermissionIdentifier)
		markedToken, _ := issueRememberedBrowserGrant(t, createHTTPClient(t), adminClient, adminUser, nil)

		// Ordinary GET works under remembered_browser when policy is selective.
		getResp, _ := sendAdmin(t, markedToken, http.MethodGet, policyPath, nil)
		getBody, err := io.ReadAll(getResp.Body)
		_ = getResp.Body.Close()
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, getResp.StatusCode, "GET %s body=%s", policyPath, string(getBody))

		// PUT challenges remembered_browser with selective verification.
		putPayload := api.UpdateSettingsSignInMethodsRequest{
			Level1: []string{"pwd"},
			Level2: []string{"otp"},
		}
		putResp, _ := sendAdmin(t, markedToken, http.MethodPut, policyPath, putPayload)
		assertSelectiveRefusal(t, putResp)

		// Fresh unmarked sign-in satisfies selective verification and succeeds with manage-settings.
		fresh := signInOn(t, createHTTPClient(t), adminClient, adminUser, nil, url.Values{
			"prompt":     {"login"},
			"acr_values": {record.ACRLevel2Optional.String()},
		})
		okPut, _ := sendAdmin(t, fresh.accessToken(t), http.MethodPut, policyPath, putPayload)
		okBody, err := io.ReadAll(okPut.Body)
		_ = okPut.Body.Close()
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, okPut.StatusCode, "unmarked PUT %s body=%s", policyPath, string(okBody))
	})
}

func assertSelectiveRefusal(t *testing.T, resp *http.Response) {
	t.Helper()
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	assert.Equal(t, strings.Replace(stepUpChallenge, `max_age="300"`, `max_age="1799"`, 1), resp.Header.Get("WWW-Authenticate"))
	assert.Equal(t, "INSUFFICIENT_USER_AUTHENTICATION", errorCodeOf(t, resp))
}
