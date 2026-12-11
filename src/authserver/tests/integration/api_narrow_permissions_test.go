package integration

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestNarrowPermissions_EachOpensItsRoutesAndRefusesAdjacent exercises every one of the eleven
// narrow administrative permissions over HTTP with a real client_credentials token: one request it
// allows and one adjacent request refused 403 INSUFFICIENT_SCOPE (#1131).
func TestNarrowPermissions_EachOpensItsRoutesAndRefusesAdjacent(t *testing.T) {
	ctx := context.Background()
	baseURL := appConfig.AuthServer.BaseURL

	// Shared fixtures read or updated by the narrow-permission checks.
	ordinaryUser := &record.User{
		Subject:   fake.UUID(),
		Enabled:   true,
		Email:     fake.Email(),
		GivenName: "Ordinary",
	}
	require.NoError(t, database.CreateUser(ctx, nil, ordinaryUser))
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, ordinaryUser.ID) })

	ordinaryClient := &record.Client{
		ClientIdentifier: "narrow-target-client-" + fake.LetterN(8),
		Enabled:          true,
	}
	require.NoError(t, database.CreateClient(ctx, nil, ordinaryClient))
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, ordinaryClient.ID) })

	ordinaryRes := createResource(t)
	t.Cleanup(func() { _ = database.DeleteResource(context.Background(), nil, ordinaryRes.ID) })
	ordinaryPerm := createPermission(t, ordinaryRes.ID)

	ordinaryRole := createTestRoleWithPermissions(t, ordinaryPerm.ID)

	assertRefusedScope := func(t *testing.T, resp *http.Response) {
		t.Helper()
		defer func() { _ = resp.Body.Close() }()
		require.Equal(t, http.StatusForbidden, resp.StatusCode)
		var errResp api.ErrorResponse
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&errResp))
		assert.Equal(t, "INSUFFICIENT_SCOPE", errResp.ErrorCode)
		assert.Contains(t, resp.Header.Get("WWW-Authenticate"), `error="insufficient_scope"`)
	}

	t.Run(builtin.ReadUsersPermissionIdentifier, func(t *testing.T) {
		token, client := createClientWithGranularScope(t, builtin.ReadUsersPermissionIdentifier)
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })

		resp := makeAPIRequest(t, http.MethodGet, fmt.Sprintf("%s/api/v1/admin/users/%d/attributes", baseURL, ordinaryUser.ID), token, nil)
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)

		assertRefusedScope(t, makeAPIRequest(t, http.MethodPut, fmt.Sprintf("%s/api/v1/admin/users/%d/enabled", baseURL, ordinaryUser.ID), token, api.UpdateUserEnabledRequest{Enabled: false}))
	})

	t.Run(builtin.ReadClientsPermissionIdentifier, func(t *testing.T) {
		token, client := createClientWithGranularScope(t, builtin.ReadClientsPermissionIdentifier)
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })

		resp := makeAPIRequest(t, http.MethodGet, fmt.Sprintf("%s/api/v1/admin/clients/%d", baseURL, ordinaryClient.ID), token, nil)
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)

		assertRefusedScope(t, makeAPIRequest(t, http.MethodGet, fmt.Sprintf("%s/api/v1/admin/clients/%d/secret", baseURL, ordinaryClient.ID), token, nil))
	})

	t.Run(builtin.ReadSettingsPermissionIdentifier, func(t *testing.T) {
		token, client := createClientWithGranularScope(t, builtin.ReadSettingsPermissionIdentifier)
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })

		resp := makeAPIRequest(t, http.MethodGet, baseURL+"/api/v1/admin/settings/general", token, nil)
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)

		assertRefusedScope(t, makeAPIRequest(t, http.MethodGet, baseURL+"/api/v1/admin/audit-logs", token, nil))
	})

	t.Run(builtin.ReadAuditLogPermissionIdentifier, func(t *testing.T) {
		token, client := createClientWithGranularScope(t, builtin.ReadAuditLogPermissionIdentifier)
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })

		resp := makeAPIRequest(t, http.MethodGet, baseURL+"/api/v1/admin/audit-logs", token, nil)
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)

		assertRefusedScope(t, makeAPIRequest(t, http.MethodGet, baseURL+"/api/v1/admin/settings/general", token, nil))
	})

	t.Run(builtin.SupportUsersPermissionIdentifier, func(t *testing.T) {
		token, client := createClientWithGranularScope(t, builtin.SupportUsersPermissionIdentifier)
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })

		resp := makeAPIRequest(t, http.MethodPut, fmt.Sprintf("%s/api/v1/admin/users/%d/enabled", baseURL, ordinaryUser.ID), token, api.UpdateUserEnabledRequest{Enabled: true})
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)

		assertRefusedScope(t, makeAPIRequest(t, http.MethodPut, fmt.Sprintf("%s/api/v1/admin/users/%d/profile", baseURL, ordinaryUser.ID), token, api.UpdateUserProfileRequest{GivenName: "Nope"}))
	})

	t.Run(builtin.GrantPermissionsPermissionIdentifier, func(t *testing.T) {
		token, client := createClientWithGranularScope(t, builtin.GrantPermissionsPermissionIdentifier)
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })

		resp := makeAPIRequest(t, http.MethodPut, fmt.Sprintf("%s/api/v1/admin/users/%d/permissions", baseURL, ordinaryUser.ID), token, api.UpdateUserPermissionsRequest{
			PermissionIDs:         []int64{ordinaryPerm.ID},
			ExpectedPermissionIDs: []int64{},
		})
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)

		assertRefusedScope(t, makeAPIRequest(t, http.MethodPost, baseURL+"/api/v1/admin/groups", token, api.CreateGroupRequest{
			GroupIdentifier: "refused-grp-" + fake.LetterN(8),
		}))
	})

	t.Run(builtin.ManageBrandingPermissionIdentifier, func(t *testing.T) {
		token, client := createClientWithGranularScope(t, builtin.ManageBrandingPermissionIdentifier)
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })

		resp := makeAPIRequest(t, http.MethodPost, baseURL+"/api/v1/admin/brands", token, brandBody(map[string]any{
			"name":       brandName("NarrowBrand"),
			"appearance": "light",
			"theme":      "guava",
		}))
		var created api.CreateBrandResponse
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&created))
		_ = resp.Body.Close()
		require.Equal(t, http.StatusCreated, resp.StatusCode)
		t.Cleanup(func() {
			assert.NoError(t, database.RunInTransaction(context.Background(), func(tx *sql.Tx) error {
				_, err := database.DeleteBrand(context.Background(), tx, created.Brand.ID)
				if errors.Is(err, data.ErrBrandNotFound) {
					return nil
				}
				return err
			}))
		})

		assertRefusedScope(t, makeAPIRequest(t, http.MethodGet, baseURL+"/api/v1/admin/settings/general", token, nil))
	})

	t.Run(builtin.ManageLegalDocumentsPermissionIdentifier, func(t *testing.T) {
		token, client := createClientWithGranularScope(t, builtin.ManageLegalDocumentsPermissionIdentifier)
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })

		resp := makeAPIRequest(t, http.MethodPost, baseURL+"/api/v1/admin/legal-documents", token, api.CreateLegalDocumentRequest{
			Kind:      "must_accept",
			ShortName: legalShortName("narrow"),
			Title:     "Narrow Terms",
			Markdown:  "# Terms",
		})
		var created api.LegalDocumentDetailResponse
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&created))
		_ = resp.Body.Close()
		require.Equal(t, http.StatusCreated, resp.StatusCode)
		retireWhenDone(t, created.LegalDocument.ID)

		assertRefusedScope(t, makeAPIRequest(t, http.MethodGet, baseURL+"/api/v1/admin/settings/general", token, nil))
	})

	t.Run(builtin.ManageResourcesPermissionIdentifier, func(t *testing.T) {
		token, client := createClientWithGranularScope(t, builtin.ManageResourcesPermissionIdentifier)
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })

		resp := makeAPIRequest(t, http.MethodPost, baseURL+"/api/v1/admin/resources", token, api.CreateResourceRequest{
			ResourceIdentifier: "narrow-res-" + fake.LetterN(8),
			Description:        "Created by manage-resources",
		})
		var created api.CreateResourceResponse
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&created))
		_ = resp.Body.Close()
		require.Equal(t, http.StatusCreated, resp.StatusCode)
		t.Cleanup(func() { _ = database.DeleteResource(context.Background(), nil, created.Resource.ID) })

		assertRefusedScope(t, makeAPIRequest(t, http.MethodGet, baseURL+"/api/v1/admin/settings/general", token, nil))
	})

	t.Run(builtin.ManageKeysPermissionIdentifier, func(t *testing.T) {
		token, client := createClientWithGranularScope(t, builtin.ManageKeysPermissionIdentifier)
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })

		resp := makeAPIRequest(t, http.MethodGet, baseURL+"/api/v1/admin/settings/keys", token, nil)
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)

		// Also reaches the keys.write handler (400 Key not found rather than 403 INSUFFICIENT_SCOPE)
		// without mutating the shared installation signing keys.
		delResp := makeAPIRequest(t, http.MethodDelete, baseURL+"/api/v1/admin/settings/keys/99999999", token, nil)
		var delErr api.ErrorResponse
		require.NoError(t, json.NewDecoder(delResp.Body).Decode(&delErr))
		_ = delResp.Body.Close()
		assert.Equal(t, http.StatusBadRequest, delResp.StatusCode)
		assert.Equal(t, "Key not found", delErr.ErrorDescription)

		assertRefusedScope(t, makeAPIRequest(t, http.MethodGet, baseURL+"/api/v1/admin/settings/general", token, nil))
	})

	t.Run(builtin.ManageRolesPermissionIdentifier, func(t *testing.T) {
		token, client := createClientWithGranularScope(t, builtin.ManageRolesPermissionIdentifier)
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })

		resp := makeAPIRequest(t, http.MethodPost, baseURL+"/api/v1/admin/roles", token, api.CreateRoleRequest{
			RoleIdentifier: "narrow-role-" + fake.LetterN(8),
			Description:    "Created by manage-roles",
			PermissionIDs:  []int64{ordinaryPerm.ID},
		})
		var created api.CreateRoleResponse
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&created))
		_ = resp.Body.Close()
		require.Equal(t, http.StatusCreated, resp.StatusCode)
		t.Cleanup(func() { _ = database.DeleteRole(context.Background(), nil, created.Role.ID) })

		assertRefusedScope(t, makeAPIRequest(t, http.MethodGet, fmt.Sprintf("%s/api/v1/admin/roles/%d/reach", baseURL, ordinaryRole.ID), token, nil))
	})
}

// TestNarrowPermissions_CeilingsAndExcludedRoutes verifies the administrative ceilings and excluded
// routes on narrow write permissions over HTTP (#1131 decisions 5 and 8):
//   - support-users is refused a write to an administrator (403 MANAGE_SCOPE_REQUIRED);
//   - support-users is refused saving an email and generating an email verification code (403 INSUFFICIENT_SCOPE);
//   - grant-permissions cannot grant an administrative permission, assign a role containing one,
//     or add a member to a group holding one (403 MANAGE_SCOPE_REQUIRED).
func TestNarrowPermissions_CeilingsAndExcludedRoutes(t *testing.T) {
	ctx := context.Background()
	baseURL := appConfig.AuthServer.BaseURL

	supportToken, supportClient := createClientWithGranularScope(t, builtin.SupportUsersPermissionIdentifier)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, supportClient.ID) })

	grantToken, grantClient := createClientWithGranularScope(t, builtin.GrantPermissionsPermissionIdentifier)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, grantClient.ID) })

	ordinaryUser := &record.User{
		Subject:   fake.UUID(),
		Enabled:   true,
		Email:     fake.Email(),
		GivenName: "Ordinary",
	}
	require.NoError(t, database.CreateUser(ctx, nil, ordinaryUser))
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, ordinaryUser.ID) })

	readUsersPermID := authServerPermissionID(t, builtin.ReadUsersPermissionIdentifier)

	adminUser := &record.User{
		Subject:   fake.UUID(),
		Enabled:   true,
		Email:     fake.Email(),
		GivenName: "Administrator",
	}
	require.NoError(t, database.CreateUser(ctx, nil, adminUser))
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, adminUser.ID) })
	assignPermissionToUser(t, adminUser.ID, readUsersPermID)

	adminRole := createTestRoleWithPermissions(t, readUsersPermID)

	adminGroup := createTestGroup(t)
	t.Cleanup(func() { _ = database.DeleteGroup(context.Background(), nil, adminGroup.ID) })
	createTestGroupPermission(t, adminGroup.ID, readUsersPermID)

	t.Run("support-users refused write to an administrator", func(t *testing.T) {
		resp := makeAPIRequest(t, http.MethodPut, fmt.Sprintf("%s/api/v1/admin/users/%d/enabled", baseURL, adminUser.ID),
			supportToken, api.UpdateUserEnabledRequest{Enabled: false})
		defer func() { _ = resp.Body.Close() }()

		require.Equal(t, http.StatusForbidden, resp.StatusCode)
		var errResp api.ErrorResponse
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&errResp))
		assert.Equal(t, "MANAGE_SCOPE_REQUIRED", errResp.ErrorCode)

		stored, err := database.GetUserByID(ctx, nil, adminUser.ID)
		require.NoError(t, err)
		assert.True(t, stored.Enabled, "administrator must remain enabled")
	})

	t.Run("support-users refused email save and verification code", func(t *testing.T) {
		emailResp := makeAPIRequest(t, http.MethodPut, fmt.Sprintf("%s/api/v1/admin/users/%d/email", baseURL, ordinaryUser.ID),
			supportToken, api.UpdateUserEmailRequest{Email: fake.Email(), EmailVerified: true})
		var emailErr api.ErrorResponse
		require.NoError(t, json.NewDecoder(emailResp.Body).Decode(&emailErr))
		_ = emailResp.Body.Close()
		require.Equal(t, http.StatusForbidden, emailResp.StatusCode)
		assert.Equal(t, "INSUFFICIENT_SCOPE", emailErr.ErrorCode)

		codeResp := makeAPIRequest(t, http.MethodPost, fmt.Sprintf("%s/api/v1/admin/users/%d/email/verification-code", baseURL, ordinaryUser.ID),
			supportToken, nil)
		var codeErr api.ErrorResponse
		require.NoError(t, json.NewDecoder(codeResp.Body).Decode(&codeErr))
		_ = codeResp.Body.Close()
		require.Equal(t, http.StatusForbidden, codeResp.StatusCode)
		assert.Equal(t, "INSUFFICIENT_SCOPE", codeErr.ErrorCode)
	})

	t.Run("grant-permissions refused giving an administrative permission", func(t *testing.T) {
		resp := makeAPIRequest(t, http.MethodPut, fmt.Sprintf("%s/api/v1/admin/users/%d/permissions", baseURL, ordinaryUser.ID),
			grantToken, api.UpdateUserPermissionsRequest{
				PermissionIDs:         []int64{readUsersPermID},
				ExpectedPermissionIDs: []int64{},
			})
		defer func() { _ = resp.Body.Close() }()

		require.Equal(t, http.StatusForbidden, resp.StatusCode)
		var errResp api.ErrorResponse
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&errResp))
		assert.Equal(t, "MANAGE_SCOPE_REQUIRED", errResp.ErrorCode)
	})

	t.Run("grant-permissions refused giving a role containing an administrative permission", func(t *testing.T) {
		resp := makeAPIRequest(t, http.MethodPut, fmt.Sprintf("%s/api/v1/admin/users/%d/roles", baseURL, ordinaryUser.ID),
			grantToken, api.UpdateUserRolesRequest{
				RoleIDs:         []int64{adminRole.ID},
				ExpectedRoleIDs: []int64{},
			})
		defer func() { _ = resp.Body.Close() }()

		require.Equal(t, http.StatusForbidden, resp.StatusCode)
		var errResp api.ErrorResponse
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&errResp))
		assert.Equal(t, "MANAGE_SCOPE_REQUIRED", errResp.ErrorCode)
	})

	t.Run("grant-permissions refused adding a member to an administrative group", func(t *testing.T) {
		resp := makeAPIRequest(t, http.MethodPost, fmt.Sprintf("%s/api/v1/admin/groups/%d/members", baseURL, adminGroup.ID),
			grantToken, api.AddGroupMemberRequest{UserID: ordinaryUser.ID})
		defer func() { _ = resp.Body.Close() }()

		require.Equal(t, http.StatusForbidden, resp.StatusCode)
		var errResp api.ErrorResponse
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&errResp))
		assert.Equal(t, "MANAGE_SCOPE_REQUIRED", errResp.ErrorCode)
	})
}
