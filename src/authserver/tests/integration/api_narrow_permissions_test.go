package integration

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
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
	require.NoError(t, database.CreateUserRole(ctx, nil, &record.UserRole{UserID: ordinaryUser.ID, RoleID: ordinaryRole.ID}))
	require.NoError(t, database.CreateClientRole(ctx, nil, &record.ClientRole{ClientID: ordinaryClient.ID, RoleID: ordinaryRole.ID}))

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

		// The role's holders open on their real route, with only the users and groups part.
		holders := getRoleHolders(t, token, ordinaryRole.ID)
		assert.Nil(t, holders.Clients, "read-users does not open the clients part")
		require.NotNil(t, holders.UsersAndGroups)
		require.Len(t, holders.UsersAndGroups.Holders, 1)
		holder := holders.UsersAndGroups.Holders[0]
		assert.Equal(t, api.HolderKindUser, holder.Kind)
		assert.Equal(t, ordinaryUser.ID, holder.ID)
		assert.Equal(t, []api.PermissionRouteResponse{{Kind: api.PermissionRouteKindDirect}}, holder.Routes)
	})

	t.Run(builtin.ReadClientsPermissionIdentifier, func(t *testing.T) {
		token, client := createClientWithGranularScope(t, builtin.ReadClientsPermissionIdentifier)
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })

		resp := makeAPIRequest(t, http.MethodGet, fmt.Sprintf("%s/api/v1/admin/clients/%d", baseURL, ordinaryClient.ID), token, nil)
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)

		assertRefusedScope(t, makeAPIRequest(t, http.MethodGet, fmt.Sprintf("%s/api/v1/admin/clients/%d/secret", baseURL, ordinaryClient.ID), token, nil))

		// The role's holders open on their real route, with only the clients part.
		holders := getRoleHolders(t, token, ordinaryRole.ID)
		assert.Nil(t, holders.UsersAndGroups, "read-clients does not open the users and groups part")
		require.NotNil(t, holders.Clients)
		require.Len(t, holders.Clients.Holders, 1)
		holder := holders.Clients.Holders[0]
		assert.Equal(t, api.HolderKindClient, holder.Kind)
		assert.Equal(t, ordinaryClient.ID, holder.ID)
		assert.Equal(t, ordinaryClient.ClientIdentifier, holder.ClientIdentifier)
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
		assertRefusedScope(t, makeAPIRequest(t, http.MethodGet, fmt.Sprintf("%s/api/v1/admin/roles/%d/holders", baseURL, ordinaryRole.ID), token, nil))
	})
}

// getRoleHolders reads GET /api/v1/admin/roles/{id}/holders and requires 200 OK.
func getRoleHolders(t *testing.T, token string, roleID int64) api.GetHoldersResponse {
	t.Helper()
	resp := makeAPIRequest(t, http.MethodGet, fmt.Sprintf("%s/api/v1/admin/roles/%d/holders", appConfig.AuthServer.BaseURL, roleID), token, nil)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var holders api.GetHoldersResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&holders))
	return holders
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

func createClientWithGranularScopes(t *testing.T, permissionIdentifiers ...string) (string, *record.Client) {
	t.Helper()
	ctx := context.Background()
	clientSecret := fake.Password(32)
	clientSecretEncrypted, err := dataCipher.Encrypt(clientSecret)
	require.NoError(t, err)

	client := &record.Client{
		ClientIdentifier:         "multi-scope-client-" + fake.LetterN(8),
		Enabled:                  true,
		ClientCredentialsEnabled: true,
		IsPublic:                 false,
		ClientSecretEncrypted:    clientSecretEncrypted,
	}
	require.NoError(t, database.CreateClient(ctx, nil, client))
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })

	scopes := make([]string, 0, len(permissionIdentifiers))
	for _, permIdent := range permissionIdentifiers {
		permID := authServerPermissionID(t, permIdent)
		require.NoError(t, database.CreateClientPermission(ctx, nil, &record.ClientPermission{
			ClientID:     client.ID,
			PermissionID: permID,
		}))
		scopes = append(scopes, builtin.AuthServerResourceIdentifier+":"+permIdent)
	}

	httpClient := createHTTPClient(t)
	destURL := appConfig.AuthServer.BaseURL + "/auth/token/"
	formData := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {client.ClientIdentifier},
		"client_secret": {clientSecret},
		"scope":         {strings.Join(scopes, " ")},
	}
	data := postToTokenEndpoint(t, httpClient, destURL, formData)
	accessToken, ok := data["access_token"].(string)
	require.True(t, ok)
	require.NotEmpty(t, accessToken)
	return accessToken, client
}

// TestNarrowPermissions_GroupsWithClientMembersScopeMatrix exercises real tokens against ordinary
// groups with a stored client membership (plus a no-client control) across all five scope rows of
// #1120 decision 6 and verifies distinct callerCan flags and clientMemberCount on group detail and
// list reads (#1120 decisions 6, 7 and 11).
func TestNarrowPermissions_GroupsWithClientMembersScopeMatrix(t *testing.T) {
	ctx := context.Background()
	baseURL := appConfig.AuthServer.BaseURL

	ordinaryRes := createResource(t)
	t.Cleanup(func() { _ = database.DeleteResource(context.Background(), nil, ordinaryRes.ID) })
	ordinaryPerm := createPermission(t, ordinaryRes.ID)
	ordinaryRole := createTestRoleWithPermissions(t, ordinaryPerm.ID)

	memberClient := &record.Client{
		ClientIdentifier: "group-member-svc-" + fake.LetterN(8),
		Enabled:          true,
	}
	require.NoError(t, database.CreateClient(ctx, nil, memberClient))
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, memberClient.ID) })

	ordinaryUser := &record.User{
		Subject:   fake.UUID(),
		Enabled:   true,
		Email:     fake.Email(),
		GivenName: "Ordinary",
	}
	require.NoError(t, database.CreateUser(ctx, nil, ordinaryUser))
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, ordinaryUser.ID) })

	assertInsufficientScope := func(t *testing.T, resp *http.Response, expectClientsChallenge bool) {
		t.Helper()
		defer func() { _ = resp.Body.Close() }()
		require.Equal(t, http.StatusForbidden, resp.StatusCode)
		var errResp api.ErrorResponse
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&errResp))
		assert.Equal(t, "INSUFFICIENT_SCOPE", errResp.ErrorCode)
		assert.Contains(t, resp.Header.Get("WWW-Authenticate"), `error="insufficient_scope"`)
		if expectClientsChallenge {
			assert.Contains(t, resp.Header.Get("WWW-Authenticate"), `scope="authserver:manage-clients"`)
			assert.Contains(t, errResp.ErrorDescription, "authserver:manage-clients")
		}
	}

	newGroupWithClient := func(t *testing.T) *record.Group {
		t.Helper()
		g := createTestGroup(t)
		t.Cleanup(func() { _ = database.DeleteGroup(context.Background(), nil, g.ID) })
		require.NoError(t, database.CreateClientGroup(ctx, nil, &record.ClientGroup{
			ClientID: memberClient.ID,
			GroupID:  g.ID,
		}))
		return g
	}

	matrix := []struct {
		name               string
		scopes             []string
		canReadGroup       bool
		canChangeHoldings  bool
		canDelete          bool
		canMoveUsers       bool
		clientsScopedBlock bool
	}{
		{
			name:               "manage-users",
			scopes:             []string{builtin.ManageUsersPermissionIdentifier},
			canReadGroup:       true,
			canChangeHoldings:  false,
			canDelete:          false,
			canMoveUsers:       true,
			clientsScopedBlock: true,
		},
		{
			name:              "manage-users + manage-clients",
			scopes:            []string{builtin.ManageUsersPermissionIdentifier, builtin.ManageClientsPermissionIdentifier},
			canReadGroup:      true,
			canChangeHoldings: true,
			canDelete:         true,
			canMoveUsers:      true,
		},
		{
			name:               "grant-permissions + read-users (Access manager)",
			scopes:             []string{builtin.GrantPermissionsPermissionIdentifier, builtin.ReadUsersPermissionIdentifier},
			canReadGroup:       true,
			canChangeHoldings:  false,
			canDelete:          false,
			canMoveUsers:       true,
			clientsScopedBlock: true,
		},
		{
			name:              "grant-permissions + manage-clients",
			scopes:            []string{builtin.GrantPermissionsPermissionIdentifier, builtin.ManageClientsPermissionIdentifier},
			canReadGroup:      true,
			canChangeHoldings: true,
			canDelete:         false,
			canMoveUsers:      true,
		},
		{
			name:              "manage-clients",
			scopes:            []string{builtin.ManageClientsPermissionIdentifier},
			canReadGroup:      false,
			canChangeHoldings: false,
			canDelete:         false,
			canMoveUsers:      false,
		},
	}

	for _, tc := range matrix {
		t.Run(tc.name, func(t *testing.T) {
			token, _ := createClientWithGranularScopes(t, tc.scopes...)
			group := newGroupWithClient(t)

			// 1. Detail and list reads (callerCan + clientMemberCount).
			detailResp := makeAPIRequest(t, http.MethodGet, fmt.Sprintf("%s/api/v1/admin/groups/%d", baseURL, group.ID), token, nil)
			if tc.canReadGroup {
				require.Equal(t, http.StatusOK, detailResp.StatusCode)
				var detail api.GetGroupResponse
				require.NoError(t, json.NewDecoder(detailResp.Body).Decode(&detail))
				_ = detailResp.Body.Close()
				assert.Equal(t, 1, detail.Group.ClientMemberCount)
				assert.True(t, detail.CallerCan.Change)
				assert.Equal(t, tc.canChangeHoldings, detail.CallerCan.ChangeHoldings)
				assert.Equal(t, tc.canDelete, detail.CallerCan.Delete)

				listResp := makeAPIRequest(t, http.MethodGet, baseURL+"/api/v1/admin/groups", token, nil)
				require.Equal(t, http.StatusOK, listResp.StatusCode)
				var list api.GetGroupsResponse
				require.NoError(t, json.NewDecoder(listResp.Body).Decode(&list))
				_ = listResp.Body.Close()
				var found *api.GroupListItemResponse
				for i := range list.Groups {
					if list.Groups[i].ID == group.ID {
						found = &list.Groups[i]
						break
					}
				}
				require.NotNil(t, found)
				assert.Equal(t, detail.CallerCan, found.CallerCan)
				assert.Equal(t, 1, found.ClientMemberCount)
			} else {
				assertInsufficientScope(t, detailResp, false)
			}

			// 2. Group permissions write.
			permResp := makeAPIRequest(t, http.MethodPut, fmt.Sprintf("%s/api/v1/admin/groups/%d/permissions", baseURL, group.ID), token, api.UpdateGroupPermissionsRequest{
				PermissionIDs:         []int64{ordinaryPerm.ID},
				ExpectedPermissionIDs: []int64{},
			})
			if tc.canChangeHoldings {
				assert.Equal(t, http.StatusOK, permResp.StatusCode)
				_ = permResp.Body.Close()
			} else {
				assertInsufficientScope(t, permResp, tc.clientsScopedBlock)
			}

			// 3. Role assignment from group side (PUT /groups/{id}/roles) and role side (POST + DELETE /roles/{id}/groups).
			rolesPutResp := makeAPIRequest(t, http.MethodPut, fmt.Sprintf("%s/api/v1/admin/groups/%d/roles", baseURL, group.ID), token, api.UpdateGroupRolesRequest{
				RoleIDs:         []int64{ordinaryRole.ID},
				ExpectedRoleIDs: []int64{},
			})
			if tc.canChangeHoldings {
				assert.Equal(t, http.StatusOK, rolesPutResp.StatusCode)
				_ = rolesPutResp.Body.Close()
				// Remove via role side, then re-add via role side.
				roleDelResp := makeAPIRequest(t, http.MethodDelete, fmt.Sprintf("%s/api/v1/admin/roles/%d/groups/%d", baseURL, ordinaryRole.ID, group.ID), token, nil)
				assert.Equal(t, http.StatusOK, roleDelResp.StatusCode)
				_ = roleDelResp.Body.Close()
				roleAddResp := makeAPIRequest(t, http.MethodPost, fmt.Sprintf("%s/api/v1/admin/roles/%d/groups", baseURL, ordinaryRole.ID), token, api.AddRoleGroupRequest{GroupID: group.ID})
				assert.Equal(t, http.StatusCreated, roleAddResp.StatusCode)
				_ = roleAddResp.Body.Close()
			} else {
				assertInsufficientScope(t, rolesPutResp, tc.clientsScopedBlock)
				roleAddResp := makeAPIRequest(t, http.MethodPost, fmt.Sprintf("%s/api/v1/admin/roles/%d/groups", baseURL, ordinaryRole.ID), token, api.AddRoleGroupRequest{GroupID: group.ID})
				assertInsufficientScope(t, roleAddResp, tc.clientsScopedBlock)
			}

			// 4. Moving ordinary users in the ordinary group with clients.
			addUserResp := makeAPIRequest(t, http.MethodPost, fmt.Sprintf("%s/api/v1/admin/groups/%d/members", baseURL, group.ID), token, api.AddGroupMemberRequest{UserID: ordinaryUser.ID})
			if tc.canMoveUsers {
				require.Equal(t, http.StatusCreated, addUserResp.StatusCode)
				_ = addUserResp.Body.Close()
				remUserResp := makeAPIRequest(t, http.MethodDelete, fmt.Sprintf("%s/api/v1/admin/groups/%d/members/%d", baseURL, group.ID, ordinaryUser.ID), token, nil)
				assert.Equal(t, http.StatusOK, remUserResp.StatusCode)
				_ = remUserResp.Body.Close()
			} else {
				assertInsufficientScope(t, addUserResp, false)
			}

			// 5. Deleting the group with clients.
			delResp := makeAPIRequest(t, http.MethodDelete, fmt.Sprintf("%s/api/v1/admin/groups/%d", baseURL, group.ID), token, nil)
			if tc.canDelete {
				assert.Equal(t, http.StatusOK, delResp.StatusCode)
				_ = delResp.Body.Close()
			} else {
				// Only manage-users reaches the handler and meets the client-members scope check;
				// grant-permissions and manage-clients are refused at the route gate.
				expectClientsHeader := tc.clientsScopedBlock && tc.name == "manage-users"
				assertInsufficientScope(t, delResp, expectClientsHeader)
			}
		})
	}

	t.Run("no-client control keeps existing rules for manage-users and grant-permissions", func(t *testing.T) {
		manageUsersToken, _ := createClientWithGranularScopes(t, builtin.ManageUsersPermissionIdentifier)
		grantToken, _ := createClientWithGranularScopes(t, builtin.GrantPermissionsPermissionIdentifier, builtin.ReadUsersPermissionIdentifier)

		emptyGroup := createTestGroup(t)
		t.Cleanup(func() { _ = database.DeleteGroup(context.Background(), nil, emptyGroup.ID) })

		// grant-permissions + read-users can change permissions & roles on a no-client group,
		// but still cannot delete it.
		pResp := makeAPIRequest(t, http.MethodPut, fmt.Sprintf("%s/api/v1/admin/groups/%d/permissions", baseURL, emptyGroup.ID), grantToken, api.UpdateGroupPermissionsRequest{
			PermissionIDs:         []int64{ordinaryPerm.ID},
			ExpectedPermissionIDs: []int64{},
		})
		assert.Equal(t, http.StatusOK, pResp.StatusCode)
		_ = pResp.Body.Close()

		rResp := makeAPIRequest(t, http.MethodPut, fmt.Sprintf("%s/api/v1/admin/groups/%d/roles", baseURL, emptyGroup.ID), grantToken, api.UpdateGroupRolesRequest{
			RoleIDs:         []int64{ordinaryRole.ID},
			ExpectedRoleIDs: []int64{},
		})
		assert.Equal(t, http.StatusOK, rResp.StatusCode)
		_ = rResp.Body.Close()

		assertInsufficientScope(t, makeAPIRequest(t, http.MethodDelete, fmt.Sprintf("%s/api/v1/admin/groups/%d", baseURL, emptyGroup.ID), grantToken, nil), false)

		// manage-users can delete a no-client group without manage-clients.
		dResp := makeAPIRequest(t, http.MethodDelete, fmt.Sprintf("%s/api/v1/admin/groups/%d", baseURL, emptyGroup.ID), manageUsersToken, nil)
		assert.Equal(t, http.StatusOK, dResp.StatusCode)
		_ = dResp.Body.Close()
	})
}

// TestNarrowPermissions_ClientGroupPreviewsAndReads verifies the limited group discovery, holdings
// preview, client-groups read, and paged group client-members read with real tokens (#1120
// decisions 7, 8 and 10):
//   - manage-clients alone reads lookups/groups, clients/{id}/groups, groups/{id}/holdings, and
//     groups/{id}/client-members, and is refused full group, permissions, roles, attributes, and
//     user members reads;
//   - read-clients alone reads groups/{id}/holdings, clients/{id}/groups, and
//     groups/{id}/client-members, and is refused lookups/groups and full group reads;
//   - manage-users alone reads lookups/groups and groups/{id}/holdings, and is refused
//     clients/{id}/groups and groups/{id}/client-members.
func TestNarrowPermissions_ClientGroupPreviewsAndReads(t *testing.T) {
	ctx := context.Background()
	baseURL := appConfig.AuthServer.BaseURL

	ordinaryRes := createResource(t)
	t.Cleanup(func() { _ = database.DeleteResource(context.Background(), nil, ordinaryRes.ID) })
	ordinaryPerm := createPermission(t, ordinaryRes.ID)
	ordinaryRole := createTestRoleWithPermissions(t, ordinaryPerm.ID)

	readUsersPermID := authServerPermissionID(t, builtin.ReadUsersPermissionIdentifier)
	adminRole := createTestRoleWithPermissions(t, readUsersPermID)

	ordinaryGroup := &record.Group{
		GroupIdentifier:      "preview-ord-" + fake.LetterN(8),
		Description:          "Ordinary preview group",
		IncludeInIDToken:     true,
		IncludeInAccessToken: true,
	}
	require.NoError(t, database.CreateGroup(ctx, nil, ordinaryGroup))
	t.Cleanup(func() { _ = database.DeleteGroup(context.Background(), nil, ordinaryGroup.ID) })
	createTestGroupPermission(t, ordinaryGroup.ID, ordinaryPerm.ID)
	require.NoError(t, database.CreateGroupRole(ctx, nil, &record.GroupRole{
		GroupID: ordinaryGroup.ID,
		RoleID:  ordinaryRole.ID,
	}))

	adminGroup := &record.Group{
		GroupIdentifier: "preview-adm-" + fake.LetterN(8),
		Description:     "Administrative preview group",
	}
	require.NoError(t, database.CreateGroup(ctx, nil, adminGroup))
	t.Cleanup(func() { _ = database.DeleteGroup(context.Background(), nil, adminGroup.ID) })
	require.NoError(t, database.CreateGroupRole(ctx, nil, &record.GroupRole{
		GroupID: adminGroup.ID,
		RoleID:  adminRole.ID,
	}))

	secretEnc, err := dataCipher.Encrypt("client-secret-not-leaked")
	require.NoError(t, err)
	memberClient := &record.Client{
		ClientIdentifier:         "preview-member-svc-" + fake.LetterN(8),
		Description:              "Service in group",
		Enabled:                  true,
		IsPublic:                 false,
		ClientCredentialsEnabled: true,
		ClientSecretEncrypted:    secretEnc,
	}
	require.NoError(t, database.CreateClient(ctx, nil, memberClient))
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, memberClient.ID) })

	require.NoError(t, database.CreateClientGroup(ctx, nil, &record.ClientGroup{
		ClientID: memberClient.ID,
		GroupID:  ordinaryGroup.ID,
	}))

	assertRefused := func(t *testing.T, resp *http.Response) {
		t.Helper()
		defer func() { _ = resp.Body.Close() }()
		require.Equal(t, http.StatusForbidden, resp.StatusCode)
		var errResp api.ErrorResponse
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&errResp))
		assert.Equal(t, "INSUFFICIENT_SCOPE", errResp.ErrorCode)
		assert.Contains(t, resp.Header.Get("WWW-Authenticate"), `error="insufficient_scope"`)
	}

	assertNarrowGroupKeys := func(t *testing.T, entry map[string]any) {
		t.Helper()
		keys := make([]string, 0, len(entry))
		for k := range entry {
			keys = append(keys, k)
		}
		assert.ElementsMatch(t, []string{"id", "groupIdentifier", "description"}, keys,
			"narrow group representation must not leak settings, timestamps or counts")
	}

	t.Run("manage-clients alone", func(t *testing.T) {
		token, _ := createClientWithGranularScopes(t, builtin.ManageClientsPermissionIdentifier)

		// Allowed: lookups/groups (whole, sorted, narrow).
		lookupResp := makeAPIRequest(t, http.MethodGet, baseURL+"/api/v1/admin/lookups/groups", token, nil)
		defer func() { _ = lookupResp.Body.Close() }()
		require.Equal(t, http.StatusOK, lookupResp.StatusCode)
		var lookupBody struct {
			Groups []map[string]any `json:"groups"`
		}
		require.NoError(t, json.NewDecoder(lookupResp.Body).Decode(&lookupBody))
		var foundOrd, foundAdm bool
		for i, g := range lookupBody.Groups {
			assertNarrowGroupKeys(t, g)
			if i > 0 {
				assert.LessOrEqual(t, lookupBody.Groups[i-1]["groupIdentifier"], g["groupIdentifier"])
			}
			if g["groupIdentifier"] == ordinaryGroup.GroupIdentifier {
				foundOrd = true
			}
			if g["groupIdentifier"] == adminGroup.GroupIdentifier {
				foundAdm = true
			}
		}
		assert.True(t, foundOrd)
		assert.True(t, foundAdm)

		// Allowed: clients/{id}/groups (narrow group entries).
		cgResp := makeAPIRequest(t, http.MethodGet, fmt.Sprintf("%s/api/v1/admin/clients/%d/groups", baseURL, memberClient.ID), token, nil)
		defer func() { _ = cgResp.Body.Close() }()
		require.Equal(t, http.StatusOK, cgResp.StatusCode)
		var cgBody struct {
			Client map[string]any   `json:"client"`
			Groups []map[string]any `json:"groups"`
		}
		require.NoError(t, json.NewDecoder(cgResp.Body).Decode(&cgBody))
		assert.Equal(t, memberClient.ClientIdentifier, cgBody.Client["clientIdentifier"])
		require.Len(t, cgBody.Groups, 1)
		assertNarrowGroupKeys(t, cgBody.Groups[0])
		assert.Equal(t, ordinaryGroup.GroupIdentifier, cgBody.Groups[0]["groupIdentifier"])

		// Allowed: groups/{id}/holdings for ordinary group (changeClientMembers true) and admin group (false).
		ordHoldResp := makeAPIRequest(t, http.MethodGet, fmt.Sprintf("%s/api/v1/admin/groups/%d/holdings", baseURL, ordinaryGroup.ID), token, nil)
		defer func() { _ = ordHoldResp.Body.Close() }()
		require.Equal(t, http.StatusOK, ordHoldResp.StatusCode)
		var ordHold struct {
			Group       map[string]any   `json:"group"`
			Permissions []map[string]any `json:"permissions"`
			Roles       []map[string]any `json:"roles"`
			CallerCan   map[string]bool  `json:"callerCan"`
		}
		require.NoError(t, json.NewDecoder(ordHoldResp.Body).Decode(&ordHold))
		assertNarrowGroupKeys(t, ordHold.Group)
		assert.Equal(t, ordinaryGroup.GroupIdentifier, ordHold.Group["groupIdentifier"])
		require.Len(t, ordHold.Permissions, 1)
		assert.Equal(t, ordinaryPerm.PermissionIdentifier, ordHold.Permissions[0]["permissionIdentifier"])
		require.Len(t, ordHold.Roles, 1)
		assert.Equal(t, ordinaryRole.RoleIdentifier, ordHold.Roles[0]["roleIdentifier"])
		assert.Equal(t, map[string]bool{"changeClientMembers": true}, ordHold.CallerCan)

		admHoldResp := makeAPIRequest(t, http.MethodGet, fmt.Sprintf("%s/api/v1/admin/groups/%d/holdings", baseURL, adminGroup.ID), token, nil)
		defer func() { _ = admHoldResp.Body.Close() }()
		require.Equal(t, http.StatusOK, admHoldResp.StatusCode)
		var admHold struct {
			CallerCan map[string]bool `json:"callerCan"`
		}
		require.NoError(t, json.NewDecoder(admHoldResp.Body).Decode(&admHold))
		assert.Equal(t, map[string]bool{"changeClientMembers": false}, admHold.CallerCan)

		// Allowed: groups/{id}/client-members (no secrets).
		cmResp := makeAPIRequest(t, http.MethodGet, fmt.Sprintf("%s/api/v1/admin/groups/%d/client-members", baseURL, ordinaryGroup.ID), token, nil)
		defer func() { _ = cmResp.Body.Close() }()
		require.Equal(t, http.StatusOK, cmResp.StatusCode)
		var cmBody struct {
			Members []map[string]any `json:"members"`
			Total   int              `json:"total"`
		}
		require.NoError(t, json.NewDecoder(cmResp.Body).Decode(&cmBody))
		assert.Equal(t, 1, cmBody.Total)
		require.Len(t, cmBody.Members, 1)
		assert.Equal(t, memberClient.ClientIdentifier, cmBody.Members[0]["clientIdentifier"])
		assert.NotContains(t, cmBody.Members[0], "clientSecret")

		// Denied: full group, permissions, roles, attributes, and user members reads.
		assertRefused(t, makeAPIRequest(t, http.MethodGet, fmt.Sprintf("%s/api/v1/admin/groups/%d", baseURL, ordinaryGroup.ID), token, nil))
		assertRefused(t, makeAPIRequest(t, http.MethodGet, fmt.Sprintf("%s/api/v1/admin/groups/%d/permissions", baseURL, ordinaryGroup.ID), token, nil))
		assertRefused(t, makeAPIRequest(t, http.MethodGet, fmt.Sprintf("%s/api/v1/admin/groups/%d/roles", baseURL, ordinaryGroup.ID), token, nil))
		assertRefused(t, makeAPIRequest(t, http.MethodGet, fmt.Sprintf("%s/api/v1/admin/groups/%d/attributes", baseURL, ordinaryGroup.ID), token, nil))
		assertRefused(t, makeAPIRequest(t, http.MethodGet, fmt.Sprintf("%s/api/v1/admin/groups/%d/members", baseURL, ordinaryGroup.ID), token, nil))
	})

	t.Run("read-clients alone", func(t *testing.T) {
		token, _ := createClientWithGranularScopes(t, builtin.ReadClientsPermissionIdentifier)

		// Allowed: holdings, client groups, and group client-members.
		holdResp := makeAPIRequest(t, http.MethodGet, fmt.Sprintf("%s/api/v1/admin/groups/%d/holdings", baseURL, ordinaryGroup.ID), token, nil)
		_ = holdResp.Body.Close()
		assert.Equal(t, http.StatusOK, holdResp.StatusCode)

		cgResp := makeAPIRequest(t, http.MethodGet, fmt.Sprintf("%s/api/v1/admin/clients/%d/groups", baseURL, memberClient.ID), token, nil)
		_ = cgResp.Body.Close()
		assert.Equal(t, http.StatusOK, cgResp.StatusCode)

		cmResp := makeAPIRequest(t, http.MethodGet, fmt.Sprintf("%s/api/v1/admin/groups/%d/client-members", baseURL, ordinaryGroup.ID), token, nil)
		_ = cmResp.Body.Close()
		assert.Equal(t, http.StatusOK, cmResp.StatusCode)

		// Denied: lookups/groups and full group reads.
		assertRefused(t, makeAPIRequest(t, http.MethodGet, baseURL+"/api/v1/admin/lookups/groups", token, nil))
		assertRefused(t, makeAPIRequest(t, http.MethodGet, fmt.Sprintf("%s/api/v1/admin/groups/%d", baseURL, ordinaryGroup.ID), token, nil))
		assertRefused(t, makeAPIRequest(t, http.MethodGet, fmt.Sprintf("%s/api/v1/admin/groups/%d/members", baseURL, ordinaryGroup.ID), token, nil))
	})

	t.Run("manage-users alone cannot read client memberships", func(t *testing.T) {
		token, _ := createClientWithGranularScopes(t, builtin.ManageUsersPermissionIdentifier)

		lookupResp := makeAPIRequest(t, http.MethodGet, baseURL+"/api/v1/admin/lookups/groups", token, nil)
		_ = lookupResp.Body.Close()
		assert.Equal(t, http.StatusOK, lookupResp.StatusCode)

		holdResp := makeAPIRequest(t, http.MethodGet, fmt.Sprintf("%s/api/v1/admin/groups/%d/holdings", baseURL, ordinaryGroup.ID), token, nil)
		_ = holdResp.Body.Close()
		assert.Equal(t, http.StatusOK, holdResp.StatusCode)

		assertRefused(t, makeAPIRequest(t, http.MethodGet, fmt.Sprintf("%s/api/v1/admin/clients/%d/groups", baseURL, memberClient.ID), token, nil))
		assertRefused(t, makeAPIRequest(t, http.MethodGet, fmt.Sprintf("%s/api/v1/admin/groups/%d/client-members", baseURL, ordinaryGroup.ID), token, nil))
	})
}

// TestNarrowPermissions_ClientGroupMembershipWrites verifies both Admin API write surfaces
// (PUT /clients/{id}/groups and POST/DELETE /groups/{id}/client-members) with real tokens:
//   - both surfaces share the same rows and persist public and flow-off clients;
//   - joining a client preserves user rows, ordering, totals and user memberCount while updating
//     clientMemberCount and separate /client-members pagination;
//   - authserver:manage-clients manages ordinary clients in ordinary groups and is refused 403
//     MANAGE_SCOPE_REQUIRED on administrative groups (direct or via role) and administrator clients;
//   - authserver:manage succeeds on administrative targets/groups;
//   - read-clients alone and manage-users alone are refused 403 INSUFFICIENT_SCOPE on all three writes.
func TestNarrowPermissions_ClientGroupMembershipWrites(t *testing.T) {
	ctx := context.Background()
	baseURL := appConfig.AuthServer.BaseURL

	manageToken, _ := createAdminClientWithToken(t)
	manageClientsToken, _ := createClientWithGranularScopes(t, builtin.ManageClientsPermissionIdentifier)
	readClientsToken, _ := createClientWithGranularScopes(t, builtin.ReadClientsPermissionIdentifier)
	manageUsersToken, _ := createClientWithGranularScopes(t, builtin.ManageUsersPermissionIdentifier)

	ordinaryGroupA := &record.Group{GroupIdentifier: "cmw-ord-a-" + fake.LetterN(8), Description: "Ordinary A"}
	ordinaryGroupB := &record.Group{GroupIdentifier: "cmw-ord-b-" + fake.LetterN(8), Description: "Ordinary B"}
	require.NoError(t, database.CreateGroup(ctx, nil, ordinaryGroupA))
	t.Cleanup(func() { _ = database.DeleteGroup(context.Background(), nil, ordinaryGroupA.ID) })
	require.NoError(t, database.CreateGroup(ctx, nil, ordinaryGroupB))
	t.Cleanup(func() { _ = database.DeleteGroup(context.Background(), nil, ordinaryGroupB.ID) })

	readUsersPermID := authServerPermissionID(t, builtin.ReadUsersPermissionIdentifier)
	adminRole := createTestRoleWithPermissions(t, readUsersPermID)
	adminGroup := &record.Group{GroupIdentifier: "cmw-adm-" + fake.LetterN(8), Description: "Admin via role"}
	require.NoError(t, database.CreateGroup(ctx, nil, adminGroup))
	t.Cleanup(func() { _ = database.DeleteGroup(context.Background(), nil, adminGroup.ID) })
	require.NoError(t, database.CreateGroupRole(ctx, nil, &record.GroupRole{GroupID: adminGroup.ID, RoleID: adminRole.ID}))

	// One user already in ordinaryGroupA so we prove client writes leave user members intact.
	userMember := &record.User{
		Subject:       fake.UUID(),
		Enabled:       true,
		Email:         uniqueEmail("cmw-user@test.local"),
		EmailVerified: true,
	}
	require.NoError(t, database.CreateUser(ctx, nil, userMember))
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, userMember.ID) })
	require.NoError(t, database.CreateUserGroup(ctx, nil, &record.UserGroup{UserID: userMember.ID, GroupID: ordinaryGroupA.ID}))

	// Public client and confidential flow-off client: both must be assignable on both surfaces.
	publicClient := &record.Client{
		ClientIdentifier:         "cmw-pub-" + fake.LetterN(8),
		Enabled:                  true,
		IsPublic:                 true,
		ClientCredentialsEnabled: false,
	}
	require.NoError(t, database.CreateClient(ctx, nil, publicClient))
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, publicClient.ID) })

	flowOffClient := &record.Client{
		ClientIdentifier:         "cmw-flowoff-" + fake.LetterN(8),
		Enabled:                  true,
		IsPublic:                 false,
		ClientCredentialsEnabled: false,
	}
	require.NoError(t, database.CreateClient(ctx, nil, flowOffClient))
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, flowOffClient.ID) })

	// Administrator client via AdministrativeScopesAllowed.
	adminClient := &record.Client{
		ClientIdentifier:            "cmw-admin-cli-" + fake.LetterN(8),
		Enabled:                     true,
		IsPublic:                    false,
		ClientCredentialsEnabled:    true,
		AdministrativeScopesAllowed: true,
	}
	require.NoError(t, database.CreateClient(ctx, nil, adminClient))
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, adminClient.ID) })

	assertStatusAndCode := func(t *testing.T, resp *http.Response, wantStatus int, wantCode string) {
		t.Helper()
		defer func() { _ = resp.Body.Close() }()
		require.Equal(t, wantStatus, resp.StatusCode)
		var errResp api.ErrorResponse
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&errResp))
		assert.Equal(t, wantCode, errResp.ErrorCode)
	}

	// 1. read-clients alone and manage-users alone are refused INSUFFICIENT_SCOPE on all three writes.
	for _, tok := range []string{readClientsToken, manageUsersToken} {
		assertStatusAndCode(t, makeAPIRequest(t, http.MethodPut, fmt.Sprintf("%s/api/v1/admin/clients/%d/groups", baseURL, publicClient.ID), tok, api.UpdateClientGroupsRequest{
			GroupIDs:         []int64{ordinaryGroupA.ID},
			ExpectedGroupIDs: []int64{},
		}), http.StatusForbidden, "INSUFFICIENT_SCOPE")
		assertStatusAndCode(t, makeAPIRequest(t, http.MethodPost, fmt.Sprintf("%s/api/v1/admin/groups/%d/client-members", baseURL, ordinaryGroupA.ID), tok, api.AddGroupClientMemberRequest{
			ClientID: publicClient.ID,
		}), http.StatusForbidden, "INSUFFICIENT_SCOPE")
		assertStatusAndCode(t, makeAPIRequest(t, http.MethodDelete, fmt.Sprintf("%s/api/v1/admin/groups/%d/client-members/%d", baseURL, ordinaryGroupA.ID, publicClient.ID), tok, nil), http.StatusForbidden, "INSUFFICIENT_SCOPE")
	}

	// 2. manage-clients replaces publicClient's groups via PUT /clients/{id}/groups.
	putResp := makeAPIRequest(t, http.MethodPut, fmt.Sprintf("%s/api/v1/admin/clients/%d/groups", baseURL, publicClient.ID), manageClientsToken, api.UpdateClientGroupsRequest{
		GroupIDs:         []int64{ordinaryGroupA.ID, ordinaryGroupB.ID},
		ExpectedGroupIDs: []int64{},
	})
	require.Equal(t, http.StatusOK, putResp.StatusCode)
	var putBody api.GetClientGroupsResponse
	require.NoError(t, json.NewDecoder(putResp.Body).Decode(&putBody))
	_ = putResp.Body.Close()
	assert.Equal(t, publicClient.ID, putBody.Client.ID)
	require.Len(t, putBody.Groups, 2)

	// Stale expectedGroupIds on PUT returns 409 CONCURRENT_UPDATE.
	assertStatusAndCode(t, makeAPIRequest(t, http.MethodPut, fmt.Sprintf("%s/api/v1/admin/clients/%d/groups", baseURL, publicClient.ID), manageClientsToken, api.UpdateClientGroupsRequest{
		GroupIDs:         []int64{},
		ExpectedGroupIDs: []int64{},
	}), http.StatusConflict, "CONCURRENT_UPDATE")

	// 3. POST /groups/{id}/client-members adds flowOffClient to ordinaryGroupA and sees publicClient from PUT.
	postResp := makeAPIRequest(t, http.MethodPost, fmt.Sprintf("%s/api/v1/admin/groups/%d/client-members", baseURL, ordinaryGroupA.ID), manageClientsToken, api.AddGroupClientMemberRequest{
		ClientID: flowOffClient.ID,
	})
	require.Equal(t, http.StatusCreated, postResp.StatusCode)
	_ = postResp.Body.Close()

	// Duplicate POST returns 400 handler.group_client_member.already_member.
	assertStatusAndCode(t, makeAPIRequest(t, http.MethodPost, fmt.Sprintf("%s/api/v1/admin/groups/%d/client-members", baseURL, ordinaryGroupA.ID), manageClientsToken, api.AddGroupClientMemberRequest{
		ClientID: flowOffClient.ID,
	}), http.StatusBadRequest, "handler.group_client_member.already_member")

	// Both clients appear in GET /groups/{id}/client-members while GET /groups/{id}/members keeps only the user.
	cmResp := makeAPIRequest(t, http.MethodGet, fmt.Sprintf("%s/api/v1/admin/groups/%d/client-members", baseURL, ordinaryGroupA.ID), manageClientsToken, nil)
	require.Equal(t, http.StatusOK, cmResp.StatusCode)
	var cmBody api.GetGroupClientMembersResponse
	require.NoError(t, json.NewDecoder(cmResp.Body).Decode(&cmBody))
	_ = cmResp.Body.Close()
	assert.Equal(t, 2, cmBody.Total)

	umResp := makeAPIRequest(t, http.MethodGet, fmt.Sprintf("%s/api/v1/admin/groups/%d/members", baseURL, ordinaryGroupA.ID), manageToken, nil)
	require.Equal(t, http.StatusOK, umResp.StatusCode)
	var umBody api.GetGroupMembersResponse
	require.NoError(t, json.NewDecoder(umResp.Body).Decode(&umBody))
	_ = umResp.Body.Close()
	assert.Equal(t, 1, umBody.Total)
	assert.Equal(t, userMember.ID, umBody.Members[0].ID)

	gDetailResp := makeAPIRequest(t, http.MethodGet, fmt.Sprintf("%s/api/v1/admin/groups/%d", baseURL, ordinaryGroupA.ID), manageToken, nil)
	require.Equal(t, http.StatusOK, gDetailResp.StatusCode)
	var gDetail api.GetGroupResponse
	require.NoError(t, json.NewDecoder(gDetailResp.Body).Decode(&gDetail))
	_ = gDetailResp.Body.Close()
	assert.Equal(t, 1, gDetail.Group.MemberCount)
	assert.Equal(t, 2, gDetail.Group.ClientMemberCount)

	// 4. DELETE /groups/{id}/client-members/{clientId} removes publicClient, reflected on GET /clients/{id}/groups.
	delResp := makeAPIRequest(t, http.MethodDelete, fmt.Sprintf("%s/api/v1/admin/groups/%d/client-members/%d", baseURL, ordinaryGroupA.ID, publicClient.ID), manageClientsToken, nil)
	require.Equal(t, http.StatusOK, delResp.StatusCode)
	_ = delResp.Body.Close()

	// Deleting again returns 400 handler.group_client_member.not_member.
	assertStatusAndCode(t, makeAPIRequest(t, http.MethodDelete, fmt.Sprintf("%s/api/v1/admin/groups/%d/client-members/%d", baseURL, ordinaryGroupA.ID, publicClient.ID), manageClientsToken, nil),
		http.StatusBadRequest, "handler.group_client_member.not_member")

	cgResp := makeAPIRequest(t, http.MethodGet, fmt.Sprintf("%s/api/v1/admin/clients/%d/groups", baseURL, publicClient.ID), manageClientsToken, nil)
	require.Equal(t, http.StatusOK, cgResp.StatusCode)
	var cgBody api.GetClientGroupsResponse
	require.NoError(t, json.NewDecoder(cgResp.Body).Decode(&cgBody))
	_ = cgResp.Body.Close()
	require.Len(t, cgBody.Groups, 1)
	assert.Equal(t, ordinaryGroupB.ID, cgBody.Groups[0].ID)

	// 5. Granular manage-clients is refused 403 MANAGE_SCOPE_REQUIRED on an administrative group or administrator client.
	assertStatusAndCode(t, makeAPIRequest(t, http.MethodPost, fmt.Sprintf("%s/api/v1/admin/groups/%d/client-members", baseURL, adminGroup.ID), manageClientsToken, api.AddGroupClientMemberRequest{
		ClientID: publicClient.ID,
	}), http.StatusForbidden, "MANAGE_SCOPE_REQUIRED")
	assertStatusAndCode(t, makeAPIRequest(t, http.MethodPut, fmt.Sprintf("%s/api/v1/admin/clients/%d/groups", baseURL, publicClient.ID), manageClientsToken, api.UpdateClientGroupsRequest{
		GroupIDs:         []int64{ordinaryGroupB.ID, adminGroup.ID},
		ExpectedGroupIDs: []int64{ordinaryGroupB.ID},
	}), http.StatusForbidden, "MANAGE_SCOPE_REQUIRED")
	assertStatusAndCode(t, makeAPIRequest(t, http.MethodPost, fmt.Sprintf("%s/api/v1/admin/groups/%d/client-members", baseURL, ordinaryGroupA.ID), manageClientsToken, api.AddGroupClientMemberRequest{
		ClientID: adminClient.ID,
	}), http.StatusForbidden, "MANAGE_SCOPE_REQUIRED")

	// 6. Full authserver:manage succeeds on both the administrative group and the administrator client.
	admAddResp := makeAPIRequest(t, http.MethodPost, fmt.Sprintf("%s/api/v1/admin/groups/%d/client-members", baseURL, adminGroup.ID), manageToken, api.AddGroupClientMemberRequest{
		ClientID: adminClient.ID,
	})
	require.Equal(t, http.StatusCreated, admAddResp.StatusCode)
	_ = admAddResp.Body.Close()

	admDelResp := makeAPIRequest(t, http.MethodDelete, fmt.Sprintf("%s/api/v1/admin/groups/%d/client-members/%d", baseURL, adminGroup.ID, adminClient.ID), manageToken, nil)
	require.Equal(t, http.StatusOK, admDelResp.StatusCode)
	_ = admDelResp.Body.Close()
}
