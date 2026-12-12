package apihandlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data/sqlitedb"
	"github.com/leodip/goiabada/authserver/internal/data/sqlitedb/sqlitedbtest"
	handlermocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

type newUserDefaultPromotionFixture struct {
	db                   *sqlitedb.Database
	permManage           int64
	permBrowserSessions  int64
	permManageAccount    int64
	permOtherManage      int64
	permOtherRead        int64
	directDefaultRole    *record.Role
	indirectDefaultRole  *record.Role
	ordinaryAdminRole    *record.Role
	ordinaryNonAdminRole *record.Role
	selectedDefaultGroup *record.Group
	defaultRoleLinkID    int64
	defaultGroupLinkID   int64
}

func newNewUserDefaultPromotionFixture(t *testing.T) *newUserDefaultPromotionFixture {
	t.Helper()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "new-user-defaults-promotion.db")
	sqlitedbtest.WriteMigrated(t, path)
	db, err := sqlitedb.New(ctx, "file:"+path, false)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	settings := &record.Settings{
		AppName:                "Test",
		Issuer:                 "https://issuer.example.com",
		AESEncryptionKeyLegacy: []byte("0123456789abcdef0123456789abcdef"),
	}
	require.NoError(t, db.CreateSettings(ctx, nil, settings))

	authRes := &record.Resource{ResourceIdentifier: builtin.AuthServerResourceIdentifier, Description: "Auth server"}
	require.NoError(t, db.CreateResource(ctx, nil, authRes))

	createPerm := func(resID int64, identifier string) int64 {
		p := &record.Permission{ResourceID: resID, PermissionIdentifier: identifier, Description: identifier}
		require.NoError(t, db.CreatePermission(ctx, nil, p))
		return p.ID
	}

	var managePermID, browserSessionsPermID, manageAccountPermID int64
	for _, ident := range builtin.AuthServerPermissionIdentifiers() {
		id := createPerm(authRes.ID, ident)
		switch ident {
		case builtin.ManagePermissionIdentifier:
			managePermID = id
		case builtin.BrowserSessionsPermissionIdentifier:
			browserSessionsPermID = id
		case builtin.ManageAccountPermissionIdentifier:
			manageAccountPermID = id
		}
	}

	otherRes := &record.Resource{ResourceIdentifier: "other-api", Description: "Other API"}
	require.NoError(t, db.CreateResource(ctx, nil, otherRes))
	permOtherManage := createPerm(otherRes.ID, builtin.ManagePermissionIdentifier)
	permOtherRead := createPerm(otherRes.ID, "read")

	createRole := func(identifier string) *record.Role {
		r := &record.Role{RoleIdentifier: identifier, VisibleToAllClients: true}
		require.NoError(t, db.CreateRole(ctx, nil, r))
		return r
	}
	createGroup := func(identifier string) *record.Group {
		g := &record.Group{GroupIdentifier: identifier}
		require.NoError(t, db.CreateGroup(ctx, nil, g))
		return g
	}

	directDefaultRole := createRole("customer-role")
	indirectDefaultRole := createRole("group-inherited-role")
	ordinaryAdminRole := createRole("ops-admin-role")
	ordinaryNonAdminRole := createRole("viewer-role")
	selectedDefaultGroup := createGroup("everyone-group")

	require.NoError(t, db.CreateRolePermission(ctx, nil, &record.RolePermission{
		RoleID:       ordinaryAdminRole.ID,
		PermissionID: browserSessionsPermID,
	}))
	require.NoError(t, db.CreateRolePermission(ctx, nil, &record.RolePermission{
		RoleID:       ordinaryNonAdminRole.ID,
		PermissionID: permOtherManage,
	}))
	require.NoError(t, db.CreateRolePermission(ctx, nil, &record.RolePermission{
		RoleID:       ordinaryNonAdminRole.ID,
		PermissionID: manageAccountPermID,
	}))

	defaultRoleLink := &record.NewUserDefaultRole{SettingsID: settings.ID, RoleID: directDefaultRole.ID}
	require.NoError(t, db.CreateNewUserDefaultRole(ctx, nil, defaultRoleLink))
	defaultGroupLink := &record.NewUserDefaultGroup{SettingsID: settings.ID, GroupID: selectedDefaultGroup.ID}
	require.NoError(t, db.CreateNewUserDefaultGroup(ctx, nil, defaultGroupLink))
	indirectLink := &record.GroupRole{GroupID: selectedDefaultGroup.ID, RoleID: indirectDefaultRole.ID}
	require.NoError(t, db.CreateGroupRole(ctx, nil, indirectLink))

	return &newUserDefaultPromotionFixture{
		db:                   db,
		permManage:           managePermID,
		permBrowserSessions:  browserSessionsPermID,
		permManageAccount:    manageAccountPermID,
		permOtherManage:      permOtherManage,
		permOtherRead:        permOtherRead,
		directDefaultRole:    directDefaultRole,
		indirectDefaultRole:  indirectDefaultRole,
		ordinaryAdminRole:    ordinaryAdminRole,
		ordinaryNonAdminRole: ordinaryNonAdminRole,
		selectedDefaultGroup: selectedDefaultGroup,
		defaultRoleLinkID:    defaultRoleLink.ID,
		defaultGroupLinkID:   defaultGroupLink.ID,
	}
}

func (f *newUserDefaultPromotionFixture) reachFingerprint(t *testing.T, roleID int64) string {
	t.Helper()
	idStr := strconv.FormatInt(roleID, 10)
	rr := httptest.NewRecorder()
	HandleRoleReachGet(f.db).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet,
		"/api/v1/admin/roles/"+idStr+"/reach", nil, roleTestManageScope, map[string]string{"id": idStr}))
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	var resp api.GetRoleReachResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
	require.NotEmpty(t, resp.Fingerprint)
	return resp.Fingerprint
}

func TestNewUserDefaultsPromotion_RefusalsAndAllowedEdits_OnSQLite(t *testing.T) {
	t.Parallel()

	t.Run("refuses promoting a directly selected default role even for authserver:manage", func(t *testing.T) {
		f := newNewUserDefaultPromotionFixture(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		roleIDStr := strconv.FormatInt(f.directDefaultRole.ID, 10)
		fp := f.reachFingerprint(t, f.directDefaultRole.ID)

		req := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/roles/"+roleIDStr+"/permissions", api.UpdateRolePermissionsRequest{
			PermissionIDs:            []int64{f.permBrowserSessions},
			ExpectedPermissionIDs:    []int64{},
			ExpectedUserCount:        intPtr(0),
			ExpectedGroupCount:       intPtr(0),
			ExpectedClientCount:      intPtr(0),
			ExpectedReachFingerprint: fp,
		}, roleTestManageScope, map[string]string{"id": roleIDStr})
		rr := httptest.NewRecorder()
		HandleRolePermissionsPut(f.db, auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, i18n.ErrCodeRoleNewUserDefaultAdministrativePermission, errResp.ErrorCode)
		assert.Contains(t, errResp.ErrorDescription, "new users")
		assert.Contains(t, errResp.ErrorDescription, "new role")

		perms, err := f.db.GetRolePermissionsByRoleID(context.Background(), nil, f.directDefaultRole.ID)
		require.NoError(t, err)
		assert.Empty(t, perms)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("refuses promoting a role held only through a selected default group", func(t *testing.T) {
		f := newNewUserDefaultPromotionFixture(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		roleIDStr := strconv.FormatInt(f.indirectDefaultRole.ID, 10)
		fp := f.reachFingerprint(t, f.indirectDefaultRole.ID)

		req := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/roles/"+roleIDStr+"/permissions", api.UpdateRolePermissionsRequest{
			PermissionIDs:            []int64{f.permManage},
			ExpectedPermissionIDs:    []int64{},
			ExpectedUserCount:        intPtr(0),
			ExpectedGroupCount:       intPtr(1),
			ExpectedClientCount:      intPtr(0),
			ExpectedReachFingerprint: fp,
		}, roleTestManageScope, map[string]string{"id": roleIDStr})
		rr := httptest.NewRecorder()
		HandleRolePermissionsPut(f.db, auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, i18n.ErrCodeRoleNewUserDefaultAdministrativePermission, errResp.ErrorCode)

		perms, err := f.db.GetRolePermissionsByRoleID(context.Background(), nil, f.indirectDefaultRole.ID)
		require.NoError(t, err)
		assert.Empty(t, perms)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("refuses promoting a selected default group via group permissions save", func(t *testing.T) {
		f := newNewUserDefaultPromotionFixture(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		groupIDStr := strconv.FormatInt(f.selectedDefaultGroup.ID, 10)

		req := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/groups/"+groupIDStr+"/permissions", api.UpdateGroupPermissionsRequest{
			PermissionIDs:         []int64{f.permBrowserSessions},
			ExpectedPermissionIDs: []int64{},
		}, roleTestManageScope, map[string]string{"id": groupIDStr})
		rr := httptest.NewRecorder()
		HandleGroupPermissionsPut(f.db, auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, i18n.ErrCodeGroupNewUserDefaultAdministrativePermission, errResp.ErrorCode)
		assert.Contains(t, errResp.ErrorDescription, "new users")
		assert.Contains(t, errResp.ErrorDescription, "new group")

		perms, err := f.db.GetGroupPermissionsByGroupID(context.Background(), nil, f.selectedDefaultGroup.ID)
		require.NoError(t, err)
		assert.Empty(t, perms)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("refuses assigning an administrative role to a selected default group via both routes", func(t *testing.T) {
		f := newNewUserDefaultPromotionFixture(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		groupIDStr := strconv.FormatInt(f.selectedDefaultGroup.ID, 10)
		adminRoleIDStr := strconv.FormatInt(f.ordinaryAdminRole.ID, 10)

		// Route 1: PUT /api/v1/admin/groups/{id}/roles
		putReq := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/groups/"+groupIDStr+"/roles", api.UpdateGroupRolesRequest{
			RoleIDs:         []int64{f.indirectDefaultRole.ID, f.ordinaryAdminRole.ID},
			ExpectedRoleIDs: []int64{f.indirectDefaultRole.ID},
		}, roleTestManageScope, map[string]string{"id": groupIDStr})
		putRR := httptest.NewRecorder()
		HandleGroupRolesPut(f.db, auditLogger).ServeHTTP(putRR, putReq)

		require.Equal(t, http.StatusBadRequest, putRR.Code, putRR.Body.String())
		var putErr api.ErrorResponse
		require.NoError(t, json.Unmarshal(putRR.Body.Bytes(), &putErr))
		assert.Equal(t, i18n.ErrCodeGroupNewUserDefaultAdministrativeRole, putErr.ErrorCode)
		assert.Contains(t, putErr.ErrorDescription, "new users")
		assert.Contains(t, putErr.ErrorDescription, "new group")

		// Route 2: POST /api/v1/admin/roles/{id}/groups
		postReq := newRoleAPIRequest(t, http.MethodPost, "/api/v1/admin/roles/"+adminRoleIDStr+"/groups", api.AddRoleGroupRequest{
			GroupID: f.selectedDefaultGroup.ID,
		}, roleTestManageScope, map[string]string{"id": adminRoleIDStr})
		postRR := httptest.NewRecorder()
		HandleRoleGroupAddPost(f.db, auditLogger).ServeHTTP(postRR, postReq)

		require.Equal(t, http.StatusBadRequest, postRR.Code, postRR.Body.String())
		var postErr api.ErrorResponse
		require.NoError(t, json.Unmarshal(postRR.Body.Bytes(), &postErr))
		assert.Equal(t, i18n.ErrCodeGroupNewUserDefaultAdministrativeRole, postErr.ErrorCode)

		groupRoles, err := f.db.GetGroupRolesByGroupID(context.Background(), nil, f.selectedDefaultGroup.ID)
		require.NoError(t, err)
		require.Len(t, groupRoles, 1)
		assert.Equal(t, f.indirectDefaultRole.ID, groupRoles[0].RoleID)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("allows ordinary edits, same-named permission on another resource, and manage-account on defaults", func(t *testing.T) {
		f := newNewUserDefaultPromotionFixture(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		auditLogger.On("Log", mock.Anything, mock.Anything, mock.Anything).Return()

		roleIDStr := strconv.FormatInt(f.directDefaultRole.ID, 10)
		groupIDStr := strconv.FormatInt(f.selectedDefaultGroup.ID, 10)
		nonAdminRoleIDStr := strconv.FormatInt(f.ordinaryNonAdminRole.ID, 10)

		// Add other-api:manage, other-api:read, and authserver:manage-account to selected role.
		roleRR := httptest.NewRecorder()
		HandleRolePermissionsPut(f.db, auditLogger).ServeHTTP(roleRR, newRoleAPIRequest(t, http.MethodPut,
			"/api/v1/admin/roles/"+roleIDStr+"/permissions", api.UpdateRolePermissionsRequest{
				PermissionIDs:         []int64{f.permOtherManage, f.permOtherRead, f.permManageAccount},
				ExpectedPermissionIDs: []int64{},
				ExpectedUserCount:     intPtr(0),
				ExpectedGroupCount:    intPtr(0),
				ExpectedClientCount:   intPtr(0),
			}, roleTestManageScope, map[string]string{"id": roleIDStr}))
		require.Equal(t, http.StatusOK, roleRR.Code, roleRR.Body.String())

		// Add other-api:manage and authserver:manage-account to selected group.
		groupPermRR := httptest.NewRecorder()
		HandleGroupPermissionsPut(f.db, auditLogger).ServeHTTP(groupPermRR, newRoleAPIRequest(t, http.MethodPut,
			"/api/v1/admin/groups/"+groupIDStr+"/permissions", api.UpdateGroupPermissionsRequest{
				PermissionIDs:         []int64{f.permOtherManage, f.permManageAccount},
				ExpectedPermissionIDs: []int64{},
			}, roleTestManageScope, map[string]string{"id": groupIDStr}))
		require.Equal(t, http.StatusOK, groupPermRR.Code, groupPermRR.Body.String())

		// Assign ordinary role (holding other-api:manage and authserver:manage-account) via POST /roles/{id}/groups.
		postRR := httptest.NewRecorder()
		HandleRoleGroupAddPost(f.db, auditLogger).ServeHTTP(postRR, newRoleAPIRequest(t, http.MethodPost,
			"/api/v1/admin/roles/"+nonAdminRoleIDStr+"/groups", api.AddRoleGroupRequest{
				GroupID: f.selectedDefaultGroup.ID,
			}, roleTestManageScope, map[string]string{"id": nonAdminRoleIDStr}))
		require.Equal(t, http.StatusCreated, postRR.Code, postRR.Body.String())

		// Replace group roles keeping only the ordinary role via PUT /groups/{id}/roles.
		putRR := httptest.NewRecorder()
		HandleGroupRolesPut(f.db, auditLogger).ServeHTTP(putRR, newRoleAPIRequest(t, http.MethodPut,
			"/api/v1/admin/groups/"+groupIDStr+"/roles", api.UpdateGroupRolesRequest{
				RoleIDs:         []int64{f.ordinaryNonAdminRole.ID},
				ExpectedRoleIDs: []int64{f.indirectDefaultRole.ID, f.ordinaryNonAdminRole.ID},
			}, roleTestManageScope, map[string]string{"id": groupIDStr}))
		require.Equal(t, http.StatusOK, putRR.Code, putRR.Body.String())
	})

	t.Run("allows promoting former defaults once no longer reachable by either list", func(t *testing.T) {
		f := newNewUserDefaultPromotionFixture(t)
		ctx := context.Background()
		auditLogger := handlermocks.NewAuditLogger(t)
		auditLogger.On("Log", mock.Anything, mock.Anything, mock.Anything).Return()

		// Remove direct default role and default group from defaults.
		require.NoError(t, f.db.DeleteNewUserDefaultRole(ctx, nil, f.defaultRoleLinkID))
		require.NoError(t, f.db.DeleteNewUserDefaultGroup(ctx, nil, f.defaultGroupLinkID))

		// Former direct default role can now receive an administrative permission.
		directRoleIDStr := strconv.FormatInt(f.directDefaultRole.ID, 10)
		directFP := f.reachFingerprint(t, f.directDefaultRole.ID)
		rr := httptest.NewRecorder()
		HandleRolePermissionsPut(f.db, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPut,
			"/api/v1/admin/roles/"+directRoleIDStr+"/permissions", api.UpdateRolePermissionsRequest{
				PermissionIDs:            []int64{f.permBrowserSessions},
				ExpectedPermissionIDs:    []int64{},
				ExpectedUserCount:        intPtr(0),
				ExpectedGroupCount:       intPtr(0),
				ExpectedClientCount:      intPtr(0),
				ExpectedReachFingerprint: directFP,
			}, roleTestManageScope, map[string]string{"id": directRoleIDStr}))
		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

		// Former indirect default role can now receive an administrative permission.
		indirectRoleIDStr := strconv.FormatInt(f.indirectDefaultRole.ID, 10)
		indirectFP := f.reachFingerprint(t, f.indirectDefaultRole.ID)
		rr = httptest.NewRecorder()
		HandleRolePermissionsPut(f.db, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPut,
			"/api/v1/admin/roles/"+indirectRoleIDStr+"/permissions", api.UpdateRolePermissionsRequest{
				PermissionIDs:            []int64{f.permBrowserSessions},
				ExpectedPermissionIDs:    []int64{},
				ExpectedUserCount:        intPtr(0),
				ExpectedGroupCount:       intPtr(1),
				ExpectedClientCount:      intPtr(0),
				ExpectedReachFingerprint: indirectFP,
			}, roleTestManageScope, map[string]string{"id": indirectRoleIDStr}))
		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

		// Former default group can now receive an administrative permission and an administrative role.
		groupIDStr := strconv.FormatInt(f.selectedDefaultGroup.ID, 10)
		rr = httptest.NewRecorder()
		HandleGroupPermissionsPut(f.db, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPut,
			"/api/v1/admin/groups/"+groupIDStr+"/permissions", api.UpdateGroupPermissionsRequest{
				PermissionIDs:         []int64{f.permBrowserSessions},
				ExpectedPermissionIDs: []int64{},
			}, roleTestManageScope, map[string]string{"id": groupIDStr}))
		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

		adminRoleIDStr := strconv.FormatInt(f.ordinaryAdminRole.ID, 10)
		rr = httptest.NewRecorder()
		HandleRoleGroupAddPost(f.db, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPost,
			"/api/v1/admin/roles/"+adminRoleIDStr+"/groups", api.AddRoleGroupRequest{
				GroupID: f.selectedDefaultGroup.ID,
			}, roleTestManageScope, map[string]string{"id": adminRoleIDStr}))
		require.Equal(t, http.StatusCreated, rr.Code, rr.Body.String())
	})
}
