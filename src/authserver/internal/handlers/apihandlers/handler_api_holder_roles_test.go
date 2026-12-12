package apihandlers

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlermocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

const (
	holderRoleOrdinary1 = int64(301)
	holderRoleOrdinary2 = int64(302)
	holderRoleAdmin1    = int64(303)
	holderRoleAdmin2    = int64(304)
)

func TestHandleUserRolesGet(t *testing.T) {
	t.Run("invalid id returns 400", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		rr := httptest.NewRecorder()
		HandleUserRolesGet(database).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/users/abc/roles", nil, "authserver:admin-read", map[string]string{"id": "abc"}))
		assert.Equal(t, http.StatusBadRequest, rr.Code)
	})

	t.Run("missing user returns 404", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return((*record.User)(nil), nil).Once()
		rr := httptest.NewRecorder()
		HandleUserRolesGet(database).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/users/42/roles", nil, "authserver:admin-read", map[string]string{"id": "42"}))
		assert.Equal(t, http.StatusNotFound, rr.Code)
	})

	t.Run("empty roles returns non-nil JSON array", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(&record.User{ID: 42, Email: "u@example.com"}, nil).Once()
		database.On("GetUserRolesByUserID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return([]record.UserRole{}, nil).Once()

		rr := httptest.NewRecorder()
		HandleUserRolesGet(database).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/users/42/roles", nil, "authserver:admin-read", map[string]string{"id": "42"}))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var resp api.GetUserRolesResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.Equal(t, int64(42), resp.User.ID)
		assert.NotNil(t, resp.Roles)
		assert.Empty(t, resp.Roles)
	})

	t.Run("returns user and direct roles with holder counts", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(&record.User{ID: 42, Email: "u@example.com"}, nil).Once()
		database.On("GetUserRolesByUserID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return([]record.UserRole{
			{ID: 1, UserID: 42, RoleID: holderRoleOrdinary1},
		}, nil).Once()
		database.On("GetRolesByIDs", mock.Anything, (*sql.Tx)(nil), []int64{holderRoleOrdinary1}).Return([]record.Role{
			{ID: holderRoleOrdinary1, RoleIdentifier: "billing-viewer", Description: "Reads bills", VisibleToAllClients: true},
		}, nil).Once()
		database.On("CountHoldersPerRole", mock.Anything, (*sql.Tx)(nil)).Return(map[int64]record.RoleHolderCounts{
			holderRoleOrdinary1: {UserCount: 2, GroupCount: 1, ClientCount: 3},
		}, nil).Once()

		rr := httptest.NewRecorder()
		HandleUserRolesGet(database).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/users/42/roles", nil, "authserver:admin-read", map[string]string{"id": "42"}))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var resp api.GetUserRolesResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.Equal(t, int64(42), resp.User.ID)
		require.Len(t, resp.Roles, 1)
		assert.Equal(t, "billing-viewer", resp.Roles[0].RoleIdentifier)
		assert.Equal(t, 2, resp.Roles[0].UserCount)
		assert.Equal(t, 1, resp.Roles[0].GroupCount)
		assert.Equal(t, 3, resp.Roles[0].ClientCount)
	})
}

func TestHandleGroupRolesGet(t *testing.T) {
	t.Run("missing group returns 404", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return((*record.Group)(nil), nil).Once()
		rr := httptest.NewRecorder()
		HandleGroupRolesGet(database).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/groups/7/roles", nil, "authserver:admin-read", map[string]string{"id": "7"}))
		assert.Equal(t, http.StatusNotFound, rr.Code)
	})

	t.Run("returns group with member count and roles with holder counts", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Group{ID: 7, GroupIdentifier: "ops"}, nil).Once()
		database.On("GetGroupRolesByGroupID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return([]record.GroupRole{
			{ID: 1, GroupID: 7, RoleID: holderRoleOrdinary1},
		}, nil).Once()
		database.On("GetRolesByIDs", mock.Anything, (*sql.Tx)(nil), []int64{holderRoleOrdinary1}).Return([]record.Role{
			{ID: holderRoleOrdinary1, RoleIdentifier: "ops-role", VisibleToAllClients: true},
		}, nil).Once()
		database.On("CountHoldersPerRole", mock.Anything, (*sql.Tx)(nil)).Return(map[int64]record.RoleHolderCounts{
			holderRoleOrdinary1: {UserCount: 0, GroupCount: 1, ClientCount: 0},
		}, nil).Once()
		database.On("CountGroupMembers", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(5, nil).Once()
		database.On("CountGroupClientMembersByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{7}).Return(map[int64]int{7: 2}, nil).Once()

		rr := httptest.NewRecorder()
		HandleGroupRolesGet(database).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/groups/7/roles", nil, "authserver:admin-read", map[string]string{"id": "7"}))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var resp api.GetGroupRolesResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.Equal(t, "ops", resp.Group.GroupIdentifier)
		assert.Equal(t, 5, resp.Group.MemberCount)
		assert.Equal(t, 2, resp.Group.ClientMemberCount)
		require.Len(t, resp.Roles, 1)
		assert.Equal(t, "ops-role", resp.Roles[0].RoleIdentifier)
		assert.Equal(t, 1, resp.Roles[0].GroupCount)
	})
}

func TestHandleClientRolesGet(t *testing.T) {
	t.Run("missing client returns 404", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return((*record.Client)(nil), nil).Once()
		rr := httptest.NewRecorder()
		HandleClientRolesGet(database).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/clients/15/roles", nil, "authserver:admin-read", map[string]string{"id": "15"}))
		assert.Equal(t, http.StatusNotFound, rr.Code)
	})

	t.Run("returns client and direct roles", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return(&record.Client{ID: 15, ClientIdentifier: "svc-a"}, nil).Once()
		database.On("GetClientRolesByClientID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return([]record.ClientRole{
			{ID: 1, ClientID: 15, RoleID: holderRoleOrdinary1},
		}, nil).Once()
		database.On("GetRolesByIDs", mock.Anything, (*sql.Tx)(nil), []int64{holderRoleOrdinary1}).Return([]record.Role{
			{ID: holderRoleOrdinary1, RoleIdentifier: "svc-role", VisibleToAllClients: true},
		}, nil).Once()
		database.On("CountHoldersPerRole", mock.Anything, (*sql.Tx)(nil)).Return(map[int64]record.RoleHolderCounts{
			holderRoleOrdinary1: {ClientCount: 1},
		}, nil).Once()

		rr := httptest.NewRecorder()
		HandleClientRolesGet(database).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/clients/15/roles", nil, "authserver:manage-clients", map[string]string{"id": "15"}))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var resp api.GetClientRolesResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.Equal(t, "svc-a", resp.Client.ClientIdentifier)
		require.Len(t, resp.Roles, 1)
		assert.Equal(t, "svc-role", resp.Roles[0].RoleIdentifier)
		assert.Equal(t, 1, resp.Roles[0].ClientCount)
	})
}

func TestHandleUserRolesPut_ValidationAndConcurrency(t *testing.T) {
	t.Run("missing expectedRoleIds returns 400", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		rr := httptest.NewRecorder()
		HandleUserRolesPut(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/users/42/roles",
			map[string]any{"roleIds": []int64{}}, roleTestManageScope, map[string]string{"id": "42"}))
		assert.Equal(t, http.StatusBadRequest, rr.Code)
	})

	t.Run("missing user returns 404", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return((*record.User)(nil), nil).Once()

		rr := httptest.NewRecorder()
		HandleUserRolesPut(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/users/42/roles",
			api.UpdateUserRolesRequest{RoleIDs: []int64{}, ExpectedRoleIDs: []int64{}}, roleTestManageScope, map[string]string{"id": "42"}))
		assert.Equal(t, http.StatusNotFound, rr.Code)
	})

	t.Run("unknown role in roleIds returns 404", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(&record.User{ID: 42}, nil).Once()
		database.On("GetRolesByIDs", mock.Anything, (*sql.Tx)(nil), []int64{999}).Return([]record.Role{}, nil).Once()

		rr := httptest.NewRecorder()
		HandleUserRolesPut(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/users/42/roles",
			api.UpdateUserRolesRequest{RoleIDs: []int64{999}, ExpectedRoleIDs: []int64{}}, roleTestManageScope, map[string]string{"id": "42"}))
		assert.Equal(t, http.StatusNotFound, rr.Code)
	})

	t.Run("stale expectedRoleIds returns 409 CONCURRENT_UPDATE", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(&record.User{ID: 42}, nil).Once()
		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(database, tx)
		database.On("AcquireManagePermissionRow", mock.Anything, tx).Return(permManage, nil).Once()
		database.On("GetUserRolesByUserID", mock.Anything, tx, int64(42)).Return([]record.UserRole{
			{ID: 1, UserID: 42, RoleID: holderRoleOrdinary1},
		}, nil).Once()

		rr := httptest.NewRecorder()
		HandleUserRolesPut(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/users/42/roles",
			api.UpdateUserRolesRequest{RoleIDs: []int64{}, ExpectedRoleIDs: []int64{}}, roleTestManageScope, map[string]string{"id": "42"}))
		require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, "CONCURRENT_UPDATE", errResp.ErrorCode)
	})

	// Concurrent Admin API saves serialize under AcquireManagePermissionRow, so an otherwise
	// permitted save whose expected set differs on reread hits errListChanged; this case injects
	// data.ErrUniqueViolation to verify writeListSaveFailure's mapping.
	t.Run("injected unique violation on insert returns 409 CONCURRENT_UPDATE", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(&record.User{ID: 42}, nil).Once()
		database.On("GetRolesByIDs", mock.Anything, (*sql.Tx)(nil), []int64{holderRoleOrdinary1}).Return([]record.Role{{ID: holderRoleOrdinary1}}, nil).Once()
		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(database, tx)
		database.On("AcquireManagePermissionRow", mock.Anything, tx).Return(permManage, nil).Once()
		database.On("GetUserRolesByUserID", mock.Anything, tx, int64(42)).Return([]record.UserRole{}, nil).Once()
		database.On("CreateUserRole", mock.Anything, tx, mock.AnythingOfType("*record.UserRole")).Return(data.ErrUniqueViolation).Once()

		rr := httptest.NewRecorder()
		HandleUserRolesPut(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/users/42/roles",
			api.UpdateUserRolesRequest{RoleIDs: []int64{holderRoleOrdinary1}, ExpectedRoleIDs: []int64{}}, roleTestManageScope, map[string]string{"id": "42"}))
		require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, "CONCURRENT_UPDATE", errResp.ErrorCode)
	})
}

func TestHandleUserRolesPut_CeilingsLastAdminAndAudit(t *testing.T) {
	t.Run("granular token refused giving an administrative role via grant ceiling with role_ids", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(&record.User{ID: 42}, nil).Once()
		database.On("GetRolesByIDs", mock.Anything, (*sql.Tx)(nil), []int64{holderRoleAdmin1}).Return([]record.Role{{ID: holderRoleAdmin1}}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{holderRoleAdmin1}).Return([]record.RolePermission{
			{RoleID: holderRoleAdmin1, PermissionID: permAdminRead},
		}, nil).Once()
		expectAuthServerPermissions(database)

		var details map[string]interface{}
		auditLogger.On("Log", mock.Anything, audit.EventAdministratorChangeRefused, mock.Anything).Run(func(args mock.Arguments) {
			details = args.Get(2).(map[string]interface{})
		}).Once()

		rr := httptest.NewRecorder()
		HandleUserRolesPut(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/users/42/roles",
			api.UpdateUserRolesRequest{RoleIDs: []int64{holderRoleAdmin1}, ExpectedRoleIDs: []int64{}}, "authserver:manage-users", map[string]string{"id": "42"}))

		assertRoleManageScopeRequired(t, rr)
		assert.Equal(t, "grant", details["ceiling"])
		assert.Equal(t, "user", details["target_kind"])
		assert.Equal(t, int64(42), details["target_id"])
		assert.Equal(t, int64(42), details["user_id"])
		assert.Equal(t, []int64{holderRoleAdmin1}, details["role_ids"])
		assert.Equal(t, []int64{permAdminRead}, details["permission_ids"])
	})

	t.Run("granular token refused changing ordinary roles on an administrator user via target ceiling", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(&record.User{ID: 42}, nil).Once()
		database.On("GetRolesByIDs", mock.Anything, (*sql.Tx)(nil), []int64{holderRoleOrdinary1}).Return([]record.Role{{ID: holderRoleOrdinary1}}, nil).Once()
		// Grant ceiling: role is ordinary
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{holderRoleOrdinary1}).Return([]record.RolePermission{}, nil).Once()
		// Target ceiling: user holds permAdminRead directly
		database.On("GetUserPermissionsByUserID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return([]record.UserPermission{{UserID: 42, PermissionID: permAdminRead}}, nil).Once()
		database.On("GetUserRolesByUserID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return([]record.UserRole{}, nil).Once()
		database.On("GetUserGroupsByUserID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return([]record.UserGroup{}, nil).Once()
		expectAuthServerPermissions(database)

		var details map[string]interface{}
		auditLogger.On("Log", mock.Anything, audit.EventAdministratorChangeRefused, mock.Anything).Run(func(args mock.Arguments) {
			details = args.Get(2).(map[string]interface{})
		}).Once()

		rr := httptest.NewRecorder()
		HandleUserRolesPut(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/users/42/roles",
			api.UpdateUserRolesRequest{RoleIDs: []int64{holderRoleOrdinary1}, ExpectedRoleIDs: []int64{}}, "authserver:manage-users", map[string]string{"id": "42"}))

		assertRoleManageScopeRequired(t, rr)
		assert.Equal(t, "target", details["ceiling"])
		assert.Equal(t, "user", details["target_kind"])
		assert.Equal(t, int64(42), details["target_id"])
	})

	t.Run("granular token refused inside tx when role became administrative under lock", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(&record.User{ID: 42}, nil).Once()
		database.On("GetRolesByIDs", mock.Anything, (*sql.Tx)(nil), []int64{holderRoleOrdinary1}).Return([]record.Role{{ID: holderRoleOrdinary1}}, nil).Once()
		// Pre-tx: role ordinary, user ordinary
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{holderRoleOrdinary1}).Return([]record.RolePermission{}, nil).Once()
		database.On("GetUserPermissionsByUserID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return([]record.UserPermission{}, nil).Once()
		database.On("GetUserRolesByUserID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return([]record.UserRole{}, nil).Once()
		database.On("GetUserGroupsByUserID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return([]record.UserGroup{}, nil).Once()

		// Inside tx: role now holds permManage
		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(database, tx)
		database.On("AcquireManagePermissionRow", mock.Anything, tx).Return(permManage, nil).Once()
		database.On("GetUserRolesByUserID", mock.Anything, tx, int64(42)).Return([]record.UserRole{}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{holderRoleOrdinary1}).Return([]record.RolePermission{
			{RoleID: holderRoleOrdinary1, PermissionID: permManage},
		}, nil).Once()
		expectAuthServerPermissionsOn(database, tx)

		var details map[string]interface{}
		auditLogger.On("Log", mock.Anything, audit.EventAdministratorChangeRefused, mock.Anything).Run(func(args mock.Arguments) {
			details = args.Get(2).(map[string]interface{})
		}).Once()

		rr := httptest.NewRecorder()
		HandleUserRolesPut(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/users/42/roles",
			api.UpdateUserRolesRequest{RoleIDs: []int64{holderRoleOrdinary1}, ExpectedRoleIDs: []int64{}}, "authserver:manage-users", map[string]string{"id": "42"}))

		assertRoleManageScopeRequired(t, rr)
		assert.Equal(t, "grant", details["ceiling"])
		assert.Equal(t, []int64{holderRoleOrdinary1}, details["role_ids"])
		assert.Equal(t, []int64{permManage}, details["permission_ids"])
	})

	t.Run("removing role with manage from last administrator returns 409 LAST_ADMINISTRATOR and audits nothing", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(&record.User{ID: 42}, nil).Once()

		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(database, tx)
		database.On("AcquireManagePermissionRow", mock.Anything, tx).Return(permManage, nil).Once()
		database.On("GetUserRolesByUserID", mock.Anything, tx, int64(42)).Return([]record.UserRole{
			{ID: 55, UserID: 42, RoleID: holderRoleAdmin1},
		}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{holderRoleAdmin1}).Return([]record.RolePermission{
			{RoleID: holderRoleAdmin1, PermissionID: permManage},
		}, nil).Once()
		database.On("CountEnabledUsersHoldingPermission", mock.Anything, tx, permManage).Return(1, nil).Once()
		database.On("DeleteUserRole", mock.Anything, tx, int64(55)).Return(nil).Once()
		database.On("CountEnabledUsersHoldingPermission", mock.Anything, tx, permManage).Return(0, nil).Once()

		rr := httptest.NewRecorder()
		HandleUserRolesPut(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/users/42/roles",
			api.UpdateUserRolesRequest{RoleIDs: []int64{}, ExpectedRoleIDs: []int64{holderRoleAdmin1}}, roleTestManageScope, map[string]string{"id": "42"}))

		require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, "LAST_ADMINISTRATOR", errResp.ErrorCode)
	})

	t.Run("manage caller swapping two administrative roles writes assignment events then two administrative_permission_changed records", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(&record.User{ID: 42}, nil).Once()
		database.On("GetRolesByIDs", mock.Anything, (*sql.Tx)(nil), []int64{holderRoleAdmin2}).Return([]record.Role{{ID: holderRoleAdmin2}}, nil).Once()

		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(database, tx)
		database.On("AcquireManagePermissionRow", mock.Anything, tx).Return(permManage, nil).Once()
		database.On("GetUserRolesByUserID", mock.Anything, tx, int64(42)).Return([]record.UserRole{
			{ID: 55, UserID: 42, RoleID: holderRoleAdmin1},
		}, nil).Once()
		// Last-admin check on removed role
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{holderRoleAdmin1}).Return([]record.RolePermission{
			{RoleID: holderRoleAdmin1, PermissionID: permManage},
		}, nil).Once()
		database.On("CountEnabledUsersHoldingPermission", mock.Anything, tx, permManage).Return(2, nil).Once()
		database.On("DeleteUserRole", mock.Anything, tx, int64(55)).Return(nil).Once()
		database.On("CreateUserRole", mock.Anything, tx, mock.MatchedBy(func(ur *record.UserRole) bool {
			return ur.UserID == 42 && ur.RoleID == holderRoleAdmin2
		})).Return(nil).Once()
		database.On("CountEnabledUsersHoldingPermission", mock.Anything, tx, permManage).Return(1, nil).Once()
		// Audit read on tx for changed roles
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{holderRoleAdmin2, holderRoleAdmin1}).Return([]record.RolePermission{
			{RoleID: holderRoleAdmin2, PermissionID: permAdminRead},
			{RoleID: holderRoleAdmin1, PermissionID: permManage},
		}, nil).Once()
		expectAuthServerPermissionsOn(database, tx)

		var events []string
		var payloads []map[string]interface{}
		auditLogger.On("Log", mock.Anything, mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
			events = append(events, args.Get(1).(string))
			payloads = append(payloads, args.Get(2).(map[string]interface{}))
		}).Times(4)

		rr := httptest.NewRecorder()
		HandleUserRolesPut(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/users/42/roles",
			api.UpdateUserRolesRequest{RoleIDs: []int64{holderRoleAdmin2}, ExpectedRoleIDs: []int64{holderRoleAdmin1}}, roleTestManageScope, map[string]string{"id": "42"}))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		require.Equal(t, []string{
			audit.EventAddedUserRole,
			audit.EventDeletedUserRole,
			audit.EventAdministrativePermissionChanged,
			audit.EventAdministrativePermissionChanged,
		}, events)
		assert.Equal(t, int64(42), payloads[0]["user_id"])
		assert.Equal(t, holderRoleAdmin2, payloads[0]["role_id"])
		assert.Equal(t, int64(42), payloads[1]["user_id"])
		assert.Equal(t, holderRoleAdmin1, payloads[1]["role_id"])

		assert.Equal(t, "granted", payloads[2]["change"])
		assert.Equal(t, "user", payloads[2]["target_kind"])
		assert.Equal(t, int64(42), payloads[2]["target_id"])
		assert.Equal(t, int64(42), payloads[2]["user_id"])
		assert.Equal(t, holderRoleAdmin2, payloads[2]["role_id"])
		assert.Equal(t, []string{"authserver:admin-read"}, payloads[2]["permission_identifiers"])

		assert.Equal(t, "revoked", payloads[3]["change"])
		assert.Equal(t, "user", payloads[3]["target_kind"])
		assert.Equal(t, int64(42), payloads[3]["target_id"])
		assert.Equal(t, int64(42), payloads[3]["user_id"])
		assert.Equal(t, holderRoleAdmin1, payloads[3]["role_id"])
		assert.Equal(t, []string{"authserver:manage"}, payloads[3]["permission_identifiers"])
	})
}

func TestHandleGroupRolesPut(t *testing.T) {
	t.Run("granular token refused giving an administrative role to a group", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Group{ID: 7}, nil).Once()
		database.On("GetRolesByIDs", mock.Anything, (*sql.Tx)(nil), []int64{holderRoleAdmin1}).Return([]record.Role{{ID: holderRoleAdmin1}}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{holderRoleAdmin1}).Return([]record.RolePermission{
			{RoleID: holderRoleAdmin1, PermissionID: permManageUsers},
		}, nil).Once()
		expectAuthServerPermissions(database)

		var details map[string]interface{}
		auditLogger.On("Log", mock.Anything, audit.EventAdministratorChangeRefused, mock.Anything).Run(func(args mock.Arguments) {
			details = args.Get(2).(map[string]interface{})
		}).Once()

		rr := httptest.NewRecorder()
		HandleGroupRolesPut(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/groups/7/roles",
			api.UpdateGroupRolesRequest{RoleIDs: []int64{holderRoleAdmin1}, ExpectedRoleIDs: []int64{}}, "authserver:manage-users", map[string]string{"id": "7"}))

		assertRoleManageScopeRequired(t, rr)
		assert.Equal(t, "grant", details["ceiling"])
		assert.Equal(t, "group", details["target_kind"])
		assert.Equal(t, int64(7), details["target_id"])
		assert.Equal(t, []int64{holderRoleAdmin1}, details["role_ids"])
		assert.Equal(t, []int64{permManageUsers}, details["permission_ids"])
	})

	t.Run("granular token refused changing ordinary roles on an administrative group", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Group{ID: 7}, nil).Once()
		database.On("GetRolesByIDs", mock.Anything, (*sql.Tx)(nil), []int64{holderRoleOrdinary1}).Return([]record.Role{{ID: holderRoleOrdinary1}}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{holderRoleOrdinary1}).Return([]record.RolePermission{}, nil).Once()
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{7}).Return([]record.GroupPermission{
			{GroupID: 7, PermissionID: permAdminRead},
		}, nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{7}).Return([]record.GroupRole{}, nil).Once()
		expectAuthServerPermissions(database)

		var details map[string]interface{}
		auditLogger.On("Log", mock.Anything, audit.EventAdministratorChangeRefused, mock.Anything).Run(func(args mock.Arguments) {
			details = args.Get(2).(map[string]interface{})
		}).Once()

		rr := httptest.NewRecorder()
		HandleGroupRolesPut(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/groups/7/roles",
			api.UpdateGroupRolesRequest{RoleIDs: []int64{holderRoleOrdinary1}, ExpectedRoleIDs: []int64{}}, "authserver:manage-users", map[string]string{"id": "7"}))

		assertRoleManageScopeRequired(t, rr)
		assert.Equal(t, "target", details["ceiling"])
		assert.Equal(t, "group", details["target_kind"])
		assert.Equal(t, int64(7), details["target_id"])
	})

	t.Run("removing role holding manage from last administrator group returns 409 LAST_ADMINISTRATOR", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Group{ID: 7}, nil).Once()

		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(database, tx)
		database.On("AcquireManagePermissionRow", mock.Anything, tx).Return(permManage, nil).Once()
		database.On("GetGroupByID", mock.Anything, tx, int64(7)).Return(&record.Group{ID: 7}, nil).Once()
		database.On("GetGroupRolesByGroupID", mock.Anything, tx, int64(7)).Return([]record.GroupRole{
			{ID: 88, GroupID: 7, RoleID: holderRoleAdmin1},
		}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{holderRoleAdmin1}).Return([]record.RolePermission{
			{RoleID: holderRoleAdmin1, PermissionID: permManage},
		}, nil).Once()
		database.On("CountEnabledUsersHoldingPermission", mock.Anything, tx, permManage).Return(1, nil).Once()
		database.On("DeleteGroupRole", mock.Anything, tx, int64(88)).Return(nil).Once()
		database.On("CountEnabledUsersHoldingPermission", mock.Anything, tx, permManage).Return(0, nil).Once()

		rr := httptest.NewRecorder()
		HandleGroupRolesPut(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/groups/7/roles",
			api.UpdateGroupRolesRequest{RoleIDs: []int64{}, ExpectedRoleIDs: []int64{holderRoleAdmin1}}, roleTestManageScope, map[string]string{"id": "7"}))

		require.Equal(t, http.StatusConflict, rr.Code)
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, "LAST_ADMINISTRATOR", errResp.ErrorCode)
	})

	t.Run("manage caller giving administrative role to group writes added_group_role and administrative_permission_changed", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Group{ID: 7}, nil).Once()
		database.On("GetRolesByIDs", mock.Anything, (*sql.Tx)(nil), []int64{holderRoleAdmin1}).Return([]record.Role{{ID: holderRoleAdmin1}}, nil).Once()

		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(database, tx)
		database.On("AcquireManagePermissionRow", mock.Anything, tx).Return(permManage, nil).Once()
		database.On("GetGroupByID", mock.Anything, tx, int64(7)).Return(&record.Group{ID: 7}, nil).Once()
		database.On("GetGroupRolesByGroupID", mock.Anything, tx, int64(7)).Return([]record.GroupRole{}, nil).Once()
		database.On("CreateGroupRole", mock.Anything, tx, mock.MatchedBy(func(gr *record.GroupRole) bool {
			return gr.GroupID == 7 && gr.RoleID == holderRoleAdmin1
		})).Return(nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{holderRoleAdmin1}).Return([]record.RolePermission{
			{RoleID: holderRoleAdmin1, PermissionID: permAdminRead},
		}, nil).Once()
		expectAuthServerPermissionsOn(database, tx)
		database.On("IsGroupInNewUserDefaults", mock.Anything, tx, int64(7)).Return(false, nil).Once()
		database.On("CountGroupMembers", mock.Anything, tx, int64(7)).Return(5, nil).Once()
		database.On("CountGroupClientMembers", mock.Anything, tx, int64(7)).Return(2, nil).Once()

		var events []string
		var payloads []map[string]interface{}
		auditLogger.On("Log", mock.Anything, mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
			events = append(events, args.Get(1).(string))
			payloads = append(payloads, args.Get(2).(map[string]interface{}))
		}).Times(2)

		rr := httptest.NewRecorder()
		HandleGroupRolesPut(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/groups/7/roles",
			api.UpdateGroupRolesRequest{RoleIDs: []int64{holderRoleAdmin1}, ExpectedRoleIDs: []int64{}}, roleTestManageScope, map[string]string{"id": "7"}))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		require.Equal(t, []string{audit.EventAddedGroupRole, audit.EventAdministrativePermissionChanged}, events)
		assert.Equal(t, int64(7), payloads[0]["group_id"])
		assert.Equal(t, holderRoleAdmin1, payloads[0]["role_id"])
		assert.Equal(t, "granted", payloads[1]["change"])
		assert.Equal(t, "group", payloads[1]["target_kind"])
		assert.Equal(t, int64(7), payloads[1]["target_id"])
		assert.Nil(t, payloads[1]["user_id"])
		assert.Equal(t, holderRoleAdmin1, payloads[1]["role_id"])
		assert.Equal(t, []string{"authserver:admin-read"}, payloads[1]["permission_identifiers"])
		assert.Equal(t, 5, payloads[1]["user_count"])
		assert.Equal(t, 2, payloads[1]["client_count"])
	})

	t.Run("manage caller refused giving administrative role to a new-user default group under lock", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Group{ID: 7}, nil).Once()
		database.On("GetRolesByIDs", mock.Anything, (*sql.Tx)(nil), []int64{holderRoleAdmin1}).Return([]record.Role{{ID: holderRoleAdmin1}}, nil).Once()

		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(database, tx)
		database.On("AcquireManagePermissionRow", mock.Anything, tx).Return(permManage, nil).Once()
		database.On("GetGroupByID", mock.Anything, tx, int64(7)).Return(&record.Group{ID: 7}, nil).Once()
		database.On("GetGroupRolesByGroupID", mock.Anything, tx, int64(7)).Return([]record.GroupRole{}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{holderRoleAdmin1}).Return([]record.RolePermission{
			{RoleID: holderRoleAdmin1, PermissionID: permAdminRead},
		}, nil).Once()
		expectAuthServerPermissionsOn(database, tx)
		database.On("IsGroupInNewUserDefaults", mock.Anything, tx, int64(7)).Return(true, nil).Once()

		rr := httptest.NewRecorder()
		HandleGroupRolesPut(database, auditLogger).ServeHTTP(rr, inRequestLanguage(newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/groups/7/roles",
			api.UpdateGroupRolesRequest{RoleIDs: []int64{holderRoleAdmin1}, ExpectedRoleIDs: []int64{}}, roleTestManageScope, map[string]string{"id": "7"}), "pt-BR"))

		require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, i18n.ErrCodeGroupNewUserDefaultAdministrativeRole, errResp.ErrorCode)
		assert.Contains(t, errResp.ErrorDescription, "novos usuários")
		database.AssertNotCalled(t, "CreateGroupRole", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "DeleteGroupRole", mock.Anything, mock.Anything, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("database error checking new-user default group under lock answers 500", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Group{ID: 7}, nil).Once()
		database.On("GetRolesByIDs", mock.Anything, (*sql.Tx)(nil), []int64{holderRoleAdmin1}).Return([]record.Role{{ID: holderRoleAdmin1}}, nil).Once()

		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(database, tx)
		database.On("AcquireManagePermissionRow", mock.Anything, tx).Return(permManage, nil).Once()
		database.On("GetGroupByID", mock.Anything, tx, int64(7)).Return(&record.Group{ID: 7}, nil).Once()
		database.On("GetGroupRolesByGroupID", mock.Anything, tx, int64(7)).Return([]record.GroupRole{}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{holderRoleAdmin1}).Return([]record.RolePermission{
			{RoleID: holderRoleAdmin1, PermissionID: permAdminRead},
		}, nil).Once()
		expectAuthServerPermissionsOn(database, tx)
		database.On("IsGroupInNewUserDefaults", mock.Anything, tx, int64(7)).Return(false, errs.New("db failure")).Once()

		rr := httptest.NewRecorder()
		HandleGroupRolesPut(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/groups/7/roles",
			api.UpdateGroupRolesRequest{RoleIDs: []int64{holderRoleAdmin1}, ExpectedRoleIDs: []int64{}}, roleTestManageScope, map[string]string{"id": "7"}))

		require.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
		database.AssertNotCalled(t, "CreateGroupRole", mock.Anything, mock.Anything, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})
}

func TestHandleClientRolesPut(t *testing.T) {
	t.Run("public client with client credentials off still allows saving ordinary roles under manage-clients", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		client := &record.Client{ID: 15, ClientIdentifier: "spa", IsPublic: true, ClientCredentialsEnabled: false}
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return(client, nil).Once()
		database.On("GetRolesByIDs", mock.Anything, (*sql.Tx)(nil), []int64{holderRoleOrdinary1}).Return([]record.Role{{ID: holderRoleOrdinary1}}, nil).Once()
		// Pre-tx grant + target ceilings
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{holderRoleOrdinary1}).Return([]record.RolePermission{}, nil).Once()
		database.On("GetClientPermissionsByClientID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return([]record.ClientPermission{}, nil).Once()
		database.On("GetClientRolesByClientID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return([]record.ClientRole{}, nil).Once()
		database.On("GetClientGroupsByClientID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return([]record.ClientGroup{}, nil).Once()

		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(database, tx)
		database.On("AcquireManagePermissionRow", mock.Anything, tx).Return(permManage, nil).Once()
		database.On("GetClientByID", mock.Anything, tx, int64(15)).Return(client, nil).Once()
		database.On("GetClientRolesByClientID", mock.Anything, tx, int64(15)).Return([]record.ClientRole{}, nil).Twice()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{holderRoleOrdinary1}).Return([]record.RolePermission{}, nil).Once()
		database.On("GetClientPermissionsByClientID", mock.Anything, tx, int64(15)).Return([]record.ClientPermission{}, nil).Once()
		database.On("GetClientGroupsByClientID", mock.Anything, tx, int64(15)).Return([]record.ClientGroup{}, nil).Once()
		database.On("CreateClientRole", mock.Anything, tx, mock.MatchedBy(func(cr *record.ClientRole) bool {
			return cr.ClientID == 15 && cr.RoleID == holderRoleOrdinary1
		})).Return(nil).Once()

		auditLogger.On("Log", mock.Anything, audit.EventAddedClientRole, mock.MatchedBy(func(d map[string]interface{}) bool {
			return d["client_id"] == int64(15) && d["role_id"] == holderRoleOrdinary1
		})).Once()

		rr := httptest.NewRecorder()
		HandleClientRolesPut(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/clients/15/roles",
			api.UpdateClientRolesRequest{RoleIDs: []int64{holderRoleOrdinary1}, ExpectedRoleIDs: []int64{}}, "authserver:manage-clients", map[string]string{"id": "15"}))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	})

	t.Run("granular token refused giving an administrative role to a client via grant ceiling", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return(&record.Client{ID: 15, ClientIdentifier: "svc"}, nil).Once()
		database.On("GetRolesByIDs", mock.Anything, (*sql.Tx)(nil), []int64{holderRoleAdmin1}).Return([]record.Role{{ID: holderRoleAdmin1}}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{holderRoleAdmin1}).Return([]record.RolePermission{
			{RoleID: holderRoleAdmin1, PermissionID: permAdminRead},
		}, nil).Once()
		expectAuthServerPermissions(database)

		var details map[string]interface{}
		auditLogger.On("Log", mock.Anything, audit.EventAdministratorChangeRefused, mock.Anything).Run(func(args mock.Arguments) {
			details = args.Get(2).(map[string]interface{})
		}).Once()

		rr := httptest.NewRecorder()
		HandleClientRolesPut(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/clients/15/roles",
			api.UpdateClientRolesRequest{RoleIDs: []int64{holderRoleAdmin1}, ExpectedRoleIDs: []int64{}}, "authserver:manage-clients", map[string]string{"id": "15"}))

		assertRoleManageScopeRequired(t, rr)
		assert.Equal(t, "grant", details["ceiling"])
		assert.Equal(t, "client", details["target_kind"])
		assert.Equal(t, int64(15), details["target_id"])
		assert.Equal(t, []int64{holderRoleAdmin1}, details["role_ids"])
		assert.Equal(t, []int64{permAdminRead}, details["permission_ids"])
		database.AssertNotCalled(t, "CreateClientRole", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("granular token refused inside tx when client gained administrative scopes allowance under lock", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		ordinaryClient := &record.Client{ID: 15, ClientIdentifier: "svc"}
		adminClient := &record.Client{ID: 15, ClientIdentifier: "svc", AdministrativeScopesAllowed: true}
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return(ordinaryClient, nil).Once()
		database.On("GetRolesByIDs", mock.Anything, (*sql.Tx)(nil), []int64{holderRoleOrdinary1}).Return([]record.Role{{ID: holderRoleOrdinary1}}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{holderRoleOrdinary1}).Return([]record.RolePermission{}, nil).Once()
		database.On("GetClientPermissionsByClientID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return([]record.ClientPermission{}, nil).Once()
		database.On("GetClientRolesByClientID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return([]record.ClientRole{}, nil).Once()
		database.On("GetClientGroupsByClientID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return([]record.ClientGroup{}, nil).Once()

		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(database, tx)
		database.On("AcquireManagePermissionRow", mock.Anything, tx).Return(permManage, nil).Once()
		database.On("GetClientByID", mock.Anything, tx, int64(15)).Return(adminClient, nil).Once()
		database.On("GetClientRolesByClientID", mock.Anything, tx, int64(15)).Return([]record.ClientRole{}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{holderRoleOrdinary1}).Return([]record.RolePermission{}, nil).Once()

		var details map[string]interface{}
		auditLogger.On("Log", mock.Anything, audit.EventAdministratorChangeRefused, mock.Anything).Run(func(args mock.Arguments) {
			details = args.Get(2).(map[string]interface{})
		}).Once()

		rr := httptest.NewRecorder()
		HandleClientRolesPut(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/clients/15/roles",
			api.UpdateClientRolesRequest{RoleIDs: []int64{holderRoleOrdinary1}, ExpectedRoleIDs: []int64{}}, "authserver:manage-clients", map[string]string{"id": "15"}))

		assertRoleManageScopeRequired(t, rr)
		assert.Equal(t, "target", details["ceiling"])
		assert.Equal(t, "client", details["target_kind"])
		assert.Equal(t, int64(15), details["target_id"])
	})

	t.Run("manage caller removing manage role from client skips last-administrator guard and writes administrative_permission_changed", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		client := &record.Client{ID: 15, ClientIdentifier: "svc"}
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return(client, nil).Once()

		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(database, tx)
		database.On("AcquireManagePermissionRow", mock.Anything, tx).Return(permManage, nil).Once()
		database.On("GetClientRolesByClientID", mock.Anything, tx, int64(15)).Return([]record.ClientRole{
			{ID: 91, ClientID: 15, RoleID: holderRoleAdmin1},
		}, nil).Once()
		database.On("DeleteClientRole", mock.Anything, tx, int64(91)).Return(nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{holderRoleAdmin1}).Return([]record.RolePermission{
			{RoleID: holderRoleAdmin1, PermissionID: permManage},
		}, nil).Once()
		expectAuthServerPermissionsOn(database, tx)

		var events []string
		var payloads []map[string]interface{}
		auditLogger.On("Log", mock.Anything, mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
			events = append(events, args.Get(1).(string))
			payloads = append(payloads, args.Get(2).(map[string]interface{}))
		}).Times(2)

		rr := httptest.NewRecorder()
		HandleClientRolesPut(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/clients/15/roles",
			api.UpdateClientRolesRequest{RoleIDs: []int64{}, ExpectedRoleIDs: []int64{holderRoleAdmin1}}, roleTestManageScope, map[string]string{"id": "15"}))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		require.Equal(t, []string{audit.EventDeletedClientRole, audit.EventAdministrativePermissionChanged}, events)
		assert.Equal(t, "revoked", payloads[1]["change"])
		assert.Equal(t, "client", payloads[1]["target_kind"])
		assert.Equal(t, int64(15), payloads[1]["target_id"])
		assert.Equal(t, holderRoleAdmin1, payloads[1]["role_id"])
		assert.Equal(t, []string{"authserver:manage"}, payloads[1]["permission_identifiers"])
	})
}
