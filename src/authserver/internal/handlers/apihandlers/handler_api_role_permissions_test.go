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

func TestHandleRolePermissionsGet(t *testing.T) {
	t.Run("returns role with counts and permissions with resources", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		role := &record.Role{ID: 9, RoleIdentifier: "billing", VisibleToAllClients: true}
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(role, nil).Once()
		database.On("RoleLoadPermissions", mock.Anything, (*sql.Tx)(nil), role).Run(func(args mock.Arguments) {
			args.Get(2).(*record.Role).Permissions = []record.Permission{
				{ID: roleTestOrdinaryPerm, PermissionIdentifier: "read", ResourceID: 30},
			}
		}).Return(nil).Once()
		database.On("PermissionsLoadResources", mock.Anything, (*sql.Tx)(nil), mock.AnythingOfType("[]record.Permission")).Run(func(args mock.Arguments) {
			perms := args.Get(2).([]record.Permission)
			perms[0].Resource = record.Resource{ID: 30, ResourceIdentifier: "billing-api"}
		}).Return(nil).Once()
		database.On("CountRoleHolders", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(record.RoleHolderCounts{
			UserCount: 3, GroupCount: 1, ClientCount: 2,
		}, nil).Once()

		rr := httptest.NewRecorder()
		HandleRolePermissionsGet(database).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/roles/9/permissions", nil, "authserver:admin-read", map[string]string{"id": "9"}))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var resp api.GetRolePermissionsResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.Equal(t, "billing", resp.Role.RoleIdentifier)
		assert.Equal(t, 3, resp.Role.UserCount)
		assert.Equal(t, 1, resp.Role.GroupCount)
		assert.Equal(t, 2, resp.Role.ClientCount)
		require.Len(t, resp.Permissions, 1)
		assert.Equal(t, "read", resp.Permissions[0].PermissionIdentifier)
		assert.Equal(t, "billing-api", resp.Permissions[0].Resource.ResourceIdentifier)
	})
}

func TestHandleRolePermissionsPut_Validation(t *testing.T) {
	t.Run("missing expectedPermissionIds returns 400", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9, RoleIdentifier: "r"}, nil).Once()

		req := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/roles/9/permissions", map[string]any{
			"permissionIds":       []int64{},
			"expectedUserCount":   0,
			"expectedGroupCount":  0,
			"expectedClientCount": 0,
		}, roleTestManageScope, map[string]string{"id": "9"})
		rr := httptest.NewRecorder()
		HandleRolePermissionsPut(database, auditLogger).ServeHTTP(rr, req)
		assert.Equal(t, http.StatusBadRequest, rr.Code)
	})

	t.Run("missing or negative holder counts return 400", func(t *testing.T) {
		bodies := []map[string]any{
			{"permissionIds": []int64{}, "expectedPermissionIds": []int64{}, "expectedGroupCount": 0, "expectedClientCount": 0},
			{"permissionIds": []int64{}, "expectedPermissionIds": []int64{}, "expectedUserCount": 0, "expectedClientCount": 0},
			{"permissionIds": []int64{}, "expectedPermissionIds": []int64{}, "expectedUserCount": 0, "expectedGroupCount": 0},
			{"permissionIds": []int64{}, "expectedPermissionIds": []int64{}, "expectedUserCount": -1, "expectedGroupCount": 0, "expectedClientCount": 0},
		}
		for _, body := range bodies {
			database := datamocks.NewDatabase(t)
			auditLogger := handlermocks.NewAuditLogger(t)
			database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9, RoleIdentifier: "r"}, nil).Once()

			req := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/roles/9/permissions", body, roleTestManageScope, map[string]string{"id": "9"})
			rr := httptest.NewRecorder()
			HandleRolePermissionsPut(database, auditLogger).ServeHTTP(rr, req)
			assert.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		}
	})

	t.Run("missing expectedReachFingerprint returns 400 when adding an administrative permission", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9, RoleIdentifier: "r"}, nil).Once()
		database.On("GetPermissionByID", mock.Anything, (*sql.Tx)(nil), permAdminRead).Return(&record.Permission{ID: permAdminRead}, nil).Once()
		expectAuthServerPermissions(database)

		req := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/roles/9/permissions", api.UpdateRolePermissionsRequest{
			PermissionIDs:         []int64{permAdminRead},
			ExpectedPermissionIDs: []int64{},
			ExpectedUserCount:     intPtr(0),
			ExpectedGroupCount:    intPtr(0),
			ExpectedClientCount:   intPtr(0),
		}, roleTestManageScope, map[string]string{"id": "9"})
		rr := httptest.NewRecorder()
		HandleRolePermissionsPut(database, auditLogger).ServeHTTP(rr, req)
		assert.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
	})
}

func TestHandleRolePermissionsPut_Ceilings(t *testing.T) {
	t.Run("granular token refused adding administrative permission via grant ceiling", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9, RoleIdentifier: "r"}, nil).Once()
		database.On("GetPermissionByID", mock.Anything, (*sql.Tx)(nil), permAdminRead).Return(&record.Permission{ID: permAdminRead}, nil).Once()
		expectAuthServerPermissions(database)

		var refusalDetails map[string]interface{}
		auditLogger.On("Log", mock.Anything, audit.EventAdministratorChangeRefused, mock.Anything).Run(func(args mock.Arguments) {
			refusalDetails = args.Get(2).(map[string]interface{})
		}).Once()

		req := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/roles/9/permissions", api.UpdateRolePermissionsRequest{
			PermissionIDs:         []int64{permAdminRead},
			ExpectedPermissionIDs: []int64{},
			ExpectedUserCount:     intPtr(0),
			ExpectedGroupCount:    intPtr(0),
			ExpectedClientCount:   intPtr(0),
		}, roleTestGranularScopes, map[string]string{"id": "9"})
		rr := httptest.NewRecorder()
		HandleRolePermissionsPut(database, auditLogger).ServeHTTP(rr, req)

		assertRoleManageScopeRequired(t, rr)
		assert.Equal(t, ceilingGrant, refusalDetails["ceiling"])
		assert.Equal(t, targetKindRole, refusalDetails["target_kind"])
		assert.Equal(t, int64(9), refusalDetails["target_id"])
		assert.Equal(t, []int64{permAdminRead}, refusalDetails["permission_ids"])
	})

	t.Run("granular token refused changing ordinary permissions on administrative role via target ceiling", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9, RoleIdentifier: "r"}, nil).Once()
		database.On("GetPermissionByID", mock.Anything, (*sql.Tx)(nil), permAdminRead).Return(&record.Permission{ID: permAdminRead}, nil).Once()
		database.On("GetPermissionByID", mock.Anything, (*sql.Tx)(nil), roleTestOrdinaryPerm).Return(&record.Permission{ID: roleTestOrdinaryPerm}, nil).Once()
		expectAuthServerPermissions(database)
		database.On("GetRolePermissionsByRoleID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return([]record.RolePermission{{RoleID: 9, PermissionID: permAdminRead}}, nil).Once()
		expectAuthServerPermissions(database)

		var refusalDetails map[string]interface{}
		auditLogger.On("Log", mock.Anything, audit.EventAdministratorChangeRefused, mock.Anything).Run(func(args mock.Arguments) {
			refusalDetails = args.Get(2).(map[string]interface{})
		}).Once()

		req := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/roles/9/permissions", api.UpdateRolePermissionsRequest{
			PermissionIDs:         []int64{permAdminRead, roleTestOrdinaryPerm},
			ExpectedPermissionIDs: []int64{permAdminRead},
			ExpectedUserCount:     intPtr(0),
			ExpectedGroupCount:    intPtr(0),
			ExpectedClientCount:   intPtr(0),
		}, roleTestGranularScopes, map[string]string{"id": "9"})
		rr := httptest.NewRecorder()
		HandleRolePermissionsPut(database, auditLogger).ServeHTTP(rr, req)

		assertRoleManageScopeRequired(t, rr)
		assert.Equal(t, ceilingTarget, refusalDetails["ceiling"])
		assert.Equal(t, targetKindRole, refusalDetails["target_kind"])
		assert.Equal(t, int64(9), refusalDetails["target_id"])
	})

	t.Run("granular token refused inside transaction under lock when role becomes administrative", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		tx := &sql.Tx{}

		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9, RoleIdentifier: "r"}, nil).Once()
		database.On("GetPermissionByID", mock.Anything, (*sql.Tx)(nil), roleTestOrdinaryPerm).Return(&record.Permission{ID: roleTestOrdinaryPerm}, nil).Once()
		expectAuthServerPermissions(database)
		database.On("GetRolePermissionsByRoleID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return([]record.RolePermission{}, nil).Once()

		datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("GetRoleByID", mock.Anything, tx, int64(9)).Return(&record.Role{ID: 9, RoleIdentifier: "r"}, nil).Once()
		database.On("GetRolePermissionsByRoleID", mock.Anything, tx, int64(9)).Return([]record.RolePermission{{RoleID: 9, PermissionID: permAdminRead}}, nil).Once()
		expectAuthServerPermissionsOn(database, tx)

		auditLogger.On("Log", mock.Anything, audit.EventAdministratorChangeRefused, mock.Anything).Once()

		req := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/roles/9/permissions", api.UpdateRolePermissionsRequest{
			PermissionIDs:         []int64{roleTestOrdinaryPerm},
			ExpectedPermissionIDs: []int64{},
			ExpectedUserCount:     intPtr(0),
			ExpectedGroupCount:    intPtr(0),
			ExpectedClientCount:   intPtr(0),
		}, roleTestGranularScopes, map[string]string{"id": "9"})
		rr := httptest.NewRecorder()
		HandleRolePermissionsPut(database, auditLogger).ServeHTTP(rr, req)

		assertRoleManageScopeRequired(t, rr)
		database.AssertNotCalled(t, "CreateRolePermission", mock.Anything, mock.Anything, mock.Anything)
	})
}

// Conflict precedence (#1116 decision 17):
// 1. CONCURRENT_UPDATE (stored permissions differ from expectedPermissionIds)
// 2. ROLE_HOLDERS_CHANGED (direct holder counts differ from expected*Count)
// 3. ROLE_REACH_CHANGED (reach fingerprint differs when adding an administrative permission)
func TestHandleRolePermissionsPut_ConflictPrecedence(t *testing.T) {
	t.Run("stale list beats stale counts and stale fingerprint -> CONCURRENT_UPDATE", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		tx := &sql.Tx{}

		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9, RoleIdentifier: "r"}, nil).Once()
		database.On("GetPermissionByID", mock.Anything, (*sql.Tx)(nil), permAdminRead).Return(&record.Permission{ID: permAdminRead}, nil).Once()
		expectAuthServerPermissions(database)

		datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("GetRoleByID", mock.Anything, tx, int64(9)).Return(&record.Role{ID: 9, RoleIdentifier: "r"}, nil).Once()
		database.On("GetRolePermissionsByRoleID", mock.Anything, tx, int64(9)).Return([]record.RolePermission{
			{ID: 1, RoleID: 9, PermissionID: roleTestOrdinaryPerm},
		}, nil).Once()

		req := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/roles/9/permissions", api.UpdateRolePermissionsRequest{
			PermissionIDs:            []int64{permAdminRead},
			ExpectedPermissionIDs:    []int64{}, // stale list
			ExpectedUserCount:        intPtr(0), // would also be stale
			ExpectedGroupCount:       intPtr(0),
			ExpectedClientCount:      intPtr(0),
			ExpectedReachFingerprint: "stale-fingerprint",
		}, roleTestManageScope, map[string]string{"id": "9"})
		rr := httptest.NewRecorder()
		HandleRolePermissionsPut(database, auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, "CONCURRENT_UPDATE", errResp.ErrorCode)
		assert.Nil(t, errResp.UserCount)
		database.AssertNotCalled(t, "CountRoleHolders", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "GetRoleReach", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("matching list with stale counts and stale fingerprint -> ROLE_HOLDERS_CHANGED with current counts", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		tx := &sql.Tx{}

		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9, RoleIdentifier: "r"}, nil).Once()
		database.On("GetPermissionByID", mock.Anything, (*sql.Tx)(nil), permAdminRead).Return(&record.Permission{ID: permAdminRead}, nil).Once()
		expectAuthServerPermissions(database)

		datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("GetRoleByID", mock.Anything, tx, int64(9)).Return(&record.Role{ID: 9, RoleIdentifier: "r"}, nil).Once()
		database.On("GetRolePermissionsByRoleID", mock.Anything, tx, int64(9)).Return([]record.RolePermission{}, nil).Once()
		database.On("CountRoleHolders", mock.Anything, tx, int64(9)).Return(record.RoleHolderCounts{UserCount: 1, GroupCount: 0, ClientCount: 2}, nil).Once()

		req := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/roles/9/permissions", api.UpdateRolePermissionsRequest{
			PermissionIDs:            []int64{permAdminRead},
			ExpectedPermissionIDs:    []int64{},
			ExpectedUserCount:        intPtr(0),
			ExpectedGroupCount:       intPtr(0),
			ExpectedClientCount:      intPtr(0),
			ExpectedReachFingerprint: "stale-fingerprint",
		}, roleTestManageScope, map[string]string{"id": "9"})
		rr := httptest.NewRecorder()
		HandleRolePermissionsPut(database, auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
		var raw map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &raw))
		assert.Equal(t, `"ROLE_HOLDERS_CHANGED"`, string(raw["error_code"]))
		assert.Equal(t, "1", string(raw["userCount"]))
		assert.Equal(t, "0", string(raw["groupCount"]))
		assert.Equal(t, "2", string(raw["clientCount"]))
		database.AssertNotCalled(t, "GetRoleReach", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("matching list and counts with stale fingerprint when adding admin permission -> ROLE_REACH_CHANGED", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		tx := &sql.Tx{}

		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9, RoleIdentifier: "r"}, nil).Once()
		database.On("GetPermissionByID", mock.Anything, (*sql.Tx)(nil), permAdminRead).Return(&record.Permission{ID: permAdminRead}, nil).Once()
		expectAuthServerPermissions(database)

		datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("GetRoleByID", mock.Anything, tx, int64(9)).Return(&record.Role{ID: 9, RoleIdentifier: "r"}, nil).Once()
		database.On("GetRolePermissionsByRoleID", mock.Anything, tx, int64(9)).Return([]record.RolePermission{}, nil).Once()
		database.On("CountRoleHolders", mock.Anything, tx, int64(9)).Return(record.RoleHolderCounts{UserCount: 0, GroupCount: 1, ClientCount: 0}, nil).Once()
		database.On("GetRoleReach", mock.Anything, tx, int64(9)).Return(record.RoleReach{UserIDs: []int64{101, 102}}, nil).Once()

		req := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/roles/9/permissions", api.UpdateRolePermissionsRequest{
			PermissionIDs:            []int64{permAdminRead},
			ExpectedPermissionIDs:    []int64{},
			ExpectedUserCount:        intPtr(0),
			ExpectedGroupCount:       intPtr(1),
			ExpectedClientCount:      intPtr(0),
			ExpectedReachFingerprint: "stale-fingerprint",
		}, roleTestManageScope, map[string]string{"id": "9"})
		rr := httptest.NewRecorder()
		HandleRolePermissionsPut(database, auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, "ROLE_REACH_CHANGED", errResp.ErrorCode)
		database.AssertNotCalled(t, "CreateRolePermission", mock.Anything, mock.Anything, mock.Anything)
	})

	// Concurrent Admin API saves serialize under AcquireManagePermissionRow, so an otherwise
	// permitted save whose expected set differs on reread hits errListChanged; this case injects
	// data.ErrUniqueViolation to verify writeListSaveFailure's mapping.
	t.Run("injected unique violation on insert answers 409 CONCURRENT_UPDATE", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		tx := &sql.Tx{}

		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9, RoleIdentifier: "r"}, nil).Once()
		database.On("GetPermissionByID", mock.Anything, (*sql.Tx)(nil), roleTestOrdinaryPerm).Return(&record.Permission{ID: roleTestOrdinaryPerm}, nil).Once()
		expectAuthServerPermissions(database)

		datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("GetRoleByID", mock.Anything, tx, int64(9)).Return(&record.Role{ID: 9, RoleIdentifier: "r"}, nil).Once()
		database.On("GetRolePermissionsByRoleID", mock.Anything, tx, int64(9)).Return([]record.RolePermission{}, nil).Once()
		database.On("CountRoleHolders", mock.Anything, tx, int64(9)).Return(record.RoleHolderCounts{}, nil).Once()
		database.On("CreateRolePermission", mock.Anything, tx, &record.RolePermission{RoleID: 9, PermissionID: roleTestOrdinaryPerm}).
			Return(errs.Wrap(data.ErrUniqueViolation, "duplicate")).Once()

		req := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/roles/9/permissions", api.UpdateRolePermissionsRequest{
			PermissionIDs:         []int64{roleTestOrdinaryPerm},
			ExpectedPermissionIDs: []int64{},
			ExpectedUserCount:     intPtr(0),
			ExpectedGroupCount:    intPtr(0),
			ExpectedClientCount:   intPtr(0),
		}, roleTestManageScope, map[string]string{"id": "9"})
		rr := httptest.NewRecorder()
		HandleRolePermissionsPut(database, auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, "CONCURRENT_UPDATE", errResp.ErrorCode)
	})
}

func TestHandleRolePermissionsPut_LastAdminAndAudit(t *testing.T) {
	t.Run("removing authserver:manage from last holder refused 409 LAST_ADMINISTRATOR", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		tx := &sql.Tx{}

		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9, RoleIdentifier: "admins"}, nil).Once()
		expectAuthServerPermissions(database)

		datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("GetRoleByID", mock.Anything, tx, int64(9)).Return(&record.Role{ID: 9, RoleIdentifier: "admins"}, nil).Once()
		database.On("GetRolePermissionsByRoleID", mock.Anything, tx, int64(9)).Return([]record.RolePermission{
			{ID: 55, RoleID: 9, PermissionID: permManage},
		}, nil).Once()
		database.On("CountRoleHolders", mock.Anything, tx, int64(9)).Return(record.RoleHolderCounts{UserCount: 1}, nil).Once()
		expectHoldersCounted(database, tx, 1, 0)
		database.On("DeleteRolePermission", mock.Anything, tx, int64(55)).Return(nil).Once()

		req := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/roles/9/permissions", api.UpdateRolePermissionsRequest{
			PermissionIDs:         []int64{},
			ExpectedPermissionIDs: []int64{permManage},
			ExpectedUserCount:     intPtr(1),
			ExpectedGroupCount:    intPtr(0),
			ExpectedClientCount:   intPtr(0),
		}, roleTestManageScope, map[string]string{"id": "9"})
		rr := httptest.NewRecorder()
		HandleRolePermissionsPut(database, auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, "LAST_ADMINISTRATOR", errResp.ErrorCode)
	})

	t.Run("swapping one administrative permission for another writes two administrative_permission_changed records", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		tx := &sql.Tx{}
		reach := record.RoleReach{UserIDs: []int64{10}, ClientIDs: []int64{20}}

		// First read the fingerprint through GET /roles/{id}/reach to avoid recomputing it internally.
		reachDB := datamocks.NewDatabase(t)
		reachDB.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9, RoleIdentifier: "ops"}, nil).Once()
		reachDB.On("GetRoleReach", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(reach, nil).Once()
		reachDB.On("GetUsersByIDs", mock.Anything, (*sql.Tx)(nil), []int64{10}).Return(map[int64]record.User{10: {ID: 10}}, nil).Once()
		expectHoldsNothing(reachDB, 10)
		reachDB.On("GetClientsByIDs", mock.Anything, (*sql.Tx)(nil), []int64{20}).Return([]record.Client{{ID: 20, ClientIdentifier: "svc"}}, nil).Once()
		reachDB.On("GetClientPermissionsByClientID", mock.Anything, (*sql.Tx)(nil), int64(20)).Return([]record.ClientPermission{}, nil).Once()
		reachDB.On("GetClientRolesByClientID", mock.Anything, (*sql.Tx)(nil), int64(20)).Return([]record.ClientRole{}, nil).Once()
		reachDB.On("GetClientGroupsByClientID", mock.Anything, (*sql.Tx)(nil), int64(20)).Return([]record.ClientGroup{}, nil).Once()

		reachRR := httptest.NewRecorder()
		HandleRoleReachGet(reachDB).ServeHTTP(reachRR, newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/roles/9/reach", nil, roleTestManageScope, map[string]string{"id": "9"}))
		require.Equal(t, http.StatusOK, reachRR.Code, reachRR.Body.String())
		var reachResp api.GetRoleReachResponse
		require.NoError(t, json.Unmarshal(reachRR.Body.Bytes(), &reachResp))
		require.NotEmpty(t, reachResp.Fingerprint)

		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9, RoleIdentifier: "ops"}, nil).Once()
		database.On("GetPermissionByID", mock.Anything, (*sql.Tx)(nil), permManageUsers).Return(&record.Permission{ID: permManageUsers}, nil).Once()
		expectAuthServerPermissions(database)

		datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("GetRoleByID", mock.Anything, tx, int64(9)).Return(&record.Role{ID: 9, RoleIdentifier: "ops"}, nil).Once()
		database.On("GetRolePermissionsByRoleID", mock.Anything, tx, int64(9)).Return([]record.RolePermission{
			{ID: 55, RoleID: 9, PermissionID: permAdminRead},
		}, nil).Once()
		database.On("CountRoleHolders", mock.Anything, tx, int64(9)).Return(record.RoleHolderCounts{UserCount: 1, GroupCount: 0, ClientCount: 1}, nil).Once()
		database.On("GetRoleReach", mock.Anything, tx, int64(9)).Return(reach, nil).Once()
		database.On("IsRoleInNewUserDefaults", mock.Anything, tx, int64(9)).Return(false, nil).Once()
		database.On("DeleteRolePermission", mock.Anything, tx, int64(55)).Return(nil).Once()
		database.On("CreateRolePermission", mock.Anything, tx, &record.RolePermission{RoleID: 9, PermissionID: permManageUsers}).Return(nil).Once()

		var events []string
		var adminRecords []map[string]interface{}
		auditLogger.On("Log", mock.Anything, mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
			ev := args.Get(1).(string)
			events = append(events, ev)
			if ev == audit.EventAdministrativePermissionChanged {
				adminRecords = append(adminRecords, args.Get(2).(map[string]interface{}))
			}
		}).Times(4)

		req := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/roles/9/permissions", api.UpdateRolePermissionsRequest{
			PermissionIDs:            []int64{permManageUsers},
			ExpectedPermissionIDs:    []int64{permAdminRead},
			ExpectedUserCount:        intPtr(1),
			ExpectedGroupCount:       intPtr(0),
			ExpectedClientCount:      intPtr(1),
			ExpectedReachFingerprint: reachResp.Fingerprint,
		}, roleTestManageScope, map[string]string{"id": "9"})
		rr := httptest.NewRecorder()
		HandleRolePermissionsPut(database, auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assert.Equal(t, []string{
			audit.EventAddedRolePermission,
			audit.EventDeletedRolePermission,
			audit.EventAdministrativePermissionChanged,
			audit.EventAdministrativePermissionChanged,
		}, events)
		require.Len(t, adminRecords, 2)
		assert.Equal(t, changeGranted, adminRecords[0]["change"])
		assert.Equal(t, []string{"authserver:manage-users"}, adminRecords[0]["permission_identifiers"])
		assert.Equal(t, 1, adminRecords[0]["user_count"])
		assert.Equal(t, 0, adminRecords[0]["group_count"])
		assert.Equal(t, 1, adminRecords[0]["client_count"])

		assert.Equal(t, changeRevoked, adminRecords[1]["change"])
		assert.Equal(t, []string{"authserver:admin-read"}, adminRecords[1]["permission_identifiers"])
		assert.Equal(t, 1, adminRecords[1]["user_count"])
		assert.Equal(t, 0, adminRecords[1]["group_count"])
		assert.Equal(t, 1, adminRecords[1]["client_count"])
	})
}

func TestHandleRolePermissionsPut_NewUserDefaultsGuard(t *testing.T) {
	readEmptyReachFingerprint := func(t *testing.T, roleID int64) string {
		t.Helper()
		reachDB := datamocks.NewDatabase(t)
		reachDB.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), roleID).Return(&record.Role{ID: roleID, RoleIdentifier: "customer"}, nil).Once()
		reachDB.On("GetRoleReach", mock.Anything, (*sql.Tx)(nil), roleID).Return(record.RoleReach{}, nil).Once()
		reachRR := httptest.NewRecorder()
		HandleRoleReachGet(reachDB).ServeHTTP(reachRR, newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/roles/9/reach", nil, roleTestManageScope, map[string]string{"id": "9"}))
		require.Equal(t, http.StatusOK, reachRR.Code, reachRR.Body.String())
		var reachResp api.GetRoleReachResponse
		require.NoError(t, json.Unmarshal(reachRR.Body.Bytes(), &reachResp))
		return reachResp.Fingerprint
	}

	t.Run("refuses authserver:manage adding administrative permission to a new-user default role under lock", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		tx := &sql.Tx{}
		fp := readEmptyReachFingerprint(t, 9)

		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9, RoleIdentifier: "customer"}, nil).Once()
		database.On("GetPermissionByID", mock.Anything, (*sql.Tx)(nil), permAdminRead).Return(&record.Permission{ID: permAdminRead}, nil).Once()
		expectAuthServerPermissions(database)

		datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("GetRoleByID", mock.Anything, tx, int64(9)).Return(&record.Role{ID: 9, RoleIdentifier: "customer"}, nil).Once()
		database.On("GetRolePermissionsByRoleID", mock.Anything, tx, int64(9)).Return([]record.RolePermission{}, nil).Once()
		database.On("CountRoleHolders", mock.Anything, tx, int64(9)).Return(record.RoleHolderCounts{}, nil).Once()
		database.On("GetRoleReach", mock.Anything, tx, int64(9)).Return(record.RoleReach{}, nil).Once()
		database.On("IsRoleInNewUserDefaults", mock.Anything, tx, int64(9)).Return(true, nil).Once()

		req := inRequestLanguage(newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/roles/9/permissions", api.UpdateRolePermissionsRequest{
			PermissionIDs:            []int64{permAdminRead},
			ExpectedPermissionIDs:    []int64{},
			ExpectedUserCount:        intPtr(0),
			ExpectedGroupCount:       intPtr(0),
			ExpectedClientCount:      intPtr(0),
			ExpectedReachFingerprint: fp,
		}, roleTestManageScope, map[string]string{"id": "9"}), "pt-BR")
		rr := httptest.NewRecorder()
		HandleRolePermissionsPut(database, auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, i18n.ErrCodeRoleNewUserDefaultAdministrativePermission, errResp.ErrorCode)
		assert.Contains(t, errResp.ErrorDescription, "novos usuários")
		database.AssertNotCalled(t, "CreateRolePermission", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "DeleteRolePermission", mock.Anything, mock.Anything, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("database error checking new-user default role under lock answers 500", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		tx := &sql.Tx{}
		fp := readEmptyReachFingerprint(t, 9)

		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9, RoleIdentifier: "customer"}, nil).Once()
		database.On("GetPermissionByID", mock.Anything, (*sql.Tx)(nil), permAdminRead).Return(&record.Permission{ID: permAdminRead}, nil).Once()
		expectAuthServerPermissions(database)

		datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("GetRoleByID", mock.Anything, tx, int64(9)).Return(&record.Role{ID: 9, RoleIdentifier: "customer"}, nil).Once()
		database.On("GetRolePermissionsByRoleID", mock.Anything, tx, int64(9)).Return([]record.RolePermission{}, nil).Once()
		database.On("CountRoleHolders", mock.Anything, tx, int64(9)).Return(record.RoleHolderCounts{}, nil).Once()
		database.On("GetRoleReach", mock.Anything, tx, int64(9)).Return(record.RoleReach{}, nil).Once()
		database.On("IsRoleInNewUserDefaults", mock.Anything, tx, int64(9)).Return(false, errs.New("db failure")).Once()

		req := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/roles/9/permissions", api.UpdateRolePermissionsRequest{
			PermissionIDs:            []int64{permAdminRead},
			ExpectedPermissionIDs:    []int64{},
			ExpectedUserCount:        intPtr(0),
			ExpectedGroupCount:       intPtr(0),
			ExpectedClientCount:      intPtr(0),
			ExpectedReachFingerprint: fp,
		}, roleTestManageScope, map[string]string{"id": "9"})
		rr := httptest.NewRecorder()
		HandleRolePermissionsPut(database, auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
		database.AssertNotCalled(t, "CreateRolePermission", mock.Anything, mock.Anything, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})
}
