package apihandlers

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlermocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestHandleRoleHoldersGet(t *testing.T) {
	t.Run("role users returns paginated users and non-nil empty array", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9, RoleIdentifier: "r"}, nil).Once()
		database.On("GetRoleUsersPaginated", mock.Anything, (*sql.Tx)(nil), int64(9), 2, 25).Return([]record.User{
			{ID: 10, Email: "a@example.com"},
		}, 30, nil).Once()

		rr := httptest.NewRecorder()
		HandleRoleUsersGet(database).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/roles/9/users?page=2&size=25", nil, "authserver:admin-read", map[string]string{"id": "9"}))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var resp api.GetRoleUsersResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.Equal(t, 30, resp.Total)
		assert.Equal(t, 2, resp.Page)
		assert.Equal(t, 25, resp.Size)
		require.Len(t, resp.Users, 1)
		assert.Equal(t, int64(10), resp.Users[0].ID)
	})

	t.Run("role groups returns paginated groups with member counts", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9, RoleIdentifier: "r"}, nil).Once()
		database.On("GetRoleGroupsPaginated", mock.Anything, (*sql.Tx)(nil), int64(9), 1, 10).Return([]record.Group{
			{ID: 7, GroupIdentifier: "ops"},
		}, 1, nil).Once()
		database.On("CountGroupMembers", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(4, nil).Once()
		database.On("CountGroupClientMembersByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{7}).Return(map[int64]int{7: 3}, nil).Once()

		rr := httptest.NewRecorder()
		HandleRoleGroupsGet(database).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/roles/9/groups", nil, "authserver:manage-users", map[string]string{"id": "9"}))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var resp api.GetRoleGroupsResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.Equal(t, 1, resp.Total)
		require.Len(t, resp.Groups, 1)
		assert.Equal(t, "ops", resp.Groups[0].GroupIdentifier)
		assert.Equal(t, 4, resp.Groups[0].MemberCount)
		assert.Equal(t, 3, resp.Groups[0].ClientMemberCount)
	})

	t.Run("role clients returns paginated clients", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9, RoleIdentifier: "r"}, nil).Once()
		database.On("GetRoleClientsPaginated", mock.Anything, (*sql.Tx)(nil), int64(9), 1, 10).Return([]record.Client{
			{ID: 15, ClientIdentifier: "svc-a"},
		}, 1, nil).Once()

		rr := httptest.NewRecorder()
		HandleRoleClientsGet(database).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/roles/9/clients", nil, "authserver:manage-clients", map[string]string{"id": "9"}))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var resp api.GetRoleClientsResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.Equal(t, 1, resp.Total)
		require.Len(t, resp.Clients, 1)
		assert.Equal(t, "svc-a", resp.Clients[0].ClientIdentifier)
	})

	t.Run("missing role returns 404 on users, groups and clients", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			path    string
			handler func(db *datamocks.Database) http.HandlerFunc
		}{
			{"users", "/api/v1/admin/roles/99/users", func(db *datamocks.Database) http.HandlerFunc { return HandleRoleUsersGet(db) }},
			{"groups", "/api/v1/admin/roles/99/groups", func(db *datamocks.Database) http.HandlerFunc { return HandleRoleGroupsGet(db) }},
			{"clients", "/api/v1/admin/roles/99/clients", func(db *datamocks.Database) http.HandlerFunc { return HandleRoleClientsGet(db) }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(99)).Return((*record.Role)(nil), nil).Once()
				rr := httptest.NewRecorder()
				tc.handler(database).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet, tc.path, nil, "authserver:admin-read", map[string]string{"id": "99"}))
				assert.Equal(t, http.StatusNotFound, rr.Code)
			})
		}
	})
}

func TestHandleRoleUserAddPost(t *testing.T) {
	t.Run("already holds returns 400 localized refusal", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(&record.User{ID: 42}, nil).Once()
		database.On("GetUserRoleByUserIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(42), int64(9)).Return(&record.UserRole{ID: 1, UserID: 42, RoleID: 9}, nil).Once()

		rr := httptest.NewRecorder()
		HandleRoleUserAddPost(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPost, "/api/v1/admin/roles/9/users",
			api.AddRoleUserRequest{UserID: 42}, roleTestManageScope, map[string]string{"id": "9"}))

		require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, i18n.ErrCodeRoleUserAlreadyHolds, errResp.ErrorCode)
	})

	t.Run("concurrent duplicate detected under lock returns 400 localized refusal", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(&record.User{ID: 42}, nil).Once()
		database.On("GetUserRoleByUserIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(42), int64(9)).Return((*record.UserRole)(nil), nil).Once()

		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(database, tx)
		database.On("AcquireManagePermissionRow", mock.Anything, tx).Return(permManage, nil).Once()
		database.On("GetRoleByID", mock.Anything, tx, int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetUserByID", mock.Anything, tx, int64(42)).Return(&record.User{ID: 42}, nil).Once()
		database.On("GetUserRoleByUserIDAndRoleID", mock.Anything, tx, int64(42), int64(9)).Return(&record.UserRole{ID: 1, UserID: 42, RoleID: 9}, nil).Once()

		rr := httptest.NewRecorder()
		HandleRoleUserAddPost(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPost, "/api/v1/admin/roles/9/users",
			api.AddRoleUserRequest{UserID: 42}, roleTestManageScope, map[string]string{"id": "9"}))

		require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, i18n.ErrCodeRoleUserAlreadyHolds, errResp.ErrorCode)
	})

	t.Run("granular token refused giving administrative role with role_ids and permission_ids", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(&record.User{ID: 42}, nil).Once()
		database.On("GetUserRoleByUserIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(42), int64(9)).Return((*record.UserRole)(nil), nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{9}).Return([]record.RolePermission{
			{RoleID: 9, PermissionID: permAdminRead},
		}, nil).Once()
		expectAuthServerPermissions(database)

		var details map[string]interface{}
		auditLogger.On("Log", mock.Anything, audit.EventAdministratorChangeRefused, mock.Anything).Run(func(args mock.Arguments) {
			details = args.Get(2).(map[string]interface{})
		}).Once()

		rr := httptest.NewRecorder()
		HandleRoleUserAddPost(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPost, "/api/v1/admin/roles/9/users",
			api.AddRoleUserRequest{UserID: 42}, "authserver:manage-users", map[string]string{"id": "9"}))

		assertRoleManageScopeRequired(t, rr)
		assert.Equal(t, "grant", details["ceiling"])
		assert.Equal(t, "user", details["target_kind"])
		assert.Equal(t, int64(42), details["target_id"])
		assert.Equal(t, []int64{9}, details["role_ids"])
		assert.Equal(t, []int64{permAdminRead}, details["permission_ids"])
	})

	t.Run("manage token giving administrative role answers 201 and writes added_user_role and administrative_permission_changed", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(&record.User{ID: 42}, nil).Once()
		database.On("GetUserRoleByUserIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(42), int64(9)).Return((*record.UserRole)(nil), nil).Once()

		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(database, tx)
		database.On("AcquireManagePermissionRow", mock.Anything, tx).Return(permManage, nil).Once()
		database.On("GetRoleByID", mock.Anything, tx, int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetUserByID", mock.Anything, tx, int64(42)).Return(&record.User{ID: 42}, nil).Once()
		database.On("GetUserRoleByUserIDAndRoleID", mock.Anything, tx, int64(42), int64(9)).Return((*record.UserRole)(nil), nil).Once()
		database.On("CreateUserRole", mock.Anything, tx, mock.MatchedBy(func(ur *record.UserRole) bool {
			return ur.UserID == 42 && ur.RoleID == 9
		})).Return(nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{9}).Return([]record.RolePermission{
			{RoleID: 9, PermissionID: permManage},
		}, nil).Once()
		expectAuthServerPermissionsOn(database, tx)

		var events []string
		var payloads []map[string]interface{}
		auditLogger.On("Log", mock.Anything, mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
			events = append(events, args.Get(1).(string))
			payloads = append(payloads, args.Get(2).(map[string]interface{}))
		}).Times(2)

		rr := httptest.NewRecorder()
		HandleRoleUserAddPost(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPost, "/api/v1/admin/roles/9/users",
			api.AddRoleUserRequest{UserID: 42}, roleTestManageScope, map[string]string{"id": "9"}))

		require.Equal(t, http.StatusCreated, rr.Code, rr.Body.String())
		require.Equal(t, []string{audit.EventAddedUserRole, audit.EventAdministrativePermissionChanged}, events)
		assert.Equal(t, int64(42), payloads[0]["user_id"])
		assert.Equal(t, int64(9), payloads[0]["role_id"])
		assert.Equal(t, "granted", payloads[1]["change"])
		assert.Equal(t, "user", payloads[1]["target_kind"])
		assert.Equal(t, int64(42), payloads[1]["target_id"])
		assert.Equal(t, int64(42), payloads[1]["user_id"])
		assert.Equal(t, int64(9), payloads[1]["role_id"])
		assert.Equal(t, []string{"authserver:manage"}, payloads[1]["permission_identifiers"])
	})

	t.Run("granular token refused giving ordinary role to administrator user via target ceiling", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(&record.User{ID: 42}, nil).Once()
		database.On("GetUserRoleByUserIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(42), int64(9)).Return((*record.UserRole)(nil), nil).Once()
		// Role 9 is ordinary.
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{9}).Return([]record.RolePermission{}, nil).Once()
		// User 42 is an administrator via role 80.
		database.On("GetUserPermissionsByUserID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return([]record.UserPermission{}, nil).Once()
		database.On("GetUserRolesByUserID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return([]record.UserRole{{UserID: 42, RoleID: 80}}, nil).Once()
		database.On("GetUserGroupsByUserID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return([]record.UserGroup{}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{80}).Return([]record.RolePermission{{RoleID: 80, PermissionID: permManage}}, nil).Once()
		expectAuthServerPermissions(database)

		var details map[string]interface{}
		auditLogger.On("Log", mock.Anything, audit.EventAdministratorChangeRefused, mock.Anything).Run(func(args mock.Arguments) {
			details = args.Get(2).(map[string]interface{})
		}).Once()

		rr := httptest.NewRecorder()
		HandleRoleUserAddPost(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPost, "/api/v1/admin/roles/9/users",
			api.AddRoleUserRequest{UserID: 42}, "authserver:manage-users", map[string]string{"id": "9"}))

		assertRoleManageScopeRequired(t, rr)
		assert.Equal(t, ceilingTarget, details["ceiling"])
		assert.Equal(t, targetKindUser, details["target_kind"])
		assert.Equal(t, int64(42), details["target_id"])
		assert.Equal(t, []int64{80}, details["role_ids"])
		database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
	})

	t.Run("granular token refused under lock when user becomes administrator", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(&record.User{ID: 42}, nil).Once()
		database.On("GetUserRoleByUserIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(42), int64(9)).Return((*record.UserRole)(nil), nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{9}).Return([]record.RolePermission{}, nil).Once()
		expectHoldsNothing(database, 42)

		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(database, tx)
		database.On("AcquireManagePermissionRow", mock.Anything, tx).Return(permManage, nil).Once()
		database.On("GetRoleByID", mock.Anything, tx, int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetUserByID", mock.Anything, tx, int64(42)).Return(&record.User{ID: 42}, nil).Once()
		database.On("GetUserRoleByUserIDAndRoleID", mock.Anything, tx, int64(42), int64(9)).Return((*record.UserRole)(nil), nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{9}).Return([]record.RolePermission{}, nil).Once()
		database.On("GetUserPermissionsByUserID", mock.Anything, tx, int64(42)).Return([]record.UserPermission{}, nil).Once()
		database.On("GetUserRolesByUserID", mock.Anything, tx, int64(42)).Return([]record.UserRole{{UserID: 42, RoleID: 80}}, nil).Once()
		database.On("GetUserGroupsByUserID", mock.Anything, tx, int64(42)).Return([]record.UserGroup{}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{80}).Return([]record.RolePermission{{RoleID: 80, PermissionID: permAdminRead}}, nil).Once()
		expectAuthServerPermissionsOn(database, tx)

		var details map[string]interface{}
		auditLogger.On("Log", mock.Anything, audit.EventAdministratorChangeRefused, mock.Anything).Run(func(args mock.Arguments) {
			details = args.Get(2).(map[string]interface{})
		}).Once()

		rr := httptest.NewRecorder()
		HandleRoleUserAddPost(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPost, "/api/v1/admin/roles/9/users",
			api.AddRoleUserRequest{UserID: 42}, "authserver:manage-users", map[string]string{"id": "9"}))

		assertRoleManageScopeRequired(t, rr)
		assert.Equal(t, ceilingTarget, details["ceiling"])
		assert.Equal(t, targetKindUser, details["target_kind"])
		assert.Equal(t, int64(42), details["target_id"])
		assert.Equal(t, []int64{80}, details["role_ids"])
		database.AssertNotCalled(t, "CreateUserRole", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("granular token giving ordinary role to ordinary user answers 201", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(&record.User{ID: 42}, nil).Once()
		database.On("GetUserRoleByUserIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(42), int64(9)).Return((*record.UserRole)(nil), nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{9}).Return([]record.RolePermission{}, nil).Once()
		expectHoldsNothing(database, 42)

		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(database, tx)
		database.On("AcquireManagePermissionRow", mock.Anything, tx).Return(permManage, nil).Once()
		database.On("GetRoleByID", mock.Anything, tx, int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetUserByID", mock.Anything, tx, int64(42)).Return(&record.User{ID: 42}, nil).Once()
		database.On("GetUserRoleByUserIDAndRoleID", mock.Anything, tx, int64(42), int64(9)).Return((*record.UserRole)(nil), nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{9}).Return([]record.RolePermission{}, nil).Once()
		database.On("GetUserPermissionsByUserID", mock.Anything, tx, int64(42)).Return([]record.UserPermission{}, nil).Once()
		database.On("GetUserRolesByUserID", mock.Anything, tx, int64(42)).Return([]record.UserRole{}, nil).Once()
		database.On("GetUserGroupsByUserID", mock.Anything, tx, int64(42)).Return([]record.UserGroup{}, nil).Once()
		database.On("CreateUserRole", mock.Anything, tx, mock.MatchedBy(func(ur *record.UserRole) bool {
			return ur.UserID == 42 && ur.RoleID == 9
		})).Return(nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventAddedUserRole, mock.Anything).Once()

		rr := httptest.NewRecorder()
		HandleRoleUserAddPost(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPost, "/api/v1/admin/roles/9/users",
			api.AddRoleUserRequest{UserID: 42}, "authserver:manage-users", map[string]string{"id": "9"}))

		require.Equal(t, http.StatusCreated, rr.Code, rr.Body.String())
	})
}

func TestHandleRoleUserDelete(t *testing.T) {
	t.Run("not holder returns 400 localized refusal", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(&record.User{ID: 42}, nil).Once()
		database.On("GetUserRoleByUserIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(42), int64(9)).Return((*record.UserRole)(nil), nil).Once()

		rr := httptest.NewRecorder()
		HandleRoleUserDelete(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodDelete, "/api/v1/admin/roles/9/users/42",
			nil, roleTestManageScope, map[string]string{"id": "9", "userId": "42"}))

		require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, i18n.ErrCodeRoleUserNotHolder, errResp.ErrorCode)
	})

	t.Run("removing role with manage from last administrator returns 409 LAST_ADMINISTRATOR", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(&record.User{ID: 42}, nil).Once()
		database.On("GetUserRoleByUserIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(42), int64(9)).Return(&record.UserRole{ID: 77, UserID: 42, RoleID: 9}, nil).Once()

		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(database, tx)
		database.On("AcquireManagePermissionRow", mock.Anything, tx).Return(permManage, nil).Once()
		database.On("GetUserRoleByUserIDAndRoleID", mock.Anything, tx, int64(42), int64(9)).Return(&record.UserRole{ID: 77, UserID: 42, RoleID: 9}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{9}).Return([]record.RolePermission{
			{RoleID: 9, PermissionID: permManage},
		}, nil).Once()
		database.On("CountEnabledUsersHoldingPermission", mock.Anything, tx, permManage).Return(1, nil).Once()
		database.On("DeleteUserRole", mock.Anything, tx, int64(77)).Return(nil).Once()
		database.On("CountEnabledUsersHoldingPermission", mock.Anything, tx, permManage).Return(0, nil).Once()

		rr := httptest.NewRecorder()
		HandleRoleUserDelete(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodDelete, "/api/v1/admin/roles/9/users/42",
			nil, roleTestManageScope, map[string]string{"id": "9", "userId": "42"}))

		require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, "LAST_ADMINISTRATOR", errResp.ErrorCode)
	})

	t.Run("granular token refused taking administrative role via grant ceiling", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(&record.User{ID: 42}, nil).Once()
		database.On("GetUserRoleByUserIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(42), int64(9)).Return(&record.UserRole{ID: 77, UserID: 42, RoleID: 9}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{9}).Return([]record.RolePermission{
			{RoleID: 9, PermissionID: permAdminRead},
		}, nil).Once()
		expectAuthServerPermissions(database)

		var details map[string]interface{}
		auditLogger.On("Log", mock.Anything, audit.EventAdministratorChangeRefused, mock.Anything).Run(func(args mock.Arguments) {
			details = args.Get(2).(map[string]interface{})
		}).Once()

		rr := httptest.NewRecorder()
		HandleRoleUserDelete(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodDelete, "/api/v1/admin/roles/9/users/42",
			nil, "authserver:manage-users", map[string]string{"id": "9", "userId": "42"}))

		assertRoleManageScopeRequired(t, rr)
		assert.Equal(t, ceilingGrant, details["ceiling"])
		assert.Equal(t, targetKindUser, details["target_kind"])
		assert.Equal(t, int64(42), details["target_id"])
		assert.Equal(t, []int64{9}, details["role_ids"])
		assert.Equal(t, []int64{permAdminRead}, details["permission_ids"])
		database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
	})

	t.Run("granular token refused taking ordinary role from administrator user via target ceiling", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(&record.User{ID: 42}, nil).Once()
		database.On("GetUserRoleByUserIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(42), int64(9)).Return(&record.UserRole{ID: 77, UserID: 42, RoleID: 9}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{9}).Return([]record.RolePermission{}, nil).Once()
		database.On("GetUserPermissionsByUserID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return([]record.UserPermission{}, nil).Once()
		database.On("GetUserRolesByUserID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return([]record.UserRole{{UserID: 42, RoleID: 80}}, nil).Once()
		database.On("GetUserGroupsByUserID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return([]record.UserGroup{}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{80}).Return([]record.RolePermission{{RoleID: 80, PermissionID: permManage}}, nil).Once()
		expectAuthServerPermissions(database)

		var details map[string]interface{}
		auditLogger.On("Log", mock.Anything, audit.EventAdministratorChangeRefused, mock.Anything).Run(func(args mock.Arguments) {
			details = args.Get(2).(map[string]interface{})
		}).Once()

		rr := httptest.NewRecorder()
		HandleRoleUserDelete(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodDelete, "/api/v1/admin/roles/9/users/42",
			nil, "authserver:manage-users", map[string]string{"id": "9", "userId": "42"}))

		assertRoleManageScopeRequired(t, rr)
		assert.Equal(t, ceilingTarget, details["ceiling"])
		assert.Equal(t, targetKindUser, details["target_kind"])
		assert.Equal(t, int64(42), details["target_id"])
		assert.Equal(t, []int64{80}, details["role_ids"])
		database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
	})

	t.Run("granular token refused under lock when role or user becomes administrative", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			setupTx     func(database *datamocks.Database, tx *sql.Tx)
			wantCeiling string
			wantRoles   []int64
		}{
			{
				name: "role became administrative (grant ceiling)",
				setupTx: func(database *datamocks.Database, tx *sql.Tx) {
					database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{9}).Return([]record.RolePermission{{RoleID: 9, PermissionID: permManageUsers}}, nil).Once()
					expectAuthServerPermissionsOn(database, tx)
				},
				wantCeiling: ceilingGrant,
				wantRoles:   []int64{9},
			},
			{
				name: "user became administrative through role (target ceiling)",
				setupTx: func(database *datamocks.Database, tx *sql.Tx) {
					database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{9}).Return([]record.RolePermission{}, nil).Once()
					database.On("GetUserPermissionsByUserID", mock.Anything, tx, int64(42)).Return([]record.UserPermission{}, nil).Once()
					database.On("GetUserRolesByUserID", mock.Anything, tx, int64(42)).Return([]record.UserRole{{UserID: 42, RoleID: 80}}, nil).Once()
					database.On("GetUserGroupsByUserID", mock.Anything, tx, int64(42)).Return([]record.UserGroup{}, nil).Once()
					database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{80}).Return([]record.RolePermission{{RoleID: 80, PermissionID: permManage}}, nil).Once()
					expectAuthServerPermissionsOn(database, tx)
				},
				wantCeiling: ceilingTarget,
				wantRoles:   []int64{80},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlermocks.NewAuditLogger(t)
				database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
				database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(&record.User{ID: 42}, nil).Once()
				database.On("GetUserRoleByUserIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(42), int64(9)).Return(&record.UserRole{ID: 77, UserID: 42, RoleID: 9}, nil).Once()
				database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{9}).Return([]record.RolePermission{}, nil).Once()
				expectHoldsNothing(database, 42)

				tx := &sql.Tx{}
				datamocks.ExpectRunInTransaction(database, tx)
				database.On("AcquireManagePermissionRow", mock.Anything, tx).Return(permManage, nil).Once()
				database.On("GetUserRoleByUserIDAndRoleID", mock.Anything, tx, int64(42), int64(9)).Return(&record.UserRole{ID: 77, UserID: 42, RoleID: 9}, nil).Once()
				tc.setupTx(database, tx)

				var details map[string]interface{}
				auditLogger.On("Log", mock.Anything, audit.EventAdministratorChangeRefused, mock.Anything).Run(func(args mock.Arguments) {
					details = args.Get(2).(map[string]interface{})
				}).Once()

				rr := httptest.NewRecorder()
				HandleRoleUserDelete(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodDelete, "/api/v1/admin/roles/9/users/42",
					nil, "authserver:manage-users", map[string]string{"id": "9", "userId": "42"}))

				assertRoleManageScopeRequired(t, rr)
				assert.Equal(t, tc.wantCeiling, details["ceiling"])
				assert.Equal(t, targetKindUser, details["target_kind"])
				assert.Equal(t, int64(42), details["target_id"])
				assert.Equal(t, tc.wantRoles, details["role_ids"])
				database.AssertNotCalled(t, "DeleteUserRole", mock.Anything, mock.Anything, mock.Anything)
			})
		}
	})

	t.Run("granular token taking ordinary role from ordinary user answers 200 and audits deleted_user_role", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(&record.User{ID: 42}, nil).Once()
		database.On("GetUserRoleByUserIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(42), int64(9)).Return(&record.UserRole{ID: 77, UserID: 42, RoleID: 9}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{9}).Return([]record.RolePermission{}, nil).Once()
		expectHoldsNothing(database, 42)

		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(database, tx)
		database.On("AcquireManagePermissionRow", mock.Anything, tx).Return(permManage, nil).Once()
		database.On("GetUserRoleByUserIDAndRoleID", mock.Anything, tx, int64(42), int64(9)).Return(&record.UserRole{ID: 77, UserID: 42, RoleID: 9}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{9}).Return([]record.RolePermission{}, nil).Once()
		database.On("GetUserPermissionsByUserID", mock.Anything, tx, int64(42)).Return([]record.UserPermission{}, nil).Once()
		database.On("GetUserRolesByUserID", mock.Anything, tx, int64(42)).Return([]record.UserRole{}, nil).Once()
		database.On("GetUserGroupsByUserID", mock.Anything, tx, int64(42)).Return([]record.UserGroup{}, nil).Once()
		database.On("DeleteUserRole", mock.Anything, tx, int64(77)).Return(nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventDeletedUserRole, mock.Anything).Once()

		rr := httptest.NewRecorder()
		HandleRoleUserDelete(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodDelete, "/api/v1/admin/roles/9/users/42",
			nil, "authserver:manage-users", map[string]string{"id": "9", "userId": "42"}))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	})
}

func TestHandleRoleGroupAddAndDelete(t *testing.T) {
	t.Run("add already holds returns 400 localized refusal", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Group{ID: 7}, nil).Once()
		database.On("GetGroupRoleByGroupIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(7), int64(9)).Return(&record.GroupRole{ID: 1, GroupID: 7, RoleID: 9}, nil).Once()

		rr := httptest.NewRecorder()
		HandleRoleGroupAddPost(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPost, "/api/v1/admin/roles/9/groups",
			api.AddRoleGroupRequest{GroupID: 7}, roleTestManageScope, map[string]string{"id": "9"}))

		require.Equal(t, http.StatusBadRequest, rr.Code)
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, i18n.ErrCodeRoleGroupAlreadyHolds, errResp.ErrorCode)
	})

	t.Run("delete not holder returns 400 localized refusal", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Group{ID: 7}, nil).Once()
		database.On("GetGroupRoleByGroupIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(7), int64(9)).Return((*record.GroupRole)(nil), nil).Once()

		rr := httptest.NewRecorder()
		HandleRoleGroupDelete(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodDelete, "/api/v1/admin/roles/9/groups/7",
			nil, roleTestManageScope, map[string]string{"id": "9", "groupId": "7"}))

		require.Equal(t, http.StatusBadRequest, rr.Code)
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, i18n.ErrCodeRoleGroupNotHolder, errResp.ErrorCode)
	})

	t.Run("delete removing manage role from last administrator group returns 409 LAST_ADMINISTRATOR", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Group{ID: 7}, nil).Once()
		database.On("GetGroupRoleByGroupIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(7), int64(9)).Return(&record.GroupRole{ID: 88, GroupID: 7, RoleID: 9}, nil).Once()

		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(database, tx)
		database.On("AcquireManagePermissionRow", mock.Anything, tx).Return(permManage, nil).Once()
		database.On("GetGroupRoleByGroupIDAndRoleID", mock.Anything, tx, int64(7), int64(9)).Return(&record.GroupRole{ID: 88, GroupID: 7, RoleID: 9}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{9}).Return([]record.RolePermission{
			{RoleID: 9, PermissionID: permManage},
		}, nil).Once()
		database.On("CountEnabledUsersHoldingPermission", mock.Anything, tx, permManage).Return(1, nil).Once()
		database.On("DeleteGroupRole", mock.Anything, tx, int64(88)).Return(nil).Once()
		database.On("CountEnabledUsersHoldingPermission", mock.Anything, tx, permManage).Return(0, nil).Once()

		rr := httptest.NewRecorder()
		HandleRoleGroupDelete(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodDelete, "/api/v1/admin/roles/9/groups/7",
			nil, roleTestManageScope, map[string]string{"id": "9", "groupId": "7"}))

		require.Equal(t, http.StatusConflict, rr.Code)
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, "LAST_ADMINISTRATOR", errResp.ErrorCode)
	})

	t.Run("add granular token refused giving administrative role via grant ceiling", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Group{ID: 7}, nil).Once()
		database.On("GetGroupRoleByGroupIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(7), int64(9)).Return((*record.GroupRole)(nil), nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{9}).Return([]record.RolePermission{
			{RoleID: 9, PermissionID: permManageUsers},
		}, nil).Once()
		expectAuthServerPermissions(database)

		var details map[string]interface{}
		auditLogger.On("Log", mock.Anything, audit.EventAdministratorChangeRefused, mock.Anything).Run(func(args mock.Arguments) {
			details = args.Get(2).(map[string]interface{})
		}).Once()

		rr := httptest.NewRecorder()
		HandleRoleGroupAddPost(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPost, "/api/v1/admin/roles/9/groups",
			api.AddRoleGroupRequest{GroupID: 7}, "authserver:manage-users", map[string]string{"id": "9"}))

		assertRoleManageScopeRequired(t, rr)
		assert.Equal(t, ceilingGrant, details["ceiling"])
		assert.Equal(t, targetKindGroup, details["target_kind"])
		assert.Equal(t, int64(7), details["target_id"])
		assert.Equal(t, []int64{9}, details["role_ids"])
		assert.Equal(t, []int64{permManageUsers}, details["permission_ids"])
		database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
	})

	t.Run("add granular token refused giving ordinary role to administrative group via target ceiling", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Group{ID: 7}, nil).Once()
		database.On("GetGroupRoleByGroupIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(7), int64(9)).Return((*record.GroupRole)(nil), nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{9}).Return([]record.RolePermission{}, nil).Once()
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{7}).Return([]record.GroupPermission{}, nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{7}).Return([]record.GroupRole{{GroupID: 7, RoleID: 80}}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{80}).Return([]record.RolePermission{{RoleID: 80, PermissionID: permAdminRead}}, nil).Once()
		expectAuthServerPermissions(database)

		var details map[string]interface{}
		auditLogger.On("Log", mock.Anything, audit.EventAdministratorChangeRefused, mock.Anything).Run(func(args mock.Arguments) {
			details = args.Get(2).(map[string]interface{})
		}).Once()

		rr := httptest.NewRecorder()
		HandleRoleGroupAddPost(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPost, "/api/v1/admin/roles/9/groups",
			api.AddRoleGroupRequest{GroupID: 7}, "authserver:manage-users", map[string]string{"id": "9"}))

		assertRoleManageScopeRequired(t, rr)
		assert.Equal(t, ceilingTarget, details["ceiling"])
		assert.Equal(t, targetKindGroup, details["target_kind"])
		assert.Equal(t, int64(7), details["target_id"])
		assert.Equal(t, []int64{80}, details["role_ids"])
		database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
	})

	t.Run("add granular token refused under lock when role becomes administrative", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Group{ID: 7}, nil).Once()
		database.On("GetGroupRoleByGroupIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(7), int64(9)).Return((*record.GroupRole)(nil), nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{9}).Return([]record.RolePermission{}, nil).Once()
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{7}).Return([]record.GroupPermission{}, nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{7}).Return([]record.GroupRole{}, nil).Once()
		database.On("CountGroupClientMembers", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(0, nil).Once()

		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(database, tx)
		database.On("AcquireManagePermissionRow", mock.Anything, tx).Return(permManage, nil).Once()
		database.On("GetRoleByID", mock.Anything, tx, int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetGroupByID", mock.Anything, tx, int64(7)).Return(&record.Group{ID: 7}, nil).Once()
		database.On("GetGroupRoleByGroupIDAndRoleID", mock.Anything, tx, int64(7), int64(9)).Return((*record.GroupRole)(nil), nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{9}).Return([]record.RolePermission{{RoleID: 9, PermissionID: permManage}}, nil).Once()
		expectAuthServerPermissionsOn(database, tx)

		var details map[string]interface{}
		auditLogger.On("Log", mock.Anything, audit.EventAdministratorChangeRefused, mock.Anything).Run(func(args mock.Arguments) {
			details = args.Get(2).(map[string]interface{})
		}).Once()

		rr := httptest.NewRecorder()
		HandleRoleGroupAddPost(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPost, "/api/v1/admin/roles/9/groups",
			api.AddRoleGroupRequest{GroupID: 7}, "authserver:manage-users", map[string]string{"id": "9"}))

		assertRoleManageScopeRequired(t, rr)
		assert.Equal(t, ceilingGrant, details["ceiling"])
		assert.Equal(t, targetKindGroup, details["target_kind"])
		assert.Equal(t, int64(7), details["target_id"])
		assert.Equal(t, []int64{9}, details["role_ids"])
		database.AssertNotCalled(t, "CreateGroupRole", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("add granular token giving ordinary role to ordinary group answers 201 and audits added_group_role", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Group{ID: 7}, nil).Once()
		database.On("GetGroupRoleByGroupIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(7), int64(9)).Return((*record.GroupRole)(nil), nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{9}).Return([]record.RolePermission{}, nil).Once()
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{7}).Return([]record.GroupPermission{}, nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{7}).Return([]record.GroupRole{}, nil).Once()
		database.On("CountGroupClientMembers", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(0, nil).Once()

		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(database, tx)
		database.On("AcquireManagePermissionRow", mock.Anything, tx).Return(permManage, nil).Once()
		database.On("GetRoleByID", mock.Anything, tx, int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetGroupByID", mock.Anything, tx, int64(7)).Return(&record.Group{ID: 7}, nil).Once()
		database.On("GetGroupRoleByGroupIDAndRoleID", mock.Anything, tx, int64(7), int64(9)).Return((*record.GroupRole)(nil), nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{9}).Return([]record.RolePermission{}, nil).Once()
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, tx, []int64{7}).Return([]record.GroupPermission{}, nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, tx, []int64{7}).Return([]record.GroupRole{}, nil).Once()
		database.On("CountGroupClientMembers", mock.Anything, tx, int64(7)).Return(0, nil).Once()
		database.On("CreateGroupRole", mock.Anything, tx, mock.MatchedBy(func(gr *record.GroupRole) bool {
			return gr.GroupID == 7 && gr.RoleID == 9
		})).Return(nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventAddedGroupRole, mock.Anything).Once()

		rr := httptest.NewRecorder()
		HandleRoleGroupAddPost(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPost, "/api/v1/admin/roles/9/groups",
			api.AddRoleGroupRequest{GroupID: 7}, "authserver:manage-users", map[string]string{"id": "9"}))

		require.Equal(t, http.StatusCreated, rr.Code, rr.Body.String())
	})

	t.Run("delete granular token refused taking administrative role via grant ceiling", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Group{ID: 7}, nil).Once()
		database.On("GetGroupRoleByGroupIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(7), int64(9)).Return(&record.GroupRole{ID: 88, GroupID: 7, RoleID: 9}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{9}).Return([]record.RolePermission{
			{RoleID: 9, PermissionID: permManageUsers},
		}, nil).Once()
		expectAuthServerPermissions(database)

		var details map[string]interface{}
		auditLogger.On("Log", mock.Anything, audit.EventAdministratorChangeRefused, mock.Anything).Run(func(args mock.Arguments) {
			details = args.Get(2).(map[string]interface{})
		}).Once()

		rr := httptest.NewRecorder()
		HandleRoleGroupDelete(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodDelete, "/api/v1/admin/roles/9/groups/7",
			nil, "authserver:manage-users", map[string]string{"id": "9", "groupId": "7"}))

		assertRoleManageScopeRequired(t, rr)
		assert.Equal(t, ceilingGrant, details["ceiling"])
		assert.Equal(t, targetKindGroup, details["target_kind"])
		assert.Equal(t, int64(7), details["target_id"])
		assert.Equal(t, []int64{9}, details["role_ids"])
		assert.Equal(t, []int64{permManageUsers}, details["permission_ids"])
		database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
	})

	t.Run("delete granular token refused taking ordinary role from administrative group via target ceiling", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Group{ID: 7}, nil).Once()
		database.On("GetGroupRoleByGroupIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(7), int64(9)).Return(&record.GroupRole{ID: 88, GroupID: 7, RoleID: 9}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{9}).Return([]record.RolePermission{}, nil).Once()
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{7}).Return([]record.GroupPermission{}, nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{7}).Return([]record.GroupRole{{GroupID: 7, RoleID: 80}}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{80}).Return([]record.RolePermission{{RoleID: 80, PermissionID: permManage}}, nil).Once()
		expectAuthServerPermissions(database)

		var details map[string]interface{}
		auditLogger.On("Log", mock.Anything, audit.EventAdministratorChangeRefused, mock.Anything).Run(func(args mock.Arguments) {
			details = args.Get(2).(map[string]interface{})
		}).Once()

		rr := httptest.NewRecorder()
		HandleRoleGroupDelete(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodDelete, "/api/v1/admin/roles/9/groups/7",
			nil, "authserver:manage-users", map[string]string{"id": "9", "groupId": "7"}))

		assertRoleManageScopeRequired(t, rr)
		assert.Equal(t, ceilingTarget, details["ceiling"])
		assert.Equal(t, targetKindGroup, details["target_kind"])
		assert.Equal(t, int64(7), details["target_id"])
		assert.Equal(t, []int64{80}, details["role_ids"])
		database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
	})

	t.Run("delete granular token refused under lock when role or group becomes administrative", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			setupTx     func(database *datamocks.Database, tx *sql.Tx)
			wantCeiling string
			wantRoles   []int64
		}{
			{
				name: "role became administrative (grant ceiling)",
				setupTx: func(database *datamocks.Database, tx *sql.Tx) {
					database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{9}).Return([]record.RolePermission{{RoleID: 9, PermissionID: permManageUsers}}, nil).Once()
					expectAuthServerPermissionsOn(database, tx)
				},
				wantCeiling: ceilingGrant,
				wantRoles:   []int64{9},
			},
			{
				name: "group became administrative through role (target ceiling)",
				setupTx: func(database *datamocks.Database, tx *sql.Tx) {
					database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{9}).Return([]record.RolePermission{}, nil).Once()
					database.On("GetGroupPermissionsByGroupIDs", mock.Anything, tx, []int64{7}).Return([]record.GroupPermission{}, nil).Once()
					database.On("GetGroupRolesByGroupIDs", mock.Anything, tx, []int64{7}).Return([]record.GroupRole{{GroupID: 7, RoleID: 80}}, nil).Once()
					database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{80}).Return([]record.RolePermission{{RoleID: 80, PermissionID: permManage}}, nil).Once()
					expectAuthServerPermissionsOn(database, tx)
				},
				wantCeiling: ceilingTarget,
				wantRoles:   []int64{80},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlermocks.NewAuditLogger(t)
				database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
				database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Group{ID: 7}, nil).Once()
				database.On("GetGroupRoleByGroupIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(7), int64(9)).Return(&record.GroupRole{ID: 88, GroupID: 7, RoleID: 9}, nil).Once()
				database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{9}).Return([]record.RolePermission{}, nil).Once()
				database.On("GetGroupPermissionsByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{7}).Return([]record.GroupPermission{}, nil).Once()
				database.On("GetGroupRolesByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{7}).Return([]record.GroupRole{}, nil).Once()
				database.On("CountGroupClientMembers", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(0, nil).Once()

				tx := &sql.Tx{}
				datamocks.ExpectRunInTransaction(database, tx)
				database.On("AcquireManagePermissionRow", mock.Anything, tx).Return(permManage, nil).Once()
				database.On("GetGroupRoleByGroupIDAndRoleID", mock.Anything, tx, int64(7), int64(9)).Return(&record.GroupRole{ID: 88, GroupID: 7, RoleID: 9}, nil).Once()
				tc.setupTx(database, tx)

				var details map[string]interface{}
				auditLogger.On("Log", mock.Anything, audit.EventAdministratorChangeRefused, mock.Anything).Run(func(args mock.Arguments) {
					details = args.Get(2).(map[string]interface{})
				}).Once()

				rr := httptest.NewRecorder()
				HandleRoleGroupDelete(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodDelete, "/api/v1/admin/roles/9/groups/7",
					nil, "authserver:manage-users", map[string]string{"id": "9", "groupId": "7"}))

				assertRoleManageScopeRequired(t, rr)
				assert.Equal(t, tc.wantCeiling, details["ceiling"])
				assert.Equal(t, targetKindGroup, details["target_kind"])
				assert.Equal(t, int64(7), details["target_id"])
				assert.Equal(t, tc.wantRoles, details["role_ids"])
				database.AssertNotCalled(t, "DeleteGroupRole", mock.Anything, mock.Anything, mock.Anything)
			})
		}
	})

	t.Run("delete granular token taking ordinary role from ordinary group answers 200 and audits deleted_group_role", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Group{ID: 7}, nil).Once()
		database.On("GetGroupRoleByGroupIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(7), int64(9)).Return(&record.GroupRole{ID: 88, GroupID: 7, RoleID: 9}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{9}).Return([]record.RolePermission{}, nil).Once()
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{7}).Return([]record.GroupPermission{}, nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{7}).Return([]record.GroupRole{}, nil).Once()
		database.On("CountGroupClientMembers", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(0, nil).Once()

		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(database, tx)
		database.On("AcquireManagePermissionRow", mock.Anything, tx).Return(permManage, nil).Once()
		database.On("GetGroupRoleByGroupIDAndRoleID", mock.Anything, tx, int64(7), int64(9)).Return(&record.GroupRole{ID: 88, GroupID: 7, RoleID: 9}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{9}).Return([]record.RolePermission{}, nil).Once()
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, tx, []int64{7}).Return([]record.GroupPermission{}, nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, tx, []int64{7}).Return([]record.GroupRole{}, nil).Once()
		database.On("CountGroupClientMembers", mock.Anything, tx, int64(7)).Return(0, nil).Once()
		database.On("DeleteGroupRole", mock.Anything, tx, int64(88)).Return(nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventDeletedGroupRole, mock.Anything).Once()

		rr := httptest.NewRecorder()
		HandleRoleGroupDelete(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodDelete, "/api/v1/admin/roles/9/groups/7",
			nil, "authserver:manage-users", map[string]string{"id": "9", "groupId": "7"}))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	})

	t.Run("add manage caller refused giving administrative role to a new-user default group under lock", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Group{ID: 7}, nil).Once()
		database.On("GetGroupRoleByGroupIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(7), int64(9)).Return((*record.GroupRole)(nil), nil).Once()

		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(database, tx)
		database.On("AcquireManagePermissionRow", mock.Anything, tx).Return(permManage, nil).Once()
		database.On("GetRoleByID", mock.Anything, tx, int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetGroupByID", mock.Anything, tx, int64(7)).Return(&record.Group{ID: 7}, nil).Once()
		database.On("GetGroupRoleByGroupIDAndRoleID", mock.Anything, tx, int64(7), int64(9)).Return((*record.GroupRole)(nil), nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{9}).Return([]record.RolePermission{
			{RoleID: 9, PermissionID: permManageUsers},
		}, nil).Once()
		expectAuthServerPermissionsOn(database, tx)
		database.On("IsGroupInNewUserDefaults", mock.Anything, tx, int64(7)).Return(true, nil).Once()

		rr := httptest.NewRecorder()
		HandleRoleGroupAddPost(database, auditLogger).ServeHTTP(rr, inRequestLanguage(newRoleAPIRequest(t, http.MethodPost, "/api/v1/admin/roles/9/groups",
			api.AddRoleGroupRequest{GroupID: 7}, roleTestManageScope, map[string]string{"id": "9"}), "pt-BR"))

		require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, i18n.ErrCodeGroupNewUserDefaultAdministrativeRole, errResp.ErrorCode)
		assert.Contains(t, errResp.ErrorDescription, "novos usuários")
		database.AssertNotCalled(t, "CreateGroupRole", mock.Anything, mock.Anything, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("add database error checking new-user default group under lock answers 500", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Group{ID: 7}, nil).Once()
		database.On("GetGroupRoleByGroupIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(7), int64(9)).Return((*record.GroupRole)(nil), nil).Once()

		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(database, tx)
		database.On("AcquireManagePermissionRow", mock.Anything, tx).Return(permManage, nil).Once()
		database.On("GetRoleByID", mock.Anything, tx, int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetGroupByID", mock.Anything, tx, int64(7)).Return(&record.Group{ID: 7}, nil).Once()
		database.On("GetGroupRoleByGroupIDAndRoleID", mock.Anything, tx, int64(7), int64(9)).Return((*record.GroupRole)(nil), nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{9}).Return([]record.RolePermission{
			{RoleID: 9, PermissionID: permManageUsers},
		}, nil).Once()
		expectAuthServerPermissionsOn(database, tx)
		database.On("IsGroupInNewUserDefaults", mock.Anything, tx, int64(7)).Return(false, sql.ErrConnDone).Once()

		rr := httptest.NewRecorder()
		HandleRoleGroupAddPost(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPost, "/api/v1/admin/roles/9/groups",
			api.AddRoleGroupRequest{GroupID: 7}, roleTestManageScope, map[string]string{"id": "9"}))

		require.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
		database.AssertNotCalled(t, "CreateGroupRole", mock.Anything, mock.Anything, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})
}

func TestHandleRoleClientAddAndDelete(t *testing.T) {
	t.Run("add already holds returns 400 localized refusal", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return(&record.Client{ID: 15}, nil).Once()
		database.On("GetClientRoleByClientIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(15), int64(9)).Return(&record.ClientRole{ID: 1, ClientID: 15, RoleID: 9}, nil).Once()

		rr := httptest.NewRecorder()
		HandleRoleClientAddPost(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPost, "/api/v1/admin/roles/9/clients",
			api.AddRoleClientRequest{ClientID: 15}, roleTestManageScope, map[string]string{"id": "9"}))

		require.Equal(t, http.StatusBadRequest, rr.Code)
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, i18n.ErrCodeRoleClientAlreadyHolds, errResp.ErrorCode)
	})

	t.Run("delete not holder returns 400 localized refusal", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return(&record.Client{ID: 15}, nil).Once()
		database.On("GetClientRoleByClientIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(15), int64(9)).Return((*record.ClientRole)(nil), nil).Once()

		rr := httptest.NewRecorder()
		HandleRoleClientDelete(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodDelete, "/api/v1/admin/roles/9/clients/15",
			nil, roleTestManageScope, map[string]string{"id": "9", "clientId": "15"}))

		require.Equal(t, http.StatusBadRequest, rr.Code)
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, i18n.ErrCodeRoleClientNotHolder, errResp.ErrorCode)
	})

	t.Run("granular token refused taking administrative role from client", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return(&record.Client{ID: 15}, nil).Once()
		database.On("GetClientRoleByClientIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(15), int64(9)).Return(&record.ClientRole{ID: 91, ClientID: 15, RoleID: 9}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{9}).Return([]record.RolePermission{
			{RoleID: 9, PermissionID: permManageClients},
		}, nil).Once()
		expectAuthServerPermissions(database)

		var details map[string]interface{}
		auditLogger.On("Log", mock.Anything, audit.EventAdministratorChangeRefused, mock.Anything).Run(func(args mock.Arguments) {
			details = args.Get(2).(map[string]interface{})
		}).Once()

		rr := httptest.NewRecorder()
		HandleRoleClientDelete(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodDelete, "/api/v1/admin/roles/9/clients/15",
			nil, "authserver:manage-clients", map[string]string{"id": "9", "clientId": "15"}))

		assertRoleManageScopeRequired(t, rr)
		assert.Equal(t, "grant", details["ceiling"])
		assert.Equal(t, "client", details["target_kind"])
		assert.Equal(t, int64(15), details["target_id"])
		assert.Equal(t, []int64{9}, details["role_ids"])
		assert.Equal(t, []int64{permManageClients}, details["permission_ids"])
	})

	t.Run("manage token adding and deleting administrative role on client writes events and administrative_permission_changed", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return(&record.Client{ID: 15, IsPublic: true}, nil).Once()
		database.On("GetClientRoleByClientIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(15), int64(9)).Return((*record.ClientRole)(nil), nil).Once()

		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(database, tx)
		database.On("AcquireManagePermissionRow", mock.Anything, tx).Return(permManage, nil).Once()
		database.On("GetRoleByID", mock.Anything, tx, int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetClientByID", mock.Anything, tx, int64(15)).Return(&record.Client{ID: 15, IsPublic: true}, nil).Once()
		database.On("GetClientRoleByClientIDAndRoleID", mock.Anything, tx, int64(15), int64(9)).Return((*record.ClientRole)(nil), nil).Once()
		database.On("CreateClientRole", mock.Anything, tx, mock.MatchedBy(func(cr *record.ClientRole) bool {
			return cr.ClientID == 15 && cr.RoleID == 9
		})).Return(nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{9}).Return([]record.RolePermission{
			{RoleID: 9, PermissionID: permManageClients},
		}, nil).Once()
		expectAuthServerPermissionsOn(database, tx)

		var events []string
		var payloads []map[string]interface{}
		auditLogger.On("Log", mock.Anything, mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
			events = append(events, args.Get(1).(string))
			payloads = append(payloads, args.Get(2).(map[string]interface{}))
		}).Times(2)

		rr := httptest.NewRecorder()
		HandleRoleClientAddPost(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPost, "/api/v1/admin/roles/9/clients",
			api.AddRoleClientRequest{ClientID: 15}, roleTestManageScope, map[string]string{"id": "9"}))

		require.Equal(t, http.StatusCreated, rr.Code, rr.Body.String())
		require.Equal(t, []string{audit.EventAddedClientRole, audit.EventAdministrativePermissionChanged}, events)
		assert.Equal(t, "granted", payloads[1]["change"])
		assert.Equal(t, "client", payloads[1]["target_kind"])
		assert.Equal(t, int64(15), payloads[1]["target_id"])
		assert.Equal(t, int64(9), payloads[1]["role_id"])
		assert.Equal(t, []string{"authserver:manage-clients"}, payloads[1]["permission_identifiers"])
	})

	t.Run("add granular token refused giving administrative role to client via grant ceiling", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return(&record.Client{ID: 15}, nil).Once()
		database.On("GetClientRoleByClientIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(15), int64(9)).Return((*record.ClientRole)(nil), nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{9}).Return([]record.RolePermission{
			{RoleID: 9, PermissionID: permManageClients},
		}, nil).Once()
		expectAuthServerPermissions(database)

		var details map[string]interface{}
		auditLogger.On("Log", mock.Anything, audit.EventAdministratorChangeRefused, mock.Anything).Run(func(args mock.Arguments) {
			details = args.Get(2).(map[string]interface{})
		}).Once()

		rr := httptest.NewRecorder()
		HandleRoleClientAddPost(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPost, "/api/v1/admin/roles/9/clients",
			api.AddRoleClientRequest{ClientID: 15}, "authserver:manage-clients", map[string]string{"id": "9"}))

		assertRoleManageScopeRequired(t, rr)
		assert.Equal(t, ceilingGrant, details["ceiling"])
		assert.Equal(t, targetKindClient, details["target_kind"])
		assert.Equal(t, int64(15), details["target_id"])
		assert.Equal(t, []int64{9}, details["role_ids"])
		assert.Equal(t, []int64{permManageClients}, details["permission_ids"])
		database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
	})

	t.Run("add granular token refused giving ordinary role to administrator client via target ceiling", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return(&record.Client{ID: 15}, nil).Once()
		database.On("GetClientRoleByClientIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(15), int64(9)).Return((*record.ClientRole)(nil), nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{9}).Return([]record.RolePermission{}, nil).Once()
		database.On("GetClientPermissionsByClientID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return([]record.ClientPermission{}, nil).Once()
		database.On("GetClientRolesByClientID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return([]record.ClientRole{{ClientID: 15, RoleID: 80}}, nil).Once()
		database.On("GetClientGroupsByClientID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return([]record.ClientGroup{}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{80}).Return([]record.RolePermission{{RoleID: 80, PermissionID: permManage}}, nil).Once()
		expectAuthServerPermissions(database)

		var details map[string]interface{}
		auditLogger.On("Log", mock.Anything, audit.EventAdministratorChangeRefused, mock.Anything).Run(func(args mock.Arguments) {
			details = args.Get(2).(map[string]interface{})
		}).Once()

		rr := httptest.NewRecorder()
		HandleRoleClientAddPost(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPost, "/api/v1/admin/roles/9/clients",
			api.AddRoleClientRequest{ClientID: 15}, "authserver:manage-clients", map[string]string{"id": "9"}))

		assertRoleManageScopeRequired(t, rr)
		assert.Equal(t, ceilingTarget, details["ceiling"])
		assert.Equal(t, targetKindClient, details["target_kind"])
		assert.Equal(t, int64(15), details["target_id"])
		assert.Equal(t, []int64{80}, details["role_ids"])
		database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
	})

	t.Run("add granular token refused under lock when role or client becomes administrative", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			setupTx     func(database *datamocks.Database, tx *sql.Tx)
			wantCeiling string
			wantRoles   []int64
		}{
			{
				name: "role became administrative (grant ceiling)",
				setupTx: func(database *datamocks.Database, tx *sql.Tx) {
					database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{9}).Return([]record.RolePermission{{RoleID: 9, PermissionID: permManageClients}}, nil).Once()
					expectAuthServerPermissionsOn(database, tx)
				},
				wantCeiling: ceilingGrant,
				wantRoles:   []int64{9},
			},
			{
				name: "client became administrative through role (target ceiling)",
				setupTx: func(database *datamocks.Database, tx *sql.Tx) {
					database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{9}).Return([]record.RolePermission{}, nil).Once()
					database.On("GetClientPermissionsByClientID", mock.Anything, tx, int64(15)).Return([]record.ClientPermission{}, nil).Once()
					database.On("GetClientRolesByClientID", mock.Anything, tx, int64(15)).Return([]record.ClientRole{{ClientID: 15, RoleID: 80}}, nil).Once()
					database.On("GetClientGroupsByClientID", mock.Anything, tx, int64(15)).Return([]record.ClientGroup{}, nil).Once()
					database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{80}).Return([]record.RolePermission{{RoleID: 80, PermissionID: permManage}}, nil).Once()
					expectAuthServerPermissionsOn(database, tx)
				},
				wantCeiling: ceilingTarget,
				wantRoles:   []int64{80},
			},
			{
				name: "client became administrative through group role (target ceiling)",
				setupTx: func(database *datamocks.Database, tx *sql.Tx) {
					database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{9}).Return([]record.RolePermission{}, nil).Once()
					database.On("GetClientPermissionsByClientID", mock.Anything, tx, int64(15)).Return([]record.ClientPermission{}, nil).Once()
					database.On("GetClientRolesByClientID", mock.Anything, tx, int64(15)).Return([]record.ClientRole{}, nil).Once()
					database.On("GetClientGroupsByClientID", mock.Anything, tx, int64(15)).Return([]record.ClientGroup{{ClientID: 15, GroupID: 70}}, nil).Once()
					database.On("GetGroupPermissionsByGroupIDs", mock.Anything, tx, []int64{70}).Return([]record.GroupPermission{}, nil).Once()
					database.On("GetGroupRolesByGroupIDs", mock.Anything, tx, []int64{70}).Return([]record.GroupRole{{GroupID: 70, RoleID: 81}}, nil).Once()
					database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{81}).Return([]record.RolePermission{{RoleID: 81, PermissionID: permManage}}, nil).Once()
					expectAuthServerPermissionsOn(database, tx)
				},
				wantCeiling: ceilingTarget,
				wantRoles:   []int64{81},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlermocks.NewAuditLogger(t)
				database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
				database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return(&record.Client{ID: 15}, nil).Once()
				database.On("GetClientRoleByClientIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(15), int64(9)).Return((*record.ClientRole)(nil), nil).Once()
				database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{9}).Return([]record.RolePermission{}, nil).Once()
				database.On("GetClientPermissionsByClientID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return([]record.ClientPermission{}, nil).Once()
				database.On("GetClientRolesByClientID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return([]record.ClientRole{}, nil).Once()
				database.On("GetClientGroupsByClientID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return([]record.ClientGroup{}, nil).Once()

				tx := &sql.Tx{}
				datamocks.ExpectRunInTransaction(database, tx)
				database.On("AcquireManagePermissionRow", mock.Anything, tx).Return(permManage, nil).Once()
				database.On("GetRoleByID", mock.Anything, tx, int64(9)).Return(&record.Role{ID: 9}, nil).Once()
				database.On("GetClientByID", mock.Anything, tx, int64(15)).Return(&record.Client{ID: 15}, nil).Once()
				database.On("GetClientRoleByClientIDAndRoleID", mock.Anything, tx, int64(15), int64(9)).Return((*record.ClientRole)(nil), nil).Once()
				tc.setupTx(database, tx)

				var details map[string]interface{}
				auditLogger.On("Log", mock.Anything, audit.EventAdministratorChangeRefused, mock.Anything).Run(func(args mock.Arguments) {
					details = args.Get(2).(map[string]interface{})
				}).Once()

				rr := httptest.NewRecorder()
				HandleRoleClientAddPost(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPost, "/api/v1/admin/roles/9/clients",
					api.AddRoleClientRequest{ClientID: 15}, "authserver:manage-clients", map[string]string{"id": "9"}))

				assertRoleManageScopeRequired(t, rr)
				assert.Equal(t, tc.wantCeiling, details["ceiling"])
				assert.Equal(t, targetKindClient, details["target_kind"])
				assert.Equal(t, int64(15), details["target_id"])
				assert.Equal(t, tc.wantRoles, details["role_ids"])
				database.AssertNotCalled(t, "CreateClientRole", mock.Anything, mock.Anything, mock.Anything)
			})
		}
	})

	t.Run("delete granular token refused taking ordinary role from administrator client via target ceiling", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return(&record.Client{ID: 15}, nil).Once()
		database.On("GetClientRoleByClientIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(15), int64(9)).Return(&record.ClientRole{ID: 91, ClientID: 15, RoleID: 9}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{9}).Return([]record.RolePermission{}, nil).Once()
		database.On("GetClientPermissionsByClientID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return([]record.ClientPermission{}, nil).Once()
		database.On("GetClientRolesByClientID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return([]record.ClientRole{{ClientID: 15, RoleID: 80}}, nil).Once()
		database.On("GetClientGroupsByClientID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return([]record.ClientGroup{}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{80}).Return([]record.RolePermission{{RoleID: 80, PermissionID: permManage}}, nil).Once()
		expectAuthServerPermissions(database)

		var details map[string]interface{}
		auditLogger.On("Log", mock.Anything, audit.EventAdministratorChangeRefused, mock.Anything).Run(func(args mock.Arguments) {
			details = args.Get(2).(map[string]interface{})
		}).Once()

		rr := httptest.NewRecorder()
		HandleRoleClientDelete(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodDelete, "/api/v1/admin/roles/9/clients/15",
			nil, "authserver:manage-clients", map[string]string{"id": "9", "clientId": "15"}))

		assertRoleManageScopeRequired(t, rr)
		assert.Equal(t, ceilingTarget, details["ceiling"])
		assert.Equal(t, targetKindClient, details["target_kind"])
		assert.Equal(t, int64(15), details["target_id"])
		assert.Equal(t, []int64{80}, details["role_ids"])
		database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
	})

	t.Run("delete granular token refused under lock when role or client becomes administrative", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			setupTx     func(database *datamocks.Database, tx *sql.Tx)
			wantCeiling string
			wantRoles   []int64
		}{
			{
				name: "role became administrative (grant ceiling)",
				setupTx: func(database *datamocks.Database, tx *sql.Tx) {
					database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{9}).Return([]record.RolePermission{{RoleID: 9, PermissionID: permManageClients}}, nil).Once()
					expectAuthServerPermissionsOn(database, tx)
				},
				wantCeiling: ceilingGrant,
				wantRoles:   []int64{9},
			},
			{
				name: "client became administrative through role (target ceiling)",
				setupTx: func(database *datamocks.Database, tx *sql.Tx) {
					database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{9}).Return([]record.RolePermission{}, nil).Once()
					database.On("GetClientPermissionsByClientID", mock.Anything, tx, int64(15)).Return([]record.ClientPermission{}, nil).Once()
					database.On("GetClientRolesByClientID", mock.Anything, tx, int64(15)).Return([]record.ClientRole{{ClientID: 15, RoleID: 80}}, nil).Once()
					database.On("GetClientGroupsByClientID", mock.Anything, tx, int64(15)).Return([]record.ClientGroup{}, nil).Once()
					database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{80}).Return([]record.RolePermission{{RoleID: 80, PermissionID: permManage}}, nil).Once()
					expectAuthServerPermissionsOn(database, tx)
				},
				wantCeiling: ceilingTarget,
				wantRoles:   []int64{80},
			},
			{
				name: "client became administrative through group role (target ceiling)",
				setupTx: func(database *datamocks.Database, tx *sql.Tx) {
					database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{9}).Return([]record.RolePermission{}, nil).Once()
					database.On("GetClientPermissionsByClientID", mock.Anything, tx, int64(15)).Return([]record.ClientPermission{}, nil).Once()
					database.On("GetClientRolesByClientID", mock.Anything, tx, int64(15)).Return([]record.ClientRole{}, nil).Once()
					database.On("GetClientGroupsByClientID", mock.Anything, tx, int64(15)).Return([]record.ClientGroup{{ClientID: 15, GroupID: 70}}, nil).Once()
					database.On("GetGroupPermissionsByGroupIDs", mock.Anything, tx, []int64{70}).Return([]record.GroupPermission{}, nil).Once()
					database.On("GetGroupRolesByGroupIDs", mock.Anything, tx, []int64{70}).Return([]record.GroupRole{{GroupID: 70, RoleID: 81}}, nil).Once()
					database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{81}).Return([]record.RolePermission{{RoleID: 81, PermissionID: permManage}}, nil).Once()
					expectAuthServerPermissionsOn(database, tx)
				},
				wantCeiling: ceilingTarget,
				wantRoles:   []int64{81},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlermocks.NewAuditLogger(t)
				database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
				database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return(&record.Client{ID: 15}, nil).Once()
				database.On("GetClientRoleByClientIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(15), int64(9)).Return(&record.ClientRole{ID: 91, ClientID: 15, RoleID: 9}, nil).Once()
				database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{9}).Return([]record.RolePermission{}, nil).Once()
				database.On("GetClientPermissionsByClientID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return([]record.ClientPermission{}, nil).Once()
				database.On("GetClientRolesByClientID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return([]record.ClientRole{}, nil).Once()
				database.On("GetClientGroupsByClientID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return([]record.ClientGroup{}, nil).Once()

				tx := &sql.Tx{}
				datamocks.ExpectRunInTransaction(database, tx)
				database.On("AcquireManagePermissionRow", mock.Anything, tx).Return(permManage, nil).Once()
				database.On("GetClientRoleByClientIDAndRoleID", mock.Anything, tx, int64(15), int64(9)).Return(&record.ClientRole{ID: 91, ClientID: 15, RoleID: 9}, nil).Once()
				database.On("GetClientByID", mock.Anything, tx, int64(15)).Return(&record.Client{ID: 15}, nil).Once()
				tc.setupTx(database, tx)

				var details map[string]interface{}
				auditLogger.On("Log", mock.Anything, audit.EventAdministratorChangeRefused, mock.Anything).Run(func(args mock.Arguments) {
					details = args.Get(2).(map[string]interface{})
				}).Once()

				rr := httptest.NewRecorder()
				HandleRoleClientDelete(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodDelete, "/api/v1/admin/roles/9/clients/15",
					nil, "authserver:manage-clients", map[string]string{"id": "9", "clientId": "15"}))

				assertRoleManageScopeRequired(t, rr)
				assert.Equal(t, tc.wantCeiling, details["ceiling"])
				assert.Equal(t, targetKindClient, details["target_kind"])
				assert.Equal(t, int64(15), details["target_id"])
				assert.Equal(t, tc.wantRoles, details["role_ids"])
				database.AssertNotCalled(t, "DeleteClientRole", mock.Anything, mock.Anything, mock.Anything)
			})
		}
	})

	t.Run("delete granular token taking ordinary role from ordinary client answers 200 and audits deleted_client_role", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return(&record.Client{ID: 15}, nil).Once()
		database.On("GetClientRoleByClientIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(15), int64(9)).Return(&record.ClientRole{ID: 91, ClientID: 15, RoleID: 9}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{9}).Return([]record.RolePermission{}, nil).Once()
		database.On("GetClientPermissionsByClientID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return([]record.ClientPermission{}, nil).Once()
		database.On("GetClientRolesByClientID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return([]record.ClientRole{}, nil).Once()
		database.On("GetClientGroupsByClientID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return([]record.ClientGroup{}, nil).Once()

		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(database, tx)
		database.On("AcquireManagePermissionRow", mock.Anything, tx).Return(permManage, nil).Once()
		database.On("GetClientRoleByClientIDAndRoleID", mock.Anything, tx, int64(15), int64(9)).Return(&record.ClientRole{ID: 91, ClientID: 15, RoleID: 9}, nil).Once()
		database.On("GetClientByID", mock.Anything, tx, int64(15)).Return(&record.Client{ID: 15}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{9}).Return([]record.RolePermission{}, nil).Once()
		database.On("GetClientPermissionsByClientID", mock.Anything, tx, int64(15)).Return([]record.ClientPermission{}, nil).Once()
		database.On("GetClientRolesByClientID", mock.Anything, tx, int64(15)).Return([]record.ClientRole{}, nil).Once()
		database.On("GetClientGroupsByClientID", mock.Anything, tx, int64(15)).Return([]record.ClientGroup{}, nil).Once()
		database.On("DeleteClientRole", mock.Anything, tx, int64(91)).Return(nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventDeletedClientRole, mock.Anything).Once()

		rr := httptest.NewRecorder()
		HandleRoleClientDelete(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodDelete, "/api/v1/admin/roles/9/clients/15",
			nil, "authserver:manage-clients", map[string]string{"id": "9", "clientId": "15"}))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	})
}

func TestHandleRoleHolders_MissingParticipantUnderLockReturns404(t *testing.T) {
	t.Run("user POST returns 404 when user vanishes before lock", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(&record.User{ID: 42}, nil).Once()
		database.On("GetUserRoleByUserIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(42), int64(9)).Return((*record.UserRole)(nil), nil).Once()

		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(database, tx)
		database.On("AcquireManagePermissionRow", mock.Anything, tx).Return(permManage, nil).Once()
		database.On("GetRoleByID", mock.Anything, tx, int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetUserByID", mock.Anything, tx, int64(42)).Return((*record.User)(nil), nil).Once()

		rr := httptest.NewRecorder()
		HandleRoleUserAddPost(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPost, "/api/v1/admin/roles/9/users",
			api.AddRoleUserRequest{UserID: 42}, roleTestManageScope, map[string]string{"id": "9"}))

		require.Equal(t, http.StatusNotFound, rr.Code, rr.Body.String())
		database.AssertNotCalled(t, "CreateUserRole", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("group POST returns 404 when group vanishes before lock", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Group{ID: 7}, nil).Once()
		database.On("GetGroupRoleByGroupIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(7), int64(9)).Return((*record.GroupRole)(nil), nil).Once()

		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(database, tx)
		database.On("AcquireManagePermissionRow", mock.Anything, tx).Return(permManage, nil).Once()
		database.On("GetRoleByID", mock.Anything, tx, int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetGroupByID", mock.Anything, tx, int64(7)).Return((*record.Group)(nil), nil).Once()

		rr := httptest.NewRecorder()
		HandleRoleGroupAddPost(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPost, "/api/v1/admin/roles/9/groups",
			api.AddRoleGroupRequest{GroupID: 7}, roleTestManageScope, map[string]string{"id": "9"}))

		require.Equal(t, http.StatusNotFound, rr.Code, rr.Body.String())
		database.AssertNotCalled(t, "CreateGroupRole", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("client POST under manage returns 404 when client vanishes before lock", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return(&record.Client{ID: 15}, nil).Once()
		database.On("GetClientRoleByClientIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(15), int64(9)).Return((*record.ClientRole)(nil), nil).Once()

		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(database, tx)
		database.On("AcquireManagePermissionRow", mock.Anything, tx).Return(permManage, nil).Once()
		database.On("GetRoleByID", mock.Anything, tx, int64(9)).Return(&record.Role{ID: 9}, nil).Once()
		database.On("GetClientByID", mock.Anything, tx, int64(15)).Return((*record.Client)(nil), nil).Once()

		rr := httptest.NewRecorder()
		HandleRoleClientAddPost(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPost, "/api/v1/admin/roles/9/clients",
			api.AddRoleClientRequest{ClientID: 15}, roleTestManageScope, map[string]string{"id": "9"}))

		require.Equal(t, http.StatusNotFound, rr.Code, rr.Body.String())
		database.AssertNotCalled(t, "CreateClientRole", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("user DELETE distinguishes vanished role 404, vanished user 404, and concurrent unassign 400", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			roleTx      *record.Role
			userTx      *record.User
			wantStatus  int
			wantErrCode string
		}{
			{"role vanished", nil, nil, http.StatusNotFound, "NOT_FOUND"},
			{"user vanished", &record.Role{ID: 9}, nil, http.StatusNotFound, "NOT_FOUND"},
			{"both exist", &record.Role{ID: 9}, &record.User{ID: 42}, http.StatusBadRequest, i18n.ErrCodeRoleUserNotHolder},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlermocks.NewAuditLogger(t)
				database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
				database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(&record.User{ID: 42}, nil).Once()
				database.On("GetUserRoleByUserIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(42), int64(9)).Return(&record.UserRole{ID: 77, UserID: 42, RoleID: 9}, nil).Once()

				tx := &sql.Tx{}
				datamocks.ExpectRunInTransaction(database, tx)
				database.On("AcquireManagePermissionRow", mock.Anything, tx).Return(permManage, nil).Once()
				database.On("GetUserRoleByUserIDAndRoleID", mock.Anything, tx, int64(42), int64(9)).Return((*record.UserRole)(nil), nil).Once()
				database.On("GetRoleByID", mock.Anything, tx, int64(9)).Return(tc.roleTx, nil).Once()
				if tc.roleTx != nil {
					database.On("GetUserByID", mock.Anything, tx, int64(42)).Return(tc.userTx, nil).Once()
				}

				rr := httptest.NewRecorder()
				HandleRoleUserDelete(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodDelete, "/api/v1/admin/roles/9/users/42",
					nil, roleTestManageScope, map[string]string{"id": "9", "userId": "42"}))

				require.Equal(t, tc.wantStatus, rr.Code, rr.Body.String())
				var errResp api.ErrorResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
				assert.Equal(t, tc.wantErrCode, errResp.ErrorCode)
				database.AssertNotCalled(t, "DeleteUserRole", mock.Anything, mock.Anything, mock.Anything)
			})
		}
	})

	t.Run("group DELETE distinguishes vanished role 404, vanished group 404, and concurrent unassign 400", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			roleTx      *record.Role
			groupTx     *record.Group
			wantStatus  int
			wantErrCode string
		}{
			{"role vanished", nil, nil, http.StatusNotFound, "NOT_FOUND"},
			{"group vanished", &record.Role{ID: 9}, nil, http.StatusNotFound, "NOT_FOUND"},
			{"both exist", &record.Role{ID: 9}, &record.Group{ID: 7}, http.StatusBadRequest, i18n.ErrCodeRoleGroupNotHolder},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlermocks.NewAuditLogger(t)
				database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
				database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Group{ID: 7}, nil).Once()
				database.On("GetGroupRoleByGroupIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(7), int64(9)).Return(&record.GroupRole{ID: 88, GroupID: 7, RoleID: 9}, nil).Once()

				tx := &sql.Tx{}
				datamocks.ExpectRunInTransaction(database, tx)
				database.On("AcquireManagePermissionRow", mock.Anything, tx).Return(permManage, nil).Once()
				database.On("GetGroupRoleByGroupIDAndRoleID", mock.Anything, tx, int64(7), int64(9)).Return((*record.GroupRole)(nil), nil).Once()
				database.On("GetRoleByID", mock.Anything, tx, int64(9)).Return(tc.roleTx, nil).Once()
				if tc.roleTx != nil {
					database.On("GetGroupByID", mock.Anything, tx, int64(7)).Return(tc.groupTx, nil).Once()
				}

				rr := httptest.NewRecorder()
				HandleRoleGroupDelete(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodDelete, "/api/v1/admin/roles/9/groups/7",
					nil, roleTestManageScope, map[string]string{"id": "9", "groupId": "7"}))

				require.Equal(t, tc.wantStatus, rr.Code, rr.Body.String())
				var errResp api.ErrorResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
				assert.Equal(t, tc.wantErrCode, errResp.ErrorCode)
				database.AssertNotCalled(t, "DeleteGroupRole", mock.Anything, mock.Anything, mock.Anything)
			})
		}
	})

	t.Run("client DELETE distinguishes vanished role 404, vanished client 404, and concurrent unassign 400", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			roleTx      *record.Role
			clientTx    *record.Client
			wantStatus  int
			wantErrCode string
		}{
			{"role vanished", nil, nil, http.StatusNotFound, "NOT_FOUND"},
			{"client vanished", &record.Role{ID: 9}, nil, http.StatusNotFound, "NOT_FOUND"},
			{"both exist", &record.Role{ID: 9}, &record.Client{ID: 15}, http.StatusBadRequest, i18n.ErrCodeRoleClientNotHolder},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlermocks.NewAuditLogger(t)
				database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9}, nil).Once()
				database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return(&record.Client{ID: 15}, nil).Once()
				database.On("GetClientRoleByClientIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(15), int64(9)).Return(&record.ClientRole{ID: 91, ClientID: 15, RoleID: 9}, nil).Once()

				tx := &sql.Tx{}
				datamocks.ExpectRunInTransaction(database, tx)
				database.On("AcquireManagePermissionRow", mock.Anything, tx).Return(permManage, nil).Once()
				database.On("GetClientRoleByClientIDAndRoleID", mock.Anything, tx, int64(15), int64(9)).Return((*record.ClientRole)(nil), nil).Once()
				database.On("GetRoleByID", mock.Anything, tx, int64(9)).Return(tc.roleTx, nil).Once()
				if tc.roleTx != nil {
					database.On("GetClientByID", mock.Anything, tx, int64(15)).Return(tc.clientTx, nil).Once()
				}

				rr := httptest.NewRecorder()
				HandleRoleClientDelete(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodDelete, "/api/v1/admin/roles/9/clients/15",
					nil, roleTestManageScope, map[string]string{"id": "9", "clientId": "15"}))

				require.Equal(t, tc.wantStatus, rr.Code, rr.Body.String())
				var errResp api.ErrorResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
				assert.Equal(t, tc.wantErrCode, errResp.ErrorCode)
				database.AssertNotCalled(t, "DeleteClientRole", mock.Anything, mock.Anything, mock.Anything)
			})
		}
	})
}
