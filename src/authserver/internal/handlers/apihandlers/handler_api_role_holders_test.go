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

		rr := httptest.NewRecorder()
		HandleRoleGroupsGet(database).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/roles/9/groups", nil, "authserver:manage-users", map[string]string{"id": "9"}))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var resp api.GetRoleGroupsResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.Equal(t, 1, resp.Total)
		require.Len(t, resp.Groups, 1)
		assert.Equal(t, "ops", resp.Groups[0].GroupIdentifier)
		assert.Equal(t, 4, resp.Groups[0].MemberCount)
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
}
