package apihandlers

import (
	"database/sql"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestHandleRoleReachGet(t *testing.T) {
	t.Run("returns paged users and clients marked isAdministrator and stable fingerprint", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.Role{ID: 5, RoleIdentifier: "support"}, nil).Once()
		database.On("GetRoleReach", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(record.RoleReach{
			UserIDs:   []int64{10, 11, 12},
			ClientIDs: []int64{20, 21},
		}, nil).Once()

		// Page 1, size 2 -> users [10, 11] and clients [20, 21].
		database.On("GetUsersByIDs", mock.Anything, (*sql.Tx)(nil), []int64{10, 11}).Return(map[int64]record.User{
			10: {ID: 10, Email: "admin@example.com", Enabled: true},
			11: {ID: 11, Email: "ordinary@example.com", Enabled: false},
		}, nil).Once()
		// User 10 is an administrator via direct permission.
		database.On("GetUserPermissionsByUserID", mock.Anything, (*sql.Tx)(nil), int64(10)).Return([]record.UserPermission{{UserID: 10, PermissionID: permAdminRead}}, nil).Once()
		database.On("GetUserRolesByUserID", mock.Anything, (*sql.Tx)(nil), int64(10)).Return([]record.UserRole{}, nil).Once()
		database.On("GetUserGroupsByUserID", mock.Anything, (*sql.Tx)(nil), int64(10)).Return([]record.UserGroup{}, nil).Once()
		expectAuthServerPermissions(database)
		// User 11 is ordinary (disabled users still appear in reach).
		expectHoldsNothing(database, 11)

		database.On("GetClientsByIDs", mock.Anything, (*sql.Tx)(nil), []int64{20, 21}).Return([]record.Client{
			{ID: 20, ClientIdentifier: "allowed-app", AdministrativeScopesAllowed: true},
			{ID: 21, ClientIdentifier: "trusted-first-party-svc", TrustedFirstParty: true},
		}, nil).Once()
		// Client 20 has AdministrativeScopesAllowed -> administrator without extra reads.
		// Client 21 is Trusted First-Party without administrative permissions -> NOT an administrator
		// for role-reach reporting (so adding an administrative permission to this role still warns
		// that this client will become an administrator; #1278).
		database.On("GetClientPermissionsByClientID", mock.Anything, (*sql.Tx)(nil), int64(21)).Return([]record.ClientPermission{}, nil).Once()
		database.On("GetClientRolesByClientID", mock.Anything, (*sql.Tx)(nil), int64(21)).Return([]record.ClientRole{}, nil).Once()
		database.On("GetClientGroupsByClientID", mock.Anything, (*sql.Tx)(nil), int64(21)).Return([]record.ClientGroup{}, nil).Once()

		rr := httptest.NewRecorder()
		HandleRoleReachGet(database).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/roles/5/reach?page=1&size=2", nil, roleTestManageScope, map[string]string{"id": "5"}))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var resp api.GetRoleReachResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.Equal(t, 3, resp.UserTotal)
		assert.Equal(t, 2, resp.ClientTotal)
		assert.Equal(t, 1, resp.Page)
		assert.Equal(t, 2, resp.Size)
		assert.Len(t, resp.Fingerprint, 64, "SHA-256 hex digest")

		require.Len(t, resp.Users, 2)
		assert.Equal(t, int64(10), resp.Users[0].ID)
		assert.True(t, resp.Users[0].IsAdministrator)
		assert.Equal(t, int64(11), resp.Users[1].ID)
		assert.False(t, resp.Users[1].IsAdministrator)
		assert.False(t, resp.Users[1].Enabled)

		require.Len(t, resp.Clients, 2)
		assert.Equal(t, int64(20), resp.Clients[0].ID)
		assert.True(t, resp.Clients[0].IsAdministrator)
		assert.Equal(t, int64(21), resp.Clients[1].ID)
		assert.False(t, resp.Clients[1].IsAdministrator)
	})

	t.Run("marks clients inheriting administrative permissions through groups as administrators", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.Role{ID: 5, RoleIdentifier: "support"}, nil).Once()
		database.On("GetRoleReach", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(record.RoleReach{
			ClientIDs: []int64{30, 31, 32},
		}, nil).Once()
		database.On("GetClientsByIDs", mock.Anything, (*sql.Tx)(nil), []int64{30, 31, 32}).Return([]record.Client{
			{ID: 30, ClientIdentifier: "group-admin-svc", IsPublic: true},
			{ID: 31, ClientIdentifier: "group-role-admin-svc", ClientCredentialsEnabled: false},
			{ID: 32, ClientIdentifier: "group-ordinary-svc"},
		}, nil).Once()

		// Client 30 is an administrator through a group's own permission (even though public).
		database.On("GetClientPermissionsByClientID", mock.Anything, (*sql.Tx)(nil), int64(30)).Return([]record.ClientPermission{}, nil).Once()
		database.On("GetClientRolesByClientID", mock.Anything, (*sql.Tx)(nil), int64(30)).Return([]record.ClientRole{}, nil).Once()
		database.On("GetClientGroupsByClientID", mock.Anything, (*sql.Tx)(nil), int64(30)).Return([]record.ClientGroup{{ClientID: 30, GroupID: heldAdminGroupID}}, nil).Once()
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{heldAdminGroupID}).Return([]record.GroupPermission{{GroupID: heldAdminGroupID, PermissionID: permManage}}, nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{heldAdminGroupID}).Return([]record.GroupRole{}, nil).Once()
		expectAuthServerPermissions(database)

		// Client 31 is an administrator through a group's role (even with client credentials off).
		database.On("GetClientPermissionsByClientID", mock.Anything, (*sql.Tx)(nil), int64(31)).Return([]record.ClientPermission{}, nil).Once()
		database.On("GetClientRolesByClientID", mock.Anything, (*sql.Tx)(nil), int64(31)).Return([]record.ClientRole{}, nil).Once()
		database.On("GetClientGroupsByClientID", mock.Anything, (*sql.Tx)(nil), int64(31)).Return([]record.ClientGroup{{ClientID: 31, GroupID: heldAdminRoleGroupID}}, nil).Once()
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{heldAdminRoleGroupID}).Return([]record.GroupPermission{}, nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{heldAdminRoleGroupID}).Return([]record.GroupRole{{GroupID: heldAdminRoleGroupID, RoleID: heldGroupAdminRoleID}}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{heldGroupAdminRoleID}).Return([]record.RolePermission{{RoleID: heldGroupAdminRoleID, PermissionID: permAdminRead}}, nil).Once()
		expectAuthServerPermissions(database)

		// Client 32 belongs only to an ordinary group -> not an administrator.
		database.On("GetClientPermissionsByClientID", mock.Anything, (*sql.Tx)(nil), int64(32)).Return([]record.ClientPermission{}, nil).Once()
		database.On("GetClientRolesByClientID", mock.Anything, (*sql.Tx)(nil), int64(32)).Return([]record.ClientRole{}, nil).Once()
		database.On("GetClientGroupsByClientID", mock.Anything, (*sql.Tx)(nil), int64(32)).Return([]record.ClientGroup{{ClientID: 32, GroupID: heldOrdinaryGroupID}}, nil).Once()
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{heldOrdinaryGroupID}).Return([]record.GroupPermission{{GroupID: heldOrdinaryGroupID, PermissionID: permCustomOnAuthServer}}, nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{heldOrdinaryGroupID}).Return([]record.GroupRole{}, nil).Once()
		expectAuthServerPermissions(database)

		rr := httptest.NewRecorder()
		HandleRoleReachGet(database).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/roles/5/reach?page=1&size=10", nil, roleTestManageScope, map[string]string{"id": "5"}))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var resp api.GetRoleReachResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.Equal(t, 3, resp.ClientTotal)
		require.Len(t, resp.Clients, 3)
		assert.Equal(t, int64(30), resp.Clients[0].ID)
		assert.True(t, resp.Clients[0].IsAdministrator)
		assert.Equal(t, int64(31), resp.Clients[1].ID)
		assert.True(t, resp.Clients[1].IsAdministrator)
		assert.Equal(t, int64(32), resp.Clients[2].ID)
		assert.False(t, resp.Clients[2].IsAdministrator)
		database.AssertExpectations(t)
	})

	t.Run("fingerprint distinguishes user ID from same numeric client ID", func(t *testing.T) {
		reachUser := func() string {
			db := datamocks.NewDatabase(t)
			db.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.Role{ID: 5}, nil).Once()
			db.On("GetRoleReach", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(record.RoleReach{UserIDs: []int64{42}}, nil).Once()
			db.On("GetUsersByIDs", mock.Anything, (*sql.Tx)(nil), []int64{42}).Return(map[int64]record.User{42: {ID: 42}}, nil).Once()
			expectHoldsNothing(db, 42)
			rr := httptest.NewRecorder()
			HandleRoleReachGet(db).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/roles/5/reach", nil, roleTestManageScope, map[string]string{"id": "5"}))
			require.Equal(t, http.StatusOK, rr.Code)
			var resp api.GetRoleReachResponse
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
			return resp.Fingerprint
		}
		reachClient := func() string {
			db := datamocks.NewDatabase(t)
			db.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.Role{ID: 5}, nil).Once()
			db.On("GetRoleReach", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(record.RoleReach{ClientIDs: []int64{42}}, nil).Once()
			db.On("GetClientsByIDs", mock.Anything, (*sql.Tx)(nil), []int64{42}).Return([]record.Client{{ID: 42}}, nil).Once()
			db.On("GetClientPermissionsByClientID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return([]record.ClientPermission{}, nil).Once()
			db.On("GetClientRolesByClientID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return([]record.ClientRole{}, nil).Once()
			db.On("GetClientGroupsByClientID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return([]record.ClientGroup{}, nil).Once()
			rr := httptest.NewRecorder()
			HandleRoleReachGet(db).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/roles/5/reach", nil, roleTestManageScope, map[string]string{"id": "5"}))
			require.Equal(t, http.StatusOK, rr.Code)
			var resp api.GetRoleReachResponse
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
			return resp.Fingerprint
		}

		fpUser := reachUser()
		fpClient := reachClient()
		assert.NotEmpty(t, fpUser)
		assert.NotEqual(t, fpUser, fpClient, "user id 42 and client id 42 must not collide (#1116 decision 18)")
	})

	t.Run("refreshes reach when a selected user disappears before loading", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.Role{ID: 5, RoleIdentifier: "support"}, nil).Once()
		// First read sees user 10, which vanishes before GetUsersByIDs.
		database.On("GetRoleReach", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(record.RoleReach{
			UserIDs: []int64{10},
		}, nil).Once()
		database.On("GetUsersByIDs", mock.Anything, (*sql.Tx)(nil), []int64{10}).Return(map[int64]record.User{}, nil).Once()
		// Second read sees the updated empty reach.
		database.On("GetRoleReach", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(record.RoleReach{}, nil).Once()

		rr := httptest.NewRecorder()
		HandleRoleReachGet(database).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/roles/5/reach?page=1&size=10", nil, roleTestManageScope, map[string]string{"id": "5"}))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var resp api.GetRoleReachResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.Empty(t, resp.Users)
		assert.Equal(t, 0, resp.UserTotal)
		assert.Equal(t, roleReachFingerprint(record.RoleReach{}), resp.Fingerprint)
	})

	t.Run("refreshes reach when a selected client disappears before loading", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.Role{ID: 5, RoleIdentifier: "support"}, nil).Once()
		// First read sees clients [20, 21]; client 20 vanishes before GetClientsByIDs.
		database.On("GetRoleReach", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(record.RoleReach{
			ClientIDs: []int64{20, 21},
		}, nil).Once()
		database.On("GetClientsByIDs", mock.Anything, (*sql.Tx)(nil), []int64{20, 21}).Return([]record.Client{
			{ID: 21, ClientIdentifier: "plain-svc"},
		}, nil).Once()
		// Second read sees only client 21.
		database.On("GetRoleReach", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(record.RoleReach{
			ClientIDs: []int64{21},
		}, nil).Once()
		database.On("GetClientsByIDs", mock.Anything, (*sql.Tx)(nil), []int64{21}).Return([]record.Client{
			{ID: 21, ClientIdentifier: "plain-svc"},
		}, nil).Once()
		database.On("GetClientPermissionsByClientID", mock.Anything, (*sql.Tx)(nil), int64(21)).Return([]record.ClientPermission{}, nil).Once()
		database.On("GetClientRolesByClientID", mock.Anything, (*sql.Tx)(nil), int64(21)).Return([]record.ClientRole{}, nil).Once()
		database.On("GetClientGroupsByClientID", mock.Anything, (*sql.Tx)(nil), int64(21)).Return([]record.ClientGroup{}, nil).Once()

		rr := httptest.NewRecorder()
		HandleRoleReachGet(database).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/roles/5/reach?page=1&size=10", nil, roleTestManageScope, map[string]string{"id": "5"}))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var resp api.GetRoleReachResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		require.Len(t, resp.Clients, 1)
		assert.Equal(t, int64(21), resp.Clients[0].ID)
		assert.Equal(t, 1, resp.ClientTotal)
		assert.Equal(t, roleReachFingerprint(record.RoleReach{ClientIDs: []int64{21}}), resp.Fingerprint)
	})

	t.Run("fails instead of returning inconsistent response when selected record keeps disappearing", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.Role{ID: 5, RoleIdentifier: "support"}, nil).Once()
		database.On("GetRoleReach", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(record.RoleReach{
			UserIDs: []int64{10},
		}, nil).Times(3)
		database.On("GetUsersByIDs", mock.Anything, (*sql.Tx)(nil), []int64{10}).Return(map[int64]record.User{}, nil).Times(3)

		rr := httptest.NewRecorder()
		HandleRoleReachGet(database).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/roles/5/reach?page=1&size=10", nil, roleTestManageScope, map[string]string{"id": "5"}))

		assert.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
	})

	t.Run("overflow page returns empty page without wrapping to first entry", func(t *testing.T) {
		overflowPage := math.MaxInt/2 + 2
		database := datamocks.NewDatabase(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.Role{ID: 5, RoleIdentifier: "support"}, nil).Once()
		database.On("GetRoleReach", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(record.RoleReach{
			UserIDs:   []int64{10, 11, 12},
			ClientIDs: []int64{20},
		}, nil).Once()

		rr := httptest.NewRecorder()
		HandleRoleReachGet(database).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet,
			"/api/v1/admin/roles/5/reach?page="+strconv.Itoa(overflowPage)+"&size=4",
			nil, roleTestManageScope, map[string]string{"id": "5"}))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var resp api.GetRoleReachResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.Empty(t, resp.Users)
		assert.Empty(t, resp.Clients)
		assert.Equal(t, 3, resp.UserTotal)
		assert.Equal(t, 1, resp.ClientTotal)
		assert.Equal(t, overflowPage, resp.Page)
		assert.Equal(t, 4, resp.Size)
		database.AssertNotCalled(t, "GetUsersByIDs", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "GetClientsByIDs", mock.Anything, mock.Anything, mock.Anything)
	})
}

func TestSlicePage(t *testing.T) {
	items := []int64{10, 11, 12, 13, 14}
	assert.Equal(t, []int64{10, 11}, slicePage(items, 1, 2))
	assert.Equal(t, []int64{12, 13}, slicePage(items, 2, 2))
	assert.Equal(t, []int64{14}, slicePage(items, 3, 2))
	assert.Nil(t, slicePage(items, 4, 2))
	assert.Nil(t, slicePage(items, math.MaxInt/2+2, 4))
	assert.Nil(t, slicePage(items, math.MaxInt, 10))
	assert.Nil(t, slicePage(items, 0, 2))
	assert.Nil(t, slicePage(items, 1, 0))
	assert.Nil(t, slicePage([]int64{}, 1, 2))
}

func TestHandlePermissionRolesGet(t *testing.T) {
	t.Run("missing permission returns 404", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetPermissionByID", mock.Anything, (*sql.Tx)(nil), int64(88)).Return((*record.Permission)(nil), nil).Once()

		rr := httptest.NewRecorder()
		HandlePermissionRolesGet(database).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/permissions/88/roles", nil, "authserver:admin-read", map[string]string{"id": "88"}))
		assert.Equal(t, http.StatusNotFound, rr.Code)
	})

	t.Run("returns paged roles with holder counts", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetPermissionByID", mock.Anything, (*sql.Tx)(nil), int64(88)).Return(&record.Permission{ID: 88, PermissionIdentifier: "read"}, nil).Once()
		database.On("GetRolesByPermissionIDPaginated", mock.Anything, (*sql.Tx)(nil), int64(88), 2, 5).Return([]record.Role{
			{ID: 12, RoleIdentifier: "auditor", Description: "Audits", VisibleToAllClients: true},
		}, 6, nil).Once()
		database.On("CountHoldersPerRole", mock.Anything, (*sql.Tx)(nil)).Return(map[int64]record.RoleHolderCounts{
			12: {UserCount: 2, GroupCount: 1, ClientCount: 0},
		}, nil).Once()

		rr := httptest.NewRecorder()
		HandlePermissionRolesGet(database).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/permissions/88/roles?page=2&size=5", nil, "authserver:manage-clients", map[string]string{"id": "88"}))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var resp api.GetRolesByPermissionResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.Equal(t, 6, resp.Total)
		assert.Equal(t, 2, resp.Page)
		assert.Equal(t, 5, resp.Size)
		require.Len(t, resp.Roles, 1)
		assert.Equal(t, "auditor", resp.Roles[0].RoleIdentifier)
		assert.Equal(t, 2, resp.Roles[0].UserCount)
		assert.Equal(t, 1, resp.Roles[0].GroupCount)
		assert.Equal(t, 0, resp.Roles[0].ClientCount)
	})
}
