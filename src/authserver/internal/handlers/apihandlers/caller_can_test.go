package apihandlers

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// decodeCallerCan parses a single-entry read's top-level callerCan object and asserts that its key
// set matches wantKeys exactly, returning the decoded booleans.
func decodeCallerCan(t *testing.T, body []byte, wantKeys []string) map[string]bool {
	t.Helper()
	var top map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(body, &top))
	raw, ok := top["callerCan"]
	require.True(t, ok, "single-entry read must answer callerCan beside the entry; got keys %v", mapKeys(top))

	var rawMap map[string]any
	require.NoError(t, json.Unmarshal(raw, &rawMap))
	assert.ElementsMatch(t, wantKeys, mapKeys(rawMap), "callerCan keys must match the documented entries")

	var got map[string]bool
	require.NoError(t, json.Unmarshal(raw, &got))
	return got
}

// assertListHasNoCallerCan verifies that a list read carries no callerCan key either at the top
// level or inside any entry in listKey.
func assertListHasNoCallerCan(t *testing.T, body []byte, listKey string) {
	t.Helper()
	var top map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(body, &top))
	assert.NotContains(t, top, "callerCan", "list read must not carry top-level callerCan")

	var entries []map[string]any
	require.NoError(t, json.Unmarshal(top[listKey], &entries))
	require.NotEmpty(t, entries, "list read fixture must contain at least one entry")
	for i, entry := range entries {
		assert.NotContains(t, entry, "callerCan", "list entry %d must not carry callerCan", i)
	}
}

func mapKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

func TestHandleUserGet_CallerCan(t *testing.T) {
	t.Parallel()

	wantKeys := []string{"change"}

	t.Run("manage token gets change true without reading policy tables", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), targetUserID).
			Return(&record.User{ID: targetUserID, Subject: "sub-admin", Email: "admin@example.com"}, nil).Once()

		req := targetRequest(http.MethodGet, "/api/v1/admin/users/52", "", "authserver:manage", map[string]string{"id": strconv.FormatInt(targetUserID, 10)})
		rr := httptest.NewRecorder()
		HandleUserGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		got := decodeCallerCan(t, rr.Body.Bytes(), wantKeys)
		assert.Equal(t, map[string]bool{"change": true}, got)
		database.AssertExpectations(t)
	})

	nonManageCases := []struct {
		name       string
		holding    targetHolding
		wantChange bool
	}{
		{name: "ordinary user", holding: ordinaryUser, wantChange: true},
		{name: "administrator directly", holding: userAdministratorDirectly, wantChange: false},
		{name: "administrator through a role", holding: userAdministratorThroughARole, wantChange: false},
		{name: "administrator through a group", holding: userAdministratorThroughAGroup, wantChange: false},
		{name: "administrator through a group's role", holding: userAdministratorThroughAGroupsRole, wantChange: false},
	}

	for _, tc := range nonManageCases {
		t.Run("non-manage token on "+tc.name, func(t *testing.T) {
			t.Parallel()
			database := datamocks.NewDatabase(t)
			database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), targetUserID).
				Return(&record.User{ID: targetUserID, Subject: "sub-user", Email: "user@example.com"}, nil).Once()
			expectUserHolding(database, tc.holding)

			req := targetRequest(http.MethodGet, "/api/v1/admin/users/52", "", "authserver:support-users", map[string]string{"id": strconv.FormatInt(targetUserID, 10)})
			rr := httptest.NewRecorder()
			HandleUserGet(database).ServeHTTP(rr, req)

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			got := decodeCallerCan(t, rr.Body.Bytes(), wantKeys)
			assert.Equal(t, map[string]bool{"change": tc.wantChange}, got)
			database.AssertExpectations(t)
		})
	}

	t.Run("policy read failure answers 500", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), targetUserID).
			Return(&record.User{ID: targetUserID, Subject: "sub-user"}, nil).Once()
		database.On("GetUserPermissionsByUserID", mock.Anything, (*sql.Tx)(nil), targetUserID).
			Return(([]record.UserPermission)(nil), errors.New("db down")).Once()

		req := targetRequest(http.MethodGet, "/api/v1/admin/users/52", "", "authserver:read-users", map[string]string{"id": strconv.FormatInt(targetUserID, 10)})
		rr := httptest.NewRecorder()
		HandleUserGet(database).ServeHTTP(rr, req)

		assert.Equal(t, http.StatusInternalServerError, rr.Code)
		database.AssertExpectations(t)
	})

	t.Run("user search list read carries no callerCan", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		database.On("SearchUsersPaginated", mock.Anything, (*sql.Tx)(nil), "", 1, 10).
			Return([]record.User{{ID: 1, Subject: "sub-1", Email: "one@example.com"}}, 1, nil).Once()

		req := targetRequest(http.MethodGet, "/api/v1/admin/users/search", "", "authserver:read-users", nil)
		rr := httptest.NewRecorder()
		HandleUsersSearchGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assertListHasNoCallerCan(t, rr.Body.Bytes(), "users")
		database.AssertExpectations(t)
	})

	t.Run("account profile read carries no callerCan", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), "sub-self").
			Return(&record.User{ID: 1, Subject: "sub-self", Email: "self@example.com"}, nil).Once()

		req := httptest.NewRequest(http.MethodGet, "/api/v1/account/profile", nil)
		req = setTokenContextWithClaims(req, map[string]interface{}{"sub": "sub-self", "scope": "authserver:manage-account"})
		rr := httptest.NewRecorder()
		HandleAccountProfileGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var top map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &top))
		assert.NotContains(t, top, "callerCan", "GET /api/v1/account/profile must not carry callerCan")
		database.AssertExpectations(t)
	})
}

func TestHandleGroupGet_CallerCan(t *testing.T) {
	t.Parallel()

	wantKeys := []string{"change", "changeHoldings", "delete"}

	t.Run("manage token gets change true without reading policy tables", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), targetGroupID).
			Return(&record.Group{ID: targetGroupID, GroupIdentifier: "admins"}, nil).Once()
		database.On("CountGroupMembers", mock.Anything, (*sql.Tx)(nil), targetGroupID).
			Return(2, nil).Once()
		database.On("CountGroupClientMembersByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{targetGroupID}).
			Return(map[int64]int{targetGroupID: 1}, nil).Once()

		req := targetRequest(http.MethodGet, "/api/v1/admin/groups/57", "", "authserver:manage", map[string]string{"id": strconv.FormatInt(targetGroupID, 10)})
		rr := httptest.NewRecorder()
		HandleGroupGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		got := decodeCallerCan(t, rr.Body.Bytes(), wantKeys)
		assert.Equal(t, map[string]bool{"change": true, "changeHoldings": true, "delete": true}, got)
		database.AssertExpectations(t)
	})

	nonManageCases := []struct {
		name       string
		holding    targetHolding
		wantChange bool
	}{
		{name: "ordinary group", holding: ordinaryTargetGroup, wantChange: true},
		{name: "administrative group directly", holding: administrativeTargetGroup, wantChange: false},
		{name: "administrative group through a role", holding: administrativeTargetGroupThroughARole, wantChange: false},
	}

	for _, tc := range nonManageCases {
		t.Run("non-manage token on "+tc.name, func(t *testing.T) {
			t.Parallel()
			database := datamocks.NewDatabase(t)
			database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), targetGroupID).
				Return(&record.Group{ID: targetGroupID, GroupIdentifier: "team"}, nil).Once()
			database.On("CountGroupMembers", mock.Anything, (*sql.Tx)(nil), targetGroupID).
				Return(1, nil).Once()
			database.On("CountGroupClientMembersByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{targetGroupID}).
				Return(map[int64]int{}, nil).Once()
			expectGroupHolding(database, tc.holding)

			req := targetRequest(http.MethodGet, "/api/v1/admin/groups/57", "", "authserver:read-users", map[string]string{"id": strconv.FormatInt(targetGroupID, 10)})
			rr := httptest.NewRecorder()
			HandleGroupGet(database).ServeHTTP(rr, req)

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			got := decodeCallerCan(t, rr.Body.Bytes(), wantKeys)
			assert.Equal(t, map[string]bool{"change": tc.wantChange, "changeHoldings": false, "delete": false}, got)
			database.AssertExpectations(t)
		})
	}

	t.Run("policy read failure answers 500", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), targetGroupID).
			Return(&record.Group{ID: targetGroupID, GroupIdentifier: "team"}, nil).Once()
		database.On("CountGroupMembers", mock.Anything, (*sql.Tx)(nil), targetGroupID).
			Return(1, nil).Once()
		database.On("CountGroupClientMembersByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{targetGroupID}).
			Return(map[int64]int{}, nil).Once()
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{targetGroupID}).
			Return(([]record.GroupPermission)(nil), errors.New("db down")).Once()

		req := targetRequest(http.MethodGet, "/api/v1/admin/groups/57", "", "authserver:read-users", map[string]string{"id": strconv.FormatInt(targetGroupID, 10)})
		rr := httptest.NewRecorder()
		HandleGroupGet(database).ServeHTTP(rr, req)

		assert.Equal(t, http.StatusInternalServerError, rr.Code)
		database.AssertExpectations(t)
	})

	t.Run("groups list read carries callerCan on each item", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		database.On("GetAllGroups", mock.Anything, (*sql.Tx)(nil)).
			Return([]record.Group{{ID: targetGroupID, GroupIdentifier: "team"}}, nil).Once()
		database.On("CountGroupMembers", mock.Anything, (*sql.Tx)(nil), targetGroupID).
			Return(1, nil).Once()
		database.On("CountGroupClientMembersByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{targetGroupID}).
			Return(map[int64]int{}, nil).Once()
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{targetGroupID}).
			Return(([]record.GroupPermission)(nil), nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{targetGroupID}).
			Return(([]record.GroupRole)(nil), nil).Once()

		req := targetRequest(http.MethodGet, "/api/v1/admin/groups", "", "authserver:read-users", nil)
		rr := httptest.NewRecorder()
		HandleGroupsGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var top map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &top))
		assert.NotContains(t, top, "callerCan", "list envelope must not carry a top-level callerCan")
		assert.NotContains(t, top, "eligibleForNewUserDefaults", "list envelope must not carry a top-level eligibleForNewUserDefaults")
		var items []json.RawMessage
		require.NoError(t, json.Unmarshal(top["groups"], &items))
		require.Len(t, items, 1)
		assert.Equal(t, map[string]bool{"change": true, "changeHoldings": false, "delete": false}, decodeCallerCan(t, items[0], wantKeys))
		var item struct {
			EligibleForNewUserDefaults *bool `json:"eligibleForNewUserDefaults"`
		}
		require.NoError(t, json.Unmarshal(items[0], &item))
		require.NotNil(t, item.EligibleForNewUserDefaults)
		assert.True(t, *item.EligibleForNewUserDefaults)
		database.AssertExpectations(t)
	})
}

func TestHandleGroupHoldingsGet_CallerCan(t *testing.T) {
	t.Parallel()

	wantKeys := []string{"changeClientMembers"}

	stubEmptyHoldings := func(database *datamocks.Database) {
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), targetGroupID).
			Return(&record.Group{ID: targetGroupID, GroupIdentifier: "team", Description: "Team"}, nil).Once()
		database.On("GroupLoadPermissions", mock.Anything, (*sql.Tx)(nil), mock.AnythingOfType("*record.Group")).
			Return(nil).Once()
		database.On("GetGroupRolesByGroupID", mock.Anything, (*sql.Tx)(nil), targetGroupID).
			Return(([]record.GroupRole)(nil), nil).Once()
	}

	t.Run("manage token gets changeClientMembers true without reading policy tables", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		stubEmptyHoldings(database)

		req := targetRequest(http.MethodGet, "/api/v1/admin/groups/57/holdings", "", "authserver:manage", map[string]string{"id": strconv.FormatInt(targetGroupID, 10)})
		rr := httptest.NewRecorder()
		HandleGroupHoldingsGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		got := decodeCallerCan(t, rr.Body.Bytes(), wantKeys)
		assert.Equal(t, map[string]bool{"changeClientMembers": true}, got)
		database.AssertExpectations(t)
	})

	nonManageCases := []struct {
		name      string
		scope     string
		holding   targetHolding
		wantAllow bool
	}{
		{name: "manage-clients on ordinary group", scope: "authserver:manage-clients", holding: ordinaryTargetGroup, wantAllow: true},
		{name: "manage-clients on administrative group directly", scope: "authserver:manage-clients", holding: administrativeTargetGroup, wantAllow: false},
		{name: "manage-clients on administrative group through a role", scope: "authserver:manage-clients", holding: administrativeTargetGroupThroughARole, wantAllow: false},
		{name: "read-clients on ordinary group", scope: "authserver:read-clients", holding: ordinaryTargetGroup, wantAllow: true},
		{name: "read-clients on administrative group directly", scope: "authserver:read-clients", holding: administrativeTargetGroup, wantAllow: false},
	}

	for _, tc := range nonManageCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			database := datamocks.NewDatabase(t)
			stubEmptyHoldings(database)
			expectGroupHolding(database, tc.holding)

			req := targetRequest(http.MethodGet, "/api/v1/admin/groups/57/holdings", "", tc.scope, map[string]string{"id": strconv.FormatInt(targetGroupID, 10)})
			rr := httptest.NewRecorder()
			HandleGroupHoldingsGet(database).ServeHTTP(rr, req)

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			got := decodeCallerCan(t, rr.Body.Bytes(), wantKeys)
			assert.Equal(t, map[string]bool{"changeClientMembers": tc.wantAllow}, got)
			database.AssertExpectations(t)
		})
	}

	t.Run("policy read failure answers 500", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		stubEmptyHoldings(database)
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{targetGroupID}).
			Return(([]record.GroupPermission)(nil), errors.New("db down")).Once()

		req := targetRequest(http.MethodGet, "/api/v1/admin/groups/57/holdings", "", "authserver:manage-clients", map[string]string{"id": strconv.FormatInt(targetGroupID, 10)})
		rr := httptest.NewRecorder()
		HandleGroupHoldingsGet(database).ServeHTTP(rr, req)

		assert.Equal(t, http.StatusInternalServerError, rr.Code)
		database.AssertExpectations(t)
	})
}

func TestHandleRoleGet_CallerCan(t *testing.T) {
	t.Parallel()

	wantKeys := []string{"change"}
	const roleID = int64(5)

	t.Run("manage token gets change true without reading policy tables", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), roleID).
			Return(&record.Role{ID: roleID, RoleIdentifier: "authserver-administrator", VisibleToAllClients: true}, nil).Once()
		database.On("CountRoleHolders", mock.Anything, (*sql.Tx)(nil), roleID).
			Return(record.RoleHolderCounts{UserCount: 1}, nil).Once()

		req := newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/roles/5", nil, "authserver:manage", map[string]string{"id": "5"})
		rr := httptest.NewRecorder()
		HandleRoleGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		got := decodeCallerCan(t, rr.Body.Bytes(), wantKeys)
		assert.Equal(t, map[string]bool{"change": true}, got)
		database.AssertExpectations(t)
	})

	nonManageCases := []struct {
		name       string
		perms      []record.RolePermission
		readsAdmin bool
		wantChange bool
	}{
		{
			name:       "ordinary role with no permissions",
			perms:      nil,
			readsAdmin: false,
			wantChange: true,
		},
		{
			name: "ordinary role with ordinary permissions",
			perms: []record.RolePermission{
				{RoleID: roleID, PermissionID: permManageAccount},
				{RoleID: roleID, PermissionID: permCustomOnAuthServer},
			},
			readsAdmin: true,
			wantChange: true,
		},
		{
			name: "administrative role",
			perms: []record.RolePermission{
				{RoleID: roleID, PermissionID: permManageAccount},
				{RoleID: roleID, PermissionID: permManageUsers},
			},
			readsAdmin: true,
			wantChange: false,
		},
	}

	for _, tc := range nonManageCases {
		t.Run("non-manage token on "+tc.name, func(t *testing.T) {
			t.Parallel()
			database := datamocks.NewDatabase(t)
			database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), roleID).
				Return(&record.Role{ID: roleID, RoleIdentifier: "support", VisibleToAllClients: true}, nil).Once()
			database.On("CountRoleHolders", mock.Anything, (*sql.Tx)(nil), roleID).
				Return(record.RoleHolderCounts{UserCount: 2}, nil).Once()
			database.On("GetRolePermissionsByRoleID", mock.Anything, (*sql.Tx)(nil), roleID).
				Return(tc.perms, nil).Once()
			if tc.readsAdmin {
				expectAuthServerPermissions(database)
			}

			req := newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/roles/5", nil, "authserver:manage-roles", map[string]string{"id": "5"})
			rr := httptest.NewRecorder()
			HandleRoleGet(database).ServeHTTP(rr, req)

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			got := decodeCallerCan(t, rr.Body.Bytes(), wantKeys)
			assert.Equal(t, map[string]bool{"change": tc.wantChange}, got)
			database.AssertExpectations(t)
		})
	}

	t.Run("policy read failure answers 500", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), roleID).
			Return(&record.Role{ID: roleID, RoleIdentifier: "support"}, nil).Once()
		database.On("CountRoleHolders", mock.Anything, (*sql.Tx)(nil), roleID).
			Return(record.RoleHolderCounts{}, nil).Once()
		database.On("GetRolePermissionsByRoleID", mock.Anything, (*sql.Tx)(nil), roleID).
			Return(([]record.RolePermission)(nil), errors.New("db down")).Once()

		req := newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/roles/5", nil, "authserver:read-users", map[string]string{"id": "5"})
		rr := httptest.NewRecorder()
		HandleRoleGet(database).ServeHTTP(rr, req)

		assert.Equal(t, http.StatusInternalServerError, rr.Code)
		database.AssertExpectations(t)
	})

	t.Run("roles list read carries callerCan on each item", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		database.On("GetAllRoles", mock.Anything, (*sql.Tx)(nil)).
			Return([]record.Role{{ID: roleID, RoleIdentifier: "support", VisibleToAllClients: true}}, nil).Once()
		database.On("CountHoldersPerRole", mock.Anything, (*sql.Tx)(nil)).
			Return(map[int64]record.RoleHolderCounts{roleID: {UserCount: 1}}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{roleID}).
			Return(([]record.RolePermission)(nil), nil).Once()

		req := newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/roles", nil, "authserver:read-users", nil)
		rr := httptest.NewRecorder()
		HandleRolesGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var top map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &top))
		assert.NotContains(t, top, "callerCan", "list envelope must not carry a top-level callerCan")
		assert.NotContains(t, top, "eligibleForNewUserDefaults", "list envelope must not carry a top-level eligibleForNewUserDefaults")
		var items []json.RawMessage
		require.NoError(t, json.Unmarshal(top["roles"], &items))
		require.Len(t, items, 1)
		assert.Equal(t, map[string]bool{"change": true}, decodeCallerCan(t, items[0], wantKeys))
		var item struct {
			EligibleForNewUserDefaults *bool `json:"eligibleForNewUserDefaults"`
		}
		require.NoError(t, json.Unmarshal(items[0], &item))
		require.NotNil(t, item.EligibleForNewUserDefaults)
		assert.True(t, *item.EligibleForNewUserDefaults)
		database.AssertExpectations(t)
	})
}

func TestHandleClientGet_CallerCan(t *testing.T) {
	t.Parallel()

	wantKeys := []string{
		"addAuthServerToIntrospection",
		"change",
		"readOrReplaceSecret",
		"setBackchannelLogoutUri",
		"switchAdministrativeScopes",
		"switchTrustedFirstParty",
	}

	makeClientGetReq := func(scope string) *http.Request {
		r := clientRequest(http.MethodGet, "/api/v1/admin/clients/61", "", scope)
		return r.WithContext(reqctx.WithSettings(r.Context(), &record.Settings{}))
	}

	t.Run("manage token gets every entry true without reading policy tables", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		client := targetClient(t, theConsoleClient)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).Return(client, nil).Once()
		stubClientResponseLoads(database)
		database.On("GetAdminConsoleSecretRotationByClientID", mock.Anything, (*sql.Tx)(nil), targetClientID).
			Return((*record.AdminConsoleSecretRotation)(nil), nil).Once()

		rr := httptest.NewRecorder()
		HandleClientGet(database).ServeHTTP(rr, makeClientGetReq("authserver:manage"))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		got := decodeCallerCan(t, rr.Body.Bytes(), wantKeys)
		assert.Equal(t, map[string]bool{
			"change":                       true,
			"readOrReplaceSecret":          true,
			"switchAdministrativeScopes":   true,
			"switchTrustedFirstParty":      true,
			"setBackchannelLogoutUri":      true,
			"addAuthServerToIntrospection": true,
		}, got)
		database.AssertExpectations(t)
	})

	ordinaryPublicClient := clientHolding{
		name:       "an ordinary public client",
		identifier: "target-client",
		grants:     []int64{6, permManageAccount},
		isPublic:   true,
	}
	publicAllowedClient := clientHolding{
		name:          "a public client allowed to request administrative scopes",
		identifier:    "target-client",
		allowed:       true,
		administrator: true,
		readsNothing:  true,
		isPublic:      true,
	}

	nonManageCases := []struct {
		name                string
		holding             clientHolding
		introspectionIDs    []int64
		checkIntrospection  bool
		wantChange          bool
		wantReadOrReplace   bool
		isSystemLevelClient bool
	}{
		{
			name:               "ordinary confidential client introspecting nothing",
			holding:            ordinaryClient,
			checkIntrospection: true,
			wantChange:         true,
			wantReadOrReplace:  true,
		},
		{
			name:               "ordinary confidential client introspecting another resource",
			holding:            ordinaryClient,
			introspectionIDs:   []int64{otherIntrospectedResourceID},
			checkIntrospection: true,
			wantChange:         true,
			wantReadOrReplace:  true,
		},
		{
			name:               "ordinary confidential client introspecting authserver",
			holding:            ordinaryClient,
			introspectionIDs:   []int64{otherIntrospectedResourceID, ceilingResourceID},
			checkIntrospection: true,
			wantChange:         true,
			wantReadOrReplace:  false,
		},
		{
			name:               "ordinary public client skips introspection check",
			holding:            ordinaryPublicClient,
			checkIntrospection: false,
			wantChange:         true,
			wantReadOrReplace:  true,
		},
		{
			name:                "console client",
			holding:             theConsoleClient,
			wantChange:          false,
			wantReadOrReplace:   false,
			isSystemLevelClient: true,
		},
		{
			name:              "client allowed to request administrative scopes",
			holding:           theAllowedClient,
			wantChange:        false,
			wantReadOrReplace: false,
		},
		{
			name:              "trusted first-party client",
			holding:           theTrustedFirstPartyClient,
			wantChange:        false,
			wantReadOrReplace: false,
		},
		{
			name:              "public client allowed to request administrative scopes",
			holding:           publicAllowedClient,
			wantChange:        false,
			wantReadOrReplace: false,
		},
		{
			name:              "client holding an administrative permission directly",
			holding:           clientHoldingManage,
			wantChange:        false,
			wantReadOrReplace: false,
		},
		{
			name:              "client holding an administrative role",
			holding:           clientHoldingAdminRole,
			wantChange:        false,
			wantReadOrReplace: false,
		},
		{
			name:              "client holding an administrative permission through a group",
			holding:           clientHoldingAdminGroup,
			wantChange:        false,
			wantReadOrReplace: false,
		},
		{
			name:              "client holding an administrative permission through a group's role",
			holding:           clientHoldingAdminGroupRole,
			wantChange:        false,
			wantReadOrReplace: false,
		},
		{
			name:              "client with flow off holding an administrative permission through a group",
			holding:           clientHoldingAdminGroupFlowOff,
			wantChange:        false,
			wantReadOrReplace: false,
		},
		{
			name:              "public client holding an administrative permission through a group",
			holding:           publicClientHoldingAdminGroup,
			wantChange:        false,
			wantReadOrReplace: false,
		},
	}

	for _, tc := range nonManageCases {
		t.Run("non-manage token on "+tc.name, func(t *testing.T) {
			t.Parallel()
			database := datamocks.NewDatabase(t)
			client := targetClient(t, tc.holding)
			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).Return(client, nil).Once()
			stubClientResponseLoads(database)
			if tc.isSystemLevelClient {
				database.On("GetAdminConsoleSecretRotationByClientID", mock.Anything, (*sql.Tx)(nil), targetClientID).
					Return((*record.AdminConsoleSecretRotation)(nil), nil).Once()
			}
			expectClientHolding(database, tc.holding)
			if tc.checkIntrospection {
				expectIntrospectionResources(database, tc.introspectionIDs...)
			}

			rr := httptest.NewRecorder()
			HandleClientGet(database).ServeHTTP(rr, makeClientGetReq("authserver:read-clients"))

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			got := decodeCallerCan(t, rr.Body.Bytes(), wantKeys)
			assert.Equal(t, map[string]bool{
				"change":                       tc.wantChange,
				"readOrReplaceSecret":          tc.wantReadOrReplace,
				"switchAdministrativeScopes":   false,
				"switchTrustedFirstParty":      false,
				"setBackchannelLogoutUri":      false,
				"addAuthServerToIntrospection": false,
			}, got)
			database.AssertExpectations(t)
		})
	}

	t.Run("policy read failure answers 500", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		client := targetClient(t, ordinaryClient)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).Return(client, nil).Once()
		stubClientResponseLoads(database)
		expectClientHolding(database, ordinaryClient)
		database.On("GetClientIntrospectionResourcesByClientID", mock.Anything, (*sql.Tx)(nil), targetClientID).
			Return(([]record.ClientIntrospectionResource)(nil), errors.New("db down")).Once()

		rr := httptest.NewRecorder()
		HandleClientGet(database).ServeHTTP(rr, makeClientGetReq("authserver:read-clients"))

		assert.Equal(t, http.StatusInternalServerError, rr.Code)
		database.AssertExpectations(t)
	})

	t.Run("clients list read carries no callerCan", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		database.On("GetAllClients", mock.Anything, (*sql.Tx)(nil)).
			Return([]record.Client{{ID: targetClientID, ClientIdentifier: "portal"}}, nil).Once()
		stubClientResponseLoads(database)

		rr := httptest.NewRecorder()
		HandleClientsGet(database).ServeHTTP(rr, clientRequest(http.MethodGet, "/api/v1/admin/clients", "", "authserver:read-clients"))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assertListHasNoCallerCan(t, rr.Body.Bytes(), "clients")
		database.AssertExpectations(t)
	})
}

func TestHandleBrandGet_CallerCan(t *testing.T) {
	t.Parallel()

	wantKeys := []string{"changeContent"}

	stubBrandRead := func(database *datamocks.Database) {
		database.On("GetBrandByID", mock.Anything, (*sql.Tx)(nil), int64(3)).
			Return(storedBrand(3, "Acme", record.BrandAppearanceDark, "plum"), nil).Once()
		database.On("GetDefaultBrand", mock.Anything, (*sql.Tx)(nil)).
			Return(storedBrand(1, "Default", record.BrandAppearanceAuto, "blueberry"), nil).Once()
		database.On("CountClientsPerBrand", mock.Anything, (*sql.Tx)(nil)).
			Return(map[int64]int{1: 9, 3: 4}, nil).Once()
	}

	t.Run("manage token gets changeContent true", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		stubBrandRead(database)

		rr := httptest.NewRecorder()
		HandleBrandGet(database, brandBaseURL).ServeHTTP(rr, brandScopedRequest(t, "authserver:manage", http.MethodGet, nil, "id", "3"))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		got := decodeCallerCan(t, rr.Body.Bytes(), wantKeys)
		assert.Equal(t, map[string]bool{"changeContent": true}, got)
		database.AssertExpectations(t)
	})

	t.Run("non-manage token gets changeContent false", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		stubBrandRead(database)

		rr := httptest.NewRecorder()
		HandleBrandGet(database, brandBaseURL).ServeHTTP(rr, brandScopedRequest(t, "authserver:manage-branding", http.MethodGet, nil, "id", "3"))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		got := decodeCallerCan(t, rr.Body.Bytes(), wantKeys)
		assert.Equal(t, map[string]bool{"changeContent": false}, got)
		database.AssertExpectations(t)
	})

	t.Run("brands list read carries no callerCan", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		database.On("GetAllBrands", mock.Anything, (*sql.Tx)(nil)).
			Return([]record.Brand{*storedBrand(1, "Default", record.BrandAppearanceAuto, "blueberry")}, nil).Once()
		database.On("GetDefaultBrand", mock.Anything, (*sql.Tx)(nil)).
			Return(storedBrand(1, "Default", record.BrandAppearanceAuto, "blueberry"), nil).Once()
		database.On("CountClientsPerBrand", mock.Anything, (*sql.Tx)(nil)).
			Return(map[int64]int{1: 9}, nil).Once()

		rr := httptest.NewRecorder()
		HandleBrandsGet(database, brandBaseURL).ServeHTTP(rr, brandScopedRequest(t, "authserver:manage-branding", http.MethodGet, nil))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assertListHasNoCallerCan(t, rr.Body.Bytes(), "brands")
		database.AssertExpectations(t)
	})
}
