package apihandlers

import (
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestHandleGroupHoldingsGet_ReturnsNarrowGroupSortedHoldingsAndCallerCan(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)

	t.Run("returns narrow group identity, sorted permissions and roles, and callerCan", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		group := &record.Group{
			ID:                   42,
			CreatedAt:            sql.NullTime{Time: now, Valid: true},
			UpdatedAt:            sql.NullTime{Time: now, Valid: true},
			GroupIdentifier:      "warehouse-ops",
			Description:          "Warehouse operations",
			IncludeInIDToken:     true,
			IncludeInAccessToken: true,
		}
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(group, nil).Once()
		database.On("GroupLoadPermissions", mock.Anything, (*sql.Tx)(nil), group).Run(func(args mock.Arguments) {
			g := args.Get(2).(*record.Group)
			g.Permissions = []record.Permission{
				{ID: 20, PermissionIdentifier: "write", Description: "Write", ResourceID: 2},
				{ID: 10, PermissionIdentifier: "read", Description: "Read", ResourceID: 1},
			}
		}).Return(nil).Once()
		database.On("PermissionsLoadResources", mock.Anything, (*sql.Tx)(nil), mock.Anything).Run(func(args mock.Arguments) {
			perms := args.Get(2).([]record.Permission)
			perms[0].Resource = record.Resource{ID: 2, ResourceIdentifier: "zebra-api", Description: "Zebra"}
			perms[1].Resource = record.Resource{ID: 1, ResourceIdentifier: "alpha-api", Description: "Alpha"}
		}).Return(nil).Once()
		database.On("GetGroupRolesByGroupID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return([]record.GroupRole{
			{ID: 1, GroupID: 42, RoleID: 9},
			{ID: 2, GroupID: 42, RoleID: 3},
		}, nil).Once()
		database.On("GetRolesByIDs", mock.Anything, (*sql.Tx)(nil), []int64{9, 3}).Return([]record.Role{
			{ID: 9, RoleIdentifier: "z-role", Description: "Z Role", VisibleToAllClients: true},
			{ID: 3, RoleIdentifier: "a-role", Description: "A Role", VisibleToAllClients: true},
		}, nil).Once()
		database.On("CountHoldersPerRole", mock.Anything, (*sql.Tx)(nil)).Return(map[int64]record.RoleHolderCounts{
			9: {GroupCount: 1},
			3: {GroupCount: 1},
		}, nil).Once()

		req := targetRequest(http.MethodGet, "/api/v1/admin/groups/42/holdings", "", "authserver:manage", map[string]string{"id": "42"})
		rr := httptest.NewRecorder()
		HandleGroupHoldingsGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

		var raw map[string]any
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &raw))
		assert.Equal(t, []string{"callerCan", "group", "permissions", "roles"}, slices.Sorted(maps.Keys(raw)))

		groupMap, ok := raw["group"].(map[string]any)
		require.True(t, ok)
		assert.Equal(t, map[string]any{
			"id":              float64(42),
			"groupIdentifier": "warehouse-ops",
			"description":     "Warehouse operations",
		}, groupMap, "group in holdings must contain only narrow identity fields")

		var decoded api.GetGroupHoldingsResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &decoded))
		require.Len(t, decoded.Permissions, 2)
		assert.Equal(t, "alpha-api", decoded.Permissions[0].Resource.ResourceIdentifier)
		assert.Equal(t, "read", decoded.Permissions[0].PermissionIdentifier)
		assert.Equal(t, "zebra-api", decoded.Permissions[1].Resource.ResourceIdentifier)
		assert.Equal(t, "write", decoded.Permissions[1].PermissionIdentifier)
		require.Len(t, decoded.Roles, 2)
		assert.Equal(t, "a-role", decoded.Roles[0].RoleIdentifier)
		assert.Equal(t, "z-role", decoded.Roles[1].RoleIdentifier)
		assert.True(t, decoded.CallerCan.ChangeClientMembers)
		database.AssertExpectations(t)
	})

	t.Run("empty permissions and roles marshal as empty arrays", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		group := &record.Group{ID: 42, GroupIdentifier: "empty", Description: ""}
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(group, nil).Once()
		database.On("GroupLoadPermissions", mock.Anything, (*sql.Tx)(nil), group).Return(nil).Once()
		database.On("GetGroupRolesByGroupID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(nil, nil).Once()

		req := targetRequest(http.MethodGet, "/api/v1/admin/groups/42/holdings", "", "authserver:manage", map[string]string{"id": "42"})
		rr := httptest.NewRecorder()
		HandleGroupHoldingsGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assert.JSONEq(t, `{
			"group": {"id": 42, "groupIdentifier": "empty", "description": ""},
			"permissions": [],
			"roles": [],
			"callerCan": {"changeClientMembers": true}
		}`, rr.Body.String())
		database.AssertExpectations(t)
	})

	t.Run("missing or invalid group id returns 400", func(t *testing.T) {
		t.Parallel()
		for _, id := range []string{"", "not-a-number"} {
			database := datamocks.NewDatabase(t)
			req := targetRequest(http.MethodGet, "/api/v1/admin/groups/"+id+"/holdings", "", "authserver:manage", map[string]string{"id": id})
			rr := httptest.NewRecorder()
			HandleGroupHoldingsGet(database).ServeHTTP(rr, req)
			assert.Equal(t, http.StatusBadRequest, rr.Code)
			database.AssertExpectations(t)
		}
	})

	t.Run("unknown group returns 404", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(999)).Return(nil, nil).Once()

		req := targetRequest(http.MethodGet, "/api/v1/admin/groups/999/holdings", "", "authserver:manage", map[string]string{"id": "999"})
		rr := httptest.NewRecorder()
		HandleGroupHoldingsGet(database).ServeHTTP(rr, req)

		assert.Equal(t, http.StatusNotFound, rr.Code)
		database.AssertExpectations(t)
	})

	t.Run("database failures return 500", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		group := &record.Group{ID: 42, GroupIdentifier: "ops"}
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(group, nil).Once()
		database.On("GroupLoadPermissions", mock.Anything, (*sql.Tx)(nil), group).Return(errors.New("db down")).Once()

		req := targetRequest(http.MethodGet, "/api/v1/admin/groups/42/holdings", "", "authserver:manage", map[string]string{"id": "42"})
		rr := httptest.NewRecorder()
		HandleGroupHoldingsGet(database).ServeHTTP(rr, req)

		assert.Equal(t, http.StatusInternalServerError, rr.Code)
		database.AssertExpectations(t)
	})
}
