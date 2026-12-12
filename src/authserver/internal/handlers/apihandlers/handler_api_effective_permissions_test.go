package apihandlers

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestHandleUserEffectivePermissionsGet(t *testing.T) {
	t.Run("missing or malformed user ID returns 400 VALIDATION_ERROR", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			pathID string
		}{
			{"missing", ""},
			{"non-numeric", "abc"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				rr := httptest.NewRecorder()
				req := newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/users/"+tc.pathID+"/effective-permissions",
					nil, "authserver:read-users", map[string]string{"id": tc.pathID})
				HandleUserEffectivePermissionsGet(database).ServeHTTP(rr, req)

				require.Equal(t, http.StatusBadRequest, rr.Code)
				var errResp api.ErrorResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
				assert.Equal(t, "VALIDATION_ERROR", errResp.ErrorCode)
			})
		}
	})

	t.Run("unknown user returns 404 NOT_FOUND", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(99)).Return((*record.User)(nil), nil).Once()

		rr := httptest.NewRecorder()
		req := newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/users/99/effective-permissions",
			nil, "authserver:read-users", map[string]string{"id": "99"})
		HandleUserEffectivePermissionsGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusNotFound, rr.Code)
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, "NOT_FOUND", errResp.ErrorCode)
	})

	t.Run("database errors return 500", func(t *testing.T) {
		t.Run("GetUserByID error", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return((*record.User)(nil), errors.New("db down")).Once()

			rr := httptest.NewRecorder()
			req := newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/users/7/effective-permissions",
				nil, "authserver:read-users", map[string]string{"id": "7"})
			HandleUserEffectivePermissionsGet(database).ServeHTTP(rr, req)
			assert.Equal(t, http.StatusInternalServerError, rr.Code)
		})

		t.Run("GetUserEffectivePermissionsPaginated error", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.User{ID: 7}, nil).Once()
			database.On("GetUserEffectivePermissionsPaginated", mock.Anything, (*sql.Tx)(nil), int64(7), 1, 10).Return(([]record.EffectivePermission)(nil), 0, errors.New("query failed")).Once()

			rr := httptest.NewRecorder()
			req := newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/users/7/effective-permissions",
				nil, "authserver:read-users", map[string]string{"id": "7"})
			HandleUserEffectivePermissionsGet(database).ServeHTTP(rr, req)
			assert.Equal(t, http.StatusInternalServerError, rr.Code)
		})
	})

	t.Run("serializes all four route kinds with exact intermediary omissions", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.User{ID: 7, Enabled: false}, nil).Once()
		database.On("GetUserEffectivePermissionsPaginated", mock.Anything, (*sql.Tx)(nil), int64(7), 2, 25).Return([]record.EffectivePermission{
			{
				ID:                   101,
				PermissionIdentifier: "refund",
				Description:          "Refund orders",
				ResourceID:           10,
				ResourceIdentifier:   "orders-api",
				Routes: []record.PermissionRoute{
					{Kind: record.PermissionRouteKindDirect},
					{Kind: record.PermissionRouteKindRole, RoleID: 20, RoleIdentifier: "blog-editor"},
					{Kind: record.PermissionRouteKindGroup, GroupID: 30, GroupIdentifier: "fulfilment"},
					{Kind: record.PermissionRouteKindGroupRole, RoleID: 21, RoleIdentifier: "order-manager", GroupID: 30, GroupIdentifier: "fulfilment"},
				},
			},
		}, 26, nil).Once()

		rr := httptest.NewRecorder()
		req := newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/users/7/effective-permissions?page=2&size=25",
			nil, "authserver:read-users", map[string]string{"id": "7"})
		HandleUserEffectivePermissionsGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

		var raw map[string]any
		dec := json.NewDecoder(rr.Body)
		dec.UseNumber()
		require.NoError(t, dec.Decode(&raw))
		assert.Equal(t, json.Number("26"), raw["total"])
		assert.Equal(t, json.Number("2"), raw["page"])
		assert.Equal(t, json.Number("25"), raw["size"])

		perms := raw["permissions"].([]any)
		require.Len(t, perms, 1)
		perm := perms[0].(map[string]any)
		assert.Equal(t, json.Number("101"), perm["id"])
		assert.Equal(t, "refund", perm["permissionIdentifier"])
		assert.Equal(t, "Refund orders", perm["description"])
		assert.Equal(t, json.Number("10"), perm["resourceId"])
		assert.Equal(t, "orders-api", perm["resourceIdentifier"])

		routes := perm["routes"].([]any)
		require.Len(t, routes, 4)

		assert.Equal(t, map[string]any{"kind": "direct"}, routes[0])
		assert.Equal(t, map[string]any{"kind": "role", "roleId": json.Number("20"), "roleIdentifier": "blog-editor"}, routes[1])
		assert.Equal(t, map[string]any{"kind": "group", "groupId": json.Number("30"), "groupIdentifier": "fulfilment"}, routes[2])
		assert.Equal(t, map[string]any{
			"kind":            "group_role",
			"roleId":          json.Number("21"),
			"roleIdentifier":  "order-manager",
			"groupId":         json.Number("30"),
			"groupIdentifier": "fulfilment",
		}, routes[3])
	})

	t.Run("empty result returns non-nil empty array and actual total", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.User{ID: 7}, nil).Once()
		database.On("GetUserEffectivePermissionsPaginated", mock.Anything, (*sql.Tx)(nil), int64(7), 5, 10).Return(([]record.EffectivePermission)(nil), 3, nil).Once()

		rr := httptest.NewRecorder()
		req := newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/users/7/effective-permissions?page=5",
			nil, "authserver:grant-permissions", map[string]string{"id": "7"})
		HandleUserEffectivePermissionsGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assert.Contains(t, rr.Body.String(), `"permissions":[]`)
		var resp api.GetEffectivePermissionsResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.Equal(t, 3, resp.Total)
		assert.Equal(t, 5, resp.Page)
		assert.Equal(t, 10, resp.Size)
		assert.Empty(t, resp.Permissions)
	})

	t.Run("invalid page and size fall back independently", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			query    string
			wantPage int
			wantSize int
		}{
			{"defaults when absent", "", 1, 10},
			{"zero page falls back keeping valid size", "?page=0&size=5", 1, 5},
			{"negative page falls back", "?page=-2&size=200", 1, 200},
			{"non-numeric page falls back", "?page=abc&size=15", 1, 15},
			{"size above 200 falls back keeping valid page", "?page=3&size=201", 3, 10},
			{"zero size falls back keeping valid page", "?page=3&size=0", 3, 10},
			{"non-numeric size falls back keeping valid page", "?page=3&size=xyz", 3, 10},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.User{ID: 7}, nil).Once()
				database.On("GetUserEffectivePermissionsPaginated", mock.Anything, (*sql.Tx)(nil), int64(7), tc.wantPage, tc.wantSize).Return([]record.EffectivePermission{}, 0, nil).Once()

				rr := httptest.NewRecorder()
				req := newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/users/7/effective-permissions"+tc.query,
					nil, "authserver:admin-read", map[string]string{"id": "7"})
				HandleUserEffectivePermissionsGet(database).ServeHTTP(rr, req)

				require.Equal(t, http.StatusOK, rr.Code)
				var resp api.GetEffectivePermissionsResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
				assert.Equal(t, tc.wantPage, resp.Page)
				assert.Equal(t, tc.wantSize, resp.Size)
			})
		}
	})
}

func TestHandleClientEffectivePermissionsGet(t *testing.T) {
	t.Run("missing or malformed client ID returns 400 VALIDATION_ERROR", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			pathID string
		}{
			{"missing", ""},
			{"non-numeric", "abc"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				rr := httptest.NewRecorder()
				req := newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/clients/"+tc.pathID+"/effective-permissions",
					nil, "authserver:read-clients", map[string]string{"id": tc.pathID})
				HandleClientEffectivePermissionsGet(database).ServeHTTP(rr, req)

				require.Equal(t, http.StatusBadRequest, rr.Code)
				var errResp api.ErrorResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
				assert.Equal(t, "VALIDATION_ERROR", errResp.ErrorCode)
			})
		}
	})

	t.Run("unknown client returns 404 NOT_FOUND", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(99)).Return((*record.Client)(nil), nil).Once()

		rr := httptest.NewRecorder()
		req := newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/clients/99/effective-permissions",
			nil, "authserver:read-clients", map[string]string{"id": "99"})
		HandleClientEffectivePermissionsGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusNotFound, rr.Code)
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, "NOT_FOUND", errResp.ErrorCode)
	})

	t.Run("database errors return 500", func(t *testing.T) {
		t.Run("GetClientByID error", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return((*record.Client)(nil), errors.New("db down")).Once()

			rr := httptest.NewRecorder()
			req := newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/clients/7/effective-permissions",
				nil, "authserver:read-clients", map[string]string{"id": "7"})
			HandleClientEffectivePermissionsGet(database).ServeHTTP(rr, req)
			assert.Equal(t, http.StatusInternalServerError, rr.Code)
		})

		t.Run("GetClientEffectivePermissionsPaginated error", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Client{ID: 7}, nil).Once()
			database.On("GetClientEffectivePermissionsPaginated", mock.Anything, (*sql.Tx)(nil), int64(7), 1, 10).Return(([]record.EffectivePermission)(nil), 0, errors.New("query failed")).Once()

			rr := httptest.NewRecorder()
			req := newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/clients/7/effective-permissions",
				nil, "authserver:read-clients", map[string]string{"id": "7"})
			HandleClientEffectivePermissionsGet(database).ServeHTTP(rr, req)
			assert.Equal(t, http.StatusInternalServerError, rr.Code)
		})
	})

	t.Run("serializes all four route kinds with exact intermediary omissions even for ineligible clients", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Client{
			ID:                       7,
			ClientIdentifier:         "warehouse-sync",
			Enabled:                  false,
			IsPublic:                 true,
			ClientCredentialsEnabled: false,
		}, nil).Once()
		database.On("GetClientEffectivePermissionsPaginated", mock.Anything, (*sql.Tx)(nil), int64(7), 2, 25).Return([]record.EffectivePermission{
			{
				ID:                   101,
				PermissionIdentifier: "refund",
				Description:          "Refund orders",
				ResourceID:           10,
				ResourceIdentifier:   "orders-api",
				Routes: []record.PermissionRoute{
					{Kind: record.PermissionRouteKindDirect},
					{Kind: record.PermissionRouteKindRole, RoleID: 20, RoleIdentifier: "sync-worker"},
					{Kind: record.PermissionRouteKindGroup, GroupID: 30, GroupIdentifier: "fulfilment"},
					{Kind: record.PermissionRouteKindGroupRole, RoleID: 21, RoleIdentifier: "order-manager", GroupID: 30, GroupIdentifier: "fulfilment"},
				},
			},
		}, 26, nil).Once()

		rr := httptest.NewRecorder()
		req := newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/clients/7/effective-permissions?page=2&size=25",
			nil, "authserver:read-clients", map[string]string{"id": "7"})
		HandleClientEffectivePermissionsGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

		var raw map[string]any
		dec := json.NewDecoder(rr.Body)
		dec.UseNumber()
		require.NoError(t, dec.Decode(&raw))
		assert.Equal(t, json.Number("26"), raw["total"])
		assert.Equal(t, json.Number("2"), raw["page"])
		assert.Equal(t, json.Number("25"), raw["size"])

		perms := raw["permissions"].([]any)
		require.Len(t, perms, 1)
		perm := perms[0].(map[string]any)
		assert.Equal(t, json.Number("101"), perm["id"])
		assert.Equal(t, "refund", perm["permissionIdentifier"])
		assert.Equal(t, "Refund orders", perm["description"])
		assert.Equal(t, json.Number("10"), perm["resourceId"])
		assert.Equal(t, "orders-api", perm["resourceIdentifier"])

		routes := perm["routes"].([]any)
		require.Len(t, routes, 4)

		assert.Equal(t, map[string]any{"kind": "direct"}, routes[0])
		assert.Equal(t, map[string]any{"kind": "role", "roleId": json.Number("20"), "roleIdentifier": "sync-worker"}, routes[1])
		assert.Equal(t, map[string]any{"kind": "group", "groupId": json.Number("30"), "groupIdentifier": "fulfilment"}, routes[2])
		assert.Equal(t, map[string]any{
			"kind":            "group_role",
			"roleId":          json.Number("21"),
			"roleIdentifier":  "order-manager",
			"groupId":         json.Number("30"),
			"groupIdentifier": "fulfilment",
		}, routes[3])
	})

	t.Run("empty result returns non-nil empty array and actual total", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Client{ID: 7}, nil).Once()
		database.On("GetClientEffectivePermissionsPaginated", mock.Anything, (*sql.Tx)(nil), int64(7), 5, 10).Return(([]record.EffectivePermission)(nil), 3, nil).Once()

		rr := httptest.NewRecorder()
		req := newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/clients/7/effective-permissions?page=5",
			nil, "authserver:manage-clients", map[string]string{"id": "7"})
		HandleClientEffectivePermissionsGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assert.Contains(t, rr.Body.String(), `"permissions":[]`)
		var resp api.GetEffectivePermissionsResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.Equal(t, 3, resp.Total)
		assert.Equal(t, 5, resp.Page)
		assert.Equal(t, 10, resp.Size)
		assert.Empty(t, resp.Permissions)
	})

	t.Run("invalid page and size fall back independently", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			query    string
			wantPage int
			wantSize int
		}{
			{"defaults when absent", "", 1, 10},
			{"zero page falls back keeping valid size", "?page=0&size=5", 1, 5},
			{"negative page falls back", "?page=-2&size=200", 1, 200},
			{"non-numeric page falls back", "?page=abc&size=15", 1, 15},
			{"size above 200 falls back keeping valid page", "?page=3&size=201", 3, 10},
			{"zero size falls back keeping valid page", "?page=3&size=0", 3, 10},
			{"non-numeric size falls back keeping valid page", "?page=3&size=xyz", 3, 10},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Client{ID: 7}, nil).Once()
				database.On("GetClientEffectivePermissionsPaginated", mock.Anything, (*sql.Tx)(nil), int64(7), tc.wantPage, tc.wantSize).Return([]record.EffectivePermission{}, 0, nil).Once()

				rr := httptest.NewRecorder()
				req := newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/clients/7/effective-permissions"+tc.query,
					nil, "authserver:admin-read", map[string]string{"id": "7"})
				HandleClientEffectivePermissionsGet(database).ServeHTTP(rr, req)

				require.Equal(t, http.StatusOK, rr.Code)
				var resp api.GetEffectivePermissionsResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
				assert.Equal(t, tc.wantPage, resp.Page)
				assert.Equal(t, tc.wantSize, resp.Size)
			})
		}
	})
}
