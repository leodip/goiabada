package apihandlers

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlermocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/inputvalidation"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

const (
	roleTestGranularScopes = "authserver:manage-users authserver:manage-clients"
	roleTestManageScope    = "authserver:manage"
	roleTestOrdinaryPerm   = int64(201)
	roleTestOrdinaryPerm2  = int64(202)
)

func newRoleAPIRequest(t *testing.T, method, target string, body any, scope string, pathParams map[string]string) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if raw, ok := body.(string); ok {
			buf.WriteString(raw)
		} else {
			require.NoError(t, json.NewEncoder(&buf).Encode(body))
		}
	}
	req := httptest.NewRequest(method, target, &buf)
	req.Header.Set("Content-Type", "application/json")
	for k, v := range pathParams {
		req.SetPathValue(k, v)
	}
	ctx := reqctx.WithValidatedToken(req.Context(), oauth.JWTToken{
		Claims: map[string]interface{}{
			"sub":   "admin-sub",
			"scope": scope,
		},
	})
	return req.WithContext(ctx)
}

func TestHandleRolesGet(t *testing.T) {
	t.Run("empty list returns empty JSON array", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetAllRoles", mock.Anything, (*sql.Tx)(nil)).Return([]record.Role(nil), nil).Once()

		rr := httptest.NewRecorder()
		HandleRolesGet(database).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/roles", nil, "authserver:admin-read", nil))

		require.Equal(t, http.StatusOK, rr.Code)
		var resp api.GetRolesResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.NotNil(t, resp.Roles)
		assert.Empty(t, resp.Roles)
	})

	t.Run("returns roles with direct holder counts", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Second)
		database := datamocks.NewDatabase(t)
		database.On("GetAllRoles", mock.Anything, (*sql.Tx)(nil)).Return([]record.Role{
			{ID: 10, RoleIdentifier: "billing-editor", Description: "Edits invoices", CreatedAt: sql.NullTime{Time: now, Valid: true}, UpdatedAt: sql.NullTime{Time: now, Valid: true}, IncludeInIDToken: true, IncludeInAccessToken: true, VisibleToAllClients: true},
			{ID: 11, RoleIdentifier: "empty-role", Description: "", VisibleToAllClients: true},
		}, nil).Once()
		database.On("CountHoldersPerRole", mock.Anything, (*sql.Tx)(nil)).Return(map[int64]record.RoleHolderCounts{
			10: {UserCount: 3, GroupCount: 2, ClientCount: 1},
		}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{10, 11}).Return(([]record.RolePermission)(nil), nil).Once()

		rr := httptest.NewRecorder()
		HandleRolesGet(database).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/roles", nil, "authserver:admin-read", nil))

		require.Equal(t, http.StatusOK, rr.Code)
		var resp api.GetRolesResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		require.Len(t, resp.Roles, 2)
		assert.Equal(t, int64(10), resp.Roles[0].ID)
		assert.Equal(t, "billing-editor", resp.Roles[0].RoleIdentifier)
		assert.Equal(t, 3, resp.Roles[0].UserCount)
		assert.Equal(t, 2, resp.Roles[0].GroupCount)
		assert.Equal(t, 1, resp.Roles[0].ClientCount)
		assert.True(t, resp.Roles[0].EligibleForNewUserDefaults)
		assert.Equal(t, 0, resp.Roles[1].UserCount)
		assert.Equal(t, 0, resp.Roles[1].GroupCount)
		assert.Equal(t, 0, resp.Roles[1].ClientCount)
		assert.True(t, resp.Roles[1].EligibleForNewUserDefaults)
	})

	t.Run("includes callerCan.change and eligibleForNewUserDefaults in batch for all callers", func(t *testing.T) {
		roles := []record.Role{
			{ID: 10, RoleIdentifier: "billing-editor", Description: "Edits invoices", VisibleToAllClients: true},
			{ID: 11, RoleIdentifier: "settings-reader", Description: "Reads settings", VisibleToAllClients: true},
			{ID: 12, RoleIdentifier: "session-viewer", Description: "Reads browser sessions", VisibleToAllClients: true},
			{ID: 13, RoleIdentifier: "empty-role", Description: "No permissions", VisibleToAllClients: true},
		}
		roleIDs := []int64{10, 11, 12, 13}
		stubBatchPolicy := func(database *datamocks.Database) {
			database.On("GetAllRoles", mock.Anything, (*sql.Tx)(nil)).Return(roles, nil).Once()
			database.On("CountHoldersPerRole", mock.Anything, (*sql.Tx)(nil)).Return(map[int64]record.RoleHolderCounts{}, nil).Once()
			database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), roleIDs).Return([]record.RolePermission{
				{RoleID: 10, PermissionID: roleTestOrdinaryPerm},
				{RoleID: 10, PermissionID: 500},
				{RoleID: 11, PermissionID: 501},
				{RoleID: 12, PermissionID: 503},
			}, nil).Once()
			database.On("GetResourceByResourceIdentifier", mock.Anything, (*sql.Tx)(nil), "authserver").Return(&record.Resource{
				ID:                 1,
				ResourceIdentifier: "authserver",
			}, nil).Once()
			database.On("GetPermissionsByResourceID", mock.Anything, (*sql.Tx)(nil), int64(1)).Return([]record.Permission{
				{ID: 500, ResourceID: 1, PermissionIdentifier: "manage-account"},
				{ID: 501, ResourceID: 1, PermissionIdentifier: "read-settings"},
				{ID: 503, ResourceID: 1, PermissionIdentifier: "browser-sessions"},
			}, nil).Once()
		}

		t.Run("partial admin evaluates all roles in one batch", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			stubBatchPolicy(database)

			rr := httptest.NewRecorder()
			HandleRolesGet(database).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/roles", nil, "authserver:grant-permissions", nil))

			require.Equal(t, http.StatusOK, rr.Code)
			var raw struct {
				Roles []struct {
					ID                         int64                      `json:"id"`
					CallerCan                  *api.RoleCallerCanResponse `json:"callerCan"`
					EligibleForNewUserDefaults *bool                      `json:"eligibleForNewUserDefaults"`
				} `json:"roles"`
			}
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &raw))
			require.Len(t, raw.Roles, 4)
			for i := range raw.Roles {
				require.NotNil(t, raw.Roles[i].CallerCan)
				require.NotNil(t, raw.Roles[i].EligibleForNewUserDefaults)
			}
			assert.True(t, raw.Roles[0].CallerCan.Change, "ordinary role with manage-account should be changeable")
			assert.True(t, *raw.Roles[0].EligibleForNewUserDefaults, "ordinary role with manage-account should be eligible")
			assert.False(t, raw.Roles[1].CallerCan.Change, "administrative role should not be changeable")
			assert.False(t, *raw.Roles[1].EligibleForNewUserDefaults, "administrative role should not be eligible")
			assert.False(t, raw.Roles[2].CallerCan.Change, "browser-sessions role should not be changeable")
			assert.False(t, *raw.Roles[2].EligibleForNewUserDefaults, "browser-sessions role should not be eligible")
			assert.True(t, raw.Roles[3].CallerCan.Change, "role with no permissions should be changeable")
			assert.True(t, *raw.Roles[3].EligibleForNewUserDefaults, "role with no permissions should be eligible")
			database.AssertNotCalled(t, "GetRolePermissionsByRoleID", mock.Anything, mock.Anything, mock.Anything)
		})

		t.Run("manage caller gets callerCan true for every role while classifying eligibility in one batch", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			stubBatchPolicy(database)

			rr := httptest.NewRecorder()
			HandleRolesGet(database).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/roles", nil, roleTestManageScope, nil))

			require.Equal(t, http.StatusOK, rr.Code)
			var raw struct {
				Roles []struct {
					ID                         int64                      `json:"id"`
					CallerCan                  *api.RoleCallerCanResponse `json:"callerCan"`
					EligibleForNewUserDefaults *bool                      `json:"eligibleForNewUserDefaults"`
				} `json:"roles"`
			}
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &raw))
			require.Len(t, raw.Roles, 4)
			for i := range raw.Roles {
				require.NotNil(t, raw.Roles[i].CallerCan)
				require.NotNil(t, raw.Roles[i].EligibleForNewUserDefaults)
				assert.True(t, raw.Roles[i].CallerCan.Change, "manage caller can change every role")
			}
			assert.True(t, *raw.Roles[0].EligibleForNewUserDefaults, "ordinary role with manage-account should be eligible")
			assert.False(t, *raw.Roles[1].EligibleForNewUserDefaults, "administrative role should be ineligible even for manage")
			assert.False(t, *raw.Roles[2].EligibleForNewUserDefaults, "browser-sessions role should be ineligible even for manage")
			assert.True(t, *raw.Roles[3].EligibleForNewUserDefaults, "role with no permissions should be eligible")
			database.AssertNotCalled(t, "GetRolePermissionsByRoleID", mock.Anything, mock.Anything, mock.Anything)
		})

		for _, scope := range []string{"authserver:grant-permissions", roleTestManageScope} {
			t.Run("policy read failure returns 500 for "+scope, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				database.On("GetAllRoles", mock.Anything, (*sql.Tx)(nil)).Return(roles, nil).Once()
				database.On("CountHoldersPerRole", mock.Anything, (*sql.Tx)(nil)).Return(map[int64]record.RoleHolderCounts{}, nil).Once()
				database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), roleIDs).Return(([]record.RolePermission)(nil), errs.New("db down")).Once()

				rr := httptest.NewRecorder()
				HandleRolesGet(database).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/roles", nil, scope, nil))

				assert.Equal(t, http.StatusInternalServerError, rr.Code)
			})
		}
	})

	t.Run("returns disclosure switches, visibility flag and batched clientIds", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetAllRoles", mock.Anything, (*sql.Tx)(nil)).Return([]record.Role{
			{ID: 10, RoleIdentifier: "blog-editor", IncludeInIDToken: true, IncludeInAccessToken: true, VisibleToAllClients: true},
			{ID: 11, RoleIdentifier: "payroll-approver", IncludeInIDToken: true, IncludeInAccessToken: false, VisibleToAllClients: false},
			{ID: 12, RoleIdentifier: "hidden-role", IncludeInIDToken: false, IncludeInAccessToken: false, VisibleToAllClients: false},
		}, nil).Once()
		database.On("CountHoldersPerRole", mock.Anything, (*sql.Tx)(nil)).Return(map[int64]record.RoleHolderCounts{}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{10, 11, 12}).Return(([]record.RolePermission)(nil), nil).Once()
		database.On("GetRoleVisibleClientsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{11, 12}).Return([]record.RoleVisibleClient{
			{ID: 1, RoleID: 11, ClientID: 20},
			{ID: 2, RoleID: 11, ClientID: 10},
		}, nil).Once()

		rr := httptest.NewRecorder()
		HandleRolesGet(database).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/roles", nil, roleTestManageScope, nil))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var raw struct {
			Roles []map[string]any `json:"roles"`
		}
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &raw))
		require.Len(t, raw.Roles, 3)

		assert.Equal(t, true, raw.Roles[0]["includeInIdToken"])
		assert.Equal(t, true, raw.Roles[0]["includeInAccessToken"])
		assert.Equal(t, true, raw.Roles[0]["visibleToAllClients"])
		assert.Equal(t, []any{}, raw.Roles[0]["clientIds"])

		assert.Equal(t, true, raw.Roles[1]["includeInIdToken"])
		assert.Equal(t, false, raw.Roles[1]["includeInAccessToken"])
		assert.Equal(t, false, raw.Roles[1]["visibleToAllClients"])
		assert.Equal(t, []any{float64(10), float64(20)}, raw.Roles[1]["clientIds"])

		assert.Equal(t, false, raw.Roles[2]["includeInIdToken"])
		assert.Equal(t, false, raw.Roles[2]["includeInAccessToken"])
		assert.Equal(t, false, raw.Roles[2]["visibleToAllClients"])
		assert.Equal(t, []any{}, raw.Roles[2]["clientIds"])
	})

	t.Run("visible clients batch read failure returns 500", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetAllRoles", mock.Anything, (*sql.Tx)(nil)).Return([]record.Role{
			{ID: 11, RoleIdentifier: "payroll-approver", VisibleToAllClients: false},
		}, nil).Once()
		database.On("CountHoldersPerRole", mock.Anything, (*sql.Tx)(nil)).Return(map[int64]record.RoleHolderCounts{}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{11}).Return(([]record.RolePermission)(nil), nil).Once()
		database.On("GetRoleVisibleClientsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{11}).
			Return(([]record.RoleVisibleClient)(nil), errs.New("db down")).Once()

		rr := httptest.NewRecorder()
		HandleRolesGet(database).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/roles", nil, roleTestManageScope, nil))

		assert.Equal(t, http.StatusInternalServerError, rr.Code)
	})
}

func TestHandleRoleGet(t *testing.T) {
	t.Run("invalid id returns 400", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		rr := httptest.NewRecorder()
		HandleRoleGet(database).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/roles/abc", nil, "authserver:admin-read", map[string]string{"id": "abc"}))
		assert.Equal(t, http.StatusBadRequest, rr.Code)
	})

	t.Run("missing role returns 404", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(99)).Return((*record.Role)(nil), nil).Once()
		rr := httptest.NewRecorder()
		HandleRoleGet(database).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/roles/99", nil, "authserver:admin-read", map[string]string{"id": "99"}))
		assert.Equal(t, http.StatusNotFound, rr.Code)
	})

	t.Run("returns role with direct holder counts", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.Role{
			ID:                  5,
			RoleIdentifier:      "support",
			Description:         "Support agents",
			VisibleToAllClients: true,
		}, nil).Once()
		database.On("CountRoleHolders", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(record.RoleHolderCounts{
			UserCount:   4,
			GroupCount:  1,
			ClientCount: 2,
		}, nil).Once()
		database.On("GetRolePermissionsByRoleID", mock.Anything, (*sql.Tx)(nil), int64(5)).
			Return(([]record.RolePermission)(nil), nil).Once()

		rr := httptest.NewRecorder()
		HandleRoleGet(database).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/roles/5", nil, "authserver:admin-read", map[string]string{"id": "5"}))
		require.Equal(t, http.StatusOK, rr.Code)
		var resp api.GetRoleResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.Equal(t, "support", resp.Role.RoleIdentifier)
		assert.Equal(t, 4, resp.Role.UserCount)
		assert.Equal(t, 1, resp.Role.GroupCount)
		assert.Equal(t, 2, resp.Role.ClientCount)
	})

	t.Run("returns disclosure settings and chosen client identifiers sorted even without client read scope", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.Role{
			ID:                   5,
			RoleIdentifier:       "payroll-approver",
			Description:          "Approves payroll",
			IncludeInIDToken:     true,
			IncludeInAccessToken: false,
			VisibleToAllClients:  false,
		}, nil).Once()
		database.On("CountRoleHolders", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(record.RoleHolderCounts{}, nil).Once()
		database.On("GetRolePermissionsByRoleID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(([]record.RolePermission)(nil), nil).Once()
		database.On("GetRoleVisibleClientsByRoleID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return([]record.RoleVisibleClient{
			{ID: 1, RoleID: 5, ClientID: 30},
			{ID: 2, RoleID: 5, ClientID: 10},
		}, nil).Once()
		database.On("GetClientsByIDs", mock.Anything, (*sql.Tx)(nil), []int64{30, 10}).Return([]record.Client{
			{ID: 30, ClientIdentifier: "payroll-web", Description: "secret desc"},
			{ID: 10, ClientIdentifier: "alpha-app", Description: "other desc"},
		}, nil).Once()

		rr := httptest.NewRecorder()
		HandleRoleGet(database).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/roles/5", nil, "authserver:read-users", map[string]string{"id": "5"}))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var raw map[string]any
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &raw))
		roleObj := raw["role"].(map[string]any)
		assert.Equal(t, true, roleObj["includeInIdToken"])
		assert.Equal(t, false, roleObj["includeInAccessToken"])
		assert.Equal(t, false, roleObj["visibleToAllClients"])
		assert.Equal(t, []any{float64(10), float64(30)}, roleObj["clientIds"])

		visible, ok := raw["visibleClients"].([]any)
		require.True(t, ok, "visibleClients must be a JSON array")
		assert.Equal(t, []any{
			map[string]any{"id": float64(10), "clientIdentifier": "alpha-app"},
			map[string]any{"id": float64(30), "clientIdentifier": "payroll-web"},
		}, visible, "chosen clients must carry only id and clientIdentifier sorted by clientIdentifier")
	})

	t.Run("all-clients role returns empty arrays for clientIds and visibleClients without reading links", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.Role{
			ID:                   5,
			RoleIdentifier:       "blog-editor",
			IncludeInIDToken:     true,
			IncludeInAccessToken: true,
			VisibleToAllClients:  true,
		}, nil).Once()
		database.On("CountRoleHolders", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(record.RoleHolderCounts{}, nil).Once()

		rr := httptest.NewRecorder()
		HandleRoleGet(database).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/roles/5", nil, roleTestManageScope, map[string]string{"id": "5"}))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var raw map[string]any
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &raw))
		roleObj := raw["role"].(map[string]any)
		assert.Equal(t, true, roleObj["visibleToAllClients"])
		assert.Equal(t, []any{}, roleObj["clientIds"])
		assert.Equal(t, []any{}, raw["visibleClients"])
		database.AssertNotCalled(t, "GetRoleVisibleClientsByRoleID", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "GetClientsByIDs", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("restricted role with no clients returns empty arrays without calling GetClientsByIDs", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.Role{
			ID:                  5,
			RoleIdentifier:      "hidden-role",
			VisibleToAllClients: false,
		}, nil).Once()
		database.On("CountRoleHolders", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(record.RoleHolderCounts{}, nil).Once()
		database.On("GetRoleVisibleClientsByRoleID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return([]record.RoleVisibleClient{}, nil).Once()

		rr := httptest.NewRecorder()
		HandleRoleGet(database).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/roles/5", nil, roleTestManageScope, map[string]string{"id": "5"}))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var raw map[string]any
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &raw))
		roleObj := raw["role"].(map[string]any)
		assert.Equal(t, false, roleObj["visibleToAllClients"])
		assert.Equal(t, []any{}, roleObj["clientIds"])
		assert.Equal(t, []any{}, raw["visibleClients"])
		database.AssertNotCalled(t, "GetClientsByIDs", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("visible clients read failure returns 500", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.Role{
			ID:                  5,
			RoleIdentifier:      "payroll",
			VisibleToAllClients: false,
		}, nil).Once()
		database.On("CountRoleHolders", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(record.RoleHolderCounts{}, nil).Once()
		database.On("GetRoleVisibleClientsByRoleID", mock.Anything, (*sql.Tx)(nil), int64(5)).
			Return(([]record.RoleVisibleClient)(nil), errs.New("db down")).Once()

		rr := httptest.NewRecorder()
		HandleRoleGet(database).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/roles/5", nil, roleTestManageScope, map[string]string{"id": "5"}))

		assert.Equal(t, http.StatusInternalServerError, rr.Code)
	})
}

func TestHandleRoleCreatePost(t *testing.T) {
	t.Run("creates ordinary role with initial permissions in one transaction with token switches on", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		tx := &sql.Tx{}

		database.On("GetRoleByRoleIdentifier", mock.Anything, (*sql.Tx)(nil), "billing-editor").Return((*record.Role)(nil), nil).Once()
		database.On("GetPermissionByID", mock.Anything, (*sql.Tx)(nil), roleTestOrdinaryPerm).Return(&record.Permission{ID: roleTestOrdinaryPerm}, nil).Once()
		expectAuthServerPermissions(database)
		datamocks.ExpectRunInTransaction(database, tx)
		var created *record.Role
		database.On("CreateRole", mock.Anything, tx, mock.AnythingOfType("*record.Role")).Run(func(args mock.Arguments) {
			created = args.Get(2).(*record.Role)
			created.ID = 42
		}).Return(nil).Once()
		database.On("CreateRolePermission", mock.Anything, tx, &record.RolePermission{RoleID: 42, PermissionID: roleTestOrdinaryPerm}).Return(nil).Once()

		auditLogger.On("Log", mock.Anything, audit.EventCreatedRole, map[string]interface{}{
			"role_id":         int64(42),
			"role_identifier": "billing-editor",
			"logged_in_user":  "admin-sub",
		}).Once()
		auditLogger.On("Log", mock.Anything, audit.EventAddedRolePermission, map[string]interface{}{
			"role_id":        int64(42),
			"permission_id":  roleTestOrdinaryPerm,
			"logged_in_user": "admin-sub",
		}).Once()

		req := newRoleAPIRequest(t, http.MethodPost, "/api/v1/admin/roles", api.CreateRoleRequest{
			RoleIdentifier: "billing-editor",
			Description:    "  Edits invoices  ",
			PermissionIDs:  []int64{roleTestOrdinaryPerm, roleTestOrdinaryPerm},
		}, roleTestGranularScopes, nil)
		rr := httptest.NewRecorder()
		HandleRoleCreatePost(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusCreated, rr.Code, rr.Body.String())
		require.NotNil(t, created)
		assert.True(t, created.IncludeInIDToken, "new roles start with include_in_id_token on (#1116 decision 4)")
		assert.True(t, created.IncludeInAccessToken, "new roles start with include_in_access_token on (#1116 decision 4)")
		assert.True(t, created.VisibleToAllClients, "new roles start visible to all clients (#1119 decision 10)")
		assert.Equal(t, "Edits invoices", created.Description)

		var resp api.CreateRoleResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.Equal(t, int64(42), resp.Role.ID)
		assert.Equal(t, "billing-editor", resp.Role.RoleIdentifier)
		assert.Equal(t, 0, resp.Role.UserCount)
	})

	t.Run("granular token refused creating role with administrative permission and names no target", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)

		database.On("GetRoleByRoleIdentifier", mock.Anything, (*sql.Tx)(nil), "ops-admin").Return((*record.Role)(nil), nil).Once()
		database.On("GetPermissionByID", mock.Anything, (*sql.Tx)(nil), permAdminRead).Return(&record.Permission{ID: permAdminRead}, nil).Once()
		expectAuthServerPermissions(database)

		var refusalDetails map[string]interface{}
		auditLogger.On("Log", mock.Anything, audit.EventAdministratorChangeRefused, mock.Anything).Run(func(args mock.Arguments) {
			refusalDetails = args.Get(2).(map[string]interface{})
		}).Once()

		req := newRoleAPIRequest(t, http.MethodPost, "/api/v1/admin/roles", api.CreateRoleRequest{
			RoleIdentifier: "ops-admin",
			PermissionIDs:  []int64{permAdminRead},
		}, roleTestGranularScopes, nil)
		rr := httptest.NewRecorder()
		HandleRoleCreatePost(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

		assertRoleManageScopeRequired(t, rr)
		require.NotNil(t, refusalDetails)
		assert.Equal(t, ceilingGrant, refusalDetails["ceiling"])
		assert.Equal(t, []int64{permAdminRead}, refusalDetails["permission_ids"])
		_, hasTargetKind := refusalDetails["target_kind"]
		_, hasTargetID := refusalDetails["target_id"]
		assert.False(t, hasTargetKind, "a refused role create names no target (#1116 decision 12)")
		assert.False(t, hasTargetID, "a refused role create names no target (#1116 decision 12)")
	})

	t.Run("manage token creates administrative role and writes administrative_permission_changed", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		tx := &sql.Tx{}

		database.On("GetRoleByRoleIdentifier", mock.Anything, (*sql.Tx)(nil), "ops-admin").Return((*record.Role)(nil), nil).Once()
		database.On("GetPermissionByID", mock.Anything, (*sql.Tx)(nil), permAdminRead).Return(&record.Permission{ID: permAdminRead}, nil).Once()
		expectAuthServerPermissions(database)
		datamocks.ExpectRunInTransaction(database, tx)
		database.On("CreateRole", mock.Anything, tx, mock.AnythingOfType("*record.Role")).Run(func(args mock.Arguments) {
			args.Get(2).(*record.Role).ID = 77
		}).Return(nil).Once()
		database.On("CreateRolePermission", mock.Anything, tx, &record.RolePermission{RoleID: 77, PermissionID: permAdminRead}).Return(nil).Once()

		var events []string
		var adminDetails map[string]interface{}
		auditLogger.On("Log", mock.Anything, mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
			ev := args.Get(1).(string)
			events = append(events, ev)
			if ev == audit.EventAdministrativePermissionChanged {
				adminDetails = args.Get(2).(map[string]interface{})
			}
		}).Times(3)

		req := newRoleAPIRequest(t, http.MethodPost, "/api/v1/admin/roles", api.CreateRoleRequest{
			RoleIdentifier: "ops-admin",
			PermissionIDs:  []int64{permAdminRead},
		}, roleTestManageScope, nil)
		rr := httptest.NewRecorder()
		HandleRoleCreatePost(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusCreated, rr.Code, rr.Body.String())
		assert.Equal(t, []string{
			audit.EventCreatedRole,
			audit.EventAddedRolePermission,
			audit.EventAdministrativePermissionChanged,
		}, events)
		require.NotNil(t, adminDetails)
		assert.Equal(t, changeGranted, adminDetails["change"])
		assert.Equal(t, targetKindRole, adminDetails["target_kind"])
		assert.Equal(t, int64(77), adminDetails["target_id"])
		assert.Equal(t, []string{"authserver:admin-read"}, adminDetails["permission_identifiers"])
		assert.Equal(t, 0, adminDetails["user_count"])
		assert.Equal(t, 0, adminDetails["group_count"])
		assert.Equal(t, 0, adminDetails["client_count"])
	})

	t.Run("validation refusals return localized error codes", func(t *testing.T) {
		longDesc := string(bytes.Repeat([]byte("a"), 101))
		cases := []struct {
			name     string
			body     any
			setupDB  func(*datamocks.Database)
			wantCode int
			wantErr  string
		}{
			{"invalid json", "{bad", nil, http.StatusBadRequest, "INVALID_REQUEST_BODY"},
			{"missing identifier", api.CreateRoleRequest{RoleIdentifier: "   "}, nil, http.StatusBadRequest, i18n.ErrCodeRoleIdentifierRequired},
			{"description too long", api.CreateRoleRequest{RoleIdentifier: "valid-role", Description: longDesc}, nil, http.StatusBadRequest, i18n.ErrCodeRoleDescriptionTooLong},
			{"description angle brackets", api.CreateRoleRequest{RoleIdentifier: "valid-role", Description: "<b>no</b>"}, nil, http.StatusBadRequest, i18n.ErrCodeDescriptionAngleBrackets},
			{"identifier too short", api.CreateRoleRequest{RoleIdentifier: "ab"}, nil, http.StatusBadRequest, i18n.ErrCodeIdentifierTooShort},
			{"identifier bad format", api.CreateRoleRequest{RoleIdentifier: "1bad"}, nil, http.StatusBadRequest, i18n.ErrCodeIdentifierInvalidFormat},
			{"identifier in use", api.CreateRoleRequest{RoleIdentifier: "taken-role"}, func(db *datamocks.Database) {
				db.On("GetRoleByRoleIdentifier", mock.Anything, (*sql.Tx)(nil), "taken-role").Return(&record.Role{ID: 1, RoleIdentifier: "taken-role"}, nil).Once()
			}, http.StatusBadRequest, i18n.ErrCodeRoleIdentifierInUse},
			{"unknown permission", api.CreateRoleRequest{RoleIdentifier: "valid-role", PermissionIDs: []int64{999}}, func(db *datamocks.Database) {
				db.On("GetRoleByRoleIdentifier", mock.Anything, (*sql.Tx)(nil), "valid-role").Return((*record.Role)(nil), nil).Once()
				db.On("GetPermissionByID", mock.Anything, (*sql.Tx)(nil), int64(999)).Return((*record.Permission)(nil), nil).Once()
			}, http.StatusNotFound, "NOT_FOUND"},
			{"unique violation race on insert", api.CreateRoleRequest{RoleIdentifier: "raced-role"}, func(db *datamocks.Database) {
				tx := &sql.Tx{}
				db.On("GetRoleByRoleIdentifier", mock.Anything, (*sql.Tx)(nil), "raced-role").Return((*record.Role)(nil), nil).Once()
				datamocks.ExpectRunInTransaction(db, tx)
				db.On("CreateRole", mock.Anything, tx, mock.AnythingOfType("*record.Role")).Return(errs.Wrap(data.ErrUniqueViolation, "duplicate")).Once()
			}, http.StatusBadRequest, i18n.ErrCodeRoleIdentifierInUse},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlermocks.NewAuditLogger(t)
				if tc.setupDB != nil {
					tc.setupDB(database)
				}
				req := newRoleAPIRequest(t, http.MethodPost, "/api/v1/admin/roles", tc.body, roleTestGranularScopes, nil)
				rr := httptest.NewRecorder()
				HandleRoleCreatePost(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)
				assert.Equal(t, tc.wantCode, rr.Code, rr.Body.String())
				var errResp api.ErrorResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
				assert.Equal(t, tc.wantErr, errResp.ErrorCode)
			})
		}
	})

	t.Run("explicit disclosure overrides, deduplicated clients including console client, single transaction", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		tx := &sql.Tx{}

		database.On("GetRoleByRoleIdentifier", mock.Anything, (*sql.Tx)(nil), "payroll-approver").Return((*record.Role)(nil), nil).Once()
		database.On("GetPermissionByID", mock.Anything, (*sql.Tx)(nil), roleTestOrdinaryPerm).Return(&record.Permission{ID: roleTestOrdinaryPerm}, nil).Once()
		database.On("GetClientsByIDs", mock.Anything, (*sql.Tx)(nil), []int64{20, 9}).Return([]record.Client{
			{ID: 20, ClientIdentifier: "payroll-web"},
			{ID: 9, ClientIdentifier: builtin.AdminConsoleClientIdentifier},
		}, nil).Once()
		expectAuthServerPermissions(database)
		datamocks.ExpectRunInTransaction(database, tx)
		var created *record.Role
		database.On("CreateRole", mock.Anything, tx, mock.AnythingOfType("*record.Role")).Run(func(args mock.Arguments) {
			created = args.Get(2).(*record.Role)
			created.ID = 43
		}).Return(nil).Once()
		database.On("CreateRolePermission", mock.Anything, tx, &record.RolePermission{RoleID: 43, PermissionID: roleTestOrdinaryPerm}).Return(nil).Once()
		var createdLinks []int64
		database.On("CreateRoleVisibleClient", mock.Anything, tx, mock.AnythingOfType("*record.RoleVisibleClient")).Run(func(args mock.Arguments) {
			link := args.Get(2).(*record.RoleVisibleClient)
			assert.Equal(t, int64(43), link.RoleID)
			createdLinks = append(createdLinks, link.ClientID)
		}).Return(nil).Times(2)

		auditLogger.On("Log", mock.Anything, audit.EventCreatedRole, map[string]interface{}{
			"role_id":         int64(43),
			"role_identifier": "payroll-approver",
			"logged_in_user":  "admin-sub",
		}).Once()
		auditLogger.On("Log", mock.Anything, audit.EventAddedRolePermission, map[string]interface{}{
			"role_id":        int64(43),
			"permission_id":  roleTestOrdinaryPerm,
			"logged_in_user": "admin-sub",
		}).Once()

		req := newRoleAPIRequest(t, http.MethodPost, "/api/v1/admin/roles", map[string]any{
			"roleIdentifier":       "payroll-approver",
			"description":          "Payroll",
			"permissionIds":        []int64{roleTestOrdinaryPerm},
			"includeInIdToken":     false,
			"includeInAccessToken": false,
			"visibleToAllClients":  false,
			"clientIds":            []int64{20, 9, 20},
		}, "authserver:manage-roles", nil)
		rr := httptest.NewRecorder()
		HandleRoleCreatePost(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusCreated, rr.Code, rr.Body.String())
		require.NotNil(t, created)
		assert.False(t, created.IncludeInIDToken)
		assert.False(t, created.IncludeInAccessToken)
		assert.False(t, created.VisibleToAllClients)
		assert.Equal(t, []int64{20, 9}, createdLinks)

		var raw struct {
			Role map[string]any `json:"role"`
		}
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &raw))
		assert.Equal(t, false, raw.Role["includeInIdToken"])
		assert.Equal(t, false, raw.Role["includeInAccessToken"])
		assert.Equal(t, false, raw.Role["visibleToAllClients"])
		assert.Equal(t, []any{float64(9), float64(20)}, raw.Role["clientIds"])
	})

	t.Run("explicit empty restricted selection creates restricted role with no links", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		tx := &sql.Tx{}

		database.On("GetRoleByRoleIdentifier", mock.Anything, (*sql.Tx)(nil), "hidden-role").Return((*record.Role)(nil), nil).Once()
		datamocks.ExpectRunInTransaction(database, tx)
		var created *record.Role
		database.On("CreateRole", mock.Anything, tx, mock.AnythingOfType("*record.Role")).Run(func(args mock.Arguments) {
			created = args.Get(2).(*record.Role)
			created.ID = 44
		}).Return(nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventCreatedRole, mock.Anything).Once()

		req := newRoleAPIRequest(t, http.MethodPost, "/api/v1/admin/roles", map[string]any{
			"roleIdentifier":      "hidden-role",
			"visibleToAllClients": false,
			"clientIds":           []int64{},
		}, "authserver:manage-roles", nil)
		rr := httptest.NewRecorder()
		HandleRoleCreatePost(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusCreated, rr.Code, rr.Body.String())
		require.NotNil(t, created)
		assert.True(t, created.IncludeInIDToken)
		assert.True(t, created.IncludeInAccessToken)
		assert.False(t, created.VisibleToAllClients)
		database.AssertNotCalled(t, "GetClientsByIDs", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "CreateRoleVisibleClient", mock.Anything, mock.Anything, mock.Anything)

		var raw struct {
			Role map[string]any `json:"role"`
		}
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &raw))
		assert.Equal(t, false, raw.Role["visibleToAllClients"])
		assert.Equal(t, []any{}, raw.Role["clientIds"])
	})

	t.Run("visibility and switch refusals write nothing and emit no audit", func(t *testing.T) {
		cases := []struct {
			name     string
			body     any
			setupDB  func(*datamocks.Database)
			wantCode int
			wantErr  string
		}{
			{"null includeInIdToken", map[string]any{"roleIdentifier": "valid-role", "includeInIdToken": nil}, nil, http.StatusBadRequest, "VALIDATION_ERROR"},
			{"null includeInAccessToken", map[string]any{"roleIdentifier": "valid-role", "includeInAccessToken": nil}, nil, http.StatusBadRequest, "VALIDATION_ERROR"},
			{"null visibleToAllClients", map[string]any{"roleIdentifier": "valid-role", "visibleToAllClients": nil}, nil, http.StatusBadRequest, "VALIDATION_ERROR"},
			{"clientIds without visibleToAllClients", map[string]any{"roleIdentifier": "valid-role", "clientIds": []int64{10}}, nil, http.StatusBadRequest, "VALIDATION_ERROR"},
			{"empty clientIds without visibleToAllClients", map[string]any{"roleIdentifier": "valid-role", "clientIds": []int64{}}, nil, http.StatusBadRequest, "VALIDATION_ERROR"},
			{"null clientIds without visibleToAllClients", map[string]any{"roleIdentifier": "valid-role", "clientIds": nil}, nil, http.StatusBadRequest, "VALIDATION_ERROR"},
			{"all clients missing clientIds", map[string]any{"roleIdentifier": "valid-role", "visibleToAllClients": true}, nil, http.StatusBadRequest, "VALIDATION_ERROR"},
			{"all clients with non-empty clientIds", map[string]any{"roleIdentifier": "valid-role", "visibleToAllClients": true, "clientIds": []int64{10}}, nil, http.StatusBadRequest, "VALIDATION_ERROR"},
			{"all clients with null clientIds", map[string]any{"roleIdentifier": "valid-role", "visibleToAllClients": true, "clientIds": nil}, nil, http.StatusBadRequest, "VALIDATION_ERROR"},
			{"all clients with null element in clientIds", `{"roleIdentifier":"valid-role","visibleToAllClients":true,"clientIds":[null]}`, nil, http.StatusBadRequest, "VALIDATION_ERROR"},
			{"restricted missing clientIds", map[string]any{"roleIdentifier": "valid-role", "visibleToAllClients": false}, nil, http.StatusBadRequest, "VALIDATION_ERROR"},
			{"restricted null clientIds", map[string]any{"roleIdentifier": "valid-role", "visibleToAllClients": false, "clientIds": nil}, nil, http.StatusBadRequest, "VALIDATION_ERROR"},
			{"restricted clientIds with null element", `{"roleIdentifier":"valid-role","visibleToAllClients":false,"clientIds":[10,null]}`, nil, http.StatusBadRequest, "VALIDATION_ERROR"},
			{"wrong type for visibleToAllClients", `{"roleIdentifier":"valid-role","visibleToAllClients":"yes"}`, nil, http.StatusBadRequest, "INVALID_REQUEST_BODY"},
			{"unknown client returns 404", map[string]any{"roleIdentifier": "valid-role", "visibleToAllClients": false, "clientIds": []int64{10, 404}}, func(db *datamocks.Database) {
				db.On("GetRoleByRoleIdentifier", mock.Anything, (*sql.Tx)(nil), "valid-role").Return((*record.Role)(nil), nil).Once()
				db.On("GetClientsByIDs", mock.Anything, (*sql.Tx)(nil), []int64{10, 404}).Return([]record.Client{{ID: 10, ClientIdentifier: "app-a"}}, nil).Once()
			}, http.StatusNotFound, "NOT_FOUND"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlermocks.NewAuditLogger(t)
				if tc.setupDB != nil {
					tc.setupDB(database)
				}
				req := newRoleAPIRequest(t, http.MethodPost, "/api/v1/admin/roles", tc.body, "authserver:manage-roles", nil)
				rr := httptest.NewRecorder()
				HandleRoleCreatePost(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

				assert.Equal(t, tc.wantCode, rr.Code, rr.Body.String())
				var errResp api.ErrorResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
				assert.Equal(t, tc.wantErr, errResp.ErrorCode)
				database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
				database.AssertNotCalled(t, "CreateRole", mock.Anything, mock.Anything, mock.Anything)
				database.AssertNotCalled(t, "CreateRoleVisibleClient", mock.Anything, mock.Anything, mock.Anything)
				auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
			})
		}
	})

	t.Run("visible client insert failure returns 500 with no audit and retry uses fresh tx with single post-commit audit", func(t *testing.T) {
		t.Run("failure", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlermocks.NewAuditLogger(t)
			tx := &sql.Tx{}

			database.On("GetRoleByRoleIdentifier", mock.Anything, (*sql.Tx)(nil), "payroll").Return((*record.Role)(nil), nil).Once()
			database.On("GetClientsByIDs", mock.Anything, (*sql.Tx)(nil), []int64{10}).Return([]record.Client{{ID: 10, ClientIdentifier: "app-a"}}, nil).Once()
			datamocks.ExpectRunInTransaction(database, tx)
			database.On("CreateRole", mock.Anything, tx, mock.AnythingOfType("*record.Role")).Run(func(args mock.Arguments) {
				args.Get(2).(*record.Role).ID = 50
			}).Return(nil).Once()
			database.On("CreateRoleVisibleClient", mock.Anything, tx, &record.RoleVisibleClient{RoleID: 50, ClientID: 10}).
				Return(errs.New("db failure")).Once()

			req := newRoleAPIRequest(t, http.MethodPost, "/api/v1/admin/roles", map[string]any{
				"roleIdentifier":      "payroll",
				"visibleToAllClients": false,
				"clientIds":           []int64{10},
			}, "authserver:manage-roles", nil)
			rr := httptest.NewRecorder()
			HandleRoleCreatePost(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

			assert.Equal(t, http.StatusInternalServerError, rr.Code)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})

		t.Run("retry", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlermocks.NewAuditLogger(t)
			tx1, tx2 := &sql.Tx{}, &sql.Tx{}

			database.On("GetRoleByRoleIdentifier", mock.Anything, (*sql.Tx)(nil), "payroll").Return((*record.Role)(nil), nil).Once()
			database.On("GetClientsByIDs", mock.Anything, (*sql.Tx)(nil), []int64{10}).Return([]record.Client{{ID: 10, ClientIdentifier: "app-a"}}, nil).Once()
			database.EXPECT().RunInTransaction(mock.Anything, mock.Anything).RunAndReturn(func(_ context.Context, fn func(*sql.Tx) error) error {
				if err := fn(tx1); err == nil {
					t.Fatal("expected first attempt to fail")
				}
				return fn(tx2)
			}).Once()
			database.On("CreateRole", mock.Anything, tx1, mock.AnythingOfType("*record.Role")).Run(func(args mock.Arguments) {
				args.Get(2).(*record.Role).ID = 51
			}).Return(nil).Once()
			database.On("CreateRoleVisibleClient", mock.Anything, tx1, &record.RoleVisibleClient{RoleID: 51, ClientID: 10}).
				Return(errs.New("deadlock")).Once()
			database.On("CreateRole", mock.Anything, tx2, mock.AnythingOfType("*record.Role")).Run(func(args mock.Arguments) {
				args.Get(2).(*record.Role).ID = 52
			}).Return(nil).Once()
			database.On("CreateRoleVisibleClient", mock.Anything, tx2, &record.RoleVisibleClient{RoleID: 52, ClientID: 10}).
				Return(nil).Once()

			auditLogger.On("Log", mock.Anything, audit.EventCreatedRole, map[string]interface{}{
				"role_id":         int64(52),
				"role_identifier": "payroll",
				"logged_in_user":  "admin-sub",
			}).Once()

			req := newRoleAPIRequest(t, http.MethodPost, "/api/v1/admin/roles", map[string]any{
				"roleIdentifier":      "payroll",
				"visibleToAllClients": false,
				"clientIds":           []int64{10},
			}, "authserver:manage-roles", nil)
			rr := httptest.NewRecorder()
			HandleRoleCreatePost(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

			require.Equal(t, http.StatusCreated, rr.Code, rr.Body.String())
			var resp api.CreateRoleResponse
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
			assert.Equal(t, int64(52), resp.Role.ID)
			assert.Equal(t, []int64{10}, resp.Role.ClientIDs)
		})
	})
}

func TestHandleRoleUpdatePut(t *testing.T) {
	t.Run("granular token refused on administrative role before transaction", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)

		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.Role{ID: 5, RoleIdentifier: "ops-admin"}, nil).Once()
		database.On("GetRoleByRoleIdentifier", mock.Anything, (*sql.Tx)(nil), "ops-renamed").Return((*record.Role)(nil), nil).Once()
		database.On("GetRolePermissionsByRoleID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return([]record.RolePermission{{RoleID: 5, PermissionID: permAdminRead}}, nil).Once()
		expectAuthServerPermissions(database)

		var refusalDetails map[string]interface{}
		auditLogger.On("Log", mock.Anything, audit.EventAdministratorChangeRefused, mock.Anything).Run(func(args mock.Arguments) {
			refusalDetails = args.Get(2).(map[string]interface{})
		}).Once()

		req := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/roles/5", api.UpdateRoleRequest{
			RoleIdentifier: "ops-renamed",
			Description:    "Renamed",
		}, roleTestGranularScopes, map[string]string{"id": "5"})
		rr := httptest.NewRecorder()
		HandleRoleUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

		assertRoleManageScopeRequired(t, rr)
		assert.Equal(t, ceilingTarget, refusalDetails["ceiling"])
		assert.Equal(t, targetKindRole, refusalDetails["target_kind"])
		assert.Equal(t, int64(5), refusalDetails["target_id"])
	})

	t.Run("granular token refused inside transaction under lock when role becomes administrative", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		tx := &sql.Tx{}

		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.Role{ID: 5, RoleIdentifier: "ordinary"}, nil).Once()
		database.On("GetRoleByRoleIdentifier", mock.Anything, (*sql.Tx)(nil), "renamed").Return((*record.Role)(nil), nil).Once()
		// Pre-transaction read sees no permissions (ordinary).
		database.On("GetRolePermissionsByRoleID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return([]record.RolePermission{}, nil).Once()

		// Inside transaction under administrators' lock, role now holds an administrative permission.
		datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("GetRoleByID", mock.Anything, tx, int64(5)).Return(&record.Role{ID: 5, RoleIdentifier: "ordinary"}, nil).Once()
		database.On("GetRolePermissionsByRoleID", mock.Anything, tx, int64(5)).Return([]record.RolePermission{{RoleID: 5, PermissionID: permManage}}, nil).Once()
		expectAuthServerPermissionsOn(database, tx)

		var refusalDetails map[string]interface{}
		auditLogger.On("Log", mock.Anything, audit.EventAdministratorChangeRefused, mock.Anything).Run(func(args mock.Arguments) {
			refusalDetails = args.Get(2).(map[string]interface{})
		}).Once()

		req := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/roles/5", api.UpdateRoleRequest{
			RoleIdentifier: "renamed",
			Description:    "Updated",
		}, roleTestGranularScopes, map[string]string{"id": "5"})
		rr := httptest.NewRecorder()
		HandleRoleUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

		assertRoleManageScopeRequired(t, rr)
		assert.Equal(t, ceilingTarget, refusalDetails["ceiling"])
		assert.Equal(t, targetKindRole, refusalDetails["target_kind"])
		assert.Equal(t, int64(5), refusalDetails["target_id"])
		database.AssertNotCalled(t, "UpdateRole", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("updates ordinary role under lock and audits updated_role", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		tx := &sql.Tx{}

		stored := &record.Role{ID: 5, RoleIdentifier: "ordinary", Description: "Old", IncludeInIDToken: true, IncludeInAccessToken: false, VisibleToAllClients: true}
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(stored, nil).Once()
		database.On("GetRoleByRoleIdentifier", mock.Anything, (*sql.Tx)(nil), "renamed").Return((*record.Role)(nil), nil).Once()
		database.On("GetRolePermissionsByRoleID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return([]record.RolePermission{}, nil).Once()

		datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		reloaded := *stored
		database.On("GetRoleByID", mock.Anything, tx, int64(5)).Return(&reloaded, nil).Once()
		database.On("GetRolePermissionsByRoleID", mock.Anything, tx, int64(5)).Return([]record.RolePermission{}, nil).Once()
		var saved *record.Role
		database.On("UpdateRole", mock.Anything, tx, mock.AnythingOfType("*record.Role")).Run(func(args mock.Arguments) {
			saved = args.Get(2).(*record.Role)
		}).Return(nil).Once()
		database.On("CountRoleHolders", mock.Anything, tx, int64(5)).Return(record.RoleHolderCounts{UserCount: 2, GroupCount: 1, ClientCount: 0}, nil).Once()

		auditLogger.On("Log", mock.Anything, audit.EventUpdatedRole, map[string]interface{}{
			"role_id":         int64(5),
			"role_identifier": "renamed",
			"logged_in_user":  "admin-sub",
		}).Once()

		req := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/roles/5", api.UpdateRoleRequest{
			RoleIdentifier: "renamed",
			Description:    "  New description  ",
		}, roleTestGranularScopes, map[string]string{"id": "5"})
		rr := httptest.NewRecorder()
		HandleRoleUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		require.NotNil(t, saved)
		assert.Equal(t, "renamed", saved.RoleIdentifier)
		assert.Equal(t, "New description", saved.Description)
		assert.True(t, saved.IncludeInIDToken)
		assert.False(t, saved.IncludeInAccessToken)
		assert.True(t, saved.VisibleToAllClients)

		var resp api.UpdateRoleResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.Equal(t, 2, resp.Role.UserCount)
		assert.Equal(t, 1, resp.Role.GroupCount)
	})

	t.Run("old body preserves stored restricted visibility and returns stored clientIds untouched", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		tx := &sql.Tx{}

		stored := &record.Role{ID: 5, RoleIdentifier: "payroll", Description: "Old", IncludeInIDToken: false, IncludeInAccessToken: true, VisibleToAllClients: false}
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(stored, nil).Once()
		database.On("GetRoleByRoleIdentifier", mock.Anything, (*sql.Tx)(nil), "payroll-v2").Return((*record.Role)(nil), nil).Once()
		database.On("GetRolePermissionsByRoleID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return([]record.RolePermission{}, nil).Once()

		datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		reloaded := *stored
		database.On("GetRoleByID", mock.Anything, tx, int64(5)).Return(&reloaded, nil).Once()
		database.On("GetRolePermissionsByRoleID", mock.Anything, tx, int64(5)).Return([]record.RolePermission{}, nil).Once()
		var saved *record.Role
		database.On("UpdateRole", mock.Anything, tx, mock.AnythingOfType("*record.Role")).Run(func(args mock.Arguments) {
			saved = args.Get(2).(*record.Role)
		}).Return(nil).Once()
		database.On("GetRoleVisibleClientsByRoleID", mock.Anything, tx, int64(5)).Return([]record.RoleVisibleClient{
			{ID: 70, RoleID: 5, ClientID: 20},
			{ID: 71, RoleID: 5, ClientID: 10},
		}, nil).Once()
		database.On("CountRoleHolders", mock.Anything, tx, int64(5)).Return(record.RoleHolderCounts{}, nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedRole, mock.Anything).Once()

		req := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/roles/5", map[string]any{
			"roleIdentifier": "payroll-v2",
			"description":    "Updated",
		}, "authserver:manage-roles", map[string]string{"id": "5"})
		rr := httptest.NewRecorder()
		HandleRoleUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		require.NotNil(t, saved)
		assert.False(t, saved.IncludeInIDToken)
		assert.True(t, saved.IncludeInAccessToken)
		assert.False(t, saved.VisibleToAllClients)
		database.AssertNotCalled(t, "CreateRoleVisibleClient", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "DeleteRoleVisibleClient", mock.Anything, mock.Anything, mock.Anything)

		var raw struct {
			Role map[string]any `json:"role"`
		}
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &raw))
		assert.Equal(t, false, raw.Role["includeInIdToken"])
		assert.Equal(t, true, raw.Role["includeInAccessToken"])
		assert.Equal(t, false, raw.Role["visibleToAllClients"])
		assert.Equal(t, []any{float64(10), float64(20)}, raw.Role["clientIds"])
	})

	t.Run("replaces switches and chosen clients atomically with deduplication and console client allowed", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		tx := &sql.Tx{}

		stored := &record.Role{ID: 5, RoleIdentifier: "payroll", IncludeInIDToken: true, IncludeInAccessToken: true, VisibleToAllClients: false}
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(stored, nil).Once()
		database.On("GetRoleByRoleIdentifier", mock.Anything, (*sql.Tx)(nil), "payroll").Return(stored, nil).Once()
		database.On("GetClientsByIDs", mock.Anything, (*sql.Tx)(nil), []int64{10, 9}).Return([]record.Client{
			{ID: 10, ClientIdentifier: "payroll-web"},
			{ID: 9, ClientIdentifier: builtin.AdminConsoleClientIdentifier},
		}, nil).Once()
		database.On("GetRolePermissionsByRoleID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return([]record.RolePermission{}, nil).Once()

		datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		reloaded := *stored
		database.On("GetRoleByID", mock.Anything, tx, int64(5)).Return(&reloaded, nil).Once()
		database.On("GetRolePermissionsByRoleID", mock.Anything, tx, int64(5)).Return([]record.RolePermission{}, nil).Once()
		database.On("GetRoleVisibleClientsByRoleID", mock.Anything, tx, int64(5)).Return([]record.RoleVisibleClient{
			{ID: 70, RoleID: 5, ClientID: 10},
			{ID: 71, RoleID: 5, ClientID: 30},
		}, nil).Once()
		var saved *record.Role
		database.On("UpdateRole", mock.Anything, tx, mock.AnythingOfType("*record.Role")).Run(func(args mock.Arguments) {
			saved = args.Get(2).(*record.Role)
		}).Return(nil).Once()
		database.On("DeleteRoleVisibleClient", mock.Anything, tx, int64(71)).Return(nil).Once()
		database.On("CreateRoleVisibleClient", mock.Anything, tx, &record.RoleVisibleClient{RoleID: 5, ClientID: 9}).Return(nil).Once()
		database.On("CountRoleHolders", mock.Anything, tx, int64(5)).Return(record.RoleHolderCounts{}, nil).Once()

		auditLogger.On("Log", mock.Anything, audit.EventUpdatedRole, map[string]interface{}{
			"role_id":         int64(5),
			"role_identifier": "payroll",
			"logged_in_user":  "admin-sub",
		}).Once()

		req := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/roles/5", map[string]any{
			"roleIdentifier":       "payroll",
			"description":          "Updated",
			"includeInIdToken":     false,
			"includeInAccessToken": false,
			"visibleToAllClients":  false,
			"clientIds":            []int64{10, 9, 9},
			"expectedClientIds":    []int64{30, 10},
		}, "authserver:manage-roles", map[string]string{"id": "5"})
		rr := httptest.NewRecorder()
		HandleRoleUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		require.NotNil(t, saved)
		assert.False(t, saved.IncludeInIDToken)
		assert.False(t, saved.IncludeInAccessToken)
		assert.False(t, saved.VisibleToAllClients)

		var raw struct {
			Role map[string]any `json:"role"`
		}
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &raw))
		assert.Equal(t, false, raw.Role["includeInIdToken"])
		assert.Equal(t, false, raw.Role["includeInAccessToken"])
		assert.Equal(t, false, raw.Role["visibleToAllClients"])
		assert.Equal(t, []any{float64(9), float64(10)}, raw.Role["clientIds"])
	})

	t.Run("switching to all clients clears stored list and explicit empty restricted keeps restricted", func(t *testing.T) {
		t.Run("all clients clears list", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlermocks.NewAuditLogger(t)
			tx := &sql.Tx{}

			stored := &record.Role{ID: 5, RoleIdentifier: "payroll", VisibleToAllClients: false}
			database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(stored, nil).Once()
			database.On("GetRoleByRoleIdentifier", mock.Anything, (*sql.Tx)(nil), "payroll").Return(stored, nil).Once()
			datamocks.ExpectRunInTransaction(database, tx)
			expectAdministratorsLock(database, tx)
			reloaded := *stored
			database.On("GetRoleByID", mock.Anything, tx, int64(5)).Return(&reloaded, nil).Once()
			database.On("GetRoleVisibleClientsByRoleID", mock.Anything, tx, int64(5)).Return([]record.RoleVisibleClient{
				{ID: 70, RoleID: 5, ClientID: 10},
				{ID: 71, RoleID: 5, ClientID: 20},
			}, nil).Once()
			var saved *record.Role
			database.On("UpdateRole", mock.Anything, tx, mock.AnythingOfType("*record.Role")).Run(func(args mock.Arguments) {
				saved = args.Get(2).(*record.Role)
			}).Return(nil).Once()
			database.On("DeleteRoleVisibleClient", mock.Anything, tx, int64(70)).Return(nil).Once()
			database.On("DeleteRoleVisibleClient", mock.Anything, tx, int64(71)).Return(nil).Once()
			database.On("CountRoleHolders", mock.Anything, tx, int64(5)).Return(record.RoleHolderCounts{}, nil).Once()
			auditLogger.On("Log", mock.Anything, audit.EventUpdatedRole, mock.Anything).Once()

			req := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/roles/5", map[string]any{
				"roleIdentifier":      "payroll",
				"visibleToAllClients": true,
				"clientIds":           []int64{},
				"expectedClientIds":   []int64{20, 10},
			}, roleTestManageScope, map[string]string{"id": "5"})
			rr := httptest.NewRecorder()
			HandleRoleUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			require.NotNil(t, saved)
			assert.True(t, saved.VisibleToAllClients)
			database.AssertNotCalled(t, "CreateRoleVisibleClient", mock.Anything, mock.Anything, mock.Anything)
			var raw struct {
				Role map[string]any `json:"role"`
			}
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &raw))
			assert.Equal(t, true, raw.Role["visibleToAllClients"])
			assert.Equal(t, []any{}, raw.Role["clientIds"])
		})

		t.Run("explicit empty restricted clears list and stays restricted", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlermocks.NewAuditLogger(t)
			tx := &sql.Tx{}

			stored := &record.Role{ID: 5, RoleIdentifier: "payroll", VisibleToAllClients: false}
			database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(stored, nil).Once()
			database.On("GetRoleByRoleIdentifier", mock.Anything, (*sql.Tx)(nil), "payroll").Return(stored, nil).Once()
			datamocks.ExpectRunInTransaction(database, tx)
			expectAdministratorsLock(database, tx)
			reloaded := *stored
			database.On("GetRoleByID", mock.Anything, tx, int64(5)).Return(&reloaded, nil).Once()
			database.On("GetRoleVisibleClientsByRoleID", mock.Anything, tx, int64(5)).Return([]record.RoleVisibleClient{
				{ID: 70, RoleID: 5, ClientID: 10},
			}, nil).Once()
			var saved *record.Role
			database.On("UpdateRole", mock.Anything, tx, mock.AnythingOfType("*record.Role")).Run(func(args mock.Arguments) {
				saved = args.Get(2).(*record.Role)
			}).Return(nil).Once()
			database.On("DeleteRoleVisibleClient", mock.Anything, tx, int64(70)).Return(nil).Once()
			database.On("CountRoleHolders", mock.Anything, tx, int64(5)).Return(record.RoleHolderCounts{}, nil).Once()
			auditLogger.On("Log", mock.Anything, audit.EventUpdatedRole, mock.Anything).Once()

			req := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/roles/5", map[string]any{
				"roleIdentifier":      "payroll",
				"visibleToAllClients": false,
				"clientIds":           []int64{},
				"expectedClientIds":   []int64{10},
			}, roleTestManageScope, map[string]string{"id": "5"})
			rr := httptest.NewRecorder()
			HandleRoleUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			require.NotNil(t, saved)
			assert.False(t, saved.VisibleToAllClients)
			var raw struct {
				Role map[string]any `json:"role"`
			}
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &raw))
			assert.Equal(t, false, raw.Role["visibleToAllClients"])
			assert.Equal(t, []any{}, raw.Role["clientIds"])
		})
	})

	t.Run("validation refusals on update write nothing and emit no audit", func(t *testing.T) {
		cases := []struct {
			name     string
			body     any
			setupDB  func(*datamocks.Database)
			wantCode int
			wantErr  string
		}{
			{"null includeInIdToken", map[string]any{"roleIdentifier": "payroll", "includeInIdToken": nil}, nil, http.StatusBadRequest, "VALIDATION_ERROR"},
			{"null includeInAccessToken", map[string]any{"roleIdentifier": "payroll", "includeInAccessToken": nil}, nil, http.StatusBadRequest, "VALIDATION_ERROR"},
			{"missing expectedClientIds on restricted", map[string]any{"roleIdentifier": "payroll", "visibleToAllClients": false, "clientIds": []int64{10}}, nil, http.StatusBadRequest, "VALIDATION_ERROR"},
			{"null expectedClientIds on restricted", map[string]any{"roleIdentifier": "payroll", "visibleToAllClients": false, "clientIds": []int64{10}, "expectedClientIds": nil}, nil, http.StatusBadRequest, "VALIDATION_ERROR"},
			{"missing expectedClientIds on all clients", map[string]any{"roleIdentifier": "payroll", "visibleToAllClients": true, "clientIds": []int64{}}, nil, http.StatusBadRequest, "VALIDATION_ERROR"},
			{"null expectedClientIds on all clients", map[string]any{"roleIdentifier": "payroll", "visibleToAllClients": true, "clientIds": []int64{}, "expectedClientIds": nil}, nil, http.StatusBadRequest, "VALIDATION_ERROR"},
			{"null expectedClientIds alone", map[string]any{"roleIdentifier": "payroll", "expectedClientIds": nil}, nil, http.StatusBadRequest, "VALIDATION_ERROR"},
			{"expectedClientIds without visibleToAllClients", map[string]any{"roleIdentifier": "payroll", "expectedClientIds": []int64{}}, nil, http.StatusBadRequest, "VALIDATION_ERROR"},
			{"clientIds without visibleToAllClients", map[string]any{"roleIdentifier": "payroll", "clientIds": []int64{10}, "expectedClientIds": []int64{}}, nil, http.StatusBadRequest, "VALIDATION_ERROR"},
			{"null visibleToAllClients", map[string]any{"roleIdentifier": "payroll", "visibleToAllClients": nil, "clientIds": []int64{}, "expectedClientIds": []int64{}}, nil, http.StatusBadRequest, "VALIDATION_ERROR"},
			{"all clients missing clientIds with non-empty expectedClientIds", map[string]any{"roleIdentifier": "payroll", "visibleToAllClients": true, "expectedClientIds": []int64{7}}, nil, http.StatusBadRequest, "VALIDATION_ERROR"},
			{"all clients missing clientIds with empty expectedClientIds", map[string]any{"roleIdentifier": "payroll", "visibleToAllClients": true, "expectedClientIds": []int64{}}, nil, http.StatusBadRequest, "VALIDATION_ERROR"},
			{"all clients with non-empty clientIds", map[string]any{"roleIdentifier": "payroll", "visibleToAllClients": true, "clientIds": []int64{10}, "expectedClientIds": []int64{}}, nil, http.StatusBadRequest, "VALIDATION_ERROR"},
			{"all clients with null clientIds", map[string]any{"roleIdentifier": "payroll", "visibleToAllClients": true, "clientIds": nil, "expectedClientIds": []int64{}}, nil, http.StatusBadRequest, "VALIDATION_ERROR"},
			{"all clients with null element in expectedClientIds", `{"roleIdentifier":"payroll","visibleToAllClients":true,"clientIds":[],"expectedClientIds":[7,null]}`, nil, http.StatusBadRequest, "VALIDATION_ERROR"},
			{"restricted missing clientIds", map[string]any{"roleIdentifier": "payroll", "visibleToAllClients": false, "expectedClientIds": []int64{}}, nil, http.StatusBadRequest, "VALIDATION_ERROR"},
			{"restricted null clientIds", map[string]any{"roleIdentifier": "payroll", "visibleToAllClients": false, "clientIds": nil, "expectedClientIds": []int64{}}, nil, http.StatusBadRequest, "VALIDATION_ERROR"},
			{"restricted clientIds with null element", `{"roleIdentifier":"payroll","visibleToAllClients":false,"clientIds":[10,null],"expectedClientIds":[]}`, nil, http.StatusBadRequest, "VALIDATION_ERROR"},
			{"restricted expectedClientIds with null element", `{"roleIdentifier":"payroll","visibleToAllClients":false,"clientIds":[10],"expectedClientIds":[null]}`, nil, http.StatusBadRequest, "VALIDATION_ERROR"},
			{"unknown client returns 404", map[string]any{"roleIdentifier": "payroll", "visibleToAllClients": false, "clientIds": []int64{10, 404}, "expectedClientIds": []int64{}}, func(db *datamocks.Database) {
				db.On("GetRoleByRoleIdentifier", mock.Anything, (*sql.Tx)(nil), "payroll").Return(&record.Role{ID: 5, RoleIdentifier: "payroll"}, nil).Once()
				db.On("GetClientsByIDs", mock.Anything, (*sql.Tx)(nil), []int64{10, 404}).Return([]record.Client{{ID: 10, ClientIdentifier: "app-a"}}, nil).Once()
			}, http.StatusNotFound, "NOT_FOUND"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlermocks.NewAuditLogger(t)
				database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.Role{ID: 5, RoleIdentifier: "payroll"}, nil).Once()
				if tc.setupDB != nil {
					tc.setupDB(database)
				}
				req := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/roles/5", tc.body, "authserver:manage-roles", map[string]string{"id": "5"})
				rr := httptest.NewRecorder()
				HandleRoleUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

				assert.Equal(t, tc.wantCode, rr.Code, rr.Body.String())
				var errResp api.ErrorResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
				assert.Equal(t, tc.wantErr, errResp.ErrorCode)
				database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
				database.AssertNotCalled(t, "UpdateRole", mock.Anything, mock.Anything, mock.Anything)
				database.AssertNotCalled(t, "CreateRoleVisibleClient", mock.Anything, mock.Anything, mock.Anything)
				database.AssertNotCalled(t, "DeleteRoleVisibleClient", mock.Anything, mock.Anything, mock.Anything)
				auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
			})
		}
	})

	t.Run("stale expectedClientIds returns 409 CONCURRENT_UPDATE with no writes", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		tx := &sql.Tx{}

		stored := &record.Role{ID: 5, RoleIdentifier: "payroll", VisibleToAllClients: false}
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(stored, nil).Once()
		database.On("GetRoleByRoleIdentifier", mock.Anything, (*sql.Tx)(nil), "payroll").Return(stored, nil).Once()
		database.On("GetClientsByIDs", mock.Anything, (*sql.Tx)(nil), []int64{10}).Return([]record.Client{{ID: 10, ClientIdentifier: "app-a"}}, nil).Once()
		datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		reloaded := *stored
		database.On("GetRoleByID", mock.Anything, tx, int64(5)).Return(&reloaded, nil).Once()
		database.On("GetRoleVisibleClientsByRoleID", mock.Anything, tx, int64(5)).Return([]record.RoleVisibleClient{
			{ID: 70, RoleID: 5, ClientID: 20},
		}, nil).Once()

		req := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/roles/5", map[string]any{
			"roleIdentifier":      "payroll",
			"visibleToAllClients": false,
			"clientIds":           []int64{10},
			"expectedClientIds":   []int64{},
		}, roleTestManageScope, map[string]string{"id": "5"})
		rr := httptest.NewRecorder()
		HandleRoleUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, "CONCURRENT_UPDATE", errResp.ErrorCode)
		database.AssertNotCalled(t, "UpdateRole", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "CreateRoleVisibleClient", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "DeleteRoleVisibleClient", mock.Anything, mock.Anything, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	// Concurrent Admin API role updates serialize under AcquireManagePermissionRow (so the visible
	// client subtest injects data.ErrUniqueViolation to exercise writeListSaveFailure), while
	// CreateRole does not take that lock so UpdateRole can still race on role_identifier.
	t.Run("injected visible client unique violation returns 409 CONCURRENT_UPDATE while identifier collision returns 400", func(t *testing.T) {
		t.Run("visible client unique violation returns 409 CONCURRENT_UPDATE", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlermocks.NewAuditLogger(t)
			tx := &sql.Tx{}

			stored := &record.Role{ID: 5, RoleIdentifier: "payroll", VisibleToAllClients: true}
			database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(stored, nil).Once()
			database.On("GetRoleByRoleIdentifier", mock.Anything, (*sql.Tx)(nil), "payroll").Return(stored, nil).Once()
			database.On("GetClientsByIDs", mock.Anything, (*sql.Tx)(nil), []int64{10}).Return([]record.Client{{ID: 10, ClientIdentifier: "app-a"}}, nil).Once()
			datamocks.ExpectRunInTransaction(database, tx)
			expectAdministratorsLock(database, tx)
			reloaded := *stored
			database.On("GetRoleByID", mock.Anything, tx, int64(5)).Return(&reloaded, nil).Once()
			database.On("GetRoleVisibleClientsByRoleID", mock.Anything, tx, int64(5)).Return([]record.RoleVisibleClient{}, nil).Once()
			database.On("UpdateRole", mock.Anything, tx, mock.AnythingOfType("*record.Role")).Return(nil).Once()
			database.On("CreateRoleVisibleClient", mock.Anything, tx, &record.RoleVisibleClient{RoleID: 5, ClientID: 10}).
				Return(errs.Wrap(data.ErrUniqueViolation, "duplicate pair")).Once()

			req := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/roles/5", map[string]any{
				"roleIdentifier":      "payroll",
				"visibleToAllClients": false,
				"clientIds":           []int64{10},
				"expectedClientIds":   []int64{},
			}, roleTestManageScope, map[string]string{"id": "5"})
			rr := httptest.NewRecorder()
			HandleRoleUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

			require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
			var errResp api.ErrorResponse
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
			assert.Equal(t, "CONCURRENT_UPDATE", errResp.ErrorCode)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})

		t.Run("role identifier unique violation still returns 400 identifier_in_use", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlermocks.NewAuditLogger(t)
			tx := &sql.Tx{}

			stored := &record.Role{ID: 5, RoleIdentifier: "payroll", VisibleToAllClients: true}
			database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(stored, nil).Once()
			database.On("GetRoleByRoleIdentifier", mock.Anything, (*sql.Tx)(nil), "taken-by-race").Return((*record.Role)(nil), nil).Once()
			database.On("GetClientsByIDs", mock.Anything, (*sql.Tx)(nil), []int64{10}).Return([]record.Client{{ID: 10, ClientIdentifier: "app-a"}}, nil).Once()
			datamocks.ExpectRunInTransaction(database, tx)
			expectAdministratorsLock(database, tx)
			reloaded := *stored
			database.On("GetRoleByID", mock.Anything, tx, int64(5)).Return(&reloaded, nil).Once()
			database.On("GetRoleVisibleClientsByRoleID", mock.Anything, tx, int64(5)).Return([]record.RoleVisibleClient{}, nil).Once()
			database.On("UpdateRole", mock.Anything, tx, mock.AnythingOfType("*record.Role")).
				Return(errs.Wrap(data.ErrUniqueViolation, "duplicate identifier")).Once()

			req := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/roles/5", map[string]any{
				"roleIdentifier":      "taken-by-race",
				"visibleToAllClients": false,
				"clientIds":           []int64{10},
				"expectedClientIds":   []int64{},
			}, roleTestManageScope, map[string]string{"id": "5"})
			rr := httptest.NewRecorder()
			HandleRoleUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			var errResp api.ErrorResponse
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
			assert.Equal(t, i18n.ErrCodeRoleIdentifierInUse, errResp.ErrorCode)
			database.AssertNotCalled(t, "CreateRoleVisibleClient", mock.Anything, mock.Anything, mock.Anything)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	})

	t.Run("transaction failure returns 500 with no audit and deadlock retry re-runs on new tx with single post-commit audit", func(t *testing.T) {
		t.Run("failure", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlermocks.NewAuditLogger(t)
			tx := &sql.Tx{}

			stored := &record.Role{ID: 5, RoleIdentifier: "payroll", VisibleToAllClients: true}
			database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(stored, nil).Once()
			database.On("GetRoleByRoleIdentifier", mock.Anything, (*sql.Tx)(nil), "payroll").Return(stored, nil).Once()
			database.On("GetClientsByIDs", mock.Anything, (*sql.Tx)(nil), []int64{10}).Return([]record.Client{{ID: 10, ClientIdentifier: "app-a"}}, nil).Once()
			datamocks.ExpectRunInTransaction(database, tx)
			expectAdministratorsLock(database, tx)
			reloaded := *stored
			database.On("GetRoleByID", mock.Anything, tx, int64(5)).Return(&reloaded, nil).Once()
			database.On("GetRoleVisibleClientsByRoleID", mock.Anything, tx, int64(5)).Return([]record.RoleVisibleClient{}, nil).Once()
			database.On("UpdateRole", mock.Anything, tx, mock.AnythingOfType("*record.Role")).Return(nil).Once()
			database.On("CreateRoleVisibleClient", mock.Anything, tx, &record.RoleVisibleClient{RoleID: 5, ClientID: 10}).
				Return(errs.New("db error")).Once()

			req := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/roles/5", map[string]any{
				"roleIdentifier":      "payroll",
				"visibleToAllClients": false,
				"clientIds":           []int64{10},
				"expectedClientIds":   []int64{},
			}, roleTestManageScope, map[string]string{"id": "5"})
			rr := httptest.NewRecorder()
			HandleRoleUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

			assert.Equal(t, http.StatusInternalServerError, rr.Code)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})

		t.Run("retry", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlermocks.NewAuditLogger(t)
			tx1, tx2 := &sql.Tx{}, &sql.Tx{}

			stored := &record.Role{ID: 5, RoleIdentifier: "payroll", VisibleToAllClients: true}
			database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(stored, nil).Once()
			database.On("GetRoleByRoleIdentifier", mock.Anything, (*sql.Tx)(nil), "payroll").Return(stored, nil).Once()
			database.On("GetClientsByIDs", mock.Anything, (*sql.Tx)(nil), []int64{10}).Return([]record.Client{{ID: 10, ClientIdentifier: "app-a"}}, nil).Once()
			database.EXPECT().RunInTransaction(mock.Anything, mock.Anything).RunAndReturn(func(_ context.Context, fn func(*sql.Tx) error) error {
				if err := fn(tx1); err == nil {
					t.Fatal("expected first attempt to fail")
				}
				return fn(tx2)
			}).Once()

			expectAdministratorsLock(database, tx1)
			reloaded1 := *stored
			database.On("GetRoleByID", mock.Anything, tx1, int64(5)).Return(&reloaded1, nil).Once()
			database.On("GetRoleVisibleClientsByRoleID", mock.Anything, tx1, int64(5)).Return([]record.RoleVisibleClient{}, nil).Once()
			database.On("UpdateRole", mock.Anything, tx1, mock.AnythingOfType("*record.Role")).Return(nil).Once()
			database.On("CreateRoleVisibleClient", mock.Anything, tx1, &record.RoleVisibleClient{RoleID: 5, ClientID: 10}).
				Return(errs.New("deadlock")).Once()

			expectAdministratorsLock(database, tx2)
			reloaded2 := *stored
			database.On("GetRoleByID", mock.Anything, tx2, int64(5)).Return(&reloaded2, nil).Once()
			database.On("GetRoleVisibleClientsByRoleID", mock.Anything, tx2, int64(5)).Return([]record.RoleVisibleClient{}, nil).Once()
			database.On("UpdateRole", mock.Anything, tx2, mock.AnythingOfType("*record.Role")).Return(nil).Once()
			database.On("CreateRoleVisibleClient", mock.Anything, tx2, &record.RoleVisibleClient{RoleID: 5, ClientID: 10}).Return(nil).Once()
			database.On("CountRoleHolders", mock.Anything, tx2, int64(5)).Return(record.RoleHolderCounts{}, nil).Once()

			auditLogger.On("Log", mock.Anything, audit.EventUpdatedRole, map[string]interface{}{
				"role_id":         int64(5),
				"role_identifier": "payroll",
				"logged_in_user":  "admin-sub",
			}).Once()

			req := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/roles/5", map[string]any{
				"roleIdentifier":      "payroll",
				"visibleToAllClients": false,
				"clientIds":           []int64{10},
				"expectedClientIds":   []int64{},
			}, roleTestManageScope, map[string]string{"id": "5"})
			rr := httptest.NewRecorder()
			HandleRoleUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			var raw struct {
				Role map[string]any `json:"role"`
			}
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &raw))
			assert.Equal(t, false, raw.Role["visibleToAllClients"])
			assert.Equal(t, []any{float64(10)}, raw.Role["clientIds"])
		})
	})
}

func TestHandleRoleDelete(t *testing.T) {
	t.Run("missing or invalid expected counts return 400", func(t *testing.T) {
		queries := []string{
			"",
			"?expectedGroupCount=0&expectedClientCount=0",
			"?expectedUserCount=0&expectedClientCount=0",
			"?expectedUserCount=0&expectedGroupCount=0",
			"?expectedUserCount=-1&expectedGroupCount=0&expectedClientCount=0",
			"?expectedUserCount=abc&expectedGroupCount=0&expectedClientCount=0",
		}
		for _, q := range queries {
			database := datamocks.NewDatabase(t)
			auditLogger := handlermocks.NewAuditLogger(t)
			database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.Role{ID: 5, RoleIdentifier: "r"}, nil).Once()
			req := newRoleAPIRequest(t, http.MethodDelete, "/api/v1/admin/roles/5"+q, nil, roleTestManageScope, map[string]string{"id": "5"})
			rr := httptest.NewRecorder()
			HandleRoleDelete(database, auditLogger).ServeHTTP(rr, req)
			assert.Equal(t, http.StatusBadRequest, rr.Code, "query=%q body=%s", q, rr.Body.String())
		}
	})

	t.Run("granular token refused deleting administrative role before and inside transaction", func(t *testing.T) {
		t.Run("before transaction", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlermocks.NewAuditLogger(t)
			database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.Role{ID: 5, RoleIdentifier: "ops-admin"}, nil).Once()
			database.On("GetRolePermissionsByRoleID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return([]record.RolePermission{{RoleID: 5, PermissionID: permManage}}, nil).Once()
			expectAuthServerPermissions(database)

			var refusalDetails map[string]interface{}
			auditLogger.On("Log", mock.Anything, audit.EventAdministratorChangeRefused, mock.Anything).Run(func(args mock.Arguments) {
				refusalDetails = args.Get(2).(map[string]interface{})
			}).Once()

			req := newRoleAPIRequest(t, http.MethodDelete, "/api/v1/admin/roles/5?expectedUserCount=0&expectedGroupCount=0&expectedClientCount=0", nil, roleTestGranularScopes, map[string]string{"id": "5"})
			rr := httptest.NewRecorder()
			HandleRoleDelete(database, auditLogger).ServeHTTP(rr, req)

			assertRoleManageScopeRequired(t, rr)
			assert.Equal(t, ceilingGrant, refusalDetails["ceiling"])
			assert.Equal(t, targetKindRole, refusalDetails["target_kind"])
			assert.Equal(t, int64(5), refusalDetails["target_id"])
			assert.Equal(t, []int64{permManage}, refusalDetails["permission_ids"])
		})

		t.Run("inside transaction under lock", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlermocks.NewAuditLogger(t)
			tx := &sql.Tx{}

			database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.Role{ID: 5, RoleIdentifier: "ops"}, nil).Once()
			database.On("GetRolePermissionsByRoleID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return([]record.RolePermission{}, nil).Once()

			datamocks.ExpectRunInTransaction(database, tx)
			expectAdministratorsLock(database, tx)
			database.On("GetRoleByID", mock.Anything, tx, int64(5)).Return(&record.Role{ID: 5, RoleIdentifier: "ops"}, nil).Once()
			database.On("GetRolePermissionsByRoleID", mock.Anything, tx, int64(5)).Return([]record.RolePermission{{RoleID: 5, PermissionID: permAdminRead}}, nil).Once()
			expectAuthServerPermissionsOn(database, tx)

			auditLogger.On("Log", mock.Anything, audit.EventAdministratorChangeRefused, mock.Anything).Once()

			req := newRoleAPIRequest(t, http.MethodDelete, "/api/v1/admin/roles/5?expectedUserCount=0&expectedGroupCount=0&expectedClientCount=0", nil, roleTestGranularScopes, map[string]string{"id": "5"})
			rr := httptest.NewRecorder()
			HandleRoleDelete(database, auditLogger).ServeHTTP(rr, req)

			assertRoleManageScopeRequired(t, rr)
			database.AssertNotCalled(t, "DeleteRole", mock.Anything, mock.Anything, mock.Anything)
		})
	})

	t.Run("count mismatch returns 409 ROLE_HOLDERS_CHANGED with current counts including zeros", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		tx := &sql.Tx{}

		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.Role{ID: 5, RoleIdentifier: "r"}, nil).Once()
		datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("GetRoleByID", mock.Anything, tx, int64(5)).Return(&record.Role{ID: 5, RoleIdentifier: "r"}, nil).Once()
		database.On("GetRolePermissionsByRoleID", mock.Anything, tx, int64(5)).Return([]record.RolePermission{}, nil).Once()
		database.On("CountRoleHolders", mock.Anything, tx, int64(5)).Return(record.RoleHolderCounts{UserCount: 2, GroupCount: 0, ClientCount: 0}, nil).Once()

		req := newRoleAPIRequest(t, http.MethodDelete, "/api/v1/admin/roles/5?expectedUserCount=1&expectedGroupCount=0&expectedClientCount=0", nil, roleTestManageScope, map[string]string{"id": "5"})
		rr := httptest.NewRecorder()
		HandleRoleDelete(database, auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
		var raw map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &raw))
		assert.Equal(t, `"ROLE_HOLDERS_CHANGED"`, string(raw["error_code"]))
		assert.Equal(t, "2", string(raw["userCount"]))
		assert.Equal(t, "0", string(raw["groupCount"]), "zero counts must be present in JSON")
		assert.Equal(t, "0", string(raw["clientCount"]), "zero counts must be present in JSON")
		database.AssertNotCalled(t, "DeleteRole", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("last administrator refused 409 LAST_ADMINISTRATOR", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		tx := &sql.Tx{}

		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.Role{ID: 5, RoleIdentifier: "admins"}, nil).Once()
		datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("GetRoleByID", mock.Anything, tx, int64(5)).Return(&record.Role{ID: 5, RoleIdentifier: "admins"}, nil).Once()
		database.On("GetRolePermissionsByRoleID", mock.Anything, tx, int64(5)).Return([]record.RolePermission{{RoleID: 5, PermissionID: permManage}}, nil).Once()
		expectAuthServerPermissionsOn(database, tx)
		database.On("CountRoleHolders", mock.Anything, tx, int64(5)).Return(record.RoleHolderCounts{UserCount: 1, GroupCount: 0, ClientCount: 0}, nil).Once()
		expectHoldersCounted(database, tx, 1, 0)
		database.On("DeleteRole", mock.Anything, tx, int64(5)).Return(nil).Once()

		req := newRoleAPIRequest(t, http.MethodDelete, "/api/v1/admin/roles/5?expectedUserCount=1&expectedGroupCount=0&expectedClientCount=0", nil, roleTestManageScope, map[string]string{"id": "5"})
		rr := httptest.NewRecorder()
		HandleRoleDelete(database, auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, "LAST_ADMINISTRATOR", errResp.ErrorCode)
	})

	t.Run("deleting administrative role audits deleted_role then administrative_permission_changed with counts", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		tx := &sql.Tx{}

		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.Role{ID: 5, RoleIdentifier: "admins"}, nil).Once()
		datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("GetRoleByID", mock.Anything, tx, int64(5)).Return(&record.Role{ID: 5, RoleIdentifier: "admins"}, nil).Once()
		database.On("GetRolePermissionsByRoleID", mock.Anything, tx, int64(5)).Return([]record.RolePermission{
			{RoleID: 5, PermissionID: permManage},
			{RoleID: 5, PermissionID: permAdminRead},
		}, nil).Once()
		expectAuthServerPermissionsOn(database, tx)
		database.On("CountRoleHolders", mock.Anything, tx, int64(5)).Return(record.RoleHolderCounts{UserCount: 2, GroupCount: 1, ClientCount: 3}, nil).Once()
		expectHoldersCounted(database, tx, 3, 1)
		database.On("DeleteRole", mock.Anything, tx, int64(5)).Return(nil).Once()

		var events []string
		var adminDetails map[string]interface{}
		auditLogger.On("Log", mock.Anything, mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
			ev := args.Get(1).(string)
			events = append(events, ev)
			if ev == audit.EventAdministrativePermissionChanged {
				adminDetails = args.Get(2).(map[string]interface{})
			}
		}).Times(2)

		req := newRoleAPIRequest(t, http.MethodDelete, "/api/v1/admin/roles/5?expectedUserCount=2&expectedGroupCount=1&expectedClientCount=3", nil, roleTestManageScope, map[string]string{"id": "5"})
		rr := httptest.NewRecorder()
		HandleRoleDelete(database, auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assert.Equal(t, []string{audit.EventDeletedRole, audit.EventAdministrativePermissionChanged}, events)
		require.NotNil(t, adminDetails)
		assert.Equal(t, changeRevoked, adminDetails["change"])
		assert.Equal(t, targetKindRole, adminDetails["target_kind"])
		assert.Equal(t, int64(5), adminDetails["target_id"])
		assert.Equal(t, []string{"authserver:manage", "authserver:admin-read"}, adminDetails["permission_identifiers"])
		assert.Equal(t, 2, adminDetails["user_count"])
		assert.Equal(t, 1, adminDetails["group_count"])
		assert.Equal(t, 3, adminDetails["client_count"])
		assert.Equal(t, "admin-sub", adminDetails["logged_in_user"])
	})
}

func intPtr(v int) *int { return &v }

func assertRoleManageScopeRequired(t *testing.T, rr *httptest.ResponseRecorder) {
	t.Helper()
	var errResp api.ErrorResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp), "body=%q", rr.Body.String())
	assertManageScopeRequired(t, rr, rr.Code, errResp.ErrorCode, errResp.ErrorDescription)
}
