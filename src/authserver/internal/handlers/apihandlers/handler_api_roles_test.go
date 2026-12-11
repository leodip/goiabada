package apihandlers

import (
	"bytes"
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
			{ID: 10, RoleIdentifier: "billing-editor", Description: "Edits invoices", CreatedAt: sql.NullTime{Time: now, Valid: true}, UpdatedAt: sql.NullTime{Time: now, Valid: true}, IncludeInIDToken: true, IncludeInAccessToken: true},
			{ID: 11, RoleIdentifier: "empty-role", Description: ""},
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
		assert.Equal(t, 0, resp.Roles[1].UserCount)
		assert.Equal(t, 0, resp.Roles[1].GroupCount)
		assert.Equal(t, 0, resp.Roles[1].ClientCount)
	})

	t.Run("includes callerCan.change in batch for partial admin and skips policy reads for manage", func(t *testing.T) {
		roles := []record.Role{
			{ID: 10, RoleIdentifier: "billing-editor", Description: "Edits invoices"},
			{ID: 11, RoleIdentifier: "settings-reader", Description: "Reads settings"},
		}

		t.Run("partial admin evaluates all roles in one batch", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			database.On("GetAllRoles", mock.Anything, (*sql.Tx)(nil)).Return(roles, nil).Once()
			database.On("CountHoldersPerRole", mock.Anything, (*sql.Tx)(nil)).Return(map[int64]record.RoleHolderCounts{}, nil).Once()
			database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{10, 11}).Return([]record.RolePermission{
				{RoleID: 10, PermissionID: roleTestOrdinaryPerm},
				{RoleID: 11, PermissionID: 501},
			}, nil).Once()
			database.On("GetResourceByResourceIdentifier", mock.Anything, (*sql.Tx)(nil), "authserver").Return(&record.Resource{
				ID:                 1,
				ResourceIdentifier: "authserver",
			}, nil).Once()
			database.On("GetPermissionsByResourceID", mock.Anything, (*sql.Tx)(nil), int64(1)).Return([]record.Permission{
				{ID: 501, ResourceID: 1, PermissionIdentifier: "read-settings"},
			}, nil).Once()

			rr := httptest.NewRecorder()
			HandleRolesGet(database).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/roles", nil, "authserver:grant-permissions", nil))

			require.Equal(t, http.StatusOK, rr.Code)
			var raw struct {
				Roles []struct {
					ID        int64                      `json:"id"`
					CallerCan *api.RoleCallerCanResponse `json:"callerCan"`
				} `json:"roles"`
			}
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &raw))
			require.Len(t, raw.Roles, 2)
			require.NotNil(t, raw.Roles[0].CallerCan)
			require.NotNil(t, raw.Roles[1].CallerCan)
			assert.True(t, raw.Roles[0].CallerCan.Change, "ordinary role should be changeable")
			assert.False(t, raw.Roles[1].CallerCan.Change, "administrative role should not be changeable")
			database.AssertNotCalled(t, "GetRolePermissionsByRoleID", mock.Anything, mock.Anything, mock.Anything)
		})

		t.Run("manage caller gets true for every role with zero policy queries", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			database.On("GetAllRoles", mock.Anything, (*sql.Tx)(nil)).Return(roles, nil).Once()
			database.On("CountHoldersPerRole", mock.Anything, (*sql.Tx)(nil)).Return(map[int64]record.RoleHolderCounts{}, nil).Once()

			rr := httptest.NewRecorder()
			HandleRolesGet(database).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/roles", nil, roleTestManageScope, nil))

			require.Equal(t, http.StatusOK, rr.Code)
			var raw struct {
				Roles []struct {
					ID        int64                      `json:"id"`
					CallerCan *api.RoleCallerCanResponse `json:"callerCan"`
				} `json:"roles"`
			}
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &raw))
			require.Len(t, raw.Roles, 2)
			require.NotNil(t, raw.Roles[0].CallerCan)
			require.NotNil(t, raw.Roles[1].CallerCan)
			assert.True(t, raw.Roles[0].CallerCan.Change)
			assert.True(t, raw.Roles[1].CallerCan.Change)
			database.AssertNotCalled(t, "GetRolePermissionsByRoleIDs", mock.Anything, mock.Anything, mock.Anything)
			database.AssertNotCalled(t, "GetResourceByResourceIdentifier", mock.Anything, mock.Anything, mock.Anything)
		})

		t.Run("policy read failure returns 500", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			database.On("GetAllRoles", mock.Anything, (*sql.Tx)(nil)).Return(roles, nil).Once()
			database.On("CountHoldersPerRole", mock.Anything, (*sql.Tx)(nil)).Return(map[int64]record.RoleHolderCounts{}, nil).Once()
			database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{10, 11}).Return(([]record.RolePermission)(nil), errs.New("db down")).Once()

			rr := httptest.NewRecorder()
			HandleRolesGet(database).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodGet, "/api/v1/admin/roles", nil, "authserver:grant-permissions", nil))

			assert.Equal(t, http.StatusInternalServerError, rr.Code)
		})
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
			ID:             5,
			RoleIdentifier: "support",
			Description:    "Support agents",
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
