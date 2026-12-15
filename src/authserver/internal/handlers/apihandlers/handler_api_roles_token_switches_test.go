package apihandlers

import (
	"context"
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
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/inputvalidation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func decodeRoleErrorEnvelope(t *testing.T, rr *httptest.ResponseRecorder) (code, description, field string) {
	t.Helper()
	var env map[string]any
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &env), "body=%s", rr.Body.String())
	if v, ok := env["error_code"].(string); ok {
		code = v
	}
	if v, ok := env["error_description"].(string); ok {
		description = v
	}
	if v, ok := env["error_field"].(string); ok {
		field = v
	}
	return code, description, field
}

func TestHandleRoleUpdatePut_TokenSwitchPairParsingRefusals(t *testing.T) {
	stored := &record.Role{
		ID:                   5,
		RoleIdentifier:       "payroll",
		Description:          "Payroll team",
		IncludeInIDToken:     true,
		IncludeInAccessToken: false,
		VisibleToAllClients:  true,
	}

	validationCases := []struct {
		name      string
		body      string
		wantField string
	}{
		{
			name:      "legacy includeInIdToken true without expectedIncludeInIdToken",
			body:      `{"roleIdentifier":"payroll","expectedRoleIdentifier":"payroll","includeInIdToken":true}`,
			wantField: "/expectedIncludeInIdToken",
		},
		{
			name:      "legacy includeInIdToken false without expectedIncludeInIdToken",
			body:      `{"roleIdentifier":"payroll","expectedRoleIdentifier":"payroll","includeInIdToken":false}`,
			wantField: "/expectedIncludeInIdToken",
		},
		{
			name:      "expectedIncludeInIdToken true without includeInIdToken",
			body:      `{"roleIdentifier":"payroll","expectedRoleIdentifier":"payroll","expectedIncludeInIdToken":true}`,
			wantField: "/includeInIdToken",
		},
		{
			name:      "expectedIncludeInIdToken false without includeInIdToken",
			body:      `{"roleIdentifier":"payroll","expectedRoleIdentifier":"payroll","expectedIncludeInIdToken":false}`,
			wantField: "/includeInIdToken",
		},
		{
			name:      "legacy includeInAccessToken true without expectedIncludeInAccessToken",
			body:      `{"roleIdentifier":"payroll","expectedRoleIdentifier":"payroll","includeInAccessToken":true}`,
			wantField: "/expectedIncludeInAccessToken",
		},
		{
			name:      "legacy includeInAccessToken false without expectedIncludeInAccessToken",
			body:      `{"roleIdentifier":"payroll","expectedRoleIdentifier":"payroll","includeInAccessToken":false}`,
			wantField: "/expectedIncludeInAccessToken",
		},
		{
			name:      "expectedIncludeInAccessToken true without includeInAccessToken",
			body:      `{"roleIdentifier":"payroll","expectedRoleIdentifier":"payroll","expectedIncludeInAccessToken":true}`,
			wantField: "/includeInAccessToken",
		},
		{
			name:      "expectedIncludeInAccessToken false without includeInAccessToken",
			body:      `{"roleIdentifier":"payroll","expectedRoleIdentifier":"payroll","expectedIncludeInAccessToken":false}`,
			wantField: "/includeInAccessToken",
		},
		{
			name:      "null includeInIdToken with valid expectedIncludeInIdToken",
			body:      `{"roleIdentifier":"payroll","expectedRoleIdentifier":"payroll","includeInIdToken":null,"expectedIncludeInIdToken":true}`,
			wantField: "/includeInIdToken",
		},
		{
			name:      "null expectedIncludeInIdToken with valid includeInIdToken",
			body:      `{"roleIdentifier":"payroll","expectedRoleIdentifier":"payroll","includeInIdToken":false,"expectedIncludeInIdToken":null}`,
			wantField: "/expectedIncludeInIdToken",
		},
		{
			name:      "null expectedIncludeInIdToken alone",
			body:      `{"roleIdentifier":"payroll","expectedRoleIdentifier":"payroll","expectedIncludeInIdToken":null}`,
			wantField: "/expectedIncludeInIdToken",
		},
		{
			name:      "null includeInAccessToken with valid expectedIncludeInAccessToken",
			body:      `{"roleIdentifier":"payroll","expectedRoleIdentifier":"payroll","includeInAccessToken":null,"expectedIncludeInAccessToken":false}`,
			wantField: "/includeInAccessToken",
		},
		{
			name:      "null expectedIncludeInAccessToken with valid includeInAccessToken",
			body:      `{"roleIdentifier":"payroll","expectedRoleIdentifier":"payroll","includeInAccessToken":true,"expectedIncludeInAccessToken":null}`,
			wantField: "/expectedIncludeInAccessToken",
		},
		{
			name:      "null expectedIncludeInAccessToken alone",
			body:      `{"roleIdentifier":"payroll","expectedRoleIdentifier":"payroll","expectedIncludeInAccessToken":null}`,
			wantField: "/expectedIncludeInAccessToken",
		},
		{
			name:      "string expectedIncludeInIdToken",
			body:      `{"roleIdentifier":"payroll","expectedRoleIdentifier":"payroll","includeInIdToken":false,"expectedIncludeInIdToken":"true"}`,
			wantField: "/expectedIncludeInIdToken",
		},
		{
			name:      "number expectedIncludeInIdToken",
			body:      `{"roleIdentifier":"payroll","expectedRoleIdentifier":"payroll","includeInIdToken":false,"expectedIncludeInIdToken":1}`,
			wantField: "/expectedIncludeInIdToken",
		},
		{
			name:      "object expectedIncludeInIdToken",
			body:      `{"roleIdentifier":"payroll","expectedRoleIdentifier":"payroll","includeInIdToken":false,"expectedIncludeInIdToken":{}}`,
			wantField: "/expectedIncludeInIdToken",
		},
		{
			name:      "string expectedIncludeInAccessToken",
			body:      `{"roleIdentifier":"payroll","expectedRoleIdentifier":"payroll","includeInAccessToken":true,"expectedIncludeInAccessToken":"false"}`,
			wantField: "/expectedIncludeInAccessToken",
		},
		{
			name:      "number expectedIncludeInAccessToken",
			body:      `{"roleIdentifier":"payroll","expectedRoleIdentifier":"payroll","includeInAccessToken":true,"expectedIncludeInAccessToken":0}`,
			wantField: "/expectedIncludeInAccessToken",
		},
		{
			name:      "array expectedIncludeInAccessToken",
			body:      `{"roleIdentifier":"payroll","expectedRoleIdentifier":"payroll","includeInAccessToken":true,"expectedIncludeInAccessToken":[false]}`,
			wantField: "/expectedIncludeInAccessToken",
		},
		{
			name:      "duplicate includeInIdToken key",
			body:      `{"roleIdentifier":"payroll","expectedRoleIdentifier":"payroll","includeInIdToken":true,"includeInIdToken":false,"expectedIncludeInIdToken":true}`,
			wantField: "/includeInIdToken",
		},
		{
			name:      "duplicate expectedIncludeInIdToken key",
			body:      `{"roleIdentifier":"payroll","expectedRoleIdentifier":"payroll","includeInIdToken":false,"expectedIncludeInIdToken":true,"expectedIncludeInIdToken":true}`,
			wantField: "/expectedIncludeInIdToken",
		},
		{
			name:      "duplicate includeInAccessToken key",
			body:      `{"roleIdentifier":"payroll","expectedRoleIdentifier":"payroll","includeInAccessToken":false,"includeInAccessToken":true,"expectedIncludeInAccessToken":false}`,
			wantField: "/includeInAccessToken",
		},
		{
			name:      "duplicate expectedIncludeInAccessToken key",
			body:      `{"roleIdentifier":"payroll","expectedRoleIdentifier":"payroll","includeInAccessToken":true,"expectedIncludeInAccessToken":false,"expectedIncludeInAccessToken":true}`,
			wantField: "/expectedIncludeInAccessToken",
		},
		{
			name:      "ambiguously spelled includeInIDToken",
			body:      `{"roleIdentifier":"payroll","expectedRoleIdentifier":"payroll","includeInIDToken":false,"expectedIncludeInIdToken":true}`,
			wantField: "/includeInIdToken",
		},
		{
			name:      "ambiguously spelled expectedIncludeInIDToken",
			body:      `{"roleIdentifier":"payroll","expectedRoleIdentifier":"payroll","includeInIdToken":false,"expectedIncludeInIDToken":true}`,
			wantField: "/expectedIncludeInIdToken",
		},
		{
			name:      "conflicting case sibling for expectedIncludeInIdToken",
			body:      `{"roleIdentifier":"payroll","expectedRoleIdentifier":"payroll","includeInIdToken":false,"expectedIncludeInIdToken":true,"ExpectedIncludeInIdToken":true}`,
			wantField: "/expectedIncludeInIdToken",
		},
		{
			name:      "ambiguously spelled ExpectedIncludeInAccessToken",
			body:      `{"roleIdentifier":"payroll","expectedRoleIdentifier":"payroll","includeInAccessToken":true,"ExpectedIncludeInAccessToken":false}`,
			wantField: "/expectedIncludeInAccessToken",
		},
		{
			name:      "valid ID pair with unpaired access switch",
			body:      `{"roleIdentifier":"payroll","expectedRoleIdentifier":"payroll","includeInIdToken":false,"expectedIncludeInIdToken":true,"includeInAccessToken":true}`,
			wantField: "/expectedIncludeInAccessToken",
		},
		{
			name:      "valid access pair with unpaired expected ID switch",
			body:      `{"roleIdentifier":"payroll","expectedRoleIdentifier":"payroll","expectedIncludeInIdToken":true,"includeInAccessToken":true,"expectedIncludeInAccessToken":false}`,
			wantField: "/includeInIdToken",
		},
	}

	for _, tc := range validationCases {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlermocks.NewAuditLogger(t)
			database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(stored, nil).Once()

			req := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/roles/5", tc.body, "authserver:manage-roles", map[string]string{"id": "5"})
			rr := httptest.NewRecorder()
			HandleRoleUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			code, desc, field := decodeRoleErrorEnvelope(t, rr)
			assert.Equal(t, "VALIDATION_ERROR", code)
			assert.Equal(t, tc.wantField, field)
			assert.NotEmpty(t, desc)
			database.AssertNotCalled(t, "GetRoleByRoleIdentifier", mock.Anything, mock.Anything, mock.Anything)
			database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
			database.AssertNotCalled(t, "UpdateRole", mock.Anything, mock.Anything, mock.Anything)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}

	invalidBodyCases := []struct {
		name string
		body string
	}{
		{"wrong type desired includeInIdToken", `{"roleIdentifier":"payroll","expectedRoleIdentifier":"payroll","includeInIdToken":"false","expectedIncludeInIdToken":true}`},
		{"wrong type desired includeInAccessToken", `{"roleIdentifier":"payroll","expectedRoleIdentifier":"payroll","includeInAccessToken":1,"expectedIncludeInAccessToken":false}`},
		{"trailing JSON object", `{"roleIdentifier":"payroll","expectedRoleIdentifier":"payroll"}{}`},
	}

	for _, tc := range invalidBodyCases {
		t.Run("invalid JSON: "+tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlermocks.NewAuditLogger(t)
			database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(stored, nil).Once()

			req := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/roles/5", tc.body, "authserver:manage-roles", map[string]string{"id": "5"})
			rr := httptest.NewRecorder()
			HandleRoleUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			code, _, _ := decodeRoleErrorEnvelope(t, rr)
			assert.Equal(t, "INVALID_REQUEST_BODY", code)
			database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

func TestHandleRoleUpdatePut_LockedTokenSwitchComparisons(t *testing.T) {
	const wantEnMsg = "This role's token settings changed after they were loaded. Nothing was saved: read the role again, review it and try again."

	t.Run("stale expectedIncludeInIdToken returns 409 CONCURRENT_UPDATE even when desired equals concurrent winner", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		tx := &sql.Tx{}

		// Initial read sees true; under lock another editor already changed includeInIdToken to false.
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.Role{
			ID: 5, RoleIdentifier: "payroll", Description: "Payroll", IncludeInIDToken: true, IncludeInAccessToken: true, VisibleToAllClients: true,
		}, nil).Once()
		datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("GetRoleByID", mock.Anything, tx, int64(5)).Return(&record.Role{
			ID: 5, RoleIdentifier: "payroll", Description: "Payroll", IncludeInIDToken: false, IncludeInAccessToken: true, VisibleToAllClients: true,
		}, nil).Once()

		req := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/roles/5", map[string]any{
			"roleIdentifier":           "taken-by-other",
			"expectedRoleIdentifier":   "payroll",
			"includeInIdToken":         false,
			"expectedIncludeInIdToken": true,
		}, roleTestManageScope, map[string]string{"id": "5"})
		rr := httptest.NewRecorder()
		HandleRoleUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
		code, desc, _ := decodeRoleErrorEnvelope(t, rr)
		assert.Equal(t, "CONCURRENT_UPDATE", code)
		assert.Equal(t, wantEnMsg, desc)
		assert.NotContains(t, rr.Body.String(), "false")
		assert.NotContains(t, rr.Body.String(), "true")
		database.AssertNotCalled(t, "GetRoleVisibleClientsByRoleID", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "GetRoleByRoleIdentifier", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "UpdateRole", mock.Anything, mock.Anything, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("stale expectedIncludeInAccessToken returns 409 CONCURRENT_UPDATE and respects Accept-Language", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		tx := &sql.Tx{}

		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.Role{
			ID: 5, RoleIdentifier: "payroll", IncludeInIDToken: true, IncludeInAccessToken: false, VisibleToAllClients: true,
		}, nil).Once()
		datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("GetRoleByID", mock.Anything, tx, int64(5)).Return(&record.Role{
			ID: 5, RoleIdentifier: "payroll", IncludeInIDToken: true, IncludeInAccessToken: true, VisibleToAllClients: true,
		}, nil).Once()

		req := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/roles/5", map[string]any{
			"roleIdentifier":               "payroll",
			"expectedRoleIdentifier":       "payroll",
			"includeInAccessToken":         true,
			"expectedIncludeInAccessToken": false,
		}, roleTestManageScope, map[string]string{"id": "5"})
		req = inRequestLanguage(req, "pt-BR")
		rr := httptest.NewRecorder()
		HandleRoleUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
		code, desc, _ := decodeRoleErrorEnvelope(t, rr)
		assert.Equal(t, "CONCURRENT_UPDATE", code)
		assert.Equal(t, "As configurações de tokens desta função mudaram depois de serem carregadas. Nada foi salvo: leia a função novamente, revise e tente novamente.", desc)
		database.AssertNotCalled(t, "GetRoleByRoleIdentifier", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "UpdateRole", mock.Anything, mock.Anything, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("updating one switch pair omits the other and preserves concurrent changes to the omitted switch", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		tx := &sql.Tx{}

		// Initial read sees both true; under lock another editor turned includeInAccessToken off.
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.Role{
			ID: 5, RoleIdentifier: "payroll", IncludeInIDToken: true, IncludeInAccessToken: true, VisibleToAllClients: true,
		}, nil).Once()
		datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		reloaded := &record.Role{
			ID: 5, RoleIdentifier: "payroll", IncludeInIDToken: true, IncludeInAccessToken: false, VisibleToAllClients: true,
		}
		database.On("GetRoleByID", mock.Anything, tx, int64(5)).Return(reloaded, nil).Once()
		database.On("GetRoleByRoleIdentifier", mock.Anything, tx, "payroll").Return(reloaded, nil).Once()
		var saved *record.Role
		database.On("UpdateRole", mock.Anything, tx, mock.AnythingOfType("*record.Role")).Run(func(args mock.Arguments) {
			saved = args.Get(2).(*record.Role)
		}).Return(nil).Once()
		database.On("CountRoleHolders", mock.Anything, tx, int64(5)).Return(record.RoleHolderCounts{}, nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedRole, mock.Anything).Once()

		req := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/roles/5", map[string]any{
			"roleIdentifier":           "payroll",
			"expectedRoleIdentifier":   "payroll",
			"includeInIdToken":         false,
			"expectedIncludeInIdToken": true,
		}, roleTestManageScope, map[string]string{"id": "5"})
		rr := httptest.NewRecorder()
		HandleRoleUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		require.NotNil(t, saved)
		assert.False(t, saved.IncludeInIDToken)
		assert.False(t, saved.IncludeInAccessToken, "omitted access token switch must preserve concurrent change")
		var resp api.UpdateRoleResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.False(t, resp.Role.IncludeInIDToken)
		assert.False(t, resp.Role.IncludeInAccessToken)
	})

	t.Run("target ceiling under lock wins over stale token switch", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		tx := &sql.Tx{}

		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.Role{
			ID: 5, RoleIdentifier: "payroll", IncludeInIDToken: true, VisibleToAllClients: true,
		}, nil).Once()
		database.On("GetRolePermissionsByRoleID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return([]record.RolePermission{}, nil).Once()

		datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("GetRoleByID", mock.Anything, tx, int64(5)).Return(&record.Role{
			ID: 5, RoleIdentifier: "payroll", IncludeInIDToken: false, VisibleToAllClients: true,
		}, nil).Once()
		database.On("GetRolePermissionsByRoleID", mock.Anything, tx, int64(5)).Return([]record.RolePermission{{RoleID: 5, PermissionID: permManage}}, nil).Once()
		expectAuthServerPermissionsOn(database, tx)
		auditLogger.On("Log", mock.Anything, audit.EventAdministratorChangeRefused, mock.Anything).Once()

		req := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/roles/5", map[string]any{
			"roleIdentifier":           "payroll",
			"expectedRoleIdentifier":   "payroll",
			"includeInIdToken":         false,
			"expectedIncludeInIdToken": true,
		}, roleTestGranularScopes, map[string]string{"id": "5"})
		rr := httptest.NewRecorder()
		HandleRoleUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

		assertRoleManageScopeRequired(t, rr)
		database.AssertNotCalled(t, "UpdateRole", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("precedence: description conflict wins over stale token switch, and stale token switch wins over stale visibility", func(t *testing.T) {
		t.Run("description over token switch", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlermocks.NewAuditLogger(t)
			tx := &sql.Tx{}

			database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.Role{
				ID: 5, RoleIdentifier: "payroll", Description: "Old", IncludeInIDToken: true, VisibleToAllClients: true,
			}, nil).Once()
			datamocks.ExpectRunInTransaction(database, tx)
			expectAdministratorsLock(database, tx)
			database.On("GetRoleByID", mock.Anything, tx, int64(5)).Return(&record.Role{
				ID: 5, RoleIdentifier: "payroll", Description: "Changed", IncludeInIDToken: false, VisibleToAllClients: true,
			}, nil).Once()

			req := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/roles/5", map[string]any{
				"roleIdentifier":           "payroll",
				"expectedRoleIdentifier":   "payroll",
				"description":              "Mine",
				"expectedDescription":      "Old",
				"includeInIdToken":         false,
				"expectedIncludeInIdToken": true,
			}, roleTestManageScope, map[string]string{"id": "5"})
			rr := httptest.NewRecorder()
			HandleRoleUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

			require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
			code, desc, _ := decodeRoleErrorEnvelope(t, rr)
			assert.Equal(t, "CONCURRENT_UPDATE", code)
			assert.Equal(t, "This role's description changed after it was loaded. Nothing was saved: read the role again, review it and try again.", desc)
		})

		t.Run("token switch over visibility", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlermocks.NewAuditLogger(t)
			tx := &sql.Tx{}

			database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.Role{
				ID: 5, RoleIdentifier: "payroll", IncludeInAccessToken: false, VisibleToAllClients: true,
			}, nil).Once()
			datamocks.ExpectRunInTransaction(database, tx)
			expectAdministratorsLock(database, tx)
			database.On("GetRoleByID", mock.Anything, tx, int64(5)).Return(&record.Role{
				ID: 5, RoleIdentifier: "payroll", IncludeInAccessToken: true, VisibleToAllClients: false,
			}, nil).Once()

			req := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/roles/5", map[string]any{
				"roleIdentifier":               "payroll",
				"expectedRoleIdentifier":       "payroll",
				"includeInAccessToken":         true,
				"expectedIncludeInAccessToken": false,
				"visibleToAllClients":          false,
				"clientIds":                    []int64{},
				"expectedVisibleToAllClients":  true,
				"expectedClientIds":            []int64{},
			}, roleTestManageScope, map[string]string{"id": "5"})
			rr := httptest.NewRecorder()
			HandleRoleUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

			require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
			code, desc, _ := decodeRoleErrorEnvelope(t, rr)
			assert.Equal(t, "CONCURRENT_UPDATE", code)
			assert.Equal(t, wantEnMsg, desc)
			database.AssertNotCalled(t, "GetRoleVisibleClientsByRoleID", mock.Anything, mock.Anything, mock.Anything)
		})
	})

	t.Run("retry re-reads locked row and detects token switch changed before second attempt without leaking audit", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		tx1, tx2 := &sql.Tx{}, &sql.Tx{}
		sameTx := func(want *sql.Tx) any {
			return mock.MatchedBy(func(got *sql.Tx) bool { return got == want })
		}

		stored := &record.Role{ID: 5, RoleIdentifier: "payroll", IncludeInIDToken: true, IncludeInAccessToken: false, VisibleToAllClients: true}
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(stored, nil).Once()
		database.EXPECT().RunInTransaction(mock.Anything, mock.Anything).RunAndReturn(func(_ context.Context, fn func(*sql.Tx) error) error {
			if err := fn(tx1); err == nil {
				t.Fatal("expected first attempt to fail")
			}
			return fn(tx2)
		}).Once()

		// Attempt 1 sees matching switch, fails on UpdateRole (simulated deadlock).
		expectAdministratorsLock(database, tx1)
		reloaded1 := *stored
		database.On("GetRoleByID", mock.Anything, sameTx(tx1), int64(5)).Return(&reloaded1, nil).Once()
		database.On("GetRoleByRoleIdentifier", mock.Anything, sameTx(tx1), "payroll").Return(&reloaded1, nil).Once()
		database.On("UpdateRole", mock.Anything, sameTx(tx1), mock.AnythingOfType("*record.Role")).Return(errs.New("deadlock")).Once()

		// Attempt 2 re-reads locked row where another writer changed includeInIdToken to false.
		expectAdministratorsLock(database, tx2)
		reloaded2 := *stored
		reloaded2.IncludeInIDToken = false
		database.On("GetRoleByID", mock.Anything, sameTx(tx2), int64(5)).Return(&reloaded2, nil).Once()

		req := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/roles/5", map[string]any{
			"roleIdentifier":           "payroll",
			"expectedRoleIdentifier":   "payroll",
			"includeInIdToken":         false,
			"expectedIncludeInIdToken": true,
		}, roleTestManageScope, map[string]string{"id": "5"})
		rr := httptest.NewRecorder()
		HandleRoleUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
		code, desc, _ := decodeRoleErrorEnvelope(t, rr)
		assert.Equal(t, "CONCURRENT_UPDATE", code)
		assert.Equal(t, wantEnMsg, desc)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})
}
