package apihandlers

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/inputvalidation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// The five lockout guards on the admin console's own client (admin-console-client) and the
// whole-row saves' preservation of unowned switches from the row under its lock (#1033 decision 1).

func healthyConsoleClient() *record.Client {
	return &record.Client{
		ID:                       targetClientID,
		ClientIdentifier:         builtin.AdminConsoleClientIdentifier,
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		ClientCredentialsEnabled: true,
		IsPublic:                 false,
		RememberConsent:          true,
		ClientSecretEncrypted:    []byte("sealed-secret"),
	}
}

func TestAdminConsoleClient_FiveLockoutChangesAreRefused(t *testing.T) {
	t.Run("settings: disabling the console client", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
			Return(healthyConsoleClient(), nil).Once()

		rr := httptest.NewRecorder()
		r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58",
			withExpectedClientSettingsJSON(`{"clientIdentifier":"admin-console-client","description":"Console","enabled":false}`, healthyConsoleClient()),
			"authserver:manage")
		HandleClientUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)

		assert.Equal(t, http.StatusBadRequest, rr.Code)
		code, description := decodeErrorEnvelope(t, rr)
		assert.Equal(t, "handler.client.admin_console_disable_not_allowed", code)
		assert.Equal(t, "The admin console's client can't be disabled.", description)
		assertNotAttemptedOnClientDatabase(t, database, "RunInTransaction", "UpdateClient")
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("oauth2 flows: turning off authorization code", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
			Return(healthyConsoleClient(), nil).Once()

		rr := httptest.NewRecorder()
		r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/oauth2-flows",
			`{"authorizationCodeEnabled":false,"clientCredentialsEnabled":true,"pkceRequired":null,"implicitGrantEnabled":null,"resourceOwnerPasswordCredentialsEnabled":null}`,
			"authserver:manage")
		HandleClientOAuth2FlowsPut(database, auditLogger).ServeHTTP(rr, r)

		assert.Equal(t, http.StatusBadRequest, rr.Code)
		code, description := decodeErrorEnvelope(t, rr)
		assert.Equal(t, "handler.client_oauth2_flows.admin_console_authorization_code_required", code)
		assert.Equal(t, "The admin console's client requires the authorization code flow.", description)
		assertNotAttemptedOnClientDatabase(t, database, "RunInTransaction", "UpdateClient")
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("oauth2 flows: turning off client credentials", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
			Return(healthyConsoleClient(), nil).Once()

		rr := httptest.NewRecorder()
		r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/oauth2-flows",
			`{"authorizationCodeEnabled":true,"clientCredentialsEnabled":false,"pkceRequired":null,"implicitGrantEnabled":null,"resourceOwnerPasswordCredentialsEnabled":null}`,
			"authserver:manage")
		HandleClientOAuth2FlowsPut(database, auditLogger).ServeHTTP(rr, r)

		assert.Equal(t, http.StatusBadRequest, rr.Code)
		code, description := decodeErrorEnvelope(t, rr)
		assert.Equal(t, "handler.client_oauth2_flows.admin_console_client_credentials_required", code)
		assert.Equal(t, "The admin console's client requires the client credentials flow.", description)
		assertNotAttemptedOnClientDatabase(t, database, "RunInTransaction", "UpdateClient")
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("authentication: making the console client public", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
			Return(healthyConsoleClient(), nil).Once()

		rr := httptest.NewRecorder()
		r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/authentication",
			`{"isPublic":true}`,
			"authserver:manage")
		HandleClientAuthenticationPut(database, auditLogger, testDataCipher).ServeHTTP(rr, r)

		assert.Equal(t, http.StatusBadRequest, rr.Code)
		code, description := decodeErrorEnvelope(t, rr)
		assert.Equal(t, "handler.client_authentication.admin_console_public_not_allowed", code)
		assert.Equal(t, "The admin console's client can't be a public client.", description)
		assertNotAttemptedOnClientDatabase(t, database, "RunInTransaction", "SetClientPublic", "UpdateClient")
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("permissions: removing browser-sessions leaves an empty set", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
			Return(healthyConsoleClient(), nil).Once()

		rr := httptest.NewRecorder()
		r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/permissions",
			`{"permissionIds":[],"expectedPermissionIds":[16]}`,
			"authserver:manage")
		HandleClientPermissionsPut(database, auditLogger).ServeHTTP(rr, r)

		assert.Equal(t, http.StatusBadRequest, rr.Code)
		code, description := decodeErrorEnvelope(t, rr)
		assert.Equal(t, "handler.client_permissions.admin_console_browser_sessions_required", code)
		assert.Equal(t, "The admin console's client requires the authserver:browser-sessions permission.", description)
		assertNotAttemptedOnClientDatabase(t, database, "RunInTransaction", "CreateClientPermission", "DeleteClientPermission")
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("permissions: keeping only another permission without browser-sessions", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
			Return(healthyConsoleClient(), nil).Once()
		database.On("GetPermissionByID", mock.Anything, (*sql.Tx)(nil), int64(5)).
			Return(&record.Permission{ID: 5, PermissionIdentifier: "read", ResourceID: 99}, nil).Once()

		rr := httptest.NewRecorder()
		r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/permissions",
			`{"permissionIds":[5],"expectedPermissionIds":[16]}`,
			"authserver:manage")
		HandleClientPermissionsPut(database, auditLogger).ServeHTTP(rr, r)

		assert.Equal(t, http.StatusBadRequest, rr.Code)
		code, description := decodeErrorEnvelope(t, rr)
		assert.Equal(t, "handler.client_permissions.admin_console_browser_sessions_required", code)
		assert.Equal(t, "The admin console's client requires the authserver:browser-sessions permission.", description)
		assertNotAttemptedOnClientDatabase(t, database, "RunInTransaction", "CreateClientPermission", "DeleteClientPermission")
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("permissions: browser-sessions on another resource does not satisfy authserver:browser-sessions", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
			Return(healthyConsoleClient(), nil).Once()
		database.On("GetPermissionByID", mock.Anything, (*sql.Tx)(nil), int64(99)).
			Return(&record.Permission{ID: 99, PermissionIdentifier: builtin.BrowserSessionsPermissionIdentifier, ResourceID: 42}, nil).Once()
		database.On("GetResourceByResourceIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AuthServerResourceIdentifier).
			Return(&record.Resource{ID: ceilingResourceID, ResourceIdentifier: builtin.AuthServerResourceIdentifier}, nil).Once()

		rr := httptest.NewRecorder()
		r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/permissions",
			`{"permissionIds":[99],"expectedPermissionIds":[16]}`,
			"authserver:manage")
		HandleClientPermissionsPut(database, auditLogger).ServeHTTP(rr, r)

		assert.Equal(t, http.StatusBadRequest, rr.Code)
		code, description := decodeErrorEnvelope(t, rr)
		assert.Equal(t, "handler.client_permissions.admin_console_browser_sessions_required", code)
		assert.Equal(t, "The admin console's client requires the authserver:browser-sessions permission.", description)
		assertNotAttemptedOnClientDatabase(t, database, "RunInTransaction", "CreateClientPermission", "DeleteClientPermission")
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("permissions: removing browser-sessions is still refused with client credentials off", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		broken := healthyConsoleClient()
		broken.ClientCredentialsEnabled = false
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
			Return(broken, nil).Once()

		rr := httptest.NewRecorder()
		r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/permissions",
			`{"permissionIds":[],"expectedPermissionIds":[]}`,
			"authserver:manage")
		HandleClientPermissionsPut(database, auditLogger).ServeHTTP(rr, r)

		assert.Equal(t, http.StatusBadRequest, rr.Code)
		code, description := decodeErrorEnvelope(t, rr)
		assert.Equal(t, "handler.client_permissions.admin_console_browser_sessions_required", code)
		assert.Equal(t, "The admin console's client requires the authserver:browser-sessions permission.", description)
		assertNotAttemptedOnClientDatabase(t, database, "RunInTransaction", "CreateClientPermission", "DeleteClientPermission")
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})
}

func TestAdminConsoleClient_OtherChangesAndRepairsStayAccepted(t *testing.T) {
	t.Run("settings: rename-free update with enabled true repairs a disabled console client", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		disabled := healthyConsoleClient()
		disabled.Enabled = false
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
			Return(disabled, nil).Once()
		datamocks.ExpectRunInTransaction(database, clientUpdateTx)
		expectAdministratorsLock(database, clientUpdateTx)
		database.On("AcquireClientRow", mock.Anything, clientUpdateTx, targetClientID).Return(nil).Once()
		rowCopy := healthyConsoleClient()
		rowCopy.Enabled = false
		database.On("GetClientByID", mock.Anything, clientUpdateTx, targetClientID).
			Return(rowCopy, nil).Once()
		database.On("SetClientIdentifier", mock.Anything, clientUpdateTx, targetClientID, builtin.AdminConsoleClientIdentifier).
			Return(false, nil).Once()
		var written *record.Client
		database.On("UpdateClient", mock.Anything, clientUpdateTx, mock.Anything).
			Run(func(args mock.Arguments) { written = args.Get(2).(*record.Client) }).Return(nil).Once()
		stubClientResponseLoads(database)
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientSettings, mock.Anything).Return().Once()

		rr := httptest.NewRecorder()
		r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58",
			withExpectedClientSettingsJSON(`{"clientIdentifier":"admin-console-client","description":"Repaired","enabled":true}`, disabled),
			"authserver:manage")
		HandleClientUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		require.NotNil(t, written)
		assert.True(t, written.Enabled)
		assert.Equal(t, "Repaired", written.Description)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	t.Run("oauth2 flows: both flows on with PKCE changed repairs flows that were off", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		broken := healthyConsoleClient()
		broken.AuthorizationCodeEnabled = false
		broken.ClientCredentialsEnabled = false
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
			Return(broken, nil).Once()
		datamocks.ExpectRunInTransaction(database, clientUpdateTx)
		database.On("AcquireClientRow", mock.Anything, clientUpdateTx, targetClientID).Return(nil).Once()
		rowCopy := healthyConsoleClient()
		rowCopy.AuthorizationCodeEnabled = false
		rowCopy.ClientCredentialsEnabled = false
		database.On("GetClientByID", mock.Anything, clientUpdateTx, targetClientID).
			Return(rowCopy, nil).Once()
		var written *record.Client
		database.On("UpdateClient", mock.Anything, clientUpdateTx, mock.Anything).
			Run(func(args mock.Arguments) { written = args.Get(2).(*record.Client) }).Return(nil).Once()
		stubClientResponseLoads(database)
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientOAuth2Flows, mock.Anything).Return().Once()

		rr := httptest.NewRecorder()
		r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/oauth2-flows",
			`{"authorizationCodeEnabled":true,"clientCredentialsEnabled":true,"pkceRequired":true,"implicitGrantEnabled":null,"resourceOwnerPasswordCredentialsEnabled":null}`,
			"authserver:manage")
		HandleClientOAuth2FlowsPut(database, auditLogger).ServeHTTP(rr, r)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		require.NotNil(t, written)
		assert.True(t, written.AuthorizationCodeEnabled)
		assert.True(t, written.ClientCredentialsEnabled)
		require.NotNil(t, written.PKCERequired)
		assert.True(t, *written.PKCERequired)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	t.Run("authentication: replacing admin-console-client secret directly is refused", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
			Return(healthyConsoleClient(), nil).Once()

		rr := httptest.NewRecorder()
		r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/authentication",
			`{"isPublic":false,"clientSecret":"`+strings.Repeat("Ab3", 20)+`"}`,
			"authserver:manage")
		HandleClientAuthenticationPut(database, auditLogger, testDataCipher).ServeHTTP(rr, r)

		assert.Equal(t, http.StatusBadRequest, rr.Code)
		code, description := decodeErrorEnvelope(t, rr)
		assert.Equal(t, "handler.client_authentication.admin_console_secret_rotation_required", code)
		assert.Contains(t, description, "Rotate secrets")
		assertNotAttemptedOnClientDatabase(t, database, "RunInTransaction", "AcquireClientRow", "UpdateClient", "SetClientRememberConsent")
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})

	t.Run("permissions: adding a grant while keeping browser-sessions succeeds", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
			Return(healthyConsoleClient(), nil).Once()
		database.On("GetPermissionByID", mock.Anything, (*sql.Tx)(nil), permBrowserSessions).
			Return(&record.Permission{ID: permBrowserSessions, PermissionIdentifier: builtin.BrowserSessionsPermissionIdentifier, ResourceID: ceilingResourceID}, nil).Once()
		database.On("GetPermissionByID", mock.Anything, (*sql.Tx)(nil), int64(5)).
			Return(&record.Permission{ID: 5, PermissionIdentifier: "read", ResourceID: 99}, nil).Once()
		database.On("GetResourceByResourceIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AuthServerResourceIdentifier).
			Return(&record.Resource{ID: ceilingResourceID, ResourceIdentifier: builtin.AuthServerResourceIdentifier}, nil).Once()
		expectAuthServerPermissions(database)
		datamocks.ExpectRunInTransaction(database, clientUpdateTx)
		expectAdministratorsLock(database, clientUpdateTx)
		database.On("GetClientByID", mock.Anything, clientUpdateTx, targetClientID).
			Return(healthyConsoleClient(), nil).Once()
		database.On("GetClientPermissionsByClientID", mock.Anything, clientUpdateTx, targetClientID).
			Return([]record.ClientPermission{{ID: 101, ClientID: targetClientID, PermissionID: permBrowserSessions}}, nil).Once()
		database.On("CreateClientPermission", mock.Anything, clientUpdateTx, &record.ClientPermission{
			ClientID: targetClientID, PermissionID: 5,
		}).Return(nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientPermissions, mock.Anything).Return().Once()

		rr := httptest.NewRecorder()
		r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/permissions",
			`{"permissionIds":[16,5],"expectedPermissionIds":[16]}`,
			"authserver:manage")
		HandleClientPermissionsPut(database, auditLogger).ServeHTTP(rr, r)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})
}

func TestAdminConsoleClient_OwnValidationRunsBeforeLockoutGuards(t *testing.T) {
	t.Run("settings: malformed description with enabled false answers description_too_long", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
			Return(healthyConsoleClient(), nil).Once()

		rr := httptest.NewRecorder()
		r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58",
			withExpectedClientSettingsJSON(`{"clientIdentifier":"admin-console-client","description":"`+strings.Repeat("a", 101)+`","enabled":false}`, healthyConsoleClient()),
			"authserver:manage")
		HandleClientUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)

		assert.Equal(t, http.StatusBadRequest, rr.Code)
		code, _ := decodeErrorEnvelope(t, rr)
		assert.Equal(t, "handler.client.description_too_long", code)
	})

	t.Run("settings: invalid default ACR level with enabled false answers default_acr_invalid", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
			Return(healthyConsoleClient(), nil).Once()

		rr := httptest.NewRecorder()
		r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58",
			withExpectedClientSettingsJSON(`{"clientIdentifier":"admin-console-client","defaultAcrLevel":"level9","enabled":false}`, healthyConsoleClient()),
			"authserver:manage")
		HandleClientUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)

		assert.Equal(t, http.StatusBadRequest, rr.Code)
		code, _ := decodeErrorEnvelope(t, rr)
		assert.Equal(t, "handler.client.default_acr_invalid", code)
	})

	t.Run("settings: rename with enabled false keeps the rename guard first", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
			Return(healthyConsoleClient(), nil).Once()

		rr := httptest.NewRecorder()
		r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58",
			withExpectedClientSettingsJSON(`{"clientIdentifier":"renamed","enabled":false}`, healthyConsoleClient()),
			"authserver:manage")
		HandleClientUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)

		assert.Equal(t, http.StatusBadRequest, rr.Code)
		code, _ := decodeErrorEnvelope(t, rr)
		assert.Equal(t, "handler.client.system_level_identifier_fixed", code)
	})

	t.Run("permissions: nonexistent permission answers 404 before browser-sessions guard", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
			Return(healthyConsoleClient(), nil).Once()
		database.On("GetPermissionByID", mock.Anything, (*sql.Tx)(nil), int64(999)).
			Return(nil, nil).Once()

		rr := httptest.NewRecorder()
		r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/permissions",
			`{"permissionIds":[999],"expectedPermissionIds":[16]}`,
			"authserver:manage")
		HandleClientPermissionsPut(database, auditLogger).ServeHTTP(rr, r)

		assert.Equal(t, http.StatusNotFound, rr.Code)
		code, _ := decodeErrorEnvelope(t, rr)
		assert.Equal(t, "NOT_FOUND", code)
	})
}

func TestAdminConsoleClient_LockoutGuardsRunBeforeCeilings(t *testing.T) {
	cases := []struct {
		name     string
		wantCode string
		setup    func(database *datamocks.Database)
		serve    func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) *httptest.ResponseRecorder
	}{
		{
			name:     "settings: disabling console client",
			wantCode: "handler.client.admin_console_disable_not_allowed",
			serve: func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				rr := httptest.NewRecorder()
				r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58",
					withExpectedClientSettingsJSON(`{"clientIdentifier":"admin-console-client","enabled":false}`, healthyConsoleClient()),
					granularScopeOfClients)
				HandleClientUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)
				return rr
			},
		},
		{
			name:     "oauth2 flows: turning off authorization code",
			wantCode: "handler.client_oauth2_flows.admin_console_authorization_code_required",
			serve: func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				rr := httptest.NewRecorder()
				r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/oauth2-flows",
					`{"authorizationCodeEnabled":false,"clientCredentialsEnabled":true,"pkceRequired":null,"implicitGrantEnabled":null,"resourceOwnerPasswordCredentialsEnabled":null}`,
					granularScopeOfClients)
				HandleClientOAuth2FlowsPut(database, auditLogger).ServeHTTP(rr, r)
				return rr
			},
		},
		{
			name:     "oauth2 flows: turning off client credentials",
			wantCode: "handler.client_oauth2_flows.admin_console_client_credentials_required",
			serve: func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				rr := httptest.NewRecorder()
				r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/oauth2-flows",
					`{"authorizationCodeEnabled":true,"clientCredentialsEnabled":false,"pkceRequired":null,"implicitGrantEnabled":null,"resourceOwnerPasswordCredentialsEnabled":null}`,
					granularScopeOfClients)
				HandleClientOAuth2FlowsPut(database, auditLogger).ServeHTTP(rr, r)
				return rr
			},
		},
		{
			name:     "authentication: making console client public",
			wantCode: "handler.client_authentication.admin_console_public_not_allowed",
			serve: func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				rr := httptest.NewRecorder()
				r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/authentication",
					`{"isPublic":true}`,
					granularScopeOfClients)
				HandleClientAuthenticationPut(database, auditLogger, testDataCipher).ServeHTTP(rr, r)
				return rr
			},
		},
		{
			// Removing browser-sessions would otherwise trip BOTH the grant ceiling (revoking an
			// administrative permission) and the target ceiling (writing to admin-console-client).
			name:     "permissions: removing browser-sessions runs before grant and target ceilings",
			wantCode: "handler.client_permissions.admin_console_browser_sessions_required",
			serve: func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				rr := httptest.NewRecorder()
				r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/permissions",
					`{"permissionIds":[],"expectedPermissionIds":[16]}`,
					granularScopeOfClients)
				HandleClientPermissionsPut(database, auditLogger).ServeHTTP(rr, r)
				return rr
			},
		},
		{
			name:     "permissions: swapping browser-sessions for another resource's permission runs before grant and target ceilings",
			wantCode: "handler.client_permissions.admin_console_browser_sessions_required",
			setup: func(database *datamocks.Database) {
				database.On("GetPermissionByID", mock.Anything, (*sql.Tx)(nil), int64(99)).
					Return(&record.Permission{ID: 99, PermissionIdentifier: builtin.BrowserSessionsPermissionIdentifier, ResourceID: 42}, nil).Once()
				database.On("GetResourceByResourceIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AuthServerResourceIdentifier).
					Return(&record.Resource{ID: ceilingResourceID, ResourceIdentifier: builtin.AuthServerResourceIdentifier}, nil).Once()
			},
			serve: func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				rr := httptest.NewRecorder()
				r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/permissions",
					`{"permissionIds":[99],"expectedPermissionIds":[16]}`,
					granularScopeOfClients)
				HandleClientPermissionsPut(database, auditLogger).ServeHTTP(rr, r)
				return rr
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
				Return(healthyConsoleClient(), nil).Once()
			if tc.setup != nil {
				tc.setup(database)
			}

			rr := tc.serve(database, auditLogger)

			assert.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			code, _ := decodeErrorEnvelope(t, rr)
			assert.Equal(t, tc.wantCode, code)
			assert.Empty(t, rr.Header().Get("WWW-Authenticate"))
			assertNotAttemptedOnClientDatabase(t, database, "GetClientPermissionsByClientID", "GetPermissionsByResourceID", "RunInTransaction")
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

func TestAdminConsoleClient_StaleSaveCrossingRecoveryTakesUnownedSwitchesFromLockedRow(t *testing.T) {
	staleBrokenConsole := func() *record.Client {
		return &record.Client{
			ID:                       targetClientID,
			ClientIdentifier:         builtin.AdminConsoleClientIdentifier,
			Enabled:                  false,
			AuthorizationCodeEnabled: false,
			ClientCredentialsEnabled: false,
			IsPublic:                 false,
			RememberConsent:          true,
			ClientSecretEncrypted:    []byte("sealed-secret"),
		}
	}

	t.Run("token settings save writes all three switches from the locked row", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
			Return(staleBrokenConsole(), nil).Once()
		datamocks.ExpectRunInTransaction(database, clientUpdateTx)
		expectAdministratorsLock(database, clientUpdateTx)
		database.On("AcquireClientRow", mock.Anything, clientUpdateTx, targetClientID).Return(nil).Once()
		database.On("GetClientByID", mock.Anything, clientUpdateTx, targetClientID).
			Return(healthyConsoleClient(), nil).Once()
		var written *record.Client
		database.On("UpdateClient", mock.Anything, clientUpdateTx, mock.Anything).
			Run(func(args mock.Arguments) { written = args.Get(2).(*record.Client) }).Return(nil).Once()
		stubClientResponseLoads(database)
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientTokens, mock.Anything).Return().Once()

		rr := httptest.NewRecorder()
		r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/tokens",
			`{"tokenExpirationInSeconds":300,"refreshTokenOfflineIdleTimeoutInSeconds":0,"refreshTokenOfflineMaxLifetimeInSeconds":0,"includeOpenIDConnectClaimsInAccessToken":"default","includeOpenIDConnectClaimsInIdToken":"default"}`,
			"authserver:manage")
		r = r.WithContext(reqctx.WithSettings(r.Context(), &record.Settings{}))
		HandleClientTokensPut(database, auditLogger).ServeHTTP(rr, r)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		require.NotNil(t, written)
		assert.True(t, written.Enabled, "token settings save does not own Enabled")
		assert.True(t, written.AuthorizationCodeEnabled, "token settings save does not own AuthorizationCodeEnabled")
		assert.True(t, written.ClientCredentialsEnabled, "token settings save does not own ClientCredentialsEnabled")
		assert.Equal(t, 300, written.TokenExpirationInSeconds)

		var resp api.UpdateClientResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.True(t, resp.Client.Enabled)
		assert.True(t, resp.Client.AuthorizationCodeEnabled)
		assert.True(t, resp.Client.ClientCredentialsEnabled)
	})

	t.Run("settings save owns enabled and takes both flows from the locked row", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
			Return(staleBrokenConsole(), nil).Once()
		datamocks.ExpectRunInTransaction(database, clientUpdateTx)
		expectAdministratorsLock(database, clientUpdateTx)
		database.On("AcquireClientRow", mock.Anything, clientUpdateTx, targetClientID).Return(nil).Once()
		recoveredFlows := healthyConsoleClient()
		recoveredFlows.Enabled = false
		database.On("GetClientByID", mock.Anything, clientUpdateTx, targetClientID).
			Return(recoveredFlows, nil).Once()
		database.On("SetClientIdentifier", mock.Anything, clientUpdateTx, targetClientID, builtin.AdminConsoleClientIdentifier).
			Return(false, nil).Once()
		var written *record.Client
		database.On("UpdateClient", mock.Anything, clientUpdateTx, mock.Anything).
			Run(func(args mock.Arguments) { written = args.Get(2).(*record.Client) }).Return(nil).Once()
		stubClientResponseLoads(database)
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientSettings, mock.Anything).Return().Once()

		rr := httptest.NewRecorder()
		r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58",
			withExpectedClientSettingsJSON(`{"clientIdentifier":"admin-console-client","description":"Console","enabled":true}`, recoveredFlows),
			"authserver:manage")
		HandleClientUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		require.NotNil(t, written)
		assert.True(t, written.Enabled, "settings save writes its own Enabled=true")
		assert.True(t, written.AuthorizationCodeEnabled, "settings save takes AuthorizationCodeEnabled from the locked row")
		assert.True(t, written.ClientCredentialsEnabled, "settings save takes ClientCredentialsEnabled from the locked row")
	})

	t.Run("oauth2 flows save owns both flows and takes enabled from the locked row", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
			Return(staleBrokenConsole(), nil).Once()
		datamocks.ExpectRunInTransaction(database, clientUpdateTx)
		database.On("AcquireClientRow", mock.Anything, clientUpdateTx, targetClientID).Return(nil).Once()
		recoveredEnabled := healthyConsoleClient()
		recoveredEnabled.AuthorizationCodeEnabled = false
		recoveredEnabled.ClientCredentialsEnabled = false
		database.On("GetClientByID", mock.Anything, clientUpdateTx, targetClientID).
			Return(recoveredEnabled, nil).Once()
		var written *record.Client
		database.On("UpdateClient", mock.Anything, clientUpdateTx, mock.Anything).
			Run(func(args mock.Arguments) { written = args.Get(2).(*record.Client) }).Return(nil).Once()
		stubClientResponseLoads(database)
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientOAuth2Flows, mock.Anything).Return().Once()

		rr := httptest.NewRecorder()
		r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/oauth2-flows",
			`{"authorizationCodeEnabled":true,"clientCredentialsEnabled":true,"pkceRequired":null,"implicitGrantEnabled":null,"resourceOwnerPasswordCredentialsEnabled":null}`,
			"authserver:manage")
		HandleClientOAuth2FlowsPut(database, auditLogger).ServeHTTP(rr, r)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		require.NotNil(t, written)
		assert.True(t, written.Enabled, "oauth2 flows save takes Enabled from the locked row")
		assert.True(t, written.AuthorizationCodeEnabled, "oauth2 flows save writes its own AuthorizationCodeEnabled=true")
		assert.True(t, written.ClientCredentialsEnabled, "oauth2 flows save writes its own ClientCredentialsEnabled=true")
	})

	t.Run("ordinary client takes unowned switches from locked row on token settings save", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		loaded := &record.Client{
			ID:                       targetClientID,
			ClientIdentifier:         "ordinary-client",
			Enabled:                  false,
			AuthorizationCodeEnabled: false,
			ClientCredentialsEnabled: false,
		}
		row := &record.Client{
			ID:                       targetClientID,
			ClientIdentifier:         "ordinary-client",
			Enabled:                  true,
			AuthorizationCodeEnabled: true,
			ClientCredentialsEnabled: true,
		}
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).Return(loaded, nil).Once()
		datamocks.ExpectRunInTransaction(database, clientUpdateTx)
		expectAdministratorsLock(database, clientUpdateTx)
		database.On("AcquireClientRow", mock.Anything, clientUpdateTx, targetClientID).Return(nil).Once()
		database.On("GetClientByID", mock.Anything, clientUpdateTx, targetClientID).Return(row, nil).Once()
		var written *record.Client
		database.On("UpdateClient", mock.Anything, clientUpdateTx, mock.Anything).
			Run(func(args mock.Arguments) { written = args.Get(2).(*record.Client) }).Return(nil).Once()
		stubClientResponseLoads(database)
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientTokens, mock.Anything).Return().Once()

		rr := httptest.NewRecorder()
		r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/tokens",
			`{"tokenExpirationInSeconds":300,"refreshTokenOfflineIdleTimeoutInSeconds":0,"refreshTokenOfflineMaxLifetimeInSeconds":0,"includeOpenIDConnectClaimsInAccessToken":"default","includeOpenIDConnectClaimsInIdToken":"default"}`,
			"authserver:manage")
		r = r.WithContext(reqctx.WithSettings(r.Context(), &record.Settings{}))
		HandleClientTokensPut(database, auditLogger).ServeHTTP(rr, r)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		require.NotNil(t, written)
		assert.True(t, written.Enabled, "token settings save preserves locked Enabled")
		assert.True(t, written.AuthorizationCodeEnabled, "token settings save preserves locked AuthorizationCodeEnabled")
		assert.True(t, written.ClientCredentialsEnabled, "token settings save preserves locked ClientCredentialsEnabled")

		var resp api.UpdateClientResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.True(t, resp.Client.Enabled)
		assert.True(t, resp.Client.AuthorizationCodeEnabled)
		assert.True(t, resp.Client.ClientCredentialsEnabled)
	})
}
