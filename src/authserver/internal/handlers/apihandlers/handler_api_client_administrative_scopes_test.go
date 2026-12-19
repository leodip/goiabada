package apihandlers

import (
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// serveAllowanceSwitch switches client 58's allowance on with an authserver:manage token. Its first
// read answers an ordinary client, registered before afterWrite's steps because testify matches a
// call against the expectations in the order they were registered.
func serveAllowanceSwitch(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger,
	afterWrite func(database *datamocks.Database)) *httptest.ResponseRecorder {
	t.Helper()
	database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
		Return(&record.Client{ID: targetClientID, ClientIdentifier: "allowance-client"}, nil).Once()
	afterWrite(database)
	rr := httptest.NewRecorder()
	r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/administrative-scopes", `{"allowed":true}`, "authserver:manage")
	HandleClientAdministrativeScopesPut(database, auditLogger).ServeHTTP(rr, r)
	return rr
}

// The switch writes inside a transaction taking the administrators' lock first (#1116 decision 15);
// once the transaction commits, the reads building the answer can no longer undo it. Each of them
// failing still answers 500, and the switch still leaves its one entry (#499 decision 9).
func TestClientAdministrativeScopesPut_ACommittedSwitchIsAuditedWhateverTheAnswerReadsDo(t *testing.T) {
	readFailure := errors.New("the read after the switch failed")
	stored := func() *record.Client {
		return &record.Client{ID: targetClientID, ClientIdentifier: "allowance-client", AdministrativeScopesAllowed: true}
	}
	cases := []struct {
		name       string
		afterWrite func(database *datamocks.Database)
		status     int
	}{
		{
			name: "the answer is built",
			afterWrite: func(database *datamocks.Database) {
				client := stored()
				database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).Return(client, nil).Once()
				database.On("ClientLoadRedirectURIs", mock.Anything, (*sql.Tx)(nil), client).Return(nil).Once()
				database.On("ClientLoadPostLogoutRedirectURIs", mock.Anything, (*sql.Tx)(nil), client).Return(nil).Once()
				database.On("ClientLoadAccountReturnURIs", mock.Anything, (*sql.Tx)(nil), client).Return(nil).Once()
				database.On("ClientLoadWebOrigins", mock.Anything, (*sql.Tx)(nil), client).Return(nil).Once()
			},
			status: http.StatusOK,
		},
		{
			name: "reading the client back fails",
			afterWrite: func(database *datamocks.Database) {
				database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).Return(nil, readFailure).Once()
			},
			status: http.StatusInternalServerError,
		},
		{
			name: "the client is gone when read back",
			afterWrite: func(database *datamocks.Database) {
				database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).Return(nil, nil).Once()
			},
			status: http.StatusNotFound,
		},
		{
			name: "loading the redirect URIs fails",
			afterWrite: func(database *datamocks.Database) {
				client := stored()
				database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).Return(client, nil).Once()
				database.On("ClientLoadRedirectURIs", mock.Anything, (*sql.Tx)(nil), client).Return(readFailure).Once()
			},
			status: http.StatusInternalServerError,
		},
		{
			name: "loading the web origins fails",
			afterWrite: func(database *datamocks.Database) {
				client := stored()
				database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).Return(client, nil).Once()
				database.On("ClientLoadRedirectURIs", mock.Anything, (*sql.Tx)(nil), client).Return(nil).Once()
				database.On("ClientLoadPostLogoutRedirectURIs", mock.Anything, (*sql.Tx)(nil), client).Return(nil).Once()
				database.On("ClientLoadAccountReturnURIs", mock.Anything, (*sql.Tx)(nil), client).Return(nil).Once()
				database.On("ClientLoadWebOrigins", mock.Anything, (*sql.Tx)(nil), client).Return(readFailure).Once()
			},
			status: http.StatusInternalServerError,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			records := recordLoggedEvents(auditLogger)
			datamocks.ExpectRunInTransaction(database, ceilingLockTx)
			expectAdministratorsLock(database, ceilingLockTx)
			database.On("SetClientAdministrativeScopesAllowed", mock.Anything, ceilingLockTx, targetClientID, true).Return(nil).Once()

			rr := serveAllowanceSwitch(t, database, auditLogger, c.afterWrite)

			assert.Equal(t, c.status, rr.Code)
			require.Len(t, *records, 1, "a committed switch leaves exactly one entry")
			assert.Equal(t, audit.EventUpdatedClientAdministrativeScopes, (*records)[0].event)
			assert.Equal(t, map[string]interface{}{
				"client_id":         targetClientID,
				"client_identifier": "allowance-client",
				"allowed":           true,
				"logged_in_user":    grantCaller,
			}, (*records)[0].details)
		})
	}
}

// A write that fails changed nothing, so it leaves no entry.
func TestClientAdministrativeScopesPut_AFailedWriteIsNotAudited(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	datamocks.ExpectRunInTransaction(database, ceilingLockTx)
	expectAdministratorsLock(database, ceilingLockTx)
	database.On("SetClientAdministrativeScopesAllowed", mock.Anything, ceilingLockTx, targetClientID, true).
		Return(errors.New("the write failed")).Once()

	rr := serveAllowanceSwitch(t, database, auditLogger, func(*datamocks.Database) {})

	assert.Equal(t, http.StatusInternalServerError, rr.Code)
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}

// Switching a client's administrative-scopes allowance either way is reserved to authserver:manage:
// any caller below it is refused 403 MANAGE_SCOPE_REQUIRED with an insufficient_scope challenge,
// writes nothing, and records one administrator_change_refused entry under the target ceiling
// (#499 decision 4).
func TestClientAdministrativeScopesPut_EveryCallerBelowManageIsRefused(t *testing.T) {
	callers := []struct {
		name  string
		scope string
	}{
		{name: "manage-clients", scope: "authserver:manage-clients"},
		{name: "every granular scope", scope: "authserver:admin-read authserver:manage-users authserver:manage-clients authserver:manage-settings authserver:browser-sessions"},
		{name: "no validated token", scope: ""},
	}
	for _, body := range []struct {
		name string
		json string
	}{
		{name: "switching on", json: `{"allowed":true}`},
		{name: "switching off", json: `{"allowed":false}`},
	} {
		for _, caller := range callers {
			t.Run(body.name+"/"+caller.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
					Return(&record.Client{ID: targetClientID, ClientIdentifier: "allowance-client"}, nil).Once()
				records := recordLoggedEvents(auditLogger)

				rr := httptest.NewRecorder()
				r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/administrative-scopes", body.json, caller.scope)
				HandleClientAdministrativeScopesPut(database, auditLogger).ServeHTTP(rr, r)

				code, description := decodeErrorEnvelope(t, rr)
				assertManageScopeRequired(t, rr, rr.Code, code, description)
				database.AssertNotCalled(t, "SetClientAdministrativeScopesAllowed", mock.Anything, mock.Anything, mock.Anything, mock.Anything)

				require.Len(t, *records, 1, "one refusal record per refused request")
				refusal := (*records)[0]
				assert.Equal(t, audit.EventAdministratorChangeRefused, refusal.event)
				assert.Equal(t, "target", refusal.details["ceiling"])
				assert.Equal(t, targetKindClient, refusal.details["target_kind"])
				assert.Equal(t, targetClientID, refusal.details["target_id"])
				if caller.scope != "" {
					assert.Equal(t, grantCaller, refusal.details["logged_in_user"])
				}
			})
		}
	}
}
