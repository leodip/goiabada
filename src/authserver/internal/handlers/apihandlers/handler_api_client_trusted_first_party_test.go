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
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func serveTrustedFirstPartySwitch(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger,
	client *record.Client, body string, afterWrite func(database *datamocks.Database)) *httptest.ResponseRecorder {
	t.Helper()
	database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), client.ID).Return(client, nil).Once()
	afterWrite(database)
	rr := httptest.NewRecorder()
	r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/trusted-first-party", body, "authserver:manage")
	HandleClientTrustedFirstPartyPut(database, auditLogger).ServeHTTP(rr, r)
	return rr
}

func TestClientTrustedFirstPartyPut_ValidationAndSystemClientGuard(t *testing.T) {
	t.Run("missing or null trustedFirstParty answers 400", func(t *testing.T) {
		for _, body := range []string{`{}`, `{"trustedFirstParty":null}`} {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
				Return(&record.Client{ID: targetClientID, ClientIdentifier: "first-party-web"}, nil).Once()
			rr := httptest.NewRecorder()
			r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/trusted-first-party", body, "authserver:manage")
			HandleClientTrustedFirstPartyPut(database, auditLogger).ServeHTTP(rr, r)
			assert.Equal(t, http.StatusBadRequest, rr.Code)
			assert.Equal(t, "handler.client_trusted_first_party.trusted_first_party_required", errorCodeOf(t, rr))
		}
	})

	t.Run("invalid JSON answers 400 INVALID_REQUEST_BODY", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
			Return(&record.Client{ID: targetClientID, ClientIdentifier: "first-party-web"}, nil).Once()
		rr := httptest.NewRecorder()
		r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/trusted-first-party", `{bad`, "authserver:manage")
		HandleClientTrustedFirstPartyPut(database, auditLogger).ServeHTTP(rr, r)
		assert.Equal(t, http.StatusBadRequest, rr.Code)
		assert.Equal(t, "INVALID_REQUEST_BODY", errorCodeOf(t, rr))
	})

	t.Run("turning on for admin-console-client answers 400", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		consoleClient := &record.Client{ID: targetClientID, ClientIdentifier: builtin.AdminConsoleClientIdentifier}
		rr := serveTrustedFirstPartySwitch(t, database, auditLogger, consoleClient, `{"trustedFirstParty":true}`, func(*datamocks.Database) {})
		assert.Equal(t, http.StatusBadRequest, rr.Code)
		assert.Equal(t, "handler.client_trusted_first_party.admin_console_not_allowed", errorCodeOf(t, rr))
		database.AssertNotCalled(t, "SetClientTrustedFirstParty", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("turning off for admin-console-client succeeds under lock", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		records := recordLoggedEvents(auditLogger)
		consoleClient := &record.Client{ID: targetClientID, ClientIdentifier: builtin.AdminConsoleClientIdentifier}
		datamocks.ExpectRunInTransaction(database, ceilingLockTx)
		expectAdministratorsLock(database, ceilingLockTx)
		database.On("AcquireClientRow", mock.Anything, ceilingLockTx, targetClientID).Return(nil).Once()
		database.On("GetClientByID", mock.Anything, ceilingLockTx, targetClientID).Return(consoleClient, nil).Once()
		database.On("SetClientTrustedFirstParty", mock.Anything, ceilingLockTx, targetClientID, false).Return(nil).Once()
		rr := serveTrustedFirstPartySwitch(t, database, auditLogger, consoleClient, `{"trustedFirstParty":false}`, func(db *datamocks.Database) {
			db.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).Return(consoleClient, nil).Once()
			db.On("ClientLoadRedirectURIs", mock.Anything, (*sql.Tx)(nil), consoleClient).Return(nil).Once()
			db.On("ClientLoadPostLogoutRedirectURIs", mock.Anything, (*sql.Tx)(nil), consoleClient).Return(nil).Once()
			db.On("ClientLoadAccountReturnURIs", mock.Anything, (*sql.Tx)(nil), consoleClient).Return(nil).Once()
			db.On("ClientLoadWebOrigins", mock.Anything, (*sql.Tx)(nil), consoleClient).Return(nil).Once()
		})
		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		require.Len(t, *records, 1)
		assert.Equal(t, audit.EventUpdatedClientTrustedFirstParty, (*records)[0].event)
		assert.Equal(t, false, (*records)[0].details["trusted_first_party"])
	})
}

func TestClientTrustedFirstPartyPut_LocksAndAuditsCommittedSwitch(t *testing.T) {
	client := &record.Client{ID: targetClientID, ClientIdentifier: "first-party-web"}
	updated := &record.Client{ID: targetClientID, ClientIdentifier: "first-party-web", TrustedFirstParty: true}

	t.Run("success acquires manage lock then client row, updates, and audits", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		records := recordLoggedEvents(auditLogger)

		var order []string
		datamocks.ExpectRunInTransaction(database, ceilingLockTx)
		database.On("AcquireManagePermissionRow", mock.Anything, ceilingLockTx).Return(int64(1), nil).
			Run(func(mock.Arguments) { order = append(order, "manage") }).Once()
		database.On("AcquireClientRow", mock.Anything, ceilingLockTx, targetClientID).Return(nil).
			Run(func(mock.Arguments) { order = append(order, "client") }).Once()
		database.On("GetClientByID", mock.Anything, ceilingLockTx, targetClientID).Return(client, nil).Once()
		database.On("SetClientTrustedFirstParty", mock.Anything, ceilingLockTx, targetClientID, true).Return(nil).
			Run(func(mock.Arguments) { order = append(order, "write") }).Once()

		rr := serveTrustedFirstPartySwitch(t, database, auditLogger, client, `{"trustedFirstParty":true}`, func(db *datamocks.Database) {
			db.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).Return(updated, nil).Once()
			db.On("ClientLoadRedirectURIs", mock.Anything, (*sql.Tx)(nil), updated).Return(nil).Once()
			db.On("ClientLoadPostLogoutRedirectURIs", mock.Anything, (*sql.Tx)(nil), updated).Return(nil).Once()
			db.On("ClientLoadAccountReturnURIs", mock.Anything, (*sql.Tx)(nil), updated).Return(nil).Once()
			db.On("ClientLoadWebOrigins", mock.Anything, (*sql.Tx)(nil), updated).Return(nil).Once()
		})

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assert.Equal(t, []string{"manage", "client", "write"}, order)
		require.Len(t, *records, 1)
		assert.Equal(t, audit.EventUpdatedClientTrustedFirstParty, (*records)[0].event)
		assert.Equal(t, map[string]interface{}{
			"client_id":           targetClientID,
			"client_identifier":   "first-party-web",
			"trusted_first_party": true,
			"logged_in_user":      grantCaller,
		}, (*records)[0].details)
	})

	t.Run("failed write answers 500 and emits no audit event", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		datamocks.ExpectRunInTransaction(database, ceilingLockTx)
		expectAdministratorsLock(database, ceilingLockTx)
		database.On("AcquireClientRow", mock.Anything, ceilingLockTx, targetClientID).Return(nil).Once()
		database.On("GetClientByID", mock.Anything, ceilingLockTx, targetClientID).Return(client, nil).Once()
		database.On("SetClientTrustedFirstParty", mock.Anything, ceilingLockTx, targetClientID, true).
			Return(errors.New("write failed")).Once()

		rr := serveTrustedFirstPartySwitch(t, database, auditLogger, client, `{"trustedFirstParty":true}`, func(*datamocks.Database) {})
		assert.Equal(t, http.StatusInternalServerError, rr.Code)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})
}

func TestClientTrustedFirstPartyPut_EveryCallerBelowManageIsRefused(t *testing.T) {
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
		{name: "switching on", json: `{"trustedFirstParty":true}`},
		{name: "switching off", json: `{"trustedFirstParty":false}`},
	} {
		for _, caller := range callers {
			t.Run(body.name+"/"+caller.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
					Return(&record.Client{ID: targetClientID, ClientIdentifier: "first-party-web"}, nil).Once()
				records := recordLoggedEvents(auditLogger)

				rr := httptest.NewRecorder()
				r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/trusted-first-party", body.json, caller.scope)
				HandleClientTrustedFirstPartyPut(database, auditLogger).ServeHTTP(rr, r)

				code, description := decodeErrorEnvelope(t, rr)
				assertManageScopeRequired(t, rr, rr.Code, code, description)
				database.AssertNotCalled(t, "SetClientTrustedFirstParty", mock.Anything, mock.Anything, mock.Anything, mock.Anything)

				require.Len(t, *records, 1)
				refusal := (*records)[0]
				assert.Equal(t, audit.EventAdministratorChangeRefused, refusal.event)
				assert.Equal(t, "target", refusal.details["ceiling"])
				assert.Equal(t, targetKindClient, refusal.details["target_kind"])
				assert.Equal(t, targetClientID, refusal.details["target_id"])
			})
		}
	}
}
