package apihandlers

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/audit"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
)

// PUT /api/v1/admin/clients/{id}/backchannel-logout sets a client's back-channel logout URI and
// whether it requires the session identifier (#784 decisions 6, 9 and 15). These hold what the
// integration tier cannot cheaply show: the save reads the client under its row before it writes,
// decides the confidential condition and the authserver:manage ceiling on that row, and audits
// after the commit.

const (
	manageScopeClaim        = "authserver:manage"
	manageClientsScopeClaim = "authserver:manage-clients"
)

// backchannelLogoutBody is the save's JSON body with both fields.
func backchannelLogoutBody(t *testing.T, uri string, sessionRequired bool) string {
	t.Helper()
	body, err := json.Marshal(map[string]any{"backchannelLogoutUri": uri, "backchannelLogoutSessionRequired": sessionRequired})
	require.NoError(t, err)
	return string(body)
}

// serveBackchannelLogoutSave serves one save of client 7 under a token carrying scope.
func serveBackchannelLogoutSave(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPut, "/api/v1/admin/clients/7/backchannel-logout", strings.NewReader(body))
	r = r.WithContext(reqctx.WithSettings(r.Context(), &record.Settings{}))
	r = setTokenContextWithClaims(r, map[string]interface{}{"scope": scope, "sub": grantCaller})
	rr := httptest.NewRecorder()
	HandleClientBackchannelLogoutPut(database, auditLogger).ServeHTTP(rr, withPathValue(r, "id", "7"))
	return rr
}

// confidentialCodeFlowClient is client 7, confidential, with its authorization code flow on and
// the back-channel logout URI given.
func confidentialCodeFlowClient(uri string) *record.Client {
	return &record.Client{ID: 7, ClientIdentifier: "an-app", AuthorizationCodeEnabled: true, BackchannelLogoutURI: uri}
}

// expectOrdinaryClient registers the reads the target ceiling makes for a caller without
// authserver:manage: client 7 holds no permission, role or group, so it is no administrator.
func expectOrdinaryClient(database *datamocks.Database) {
	database.On("GetClientPermissionsByClientID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return([]record.ClientPermission{}, nil).Once()
	database.On("GetClientRolesByClientID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return([]record.ClientRole{}, nil).Once()
	database.On("GetClientGroupsByClientID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return([]record.ClientGroup{}, nil).Once()
}

// expectOrdinaryClientOn registers the reads the target ceiling makes on tx for a caller without
// authserver:manage: client 7 holds no permission, role or group, so it is no administrator.
func expectOrdinaryClientOn(database *datamocks.Database, tx *sql.Tx) {
	database.On("GetClientPermissionsByClientID", mock.Anything, tx, int64(7)).Return([]record.ClientPermission{}, nil).Once()
	database.On("GetClientRolesByClientID", mock.Anything, tx, int64(7)).Return([]record.ClientRole{}, nil).Once()
	database.On("GetClientGroupsByClientID", mock.Anything, tx, int64(7)).Return([]record.ClientGroup{}, nil).Once()
}

// expectTheRowUnderTheLock registers the administrators' lock, acquisition of client 7's row on tx,
// and the read after it, answering row, each noted in order.
func expectTheRowUnderTheLock(database *datamocks.Database, row *record.Client, note func(string)) {
	database.On("AcquireManagePermissionRow", mock.Anything, clientUpdateTx).
		Run(func(mock.Arguments) { note("lock-manage") }).Return(permManage, nil).Once()
	database.On("AcquireClientRow", mock.Anything, clientUpdateTx, int64(7)).
		Run(func(mock.Arguments) { note("acquire") }).Return(nil).Once()
	database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).
		Run(func(mock.Arguments) { note("read") }).Return(row, nil).Once()
}

// expectTheAnswersLoads registers the reads the answer makes after the commit.
func expectTheAnswersLoads(database *datamocks.Database) {
	database.On("ClientLoadRedirectURIs", mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil).Once()
	database.On("ClientLoadPostLogoutRedirectURIs", mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil).Once()
	database.On("ClientLoadAccountReturnURIs", mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil).Once()
	database.On("ClientLoadWebOrigins", mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil).Once()
}

// The save takes the client's row, reads it on the same transaction, writes both settings through
// their one writer on that transaction, and records updated_client_backchannel_logout after the
// commit, naming the client and the caller. The answer is the client with both settings as saved,
// the URI trimmed and its query kept.
func TestHandleClientBackchannelLogoutPut_WritesUnderTheClientsRowAndAuditsAfterTheCommit(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	var order []string
	note := func(edge string) { order = append(order, edge) }

	database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(confidentialCodeFlowClient(""), nil).Once()
	stub := datamocks.ExpectRunInTransaction(database, clientUpdateTx, note)
	expectTheRowUnderTheLock(database, confidentialCodeFlowClient(""), note)
	database.On("SetClientBackchannelLogout", mock.Anything, clientUpdateTx, int64(7), "http://app.internal:3000/bcl?tenant=a", true).
		Run(func(mock.Arguments) { note("write") }).Return(nil).Once()
	expectTheAnswersLoads(database)
	var details map[string]interface{}
	auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientBackchannelLogout, mock.Anything).
		Run(func(args mock.Arguments) {
			details = args.Get(2).(map[string]interface{})
			note("audit")
		}).Return().Once()

	rr := serveBackchannelLogoutSave(t, database, auditLogger, manageScopeClaim,
		backchannelLogoutBody(t, "  http://app.internal:3000/bcl?tenant=a  ", true))

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	require.NoError(t, stub.BodyErr)
	assert.Equal(t, []string{"begin", "lock-manage", "acquire", "read", "write", "commit", "audit"}, order)
	assert.Equal(t, map[string]interface{}{"client_id": int64(7), "logged_in_user": grantCaller}, details)

	var answer struct {
		Client map[string]any `json:"client"`
	}
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &answer))
	assert.Equal(t, "http://app.internal:3000/bcl?tenant=a", answer.Client["backchannelLogoutUri"])
	assert.Equal(t, true, answer.Client["backchannelLogoutSessionRequired"])
}

// Decision 6's confidential condition is decided on the row read under the lock: a client loaded
// confidential and made public before the save took its row is refused an http URI, and nothing is
// written or audited. When the URI contains "@", the refusal omits the URI (#1034).
func TestHandleClientBackchannelLogoutPut_AClientMadePublicUnderTheRowIsRefusedHTTP(t *testing.T) {
	for _, tc := range []struct {
		name      string
		uri       string
		wantDesc  string
		forbidden []string
	}{
		{
			name:     "without @ repeats URI",
			uri:      "http://app.internal:3000/bcl",
			wantDesc: "Back-channel logout URI must use https on a public client. Plain http is allowed only on a confidential client an administrator created: http://app.internal:3000/bcl",
		},
		{
			name:      "with @ in query omits URI",
			uri:       "http://app.internal:3000/bcl?email=alice@app.example.com",
			wantDesc:  "Back-channel logout URI must use https on a public client. Plain http is allowed only on a confidential client an administrator created.",
			forbidden: []string{"app.internal", "alice", "app.example.com", "@"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			var order []string
			note := func(edge string) { order = append(order, edge) }

			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(confidentialCodeFlowClient(""), nil).Once()
			datamocks.ExpectRunInTransaction(database, clientUpdateTx, note)
			madePublic := confidentialCodeFlowClient("")
			madePublic.IsPublic = true
			expectTheRowUnderTheLock(database, madePublic, note)

			rr := serveBackchannelLogoutSave(t, database, auditLogger, manageScopeClaim,
				backchannelLogoutBody(t, tc.uri, false))

			assert.Equal(t, http.StatusBadRequest, rr.Code)
			code, description := decodeErrorEnvelope(t, rr)
			assert.Equal(t, "handler.client_backchannel_logout.uri_http_public_client", code)
			assert.Equal(t, tc.wantDesc, description)
			for _, f := range tc.forbidden {
				assert.NotContains(t, description, f)
			}
			assert.Equal(t, []string{"begin", "lock-manage", "acquire", "read", "rollback"}, order)
			database.AssertNotCalled(t, "SetClientBackchannelLogout", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// Decisions 6 and 7: a client that registered itself is held to https whatever its type and whoever
// sets its URI, so an http URI is refused it before anything is written, as the sender would skip
// it; https is admitted.
func TestHandleClientBackchannelLogoutPut_AClientThatRegisteredItselfTakesHTTPSOnly(t *testing.T) {
	selfRegistered := func(public bool) *record.Client {
		client := confidentialCodeFlowClient("")
		client.CreatedViaDCR = true
		client.IsPublic = public
		return client
	}
	for name, public := range map[string]bool{"confidential": false, "public": true} {
		t.Run(name+" refused http", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(selfRegistered(public), nil).Once()

			rr := serveBackchannelLogoutSave(t, database, auditLogger, manageScopeClaim,
				backchannelLogoutBody(t, "http://app.internal:3000/bcl", false))

			assert.Equal(t, http.StatusBadRequest, rr.Code)
			code, description := decodeErrorEnvelope(t, rr)
			assert.Equal(t, "handler.client_backchannel_logout.uri_http_self_registered", code)
			assert.Equal(t, "Back-channel logout URI must use https on a client that registered itself, whatever its type. Plain http is allowed only on a confidential client an administrator created: http://app.internal:3000/bcl", description)
			database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}

	t.Run("https admitted", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(selfRegistered(false), nil).Once()
		datamocks.ExpectRunInTransaction(database, clientUpdateTx)
		expectTheRowUnderTheLock(database, selfRegistered(false), func(string) {})
		database.On("SetClientBackchannelLogout", mock.Anything, clientUpdateTx, int64(7), "https://app.example.com/bcl", false).Return(nil).Once()
		expectTheAnswersLoads(database)
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientBackchannelLogout, mock.Anything).Return().Once()

		rr := serveBackchannelLogoutSave(t, database, auditLogger, manageScopeClaim,
			backchannelLogoutBody(t, "https://app.example.com/bcl", false))

		assert.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	})
}

// Decision 15, for every caller below authserver:manage: a save that sets a URI, or changes the
// stored one, is refused 403 MANAGE_SCOPE_REQUIRED with one administrator_change_refused record
// under ceiling backchannel_logout_uri naming the client, before any transaction opens. Clearing
// the URI, or carrying the stored one back to change the flag alone, goes on.
func TestHandleClientBackchannelLogoutPut_OnlyManageSetsOrChangesTheURI(t *testing.T) {
	const stored = "https://app.example.com/bcl"
	refused := []struct {
		name   string
		scope  string
		stored string
		wanted string
	}{
		{"manage-clients setting a URI on a client with none", manageClientsScopeClaim, "", "https://app.example.com/bcl"},
		{"manage-clients changing the stored URI", manageClientsScopeClaim, stored, "https://elsewhere.example.com/bcl"},
		{"manage-clients changing only its query", manageClientsScopeClaim, stored, stored + "?x=1"},
		{"every granular scope", "authserver:admin-read authserver:manage-users authserver:manage-clients authserver:manage-settings authserver:browser-sessions",
			stored, "http://169.254.169.254/latest"},
		{"a scope that only resembles manage", "authserver:manage-clients authserver:manage-account other:manage", "", "https://app.example.com/bcl"},
	}
	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			records := recordLoggedEvents(auditLogger)
			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(confidentialCodeFlowClient(tc.stored), nil).Once()
			expectOrdinaryClient(database)

			rr := serveBackchannelLogoutSave(t, database, auditLogger, tc.scope, backchannelLogoutBody(t, tc.wanted, false))

			code, description := decodeErrorEnvelope(t, rr)
			assertManageScopeRequired(t, rr, rr.Code, code, description)
			require.Len(t, *records, 1, "one record, and not the save's own")
			assert.Equal(t, "administrator_change_refused", (*records)[0].event)
			assert.Equal(t, map[string]interface{}{
				"logged_in_user": grantCaller,
				"method":         http.MethodPut,
				"route":          "",
				"ceiling":        "backchannel_logout_uri",
				"target_kind":    "client",
				"target_id":      int64(7),
			}, (*records)[0].details)
			database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
		})
	}

	allowed := []struct {
		name   string
		scope  string
		stored string
		wanted string
	}{
		{"manage-clients clearing the URI", manageClientsScopeClaim, stored, ""},
		{"manage-clients carrying the stored URI back", manageClientsScopeClaim, stored, stored},
		{"manage-clients carrying the stored URI back with spaces", manageClientsScopeClaim, stored, "  " + stored + " "},
		{"manage-clients sending no URI to a client with none", manageClientsScopeClaim, "", ""},
		{"manage setting a URI", manageScopeClaim, "", "https://app.example.com/bcl"},
		{"manage changing the stored URI", manageScopeClaim, stored, "http://app.internal:3000/bcl"},
	}
	for _, tc := range allowed {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(confidentialCodeFlowClient(tc.stored), nil).Once()
			if tc.scope != manageScopeClaim {
				expectOrdinaryClient(database)
			}
			datamocks.ExpectRunInTransaction(database, clientUpdateTx)
			expectTheRowUnderTheLock(database, confidentialCodeFlowClient(tc.stored), func(string) {})
			if tc.scope != manageScopeClaim {
				expectOrdinaryClientOn(database, clientUpdateTx)
			}
			database.On("SetClientBackchannelLogout", mock.Anything, clientUpdateTx, int64(7), strings.TrimSpace(tc.wanted), true).Return(nil).Once()
			expectTheAnswersLoads(database)
			auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientBackchannelLogout, mock.Anything).Return().Once()

			rr := serveBackchannelLogoutSave(t, database, auditLogger, tc.scope, backchannelLogoutBody(t, tc.wanted, true))

			assert.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		})
	}
}

// Decision 15 compares the URI under the client's row: a caller below authserver:manage carrying
// back the URI it loaded, to change the flag alone, sets a URI when another save changed it before
// this one took the row. It is refused as the comparison before the transaction refuses, 403
// MANAGE_SCOPE_REQUIRED with its insufficient_scope challenge and one administrator_change_refused
// record under ceiling backchannel_logout_uri, written after the rollback, with nothing saved. An
// authserver:manage caller, whom the ceiling never refuses, writes.
func TestHandleClientBackchannelLogoutPut_AURIChangedUnderTheRowMeetsTheCeilingBelowManage(t *testing.T) {
	const loaded = "https://app.example.com/bcl"
	const changedMeanwhile = "https://other.example.com/bcl"

	for _, tc := range []struct {
		name             string
		loaded           string
		changedMeanwhile string
	}{
		{"manage-clients", loaded, changedMeanwhile},
		{"manage-clients with marked brackets URI corrected meanwhile", "https://app.example.com/bcl[bad]", loaded},
		{"manage-clients with marked brackets URI cleared meanwhile", "https://app.example.com/bcl[bad]", ""},
		{"manage-clients with marked trailing U+00A0 URI corrected meanwhile", "https://app.example.com/bcl\u00a0", loaded},
		{"manage-clients with marked trailing U+00A0 URI cleared meanwhile", "https://app.example.com/bcl\u00a0", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			var order []string
			note := func(edge string) { order = append(order, edge) }
			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(confidentialCodeFlowClient(tc.loaded), nil).Once()
			expectOrdinaryClient(database)
			datamocks.ExpectRunInTransaction(database, clientUpdateTx, note)
			expectTheRowUnderTheLock(database, confidentialCodeFlowClient(tc.changedMeanwhile), note)
			expectOrdinaryClientOn(database, clientUpdateTx)
			var records []loggedEvent
			auditLogger.On("Log", mock.Anything, mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
				note("audit")
				records = append(records, loggedEvent{event: args.String(1), details: args.Get(2).(map[string]interface{})})
			}).Return()

			rr := serveBackchannelLogoutSave(t, database, auditLogger, manageClientsScopeClaim, backchannelLogoutBody(t, tc.loaded, true))

			code, description := decodeErrorEnvelope(t, rr)
			assertManageScopeRequired(t, rr, rr.Code, code, description)
			require.Len(t, records, 1, "one record, and not the save's own")
			assert.Equal(t, "administrator_change_refused", records[0].event)
			assert.Equal(t, map[string]interface{}{
				"logged_in_user": grantCaller,
				"method":         http.MethodPut,
				"route":          "",
				"ceiling":        "backchannel_logout_uri",
				"target_kind":    "client",
				"target_id":      int64(7),
			}, records[0].details)
			assert.Equal(t, []string{"begin", "lock-manage", "acquire", "read", "rollback", "audit"}, order, "recorded after the rollback")
			database.AssertNotCalled(t, "SetClientBackchannelLogout", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		})
	}

	t.Run("manage-clients clearing it", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(confidentialCodeFlowClient(loaded), nil).Once()
		expectOrdinaryClient(database)
		datamocks.ExpectRunInTransaction(database, clientUpdateTx)
		expectTheRowUnderTheLock(database, confidentialCodeFlowClient(changedMeanwhile), func(string) {})
		expectOrdinaryClientOn(database, clientUpdateTx)
		database.On("SetClientBackchannelLogout", mock.Anything, clientUpdateTx, int64(7), "", false).Return(nil).Once()
		expectTheAnswersLoads(database)
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientBackchannelLogout, mock.Anything).Return().Once()

		rr := serveBackchannelLogoutSave(t, database, auditLogger, manageClientsScopeClaim, backchannelLogoutBody(t, "", false))

		assert.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	})

	t.Run("manage", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(confidentialCodeFlowClient(loaded), nil).Once()
		datamocks.ExpectRunInTransaction(database, clientUpdateTx)
		expectTheRowUnderTheLock(database, confidentialCodeFlowClient(changedMeanwhile), func(string) {})
		database.On("SetClientBackchannelLogout", mock.Anything, clientUpdateTx, int64(7), loaded, true).Return(nil).Once()
		expectTheAnswersLoads(database)
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientBackchannelLogout, mock.Anything).Return().Once()

		rr := serveBackchannelLogoutSave(t, database, auditLogger, manageScopeClaim, backchannelLogoutBody(t, loaded, true))

		assert.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	})
}

// An administrator client meets the target ceiling first, whose refusal names it, as every other
// client save's does.
func TestHandleClientBackchannelLogoutPut_AnAdministratorClientMeetsTheTargetCeilingFirst(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	records := recordLoggedEvents(auditLogger)
	console := confidentialCodeFlowClient("")
	console.AdministrativeScopesAllowed = true
	database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(console, nil).Once()

	rr := serveBackchannelLogoutSave(t, database, auditLogger, manageClientsScopeClaim, backchannelLogoutBody(t, "", true))

	code, description := decodeErrorEnvelope(t, rr)
	assertManageScopeRequired(t, rr, rr.Code, code, description)
	require.Len(t, *records, 1)
	assert.Equal(t, "target", (*records)[0].details["ceiling"])
	database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
}

// Decisions 9 and 10: a new back-channel logout URI must be valid RFC 3986 syntax, checked beside
// CheckBackchannelLogoutURI and after it so older rules still answer with their existing codes.
// The refusal does not repeat the URI.
func TestHandleClientBackchannelLogoutPut_RFC3986SyntaxCheck(t *testing.T) {
	const wantDesc = "Back-channel logout URI must be valid RFC 3986 syntax (percent-encode spaces, non-ASCII characters and brackets outside an IPv6 address)."

	for _, tc := range []struct {
		name string
		uri  string
	}{
		{"brackets in path", "https://app.example.com/bcl[bad]"},
		{"brackets in query", "https://app.example.com/bcl?a[]=1"},
		{"non-ASCII in path", "https://app.example.com/bcl/你好"},
		{"IPv6 zone", "https://[fe80::1%25eth0]/bcl"},
		{"non-ASCII space inside path", "https://app.example.com/bcl\u00a0x"},
	} {
		t.Run("refuses "+tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(confidentialCodeFlowClient(""), nil).Once()

			rr := serveBackchannelLogoutSave(t, database, auditLogger, manageScopeClaim, backchannelLogoutBody(t, tc.uri, true))

			assert.Equal(t, http.StatusBadRequest, rr.Code)
			code, description := decodeErrorEnvelope(t, rr)
			assert.Equal(t, "handler.client_backchannel_logout.uri_invalid_syntax", code)
			assert.Equal(t, wantDesc, description)
			assert.NotContains(t, description, tc.uri)
			assert.NotContains(t, description, "app.example.com")
			database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}

	t.Run("older rules answer first", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			public   bool
			uri      string
			wantCode string
		}{
			{"plain http on public client beats syntax", true, "http://app.internal/bcl[bad]", "handler.client_backchannel_logout.uri_http_public_client"},
			{"userinfo beats syntax", false, "https://user:pw@app.example.com/bcl[bad]", "handler.client_backchannel_logout.uri_userinfo"},
			{"fragment beats syntax", false, "https://app.example.com/bcl[bad]#frag", "handler.client_backchannel_logout.uri_invalid"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				client := confidentialCodeFlowClient("")
				client.IsPublic = tc.public
				database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(client, nil).Once()

				rr := serveBackchannelLogoutSave(t, database, auditLogger, manageScopeClaim, backchannelLogoutBody(t, tc.uri, false))

				assert.Equal(t, http.StatusBadRequest, rr.Code)
				code, _ := decodeErrorEnvelope(t, rr)
				assert.Equal(t, tc.wantCode, code)
				database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
			})
		}
	})
}

// Decision 7: the refusal of a back-channel logout URI carrying a user name or password stops
// repeating the URI so credentials are not echoed in responses or logs.
func TestHandleClientBackchannelLogoutPut_UserinfoRefusalDoesNotRepeatURI(t *testing.T) {
	const wantDesc = "Back-channel logout URI must not carry a user name or password."

	for _, tc := range []struct {
		name      string
		uri       string
		forbidden []string
	}{
		{"user and password", "https://alice:secret@app.example.com/bcl", []string{"alice", "secret", "app.example.com"}},
		{"empty userinfo before at-sign", "https://@app.example.com/bcl", []string{"@", "app.example.com"}},
		{"userinfo and broken syntax", "https://bob:pw@app.example.com/bcl[bad]", []string{"bob", "pw", "app.example.com"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(confidentialCodeFlowClient(""), nil).Once()

			rr := serveBackchannelLogoutSave(t, database, auditLogger, manageScopeClaim, backchannelLogoutBody(t, tc.uri, true))

			assert.Equal(t, http.StatusBadRequest, rr.Code)
			code, description := decodeErrorEnvelope(t, rr)
			assert.Equal(t, "handler.client_backchannel_logout.uri_userinfo", code)
			assert.Equal(t, wantDesc, description)
			assert.NotContains(t, description, tc.uri)
			for _, f := range tc.forbidden {
				assert.NotContains(t, description, f)
			}
			database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// Refused back-channel logout URIs whose raw text contains "@" anywhere keep their refusal order
// and wire codes while omitting the URI and its prefix so passwords are not echoed (#1034).
func TestHandleClientBackchannelLogoutPut_RefusalsOmitURI(t *testing.T) {
	const (
		tooLongNoURI            = "Back-channel logout URI is too long (2049 bytes, the maximum is 2048)."
		invalidNoURI            = "Back-channel logout URI must be an absolute URI that names a host, with no fragment, well-formed percent-escapes and no spaces or characters a URI excludes."
		schemeInvalidNoURI      = "Back-channel logout URI must use https or http."
		httpPublicNoURI         = "Back-channel logout URI must use https on a public client. Plain http is allowed only on a confidential client an administrator created."
		httpSelfRegisteredNoURI = "Back-channel logout URI must use https on a client that registered itself, whatever its type. Plain http is allowed only on a confidential client an administrator created."
	)
	overlongWithCreds := "https://alice:s3cr3t@app.example.com/bcl/" + strings.Repeat("a", 2008)
	require.Len(t, overlongWithCreds, 2049)
	overlongAtPastLimit := "https://alice:s3cr3t" + strings.Repeat("p", 2100) + "@app.example.com/bcl"
	overlongCustomAtPastLimit := "myapp://alice:s3cr3t" + strings.Repeat("p", 2100) + "@app.example.com/bcl"

	publicClient := func() *record.Client {
		c := confidentialCodeFlowClient("")
		c.IsPublic = true
		return c
	}
	selfRegisteredClient := func() *record.Client {
		c := confidentialCodeFlowClient("")
		c.CreatedViaDCR = true
		return c
	}

	for _, tc := range []struct {
		name      string
		client    func() *record.Client
		uri       string
		wantCode  string
		wantDesc  string
		forbidden []string
	}{
		{
			name:      "overlong HTTPS URI with credentials",
			uri:       overlongWithCreds,
			wantCode:  "handler.client_backchannel_logout.uri_too_long",
			wantDesc:  tooLongNoURI,
			forbidden: []string{"alice", "s3cr3t", "app.example.com"},
		},
		{
			name:      "overlong HTTPS URI with at-sign past 2048-byte limit",
			uri:       overlongAtPastLimit,
			wantCode:  "handler.client_backchannel_logout.uri_too_long",
			wantDesc:  "Back-channel logout URI is too long (2140 bytes, the maximum is 2048).",
			forbidden: []string{"alice", "s3cr3t", "pppp", "app.example.com"},
		},
		{
			name:      "overlong custom-scheme URI with at-sign past 2048-byte limit",
			uri:       overlongCustomAtPastLimit,
			wantCode:  "handler.client_backchannel_logout.uri_too_long",
			wantDesc:  "Back-channel logout URI is too long (2140 bytes, the maximum is 2048).",
			forbidden: []string{"myapp", "alice", "s3cr3t", "pppp", "app.example.com"},
		},
		{
			name:      "HTTPS URI with credentials and literal space",
			uri:       "https://alice:s3cr3t@app.example.com/bcl with space",
			wantCode:  "handler.client_backchannel_logout.uri_invalid",
			wantDesc:  invalidNoURI,
			forbidden: []string{"alice", "s3cr3t", "app.example.com"},
		},
		{
			name:      "HTTPS URI with credentials and fragment",
			uri:       "https://alice:s3cr3t@app.example.com/bcl#frag",
			wantCode:  "handler.client_backchannel_logout.uri_invalid",
			wantDesc:  invalidNoURI,
			forbidden: []string{"alice", "s3cr3t", "app.example.com"},
		},
		{
			name:      "HTTPS URI with credentials and malformed percent escape",
			uri:       "https://alice:s3cr3t@app.example.com/bcl%zz",
			wantCode:  "handler.client_backchannel_logout.uri_invalid",
			wantDesc:  invalidNoURI,
			forbidden: []string{"alice", "s3cr3t", "app.example.com"},
		},
		{
			name:      "HTTPS URI with slash in password",
			uri:       "https://alice:pa/ss@app.example.com/bcl",
			wantCode:  "handler.client_backchannel_logout.uri_invalid",
			wantDesc:  invalidNoURI,
			forbidden: []string{"alice", "pa/ss", "app.example.com"},
		},
		{
			name:      "single-slash HTTPS URI with credentials",
			uri:       "https:/alice:s3cr3t@app.example.com/bcl",
			wantCode:  "handler.client_backchannel_logout.uri_invalid",
			wantDesc:  invalidNoURI,
			forbidden: []string{"alice", "s3cr3t", "app.example.com"},
		},
		{
			name:      "backslash HTTPS URI with credentials",
			uri:       `https:\\alice:s3cr3t@app.example.com/bcl`,
			wantCode:  "handler.client_backchannel_logout.uri_invalid",
			wantDesc:  invalidNoURI,
			forbidden: []string{"alice", "s3cr3t", "app.example.com"},
		},
		{
			name:      "malformed scheme with credentials",
			uri:       "ht tp://alice:s3cr3t@app.example.com/bcl",
			wantCode:  "handler.client_backchannel_logout.uri_invalid",
			wantDesc:  invalidNoURI,
			forbidden: []string{"alice", "s3cr3t", "app.example.com"},
		},
		{
			name:      "custom scheme with space in password",
			uri:       "myapp://alice:s3 cr3t@app.example.com/bcl",
			wantCode:  "handler.client_backchannel_logout.uri_invalid",
			wantDesc:  invalidNoURI,
			forbidden: []string{"myapp", "alice", "s3 cr3t", "app.example.com"},
		},
		{
			name:      "wrong scheme with credentials",
			uri:       "ftp://alice:s3cr3t@app.example.com/bcl",
			wantCode:  "handler.client_backchannel_logout.uri_scheme_invalid",
			wantDesc:  schemeInvalidNoURI,
			forbidden: []string{"ftp", "alice", "s3cr3t", "app.example.com"},
		},
		{
			name:      "plain http with @ in query on public client",
			client:    publicClient,
			uri:       "http://app.internal:3000/bcl?email=alice@app.example.com",
			wantCode:  "handler.client_backchannel_logout.uri_http_public_client",
			wantDesc:  httpPublicNoURI,
			forbidden: []string{"app.internal", "alice", "app.example.com", "@"},
		},
		{
			name:      "plain http with @ in query on self-registered client",
			client:    selfRegisteredClient,
			uri:       "http://app.internal:3000/bcl?email=alice@app.example.com",
			wantCode:  "handler.client_backchannel_logout.uri_http_self_registered",
			wantDesc:  httpSelfRegisteredNoURI,
			forbidden: []string{"app.internal", "alice", "app.example.com", "@"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			client := confidentialCodeFlowClient("")
			if tc.client != nil {
				client = tc.client()
			}
			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(client, nil).Once()

			rr := serveBackchannelLogoutSave(t, database, auditLogger, manageScopeClaim, backchannelLogoutBody(t, tc.uri, false))

			assert.Equal(t, http.StatusBadRequest, rr.Code)
			code, description := decodeErrorEnvelope(t, rr)
			assert.Equal(t, tc.wantCode, code)
			assert.Equal(t, tc.wantDesc, description)
			for _, f := range tc.forbidden {
				assert.NotContains(t, description, f)
			}
			database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// Decisions 9 and 20: a stored back-channel logout URI that breaks RFC 3986 (including one ending
// in a Unicode space such as U+00A0) can be saved back unchanged when sent verbatim, kept byte for
// byte so the flag can still be toggled. Sending it trimmed replaces the stored row with the
// trimmed text (under authserver:manage), and sending a different rule-breaking URI is refused.
func TestHandleClientBackchannelLogoutPut_SaveBackPassAndExactText(t *testing.T) {
	const (
		badSyntax     = "https://app.example.com/bcl[bad]"
		trailingSpace = "https://app.example.com/bcl\u00a0"
		trimmed       = "https://app.example.com/bcl"
	)

	for _, tc := range []struct {
		name   string
		scope  string
		stored string
	}{
		{"manage saves back brackets URI unchanged", manageScopeClaim, badSyntax},
		{"manage-clients saves back brackets URI unchanged to toggle flag", manageClientsScopeClaim, badSyntax},
		{"manage saves back trailing U+00A0 URI byte for byte", manageScopeClaim, trailingSpace},
		{"manage-clients saves back trailing U+00A0 URI byte for byte", manageClientsScopeClaim, trailingSpace},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(confidentialCodeFlowClient(tc.stored), nil).Once()
			if tc.scope != manageScopeClaim {
				expectOrdinaryClient(database)
			}
			datamocks.ExpectRunInTransaction(database, clientUpdateTx)
			expectTheRowUnderTheLock(database, confidentialCodeFlowClient(tc.stored), func(string) {})
			if tc.scope != manageScopeClaim {
				expectOrdinaryClientOn(database, clientUpdateTx)
			}
			database.On("SetClientBackchannelLogout", mock.Anything, clientUpdateTx, int64(7), tc.stored, true).Return(nil).Once()
			expectTheAnswersLoads(database)
			auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientBackchannelLogout, mock.Anything).Return().Once()

			rr := serveBackchannelLogoutSave(t, database, auditLogger, tc.scope, backchannelLogoutBody(t, tc.stored, true))

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			var answer struct {
				Client map[string]any `json:"client"`
			}
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &answer))
			assert.Equal(t, tc.stored, answer.Client["backchannelLogoutUri"])
			assert.Equal(t, true, answer.Client["backchannelLogoutSessionRequired"])
		})
	}

	t.Run("sending a trailing U+00A0 URI trimmed replaces it under manage", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(confidentialCodeFlowClient(trailingSpace), nil).Once()
		datamocks.ExpectRunInTransaction(database, clientUpdateTx)
		expectTheRowUnderTheLock(database, confidentialCodeFlowClient(trailingSpace), func(string) {})
		database.On("SetClientBackchannelLogout", mock.Anything, clientUpdateTx, int64(7), trimmed, false).Return(nil).Once()
		expectTheAnswersLoads(database)
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientBackchannelLogout, mock.Anything).Return().Once()

		rr := serveBackchannelLogoutSave(t, database, auditLogger, manageScopeClaim, backchannelLogoutBody(t, trimmed, false))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var answer struct {
			Client map[string]any `json:"client"`
		}
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &answer))
		assert.Equal(t, trimmed, answer.Client["backchannelLogoutUri"])
	})

	t.Run("sending a trailing U+00A0 URI trimmed hits the manage ceiling below manage", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		records := recordLoggedEvents(auditLogger)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(confidentialCodeFlowClient(trailingSpace), nil).Once()
		expectOrdinaryClient(database)

		rr := serveBackchannelLogoutSave(t, database, auditLogger, manageClientsScopeClaim, backchannelLogoutBody(t, trimmed, false))

		code, description := decodeErrorEnvelope(t, rr)
		assertManageScopeRequired(t, rr, rr.Code, code, description)
		require.Len(t, *records, 1)
		database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
	})

	t.Run("sending a stored bad-syntax URI padded with spaces is not unchanged and is refused", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(confidentialCodeFlowClient(badSyntax), nil).Once()

		rr := serveBackchannelLogoutSave(t, database, auditLogger, manageScopeClaim, backchannelLogoutBody(t, " "+badSyntax+" ", false))

		assert.Equal(t, http.StatusBadRequest, rr.Code)
		code, _ := decodeErrorEnvelope(t, rr)
		assert.Equal(t, "handler.client_backchannel_logout.uri_invalid_syntax", code)
		database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
	})
}

// Decision 9: "unchanged" is judged again against the row read under the client's lock inside the
// transaction. A caller who may change the URI sends a rule-breaking URI that was stored when its
// page was drawn, while the locked row holds a corrected or cleared URI: the save is refused,
// rolls back, writes nothing, and the corrected URI survives.
func TestHandleClientBackchannelLogoutPut_RuleBreakingURICorrectedUnderTheLockIsRefused(t *testing.T) {
	const (
		loadedBrackets      = "https://app.example.com/bcl[bad]"
		loadedTrailingSpace = "https://app.example.com/bcl\u00a0"
		wantDesc            = "Back-channel logout URI must be valid RFC 3986 syntax (percent-encode spaces, non-ASCII characters and brackets outside an IPv6 address)."
	)

	for _, tc := range []struct {
		name      string
		loaded    string
		underLock string
	}{
		{"brackets corrected to a valid URI", loadedBrackets, "https://app.example.com/bcl"},
		{"brackets cleared meanwhile", loadedBrackets, ""},
		{"trailing U+00A0 cleared meanwhile", loadedTrailingSpace, ""},
		{"trailing U+00A0 replaced by another destination", loadedTrailingSpace, "https://other.example.com/bcl"},
		{"trailing U+00A0 corrected to trimmed URI", loadedTrailingSpace, "https://app.example.com/bcl"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			var order []string
			note := func(edge string) { order = append(order, edge) }

			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(confidentialCodeFlowClient(tc.loaded), nil).Once()
			datamocks.ExpectRunInTransaction(database, clientUpdateTx, note)
			expectTheRowUnderTheLock(database, confidentialCodeFlowClient(tc.underLock), note)

			rr := serveBackchannelLogoutSave(t, database, auditLogger, manageScopeClaim, backchannelLogoutBody(t, tc.loaded, true))

			assert.Equal(t, http.StatusBadRequest, rr.Code)
			code, description := decodeErrorEnvelope(t, rr)
			assert.Equal(t, "handler.client_backchannel_logout.uri_invalid_syntax", code)
			assert.Equal(t, wantDesc, description)
			assert.Equal(t, []string{"begin", "lock-manage", "acquire", "read", "rollback"}, order)
			database.AssertNotCalled(t, "SetClientBackchannelLogout", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// #1127 decision 16: keepBackchannelLogoutUri asks the auth server to keep the address it holds,
// resolved under the client's row lock so the administrative policy sees no change of address and a
// concurrently set URI is preserved rather than erased. Leaving backchannelLogoutUri out without
// keepBackchannelLogoutUri is still refused.
func TestHandleClientBackchannelLogoutPut_KeepURIFieldResolvesUnderRowLock(t *testing.T) {
	t.Run("manage-clients keeps URI resolved under row lock even when another admin set one concurrently", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		var order []string
		note := func(edge string) { order = append(order, edge) }

		// Initial read saw no URI; before the row lock, another administrator set one.
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(confidentialCodeFlowClient(""), nil).Once()
		expectOrdinaryClient(database)
		stub := datamocks.ExpectRunInTransaction(database, clientUpdateTx, note)
		expectTheRowUnderTheLock(database, confidentialCodeFlowClient("https://concurrent.example.com/bcl"), note)
		expectOrdinaryClientOn(database, clientUpdateTx)
		database.On("SetClientBackchannelLogout", mock.Anything, clientUpdateTx, int64(7), "https://concurrent.example.com/bcl", true).
			Run(func(mock.Arguments) { note("write") }).Return(nil).Once()
		expectTheAnswersLoads(database)
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientBackchannelLogout, mock.Anything).
			Run(func(mock.Arguments) { note("audit") }).Return().Once()

		body := `{"keepBackchannelLogoutUri":true,"backchannelLogoutSessionRequired":true}`
		rr := serveBackchannelLogoutSave(t, database, auditLogger, manageClientsScopeClaim, body)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		require.NoError(t, stub.BodyErr)
		assert.Equal(t, []string{"begin", "lock-manage", "acquire", "read", "write", "commit", "audit"}, order)

		var answer struct {
			Client map[string]any `json:"client"`
		}
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &answer))
		assert.Equal(t, "https://concurrent.example.com/bcl", answer.Client["backchannelLogoutUri"])
		assert.Equal(t, true, answer.Client["backchannelLogoutSessionRequired"])
		database.AssertExpectations(t)
	})

	t.Run("keepBackchannelLogoutUri preserves a stored rule-breaking URI byte for byte", func(t *testing.T) {
		const badSyntax = "https://app.example.com/bcl[bad]"
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(confidentialCodeFlowClient(badSyntax), nil).Once()
		expectOrdinaryClient(database)
		datamocks.ExpectRunInTransaction(database, clientUpdateTx)
		expectTheRowUnderTheLock(database, confidentialCodeFlowClient(badSyntax), func(string) {})
		expectOrdinaryClientOn(database, clientUpdateTx)
		database.On("SetClientBackchannelLogout", mock.Anything, clientUpdateTx, int64(7), badSyntax, true).Return(nil).Once()
		expectTheAnswersLoads(database)
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientBackchannelLogout, mock.Anything).Return().Once()

		body := `{"keepBackchannelLogoutUri":true,"backchannelLogoutSessionRequired":true}`
		rr := serveBackchannelLogoutSave(t, database, auditLogger, manageClientsScopeClaim, body)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		database.AssertExpectations(t)
	})

	t.Run("keepBackchannelLogoutUri ignores any backchannelLogoutUri sent beside it", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(confidentialCodeFlowClient("https://stored.example.com/bcl"), nil).Once()
		expectOrdinaryClient(database)
		datamocks.ExpectRunInTransaction(database, clientUpdateTx)
		expectTheRowUnderTheLock(database, confidentialCodeFlowClient("https://stored.example.com/bcl"), func(string) {})
		expectOrdinaryClientOn(database, clientUpdateTx)
		database.On("SetClientBackchannelLogout", mock.Anything, clientUpdateTx, int64(7), "https://stored.example.com/bcl", true).Return(nil).Once()
		expectTheAnswersLoads(database)
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientBackchannelLogout, mock.Anything).Return().Once()

		body := `{"keepBackchannelLogoutUri":true,"backchannelLogoutUri":"https://evil.example.com/bcl","backchannelLogoutSessionRequired":true}`
		rr := serveBackchannelLogoutSave(t, database, auditLogger, manageClientsScopeClaim, body)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		database.AssertExpectations(t)
	})

	t.Run("omitting backchannelLogoutUri without keepBackchannelLogoutUri is still refused", func(t *testing.T) {
		for _, body := range []string{
			`{"backchannelLogoutSessionRequired":true}`,
			`{"keepBackchannelLogoutUri":false,"backchannelLogoutSessionRequired":true}`,
		} {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(confidentialCodeFlowClient("https://stored.example.com/bcl"), nil).Once()

			rr := serveBackchannelLogoutSave(t, database, auditLogger, manageClientsScopeClaim, body)

			assert.Equal(t, http.StatusBadRequest, rr.Code, body)
			code, _ := decodeErrorEnvelope(t, rr)
			assert.Equal(t, "handler.client_backchannel_logout.uri_required", code, body)
			database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
		}
	})

	t.Run("keepBackchannelLogoutUri on a client with no sign-in flow and a stored URI is refused", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		noFlows := &record.Client{ID: 7, ClientIdentifier: "an-app", BackchannelLogoutURI: "https://stored.example.com/bcl"}
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(noFlows, nil).Once()

		body := `{"keepBackchannelLogoutUri":true,"backchannelLogoutSessionRequired":true}`
		rr := serveBackchannelLogoutSave(t, database, auditLogger, manageClientsScopeClaim, body)

		assert.Equal(t, http.StatusBadRequest, rr.Code)
		code, _ := decodeErrorEnvelope(t, rr)
		assert.Equal(t, "handler.client_backchannel_logout.no_sign_in_flow", code)
		database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
	})

	t.Run("keepBackchannelLogoutUri refused when client was made public under lock with an http URI", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(confidentialCodeFlowClient("http://app.internal:3000/bcl"), nil).Once()
		expectOrdinaryClient(database)
		datamocks.ExpectRunInTransaction(database, clientUpdateTx)
		madePublic := confidentialCodeFlowClient("http://app.internal:3000/bcl")
		madePublic.IsPublic = true
		expectTheRowUnderTheLock(database, madePublic, func(string) {})
		expectOrdinaryClientOn(database, clientUpdateTx)

		body := `{"keepBackchannelLogoutUri":true,"backchannelLogoutSessionRequired":true}`
		rr := serveBackchannelLogoutSave(t, database, auditLogger, manageClientsScopeClaim, body)

		assert.Equal(t, http.StatusBadRequest, rr.Code)
		code, _ := decodeErrorEnvelope(t, rr)
		assert.Equal(t, "handler.client_backchannel_logout.uri_http_public_client", code)
		database.AssertNotCalled(t, "SetClientBackchannelLogout", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})
}
