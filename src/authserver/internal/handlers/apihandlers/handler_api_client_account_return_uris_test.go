package apihandlers

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/audit"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
)

func accountReturnURIsBody(t *testing.T, wanted, expected []string) string {
	t.Helper()
	body, err := json.Marshal(api.UpdateClientAccountReturnURIsRequest{
		AccountReturnURIs: wanted, ExpectedAccountReturnURIs: expected,
	})
	require.NoError(t, err)
	return string(body)
}

func accountReturnURIsPutRequest(t *testing.T, id string, body string) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodPut, "/api/v1/admin/clients/"+id+"/account-return-uris", strings.NewReader(body))
	r = r.WithContext(reqctx.WithSettings(r.Context(), &record.Settings{}))
	r = setTokenContextWithClaims(r, map[string]interface{}{"scope": "authserver:manage", "sub": grantCaller})
	return withPathValue(r, "id", id)
}

func expectStoredAccountReturnURIs(database *datamocks.Database, rows ...record.AccountReturnURI) {
	expectAdministratorsLock(database, clientUpdateTx)
	database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).
		Return(codeFlowClient(), nil).Once()
	database.On("ClientLoadAccountReturnURIs", mock.Anything, clientUpdateTx, mock.Anything).
		Run(func(args mock.Arguments) {
			args.Get(2).(*record.Client).AccountReturnURIs = append([]record.AccountReturnURI(nil), rows...)
		}).Return(nil).Once()
}

func serveAccountReturnURIsSave(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, body string) *httptest.ResponseRecorder {
	t.Helper()
	rr := httptest.NewRecorder()
	HandleClientAccountReturnURIsPut(database, auditLogger).ServeHTTP(rr, accountReturnURIsPutRequest(t, "7", body))
	return rr
}

// The save replaces the Account return URIs list in one transaction, accepts custom mobile schemes
// and claimed-https URIs with query parameters, trims added entries, emits
// EventUpdatedAccountReturnURIs after commit, and returns the updated accountReturnURIs wire list.
func TestHandleClientAccountReturnURIsPut_SavesTheExactPlanInOneTransaction(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(codeFlowClient(), nil).Once()
	var order []string
	note := func(edge string) { order = append(order, edge) }
	stub := datamocks.ExpectRunInTransaction(database, clientUpdateTx, note)
	expectStoredAccountReturnURIs(database,
		record.AccountReturnURI{ID: 11, ClientID: 7, URI: "https://old.example.com/settings"},
		record.AccountReturnURI{ID: 12, ClientID: 7, URI: "https://keep.example.com/settings?tab=security"},
	)
	var deleted []int64
	database.On("DeleteAccountReturnURI", mock.Anything, clientUpdateTx, mock.Anything).
		Run(func(args mock.Arguments) {
			deleted = append(deleted, args.Get(2).(int64))
			order = append(order, "delete")
		}).Return(nil).Once()
	var created []string
	database.On("CreateAccountReturnURI", mock.Anything, clientUpdateTx, mock.Anything).
		Run(func(args mock.Arguments) {
			row := args.Get(2).(*record.AccountReturnURI)
			assert.Equal(t, int64(7), row.ClientID)
			created = append(created, row.URI)
			order = append(order, "insert")
		}).Return(nil).Twice()

	createdAt := time.Date(2026, 10, 31, 9, 0, 0, 0, time.UTC)
	database.On("ClientLoadRedirectURIs", mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil).Once()
	database.On("ClientLoadPostLogoutRedirectURIs", mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil).Once()
	database.On("ClientLoadAccountReturnURIs", mock.Anything, (*sql.Tx)(nil), mock.Anything).
		Run(func(args mock.Arguments) {
			args.Get(2).(*record.Client).AccountReturnURIs = []record.AccountReturnURI{
				{ID: 12, ClientID: 7, URI: "https://keep.example.com/settings?tab=security", CreatedAt: sql.NullTime{Time: createdAt, Valid: true}},
				{ID: 14, ClientID: 7, URI: "com.example.mobile:/account-done"},
				{ID: 15, ClientID: 7, URI: "https://app.example.com/account-done?status=ignored"},
			}
		}).Return(nil).Once()
	database.On("ClientLoadWebOrigins", mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil).Once()

	var details map[string]interface{}
	auditLogger.On("Log", mock.Anything, audit.EventUpdatedAccountReturnURIs, mock.Anything).
		Run(func(args mock.Arguments) {
			details = args.Get(2).(map[string]interface{})
			order = append(order, "audit")
		}).Return().Once()

	rr := serveAccountReturnURIsSave(t, database, auditLogger, accountReturnURIsBody(t,
		[]string{
			"https://keep.example.com/settings?tab=security",
			"  com.example.mobile:/account-done  ",
			"https://app.example.com/account-done?status=ignored",
		},
		[]string{"https://old.example.com/settings", "https://keep.example.com/settings?tab=security"},
	))

	assert.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	require.NoError(t, stub.BodyErr)
	assert.Equal(t, []int64{11}, deleted)
	assert.Equal(t, []string{
		"com.example.mobile:/account-done",
		"https://app.example.com/account-done?status=ignored",
	}, created)
	assert.Equal(t, []string{"begin", "delete", "insert", "insert", "commit", "audit"}, order)
	assert.Equal(t, map[string]interface{}{"client_id": int64(7), "logged_in_user": grantCaller}, details)

	var answer struct {
		Client map[string]json.RawMessage `json:"client"`
	}
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &answer))
	assert.JSONEq(t,
		`[{"id":12,"createdAt":"2026-10-31T09:00:00Z","uri":"https://keep.example.com/settings?tab=security","clientId":7,"problems":[]},`+
			`{"id":14,"createdAt":null,"uri":"com.example.mobile:/account-done","clientId":7,"problems":[]},`+
			`{"id":15,"createdAt":null,"uri":"https://app.example.com/account-done?status=ignored","clientId":7,"problems":[]}]`,
		string(answer.Client["accountReturnURIs"]))
	database.AssertExpectations(t)
}

func TestHandleClientAccountReturnURIsPut_RefusesStaleExpectedList(t *testing.T) {
	t.Run("stale expected list returns 409 CONCURRENT_UPDATE", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(codeFlowClient(), nil).Once()
		datamocks.ExpectRunInTransaction(database, clientUpdateTx)
		expectStoredAccountReturnURIs(database,
			record.AccountReturnURI{ID: 11, ClientID: 7, URI: "https://other.example.com/settings"},
		)

		rr := serveAccountReturnURIsSave(t, database, auditLogger, accountReturnURIsBody(t,
			[]string{"https://new.example.com/settings"},
			[]string{"https://stale.example.com/settings"},
		))

		require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
		assert.Equal(t, "CONCURRENT_UPDATE", errorCodeOf(t, rr))
		database.AssertNotCalled(t, "CreateAccountReturnURI", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "DeleteAccountReturnURI", mock.Anything, mock.Anything, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	for _, tc := range []struct {
		name string
		body string
	}{
		{
			name: "absent expectedAccountReturnURIs returns 400 VALIDATION_ERROR without transaction",
			body: `{"accountReturnURIs":["https://new.example.com/settings"]}`,
		},
		{
			name: "null expectedAccountReturnURIs returns 400 VALIDATION_ERROR without transaction",
			body: `{"accountReturnURIs":["https://new.example.com/settings"],"expectedAccountReturnURIs":null}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(codeFlowClient(), nil).Once()

			rr := serveAccountReturnURIsSave(t, database, auditLogger, tc.body)

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			assert.Equal(t, "VALIDATION_ERROR", errorCodeOf(t, rr))
			database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}

	t.Run("carried-back rule-breaking URI differing from exact stored URI returns 409 CONCURRENT_UPDATE", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(codeFlowClient(), nil).Once()
		datamocks.ExpectRunInTransaction(database, clientUpdateTx)
		expectStoredAccountReturnURIs(database,
			record.AccountReturnURI{ID: 11, ClientID: 7, URI: " https://app.example.com/settings[bad] "},
		)

		rr := serveAccountReturnURIsSave(t, database, auditLogger, accountReturnURIsBody(t,
			[]string{"https://app.example.com/settings[bad]"},
			[]string{"https://app.example.com/settings[bad]"},
		))

		require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
		assert.Equal(t, "CONCURRENT_UPDATE", errorCodeOf(t, rr))
		database.AssertNotCalled(t, "CreateAccountReturnURI", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "DeleteAccountReturnURI", mock.Anything, mock.Anything, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})
}

func TestHandleClientAccountReturnURIsPut_RequiresBrowserSignInFlow(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).
		Return(&record.Client{ID: 7, ClientCredentialsEnabled: true}, nil).Once()

	rr := serveAccountReturnURIsSave(t, database, auditLogger, accountReturnURIsBody(t,
		[]string{"https://app.example.com/settings"}, []string{},
	))

	assert.Equal(t, http.StatusBadRequest, rr.Code)
	assert.Contains(t, rr.Body.String(), "Account return URIs are used by clients that sign users in")
	database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
}

func TestHandleClientAccountReturnURIsPut_ValidationRefusals(t *testing.T) {
	cases := []struct {
		name string
		uris []string
		want string
	}{
		{name: "empty entry", uris: []string{"   "}, want: "Account return URI cannot be empty"},
		{name: "plain http off loopback", uris: []string{"http://app.example.com/settings"}, want: "must not use plain http"},
		{name: "fragment rejected", uris: []string{"https://app.example.com/settings#top"}, want: "must be an absolute URI"},
		{name: "userinfo rejected", uris: []string{"https://user:pass@app.example.com/settings"}, want: "must not carry a user name or password"},
		{name: "duplicate rejected", uris: []string{"https://app.example.com/settings", "https://app.example.com/settings"}, want: "Duplicate account return URIs"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(codeFlowClient(), nil).Once()

			rr := serveAccountReturnURIsSave(t, database, auditLogger, accountReturnURIsBody(t, tc.uris, []string{}))
			assert.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			assert.Contains(t, rr.Body.String(), tc.want)
			database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
		})
	}
}
