package apihandlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/inputvalidation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// The wire shape of one URI entry's problems as the admin API puts it on the wire (#712 decision 4).
// Decoded into raw JSON for problems so a test distinguishes an empty array [] from null or absent.
type wireURIProblem struct {
	Rule    string `json:"rule"`
	Message string `json:"message"`
}

type wireURIEntry struct {
	ID       int64           `json:"id"`
	URI      string          `json:"uri"`
	Problems json.RawMessage `json:"problems"`
}

type wireClientWithURIs struct {
	ID                           int64           `json:"id"`
	BackchannelLogoutURI         string          `json:"backchannelLogoutUri"`
	BackchannelLogoutURIProblems json.RawMessage `json:"backchannelLogoutUriProblems"`
	RedirectURIs                 []wireURIEntry  `json:"redirectURIs"`
	PostLogoutRedirectURIs       []wireURIEntry  `json:"postLogoutRedirectURIs"`
	AccountReturnURIs            []wireURIEntry  `json:"accountReturnURIs"`
}

func decodeWireProblems(t *testing.T, raw json.RawMessage) []wireURIProblem {
	t.Helper()
	require.NotEmpty(t, raw, "problems member must be present on every URI entry")
	require.NotEqual(t, "null", strings.TrimSpace(string(raw)), "problems must be a JSON array, never null")
	var problems []wireURIProblem
	require.NoError(t, json.Unmarshal(raw, &problems))
	return problems
}

func stubClientLists(database *datamocks.Database, redirectURIs []record.RedirectURI, postLogoutURIs []record.PostLogoutRedirectURI, accountReturnURIs ...record.AccountReturnURI) {
	database.On("ClientLoadRedirectURIs", mock.Anything, (*sql.Tx)(nil), mock.Anything).
		Run(func(args mock.Arguments) {
			args.Get(2).(*record.Client).RedirectURIs = redirectURIs
		}).Return(nil).Once()
	database.On("ClientLoadPostLogoutRedirectURIs", mock.Anything, (*sql.Tx)(nil), mock.Anything).
		Run(func(args mock.Arguments) {
			args.Get(2).(*record.Client).PostLogoutRedirectURIs = postLogoutURIs
		}).Return(nil).Once()
	database.On("ClientLoadAccountReturnURIs", mock.Anything, (*sql.Tx)(nil), mock.Anything).
		Run(func(args mock.Arguments) {
			args.Get(2).(*record.Client).AccountReturnURIs = accountReturnURIs
		}).Return(nil).Once()
	database.On("ClientLoadWebOrigins", mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil).Once()
}

// TestHandleClientGet_RedirectURIProblems pins the marker on GET /api/v1/admin/clients/{id}:
// older checks run first and yield [], rules are listed in check order, sign-out entries never
// hold reserved_query_parameter, and rows with userinfo omit the URI and password from every
// message (#712 decisions 4 and 19).
func TestHandleClientGet_RedirectURIProblems(t *testing.T) {
	database := datamocks.NewDatabase(t)
	client := &record.Client{ID: 7, ClientIdentifier: "web-app", AuthorizationCodeEnabled: true}
	database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(client, nil).Once()

	redirectURIs := []record.RedirectURI{
		{ID: 1, ClientID: 7, URI: "https://app.example/cb"},
		{ID: 2, ClientID: 7, URI: "https://app.example/cb[bad]?state=y"},
		{ID: 3, ClientID: 7, URI: "https://user:pw@app.example/cb[x]?state=y"},
		{ID: 4, ClientID: 7, URI: "http://user:pw@127.0.0.1/cb"},
		{ID: 5, ClientID: 7, URI: "http://user:pw@app.example/cb"},
		{ID: 6, ClientID: 7, URI: "http://user:pw@app.example/cb[x]?state=y"},
		{ID: 7, ClientID: 7, URI: "not a uri"},
		{ID: 8, ClientID: 7, URI: "https://app.example/cb#frag"},
		{ID: 9, ClientID: 7, URI: "http://[0:0:0:0:0:0:0:1]/cb[x]?%73tate=1"},
		{ID: 16, ClientID: 7, URI: "https://:443/return[bad]?state=y"},
	}
	postLogoutURIs := []record.PostLogoutRedirectURI{
		{ID: 10, ClientID: 7, URI: "https://app.example/bye"},
		{ID: 11, ClientID: 7, URI: "https://app.example/bye?state=fixed"},
		{ID: 12, ClientID: 7, URI: "https://app.example/bye[bad]?state=fixed"},
		{ID: 13, ClientID: 7, URI: "https://user:pw@app.example/bye[x]?state=y"},
		{ID: 14, ClientID: 7, URI: "http://user:pw@app.example/bye"},
		{ID: 15, ClientID: 7, URI: "https://app.example/bye#frag"},
		{ID: 17, ClientID: 7, URI: "https://:443/return[bad]"},
	}
	accountReturnURIs := []record.AccountReturnURI{
		{ID: 18, ClientID: 7, URI: "https://user:pw@app.example/settings[x]"},
		{ID: 19, ClientID: 7, URI: "https://app.example/settings?state=ok"},
	}
	stubClientLists(database, redirectURIs, postLogoutURIs, accountReturnURIs...)

	rr := httptest.NewRecorder()
	req := clientRefusalRequest(http.MethodGet, "/api/v1/admin/clients/7", "", "")
	HandleClientGet(database).ServeHTTP(rr, req)
	require.Equal(t, http.StatusOK, rr.Code)

	var body struct {
		Client wireClientWithURIs `json:"client"`
	}
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
	require.Len(t, body.Client.RedirectURIs, len(redirectURIs))
	require.Len(t, body.Client.PostLogoutRedirectURIs, len(postLogoutURIs))
	require.Len(t, body.Client.AccountReturnURIs, len(accountReturnURIs))

	// Redirect URIs
	assert.Equal(t, []wireURIProblem{}, decodeWireProblems(t, body.Client.RedirectURIs[0].Problems), "fine URI has []")
	assert.Equal(t, []wireURIProblem{
		{
			Rule:    "invalid_syntax",
			Message: "Redirect URI must be valid RFC 3986 syntax (percent-encode spaces, non-ASCII characters and brackets outside an IPv6 address): https://app.example/cb[bad]?state=y",
		},
		{
			Rule:    "reserved_query_parameter",
			Message: "Redirect URI must not use the reserved query parameter state (code, state, error, error_description and iss are reserved for authorization responses): https://app.example/cb[bad]?state=y",
		},
	}, decodeWireProblems(t, body.Client.RedirectURIs[1].Problems), "two rules listed in check order with URI")

	allThree := decodeWireProblems(t, body.Client.RedirectURIs[2].Problems)
	assert.Equal(t, []wireURIProblem{
		{
			Rule:    "userinfo",
			Message: "An http or https redirect URI must not carry a user name or password.",
		},
		{
			Rule:    "invalid_syntax",
			Message: "Redirect URI must be valid RFC 3986 syntax (percent-encode spaces, non-ASCII characters and brackets outside an IPv6 address).",
		},
		{
			Rule:    "reserved_query_parameter",
			Message: "Redirect URI must not use the reserved query parameter state (code, state, error, error_description and iss are reserved for authorization responses).",
		},
	}, allThree, "userinfo row lists all three rules without repeating the URI or password")
	for _, p := range allThree {
		assert.NotContains(t, p.Message, "user:pw")
		assert.NotContains(t, p.Message, "app.example")
	}

	assert.Equal(t, []wireURIProblem{
		{
			Rule:    "userinfo",
			Message: "An http or https redirect URI must not carry a user name or password.",
		},
	}, decodeWireProblems(t, body.Client.RedirectURIs[3].Problems), "loopback plain-http with userinfo passes older checks and reports userinfo")

	assert.Equal(t, []wireURIProblem{}, decodeWireProblems(t, body.Client.RedirectURIs[4].Problems), "plain http off loopback with userinfo is refused by older check and gets []")
	assert.Equal(t, []wireURIProblem{}, decodeWireProblems(t, body.Client.RedirectURIs[5].Problems), "plain http off loopback breaking all rules still gets []")
	assert.Equal(t, []wireURIProblem{}, decodeWireProblems(t, body.Client.RedirectURIs[6].Problems), "unparseable URI gets []")
	assert.Equal(t, []wireURIProblem{}, decodeWireProblems(t, body.Client.RedirectURIs[7].Problems), "non-absolute URI (fragment) gets []")
	assert.Equal(t, []wireURIProblem{
		{
			Rule:    "invalid_syntax",
			Message: "Redirect URI must be valid RFC 3986 syntax (percent-encode spaces, non-ASCII characters and brackets outside an IPv6 address): http://[0:0:0:0:0:0:0:1]/cb[x]?%73tate=1",
		},
		{
			Rule:    "reserved_query_parameter",
			Message: "Redirect URI must not use the reserved query parameter state (code, state, error, error_description and iss are reserved for authorization responses): http://[0:0:0:0:0:0:0:1]/cb[x]?%73tate=1",
		},
	}, decodeWireProblems(t, body.Client.RedirectURIs[8].Problems), "long IPv6 loopback passes plain-http check and percent-decoded reserved param is reported")
	assert.Equal(t, []wireURIProblem{}, decodeWireProblems(t, body.Client.RedirectURIs[9].Problems), "port-only https URI fails existing host requirement and gets no marker")

	// Sign-out redirect URIs
	assert.Equal(t, []wireURIProblem{}, decodeWireProblems(t, body.Client.PostLogoutRedirectURIs[0].Problems), "fine sign-out URI has []")
	assert.Equal(t, []wireURIProblem{}, decodeWireProblems(t, body.Client.PostLogoutRedirectURIs[1].Problems), "sign-out URI with state query param is fine")
	assert.Equal(t, []wireURIProblem{
		{
			Rule:    "invalid_syntax",
			Message: "Sign-out redirect URI must be valid RFC 3986 syntax (percent-encode spaces, non-ASCII characters and brackets outside an IPv6 address): https://app.example/bye[bad]?state=fixed",
		},
	}, decodeWireProblems(t, body.Client.PostLogoutRedirectURIs[2].Problems), "sign-out URI with bad syntax and state reports only invalid_syntax")

	signOutTwo := decodeWireProblems(t, body.Client.PostLogoutRedirectURIs[3].Problems)
	assert.Equal(t, []wireURIProblem{
		{
			Rule:    "userinfo",
			Message: "An http or https sign-out redirect URI must not carry a user name or password.",
		},
		{
			Rule:    "invalid_syntax",
			Message: "Sign-out redirect URI must be valid RFC 3986 syntax (percent-encode spaces, non-ASCII characters and brackets outside an IPv6 address).",
		},
	}, signOutTwo, "sign-out userinfo row omits URI and password and never reports reserved_query_parameter")
	for _, p := range signOutTwo {
		assert.NotContains(t, p.Message, "user:pw")
		assert.NotContains(t, p.Message, "app.example")
	}

	assert.Equal(t, []wireURIProblem{}, decodeWireProblems(t, body.Client.PostLogoutRedirectURIs[4].Problems), "sign-out plain http off loopback gets []")
	assert.Equal(t, []wireURIProblem{}, decodeWireProblems(t, body.Client.PostLogoutRedirectURIs[5].Problems), "sign-out non-absolute URI gets []")
	assert.Equal(t, []wireURIProblem{}, decodeWireProblems(t, body.Client.PostLogoutRedirectURIs[6].Problems), "sign-out port-only https URI fails existing host requirement and gets no marker")

	// Account return URIs
	accountReturnTwo := decodeWireProblems(t, body.Client.AccountReturnURIs[0].Problems)
	assert.Equal(t, []wireURIProblem{
		{
			Rule:    "userinfo",
			Message: "An http or https account return URI must not carry a user name or password.",
		},
		{
			Rule:    "invalid_syntax",
			Message: "Account return URI must be valid RFC 3986 syntax (percent-encode spaces, non-ASCII characters and brackets outside an IPv6 address).",
		},
	}, accountReturnTwo, "account return userinfo row uses account-return-specific no-URI messages without echoing credentials or URI")
	for _, p := range accountReturnTwo {
		assert.NotContains(t, p.Message, "user:pw")
		assert.NotContains(t, p.Message, "pw")
		assert.NotContains(t, p.Message, "app.example")
		assert.NotContains(t, p.Message, "settings[x]")
	}
	assert.Equal(t, []wireURIProblem{}, decodeWireProblems(t, body.Client.AccountReturnURIs[1].Problems), "account return URI with state query param has []")
}

// TestHandleClientGet_RedirectURIProblemsInRequestLanguage verifies that problem messages follow
// the request's language for both regular rows and userinfo rows, across both lists.
func TestHandleClientGet_RedirectURIProblemsInRequestLanguage(t *testing.T) {
	database := datamocks.NewDatabase(t)
	client := &record.Client{ID: 7, ClientIdentifier: "web-app", AuthorizationCodeEnabled: true}
	database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(client, nil).Once()

	stubClientLists(
		database,
		[]record.RedirectURI{
			{ID: 1, ClientID: 7, URI: "https://app.example/cb[bad]?state=y"},
			{ID: 2, ClientID: 7, URI: "https://user:pw@app.example/cb[x]?state=y"},
		},
		[]record.PostLogoutRedirectURI{
			{ID: 3, ClientID: 7, URI: "https://app.example/bye[bad]"},
			{ID: 4, ClientID: 7, URI: "https://user:pw@app.example/bye[x]"},
		},
	)

	rr := httptest.NewRecorder()
	req := clientRefusalRequest(http.MethodGet, "/api/v1/admin/clients/7", "", "pt-BR")
	HandleClientGet(database).ServeHTTP(rr, req)
	require.Equal(t, http.StatusOK, rr.Code)

	var body struct {
		Client wireClientWithURIs `json:"client"`
	}
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
	require.Len(t, body.Client.RedirectURIs, 2)
	require.Len(t, body.Client.PostLogoutRedirectURIs, 2)

	assert.Equal(t, []wireURIProblem{
		{
			Rule:    "invalid_syntax",
			Message: "A redirect URI precisa seguir a sintaxe da RFC 3986 (codifique por porcentagem espaços, caracteres não ASCII e colchetes fora de um endereço IPv6): https://app.example/cb[bad]?state=y",
		},
		{
			Rule:    "reserved_query_parameter",
			Message: "A redirect URI não pode usar o parâmetro de consulta reservado state (code, state, error, error_description e iss são reservados para respostas de autorização): https://app.example/cb[bad]?state=y",
		},
	}, decodeWireProblems(t, body.Client.RedirectURIs[0].Problems))

	assert.Equal(t, []wireURIProblem{
		{
			Rule:    "userinfo",
			Message: "Uma redirect URI http ou https não pode conter nome de usuário nem senha.",
		},
		{
			Rule:    "invalid_syntax",
			Message: "A redirect URI precisa seguir a sintaxe da RFC 3986 (codifique por porcentagem espaços, caracteres não ASCII e colchetes fora de um endereço IPv6).",
		},
		{
			Rule:    "reserved_query_parameter",
			Message: "A redirect URI não pode usar o parâmetro de consulta reservado state (code, state, error, error_description e iss são reservados para respostas de autorização).",
		},
	}, decodeWireProblems(t, body.Client.RedirectURIs[1].Problems))

	assert.Equal(t, []wireURIProblem{
		{
			Rule:    "invalid_syntax",
			Message: "A redirect URI de saída precisa seguir a sintaxe da RFC 3986 (codifique por porcentagem espaços, caracteres não ASCII e colchetes fora de um endereço IPv6): https://app.example/bye[bad]",
		},
	}, decodeWireProblems(t, body.Client.PostLogoutRedirectURIs[0].Problems))

	assert.Equal(t, []wireURIProblem{
		{
			Rule:    "userinfo",
			Message: "Uma redirect URI de saída http ou https não pode conter nome de usuário nem senha.",
		},
		{
			Rule:    "invalid_syntax",
			Message: "A redirect URI de saída precisa seguir a sintaxe da RFC 3986 (codifique por porcentagem espaços, caracteres não ASCII e colchetes fora de um endereço IPv6).",
		},
	}, decodeWireProblems(t, body.Client.PostLogoutRedirectURIs[1].Problems))
}

// TestHandleClientsGet_IncludesURIProblemsInCallerLanguage pins that the list of clients carries
// the same problems member on every client's redirect and sign-out redirect URI entries (#712 decision 4).
func TestHandleClientsGet_IncludesURIProblemsInCallerLanguage(t *testing.T) {
	database := datamocks.NewDatabase(t)
	clients := []record.Client{
		{ID: 1, ClientIdentifier: "clean-app"},
		{ID: 2, ClientIdentifier: "legacy-app"},
	}
	database.On("GetAllClients", mock.Anything, (*sql.Tx)(nil)).Return(clients, nil).Once()

	database.On("ClientLoadRedirectURIs", mock.Anything, (*sql.Tx)(nil), mock.MatchedBy(func(c *record.Client) bool { return c.ID == 1 })).
		Run(func(args mock.Arguments) {
			args.Get(2).(*record.Client).RedirectURIs = []record.RedirectURI{{ID: 10, ClientID: 1, URI: "https://clean.example/cb"}}
		}).Return(nil).Once()
	database.On("ClientLoadPostLogoutRedirectURIs", mock.Anything, (*sql.Tx)(nil), mock.MatchedBy(func(c *record.Client) bool { return c.ID == 1 })).
		Run(func(args mock.Arguments) {
			args.Get(2).(*record.Client).PostLogoutRedirectURIs = []record.PostLogoutRedirectURI{}
		}).Return(nil).Once()
	database.On("ClientLoadAccountReturnURIs", mock.Anything, (*sql.Tx)(nil), mock.MatchedBy(func(c *record.Client) bool { return c.ID == 1 })).Return(nil).Once()
	database.On("ClientLoadWebOrigins", mock.Anything, (*sql.Tx)(nil), mock.MatchedBy(func(c *record.Client) bool { return c.ID == 1 })).Return(nil).Once()

	database.On("ClientLoadRedirectURIs", mock.Anything, (*sql.Tx)(nil), mock.MatchedBy(func(c *record.Client) bool { return c.ID == 2 })).
		Run(func(args mock.Arguments) {
			args.Get(2).(*record.Client).RedirectURIs = []record.RedirectURI{{ID: 20, ClientID: 2, URI: "https://legacy.example/cb?code=1"}}
		}).Return(nil).Once()
	database.On("ClientLoadPostLogoutRedirectURIs", mock.Anything, (*sql.Tx)(nil), mock.MatchedBy(func(c *record.Client) bool { return c.ID == 2 })).
		Run(func(args mock.Arguments) {
			args.Get(2).(*record.Client).PostLogoutRedirectURIs = []record.PostLogoutRedirectURI{{ID: 21, ClientID: 2, URI: "https://user:pw@legacy.example/bye"}}
		}).Return(nil).Once()
	database.On("ClientLoadAccountReturnURIs", mock.Anything, (*sql.Tx)(nil), mock.MatchedBy(func(c *record.Client) bool { return c.ID == 2 })).Return(nil).Once()
	database.On("ClientLoadWebOrigins", mock.Anything, (*sql.Tx)(nil), mock.MatchedBy(func(c *record.Client) bool { return c.ID == 2 })).Return(nil).Once()

	rr := httptest.NewRecorder()
	req := inRequestLanguage(httptest.NewRequest(http.MethodGet, "/api/v1/admin/clients", nil), "pt-BR")
	HandleClientsGet(database).ServeHTTP(rr, req)
	require.Equal(t, http.StatusOK, rr.Code)

	var body struct {
		Clients []wireClientWithURIs `json:"clients"`
	}
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
	require.Len(t, body.Clients, 2)

	require.Len(t, body.Clients[0].RedirectURIs, 1)
	assert.Equal(t, []wireURIProblem{}, decodeWireProblems(t, body.Clients[0].RedirectURIs[0].Problems))

	require.Len(t, body.Clients[1].RedirectURIs, 1)
	assert.Equal(t, []wireURIProblem{
		{
			Rule:    "reserved_query_parameter",
			Message: "A redirect URI não pode usar o parâmetro de consulta reservado code (code, state, error, error_description e iss são reservados para respostas de autorização): https://legacy.example/cb?code=1",
		},
	}, decodeWireProblems(t, body.Clients[1].RedirectURIs[0].Problems))

	require.Len(t, body.Clients[1].PostLogoutRedirectURIs, 1)
	assert.Equal(t, []wireURIProblem{
		{
			Rule:    "userinfo",
			Message: "Uma redirect URI de saída http ou https não pode conter nome de usuário nem senha.",
		},
	}, decodeWireProblems(t, body.Clients[1].PostLogoutRedirectURIs[0].Problems))
}

// TestHandleClientUpdates_ReturnURIProblemsInCallerLanguage verifies that write endpoints that
// return a client with its lists (such as the settings save) also compute problems in the request's
// language.
func TestHandleClientUpdates_ReturnURIProblemsInCallerLanguage(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	stored := &record.Client{ID: 7, ClientIdentifier: "web-app", AuthorizationCodeEnabled: true}
	database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(stored, nil).Once()
	datamocks.ExpectRunInTransaction(database, clientUpdateTx)
	expectAdministratorsLock(database, clientUpdateTx)
	database.On("AcquireClientRow", mock.Anything, clientUpdateTx, int64(7)).Return(nil).Once()
	database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).Return(&record.Client{ID: 7, ClientIdentifier: "web-app", AuthorizationCodeEnabled: true}, nil).Once()
	database.On("UpdateClient", mock.Anything, clientUpdateTx, mock.Anything).Return(nil).Once()
	database.On("SetClientIdentifier", mock.Anything, clientUpdateTx, int64(7), "web-app").Return(false, nil).Once()
	auditLogger.On("Log", mock.Anything, mock.Anything, mock.Anything).Return().Once()

	stubClientLists(
		database,
		[]record.RedirectURI{{ID: 1, ClientID: 7, URI: "https://app.example/cb[bad]"}},
		[]record.PostLogoutRedirectURI{{ID: 2, ClientID: 7, URI: "https://app.example/bye"}},
	)

	req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/clients/7", strings.NewReader(withExpectedClientSettingsJSON(`{"clientIdentifier":"web-app"}`, stored)))
	req = req.WithContext(reqctx.WithSettings(context.Background(), &record.Settings{}))
	req = setTokenContextWithClaims(req, map[string]interface{}{"scope": "authserver:manage"})
	req = inRequestLanguage(withPathValue(req, "id", "7"), "pt-BR")

	rr := httptest.NewRecorder()
	HandleClientUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)
	require.Equal(t, http.StatusOK, rr.Code)

	var body struct {
		Client wireClientWithURIs `json:"client"`
	}
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
	require.Len(t, body.Client.RedirectURIs, 1)
	assert.Equal(t, []wireURIProblem{
		{
			Rule:    "invalid_syntax",
			Message: "A redirect URI precisa seguir a sintaxe da RFC 3986 (codifique por porcentagem espaços, caracteres não ASCII e colchetes fora de um endereço IPv6): https://app.example/cb[bad]",
		},
	}, decodeWireProblems(t, body.Client.RedirectURIs[0].Problems))
	require.Len(t, body.Client.PostLogoutRedirectURIs, 1)
	assert.Equal(t, []wireURIProblem{}, decodeWireProblems(t, body.Client.PostLogoutRedirectURIs[0].Problems))
	assert.Equal(t, []wireURIProblem{}, decodeWireProblems(t, body.Client.BackchannelLogoutURIProblems))
}

// TestHandleClientGet_BackchannelLogoutURIProblems pins backchannelLogoutUriProblems on
// GET /api/v1/admin/clients/{id}: always present ([] when absent, valid, or refused by an older
// rule), reports invalid_syntax with no URI in the message, and follows the caller's language
// (#712 decision 10).
func TestHandleClientGet_BackchannelLogoutURIProblems(t *testing.T) {
	const (
		englishMsg    = "Back-channel logout URI must be valid RFC 3986 syntax (percent-encode spaces, non-ASCII characters and brackets outside an IPv6 address)."
		portugueseMsg = "A back-channel logout URI precisa seguir a sintaxe da RFC 3986 (codifique por porcentagem espaços, caracteres não ASCII e colchetes fora de um endereço IPv6)."
	)

	cases := []struct {
		name     string
		client   *record.Client
		lang     string
		expected []wireURIProblem
	}{
		{
			name:     "no URI",
			client:   &record.Client{ID: 7, ClientIdentifier: "web-app", AuthorizationCodeEnabled: true},
			expected: []wireURIProblem{},
		},
		{
			name:     "valid https URI",
			client:   &record.Client{ID: 7, ClientIdentifier: "web-app", AuthorizationCodeEnabled: true, BackchannelLogoutURI: "https://app.example/bcl"},
			expected: []wireURIProblem{},
		},
		{
			name:     "valid http URI on confidential non-DCR client",
			client:   &record.Client{ID: 7, ClientIdentifier: "web-app", AuthorizationCodeEnabled: true, BackchannelLogoutURI: "http://app.internal/bcl"},
			expected: []wireURIProblem{},
		},
		{
			name:   "brackets in path reports invalid_syntax without repeating URI",
			client: &record.Client{ID: 7, ClientIdentifier: "web-app", AuthorizationCodeEnabled: true, BackchannelLogoutURI: "https://app.example/bcl[bad]"},
			expected: []wireURIProblem{
				{Rule: "invalid_syntax", Message: englishMsg},
			},
		},
		{
			name:   "trailing U+00A0 reports invalid_syntax",
			client: &record.Client{ID: 7, ClientIdentifier: "web-app", AuthorizationCodeEnabled: true, BackchannelLogoutURI: "https://app.example/bcl\u00a0"},
			expected: []wireURIProblem{
				{Rule: "invalid_syntax", Message: englishMsg},
			},
		},
		{
			name:   "http URI with brackets on confidential non-DCR client reports invalid_syntax",
			client: &record.Client{ID: 7, ClientIdentifier: "web-app", AuthorizationCodeEnabled: true, BackchannelLogoutURI: "http://app.internal/bcl[bad]"},
			expected: []wireURIProblem{
				{Rule: "invalid_syntax", Message: englishMsg},
			},
		},
		{
			name:   "localized in caller language",
			client: &record.Client{ID: 7, ClientIdentifier: "web-app", AuthorizationCodeEnabled: true, BackchannelLogoutURI: "https://app.example/bcl[bad]"},
			lang:   "pt-BR",
			expected: []wireURIProblem{
				{Rule: "invalid_syntax", Message: portugueseMsg},
			},
		},
		{
			name:     "plain http on public client is refused by older rule and gets []",
			client:   &record.Client{ID: 7, ClientIdentifier: "web-app", IsPublic: true, AuthorizationCodeEnabled: true, BackchannelLogoutURI: "http://app.internal/bcl[bad]"},
			expected: []wireURIProblem{},
		},
		{
			name:     "plain http on self-registered client is refused by older rule and gets []",
			client:   &record.Client{ID: 7, ClientIdentifier: "web-app", CreatedViaDCR: true, AuthorizationCodeEnabled: true, BackchannelLogoutURI: "http://app.internal/bcl[bad]"},
			expected: []wireURIProblem{},
		},
		{
			name:     "userinfo is refused by older rule and gets []",
			client:   &record.Client{ID: 7, ClientIdentifier: "web-app", AuthorizationCodeEnabled: true, BackchannelLogoutURI: "https://user:pw@app.example/bcl[bad]"},
			expected: []wireURIProblem{},
		},
		{
			name:     "fragment is refused by older rule and gets []",
			client:   &record.Client{ID: 7, ClientIdentifier: "web-app", AuthorizationCodeEnabled: true, BackchannelLogoutURI: "https://app.example/bcl#frag"},
			expected: []wireURIProblem{},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(tc.client, nil).Once()
			stubClientLists(database, []record.RedirectURI{}, []record.PostLogoutRedirectURI{})

			rr := httptest.NewRecorder()
			req := clientRefusalRequest(http.MethodGet, "/api/v1/admin/clients/7", "", tc.lang)
			HandleClientGet(database).ServeHTTP(rr, req)
			require.Equal(t, http.StatusOK, rr.Code)

			var body struct {
				Client wireClientWithURIs `json:"client"`
			}
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
			problems := decodeWireProblems(t, body.Client.BackchannelLogoutURIProblems)
			assert.Equal(t, tc.expected, problems)
			for _, p := range problems {
				assert.NotContains(t, p.Message, tc.client.BackchannelLogoutURI)
				assert.NotContains(t, p.Message, "app.example")
				assert.NotContains(t, p.Message, "app.internal")
			}
		})
	}
}

// TestHandleClientsGet_IncludesBackchannelLogoutURIProblems pins that the list of clients carries
// backchannelLogoutUriProblems on every client in the caller's language (#712 decision 10).
func TestHandleClientsGet_IncludesBackchannelLogoutURIProblems(t *testing.T) {
	database := datamocks.NewDatabase(t)
	clients := []record.Client{
		{ID: 1, ClientIdentifier: "clean-app", BackchannelLogoutURI: "https://clean.example/bcl"},
		{ID: 2, ClientIdentifier: "legacy-app", BackchannelLogoutURI: "https://legacy.example/bcl[bad]"},
	}
	database.On("GetAllClients", mock.Anything, (*sql.Tx)(nil)).Return(clients, nil).Once()
	for _, id := range []int64{1, 2} {
		clientID := id
		database.On("ClientLoadRedirectURIs", mock.Anything, (*sql.Tx)(nil), mock.MatchedBy(func(c *record.Client) bool { return c.ID == clientID })).Return(nil).Once()
		database.On("ClientLoadPostLogoutRedirectURIs", mock.Anything, (*sql.Tx)(nil), mock.MatchedBy(func(c *record.Client) bool { return c.ID == clientID })).Return(nil).Once()
		database.On("ClientLoadAccountReturnURIs", mock.Anything, (*sql.Tx)(nil), mock.MatchedBy(func(c *record.Client) bool { return c.ID == clientID })).Return(nil).Once()
		database.On("ClientLoadWebOrigins", mock.Anything, (*sql.Tx)(nil), mock.MatchedBy(func(c *record.Client) bool { return c.ID == clientID })).Return(nil).Once()
	}

	rr := httptest.NewRecorder()
	req := inRequestLanguage(httptest.NewRequest(http.MethodGet, "/api/v1/admin/clients", nil), "pt-BR")
	HandleClientsGet(database).ServeHTTP(rr, req)
	require.Equal(t, http.StatusOK, rr.Code)

	var body struct {
		Clients []wireClientWithURIs `json:"clients"`
	}
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
	require.Len(t, body.Clients, 2)

	assert.Equal(t, []wireURIProblem{}, decodeWireProblems(t, body.Clients[0].BackchannelLogoutURIProblems))
	assert.Equal(t, []wireURIProblem{
		{
			Rule:    "invalid_syntax",
			Message: "A back-channel logout URI precisa seguir a sintaxe da RFC 3986 (codifique por porcentagem espaços, caracteres não ASCII e colchetes fora de um endereço IPv6).",
		},
	}, decodeWireProblems(t, body.Clients[1].BackchannelLogoutURIProblems))
}
