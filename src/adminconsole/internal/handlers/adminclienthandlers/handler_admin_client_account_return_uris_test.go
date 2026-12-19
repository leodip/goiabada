package adminclienthandlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/core/api"
)

// stubAccountReturnListAPI implements the Account return URIs page's port, and nothing beyond it,
// so a call the port does not name does not compile.
type stubAccountReturnListAPI struct {
	updateErr    error
	client       *api.ClientResponse
	settings     *api.SettingsGeneralResponse
	sent         *api.UpdateClientAccountReturnURIsRequest
	sentClientID int64
}

func (s *stubAccountReturnListAPI) UpdateClientAccountReturnURIs(_ context.Context, _ string, clientID int64,
	request *api.UpdateClientAccountReturnURIsRequest) (*api.ClientResponse, error) {
	s.sent = request
	s.sentClientID = clientID
	return nil, s.updateErr
}

func (s *stubAccountReturnListAPI) GetClient(_ context.Context, _ string, _ int64) (*api.GetClientResponse, error) {
	if s.client == nil {
		return nil, nil
	}
	var global api.ClientGlobalSettingsResponse
	if s.settings != nil {
		global.ImplicitFlowEnabled = s.settings.ImplicitFlowEnabled
		global.PKCERequired = s.settings.PKCERequired
		global.ResourceOwnerPasswordCredentialsEnabled = s.settings.ResourceOwnerPasswordCredentialsEnabled
	}
	return &api.GetClientResponse{
		Client:         *s.client,
		GlobalSettings: global,
		CallerCan:      api.ClientCallerCanResponse{Change: true},
	}, nil
}

func accountReturnListBind(t *testing.T, apiClient *stubAccountReturnListAPI) reflect.Value {
	t.Helper()
	httpHelper := &stubHTTPHelper{}
	req := handlertest.Request(http.MethodGet, "/admin/clients/7/account-return-uris",
		handlertest.WithAccessToken(),
		handlertest.WithPathValue("clientId", "7"),
	)
	HandleAccountReturnURIsGet(httpHelper, newTestSessionStore(), apiClient).ServeHTTP(httptest.NewRecorder(), req)

	require.NoError(t, httpHelper.err)
	require.NotNil(t, httpHelper.bind, "the handler rendered nothing")
	return reflect.ValueOf(httpHelper.bind["client"])
}

func TestHandleAccountReturnURIsGet_ListsOnlyAccountReturnURIs(t *testing.T) {
	client := accountReturnListBind(t, &stubAccountReturnListAPI{
		client: &api.ClientResponse{
			ID:                       7,
			ClientIdentifier:         "a-web-app",
			AuthorizationCodeEnabled: true,
			RedirectURIs: []api.RedirectURIResponse{
				{ID: 1, URI: "https://app.example.com/callback"},
			},
			PostLogoutRedirectURIs: []api.PostLogoutRedirectURIResponse{
				{ID: 2, URI: "https://app.example.com/signed-out"},
			},
			AccountReturnURIs: []api.AccountReturnURIResponse{
				{ID: 4, URI: "https://app.example.com/settings"},
				{ID: 3, URI: "https://app.example.com/account?tab=profile"},
			},
		},
		settings: &api.SettingsGeneralResponse{},
	})

	field := client.FieldByName("AccountReturnURIs")
	require.True(t, field.IsValid(), "the bind carries no AccountReturnURIs")
	assert.Equal(t, []RedirectURIRow{
		{URI: "https://app.example.com/account?tab=profile"},
		{URI: "https://app.example.com/settings"},
	}, field.Interface())
	assert.Equal(t, int64(7), client.FieldByName("ClientID").Int())
	assert.Equal(t, "a-web-app", client.FieldByName("ClientIdentifier").String())
}

func TestHandleAccountReturnURIsGet_ResolvesRedirectFlows(t *testing.T) {
	testCases := []struct {
		name           string
		authCode       bool
		clientImplicit *bool
		globalImplicit bool
		wantCanManage  bool
	}{
		{name: "the authorization code flow", authCode: true, wantCanManage: true},
		{name: "implicit switched on for the client, global off", clientImplicit: boolPtr(true), wantCanManage: true},
		{name: "implicit inherited from a global that is on", globalImplicit: true, wantCanManage: true},
		{name: "implicit switched off over a global that is on", clientImplicit: boolPtr(false), globalImplicit: true, wantCanManage: false},
		{name: "neither redirect-based flow", wantCanManage: false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			client := accountReturnListBind(t, &stubAccountReturnListAPI{
				client: &api.ClientResponse{
					ID:                       7,
					ClientIdentifier:         "an-app",
					AuthorizationCodeEnabled: tc.authCode,
					ImplicitGrantEnabled:     tc.clientImplicit,
				},
				settings: &api.SettingsGeneralResponse{ImplicitFlowEnabled: tc.globalImplicit},
			})

			field := client.FieldByName("CanManageAccountReturnURIs")
			require.True(t, field.IsValid(), "the bind carries no CanManageAccountReturnURIs")
			assert.Equal(t, tc.wantCanManage, field.Bool())
		})
	}
}

func TestHandleAccountReturnURIsPost_SendsTheLoadedList(t *testing.T) {
	testCases := []struct {
		name         string
		body         string
		wantWanted   []string
		wantExpected []string
		wantWire     string
	}{
		{
			name:         "the loaded list passes through beside the wanted one",
			body:         `{"clientId":9,"accountReturnURIs":["https://a.example/settings","myapp:/account-done"],"expectedAccountReturnURIs":["https://a.example/settings"]}`,
			wantWanted:   []string{"https://a.example/settings", "myapp:/account-done"},
			wantExpected: []string{"https://a.example/settings"},
			wantWire:     `{"accountReturnURIs":["https://a.example/settings","myapp:/account-done"],"expectedAccountReturnURIs":["https://a.example/settings"]}`,
		},
		{
			name:         "an empty loaded list stays an empty list",
			body:         `{"clientId":9,"accountReturnURIs":["https://a.example/settings"],"expectedAccountReturnURIs":[]}`,
			wantWanted:   []string{"https://a.example/settings"},
			wantExpected: []string{},
			wantWire:     `{"accountReturnURIs":["https://a.example/settings"],"expectedAccountReturnURIs":[]}`,
		},
		{
			name:         "an absent loaded list stays absent",
			body:         `{"clientId":9,"accountReturnURIs":["https://a.example/settings"]}`,
			wantWanted:   []string{"https://a.example/settings"},
			wantExpected: nil,
			wantWire:     `{"accountReturnURIs":["https://a.example/settings"],"expectedAccountReturnURIs":null}`,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			req := handlertest.Request(http.MethodPost, "/admin/clients/9/account-return-uris",
				handlertest.WithAccessToken(),
				handlertest.WithBody(bytes.NewBufferString(tc.body)),
			)
			stub := &stubAccountReturnListAPI{updateErr: &apiclient.APIError{Code: "VALIDATION_ERROR", Message: "refused", StatusCode: http.StatusBadRequest}}
			HandleAccountReturnURIsPost(render.New(nil, nil), nil, stub, nil, "").ServeHTTP(httptest.NewRecorder(), req)

			require.NotNil(t, stub.sent, "the handler sent nothing")
			assert.Equal(t, int64(9), stub.sentClientID)
			assert.Equal(t, tc.wantWanted, stub.sent.AccountReturnURIs)
			assert.Equal(t, tc.wantExpected, stub.sent.ExpectedAccountReturnURIs)

			wire, err := json.Marshal(stub.sent)
			require.NoError(t, err)
			assert.JSONEq(t, tc.wantWire, string(wire))
		})
	}
}

func TestHandleAccountReturnURIsPost_ASavedListIsSaidOnTheReloadedTab(t *testing.T) {
	sessions := newTestSessionStore()
	stub := &stubAccountReturnListAPI{
		client:   &api.ClientResponse{ID: 9, ClientIdentifier: "an-app", AuthorizationCodeEnabled: true},
		settings: &api.SettingsGeneralResponse{},
	}

	req := handlertest.Request(http.MethodPost, "/admin/clients/9/account-return-uris",
		handlertest.WithAccessToken(),
		handlertest.WithBody(bytes.NewBufferString(`{"clientId":9,"accountReturnURIs":["https://a.example/settings"],"expectedAccountReturnURIs":[]}`)),
	)
	rec := httptest.NewRecorder()
	HandleAccountReturnURIsPost(render.New(nil, nil), sessions, stub, nil, "").ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.JSONEq(t, `{"Success":true}`, rec.Body.String())

	httpHelper := &stubHTTPHelper{}
	reload := handlertest.Request(http.MethodGet, "/admin/clients/9/account-return-uris",
		handlertest.WithAccessToken(),
		handlertest.WithPathValue("clientId", "9"),
	)
	for _, cookie := range rec.Result().Cookies() {
		reload.AddCookie(cookie)
	}
	HandleAccountReturnURIsGet(httpHelper, sessions, stub).ServeHTTP(httptest.NewRecorder(), reload)
	require.NoError(t, httpHelper.err)
	assert.Equal(t, true, httpHelper.bind["savedSuccessfully"])
}

func TestHandleAccountReturnURIsPost_APIErrorReachesTheBrowser(t *testing.T) {
	const refusal = "Account return URI must not use plain http on a host other than the loopback " +
		"interface (127.0.0.1, [::1] or localhost): http://app.example.com/settings"
	const generic = "An unexpected server error has occurred"

	testCases := []struct {
		name            string
		apiErr          error
		wantStatus      int
		wantDescription string
	}{
		{
			name:            "bad request carries the API refusal",
			apiErr:          &apiclient.APIError{Code: "VALIDATION_ERROR", Message: refusal, StatusCode: http.StatusBadRequest},
			wantStatus:      http.StatusBadRequest,
			wantDescription: refusal,
		},
		{
			name:            "conflict carries the stale-list refusal",
			apiErr:          &apiclient.APIError{Code: "CONFLICT", Message: "List changed since it was loaded.", StatusCode: http.StatusConflict},
			wantStatus:      http.StatusConflict,
			wantDescription: "List changed since it was loaded.",
		},
		{
			name:            "unexpected error stays a generic 500",
			apiErr:          errors.New("db connection dropped"),
			wantStatus:      http.StatusInternalServerError,
			wantDescription: generic,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			req := handlertest.Request(http.MethodPost, "/admin/clients/9/account-return-uris",
				handlertest.WithAccessToken(),
				handlertest.WithBody(bytes.NewBufferString(`{"clientId":9,"accountReturnURIs":["http://app.example.com/settings"],"expectedAccountReturnURIs":[]}`)),
			)
			rec := httptest.NewRecorder()
			stub := &stubAccountReturnListAPI{updateErr: tc.apiErr}
			HandleAccountReturnURIsPost(render.New(nil, nil), nil, stub, nil, "").ServeHTTP(rec, req)

			assert.Equal(t, tc.wantStatus, rec.Code)
			var payload struct {
				ErrorDescription string `json:"error_description"`
			}
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &payload))
			assert.Contains(t, payload.ErrorDescription, tc.wantDescription)
		})
	}
}
