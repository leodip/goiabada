package adminclienthandlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/leodip/goiabada/core/sessionstore"
)

// stubBackchannelLogoutAPI implements the Back-channel logout tab's port, and nothing beyond it, so a
// call the port does not name does not compile.
type stubBackchannelLogoutAPI struct {
	client    *api.ClientResponse
	settings  *api.SettingsGeneralResponse
	updateErr error

	// sent and sentClientID are what the save handed the API, and writes how many saves reached it.
	sent         *api.UpdateClientBackchannelLogoutRequest
	sentClientID int64
	writes       int
}

func (s *stubBackchannelLogoutAPI) GetClientByID(_ context.Context, _ string, _ int64) (*api.ClientResponse, error) {
	return s.client, nil
}

func (s *stubBackchannelLogoutAPI) GetSettingsGeneral(_ context.Context, _ string) (*api.SettingsGeneralResponse, error) {
	if s.settings == nil {
		return &api.SettingsGeneralResponse{}, nil
	}
	return s.settings, nil
}

func (s *stubBackchannelLogoutAPI) UpdateClientBackchannelLogout(_ context.Context, _ string, clientID int64,
	request *api.UpdateClientBackchannelLogoutRequest) (*api.ClientResponse, error) {
	s.writes++
	s.sent = request
	s.sentClientID = clientID
	if s.updateErr != nil {
		return nil, s.updateErr
	}
	return s.client, nil
}

// backchannelLogoutBindWithSession serves the tab for client 7 with sess and cookies, returning
// the full bind map and any updated session cookies.
func backchannelLogoutBindWithSession(t *testing.T, apiClient *stubBackchannelLogoutAPI, sess sessionstore.Store, cookies []*http.Cookie) (map[string]interface{}, []*http.Cookie) {
	t.Helper()
	httpHelper := &stubHTTPHelper{}
	req := handlertest.Request(http.MethodGet, "/admin/clients/7/backchannel-logout",
		handlertest.WithAccessToken(), handlertest.WithPathValue("clientId", "7"))
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	HandleBackchannelLogoutGet(httpHelper, sess, apiClient).ServeHTTP(rec, req)

	require.NoError(t, httpHelper.err)
	require.NotNil(t, httpHelper.bind, "the handler rendered nothing")
	nextCookies := rec.Result().Cookies()
	if len(nextCookies) == 0 {
		nextCookies = cookies
	}
	return httpHelper.bind, nextCookies
}

// backchannelLogoutBind serves the tab for client 7 and returns the "client" value it bound.
func backchannelLogoutBind(t *testing.T, apiClient *stubBackchannelLogoutAPI) reflect.Value {
	t.Helper()
	bind, _ := backchannelLogoutBindWithSession(t, apiClient, newTestSessionStore(), nil)
	return reflect.ValueOf(bind["client"])
}

// postBackchannelLogoutWithSession posts the tab for client 7 with sess, form, and query on the URL
// when given, as an administrator granted scope.
func postBackchannelLogoutWithSession(t *testing.T, apiClient *stubBackchannelLogoutAPI, httpHelper *stubHTTPHelper,
	sess sessionstore.Store, form url.Values, query, scope string) *httptest.ResponseRecorder {
	t.Helper()
	target := "/admin/clients/7/backchannel-logout"
	if query != "" {
		target += "?" + query
	}
	req := handlertest.Request(http.MethodPost, target,
		handlertest.WithJWTInfo(oauthclient.JWTInfo{TokenResponse: oauth.TokenResponse{AccessToken: handlertest.AccessToken, Scope: scope}}),
		handlertest.WithPathValue("clientId", "7"), handlertest.WithForm(form))
	rec := httptest.NewRecorder()
	HandleBackchannelLogoutPost(httpHelper, sess, apiClient, consoleBaseURL).ServeHTTP(rec, req)
	return rec
}

// postBackchannelLogout posts the tab for client 7 with form, and with query on the URL when given,
// as an administrator granted scope.
func postBackchannelLogout(t *testing.T, apiClient *stubBackchannelLogoutAPI, httpHelper *stubHTTPHelper,
	form url.Values, query, scope string) *httptest.ResponseRecorder {
	t.Helper()
	return postBackchannelLogoutWithSession(t, apiClient, httpHelper, newTestSessionStore(), form, query, scope)
}

// boolField reads a named bool field from a bound view struct, failing clearly if absent.
func boolField(t *testing.T, v reflect.Value, name string) bool {
	t.Helper()
	f := v.FieldByName(name)
	require.True(t, f.IsValid(), "expected field %s on %s", name, v.Type())
	return f.Bool()
}

// The tab shows the client's back-channel logout URI and whether it requires the session identifier,
// as the auth server answers them.
func TestHandleBackchannelLogoutGet_BindsBothSettings(t *testing.T) {
	for _, tc := range []struct {
		name            string
		uri             string
		sessionRequired bool
	}{
		{"a URI that requires the session identifier", "https://app.example.com/backchannel-logout?tenant=a", true},
		{"a URI that does not", "http://app:3000/backchannel-logout", false},
		{"none", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := backchannelLogoutBind(t, &stubBackchannelLogoutAPI{client: &api.ClientResponse{
				ID: 7, ClientIdentifier: "a-web-app", AuthorizationCodeEnabled: true,
				BackchannelLogoutURI: tc.uri, BackchannelLogoutSessionRequired: tc.sessionRequired}})

			assert.Equal(t, tc.uri, client.FieldByName("BackchannelLogoutURI").String())
			assert.Equal(t, tc.sessionRequired, client.FieldByName("BackchannelLogoutSessionRequired").Bool())
			assert.Equal(t, int64(7), client.FieldByName("ClientID").Int())
			assert.Equal(t, "a-web-app", client.FieldByName("ClientIdentifier").String())
		})
	}
}

// The tab is gated as the auth server's save is, and as its neighbour, the Sign-out redirect URIs
// tab: a URI is for a client that signs users in through the authorization code flow or the implicit
// flow, the implicit flow a per-client override over the global default (#784 decision 9).
func TestHandleBackchannelLogoutGet_ResolvesTheSignInFlows(t *testing.T) {
	for _, tc := range []struct {
		name           string
		authCode       bool
		clientImplicit *bool
		globalImplicit bool
		want           bool
	}{
		{name: "the authorization code flow", authCode: true, want: true},
		{name: "implicit switched on for the client, global off", clientImplicit: boolPtr(true), want: true},
		{name: "implicit inherited from a global that is on", globalImplicit: true, want: true},
		{name: "implicit switched off over a global that is on", clientImplicit: boolPtr(false), globalImplicit: true, want: false},
		{name: "neither flow that signs users in", want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := backchannelLogoutBind(t, &stubBackchannelLogoutAPI{
				client: &api.ClientResponse{ID: 7, ClientIdentifier: "a-client", ClientCredentialsEnabled: true,
					AuthorizationCodeEnabled: tc.authCode, ImplicitGrantEnabled: tc.clientImplicit},
				settings: &api.SettingsGeneralResponse{ImplicitFlowEnabled: tc.globalImplicit},
			})
			assert.Equal(t, tc.want, client.FieldByName("CanManageBackchannelLogout").Bool())
		})
	}
}

// A save sends both settings to the auth server's own route: the URI as typed, untrimmed (so a
// stored URI ending in a space character such as U+00A0 can be carried back unchanged; the auth
// server trims any changed value, #712 decision 20), an emptied field as empty, which clears it,
// and the checkbox on only for its own value in the body. A browser submits an unticked checkbox
// as nothing, and a value in the query is no submission of this form. The tab is then drawn again
// from the redirect, saying it was saved.
func TestHandleBackchannelLogoutPost_SendsBothSettings(t *testing.T) {
	for _, tc := range []struct {
		name                string
		form                url.Values
		query               string
		wantURI             string
		wantSessionRequired bool
	}{
		{name: "a URI with surrounding spaces is sent untrimmed",
			form:    url.Values{"backchannelLogoutUri": {"  https://app.example.com/backchannel-logout?tenant=a  "}, "backchannelLogoutSessionRequired": {"on"}},
			wantURI: "  https://app.example.com/backchannel-logout?tenant=a  ", wantSessionRequired: true},
		{name: "a URI with a trailing U+00A0 is sent untrimmed",
			form:    url.Values{"backchannelLogoutUri": {"https://app.example.com/backchannel-logout\u00a0"}, "backchannelLogoutSessionRequired": {"on"}},
			wantURI: "https://app.example.com/backchannel-logout\u00a0", wantSessionRequired: true},
		{name: "a URI, the checkbox unticked",
			form:    url.Values{"backchannelLogoutUri": {"http://app:3000/backchannel-logout"}},
			wantURI: "http://app:3000/backchannel-logout"},
		{name: "an emptied field, which clears the URI",
			form: url.Values{"backchannelLogoutUri": {""}}},
		{name: "the checkbox only in the query",
			form: url.Values{"backchannelLogoutUri": {"https://app.example.com/bcl"}}, query: "backchannelLogoutSessionRequired=on",
			wantURI: "https://app.example.com/bcl"},
		{name: "a value the checkbox never sends",
			form:    url.Values{"backchannelLogoutUri": {"https://app.example.com/bcl"}, "backchannelLogoutSessionRequired": {"true"}},
			wantURI: "https://app.example.com/bcl"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			apiClient := &stubBackchannelLogoutAPI{client: &api.ClientResponse{ID: 7, ClientIdentifier: "a-web-app",
				AuthorizationCodeEnabled: true, BackchannelLogoutURI: "https://old.example.com/bcl", BackchannelLogoutSessionRequired: true}}
			httpHelper := &stubHTTPHelper{}

			rec := postBackchannelLogout(t, apiClient, httpHelper, tc.form, tc.query, manageGrant)

			require.NoError(t, httpHelper.err)
			require.Equal(t, 1, apiClient.writes, "the save reaches the API once")
			assert.Equal(t, int64(7), apiClient.sentClientID)
			require.NotNil(t, apiClient.sent.BackchannelLogoutURI, "the URI is always sent, so the API never reads a missing one")
			require.NotNil(t, apiClient.sent.BackchannelLogoutSessionRequired, "and so is the flag")
			assert.Equal(t, tc.wantURI, *apiClient.sent.BackchannelLogoutURI)
			assert.Equal(t, tc.wantSessionRequired, *apiClient.sent.BackchannelLogoutSessionRequired)
			assert.Equal(t, http.StatusFound, rec.Code)
			assert.Equal(t, consoleBaseURL+"/admin/clients/7/backchannel-logout", rec.Header().Get("Location"))
		})
	}
}

// A field read from the query is no submission of this form, the URI included.
func TestHandleBackchannelLogoutPost_ReadsTheURIFromTheBodyAlone(t *testing.T) {
	apiClient := &stubBackchannelLogoutAPI{client: &api.ClientResponse{ID: 7, ClientIdentifier: "a-web-app", AuthorizationCodeEnabled: true}}

	postBackchannelLogout(t, apiClient, &stubHTTPHelper{}, url.Values{}, "backchannelLogoutUri=https://evil.example.com/", manageGrant)

	require.Equal(t, 1, apiClient.writes)
	assert.Empty(t, *apiClient.sent.BackchannelLogoutURI)
}

// Each refusal the auth server answers for this save is drawn on the tab, beside the inputs as
// typed, and marks the field it is about: a URI breaking decision 6's rules and a URI on a client
// with no sign-in flow (#784 decisions 6 and 9).
func TestHandleBackchannelLogoutPost_ARefusalMarksItsField(t *testing.T) {
	for _, tc := range []struct {
		name   string
		code   string
		status int
	}{
		{"an invalid URI", "handler.client_backchannel_logout.uri_invalid", http.StatusBadRequest},
		{"a URI breaking RFC 3986 syntax", "handler.client_backchannel_logout.uri_invalid_syntax", http.StatusBadRequest},
		{"a scheme other than http or https", "handler.client_backchannel_logout.uri_scheme_invalid", http.StatusBadRequest},
		{"a user name in the URI", "handler.client_backchannel_logout.uri_userinfo", http.StatusBadRequest},
		{"http on a public client", "handler.client_backchannel_logout.uri_http_public_client", http.StatusBadRequest},
		{"a URI too long", "handler.client_backchannel_logout.uri_too_long", http.StatusBadRequest},
		{"no flow that signs users in", "handler.client_backchannel_logout.no_sign_in_flow", http.StatusBadRequest},
		{"http on a self-registered client", "handler.client_backchannel_logout.uri_http_self_registered", http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const refusal = "The auth server's sentence."
			apiClient := &stubBackchannelLogoutAPI{
				client:    &api.ClientResponse{ID: 7, ClientIdentifier: "a-web-app", AuthorizationCodeEnabled: true, BackchannelLogoutURI: "https://stored.example.com/bcl"},
				updateErr: &apiclient.APIError{Code: tc.code, Message: refusal, StatusCode: tc.status},
			}
			httpHelper := &stubHTTPHelper{}

			rec := postBackchannelLogout(t, apiClient, httpHelper, url.Values{
				"backchannelLogoutUri": {"ftp://typed.example.com/bcl"}, "backchannelLogoutSessionRequired": {"on"}}, "", manageGrant)

			require.NoError(t, httpHelper.err)
			require.NotNil(t, httpHelper.bind, "the tab is drawn again")
			assert.Empty(t, rec.Header().Get("Location"))
			assert.Equal(t, refusal, httpHelper.bind["error"])
			assert.Equal(t, "backchannelLogoutUri", httpHelper.bind["errorField"])
			drawn := reflect.ValueOf(httpHelper.bind["client"])
			assert.Equal(t, "ftp://typed.example.com/bcl", drawn.FieldByName("BackchannelLogoutURI").String(), "the input keeps what was typed")
			assert.True(t, drawn.FieldByName("BackchannelLogoutSessionRequired").Bool(), "and so does the checkbox")
			assert.True(t, drawn.FieldByName("CanManageBackchannelLogout").Bool(), "the form is drawn, not the note")
		})
	}
}

// Setting or changing the URI takes authserver:manage (#784 decision 15). When a save sends a URI
// and the auth server refuses it 403 MANAGE_SCOPE_REQUIRED, the tab draws that refusal on the URI
// in the console's own sentence, in the page's language, rather than the API's English one about
// administrators, or the 500 page another 403 gets.
func TestHandleBackchannelLogoutPost_TheManageCeilingIsShownOnTheURI(t *testing.T) {
	apiClient := &stubBackchannelLogoutAPI{
		client: &api.ClientResponse{ID: 7, ClientIdentifier: "a-web-app", AuthorizationCodeEnabled: true},
		updateErr: &apiclient.APIError{Code: "MANAGE_SCOPE_REQUIRED", StatusCode: http.StatusForbidden,
			Message: "Only a token with the authserver:manage scope may act on administrators or administrative permissions."},
	}
	httpHelper := &stubHTTPHelper{}

	rec := postBackchannelLogout(t, apiClient, httpHelper,
		url.Values{"backchannelLogoutUri": {"http://10.0.0.5/bcl"}}, "", "openid authserver:manage-clients")

	require.NoError(t, httpHelper.err, "a manage refusal is no server error")
	require.NotNil(t, httpHelper.bind, "the tab is drawn again")
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "Only an administrator holding authserver:manage can set or change the back-channel logout URI. "+
		"You can still clear it, or change whether the session identifier is required.", httpHelper.bind["error"])
	assert.Equal(t, "backchannelLogoutUri", httpHelper.bind["errorField"])
	assert.Equal(t, "http://10.0.0.5/bcl", reflect.ValueOf(httpHelper.bind["client"]).FieldByName("BackchannelLogoutURI").String())
}

// The URI rule never refuses an empty URI, so a save with an empty URI refused 403
// MANAGE_SCOPE_REQUIRED was refused by the administrator-client rule (#402). The tab answers it in
// the state the submission came from (the clearing state or the ordinary form) with its own
// administrator-client sentence, not drawn as a fault of the URI field (#793 decision 2).
func TestHandleBackchannelLogoutPost_AdminClientRefusalOnEmptyURI(t *testing.T) {
	const (
		adminClientRefusal = "This is an administrator client. Only an administrator holding authserver:manage can change it."
		apiRefusal         = "Only a token with the authserver:manage scope may act on administrators or administrative permissions."
	)

	t.Run("clearing state on a client without sign-in flows", func(t *testing.T) {
		apiClient := &stubBackchannelLogoutAPI{
			client: &api.ClientResponse{
				ID:                       7,
				ClientIdentifier:         "admin-service",
				ClientCredentialsEnabled: true,
				BackchannelLogoutURI:     "https://stored.example.com/bcl",
			},
			updateErr: &apiclient.APIError{Code: "MANAGE_SCOPE_REQUIRED", StatusCode: http.StatusForbidden, Message: apiRefusal},
		}
		httpHelper := &stubHTTPHelper{}

		rec := postBackchannelLogout(t, apiClient, httpHelper,
			url.Values{"action": {"clear"}}, "", "openid authserver:manage-clients")

		require.NoError(t, httpHelper.err, "a manage refusal is no server error")
		require.NotNil(t, httpHelper.bind, "the tab is drawn again")
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, adminClientRefusal, httpHelper.bind["error"])
		assert.Empty(t, httpHelper.bind["errorField"], "the clearing state has no URI field to mark")
		drawn := reflect.ValueOf(httpHelper.bind["client"])
		assert.False(t, boolField(t, drawn, "CanManageBackchannelLogout"))
		assert.True(t, boolField(t, drawn, "CanClearBackchannelLogout"))
		assert.Equal(t, "https://stored.example.com/bcl", drawn.FieldByName("BackchannelLogoutURI").String())
	})

	t.Run("ordinary form with an emptied URI", func(t *testing.T) {
		apiClient := &stubBackchannelLogoutAPI{
			client: &api.ClientResponse{
				ID:                       7,
				ClientIdentifier:         "admin-web-app",
				AuthorizationCodeEnabled: true,
				BackchannelLogoutURI:     "https://stored.example.com/bcl",
			},
			updateErr: &apiclient.APIError{Code: "MANAGE_SCOPE_REQUIRED", StatusCode: http.StatusForbidden, Message: apiRefusal},
		}
		httpHelper := &stubHTTPHelper{}

		rec := postBackchannelLogout(t, apiClient, httpHelper,
			url.Values{"backchannelLogoutUri": {""}, "backchannelLogoutSessionRequired": {"on"}}, "", "openid authserver:manage-clients")

		require.NoError(t, httpHelper.err, "a manage refusal is no server error")
		require.NotNil(t, httpHelper.bind, "the tab is drawn again")
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, adminClientRefusal, httpHelper.bind["error"])
		assert.Empty(t, httpHelper.bind["errorField"], "an administrator-client refusal is not a fault of the URI field")
		drawn := reflect.ValueOf(httpHelper.bind["client"])
		assert.True(t, boolField(t, drawn, "CanManageBackchannelLogout"))
		assert.False(t, boolField(t, drawn, "CanClearBackchannelLogout"))
		assert.Empty(t, drawn.FieldByName("BackchannelLogoutURI").String())
		assert.True(t, drawn.FieldByName("BackchannelLogoutSessionRequired").Bool())
	})

	t.Run("ordinary form with a whitespace-only URI", func(t *testing.T) {
		apiClient := &stubBackchannelLogoutAPI{
			client: &api.ClientResponse{
				ID:                       7,
				ClientIdentifier:         "admin-web-app",
				AuthorizationCodeEnabled: true,
				BackchannelLogoutURI:     "https://stored.example.com/bcl",
			},
			updateErr: &apiclient.APIError{Code: "MANAGE_SCOPE_REQUIRED", StatusCode: http.StatusForbidden, Message: apiRefusal},
		}
		httpHelper := &stubHTTPHelper{}

		rec := postBackchannelLogout(t, apiClient, httpHelper,
			url.Values{"backchannelLogoutUri": {"   "}}, "", "openid authserver:manage-clients")

		require.NoError(t, httpHelper.err)
		require.NotNil(t, httpHelper.bind)
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, adminClientRefusal, httpHelper.bind["error"])
		assert.Empty(t, httpHelper.bind["errorField"])
		drawn := reflect.ValueOf(httpHelper.bind["client"])
		assert.True(t, boolField(t, drawn, "CanManageBackchannelLogout"))
		assert.Equal(t, "   ", drawn.FieldByName("BackchannelLogoutURI").String())
	})
}

// Any other 403 is not MANAGE_SCOPE_REQUIRED, and is a server error as on every other tab, whether
// saving a URI or clearing it.
func TestHandleBackchannelLogoutPost_AnotherForbiddenIsAServerError(t *testing.T) {
	for _, tc := range []struct {
		name   string
		client *api.ClientResponse
		form   url.Values
	}{
		{
			name:   "ordinary form with URI",
			client: &api.ClientResponse{ID: 7, ClientIdentifier: "a-web-app", AuthorizationCodeEnabled: true},
			form:   url.Values{"backchannelLogoutUri": {"https://app.example.com/bcl"}},
		},
		{
			name:   "ordinary form with empty URI",
			client: &api.ClientResponse{ID: 7, ClientIdentifier: "a-web-app", AuthorizationCodeEnabled: true, BackchannelLogoutURI: "https://app.example.com/bcl"},
			form:   url.Values{"backchannelLogoutUri": {""}},
		},
		{
			name:   "clearing state",
			client: &api.ClientResponse{ID: 7, ClientIdentifier: "a-service", ClientCredentialsEnabled: true, BackchannelLogoutURI: "https://app.example.com/bcl"},
			form:   url.Values{"action": {"clear"}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			apiClient := &stubBackchannelLogoutAPI{
				client:    tc.client,
				updateErr: &apiclient.APIError{Code: "INSUFFICIENT_SCOPE", StatusCode: http.StatusForbidden, Message: "Insufficient scope."},
			}
			httpHelper := &stubHTTPHelper{}

			rec := postBackchannelLogout(t, apiClient, httpHelper, tc.form, "", manageGrant)

			require.Error(t, httpHelper.err)
			assert.Equal(t, http.StatusInternalServerError, rec.Code)
		})
	}
}

// A refused edit keeps the stored URI's problem warning only when the displayed value still equals
// the stored URI; changing a marked URI to a different value that is refused for another reason
// does not attach the old URI's warning to the newly typed value.
func TestHandleBackchannelLogoutPost_RefusedEditClearsStaleProblemsWhenURIChanged(t *testing.T) {
	const stored = "https://stored.example.com/bcl[bad]"
	storedProblems := []api.URIProblemResponse{
		{Rule: "invalid_syntax", Message: "Back-channel logout URI must be valid RFC 3986 syntax."},
	}

	t.Run("changed URI refused for another reason drops stored problems", func(t *testing.T) {
		apiClient := &stubBackchannelLogoutAPI{
			client: &api.ClientResponse{
				ID:                           7,
				ClientIdentifier:             "a-web-app",
				AuthorizationCodeEnabled:     true,
				BackchannelLogoutURI:         stored,
				BackchannelLogoutURIProblems: storedProblems,
			},
			updateErr: &apiclient.APIError{
				Code:       "handler.client_backchannel_logout.uri_scheme_invalid",
				Message:    "Back-channel logout URI must use https or http: myapp://example.org/valid",
				StatusCode: http.StatusBadRequest,
			},
		}
		httpHelper := &stubHTTPHelper{}

		rec := postBackchannelLogout(t, apiClient, httpHelper, url.Values{
			"backchannelLogoutUri": {"myapp://example.org/valid"},
		}, "", manageGrant)

		require.NoError(t, httpHelper.err)
		require.NotNil(t, httpHelper.bind)
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "backchannelLogoutUri", httpHelper.bind["errorField"])
		drawn, ok := httpHelper.bind["client"].(ClientBackchannelLogout)
		require.True(t, ok)
		assert.Equal(t, "myapp://example.org/valid", drawn.BackchannelLogoutURI)
		assert.Empty(t, drawn.BackchannelLogoutURIProblems, "the old stored URI's warning must not attach to a different typed value")
	})

	t.Run("unchanged marked URI refused keeps stored problems", func(t *testing.T) {
		apiClient := &stubBackchannelLogoutAPI{
			client: &api.ClientResponse{
				ID:                           7,
				ClientIdentifier:             "a-web-app",
				AuthorizationCodeEnabled:     true,
				BackchannelLogoutURI:         stored,
				BackchannelLogoutURIProblems: storedProblems,
			},
			updateErr: &apiclient.APIError{
				Code:       "handler.client_backchannel_logout.no_sign_in_flow",
				Message:    "A back-channel logout URI is used by clients that sign users in.",
				StatusCode: http.StatusBadRequest,
			},
		}
		httpHelper := &stubHTTPHelper{}

		rec := postBackchannelLogout(t, apiClient, httpHelper, url.Values{
			"backchannelLogoutUri": {stored},
		}, "", manageGrant)

		require.NoError(t, httpHelper.err)
		require.NotNil(t, httpHelper.bind)
		assert.Equal(t, http.StatusOK, rec.Code)
		drawn, ok := httpHelper.bind["client"].(ClientBackchannelLogout)
		require.True(t, ok)
		assert.Equal(t, stored, drawn.BackchannelLogoutURI)
		assert.Equal(t, storedProblems, drawn.BackchannelLogoutURIProblems)
	})
}

// Which state the tab is drawn in: a client with a sign-in flow gets the editable form with or
// without a URI; a client with neither flow and a stored URI gets the clearing state carrying the
// URI; a client with neither flow and no URI gets the note (#793 decision 1).
func TestHandleBackchannelLogoutGet_ChoosesTheTabState(t *testing.T) {
	const stored = "https://app.example.com/backchannel-logout"
	for _, tc := range []struct {
		name           string
		authCode       bool
		clientImplicit *bool
		globalImplicit bool
		storedURI      string
		wantManage     bool
		wantClear      bool
	}{
		{name: "authorization code flow, no URI", authCode: true, wantManage: true},
		{name: "authorization code flow, stored URI", authCode: true, storedURI: stored, wantManage: true},
		{name: "implicit on for client, stored URI", clientImplicit: boolPtr(true), storedURI: stored, wantManage: true},
		{name: "implicit inherited from global on, stored URI", globalImplicit: true, storedURI: stored, wantManage: true},
		{name: "neither flow, stored URI", storedURI: stored, wantClear: true},
		{name: "implicit off over global on, stored URI", clientImplicit: boolPtr(false), globalImplicit: true, storedURI: stored, wantClear: true},
		{name: "neither flow, no URI"},
		{name: "implicit off over global on, no URI", clientImplicit: boolPtr(false), globalImplicit: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := backchannelLogoutBind(t, &stubBackchannelLogoutAPI{
				client: &api.ClientResponse{
					ID:                       7,
					ClientIdentifier:         "a-client",
					ClientCredentialsEnabled: true,
					AuthorizationCodeEnabled: tc.authCode,
					ImplicitGrantEnabled:     tc.clientImplicit,
					BackchannelLogoutURI:     tc.storedURI,
				},
				settings: &api.SettingsGeneralResponse{ImplicitFlowEnabled: tc.globalImplicit},
			})
			assert.Equal(t, tc.wantManage, boolField(t, client, "CanManageBackchannelLogout"))
			assert.Equal(t, tc.wantClear, boolField(t, client, "CanClearBackchannelLogout"))
			assert.Equal(t, tc.storedURI, client.FieldByName("BackchannelLogoutURI").String())
		})
	}
}

// A confirmed clearing sends an empty URI together with the checkbox value read from the client
// during that same request (never from the submission, which carries no checkbox), and sends the
// browser back to the tab. A query-string action=clear is no submission of clearing (#793 decision 1).
func TestHandleBackchannelLogoutPost_ClearingSendsEmptyURIAndStoredCheckbox(t *testing.T) {
	for _, storedSessionRequired := range []bool{true, false} {
		name := "stored checkbox off"
		if storedSessionRequired {
			name = "stored checkbox on"
		}
		t.Run(name, func(t *testing.T) {
			apiClient := &stubBackchannelLogoutAPI{
				client: &api.ClientResponse{
					ID:                               7,
					ClientIdentifier:                 "a-service",
					ClientCredentialsEnabled:         true,
					BackchannelLogoutURI:             "https://app.example.com/bcl",
					BackchannelLogoutSessionRequired: storedSessionRequired,
				},
			}
			httpHelper := &stubHTTPHelper{}

			rec := postBackchannelLogout(t, apiClient, httpHelper, url.Values{"action": {"clear"}}, "", manageGrant)

			require.NoError(t, httpHelper.err)
			require.Equal(t, 1, apiClient.writes, "one save reaches the admin API")
			assert.Equal(t, int64(7), apiClient.sentClientID)
			require.NotNil(t, apiClient.sent.BackchannelLogoutURI)
			require.NotNil(t, apiClient.sent.BackchannelLogoutSessionRequired)
			assert.Empty(t, *apiClient.sent.BackchannelLogoutURI)
			assert.Equal(t, storedSessionRequired, *apiClient.sent.BackchannelLogoutSessionRequired)
			assert.Equal(t, http.StatusFound, rec.Code)
			assert.Equal(t, consoleBaseURL+"/admin/clients/7/backchannel-logout", rec.Header().Get("Location"))
		})
	}

	t.Run("action=clear in the query string alone is not a clearing submission", func(t *testing.T) {
		apiClient := &stubBackchannelLogoutAPI{
			client: &api.ClientResponse{
				ID:                               7,
				ClientIdentifier:                 "a-service",
				ClientCredentialsEnabled:         true,
				BackchannelLogoutURI:             "https://app.example.com/bcl",
				BackchannelLogoutSessionRequired: true,
			},
		}
		sess := newTestSessionStore()
		httpHelper := &stubHTTPHelper{}

		rec := postBackchannelLogoutWithSession(t, apiClient, httpHelper, sess, url.Values{}, "action=clear", manageGrant)

		require.NoError(t, httpHelper.err)
		require.Equal(t, 1, apiClient.writes)
		assert.Empty(t, *apiClient.sent.BackchannelLogoutURI)
		assert.False(t, *apiClient.sent.BackchannelLogoutSessionRequired, "treated as ordinary form, where unticked checkbox is false")
		assert.Equal(t, http.StatusFound, rec.Code)

		apiClient.client.BackchannelLogoutURI = ""
		bind, _ := backchannelLogoutBindWithSession(t, apiClient, sess, rec.Result().Cookies())
		assert.Equal(t, true, bind["savedSuccessfully"])
		assert.NotEqual(t, true, bind["uriCleared"])
	})
}

// After a clearing, the tab binds uriCleared once in whichever state it then shows (the note state,
// or the form state if a sign-in flow was turned back on meanwhile). An ordinary form Save with an
// emptied URI binds savedSuccessfully, not uriCleared (#793 decision 1).
func TestHandleBackchannelLogoutPost_AfterClearingSaysClearedOnce(t *testing.T) {
	t.Run("in the note state after clearing", func(t *testing.T) {
		apiClient := &stubBackchannelLogoutAPI{
			client: &api.ClientResponse{
				ID:                       7,
				ClientIdentifier:         "a-service",
				ClientCredentialsEnabled: true,
				BackchannelLogoutURI:     "https://app.example.com/bcl",
			},
		}
		sess := newTestSessionStore()

		rec := postBackchannelLogoutWithSession(t, apiClient, &stubHTTPHelper{}, sess, url.Values{"action": {"clear"}}, "", manageGrant)
		require.Equal(t, http.StatusFound, rec.Code)

		apiClient.client.BackchannelLogoutURI = ""
		first, cookies := backchannelLogoutBindWithSession(t, apiClient, sess, rec.Result().Cookies())
		assert.Equal(t, true, first["uriCleared"])
		assert.Equal(t, false, first["savedSuccessfully"])
		drawn := reflect.ValueOf(first["client"])
		assert.False(t, boolField(t, drawn, "CanManageBackchannelLogout"))
		assert.False(t, boolField(t, drawn, "CanClearBackchannelLogout"))

		second, _ := backchannelLogoutBindWithSession(t, apiClient, sess, cookies)
		assert.Equal(t, false, second["uriCleared"], "shown once")
	})

	t.Run("in the form state when a sign-in flow was turned back on meanwhile", func(t *testing.T) {
		apiClient := &stubBackchannelLogoutAPI{
			client: &api.ClientResponse{
				ID:                       7,
				ClientIdentifier:         "a-service",
				ClientCredentialsEnabled: true,
				BackchannelLogoutURI:     "https://app.example.com/bcl",
			},
		}
		sess := newTestSessionStore()

		rec := postBackchannelLogoutWithSession(t, apiClient, &stubHTTPHelper{}, sess, url.Values{"action": {"clear"}}, "", manageGrant)
		require.Equal(t, http.StatusFound, rec.Code)

		apiClient.client.BackchannelLogoutURI = ""
		apiClient.client.AuthorizationCodeEnabled = true
		first, cookies := backchannelLogoutBindWithSession(t, apiClient, sess, rec.Result().Cookies())
		assert.Equal(t, true, first["uriCleared"])
		assert.Equal(t, false, first["savedSuccessfully"])
		drawn := reflect.ValueOf(first["client"])
		assert.True(t, boolField(t, drawn, "CanManageBackchannelLogout"))
		assert.Empty(t, drawn.FieldByName("BackchannelLogoutURI").String())

		second, _ := backchannelLogoutBindWithSession(t, apiClient, sess, cookies)
		assert.Equal(t, false, second["uriCleared"], "shown once")
	})

	t.Run("ordinary form Save with emptied URI says saved, not cleared", func(t *testing.T) {
		apiClient := &stubBackchannelLogoutAPI{
			client: &api.ClientResponse{
				ID:                               7,
				ClientIdentifier:                 "a-web-app",
				AuthorizationCodeEnabled:         true,
				BackchannelLogoutURI:             "https://app.example.com/bcl",
				BackchannelLogoutSessionRequired: true,
			},
		}
		sess := newTestSessionStore()

		rec := postBackchannelLogoutWithSession(t, apiClient, &stubHTTPHelper{}, sess,
			url.Values{"backchannelLogoutUri": {""}, "backchannelLogoutSessionRequired": {"on"}}, "", manageGrant)
		require.Equal(t, http.StatusFound, rec.Code)
		assert.Empty(t, *apiClient.sent.BackchannelLogoutURI)
		assert.True(t, *apiClient.sent.BackchannelLogoutSessionRequired)

		apiClient.client.BackchannelLogoutURI = ""
		bind, _ := backchannelLogoutBindWithSession(t, apiClient, sess, rec.Result().Cookies())
		assert.Equal(t, true, bind["savedSuccessfully"])
		assert.Equal(t, false, bind["uriCleared"])
	})
}

// An ordinary form Save with a typed URI, for a client whose read already shows both flows off and
// a stored URI, refused by the admin API, draws the editable form with the typed URI and the
// refusal, not the clearing state (#793).
func TestHandleBackchannelLogoutPost_RefusedOrdinarySaveOnClientWithoutFlowsDrawsEditableForm(t *testing.T) {
	const refusal = "A back-channel logout URI is used by clients that sign users in."
	apiClient := &stubBackchannelLogoutAPI{
		client: &api.ClientResponse{
			ID:                       7,
			ClientIdentifier:         "a-service",
			ClientCredentialsEnabled: true,
			BackchannelLogoutURI:     "https://stored.example.com/bcl",
		},
		updateErr: &apiclient.APIError{
			Code:       "handler.client_backchannel_logout.no_sign_in_flow",
			Message:    refusal,
			StatusCode: http.StatusBadRequest,
		},
	}
	httpHelper := &stubHTTPHelper{}

	rec := postBackchannelLogout(t, apiClient, httpHelper, url.Values{
		"backchannelLogoutUri":             {"https://typed.example.com/bcl"},
		"backchannelLogoutSessionRequired": {"on"},
	}, "", manageGrant)

	require.NoError(t, httpHelper.err)
	require.NotNil(t, httpHelper.bind)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, refusal, httpHelper.bind["error"])
	assert.Equal(t, "backchannelLogoutUri", httpHelper.bind["errorField"])
	drawn := reflect.ValueOf(httpHelper.bind["client"])
	assert.True(t, boolField(t, drawn, "CanManageBackchannelLogout"), "the editable form is drawn, not the clearing state")
	assert.False(t, boolField(t, drawn, "CanClearBackchannelLogout"))
	assert.Equal(t, "https://typed.example.com/bcl", drawn.FieldByName("BackchannelLogoutURI").String())
	assert.True(t, drawn.FieldByName("BackchannelLogoutSessionRequired").Bool())
}

// A refused clearing is answered in the clearing state, keeping the stored URI and without marking
// a URI field (#793 decision 1).
func TestHandleBackchannelLogoutPost_RefusedClearingDrawsClearingState(t *testing.T) {
	const refusal = "The auth server refused the clear."
	apiClient := &stubBackchannelLogoutAPI{
		client: &api.ClientResponse{
			ID:                       7,
			ClientIdentifier:         "a-service",
			ClientCredentialsEnabled: true,
			BackchannelLogoutURI:     "https://stored.example.com/bcl",
		},
		updateErr: &apiclient.APIError{
			Code:       "VALIDATION_ERROR",
			Message:    refusal,
			StatusCode: http.StatusBadRequest,
		},
	}
	httpHelper := &stubHTTPHelper{}

	rec := postBackchannelLogout(t, apiClient, httpHelper, url.Values{"action": {"clear"}}, "", manageGrant)

	require.NoError(t, httpHelper.err)
	require.NotNil(t, httpHelper.bind)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, refusal, httpHelper.bind["error"])
	assert.Empty(t, httpHelper.bind["errorField"])
	drawn := reflect.ValueOf(httpHelper.bind["client"])
	assert.False(t, boolField(t, drawn, "CanManageBackchannelLogout"))
	assert.True(t, boolField(t, drawn, "CanClearBackchannelLogout"))
	assert.Equal(t, "https://stored.example.com/bcl", drawn.FieldByName("BackchannelLogoutURI").String())
}
