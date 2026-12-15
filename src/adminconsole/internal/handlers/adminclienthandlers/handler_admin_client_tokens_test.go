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
	"github.com/leodip/goiabada/core/api"
)

// stubClientTokensAPIClient implements the Tokens tab's port: the client the tab is drawn from, the
// global token settings, the token settings' write and the DPoP requirement's, each write recording
// what it was sent.
type stubClientTokensAPIClient struct {
	client *api.ClientResponse
	// global is what GetClient returns as GlobalSettings (defaults to TokenExpirationInSeconds: 300).
	global *api.ClientGlobalSettingsResponse
	// callerCan is what GetClient returns as CallerCan (defaults to Change: true).
	callerCan *api.ClientCallerCanResponse
	// updated is what the token settings' write answers, the client as it then stands.
	updated *api.ClientResponse
	// tokensErr and dpopErr are what the token settings' write and the requirement's answer.
	tokensErr error
	dpopErr   error

	tokensWrites int
	sentTokens   *api.UpdateClientTokensRequest
	dpopWrites   int
	sentDPoP     *api.UpdateClientDPoPRequest
	sentDPoPTo   int64
	sentDPoPAs   string
}

func (s *stubClientTokensAPIClient) GetClient(_ context.Context, _ string, _ int64) (*api.GetClientResponse, error) {
	if s.client == nil {
		return nil, nil
	}
	global := api.ClientGlobalSettingsResponse{
		TokenExpirationInSeconds:                300,
		RefreshTokenOfflineIdleTimeoutInSeconds: 2592000,
		RefreshTokenOfflineMaxLifetimeInSeconds: 31536000,
	}
	if s.global != nil {
		global = *s.global
	}
	callerCan := api.ClientCallerCanResponse{Change: true}
	if s.callerCan != nil {
		callerCan = *s.callerCan
	}
	return &api.GetClientResponse{
		Client:         *s.client,
		GlobalSettings: global,
		CallerCan:      callerCan,
	}, nil
}

func (s *stubClientTokensAPIClient) UpdateClientTokens(_ context.Context, _ string, _ int64,
	request *api.UpdateClientTokensRequest) (*api.ClientResponse, error) {
	s.tokensWrites++
	s.sentTokens = request
	if s.tokensErr != nil {
		return nil, s.tokensErr
	}
	if s.updated != nil {
		return s.updated, nil
	}
	return s.client, nil
}

func (s *stubClientTokensAPIClient) UpdateClientDPoP(_ context.Context, accessToken string, clientID int64,
	request *api.UpdateClientDPoPRequest) (*api.ClientResponse, error) {
	s.dpopWrites++
	s.sentDPoP = request
	s.sentDPoPTo = clientID
	s.sentDPoPAs = accessToken
	if s.dpopErr != nil {
		return nil, s.dpopErr
	}
	return s.client, nil
}

// validTokensForm is a Tokens tab submission whose durations and choices the console accepts, with
// extra merged over it.
func validTokensForm(extra url.Values) url.Values {
	form := url.Values{
		"tokenExpirationAmount":                   {"5"},
		"tokenExpirationUnit":                     {"minutes"},
		"refreshTokenOfflineIdleTimeoutAmount":    {"1"},
		"refreshTokenOfflineIdleTimeoutUnit":      {"hours"},
		"refreshTokenOfflineMaxLifetimeAmount":    {"1"},
		"refreshTokenOfflineMaxLifetimeUnit":      {"days"},
		"includeOpenIDConnectClaimsInAccessToken": {"default"},
		"includeOpenIDConnectClaimsInIdToken":     {"default"},
	}
	for k, v := range extra {
		form[k] = v
	}
	return form
}

// postTokens posts the Tokens tab for client 7 with form, and with query on the URL when given.
func postTokens(t *testing.T, apiClient clientTokensPostAPI, httpHelper *stubHTTPHelper, form url.Values, query string) *httptest.ResponseRecorder {
	t.Helper()
	target := "/admin/clients/7/tokens"
	if query != "" {
		target += "?" + query
	}
	req := handlertest.Request(http.MethodPost, target, handlertest.WithAccessToken(),
		handlertest.WithPathValue("clientId", "7"), handlertest.WithForm(form))
	rec := httptest.NewRecorder()
	HandleTokensPost(httpHelper, newTestSessionStore(), apiClient, nil, consoleBaseURL).ServeHTTP(rec, req)
	return rec
}

// The tab draws "Require DPoP for token requests" from the client as the auth server answers it,
// with whether the client is the system-level one, which the page offers no switch for (#42
// decision 12).
func TestHandleTokensGet_BindsTheDPoPRequirement(t *testing.T) {
	testCases := []struct {
		name       string
		client     *api.ClientResponse
		wantDPoP   bool
		wantSystem bool
	}{
		{"a client requiring DPoP", &api.ClientResponse{ID: 7, ClientIdentifier: "spa", DPoPBoundAccessTokens: true}, true, false},
		{"a client that does not", &api.ClientResponse{ID: 7, ClientIdentifier: "portal"}, false, false},
		{"the admin console's client", &api.ClientResponse{ID: 7, ClientIdentifier: "admin-console-client", IsSystemLevelClient: true}, false, true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			httpHelper := &stubHTTPHelper{}
			req := handlertest.Request(http.MethodGet, "/admin/clients/7/tokens",
				handlertest.WithAccessToken(), handlertest.WithPathValue("clientId", "7"))

			HandleTokensGet(httpHelper, newTestSessionStore(), &stubClientTokensAPIClient{client: tc.client}).
				ServeHTTP(httptest.NewRecorder(), req)

			require.NoError(t, httpHelper.err)
			require.NotNil(t, httpHelper.bind, "the handler rendered nothing")
			assert.Equal(t, tc.wantDPoP, reflect.ValueOf(httpHelper.bind["settings"]).FieldByName("DPoPBoundAccessTokens").Bool())
			assert.Equal(t, tc.wantSystem, httpHelper.bind["client"].(*api.ClientResponse).IsSystemLevelClient)
		})
	}
}

// One Save stores the whole tab: the token settings, then the DPoP requirement through its own
// route, PUT /clients/{id}/dpop, and the requirement only when the switch differs from the stored
// one (#42 decision 12). Only the checkbox's own value switches it on.
func TestHandleTokensPost_WritesTheDPoPRequirementOnlyWhenItChanged(t *testing.T) {
	testCases := []struct {
		name      string
		stored    bool
		form      url.Values
		wantWrite bool
		wantOn    bool
	}{
		{"switched on", false, url.Values{"dpopBoundAccessTokens": {"on"}}, true, true},
		{"switched off, which a browser submits as nothing", true, url.Values{}, true, false},
		{"left off", false, url.Values{}, false, false},
		{"left on", true, url.Values{"dpopBoundAccessTokens": {"on"}}, false, false},
		{"a value the checkbox never sends, over a client requiring DPoP", true, url.Values{"dpopBoundAccessTokens": {"true"}}, true, false},
		{"a value the checkbox never sends, over a client that does not", false, url.Values{"dpopBoundAccessTokens": {"true"}}, false, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			apiClient := &stubClientTokensAPIClient{client: &api.ClientResponse{ID: 7, ClientIdentifier: "spa",
				DPoPBoundAccessTokens: tc.stored}}
			httpHelper := &stubHTTPHelper{}

			rec := postTokens(t, apiClient, httpHelper, validTokensForm(tc.form), "")

			require.NoError(t, httpHelper.err)
			assert.Equal(t, 1, apiClient.tokensWrites, "the token settings are written by every save")
			if !tc.wantWrite {
				assert.Zero(t, apiClient.dpopWrites, "an unchanged requirement is not written")
			} else {
				require.Equal(t, 1, apiClient.dpopWrites, "a changed requirement is written once")
				require.NotNil(t, apiClient.sentDPoP.DPoPBoundAccessTokens, "the value is always sent, never left for the server to refuse")
				assert.Equal(t, tc.wantOn, *apiClient.sentDPoP.DPoPBoundAccessTokens)
				assert.Equal(t, int64(7), apiClient.sentDPoPTo)
				assert.Equal(t, handlertest.AccessToken, apiClient.sentDPoPAs)
			}
			assert.Equal(t, http.StatusFound, rec.Code)
			assert.Equal(t, consoleBaseURL+"/admin/clients/7/tokens", rec.Header().Get("Location"))
		})
	}
}

// The admin console's own client is not offered the requirement (#42 decision 12): the tab draws no
// switch for it, and a save never writes it, whatever the body says.
func TestHandleTokensPost_NeverWritesTheSystemLevelClientsRequirement(t *testing.T) {
	for _, form := range []url.Values{{}, {"dpopBoundAccessTokens": {"on"}}} {
		apiClient := &stubClientTokensAPIClient{client: &api.ClientResponse{ID: 7, ClientIdentifier: "admin-console-client",
			IsSystemLevelClient: true}}

		rec := postTokens(t, apiClient, &stubHTTPHelper{}, validTokensForm(form), "")

		assert.Equal(t, 1, apiClient.tokensWrites)
		assert.Zero(t, apiClient.dpopWrites, "form %v", form)
		assert.Equal(t, http.StatusFound, rec.Code)
	}
}

// The switch is read from the request body alone. A switch in the URL is no submission of the form,
// so it neither turns the requirement on nor keeps it on when unchecked in the body.
func TestHandleTokensPost_IgnoresTheDPoPSwitchInTheQuery(t *testing.T) {
	t.Run("query on cannot switch off requirement on", func(t *testing.T) {
		apiClient := &stubClientTokensAPIClient{client: &api.ClientResponse{ID: 7, ClientIdentifier: "spa"}}
		httpHelper := &stubHTTPHelper{}

		rec := postTokens(t, apiClient, httpHelper, validTokensForm(nil), "dpopBoundAccessTokens=on")

		require.NoError(t, httpHelper.err)
		assert.Equal(t, http.StatusFound, rec.Code)
		assert.Equal(t, 1, apiClient.tokensWrites, "the token settings save itself still succeeded")
		assert.Zero(t, apiClient.dpopWrites, "the stored requirement is off and the body says off")
	})

	t.Run("query on cannot override unchecked box when requirement is stored on", func(t *testing.T) {
		apiClient := &stubClientTokensAPIClient{client: &api.ClientResponse{ID: 7, ClientIdentifier: "spa", DPoPBoundAccessTokens: true}}
		httpHelper := &stubHTTPHelper{}

		rec := postTokens(t, apiClient, httpHelper, validTokensForm(nil), "dpopBoundAccessTokens=on")

		require.NoError(t, httpHelper.err)
		assert.Equal(t, http.StatusFound, rec.Code)
		require.Equal(t, 1, apiClient.dpopWrites)
		require.NotNil(t, apiClient.sentDPoP.DPoPBoundAccessTokens)
		assert.False(t, *apiClient.sentDPoP.DPoPBoundAccessTokens)
	})

	t.Run("query off cannot override checked box in body", func(t *testing.T) {
		apiClient := &stubClientTokensAPIClient{client: &api.ClientResponse{ID: 7, ClientIdentifier: "spa"}}
		httpHelper := &stubHTTPHelper{}

		rec := postTokens(t, apiClient, httpHelper, validTokensForm(url.Values{"dpopBoundAccessTokens": {"on"}}), "dpopBoundAccessTokens=off")

		require.NoError(t, httpHelper.err)
		assert.Equal(t, http.StatusFound, rec.Code)
		require.Equal(t, 1, apiClient.dpopWrites)
		require.NotNil(t, apiClient.sentDPoP.DPoPBoundAccessTokens)
		assert.True(t, *apiClient.sentDPoP.DPoPBoundAccessTokens)
	})

	t.Run("system-level client ignores query on as well as body", func(t *testing.T) {
		apiClient := &stubClientTokensAPIClient{client: &api.ClientResponse{ID: 7, ClientIdentifier: "admin-console-client", IsSystemLevelClient: true}}
		httpHelper := &stubHTTPHelper{}

		rec := postTokens(t, apiClient, httpHelper, validTokensForm(nil), "dpopBoundAccessTokens=on")

		require.NoError(t, httpHelper.err)
		assert.Equal(t, http.StatusFound, rec.Code)
		assert.Zero(t, apiClient.dpopWrites)
	})
}

// Each three-state OIDC claims radio group preserves its body value (on, off, default, or omitted
// for the auth server to refuse) and trims surrounding whitespace.
func TestHandleTokensPost_PreservesThreeStateClaimsChoices(t *testing.T) {
	testCases := []struct {
		name       string
		edit       func(url.Values)
		wantAccess string
		wantID     string
	}{
		{
			name: "on and off",
			edit: func(f url.Values) {
				f.Set("includeOpenIDConnectClaimsInAccessToken", "on")
				f.Set("includeOpenIDConnectClaimsInIdToken", "off")
			},
			wantAccess: "on",
			wantID:     "off",
		},
		{
			name: "default and on with surrounding spaces",
			edit: func(f url.Values) {
				f.Set("includeOpenIDConnectClaimsInAccessToken", " default ")
				f.Set("includeOpenIDConnectClaimsInIdToken", " on ")
			},
			wantAccess: "default",
			wantID:     "on",
		},
		{
			name: "both omitted",
			edit: func(f url.Values) {
				f.Del("includeOpenIDConnectClaimsInAccessToken")
				f.Del("includeOpenIDConnectClaimsInIdToken")
			},
			wantAccess: "",
			wantID:     "",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			apiClient := &stubClientTokensAPIClient{client: &api.ClientResponse{ID: 7, ClientIdentifier: "spa"}}
			httpHelper := &stubHTTPHelper{}
			form := validTokensForm(nil)
			tc.edit(form)

			rec := postTokens(t, apiClient, httpHelper, form, "")

			require.NoError(t, httpHelper.err)
			assert.Equal(t, http.StatusFound, rec.Code)
			require.NotNil(t, apiClient.sentTokens)
			assert.Equal(t, tc.wantAccess, apiClient.sentTokens.IncludeOpenIDConnectClaimsInAccessToken)
			assert.Equal(t, tc.wantID, apiClient.sentTokens.IncludeOpenIDConnectClaimsInIDToken)
		})
	}
}

// The client's OIDC claims choices are read from the request body alone: URL query parameters
// cannot supply them when omitted or override the body (#1204 decision 6).
func TestHandleTokensPost_ReadsClaimsChoicesFromBodyOnly(t *testing.T) {
	testCases := []struct {
		name       string
		query      string
		edit       func(url.Values)
		wantAccess string
		wantID     string
	}{
		{
			name:       "query-only access claims ignored",
			query:      "includeOpenIDConnectClaimsInAccessToken=on",
			edit:       func(f url.Values) { f.Del("includeOpenIDConnectClaimsInAccessToken") },
			wantAccess: "",
			wantID:     "default",
		},
		{
			name:       "query-only ID claims ignored",
			query:      "includeOpenIDConnectClaimsInIdToken=off",
			edit:       func(f url.Values) { f.Del("includeOpenIDConnectClaimsInIdToken") },
			wantAccess: "default",
			wantID:     "",
		},
		{
			name:  "query-only both claims ignored",
			query: "includeOpenIDConnectClaimsInAccessToken=on&includeOpenIDConnectClaimsInIdToken=off",
			edit: func(f url.Values) {
				f.Del("includeOpenIDConnectClaimsInAccessToken")
				f.Del("includeOpenIDConnectClaimsInIdToken")
			},
			wantAccess: "",
			wantID:     "",
		},
		{
			name:  "conflicting query cannot override body choices",
			query: "includeOpenIDConnectClaimsInAccessToken=on&includeOpenIDConnectClaimsInIdToken=on",
			edit: func(f url.Values) {
				f.Set("includeOpenIDConnectClaimsInAccessToken", "off")
				f.Set("includeOpenIDConnectClaimsInIdToken", "default")
			},
			wantAccess: "off",
			wantID:     "default",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			apiClient := &stubClientTokensAPIClient{client: &api.ClientResponse{ID: 7, ClientIdentifier: "spa"}}
			httpHelper := &stubHTTPHelper{}
			form := validTokensForm(nil)
			tc.edit(form)

			rec := postTokens(t, apiClient, httpHelper, form, tc.query)

			require.NoError(t, httpHelper.err)
			assert.Equal(t, http.StatusFound, rec.Code)
			require.NotNil(t, apiClient.sentTokens)
			assert.Equal(t, tc.wantAccess, apiClient.sentTokens.IncludeOpenIDConnectClaimsInAccessToken)
			assert.Equal(t, tc.wantID, apiClient.sentTokens.IncludeOpenIDConnectClaimsInIDToken)
		})
	}

	t.Run("refused save redraws omitted body choices without query fallback", func(t *testing.T) {
		apiClient := &stubClientTokensAPIClient{client: &api.ClientResponse{ID: 7, ClientIdentifier: "spa"}}
		httpHelper := &stubHTTPHelper{}
		form := validTokensForm(url.Values{"tokenExpirationAmount": {"five"}})
		form.Del("includeOpenIDConnectClaimsInAccessToken")
		form.Del("includeOpenIDConnectClaimsInIdToken")

		postTokens(t, apiClient, httpHelper, form,
			"includeOpenIDConnectClaimsInAccessToken=on&includeOpenIDConnectClaimsInIdToken=off")

		require.NoError(t, httpHelper.err)
		assert.Zero(t, apiClient.tokensWrites)
		require.NotNil(t, httpHelper.bind)
		settings := reflect.ValueOf(httpHelper.bind["settings"])
		assert.Empty(t, settings.FieldByName("IncludeOpenIDConnectClaimsInAccessToken").String())
		assert.Empty(t, settings.FieldByName("IncludeOpenIDConnectClaimsInIDToken").String())
	})
}

// A refused requirement comes after the token settings were written, so the tab is drawn again from
// the client as it now stands, saying the settings were saved, with the refusal beside the switch,
// and nothing is redirected.
func TestHandleTokensPost_ARefusedRequirementLeavesTheTokenSettingsSaved(t *testing.T) {
	const refusal = "The admin console's client can't require DPoP for token requests."
	apiClient := &stubClientTokensAPIClient{
		client:  &api.ClientResponse{ID: 7, ClientIdentifier: "spa", TokenExpirationInSeconds: 300},
		updated: &api.ClientResponse{ID: 7, ClientIdentifier: "spa", TokenExpirationInSeconds: 600},
		dpopErr: &apiclient.APIError{Code: "handler.client_dpop.admin_console_not_allowed", Message: refusal,
			StatusCode: http.StatusBadRequest},
	}
	httpHelper := &stubHTTPHelper{}

	rec := postTokens(t, apiClient, httpHelper, validTokensForm(url.Values{
		"tokenExpirationAmount": {"10"}, "tokenExpirationUnit": {"minutes"}, "dpopBoundAccessTokens": {"on"}}), "")

	require.NoError(t, httpHelper.err)
	require.NotNil(t, httpHelper.bind, "the tokens page is rendered again")
	assert.Equal(t, refusal, httpHelper.bind["dpopError"])
	assert.Equal(t, true, httpHelper.bind["savedSuccessfully"], "the token settings were written before the refusal")
	assert.Nil(t, httpHelper.bind["error"], "the token settings' own error slot stays empty")
	assert.Empty(t, rec.Header().Get("Location"))
	assert.NotNil(t, httpHelper.bind["global"], "the global settings the choices name are drawn too")

	settings := reflect.ValueOf(httpHelper.bind["settings"])
	tokField := settings.FieldByName("TokenExpiration")
	require.True(t, tokField.IsValid(), "settings carries TokenExpiration FieldValue")
	assert.Equal(t, "10", tokField.FieldByName("Amount").String(), "the client as it now stands (600s -> 10 minutes)")
	assert.Equal(t, "minutes", tokField.FieldByName("Unit").String())
	assert.False(t, settings.FieldByName("DPoPBoundAccessTokens").Bool(), "the stored requirement, not the refused one")
}

// A refused token settings save, by the console or by the auth server, writes no requirement, and
// draws the tab again with the switch as submitted, as every other input is.
func TestHandleTokensPost_ARefusedTokenSettingsSaveWritesNoRequirement(t *testing.T) {
	testCases := []struct {
		name       string
		form       url.Values
		tokensErr  error
		wantWrites int
	}{
		{"a duration the console refuses", url.Values{"tokenExpirationAmount": {"five"}}, nil, 0},
		{"a negative duration the console refuses", url.Values{"tokenExpirationAmount": {"-5"}}, nil, 0},
		{"a duration the auth server refuses", url.Values{"refreshTokenOfflineIdleTimeoutAmount": {"25"}, "refreshTokenOfflineIdleTimeoutUnit": {"hours"}, "refreshTokenOfflineMaxLifetimeAmount": {"1"}, "refreshTokenOfflineMaxLifetimeUnit": {"days"}},
			&apiclient.APIError{Code: "handler.client_tokens.offline_idle_timeout_above_max_lifetime",
				Message: "The offline idle timeout can't be longer than the offline maximum lifetime.", StatusCode: http.StatusBadRequest}, 1},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			apiClient := &stubClientTokensAPIClient{client: &api.ClientResponse{ID: 7, ClientIdentifier: "spa"},
				tokensErr: tc.tokensErr}
			httpHelper := &stubHTTPHelper{}
			form := validTokensForm(tc.form)
			form.Set("dpopBoundAccessTokens", "on")

			postTokens(t, apiClient, httpHelper, form, "")

			require.NoError(t, httpHelper.err)
			assert.Equal(t, tc.wantWrites, apiClient.tokensWrites)
			assert.Zero(t, apiClient.dpopWrites)
			require.NotNil(t, httpHelper.bind)
			assert.NotEmpty(t, httpHelper.bind["error"])
			assert.True(t, reflect.ValueOf(httpHelper.bind["settings"]).FieldByName("DPoPBoundAccessTokens").Bool(),
				"the switch as submitted")
		})
	}
}

// Each token duration refusal from the auth server maps to the right amount input with actionable
// chosen-unit guidance without parsing translated prose, distinguishing any displayed inherited
// global limit from a possibly changed server limit (#911 decision 2, #1204 decision 7).
func TestHandleTokensPost_MapsRefusalCodesToTheirDurationField(t *testing.T) {
	testCases := []struct {
		name      string
		code      string
		message   string
		global    *api.ClientGlobalSettingsResponse
		extraForm url.Values
		wantField string
		wantMsg   string
	}{
		{
			name:      "token expiration out of range in months",
			code:      "handler.client_tokens.token_expiration_out_of_range",
			message:   "unparsed api prose",
			extraForm: url.Values{"tokenExpirationAmount": {"1"}, "tokenExpirationUnit": {"months"}},
			wantField: "tokenExpirationAmount",
			wantMsg:   "Enter at most 61 months (maximum: 160000000 seconds).",
		},
		{
			name:      "offline idle timeout out of range in weeks",
			code:      "handler.client_tokens.offline_idle_timeout_out_of_range",
			message:   "unparsed api prose",
			extraForm: url.Values{"refreshTokenOfflineIdleTimeoutAmount": {"1"}, "refreshTokenOfflineIdleTimeoutUnit": {"weeks"}},
			wantField: "refreshTokenOfflineIdleTimeoutAmount",
			wantMsg:   "Enter at most 264 weeks (maximum: 160000000 seconds).",
		},
		{
			name:    "offline idle timeout above client maximum lifetime in chosen unit",
			code:    "handler.client_tokens.offline_idle_timeout_above_max_lifetime",
			message: "unparsed api prose",
			extraForm: url.Values{
				"refreshTokenOfflineIdleTimeoutAmount": {"2"},
				"refreshTokenOfflineIdleTimeoutUnit":   {"days"},
				"refreshTokenOfflineMaxLifetimeAmount": {"36"},
				"refreshTokenOfflineMaxLifetimeUnit":   {"hours"},
			},
			wantField: "refreshTokenOfflineIdleTimeoutAmount",
			wantMsg:   "The offline idle timeout can't be longer than the offline maximum lifetime. Enter at most 1 day (maximum: 36 hours).",
		},
		{
			name:    "offline idle timeout above client maximum lifetime when no positive unit fits suggests smaller unit or 0",
			code:    "handler.client_tokens.offline_idle_timeout_above_max_lifetime",
			message: "unparsed api prose",
			extraForm: url.Values{
				"refreshTokenOfflineIdleTimeoutAmount": {"1"},
				"refreshTokenOfflineIdleTimeoutUnit":   {"days"},
				"refreshTokenOfflineMaxLifetimeAmount": {"12"},
				"refreshTokenOfflineMaxLifetimeUnit":   {"hours"},
			},
			wantField: "refreshTokenOfflineIdleTimeoutAmount",
			wantMsg:   "The offline idle timeout can't be longer than the offline maximum lifetime. No positive whole number fits in this unit (maximum: 12 hours). Choose a smaller unit, or enter 0 to use the global setting.",
		},
		{
			name:    "offline idle timeout above displayed inherited global maximum lifetime",
			code:    "handler.client_tokens.offline_idle_timeout_above_global_max_lifetime",
			message: "unparsed api prose",
			global:  &api.ClientGlobalSettingsResponse{RefreshTokenOfflineMaxLifetimeInSeconds: 2592000},
			extraForm: url.Values{
				"refreshTokenOfflineIdleTimeoutAmount": {"5"},
				"refreshTokenOfflineIdleTimeoutUnit":   {"weeks"},
				"refreshTokenOfflineMaxLifetimeAmount": {"0"},
				"refreshTokenOfflineMaxLifetimeUnit":   {"seconds"},
			},
			wantField: "refreshTokenOfflineIdleTimeoutAmount",
			wantMsg:   "The offline idle timeout can't be longer than the global offline maximum lifetime this client uses (displayed as 30 days; the server's limit may differ). Enter at most 4 weeks (maximum: 30 days).",
		},
		{
			name:    "offline idle timeout refused against concurrently lowered server global limit",
			code:    "handler.client_tokens.offline_idle_timeout_above_global_max_lifetime",
			message: "unparsed api prose",
			global:  &api.ClientGlobalSettingsResponse{RefreshTokenOfflineMaxLifetimeInSeconds: 31536000},
			extraForm: url.Values{
				"refreshTokenOfflineIdleTimeoutAmount": {"100"},
				"refreshTokenOfflineIdleTimeoutUnit":   {"days"},
				"refreshTokenOfflineMaxLifetimeAmount": {"0"},
				"refreshTokenOfflineMaxLifetimeUnit":   {"seconds"},
			},
			wantField: "refreshTokenOfflineIdleTimeoutAmount",
			wantMsg:   "The offline idle timeout can't be longer than the global offline maximum lifetime this client uses. The server's limit may have changed; reload the page, enter a shorter duration, or enter 0 to use the global setting.",
		},
		{
			name:      "offline max lifetime out of range in days",
			code:      "handler.client_tokens.offline_max_lifetime_out_of_range",
			message:   "unparsed api prose",
			extraForm: url.Values{"refreshTokenOfflineMaxLifetimeAmount": {"1"}, "refreshTokenOfflineMaxLifetimeUnit": {"days"}},
			wantField: "refreshTokenOfflineMaxLifetimeAmount",
			wantMsg:   "Enter at most 1851 days (maximum: 160000000 seconds).",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			apiClient := &stubClientTokensAPIClient{
				client: &api.ClientResponse{ID: 7, ClientIdentifier: "spa"},
				global: tc.global,
				tokensErr: &apiclient.APIError{
					Code:       tc.code,
					Message:    tc.message,
					StatusCode: http.StatusBadRequest,
				},
			}
			httpHelper := &stubHTTPHelper{}

			postTokens(t, apiClient, httpHelper, validTokensForm(tc.extraForm), "")

			require.NoError(t, httpHelper.err)
			require.NotNil(t, httpHelper.bind)
			assert.Equal(t, tc.wantMsg, httpHelper.bind["error"])
			assert.Equal(t, tc.wantField, httpHelper.bind["errorField"])
		})
	}
}

// All three client token override fields convert across all six units independently, keep zero
// inheritance in every unit, preserve fixed durations equal to the global setting, enforce
// pre-multiplication bounds with chosen-unit guidance, and refuse structurally unusable forms for
// review without calling the Admin API (#1204 decisions 4-7).
func TestHandleTokensPost_EnforcesWholeNumberUnitAndInheritanceRulesOnAllDurationFields(t *testing.T) {
	t.Run("accepts all spellings of zero across all six units, positive opt-out, and fixed equal to global", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			extra    url.Values
			wantExp  int
			wantIdle int
			wantMax  int
		}{
			{
				name: "zero spellings inherit in seconds, minutes and hours",
				extra: url.Values{
					"tokenExpirationAmount":                {"0"},
					"tokenExpirationUnit":                  {"seconds"},
					"refreshTokenOfflineIdleTimeoutAmount": {"+0"},
					"refreshTokenOfflineIdleTimeoutUnit":   {"minutes"},
					"refreshTokenOfflineMaxLifetimeAmount": {"-0"},
					"refreshTokenOfflineMaxLifetimeUnit":   {"hours"},
				},
				wantExp: 0, wantIdle: 0, wantMax: 0,
			},
			{
				name: "zero spellings inherit in days, weeks and months",
				extra: url.Values{
					"tokenExpirationAmount":                {" 000 "},
					"tokenExpirationUnit":                  {"days"},
					"refreshTokenOfflineIdleTimeoutAmount": {"+000"},
					"refreshTokenOfflineIdleTimeoutUnit":   {"weeks"},
					"refreshTokenOfflineMaxLifetimeAmount": {" -000 "},
					"refreshTokenOfflineMaxLifetimeUnit":   {"months"},
				},
				wantExp: 0, wantIdle: 0, wantMax: 0,
			},
			{
				name: "exact unit conversions: 90s, 1 week, 1 month",
				extra: url.Values{
					"tokenExpirationAmount":                {" +90 "},
					"tokenExpirationUnit":                  {"seconds"},
					"refreshTokenOfflineIdleTimeoutAmount": {"1"},
					"refreshTokenOfflineIdleTimeoutUnit":   {"weeks"},
					"refreshTokenOfflineMaxLifetimeAmount": {"1"},
					"refreshTokenOfflineMaxLifetimeUnit":   {"months"},
				},
				wantExp: 90, wantIdle: 604800, wantMax: 2592000,
			},
			{
				name: "90 minutes, 30 days, and 61 months ceiling",
				extra: url.Values{
					"tokenExpirationAmount":                {"90"},
					"tokenExpirationUnit":                  {"minutes"},
					"refreshTokenOfflineIdleTimeoutAmount": {"30"},
					"refreshTokenOfflineIdleTimeoutUnit":   {"days"},
					"refreshTokenOfflineMaxLifetimeAmount": {"61"},
					"refreshTokenOfflineMaxLifetimeUnit":   {"months"},
				},
				wantExp: 5400, wantIdle: 2592000, wantMax: 61 * 2592000,
			},
			{
				name: "fixed value equal to global 300s sends 300 rather than 0",
				extra: url.Values{
					"tokenExpirationAmount":                {"5"},
					"tokenExpirationUnit":                  {"minutes"},
					"refreshTokenOfflineIdleTimeoutAmount": {"0"},
					"refreshTokenOfflineIdleTimeoutUnit":   {"seconds"},
					"refreshTokenOfflineMaxLifetimeAmount": {"0"},
					"refreshTokenOfflineMaxLifetimeUnit":   {"seconds"},
				},
				wantExp: 300, wantIdle: 0, wantMax: 0,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				apiClient := &stubClientTokensAPIClient{client: &api.ClientResponse{ID: 7, ClientIdentifier: "spa"}}
				httpHelper := &stubHTTPHelper{}

				rec := postTokens(t, apiClient, httpHelper, validTokensForm(tc.extra), "")

				require.NoError(t, httpHelper.err)
				assert.Equal(t, http.StatusFound, rec.Code)
				require.Equal(t, 1, apiClient.tokensWrites)
				require.NotNil(t, apiClient.sentTokens)
				assert.Equal(t, tc.wantExp, apiClient.sentTokens.TokenExpirationInSeconds)
				assert.Equal(t, tc.wantIdle, apiClient.sentTokens.RefreshTokenOfflineIdleTimeoutInSeconds)
				assert.Equal(t, tc.wantMax, apiClient.sentTokens.RefreshTokenOfflineMaxLifetimeInSeconds)
			})
		}
	})

	fields := []struct {
		amountName string
		unitName   string
	}{
		{"tokenExpirationAmount", "tokenExpirationUnit"},
		{"refreshTokenOfflineIdleTimeoutAmount", "refreshTokenOfflineIdleTimeoutUnit"},
		{"refreshTokenOfflineMaxLifetimeAmount", "refreshTokenOfflineMaxLifetimeUnit"},
	}

	for _, f := range fields {
		for _, tc := range []struct {
			name    string
			entered string
			unit    string
			want    string
		}{
			{"blank", "", "seconds", "Enter a whole number using digits 0 to 9."},
			{"negative in seconds", "-1", "seconds", "Enter at least 0 seconds."},
			{"negative in minutes", "-1", "minutes", "Enter at least 0 minutes."},
			{"negative overflow", "-999999999999999999999", "hours", "Enter at least 0 hours."},
			{"decimal", "1.5", "hours", "Enter a whole number using digits 0 to 9."},
			{"comma decimal", "1,5", "days", "Enter a whole number using digits 0 to 9."},
			{"non-ASCII digits", "٣٠", "minutes", "Enter a whole number using digits 0 to 9."},
			{"malformed sign", "+-1", "seconds", "Enter a whole number using digits 0 to 9."},
			{"above max seconds", "160000001", "seconds", "Enter at most 160000000 seconds."},
			{"above max months", "62", "months", "Enter at most 61 months (maximum: 160000000 seconds)."},
			{"multiplication overflow in months", "999999999999999999999", "months", "Enter at most 61 months (maximum: 160000000 seconds)."},
		} {
			t.Run(f.amountName+"/"+tc.name, func(t *testing.T) {
				apiClient := &stubClientTokensAPIClient{client: &api.ClientResponse{ID: 7, ClientIdentifier: "spa"}}
				httpHelper := &stubHTTPHelper{}

				postTokens(t, apiClient, httpHelper, validTokensForm(url.Values{
					f.amountName: {tc.entered},
					f.unitName:   {tc.unit},
				}), "")

				require.NoError(t, httpHelper.err)
				assert.Zero(t, apiClient.tokensWrites, "nothing is sent to the API")
				assert.Zero(t, apiClient.dpopWrites, "DPoP is not written on refusal")
				require.NotNil(t, httpHelper.bind)
				assert.Equal(t, tc.want, httpHelper.bind["error"])
				assert.Equal(t, f.amountName, httpHelper.bind["errorField"])
			})
		}
	}

	t.Run("structurally unusable submissions write nothing and redraw current stored values for review", func(t *testing.T) {
		storedClient := &api.ClientResponse{
			ID:                                      7,
			ClientIdentifier:                        "spa",
			TokenExpirationInSeconds:                0,
			RefreshTokenOfflineIdleTimeoutInSeconds: 5400,
			RefreshTokenOfflineMaxLifetimeInSeconds: 2592000,
			IncludeOpenIDConnectClaimsInAccessToken: "off",
			IncludeOpenIDConnectClaimsInIDToken:     "on",
			DPoPBoundAccessTokens:                   true,
		}
		cases := []struct {
			name  string
			form  url.Values
			query string
		}{
			{
				name: "legacy seconds keys",
				form: url.Values{
					"tokenExpirationInSeconds":                {"300"},
					"refreshTokenOfflineIdleTimeoutInSeconds": {"3600"},
					"refreshTokenOfflineMaxLifetimeInSeconds": {"86400"},
					"includeOpenIDConnectClaimsInAccessToken": {"default"},
					"includeOpenIDConnectClaimsInIdToken":     {"default"},
				},
			},
			{
				name: "mixed legacy and new keys",
				form: validTokensForm(url.Values{"tokenExpirationInSeconds": {"300"}}),
			},
			{
				name: "missing unit part",
				form: func() url.Values {
					f := validTokensForm(nil)
					f.Del("tokenExpirationUnit")
					return f
				}(),
			},
			{
				name: "missing amount part",
				form: func() url.Values {
					f := validTokensForm(nil)
					f.Del("refreshTokenOfflineIdleTimeoutAmount")
					return f
				}(),
			},
			{
				name: "duplicate unit part",
				form: validTokensForm(url.Values{"tokenExpirationUnit": {"minutes", "hours"}}),
			},
			{
				name: "unknown form key",
				form: validTokensForm(url.Values{"unexpectedField": {"1"}}),
			},
			{
				name: "invalid unit",
				form: validTokensForm(url.Values{"tokenExpirationUnit": {"years"}}),
			},
			{
				name:  "query-only duration parts",
				form:  url.Values{"includeOpenIDConnectClaimsInAccessToken": {"default"}, "includeOpenIDConnectClaimsInIdToken": {"default"}},
				query: "tokenExpirationAmount=5&tokenExpirationUnit=minutes&refreshTokenOfflineIdleTimeoutAmount=1&refreshTokenOfflineIdleTimeoutUnit=hours&refreshTokenOfflineMaxLifetimeAmount=1&refreshTokenOfflineMaxLifetimeUnit=days",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				apiClient := &stubClientTokensAPIClient{client: storedClient}
				httpHelper := &stubHTTPHelper{}

				rec := postTokens(t, apiClient, httpHelper, tc.form, tc.query)

				require.NoError(t, httpHelper.err)
				assert.Zero(t, apiClient.tokensWrites, "no token write on unusable form")
				assert.Zero(t, apiClient.dpopWrites, "no DPoP write on unusable form")
				assert.Empty(t, rec.Header().Get("Location"))
				require.NotNil(t, httpHelper.bind)
				assert.Empty(t, httpHelper.bind["errorField"], "stale form review is a top notice")
				assert.Equal(t, "This page is out of date or incomplete. Nothing was saved: review the current settings and reapply your changes.", httpHelper.bind["error"])

				settings := reflect.ValueOf(httpHelper.bind["settings"])
				tok := settings.FieldByName("TokenExpiration")
				require.True(t, tok.IsValid())
				assert.Equal(t, "0", tok.FieldByName("Amount").String())
				assert.Equal(t, "seconds", tok.FieldByName("Unit").String())
				idle := settings.FieldByName("RefreshTokenOfflineIdleTimeout")
				assert.Equal(t, "90", idle.FieldByName("Amount").String())
				assert.Equal(t, "minutes", idle.FieldByName("Unit").String())
				maxLife := settings.FieldByName("RefreshTokenOfflineMaxLifetime")
				assert.Equal(t, "30", maxLife.FieldByName("Amount").String())
				assert.Equal(t, "days", maxLife.FieldByName("Unit").String())
				assert.Equal(t, "off", settings.FieldByName("IncludeOpenIDConnectClaimsInAccessToken").String())
				assert.Equal(t, "on", settings.FieldByName("IncludeOpenIDConnectClaimsInIDToken").String())
				assert.True(t, settings.FieldByName("DPoPBoundAccessTokens").Bool())
			})
		}
	})
}

// HandleTokensGet opens stored seconds in the largest exact whole unit through days, and 0
// inheritance as 0 seconds (#1204 decisions 4 and 5).
func TestHandleTokensGet_OpensStoredDurationsInLargestExactUnitThroughDays(t *testing.T) {
	client := &api.ClientResponse{
		ID:                                      7,
		ClientIdentifier:                        "spa",
		TokenExpirationInSeconds:                0,
		RefreshTokenOfflineIdleTimeoutInSeconds: 604800,
		RefreshTokenOfflineMaxLifetimeInSeconds: 2592000,
	}
	httpHelper := &stubHTTPHelper{}
	req := handlertest.Request(http.MethodGet, "/admin/clients/7/tokens",
		handlertest.WithAccessToken(), handlertest.WithPathValue("clientId", "7"))

	HandleTokensGet(httpHelper, newTestSessionStore(), &stubClientTokensAPIClient{client: client}).
		ServeHTTP(httptest.NewRecorder(), req)

	require.NoError(t, httpHelper.err)
	require.NotNil(t, httpHelper.bind)
	settings := reflect.ValueOf(httpHelper.bind["settings"])
	tok := settings.FieldByName("TokenExpiration")
	require.True(t, tok.IsValid())
	assert.Equal(t, "0", tok.FieldByName("Amount").String())
	assert.Equal(t, "seconds", tok.FieldByName("Unit").String())
	idle := settings.FieldByName("RefreshTokenOfflineIdleTimeout")
	assert.Equal(t, "7", idle.FieldByName("Amount").String())
	assert.Equal(t, "days", idle.FieldByName("Unit").String())
	maxLife := settings.FieldByName("RefreshTokenOfflineMaxLifetime")
	assert.Equal(t, "30", maxLife.FieldByName("Amount").String())
	assert.Equal(t, "days", maxLife.FieldByName("Unit").String())
}

// When a refused POST redraws the tab read-only because CallerCan.Change is now false (for example
// after another administrator turned on administrative scopes for the client), bind the stored
// client's values so the read-only list renders fixed durations as durations rather than 0 /
// inherited (#1204 decisions 5 and 9).
func TestHandleTokensPost_ReadOnlyRefusalRedrawsStoredClient(t *testing.T) {
	stored := &api.ClientResponse{
		ID:                                      7,
		ClientIdentifier:                        "portal",
		TokenExpirationInSeconds:                300,
		RefreshTokenOfflineIdleTimeoutInSeconds: 3600,
		RefreshTokenOfflineMaxLifetimeInSeconds: 86400,
		IncludeOpenIDConnectClaimsInAccessToken: "off",
		IncludeOpenIDConnectClaimsInIDToken:     "on",
		DPoPBoundAccessTokens:                   true,
	}

	cases := []struct {
		name      string
		form      url.Values
		tokensErr error
	}{
		{
			name: "API 403 manage-scope refusal",
			form: validTokensForm(url.Values{
				"tokenExpirationAmount":                   {"10"},
				"tokenExpirationUnit":                     {"minutes"},
				"includeOpenIDConnectClaimsInAccessToken": {"on"},
			}),
			tokensErr: &apiclient.APIError{
				StatusCode: http.StatusForbidden,
				Code:       "MANAGE_SCOPE_REQUIRED",
				Message:    "Only a person who holds authserver:manage can change this.",
			},
		},
		{
			name: "local invalid amount refusal",
			form: validTokensForm(url.Values{
				"tokenExpirationAmount": {"not-a-number"},
				"tokenExpirationUnit":   {"minutes"},
			}),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			apiClient := &stubClientTokensAPIClient{
				client:    stored,
				callerCan: &api.ClientCallerCanResponse{Change: false},
				tokensErr: tc.tokensErr,
			}
			httpHelper := &stubHTTPHelper{}

			rec := postTokens(t, apiClient, httpHelper, tc.form, "")

			require.NoError(t, httpHelper.err)
			assert.Empty(t, rec.Header().Get("Location"))
			require.NotNil(t, httpHelper.bind)
			assert.Equal(t, api.ClientCallerCanResponse{Change: false}, httpHelper.bind["callerCan"])
			assert.Equal(t, ClientTokensFrom(stored), httpHelper.bind["settings"])
		})
	}
}
