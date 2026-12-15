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
	return &api.GetClientResponse{
		Client:         *s.client,
		GlobalSettings: api.ClientGlobalSettingsResponse{TokenExpirationInSeconds: 300},
		CallerCan:      api.ClientCallerCanResponse{Change: true},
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
		"tokenExpirationInSeconds":                {"300"},
		"refreshTokenOfflineIdleTimeoutInSeconds": {"3600"},
		"refreshTokenOfflineMaxLifetimeInSeconds": {"86400"},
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
		form := validTokensForm(url.Values{"tokenExpirationInSeconds": {"five"}})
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
		"tokenExpirationInSeconds": {"600"}, "dpopBoundAccessTokens": {"on"}}), "")

	require.NoError(t, httpHelper.err)
	require.NotNil(t, httpHelper.bind, "the tokens page is rendered again")
	assert.Equal(t, refusal, httpHelper.bind["dpopError"])
	assert.Equal(t, true, httpHelper.bind["savedSuccessfully"], "the token settings were written before the refusal")
	assert.Nil(t, httpHelper.bind["error"], "the token settings' own error slot stays empty")
	assert.Empty(t, rec.Header().Get("Location"))
	assert.NotNil(t, httpHelper.bind["global"], "the global settings the choices name are drawn too")

	settings := reflect.ValueOf(httpHelper.bind["settings"])
	assert.Equal(t, "600", settings.FieldByName("TokenExpirationInSeconds").String(), "the client as it now stands")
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
		{"a duration the console refuses", url.Values{"tokenExpirationInSeconds": {"five"}}, nil, 0},
		{"a negative duration the console refuses", url.Values{"tokenExpirationInSeconds": {"-5"}}, nil, 0},
		{"a duration the auth server refuses", url.Values{"refreshTokenOfflineIdleTimeoutInSeconds": {"90000"}, "refreshTokenOfflineMaxLifetimeInSeconds": {"86400"}},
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

// Each token duration refusal from the auth server maps to the field it is about, including an
// idle timeout that exceeds an inherited global maximum lifetime (#911 decision 2).
func TestHandleTokensPost_MapsRefusalCodesToTheirDurationField(t *testing.T) {
	testCases := []struct {
		name      string
		code      string
		message   string
		wantField string
	}{
		{
			name:      "token expiration out of range",
			code:      "handler.client_tokens.token_expiration_out_of_range",
			message:   "Token lifetime must be between 0 and 160000000 seconds.",
			wantField: "tokenExpirationInSeconds",
		},
		{
			name:      "offline idle timeout out of range",
			code:      "handler.client_tokens.offline_idle_timeout_out_of_range",
			message:   "Offline idle timeout must be between 0 and 160000000 seconds.",
			wantField: "refreshTokenOfflineIdleTimeoutInSeconds",
		},
		{
			name:      "offline idle timeout above client maximum lifetime",
			code:      "handler.client_tokens.offline_idle_timeout_above_max_lifetime",
			message:   "The offline idle timeout can't be longer than the offline maximum lifetime.",
			wantField: "refreshTokenOfflineIdleTimeoutInSeconds",
		},
		{
			name:      "offline idle timeout above inherited global maximum lifetime",
			code:      "handler.client_tokens.offline_idle_timeout_above_global_max_lifetime",
			message:   "The offline idle timeout can't be longer than the global offline maximum lifetime of 31536000 seconds, which this client uses.",
			wantField: "refreshTokenOfflineIdleTimeoutInSeconds",
		},
		{
			name:      "offline max lifetime out of range",
			code:      "handler.client_tokens.offline_max_lifetime_out_of_range",
			message:   "Offline maximum lifetime must be between 0 and 160000000 seconds.",
			wantField: "refreshTokenOfflineMaxLifetimeInSeconds",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			apiClient := &stubClientTokensAPIClient{
				client: &api.ClientResponse{ID: 7, ClientIdentifier: "spa"},
				tokensErr: &apiclient.APIError{
					Code:       tc.code,
					Message:    tc.message,
					StatusCode: http.StatusBadRequest,
				},
			}
			httpHelper := &stubHTTPHelper{}

			postTokens(t, apiClient, httpHelper, validTokensForm(url.Values{
				"refreshTokenOfflineIdleTimeoutInSeconds": {"31536001"},
				"refreshTokenOfflineMaxLifetimeInSeconds": {"0"},
			}), "")

			require.NoError(t, httpHelper.err)
			require.NotNil(t, httpHelper.bind)
			assert.Equal(t, tc.message, httpHelper.bind["error"])
			assert.Equal(t, tc.wantField, httpHelper.bind["errorField"])
		})
	}
}

// All three client token override fields follow decision 7's whole-number and inheritance rules:
// all spellings of zero (0, +0, -0, 000) inherit as 0, optional leading '+' and leading zeros
// succeed, while negative values, blank, decimals, non-ASCII digits, malformed signs, above-max
// and overflowing values are refused at their field without calling the Admin API (#1204 decision 7).
func TestHandleTokensPost_EnforcesWholeNumberAndInheritanceRulesOnAllDurationFields(t *testing.T) {
	t.Run("accepts all spellings of zero, leading plus, leading zeros and surrounding whitespace", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			exp      string
			idle     string
			maxLife  string
			wantExp  int
			wantIdle int
			wantMax  int
		}{
			{"zero spellings inherit as 0", "0", "+0", "-0", 0, 0, 0},
			{"leading-zero spellings inherit as 0", " 000 ", "+000", " -000 ", 0, 0, 0},
			{"leading plus, leading zeros and max boundary", " +90 ", "007", "+160000000", 90, 7, 160000000},
		} {
			t.Run(tc.name, func(t *testing.T) {
				apiClient := &stubClientTokensAPIClient{client: &api.ClientResponse{ID: 7, ClientIdentifier: "spa"}}
				httpHelper := &stubHTTPHelper{}

				rec := postTokens(t, apiClient, httpHelper, validTokensForm(url.Values{
					"tokenExpirationInSeconds":                {tc.exp},
					"refreshTokenOfflineIdleTimeoutInSeconds": {tc.idle},
					"refreshTokenOfflineMaxLifetimeInSeconds": {tc.maxLife},
				}), "")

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
		field      string
		malformed  string
		outOfRange string
	}{
		{
			field:      "tokenExpirationInSeconds",
			malformed:  "Enter the token lifetime as a whole number of seconds using digits 0 to 9.",
			outOfRange: "Token lifetime must be between 0 and 160000000 seconds.",
		},
		{
			field:      "refreshTokenOfflineIdleTimeoutInSeconds",
			malformed:  "Enter the offline idle timeout as a whole number of seconds using digits 0 to 9.",
			outOfRange: "Offline idle timeout must be between 0 and 160000000 seconds.",
		},
		{
			field:      "refreshTokenOfflineMaxLifetimeInSeconds",
			malformed:  "Enter the offline maximum lifetime as a whole number of seconds using digits 0 to 9.",
			outOfRange: "Offline maximum lifetime must be between 0 and 160000000 seconds.",
		},
	}

	for _, f := range fields {
		for _, tc := range []struct {
			name    string
			entered string
			want    string
		}{
			{"blank", "", f.malformed},
			{"negative", "-1", f.outOfRange},
			{"negative overflow", "-999999999999999999999", f.outOfRange},
			{"decimal", "1.5", f.malformed},
			{"comma decimal", "1,5", f.malformed},
			{"non-ASCII digits", "٣٠", f.malformed},
			{"malformed sign", "+-1", f.malformed},
			{"above max", "160000001", f.outOfRange},
			{"overflow", "999999999999999999999", f.outOfRange},
		} {
			t.Run(f.field+"/"+tc.name, func(t *testing.T) {
				apiClient := &stubClientTokensAPIClient{client: &api.ClientResponse{ID: 7, ClientIdentifier: "spa"}}
				httpHelper := &stubHTTPHelper{}

				postTokens(t, apiClient, httpHelper, validTokensForm(url.Values{f.field: {tc.entered}}), "")

				require.NoError(t, httpHelper.err)
				assert.Zero(t, apiClient.tokensWrites, "nothing is sent to the API")
				require.NotNil(t, httpHelper.bind)
				assert.Equal(t, tc.want, httpHelper.bind["error"])
				assert.Equal(t, f.field, httpHelper.bind["errorField"])
			})
		}
	}
}
