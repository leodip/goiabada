package adminclienthandlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/inputvalidation"
	"github.com/leodip/goiabada/core/oauth"
)

// stubAdministrativeScopesAPIClient implements the Settings tab's port: the client the tab is drawn
// from, the brands its Brand select offers, and the settings', the allowance's and the brand's
// writes, each recording what it was sent and in which order.
type stubAdministrativeScopesAPIClient struct {
	client         *api.ClientResponse
	globalSettings api.ClientGlobalSettingsResponse
	// brands is what the brands' read answers.
	brands []api.BrandResponse
	// brandErr is what the brand's write answers; brandAnswer the client it answers otherwise.
	brandErr    error
	brandAnswer *api.ClientResponse
	sentBrand   *api.UpdateClientBrandRequest
	sentBrandTo int64
	sentBrandAs string
	brandWrites int
	// writes names each write in the order it was made.
	writes []string
	// updated is what the settings' write answers, the client as it then stands.
	updated *api.ClientResponse
	// settingsErr and updateErr are what the settings' write and the allowance's answer.
	settingsErr error
	updateErr   error

	// sentSettings is what the settings' write was last sent.
	sentSettings            *api.UpdateClientSettingsRequest
	sentAllowance           *api.UpdateClientAdministrativeScopesRequest
	sentAllowanceTo         int64
	sentAllowanceAs         string
	allowanceWrites         int
	sentTrustedFirstParty   *api.UpdateClientTrustedFirstPartyRequest
	sentTrustedFirstPartyTo int64
	sentTrustedFirstPartyAs string
	trustedFirstPartyWrites int
	trustedFirstPartyErr    error
	settingsWrites          int
}

func (s *stubAdministrativeScopesAPIClient) GetClient(_ context.Context, _ string, _ int64) (*api.GetClientResponse, error) {
	if s.client == nil {
		return nil, nil
	}
	return &api.GetClientResponse{
		Client:         *s.client,
		GlobalSettings: s.globalSettings,
		CallerCan: api.ClientCallerCanResponse{
			Change:                     true,
			SwitchAdministrativeScopes: true,
			SwitchTrustedFirstParty:    true,
		},
	}, nil
}

func (s *stubAdministrativeScopesAPIClient) UpdateClient(_ context.Context, _ string, _ int64,
	request *api.UpdateClientSettingsRequest) (*api.ClientResponse, error) {
	s.settingsWrites++
	s.writes = append(s.writes, "settings")
	s.sentSettings = request
	if s.settingsErr != nil {
		return nil, s.settingsErr
	}
	if s.updated != nil {
		return s.updated, nil
	}
	return s.client, nil
}

func (s *stubAdministrativeScopesAPIClient) UpdateClientAdministrativeScopes(_ context.Context, accessToken string,
	clientID int64, request *api.UpdateClientAdministrativeScopesRequest) (*api.ClientResponse, error) {
	s.allowanceWrites++
	s.writes = append(s.writes, "allowance")
	s.sentAllowance = request
	s.sentAllowanceTo = clientID
	s.sentAllowanceAs = accessToken
	if s.updateErr != nil {
		return nil, s.updateErr
	}
	return s.client, nil
}

func (s *stubAdministrativeScopesAPIClient) UpdateClientTrustedFirstParty(_ context.Context, accessToken string,
	clientID int64, request *api.UpdateClientTrustedFirstPartyRequest) (*api.ClientResponse, error) {
	s.trustedFirstPartyWrites++
	s.writes = append(s.writes, "trustedFirstParty")
	s.sentTrustedFirstParty = request
	s.sentTrustedFirstPartyTo = clientID
	s.sentTrustedFirstPartyAs = accessToken
	if s.trustedFirstPartyErr != nil {
		return nil, s.trustedFirstPartyErr
	}
	return s.client, nil
}

func (s *stubAdministrativeScopesAPIClient) GetLookupBrands(_ context.Context, _ string) ([]api.LookupBrandResponse, error) {
	out := make([]api.LookupBrandResponse, len(s.brands))
	for i, b := range s.brands {
		out[i] = api.LookupBrandResponse{ID: b.ID, Name: b.Name, IsDefault: b.IsDefault}
	}
	return out, nil
}

func (s *stubAdministrativeScopesAPIClient) UpdateClientBrand(_ context.Context, accessToken string, clientID int64,
	request *api.UpdateClientBrandRequest) (*api.ClientResponse, error) {
	s.brandWrites++
	s.writes = append(s.writes, "brand")
	s.sentBrand = request
	s.sentBrandTo = clientID
	s.sentBrandAs = accessToken
	if s.brandErr != nil {
		return nil, s.brandErr
	}
	if s.brandAnswer != nil {
		return s.brandAnswer, nil
	}
	return s.client, nil
}

// invalidationRecorder stands in for the console's cache of the public settings, counting the
// times it was dropped.
type invalidationRecorder struct {
	invalidations int
}

func (c *invalidationRecorder) Invalidate() {
	c.invalidations++
}

// manageGrant is the scope an administrator holding authserver:manage was granted, the one scope the
// auth server lets switch the allowance.
const manageGrant = "openid authserver:manage"

// postSettings posts the Settings tab for client 7 with form, and with query on the URL when given,
// as an administrator granted scope.
func postSettings(t *testing.T, apiClient clientSettingsPostAPI, httpHelper *stubHTTPHelper, form url.Values, query string, scope ...string) *httptest.ResponseRecorder {
	t.Helper()
	return postSettingsDropping(t, apiClient, httpHelper, &invalidationRecorder{}, form, query, scope...)
}

// postSettingsDropping posts the Settings tab as postSettings does, with cache standing for the
// console's cached public settings. When form omits expectedSettings, description or displayName
// and apiClient is a stubAdministrativeScopesAPIClient, it fills the page-load baseline from the
// stub's stored client so existing form-behavior tests exercise a valid baseline.
func postSettingsDropping(t *testing.T, apiClient clientSettingsPostAPI, httpHelper *stubHTTPHelper, cache *invalidationRecorder,
	form url.Values, query string, scope ...string) *httptest.ResponseRecorder {
	t.Helper()
	cloned := make(url.Values, len(form)+3)
	for k, v := range form {
		cloned[k] = append([]string(nil), v...)
	}
	if stub, ok := apiClient.(*stubAdministrativeScopesAPIClient); ok && stub.client != nil {
		if _, hasExp := cloned["expectedSettings"]; !hasExp {
			cloned.Set("expectedSettings", encodeClientExpectedFormRaw(t, stub.client))
		}
		if _, hasDesc := cloned["description"]; !hasDesc {
			cloned.Set("description", stub.client.Description)
		}
		if _, hasName := cloned["displayName"]; !hasName {
			cloned.Set("displayName", stub.client.DisplayName)
		}
	}
	target := "/admin/clients/7/settings"
	if query != "" {
		target += "?" + query
	}
	grant := manageGrant
	if len(scope) > 0 {
		grant = scope[0]
	}
	req := handlertest.Request(http.MethodPost, target,
		handlertest.WithJWTInfo(oauthclient.JWTInfo{TokenResponse: oauth.TokenResponse{AccessToken: handlertest.AccessToken, Scope: grant}}),
		handlertest.WithPathValue("clientId", "7"), handlertest.WithForm(cloned))
	rec := httptest.NewRecorder()
	HandleSettingsPost(httpHelper, newTestSessionStore(), apiClient, cache, nil, consoleBaseURL).ServeHTTP(rec, req)
	return rec
}

// The switch shows the allowance the auth server answers: on for an allowed client, off for one
// that is not, and on for the admin console's own client, which the page marks as system-level so
// the template can disable it (#499 decision 5).
func TestHandleSettingsGet_BindsTheAdministrativeScopesAllowance(t *testing.T) {
	testCases := []struct {
		name        string
		client      *api.ClientResponse
		wantAllowed bool
		wantSystem  bool
	}{
		{
			name:        "an allowed client",
			client:      &api.ClientResponse{ID: 7, ClientIdentifier: "ops-tool", AdministrativeScopesAllowed: true},
			wantAllowed: true,
		},
		{
			name:   "a client that is not allowed",
			client: &api.ClientResponse{ID: 7, ClientIdentifier: "portal"},
		},
		{
			name: "the admin console's client",
			client: &api.ClientResponse{ID: 7, ClientIdentifier: "admin-console-client",
				AdministrativeScopesAllowed: true, IsSystemLevelClient: true},
			wantAllowed: true,
			wantSystem:  true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			httpHelper := &stubHTTPHelper{}
			req := handlertest.Request(http.MethodGet, "/admin/clients/7/settings",
				handlertest.WithAccessToken(), handlertest.WithPathValue("clientId", "7"))

			HandleSettingsGet(httpHelper, newTestSessionStore(), &stubAdministrativeScopesAPIClient{client: tc.client}).
				ServeHTTP(httptest.NewRecorder(), req)

			require.NoError(t, httpHelper.err)
			require.NotNil(t, httpHelper.bind, "the handler rendered nothing")
			bound := reflect.ValueOf(httpHelper.bind["client"])
			assert.Equal(t, tc.wantAllowed, bound.FieldByName("AdministrativeScopesAllowed").Bool())
			assert.Equal(t, tc.wantSystem, bound.FieldByName("IsSystemLevelClient").Bool())
		})
	}
}

// The tab is told whether the client registered itself, so the template can keep its identifier
// read-only: on for a self-registered client, off for one an administrator created.
func TestHandleSettingsGet_BindsWhetherTheClientRegisteredItself(t *testing.T) {
	for _, createdViaDCR := range []bool{true, false} {
		httpHelper := &stubHTTPHelper{}
		req := handlertest.Request(http.MethodGet, "/admin/clients/7/settings",
			handlertest.WithAccessToken(), handlertest.WithPathValue("clientId", "7"))
		client := &api.ClientResponse{ID: 7, ClientIdentifier: "dcr_a3f9e1b2", CreatedViaDCR: createdViaDCR}

		HandleSettingsGet(httpHelper, newTestSessionStore(), &stubAdministrativeScopesAPIClient{client: client}).
			ServeHTTP(httptest.NewRecorder(), req)

		require.NoError(t, httpHelper.err)
		require.NotNil(t, httpHelper.bind, "the handler rendered nothing")
		assert.Equal(t, createdViaDCR, reflect.ValueOf(httpHelper.bind["client"]).FieldByName("CreatedViaDCR").Bool())
	}
}

// One Save stores the whole tab (#542): the settings, then the allowance through its own route, and
// the allowance only when the switch differs from the stored one, so an administrator without
// authserver:manage saves the other settings as before. Only the checkbox's own value switches it
// on; anything else fails closed, as a security switch should.
func TestHandleSettingsPost_WritesTheAllowanceOnlyWhenItChanged(t *testing.T) {
	testCases := []struct {
		name        string
		stored      bool
		form        url.Values
		wantWrite   bool
		wantAllowed bool
	}{
		{"switched on", false, url.Values{"administrativeScopesAllowed": {"on"}}, true, true},
		{"switched off, which a browser submits as nothing", true, url.Values{}, true, false},
		{"left off", false, url.Values{}, false, false},
		{"left on", true, url.Values{"administrativeScopesAllowed": {"on"}}, false, false},
		{"a value the checkbox never sends, over an allowed client", true, url.Values{"administrativeScopesAllowed": {"off"}}, true, false},
		{"a value the checkbox never sends, over a client not allowed", false, url.Values{"administrativeScopesAllowed": {"off"}}, false, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			apiClient := &stubAdministrativeScopesAPIClient{client: &api.ClientResponse{ID: 7, ClientIdentifier: "ops-tool",
				AdministrativeScopesAllowed: tc.stored}}
			httpHelper := &stubHTTPHelper{}

			rec := postSettings(t, apiClient, httpHelper, tc.form, "")

			require.NoError(t, httpHelper.err)
			assert.Equal(t, 1, apiClient.settingsWrites, "the settings are written by every save")
			if !tc.wantWrite {
				assert.Zero(t, apiClient.allowanceWrites, "an unchanged allowance is not written")
			} else {
				require.Equal(t, 1, apiClient.allowanceWrites, "a changed allowance is written once")
				require.NotNil(t, apiClient.sentAllowance.Allowed, "allowed is always sent, never left for the server to refuse")
				assert.Equal(t, tc.wantAllowed, *apiClient.sentAllowance.Allowed)
				assert.Equal(t, int64(7), apiClient.sentAllowanceTo)
				assert.Equal(t, handlertest.AccessToken, apiClient.sentAllowanceAs)
			}
			assert.Equal(t, http.StatusFound, rec.Code)
			assert.Equal(t, consoleBaseURL+"/admin/clients/7/settings", rec.Header().Get("Location"))
		})
	}
}

// The admin console's own client is always allowed: its switch is drawn disabled, so a browser never
// submits it, and the save never writes it, whatever the body says.
func TestHandleSettingsPost_NeverWritesASystemLevelClientsAllowance(t *testing.T) {
	for _, form := range []url.Values{{}, {"administrativeScopesAllowed": {"on"}}} {
		apiClient := &stubAdministrativeScopesAPIClient{client: &api.ClientResponse{ID: 7, ClientIdentifier: "admin-console-client",
			AdministrativeScopesAllowed: true, IsSystemLevelClient: true}}

		postSettings(t, apiClient, &stubHTTPHelper{}, form, "")

		assert.Equal(t, 1, apiClient.settingsWrites)
		assert.Zero(t, apiClient.allowanceWrites, "form %v", form)
	}
}

// The switch is read from the request body alone. A switch in the URL is not a submission of the
// form, so it switches nothing on.
func TestHandleSettingsPost_IgnoresTheSwitchInTheQuery(t *testing.T) {
	apiClient := &stubAdministrativeScopesAPIClient{client: &api.ClientResponse{ID: 7, ClientIdentifier: "ops-tool"}}
	httpHelper := &stubHTTPHelper{}

	rec := postSettings(t, apiClient, httpHelper, url.Values{}, "administrativeScopesAllowed=on")

	require.NoError(t, httpHelper.err)
	assert.Equal(t, http.StatusFound, rec.Code)
	assert.Equal(t, 1, apiClient.settingsWrites, "the settings save itself still succeeded")
	assert.Zero(t, apiClient.allowanceWrites, "the stored allowance is off and the body says off")
}

// A refused allowance comes after the settings were written, so the tab is drawn again from the
// client as it now stands, saying the settings were saved, with the refusal beside the switch, and
// nothing is redirected.
func TestHandleSettingsPost_ARefusedAllowanceLeavesTheSettingsSaved(t *testing.T) {
	const refusal = "Only authserver:manage may switch this."
	apiClient := &stubAdministrativeScopesAPIClient{
		client:    &api.ClientResponse{ID: 7, ClientIdentifier: "ops-tool", DisplayName: "Ops"},
		updated:   &api.ClientResponse{ID: 7, ClientIdentifier: "ops-tool", DisplayName: "Ops tool"},
		updateErr: &apiclient.APIError{Code: "VALIDATION_ERROR", Message: refusal, StatusCode: http.StatusBadRequest},
	}
	httpHelper := &stubHTTPHelper{}

	rec := postSettings(t, apiClient, httpHelper, url.Values{"displayName": {"Ops tool"}, "administrativeScopesAllowed": {"on"}}, "")

	require.NoError(t, httpHelper.err)
	require.NotNil(t, httpHelper.bind, "the settings page is rendered again")
	assert.Equal(t, refusal, httpHelper.bind["administrativeScopesError"])
	assert.Equal(t, true, httpHelper.bind["savedSuccessfully"], "the settings were written before the refusal")
	assert.Nil(t, httpHelper.bind["error"], "the settings form's own error slot stays empty")
	assert.Empty(t, rec.Header().Get("Location"))

	bound := reflect.ValueOf(httpHelper.bind["client"])
	assert.Equal(t, "Ops tool", bound.FieldByName("DisplayName").String(), "the client as it now stands")
	assert.False(t, bound.FieldByName("AdministrativeScopesAllowed").Bool(), "the stored allowance, not the refused one")
}

// A refused settings save writes no allowance, and draws the tab again with the switch as submitted,
// as every other input is.
func TestHandleSettingsPost_ARefusedSettingsSaveWritesNoAllowance(t *testing.T) {
	apiClient := &stubAdministrativeScopesAPIClient{
		client:      &api.ClientResponse{ID: 7, ClientIdentifier: "ops-tool"},
		settingsErr: &apiclient.APIError{Code: "VALIDATION_ERROR", Message: "Invalid website URL.", StatusCode: http.StatusBadRequest},
	}
	httpHelper := &stubHTTPHelper{}

	postSettings(t, apiClient, httpHelper, url.Values{"websiteUrl": {"not a url"}, "administrativeScopesAllowed": {"on"}}, "")

	require.NoError(t, httpHelper.err)
	assert.Zero(t, apiClient.allowanceWrites)
	require.NotNil(t, httpHelper.bind)
	assert.Equal(t, "Invalid website URL.", httpHelper.bind["error"])
	assert.True(t, reflect.ValueOf(httpHelper.bind["client"]).FieldByName("AdministrativeScopesAllowed").Bool(),
		"the switch as submitted")
	assert.False(t, reflect.ValueOf(httpHelper.bind["storedClient"]).FieldByName("AdministrativeScopesAllowed").Bool(),
		"and the stored allowance, which the switching-on question compares against")
}

// Only authserver:manage switches the allowance. For an administrator without it the switch is drawn
// disabled and never submitted, so the save keeps the stored allowance whatever the body says, and
// writes every other setting as before.
func TestHandleSettingsPost_WithoutManageTheAllowanceStands(t *testing.T) {
	for _, stored := range []bool{true, false} {
		for _, form := range []url.Values{{}, {"administrativeScopesAllowed": {"on"}}} {
			apiClient := &stubAdministrativeScopesAPIClient{client: &api.ClientResponse{ID: 7, ClientIdentifier: "ops-tool",
				AdministrativeScopesAllowed: stored}}
			httpHelper := &stubHTTPHelper{}

			rec := postSettings(t, apiClient, httpHelper, form, "", "openid authserver:manage-clients")

			require.NoError(t, httpHelper.err)
			assert.Equal(t, 1, apiClient.settingsWrites)
			assert.Zero(t, apiClient.allowanceWrites, "stored %v, form %v", stored, form)
			assert.Equal(t, http.StatusFound, rec.Code)
		}
	}
}

// The tab shows the client's own website, privacy policy and terms of service URLs as the auth server
// answers them, each with its own problems (#622 decision 12).
func TestHandleSettingsGet_BindsTheClientsDocumentURLs(t *testing.T) {
	httpHelper := &stubHTTPHelper{}
	req := handlertest.Request(http.MethodGet, "/admin/clients/7/settings",
		handlertest.WithAccessToken(), handlertest.WithPathValue("clientId", "7"))
	client := &api.ClientResponse{ID: 7, ClientIdentifier: "portal",
		WebsiteURL: "https:///portal", PrivacyPolicyURL: "https://portal.example.com/privacy[1]",
		TermsOfServiceURL:         "https://portal.example.com/terms[1]",
		WebsiteURLProblems:        []api.URIProblemResponse{{Rule: "invalid_syntax", Message: "Check the website URL."}},
		PrivacyPolicyURLProblems:  []api.URIProblemResponse{{Rule: "invalid_syntax", Message: "Check the privacy URL."}},
		TermsOfServiceURLProblems: []api.URIProblemResponse{{Rule: "invalid_syntax", Message: "Check the terms URL."}}}

	HandleSettingsGet(httpHelper, newTestSessionStore(), &stubAdministrativeScopesAPIClient{client: client}).
		ServeHTTP(httptest.NewRecorder(), req)

	require.NoError(t, httpHelper.err)
	require.NotNil(t, httpHelper.bind, "the handler rendered nothing")
	bound := httpHelper.bind["storedClient"].(ClientSettings)
	assert.Equal(t, "https:///portal", bound.WebsiteURL)
	assert.Equal(t, client.WebsiteURLProblems, bound.WebsiteURLProblems)
	assert.Equal(t, "https://portal.example.com/privacy[1]", bound.PrivacyPolicyURL)
	assert.Equal(t, client.PrivacyPolicyURLProblems, bound.PrivacyPolicyURLProblems)
	assert.Equal(t, "https://portal.example.com/terms[1]", bound.TermsOfServiceURL)
	assert.Equal(t, client.TermsOfServiceURLProblems, bound.TermsOfServiceURLProblems)
}

// A save sends the URLs as typed, and an emptied field as empty, which clears it; a
// refused save draws them again as typed.
func TestHandleSettingsPost_SendsTheClientsDocumentURLs(t *testing.T) {
	const legacy = "https://portal.example.com/privacy[1]\u00a0"
	stored := &api.ClientResponse{ID: 7, ClientIdentifier: "portal",
		PrivacyPolicyURL: legacy, TermsOfServiceURL: "https://portal.example.com/terms"}
	apiClient := &stubAdministrativeScopesAPIClient{client: stored}

	rec := postSettings(t, apiClient, &stubHTTPHelper{}, url.Values{
		"clientIdentifier":  {"portal"},
		"websiteUrl":        {"  https://portal.example.com  "},
		"privacyPolicyUrl":  {legacy},
		"termsOfServiceUrl": {""},
	}, "")

	assert.Equal(t, http.StatusFound, rec.Code)
	require.NotNil(t, apiClient.sentSettings)
	assert.Equal(t, "  https://portal.example.com  ", apiClient.sentSettings.WebsiteURL)
	assert.Equal(t, legacy, apiClient.sentSettings.PrivacyPolicyURL)
	assert.Equal(t, legacy, apiClient.sentSettings.ExpectedSettings.PrivacyPolicyURL)
	assert.Empty(t, apiClient.sentSettings.TermsOfServiceURL, "an emptied field clears the URL")

	refused := &stubAdministrativeScopesAPIClient{client: stored,
		settingsErr: &apiclient.APIError{Code: "handler.client.terms_of_service_url_invalid", Message: "Invalid terms of service URL.", StatusCode: http.StatusBadRequest}}
	httpHelper := &stubHTTPHelper{}
	postSettings(t, refused, httpHelper, url.Values{
		"clientIdentifier":  {"portal"},
		"privacyPolicyUrl":  {"https://legal.example.org/portal/privacy"},
		"termsOfServiceUrl": {"not a url"},
	}, "")
	require.NotNil(t, httpHelper.bind, "the refused save is drawn again")
	assert.Equal(t, "termsOfServiceUrl", httpHelper.bind["errorField"], "the refusal names its field")
	drawn := reflect.ValueOf(httpHelper.bind["client"])
	assert.Equal(t, "https://legal.example.org/portal/privacy", drawn.FieldByName("PrivacyPolicyURL").String())
	assert.Equal(t, "not a url", drawn.FieldByName("TermsOfServiceURL").String(), "the input keeps what was typed")
}

// The tab draws Remember consent from the client as the auth server answers it, with whether the
// client is public, which decides whether the checkbox is drawn at all (#711 decision 8).
func TestHandleSettingsGet_BindsRememberConsent(t *testing.T) {
	for _, tc := range []struct {
		name   string
		client *api.ClientResponse
	}{
		{"a public client remembering consent", &api.ClientResponse{ID: 7, ClientIdentifier: "spa", IsPublic: true, RememberConsent: true}},
		{"a public client not remembering consent", &api.ClientResponse{ID: 7, ClientIdentifier: "spa", IsPublic: true}},
		{"a confidential client", &api.ClientResponse{ID: 7, ClientIdentifier: "portal", RememberConsent: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			httpHelper := &stubHTTPHelper{}
			req := handlertest.Request(http.MethodGet, "/admin/clients/7/settings",
				handlertest.WithAccessToken(), handlertest.WithPathValue("clientId", "7"))

			HandleSettingsGet(httpHelper, newTestSessionStore(), &stubAdministrativeScopesAPIClient{client: tc.client}).
				ServeHTTP(httptest.NewRecorder(), req)

			require.NoError(t, httpHelper.err)
			require.NotNil(t, httpHelper.bind, "the handler rendered nothing")
			bound := reflect.ValueOf(httpHelper.bind["client"])
			assert.Equal(t, tc.client.RememberConsent, bound.FieldByName("RememberConsent").Bool())
			assert.Equal(t, tc.client.IsPublic, bound.FieldByName("IsPublic").Bool())
		})
	}
}

// For a client public as the save loads it, the save sends rememberConsent as the checkbox was
// submitted in the body: on only for the checkbox's own value, and off when it is absent, as a
// browser submits an unticked checkbox, or only in the query, which is no submission of this form
// (#711 decision 8).
func TestHandleSettingsPost_SendsAPublicClientsRememberConsentFromTheBody(t *testing.T) {
	for _, tc := range []struct {
		name   string
		stored bool
		form   url.Values
		query  string
		want   bool
	}{
		{name: "ticked", form: url.Values{"rememberConsent": {"on"}}, want: true},
		{name: "ticked while already on", stored: true, form: url.Values{"rememberConsent": {"on"}}, want: true},
		{name: "unticked", stored: true, form: url.Values{}, want: false},
		{name: "only in the query", form: url.Values{}, query: "rememberConsent=on", want: false},
		{name: "a value other than the checkbox's", form: url.Values{"rememberConsent": {"true"}}, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			apiClient := &stubAdministrativeScopesAPIClient{
				client: &api.ClientResponse{ID: 7, ClientIdentifier: "spa", IsPublic: true, RememberConsent: tc.stored}}
			form := tc.form
			form.Set("clientIdentifier", "spa")

			rec := postSettings(t, apiClient, &stubHTTPHelper{}, form, tc.query)

			assert.Equal(t, http.StatusFound, rec.Code)
			require.NotNil(t, apiClient.sentSettings)
			require.NotNil(t, apiClient.sentSettings.RememberConsent, "a public client's save carries rememberConsent")
			assert.Equal(t, tc.want, *apiClient.sentSettings.RememberConsent)
		})
	}
}

// A confidential client's save carries no rememberConsent, whatever the body holds: the auth server
// keeps it on for a confidential client, and the tab draws no checkbox for it (#711 decision 8).
func TestHandleSettingsPost_SendsNoRememberConsentForAConfidentialClient(t *testing.T) {
	for _, form := range []url.Values{
		{"clientIdentifier": {"portal"}},
		{"clientIdentifier": {"portal"}, "rememberConsent": {"on"}},
	} {
		apiClient := &stubAdministrativeScopesAPIClient{
			client: &api.ClientResponse{ID: 7, ClientIdentifier: "portal", RememberConsent: true}}

		rec := postSettings(t, apiClient, &stubHTTPHelper{}, form, "")

		assert.Equal(t, http.StatusFound, rec.Code)
		require.NotNil(t, apiClient.sentSettings)
		assert.Nil(t, apiClient.sentSettings.RememberConsent, "form %v", form)
	}
}

// A refused save draws the checkbox again as submitted, so the administrator does not lose it.
func TestHandleSettingsPost_ARefusedSaveKeepsRememberConsentAsSubmitted(t *testing.T) {
	apiClient := &stubAdministrativeScopesAPIClient{
		client:      &api.ClientResponse{ID: 7, ClientIdentifier: "spa", IsPublic: true},
		settingsErr: &apiclient.APIError{Code: "handler.client.website_url_invalid", Message: "Invalid website URL.", StatusCode: http.StatusBadRequest}}
	httpHelper := &stubHTTPHelper{}

	postSettings(t, apiClient, httpHelper, url.Values{"clientIdentifier": {"spa"}, "rememberConsent": {"on"}, "websiteUrl": {"x"}}, "")

	require.NotNil(t, httpHelper.bind, "the refused save is drawn again")
	assert.True(t, reflect.ValueOf(httpHelper.bind["client"]).FieldByName("RememberConsent").Bool(), "drawn as submitted")
	assert.False(t, reflect.ValueOf(httpHelper.bind["storedClient"]).FieldByName("RememberConsent").Bool(), "compared with the stored value")
}

func brandIDPtr(id int64) *int64 { return &id }

// The brands as the auth server lists them, by name, the default marked: Autumn (4), Default (5)
// and Spring (6).
var testBrands = []api.BrandResponse{
	{ID: 4, Name: "Autumn", Appearance: "dark", Theme: "plum"},
	{ID: 5, Name: "Default", Appearance: "auto", Theme: "blueberry", IsDefault: true},
	{ID: 6, Name: "Spring", Appearance: "light", Theme: "avocado"},
}

// The Brand select under Sign-in and consent pages (#812 decision 6): Default brand first, naming
// the current default, then every brand by name in the auth server's order, the client's own brand
// selected, or Default brand for a client with none of its own.
func TestHandleSettingsGet_BindsTheBrandSelect(t *testing.T) {
	for _, tc := range []struct {
		name    string
		brandID *int64
		want    int64
	}{
		{"a client with no brand of its own", nil, 0},
		{"a client given a brand", brandIDPtr(6), 6},
		{"a client given the default brand itself", brandIDPtr(5), 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			httpHelper := &stubHTTPHelper{}
			req := handlertest.Request(http.MethodGet, "/admin/clients/7/settings",
				handlertest.WithAccessToken(), handlertest.WithPathValue("clientId", "7"))
			apiClient := &stubAdministrativeScopesAPIClient{brands: testBrands,
				client: &api.ClientResponse{ID: 7, ClientIdentifier: "portal", BrandID: tc.brandID}}

			HandleSettingsGet(httpHelper, newTestSessionStore(), apiClient).ServeHTTP(httptest.NewRecorder(), req)

			require.NoError(t, httpHelper.err)
			require.NotNil(t, httpHelper.bind, "the handler rendered nothing")
			assert.Equal(t, "Default", httpHelper.bind["defaultBrandName"])
			assert.Equal(t, []BrandOption{{ID: 4, Name: "Autumn"}, {ID: 5, Name: "Default"}, {ID: 6, Name: "Spring"}},
				httpHelper.bind["brands"])
			assert.Equal(t, tc.want, reflect.ValueOf(httpHelper.bind["client"]).FieldByName("BrandID").Int())
			assert.Equal(t, tc.want, reflect.ValueOf(httpHelper.bind["storedClient"]).FieldByName("BrandID").Int())
		})
	}
}

// The brand is saved by the tab's one Save, after the settings and only when the select differs
// from the client's stored brand (#812 decision 6): an empty value puts the client back on the
// default brand, sent as null, and a number gives it that brand. The default brand chosen by name
// is a brand of its own, apart from Default brand. A select that was not submitted, or a value it
// never sends, keeps the stored brand.
func TestHandleSettingsPost_WritesTheBrandOnlyWhenItChanged(t *testing.T) {
	for _, tc := range []struct {
		name      string
		stored    *int64
		form      url.Values
		wantWrite bool
		wantSent  *int64
	}{
		{name: "left on the default", form: url.Values{"brandId": {""}}},
		{name: "given a brand", form: url.Values{"brandId": {"6"}}, wantWrite: true, wantSent: brandIDPtr(6)},
		{name: "given the default brand by name", form: url.Values{"brandId": {"5"}}, wantWrite: true, wantSent: brandIDPtr(5)},
		{name: "put back on the default", stored: brandIDPtr(6), form: url.Values{"brandId": {""}}, wantWrite: true},
		{name: "put back from the default brand by name", stored: brandIDPtr(5), form: url.Values{"brandId": {""}}, wantWrite: true},
		{name: "moved to another brand", stored: brandIDPtr(4), form: url.Values{"brandId": {"6"}}, wantWrite: true, wantSent: brandIDPtr(6)},
		{name: "left on its brand", stored: brandIDPtr(6), form: url.Values{"brandId": {"6"}}},
		{name: "the select not submitted", stored: brandIDPtr(6), form: url.Values{}},
		{name: "a value the select never sends", stored: brandIDPtr(6), form: url.Values{"brandId": {"autumn"}}},
		{name: "a brand id that is no id", stored: brandIDPtr(6), form: url.Values{"brandId": {"0"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			apiClient := &stubAdministrativeScopesAPIClient{brands: testBrands,
				client: &api.ClientResponse{ID: 7, ClientIdentifier: "portal", BrandID: tc.stored}}
			httpHelper := &stubHTTPHelper{}
			cache := &invalidationRecorder{}

			rec := postSettingsDropping(t, apiClient, httpHelper, cache, tc.form, "")

			require.NoError(t, httpHelper.err)
			assert.Equal(t, http.StatusFound, rec.Code)
			assert.Equal(t, consoleBaseURL+"/admin/clients/7/settings", rec.Header().Get("Location"))
			if !tc.wantWrite {
				assert.Zero(t, apiClient.brandWrites, "an unchanged brand is not written")
				assert.Equal(t, []string{"settings"}, apiClient.writes)
				return
			}
			assert.Equal(t, []string{"settings", "brand"}, apiClient.writes, "the brand is written once, after the settings")
			require.NotNil(t, apiClient.sentBrand)
			assert.Equal(t, tc.wantSent, apiClient.sentBrand.BrandID)
			assert.Equal(t, int64(7), apiClient.sentBrandTo)
			assert.Equal(t, handlertest.AccessToken, apiClient.sentBrandAs)
			assert.Zero(t, cache.invalidations, "another client's brand leaves the console's look alone")
		})
	}
}

// The select is read from the body alone, as the tab's other switches are: a brand in the URL is no
// submission of the form.
func TestHandleSettingsPost_IgnoresTheBrandInTheQuery(t *testing.T) {
	apiClient := &stubAdministrativeScopesAPIClient{brands: testBrands,
		client: &api.ClientResponse{ID: 7, ClientIdentifier: "portal", BrandID: brandIDPtr(6)}}
	httpHelper := &stubHTTPHelper{}

	rec := postSettings(t, apiClient, httpHelper, url.Values{}, "brandId=")

	require.NoError(t, httpHelper.err)
	assert.Equal(t, http.StatusFound, rec.Code)
	assert.Equal(t, 1, apiClient.settingsWrites, "the settings save itself still succeeded")
	assert.Zero(t, apiClient.brandWrites)
}

// A refused settings save writes no brand, and draws the tab again with the select as submitted,
// beside the brands it offers.
func TestHandleSettingsPost_ARefusedSettingsSaveWritesNoBrand(t *testing.T) {
	apiClient := &stubAdministrativeScopesAPIClient{brands: testBrands,
		client:      &api.ClientResponse{ID: 7, ClientIdentifier: "portal"},
		settingsErr: &apiclient.APIError{Code: "handler.client.website_url_invalid", Message: "Invalid website URL.", StatusCode: http.StatusBadRequest}}
	httpHelper := &stubHTTPHelper{}

	postSettings(t, apiClient, httpHelper, url.Values{"websiteUrl": {"x"}, "brandId": {"6"}}, "")

	require.NoError(t, httpHelper.err)
	assert.Zero(t, apiClient.brandWrites)
	require.NotNil(t, httpHelper.bind, "the refused save is drawn again")
	assert.Equal(t, int64(6), reflect.ValueOf(httpHelper.bind["client"]).FieldByName("BrandID").Int(), "drawn as submitted")
	assert.Equal(t, int64(0), reflect.ValueOf(httpHelper.bind["storedClient"]).FieldByName("BrandID").Int())
	assert.Equal(t, "Default", httpHelper.bind["defaultBrandName"])
	assert.Equal(t, []BrandOption{{ID: 4, Name: "Autumn"}, {ID: 5, Name: "Default"}, {ID: 6, Name: "Spring"}},
		httpHelper.bind["brands"])
}

// A brand deleted between loading the tab and saving it is refused after the settings were written:
// the tab is drawn again from the client as it now stands, saying the settings were saved, with the
// auth server's refusal on the select, which offers the brands as they now stand. Nothing is
// redirected and the console's look is left alone.
func TestHandleSettingsPost_ARefusedBrandLeavesTheSettingsSaved(t *testing.T) {
	const refusal = "The brand does not exist."
	apiClient := &stubAdministrativeScopesAPIClient{brands: testBrands,
		client:   &api.ClientResponse{ID: 7, ClientIdentifier: "admin-console-client", DisplayName: "Console", IsSystemLevelClient: true},
		updated:  &api.ClientResponse{ID: 7, ClientIdentifier: "admin-console-client", DisplayName: "Admin console", IsSystemLevelClient: true},
		brandErr: &apiclient.APIError{Code: "handler.client_brand.brand_not_found", Message: refusal, StatusCode: http.StatusBadRequest},
	}
	httpHelper := &stubHTTPHelper{}
	cache := &invalidationRecorder{}

	rec := postSettingsDropping(t, apiClient, httpHelper, cache, url.Values{"displayName": {"Admin console"}, "brandId": {"9"}}, "")

	require.NoError(t, httpHelper.err)
	assert.Equal(t, []string{"settings", "brand"}, apiClient.writes)
	require.NotNil(t, httpHelper.bind, "the settings page is rendered again")
	assert.Empty(t, rec.Header().Get("Location"))
	assert.Equal(t, refusal, httpHelper.bind["brandError"])
	assert.Equal(t, true, httpHelper.bind["savedSuccessfully"], "the settings were written before the refusal")
	assert.Nil(t, httpHelper.bind["error"], "the settings form's own error slot stays empty")
	bound := reflect.ValueOf(httpHelper.bind["client"])
	assert.Equal(t, "Admin console", bound.FieldByName("DisplayName").String(), "the client as it now stands")
	assert.Equal(t, int64(0), bound.FieldByName("BrandID").Int(), "the stored brand, not the refused one")
	assert.Equal(t, []BrandOption{{ID: 4, Name: "Autumn"}, {ID: 5, Name: "Default"}, {ID: 6, Name: "Spring"}},
		httpHelper.bind["brands"])
	assert.Zero(t, cache.invalidations, "a refused brand changed nothing")
}

// Saving the brand of the admin console's own client drops the console's cached copy of the public
// settings, so its pages take the brand at once (#812 decision 6); a save of that client that leaves
// its brand alone does not.
func TestHandleSettingsPost_TheConsolesOwnBrandDropsItsCachedSettings(t *testing.T) {
	for _, tc := range []struct {
		name string
		form url.Values
		want int
	}{
		{"given a brand", url.Values{"brandId": {"4"}}, 1},
		{"put back on the default", url.Values{"brandId": {""}}, 1},
		{"its brand left alone", url.Values{"brandId": {"6"}}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			apiClient := &stubAdministrativeScopesAPIClient{brands: testBrands,
				client: &api.ClientResponse{ID: 7, ClientIdentifier: "admin-console-client", BrandID: brandIDPtr(6),
					AdministrativeScopesAllowed: true, IsSystemLevelClient: true}}
			cache := &invalidationRecorder{}

			rec := postSettingsDropping(t, apiClient, &stubHTTPHelper{}, cache, tc.form, "")

			assert.Equal(t, http.StatusFound, rec.Code)
			assert.Equal(t, tc.want, cache.invalidations)
		})
	}
}

type stubOAuth2FlowsAPIClient struct {
	client    *api.ClientResponse
	settings  *api.SettingsGeneralResponse
	sent      *api.UpdateClientOAuth2FlowsRequest
	updateErr error
}

func (s *stubOAuth2FlowsAPIClient) GetClient(context.Context, string, int64) (*api.GetClientResponse, error) {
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

func (s *stubOAuth2FlowsAPIClient) UpdateClientOAuth2Flows(_ context.Context, _ string, _ int64,
	request *api.UpdateClientOAuth2FlowsRequest) (*api.ClientResponse, error) {
	s.sent = request
	if s.updateErr != nil {
		return nil, s.updateErr
	}
	return s.client, nil
}

// HandleOAuth2FlowsPost forces ClientCredentialsEnabled off for public clients even when submitted
// on, maps tri-state PKCE/Implicit/ROPC fields ("on" -> *true, "off" -> *false, "global"/empty ->
// nil), saves the savedSuccessfully flash, and redirects to the OAuth2 flows tab under baseURL.
func TestHandleOAuth2FlowsPost_EnforcesPublicClientFlowsAndTriStateOverrides(t *testing.T) {
	boolVal := func(v bool) *bool { return &v }
	testCases := []struct {
		name     string
		isPublic bool
		form     url.Values
		want     api.UpdateClientOAuth2FlowsRequest
	}{
		{
			name:     "public client suppresses client_credentials and maps tri-state overrides",
			isPublic: true,
			form: url.Values{
				"authCodeEnabled":          {"on"},
				"clientCredentialsEnabled": {"on"},
				"pkceRequired":             {"on"},
				"implicitGrantEnabled":     {"off"},
				"ropcEnabled":              {"global"},
			},
			want: api.UpdateClientOAuth2FlowsRequest{
				AuthorizationCodeEnabled:                true,
				ClientCredentialsEnabled:                false,
				PKCERequired:                            boolVal(true),
				ImplicitGrantEnabled:                    boolVal(false),
				ResourceOwnerPasswordCredentialsEnabled: nil,
			},
		},
		{
			name:     "confidential client keeps client_credentials and maps off/on/empty tri-states",
			isPublic: false,
			form: url.Values{
				"clientCredentialsEnabled": {"on"},
				"pkceRequired":             {"off"},
				"implicitGrantEnabled":     {"on"},
				"ropcEnabled":              {"on"},
			},
			want: api.UpdateClientOAuth2FlowsRequest{
				AuthorizationCodeEnabled:                false,
				ClientCredentialsEnabled:                true,
				PKCERequired:                            boolVal(false),
				ImplicitGrantEnabled:                    boolVal(true),
				ResourceOwnerPasswordCredentialsEnabled: boolVal(true),
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			store := newTestSessionStore()
			httpHelper := &stubHTTPHelper{}
			apiClient := &stubOAuth2FlowsAPIClient{
				client: &api.ClientResponse{ID: 7, ClientIdentifier: "app", IsPublic: tc.isPublic},
			}
			req := handlertest.Request(http.MethodPost, "/admin/clients/7/oauth2-flows",
				handlertest.WithAccessToken(),
				handlertest.WithPathValue("clientId", "7"),
				handlertest.WithForm(tc.form))
			rec := httptest.NewRecorder()

			HandleOAuth2FlowsPost(httpHelper, store, apiClient, nil, consoleBaseURL).ServeHTTP(rec, req)

			require.NoError(t, httpHelper.err)
			require.NotNil(t, apiClient.sent)
			assert.Equal(t, tc.want, *apiClient.sent)
			assert.Equal(t, http.StatusFound, rec.Code)
			assert.Equal(t, consoleBaseURL+"/admin/clients/7/oauth2-flows", rec.Header().Get("Location"))

			reloadReq := httptest.NewRequest(http.MethodGet, "/admin/clients/7/oauth2-flows", nil)
			for _, c := range rec.Result().Cookies() {
				reloadReq.AddCookie(c)
			}
			sess, err := store.Get(reloadReq, builtin.AdminConsoleSessionName)
			require.NoError(t, err)
			val, ok := sess.TakeFlash("/admin/clients/7/oauth2-flows", "savedSuccessfully")
			assert.True(t, ok)
			assert.Equal(t, "true", val)
		})
	}
}

// On the admin console's own client, Enabled is drawn disabled and the save sends the stored
// value, whatever the form posted (#1033 decisions 5 and 11). On a broken row (Enabled: false),
// the save still sends false and shows the API's refusal.
func TestHandleSettingsPost_KeepsStoredEnabledOnAdminConsoleClient(t *testing.T) {
	t.Run("healthy console client keeps enabled true when checkbox is omitted or off", func(t *testing.T) {
		for _, form := range []url.Values{
			{"clientIdentifier": {"admin-console-client"}, "description": {"Updated"}},
			{"clientIdentifier": {"admin-console-client"}, "enabled": {"off"}},
		} {
			apiClient := &stubAdministrativeScopesAPIClient{
				client: &api.ClientResponse{
					ID:                          7,
					ClientIdentifier:            "admin-console-client",
					Enabled:                     true,
					AdministrativeScopesAllowed: true,
					IsSystemLevelClient:         true,
				},
			}
			httpHelper := &stubHTTPHelper{}

			rec := postSettings(t, apiClient, httpHelper, form, "")

			require.NoError(t, httpHelper.err)
			require.NotNil(t, apiClient.sentSettings)
			assert.True(t, apiClient.sentSettings.Enabled, "the stored enabled state stands")
			assert.Equal(t, http.StatusFound, rec.Code)
		}
	})

	t.Run("broken disabled console client sends stored false and shows the API refusal", func(t *testing.T) {
		const refusal = "The admin console's client cannot be disabled."
		for _, form := range []url.Values{
			{"clientIdentifier": {"admin-console-client"}, "description": {"Updated"}},
			{"clientIdentifier": {"admin-console-client"}, "enabled": {"on"}},
		} {
			apiClient := &stubAdministrativeScopesAPIClient{
				client: &api.ClientResponse{
					ID:                          7,
					ClientIdentifier:            "admin-console-client",
					Enabled:                     false,
					AdministrativeScopesAllowed: true,
					IsSystemLevelClient:         true,
				},
				settingsErr: &apiclient.APIError{
					Code:       "handler.client.admin_console_disable_not_allowed",
					Message:    refusal,
					StatusCode: http.StatusBadRequest,
				},
			}
			httpHelper := &stubHTTPHelper{}

			rec := postSettings(t, apiClient, httpHelper, form, "")

			require.NoError(t, httpHelper.err)
			require.NotNil(t, apiClient.sentSettings)
			assert.False(t, apiClient.sentSettings.Enabled, "the stored broken value stands")
			assert.Equal(t, http.StatusOK, rec.Code)
			require.NotNil(t, httpHelper.bind)
			assert.Equal(t, refusal, httpHelper.bind["error"])
			assert.Empty(t, httpHelper.bind["errorField"])
			shown := httpHelper.bind["client"].(ClientSettings)
			assert.False(t, shown.Enabled)
		}
	})

	t.Run("ordinary client still accepts disabling when checkbox is omitted", func(t *testing.T) {
		apiClient := &stubAdministrativeScopesAPIClient{
			client: &api.ClientResponse{
				ID:               7,
				ClientIdentifier: "portal",
				Enabled:          true,
			},
		}
		httpHelper := &stubHTTPHelper{}

		rec := postSettings(t, apiClient, httpHelper, url.Values{"clientIdentifier": {"portal"}}, "")

		require.NoError(t, httpHelper.err)
		require.NotNil(t, apiClient.sentSettings)
		assert.False(t, apiClient.sentSettings.Enabled)
		assert.Equal(t, http.StatusFound, rec.Code)
	})
}

// On the admin console's own client, Authorization code and Client credentials are drawn disabled
// and the save sends the stored values, whatever the form posted (#1033 decisions 5 and 11). On a
// broken row, the save carries the broken value and re-renders the tab with the API's refusal.
func TestHandleOAuth2FlowsPost_KeepsStoredFlowsOnAdminConsoleClient(t *testing.T) {
	boolVal := func(v bool) *bool { return &v }

	t.Run("healthy console client keeps both flows on when disabled checkboxes are omitted", func(t *testing.T) {
		apiClient := &stubOAuth2FlowsAPIClient{
			client: &api.ClientResponse{
				ID:                       7,
				ClientIdentifier:         "admin-console-client",
				AuthorizationCodeEnabled: true,
				ClientCredentialsEnabled: true,
				IsSystemLevelClient:      true,
			},
		}
		httpHelper := &stubHTTPHelper{}
		req := handlertest.Request(http.MethodPost, "/admin/clients/7/oauth2-flows",
			handlertest.WithAccessToken(),
			handlertest.WithPathValue("clientId", "7"),
			handlertest.WithForm(url.Values{
				"pkceRequired":         {"off"},
				"implicitGrantEnabled": {"off"},
				"ropcEnabled":          {"global"},
			}))
		rec := httptest.NewRecorder()

		HandleOAuth2FlowsPost(httpHelper, newTestSessionStore(), apiClient, nil, consoleBaseURL).ServeHTTP(rec, req)

		require.NoError(t, httpHelper.err)
		require.NotNil(t, apiClient.sent)
		assert.Equal(t, api.UpdateClientOAuth2FlowsRequest{
			AuthorizationCodeEnabled:                true,
			ClientCredentialsEnabled:                true,
			PKCERequired:                            boolVal(false),
			ImplicitGrantEnabled:                    boolVal(false),
			ResourceOwnerPasswordCredentialsEnabled: nil,
		}, *apiClient.sent)
		assert.Equal(t, http.StatusFound, rec.Code)
	})

	t.Run("broken console client sends stored broken flow and renders the API refusal", func(t *testing.T) {
		cases := []struct {
			name      string
			authCode  bool
			clientCre bool
			code      string
			refusal   string
		}{
			{
				name:      "authorization code off",
				authCode:  false,
				clientCre: true,
				code:      "handler.client_oauth2_flows.admin_console_authorization_code_required",
				refusal:   "The admin console's client requires the authorization code flow.",
			},
			{
				name:      "client credentials off",
				authCode:  true,
				clientCre: false,
				code:      "handler.client_oauth2_flows.admin_console_client_credentials_required",
				refusal:   "The admin console's client requires the client credentials flow.",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				apiClient := &stubOAuth2FlowsAPIClient{
					client: &api.ClientResponse{
						ID:                       7,
						ClientIdentifier:         "admin-console-client",
						AuthorizationCodeEnabled: tc.authCode,
						ClientCredentialsEnabled: tc.clientCre,
						IsSystemLevelClient:      true,
					},
					settings: &api.SettingsGeneralResponse{
						PKCERequired: true,
					},
					updateErr: &apiclient.APIError{
						Code:       tc.code,
						Message:    tc.refusal,
						StatusCode: http.StatusBadRequest,
					},
				}
				httpHelper := &stubHTTPHelper{}
				req := handlertest.Request(http.MethodPost, "/admin/clients/7/oauth2-flows",
					handlertest.WithAccessToken(),
					handlertest.WithPathValue("clientId", "7"),
					handlertest.WithForm(url.Values{
						"authCodeEnabled":          {"on"},
						"clientCredentialsEnabled": {"on"},
						"pkceRequired":             {"off"},
						"implicitGrantEnabled":     {"on"},
						"ropcEnabled":              {"global"},
					}))
				rec := httptest.NewRecorder()

				HandleOAuth2FlowsPost(httpHelper, newTestSessionStore(), apiClient, nil, consoleBaseURL).ServeHTTP(rec, req)

				require.NoError(t, httpHelper.err, "a 400 refusal re-renders the form, not 500")
				require.NotNil(t, apiClient.sent)
				assert.Equal(t, tc.authCode, apiClient.sent.AuthorizationCodeEnabled)
				assert.Equal(t, tc.clientCre, apiClient.sent.ClientCredentialsEnabled)
				assert.Equal(t, http.StatusOK, rec.Code)
				require.NotNil(t, httpHelper.bind)
				assert.Equal(t, tc.refusal, httpHelper.bind["error"])
				bound := reflect.ValueOf(httpHelper.bind["client"])
				assert.Equal(t, tc.authCode, bound.FieldByName("AuthorizationCodeEnabled").Bool())
				assert.Equal(t, tc.clientCre, bound.FieldByName("ClientCredentialsEnabled").Bool())
				assert.True(t, bound.FieldByName("GlobalPKCERequired").Bool())
			})
		}
	})
}

type stubCreateClientAPIClient struct {
	sent *api.CreateClientRequest
	err  error
}

func (s *stubCreateClientAPIClient) CreateClient(_ context.Context, _ string, request *api.CreateClientRequest) (*api.ClientResponse, error) {
	s.sent = request
	if s.err != nil {
		return nil, s.err
	}
	return &api.ClientResponse{ID: 9, ClientIdentifier: request.ClientIdentifier}, nil
}

func TestHandleNewGet_DefaultsAllowRememberedBrowserChecked(t *testing.T) {
	httpHelper := &stubHTTPHelper{}
	req := handlertest.Request(http.MethodGet, "/admin/clients/new", handlertest.WithAccessToken())

	HandleNewGet(httpHelper).ServeHTTP(httptest.NewRecorder(), req)

	require.NoError(t, httpHelper.err)
	require.NotNil(t, httpHelper.bind)
	assert.Equal(t, true, httpHelper.bind["authorizationCodeEnabled"])
	assert.Equal(t, true, httpHelper.bind["allowRememberedBrowser"])
}

func TestHandleNewPost_AllowRememberedBrowser(t *testing.T) {
	t.Run("wire JSON sends intentional true, false, or omits when presence marker is absent or invalid", func(t *testing.T) {
		cases := []struct {
			name        string
			form        url.Values
			query       string
			wantPresent bool
			wantVal     *bool
		}{
			{
				name: "checked with presence marker sends true",
				form: url.Values{
					"clientIdentifier":              {"new-portal"},
					"authorizationCodeEnabled":      {"on"},
					"allowRememberedBrowserPresent": {"1"},
					"allowRememberedBrowser":        {"on"},
				},
				wantPresent: true,
				wantVal:     boolPtr(true),
			},
			{
				name: "unchecked with presence marker sends explicit false",
				form: url.Values{
					"clientIdentifier":              {"new-portal"},
					"authorizationCodeEnabled":      {"on"},
					"allowRememberedBrowserPresent": {"1"},
				},
				wantPresent: true,
				wantVal:     boolPtr(false),
			},
			{
				name: "legacy submission without presence marker omits field",
				form: url.Values{
					"clientIdentifier":         {"new-portal"},
					"authorizationCodeEnabled": {"on"},
				},
				wantPresent: false,
			},
			{
				name: "legacy submission carrying raw checkbox without presence marker omits field",
				form: url.Values{
					"clientIdentifier":         {"new-portal"},
					"authorizationCodeEnabled": {"on"},
					"allowRememberedBrowser":   {"off"},
				},
				wantPresent: false,
			},
			{
				name: "query-only presence and value are ignored and field is omitted",
				form: url.Values{
					"clientIdentifier":         {"new-portal"},
					"authorizationCodeEnabled": {"on"},
				},
				query:       "allowRememberedBrowserPresent=1&allowRememberedBrowser=on",
				wantPresent: false,
			},
			{
				name: "body presence with query-only checkbox sends explicit false",
				form: url.Values{
					"clientIdentifier":              {"new-portal"},
					"authorizationCodeEnabled":      {"on"},
					"allowRememberedBrowserPresent": {"1"},
				},
				query:       "allowRememberedBrowser=on",
				wantPresent: true,
				wantVal:     boolPtr(false),
			},
			{
				name: "malformed checkbox value with presence marker fails closed to false",
				form: url.Values{
					"clientIdentifier":              {"new-portal"},
					"authorizationCodeEnabled":      {"on"},
					"allowRememberedBrowserPresent": {"1"},
					"allowRememberedBrowser":        {"true"},
				},
				wantPresent: true,
				wantVal:     boolPtr(false),
			},
			{
				name: "duplicate checkbox values with presence marker fail closed to false",
				form: url.Values{
					"clientIdentifier":              {"new-portal"},
					"authorizationCodeEnabled":      {"on"},
					"allowRememberedBrowserPresent": {"1"},
					"allowRememberedBrowser":        {"on", "on"},
				},
				wantPresent: true,
				wantVal:     boolPtr(false),
			},
			{
				name: "malformed presence marker omits field",
				form: url.Values{
					"clientIdentifier":              {"new-portal"},
					"authorizationCodeEnabled":      {"on"},
					"allowRememberedBrowserPresent": {"0"},
					"allowRememberedBrowser":        {"on"},
				},
				wantPresent: false,
			},
			{
				name: "duplicate presence marker omits field",
				form: url.Values{
					"clientIdentifier":              {"new-portal"},
					"authorizationCodeEnabled":      {"on"},
					"allowRememberedBrowserPresent": {"1", "1"},
				},
				wantPresent: false,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				target := "/admin/clients/new"
				if tc.query != "" {
					target += "?" + tc.query
				}
				apiClient := &stubCreateClientAPIClient{}
				req := handlertest.Request(http.MethodPost, target,
					handlertest.WithAccessToken(),
					handlertest.WithForm(tc.form))
				rec := httptest.NewRecorder()
				HandleNewPost(&stubHTTPHelper{}, apiClient, nil, consoleBaseURL).ServeHTTP(rec, req)

				require.Equal(t, http.StatusFound, rec.Code)
				require.NotNil(t, apiClient.sent)
				raw, err := json.Marshal(apiClient.sent)
				require.NoError(t, err)
				var decoded map[string]any
				require.NoError(t, json.Unmarshal(raw, &decoded))
				val, present := decoded["allowRememberedBrowser"]
				assert.Equal(t, tc.wantPresent, present, "wire JSON: %s", raw)
				if tc.wantPresent {
					require.NotNil(t, tc.wantVal)
					assert.Equal(t, *tc.wantVal, val, "wire JSON: %s", raw)
				}
			})
		}
	})

	t.Run("refusal preserves submitted unchecked choice", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			form url.Values
			err  error
			want bool
		}{
			{
				name: "blank identifier keeps unchecked",
				form: url.Values{
					"clientIdentifier":              {""},
					"allowRememberedBrowserPresent": {"1"},
				},
				want: false,
			},
			{
				name: "API refusal keeps unchecked",
				form: url.Values{
					"clientIdentifier":              {"bad id"},
					"allowRememberedBrowserPresent": {"1"},
				},
				err:  &apiclient.APIError{Code: "validator.identifier.invalid_format", Message: "Invalid identifier format.", StatusCode: http.StatusBadRequest},
				want: false,
			},
			{
				name: "API refusal keeps checked",
				form: url.Values{
					"clientIdentifier":              {"bad id"},
					"allowRememberedBrowserPresent": {"1"},
					"allowRememberedBrowser":        {"on"},
				},
				err:  &apiclient.APIError{Code: "validator.identifier.invalid_format", Message: "Invalid identifier format.", StatusCode: http.StatusBadRequest},
				want: true,
			},
			{
				name: "legacy refusal without presence defaults checked",
				form: url.Values{
					"clientIdentifier": {""},
				},
				want: true,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				httpHelper := &stubHTTPHelper{}
				apiClient := &stubCreateClientAPIClient{err: tc.err}
				req := handlertest.Request(http.MethodPost, "/admin/clients/new",
					handlertest.WithAccessToken(),
					handlertest.WithForm(tc.form))
				rec := httptest.NewRecorder()
				HandleNewPost(httpHelper, apiClient, nil, consoleBaseURL).ServeHTTP(rec, req)

				require.NoError(t, httpHelper.err)
				require.NotNil(t, httpHelper.bind)
				assert.Equal(t, tc.want, httpHelper.bind["allowRememberedBrowser"])
			})
		}
	})
}

func TestHandleSettingsGet_BindsAllowRememberedBrowserAndGlobalSetting(t *testing.T) {
	for _, tc := range []struct {
		name          string
		client        *api.ClientResponse
		globalEnabled bool
	}{
		{
			name:          "ordinary participating client with global enabled",
			client:        &api.ClientResponse{ID: 7, ClientIdentifier: "portal", Enabled: true, AuthorizationCodeEnabled: true, DefaultACRLevel: "urn:goiabada:level2_optional", AllowRememberedBrowser: true},
			globalEnabled: true,
		},
		{
			name:          "DCR non-participating client with global disabled",
			client:        &api.ClientResponse{ID: 8, ClientIdentifier: "dcr_1234", Enabled: true, CreatedViaDCR: true, AuthorizationCodeEnabled: true, AllowRememberedBrowser: false},
			globalEnabled: false,
		},
		{
			name:          "system client with global enabled",
			client:        &api.ClientResponse{ID: 1, ClientIdentifier: "admin-console-client", Enabled: true, IsSystemLevelClient: true, AuthorizationCodeEnabled: true, AllowRememberedBrowser: true},
			globalEnabled: true,
		},
		{
			name:          "client without authorization code flow",
			client:        &api.ClientResponse{ID: 9, ClientIdentifier: "m2m", Enabled: true, AuthorizationCodeEnabled: false, AllowRememberedBrowser: true},
			globalEnabled: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			httpHelper := &stubHTTPHelper{}
			req := handlertest.Request(http.MethodGet, "/admin/clients/7/settings",
				handlertest.WithAccessToken(), handlertest.WithPathValue("clientId", "7"))
			apiClient := &stubAdministrativeScopesAPIClient{
				client: tc.client,
				globalSettings: api.ClientGlobalSettingsResponse{
					RememberBrowserEnabled:         tc.globalEnabled,
					RememberBrowserBlockedByPolicy: !tc.globalEnabled,
				},
			}

			HandleSettingsGet(httpHelper, newTestSessionStore(), apiClient).ServeHTTP(httptest.NewRecorder(), req)

			require.NoError(t, httpHelper.err)
			require.NotNil(t, httpHelper.bind)
			client := httpHelper.bind["client"].(ClientSettings)
			stored := httpHelper.bind["storedClient"].(ClientSettings)
			global := httpHelper.bind["global"].(api.ClientGlobalSettingsResponse)
			assert.Equal(t, tc.client.AllowRememberedBrowser, client.AllowRememberedBrowser)
			assert.Equal(t, tc.client.AllowRememberedBrowser, stored.AllowRememberedBrowser)
			assert.Equal(t, tc.globalEnabled, global.RememberBrowserEnabled)
			assert.Equal(t, !tc.globalEnabled, global.RememberBrowserBlockedByPolicy)
		})
	}
}

func TestHandleSettingsPost_AllowRememberedBrowser(t *testing.T) {
	t.Run("wire JSON sends intentional true, false, or omits when presence marker is absent or invalid", func(t *testing.T) {
		cases := []struct {
			name        string
			client      *api.ClientResponse
			form        url.Values
			query       string
			wantPresent bool
			wantVal     *bool
		}{
			{
				name:   "checked with presence marker sends true",
				client: &api.ClientResponse{ID: 7, ClientIdentifier: "portal", Enabled: true, AllowRememberedBrowser: false},
				form: url.Values{
					"clientIdentifier":              {"portal"},
					"enabled":                       {"on"},
					"allowRememberedBrowserPresent": {"1"},
					"allowRememberedBrowser":        {"on"},
				},
				wantPresent: true,
				wantVal:     boolPtr(true),
			},
			{
				name:   "unchecked with presence marker sends explicit false",
				client: &api.ClientResponse{ID: 7, ClientIdentifier: "portal", Enabled: true, AllowRememberedBrowser: true},
				form: url.Values{
					"clientIdentifier":              {"portal"},
					"enabled":                       {"on"},
					"allowRememberedBrowserPresent": {"1"},
				},
				wantPresent: true,
				wantVal:     boolPtr(false),
			},
			{
				name:   "DCR client can enable participation",
				client: &api.ClientResponse{ID: 7, ClientIdentifier: "dcr_1234", Enabled: true, CreatedViaDCR: true, AllowRememberedBrowser: false},
				form: url.Values{
					"clientIdentifier":              {"dcr_1234"},
					"enabled":                       {"on"},
					"allowRememberedBrowserPresent": {"1"},
					"allowRememberedBrowser":        {"on"},
				},
				wantPresent: true,
				wantVal:     boolPtr(true),
			},
			{
				name:   "system client can opt out",
				client: &api.ClientResponse{ID: 1, ClientIdentifier: "admin-console-client", Enabled: true, IsSystemLevelClient: true, AdministrativeScopesAllowed: true, AllowRememberedBrowser: true},
				form: url.Values{
					"clientIdentifier":              {"admin-console-client"},
					"allowRememberedBrowserPresent": {"1"},
				},
				wantPresent: true,
				wantVal:     boolPtr(false),
			},
			{
				name:   "non-auth-code client can save participation",
				client: &api.ClientResponse{ID: 7, ClientIdentifier: "m2m", Enabled: true, AuthorizationCodeEnabled: false, AllowRememberedBrowser: true},
				form: url.Values{
					"clientIdentifier":              {"m2m"},
					"enabled":                       {"on"},
					"allowRememberedBrowserPresent": {"1"},
				},
				wantPresent: true,
				wantVal:     boolPtr(false),
			},
			{
				name:   "legacy submission without presence marker omits field to preserve stored choice",
				client: &api.ClientResponse{ID: 7, ClientIdentifier: "portal", Enabled: true, AllowRememberedBrowser: true},
				form: url.Values{
					"clientIdentifier":       {"portal"},
					"enabled":                {"on"},
					"allowRememberedBrowser": {"on"},
				},
				wantPresent: false,
			},
			{
				name:   "query-only presence and value are ignored and field is omitted",
				client: &api.ClientResponse{ID: 7, ClientIdentifier: "portal", Enabled: true, AllowRememberedBrowser: false},
				form: url.Values{
					"clientIdentifier": {"portal"},
					"enabled":          {"on"},
				},
				query:       "allowRememberedBrowserPresent=1&allowRememberedBrowser=on",
				wantPresent: false,
			},
			{
				name:   "body presence with query-only checkbox sends explicit false",
				client: &api.ClientResponse{ID: 7, ClientIdentifier: "portal", Enabled: true, AllowRememberedBrowser: true},
				form: url.Values{
					"clientIdentifier":              {"portal"},
					"enabled":                       {"on"},
					"allowRememberedBrowserPresent": {"1"},
				},
				query:       "allowRememberedBrowser=on",
				wantPresent: true,
				wantVal:     boolPtr(false),
			},
			{
				name:   "malformed checkbox value with presence marker fails closed to false",
				client: &api.ClientResponse{ID: 7, ClientIdentifier: "portal", Enabled: true, AllowRememberedBrowser: true},
				form: url.Values{
					"clientIdentifier":              {"portal"},
					"enabled":                       {"on"},
					"allowRememberedBrowserPresent": {"1"},
					"allowRememberedBrowser":        {"true"},
				},
				wantPresent: true,
				wantVal:     boolPtr(false),
			},
			{
				name:   "duplicate checkbox values with presence marker fail closed to false",
				client: &api.ClientResponse{ID: 7, ClientIdentifier: "portal", Enabled: true, AllowRememberedBrowser: true},
				form: url.Values{
					"clientIdentifier":              {"portal"},
					"enabled":                       {"on"},
					"allowRememberedBrowserPresent": {"1"},
					"allowRememberedBrowser":        {"on", "off"},
				},
				wantPresent: true,
				wantVal:     boolPtr(false),
			},
			{
				name:   "malformed or duplicate presence marker omits field",
				client: &api.ClientResponse{ID: 7, ClientIdentifier: "portal", Enabled: true, AllowRememberedBrowser: true},
				form: url.Values{
					"clientIdentifier":              {"portal"},
					"enabled":                       {"on"},
					"allowRememberedBrowserPresent": {"1", "1"},
				},
				wantPresent: false,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				apiClient := &stubAdministrativeScopesAPIClient{client: tc.client}
				rec := postSettings(t, apiClient, &stubHTTPHelper{}, tc.form, tc.query)

				require.Equal(t, http.StatusFound, rec.Code)
				require.NotNil(t, apiClient.sentSettings)
				raw, err := json.Marshal(apiClient.sentSettings)
				require.NoError(t, err)
				var decoded map[string]any
				require.NoError(t, json.Unmarshal(raw, &decoded))
				val, present := decoded["allowRememberedBrowser"]
				assert.Equal(t, tc.wantPresent, present, "wire JSON: %s", raw)
				if tc.wantPresent {
					require.NotNil(t, tc.wantVal)
					assert.Equal(t, *tc.wantVal, val, "wire JSON: %s", raw)
				}
			})
		}
	})

	t.Run("refused settings save keeps pending choice in client and stored choice in storedClient", func(t *testing.T) {
		apiClient := &stubAdministrativeScopesAPIClient{
			client: &api.ClientResponse{ID: 7, ClientIdentifier: "portal", Enabled: true, AllowRememberedBrowser: true},
			globalSettings: api.ClientGlobalSettingsResponse{
				RememberBrowserEnabled:         true,
				RememberBrowserBlockedByPolicy: true,
			},
			settingsErr: &apiclient.APIError{Code: "handler.client.website_url_invalid", Message: "Invalid website URL.", StatusCode: http.StatusBadRequest},
		}
		httpHelper := &stubHTTPHelper{}

		postSettings(t, apiClient, httpHelper, url.Values{
			"clientIdentifier":              {"portal"},
			"enabled":                       {"on"},
			"websiteUrl":                    {"not-a-url"},
			"allowRememberedBrowserPresent": {"1"},
		}, "")

		require.NoError(t, httpHelper.err)
		require.NotNil(t, httpHelper.bind)
		assert.False(t, httpHelper.bind["client"].(ClientSettings).AllowRememberedBrowser, "pending unchecked choice is kept")
		assert.True(t, httpHelper.bind["storedClient"].(ClientSettings).AllowRememberedBrowser, "storedClient keeps saved choice")
		assert.True(t, httpHelper.bind["global"].(api.ClientGlobalSettingsResponse).RememberBrowserEnabled)
		assert.True(t, httpHelper.bind["global"].(api.ClientGlobalSettingsResponse).RememberBrowserBlockedByPolicy)
	})

	t.Run("partial-save redraw binds newly saved allowRememberedBrowser and global settings", func(t *testing.T) {
		apiClient := &stubAdministrativeScopesAPIClient{
			client:         &api.ClientResponse{ID: 7, ClientIdentifier: "portal", Enabled: true, AllowRememberedBrowser: true},
			updated:        &api.ClientResponse{ID: 7, ClientIdentifier: "portal", Enabled: true, AllowRememberedBrowser: false},
			globalSettings: api.ClientGlobalSettingsResponse{RememberBrowserEnabled: true},
			updateErr:      &apiclient.APIError{Code: "VALIDATION_ERROR", Message: "Only authserver:manage may switch this.", StatusCode: http.StatusBadRequest},
		}
		httpHelper := &stubHTTPHelper{}

		postSettings(t, apiClient, httpHelper, url.Values{
			"clientIdentifier":              {"portal"},
			"enabled":                       {"on"},
			"allowRememberedBrowserPresent": {"1"},
			"administrativeScopesAllowed":   {"on"},
		}, "")

		require.NoError(t, httpHelper.err)
		require.NotNil(t, httpHelper.bind)
		assert.Equal(t, true, httpHelper.bind["savedSuccessfully"])
		assert.False(t, httpHelper.bind["client"].(ClientSettings).AllowRememberedBrowser)
		assert.False(t, httpHelper.bind["storedClient"].(ClientSettings).AllowRememberedBrowser)
		assert.True(t, httpHelper.bind["global"].(api.ClientGlobalSettingsResponse).RememberBrowserEnabled)
	})
}

func TestHandleSettingsGetAndPost_PreservesAndUpdatesStoredDescription(t *testing.T) {
	stored := &api.ClientResponse{
		ID:                  7,
		ClientIdentifier:    "admin-console-client",
		Description:         "Admin console client (system-level)",
		DisplayName:         "Admin console",
		Enabled:             true,
		IsSystemLevelClient: true,
	}

	t.Run("GET binds stored setup description verbatim", func(t *testing.T) {
		httpHelper := &stubHTTPHelper{}
		req := handlertest.Request(http.MethodGet, "/admin/clients/7/settings",
			handlertest.WithAccessToken(), handlertest.WithPathValue("clientId", "7"))
		HandleSettingsGet(httpHelper, newTestSessionStore(), &stubAdministrativeScopesAPIClient{client: stored}).
			ServeHTTP(httptest.NewRecorder(), req)

		require.NoError(t, httpHelper.err)
		require.NotNil(t, httpHelper.bind)
		assert.Equal(t, "Admin console client (system-level)", httpHelper.bind["client"].(ClientSettings).Description)
	})

	t.Run("unrelated save preserves stored description and edit sends updated description", func(t *testing.T) {
		unrelatedAPI := &stubAdministrativeScopesAPIClient{client: stored}
		rec := postSettings(t, unrelatedAPI, &stubHTTPHelper{}, url.Values{
			"clientIdentifier": {"admin-console-client"},
			"description":      {"Admin console client (system-level)"},
			"displayName":      {"Renamed console"},
		}, "")
		require.Equal(t, http.StatusFound, rec.Code)
		require.NotNil(t, unrelatedAPI.sentSettings)
		assert.Equal(t, "Admin console client (system-level)", unrelatedAPI.sentSettings.Description)
		assert.Equal(t, "Renamed console", unrelatedAPI.sentSettings.DisplayName)

		editAPI := &stubAdministrativeScopesAPIClient{client: stored}
		rec = postSettings(t, editAPI, &stubHTTPHelper{}, url.Values{
			"clientIdentifier": {"admin-console-client"},
			"description":      {"  Updated console note  "},
			"displayName":      {"Admin console"},
		}, "")
		require.Equal(t, http.StatusFound, rec.Code)
		require.NotNil(t, editAPI.sentSettings)
		assert.Equal(t, "Updated console note", editAPI.sentSettings.Description)
	})
}

func TestHandleSettingsGetAndPost_MultilineDescription(t *testing.T) {
	t.Run("GET binds stored description verbatim without conditional multiline flag", func(t *testing.T) {
		cases := []struct {
			name       string
			storedDesc string
		}{
			{"empty", ""},
			{"single line", "Portal app"},
			{"internal LF", "Line 1\nLine 2"},
			{"internal CRLF", "Line 1\r\nLine 2"},
			{"internal lone CR", "Line 1\rLine 2"},
			{"self-registered outer blank lines and mixed endings", "\n  Line 1\r\nLine 2\rLine 3  \n"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				httpHelper := &stubHTTPHelper{}
				req := handlertest.Request(http.MethodGet, "/admin/clients/7/settings",
					handlertest.WithAccessToken(), handlertest.WithPathValue("clientId", "7"))
				stored := &api.ClientResponse{ID: 7, ClientIdentifier: "portal", Description: tc.storedDesc}

				HandleSettingsGet(httpHelper, newTestSessionStore(), &stubAdministrativeScopesAPIClient{client: stored}).
					ServeHTTP(httptest.NewRecorder(), req)

				require.NoError(t, httpHelper.err)
				require.NotNil(t, httpHelper.bind)
				_, hasMultilineKey := httpHelper.bind["multilineDescription"]
				assert.False(t, hasMultilineKey)
				assert.Equal(t, tc.storedDesc, httpHelper.bind["client"].(ClientSettings).Description)
			})
		}
	})

	t.Run("unrelated save preserves exact LF, CRLF, lone CR, mixed endings and outer blank lines", func(t *testing.T) {
		cases := []struct {
			name       string
			storedDesc string
			postedDesc string
		}{
			{"internal LF submitted as browser CRLF", "Line 1\nLine 2", "Line 1\r\nLine 2"},
			{"internal CRLF submitted as browser CRLF", "Line 1\r\nLine 2", "Line 1\r\nLine 2"},
			{"internal lone CR submitted as browser CRLF", "Line 1\rLine 2", "Line 1\r\nLine 2"},
			{"mixed endings submitted as browser CRLF", "Line 1\nLine 2\r\nLine 3\rLine 4", "Line 1\r\nLine 2\r\nLine 3\r\nLine 4"},
			{"self-registered outer blank lines submitted as browser CRLF", "\n  MCP App\r\nTeam A  \n", "\r\n  MCP App\r\nTeam A  \r\n"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				apiClient := &stubAdministrativeScopesAPIClient{
					client: &api.ClientResponse{ID: 7, ClientIdentifier: "portal", Description: tc.storedDesc, DisplayName: "Portal"},
				}
				rec := postSettings(t, apiClient, &stubHTTPHelper{}, url.Values{
					"clientIdentifier": {"portal"},
					"description":      {tc.postedDesc},
					"displayName":      {"Portal Renamed"},
				}, "")

				require.Equal(t, http.StatusFound, rec.Code)
				require.NotNil(t, apiClient.sentSettings)
				assert.Equal(t, tc.storedDesc, apiClient.sentSettings.Description)
				assert.Equal(t, "Portal Renamed", apiClient.sentSettings.DisplayName)
			})
		}
	})

	t.Run("genuine edit normalizes line breaks to LF with outer trimming and respects 100 UTF-16 unit boundary", func(t *testing.T) {
		hundredLF := strings.Repeat("a", 98) + "\nb"
		hundredCRLF := strings.Repeat("a", 98) + "\r\nb"
		require.Equal(t, 100, inputvalidation.TextLength(hundredLF))
		require.Equal(t, 101, inputvalidation.TextLength(hundredCRLF))

		cases := []struct {
			name       string
			storedDesc string
			postedDesc string
			wantDesc   string
		}{
			{"multiline edit trims outer whitespace and stores LF", "Line 1\r\nLine 2", "  First\r\nSecond\rThird  ", "First\nSecond\nThird"},
			{"removing line break is a real edit", "a\nb", "ab", "ab"},
			{"100 UTF-16 unit edit with internal LF submitted as 101-unit CRLF sends 100 units", "a\nb", hundredCRLF, hundredLF},
			{"unchanged 100 UTF-16 unit LF original submitted as 101-unit CRLF stays 100 units", hundredLF, hundredCRLF, hundredLF},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				apiClient := &stubAdministrativeScopesAPIClient{
					client: &api.ClientResponse{ID: 7, ClientIdentifier: "portal", Description: tc.storedDesc},
				}
				rec := postSettings(t, apiClient, &stubHTTPHelper{}, url.Values{
					"clientIdentifier": {"portal"},
					"description":      {tc.postedDesc},
				}, "")

				require.Equal(t, http.StatusFound, rec.Code)
				require.NotNil(t, apiClient.sentSettings)
				assert.Equal(t, tc.wantDesc, apiClient.sentSettings.Description)
				assert.LessOrEqual(t, inputvalidation.TextLength(apiClient.sentSettings.Description), 100)
			})
		}
	})

	t.Run("refused edit keeps normalized untrimmed draft without conditional multiline flag", func(t *testing.T) {
		overLimitCRLF := strings.Repeat("a", 99) + "\r\nb"
		overLimitLF := strings.Repeat("a", 99) + "\nb"
		require.Equal(t, 101, inputvalidation.TextLength(overLimitLF))

		cases := []struct {
			name       string
			storedDesc string
			postedDesc string
			wantSent   string
			wantDraft  string
			errCode    string
			errMsg     string
		}{
			{
				name:       "over-limit multiline edit",
				storedDesc: "Line 1\nLine 2",
				postedDesc: overLimitCRLF,
				wantSent:   overLimitLF,
				wantDraft:  overLimitLF,
				errCode:    i18n.ErrCodeClientDescriptionTooLong,
				errMsg:     "The description cannot exceed a maximum length of 100 characters.",
			},
			{
				name:       "angle brackets with leading blank line keeps untrimmed draft",
				storedDesc: "Line 1\nLine 2",
				postedDesc: "\r\n  <b>Single line draft</b>  \r\n",
				wantSent:   "<b>Single line draft</b>",
				wantDraft:  "\n  <b>Single line draft</b>  \n",
				errCode:    i18n.ErrCodeDescriptionAngleBrackets,
				errMsg:     "The description cannot contain the characters < or >.",
			},
			{
				name:       "ordinary single-line refusal keeps typed draft",
				storedDesc: "Single line",
				postedDesc: "<b>bad</b>",
				wantSent:   "<b>bad</b>",
				wantDraft:  "<b>bad</b>",
				errCode:    i18n.ErrCodeDescriptionAngleBrackets,
				errMsg:     "The description cannot contain the characters < or >.",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				apiClient := &stubAdministrativeScopesAPIClient{
					client:      &api.ClientResponse{ID: 7, ClientIdentifier: "portal", Description: tc.storedDesc},
					settingsErr: &apiclient.APIError{Code: tc.errCode, Message: tc.errMsg, StatusCode: http.StatusBadRequest},
				}
				httpHelper := &stubHTTPHelper{}

				postSettings(t, apiClient, httpHelper, url.Values{
					"clientIdentifier": {"portal"},
					"description":      {tc.postedDesc},
				}, "")

				require.NoError(t, httpHelper.err)
				require.NotNil(t, apiClient.sentSettings)
				assert.Equal(t, tc.wantSent, apiClient.sentSettings.Description)
				require.NotNil(t, httpHelper.bind)
				_, hasMultilineKey := httpHelper.bind["multilineDescription"]
				assert.False(t, hasMultilineKey)
				assert.Equal(t, tc.wantDraft, httpHelper.bind["client"].(ClientSettings).Description)
				assert.Equal(t, tc.storedDesc, httpHelper.bind["storedClient"].(ClientSettings).Description)
				assert.Equal(t, "description", httpHelper.bind["errorField"])
				assert.Equal(t, tc.errMsg, httpHelper.bind["error"])
			})
		}
	})
}

func TestHandleSettingsGetAndPost_MultilineDisplayName(t *testing.T) {
	t.Run("GET binds multilineDisplayName only when stored display name contains CR or LF", func(t *testing.T) {
		cases := []struct {
			name          string
			storedName    string
			wantMultiline bool
		}{
			{"empty", "", false},
			{"single line", "Portal app", false},
			{"internal LF", "Line 1\nLine 2", true},
			{"internal CRLF", "Line 1\r\nLine 2", true},
			{"internal lone CR", "Line 1\rLine 2", true},
			{"mixed endings and outer blank lines", "\n  Line 1\r\nLine 2\rLine 3  \n", true},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				httpHelper := &stubHTTPHelper{}
				req := handlertest.Request(http.MethodGet, "/admin/clients/7/settings",
					handlertest.WithAccessToken(), handlertest.WithPathValue("clientId", "7"))
				stored := &api.ClientResponse{ID: 7, ClientIdentifier: "portal", DisplayName: tc.storedName}

				HandleSettingsGet(httpHelper, newTestSessionStore(), &stubAdministrativeScopesAPIClient{client: stored}).
					ServeHTTP(httptest.NewRecorder(), req)

				require.NoError(t, httpHelper.err)
				require.NotNil(t, httpHelper.bind)
				assert.Equal(t, tc.wantMultiline, httpHelper.bind["multilineDisplayName"])
				assert.Equal(t, tc.storedName, httpHelper.bind["client"].(ClientSettings).DisplayName)
				decoded, ok := render.DecodeExpectedClientSettingsForm([]string{httpHelper.bind["expectedSettings"].(string)})
				require.True(t, ok)
				assert.Equal(t, tc.storedName, decoded.DisplayName)
			})
		}
	})

	t.Run("description-only save preserves exact LF, CRLF, lone CR, mixed endings, outer blank lines and 100-unit LF", func(t *testing.T) {
		hundredLF := strings.Repeat("a", 98) + "\nb"
		hundredCRLF := strings.Repeat("a", 98) + "\r\nb"
		require.Equal(t, 100, inputvalidation.TextLength(hundredLF))
		require.Equal(t, 101, inputvalidation.TextLength(hundredCRLF))

		cases := []struct {
			name       string
			storedName string
			postedName string
		}{
			{"internal LF submitted as browser CRLF", "Line 1\nLine 2", "Line 1\r\nLine 2"},
			{"internal CRLF submitted as browser CRLF", "Line 1\r\nLine 2", "Line 1\r\nLine 2"},
			{"internal lone CR submitted as browser CRLF", "Line 1\rLine 2", "Line 1\r\nLine 2"},
			{"mixed endings submitted as browser CRLF", "Line 1\nLine 2\r\nLine 3\rLine 4", "Line 1\r\nLine 2\r\nLine 3\r\nLine 4"},
			{"outer blank lines and spaces submitted as browser CRLF", "\n  Acme\r\nPortal  \n", "\r\n  Acme\r\nPortal  \r\n"},
			{"100 UTF-16 unit LF original submitted as 101-unit CRLF", hundredLF, hundredCRLF},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				apiClient := &stubAdministrativeScopesAPIClient{
					client: &api.ClientResponse{ID: 7, ClientIdentifier: "portal", Description: "Old desc", DisplayName: tc.storedName},
				}
				rec := postSettings(t, apiClient, &stubHTTPHelper{}, url.Values{
					"clientIdentifier": {"portal"},
					"description":      {"Updated description"},
					"displayName":      {tc.postedName},
				}, "")

				require.Equal(t, http.StatusFound, rec.Code)
				require.NotNil(t, apiClient.sentSettings)
				assert.Equal(t, tc.storedName, apiClient.sentSettings.DisplayName)
				assert.Equal(t, tc.storedName, apiClient.sentSettings.ExpectedSettings.DisplayName)
				assert.Equal(t, "Updated description", apiClient.sentSettings.Description)
			})
		}
	})

	t.Run("genuine edits normalize to LF with outer trimming and support explicit join, clear and 100-unit LF boundary", func(t *testing.T) {
		hundredLF := strings.Repeat("a", 98) + "\nb"
		hundredCRLF := strings.Repeat("a", 98) + "\r\nb"

		cases := []struct {
			name       string
			storedName string
			postedName string
			wantName   string
		}{
			{"multiline edit trims outer whitespace and stores LF", "Line 1\r\nLine 2", "  First\r\nSecond\rThird  ", "First\nSecond\nThird"},
			{"explicit join to single line", "Acme\r\nPortal", "Acme Portal", "Acme Portal"},
			{"explicit clear to empty", "Acme\r\nPortal", "", ""},
			{"whitespace-only clear to empty", "Acme\r\nPortal", " \r\n ", ""},
			{"100 UTF-16 unit edit submitted as 101-unit CRLF normalizes to 100 units", "Acme\r\nPortal", hundredCRLF, hundredLF},
			{"ordinary single-line edit trims outer whitespace", "Portal", "  New Portal  ", "New Portal"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				apiClient := &stubAdministrativeScopesAPIClient{
					client: &api.ClientResponse{ID: 7, ClientIdentifier: "portal", DisplayName: tc.storedName},
				}
				rec := postSettings(t, apiClient, &stubHTTPHelper{}, url.Values{
					"clientIdentifier": {"portal"},
					"displayName":      {tc.postedName},
				}, "")

				require.Equal(t, http.StatusFound, rec.Code)
				require.NotNil(t, apiClient.sentSettings)
				assert.Equal(t, tc.wantName, apiClient.sentSettings.DisplayName)
				assert.LessOrEqual(t, inputvalidation.TextLength(apiClient.sentSettings.DisplayName), 100)
			})
		}
	})

	t.Run("refused edit keeps normalized untrimmed draft and display-name-specific multiline choice", func(t *testing.T) {
		overLimitCRLF := strings.Repeat("a", 99) + "\r\nb"
		overLimitLF := strings.Repeat("a", 99) + "\nb"
		require.Equal(t, 101, inputvalidation.TextLength(overLimitLF))

		cases := []struct {
			name           string
			storedName     string
			postedName     string
			postedWebsite  string
			wantSent       string
			wantDraft      string
			wantMultiline  bool
			errCode        string
			errMsg         string
			wantErrorField string
		}{
			{
				name:           "over-limit multiline display name keeps textarea and untrimmed draft",
				storedName:     "Acme\nPortal",
				postedName:     overLimitCRLF,
				wantSent:       overLimitLF,
				wantDraft:      overLimitLF,
				wantMultiline:  true,
				errCode:        i18n.ErrCodeClientDisplayNameTooLong,
				errMsg:         "The display name cannot exceed a maximum length of 100 characters.",
				wantErrorField: "displayName",
			},
			{
				name:           "angle brackets with leading blank line keeps textarea and untrimmed draft",
				storedName:     "Acme\r\nPortal",
				postedName:     "\r\n  <b>Joined</b>  \r\n",
				wantSent:       "<b>Joined</b>",
				wantDraft:      "\n  <b>Joined</b>  \n",
				wantMultiline:  true,
				errCode:        i18n.ErrCodeDisplayNameAngleBrackets,
				errMsg:         "The display name cannot contain the characters < or >.",
				wantErrorField: "displayName",
			},
			{
				name:           "multiline stored name joined to one line during unrelated refusal keeps textarea",
				storedName:     "Acme\r\nPortal",
				postedName:     "Acme Portal",
				postedWebsite:  "ftp://bad.example",
				wantSent:       "Acme Portal",
				wantDraft:      "Acme Portal",
				wantMultiline:  true,
				errCode:        i18n.ErrCodeClientWebsiteURLSchemeInvalid,
				errMsg:         "Website URL must use http or https scheme.",
				wantErrorField: "websiteUrl",
			},
			{
				name:           "multiline stored name cleared during unrelated refusal keeps textarea",
				storedName:     "Acme\r\nPortal",
				postedName:     "",
				postedWebsite:  "ftp://bad.example",
				wantSent:       "",
				wantDraft:      "",
				wantMultiline:  true,
				errCode:        i18n.ErrCodeClientWebsiteURLSchemeInvalid,
				errMsg:         "Website URL must use http or https scheme.",
				wantErrorField: "websiteUrl",
			},
			{
				name:           "ordinary single-line refusal keeps text input and untrimmed draft",
				storedName:     "Portal",
				postedName:     "  <b>bad</b>  ",
				wantSent:       "<b>bad</b>",
				wantDraft:      "  <b>bad</b>  ",
				wantMultiline:  false,
				errCode:        i18n.ErrCodeDisplayNameAngleBrackets,
				errMsg:         "The display name cannot contain the characters < or >.",
				wantErrorField: "displayName",
			},
			{
				name:           "ordinary single-line stored name with crafted multiline draft switches to textarea",
				storedName:     "Portal",
				postedName:     "Line 1\r\n<b>Line 2</b>",
				wantSent:       "Line 1\n<b>Line 2</b>",
				wantDraft:      "Line 1\n<b>Line 2</b>",
				wantMultiline:  true,
				errCode:        i18n.ErrCodeDisplayNameAngleBrackets,
				errMsg:         "The display name cannot contain the characters < or >.",
				wantErrorField: "displayName",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				apiClient := &stubAdministrativeScopesAPIClient{
					client:      &api.ClientResponse{ID: 7, ClientIdentifier: "portal", DisplayName: tc.storedName},
					settingsErr: &apiclient.APIError{Code: tc.errCode, Message: tc.errMsg, StatusCode: http.StatusBadRequest},
				}
				httpHelper := &stubHTTPHelper{}

				form := url.Values{
					"clientIdentifier": {"portal"},
					"displayName":      {tc.postedName},
				}
				if tc.postedWebsite != "" {
					form.Set("websiteUrl", tc.postedWebsite)
				}
				postSettings(t, apiClient, httpHelper, form, "")

				require.NoError(t, httpHelper.err)
				require.NotNil(t, apiClient.sentSettings)
				assert.Equal(t, tc.wantSent, apiClient.sentSettings.DisplayName)
				require.NotNil(t, httpHelper.bind)
				assert.Equal(t, tc.wantMultiline, httpHelper.bind["multilineDisplayName"])
				assert.Equal(t, tc.wantDraft, httpHelper.bind["client"].(ClientSettings).DisplayName)
				assert.Equal(t, tc.storedName, httpHelper.bind["storedClient"].(ClientSettings).DisplayName)
				assert.Equal(t, tc.wantErrorField, httpHelper.bind["errorField"])
				assert.Equal(t, tc.errMsg, httpHelper.bind["error"])
				decoded, ok := render.DecodeExpectedClientSettingsForm([]string{httpHelper.bind["expectedSettings"].(string)})
				require.True(t, ok)
				assert.Equal(t, tc.storedName, decoded.DisplayName)
			})
		}
	})
}

func TestAdminClientSettings_TrustedFirstParty(t *testing.T) {
	t.Run("toggling on calls UpdateClientTrustedFirstParty after UpdateClient", func(t *testing.T) {
		apiClient := &stubAdministrativeScopesAPIClient{
			client: &api.ClientResponse{ID: 7, ClientIdentifier: "first-party-web", TrustedFirstParty: false},
		}
		httpHelper := &stubHTTPHelper{}

		postSettings(t, apiClient, httpHelper, url.Values{
			"clientIdentifier":  {"first-party-web"},
			"trustedFirstParty": {"on"},
		}, "")

		require.NoError(t, httpHelper.err)
		assert.Equal(t, []string{"settings", "trustedFirstParty"}, apiClient.writes)
		require.NotNil(t, apiClient.sentTrustedFirstParty)
		require.NotNil(t, apiClient.sentTrustedFirstParty.TrustedFirstParty)
		assert.True(t, *apiClient.sentTrustedFirstParty.TrustedFirstParty)
		assert.Equal(t, int64(7), apiClient.sentTrustedFirstPartyTo)
		assert.Equal(t, handlertest.AccessToken, apiClient.sentTrustedFirstPartyAs)
	})

	t.Run("non-manage caller cannot toggle trustedFirstParty", func(t *testing.T) {
		apiClient := &stubAdministrativeScopesAPIClient{
			client: &api.ClientResponse{ID: 7, ClientIdentifier: "first-party-web", TrustedFirstParty: false},
		}
		httpHelper := &stubHTTPHelper{}

		postSettings(t, apiClient, httpHelper, url.Values{
			"clientIdentifier":  {"first-party-web"},
			"trustedFirstParty": {"on"},
		}, "", "openid authserver:manage-clients")

		require.NoError(t, httpHelper.err)
		assert.Equal(t, []string{"settings"}, apiClient.writes)
		assert.Zero(t, apiClient.trustedFirstPartyWrites)
	})

	t.Run("API failure redraws form with trustedFirstPartyError and stored value", func(t *testing.T) {
		apiClient := &stubAdministrativeScopesAPIClient{
			client:               &api.ClientResponse{ID: 7, ClientIdentifier: "first-party-web", TrustedFirstParty: false},
			trustedFirstPartyErr: &apiclient.APIError{Code: "VALIDATION_ERROR", Message: "refused", StatusCode: http.StatusBadRequest},
		}
		httpHelper := &stubHTTPHelper{}

		postSettings(t, apiClient, httpHelper, url.Values{
			"clientIdentifier":  {"first-party-web"},
			"trustedFirstParty": {"on"},
		}, "")

		require.NoError(t, httpHelper.err)
		assert.Equal(t, "refused", httpHelper.bind["trustedFirstPartyError"])
		assert.Equal(t, true, httpHelper.bind["savedSuccessfully"])
		assert.False(t, reflect.ValueOf(httpHelper.bind["client"]).FieldByName("TrustedFirstParty").Bool())
		assert.False(t, reflect.ValueOf(httpHelper.bind["storedClient"]).FieldByName("TrustedFirstParty").Bool())
	})
}
