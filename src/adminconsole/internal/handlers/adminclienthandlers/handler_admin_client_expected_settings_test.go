package adminclienthandlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func encodeClientExpectedFormRaw(t *testing.T, c *api.ClientResponse) string {
	t.Helper()
	encoded, err := render.EncodeExpectedSettings(expectedClientSettingsFormFromResponse(c))
	require.NoError(t, err)
	return encoded
}

type clientSettingsRecoveryFakeAPI struct {
	getResponses []*api.GetClientResponse
	getErrors    []error
	getCalls     int

	brands []api.LookupBrandResponse

	updateResp  *api.ClientResponse
	updateErr   error
	updateCalls int
	gotUpdate   *api.UpdateClientSettingsRequest

	allowanceResp  *api.ClientResponse
	allowanceErr   error
	allowanceCalls int

	brandResp  *api.ClientResponse
	brandErr   error
	brandCalls int
}

func (f *clientSettingsRecoveryFakeAPI) GetLookupBrands(_ context.Context, _ string) ([]api.LookupBrandResponse, error) {
	return f.brands, nil
}

func (f *clientSettingsRecoveryFakeAPI) GetClient(_ context.Context, _ string, _ int64) (*api.GetClientResponse, error) {
	idx := f.getCalls
	f.getCalls++
	if idx < len(f.getErrors) && f.getErrors[idx] != nil {
		return nil, f.getErrors[idx]
	}
	if idx < len(f.getResponses) {
		if f.getResponses[idx] == nil {
			return nil, nil
		}
		cp := *f.getResponses[idx]
		return &cp, nil
	}
	if len(f.getResponses) > 0 {
		cp := *f.getResponses[len(f.getResponses)-1]
		return &cp, nil
	}
	return nil, nil
}

func (f *clientSettingsRecoveryFakeAPI) UpdateClient(_ context.Context, _ string, _ int64, req *api.UpdateClientSettingsRequest) (*api.ClientResponse, error) {
	f.updateCalls++
	f.gotUpdate = req
	if f.updateErr != nil {
		return nil, f.updateErr
	}
	if f.updateResp != nil {
		return f.updateResp, nil
	}
	return &f.getResponses[0].Client, nil
}

func (f *clientSettingsRecoveryFakeAPI) UpdateClientAdministrativeScopes(_ context.Context, _ string, _ int64, _ *api.UpdateClientAdministrativeScopesRequest) (*api.ClientResponse, error) {
	f.allowanceCalls++
	if f.allowanceErr != nil {
		return nil, f.allowanceErr
	}
	if f.allowanceResp != nil {
		return f.allowanceResp, nil
	}
	return &f.getResponses[0].Client, nil
}

func (f *clientSettingsRecoveryFakeAPI) UpdateClientTrustedFirstParty(_ context.Context, _ string, _ int64, _ *api.UpdateClientTrustedFirstPartyRequest) (*api.ClientResponse, error) {
	return &f.getResponses[0].Client, nil
}

func (f *clientSettingsRecoveryFakeAPI) UpdateClientBrand(_ context.Context, _ string, _ int64, _ *api.UpdateClientBrandRequest) (*api.ClientResponse, error) {
	f.brandCalls++
	if f.brandErr != nil {
		return nil, f.brandErr
	}
	if f.brandResp != nil {
		return f.brandResp, nil
	}
	return &f.getResponses[0].Client, nil
}

type clientStepUpStub struct {
	returnTo string
}

func (s *clientStepUpStub) PrepareSignIn(
	_ context.Context,
	_ string,
	_ string,
	redirectBack string,
	_ oauthclient.SignInOptions,
) (oauthclient.PreparedSignIn, error) {
	s.returnTo = redirectBack
	return oauthclient.PreparedSignIn{
		AuthorizeURL:    "https://auth.example/authorize?prompt=login",
		HandshakeCookie: &http.Cookie{Name: oauthclient.SignInHandshakeCookie, Value: "sealed", Path: "/auth/callback"},
	}, nil
}

func sampleConsoleClient() api.ClientResponse {
	return api.ClientResponse{
		ID:                          7,
		ClientIdentifier:            "portal-app",
		Description:                 "\nSales\r\nSupport\rOps\n",
		WebsiteURL:                  "https://portal.example",
		PrivacyPolicyURL:            "https://portal.example/privacy",
		TermsOfServiceURL:           "https://portal.example/terms",
		DisplayName:                 "Portal",
		Enabled:                     true,
		ConsentRequired:             false,
		RememberConsent:             true,
		ShowLogo:                    true,
		ShowDisplayName:             true,
		ShowDescription:             false,
		ShowWebsiteURL:              true,
		DefaultACRLevel:             "urn:goiabada:level2_optional",
		AllowRememberedBrowser:      true,
		IsPublic:                    false,
		AuthorizationCodeEnabled:    true,
		AdministrativeScopesAllowed: false,
		BrandID:                     nil,
	}
}

func postClientSettingsRecovery(
	t *testing.T,
	apiStub clientSettingsPostAPI,
	httpHelper *stubHTTPHelper,
	stepUp *clientStepUpStub,
	form url.Values,
	query string,
	scope string,
) *httptest.ResponseRecorder {
	t.Helper()
	target := "/admin/clients/7/settings"
	if query != "" {
		target += "?" + query
	}
	req := handlertest.Request(http.MethodPost, target,
		handlertest.WithJWTInfo(oauthclient.JWTInfo{
			TokenResponse: oauth.TokenResponse{AccessToken: handlertest.AccessToken, Scope: scope},
			IDToken:       &oauth.JWTToken{Claims: map[string]interface{}{"sub": "admin-sub"}},
		}),
		handlertest.WithPathValue("clientId", "7"),
		handlertest.WithForm(form))
	rec := httptest.NewRecorder()
	HandleSettingsPost(httpHelper, newTestSessionStore(), apiStub, &invalidationRecorder{}, stepUp, consoleBaseURL).ServeHTTP(rec, req)
	return rec
}

func TestHandleSettingsGet_BindsCanonicalExpectedSettings(t *testing.T) {
	stored := sampleConsoleClient()
	apiStub := &clientSettingsRecoveryFakeAPI{
		getResponses: []*api.GetClientResponse{{
			Client:    stored,
			CallerCan: api.ClientCallerCanResponse{Change: true, SwitchAdministrativeScopes: true},
		}},
		brands: []api.LookupBrandResponse{{ID: 1, Name: "Default", IsDefault: true}},
	}
	helper := &stubHTTPHelper{}

	req := handlertest.Request(http.MethodGet, "/admin/clients/7/settings",
		handlertest.WithAccessToken(), handlertest.WithPathValue("clientId", "7"))
	rr := httptest.NewRecorder()

	HandleSettingsGet(helper, newTestSessionStore(), apiStub).ServeHTTP(rr, req)

	require.NotNil(t, helper.bind)
	gotEncoded, ok := helper.bind["expectedSettings"].(string)
	require.True(t, ok, "expectedSettings must be bound as string")
	assert.NotEmpty(t, gotEncoded)
	assert.Equal(t, encodeClientExpectedFormRaw(t, &stored), gotEncoded)
}

func TestHandleSettingsPost_MalformedOrMissingBaselineRefusesLocallyWithoutWriting(t *testing.T) {
	stored := sampleConsoleClient()
	validExpected := encodeClientExpectedFormRaw(t, &stored)

	cases := []struct {
		name  string
		query string
		form  url.Values
	}{
		{
			name: "missing expectedSettings",
			form: url.Values{"clientIdentifier": {"portal-app"}, "description": {"Edited"}},
		},
		{
			name:  "query-only expectedSettings",
			query: "expectedSettings=" + url.QueryEscape(validExpected),
			form:  url.Values{"clientIdentifier": {"portal-app"}, "description": {"Edited"}},
		},
		{
			name: "repeated expectedSettings",
			form: url.Values{
				"clientIdentifier": {"portal-app"},
				"description":      {"Edited"},
				"expectedSettings": {validExpected, validExpected},
			},
		},
		{
			name: "malformed base64 expectedSettings",
			form: url.Values{
				"clientIdentifier": {"portal-app"},
				"description":      {"Edited"},
				"expectedSettings": {"not!base64="},
			},
		},
		{
			name: "missing description",
			form: url.Values{
				"clientIdentifier": {"portal-app"},
				"expectedSettings": {validExpected},
			},
		},
		{
			name: "repeated description",
			form: url.Values{
				"clientIdentifier": {"portal-app"},
				"description":      {"One", "Two"},
				"expectedSettings": {validExpected},
			},
		},
		{
			name:  "query-only description",
			query: "description=FromQuery",
			form: url.Values{
				"clientIdentifier": {"portal-app"},
				"displayName":      {"Portal"},
				"expectedSettings": {validExpected},
			},
		},
		{
			name: "missing displayName",
			form: url.Values{
				"clientIdentifier": {"portal-app"},
				"description":      {"Edited"},
				"expectedSettings": {validExpected},
			},
		},
		{
			name: "repeated displayName",
			form: url.Values{
				"clientIdentifier": {"portal-app"},
				"description":      {"Edited"},
				"displayName":      {"One", "Two"},
				"expectedSettings": {validExpected},
			},
		},
		{
			name:  "query-only displayName",
			query: "displayName=FromQuery",
			form: url.Values{
				"clientIdentifier": {"portal-app"},
				"description":      {"Edited"},
				"expectedSettings": {validExpected},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			apiStub := &clientSettingsRecoveryFakeAPI{
				getResponses: []*api.GetClientResponse{{
					Client:    stored,
					CallerCan: api.ClientCallerCanResponse{Change: true, SwitchAdministrativeScopes: true},
				}},
				brands: []api.LookupBrandResponse{{ID: 1, Name: "Default", IsDefault: true}},
			}
			helper := &stubHTTPHelper{}

			postClientSettingsRecovery(t, apiStub, helper, &clientStepUpStub{}, tc.form, tc.query, manageGrant)

			assert.Zero(t, apiStub.updateCalls, "bad form must not call UpdateClient")
			assert.Zero(t, apiStub.allowanceCalls, "bad form must not call UpdateClientAdministrativeScopes")
			assert.Zero(t, apiStub.brandCalls, "bad form must not call UpdateClientBrand")
			require.NotNil(t, helper.bind)
			assert.Equal(t, i18n.T(context.Background(), "adminconsole.refusal.stale_settings_form"), helper.bind["error"])
			assert.Empty(t, helper.bind["errorField"])
			assert.Nil(t, helper.bind["savedSuccessfully"])
			assert.Equal(t, encodeClientExpectedFormRaw(t, &stored), helper.bind["expectedSettings"])
			renderedClient := helper.bind["client"].(ClientSettings)
			assert.Equal(t, stored.Description, renderedClient.Description, "stale draft must be discarded")
		})
	}
}

func TestHandleSettingsPost_ConcurrentUpdateReloadsAndDiscardsDraft(t *testing.T) {
	initial := sampleConsoleClient()
	fresh := initial
	fresh.DisplayName = "Winner Portal"
	fresh.Description = "Winner\nLine"
	freshBrand := int64(5)
	fresh.BrandID = &freshBrand
	fresh.AdministrativeScopesAllowed = true

	apiStub := &clientSettingsRecoveryFakeAPI{
		getResponses: []*api.GetClientResponse{
			{Client: initial, CallerCan: api.ClientCallerCanResponse{Change: true, SwitchAdministrativeScopes: true}},
			{Client: fresh, CallerCan: api.ClientCallerCanResponse{Change: false, SwitchAdministrativeScopes: false}},
		},
		brands:    []api.LookupBrandResponse{{ID: 1, Name: "Default", IsDefault: true}, {ID: 5, Name: "Acme"}},
		updateErr: &apiclient.APIError{StatusCode: http.StatusConflict, Code: "CONCURRENT_UPDATE", Message: "This client's settings changed after they were loaded."},
	}
	helper := &stubHTTPHelper{}

	form := url.Values{
		"clientIdentifier":              {initial.ClientIdentifier},
		"description":                   {"Stale draft"},
		"displayName":                   {"Stale Name"},
		"enabled":                       {"on"},
		"defaultAcrLevel":               {initial.DefaultACRLevel},
		"allowRememberedBrowserPresent": {"1"},
		"allowRememberedBrowser":        {"on"},
		"administrativeScopesAllowed":   {"on"},
		"brandId":                       {"5"},
		"expectedSettings":              {encodeClientExpectedFormRaw(t, &initial)},
	}
	postClientSettingsRecovery(t, apiStub, helper, &clientStepUpStub{}, form, "", manageGrant)

	assert.Equal(t, 2, apiStub.getCalls, "409 conflict must re-fetch GetClient")
	assert.Equal(t, 1, apiStub.updateCalls)
	assert.Zero(t, apiStub.allowanceCalls, "sub-operations must not run after failed main update")
	assert.Zero(t, apiStub.brandCalls, "sub-operations must not run after failed main update")
	require.NotNil(t, helper.bind)
	assert.Equal(t, "This client's settings changed after they were loaded.", helper.bind["error"])
	assert.Empty(t, helper.bind["errorField"])
	assert.Nil(t, helper.bind["savedSuccessfully"])
	assert.Equal(t, encodeClientExpectedFormRaw(t, &fresh), helper.bind["expectedSettings"])
	renderedClient := helper.bind["client"].(ClientSettings)
	assert.Equal(t, "Winner Portal", renderedClient.DisplayName)
	assert.Equal(t, false, helper.bind["multilineDisplayName"], "reloaded single-line display name uses text input")
	assert.Equal(t, "Winner\nLine", renderedClient.Description)
	assert.Equal(t, int64(5), renderedClient.BrandID)
	assert.True(t, renderedClient.AdministrativeScopesAllowed)
	callerCan := helper.bind["callerCan"].(api.ClientCallerCanResponse)
	assert.False(t, callerCan.Change, "reloaded permissions must reflect lost access")
}

func TestHandleSettingsPost_AvoidsReplayingUnchangedBrandOrAdminScopes(t *testing.T) {
	pageLoad := sampleConsoleClient()
	pageLoad.AdministrativeScopesAllowed = false
	pageLoad.BrandID = nil

	// Another admin changed brandId to 5 and administrativeScopesAllowed to true concurrently,
	// while leaving the 18 main settings fields untouched.
	concurrentBrand := int64(5)
	current := pageLoad
	current.AdministrativeScopesAllowed = true
	current.BrandID = &concurrentBrand

	updated := current
	updated.Description = "Only description edited"

	apiStub := &clientSettingsRecoveryFakeAPI{
		getResponses: []*api.GetClientResponse{{
			Client:    current,
			CallerCan: api.ClientCallerCanResponse{Change: true, SwitchAdministrativeScopes: true},
		}},
		updateResp: &updated,
		brands:     []api.LookupBrandResponse{{ID: 1, Name: "Default", IsDefault: true}, {ID: 5, Name: "Acme"}},
	}
	helper := &stubHTTPHelper{}

	form := url.Values{
		"clientIdentifier":              {pageLoad.ClientIdentifier},
		"description":                   {"Only description edited"},
		"displayName":                   {pageLoad.DisplayName},
		"websiteUrl":                    {pageLoad.WebsiteURL},
		"privacyPolicyUrl":              {pageLoad.PrivacyPolicyURL},
		"termsOfServiceUrl":             {pageLoad.TermsOfServiceURL},
		"enabled":                       {"on"},
		"showLogo":                      {"on"},
		"showDisplayName":               {"on"},
		"showWebsiteUrl":                {"on"},
		"defaultAcrLevel":               {pageLoad.DefaultACRLevel},
		"allowRememberedBrowserPresent": {"1"},
		"allowRememberedBrowser":        {"on"},
		"brandId":                       {""},
		"expectedSettings":              {encodeClientExpectedFormRaw(t, &pageLoad)},
	}
	rr := postClientSettingsRecovery(t, apiStub, helper, &clientStepUpStub{}, form, "", manageGrant)

	require.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, 1, apiStub.updateCalls)
	assert.Zero(t, apiStub.allowanceCalls, "unchanged administrativeScopesAllowed must not overwrite concurrent winner")
	assert.Zero(t, apiStub.brandCalls, "unchanged brandId must not overwrite concurrent winner")
}

func TestHandleSettingsPost_PartialSuccessRefreshesExpectedSettings(t *testing.T) {
	initial := sampleConsoleClient()
	savedMain := initial
	savedMain.Description = "Saved main description"

	apiStub := &clientSettingsRecoveryFakeAPI{
		getResponses: []*api.GetClientResponse{{
			Client:    initial,
			CallerCan: api.ClientCallerCanResponse{Change: true, SwitchAdministrativeScopes: true},
		}},
		updateResp: &savedMain,
		brandErr:   &apiclient.APIError{StatusCode: http.StatusBadRequest, Code: "handler.client_brand.not_found", Message: "Brand not found."},
		brands:     []api.LookupBrandResponse{{ID: 1, Name: "Default", IsDefault: true}, {ID: 9, Name: "Deleted"}},
	}
	helper := &stubHTTPHelper{}

	form := url.Values{
		"clientIdentifier":              {initial.ClientIdentifier},
		"description":                   {"Saved main description"},
		"displayName":                   {initial.DisplayName},
		"websiteUrl":                    {initial.WebsiteURL},
		"privacyPolicyUrl":              {initial.PrivacyPolicyURL},
		"termsOfServiceUrl":             {initial.TermsOfServiceURL},
		"enabled":                       {"on"},
		"showLogo":                      {"on"},
		"showDisplayName":               {"on"},
		"showWebsiteUrl":                {"on"},
		"defaultAcrLevel":               {initial.DefaultACRLevel},
		"allowRememberedBrowserPresent": {"1"},
		"allowRememberedBrowser":        {"on"},
		"brandId":                       {"9"},
		"expectedSettings":              {encodeClientExpectedFormRaw(t, &initial)},
	}
	postClientSettingsRecovery(t, apiStub, helper, &clientStepUpStub{}, form, "", manageGrant)

	require.NotNil(t, helper.bind)
	assert.Equal(t, true, helper.bind["savedSuccessfully"])
	assert.Equal(t, "Brand not found.", helper.bind["brandError"])
	assert.Nil(t, helper.bind["error"], "partial success must not claim the whole save failed")
	assert.Equal(t, encodeClientExpectedFormRaw(t, &savedMain), helper.bind["expectedSettings"],
		"partial success must redraw expectedSettings matching the saved main settings")
	assert.Equal(t, false, helper.bind["multilineDisplayName"])
}

func TestHandleSettingsPost_ConflictAndPartialSuccessUpdateMultilineDisplayNameControl(t *testing.T) {
	t.Run("conflict reload switches to textarea when fresh display name is multiline", func(t *testing.T) {
		initial := sampleConsoleClient()
		initial.DisplayName = "Single Line"
		fresh := initial
		fresh.DisplayName = "Acme\r\nPortal"

		apiStub := &clientSettingsRecoveryFakeAPI{
			getResponses: []*api.GetClientResponse{
				{Client: initial, CallerCan: api.ClientCallerCanResponse{Change: true}},
				{Client: fresh, CallerCan: api.ClientCallerCanResponse{Change: true}},
			},
			brands:    []api.LookupBrandResponse{{ID: 1, Name: "Default", IsDefault: true}},
			updateErr: &apiclient.APIError{StatusCode: http.StatusConflict, Code: "CONCURRENT_UPDATE", Message: "Changed"},
		}
		helper := &stubHTTPHelper{}

		form := url.Values{
			"clientIdentifier": {initial.ClientIdentifier},
			"description":      {initial.Description},
			"displayName":      {"Stale Single"},
			"enabled":          {"on"},
			"defaultAcrLevel":  {initial.DefaultACRLevel},
			"expectedSettings": {encodeClientExpectedFormRaw(t, &initial)},
		}
		postClientSettingsRecovery(t, apiStub, helper, &clientStepUpStub{}, form, "", manageGrant)

		require.NotNil(t, helper.bind)
		assert.Equal(t, true, helper.bind["multilineDisplayName"])
		assert.Equal(t, "Acme\r\nPortal", helper.bind["client"].(ClientSettings).DisplayName)
	})

	t.Run("partial success reflects saved display name multiline state", func(t *testing.T) {
		for _, tc := range []struct {
			name          string
			savedName     string
			wantMultiline bool
		}{
			{"joined to single line switches to text input", "Acme Portal", false},
			{"preserved multiline keeps textarea", "Acme\r\nPortal", true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				initial := sampleConsoleClient()
				initial.DisplayName = "Acme\r\nPortal"
				savedMain := initial
				savedMain.DisplayName = tc.savedName

				apiStub := &clientSettingsRecoveryFakeAPI{
					getResponses: []*api.GetClientResponse{{
						Client:    initial,
						CallerCan: api.ClientCallerCanResponse{Change: true},
					}},
					updateResp: &savedMain,
					brandErr:   &apiclient.APIError{StatusCode: http.StatusBadRequest, Code: "handler.client_brand.not_found", Message: "Brand not found."},
					brands:     []api.LookupBrandResponse{{ID: 1, Name: "Default", IsDefault: true}, {ID: 9, Name: "Deleted"}},
				}
				helper := &stubHTTPHelper{}

				form := url.Values{
					"clientIdentifier": {initial.ClientIdentifier},
					"description":      {initial.Description},
					"displayName":      {tc.savedName},
					"enabled":          {"on"},
					"defaultAcrLevel":  {initial.DefaultACRLevel},
					"brandId":          {"9"},
					"expectedSettings": {encodeClientExpectedFormRaw(t, &initial)},
				}
				postClientSettingsRecovery(t, apiStub, helper, &clientStepUpStub{}, form, "", manageGrant)

				require.NotNil(t, helper.bind)
				assert.Equal(t, true, helper.bind["savedSuccessfully"])
				assert.Equal(t, tc.wantMultiline, helper.bind["multilineDisplayName"])
				assert.Equal(t, tc.savedName, helper.bind["client"].(ClientSettings).DisplayName)
			})
		}
	})
}

func TestHandleSettingsPost_ValidationFailureRetainsOriginalBaselineAndReloadFailuresHonorStatus(t *testing.T) {
	t.Run("ordinary validation error retains original page-load expectedSettings", func(t *testing.T) {
		pageLoad := sampleConsoleClient()
		concurrent := pageLoad
		concurrent.DisplayName = "Changed Meanwhile"

		apiStub := &clientSettingsRecoveryFakeAPI{
			getResponses: []*api.GetClientResponse{{
				Client:    concurrent,
				CallerCan: api.ClientCallerCanResponse{Change: true, SwitchAdministrativeScopes: true},
			}},
			updateErr: &apiclient.APIError{StatusCode: http.StatusBadRequest, Code: i18n.ErrCodeClientWebsiteURLSchemeInvalid, Message: "Website URL must use http or https scheme."},
			brands:    []api.LookupBrandResponse{{ID: 1, Name: "Default", IsDefault: true}},
		}
		helper := &stubHTTPHelper{}

		origExpected := encodeClientExpectedFormRaw(t, &pageLoad)
		form := url.Values{
			"clientIdentifier":              {pageLoad.ClientIdentifier},
			"description":                   {"  Draft\r\nLine  "},
			"websiteUrl":                    {"ftp://bad.example"},
			"displayName":                   {pageLoad.DisplayName},
			"enabled":                       {"on"},
			"defaultAcrLevel":               {pageLoad.DefaultACRLevel},
			"allowRememberedBrowserPresent": {"1"},
			"allowRememberedBrowser":        {"on"},
			"brandId":                       {""},
			"expectedSettings":              {origExpected},
		}
		postClientSettingsRecovery(t, apiStub, helper, &clientStepUpStub{}, form, "", manageGrant)

		require.NotNil(t, helper.bind)
		assert.Equal(t, "websiteUrl", helper.bind["errorField"])
		assert.Equal(t, origExpected, helper.bind["expectedSettings"], "validation error must preserve page-load expectedSettings, not replace with reread")
		renderedClient := helper.bind["client"].(ClientSettings)
		assert.Equal(t, "  Draft\nLine  ", renderedClient.Description, "draft description must be kept untrimmed with normalized LF")
		require.NotNil(t, apiStub.gotUpdate)
		require.NotNil(t, apiStub.gotUpdate.ExpectedSettings)
		assert.Equal(t, pageLoad.DisplayName, apiStub.gotUpdate.ExpectedSettings.DisplayName)
	})

	t.Run("conflict reload honors step-up, not found, forbidden and internal errors", func(t *testing.T) {
		initial := sampleConsoleClient()
		conflictErr := &apiclient.APIError{StatusCode: http.StatusConflict, Code: "CONCURRENT_UPDATE", Message: "Changed"}
		form := url.Values{
			"clientIdentifier": {initial.ClientIdentifier},
			"description":      {"Draft"},
			"displayName":      {initial.DisplayName},
			"enabled":          {"on"},
			"defaultAcrLevel":  {initial.DefaultACRLevel},
			"expectedSettings": {encodeClientExpectedFormRaw(t, &initial)},
		}

		// Step-up on conflict reload redirects to sign-in.
		stepUp := &clientStepUpStub{}
		apiStub := &clientSettingsRecoveryFakeAPI{
			getResponses: []*api.GetClientResponse{{Client: initial, CallerCan: api.ClientCallerCanResponse{Change: true}}},
			getErrors:    []error{nil, &apiclient.APIError{StatusCode: http.StatusUnauthorized, Code: "INSUFFICIENT_USER_AUTHENTICATION"}},
			updateErr:    conflictErr,
		}
		rr := postClientSettingsRecovery(t, apiStub, &stubHTTPHelper{}, stepUp, form, "", manageGrant)
		assert.Empty(t, rr.Header().Get("Location"))
		assert.Equal(t, consoleBaseURL+"/admin/clients/7/settings?signed_in_again=1", stepUp.returnTo)

		// Missing record on conflict reload returns 404.
		apiStub404 := &clientSettingsRecoveryFakeAPI{
			getResponses: []*api.GetClientResponse{{Client: initial, CallerCan: api.ClientCallerCanResponse{Change: true}}, nil},
			updateErr:    conflictErr,
		}
		rr404 := postClientSettingsRecovery(t, apiStub404, &stubHTTPHelper{}, &clientStepUpStub{}, form, "", manageGrant)
		assert.Equal(t, http.StatusNotFound, rr404.Code)

		// 500 on conflict reload calls InternalServerError.
		apiStub500 := &clientSettingsRecoveryFakeAPI{
			getResponses: []*api.GetClientResponse{{Client: initial, CallerCan: api.ClientCallerCanResponse{Change: true}}},
			getErrors:    []error{nil, &apiclient.APIError{StatusCode: http.StatusInternalServerError, Code: "INTERNAL_SERVER_ERROR"}},
			updateErr:    conflictErr,
		}
		helper500 := &stubHTTPHelper{}
		rr500 := postClientSettingsRecovery(t, apiStub500, helper500, &clientStepUpStub{}, form, "", manageGrant)
		assert.Equal(t, http.StatusInternalServerError, rr500.Code)
		assert.Error(t, helper500.err)
	})
}

func TestClientMethodChoicesOnlyChangeDisplayedSwitches(t *testing.T) {
	baseline := []string{"sms", "passkey"}
	choices := clientMethodChoices(context.Background(), []api.ClientSignInMethod{
		{ID: "pwd", Required: true}, {ID: "otp", Required: true}, {ID: "passkey"}, {ID: "email_code"},
	}, baseline, baseline)
	require.Len(t, choices, 4)
	assert.True(t, choices[0].Required && choices[0].Allowed)
	assert.True(t, choices[1].Required && choices[1].Allowed)
	assert.False(t, choices[2].Allowed)
	assert.True(t, choices[3].Allowed)
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.PostForm = url.Values{"shownSignInMethod": {"passkey", "email_code"}, "allowedSignInMethod": {"passkey"}}
	assert.Equal(t, []string{"sms", "email_code"}, submittedDisabledMethods(req, baseline))
	assert.Equal(t, []string{"sms", "passkey"}, baseline)
}
