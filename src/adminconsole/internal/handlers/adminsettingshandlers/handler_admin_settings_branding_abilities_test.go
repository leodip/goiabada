package adminsettingshandlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	handlersmocks "github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/oauth"
)

type brandAbilitiesAPI struct {
	brandingAPI
	callerCan api.BrandCallerCanResponse
}

func (a *brandAbilitiesAPI) GetBrand(_ context.Context, _ string, brandID int64) (*api.GetBrandResponse, error) {
	brand, err := a.GetBrandByID(context.Background(), "", brandID)
	if err != nil {
		return nil, err
	}
	return &api.GetBrandResponse{Brand: *brand, CallerCan: a.callerCan}, nil
}

func withScopeJWT(scope string) handlertest.Option {
	return handlertest.WithJWTInfo(oauthclient.JWTInfo{
		TokenResponse: oauth.TokenResponse{
			AccessToken: handlertest.AccessToken,
			Scope:       scope,
		},
	})
}

func TestHandleBrandPost_PreservesStoredContentFieldsWithoutChangeContent(t *testing.T) {
	cases := []struct {
		name      string
		scope     string
		callerCan api.BrandCallerCanResponse
	}{
		{
			name:      "manage-branding preserves stored footer links, support contact and custom CSS",
			scope:     "openid authserver:manage-branding",
			callerCan: api.BrandCallerCanResponse{ChangeContent: false},
		},
		{
			name:      "full-administrator with callerCan.changeContent false also preserves stored content fields",
			scope:     "openid authserver:manage",
			callerCan: api.BrandCallerCanResponse{ChangeContent: false},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			store := newSettingsTestStore()
			cache := &invalidationRecorder{}
			client := &brandAbilitiesAPI{
				brandingAPI: *newBrandingAPI(),
				callerCan:   tc.callerCan,
			}
			// Give Autumn non-empty footer links, support contact and custom CSS.
			client.brands[0].CustomCSS = ".auth-card { border-width: 2px; }\n"
			client.brands[0].SupportEmail = "help@autumn.example"
			client.brands[0].SupportURL = "https://autumn.example/support"
			client.brands[0].SupportPhone = "+442079460958"

			// Form omits all content fields (as drawn for a caller without changeContent).
			form := url.Values{
				"name":          {"Autumn Updated"},
				"appearance":    {"light"},
				"theme":         {"blueberry"},
				"corners":       {"rounded"},
				"font":          {"system-ui"},
				"backgroundFit": {"cover"},
			}
			req := handlertest.Request(http.MethodPost, "/admin/settings/branding/4/edit",
				withScopeJWT(tc.scope),
				handlertest.WithPathValue("brandId", "4"),
				handlertest.WithForm(form))
			rec := httptest.NewRecorder()

			HandleBrandPost(httpHelper, store, client, cache, nil, consoleBaseURL).ServeHTTP(rec, req)

			require.Equal(t, http.StatusFound, rec.Code)
			require.NotNil(t, client.updated)
			assert.Equal(t, "Autumn Updated", client.updated.Name)
			assert.Equal(t, "light", client.updated.Appearance)
			assert.Equal(t, "blueberry", client.updated.Theme)
			assert.Equal(t, ".auth-card { border-width: 2px; }\n", client.updated.CustomCSS)
			assert.Equal(t, "help@autumn.example", client.updated.SupportEmail)
			assert.Equal(t, "https://autumn.example/support", client.updated.SupportURL)
			assert.Equal(t, "+442079460958", client.updated.SupportPhone)
			assert.Equal(t, []api.BrandFooterLink{
				{URL: "https://autumn.example/privacy", Label: "Privacy", Labels: map[string]string{"de": "Datenschutz", "pt-BR": "Privacidade"}},
				{URL: "https://status.autumn.example", Label: "Status"},
			}, client.updated.FooterLinks)
			assert.Equal(t, 1, cache.invalidations)
		})
	}
}

func TestHandleBrandNewPost_SendsEmptyContentFieldsWithoutFullAdministrator(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	cache := &invalidationRecorder{}
	client := &brandAbilitiesAPI{brandingAPI: *newBrandingAPI()}

	// Even if crafted form parameters include content fields, non-full-administrator sends them empty.
	form := url.Values{
		"name":                {"Spring"},
		"appearance":          {"auto"},
		"theme":               {"blueberry"},
		"corners":             {"rounded"},
		"font":                {"system-ui"},
		"backgroundFit":       {"cover"},
		"footerLinks-0-label": {"Injected"},
		"footerLinks-0-url":   {"https://evil.example/terms"},
		"supportEmail":        {"evil@example.com"},
		"supportUrl":          {"https://evil.example/help"},
		"supportPhone":        {"+442079460958"},
		"customCss":           {"body { color: red; }"},
	}
	req := handlertest.Request(http.MethodPost, "/admin/settings/branding/new",
		withScopeJWT("openid authserver:manage-branding"),
		handlertest.WithForm(form))
	rec := httptest.NewRecorder()

	HandleBrandNewPost(httpHelper, client, cache, nil, consoleBaseURL).ServeHTTP(rec, req)

	require.Equal(t, http.StatusFound, rec.Code)
	require.NotNil(t, client.created)
	assert.Empty(t, client.created.FooterLinks)
	assert.Empty(t, client.created.SupportEmail)
	assert.Empty(t, client.created.SupportURL)
	assert.Empty(t, client.created.SupportPhone)
	assert.Empty(t, client.created.CustomCSS)
}

func TestHandleBrandDeletePost_KeepsTypedNameAndShowsAccessRefusalOnForm(t *testing.T) {
	t.Run("mismatch keeps typedName in bind", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		cache := &invalidationRecorder{}
		client := &brandAbilitiesAPI{brandingAPI: *newBrandingAPI()}

		var captured map[string]interface{}
		httpHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/menu_layout.html",
			"/admin_settings_branding_delete.html", mock.Anything).
			Run(func(args mock.Arguments) { captured = args.Get(4).(map[string]interface{}) }).
			Return(nil)

		req := handlertest.Request(http.MethodPost, "/admin/settings/branding/4/delete",
			withScopeJWT("openid authserver:manage-branding"),
			handlertest.WithPathValue("brandId", "4"),
			handlertest.WithForm(url.Values{"name": {"Wrong name"}}))
		rec := httptest.NewRecorder()

		HandleBrandDeletePost(httpHelper, client, cache, nil, consoleBaseURL).ServeHTTP(rec, req)

		require.NotNil(t, captured)
		assert.Equal(t, "Wrong name", captured["typedName"])
		assert.NotEmpty(t, captured["error"])
		assert.Equal(t, "name", captured["errorField"])
	})

	t.Run("403 INSUFFICIENT_SCOPE keeps typedName and renders refusal as form error", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		cache := &invalidationRecorder{}
		client := &brandAbilitiesAPI{brandingAPI: *newBrandingAPI()}
		client.writeErr = &apiclient.APIError{
			Code:       "INSUFFICIENT_SCOPE",
			Message:    "Insufficient scope",
			StatusCode: http.StatusForbidden,
		}

		var captured map[string]interface{}
		httpHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/menu_layout.html",
			"/admin_settings_branding_delete.html", mock.Anything).
			Run(func(args mock.Arguments) { captured = args.Get(4).(map[string]interface{}) }).
			Return(nil)

		req := handlertest.Request(http.MethodPost, "/admin/settings/branding/4/delete",
			withScopeJWT("openid authserver:manage-branding"),
			handlertest.WithPathValue("brandId", "4"),
			handlertest.WithForm(url.Values{"name": {"Autumn"}}))
		rec := httptest.NewRecorder()

		HandleBrandDeletePost(httpHelper, client, cache, nil, consoleBaseURL).ServeHTTP(rec, req)

		require.NotNil(t, captured)
		assert.Equal(t, "Autumn", captured["typedName"])
		assert.Equal(t, "form", captured["errorField"])
		assert.NotEmpty(t, captured["error"])
		assert.Equal(t, 0, cache.invalidations)
	})
}
