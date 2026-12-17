package renderintegration

import (
	"context"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminsettingshandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/oauth"
)

var (
	rememberBrowserRadioRe  = regexp.MustCompile(`<input[^>]* name="rememberBrowserEnabled"[^>]*>`)
	rememberBrowserActionRe = regexp.MustCompile(`<form[^>]* action="([^"]+)"`)
	rememberBrowserHiddenRe = regexp.MustCompile(`<input type="hidden" name="([^"]+)" value="([^"]*)">`)
)

func TestRender_AdminSettingsRememberBrowser_EditAndReaderViews(t *testing.T) {
	settings := &api.PublicSettingsResponse{AppName: "Test", SMTPEnabled: true}
	renderer := partialAccessRenderer()

	bind := func(enabled bool, days int) map[string]interface{} {
		en := "false"
		if enabled {
			en = "true"
		}
		return map[string]interface{}{
			"settings": adminsettingshandlers.SettingsRememberBrowser{
				Enabled:         en,
				LifetimeDays:    "30",
				EnabledBool:     enabled,
				LifetimeDaysInt: days,
			},
		}
	}

	t.Run("writer sees explicit radios, lifetime field, shared warnings, and discreet Sessions link", func(t *testing.T) {
		out := renderPageWithScope(t, renderer, "/admin/settings/remember-browser", "/layouts/menu_layout.html",
			"/admin_settings_remember_browser.html", bind(true, 30), nil, "openid authserver:manage-settings", "en", settings)
		text := html.UnescapeString(out)

		radios := rememberBrowserRadioRe.FindAllString(out, -1)
		require.Len(t, radios, 2)
		assert.Contains(t, radios[0], `value="true"`)
		assert.Contains(t, radios[0], ` checked`)
		assert.Contains(t, radios[1], `value="false"`)
		assert.NotContains(t, radios[1], ` checked`)

		assert.Contains(t, out, `id="lifetimeDays"`)
		assert.Contains(t, out, `name="lifetimeDays" value="30"`)
		assert.Contains(t, out, `id="btnSave"`)
		assert.Contains(t, out, `<a class="text-link" href="/admin/settings/sessions">Sessions</a>`)
		assert.Contains(t, text, "A password plus a copied cookie can skip the one-time code in participating clients")
		assert.Contains(t, text, "Disabling permanently forgets every remembered browser.")
	})

	t.Run("reader sees plain details, warnings, Sessions link, and no editing controls", func(t *testing.T) {
		out := renderPageWithScope(t, renderer, "/admin/settings/remember-browser", "/layouts/menu_layout.html",
			"/admin_settings_remember_browser.html", bind(false, 1), nil, "openid authserver:read-settings", "en", settings)
		text := html.UnescapeString(out)

		assert.Contains(t, out, `<dl class="detail-list">`)
		assert.Contains(t, text, "Disabled")
		assert.Contains(t, text, "1 day")
		assert.Contains(t, out, `<a class="text-link" href="/admin/settings/sessions">Sessions</a>`)
		assert.Contains(t, text, "A password plus a copied cookie can skip the one-time code in participating clients")
		assert.Contains(t, text, "Disabling permanently forgets every remembered browser.")
		assert.NotContains(t, out, `<form`)
		assert.NotContains(t, out, `id="btnSave"`)
		assert.NotContains(t, out, `name="rememberBrowserEnabled"`)
	})

	t.Run("Sessions link is omitted when caller lacks settings.read", func(t *testing.T) {
		out := renderPageWithScope(t, renderer, "/admin/settings/remember-browser", "/layouts/menu_layout.html",
			"/admin_settings_remember_browser.html", bind(true, 30), nil, "openid authserver:support-users", "en", settings)
		assert.NotContains(t, out, `href="/admin/settings/sessions"`)
	})

	t.Run("expired draft renders caution status notice", func(t *testing.T) {
		b := bind(true, 30)
		b["draftExpired"] = true
		out := renderPageWithScope(t, renderer, "/admin/settings/remember-browser", "/layouts/menu_layout.html",
			"/admin_settings_remember_browser.html", b, nil, "openid authserver:manage-settings", "en", settings)
		assert.Contains(t, out, `<div class="notice notice-caution" role="status" id="remember-browser-draft-expired">`)
		assert.Contains(t, html.UnescapeString(out), "That confirmation expired or is no longer available.")
	})
}

func TestRender_AdminSettingsRememberBrowser_Refusals(t *testing.T) {
	t.Run("refused enabled group draws field-error under options before security warning", func(t *testing.T) {
		out := renderMenuPageIn(t, "/admin_settings_remember_browser.html", map[string]interface{}{
			"settings": adminsettingshandlers.SettingsRememberBrowser{
				Enabled:      "",
				LifetimeDays: "30",
			},
			"error":      "Choose whether to allow remembering a browser.",
			"errorField": "rememberBrowserEnabled",
		}, "en", true)

		assert.NotContains(t, out, `id="remember-browser-error"`)
		assert.Regexp(t, `<fieldset aria-describedby="rememberBrowserEnabled-error rememberBrowserEnabledHint rememberBrowserSecurityWarning">`, out)
		errIdx := strings.Index(out, `id="rememberBrowserEnabled-error"`)
		warnIdx := strings.Index(out, `id="rememberBrowserSecurityWarning"`)
		assert.Positive(t, errIdx)
		assert.Greater(t, warnIdx, errIdx, "field-error must come before hint under options")
		radios := rememberBrowserRadioRe.FindAllString(out, -1)
		require.Len(t, radios, 2)
		assert.Contains(t, radios[0], `aria-invalid="true" autofocus`)
		assert.Contains(t, radios[1], `aria-invalid="true"`)
	})

	t.Run("refused lifetime draws field-error directly under input before hints", func(t *testing.T) {
		out := renderMenuPageIn(t, "/admin_settings_remember_browser.html", map[string]interface{}{
			"settings": adminsettingshandlers.SettingsRememberBrowser{
				Enabled:      "false",
				LifetimeDays: "91",
			},
			"error":      "The remembered-browser lifetime must be between 1 and 90 days.",
			"errorField": "lifetimeDays",
		}, "en", true)

		assert.NotContains(t, out, `id="remember-browser-error"`)
		assert.Regexp(t, `<input class="control" id="lifetimeDays"[^>]* value="91"[^>]* aria-describedby="lifetimeDays-error lifetimeDaysHint lifetimeDaysEffectsHint" aria-invalid="true" autofocus>\s*<p class="field-error" id="lifetimeDays-error">The remembered-browser lifetime must be between 1 and 90 days\.</p>\s*<p class="field-hint" id="lifetimeDaysHint">`, out)
	})

	t.Run("a refused policy must be corrected before saving other changes", func(t *testing.T) {
		apiClient := &fakeRememberBrowserRenderAPI{
			current: api.SettingsRememberBrowserResponse{Enabled: true, LifetimeDays: 30, AdminVerification: "entry"},
		}
		handler := adminsettingshandlers.HandleRememberBrowserPost(sharedRenderer, newPageLanguageStore(t), apiClient, nil, nil, "https://console.example.test")
		save := func(policy, days string) *httptest.ResponseRecorder {
			t.Helper()
			req := handlertest.Request(http.MethodPost, "/admin/settings/remember-browser",
				handlertest.WithJWTInfo(oauthclient.JWTInfo{TokenResponse: oauth.TokenResponse{Scope: "openid authserver:manage-settings"}}),
				handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}), handlertest.WithLocale("en"),
				handlertest.WithForm(url.Values{"rememberBrowserEnabled": {"true"}, "lifetimeDays": {days}, "adminVerification": {policy}}))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			return rec
		}

		out := save("bogus", "45").Body.String()
		assert.Contains(t, out, `aria-describedby="adminVerification-error adminVerificationHint" aria-invalid="true" autofocus`)
		assert.Regexp(t, `</select>\s*<p class="field-error" id="adminVerification-error">Choose a valid administrator verification policy\.</p>\s*<p class="field-hint" id="adminVerificationHint">`, out)

		// A disabled option would be omitted on retry, which preserves the old policy.
		selected := regexp.MustCompile(`<option value="([^"]*)"[^>]* selected[^>]*>`)
		for _, days := range []string{"91", "45"} {
			option := selected.FindStringSubmatch(out)
			require.Len(t, option, 2)
			require.False(t, hasAttr(option[0], "disabled"))
			out = save(option[1], days).Body.String()
			require.Contains(t, out, `id="adminVerification-error"`)
			assert.Equal(t, 30, apiClient.current.LifetimeDays)
		}
		assert.Equal(t, http.StatusFound, save("selective", "45").Code)
		assert.Equal(t, 45, apiClient.current.LifetimeDays)
		assert.Equal(t, "selective", apiClient.current.AdminVerification)
	})

	t.Run("no-field refusal renders top alert notice", func(t *testing.T) {
		out := renderMenuPageIn(t, "/admin_settings_remember_browser.html", map[string]interface{}{
			"settings": adminsettingshandlers.SettingsRememberBrowser{
				Enabled:      "true",
				LifetimeDays: "30",
			},
			"error":      "Too many requests.",
			"errorField": "",
		}, "en", true)

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="remember-browser-error" tabindex="-1" autofocus>`)
		assert.NotContains(t, out, `class="field-error"`)
	})
}

func TestRender_AdminSettingsRememberBrowserConfirm_BodyOnlyDraftAndDangerAction(t *testing.T) {
	const draftID = "opaque-secret-draft-123"
	for _, tc := range []struct {
		name        string
		isDisabling bool
		locale      string
		wantButton  string
	}{
		{"disable in English", true, "en", "Confirm and disable"},
		{"shorten in English", false, "en", "Confirm and shorten"},
		{"disable in Arabic RTL", true, "ar", "تأكيد وتعطيل"},
		{"shorten in Portuguese", false, "pt-BR", "Confirmar e reduzir"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			propEnabled := "true"
			propEnabledBool := true
			propDays := "14"
			propDaysInt := 14
			if tc.isDisabling {
				propEnabled = "false"
				propEnabledBool = false
				propDays = "30"
				propDaysInt = 30
			}
			out := renderPageAt(t, "/admin/settings/remember-browser", "/layouts/menu_layout.html",
				"/admin_settings_remember_browser_confirm.html", map[string]interface{}{
					"draftId":                 draftID,
					"currentEnabled":          "true",
					"currentEnabledBool":      true,
					"currentLifetimeDays":     "30",
					"currentLifetimeDaysInt":  30,
					"proposedEnabled":         propEnabled,
					"proposedEnabledBool":     propEnabledBool,
					"proposedLifetimeDays":    propDays,
					"proposedLifetimeDaysInt": propDaysInt,
					"isDisabling":             tc.isDisabling,
					"error":                   "",
				}, nil, tc.locale, true)

			assert.Contains(t, out, `<form class="panel" method="post" action="/admin/settings/remember-browser/confirm" novalidate>`)
			assert.Contains(t, out, `<input type="hidden" name="draft" value="`+draftID+`">`)
			assert.Equal(t, 1, strings.Count(out, draftID), "draft ID must appear only in the hidden body input, never in any URL")
			assert.NotContains(t, out, "?draft=")
			assert.Contains(t, out, `<a class="button button-quiet" href="/admin/settings/remember-browser">`)
			assert.Contains(t, out, `<button id="btnConfirm" class="button button-danger" type="submit">`+tc.wantButton+`</button>`)
			assert.Contains(t, out, `href="/admin/settings/remember-browser" aria-current="page"`)
		})
	}
}

type fakeRememberBrowserRenderAPI struct {
	current api.SettingsRememberBrowserResponse
}

func (f *fakeRememberBrowserRenderAPI) GetSettingsRememberBrowser(_ context.Context, _ string) (*api.SettingsRememberBrowserResponse, error) {
	cp := f.current
	return &cp, nil
}

func (f *fakeRememberBrowserRenderAPI) UpdateSettingsRememberBrowser(_ context.Context, _ string, req *api.UpdateSettingsRememberBrowserRequest) (*api.SettingsRememberBrowserResponse, error) {
	if req != nil && req.Enabled != nil {
		f.current.Enabled = *req.Enabled
	}
	if req != nil && req.LifetimeDays != nil {
		f.current.LifetimeDays = *req.LifetimeDays
	}
	if req != nil && req.AdminVerification != nil {
		f.current.AdminVerification = *req.AdminVerification
	}
	cp := f.current
	return &cp, nil
}

func TestRender_AdminSettingsRememberBrowser_PreservesSelectedLocaleAcrossSaveAndConfirm(t *testing.T) {
	const baseURL = "https://console.example.test"
	store := newPageLanguageStore(t)
	apiClient := &fakeRememberBrowserRenderAPI{
		current: api.SettingsRememberBrowserResponse{Enabled: true, LifetimeDays: 30},
	}

	getHandler := i18n.Locale(nil)(adminsettingshandlers.HandleRememberBrowserGet(sharedRenderer, store, apiClient))
	postHandler := i18n.Locale(nil)(adminsettingshandlers.HandleRememberBrowserPost(sharedRenderer, store, apiClient, nil, nil, baseURL))
	confirmHandler := i18n.Locale(nil)(adminsettingshandlers.HandleRememberBrowserConfirmPost(sharedRenderer, store, apiClient, nil, nil, baseURL))

	cookies := map[string]*http.Cookie{}
	send := func(h http.Handler, method, target string, form url.Values) *httptest.ResponseRecorder {
		t.Helper()
		opts := []handlertest.Option{
			handlertest.WithJWTInfo(oauthclient.JWTInfo{
				TokenResponse: oauth.TokenResponse{
					AccessToken: handlertest.AccessToken,
					Scope:       "openid authserver:manage-settings",
				},
				IDToken: &oauth.JWTToken{
					Claims: jwt.MapClaims{"sub": "admin-sub-1"},
				},
			}),
			handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}),
		}
		if form != nil {
			opts = append(opts, handlertest.WithForm(form))
		}
		req := handlertest.Request(method, target, opts...)
		// Browser prefers English while the page URL explicitly selects Arabic.
		req.Header.Set("Accept-Language", "en-US,en;q=0.9")
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		for _, c := range rec.Result().Cookies() {
			cookies[c.Name] = c
		}
		return rec
	}

	extractAction := func(body string) string {
		t.Helper()
		m := rememberBrowserActionRe.FindStringSubmatch(body)
		require.Len(t, m, 2, "rendered page must contain a form action")
		return html.UnescapeString(m[1])
	}

	extractHidden := func(body string) url.Values {
		t.Helper()
		vals := url.Values{}
		for _, m := range rememberBrowserHiddenRe.FindAllStringSubmatch(body, -1) {
			vals.Set(m[1], html.UnescapeString(m[2]))
		}
		return vals
	}

	// 1. GET with ?ui_locales=ar renders Arabic RTL and carries ui_locales in the form action.
	getRec := send(getHandler, http.MethodGet, "/admin/settings/remember-browser?ui_locales=ar", nil)
	require.Equal(t, http.StatusOK, getRec.Code)
	getBody := getRec.Body.String()
	assert.Contains(t, getBody, `<html lang="ar" dir="rtl" data-catalog-lang="ar">`)
	saveAction := extractAction(getBody)
	assert.Equal(t, "/admin/settings/remember-browser?ui_locales=ar", saveAction)

	// 2. Submitting an invalid lifetime to the rendered action keeps Arabic RTL for the error.
	errRec := send(postHandler, http.MethodPost, saveAction, url.Values{
		"rememberBrowserEnabled": {"false"},
		"lifetimeDays":           {"91"},
	})
	require.Equal(t, http.StatusOK, errRec.Code)
	errBody := errRec.Body.String()
	assert.Contains(t, errBody, `<html lang="ar" dir="rtl" data-catalog-lang="ar">`)
	assert.NotContains(t, html.UnescapeString(errBody), "The remembered-browser lifetime must be between 1 and 90 days.")
	assert.Equal(t, "/admin/settings/remember-browser?ui_locales=ar", extractAction(errBody))

	// 3. Submitting a shortening to the rendered action renders the review in Arabic RTL,
	//    keeping draft and settings strictly in the body.
	reviewRec := send(postHandler, http.MethodPost, extractAction(errBody), url.Values{
		"rememberBrowserEnabled": {"true"},
		"lifetimeDays":           {"14"},
	})
	require.Equal(t, http.StatusOK, reviewRec.Code)
	reviewBody := reviewRec.Body.String()
	assert.Contains(t, reviewBody, `<html lang="ar" dir="rtl" data-catalog-lang="ar">`)
	assert.Contains(t, reviewBody, "تأكيد وتقصير")
	assert.NotContains(t, reviewBody, "Confirm and shorten")
	confirmAction := extractAction(reviewBody)
	assert.Equal(t, "/admin/settings/remember-browser/confirm?ui_locales=ar", confirmAction)
	assert.Contains(t, reviewBody, `href="/admin/settings/remember-browser?ui_locales=ar"`)
	hidden := extractHidden(reviewBody)
	require.NotEmpty(t, hidden.Get("draft"))
	assert.NotContains(t, confirmAction, hidden.Get("draft"))

	// 4. Confirm with drift still requiring confirmation keeps Arabic RTL and Confirm action.
	apiClient.current.LifetimeDays = 45
	revisedRec := send(confirmHandler, http.MethodPost, confirmAction, hidden)
	require.Equal(t, http.StatusOK, revisedRec.Code)
	revisedBody := revisedRec.Body.String()
	assert.Contains(t, revisedBody, `<html lang="ar" dir="rtl" data-catalog-lang="ar">`)
	assert.NotContains(t, revisedBody, "Confirm and shorten")
	assert.Equal(t, "/admin/settings/remember-browser/confirm?ui_locales=ar", extractAction(revisedBody))
	revisedHidden := extractHidden(revisedBody)
	require.NotEmpty(t, revisedHidden.Get("draft"))

	// 5. Confirm with drift no longer requiring confirmation redraws the settings form in Arabic RTL
	//    with the canonical Save action (not /confirm).
	apiClient.current.Enabled = false
	redrawRec := send(confirmHandler, http.MethodPost, extractAction(revisedBody), revisedHidden)
	require.Equal(t, http.StatusOK, redrawRec.Code)
	redrawBody := redrawRec.Body.String()
	assert.Contains(t, redrawBody, `<html lang="ar" dir="rtl" data-catalog-lang="ar">`)
	assert.Equal(t, "/admin/settings/remember-browser?ui_locales=ar", extractAction(redrawBody))

	// 6. Successful Confirm redirects to the settings page preserving ?ui_locales=ar.
	apiClient.current = api.SettingsRememberBrowserResponse{Enabled: true, LifetimeDays: 30}
	review2Rec := send(postHandler, http.MethodPost, extractAction(redrawBody), url.Values{
		"rememberBrowserEnabled": {"true"},
		"lifetimeDays":           {"14"},
	})
	require.Equal(t, http.StatusOK, review2Rec.Code)
	okRec := send(confirmHandler, http.MethodPost, extractAction(review2Rec.Body.String()), extractHidden(review2Rec.Body.String()))
	require.Equal(t, http.StatusFound, okRec.Code)
	assert.Equal(t, baseURL+"/admin/settings/remember-browser?ui_locales=ar", okRec.Header().Get("Location"))

	// 7. Without ?ui_locales, canonical paths stay free of query parameters.
	plainRec := send(getHandler, http.MethodGet, "/admin/settings/remember-browser", nil)
	require.Equal(t, http.StatusOK, plainRec.Code)
	assert.Equal(t, "/admin/settings/remember-browser", extractAction(plainRec.Body.String()))
}
