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

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminsettingshandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/leodip/goiabada/core/signinmethodadvice"
)

var (
	simFormActionRe = regexp.MustCompile(`<form[^>]* action="([^"]+)"`)
	simHiddenRe     = regexp.MustCompile(`<input type="hidden" name="([^"]+)" value="([^"]*)">`)
)

type fakeSignInMethodsRenderAPI struct {
	current api.SettingsSignInMethodsResponse
	getErr  error
}

func (f *fakeSignInMethodsRenderAPI) GetSettingsSignInMethods(_ context.Context, _ string) (*api.SettingsSignInMethodsResponse, error) {
	if f.getErr != nil {
		return nil, f.getErr
	}
	cp := f.current
	return &cp, nil
}

func (f *fakeSignInMethodsRenderAPI) UpdateSettingsSignInMethods(_ context.Context, _ string, req *api.UpdateSettingsSignInMethodsRequest) (*api.SettingsSignInMethodsResponse, error) {
	if req != nil {
		f.current.Level1 = append([]string{}, req.Level1...)
		f.current.Level2 = append([]string{}, req.Level2...)
		methods := make([]signinmethodadvice.Method, 0, len(f.current.Methods))
		for _, m := range f.current.Methods {
			fb := ""
			if m.FallbackOf != nil {
				fb = *m.FallbackOf
			}
			methods = append(methods, signinmethodadvice.Method{
				ID:                 m.ID,
				Kinds:              m.Kinds,
				AllowedLevels:      m.AllowedLevels,
				RequiresEnrollment: m.RequiresEnrollment,
				Fallback:           m.Fallback,
				FallbackOf:         fb,
				Needs:              m.Needs,
				Available:          m.Available,
			})
		}
		res := signinmethodadvice.Evaluate(methods, f.current.Level1, f.current.Level2)
		f.current.Hints = make([]api.SignInMethodAdviceResponse, 0, len(res.Hints))
		for _, h := range res.Hints {
			f.current.Hints = append(f.current.Hints, api.SignInMethodAdviceResponse{Code: h.Code, Level: h.Level, Kinds: h.Kinds})
		}
		f.current.Warnings = make([]api.SignInMethodAdviceResponse, 0, len(res.Warnings))
		for _, w := range res.Warnings {
			f.current.Warnings = append(f.current.Warnings, api.SignInMethodAdviceResponse{Code: w.Code, Level: w.Level, Kinds: w.Kinds})
		}
	}
	cp := f.current
	return &cp, nil
}

func syntheticRenderFixture() api.SettingsSignInMethodsResponse {
	return api.SettingsSignInMethodsResponse{
		Level1: []string{"pwd"},
		Level2: []string{"otp"},
		Methods: []api.SignInMethodResponse{
			{
				ID:                 "pwd",
				Kinds:              []string{signinmethodadvice.KindKnowledge},
				AllowedLevels:      []int{1},
				RequiresEnrollment: true,
				Needs:              []string{},
				MissingNeeds:       []string{},
				Available:          true,
			},
			{
				ID:                 "future_magic",
				Kinds:              []string{signinmethodadvice.KindPossession},
				AllowedLevels:      []int{1},
				RequiresEnrollment: false,
				Needs:              []string{signinmethodadvice.NeedEmailDelivery, signinmethodadvice.NeedEmailAddress},
				MissingNeeds:       []string{signinmethodadvice.NeedEmailDelivery},
				Available:          false,
			},
			{
				ID:                 "otp",
				Kinds:              []string{signinmethodadvice.KindPossession},
				AllowedLevels:      []int{2},
				RequiresEnrollment: true,
				Needs:              []string{},
				MissingNeeds:       []string{},
				Available:          true,
			},
			{
				ID:                 "pin_l2",
				Kinds:              []string{signinmethodadvice.KindKnowledge},
				AllowedLevels:      []int{2},
				RequiresEnrollment: true,
				Needs:              []string{},
				MissingNeeds:       []string{},
				Available:          true,
			},
			{
				ID:                 "recovery_code",
				Kinds:              []string{signinmethodadvice.KindPossession},
				AllowedLevels:      []int{2},
				RequiresEnrollment: true,
				Fallback:           true,
				Needs:              []string{},
				MissingNeeds:       []string{},
				Available:          true,
			},
		},
		Hints: []api.SignInMethodAdviceResponse{
			{Code: signinmethodadvice.CodeRestrictedLevel1, Level: 1, Kinds: []string{}},
		},
		Warnings:    []api.SignInMethodAdviceResponse{},
		Diagnostics: []api.SignInMethodDiagnosticResponse{},
	}
}

func TestRender_AdminSettingsSignInMethods_EditorReaderFallbacksAndAdviceRoles(t *testing.T) {
	settings := &api.PublicSettingsResponse{AppName: "Test", SMTPEnabled: false}
	renderer := partialAccessRenderer()

	view := adminsettingshandlers.SettingsSignInMethodsView{
		Level1: adminsettingshandlers.SignInMethodsLevelView{
			Level: 1,
			Methods: []adminsettingshandlers.SignInMethodRow{
				{
					ID: "pwd", DOMID: "level1-pwd", Name: "Password", Checked: true, Available: true,
					Kinds: []adminsettingshandlers.SignInMethodLabelItem{{ID: "knowledge", Label: "Knowledge"}},
				},
				{
					ID: "future_magic", DOMID: "level1-future_magic", Name: "future_magic", NameIsID: true,
					Checked: false, Disabled: true, Available: false,
					Kinds:        []adminsettingshandlers.SignInMethodLabelItem{{ID: "possession", Label: "Possession"}},
					Needs:        []adminsettingshandlers.SignInMethodLabelItem{{ID: "emailDelivery", Label: "Email delivery (SMTP)"}},
					MissingNeeds: []adminsettingshandlers.SignInMethodLabelItem{{ID: "emailDelivery", Label: "Email delivery (SMTP)"}},
				},
			},
			SelectedMethods: []adminsettingshandlers.SignInMethodRow{
				{
					ID: "pwd", DOMID: "level1-pwd", Name: "Password", Checked: true, Available: true,
					Kinds: []adminsettingshandlers.SignInMethodLabelItem{{ID: "knowledge", Label: "Knowledge"}},
				},
			},
			UnselectedMethods: []adminsettingshandlers.SignInMethodRow{
				{
					ID: "future_magic", DOMID: "level1-future_magic", Name: "future_magic", NameIsID: true,
					Checked: false, Disabled: true, Available: false,
					Kinds:        []adminsettingshandlers.SignInMethodLabelItem{{ID: "possession", Label: "Possession"}},
					Needs:        []adminsettingshandlers.SignInMethodLabelItem{{ID: "emailDelivery", Label: "Email delivery (SMTP)"}},
					MissingNeeds: []adminsettingshandlers.SignInMethodLabelItem{{ID: "emailDelivery", Label: "Email delivery (SMTP)"}},
				},
			},
			HasFocusableControl: true,
			Hints: []adminsettingshandlers.SignInMethodAdviceItem{
				{Code: signinmethodadvice.CodeRestrictedLevel1, Level: 1, Message: "Users without a password cannot sign in."},
			},
		},
		Level2: adminsettingshandlers.SignInMethodsLevelView{
			Level:            2,
			AccountFallbacks: []adminsettingshandlers.SignInMethodFallbackItem{{ID: "recovery_code", Name: "Recovery codes"}},
			Methods: []adminsettingshandlers.SignInMethodRow{
				{
					ID: "otp", DOMID: "level2-otp", Name: "Authenticator app", Checked: true, Available: true,
					ShowOrder: true, OrderPosition: 1, ShowMove: true, CanMoveUp: false, CanMoveDown: true,
					Kinds: []adminsettingshandlers.SignInMethodLabelItem{{ID: "possession", Label: "Possession"}},
				},
				{
					ID: "pin_l2", DOMID: "level2-pin_l2", Name: "pin_l2", NameIsID: true, Checked: true, Available: true,
					ShowOrder: true, OrderPosition: 2, ShowMove: true, CanMoveUp: true, CanMoveDown: false,
					Kinds: []adminsettingshandlers.SignInMethodLabelItem{{ID: "knowledge", Label: "Knowledge"}},
				},
			},
			SelectedMethods: []adminsettingshandlers.SignInMethodRow{
				{
					ID: "otp", DOMID: "level2-otp", Name: "Authenticator app", Checked: true, Available: true,
					ShowOrder: true, OrderPosition: 1,
					Kinds: []adminsettingshandlers.SignInMethodLabelItem{{ID: "possession", Label: "Possession"}},
				},
				{
					ID: "pin_l2", DOMID: "level2-pin_l2", Name: "pin_l2", NameIsID: true, Checked: true, Available: true,
					ShowOrder: true, OrderPosition: 2,
					Kinds: []adminsettingshandlers.SignInMethodLabelItem{{ID: "knowledge", Label: "Knowledge"}},
				},
			},
			HasFocusableControl: true,
			Warnings: []adminsettingshandlers.SignInMethodAdviceItem{
				{Code: signinmethodadvice.CodeSharedFactorKind, Level: 2, Message: "Selected level 2 sign-in methods share a factor kind with level 1 (Knowledge)."},
			},
		},
	}

	t.Run("writer sees checkboxes, disabled unavailable, linked fallback without box, move controls only on multi-enabled level, quiet hint and non-color warning", func(t *testing.T) {
		out := renderPageWithScope(t, renderer, "/admin/settings/sign-in-methods", "/layouts/menu_layout.html",
			"/admin_settings_sign_in_methods.html", map[string]interface{}{"view": view}, nil, "openid authserver:manage-settings", "en", settings)
		text := html.UnescapeString(out)

		assert.Contains(t, out, `<form class="panel" id="formSignInMethods" method="post" action="/admin/settings/sign-in-methods" novalidate>`)
		assert.Contains(t, out, `<form class="panel mt-6" id="formSignInIdentifier" method="post" action="/admin/settings/sign-in-identifier">`)
		assert.Contains(t, text, `>Save sign-in methods</button>`)
		assert.Contains(t, out, `<h2 class="panel-title">Sign-in name</h2>`)
		assert.Contains(t, out, `<button id="btnSaveSignInIdentifier" class="button button-primary" type="submit">Save sign-in name</button>`)
		assert.Contains(t, out, `id="level1-pwd"`)
		assert.Contains(t, out, `<bdi dir="ltr">future_magic</bdi>`)
		assert.Contains(t, out, `id="level1-future_magic"`)
		assert.Contains(t, out, `disabled`)
		assert.Contains(t, text, "Missing prerequisites: Email delivery (SMTP)")
		assert.Equal(t, 1, strings.Count(text, "Recovery codes"))
		assert.Contains(t, text, "any allowed level 2 method")
		assert.NotContains(t, text, "Linked fallback:")
		assert.NotContains(t, out, `value="recovery_code"`, "fallback must not get a separate checkbox")

		// Level 1 has 1 enabled -> no move buttons; Level 2 has 2 enabled -> move buttons.
		assert.NotContains(t, out, `value="1:up:`)
		assert.NotContains(t, out, `value="1:down:`)
		assert.Contains(t, out, `value="2:up:otp"`)
		assert.Contains(t, out, `value="2:down:otp"`)
		assert.Contains(t, out, `value="2:up:pin_l2"`)
		assert.Contains(t, out, `value="2:down:pin_l2"`)

		// Password-only hint is a quiet field-hint, while warning is notice-caution role=status with Warning: prefix.
		assert.Contains(t, out, `<p class="field-hint mt-2" id="level1-hint-0">Users without a password cannot sign in.</p>`)
		assert.Contains(t, out, `<div class="notice notice-caution mt-3" role="status" id="level2-warning-0">`)
		assert.Contains(t, out, `<strong class="font-semibold">Warning:</strong> Selected level 2 sign-in methods share a factor kind with level 1 (Knowledge).`)
		assert.NotContains(t, out, `id="btnUpdateSelection"`, "redraw control stays hidden when ShowUpdateSelection is false")

		outWithIdentifierErr := renderPageWithScope(t, renderer, "/admin/settings/sign-in-methods", "/layouts/menu_layout.html",
			"/admin_settings_sign_in_methods.html", map[string]interface{}{
				"view":            view,
				"identifierError": "Enabled accounts missing a required sign-in name or email (1) must be updated first.",
			}, nil, "openid authserver:manage-settings", "en", settings)
		idFormPos := strings.Index(outWithIdentifierErr, `action="/admin/settings/sign-in-identifier"`)
		idErrPos := strings.Index(outWithIdentifierErr, "Enabled accounts missing a required sign-in name or email (1) must be updated first.")
		require.Greater(t, idFormPos, -1)
		require.Greater(t, idErrPos, idFormPos, "identifierError must render inside the Sign in with panel")
		assert.Contains(t, outWithIdentifierErr[idFormPos:idErrPos], `<svg`, "identifierError notice must include its standard icon")

		outWithIdentifierSaved := renderPageWithScope(t, renderer, "/admin/settings/sign-in-methods", "/layouts/menu_layout.html",
			"/admin_settings_sign_in_methods.html", map[string]interface{}{
				"view":            view,
				"identifierSaved": true,
			}, nil, "openid authserver:manage-settings", "en", settings)
		idSavedFormPos := strings.Index(outWithIdentifierSaved, `id="formSignInIdentifier"`)
		idSavedPos := strings.Index(outWithIdentifierSaved, "Sign-in name saved.")
		require.Greater(t, idSavedFormPos, -1)
		require.Greater(t, idSavedPos, idSavedFormPos, "identifierSaved must render inside #formSignInIdentifier")
		assert.Contains(t, outWithIdentifierSaved[idSavedFormPos:idSavedPos], `<svg`, "identifierSaved notice must include its standard icon")
		assert.NotContains(t, outWithIdentifierSaved[:idSavedFormPos], "notice-positive", "identifierSaved must not render inside #formSignInMethods")
		assert.NotContains(t, outWithIdentifierSaved, "Sign-in methods saved.")

		outWithMethodsSaved := renderPageWithScope(t, renderer, "/admin/settings/sign-in-methods", "/layouts/menu_layout.html",
			"/admin_settings_sign_in_methods.html", map[string]interface{}{
				"view":              view,
				"savedSuccessfully": true,
			}, nil, "openid authserver:manage-settings", "en", settings)
		methodsSavedFormPos := strings.Index(outWithMethodsSaved, `id="formSignInMethods"`)
		methodsSavedIDFormPos := strings.Index(outWithMethodsSaved, `id="formSignInIdentifier"`)
		methodsSavedPos := strings.Index(outWithMethodsSaved, "Sign-in methods saved.")
		require.Greater(t, methodsSavedFormPos, -1)
		require.Greater(t, methodsSavedIDFormPos, methodsSavedFormPos)
		require.Greater(t, methodsSavedPos, methodsSavedFormPos)
		assert.Less(t, methodsSavedPos, methodsSavedIDFormPos, "savedSuccessfully must render inside #formSignInMethods")
		assert.NotContains(t, outWithMethodsSaved[methodsSavedIDFormPos:], "notice-positive", "savedSuccessfully must not render inside #formSignInIdentifier")
		assert.NotContains(t, outWithMethodsSaved, "Sign-in name saved.")

		viewWithPreview := view
		viewWithPreview.ShowUpdateSelection = true
		outWithPreview := renderPageWithScope(t, renderer, "/admin/settings/sign-in-methods", "/layouts/menu_layout.html",
			"/admin_settings_sign_in_methods.html", map[string]interface{}{"view": viewWithPreview}, nil, "openid authserver:manage-settings", "en", settings)
		assert.Contains(t, outWithPreview, `id="btnUpdateSelection"`)
		assert.Contains(t, outWithPreview, `name="action" value="preview"`)
	})

	t.Run("reader sees detail lists with the same facts and advice, without form controls", func(t *testing.T) {
		out := renderPageWithScope(t, renderer, "/admin/settings/sign-in-methods", "/layouts/menu_layout.html",
			"/admin_settings_sign_in_methods.html", map[string]interface{}{
				"view":            view,
				"identifierSaved": true,
			}, nil, "openid authserver:read-settings", "en", settings)
		text := html.UnescapeString(out)

		assert.Contains(t, out, `<dl class="detail-list">`)
		assert.Contains(t, out, `<div class="panel mt-6" id="signInIdentifierPanel">`, "read-only Sign in with panel must have mt-6 spacing below Sign-in methods")
		idPanelPos := strings.Index(out, `id="signInIdentifierPanel"`)
		idSavedPos := strings.Index(out, "Sign-in name saved.")
		require.Greater(t, idPanelPos, -1)
		require.Greater(t, idSavedPos, idPanelPos, "reader identifierSaved must render inside #signInIdentifierPanel")
		assert.Contains(t, out[idPanelPos:idSavedPos], `<svg`, "reader identifierSaved notice must include its standard icon")
		assert.NotContains(t, out[:idPanelPos], "notice-positive", "reader identifierSaved must not render inside the top Sign-in methods panel")
		assert.Contains(t, out[idPanelPos:], `<h2 class="panel-title">Sign-in name</h2>`)
		assert.Contains(t, out[idPanelPos:], `<dt>Sign in with</dt>`)
		assert.Contains(t, text, "Password")
		assert.Contains(t, out, `<bdi dir="ltr">future_magic</bdi>`)
		assert.Contains(t, text, "Authenticator app")
		assert.Equal(t, 1, strings.Count(text, "Recovery codes"))
		assert.Contains(t, text, "any allowed level 2 method")
		assert.NotContains(t, text, "Linked fallback:")
		assert.Contains(t, text, "Users without a password cannot sign in.")
		assert.Contains(t, out, `<div class="notice notice-caution" role="status" id="level2-warning-0">`)
		assert.NotContains(t, out, `<form`)
		assert.NotContains(t, out, `id="btnSave"`)
		assert.NotContains(t, out, `id="btnSaveSignInIdentifier"`)
		assert.NotContains(t, out, `name="move"`)
		assert.NotContains(t, out, `type="checkbox"`)
	})
}

func TestRender_AdminSettingsSignInMethods_RefusalFocusWithAndWithoutAvailableControl(t *testing.T) {
	t.Run("level1 refusal focuses first available checkbox and lists error first in aria-describedby", func(t *testing.T) {
		view := adminsettingshandlers.SettingsSignInMethodsView{
			Level1: adminsettingshandlers.SignInMethodsLevelView{
				Level: 1,
				Methods: []adminsettingshandlers.SignInMethodRow{
					{ID: "pwd", DOMID: "level1-pwd", Name: "Password", Checked: true, Available: true, Focus: true},
				},
				HasFocusableControl: true,
				Hints:               []adminsettingshandlers.SignInMethodAdviceItem{{Code: "restricted_level1", Level: 1, Message: "Users without a password cannot sign in."}},
			},
			Level2: adminsettingshandlers.SignInMethodsLevelView{
				Level: 2,
				Methods: []adminsettingshandlers.SignInMethodRow{
					{ID: "otp", DOMID: "level2-otp", Name: "Authenticator app", Checked: true, Available: true},
				},
				HasFocusableControl: true,
			},
		}

		out := renderMenuPageIn(t, "/admin_settings_sign_in_methods.html", map[string]interface{}{
			"view":       view,
			"error":      "You would not be able to sign back in with the chosen level 1 sign-in methods.",
			"errorField": "level1",
		}, "en", true)

		assert.NotContains(t, out, `id="sign-in-methods-error"`)
		assert.Contains(t, out, `<fieldset id="level1-group" aria-describedby="level1-error level1-description level1-hint-0">`)
		assert.Contains(t, out, `aria-invalid="true" autofocus`)
		errIdx := strings.Index(out, `id="level1-error"`)
		hintIdx := strings.Index(out, `id="level1-hint-0"`)
		assert.Positive(t, errIdx)
		assert.Greater(t, hintIdx, errIdx, "field-error must come before hint under options")
		assert.NotContains(t, out, `id="level1-error" tabindex="-1" autofocus`)
	})

	t.Run("level2 refusal with no available control focuses the level2 error message itself", func(t *testing.T) {
		view := adminsettingshandlers.SettingsSignInMethodsView{
			Level1: adminsettingshandlers.SignInMethodsLevelView{
				Level: 1,
				Methods: []adminsettingshandlers.SignInMethodRow{
					{ID: "pwd", DOMID: "level1-pwd", Name: "Password", Checked: true, Available: true},
				},
				HasFocusableControl: true,
			},
			Level2: adminsettingshandlers.SignInMethodsLevelView{
				Level: 2,
				Methods: []adminsettingshandlers.SignInMethodRow{
					{ID: "sms_code", DOMID: "level2-sms_code", Name: "sms_code", NameIsID: true, Checked: false, Disabled: true, Available: false},
				},
				HasFocusableControl: false,
			},
		}

		out := renderMenuPageIn(t, "/admin_settings_sign_in_methods.html", map[string]interface{}{
			"view":       view,
			"error":      "Choose at least one sign-in method for level 2.",
			"errorField": "level2",
		}, "en", true)

		assert.Contains(t, out, `<fieldset id="level2-group" aria-describedby="level2-error level2-description">`)
		assert.Contains(t, out, `<p class="field-error mt-2" id="level2-error" tabindex="-1" autofocus>Choose at least one sign-in method for level 2.</p>`)
	})

	t.Run("preliminary 403 refusal with empty submitted level1 omits empty-registry claim and saved settings", func(t *testing.T) {
		store := newPageLanguageStore(t)
		apiClient := &fakeSignInMethodsRenderAPI{
			current: syntheticRenderFixture(),
			getErr: &apiclient.APIError{
				Code:       "INSUFFICIENT_SCOPE",
				Message:    "Forbidden",
				StatusCode: http.StatusForbidden,
			},
		}
		postHandler := i18n.Locale(nil)(adminsettingshandlers.HandleSignInMethodsPost(sharedRenderer, store, apiClient, nil, nil, "https://console.example.test"))
		req := handlertest.Request(http.MethodPost, "/admin/settings/sign-in-methods",
			handlertest.WithJWTInfo(oauthclient.JWTInfo{
				TokenResponse: oauth.TokenResponse{AccessToken: handlertest.AccessToken, Scope: "openid authserver:manage-settings"},
				IDToken:       &oauth.JWTToken{Claims: jwt.MapClaims{"sub": "admin-sub-1"}},
			}),
			handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}),
			handlertest.WithForm(url.Values{"level2": {"otp"}}),
		)
		req.Header.Set("Accept-Language", "en-US,en;q=0.9")
		rec := httptest.NewRecorder()
		postHandler.ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)
		out := rec.Body.String()
		assert.Contains(t, out, `id="sign-in-methods-error"`)
		assert.Contains(t, out, `id="level2-otp"`)
		assert.Contains(t, out, `<p class="text-sm text-ink-muted">None</p>`)
		assert.NotContains(t, out, "No sign-in methods are registered for this level.")
		assert.NotContains(t, out, `value="pwd"`, "saved level 1 settings must stay out of the refusal response")
		assert.NotContains(t, out, `future_magic`, "saved registry methods must stay out of the refusal response")
	})
}

func TestRender_AdminSettingsSignInMethods_FullFlowPreservesArabicRTLAndMatchesAPIAdvice(t *testing.T) {
	const baseURL = "https://console.example.test"
	store := newPageLanguageStore(t)
	apiClient := &fakeSignInMethodsRenderAPI{current: syntheticRenderFixture()}

	getHandler := i18n.Locale(nil)(adminsettingshandlers.HandleSignInMethodsGet(sharedRenderer, store, apiClient))
	postHandler := i18n.Locale(nil)(adminsettingshandlers.HandleSignInMethodsPost(sharedRenderer, store, apiClient, nil, nil, baseURL))
	confirmHandler := i18n.Locale(nil)(adminsettingshandlers.HandleSignInMethodsConfirmPost(sharedRenderer, store, apiClient, nil, nil, baseURL))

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
		m := simFormActionRe.FindStringSubmatch(body)
		require.Len(t, m, 2)
		return html.UnescapeString(m[1])
	}

	extractHidden := func(body string) url.Values {
		t.Helper()
		vals := url.Values{}
		for _, m := range simHiddenRe.FindAllStringSubmatch(body, -1) {
			vals.Set(m[1], html.UnescapeString(m[2]))
		}
		return vals
	}

	// 1. GET in Arabic RTL carries ui_locales in action and renders Arabic hint.
	getRec := send(getHandler, http.MethodGet, "/admin/settings/sign-in-methods?ui_locales=ar", nil)
	require.Equal(t, http.StatusOK, getRec.Code)
	getBody := getRec.Body.String()
	assert.Equal(t, 1, strings.Count(getBody, "رموز الاسترداد"))
	assert.Contains(t, getBody, "أي طريقة مسموح بها")
	assert.Contains(t, getBody, `<html lang="ar" dir="rtl" data-catalog-lang="ar">`)
	assert.Contains(t, getBody, "لا يمكن للمستخدمين الذين ليس لديهم كلمة مرور تسجيل الدخول.")
	assert.Equal(t, "/admin/settings/sign-in-methods?ui_locales=ar", extractAction(getBody))

	// 2. Submitting a new shared_factor_kind warning renders confirmation page in Arabic RTL with body-only draft and Edit/Cancel/Confirm.
	reviewRec := send(postHandler, http.MethodPost, extractAction(getBody), url.Values{
		"level1": {"pwd"},
		"level2": {"otp", "pin_l2"},
	})
	require.Equal(t, http.StatusOK, reviewRec.Code)
	reviewBody := reviewRec.Body.String()
	assert.Equal(t, 1, strings.Count(reviewBody, "رموز الاسترداد"))
	assert.Contains(t, reviewBody, "أي طريقة مسموح بها")
	assert.Contains(t, reviewBody, `<html lang="ar" dir="rtl" data-catalog-lang="ar">`)
	assert.Contains(t, reviewBody, `id="btnEdit"`)
	assert.Contains(t, reviewBody, `id="btnConfirm"`)
	assert.Contains(t, reviewBody, `href="/admin/settings/sign-in-methods?ui_locales=ar"`)
	confirmAction := extractAction(reviewBody)
	assert.Equal(t, "/admin/settings/sign-in-methods/confirm?ui_locales=ar", confirmAction)
	hidden := extractHidden(reviewBody)
	require.NotEmpty(t, hidden.Get("draft"))
	assert.NotContains(t, confirmAction, hidden.Get("draft"))
	assert.Equal(t, 1, strings.Count(reviewBody, hidden.Get("draft")), "draft ID must appear only in the hidden body input")

	// 3. Clicking Edit returns to editor in Arabic RTL with proposed selection preserved.
	editForm := hidden
	editForm.Set("intent", "edit")
	editRec := send(confirmHandler, http.MethodPost, confirmAction, editForm)
	require.Equal(t, http.StatusOK, editRec.Code)
	editBody := editRec.Body.String()
	assert.Contains(t, editBody, `<html lang="ar" dir="rtl" data-catalog-lang="ar">`)
	assert.Equal(t, "/admin/settings/sign-in-methods?ui_locales=ar", extractAction(editBody))
	assert.Contains(t, editBody, `id="level2-warning-0"`, "live warning rendered on edit redraw")

	// 4. Re-submit and confirm: redirects to GET, and GET shows the newly saved warning matching API advice.
	review2Rec := send(postHandler, http.MethodPost, extractAction(editBody), url.Values{
		"level1": {"pwd"},
		"level2": {"otp", "pin_l2"},
	})
	require.Equal(t, http.StatusOK, review2Rec.Code)
	confirmForm := extractHidden(review2Rec.Body.String())
	confirmForm.Set("intent", "confirm")
	okRec := send(confirmHandler, http.MethodPost, extractAction(review2Rec.Body.String()), confirmForm)
	require.Equal(t, http.StatusFound, okRec.Code)
	assert.Equal(t, baseURL+"/admin/settings/sign-in-methods?ui_locales=ar", okRec.Header().Get("Location"))

	afterRec := send(getHandler, http.MethodGet, "/admin/settings/sign-in-methods?ui_locales=ar", nil)
	require.Equal(t, http.StatusOK, afterRec.Code)
	afterBody := afterRec.Body.String()
	assert.Contains(t, afterBody, `id="level2-warning-0"`, "saved page renders the same warning returned by API")
	assert.Contains(t, afterBody, `id="level1-hint-0"`, "saved page keeps the password-only hint")
}
