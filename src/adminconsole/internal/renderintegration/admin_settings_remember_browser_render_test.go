package renderintegration

import (
	"html"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminsettingshandlers"
	"github.com/leodip/goiabada/core/api"
)

var rememberBrowserRadioRe = regexp.MustCompile(`<input[^>]* name="rememberBrowserEnabled"[^>]*>`)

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
