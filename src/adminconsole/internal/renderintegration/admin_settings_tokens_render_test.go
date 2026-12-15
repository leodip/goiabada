package renderintegration

import (
	"strings"
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/duration"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminsettingshandlers"
	"github.com/leodip/goiabada/core/api"

	"github.com/stretchr/testify/assert"
)

// A refusal about a duration on Tokens draws its message directly under that field's controls row,
// before its duration readout and help, names the message first in aria-describedby, marks the
// amount input invalid and focuses it, with no top notice; a refusal naming no field (such as a
// stale/incomplete form review) keeps #tokens-error at the top and marks nothing (#845, #1204).
func TestRender_AdminSettingsTokensRefusedFieldsAndNoField(t *testing.T) {
	for _, tc := range []struct {
		field       string
		describedBy string
		nextID      string
	}{
		{"tokenExpirationAmount", "tokenExpirationAmount-error tokenExpirationFixedUnit tokenExpirationDescription tokenExpirationHint", "tokenExpirationDescription"},
		{"refreshTokenOfflineIdleTimeoutAmount", "refreshTokenOfflineIdleTimeoutAmount-error refreshTokenOfflineIdleTimeoutFixedUnit refreshTokenOfflineIdleTimeoutDescription refreshTokenOfflineIdleTimeoutHint", "refreshTokenOfflineIdleTimeoutDescription"},
		{"refreshTokenOfflineMaxLifetimeAmount", "refreshTokenOfflineMaxLifetimeAmount-error refreshTokenOfflineMaxLifetimeFixedUnit refreshTokenOfflineMaxLifetimeDescription refreshTokenOfflineMaxLifetimeHint", "refreshTokenOfflineMaxLifetimeDescription"},
	} {
		t.Run(tc.field, func(t *testing.T) {
			out := renderMenuPage(t, "/admin_settings_tokens.html", map[string]interface{}{
				"settings": adminsettingshandlers.SettingsTokenPost{
					TokenExpiration:                duration.FieldValue{Amount: "abc", Unit: duration.UnitMinutes},
					RefreshTokenOfflineIdleTimeout: duration.FieldValue{Amount: "1", Unit: duration.UnitHours},
					RefreshTokenOfflineMaxLifetime: duration.FieldValue{Amount: "1", Unit: duration.UnitDays},
				},
				"error":      "Valor recusado.",
				"errorField": tc.field,
			})

			assert.NotContains(t, out, `id="tokens-error"`)
			assert.NotContains(t, out, `notice-danger`)
			assert.Contains(t, out, `id="`+tc.field+`" type="text" inputmode="numeric" name="`+tc.field+`"`)
			assert.Contains(t, out, `aria-describedby="`+tc.describedBy+`" aria-invalid="true" autofocus>`)
			assert.Regexp(t, `<p class="field-error" id="`+tc.field+`-error">Valor recusado\.</p>\s*<div class="min-w-0">\s*<p class="field-hint font-semibold" id="`+tc.nextID+`"`, out)
			assert.Equal(t, 1, strings.Count(out, "Valor recusado."))
			assert.Equal(t, 1, strings.Count(out, `autofocus`))
		})
	}

	t.Run("no field", func(t *testing.T) {
		out := renderMenuPage(t, "/admin_settings_tokens.html", map[string]interface{}{
			"settings": adminsettingshandlers.SettingsTokenPost{
				TokenExpiration:                duration.FieldValue{Amount: "5", Unit: duration.UnitMinutes},
				RefreshTokenOfflineIdleTimeout: duration.FieldValue{Amount: "1", Unit: duration.UnitHours},
				RefreshTokenOfflineMaxLifetime: duration.FieldValue{Amount: "1", Unit: duration.UnitDays},
			},
			"error":      "Muitas tentativas.",
			"errorField": "",
		})

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="tokens-error">`)
		assert.Contains(t, out, `<p>Muitas tentativas.</p>`)
		assert.NotContains(t, out, `class="field-error"`)
		assert.NotContains(t, out, `aria-invalid="true"`)
	})
}

func TestRender_AdminSettingsTokensCheckboxRowsNameOnlyTheirVisibleLabels(t *testing.T) {
	for _, tc := range []struct {
		name          string
		accessChecked bool
		idChecked     bool
	}{
		{"access on, id off", true, false},
		{"access off, id on", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := renderMenuPageIn(t, "/admin_settings_tokens.html", map[string]interface{}{
				"settings": adminsettingshandlers.SettingsTokenPost{
					TokenExpiration:                         duration.FieldValue{Amount: "5", Unit: duration.UnitMinutes},
					RefreshTokenOfflineIdleTimeout:          duration.FieldValue{Amount: "1", Unit: duration.UnitHours},
					RefreshTokenOfflineMaxLifetime:          duration.FieldValue{Amount: "1", Unit: duration.UnitDays},
					IncludeOpenIDConnectClaimsInAccessToken: tc.accessChecked,
					IncludeOpenIDConnectClaimsInIDToken:     tc.idChecked,
				},
			}, "en", true)

			assertCheckRow(t, out, checkRowWant{
				inputID:   "includeOpenIDConnectClaimsInAccessToken",
				name:      "includeOpenIDConnectClaimsInAccessToken",
				checked:   tc.accessChecked,
				labelID:   "includeOpenIDConnectClaimsInAccessTokenLabel",
				labelText: "Include OpenID Connect claims in the access token",
				describedBy: []checkRowDescription{{
					id:    "includeClaimsInAccessHint",
					class: "field-hint",
					text:  "Claims such as email or profile, from the scopes the token was granted. Without them, a resource server reads them from /userinfo.",
				}},
			})
			assertCheckRow(t, out, checkRowWant{
				inputID:   "includeOpenIDConnectClaimsInIdToken",
				name:      "includeOpenIDConnectClaimsInIdToken",
				checked:   tc.idChecked,
				labelID:   "includeOpenIDConnectClaimsInIdTokenLabel",
				labelText: "Include OpenID Connect claims in the ID token",
				describedBy: []checkRowDescription{{
					id:    "includeClaimsInIdHint",
					class: "field-hint",
					text:  "Leave them out for clients that must pass the OpenID Connect conformance tests or want small ID tokens; include them for clients that read user claims from the ID token.",
				}},
			})
		})
	}
}

func TestRender_AdminSettingsTokensRendersSharedDurationBounds(t *testing.T) {
	out := renderMenuPageIn(t, "/admin_settings_tokens.html", map[string]interface{}{
		"settings": adminsettingshandlers.SettingsTokenGet{
			TokenExpirationInSeconds:                300,
			RefreshTokenOfflineIdleTimeoutInSeconds: 2592000,
			RefreshTokenOfflineMaxLifetimeInSeconds: 31536000,
		},
	}, "en", true)

	// New exact duration controls: amount + fixed visible unit linked via aria-describedby, single
	// hidden unit input, and hidden disabled native unit selector for progressive enhancement.
	assert.Contains(t, out, `name="tokenExpirationAmount" value="5"`)
	assert.Contains(t, out, `id="tokenExpirationFixedUnit" data-duration-fixed-unit>Minutes</span>`)
	assert.Contains(t, out, `<input type="hidden" name="tokenExpirationUnit" value="minutes" data-duration-unit-input>`)
	assert.Contains(t, out, `name="refreshTokenOfflineIdleTimeoutAmount" value="30"`)
	assert.Contains(t, out, `id="refreshTokenOfflineIdleTimeoutFixedUnit" data-duration-fixed-unit>Days</span>`)
	assert.Contains(t, out, `<input type="hidden" name="refreshTokenOfflineIdleTimeoutUnit" value="days" data-duration-unit-input>`)
	assert.Contains(t, out, `name="refreshTokenOfflineMaxLifetimeAmount" value="365"`)
	assert.Contains(t, out, `id="refreshTokenOfflineMaxLifetimeFixedUnit" data-duration-fixed-unit>Days</span>`)
	assert.Contains(t, out, `<input type="hidden" name="refreshTokenOfflineMaxLifetimeUnit" value="days" data-duration-unit-input>`)
	assert.NotContains(t, out, `name="tokenExpirationInSeconds"`)
	assert.NotContains(t, out, `name="refreshTokenOfflineIdleTimeoutInSeconds"`)
	assert.NotContains(t, out, `name="refreshTokenOfflineMaxLifetimeInSeconds"`)
	assert.Contains(t, out, `data-duration-for="tokenExpirationAmount" data-duration-min="1" data-duration-max="160000000"`)
	assert.Contains(t, out, `data-duration-for="refreshTokenOfflineIdleTimeoutAmount" data-duration-min="1" data-duration-max="160000000"`)
	assert.Contains(t, out, `data-duration-for="refreshTokenOfflineMaxLifetimeAmount" data-duration-min="1" data-duration-max="160000000"`)
	assert.Contains(t, out, `Months (30 days each)</option>`)
}

// Slice 7: Read-only global Tokens formats exact durations using the same server-side largest whole
// unit through days with localized counts, headings, and definition lists, without form controls
// or raw seconds (#1204 decision 9).
func TestRender_AdminSettingsTokensReadOnlyMatchesEditor(t *testing.T) {
	renderer := partialAccessRenderer()
	publicSettings := &api.PublicSettingsResponse{AppName: "Test"}

	t.Run("exact units in English including 90 seconds and 7 days", func(t *testing.T) {
		out := renderPageWithScope(t, renderer, "/admin/settings/tokens", "/layouts/menu_layout.html", "/admin_settings_tokens.html",
			map[string]interface{}{
				"settings": adminsettingshandlers.SettingsTokenGet{
					TokenExpirationInSeconds:                90,
					RefreshTokenOfflineIdleTimeoutInSeconds: 604800,
					RefreshTokenOfflineMaxLifetimeInSeconds: 31536000,
					IncludeOpenIDConnectClaimsInAccessToken: true,
					IncludeOpenIDConnectClaimsInIDToken:     false,
				},
			}, nil, "openid authserver:read-settings", "en", publicSettings)

		assert.NotContains(t, out, `<form`)
		assert.NotContains(t, out, `<input`)
		assert.NotContains(t, out, `<select`)
		assert.NotContains(t, out, `id="btnSave"`)
		assert.NotContains(t, out, "in seconds")
		assert.Contains(t, out, `<h2 class="panel-title">Lifetimes</h2>`)
		assert.Contains(t, out, `<h2 class="panel-title">Claims</h2>`)
		assert.Contains(t, out, `<dl class="detail-list">`)
		assert.Contains(t, out, `<dd>90 seconds</dd>`)
		assert.Contains(t, out, `<dd>7 days</dd>`)
		assert.Contains(t, out, `<dd>365 days</dd>`)
		assert.NotContains(t, out, `604800 seconds`)
		assert.NotContains(t, out, `31536000 seconds`)
		assert.Contains(t, out, `<dd>Yes</dd>`)
		assert.Contains(t, out, `<dd>No</dd>`)
	})

	t.Run("localized counts in pt-BR", func(t *testing.T) {
		out := renderPageWithScope(t, renderer, "/admin/settings/tokens", "/layouts/menu_layout.html", "/admin_settings_tokens.html",
			map[string]interface{}{
				"settings": adminsettingshandlers.SettingsTokenGet{
					TokenExpirationInSeconds:                300,
					RefreshTokenOfflineIdleTimeoutInSeconds: 90,
					RefreshTokenOfflineMaxLifetimeInSeconds: 604800,
					IncludeOpenIDConnectClaimsInAccessToken: false,
					IncludeOpenIDConnectClaimsInIDToken:     true,
				},
			}, nil, "openid authserver:read-settings", "pt-BR", publicSettings)

		assert.Contains(t, out, `<dd>5 minutos</dd>`)
		assert.Contains(t, out, `<dd>90 segundos</dd>`)
		assert.Contains(t, out, `<dd>7 dias</dd>`)
		assert.NotContains(t, out, `300 segundos`)
		assert.NotContains(t, out, `604800 segundos`)
	})
}
