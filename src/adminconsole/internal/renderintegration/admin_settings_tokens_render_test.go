package renderintegration

import (
	"strings"
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminsettingshandlers"

	"github.com/stretchr/testify/assert"
)

// A refusal about a duration on Tokens draws its message directly under that input, before its
// duration readout and help, names the message first in aria-describedby, marks the input invalid
// and focuses it, with no top notice; a refusal naming no field keeps #tokens-error at the top
// and marks nothing (#845).
func TestRender_AdminSettingsTokensRefusedFieldsAndNoField(t *testing.T) {
	for _, tc := range []struct {
		field       string
		describedBy string
		nextID      string
	}{
		{"tokenExpirationInSeconds", "tokenExpirationInSeconds-error tokenExpirationDescription tokenExpirationHint", "tokenExpirationDescription"},
		{"refreshTokenOfflineIdleTimeoutInSeconds", "refreshTokenOfflineIdleTimeoutInSeconds-error refreshTokenOfflineIdleTimeoutDescription refreshTokenOfflineIdleTimeoutHint", "refreshTokenOfflineIdleTimeoutDescription"},
		{"refreshTokenOfflineMaxLifetimeInSeconds", "refreshTokenOfflineMaxLifetimeInSeconds-error refreshTokenOfflineMaxLifetimeDescription refreshTokenOfflineMaxLifetimeHint", "refreshTokenOfflineMaxLifetimeDescription"},
	} {
		t.Run(tc.field, func(t *testing.T) {
			out := renderMenuPage(t, "/admin_settings_tokens.html", map[string]interface{}{
				"settings": adminsettingshandlers.SettingsTokenPost{
					TokenExpirationInSeconds:                "abc",
					RefreshTokenOfflineIdleTimeoutInSeconds: "3600",
					RefreshTokenOfflineMaxLifetimeInSeconds: "86400",
				},
				"error":      "Valor recusado.",
				"errorField": tc.field,
			})

			assert.NotContains(t, out, `id="tokens-error"`)
			assert.NotContains(t, out, `notice-danger`)
			assert.Regexp(t, `<input class="control" id="`+tc.field+`"[^>]* aria-describedby="`+tc.describedBy+`" aria-invalid="true" autofocus>\s*<p class="field-error" id="`+tc.field+`-error">Valor recusado\.</p>\s*<p class="field-hint font-semibold" id="`+tc.nextID+`"`, out)
			assert.Equal(t, 1, strings.Count(out, "Valor recusado."))
			assert.Equal(t, 1, strings.Count(out, `autofocus`))
		})
	}

	t.Run("no field", func(t *testing.T) {
		out := renderMenuPage(t, "/admin_settings_tokens.html", map[string]interface{}{
			"settings": adminsettingshandlers.SettingsTokenPost{
				TokenExpirationInSeconds:                "300",
				RefreshTokenOfflineIdleTimeoutInSeconds: "3600",
				RefreshTokenOfflineMaxLifetimeInSeconds: "86400",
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
					TokenExpirationInSeconds:                "300",
					RefreshTokenOfflineIdleTimeoutInSeconds: "3600",
					RefreshTokenOfflineMaxLifetimeInSeconds: "86400",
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

	assert.Contains(t, out, `data-duration-too-short="Enter at least 1 second."`)
	assert.Contains(t, out, `data-duration-invalid="Enter a whole number of seconds using digits 0 to 9."`)
	assert.Contains(t, out, `data-duration-for="tokenExpirationInSeconds" data-duration-min="1" data-duration-max="160000000"`)
	assert.Contains(t, out, `data-duration-for="refreshTokenOfflineIdleTimeoutInSeconds" data-duration-min="1" data-duration-max="160000000"`)
	assert.Contains(t, out, `data-duration-for="refreshTokenOfflineMaxLifetimeInSeconds" data-duration-min="1" data-duration-max="160000000"`)
}
