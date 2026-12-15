package renderintegration

import (
	"html"
	"regexp"
	"strings"
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminsettingshandlers"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// keepSignedInRadioRe matches the opening tag of each Keep users signed in radio button, whatever
// order its attributes come in.
var keepSignedInRadioRe = regexp.MustCompile(`<input[^>]* name="keepSignedIn"[^>]*>`)

// keepSignedInValueRe reads a radio button's value.
var keepSignedInValueRe = regexp.MustCompile(` value="([^"]*)"`)

// The Sessions page offers "Keep users signed in after the browser closes" as three radio buttons,
// Always, Let each user choose and Never, each with a hint saying what it does, and the stored mode
// is the one chosen (#743 decision 4).
func TestRender_AdminSettingsSessionsOffersTheThreeKeepSignedInModes(t *testing.T) {
	for _, stored := range []string{"always", "ask", "never"} {
		t.Run(stored, func(t *testing.T) {
			out := renderMenuPageIn(t, "/admin_settings_sessions.html", map[string]interface{}{
				"settings": adminsettingshandlers.SettingsSessionGet{
					UserSessionIdleTimeoutInSeconds: 7200, UserSessionMaxLifetimeInSeconds: 86400,
					MaxUserSessionsPerUser: 20, KeepSignedIn: stored,
					KeepSignedInIdleTimeoutInSeconds: 604800, KeepSignedInMaxLifetimeInSeconds: 2592000,
				},
			}, "en", true)
			text := html.UnescapeString(out)

			radios := keepSignedInRadioRe.FindAllString(out, -1)
			require.Len(t, radios, 3, "three radio buttons")
			var values, checked []string
			for _, radio := range radios {
				assert.Contains(t, radio, `type="radio"`)
				value := keepSignedInValueRe.FindStringSubmatch(radio)
				require.NotNil(t, value, "each radio button has a value: %s", radio)
				values = append(values, value[1])
				if regexp.MustCompile(` checked[ >]`).MatchString(radio) {
					checked = append(checked, value[1])
				}
				assert.NotContains(t, radio, "aria-invalid", "nothing was refused")
			}
			assert.Equal(t, []string{"always", "ask", "never"}, values)
			assert.Equal(t, []string{stored}, checked, "the stored mode, and only it, is chosen")

			assert.Contains(t, text, "Keep users signed in after the browser closes")
			for _, label := range []string{
				"Always",
				"Every user who held no administrative permission at their last password entry stays signed in after closing the browser, until the session ends.",
				"Let each user choose",
				"After signing in, each user is asked whether to stay signed in after closing the browser. Administrators aren't asked, and are signed out when the browser closes.",
				"Never",
				"Every user signs in again after closing the browser.",
				"Idle timeout when kept signed in, in seconds",
				"Applies under Let each user choose when a user chooses to stay signed in. Ends the session after this long without activity; must be at least the idle timeout.",
				"Maximum lifetime when kept signed in, in seconds",
				"Applies under Let each user choose when a user chooses to stay signed in. Ends the session this long after it started, even while in use; must be at least the maximum lifetime.",
			} {
				assert.Contains(t, text, label)
			}
			assert.Contains(t, out, `data-duration-too-short="Enter at least 1 second."`)
			assert.Contains(t, out, `data-duration-invalid="Enter a whole number of seconds using digits 0 to 9."`)
			assert.Contains(t, out, `data-duration-for="userSessionIdleTimeoutInSeconds" data-duration-min="1" data-duration-max="160000000"`)
			assert.Contains(t, out, `data-duration-for="userSessionMaxLifetimeInSeconds" data-duration-min="1" data-duration-max="160000000"`)
			assert.Contains(t, out, `name="keepSignedInIdleTimeoutInSeconds" value="604800"`)
			assert.Contains(t, out, `data-duration-for="keepSignedInIdleTimeoutInSeconds" data-duration-min="1" data-duration-max="160000000"`)
			assert.Contains(t, out, `name="keepSignedInMaxLifetimeInSeconds" value="2592000"`)
			assert.Contains(t, out, `data-duration-for="keepSignedInMaxLifetimeInSeconds" data-duration-min="1" data-duration-max="160000000"`)
			assert.Greater(t, strings.Index(out, `id="keepSignedInIdleTimeoutInSeconds"`), strings.Index(out, `</fieldset>`),
				"kept lifetime fields appear below the mode")
		})
	}
}

// A refusal about the mode draws its message directly under the option cards, marks the three
// radio buttons invalid, describes their group by its message first and focuses the first option,
// with no top notice (#845 decision 12), and keeps the other fields as they were entered.
func TestRender_AdminSettingsSessionsMarksARefusedKeepSignedIn(t *testing.T) {
	out := renderMenuPage(t, "/admin_settings_sessions.html", map[string]interface{}{
		"settings": adminsettingshandlers.SettingsSessionPost{
			UserSessionIdleTimeoutInSeconds: "3600", UserSessionMaxLifetimeInSeconds: "43200",
			MaxUserSessionsPerUser: "20", KeepSignedIn: "",
		},
		"error":      "Escolha se os usuários continuam conectados depois de fechar o navegador.",
		"errorField": "keepSignedIn",
	})

	assert.NotContains(t, out, `id="sessions-error"`)
	assert.NotContains(t, out, `notice-danger`)
	radios := keepSignedInRadioRe.FindAllString(out, -1)
	require.Len(t, radios, 3)
	for i, radio := range radios {
		assert.Contains(t, radio, `aria-invalid="true"`)
		assert.NotRegexp(t, ` checked[ >]`, radio, "no mode was chosen")
		if i == 0 {
			assert.Contains(t, radio, "autofocus")
		} else {
			assert.NotContains(t, radio, "autofocus")
		}
	}
	assert.Regexp(t, `<fieldset[^>]* aria-describedby="keepSignedIn-error keepSignedInHint"`, out)
	assert.Regexp(t, `id="keepSignedInNever"[\s\S]*?</div>\s*<p class="field-error mt-2" id="keepSignedIn-error">Escolha se os usuários continuam conectados depois de fechar o navegador\.</p>\s*</fieldset>`, out)
	assert.Contains(t, out, `name="maxUserSessionsPerUser" value="20"`)
	assert.Contains(t, html.UnescapeString(out), "Deixar cada usuário escolher", "the radio buttons are in the page's language")
}

// A refusal about a numeric field on Sessions draws its message directly under that input, before
// its duration readout and help, names the message first in aria-describedby, marks the input
// invalid and focuses it, with no top notice; a refusal naming no field keeps #sessions-error at
// the top and marks nothing (#845).
func TestRender_AdminSettingsSessionsRefusedFieldsAndNoField(t *testing.T) {
	for _, tc := range []struct {
		field       string
		describedBy string
		nextID      string
	}{
		{"userSessionIdleTimeoutInSeconds", "userSessionIdleTimeoutInSeconds-error idleTimeoutDescription idleTimeoutHint", "idleTimeoutDescription"},
		{"userSessionMaxLifetimeInSeconds", "userSessionMaxLifetimeInSeconds-error idleMaxLifetimeDescription maxLifetimeHint", "idleMaxLifetimeDescription"},
		{"maxUserSessionsPerUser", "maxUserSessionsPerUser-error maxSessionsHint", "maxSessionsHint"},
		{"keepSignedInIdleTimeoutInSeconds", "keepSignedInIdleTimeoutInSeconds-error keepSignedInIdleTimeoutDescription keepSignedInIdleTimeoutHint", "keepSignedInIdleTimeoutDescription"},
		{"keepSignedInMaxLifetimeInSeconds", "keepSignedInMaxLifetimeInSeconds-error keepSignedInMaxLifetimeDescription keepSignedInMaxLifetimeHint", "keepSignedInMaxLifetimeDescription"},
	} {
		t.Run(tc.field, func(t *testing.T) {
			out := renderMenuPage(t, "/admin_settings_sessions.html", map[string]interface{}{
				"settings": adminsettingshandlers.SettingsSessionPost{
					UserSessionIdleTimeoutInSeconds: "abc", UserSessionMaxLifetimeInSeconds: "43200",
					MaxUserSessionsPerUser: "20", KeepSignedIn: "ask",
				},
				"error":      "Valor recusado.",
				"errorField": tc.field,
			})

			assert.NotContains(t, out, `id="sessions-error"`)
			assert.NotContains(t, out, `notice-danger`)
			assert.Regexp(t, `<input class="control" id="`+tc.field+`"[^>]* aria-describedby="`+tc.describedBy+`" aria-invalid="true" autofocus>\s*<p class="field-error" id="`+tc.field+`-error">Valor recusado\.</p>\s*<p class="field-hint[^"]*" id="`+tc.nextID+`"`, out)
			assert.Equal(t, 1, strings.Count(out, "Valor recusado."))
			assert.Equal(t, 1, strings.Count(out, `autofocus`))
		})
	}

	t.Run("no field", func(t *testing.T) {
		out := renderMenuPage(t, "/admin_settings_sessions.html", map[string]interface{}{
			"settings": adminsettingshandlers.SettingsSessionPost{
				UserSessionIdleTimeoutInSeconds: "3600", UserSessionMaxLifetimeInSeconds: "43200",
				MaxUserSessionsPerUser: "20", KeepSignedIn: "ask",
			},
			"error":      "Muitas tentativas.",
			"errorField": "",
		})

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="sessions-error">`)
		assert.Contains(t, out, `<p>Muitas tentativas.</p>`)
		assert.NotContains(t, out, `class="field-error"`)
		assert.NotContains(t, out, `aria-invalid="true"`)
	})
}
