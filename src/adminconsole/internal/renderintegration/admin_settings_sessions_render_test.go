package renderintegration

import (
	"html"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/adminconsole/internal/duration"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminsettingshandlers"
	"github.com/leodip/goiabada/core/api"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// keepSignedInRadioRe matches the opening tag of each Keep users signed in radio button, whatever
// order its attributes come in.
var keepSignedInRadioRe = regexp.MustCompile(`<input[^>]* name="keepSignedIn"[^>]*>`)

// keepSignedInValueRe reads a radio button's value.
var keepSignedInValueRe = regexp.MustCompile(` value="([^"]*)"`)

func TestRender_AdminSettingsSessionsOffersAdvanceVerification(t *testing.T) {
	out := renderPageWithPolicy(t, sharedRenderer, "/admin/settings/sessions", "/layouts/menu_layout.html", "/admin_settings_sessions.html",
		map[string]any{"settings": adminsettingshandlers.SettingsSessionGet{KeepSignedIn: "ask"}},
		map[string]any{"sub": "me", "amr": []string{"pwd", "otp"}, "auth_time": float64(time.Now().Add(-time.Hour).Unix())},
		"openid authserver:manage", "en", &api.PublicSettingsResponse{AppName: "Test"}, "selective")
	assert.Contains(t, out, "You can sign in again now or when prompted.")
	assert.NotContains(t, out, "This action requires a recent sign-in.")

	recentOut := renderPageWithPolicy(t, sharedRenderer, "/admin/settings/sessions", "/layouts/menu_layout.html", "/admin_settings_sessions.html",
		map[string]any{"settings": adminsettingshandlers.SettingsSessionGet{KeepSignedIn: "ask"}},
		map[string]any{"sub": "me", "amr": []string{"pwd", "otp"}, "auth_time": float64(time.Now().Add(-time.Minute).Unix())},
		"openid authserver:manage", "en", &api.PublicSettingsResponse{AppName: "Test"}, "selective")
	assert.NotContains(t, recentOut, "You can sign in again now or when prompted.")
}

// The Sessions page offers "Keep users signed in after the browser closes" first as three radio
// buttons (Always, Let each user choose and Never) with separate restart/cookie/admin explanations,
// followed by two session time limit cards with exact duration controls, a shared timer explanation,
// conditional scriptless hints, and the session cap last (#743, #1204 decisions 4, 6-8).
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

			assert.Contains(t, out, `admin-settings-sessions.js`)
			assert.Contains(t, text, "Keep users signed in after the browser closes")
			for _, label := range []string{
				"Always",
				"Skips the question. Non-administrators get a persistent cookie up to the regular maximum lifetime (capped at 400 days). Administrators entering a password still get a browser-session cookie.",
				"Let each user choose",
				"After password sign-in, non-administrators are asked whether to stay signed in on this browser. If they choose to stay signed in, the auth server requests a persistent cookie for up to the maximum lifetime for those sessions (capped at 400 days). Otherwise they get a browser-session cookie. Administrators aren't asked and get a browser-session cookie.",
				"Never",
				"Skips the question. Everyone gets a browser-session cookie that ends when the browser closes.",
				"Regular sessions",
				"Sessions for users who choose to stay signed in on this browser",
				"Idle timeout counts from last activity. Maximum lifetime counts from when the session started, even while in use. Switching the browser-restart choice never changes these values.",
			} {
				assert.Contains(t, text, label)
			}
			assert.NotContains(t, out, "in seconds")
			assert.NotContains(t, out, `data-duration-too-short`)
			assert.NotContains(t, out, `data-duration-invalid`)
			assert.Contains(t, out, `data-duration-key="userSessionIdleTimeoutInSeconds"`)
			assert.Contains(t, out, `name="userSessionIdleTimeoutAmount" value="2"`)
			assert.Contains(t, out, `name="userSessionIdleTimeoutUnit" value="hours"`)
			assert.Contains(t, out, `data-duration-key="userSessionMaxLifetimeInSeconds"`)
			assert.Contains(t, out, `name="userSessionMaxLifetimeAmount" value="1"`)
			assert.Contains(t, out, `name="userSessionMaxLifetimeUnit" value="days"`)
			assert.Contains(t, out, `data-duration-key="keepSignedInIdleTimeoutInSeconds"`)
			assert.Contains(t, out, `name="keepSignedInIdleTimeoutAmount" value="7"`)
			assert.Contains(t, out, `name="keepSignedInIdleTimeoutUnit" value="days"`)
			assert.Contains(t, out, `data-duration-key="keepSignedInMaxLifetimeInSeconds"`)
			assert.Contains(t, out, `name="keepSignedInMaxLifetimeAmount" value="30"`)
			assert.Contains(t, out, `name="keepSignedInMaxLifetimeUnit" value="days"`)
			assert.Contains(t, out, `<div class="grid gap-3 md:grid-cols-2">`)
			assert.Contains(t, out, `id="keepSignedInInactiveBadge" hidden`, "inactive badge stays hidden without JS so conditional text stays true through edits")
			assert.Contains(t, text, `<p class="field-hint" id="regularSessionsWho" aria-live="polite">Under Always or Never, these limits apply to everyone. Under Let each user choose, they apply to users who choose not to stay signed in on this browser and to administrators who sign in with a password.</p>`)
			assert.Contains(t, text, `data-regular-who-conditional="Under Always or Never, these limits apply to everyone. Under Let each user choose, they apply to users who choose not to stay signed in on this browser and to administrators who sign in with a password."`)
			assert.Contains(t, text, `data-regular-who-ask="These limits apply to users who choose not to stay signed in on this browser and to administrators who sign in with a password."`)
			assert.Contains(t, text, `<p class="field-hint" id="keepSignedInSessionsWho" aria-live="polite">Under Let each user choose, these limits apply immediately when a user chooses to stay signed in on this browser, even while the browser stays open. Under Always or Never, these limits are inactive. The values still save. Each limit must be at least as long as the corresponding regular limit.</p>`)
			assert.Contains(t, text, `data-keep-who-conditional="Under Let each user choose, these limits apply immediately when a user chooses to stay signed in on this browser, even while the browser stays open. Under Always or Never, these limits are inactive. The values still save. Each limit must be at least as long as the corresponding regular limit."`)
			assert.Contains(t, text, `data-keep-who-ask="These limits apply immediately when a user chooses to stay signed in on this browser, even while the browser stays open. Each limit must be at least as long as the corresponding regular limit."`)
			assert.Contains(t, text, `<p class="field-hint" id="sessionEqualLimitsNote" aria-live="polite">Under Let each user choose, if both groups have the same time limits, choosing to stay signed in on this browser only affects whether the sign-in survives closing the browser. Both time limits still apply.</p>`)
			assert.Contains(t, text, `data-equal-limits-active="Both groups have the same time limits. Choosing to stay signed in on this browser only affects whether the sign-in survives closing the browser. Both time limits still apply."`)
		})
	}
}

// A refusal about the mode draws its message directly under the option cards, marks the three
// radio buttons invalid, describes their group by its message first and focuses the first option,
// with no top notice (#845 decision 12), and keeps the other fields as they were entered.
func TestRender_AdminSettingsSessionsMarksARefusedKeepSignedIn(t *testing.T) {
	out := renderMenuPage(t, "/admin_settings_sessions.html", map[string]interface{}{
		"settings": adminsettingshandlers.SettingsSessionPost{
			UserSessionIdleTimeout:  duration.FieldValue{Amount: "1", Unit: duration.UnitHours},
			UserSessionMaxLifetime:  duration.FieldValue{Amount: "12", Unit: duration.UnitHours},
			MaxUserSessionsPerUser:  "20",
			KeepSignedIn:            "",
			KeepSignedInIdleTimeout: duration.FieldValue{Amount: "7", Unit: duration.UnitDays},
			KeepSignedInMaxLifetime: duration.FieldValue{Amount: "30", Unit: duration.UnitDays},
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

// A refusal about a numeric field on Sessions draws its message directly under that control, names
// the message first in aria-describedby, marks the input invalid and focuses it, with no top
// notice; a refusal naming no field keeps #sessions-error at the top and marks nothing (#845, #1204).
func TestRender_AdminSettingsSessionsRefusedFieldsAndNoField(t *testing.T) {
	durationFields := []struct {
		field       string
		describedBy string
	}{
		{"userSessionIdleTimeoutAmount", "userSessionIdleTimeoutAmount-error userSessionIdleTimeoutFixedUnit userSessionIdleTimeoutDescription sessionTimersHint regularSessionsWho"},
		{"userSessionMaxLifetimeAmount", "userSessionMaxLifetimeAmount-error userSessionMaxLifetimeFixedUnit userSessionMaxLifetimeDescription sessionTimersHint regularSessionsWho"},
		{"keepSignedInIdleTimeoutAmount", "keepSignedInIdleTimeoutAmount-error keepSignedInIdleTimeoutFixedUnit keepSignedInIdleTimeoutDescription sessionTimersHint keepSignedInSessionsWho"},
		{"keepSignedInMaxLifetimeAmount", "keepSignedInMaxLifetimeAmount-error keepSignedInMaxLifetimeFixedUnit keepSignedInMaxLifetimeDescription sessionTimersHint keepSignedInSessionsWho"},
	}
	for _, tc := range durationFields {
		t.Run(tc.field, func(t *testing.T) {
			out := renderMenuPage(t, "/admin_settings_sessions.html", map[string]interface{}{
				"settings": adminsettingshandlers.SettingsSessionPost{
					UserSessionIdleTimeout:  duration.FieldValue{Amount: "abc", Unit: duration.UnitHours},
					UserSessionMaxLifetime:  duration.FieldValue{Amount: "1", Unit: duration.UnitDays},
					MaxUserSessionsPerUser:  "20",
					KeepSignedIn:            "always",
					KeepSignedInIdleTimeout: duration.FieldValue{Amount: "1", Unit: duration.UnitHours},
					KeepSignedInMaxLifetime: duration.FieldValue{Amount: "30", Unit: duration.UnitDays},
				},
				"error":      "Valor recusado.",
				"errorField": tc.field,
			})

			assert.NotContains(t, out, `id="sessions-error"`)
			assert.NotContains(t, out, `notice-danger`)
			assert.Contains(t, out, `id="`+tc.field+`" type="text" inputmode="numeric" name="`+tc.field+`"`)
			assert.Contains(t, out, `aria-describedby="`+tc.describedBy+`" aria-invalid="true" autofocus`)
			assert.Contains(t, out, `<p class="field-error" id="`+tc.field+`-error">Valor recusado.</p>`)
			assert.Equal(t, 1, strings.Count(out, "Valor recusado."))
			assert.Equal(t, 1, strings.Count(out, `autofocus`))
		})
	}

	t.Run("maxUserSessionsPerUser", func(t *testing.T) {
		out := renderMenuPage(t, "/admin_settings_sessions.html", map[string]interface{}{
			"settings": adminsettingshandlers.SettingsSessionPost{
				UserSessionIdleTimeout:  duration.FieldValue{Amount: "2", Unit: duration.UnitHours},
				UserSessionMaxLifetime:  duration.FieldValue{Amount: "1", Unit: duration.UnitDays},
				MaxUserSessionsPerUser:  "1001",
				KeepSignedIn:            "ask",
				KeepSignedInIdleTimeout: duration.FieldValue{Amount: "7", Unit: duration.UnitDays},
				KeepSignedInMaxLifetime: duration.FieldValue{Amount: "30", Unit: duration.UnitDays},
			},
			"error":      "Valor recusado.",
			"errorField": "maxUserSessionsPerUser",
		})

		assert.NotContains(t, out, `id="sessions-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<input class="control" id="maxUserSessionsPerUser"[^>]* aria-describedby="maxUserSessionsPerUser-error maxSessionsHint" aria-invalid="true" autofocus>\s*<p class="field-error" id="maxUserSessionsPerUser-error">Valor recusado\.</p>\s*<p class="field-hint[^"]*" id="maxSessionsHint"`, out)
		assert.Equal(t, 1, strings.Count(out, "Valor recusado."))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("no field", func(t *testing.T) {
		out := renderMenuPage(t, "/admin_settings_sessions.html", map[string]interface{}{
			"settings": adminsettingshandlers.SettingsSessionPost{
				UserSessionIdleTimeout:  duration.FieldValue{Amount: "2", Unit: duration.UnitHours},
				UserSessionMaxLifetime:  duration.FieldValue{Amount: "1", Unit: duration.UnitDays},
				MaxUserSessionsPerUser:  "20",
				KeepSignedIn:            "ask",
				KeepSignedInIdleTimeout: duration.FieldValue{Amount: "7", Unit: duration.UnitDays},
				KeepSignedInMaxLifetime: duration.FieldValue{Amount: "30", Unit: duration.UnitDays},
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

// Sessions places the restart choice first, groups exact duration controls by sign-in choice,
// explains restart and clocks separately, places the session cap last, and loads
// admin-settings-sessions.js (#1204 decisions 4, 6-8).
func TestRender_AdminSettingsSessionsGroupsLimitsBySignInChoice(t *testing.T) {
	out := renderMenuPageIn(t, "/admin_settings_sessions.html", map[string]interface{}{
		"settings": adminsettingshandlers.SettingsSessionGet{
			UserSessionIdleTimeoutInSeconds:  7200,
			UserSessionMaxLifetimeInSeconds:  86400,
			MaxUserSessionsPerUser:           20,
			KeepSignedIn:                     "ask",
			KeepSignedInIdleTimeoutInSeconds: 604800,
			KeepSignedInMaxLifetimeInSeconds: 2592000,
		},
	}, "en", true)
	text := html.UnescapeString(out)

	assert.Contains(t, out, `admin-settings-sessions.js`)
	assert.Contains(t, text, "Regular sessions")
	assert.Contains(t, text, "Sessions for users who choose to stay signed in on this browser")
	assert.Contains(t, out, `id="userSessionIdleTimeoutAmount"`)
	assert.Contains(t, out, `value="2"`)
	assert.Contains(t, out, `name="userSessionIdleTimeoutUnit" value="hours"`)
	assert.Contains(t, out, `name="userSessionMaxLifetimeUnit" value="days"`)
	assert.Contains(t, out, `name="keepSignedInIdleTimeoutUnit" value="days"`)
	assert.Contains(t, out, `name="keepSignedInMaxLifetimeUnit" value="days"`)
	assert.NotContains(t, out, "in seconds")
	// Order: restart choice -> Regular sessions -> Sessions for users who choose to stay signed in on this browser -> cap.
	idxRestart := strings.Index(out, `id="keepSignedInAsk"`)
	idxRegular := strings.Index(out, `id="regularSessionsGroup"`)
	idxKeep := strings.Index(out, `id="keepSignedInSessionsGroup"`)
	idxCap := strings.Index(out, `id="maxUserSessionsPerUser"`)
	assert.Greater(t, idxRegular, idxRestart, "Regular sessions follows restart choice")
	assert.Greater(t, idxKeep, idxRegular, "Sessions for users who choose to stay signed in on this browser follows Regular sessions")
	assert.Greater(t, idxCap, idxKeep, "session cap sits in its own space last")
}

// Slice 7: Read-only Sessions matches the editor's order, group names, restart and mode
// explanations, inactive badge, equal-limits note, and exact server-formatted durations without
// form controls or scripts (#1204 decision 9).
func TestRender_AdminSettingsSessionsReadOnlyMatchesEditor(t *testing.T) {
	renderer := partialAccessRenderer()
	publicSettings := &api.PublicSettingsResponse{AppName: "Test"}

	t.Run("all three modes with different and equal limits", func(t *testing.T) {
		cases := []struct {
			name            string
			mode            string
			regIdle         int
			regMax          int
			keepIdle        int
			keepMax         int
			maxSessions     int
			wantModeLabel   string
			wantModeHint    string
			wantRegularWho  string
			wantKeepWho     string
			wantInactive    bool
			wantEqualNote   bool
			wantDurations   []string
			forbidDurations []string
		}{
			{
				name:            "ask with different limits including 90 seconds and 7 days",
				mode:            "ask",
				regIdle:         90,
				regMax:          86400,
				keepIdle:        604800,
				keepMax:         2592000,
				maxSessions:     20,
				wantModeLabel:   "Let each user choose",
				wantModeHint:    "After password sign-in, non-administrators are asked whether to stay signed in on this browser. If they choose to stay signed in, the auth server requests a persistent cookie for up to the maximum lifetime for those sessions (capped at 400 days). Otherwise they get a browser-session cookie. Administrators aren't asked and get a browser-session cookie.",
				wantRegularWho:  "These limits apply to users who choose not to stay signed in on this browser and to administrators who sign in with a password.",
				wantKeepWho:     "These limits apply immediately when a user chooses to stay signed in on this browser, even while the browser stays open. Each limit must be at least as long as the corresponding regular limit.",
				wantInactive:    false,
				wantEqualNote:   false,
				wantDurations:   []string{"<dd>90 seconds</dd>", "<dd>1 day</dd>", "<dd>7 days</dd>", "<dd>30 days</dd>"},
				forbidDurations: []string{"86400 seconds", "604800 seconds", "2592000 seconds"},
			},
			{
				name:            "ask with equal limits shows neutral equal-limits note",
				mode:            "ask",
				regIdle:         7200,
				regMax:          86400,
				keepIdle:        7200,
				keepMax:         86400,
				maxSessions:     0,
				wantModeLabel:   "Let each user choose",
				wantModeHint:    "After password sign-in, non-administrators are asked whether to stay signed in on this browser. If they choose to stay signed in, the auth server requests a persistent cookie for up to the maximum lifetime for those sessions (capped at 400 days). Otherwise they get a browser-session cookie. Administrators aren't asked and get a browser-session cookie.",
				wantRegularWho:  "These limits apply to users who choose not to stay signed in on this browser and to administrators who sign in with a password.",
				wantKeepWho:     "These limits apply immediately when a user chooses to stay signed in on this browser, even while the browser stays open. Each limit must be at least as long as the corresponding regular limit.",
				wantInactive:    false,
				wantEqualNote:   true,
				wantDurations:   []string{"<dd>2 hours</dd>", "<dd>1 day</dd>"},
				forbidDurations: []string{"7200 seconds", "86400 seconds"},
			},
			{
				name:            "always marks second group inactive and omits equal-limits note even when pairs match",
				mode:            "always",
				regIdle:         7200,
				regMax:          86400,
				keepIdle:        7200,
				keepMax:         86400,
				maxSessions:     10,
				wantModeLabel:   "Always",
				wantModeHint:    "Skips the question. Non-administrators get a persistent cookie up to the regular maximum lifetime (capped at 400 days). Administrators entering a password still get a browser-session cookie.",
				wantRegularWho:  "Used by every session while Always is selected.",
				wantKeepWho:     "Inactive under Always: everyone uses the regular limits. These values still save and must be at least the regular limits.",
				wantInactive:    true,
				wantEqualNote:   false,
				wantDurations:   []string{"<dd>2 hours</dd>", "<dd>1 day</dd>"},
				forbidDurations: []string{"7200 seconds", "86400 seconds"},
			},
			{
				name:            "never marks second group inactive and omits equal-limits note",
				mode:            "never",
				regIdle:         1800,
				regMax:          14400,
				keepIdle:        604800,
				keepMax:         2592000,
				maxSessions:     5,
				wantModeLabel:   "Never",
				wantModeHint:    "Skips the question. Everyone gets a browser-session cookie that ends when the browser closes.",
				wantRegularWho:  "Used by every session while Never is selected.",
				wantKeepWho:     "Inactive under Never: everyone uses the regular limits. These values still save and must be at least the regular limits.",
				wantInactive:    true,
				wantEqualNote:   false,
				wantDurations:   []string{"<dd>30 minutes</dd>", "<dd>4 hours</dd>", "<dd>7 days</dd>", "<dd>30 days</dd>"},
				forbidDurations: []string{"1800 seconds", "14400 seconds", "604800 seconds", "2592000 seconds"},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				out := renderPageWithScope(t, renderer, "/admin/settings/sessions", "/layouts/menu_layout.html", "/admin_settings_sessions.html",
					map[string]interface{}{
						"settings": adminsettingshandlers.SettingsSessionGet{
							UserSessionIdleTimeoutInSeconds:  tc.regIdle,
							UserSessionMaxLifetimeInSeconds:  tc.regMax,
							MaxUserSessionsPerUser:           tc.maxSessions,
							KeepSignedIn:                     tc.mode,
							KeepSignedInIdleTimeoutInSeconds: tc.keepIdle,
							KeepSignedInMaxLifetimeInSeconds: tc.keepMax,
						},
					}, nil, "openid authserver:read-settings", "en", publicSettings)
				text := html.UnescapeString(out)

				// No form controls, fieldsets, scripts, or seconds-only field labels.
				assert.NotContains(t, out, `<form`)
				assert.NotContains(t, out, `<input`)
				assert.NotContains(t, out, `<select`)
				assert.NotContains(t, out, `<fieldset`)
				assert.NotContains(t, out, `id="btnSave"`)
				assert.NotContains(t, out, `admin-settings-sessions.js`)
				assert.NotContains(t, text, "in seconds")

				// Headings and definition lists in editor order: restart -> limits (regular -> stay signed in) -> cap.
				assert.Contains(t, text, tc.wantModeLabel)
				assert.Contains(t, text, tc.wantModeHint)
				assert.Contains(t, text, "Decides whether the auth server's sign-in cookie survives closing the browser. Closing the browser doesn't end the server session or start a timer. Existing single sign-on keeps the previous choice.")
				assert.Contains(t, text, "Session time limits")
				assert.Contains(t, text, "Idle timeout counts from last activity. Maximum lifetime counts from when the session started, even while in use. Switching the browser-restart choice never changes these values.")
				assert.Contains(t, text, tc.wantRegularWho)
				assert.Contains(t, text, tc.wantKeepWho)
				assert.Contains(t, text, "Concurrent sessions")
				assert.Contains(t, text, "0 means no limit.")
				assert.Contains(t, out, `<h3 class="panel-title mb-1" id="regularSessionsTitle">Regular sessions</h3>`)
				assert.Contains(t, out, `<h3 class="panel-title mb-1" id="keepSignedInSessionsTitle">Sessions for users who choose to stay signed in on this browser</h3>`)
				assert.Contains(t, out, `<dl class="detail-list">`)

				idxRestart := strings.Index(text, "Keep users signed in after the browser closes")
				idxLimits := strings.Index(text, "Session time limits")
				idxRegular := strings.Index(out, `id="regularSessionsGroup"`)
				idxKeep := strings.Index(out, `id="keepSignedInSessionsGroup"`)
				idxCap := strings.Index(text, "Concurrent sessions")
				assert.Greater(t, idxLimits, idxRestart)
				assert.Greater(t, idxKeep, idxRegular)
				assert.Greater(t, idxCap, idxLimits)

				for _, want := range tc.wantDurations {
					assert.Contains(t, out, want)
				}
				for _, forbid := range tc.forbidDurations {
					assert.NotContains(t, text, forbid)
				}

				if tc.wantInactive {
					assert.Contains(t, out, `<span class="tag mb-1.5" id="keepSignedInInactiveBadge">Inactive</span>`)
				} else {
					assert.NotContains(t, out, `id="keepSignedInInactiveBadge"`)
				}
				if tc.wantEqualNote {
					assert.Contains(t, out, `id="sessionEqualLimitsNote"`)
					assert.Contains(t, text, "Both groups have the same time limits. Choosing to stay signed in on this browser only affects whether the sign-in survives closing the browser. Both time limits still apply.")
				} else {
					assert.NotContains(t, out, `id="sessionEqualLimitsNote"`)
				}
			})
		}
	})

	t.Run("localized counts in pt-BR and Arabic", func(t *testing.T) {
		bind := map[string]interface{}{
			"settings": adminsettingshandlers.SettingsSessionGet{
				UserSessionIdleTimeoutInSeconds:  90,
				UserSessionMaxLifetimeInSeconds:  86400,
				MaxUserSessionsPerUser:           20,
				KeepSignedIn:                     "ask",
				KeepSignedInIdleTimeoutInSeconds: 604800,
				KeepSignedInMaxLifetimeInSeconds: 2592000,
			},
		}
		ptOut := renderPageWithScope(t, renderer, "/admin/settings/sessions", "/layouts/menu_layout.html", "/admin_settings_sessions.html",
			bind, nil, "openid authserver:read-settings", "pt-BR", publicSettings)
		assert.Contains(t, ptOut, "<dd>90 segundos</dd>")
		assert.Contains(t, ptOut, "<dd>1 dia</dd>")
		assert.Contains(t, ptOut, "<dd>7 dias</dd>")
		assert.Contains(t, ptOut, "<dd>30 dias</dd>")

		arOut := renderPageWithScope(t, renderer, "/admin/settings/sessions", "/layouts/menu_layout.html", "/admin_settings_sessions.html",
			bind, nil, "openid authserver:read-settings", "ar", publicSettings)
		assert.Contains(t, arOut, `dir="rtl"`)
		assert.Contains(t, arOut, "<dd>90 ثانية</dd>")
		assert.Contains(t, arOut, "<dd>يوم واحد</dd>")
		assert.Contains(t, arOut, "<dd>7 أيام</dd>")
		assert.Contains(t, arOut, "<dd>30 يومًا</dd>")
	})
}
