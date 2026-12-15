package i18n

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
)

// The post-authentication "Stay signed in on this browser?" page, its duration plurals, its
// invalid-answer retry notice, and the admin console Sessions wording are translated in every
// built-in catalog, and the removed password-checkbox keys are absent (#743, #1125, #1167).
func TestCatalog_KeepMeSignedInIsTranslatedEverywhere(t *testing.T) {
	en := loadCatalogFlat(t, "active.en.toml")
	want := map[string]string{
		"auth.keep_signed_in.page_title":                                     "Stay signed in",
		"auth.keep_signed_in.title":                                          "Stay signed in on this browser?",
		"auth.keep_signed_in.note":                                           "Choose Yes to stay signed in after you close the browser, for up to {{.max}}. This uses a cookie on this browser.",
		"auth.keep_signed_in.shared_computer_note":                           "On a shared or public computer, choose No.",
		"auth.keep_signed_in.yes":                                            "Yes",
		"auth.keep_signed_in.no":                                             "No",
		"auth.keep_signed_in.invalid_answer":                                 "We couldn't read your answer. Choose Yes or No to continue signing in.",
		"adminconsole.admin_settings.sessions.keep_signed_in_ask_hint":       "After password sign-in, non-administrators are asked whether to stay signed in on this browser. If they choose to stay signed in, the auth server requests a persistent cookie for up to the maximum lifetime for those sessions (capped at 400 days). Otherwise they get a browser-session cookie. Administrators aren't asked and get a browser-session cookie.",
		"adminconsole.admin_settings.sessions.group_regular":                 "Regular sessions",
		"adminconsole.admin_settings.sessions.group_regular_who_conditional": "Under Always or Never, these limits apply to everyone. Under Let each user choose, they apply to users who choose not to stay signed in on this browser and to administrators who sign in with a password.",
		"adminconsole.admin_settings.sessions.group_regular_who_ask":         "These limits apply to users who choose not to stay signed in on this browser and to administrators who sign in with a password.",
		"adminconsole.admin_settings.sessions.group_keep_signed_in":          "Sessions for users who choose to stay signed in on this browser",
		"adminconsole.admin_settings.sessions.group_keep_who_conditional":    "Under Let each user choose, these limits apply immediately when a user chooses to stay signed in on this browser, even while the browser stays open. Under Always or Never, these limits are inactive. The values still save. Each limit must be at least as long as the corresponding regular limit.",
		"adminconsole.admin_settings.sessions.group_keep_who_ask":            "These limits apply immediately when a user chooses to stay signed in on this browser, even while the browser stays open. Each limit must be at least as long as the corresponding regular limit.",
		"adminconsole.admin_settings.sessions.group_keep_who_always":         "Inactive under Always: everyone uses the regular limits. These values still save and must be at least the regular limits.",
		"adminconsole.admin_settings.sessions.equal_limits_conditional":      "Under Let each user choose, if both groups have the same time limits, choosing to stay signed in on this browser only affects whether the sign-in survives closing the browser. Both time limits still apply.",
		"adminconsole.admin_settings.sessions.equal_limits_active":           "Both groups have the same time limits. Choosing to stay signed in on this browser only affects whether the sign-in survives closing the browser. Both time limits still apply.",
	}
	removed := []string{
		"auth.pwd.keep_signed_in",
		"auth.pwd.keep_signed_in_note",
		"auth.pwd.keep_signed_in_note_equal",
		"auth.pwd.keep_signed_in_duration.day.one",
		"auth.pwd.keep_signed_in_duration.day.other",
		"auth.pwd.keep_signed_in_duration.hour.one",
		"auth.pwd.keep_signed_in_duration.hour.other",
		"auth.pwd.keep_signed_in_duration.minute.one",
		"auth.pwd.keep_signed_in_duration.minute.other",
		"auth.pwd.keep_signed_in_duration.second.one",
		"auth.pwd.keep_signed_in_duration.second.other",
		"adminconsole.admin_settings.common.too_short_warning",
		"adminconsole.admin_settings.common.too_long_warning",
		"adminconsole.admin_settings.common.invalid_duration",
		"adminconsole.admin_clients.tokens.duration_too_short",
		"adminconsole.admin_clients.tokens.duration_too_long",
		"adminconsole.admin_clients.tokens.duration_invalid",
		"adminconsole.refusal.client_tokens.token_expiration_invalid",
		"adminconsole.refusal.client_tokens.offline_idle_timeout_invalid",
		"adminconsole.refusal.client_tokens.offline_max_lifetime_invalid",
		"adminconsole.refusal.settings_tokens.token_expiration_invalid",
		"adminconsole.refusal.settings_tokens.offline_idle_timeout_invalid",
		"adminconsole.refusal.settings_tokens.offline_max_lifetime_invalid",
		"adminconsole.refusal.settings_sessions.idle_timeout_invalid",
		"adminconsole.refusal.settings_sessions.max_lifetime_invalid",
		"adminconsole.refusal.settings_sessions.keep_signed_in_idle_timeout_invalid",
		"adminconsole.refusal.settings_sessions.keep_signed_in_max_lifetime_invalid",
		"adminconsole.admin_settings.sessions.field.keep_signed_in_idle_timeout",
		"adminconsole.admin_settings.sessions.field.keep_signed_in_max_lifetime",
		"adminconsole.admin_settings.sessions.idle_timeout_tooltip",
		"adminconsole.admin_settings.sessions.max_lifetime_tooltip",
		"adminconsole.admin_settings.sessions.keep_signed_in_idle_timeout_tooltip",
		"adminconsole.admin_settings.sessions.keep_signed_in_max_lifetime_tooltip",
	}
	for key, value := range want {
		assert.Equalf(t, value, en[key], "active.en.toml: %q", key)
	}
	for _, key := range removed {
		assert.NotContainsf(t, en, key, "active.en.toml: removed key %q still present", key)
	}

	// Spanish and Italian naturally spell the negative answer "No", identical to English.
	allowSameAsEnglish := map[string]map[string]bool{
		"auth.keep_signed_in.no": {"active.es.toml": true, "active.it.toml": true},
	}

	for _, name := range catalogNames(t) {
		if name == "active.en.toml" {
			continue
		}
		translated := loadCatalogFlat(t, name)
		for key := range want {
			assert.NotEmptyf(t, translated[key], "%s: %q", name, key)
			if !allowSameAsEnglish[key][name] {
				assert.NotEqualf(t, en[key], translated[key], "%s: %q is still the English", name, key)
			}
		}
		assert.Containsf(t, translated["auth.keep_signed_in.note"], "{{.max}}", "%s: auth.keep_signed_in.note missing {{.max}} placeholder", name)
		for _, key := range removed {
			assert.NotContainsf(t, translated, key, "%s: removed key %q still present", name, key)
		}
	}
}

// Each built-in catalog formats the four duration units (day, hour, minute, second) in its own
// plural forms for the Keep me signed in note (#1107 decision 6, #1125 decision 1).
func TestCatalog_KeepMeSignedInDurationPlurals(t *testing.T) {
	for _, tc := range []struct {
		lang   string
		unit   string
		count  int
		expect string
	}{
		// English: one / other
		{"en", "day", 1, "1 day"},
		{"en", "day", 7, "7 days"},
		{"en", "hour", 1, "1 hour"},
		{"en", "hour", 2, "2 hours"},
		{"en", "minute", 1, "1 minute"},
		{"en", "minute", 90, "90 minutes"},
		{"en", "second", 1, "1 second"},
		{"en", "second", 86401, "86401 seconds"},
		// Arabic: zero / one (in words) / two (in words) / few / many / other
		{"ar", "day", 0, "0 يوم"},
		{"ar", "day", 1, "يوم واحد"},
		{"ar", "day", 2, "يومين"},
		{"ar", "day", 7, "7 أيام"},
		{"ar", "day", 30, "30 يومًا"},
		{"ar", "day", 100, "100 يوم"},
		{"ar", "hour", 1, "ساعة واحدة"},
		{"ar", "hour", 2, "ساعتين"},
		{"ar", "hour", 3, "3 ساعات"},
		{"ar", "hour", 24, "24 ساعة"},
		{"ar", "minute", 1, "دقيقة واحدة"},
		{"ar", "minute", 2, "دقيقتين"},
		{"ar", "minute", 5, "5 دقائق"},
		{"ar", "minute", 90, "90 دقيقة"},
		{"ar", "second", 1, "ثانية واحدة"},
		{"ar", "second", 2, "ثانيتين"},
		{"ar", "second", 3, "3 ثوانٍ"},
		{"ar", "second", 11, "11 ثانية"},
		{"ar", "second", 86401, "86401 ثانية"},
		// German: one / other (accusative after "für bis zu")
		{"de", "day", 1, "1 Tag"},
		{"de", "day", 7, "7 Tage"},
		{"de", "hour", 1, "1 Stunde"},
		{"de", "hour", 2, "2 Stunden"},
		{"de", "minute", 1, "1 Minute"},
		{"de", "minute", 90, "90 Minuten"},
		{"de", "second", 1, "1 Sekunde"},
		{"de", "second", 86401, "86401 Sekunden"},
		// Spanish: one / other
		{"es", "day", 1, "1 día"},
		{"es", "day", 7, "7 días"},
		{"es", "hour", 1, "1 hora"},
		{"es", "hour", 2, "2 horas"},
		{"es", "minute", 1, "1 minuto"},
		{"es", "minute", 90, "90 minutos"},
		{"es", "second", 1, "1 segundo"},
		{"es", "second", 86401, "86401 segundos"},
		// French: one / other
		{"fr", "day", 1, "1 jour"},
		{"fr", "day", 7, "7 jours"},
		{"fr", "hour", 1, "1 heure"},
		{"fr", "hour", 2, "2 heures"},
		{"fr", "minute", 1, "1 minute"},
		{"fr", "minute", 90, "90 minutes"},
		{"fr", "second", 1, "1 seconde"},
		{"fr", "second", 86401, "86401 secondes"},
		// Hindi: one / other (oblique before postposition तक)
		{"hi", "day", 1, "1 दिन"},
		{"hi", "day", 7, "7 दिन"},
		{"hi", "hour", 1, "1 घंटे"},
		{"hi", "hour", 2, "2 घंटे"},
		{"hi", "minute", 1, "1 मिनट"},
		{"hi", "minute", 90, "90 मिनट"},
		{"hi", "second", 1, "1 सेकंड"},
		{"hi", "second", 86401, "86401 सेकंड"},
		// Indonesian: other
		{"id", "day", 7, "7 hari"},
		{"id", "hour", 2, "2 jam"},
		{"id", "minute", 90, "90 menit"},
		{"id", "second", 86401, "86401 detik"},
		// Italian: one / other
		{"it", "day", 1, "1 giorno"},
		{"it", "day", 7, "7 giorni"},
		{"it", "hour", 1, "1 ora"},
		{"it", "hour", 2, "2 ore"},
		{"it", "minute", 1, "1 minuto"},
		{"it", "minute", 90, "90 minuti"},
		{"it", "second", 1, "1 secondo"},
		{"it", "second", 86401, "86401 secondi"},
		// Japanese: other (half-width space between digits and kanji)
		{"ja", "day", 7, "7 日"},
		{"ja", "hour", 2, "2 時間"},
		{"ja", "minute", 90, "90 分"},
		{"ja", "second", 86401, "86401 秒"},
		// Korean: other (no space between digits and counter)
		{"ko", "day", 7, "7일"},
		{"ko", "hour", 2, "2시간"},
		{"ko", "minute", 90, "90분"},
		{"ko", "second", 86401, "86401초"},
		// Polish: one / few / many (accusative after "przez maksymalnie")
		{"pl", "day", 1, "1 dzień"},
		{"pl", "day", 2, "2 dni"},
		{"pl", "day", 7, "7 dni"},
		{"pl", "hour", 1, "1 godzinę"},
		{"pl", "hour", 2, "2 godziny"},
		{"pl", "hour", 5, "5 godzin"},
		{"pl", "hour", 22, "22 godziny"},
		{"pl", "minute", 1, "1 minutę"},
		{"pl", "minute", 2, "2 minuty"},
		{"pl", "minute", 90, "90 minut"},
		{"pl", "second", 1, "1 sekundę"},
		{"pl", "second", 2, "2 sekundy"},
		{"pl", "second", 86401, "86401 sekund"},
		// Brazilian Portuguese: one / other
		{"pt-BR", "day", 1, "1 dia"},
		{"pt-BR", "day", 7, "7 dias"},
		{"pt-BR", "hour", 1, "1 hora"},
		{"pt-BR", "hour", 2, "2 horas"},
		{"pt-BR", "minute", 1, "1 minuto"},
		{"pt-BR", "minute", 90, "90 minutos"},
		{"pt-BR", "second", 1, "1 segundo"},
		{"pt-BR", "second", 86401, "86401 segundos"},
		// Russian: one / few / many (genitive after "до")
		{"ru", "day", 1, "1 дня"},
		{"ru", "day", 2, "2 дней"},
		{"ru", "day", 7, "7 дней"},
		{"ru", "day", 21, "21 дня"},
		{"ru", "hour", 1, "1 часа"},
		{"ru", "hour", 2, "2 часов"},
		{"ru", "hour", 24, "24 часов"},
		{"ru", "minute", 1, "1 минуты"},
		{"ru", "minute", 2, "2 минут"},
		{"ru", "minute", 90, "90 минут"},
		{"ru", "second", 1, "1 секунды"},
		{"ru", "second", 2, "2 секунд"},
		{"ru", "second", 86401, "86401 секунды"},
		// Swahili: one / other (unit before number)
		{"sw", "day", 1, "siku 1"},
		{"sw", "day", 7, "siku 7"},
		{"sw", "hour", 1, "saa 1"},
		{"sw", "hour", 2, "saa 2"},
		{"sw", "minute", 1, "dakika 1"},
		{"sw", "minute", 90, "dakika 90"},
		{"sw", "second", 1, "sekunde 1"},
		{"sw", "second", 86401, "sekunde 86401"},
		// Simplified Chinese: other (no space between digits and measure word)
		{"zh-Hans", "day", 7, "7天"},
		{"zh-Hans", "hour", 2, "2小时"},
		{"zh-Hans", "minute", 90, "90分钟"},
		{"zh-Hans", "second", 86401, "86401秒"},
	} {
		ctx := WithLocale(context.Background(), true, tc.lang)
		assert.Equalf(t, tc.expect, TCount(ctx, "auth.keep_signed_in.duration."+tc.unit, tc.count),
			"%s %s %d", tc.lang, tc.unit, tc.count)
	}
}
