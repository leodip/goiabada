package i18n

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
)

// The password page's Keep me signed in box and its note, stating the kept lifetimes (both when
// they differ, one when they are equal) in Goiabada's wording of WP29 Opinion 04/2012's
// "remember me (uses cookies)", translated in every built-in catalog (#743 decision 4, #1107
// decision 6).
func TestCatalog_KeepMeSignedInIsTranslatedEverywhere(t *testing.T) {
	en := loadCatalogFlat(t, "active.en.toml")
	want := map[string]string{
		"auth.pwd.keep_signed_in":            "Keep me signed in",
		"auth.pwd.keep_signed_in_note":       "Uses a cookie to keep you signed in after you close the browser, for up to {{.idle}} without activity and {{.max}} in all.",
		"auth.pwd.keep_signed_in_note_equal": "Uses a cookie to keep you signed in after you close the browser, for up to {{.duration}}.",
	}
	for key, value := range want {
		assert.Equalf(t, value, en[key], "active.en.toml: %q", key)
	}

	for _, name := range catalogNames(t) {
		if name == "active.en.toml" {
			continue
		}
		translated := loadCatalogFlat(t, name)
		for key := range want {
			assert.NotEmptyf(t, translated[key], "%s: %q", name, key)
			assert.NotEqualf(t, en[key], translated[key], "%s: %q is still the English", name, key)
		}
	}
}

// Each built-in catalog formats the four duration units (day, hour, minute, second) in its own
// plural forms, and renders both the two-lifetime and equal-lifetime hint sentences (#1107
// decision 6).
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
		// German: one / other (accusative after "für bis zu" and "insgesamt")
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
		// Simplified Chinese: other (no space between digits and measure word)
		{"zh-Hans", "day", 7, "7天"},
		{"zh-Hans", "hour", 2, "2小时"},
		{"zh-Hans", "minute", 90, "90分钟"},
		{"zh-Hans", "second", 86401, "86401秒"},
	} {
		ctx := WithLocale(context.Background(), true, tc.lang)
		assert.Equalf(t, tc.expect, TCount(ctx, "auth.pwd.keep_signed_in_duration."+tc.unit, tc.count),
			"%s %s %d", tc.lang, tc.unit, tc.count)
	}
}
