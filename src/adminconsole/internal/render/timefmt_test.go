package render

import (
	"context"
	"testing"
	"time"

	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func localeCtx(tags ...string) context.Context {
	return i18n.WithLocale(context.Background(), false, tags...)
}

// timeFmtInstant is the instant every absolute-format case below renders:
// 2026-09-14 21:03:07 UTC, a date whose day and month cannot be confused
// (14 is not a month) so a layout rendering them the wrong way round fails
// rather than looking plausible.
var timeFmtInstant = time.Date(2026, 9, 14, 21, 3, 7, 0, time.UTC)

func TestFormatDateTime_PerLocale(t *testing.T) {
	cases := []struct {
		locale string
		want   string
	}{
		// en: month first, 12-hour clock. 21:03 is 9:03 PM.
		{locale: "en", want: "09/14/2026 9:03 PM"},
		// pt-BR: day first, 24-hour clock.
		{locale: "pt-BR", want: "14/09/2026 21:03"},
		// sw: day/month/year, comma and space, 24-hour clock.
		{locale: "sw", want: "14/09/2026, 21:03"},
		// An unknown locale matches English, as every other i18n helper does.
		{locale: "xx", want: "09/14/2026 9:03 PM"},
	}
	for _, c := range cases {
		t.Run(c.locale, func(t *testing.T) {
			instant := timeFmtInstant
			assert.Equal(t, c.want, formatDateTime(localeCtx(c.locale), &instant))
		})
	}
}

// TestFormatDateTime_LayoutCarriesNoEnglish pins decision 3 directly: the
// month and weekday names Go would substitute come from an English table, so
// a layout regressing to RFC1123 (or to any layout naming a month) would put
// "Sep" in front of a pt-BR reader. Asserting the absence of the English
// names is what makes that a failure rather than a cosmetic difference.
func TestFormatDateTime_LayoutCarriesNoEnglish(t *testing.T) {
	english := []string{
		"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
		"Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun",
	}
	for _, locale := range []string{"en", "pt-BR", "sw"} {
		t.Run(locale, func(t *testing.T) {
			ctx := localeCtx(locale)
			// Every month of the year, so a layout naming a month cannot slip
			// through on the one month whose name this instant does not reach.
			for month := time.January; month <= time.December; month++ {
				instant := time.Date(2026, month, 14, 21, 3, 7, 0, time.UTC)
				got := formatDateTime(ctx, &instant)
				for _, name := range english {
					assert.NotContainsf(t, got, name, "%s rendered %q, which carries the English %q", locale, got, name)
				}
			}
		})
	}
}

func TestFormatDateTime_NilAndZeroRenderEmpty(t *testing.T) {
	ctx := localeCtx("en")
	assert.Empty(t, formatDateTime(ctx, nil))
	var zero time.Time
	assert.Empty(t, formatDateTime(ctx, &zero))
}

// TestFormatDateTime_MissingLayoutFallsBackToANumericLayout drives the
// formatter with the layout lookup answering the key itself, which is what
// i18n.T does for a key no catalog carries. Without the fallback, time.Format
// takes the key as a layout, finds no reference token in it, and renders the
// key verbatim into the table cell rather than failing.
func TestFormatDateTime_MissingLayoutFallsBackToANumericLayout(t *testing.T) {
	assert.Equal(t, "2026-09-14 21:03", formatDateTimeIn("common.datetime.layout", timeFmtInstant))
}

// TestFormatDateTime_FoundLayoutIsTheOneRendered is the other half of the
// seam above: a layout the lookup found is rendered as found, not replaced by
// the fallback.
func TestFormatDateTime_FoundLayoutIsTheOneRendered(t *testing.T) {
	assert.Equal(t, "14.09.2026", formatDateTimeIn("02.01.2006", timeFmtInstant))
}

func TestFormatSince_UnitsAndPlurals(t *testing.T) {
	cases := []struct {
		name    string
		elapsed time.Duration
		en      string
		ptBR    string
	}{
		// Under a second, and the future, are the same answer: no count.
		{name: "same instant", elapsed: 0, en: "just\u00a0now", ptBR: "agora\u00a0mesmo"},
		{name: "just under a second", elapsed: 999 * time.Millisecond, en: "just\u00a0now", ptBR: "agora\u00a0mesmo"},
		{name: "in the future", elapsed: -5 * time.Second, en: "just\u00a0now", ptBR: "agora\u00a0mesmo"},

		// Seconds: the singular boundary, and the last second before minutes.
		{name: "one second", elapsed: time.Second, en: "1\u00a0second\u00a0ago", ptBR: "há\u00a01\u00a0segundo"},
		{name: "two seconds", elapsed: 2 * time.Second, en: "2\u00a0seconds\u00a0ago", ptBR: "há\u00a02\u00a0segundos"},
		{name: "fifty-nine seconds", elapsed: 59 * time.Second, en: "59\u00a0seconds\u00a0ago", ptBR: "há\u00a059\u00a0segundos"},

		// Minutes: the unit boundary, its singular, and the truncation that
		// makes 119 seconds one minute rather than two.
		{name: "one minute exactly", elapsed: time.Minute, en: "1\u00a0minute\u00a0ago", ptBR: "há\u00a01\u00a0minuto"},
		{name: "one minute fifty-nine", elapsed: time.Minute + 59*time.Second, en: "1\u00a0minute\u00a0ago", ptBR: "há\u00a01\u00a0minuto"},
		{name: "two minutes", elapsed: 2 * time.Minute, en: "2\u00a0minutes\u00a0ago", ptBR: "há\u00a02\u00a0minutos"},
		{name: "fifty-nine minutes", elapsed: 59*time.Minute + 59*time.Second, en: "59\u00a0minutes\u00a0ago", ptBR: "há\u00a059\u00a0minutos"},

		// Hours.
		{name: "one hour exactly", elapsed: time.Hour, en: "1\u00a0hour\u00a0ago", ptBR: "há\u00a01\u00a0hora"},
		{name: "two hours", elapsed: 2 * time.Hour, en: "2\u00a0hours\u00a0ago", ptBR: "há\u00a02\u00a0horas"},
		{name: "just under a day", elapsed: 23*time.Hour + 59*time.Minute + 59*time.Second, en: "23\u00a0hours\u00a0ago", ptBR: "há\u00a023\u00a0horas"},

		// Days, including the worked example #373 gave, 72h3m.
		{name: "one day exactly", elapsed: 24 * time.Hour, en: "1\u00a0day\u00a0ago", ptBR: "há\u00a01\u00a0dia"},
		{name: "three days", elapsed: 72*time.Hour + 3*time.Minute, en: "3\u00a0days\u00a0ago", ptBR: "há\u00a03\u00a0dias"},
		// Past the largest unit: the documented ceiling, pinned so shortening
		// it to months later is a visible change rather than a silent one.
		{name: "four hundred days", elapsed: 400 * 24 * time.Hour, en: "400\u00a0days\u00a0ago", ptBR: "há\u00a0400\u00a0dias"},
	}

	now := timeFmtInstant
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			then := now.Add(-c.elapsed)
			assert.Equal(t, c.en, formatSince(localeCtx("en"), &then, now), "en")
			assert.Equal(t, c.ptBR, formatSince(localeCtx("pt-BR"), &then, now), "pt-BR")
		})
	}
}

func TestFormatSince_NilAndZeroRenderEmpty(t *testing.T) {
	ctx := localeCtx("en")
	now := timeFmtInstant
	assert.Empty(t, formatSince(ctx, nil, now))
	var zero time.Time
	assert.Empty(t, formatSince(ctx, &zero, now))
}

// TestFormatSince_UnknownLocaleFallsBackToEnglish holds the phrase keys to the
// same English fallback every other catalog key has: a locale that never
// translated them renders English rather than the key.
func TestFormatSince_UnknownLocaleFallsBackToEnglish(t *testing.T) {
	now := timeFmtInstant
	then := now.Add(-3 * time.Hour)
	assert.Equal(t, "3\u00a0hours\u00a0ago", formatSince(localeCtx("xx"), &then, now))
}

// TestLongDate_AllBuiltInLocales pins LongDate for every built-in language on 10 December 2026
// (the date used in #1126 decision 21), plus unknown-locale fallback and nil/zero instants.
func TestLongDate_AllBuiltInLocales(t *testing.T) {
	longDate, ok := templateFuncMap["LongDate"].(func(context.Context, any) string)
	require.True(t, ok, `templateFuncMap["LongDate"] must be func(context.Context, any) string`)

	instant := time.Date(2026, time.December, 10, 14, 30, 0, 0, time.UTC)
	cases := []struct {
		locale string
		want   string
	}{
		{"en", "10 December 2026"},
		{"ar", "10 \u2068ديسمبر\u2069 2026"},
		{"de", "10. Dezember 2026"},
		{"es", "10 de diciembre de 2026"},
		{"fr", "10 décembre 2026"},
		{"hi", "10 दिसंबर 2026"},
		{"id", "10 Desember 2026"},
		{"it", "10 dicembre 2026"},
		{"ja", "2026年12月10日"},
		{"ko", "2026년 12월 10일"},
		{"pl", "10 grudnia 2026"},
		{"pt-BR", "10 de dezembro de 2026"},
		{"ru", "10 декабря 2026 г."},
		{"sw", "10 Desemba 2026"},
		{"zh-Hans", "2026年12月10日"},
		{"xx", "10 December 2026"},
	}
	for _, tc := range cases {
		t.Run(tc.locale, func(t *testing.T) {
			assert.Equal(t, tc.want, longDate(localeCtx(tc.locale), &instant))
			assert.Equal(t, tc.want, longDate(localeCtx(tc.locale), instant))
		})
	}

	t.Run("nil and zero render empty", func(t *testing.T) {
		ctx := localeCtx("en")
		assert.Empty(t, longDate(ctx, nil))
		var zero time.Time
		assert.Empty(t, longDate(ctx, &zero))
	})
}
