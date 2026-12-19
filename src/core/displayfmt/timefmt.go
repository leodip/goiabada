package displayfmt

import (
	"context"
	"fmt"
	"time"

	"github.com/leodip/goiabada/core/i18n"
)

const (
	keyDateTimeLayout = "common.datetime.layout"
	keyLongDateFormat = "common.long_date.format"
	keyLongDateMonth  = "common.long_date.month."
	keySinceJustNow   = "common.since.just_now"
	keySincePrefix    = "common.since."

	fallbackDateTimeLayout = "2006-01-02 15:04"
	fallbackLongDateLayout = "2006-01-02"
)

// FormatLongDate renders t's calendar date in the active locale's long date form
// (such as "10 December 2026" in English or "10 de dezembro de 2026" in Brazilian
// Portuguese). A nil or zero instant renders the empty string.
func FormatLongDate(ctx context.Context, t *time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	monthKey := fmt.Sprintf("%s%d", keyLongDateMonth, t.Month())
	month := i18n.T(ctx, monthKey)
	if month == monthKey {
		return t.Format(fallbackLongDateLayout)
	}
	formatted := i18n.T(ctx, keyLongDateFormat, map[string]any{
		"day":   t.Day(),
		"month": month,
		"year":  t.Year(),
	})
	if formatted == keyLongDateFormat {
		return t.Format(fallbackLongDateLayout)
	}
	return formatted
}

// FormatDateTime renders t in the active locale's numeric date and time layout,
// in whatever zone t carries. A nil or zero instant renders the empty string.
func FormatDateTime(ctx context.Context, t *time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	return FormatDateTimeIn(i18n.T(ctx, keyDateTimeLayout), *t)
}

// FormatDateTimeIn renders t in the layout looked up from the catalog, falling
// back to fallbackDateTimeLayout when the catalog lacked keyDateTimeLayout.
func FormatDateTimeIn(layout string, t time.Time) string {
	if layout == keyDateTimeLayout {
		layout = fallbackDateTimeLayout
	}
	return t.Format(layout)
}

// FormatSince renders how long ago t was relative to now as a localized phrase.
// A nil or zero instant renders the empty string; sub-second or future instants
// render the localized "just now" phrase.
func FormatSince(ctx context.Context, t *time.Time, now time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	elapsed := now.Sub(*t)
	if elapsed < time.Second {
		return i18n.T(ctx, keySinceJustNow)
	}

	unit, count := "second", int(elapsed/time.Second)
	switch {
	case elapsed >= 24*time.Hour:
		unit, count = "day", int(elapsed/(24*time.Hour))
	case elapsed >= time.Hour:
		unit, count = "hour", int(elapsed/time.Hour)
	case elapsed >= time.Minute:
		unit, count = "minute", int(elapsed/time.Minute)
	}

	return i18n.TCount(ctx, keySincePrefix+unit, count)
}
