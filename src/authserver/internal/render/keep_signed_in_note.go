package render

import (
	"context"

	"github.com/leodip/goiabada/core/i18n"
)

const (
	secondsPerMinute = 60
	secondsPerHour   = 60 * secondsPerMinute
	secondsPerDay    = 24 * secondsPerHour
)

// KeepSignedInNote formats the post-authentication "Stay signed in on this browser?" page's
// cookie duration paragraph in the page's language, stating the kept maximum lifetime as a whole
// number of the largest unit that divides it evenly among days, hours, minutes and seconds
// (#1125 decision 1, #1167 decision 5).
func KeepSignedInNote(ctx context.Context, maxSeconds int) string {
	return i18n.T(ctx, "auth.keep_signed_in.note", map[string]any{
		"max": keepSignedInDuration(ctx, maxSeconds),
	})
}

// keepSignedInDuration writes seconds as a whole number of the largest unit among days, hours,
// minutes and seconds that divides it evenly, with no mixed units and no rounding.
func keepSignedInDuration(ctx context.Context, seconds int) string {
	unit, count := "second", seconds
	if seconds > 0 {
		switch {
		case seconds%secondsPerDay == 0:
			unit, count = "day", seconds/secondsPerDay
		case seconds%secondsPerHour == 0:
			unit, count = "hour", seconds/secondsPerHour
		case seconds%secondsPerMinute == 0:
			unit, count = "minute", seconds/secondsPerMinute
		}
	}
	return i18n.TCount(ctx, "auth.keep_signed_in.duration."+unit, count)
}
