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

// KeepSignedInNote formats the password page's Keep me signed in hint in the page's language:
// both kept lifetimes when they differ, or one when they are equal, each as a whole number of
// the largest unit that divides it evenly among days, hours, minutes and seconds (#1107 decision 6).
func KeepSignedInNote(ctx context.Context, idleSeconds, maxSeconds int) string {
	if idleSeconds == maxSeconds {
		return i18n.T(ctx, "auth.pwd.keep_signed_in_note_equal", map[string]any{
			"duration": keepSignedInDuration(ctx, idleSeconds),
		})
	}
	return i18n.T(ctx, "auth.pwd.keep_signed_in_note", map[string]any{
		"idle": keepSignedInDuration(ctx, idleSeconds),
		"max":  keepSignedInDuration(ctx, maxSeconds),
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
	return i18n.TCount(ctx, "auth.pwd.keep_signed_in_duration."+unit, count)
}
