package render

import (
	"context"
	"testing"
	"time"

	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
)

// A page read in Hindi writes its dates day/month/year on a 12-hour clock, am and pm in lower-case
// Latin letters, as a device set to Hindi does, and its relative times in the form that stands
// before a postposition, as the browser's own Hindi data writes them: "1 घंटे पहले", "3 दिन पहले"
// (#670 decisions 7 and 8).
func TestHindi_DatesAndRelativeTimes(t *testing.T) {
	ctx := i18n.WithLocale(context.Background(), true, "hi-IN")
	now := time.Date(2026, time.October, 24, 16, 5, 0, 0, time.UTC)
	assert.Equal(t, "24/10/2026 4:05 pm", formatDateTime(ctx, &now))
	midnight := time.Date(2026, time.January, 2, 0, 7, 0, 0, time.UTC)
	assert.Equal(t, "02/01/2026 12:07 am", formatDateTime(ctx, &midnight))
	for _, tc := range []struct {
		age  time.Duration
		want string
	}{
		{-time.Minute, "अभी-अभी"},
		{0, "अभी-अभी"},
		{time.Second / 2, "अभी-अभी"},
		{time.Second, "1 सेकंड पहले"},
		{2 * time.Second, "2 सेकंड पहले"},
		{11 * time.Second, "11 सेकंड पहले"},
		{time.Minute, "1 मिनट पहले"},
		{2 * time.Minute, "2 मिनट पहले"},
		{11 * time.Minute, "11 मिनट पहले"},
		{time.Hour, "1 घंटे पहले"},
		{2 * time.Hour, "2 घंटे पहले"},
		{11 * time.Hour, "11 घंटे पहले"},
		{24 * time.Hour, "1 दिन पहले"},
		{3 * 24 * time.Hour, "3 दिन पहले"},
		{11 * 24 * time.Hour, "11 दिन पहले"},
	} {
		t.Run(tc.age.String(), func(t *testing.T) {
			then := now.Add(-tc.age)
			assert.Equal(t, tc.want, formatSince(ctx, &then, now))
		})
	}
}
