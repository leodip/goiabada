package render

import (
	"context"
	"testing"
	"time"

	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
)

// A page read in Korean writes its dates year. month. day. on a 24-hour clock, as the browser's own
// Korean data does, and its relative times in Korean's one form, the count joined to its unit: the
// same phrase at 1, 2 and 11 (#664).
func TestKorean_DatesAndRelativeTimes(t *testing.T) {
	ctx := i18n.WithLocale(context.Background(), true, "ko-KR")
	now := time.Date(2026, time.October, 24, 16, 5, 0, 0, time.UTC)
	assert.Equal(t, "2026. 10. 24. 16:05", formatDateTime(ctx, &now))
	morning := time.Date(2026, time.March, 2, 9, 7, 0, 0, time.UTC)
	assert.Equal(t, "2026. 3. 2. 09:07", formatDateTime(ctx, &morning))
	for _, tc := range []struct {
		age  time.Duration
		want string
	}{
		{-time.Minute, "방금\u00a0전"},
		{0, "방금\u00a0전"},
		{time.Second / 2, "방금\u00a0전"},
		{time.Second, "1초\u00a0전"},
		{2 * time.Second, "2초\u00a0전"},
		{11 * time.Second, "11초\u00a0전"},
		{time.Minute, "1분\u00a0전"},
		{2 * time.Minute, "2분\u00a0전"},
		{11 * time.Minute, "11분\u00a0전"},
		{time.Hour, "1시간\u00a0전"},
		{2 * time.Hour, "2시간\u00a0전"},
		{11 * time.Hour, "11시간\u00a0전"},
		{24 * time.Hour, "1일\u00a0전"},
		{48 * time.Hour, "2일\u00a0전"},
		{11 * 24 * time.Hour, "11일\u00a0전"},
	} {
		t.Run(tc.age.String(), func(t *testing.T) {
			then := now.Add(-tc.age)
			assert.Equal(t, tc.want, formatSince(ctx, &then, now))
		})
	}
}
