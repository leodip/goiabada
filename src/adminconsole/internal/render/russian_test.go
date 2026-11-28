package render

import (
	"context"
	"testing"
	"time"

	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
)

// A page read in Russian writes its dates day.month.year on a 24-hour clock, and its relative times
// in the form the count takes: one for 1 and 21, few for 2 to 4 and 22 to 24, many for 5 to 20 and
// 25 on, the teens included (#666).
func TestRussian_DatesAndRelativeTimes(t *testing.T) {
	ctx := i18n.WithLocale(context.Background(), true, "ru-RU")
	now := time.Date(2026, time.October, 24, 16, 5, 0, 0, time.UTC)
	assert.Equal(t, "24.10.2026 16:05", formatDateTime(ctx, &now))
	morning := time.Date(2026, time.March, 2, 9, 7, 0, 0, time.UTC)
	assert.Equal(t, "02.03.2026 09:07", formatDateTime(ctx, &morning))
	for _, tc := range []struct {
		age  time.Duration
		want string
	}{
		{-time.Minute, "только\u00a0что"},
		{0, "только\u00a0что"},
		{time.Second / 2, "только\u00a0что"},
		{time.Second, "1\u00a0секунду\u00a0назад"},
		{2 * time.Second, "2\u00a0секунды\u00a0назад"},
		{5 * time.Second, "5\u00a0секунд\u00a0назад"},
		{11 * time.Second, "11\u00a0секунд\u00a0назад"},
		{21 * time.Second, "21\u00a0секунду\u00a0назад"},
		{22 * time.Second, "22\u00a0секунды\u00a0назад"},
		{25 * time.Second, "25\u00a0секунд\u00a0назад"},
		{time.Minute, "1\u00a0минуту\u00a0назад"},
		{2 * time.Minute, "2\u00a0минуты\u00a0назад"},
		{5 * time.Minute, "5\u00a0минут\u00a0назад"},
		{11 * time.Minute, "11\u00a0минут\u00a0назад"},
		{21 * time.Minute, "21\u00a0минуту\u00a0назад"},
		{22 * time.Minute, "22\u00a0минуты\u00a0назад"},
		{25 * time.Minute, "25\u00a0минут\u00a0назад"},
		{time.Hour, "1\u00a0час\u00a0назад"},
		{2 * time.Hour, "2\u00a0часа\u00a0назад"},
		{5 * time.Hour, "5\u00a0часов\u00a0назад"},
		{11 * time.Hour, "11\u00a0часов\u00a0назад"},
		{21 * time.Hour, "21\u00a0час\u00a0назад"},
		{22 * time.Hour, "22\u00a0часа\u00a0назад"},
		{24 * time.Hour, "1\u00a0день\u00a0назад"},
		{48 * time.Hour, "2\u00a0дня\u00a0назад"},
		{5 * 24 * time.Hour, "5\u00a0дней\u00a0назад"},
		{11 * 24 * time.Hour, "11\u00a0дней\u00a0назад"},
		{21 * 24 * time.Hour, "21\u00a0день\u00a0назад"},
		{22 * 24 * time.Hour, "22\u00a0дня\u00a0назад"},
		{25 * 24 * time.Hour, "25\u00a0дней\u00a0назад"},
	} {
		t.Run(tc.age.String(), func(t *testing.T) {
			then := now.Add(-tc.age)
			assert.Equal(t, tc.want, formatSince(ctx, &then, now))
		})
	}
}
