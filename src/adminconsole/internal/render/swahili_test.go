package render

import (
	"context"
	"testing"
	"time"

	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A page read in Swahili writes numeric dates day/month/year on a 24-hour clock ("14/12/2026,
// 18:05"), long dates as "14 Desemba 2026" across all twelve localized months, and relative times
// with U+00A0 NO-BREAK SPACE throughout (#1182 decision 3).
func TestSwahili_DatesLongMonthsAndRelativeTimes(t *testing.T) {
	ctx := i18n.WithLocale(context.Background(), true, "sw-KE")
	now := time.Date(2026, time.December, 14, 18, 5, 0, 0, time.UTC)
	assert.Equal(t, "14/12/2026, 18:05", formatDateTime(ctx, &now))
	midnight := time.Date(2026, time.January, 2, 0, 7, 0, 0, time.UTC)
	assert.Equal(t, "02/01/2026, 00:07", formatDateTime(ctx, &midnight))

	longDate, ok := templateFuncMap["LongDate"].(func(context.Context, any) string)
	require.True(t, ok)
	wantMonths := []string{
		"14 Januari 2026", "14 Februari 2026", "14 Machi 2026", "14 Aprili 2026",
		"14 Mei 2026", "14 Juni 2026", "14 Julai 2026", "14 Agosti 2026",
		"14 Septemba 2026", "14 Oktoba 2026", "14 Novemba 2026", "14 Desemba 2026",
	}
	for m := time.January; m <= time.December; m++ {
		d := time.Date(2026, m, 14, 18, 5, 0, 0, time.UTC)
		assert.Equal(t, wantMonths[m-1], longDate(ctx, d))
	}

	for _, tc := range []struct {
		age  time.Duration
		want string
	}{
		{-time.Minute, "sasa\u00a0hivi"},
		{0, "sasa\u00a0hivi"},
		{time.Second / 2, "sasa\u00a0hivi"},
		{time.Second, "sekunde\u00a01\u00a0iliyopita"},
		{2 * time.Second, "sekunde\u00a02\u00a0zilizopita"},
		{11 * time.Second, "sekunde\u00a011\u00a0zilizopita"},
		{time.Minute, "dakika\u00a01\u00a0iliyopita"},
		{2 * time.Minute, "dakika\u00a02\u00a0zilizopita"},
		{11 * time.Minute, "dakika\u00a011\u00a0zilizopita"},
		{time.Hour, "saa\u00a01\u00a0iliyopita"},
		{2 * time.Hour, "saa\u00a02\u00a0zilizopita"},
		{11 * time.Hour, "saa\u00a011\u00a0zilizopita"},
		{24 * time.Hour, "siku\u00a01\u00a0iliyopita"},
		{3 * 24 * time.Hour, "siku\u00a03\u00a0zilizopita"},
		{11 * 24 * time.Hour, "siku\u00a011\u00a0zilizopita"},
	} {
		t.Run(tc.age.String(), func(t *testing.T) {
			then := now.Add(-tc.age)
			assert.Equal(t, tc.want, formatSince(ctx, &then, now))
		})
	}
}
