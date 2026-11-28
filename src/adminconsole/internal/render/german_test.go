package render

import (
	"context"
	"testing"
	"time"

	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
)

func TestGerman_DatesAndRelativeTimes(t *testing.T) {
	ctx := i18n.WithLocale(context.Background(), true, "de-AT")
	now := time.Date(2026, time.October, 24, 16, 5, 0, 0, time.UTC)
	assert.Equal(t, "24.10.2026 16:05", formatDateTime(ctx, &now))
	for _, tc := range []struct {
		age  time.Duration
		want string
	}{
		{-time.Minute, "gerade\u00a0eben"},
		{0, "gerade\u00a0eben"},
		{time.Second / 2, "gerade\u00a0eben"},
		{time.Second, "vor\u00a01\u00a0Sekunde"},
		{2 * time.Second, "vor\u00a02\u00a0Sekunden"},
		{time.Minute, "vor\u00a01\u00a0Minute"},
		{2 * time.Minute, "vor\u00a02\u00a0Minuten"},
		{time.Hour, "vor\u00a01\u00a0Stunde"},
		{2 * time.Hour, "vor\u00a02\u00a0Stunden"},
		{24 * time.Hour, "vor\u00a01\u00a0Tag"},
		{48 * time.Hour, "vor\u00a02\u00a0Tagen"},
	} {
		t.Run(tc.age.String(), func(t *testing.T) {
			then := now.Add(-tc.age)
			assert.Equal(t, tc.want, formatSince(ctx, &then, now))
		})
	}
}
