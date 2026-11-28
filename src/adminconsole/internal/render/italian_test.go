package render

import (
	"context"
	"testing"
	"time"

	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
)

func TestItalian_DatesAndRelativeTimes(t *testing.T) {
	ctx := i18n.WithLocale(context.Background(), true, "it-CH")
	now := time.Date(2026, time.October, 24, 16, 5, 0, 0, time.UTC)
	assert.Equal(t, "24/10/2026 16:05", formatDateTime(ctx, &now))
	for _, tc := range []struct {
		age  time.Duration
		want string
	}{
		{-time.Minute, "proprio\u00a0ora"},
		{0, "proprio\u00a0ora"},
		{time.Second / 2, "proprio\u00a0ora"},
		{time.Second, "1\u00a0secondo\u00a0fa"},
		{2 * time.Second, "2\u00a0secondi\u00a0fa"},
		{time.Minute, "1\u00a0minuto\u00a0fa"},
		{2 * time.Minute, "2\u00a0minuti\u00a0fa"},
		{time.Hour, "1\u00a0ora\u00a0fa"},
		{2 * time.Hour, "2\u00a0ore\u00a0fa"},
		{24 * time.Hour, "1\u00a0giorno\u00a0fa"},
		{48 * time.Hour, "2\u00a0giorni\u00a0fa"},
	} {
		t.Run(tc.age.String(), func(t *testing.T) {
			then := now.Add(-tc.age)
			assert.Equal(t, tc.want, formatSince(ctx, &then, now))
		})
	}
}
