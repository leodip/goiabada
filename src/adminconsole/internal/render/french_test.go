package render

import (
	"context"
	"testing"
	"time"

	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
)

func TestFrench_DatesAndRelativeTimes(t *testing.T) {
	ctx := i18n.WithLocale(context.Background(), true, "fr-CA")
	now := time.Date(2026, time.October, 24, 16, 5, 0, 0, time.UTC)
	assert.Equal(t, "24/10/2026 16:05", formatDateTime(ctx, &now))
	for _, tc := range []struct {
		age  time.Duration
		want string
	}{
		{-time.Minute, "à\u00a0l’instant"},
		{0, "à\u00a0l’instant"},
		{time.Second / 2, "à\u00a0l’instant"},
		{time.Second, "il\u00a0y\u00a0a\u00a01\u00a0seconde"},
		{2 * time.Second, "il\u00a0y\u00a0a\u00a02\u00a0secondes"},
		{time.Minute, "il\u00a0y\u00a0a\u00a01\u00a0minute"},
		{2 * time.Minute, "il\u00a0y\u00a0a\u00a02\u00a0minutes"},
		{time.Hour, "il\u00a0y\u00a0a\u00a01\u00a0heure"},
		{2 * time.Hour, "il\u00a0y\u00a0a\u00a02\u00a0heures"},
		{24 * time.Hour, "il\u00a0y\u00a0a\u00a01\u00a0jour"},
		{48 * time.Hour, "il\u00a0y\u00a0a\u00a02\u00a0jours"},
	} {
		t.Run(tc.age.String(), func(t *testing.T) {
			then := now.Add(-tc.age)
			assert.Equal(t, tc.want, formatSince(ctx, &then, now))
		})
	}
}
