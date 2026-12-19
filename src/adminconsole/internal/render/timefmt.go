package render

import (
	"context"
	"time"

	"github.com/leodip/goiabada/core/displayfmt"
)

func formatLongDate(ctx context.Context, t *time.Time) string {
	return displayfmt.FormatLongDate(ctx, t)
}

func formatDateTime(ctx context.Context, t *time.Time) string {
	return displayfmt.FormatDateTime(ctx, t)
}

func formatDateTimeIn(layout string, t time.Time) string {
	return displayfmt.FormatDateTimeIn(layout, t)
}

func formatSince(ctx context.Context, t *time.Time, now time.Time) string {
	return displayfmt.FormatSince(ctx, t, now)
}
