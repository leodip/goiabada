package render

import (
	"context"

	"github.com/leodip/goiabada/core/displayfmt"
)

// SessionDevice formats a session's stored device fields for display.
func SessionDevice(ctx context.Context, name, deviceType, os string) string {
	return displayfmt.SessionDevice(ctx, name, deviceType, os)
}
