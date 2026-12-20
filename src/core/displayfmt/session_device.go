package displayfmt

import (
	"context"
	"strings"

	"github.com/leodip/goiabada/core/i18n"
)

// SessionDevice formats a session's stored device fields (browser name, device
// category, OS) for display, translating synthesized parser categories and
// isolating non-empty raw parts for right-to-left pages.
func SessionDevice(ctx context.Context, name, deviceType, os string) string {
	parts := make([]string, 0, 3)

	nameUnknown := name == "Unknown"
	if nameUnknown {
		parts = append(parts, i18n.T(ctx, "common.device.unknown"))
	} else if strings.TrimSpace(name) != "" {
		parts = append(parts, i18n.Isolate(ctx, name))
	}

	switch deviceType {
	case "Desktop":
		parts = append(parts, i18n.T(ctx, "common.device.desktop"))
	case "Mobile":
		parts = append(parts, i18n.T(ctx, "common.device.mobile"))
	case "Tablet":
		parts = append(parts, i18n.T(ctx, "common.device.tablet"))
	case "unknown":
		if !nameUnknown {
			parts = append(parts, i18n.T(ctx, "common.device.unknown"))
		}
	default:
		if strings.TrimSpace(deviceType) != "" {
			parts = append(parts, i18n.Isolate(ctx, deviceType))
		}
	}

	if strings.TrimSpace(os) != "" {
		parts = append(parts, i18n.Isolate(ctx, os))
	}

	return strings.Join(parts, " ")
}
