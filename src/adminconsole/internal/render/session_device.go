package render

import (
	"context"
	"strings"

	"github.com/leodip/goiabada/core/i18n"
)

// SessionDevice formats a session's stored device fields (browser name, device category, OS) for
// display on the Account, Users and Clients sessions pages, their End session confirmation
// sentences and their accessible button names (#1048, #1170 decision 8).
//
// Only the parser's synthesized values are translated: Desktop, Mobile, Tablet and the lowercase
// "unknown" category in deviceType, plus the capitalized "Unknown" name fallback in name. When
// both name and deviceType hold those unknown fallbacks, the localized unknown label is written
// once rather than repeated. Real browser and OS names, unfamiliar stored strings and empty fields
// pass through unchanged, with non-empty raw parts isolated for right-to-left pages via
// i18n.Isolate (a no-op in left-to-right catalogs). Returns a plain string so html/template escapes
// it everywhere it is rendered.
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
