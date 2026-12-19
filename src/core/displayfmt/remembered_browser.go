package displayfmt

import (
	"context"
	"strings"

	"github.com/leodip/goiabada/core/i18n"
)

// RememberedBrowserName formats a remembered browser's approximate browser name
// for display, falling back to a localized unknown-browser label when empty,
// whitespace-only, or exact "Unknown".
func RememberedBrowserName(ctx context.Context, name string) string {
	if strings.TrimSpace(name) == "" || name == "Unknown" {
		return i18n.T(ctx, "common.remembered_browser.unknown_browser")
	}
	return name
}

// RememberedBrowserOS formats a remembered browser's approximate operating
// system name for display, falling back to a localized unknown-OS label when
// empty, whitespace-only, or exact "Unknown".
func RememberedBrowserOS(ctx context.Context, os string) string {
	if strings.TrimSpace(os) == "" || os == "Unknown" {
		return i18n.T(ctx, "common.remembered_browser.unknown_os")
	}
	return os
}

// RememberedBrowserLabel formats a remembered browser's browser and OS together
// for confirmation dialogs and accessible action names.
func RememberedBrowserLabel(ctx context.Context, name, os string) string {
	return i18n.T(ctx, "common.remembered_browser.label", map[string]any{
		"browser": RememberedBrowserName(ctx, name),
		"os":      RememberedBrowserOS(ctx, os),
	})
}
