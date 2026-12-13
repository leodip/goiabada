package render

import (
	"context"
	"strings"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/core/i18n"
)

// IsCanonicalRememberedBrowserManagementID reports whether id is exactly 32 lowercase ASCII hex
// characters, rejecting malformed or path-altering values before calling the API client (#1170
// decisions 2 and 7).
func IsCanonicalRememberedBrowserManagementID(id string) bool {
	return apiclient.IsCanonicalRememberedBrowserManagementID(id)
}

// RememberedBrowserName formats a remembered browser's approximate browser name for display,
// falling back to a localized unknown-browser label only when empty, whitespace-only, or exact
// "Unknown" (#1170 decision 7). Returns a plain string so html/template escapes it everywhere.
func RememberedBrowserName(ctx context.Context, name string) string {
	if strings.TrimSpace(name) == "" || name == "Unknown" {
		return i18n.T(ctx, "common.remembered_browser.unknown_browser")
	}
	return name
}

// RememberedBrowserOS formats a remembered browser's approximate operating system name for
// display, falling back to a localized unknown-OS label only when empty, whitespace-only, or exact
// "Unknown" (#1170 decision 7). Returns a plain string so html/template escapes it everywhere.
func RememberedBrowserOS(ctx context.Context, os string) string {
	if strings.TrimSpace(os) == "" || os == "Unknown" {
		return i18n.T(ctx, "common.remembered_browser.unknown_os")
	}
	return os
}

// RememberedBrowserLabel formats a remembered browser's browser and OS together for confirmation
// dialogs and accessible action names (#1170 decision 7). i18n.T automatically isolates each
// interpolated part on right-to-left pages while leaving left-to-right text untouched.
func RememberedBrowserLabel(ctx context.Context, name, os string) string {
	return i18n.T(ctx, "common.remembered_browser.label", map[string]any{
		"browser": RememberedBrowserName(ctx, name),
		"os":      RememberedBrowserOS(ctx, os),
	})
}
