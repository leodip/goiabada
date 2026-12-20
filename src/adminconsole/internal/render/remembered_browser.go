package render

import (
	"context"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/core/displayfmt"
)

// IsCanonicalRememberedBrowserManagementID reports whether id is exactly 32 lowercase ASCII hex
// characters, rejecting malformed or path-altering values before calling the API client (#1170
// decisions 2 and 7).
func IsCanonicalRememberedBrowserManagementID(id string) bool {
	return apiclient.IsCanonicalRememberedBrowserManagementID(id)
}

// RememberedBrowserName formats a remembered browser's approximate browser name for display.
func RememberedBrowserName(ctx context.Context, name string) string {
	return displayfmt.RememberedBrowserName(ctx, name)
}

// RememberedBrowserOS formats a remembered browser's approximate operating system name for display.
func RememberedBrowserOS(ctx context.Context, os string) string {
	return displayfmt.RememberedBrowserOS(ctx, os)
}

// RememberedBrowserLabel formats a remembered browser's browser and OS together.
func RememberedBrowserLabel(ctx context.Context, name, os string) string {
	return displayfmt.RememberedBrowserLabel(ctx, name, os)
}
