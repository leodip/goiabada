package render

import (
	"context"
	"slices"
	"strings"

	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/i18n"
)

const builtInPermissionHelpKeyPrefix = "adminconsole.admin_common.builtin_permission_help."

// builtInPermissionHelpKey returns the catalog key for an exact built-in authserver permission
// pair, or ("", false) when resourceIdentifier is not "authserver" or permissionIdentifier is not
// one of builtin.AuthServerPermissionIdentifiers(). This single exact-pair rule decides
// eligibility for both the fixed Grant to user page and the shared permission picker (#1192
// decision 1).
func builtInPermissionHelpKey(resourceIdentifier, permissionIdentifier string) (string, bool) {
	if resourceIdentifier != builtin.AuthServerResourceIdentifier {
		return "", false
	}
	if !slices.Contains(builtin.AuthServerPermissionIdentifiers(), permissionIdentifier) {
		return "", false
	}
	return builtInPermissionHelpKeyPrefix + strings.ReplaceAll(permissionIdentifier, "-", "_"), true
}

// BuiltInPermissionHelp returns the localized explanation for an exact built-in authserver
// permission pair in ctx's language, or "" when resourceIdentifier is not "authserver" or
// permissionIdentifier is not in builtin.AuthServerPermissionIdentifiers().
func BuiltInPermissionHelp(ctx context.Context, resourceIdentifier, permissionIdentifier string) string {
	key, ok := builtInPermissionHelpKey(resourceIdentifier, permissionIdentifier)
	if !ok {
		return ""
	}
	text := i18n.T(ctx, key)
	if text == key {
		return ""
	}
	return text
}
