package render

import (
	"context"
	"slices"
	"strings"

	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/i18n"
)

const (
	builtInPermissionHelpKeyPrefix = "adminconsole.admin_common.builtin_permission_help."
	builtInPermissionHelpLabelKey  = builtInPermissionHelpKeyPrefix + "label"
)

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

// BuiltInPermissionHelpPicker is the local presentation data embedded in the four editable
// permission picker pages so permission-list.js reuses the same exact-pair rule and localized
// explanations as the fixed Grant to user page (#1192 decision 1).
type BuiltInPermissionHelpPicker struct {
	Resource    string            `json:"resource"`
	Label       string            `json:"label"`
	Permissions map[string]string `json:"permissions"`
}

// BuiltInPermissionHelpData returns the localized help label and every built-in authserver
// permission explanation in ctx's language, populated through BuiltInPermissionHelp so both the
// fixed Grant to user page and the shared permission picker use the same single exact-pair rule.
func BuiltInPermissionHelpData(ctx context.Context) BuiltInPermissionHelpPicker {
	ids := builtin.AuthServerPermissionIdentifiers()
	perms := make(map[string]string, len(ids))
	for _, id := range ids {
		if text := BuiltInPermissionHelp(ctx, builtin.AuthServerResourceIdentifier, id); text != "" {
			perms[id] = text
		}
	}
	label := i18n.T(ctx, builtInPermissionHelpLabelKey)
	if label == builtInPermissionHelpLabelKey {
		label = ""
	}
	return BuiltInPermissionHelpPicker{
		Resource:    builtin.AuthServerResourceIdentifier,
		Label:       label,
		Permissions: perms,
	}
}
