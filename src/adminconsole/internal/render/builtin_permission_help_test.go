package render

import (
	"context"
	"strings"
	"testing"

	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestBuiltInPermissionHelp_CoversEveryBuiltInIdentifierInEveryCatalog exercises every identifier
// from builtin.AuthServerPermissionIdentifiers() against BuiltInPermissionHelp and the shared help
// label across every catalog returned by i18n.CatalogTags(), with no hardcoded locale list or
// language count (#1192).
func TestBuiltInPermissionHelp_CoversEveryBuiltInIdentifierInEveryCatalog(t *testing.T) {
	tags := i18n.CatalogTags()
	require.NotEmpty(t, tags)

	identifiers := builtin.AuthServerPermissionIdentifiers()
	require.Contains(t, identifiers, builtin.ManageAccountPermissionIdentifier)
	require.Contains(t, identifiers, builtin.BrowserSessionsPermissionIdentifier)

	const labelKey = "adminconsole.admin_common.builtin_permission_help.label"
	enCtx := i18n.WithPageLanguage(context.Background(), "en")
	enLabel := i18n.T(enCtx, labelKey)
	require.Equal(t, "What this permission allows", enLabel)

	enHelp := make(map[string]string, len(identifiers))
	for _, id := range identifiers {
		text := BuiltInPermissionHelp(enCtx, builtin.AuthServerResourceIdentifier, id)
		require.NotEmptyf(t, text, "en: missing built-in permission help for authserver:%s", id)
		require.Falsef(t, strings.HasPrefix(text, "adminconsole."), "en: raw catalog key leaked for authserver:%s: %q", id, text)
		enHelp[id] = text
	}

	for _, tag := range tags {
		t.Run(tag, func(t *testing.T) {
			ctx := i18n.WithPageLanguage(context.Background(), tag)

			label := i18n.T(ctx, labelKey)
			assert.NotEmptyf(t, label, "%s: missing help label", tag)
			assert.NotEqualf(t, labelKey, label, "%s: raw label key leaked", tag)
			if tag != "en" {
				assert.NotEqualf(t, enLabel, label, "%s: help label fell back to English", tag)
			}

			picker := BuiltInPermissionHelpData(ctx)
			assert.Equal(t, builtin.AuthServerResourceIdentifier, picker.Resource)
			assert.Equal(t, label, picker.Label)
			assert.Len(t, picker.Permissions, len(identifiers))

			for _, id := range identifiers {
				help := BuiltInPermissionHelp(ctx, builtin.AuthServerResourceIdentifier, id)
				assert.NotEmptyf(t, help, "%s: missing help for authserver:%s", tag, id)
				assert.Falsef(t, strings.HasPrefix(help, "adminconsole."), "%s: raw key leaked for authserver:%s: %q", tag, id, help)
				assert.Equalf(t, help, picker.Permissions[id], "%s: picker data mismatch for authserver:%s", tag, id)
				if tag != "en" {
					assert.NotEqualf(t, enHelp[id], help, "%s: help for authserver:%s fell back to English", tag, id)
				}
			}
		})
	}
}

func TestBuiltInPermissionHelp_ExactPairRuleRejectsNonBuiltIns(t *testing.T) {
	enCtx := i18n.WithPageLanguage(context.Background(), "en")

	for _, tc := range []struct {
		name       string
		resource   string
		permission string
	}{
		{"another resource with admin-read", "orders-api", "admin-read"},
		{"another resource with manage", "orders-api", "manage"},
		{"custom permission on authserver", "authserver", "custom-report"},
		{"wrong resource case", "AuthServer", "admin-read"},
		{"wrong permission case", "authserver", "Admin-Read"},
		{"all caps permission", "authserver", "MANAGE"},
		{"leading whitespace on resource", " authserver", "admin-read"},
		{"trailing whitespace on permission", "authserver", "admin-read "},
		{"empty resource", "", "admin-read"},
		{"empty permission", "authserver", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Empty(t, BuiltInPermissionHelp(enCtx, tc.resource, tc.permission))
		})
	}

	// admin-read must explicitly state that client secrets are excluded and no changes are authorized.
	adminReadHelp := BuiltInPermissionHelp(enCtx, builtin.AuthServerResourceIdentifier, builtin.AdminReadPermissionIdentifier)
	assert.Contains(t, strings.ToLower(adminReadHelp), "client secret")
	assert.Contains(t, strings.ToLower(adminReadHelp), "no changes")

	// manage-branding does not create/update/delete themes or assets: it manages brands, chooses a theme and uploads brand assets.
	manageBrandingHelp := BuiltInPermissionHelp(enCtx, builtin.AuthServerResourceIdentifier, builtin.ManageBrandingPermissionIdentifier)
	assert.Contains(t, strings.ToLower(manageBrandingHelp), "chooses a theme")
	assert.Contains(t, strings.ToLower(manageBrandingHelp), "uploads brand assets")
	assert.NotContains(t, strings.ToLower(manageBrandingHelp), "deletes brands, themes")

	// manage-clients must qualify client secret access for clients that introspect authserver.
	manageClientsHelp := BuiltInPermissionHelp(enCtx, builtin.AuthServerResourceIdentifier, builtin.ManageClientsPermissionIdentifier)
	assert.Contains(t, strings.ToLower(manageClientsHelp), "client secret")
	assert.Contains(t, strings.ToLower(manageClientsHelp), "authserver")

	// manage-users and grant-permissions must qualify groups with client members with authserver:manage-clients,
	// and grant-permissions must not imply group-to-group assignment.
	manageUsersHelp := BuiltInPermissionHelp(enCtx, builtin.AuthServerResourceIdentifier, builtin.ManageUsersPermissionIdentifier)
	assert.Contains(t, manageUsersHelp, "authserver:manage-clients")
	grantPermsHelp := BuiltInPermissionHelp(enCtx, builtin.AuthServerResourceIdentifier, builtin.GrantPermissionsPermissionIdentifier)
	assert.Contains(t, grantPermsHelp, "authserver:manage-clients")
	assert.NotContains(t, strings.ToLower(grantPermsHelp), "permissions, groups and roles on users and groups")

	// Non-administrative manage-account and console browser-sessions are both in the sole roster.
	assert.NotEmpty(t, BuiltInPermissionHelp(enCtx, builtin.AuthServerResourceIdentifier, builtin.ManageAccountPermissionIdentifier))
	assert.NotEmpty(t, BuiltInPermissionHelp(enCtx, builtin.AuthServerResourceIdentifier, builtin.BrowserSessionsPermissionIdentifier))

	fn, ok := templateFuncMap["BuiltInPermissionHelp"].(func(context.Context, string, string) string)
	require.True(t, ok, `templateFuncMap["BuiltInPermissionHelp"] must be func(context.Context, string, string) string`)
	assert.Equal(t, adminReadHelp, fn(enCtx, builtin.AuthServerResourceIdentifier, builtin.AdminReadPermissionIdentifier))

	dataFn, ok := templateFuncMap["BuiltInPermissionHelpData"].(func(context.Context) BuiltInPermissionHelpPicker)
	require.True(t, ok, `templateFuncMap["BuiltInPermissionHelpData"] must be func(context.Context) BuiltInPermissionHelpPicker`)
	pickerData := dataFn(enCtx)
	assert.Equal(t, builtin.AuthServerResourceIdentifier, pickerData.Resource)
	assert.Equal(t, "What this permission allows", pickerData.Label)
	assert.Len(t, pickerData.Permissions, len(builtin.AuthServerPermissionIdentifiers()))
	assert.Equal(t, adminReadHelp, pickerData.Permissions[builtin.AdminReadPermissionIdentifier])
}
