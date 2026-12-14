package builtin

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestIdentifiers pins every identifier to its spelling. Each is stored data or wire format: a
// scope a client asks for and a token carries, a row the seeder writes, or the name of a session
// both processes read, so a respelling would orphan what is already stored rather than fail.
func TestIdentifiers(t *testing.T) {
	assert.Equal(t, "authserver", AuthServerResourceIdentifier)
	assert.Equal(t, "manage-account", ManageAccountPermissionIdentifier)
	assert.Equal(t, "manage", ManagePermissionIdentifier)
	assert.Equal(t, "admin-read", AdminReadPermissionIdentifier)
	assert.Equal(t, "manage-users", ManageUsersPermissionIdentifier)
	assert.Equal(t, "manage-clients", ManageClientsPermissionIdentifier)
	assert.Equal(t, "manage-settings", ManageSettingsPermissionIdentifier)
	assert.Equal(t, "browser-sessions", BrowserSessionsPermissionIdentifier)
	assert.Equal(t, "read-users", ReadUsersPermissionIdentifier)
	assert.Equal(t, "read-clients", ReadClientsPermissionIdentifier)
	assert.Equal(t, "read-settings", ReadSettingsPermissionIdentifier)
	assert.Equal(t, "read-audit-log", ReadAuditLogPermissionIdentifier)
	assert.Equal(t, "support-users", SupportUsersPermissionIdentifier)
	assert.Equal(t, "grant-permissions", GrantPermissionsPermissionIdentifier)
	assert.Equal(t, "manage-branding", ManageBrandingPermissionIdentifier)
	assert.Equal(t, "manage-legal-documents", ManageLegalDocumentsPermissionIdentifier)
	assert.Equal(t, "manage-resources", ManageResourcesPermissionIdentifier)
	assert.Equal(t, "manage-keys", ManageKeysPermissionIdentifier)
	assert.Equal(t, "manage-roles", ManageRolesPermissionIdentifier)
	assert.Equal(t, "admin-console-client", AdminConsoleClientIdentifier)
	assert.Equal(t, "adminconsole", AdminConsoleSessionName)
}

// TestAuthServerPermissionIdentifiers pins the list to the eighteen built-in permissions on the
// authserver resource, in the order the seeder and the admin UI read them. userinfo left the list
// in #449: /userinfo gates on the openid scope, so nothing checks for that permission.
func TestAuthServerPermissionIdentifiers(t *testing.T) {
	assert.Equal(t, []string{
		"manage-account",
		"manage",
		"admin-read",
		"manage-users",
		"manage-clients",
		"manage-settings",
		"browser-sessions",
		"read-users",
		"read-clients",
		"read-settings",
		"read-audit-log",
		"support-users",
		"grant-permissions",
		"manage-branding",
		"manage-legal-documents",
		"manage-resources",
		"manage-keys",
		"manage-roles",
	}, AuthServerPermissionIdentifiers())
}

// TestAuthServerPermissionIdentifiers_MaxLength holds every built-in permission name on authserver
// to 22 characters (the length of manage-legal-documents). That keeps <name>-custom and
// <name>-custom-<row id>, for row ids of up to eight digits, within the 38-character identifier
// limit (#1126 decision 13).
func TestAuthServerPermissionIdentifiers_MaxLength(t *testing.T) {
	const maxBuiltInPermissionIdentifierLength = 22
	for _, id := range AuthServerPermissionIdentifiers() {
		assert.LessOrEqual(t, len(id), maxBuiltInPermissionIdentifierLength,
			"built-in permission %q exceeds %d characters", id, maxBuiltInPermissionIdentifierLength)
	}
}

// TestAuthServerPermissionIdentifiers_EachCallIsItsOwnCopy is why the list is a function rather
// than an exported slice: a caller that sorts, appends to or overwrites what it was handed cannot
// change which permissions the next caller treats as undeletable (#442).
func TestAuthServerPermissionIdentifiers_EachCallIsItsOwnCopy(t *testing.T) {
	first := AuthServerPermissionIdentifiers()
	require.Len(t, first, 18)
	first[0] = "overwritten"
	_ = append(first[:1], "appended")

	assert.Equal(t, "manage-account", AuthServerPermissionIdentifiers()[0])
	assert.Equal(t, "manage", AuthServerPermissionIdentifiers()[1])
}

// TestAdministrativePermissionIdentifiers pins the seventeen administrative permissions on the
// authserver resource to their exact spellings (#402 decision 2, #499 decision 2, #1117 decision
// 13, #1126 decisions 2, 3 and 5).
func TestAdministrativePermissionIdentifiers(t *testing.T) {
	assert.Equal(t, []string{
		"manage",
		"admin-read",
		"manage-users",
		"manage-clients",
		"manage-settings",
		"browser-sessions",
		"read-users",
		"read-clients",
		"read-settings",
		"read-audit-log",
		"support-users",
		"grant-permissions",
		"manage-branding",
		"manage-legal-documents",
		"manage-resources",
		"manage-keys",
		"manage-roles",
	}, AdministrativePermissionIdentifiers())
}

// TestAdministrativePermissionIdentifiers_EachCallIsItsOwnCopy is why the list is a function rather
// than an exported slice: a caller that sorts, appends to or overwrites what it was handed cannot
// change which permissions the next caller treats as administrative.
func TestAdministrativePermissionIdentifiers_EachCallIsItsOwnCopy(t *testing.T) {
	first := AdministrativePermissionIdentifiers()
	require.Len(t, first, 17)
	first[0] = "overwritten"
	_ = append(first[:1], "appended")

	second := AdministrativePermissionIdentifiers()
	assert.Equal(t, "manage", second[0])
	assert.Equal(t, "admin-read", second[1])
	assert.True(t, IsAdministrativePermission("authserver", "manage"))
	assert.False(t, IsAdministrativePermission("authserver", "overwritten"))
}

// TestAdministrativePermissionIdentifiers_EveryOneIsBuiltIn keeps the administrative set a strict
// subset of the built-in authserver permissions, excluding manage-account.
func TestAdministrativePermissionIdentifiers_EveryOneIsBuiltIn(t *testing.T) {
	builtIn := AuthServerPermissionIdentifiers()
	admin := AdministrativePermissionIdentifiers()
	require.NotEmpty(t, admin)
	for _, id := range admin {
		assert.Contains(t, builtIn, id)
	}
	assert.NotContains(t, admin, "manage-account")
}

func TestIsAdministrativePermission(t *testing.T) {
	adminIDs := []string{
		"manage",
		"admin-read",
		"manage-users",
		"manage-clients",
		"manage-settings",
		"browser-sessions",
		"read-users",
		"read-clients",
		"read-settings",
		"read-audit-log",
		"support-users",
		"grant-permissions",
		"manage-branding",
		"manage-legal-documents",
		"manage-resources",
		"manage-keys",
		"manage-roles",
	}
	for _, id := range adminIDs {
		assert.True(t, IsAdministrativePermission("authserver", id), "authserver:%s", id)
		assert.False(t, IsAdministrativePermission("other", id), "other:%s", id)
	}

	for _, tc := range []struct {
		resource   string
		permission string
	}{
		{"authserver", "manage-account"},
		{"authserver", "custom-report"},
		{"Authserver", "manage"},
		{"authserver", "Manage"},
		{"authserver", "manage "},
		{" authserver", "manage"},
		{"authserver", "authserver:manage"},
		{"", "manage"},
		{"authserver", ""},
		{"", ""},
	} {
		assert.False(t, IsAdministrativePermission(tc.resource, tc.permission),
			"%q:%q", tc.resource, tc.permission)
	}
}

// TestStandardAdministratorRoles_EachCallIsItsOwnCopy is why the list is a function rather than an
// exported slice: a caller that sorts, appends to or overwrites what it was handed cannot change
// what fresh setup or the admin console reads next (#1163 decision 8).
func TestStandardAdministratorRoles_EachCallIsItsOwnCopy(t *testing.T) {
	first := StandardAdministratorRoles()
	require.Len(t, first, 5)
	first[0] = StandardAdministratorRole{
		RoleIdentifier:       "overwritten-role",
		Description:          "overwritten description",
		PermissionIdentifier: "overwritten-permission",
	}
	_ = append(first[:1], StandardAdministratorRole{
		RoleIdentifier:       "appended-role",
		Description:          "appended description",
		PermissionIdentifier: "appended-permission",
	})

	second := StandardAdministratorRoles()
	require.Len(t, second, 5)
	assert.Equal(t, StandardAdministratorRole{
		RoleIdentifier:       "authserver-administrator",
		Description:          "Holds authserver:manage",
		PermissionIdentifier: "manage",
	}, second[0])
	assert.Equal(t, StandardAdministratorRole{
		RoleIdentifier:       "authserver-read-only-administrator",
		Description:          "Holds authserver:admin-read",
		PermissionIdentifier: "admin-read",
	}, second[1])
}
