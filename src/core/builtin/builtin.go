// Package builtin holds the built-in vocabulary both processes must agree on: the auth server's
// resource, the eighteen permissions on it that cannot be renamed or deleted, the seventeen of
// them that confer administrative authority, the five original standard administrator role
// defaults, and the admin console's client and session name. Each is stored data or wire format, a
// row the seeder writes, a scope a token carries or a session name both processes read, so its
// spelling is a contract between the two binaries rather than a choice either makes alone (#351,
// #442, #1117, #1126, #1163).
//
// Unlike the authserver resource and its built-in permissions, the five standard administrator
// roles are ordinary editable rows whose identifiers are not reserved. Existing installations
// store these exact role identifier and original description pairs (written on fresh setup and by
// migration 000106); fresh setup and the admin console share these definitions here while
// presentation stays in the console, and any future change to fresh defaults must preserve
// recognition of the original pairs (#1163 decision 8).
package builtin

import "slices"

const (
	AdminConsoleClientIdentifier = "admin-console-client"

	AuthServerResourceIdentifier = "authserver"

	ManageAccountPermissionIdentifier = "manage-account"
	ManagePermissionIdentifier        = "manage"

	// Granular admin API scopes
	AdminReadPermissionIdentifier      = "admin-read"
	ManageUsersPermissionIdentifier    = "manage-users"
	ManageClientsPermissionIdentifier  = "manage-clients"
	ManageSettingsPermissionIdentifier = "manage-settings"

	// BrowserSessionsPermissionIdentifier is what the admin console's bearer token
	// carries when it reaches its own browser sessions through the auth server. It is
	// deliberately not one of the manage-* scopes above: it permits reading and writing
	// admin console browser sessions and nothing else, so holding the admin console's
	// client secret does not drive the whole admin API (#266).
	BrowserSessionsPermissionIdentifier = "browser-sessions"

	// Narrower administrative permissions on authserver (#1126 decision 2). Each is
	// narrower than one of the five wide administrative permissions above.
	ReadUsersPermissionIdentifier            = "read-users"
	ReadClientsPermissionIdentifier          = "read-clients"
	ReadSettingsPermissionIdentifier         = "read-settings"
	ReadAuditLogPermissionIdentifier         = "read-audit-log"
	SupportUsersPermissionIdentifier         = "support-users"
	GrantPermissionsPermissionIdentifier     = "grant-permissions"
	ManageBrandingPermissionIdentifier       = "manage-branding"
	ManageLegalDocumentsPermissionIdentifier = "manage-legal-documents"
	ManageResourcesPermissionIdentifier      = "manage-resources"
	ManageKeysPermissionIdentifier           = "manage-keys"
	ManageRolesPermissionIdentifier          = "manage-roles"
)

// AuthServerPermissionIdentifiers lists the eighteen built-in permission identifiers on the
// "authserver" resource. These cannot be renamed or deleted.
//
// It returns a new slice on every call, so a caller that sorts or overwrites what it was handed
// cannot change which permissions the next caller treats as built in (#442).
func AuthServerPermissionIdentifiers() []string {
	return []string{
		ManageAccountPermissionIdentifier,
		ManagePermissionIdentifier,
		AdminReadPermissionIdentifier,
		ManageUsersPermissionIdentifier,
		ManageClientsPermissionIdentifier,
		ManageSettingsPermissionIdentifier,
		BrowserSessionsPermissionIdentifier,
		ReadUsersPermissionIdentifier,
		ReadClientsPermissionIdentifier,
		ReadSettingsPermissionIdentifier,
		ReadAuditLogPermissionIdentifier,
		SupportUsersPermissionIdentifier,
		GrantPermissionsPermissionIdentifier,
		ManageBrandingPermissionIdentifier,
		ManageLegalDocumentsPermissionIdentifier,
		ManageResourcesPermissionIdentifier,
		ManageKeysPermissionIdentifier,
		ManageRolesPermissionIdentifier,
	}
}

var administrativePermissionIdentifiers = []string{
	ManagePermissionIdentifier,
	AdminReadPermissionIdentifier,
	ManageUsersPermissionIdentifier,
	ManageClientsPermissionIdentifier,
	ManageSettingsPermissionIdentifier,
	BrowserSessionsPermissionIdentifier,
	ReadUsersPermissionIdentifier,
	ReadClientsPermissionIdentifier,
	ReadSettingsPermissionIdentifier,
	ReadAuditLogPermissionIdentifier,
	SupportUsersPermissionIdentifier,
	GrantPermissionsPermissionIdentifier,
	ManageBrandingPermissionIdentifier,
	ManageLegalDocumentsPermissionIdentifier,
	ManageResourcesPermissionIdentifier,
	ManageKeysPermissionIdentifier,
	ManageRolesPermissionIdentifier,
}

// AdministrativePermissionIdentifiers lists the seventeen permission identifiers on the
// "authserver" resource that confer administrative authority in Goiabada. A user, group or client
// holding any of them is an administrator, and a token carrying any of them as a scope is governed
// by the administrative scope rules. manage-account, which every user receives at creation, and
// custom permissions an operator added to the resource confer none and are not in it (#402
// decision 2, #499 decision 2, #1117 decision 13, #1126 decisions 3 and 5).
//
// It returns a new slice on every call, so a caller that sorts or overwrites what it was handed
// cannot change which permissions the next caller treats as administrative.
func AdministrativePermissionIdentifiers() []string {
	return slices.Clone(administrativePermissionIdentifiers)
}

// IsAdministrativePermission reports whether resourceIdentifier and permissionIdentifier name one
// of the administrative permissions on the "authserver" resource. It compares exactly: no
// surrounding space, no other case, and no permission of the same identifier on another resource.
func IsAdministrativePermission(resourceIdentifier, permissionIdentifier string) bool {
	return resourceIdentifier == AuthServerResourceIdentifier &&
		slices.Contains(administrativePermissionIdentifiers, permissionIdentifier)
}

// StandardAdministratorRole is one of the five original standard administrator role defaults
// written on fresh setup and by migration 000106 (#1126 decision 7, #1163 decision 8).
//
// Unlike the authserver resource and its built-in permissions, these roles are ordinary editable
// rows whose identifiers are not reserved. Existing installations store these exact RoleIdentifier
// and Description pairs, so future changes to fresh defaults must preserve recognition of the
// original pairs. How the admin console presents a recognized pair belongs to the console.
type StandardAdministratorRole struct {
	RoleIdentifier       string
	Description          string
	PermissionIdentifier string
}

var standardAdministratorRoles = []StandardAdministratorRole{
	{
		RoleIdentifier:       "authserver-administrator",
		Description:          "Holds " + AuthServerResourceIdentifier + ":" + ManagePermissionIdentifier,
		PermissionIdentifier: ManagePermissionIdentifier,
	},
	{
		RoleIdentifier:       "authserver-read-only-administrator",
		Description:          "Holds " + AuthServerResourceIdentifier + ":" + AdminReadPermissionIdentifier,
		PermissionIdentifier: AdminReadPermissionIdentifier,
	},
	{
		RoleIdentifier:       "authserver-user-administrator",
		Description:          "Holds " + AuthServerResourceIdentifier + ":" + ManageUsersPermissionIdentifier,
		PermissionIdentifier: ManageUsersPermissionIdentifier,
	},
	{
		RoleIdentifier:       "authserver-client-administrator",
		Description:          "Holds " + AuthServerResourceIdentifier + ":" + ManageClientsPermissionIdentifier,
		PermissionIdentifier: ManageClientsPermissionIdentifier,
	},
	{
		RoleIdentifier:       "authserver-settings-administrator",
		Description:          "Holds " + AuthServerResourceIdentifier + ":" + ManageSettingsPermissionIdentifier,
		PermissionIdentifier: ManageSettingsPermissionIdentifier,
	},
}

// StandardAdministratorRoles lists the five original standard administrator role defaults in
// seeding order: each role's identifier, original description, and authserver permission
// identifier (#1126 decision 7, #1163 decision 8).
//
// Fresh setup and the admin console share this list so their definitions cannot drift; presentation
// stays in the console. Because existing installations already store these exact identifier and
// description pairs (from fresh setup or migration 000106), any future change to fresh defaults
// must preserve recognition of these original pairs. Role identifiers remain editable and
// unreserved.
//
// It returns a new slice on every call, so a caller that sorts or overwrites what it was handed
// cannot change what the next caller reads.
func StandardAdministratorRoles() []StandardAdministratorRole {
	return slices.Clone(standardAdministratorRoles)
}
