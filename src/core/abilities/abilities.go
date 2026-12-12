// Package abilities holds the single table of administrative abilities and the authserver scope
// sets that grant each one. Both the auth server's Admin API route gates and (from #1127) the
// admin console's pages and controls read this table so route gates and UI checks cannot drift
// apart (#1131).
package abilities

import (
	"slices"
	"strings"

	"github.com/leodip/goiabada/core/builtin"
)

// Ability names one administrative capability at the Admin API. Its string value is a code
// identifier and never appears in tokens, Admin API responses, or user-facing text.
type Ability string

// String returns the ability's code identifier.
func (a Ability) String() string {
	return string(a)
}

const (
	UsersFind              Ability = "users.find"
	UsersSessionsRead      Ability = "users.sessions.read"
	UsersRecordsRead       Ability = "users.records.read"
	UsersAccessRead        Ability = "users.access.read"
	UsersSupport           Ability = "users.support"
	UsersAccessWrite       Ability = "users.access.write"
	UsersWrite             Ability = "users.write"
	UsersExport            Ability = "users.export"
	GroupsRead             Ability = "groups.read"
	GroupsHoldingsRead     Ability = "groups.holdings.read"
	GroupsAttributesRead   Ability = "groups.attributes.read"
	GroupsAccessWrite      Ability = "groups.access.write"
	GroupsWrite            Ability = "groups.write"
	RolesRead              Ability = "roles.read"
	RolesWrite             Ability = "roles.write"
	RolesReachRead         Ability = "roles.reach.read"
	RolesHoldersRead       Ability = "roles.holders.read"
	ResourcesRead          Ability = "resources.read"
	ResourcesWrite         Ability = "resources.write"
	PermissionsHoldersRead Ability = "permissions.holders.read"
	LegalDocumentsRead     Ability = "legal-documents.read"
	LegalDocumentsWrite    Ability = "legal-documents.write"
	ClientsRead            Ability = "clients.read"
	ClientsWrite           Ability = "clients.write"
	ClientsSecret          Ability = "clients.secret"
	SettingsRead           Ability = "settings.read"
	SettingsWrite          Ability = "settings.write"
	NewUserDefaultsWrite   Ability = "new-user-defaults.write"
	BrandsRead             Ability = "brands.read"
	BrandsWrite            Ability = "brands.write"
	KeysRead               Ability = "keys.read"
	KeysWrite              Ability = "keys.write"
	AuditLogSettingsRead   Ability = "audit-log.settings.read"
	AuditLogRead           Ability = "audit-log.read"
	ReferenceRead          Ability = "reference.read"
	LookupPermissions      Ability = "lookup.permissions"
	LookupClients          Ability = "lookup.clients"
	LookupBrands           Ability = "lookup.brands"
	LookupGroups           Ability = "lookup.groups"
	FullAdministrator      Ability = "full-administrator"
)

func authServerScope(perm string) string {
	return builtin.AuthServerResourceIdentifier + ":" + perm
}

var (
	scopeManage               = authServerScope(builtin.ManagePermissionIdentifier)
	scopeAdminRead            = authServerScope(builtin.AdminReadPermissionIdentifier)
	scopeManageUsers          = authServerScope(builtin.ManageUsersPermissionIdentifier)
	scopeManageClients        = authServerScope(builtin.ManageClientsPermissionIdentifier)
	scopeManageSettings       = authServerScope(builtin.ManageSettingsPermissionIdentifier)
	scopeReadUsers            = authServerScope(builtin.ReadUsersPermissionIdentifier)
	scopeReadClients          = authServerScope(builtin.ReadClientsPermissionIdentifier)
	scopeReadSettings         = authServerScope(builtin.ReadSettingsPermissionIdentifier)
	scopeReadAuditLog         = authServerScope(builtin.ReadAuditLogPermissionIdentifier)
	scopeSupportUsers         = authServerScope(builtin.SupportUsersPermissionIdentifier)
	scopeGrantPermissions     = authServerScope(builtin.GrantPermissionsPermissionIdentifier)
	scopeManageBranding       = authServerScope(builtin.ManageBrandingPermissionIdentifier)
	scopeManageLegalDocuments = authServerScope(builtin.ManageLegalDocumentsPermissionIdentifier)
	scopeManageResources      = authServerScope(builtin.ManageResourcesPermissionIdentifier)
	scopeManageKeys           = authServerScope(builtin.ManageKeysPermissionIdentifier)
	scopeManageRoles          = authServerScope(builtin.ManageRolesPermissionIdentifier)

	// adminAPIScopes holds the sixteen authserver scopes that open the Admin API: the five wide
	// administrative scopes first in core/builtin's order, followed by the eleven narrow scopes in
	// its order (#1131 decision 11). manage-account and browser-sessions are excluded.
	adminAPIScopes = []string{
		scopeManage,
		scopeAdminRead,
		scopeManageUsers,
		scopeManageClients,
		scopeManageSettings,
		scopeReadUsers,
		scopeReadClients,
		scopeReadSettings,
		scopeReadAuditLog,
		scopeSupportUsers,
		scopeGrantPermissions,
		scopeManageBranding,
		scopeManageLegalDocuments,
		scopeManageResources,
		scopeManageKeys,
		scopeManageRoles,
	}

	// abilityScopeSets maps each declared ability to its disjunctive normal form of scope
	// requirements: a token satisfies an ability when it carries every scope in at least one
	// inner slice (OR over outer slices, AND within each inner slice).
	abilityScopeSets = map[Ability][][]string{
		UsersFind: {
			{scopeAdminRead},
			{scopeManageUsers},
			{scopeManage},
			{scopeReadUsers},
			{scopeSupportUsers},
			{scopeGrantPermissions},
		},
		UsersSessionsRead: {
			{scopeAdminRead},
			{scopeManageUsers},
			{scopeManage},
			{scopeReadUsers},
			{scopeSupportUsers},
		},
		UsersRecordsRead: {
			{scopeAdminRead},
			{scopeManageUsers},
			{scopeManage},
			{scopeReadUsers},
		},
		UsersAccessRead: {
			{scopeAdminRead},
			{scopeManageUsers},
			{scopeManage},
			{scopeReadUsers},
			{scopeGrantPermissions},
		},
		UsersSupport: {
			{scopeManageUsers},
			{scopeManage},
			{scopeSupportUsers},
		},
		UsersAccessWrite: {
			{scopeManageUsers},
			{scopeManage},
			{scopeGrantPermissions},
		},
		UsersWrite: {
			{scopeManageUsers},
			{scopeManage},
		},
		UsersExport: {
			{scopeAdminRead},
			{scopeManage},
			{scopeManageUsers, scopeManageSettings},
			{scopeManageUsers, scopeReadAuditLog},
			{scopeReadUsers, scopeManageSettings},
			{scopeReadUsers, scopeReadAuditLog},
		},
		GroupsRead: {
			{scopeAdminRead},
			{scopeManageUsers},
			{scopeManage},
			{scopeReadUsers},
			{scopeGrantPermissions},
		},
		GroupsHoldingsRead: {
			{scopeAdminRead},
			{scopeManageUsers},
			{scopeManageClients},
			{scopeManage},
			{scopeReadUsers},
			{scopeReadClients},
			{scopeGrantPermissions},
		},
		GroupsAttributesRead: {
			{scopeAdminRead},
			{scopeManageUsers},
			{scopeManage},
			{scopeReadUsers},
		},
		GroupsAccessWrite: {
			{scopeManageUsers},
			{scopeManage},
			{scopeGrantPermissions},
		},
		GroupsWrite: {
			{scopeManageUsers},
			{scopeManage},
		},
		RolesRead: {
			{scopeAdminRead},
			{scopeManageUsers},
			{scopeManageClients},
			{scopeManage},
			{scopeReadUsers},
			{scopeReadClients},
			{scopeGrantPermissions},
			{scopeManageRoles},
		},
		RolesWrite: {
			{scopeManage},
			{scopeManageUsers, scopeManageClients},
			{scopeManageRoles},
		},
		RolesReachRead: {
			{scopeManage},
		},
		RolesHoldersRead: {
			{scopeAdminRead},
			{scopeManageUsers},
			{scopeManageClients},
			{scopeManage},
			{scopeReadUsers},
			{scopeReadClients},
			{scopeGrantPermissions},
		},
		ResourcesRead: {
			{scopeAdminRead},
			{scopeManageSettings},
			{scopeManage},
			{scopeReadSettings},
			{scopeManageResources},
		},
		ResourcesWrite: {
			{scopeManageSettings},
			{scopeManage},
			{scopeManageResources},
		},
		PermissionsHoldersRead: {
			{scopeAdminRead},
			{scopeManage},
			{scopeManageSettings, scopeManageUsers},
			{scopeManageSettings, scopeReadUsers},
			{scopeManageSettings, scopeGrantPermissions},
			{scopeManageSettings, scopeManageClients},
			{scopeManageSettings, scopeReadClients},
			{scopeReadSettings, scopeManageUsers},
			{scopeReadSettings, scopeReadUsers},
			{scopeReadSettings, scopeGrantPermissions},
			{scopeReadSettings, scopeManageClients},
			{scopeReadSettings, scopeReadClients},
			{scopeManageResources, scopeManageUsers},
			{scopeManageResources, scopeReadUsers},
			{scopeManageResources, scopeGrantPermissions},
			{scopeManageResources, scopeManageClients},
			{scopeManageResources, scopeReadClients},
		},
		LegalDocumentsRead: {
			{scopeAdminRead},
			{scopeManageSettings},
			{scopeManage},
			{scopeReadSettings},
			{scopeManageLegalDocuments},
		},
		LegalDocumentsWrite: {
			{scopeManageSettings},
			{scopeManage},
			{scopeManageLegalDocuments},
		},
		ClientsRead: {
			{scopeAdminRead},
			{scopeManageClients},
			{scopeManage},
			{scopeReadClients},
		},
		ClientsWrite: {
			{scopeManageClients},
			{scopeManage},
		},
		ClientsSecret: {
			{scopeManageClients},
			{scopeManage},
		},
		SettingsRead: {
			{scopeAdminRead},
			{scopeManageSettings},
			{scopeManage},
			{scopeReadSettings},
		},
		SettingsWrite: {
			{scopeManageSettings},
			{scopeManage},
		},
		NewUserDefaultsWrite: {
			{scopeManage},
			{scopeManageSettings, scopeManageUsers},
			{scopeManageSettings, scopeGrantPermissions},
		},
		BrandsRead: {
			{scopeAdminRead},
			{scopeManageSettings},
			{scopeManage},
			{scopeReadSettings},
			{scopeManageBranding},
		},
		BrandsWrite: {
			{scopeManageSettings},
			{scopeManage},
			{scopeManageBranding},
		},
		KeysRead: {
			{scopeAdminRead},
			{scopeManageSettings},
			{scopeManage},
			{scopeReadSettings},
			{scopeManageKeys},
		},
		KeysWrite: {
			{scopeManageSettings},
			{scopeManage},
			{scopeManageKeys},
		},
		AuditLogSettingsRead: {
			{scopeAdminRead},
			{scopeManageSettings},
			{scopeManage},
			{scopeReadSettings},
			{scopeReadAuditLog},
		},
		AuditLogRead: {
			{scopeAdminRead},
			{scopeManageSettings},
			{scopeManage},
			{scopeReadAuditLog},
		},
		ReferenceRead: {
			{scopeManage},
			{scopeAdminRead},
			{scopeManageUsers},
			{scopeManageClients},
			{scopeManageSettings},
			{scopeReadUsers},
			{scopeReadClients},
			{scopeReadSettings},
			{scopeReadAuditLog},
			{scopeSupportUsers},
			{scopeGrantPermissions},
			{scopeManageBranding},
			{scopeManageLegalDocuments},
			{scopeManageResources},
			{scopeManageKeys},
			{scopeManageRoles},
		},
		LookupPermissions: {
			{scopeManageUsers},
			{scopeGrantPermissions},
			{scopeManageClients},
			{scopeManageRoles},
			{scopeManage},
		},
		LookupClients: {
			{scopeAdminRead},
			{scopeManageSettings},
			{scopeReadSettings},
			{scopeManageLegalDocuments},
			{scopeManageClients},
			{scopeReadClients},
			{scopeManageRoles},
			{scopeManage},
		},
		LookupBrands: {
			{scopeAdminRead},
			{scopeManageClients},
			{scopeReadClients},
			{scopeManage},
		},
		LookupGroups: {
			{scopeAdminRead},
			{scopeManageUsers},
			{scopeManageClients},
			{scopeManage},
			{scopeReadUsers},
			{scopeGrantPermissions},
		},
		FullAdministrator: {
			{scopeManage},
		},
	}
)

// ScopeSets returns a fresh copy of the authserver scope sets that grant ability, or nil when
// ability is not declared. One inner set suffices, and every scope within a set is required
// together.
//
// Both the outer slice and every inner slice are cloned on each call so a caller that mutates
// the result cannot alter the shared table.
func ScopeSets(ability Ability) [][]string {
	sets, ok := abilityScopeSets[ability]
	if !ok {
		return nil
	}
	copied := make([][]string, len(sets))
	for i, set := range sets {
		copied[i] = slices.Clone(set)
	}
	return copied
}

// IsValid reports whether ability is declared in the abilities table.
func IsValid(ability Ability) bool {
	_, ok := abilityScopeSets[ability]
	return ok
}

// AdminAPIScopes returns a fresh copy of the sixteen authserver scopes that open the Admin API:
// the five wide administrative scopes first in core/builtin's order, followed by the eleven narrow
// administrative scopes in its order (#1131 decision 11). manage-account and browser-sessions are
// excluded.
func AdminAPIScopes() []string {
	return slices.Clone(adminAPIScopes)
}

// Set is the set of administrative abilities satisfied by a granted OAuth scope string. Its zero
// value holds no abilities (#1127 decision 5).
type Set struct {
	held map[Ability]bool
}

// FromScope evaluates every declared ability in core/abilities against a space-delimited OAuth
// scope string (RFC 6749 section 3.3). An ability is held when every scope of at least one of its
// scope sets is present verbatim in scope; empty tokens (such as from doubled spaces) match
// nothing.
func FromScope(scope string) Set {
	if scope == "" {
		return Set{}
	}
	granted := map[string]bool{}
	for _, token := range strings.Split(scope, " ") {
		if token != "" {
			granted[token] = true
		}
	}
	if len(granted) == 0 {
		return Set{}
	}
	hasScope := func(s string) bool { return granted[s] }
	var held map[Ability]bool
	for ability, sets := range abilityScopeSets {
		if scopeSetsSatisfied(sets, hasScope) {
			if held == nil {
				held = make(map[Ability]bool)
			}
			held[ability] = true
		}
	}
	return Set{held: held}
}

// SatisfiedBy reports whether ability is satisfied by hasScope: every scope of at least one of
// ability's scope sets returns true from hasScope. An unknown ability is never satisfied.
func SatisfiedBy(ability Ability, hasScope func(string) bool) bool {
	sets, ok := abilityScopeSets[ability]
	if !ok || hasScope == nil {
		return false
	}
	return scopeSetsSatisfied(sets, hasScope)
}

func scopeSetsSatisfied(sets [][]string, hasScope func(string) bool) bool {
	for _, set := range sets {
		if len(set) == 0 {
			continue
		}
		all := true
		for _, scope := range set {
			if !hasScope(scope) {
				all = false
				break
			}
		}
		if all {
			return true
		}
	}
	return false
}

// Has reports whether s holds ability. Unknown abilities always return false.
func (s Set) Has(ability Ability) bool {
	return s.held[ability]
}

// HasAll reports whether s holds every ability in required.
func (s Set) HasAll(required ...Ability) bool {
	for _, a := range required {
		if !s.held[a] {
			return false
		}
	}
	return true
}

// HasAny reports whether s holds at least one ability in anyOf.
func (s Set) HasAny(anyOf ...Ability) bool {
	for _, a := range anyOf {
		if s.held[a] {
			return true
		}
	}
	return false
}

// Empty reports whether s holds no abilities.
func (s Set) Empty() bool {
	return len(s.held) == 0
}
