package abilities

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestFullAdministrator pins full-administrator to authserver:manage alone. It has no Admin API
// route of its own, so the route table does not guard it (#1131).
func TestFullAdministrator(t *testing.T) {
	t.Parallel()

	assert.True(t, IsValid(FullAdministrator))
	assert.Equal(t, "full-administrator", FullAdministrator.String())
	assert.Equal(t, [][]string{{"authserver:manage"}}, ScopeSets(FullAdministrator))
}

// TestScopeSets_EachCallIsItsOwnCopy verifies that mutating a returned outer slice or any inner
// scope set does not change what subsequent callers observe.
func TestScopeSets_EachCallIsItsOwnCopy(t *testing.T) {
	t.Parallel()

	first := ScopeSets(FullAdministrator)
	require.Len(t, first, 1)
	require.Len(t, first[0], 1)

	first[0][0] = "overwritten"
	first[0] = append(first[0], "extra")
	_ = append(first, []string{"another"})

	assert.Equal(t, [][]string{{"authserver:manage"}}, ScopeSets(FullAdministrator))
}

// TestScopeSets_UnknownAbility verifies that undeclared and empty abilities are rejected.
func TestScopeSets_UnknownAbility(t *testing.T) {
	t.Parallel()

	for _, ability := range []Ability{"", "unknown.ability", "users.find ", "USERS.FIND"} {
		assert.False(t, IsValid(ability), "ability %q must not be valid", ability)
		assert.Nil(t, ScopeSets(ability), "ability %q must have no scope sets", ability)
	}
}

// TestAdminAPIScopes pins the sixteen scopes that open the Admin API in order (five wide in
// core/builtin's order, then eleven narrow in its order), verifies each call returns a fresh copy,
// and confirms manage-account and browser-sessions are absent (#1131 decision 11).
func TestAdminAPIScopes(t *testing.T) {
	t.Parallel()

	want := []string{
		"authserver:manage",
		"authserver:admin-read",
		"authserver:manage-users",
		"authserver:manage-clients",
		"authserver:manage-settings",
		"authserver:read-users",
		"authserver:read-clients",
		"authserver:read-settings",
		"authserver:read-audit-log",
		"authserver:support-users",
		"authserver:grant-permissions",
		"authserver:manage-branding",
		"authserver:manage-legal-documents",
		"authserver:manage-resources",
		"authserver:manage-keys",
		"authserver:manage-roles",
	}

	got := AdminAPIScopes()
	require.Equal(t, want, got)
	assert.NotContains(t, got, "authserver:manage-account")
	assert.NotContains(t, got, "authserver:browser-sessions")

	// Mutating the returned slice must not affect subsequent calls.
	got[0] = "overwritten"
	_ = append(got, "extra")
	assert.Equal(t, want, AdminAPIScopes())
}

// TestFromScope_SingleAndCombinedScopeSets pins both shapes of ability satisfaction: a single
// scope satisfying one alternative, and a pair of scopes required together (as for users.export
// and roles.write), with exact case-sensitive matching per RFC 6749 section 3.3 (#1127 decision 5).
func TestFromScope_SingleAndCombinedScopeSets(t *testing.T) {
	t.Parallel()

	t.Run("non-administrative scopes hold no abilities", func(t *testing.T) {
		for _, scope := range []string{
			"",
			"   ",
			"openid email profile authserver:manage-account",
			"openid authserver:browser-sessions",
			"authserver:MANAGE",
		} {
			held := FromScope(scope)
			assert.True(t, held.Empty(), "scope %q must hold no abilities", scope)
			assert.False(t, held.Has(ReferenceRead), "scope %q must not hold reference.read", scope)
			assert.False(t, held.Has(FullAdministrator), "scope %q must not hold full-administrator", scope)
		}
	})

	t.Run("support-users holds its exact set", func(t *testing.T) {
		held := FromScope("openid  authserver:support-users  authserver:manage-account")
		assert.False(t, held.Empty())
		assert.True(t, held.Has(UsersFind))
		assert.True(t, held.Has(UsersSessionsRead))
		assert.True(t, held.Has(UsersSupport))
		assert.True(t, held.Has(ReferenceRead))
		assert.False(t, held.Has(UsersWrite))
		assert.False(t, held.Has(UsersRecordsRead))
		assert.False(t, held.Has(UsersAccessRead))
		assert.False(t, held.Has(UsersExport))
		assert.False(t, held.Has(FullAdministrator))
		assert.True(t, held.HasAll(UsersFind, UsersSupport))
		assert.False(t, held.HasAll(UsersFind, UsersWrite))
		assert.True(t, held.HasAny(UsersWrite, UsersSupport))
		assert.False(t, held.HasAny(UsersWrite, FullAdministrator))
	})

	t.Run("users.export requires both scopes in a pair or a single-scope alternative", func(t *testing.T) {
		assert.False(t, FromScope("authserver:manage-users").Has(UsersExport))
		assert.False(t, FromScope("authserver:read-audit-log").Has(UsersExport))
		assert.True(t, FromScope("authserver:manage-users authserver:read-audit-log").Has(UsersExport))
		assert.True(t, FromScope("authserver:read-users authserver:manage-settings").Has(UsersExport))
		assert.True(t, FromScope("authserver:admin-read").Has(UsersExport))
		assert.True(t, FromScope("authserver:manage").Has(UsersExport))
	})

	t.Run("roles.write requires manage-users and manage-clients together, manage-roles, or manage", func(t *testing.T) {
		assert.False(t, FromScope("authserver:manage-users").Has(RolesWrite))
		assert.False(t, FromScope("authserver:manage-clients").Has(RolesWrite))
		assert.True(t, FromScope("authserver:manage-users authserver:manage-clients").Has(RolesWrite))
		assert.True(t, FromScope("authserver:manage-roles").Has(RolesWrite))
		assert.True(t, FromScope("authserver:manage").Has(RolesWrite))
	})

	t.Run("lookup.clients includes manage-roles alongside previous callers without opening full client access", func(t *testing.T) {
		for _, scope := range []string{
			"authserver:admin-read",
			"authserver:manage-settings",
			"authserver:read-settings",
			"authserver:manage-legal-documents",
			"authserver:manage-clients",
			"authserver:read-clients",
			"authserver:manage-roles",
			"authserver:manage",
			"authserver:manage-users authserver:manage-clients",
		} {
			assert.True(t, FromScope(scope).Has(LookupClients), "scope %q must hold lookup.clients", scope)
		}
		for _, scope := range []string{
			"authserver:manage-users",
			"authserver:read-users",
			"authserver:grant-permissions",
			"authserver:manage-branding",
		} {
			assert.False(t, FromScope(scope).Has(LookupClients), "scope %q must not hold lookup.clients", scope)
		}

		manageRoles := FromScope("authserver:manage-roles")
		assert.True(t, manageRoles.Has(LookupClients))
		assert.False(t, manageRoles.Has(ClientsRead))
		assert.False(t, manageRoles.Has(ClientsWrite))
		assert.False(t, manageRoles.Has(ClientsSecret))
	})

	t.Run("lookup.groups and groups.holdings.read open limited group discovery and previews without widening groups.read", func(t *testing.T) {
		assert.Equal(t, "lookup.groups", LookupGroups.String())
		assert.Equal(t, "groups.holdings.read", GroupsHoldingsRead.String())
		require.True(t, IsValid(LookupGroups), "lookup.groups must be a declared ability")
		require.True(t, IsValid(GroupsHoldingsRead), "groups.holdings.read must be a declared ability")

		// Everyone with groups.read plus manage-clients holds lookup.groups; read-clients alone does not.
		for _, scope := range []string{
			"authserver:admin-read",
			"authserver:manage-users",
			"authserver:manage-clients",
			"authserver:manage",
			"authserver:read-users",
			"authserver:grant-permissions",
		} {
			assert.True(t, FromScope(scope).Has(LookupGroups), "scope %q must hold lookup.groups", scope)
			assert.True(t, FromScope(scope).Has(GroupsHoldingsRead), "scope %q must hold groups.holdings.read", scope)
		}

		// read-clients holds groups.holdings.read, but not lookup.groups or groups.read.
		readClients := FromScope("authserver:read-clients")
		assert.True(t, readClients.Has(GroupsHoldingsRead))
		assert.False(t, readClients.Has(LookupGroups))
		assert.False(t, readClients.Has(GroupsRead))
		assert.False(t, readClients.Has(GroupsAttributesRead))

		// manage-clients holds both limited abilities without opening full group reads.
		manageClients := FromScope("authserver:manage-clients")
		assert.True(t, manageClients.Has(LookupGroups))
		assert.True(t, manageClients.Has(GroupsHoldingsRead))
		assert.False(t, manageClients.Has(GroupsRead))
		assert.False(t, manageClients.Has(GroupsAttributesRead))

		// Unrelated scopes hold neither ability.
		for _, scope := range []string{
			"authserver:manage-settings",
			"authserver:read-settings",
			"authserver:read-audit-log",
			"authserver:support-users",
			"authserver:manage-branding",
			"authserver:manage-legal-documents",
			"authserver:manage-resources",
			"authserver:manage-keys",
			"authserver:manage-roles",
		} {
			assert.False(t, FromScope(scope).Has(LookupGroups), "scope %q must not hold lookup.groups", scope)
			assert.False(t, FromScope(scope).Has(GroupsHoldingsRead), "scope %q must not hold groups.holdings.read", scope)
		}
	})

	t.Run("roles.holders.read requires roles.read and at least one of users.access.read or clients.read", func(t *testing.T) {
		assert.Equal(t, "roles.holders.read", RolesHoldersRead.String())
		require.True(t, IsValid(RolesHoldersRead), "roles.holders.read must be a declared ability")

		for _, scope := range []string{
			"authserver:admin-read",
			"authserver:manage-users",
			"authserver:manage-clients",
			"authserver:manage",
			"authserver:read-users",
			"authserver:read-clients",
			"authserver:grant-permissions",
		} {
			assert.True(t, FromScope(scope).Has(RolesHoldersRead), "scope %q must hold roles.holders.read", scope)
		}

		for _, scope := range []string{
			"authserver:manage-roles",
			"authserver:support-users",
			"authserver:manage-settings",
			"authserver:read-settings",
			"authserver:read-audit-log",
			"authserver:manage-branding",
			"authserver:manage-legal-documents",
			"authserver:manage-resources",
			"authserver:manage-keys",
			"authserver:manage-account",
			"authserver:browser-sessions",
		} {
			assert.False(t, FromScope(scope).Has(RolesHoldersRead), "scope %q must not hold roles.holders.read", scope)
		}
	})

	t.Run("permissions.holders.read requires resources.read and at least one of users.access.read or clients.read", func(t *testing.T) {
		assert.Equal(t, "permissions.holders.read", PermissionsHoldersRead.String())
		require.True(t, IsValid(PermissionsHoldersRead), "permissions.holders.read must be a declared ability")

		// Only manage and admin-read suffice alone.
		for _, scope := range []string{
			"authserver:manage",
			"authserver:admin-read",
		} {
			assert.True(t, FromScope(scope).Has(PermissionsHoldersRead), "scope %q must hold permissions.holders.read", scope)
		}
		for _, scope := range []string{
			"authserver:manage-users",
			"authserver:manage-clients",
			"authserver:manage-settings",
			"authserver:read-users",
			"authserver:read-clients",
			"authserver:read-settings",
			"authserver:read-audit-log",
			"authserver:support-users",
			"authserver:grant-permissions",
			"authserver:manage-branding",
			"authserver:manage-legal-documents",
			"authserver:manage-resources",
			"authserver:manage-keys",
			"authserver:manage-roles",
			"authserver:manage-account",
			"authserver:browser-sessions",
		} {
			assert.False(t, FromScope(scope).Has(PermissionsHoldersRead), "scope %q alone must not hold permissions.holders.read", scope)
		}

		// Each resources.read narrow/area scope paired with each users.access.read or clients.read scope opens it.
		resourceScopes := []string{
			"authserver:manage-settings",
			"authserver:read-settings",
			"authserver:manage-resources",
		}
		holderScopes := []string{
			"authserver:manage-users",
			"authserver:read-users",
			"authserver:grant-permissions",
			"authserver:manage-clients",
			"authserver:read-clients",
		}
		for _, res := range resourceScopes {
			for _, holder := range holderScopes {
				pair := res + " " + holder
				assert.True(t, FromScope(pair).Has(PermissionsHoldersRead), "pair %q must hold permissions.holders.read", pair)
			}
			// Non-qualifying holder scopes (support-users, manage-roles) do not open it.
			assert.False(t, FromScope(res+" authserver:support-users").Has(PermissionsHoldersRead))
			assert.False(t, FromScope(res+" authserver:manage-roles").Has(PermissionsHoldersRead))
		}
	})

	t.Run("new-user-defaults.write requires manage or manage-settings paired with manage-users or grant-permissions", func(t *testing.T) {
		assert.Equal(t, "new-user-defaults.write", NewUserDefaultsWrite.String())
		require.True(t, IsValid(NewUserDefaultsWrite), "new-user-defaults.write must be a declared ability")

		for _, scope := range []string{
			"authserver:manage",
			"authserver:manage-settings authserver:manage-users",
			"authserver:manage-settings authserver:grant-permissions",
		} {
			assert.True(t, FromScope(scope).Has(NewUserDefaultsWrite), "scope %q must hold new-user-defaults.write", scope)
		}

		for _, scope := range []string{
			"authserver:admin-read",
			"authserver:read-settings",
			"authserver:manage-settings",
			"authserver:manage-users",
			"authserver:grant-permissions",
			"authserver:read-users",
			"authserver:manage-roles",
			"authserver:manage-clients",
			"authserver:manage-account",
			"authserver:browser-sessions",
			"authserver:read-settings authserver:manage-users",
			"authserver:read-settings authserver:grant-permissions",
			"authserver:manage-settings authserver:read-users",
			"authserver:manage-settings authserver:manage-roles",
			"authserver:manage-settings authserver:manage-clients",
			"authserver:manage-users authserver:grant-permissions",
			"authserver:admin-read authserver:manage-users",
		} {
			assert.False(t, FromScope(scope).Has(NewUserDefaultsWrite), "scope %q must not hold new-user-defaults.write", scope)
		}
	})

	t.Run("authserver:manage holds every declared ability", func(t *testing.T) {
		held := FromScope("authserver:manage")
		for ability := range abilityScopeSets {
			assert.True(t, held.Has(ability), "manage must hold %s", ability)
		}
		assert.False(t, held.Has(Ability("unknown.ability")))
	})

	t.Run("SatisfiedBy rejects unknown abilities and nil predicate", func(t *testing.T) {
		always := func(string) bool { return true }
		assert.False(t, SatisfiedBy(Ability("unknown.ability"), always))
		assert.False(t, SatisfiedBy(UsersFind, nil))
		assert.True(t, SatisfiedBy(FullAdministrator, func(s string) bool { return s == "authserver:manage" }))
		assert.False(t, SatisfiedBy(FullAdministrator, func(s string) bool { return s == "authserver:admin-read" }))
	})
}
