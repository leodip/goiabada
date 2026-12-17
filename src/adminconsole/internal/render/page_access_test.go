package render

import (
	"testing"

	"github.com/leodip/goiabada/core/abilities"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func fullTargetPageAccess() *PageAccess {
	return NewPageAccess(map[string][]abilities.Ability{
		"/admin/clients":                   {abilities.ClientsRead},
		"/admin/resources":                 {abilities.ResourcesRead},
		"/admin/groups":                    {abilities.GroupsRead},
		"/admin/roles":                     {abilities.RolesRead},
		"/admin/users":                     {abilities.UsersFind},
		"/admin/legal-documents":           {abilities.LegalDocumentsRead},
		"/admin/settings/audit-log-viewer": {abilities.AuditLogRead},
		"/admin/settings/general":          {abilities.SettingsRead},
		"/admin/settings/sign-in-methods":  {abilities.SettingsRead},
		"/admin/settings/remember-browser": {abilities.SettingsRead},
		"/admin/settings/branding":         {abilities.BrandsRead},
		"/admin/settings/sessions":         {abilities.SettingsRead},
		"/admin/settings/tokens":           {abilities.SettingsRead},
		"/admin/settings/keys":             {abilities.KeysRead},
		"/admin/settings/email":            {abilities.SettingsRead},
		"/admin/settings/turnstile":        {abilities.SettingsRead},
		"/admin/settings/audit-logs":       {abilities.AuditLogSettingsRead},
		// Helper route: must not count as a menu entry or landing page.
		"/admin/get-permissions": {abilities.LookupPermissions},
	})
}

func TestPageAccess_MenuAndLandingFollowDeclaredAbilities(t *testing.T) {
	assert.Equal(t, []string{
		"/admin/settings/general",
		"/admin/settings/sign-in-methods",
		"/admin/settings/remember-browser",
		"/admin/settings/branding",
		"/admin/settings/sessions",
		"/admin/settings/tokens",
		"/admin/settings/keys",
		"/admin/settings/email",
		"/admin/settings/turnstile",
		"/admin/settings/audit-logs",
	}, AdminMenuSettingsPaths)

	pa := fullTargetPageAccess()

	tests := []struct {
		name            string
		scope           string
		wantCanOpen     bool
		wantLanding     string
		wantHasMain     bool
		wantHasSettings bool
		wantOpenPaths   []string
	}{
		{
			name:            "manage opens every page and lands on clients",
			scope:           "openid authserver:manage",
			wantCanOpen:     true,
			wantLanding:     "/admin/clients",
			wantHasMain:     true,
			wantHasSettings: true,
			wantOpenPaths:   AdminMenuPaths,
		},
		{
			name:            "admin-read opens every page and lands on clients",
			scope:           "openid authserver:admin-read",
			wantCanOpen:     true,
			wantLanding:     "/admin/clients",
			wantHasMain:     true,
			wantHasSettings: true,
			wantOpenPaths:   AdminMenuPaths,
		},
		{
			name:            "manage-users opens groups, roles, and users",
			scope:           "openid authserver:manage-users",
			wantCanOpen:     true,
			wantLanding:     "/admin/groups",
			wantHasMain:     true,
			wantHasSettings: false,
			wantOpenPaths:   []string{"/admin/groups", "/admin/roles", "/admin/users"},
		},
		{
			name:            "read-users opens groups, roles, and users",
			scope:           "openid authserver:read-users",
			wantCanOpen:     true,
			wantLanding:     "/admin/groups",
			wantHasMain:     true,
			wantHasSettings: false,
			wantOpenPaths:   []string{"/admin/groups", "/admin/roles", "/admin/users"},
		},
		{
			name:            "support-users opens only users and hides Settings section",
			scope:           "openid authserver:support-users",
			wantCanOpen:     true,
			wantLanding:     "/admin/users",
			wantHasMain:     true,
			wantHasSettings: false,
			wantOpenPaths:   []string{"/admin/users"},
		},
		{
			name:            "grant-permissions opens groups, roles, and users and lands on groups",
			scope:           "openid authserver:grant-permissions",
			wantCanOpen:     true,
			wantLanding:     "/admin/groups",
			wantHasMain:     true,
			wantHasSettings: false,
			wantOpenPaths:   []string{"/admin/groups", "/admin/roles", "/admin/users"},
		},
		{
			name:            "manage-clients opens clients and roles",
			scope:           "openid authserver:manage-clients",
			wantCanOpen:     true,
			wantLanding:     "/admin/clients",
			wantHasMain:     true,
			wantHasSettings: false,
			wantOpenPaths:   []string{"/admin/clients", "/admin/roles"},
		},
		{
			name:            "read-clients opens clients and roles",
			scope:           "openid authserver:read-clients",
			wantCanOpen:     true,
			wantLanding:     "/admin/clients",
			wantHasMain:     true,
			wantHasSettings: false,
			wantOpenPaths:   []string{"/admin/clients", "/admin/roles"},
		},
		{
			name:            "manage-resources opens only resources",
			scope:           "openid authserver:manage-resources",
			wantCanOpen:     true,
			wantLanding:     "/admin/resources",
			wantHasMain:     true,
			wantHasSettings: false,
			wantOpenPaths:   []string{"/admin/resources"},
		},
		{
			name:            "manage-roles opens only roles",
			scope:           "openid authserver:manage-roles",
			wantCanOpen:     true,
			wantLanding:     "/admin/roles",
			wantHasMain:     true,
			wantHasSettings: false,
			wantOpenPaths:   []string{"/admin/roles"},
		},
		{
			name:            "manage-legal-documents opens only legal documents",
			scope:           "openid authserver:manage-legal-documents",
			wantCanOpen:     true,
			wantLanding:     "/admin/legal-documents",
			wantHasMain:     true,
			wantHasSettings: false,
			wantOpenPaths:   []string{"/admin/legal-documents"},
		},
		{
			name:            "read-audit-log opens audit log viewer and audit log settings",
			scope:           "openid authserver:read-audit-log",
			wantCanOpen:     true,
			wantLanding:     "/admin/settings/audit-log-viewer",
			wantHasMain:     true,
			wantHasSettings: true,
			wantOpenPaths:   []string{"/admin/settings/audit-log-viewer", "/admin/settings/audit-logs"},
		},
		{
			name:            "manage-branding opens only branding and hides main section",
			scope:           "openid authserver:manage-branding",
			wantCanOpen:     true,
			wantLanding:     "/admin/settings/branding",
			wantHasMain:     false,
			wantHasSettings: true,
			wantOpenPaths:   []string{"/admin/settings/branding"},
		},
		{
			name:            "manage-keys opens only keys and hides main section",
			scope:           "openid authserver:manage-keys",
			wantCanOpen:     true,
			wantLanding:     "/admin/settings/keys",
			wantHasMain:     false,
			wantHasSettings: true,
			wantOpenPaths:   []string{"/admin/settings/keys"},
		},
		{
			name:            "manage-settings opens resources, legal documents, audit log viewer, and every Settings page",
			scope:           "openid authserver:manage-settings",
			wantCanOpen:     true,
			wantLanding:     "/admin/resources",
			wantHasMain:     true,
			wantHasSettings: true,
			wantOpenPaths: append(
				[]string{"/admin/resources", "/admin/legal-documents", "/admin/settings/audit-log-viewer"},
				AdminMenuSettingsPaths...,
			),
		},
		{
			name:            "read-settings opens resources, legal documents, and every Settings page",
			scope:           "openid authserver:read-settings",
			wantCanOpen:     true,
			wantLanding:     "/admin/resources",
			wantHasMain:     true,
			wantHasSettings: true,
			wantOpenPaths: append(
				[]string{"/admin/resources", "/admin/legal-documents"},
				AdminMenuSettingsPaths...,
			),
		},
		{
			name:            "account-only scope opens no admin page",
			scope:           "openid email profile authserver:manage-account",
			wantCanOpen:     false,
			wantLanding:     "",
			wantHasMain:     false,
			wantHasSettings: false,
		},
		{
			name:            "browser-sessions scope opens no admin page",
			scope:           "openid authserver:browser-sessions",
			wantCanOpen:     false,
			wantLanding:     "",
			wantHasMain:     false,
			wantHasSettings: false,
		},
		{
			name:            "empty scope opens no admin page",
			scope:           "",
			wantCanOpen:     false,
			wantLanding:     "",
			wantHasMain:     false,
			wantHasSettings: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			held := abilities.FromScope(tc.scope)
			assert.Equal(t, tc.wantCanOpen, pa.CanOpenAdmin(held))

			landing, ok := pa.LandingPath(held)
			assert.Equal(t, tc.wantCanOpen, ok)
			assert.Equal(t, tc.wantLanding, landing)

			menu := pa.MenuFor(held)
			assert.Equal(t, tc.wantHasMain, menu.HasMain)
			assert.Equal(t, tc.wantHasSettings, menu.HasSettings)

			openSet := make(map[string]bool, len(tc.wantOpenPaths))
			for _, p := range tc.wantOpenPaths {
				openSet[p] = true
			}
			for _, path := range AdminMenuPaths {
				assert.Equal(t, openSet[path], pa.CanOpen(path, held), "CanOpen(%s)", path)
			}
		})
	}
}

func TestPageAccess_HelperRouteNeverCountsAsAdminMenuOrLanding(t *testing.T) {
	pa := NewPageAccess(map[string][]abilities.Ability{
		"/admin/clients":         {abilities.FullAdministrator},
		"/admin/get-permissions": {abilities.LookupPermissions},
	})
	held := abilities.FromScope("openid authserver:grant-permissions")

	require.True(t, pa.CanOpen("/admin/get-permissions", held))
	assert.False(t, pa.CanOpenAdmin(held))
	_, ok := pa.LandingPath(held)
	assert.False(t, ok)
	assert.Equal(t, AdminMenu{}, pa.MenuFor(held))
}

func TestPageAccess_NilFailsClosed(t *testing.T) {
	var pa *PageAccess
	held := abilities.FromScope("openid authserver:manage")

	assert.False(t, pa.CanOpen("/admin/clients", held))
	assert.False(t, pa.CanOpenPath("/admin/clients", held))
	assert.False(t, pa.CanOpenAdmin(held))
	_, ok := pa.LandingPath(held)
	assert.False(t, ok)
	assert.Equal(t, AdminMenu{}, pa.MenuFor(held))
}

func TestPageAccess_CanOpenPathMatchesLiteralAndParameterizedRoutes(t *testing.T) {
	pa := NewPageAccess(map[string][]abilities.Ability{
		"/admin/users":                         {abilities.UsersFind},
		"/admin/users/new":                     {abilities.UsersWrite},
		"/admin/users/{userId}":                {abilities.UsersFind},
		"/admin/users/{userId}/authentication": {abilities.UsersFind},
		"/admin/settings/keys":                 {abilities.KeysRead},
	})

	support := abilities.FromScope("openid authserver:support-users")
	manageUsers := abilities.FromScope("openid authserver:manage-users")
	accountOnly := abilities.FromScope("openid authserver:manage-account")

	assert.True(t, pa.CanOpenPath("/admin/users", support))
	assert.True(t, pa.CanOpenPath("/admin/users/", support), "trailing slash normalized")
	assert.True(t, pa.CanOpenPath("/admin/users/42/authentication", support))
	assert.False(t, pa.CanOpenPath("/admin/users/new", support), "exact literal /admin/users/new wins over /admin/users/{userId}")
	assert.True(t, pa.CanOpenPath("/admin/users/new", manageUsers))
	assert.False(t, pa.CanOpenPath("/admin/settings/keys", support))
	assert.False(t, pa.CanOpenPath("/admin/users/42/export", manageUsers), "unregistered POST-only route does not open")
	assert.False(t, pa.CanOpenPath("/admin/users//authentication", support), "empty segment does not match")
	assert.False(t, pa.CanOpenPath("/admin/users", accountOnly))
}
