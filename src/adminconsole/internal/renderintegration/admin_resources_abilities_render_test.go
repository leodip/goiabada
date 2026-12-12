package renderintegration

import (
	"testing"
	"time"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminresourcehandlers"
	"github.com/leodip/goiabada/adminconsole/internal/pagination"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/assert"
)

func TestRender_AdminResources_Abilities(t *testing.T) {
	settings := &api.PublicSettingsResponse{AppName: "Test", SMTPEnabled: true}
	renderer := partialAccessRenderer()
	const manageOnlySentence = "Only a person who holds authserver:manage can change this."
	const nextSignInNote = "If they are signed in, they get this the next time they sign in."

	t.Run("resources list gates New resource and per-row Delete on resources.write", func(t *testing.T) {
		bind := func() map[string]interface{} {
			return map[string]interface{}{
				"resources": []api.ResourceResponse{
					{ID: 1, ResourceIdentifier: "authserver", Description: "Auth server", IsSystemLevelResource: true},
					{ID: 2, ResourceIdentifier: "orders-api", Description: "Orders API"},
				},
			}
		}

		reader := renderPageWithScope(t, renderer, "/admin/resources", "/layouts/menu_layout.html", "/admin_resources.html",
			bind(), nil, "openid authserver:read-settings", "en", settings)
		assert.Contains(t, reader, `/admin/resources/2/settings`)
		assert.NotContains(t, reader, `/admin/resources/new`)
		assert.NotContains(t, reader, `/admin/resources/2/delete`)

		writer := renderPageWithScope(t, renderer, "/admin/resources", "/layouts/menu_layout.html", "/admin_resources.html",
			bind(), nil, "openid authserver:manage-resources", "en", settings)
		assert.Contains(t, writer, `/admin/resources/new`)
		assert.Contains(t, writer, `/admin/resources/2/delete`)
		assert.NotContains(t, writer, `/admin/resources/1/delete`)
	})

	t.Run("resource tabs show only open tabs and Settings draws read-only without resources.write", func(t *testing.T) {
		resource := &api.ResourceResponse{ID: 2, ResourceIdentifier: "orders-api", Description: "Orders API"}
		bind := func() map[string]interface{} {
			return map[string]interface{}{
				"resourceId":            resource.ID,
				"storedResource":        resource,
				"resourceIdentifier":    resource.ResourceIdentifier,
				"description":           resource.Description,
				"isSystemLevelResource": false,
			}
		}

		reader := renderPageWithScope(t, renderer, "/admin/resources/2/settings", "/layouts/menu_layout.html", "/admin_resources_settings.html",
			bind(), nil, "openid authserver:read-settings", "en", settings)
		assert.Contains(t, reader, `/admin/resources/2/settings`)
		assert.Contains(t, reader, `/admin/resources/2/permissions`)
		assert.NotContains(t, reader, `/admin/resources/2/groups-with-permission`)
		assert.NotContains(t, reader, `/admin/resources/2/users-with-permission`)
		assert.NotContains(t, reader, `/admin/resources/2/roles-with-permission`)
		assert.Contains(t, reader, "orders-api")
		assert.Contains(t, reader, "Orders API")
		assert.NotContains(t, reader, `id="btnSave"`)
		assert.NotContains(t, reader, `<input `)

		rolesReader := renderPageWithScope(t, renderer, "/admin/resources/2/settings", "/layouts/menu_layout.html", "/admin_resources_settings.html",
			bind(), nil, "openid authserver:read-settings authserver:read-clients", "en", settings)
		assert.Contains(t, rolesReader, `/admin/resources/2/roles-with-permission`)
		assert.NotContains(t, rolesReader, `/admin/resources/2/groups-with-permission`)
		assert.NotContains(t, rolesReader, `/admin/resources/2/users-with-permission`)

		allReader := renderPageWithScope(t, renderer, "/admin/resources/2/settings", "/layouts/menu_layout.html", "/admin_resources_settings.html",
			bind(), nil, "openid authserver:admin-read", "en", settings)
		assert.Contains(t, allReader, `/admin/resources/2/groups-with-permission`)
		assert.Contains(t, allReader, `/admin/resources/2/users-with-permission`)
		assert.Contains(t, allReader, `/admin/resources/2/roles-with-permission`)
		assert.NotContains(t, allReader, `id="btnSave"`)

		writer := renderPageWithScope(t, renderer, "/admin/resources/2/settings", "/layouts/menu_layout.html", "/admin_resources_settings.html",
			bind(), nil, "openid authserver:manage-resources", "en", settings)
		assert.Contains(t, writer, `id="btnSave"`)
		assert.Contains(t, writer, `id="resourceIdentifier"`)
		assert.NotContains(t, writer, `/admin/resources/2/users-with-permission`)
	})

	t.Run("custom resource Permissions tab is read-only without resources.write", func(t *testing.T) {
		bind := func() map[string]interface{} {
			return map[string]interface{}{
				"resourceId":            int64(2),
				"resourceIdentifier":    "orders-api",
				"isSystemLevelResource": false,
				"entries": []struct {
					ID          int64
					Identifier  string
					Description string
					BuiltIn     bool
					RenamedFrom string
					RenamedAt   *time.Time
				}{
					{ID: 10, Identifier: "read", Description: "Read orders"},
				},
			}
		}

		reader := renderPageWithScope(t, renderer, "/admin/resources/2/permissions", "/layouts/menu_layout.html", "/admin_resources_permissions.html",
			bind(), nil, "openid authserver:read-settings", "en", settings)
		assert.Contains(t, reader, "read")
		assert.Contains(t, reader, "Read orders")
		assert.NotContains(t, reader, `id="permissionIdentifier"`)
		assert.NotContains(t, reader, `id="addPermissionBtn"`)
		assert.NotContains(t, reader, `data-entry-edit`)
		assert.NotContains(t, reader, `data-entry-remove`)
		assert.NotContains(t, reader, `id="btnSave"`)
		assert.NotContains(t, reader, `resource-permissions.js`)

		writer := renderPageWithScope(t, renderer, "/admin/resources/2/permissions", "/layouts/menu_layout.html", "/admin_resources_permissions.html",
			bind(), nil, "openid authserver:manage-resources", "en", settings)
		assert.Contains(t, writer, `id="permissionIdentifier"`)
		assert.Contains(t, writer, `data-entry-edit`)
		assert.Contains(t, writer, `data-entry-remove`)
		assert.Contains(t, writer, `id="btnSave"`)
		assert.Contains(t, writer, `resource-permissions.js`)
	})

	t.Run("authserver Permissions tab gates description fields, Remove and Save on resources.write while keeping rename note for readers", func(t *testing.T) {
		renamedAt := time.Date(2026, time.December, 10, 12, 0, 0, 0, time.UTC)
		bind := func() map[string]interface{} {
			return map[string]interface{}{
				"resourceId":            int64(1),
				"resourceIdentifier":    "authserver",
				"isSystemLevelResource": true,
				"entries": []struct {
					ID          int64
					Identifier  string
					Description string
					BuiltIn     bool
					RenamedFrom string
					RenamedAt   *time.Time
				}{
					{ID: 1, Identifier: "manage", Description: "Full administration", BuiltIn: true},
					{ID: 21, Identifier: "read-users-custom", Description: "Legacy read users", RenamedFrom: "read-users", RenamedAt: &renamedAt},
				},
			}
		}

		reader := renderPageWithScope(t, renderer, "/admin/resources/1/permissions", "/layouts/menu_layout.html", "/admin_resources_permissions.html",
			bind(), nil, "openid authserver:read-settings", "en", settings)
		assert.Contains(t, reader, "manage")
		assert.Contains(t, reader, `<span class="tag">Built-in</span>`)
		assert.Contains(t, reader, "read-users-custom")
		assert.Contains(t, reader, "Legacy read users")
		assert.Contains(t, reader, `data-renamed-note`, "upgrade-rename note stays visible to readers")
		assert.Contains(t, reader, "Renamed from read-users by the upgrade on 10 December 2026.")
		assert.NotContains(t, reader, `<textarea`, "readers must not see inline description inputs")
		assert.NotContains(t, reader, `data-entry-description`)
		assert.NotContains(t, reader, `data-entry-remove`)
		assert.NotContains(t, reader, `id="btnSave"`)
		assert.NotContains(t, reader, `resource-permissions.js`)

		writer := renderPageWithScope(t, renderer, "/admin/resources/1/permissions", "/layouts/menu_layout.html", "/admin_resources_permissions.html",
			bind(), nil, "openid authserver:manage-resources", "en", settings)
		assert.Contains(t, writer, `<textarea`)
		assert.Contains(t, writer, `data-entry-description`)
		assert.Contains(t, writer, `data-entry-remove`)
		assert.Contains(t, writer, `data-renamed-note`)
		assert.Contains(t, writer, `id="btnSave"`)
	})

	t.Run("users with permission tab shows next-sign-in note and gates Grant and Remove on users.access.write and admin permission ceiling", func(t *testing.T) {
		bind := func(isAdminPerm bool) map[string]interface{} {
			return map[string]interface{}{
				"resourceId":                         int64(2),
				"resourceIdentifier":                 "orders-api",
				"isSystemLevelResource":              false,
				"permissions":                        []api.ResourcePermissionResponse{{PermissionResponse: api.PermissionResponse{ID: 10, PermissionIdentifier: "read"}}},
				"permissionChoices":                  []render.Choice{{ID: 10, Label: "read"}},
				"selectedPermission":                 int64(10),
				"selectedPermissionIdentifier":       "read",
				"selectedPermissionIsAdministrative": isAdminPerm,
				"holderCanChange":                    map[int64]bool{3: true, 4: false},
				"pageResult": adminresourcehandlers.UsersWithPermissionPageResult{
					Page:     1,
					PageSize: 10,
					Total:    2,
					Users: []api.UserResponse{
						{ID: 3, Email: "ada@example.com", Subject: "sub-3"},
						{ID: 4, Email: "admin@example.com", Subject: "sub-4"},
					},
				},
				"paginator": pagination.New(2, 10, 1, 5),
			}
		}

		reader := renderPageWithScope(t, renderer, "/admin/resources/2/users-with-permission", "/layouts/menu_layout.html", "/admin_resources_users_with_permission.html",
			bind(false), nil, "openid authserver:admin-read", "en", settings)
		assert.Contains(t, reader, nextSignInNote)
		assert.Contains(t, reader, `/admin/users/3/details`)
		assert.Contains(t, reader, `/admin/users/4/details`)
		assert.NotContains(t, reader, `/admin/resources/2/users-with-permission/add/10`)
		assert.NotContains(t, reader, `/admin/resources/2/users-with-permission/remove/3/10`)
		assert.NotContains(t, reader, `/admin/resources/2/users-with-permission/remove/4/10`)
		assert.NotContains(t, reader, `row-actions.js`)
		assert.NotContains(t, reader, manageOnlySentence)

		granter := renderPageWithScope(t, renderer, "/admin/resources/2/users-with-permission", "/layouts/menu_layout.html", "/admin_resources_users_with_permission.html",
			bind(false), nil, "openid authserver:read-settings authserver:grant-permissions", "en", settings)
		assert.Contains(t, granter, nextSignInNote)
		assert.Contains(t, granter, `/admin/resources/2/users-with-permission/add/10`)
		assert.Contains(t, granter, `/admin/resources/2/users-with-permission/remove/3/10`)
		assert.Contains(t, granter, `admin@example.com`)
		assert.NotContains(t, granter, `/admin/resources/2/users-with-permission/remove/4/10`)
		assert.Contains(t, granter, `row-actions.js`)
		assert.NotContains(t, granter, manageOnlySentence)

		granterOnAdminPerm := renderPageWithScope(t, renderer, "/admin/resources/2/users-with-permission", "/layouts/menu_layout.html", "/admin_resources_users_with_permission.html",
			bind(true), nil, "openid authserver:read-settings authserver:grant-permissions", "en", settings)
		assert.Contains(t, granterOnAdminPerm, nextSignInNote)
		assert.Contains(t, granterOnAdminPerm, manageOnlySentence)
		assert.NotContains(t, granterOnAdminPerm, `/admin/resources/2/users-with-permission/add/10`)
		assert.NotContains(t, granterOnAdminPerm, `/admin/resources/2/users-with-permission/remove/3/10`)
		assert.NotContains(t, granterOnAdminPerm, `row-actions.js`)

		fullAdminOnAdminPerm := renderPageWithScope(t, renderer, "/admin/resources/2/users-with-permission", "/layouts/menu_layout.html", "/admin_resources_users_with_permission.html",
			bind(true), nil, "openid authserver:manage", "en", settings)
		assert.Contains(t, fullAdminOnAdminPerm, `/admin/resources/2/users-with-permission/add/10`)
		assert.Contains(t, fullAdminOnAdminPerm, `/admin/resources/2/users-with-permission/remove/3/10`)
		assert.NotContains(t, fullAdminOnAdminPerm, manageOnlySentence)

		noPermsReader := renderPageWithScope(t, renderer, "/admin/resources/2/users-with-permission", "/layouts/menu_layout.html", "/admin_resources_users_with_permission.html",
			map[string]interface{}{
				"resourceId":            int64(2),
				"resourceIdentifier":    "orders-api",
				"isSystemLevelResource": false,
				"permissions":           []api.ResourcePermissionResponse{},
			}, nil, "openid authserver:admin-read", "en", settings)
		assert.Contains(t, noPermsReader, "This resource has no permissions yet.")
		assert.NotContains(t, noPermsReader, "Add them on the Permissions tab.")
	})

	t.Run("users with permission add page shows manage-only notice on administrative permission for non-full-admin", func(t *testing.T) {
		blocked := renderPageWithScope(t, renderer, "/admin/resources/1/users-with-permission/add/1", "/layouts/menu_layout.html", "/admin_resources_users_with_permission_add.html",
			map[string]interface{}{
				"resourceId":                         int64(1),
				"resourceIdentifier":                 "authserver",
				"isSystemLevelResource":              true,
				"selectedPermission":                 int64(1),
				"selectedPermissionIdentifier":       "manage",
				"selectedPermissionIsAdministrative": true,
				"page":                               1,
			}, nil, "openid authserver:read-settings authserver:grant-permissions", "en", settings)
		assert.Contains(t, blocked, manageOnlySentence)
		assert.NotContains(t, blocked, `id="userSearchForm"`)
		assert.NotContains(t, blocked, `user-search.js`)
	})

	t.Run("groups with permission tab shows next-sign-in note and gates Grant and Remove on groups.access.write and admin permission ceiling", func(t *testing.T) {
		bind := func(isAdminPerm bool) map[string]interface{} {
			return map[string]interface{}{
				"resourceId":                         int64(2),
				"resourceIdentifier":                 "orders-api",
				"isSystemLevelResource":              false,
				"permissions":                        []api.ResourcePermissionResponse{{PermissionResponse: api.PermissionResponse{ID: 10, PermissionIdentifier: "read"}}},
				"permissionChoices":                  []render.Choice{{ID: 10, Label: "read"}},
				"selectedPermission":                 int64(10),
				"selectedPermissionIdentifier":       "read",
				"selectedPermissionIsAdministrative": isAdminPerm,
				"holderCanChange":                    map[int64]bool{7: true, 8: false},
				"pageResult": adminresourcehandlers.GroupsWithPermissionPageResult{
					Page:     1,
					PageSize: 10,
					Total:    2,
					Groups: []adminresourcehandlers.GroupInfo{
						{ID: 7, GroupIdentifier: "staff", HasPermission: true},
						{ID: 8, GroupIdentifier: "admins", HasPermission: true},
					},
				},
				"paginator": pagination.New(2, 10, 1, 5),
			}
		}

		reader := renderPageWithScope(t, renderer, "/admin/resources/2/groups-with-permission", "/layouts/menu_layout.html", "/admin_resources_groups_with_permission.html",
			bind(false), nil, "openid authserver:admin-read", "en", settings)
		assert.Contains(t, reader, nextSignInNote)
		assert.Contains(t, reader, `/admin/groups/7/settings`)
		assert.Contains(t, reader, `/admin/groups/8/settings`)
		assert.Contains(t, reader, "Granted")
		assert.NotContains(t, reader, `id="grant-7"`)
		assert.NotContains(t, reader, `id="remove-7"`)
		assert.NotContains(t, reader, `id="grant-8"`)
		assert.NotContains(t, reader, `id="remove-8"`)
		assert.NotContains(t, reader, `row-actions.js`)
		assert.NotContains(t, reader, manageOnlySentence)

		granter := renderPageWithScope(t, renderer, "/admin/resources/2/groups-with-permission", "/layouts/menu_layout.html", "/admin_resources_groups_with_permission.html",
			bind(false), nil, "openid authserver:read-settings authserver:grant-permissions", "en", settings)
		assert.Contains(t, granter, nextSignInNote)
		assert.Contains(t, granter, `id="grant-7"`)
		assert.Contains(t, granter, `id="remove-7"`)
		assert.Contains(t, granter, `admins`)
		assert.NotContains(t, granter, `id="grant-8"`)
		assert.NotContains(t, granter, `id="remove-8"`)
		assert.Contains(t, granter, `row-actions.js`)
		assert.NotContains(t, granter, manageOnlySentence)
		assert.NotContains(t, granter, "authserver:manage-clients")

		withClientBlocked := bind(false)
		withClientBlocked["hasClientBlockedGroups"] = true
		granterWithClientBlocked := renderPageWithScope(t, renderer, "/admin/resources/2/groups-with-permission", "/layouts/menu_layout.html", "/admin_resources_groups_with_permission.html",
			withClientBlocked, nil, "openid authserver:read-settings authserver:grant-permissions", "en", settings)
		assert.Contains(t, granterWithClientBlocked, "authserver:manage-clients")
		assert.NotContains(t, granterWithClientBlocked, manageOnlySentence)

		granterOnAdminPerm := renderPageWithScope(t, renderer, "/admin/resources/2/groups-with-permission", "/layouts/menu_layout.html", "/admin_resources_groups_with_permission.html",
			bind(true), nil, "openid authserver:read-settings authserver:grant-permissions", "en", settings)
		assert.Contains(t, granterOnAdminPerm, nextSignInNote)
		assert.Contains(t, granterOnAdminPerm, manageOnlySentence)
		assert.NotContains(t, granterOnAdminPerm, `id="grant-7"`)
		assert.NotContains(t, granterOnAdminPerm, `id="remove-7"`)
		assert.NotContains(t, granterOnAdminPerm, `row-actions.js`)

		fullAdminOnAdminPerm := renderPageWithScope(t, renderer, "/admin/resources/2/groups-with-permission", "/layouts/menu_layout.html", "/admin_resources_groups_with_permission.html",
			bind(true), nil, "openid authserver:manage", "en", settings)
		assert.Contains(t, fullAdminOnAdminPerm, `id="grant-7"`)
		assert.Contains(t, fullAdminOnAdminPerm, `id="remove-7"`)
		assert.NotContains(t, fullAdminOnAdminPerm, manageOnlySentence)

		noPermsReader := renderPageWithScope(t, renderer, "/admin/resources/2/groups-with-permission", "/layouts/menu_layout.html", "/admin_resources_groups_with_permission.html",
			map[string]interface{}{
				"resourceId":            int64(2),
				"resourceIdentifier":    "orders-api",
				"isSystemLevelResource": false,
				"permissions":           []api.ResourcePermissionResponse{},
			}, nil, "openid authserver:admin-read", "en", settings)
		assert.Contains(t, noPermsReader, "This resource has no permissions yet.")
		assert.NotContains(t, noPermsReader, "Add them on the Permissions tab.")
	})

	t.Run("roles with permission tab is read-only and omits write-only no-permissions hint for readers", func(t *testing.T) {
		reader := renderPageWithScope(t, renderer, "/admin/resources/2/roles-with-permission", "/layouts/menu_layout.html", "/admin_resources_roles_with_permission.html",
			map[string]interface{}{
				"resourceId":            int64(2),
				"resourceIdentifier":    "orders-api",
				"isSystemLevelResource": false,
				"permissions":           []api.ResourcePermissionResponse{},
			}, nil, "openid authserver:read-settings authserver:read-clients", "en", settings)
		assert.NotContains(t, reader, nextSignInNote)
		assert.Contains(t, reader, "This resource has no permissions yet.")
		assert.NotContains(t, reader, "Add them on the Permissions tab.")
	})
}
