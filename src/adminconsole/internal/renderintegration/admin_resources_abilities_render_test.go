package renderintegration

import (
	"context"
	"html"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminresourcehandlers"
	"github.com/leodip/goiabada/adminconsole/internal/pagination"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	nethtml "golang.org/x/net/html"
)

// rawNodeText concatenates all text descendants of n without collapsing whitespace, returning the
// exact text node content after HTML5 input-stream preprocessing.
func rawNodeText(n *nethtml.Node) string {
	var b strings.Builder
	for d := range n.Descendants() {
		if d.Type == nethtml.TextNode {
			b.WriteString(d.Data)
		}
	}
	return b.String()
}

func TestRender_AdminResources_Abilities(t *testing.T) {
	settings := &api.PublicSettingsResponse{AppName: "Test", SMTPEnabled: true}
	renderer := partialAccessRenderer()
	const manageOnlySentence = "Only a person who holds authserver:manage can change this."
	const nextSignInNote = "If they are signed in, they get this the next time they sign in."

	t.Run("resources list gates New resource and per-row Delete on resources.write", func(t *testing.T) {
		bind := func() map[string]interface{} {
			return map[string]interface{}{
				"resources": []api.ResourceResponse{
					{ID: 1, ResourceIdentifier: "authserver", Description: "Authorization server (system-level)", IsSystemLevelResource: true},
					{ID: 2, ResourceIdentifier: "orders-api", Description: "Orders API"},
				},
			}
		}

		reader := renderPageWithScope(t, renderer, "/admin/resources", "/layouts/menu_layout.html", "/admin_resources.html",
			bind(), nil, "openid authserver:read-settings", "en", settings)
		assert.Contains(t, reader, `/admin/resources/2/settings`)
		assertRowDescriptionShort(t, reader, "resourcesTable", "authserver", "Authorization server (system-level)", true)
		assertRowDescriptionShort(t, reader, "resourcesTable", "orders-api", "Orders API", true)
		assert.NotContains(t, reader, `/admin/resources/new`)
		assert.NotContains(t, reader, `/admin/resources/2/delete`)

		writer := renderPageWithScope(t, renderer, "/admin/resources", "/layouts/menu_layout.html", "/admin_resources.html",
			bind(), nil, "openid authserver:manage-resources", "pt-BR", settings)
		assert.Contains(t, writer, `/admin/resources/new`)
		assert.Contains(t, writer, `/admin/resources/2/delete`)
		assert.NotContains(t, writer, `/admin/resources/1/delete`)
		assertRowDescriptionShort(t, writer, "resourcesTable", "authserver", "Authorization server (system-level)", true)
		assertRowDescriptionShort(t, writer, "resourcesTable", "orders-api", "Orders API", true)
	})

	t.Run("resource tabs show only open tabs and Settings draws read-only without resources.write", func(t *testing.T) {
		const rawDesc = "Orders API\n\nPrimary & <v2>\r\nBilling\rShipping"
		const parsedDesc = "Orders API\n\nPrimary & <v2>\nBilling\nShipping"
		resource := &api.ResourceResponse{ID: 2, ResourceIdentifier: "orders-api", Description: rawDesc}
		bind := func(r *api.ResourceResponse) map[string]interface{} {
			return map[string]interface{}{
				"resourceId":            r.ID,
				"storedResource":        r,
				"resourceIdentifier":    r.ResourceIdentifier,
				"description":           r.Description,
				"isSystemLevelResource": r.IsSystemLevelResource,
			}
		}

		reader := renderPageWithScope(t, renderer, "/admin/resources/2/settings", "/layouts/menu_layout.html", "/admin_resources_settings.html",
			bind(resource), nil, "openid authserver:read-settings", "en", settings)
		assert.Contains(t, reader, `/admin/resources/2/settings`)
		assert.Contains(t, reader, `/admin/resources/2/permissions`)
		assert.NotContains(t, reader, `/admin/resources/2/groups-with-permission`)
		assert.NotContains(t, reader, `/admin/resources/2/users-with-permission`)
		assert.NotContains(t, reader, `/admin/resources/2/roles-with-permission`)
		assert.NotContains(t, reader, `/admin/resources/2/everyone-with-permission`)
		assert.Contains(t, reader, "orders-api")
		assertDetailListMultilineDescriptionBDI(t, reader, "Description", parsedDesc)
		assert.NotContains(t, reader, `id="btnSave"`)
		assert.NotContains(t, reader, `<input `)
		assert.NotContains(t, reader, `<textarea`)

		emptyReader := renderPageWithScope(t, renderer, "/admin/resources/2/settings", "/layouts/menu_layout.html", "/admin_resources_settings.html",
			bind(&api.ResourceResponse{ID: 2, ResourceIdentifier: "orders-api", Description: ""}),
			nil, "openid authserver:read-settings", "en", settings)
		assertDetailListOmitsTerm(t, emptyReader, "Description")
		assert.NotContains(t, emptyReader, `id="btnSave"`)

		rolesReader := renderPageWithScope(t, renderer, "/admin/resources/2/settings", "/layouts/menu_layout.html", "/admin_resources_settings.html",
			bind(resource), nil, "openid authserver:read-settings authserver:read-clients", "en", settings)
		assert.Contains(t, rolesReader, `/admin/resources/2/roles-with-permission`)
		assert.Contains(t, rolesReader, `/admin/resources/2/everyone-with-permission`)
		assert.NotContains(t, rolesReader, `/admin/resources/2/groups-with-permission`)
		assert.NotContains(t, rolesReader, `/admin/resources/2/users-with-permission`)

		allReader := renderPageWithScope(t, renderer, "/admin/resources/2/settings", "/layouts/menu_layout.html", "/admin_resources_settings.html",
			bind(resource), nil, "openid authserver:admin-read", "en", settings)
		assert.Contains(t, allReader, `/admin/resources/2/groups-with-permission`)
		assert.Contains(t, allReader, `/admin/resources/2/users-with-permission`)
		assert.Contains(t, allReader, `/admin/resources/2/roles-with-permission`)
		assert.Contains(t, allReader, `/admin/resources/2/everyone-with-permission`)
		assert.NotContains(t, allReader, `id="btnSave"`)

		singleLine := &api.ResourceResponse{ID: 2, ResourceIdentifier: "orders-api", Description: "Orders API"}
		writer := renderPageWithScope(t, renderer, "/admin/resources/2/settings", "/layouts/menu_layout.html", "/admin_resources_settings.html",
			bind(singleLine), nil, "openid authserver:manage-resources", "en", settings)
		assert.Contains(t, writer, `id="btnSave"`)
		assert.Contains(t, writer, `id="resourceIdentifier"`)
		assert.Regexp(t, `<textarea class="control" id="description" name="description" rows="3"[^>]*>\nOrders API</textarea>`, writer)
		assert.NotRegexp(t, `<input [^>]*id="description"`, writer)
		assert.NotContains(t, writer, `/admin/resources/2/users-with-permission`)
		assert.NotContains(t, writer, `/admin/resources/2/everyone-with-permission`)

		// authserver Settings keeps its stored English description verbatim in pt-BR for readers and writers.
		authserver := &api.ResourceResponse{ID: 1, ResourceIdentifier: "authserver", Description: "Authorization server (system-level)", IsSystemLevelResource: true}
		authReader := renderPageWithScope(t, renderer, "/admin/resources/1/settings", "/layouts/menu_layout.html", "/admin_resources_settings.html",
			bind(authserver), nil, "openid authserver:read-settings", "pt-BR", settings)
		assertDetailListMultilineDescriptionBDI(t, authReader, "Descrição", "Authorization server (system-level)")
		authWriter := renderPageWithScope(t, renderer, "/admin/resources/1/settings", "/layouts/menu_layout.html", "/admin_resources_settings.html",
			bind(authserver), nil, "openid authserver:manage-resources", "pt-BR", settings)
		assert.Regexp(t, `<textarea class="control" id="description" name="description" rows="3"[^>]*>\nAuthorization server \(system-level\)</textarea>`, authWriter)
		assert.NotRegexp(t, `<input [^>]*id="description"`, authWriter)

		// Delete Resource preserves multiline descriptions for custom and system resources and omits empty descriptions.
		deleteCustom := renderPageWithScope(t, renderer, "/admin/resources/2/delete", "/layouts/menu_layout.html", "/admin_resources_delete.html",
			map[string]interface{}{
				"resource":              resource,
				"isSystemLevelResource": false,
				"permissions":           []api.PermissionResponse{{ID: 10, PermissionIdentifier: "read"}},
			}, nil, "openid authserver:manage-resources", "en", settings)
		assertDetailListMultilineDescriptionBDI(t, deleteCustom, "Description", parsedDesc)
		assert.Contains(t, deleteCustom, `id="btnDelete"`)

		deleteSystem := renderPageWithScope(t, renderer, "/admin/resources/1/delete", "/layouts/menu_layout.html", "/admin_resources_delete.html",
			map[string]interface{}{
				"resource":              authserver,
				"isSystemLevelResource": true,
				"permissions":           []api.PermissionResponse{},
			}, nil, "openid authserver:manage-resources", "en", settings)
		assertDetailListMultilineDescriptionBDI(t, deleteSystem, "Description", "Authorization server (system-level)")
		assert.NotContains(t, deleteSystem, `id="btnDelete"`)

		deleteEmpty := renderPageWithScope(t, renderer, "/admin/resources/2/delete", "/layouts/menu_layout.html", "/admin_resources_delete.html",
			map[string]interface{}{
				"resource":              &api.ResourceResponse{ID: 2, ResourceIdentifier: "orders-api", Description: ""},
				"isSystemLevelResource": false,
				"permissions":           []api.PermissionResponse{},
			}, nil, "openid authserver:manage-resources", "en", settings)
		assertDetailListOmitsTerm(t, deleteEmpty, "Description")
		assert.Contains(t, deleteEmpty, `id="btnDelete"`)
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
					{ID: 11, Identifier: "export", Description: "North\nSouth\r\nEast\rWest"},
				},
			}
		}

		reader := renderPageWithScope(t, renderer, "/admin/resources/2/permissions", "/layouts/menu_layout.html", "/admin_resources_permissions.html",
			bind(), nil, "openid authserver:read-settings", "en", settings)
		assert.Contains(t, reader, "read")
		assertRowDescriptionShort(t, reader, "permissionsTable", "read", "Read orders", false)
		assertRowDescriptionSplit(t, reader, "permissionsTable", "export", "North\nSouth\nEast", "West", "ltr", "Show more", "Show less", "export", false)
		assert.NotContains(t, reader, `id="permissionIdentifier"`)
		assert.NotContains(t, reader, `id="addPermissionBtn"`)
		assert.NotContains(t, reader, `data-entry-edit`)
		assert.NotContains(t, reader, `data-entry-remove`)
		assert.NotContains(t, reader, `id="btnSave"`)
		assert.NotContains(t, reader, `resource-permissions.js`)

		writer := renderPageWithScope(t, renderer, "/admin/resources/2/permissions", "/layouts/menu_layout.html", "/admin_resources_permissions.html",
			bind(), nil, "openid authserver:manage-resources", "en", settings)
		assert.Contains(t, writer, `id="permissionIdentifier"`)
		assertRowDescriptionShort(t, writer, "permissionsTable", "read", "Read orders", false)
		assertRowDescriptionSplit(t, writer, "permissionsTable", "export", "North\nSouth\nEast", "West", "ltr", "Show more", "Show less", "export", false)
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
					{ID: 3, Identifier: "admin-read", Description: "Read-only access to all admin API endpoints", BuiltIn: true},
					{ID: 21, Identifier: "read-users-custom", Description: "Legacy read users", RenamedFrom: "read-users", RenamedAt: &renamedAt},
					{ID: 22, Identifier: "reports-custom", Description: "North\nSouth\r\nEast\rWest"},
				},
			}
		}

		reader := renderPageWithScope(t, renderer, "/admin/resources/1/permissions", "/layouts/menu_layout.html", "/admin_resources_permissions.html",
			bind(), nil, "openid authserver:read-settings", "pt-BR", settings)
		assert.Contains(t, reader, "manage")
		assertRowDescriptionShort(t, reader, "permissionsTable", "admin-read", "Read-only access to all admin API endpoints", false)
		assert.Contains(t, reader, "read-users-custom")
		assertRowDescriptionShort(t, reader, "permissionsTable", "read-users-custom", "Legacy read users", false)
		assertRowDescriptionSplit(t, reader, "permissionsTable", "reports-custom", "North\nSouth\nEast", "West", "ltr", "Mostrar mais", "Mostrar menos", "reports-custom", false)
		assert.Contains(t, reader, `data-renamed-note`, "upgrade-rename note stays visible to readers")
		assert.NotContains(t, reader, `<textarea`, "readers must not see inline description inputs")
		assert.NotContains(t, reader, `data-entry-description`)
		assert.NotContains(t, reader, `data-entry-remove`)
		assert.NotContains(t, reader, `id="btnSave"`)
		assert.NotContains(t, reader, `resource-permissions.js`)

		enReader := renderPageWithScope(t, renderer, "/admin/resources/1/permissions", "/layouts/menu_layout.html", "/admin_resources_permissions.html",
			bind(), nil, "openid authserver:read-settings", "en", settings)
		assert.Contains(t, enReader, `<span class="tag">Built-in</span>`)
		assert.Contains(t, enReader, "Renamed from read-users by the upgrade on 10 December 2026.")

		writer := renderPageWithScope(t, renderer, "/admin/resources/1/permissions", "/layouts/menu_layout.html", "/admin_resources_permissions.html",
			bind(), nil, "openid authserver:manage-resources", "pt-BR", settings)
		assert.Contains(t, writer, `<bdi class="whitespace-pre-line">Read-only access to all admin API endpoints</bdi>`)
		assert.Contains(t, writer, `<textarea`)
		assert.Contains(t, writer, `data-entry-description`)
		assert.Contains(t, writer, `>Legacy read users</textarea>`)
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

	t.Run("users with permission add page shows localized built-in help only when granting an exact authserver built-in permission", func(t *testing.T) {
		addBind := func(resourceID int64, resourceIdentifier string, system bool, permID int64, permIdentifier string, isAdmin bool) map[string]interface{} {
			return map[string]interface{}{
				"resourceId":                         resourceID,
				"resourceIdentifier":                 resourceIdentifier,
				"isSystemLevelResource":              system,
				"selectedPermission":                 permID,
				"selectedPermissionIdentifier":       permIdentifier,
				"selectedPermissionIsAdministrative": isAdmin,
				"page":                               1,
			}
		}

		// English granting state for authserver:admin-read: scope and localized help share one <dd>
		// description group, with label and explanation in separate elements and no lang="en".
		enGrant := renderPageWithScope(t, renderer, "/admin/resources/1/users-with-permission/add/3", "/layouts/menu_layout.html", "/admin_resources_users_with_permission_add.html",
			addBind(1, "authserver", true, 3, "admin-read", true), nil, "openid authserver:manage", "en", settings)
		assert.Contains(t, enGrant, `id="userSearchForm"`)
		assert.Contains(t, enGrant, `user-search.js`)
		enGroupStart := strings.Index(enGrant, `<dl class="detail-list">`)
		require.NotEqual(t, -1, enGroupStart)
		enGroupEnd := strings.Index(enGrant[enGroupStart:], `</dl>`)
		require.NotEqual(t, -1, enGroupEnd)
		enGroup := enGrant[enGroupStart : enGroupStart+enGroupEnd+len(`</dl>`)]
		assert.Contains(t, enGroup, `<bdi dir="ltr">authserver:admin-read</bdi>`)
		assert.Contains(t, enGroup, `data-builtin-permission-help`)
		assert.Contains(t, enGroup, `data-builtin-permission-help-label>What this permission allows</span>`)
		enAdminReadHelp := render.BuiltInPermissionHelp(i18n.WithPageLanguage(context.Background(), "en"), "authserver", "admin-read")
		require.NotEmpty(t, enAdminReadHelp)
		assert.Contains(t, enGroup, `data-builtin-permission-help-text>`+html.EscapeString(enAdminReadHelp)+`</span>`)
		assert.Equal(t, 1, strings.Count(enGroup, `<dd>`), "scope and help belong to the same <dd> description group")
		assert.NotContains(t, enGroup, `lang="en"`)

		// Brazilian Portuguese granting state for authserver:admin-read: localized label and help, no lang="en".
		ptCtx := i18n.WithPageLanguage(context.Background(), "pt-BR")
		ptLabel := i18n.T(ptCtx, "adminconsole.admin_common.builtin_permission_help.label")
		ptAdminReadHelp := render.BuiltInPermissionHelp(ptCtx, "authserver", "admin-read")
		require.NotEmpty(t, ptAdminReadHelp)
		ptGrant := renderPageWithScope(t, renderer, "/admin/resources/1/users-with-permission/add/3", "/layouts/menu_layout.html", "/admin_resources_users_with_permission_add.html",
			addBind(1, "authserver", true, 3, "admin-read", true), nil, "openid authserver:manage", "pt-BR", settings)
		ptGroupStart := strings.Index(ptGrant, `<dl class="detail-list">`)
		require.NotEqual(t, -1, ptGroupStart)
		ptGroupEnd := strings.Index(ptGrant[ptGroupStart:], `</dl>`)
		require.NotEqual(t, -1, ptGroupEnd)
		ptGroup := ptGrant[ptGroupStart : ptGroupStart+ptGroupEnd+len(`</dl>`)]
		assert.Contains(t, ptGroup, `<bdi dir="ltr">authserver:admin-read</bdi>`)
		assert.Contains(t, ptGroup, `data-builtin-permission-help-label>`+html.EscapeString(ptLabel)+`</span>`)
		assert.Contains(t, ptGroup, `data-builtin-permission-help-text>`+html.EscapeString(ptAdminReadHelp)+`</span>`)
		assert.NotContains(t, ptGroup, `What this permission allows`)
		assert.NotContains(t, ptGroup, `lang="en"`)

		// Non-administrative built-in authserver:manage-account shows help to a non-full-admin granter.
		enManageAccount := renderPageWithScope(t, renderer, "/admin/resources/1/users-with-permission/add/2", "/layouts/menu_layout.html", "/admin_resources_users_with_permission_add.html",
			addBind(1, "authserver", true, 2, "manage-account", false), nil, "openid authserver:read-settings authserver:grant-permissions", "en", settings)
		assert.Contains(t, enManageAccount, `id="userSearchForm"`)
		assert.Contains(t, enManageAccount, `data-builtin-permission-help`)
		assert.Contains(t, enManageAccount, `What this permission allows`)

		// Another resource's admin-read gets no help or label.
		otherResource := renderPageWithScope(t, renderer, "/admin/resources/2/users-with-permission/add/10", "/layouts/menu_layout.html", "/admin_resources_users_with_permission_add.html",
			addBind(2, "orders-api", false, 10, "admin-read", false), nil, "openid authserver:manage", "en", settings)
		assert.Contains(t, otherResource, `id="userSearchForm"`)
		assert.Contains(t, otherResource, `<bdi dir="ltr">orders-api:admin-read</bdi>`)
		assert.NotContains(t, otherResource, `data-builtin-permission-help`)
		assert.NotContains(t, otherResource, `What this permission allows`)

		// Custom permission on authserver gets no help or label.
		customAuthServer := renderPageWithScope(t, renderer, "/admin/resources/1/users-with-permission/add/99", "/layouts/menu_layout.html", "/admin_resources_users_with_permission_add.html",
			addBind(1, "authserver", true, 99, "custom-report", false), nil, "openid authserver:manage", "en", settings)
		assert.Contains(t, customAuthServer, `id="userSearchForm"`)
		assert.Contains(t, customAuthServer, `<bdi dir="ltr">authserver:custom-report</bdi>`)
		assert.NotContains(t, customAuthServer, `data-builtin-permission-help`)
		assert.NotContains(t, customAuthServer, `What this permission allows`)

		// Blocked by missing write authority (admin-read): no help or label, even on built-in permissions.
		readOnly := renderPageWithScope(t, renderer, "/admin/resources/1/users-with-permission/add/2", "/layouts/menu_layout.html", "/admin_resources_users_with_permission_add.html",
			addBind(1, "authserver", true, 2, "manage-account", false), nil, "openid authserver:admin-read", "en", settings)
		assert.NotContains(t, readOnly, `id="userSearchForm"`)
		assert.NotContains(t, readOnly, `user-search.js`)
		assert.NotContains(t, readOnly, manageOnlySentence)
		assert.NotContains(t, readOnly, `data-builtin-permission-help`)
		assert.NotContains(t, readOnly, `What this permission allows`)

		// Blocked by administrative permission requiring full administrator: shows manage-only notice, no help or label.
		blocked := renderPageWithScope(t, renderer, "/admin/resources/1/users-with-permission/add/1", "/layouts/menu_layout.html", "/admin_resources_users_with_permission_add.html",
			addBind(1, "authserver", true, 1, "manage", true), nil, "openid authserver:read-settings authserver:grant-permissions", "en", settings)
		assert.Contains(t, blocked, manageOnlySentence)
		assert.NotContains(t, blocked, `id="userSearchForm"`)
		assert.NotContains(t, blocked, `user-search.js`)
		assert.NotContains(t, blocked, `data-builtin-permission-help`)
		assert.NotContains(t, blocked, `What this permission allows`)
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

		perms := []api.ResourcePermissionResponse{
			{PermissionResponse: api.PermissionResponse{ID: 3, PermissionIdentifier: "admin-read", Description: "Read-only access to all admin API endpoints"}},
		}
		populated := renderPageWithScope(t, renderer, "/admin/resources/1/roles-with-permission", "/layouts/menu_layout.html", "/admin_resources_roles_with_permission.html",
			map[string]interface{}{
				"resourceId":                   int64(1),
				"resourceIdentifier":           "authserver",
				"isSystemLevelResource":        true,
				"permissions":                  perms,
				"permissionChoices":            render.PermissionChoices(perms),
				"selectedPermission":           int64(3),
				"selectedPermissionIdentifier": "admin-read",
				"pageResult": adminresourcehandlers.RolesWithPermissionPageResult{
					Page:     1,
					PageSize: 10,
					Total:    2,
					Roles: []api.RoleResponse{
						{ID: 2, RoleIdentifier: "authserver-read-only-administrator", Description: "Holds authserver:admin-read"},
						{ID: 10, RoleIdentifier: "custom-auditor", Description: "Holds authserver:admin-read"},
					},
				},
				"paginator": pagination.New(2, 10, 1, 5),
			}, nil, "openid authserver:admin-read", "pt-BR", settings)
		assert.Contains(t, populated, `admin-read – Read-only access to all admin API endpoints</option>`)
		assert.Contains(t, populated, `<bdi dir="ltr">authserver-read-only-administrator</bdi>`)
		assert.Contains(t, populated, `<div class="row-description row-description-secondary"><bdi class="whitespace-pre-line">Holds authserver:admin-read</bdi></div>`)
		assert.Contains(t, populated, `<bdi dir="ltr">custom-auditor</bdi>`)
		assert.NotContains(t, populated, `authserver-read-only-administrator (authserver:admin-read)`)
	})

	t.Run("Everyone with permission shows authorized parts, destination-gated links, status reasons, independent pagers preserving permission, notices without hidden counts, and empty resource state", func(t *testing.T) {
		bTrue := true
		bFalse := false
		perms := []api.ResourcePermissionResponse{
			{PermissionResponse: api.PermissionResponse{ID: 10, PermissionIdentifier: "read"}},
			{PermissionResponse: api.PermissionResponse{ID: 11, PermissionIdentifier: "refund"}},
		}
		choices := []render.Choice{{ID: 10, Label: "read"}, {ID: 11, Label: "refund"}}
		fullResp := &api.GetHoldersResponse{
			UsersAndGroups: &api.HolderPartResponse{
				Holders: []api.HolderResponse{
					{
						Kind:       api.HolderKindUser,
						ID:         7,
						Email:      "ana@example.com",
						Username:   "ana",
						GivenName:  "Ana",
						FamilyName: "Silva",
						Enabled:    &bFalse,
						Routes: []api.PermissionRouteResponse{
							{Kind: api.PermissionRouteKindDirect},
							{Kind: api.PermissionRouteKindRole, RoleID: 12, RoleIdentifier: "blog-editor"},
							{Kind: api.PermissionRouteKindGroup, GroupID: 40, GroupIdentifier: "fulfilment"},
							{Kind: api.PermissionRouteKindGroupRole, RoleID: 13, RoleIdentifier: "order-manager", GroupID: 40, GroupIdentifier: "fulfilment"},
						},
					},
					{
						Kind:            api.HolderKindGroup,
						ID:              40,
						GroupIdentifier: "fulfilment",
						Description:     "Fulfilment team",
						Routes: []api.PermissionRouteResponse{
							{Kind: api.PermissionRouteKindDirect},
							{Kind: api.PermissionRouteKindRole, RoleID: 13, RoleIdentifier: "order-manager"},
						},
					},
				},
				Total: 15, Page: 1, Size: 10,
			},
			Clients: &api.HolderPartResponse{
				Holders: []api.HolderResponse{
					{
						Kind:                     api.HolderKindClient,
						ID:                       21,
						ClientIdentifier:         "disabled-public-spa",
						Enabled:                  &bFalse,
						IsPublic:                 &bTrue,
						ClientCredentialsEnabled: &bFalse,
						Routes:                   []api.PermissionRouteResponse{{Kind: api.PermissionRouteKindDirect}},
					},
					{
						Kind:                     api.HolderKindClient,
						ID:                       22,
						ClientIdentifier:         "disabled-flow-off-worker",
						Enabled:                  &bFalse,
						IsPublic:                 &bFalse,
						ClientCredentialsEnabled: &bFalse,
						Routes:                   []api.PermissionRouteResponse{{Kind: api.PermissionRouteKindGroup, GroupID: 40, GroupIdentifier: "fulfilment"}},
					},
					{
						Kind:                     api.HolderKindClient,
						ID:                       23,
						ClientIdentifier:         "warehouse-sync",
						Description:              "Sync worker",
						Enabled:                  &bTrue,
						IsPublic:                 &bFalse,
						ClientCredentialsEnabled: &bTrue,
						Routes: []api.PermissionRouteResponse{
							{Kind: api.PermissionRouteKindGroupRole, RoleID: 13, RoleIdentifier: "order-manager", GroupID: 40, GroupIdentifier: "fulfilment"},
						},
					},
				},
				Total: 14, Page: 1, Size: 10,
			},
		}

		baseURL := "/admin/resources/2/everyone-with-permission?permission=11"
		makeBind := func(state render.HoldersPageState) map[string]interface{} {
			return map[string]interface{}{
				"resourceId":                   int64(2),
				"resourceIdentifier":           "orders-api",
				"isSystemLevelResource":        false,
				"permissions":                  perms,
				"permissionChoices":            choices,
				"selectedPermission":           int64(11),
				"selectedPermissionIdentifier": "refund",
				"holdersState":                 state,
			}
		}

		// Both parts visible (admin-read): all links open, all status reasons present, explicit pager params preserving permission=11.
		bothState := render.BuildHoldersPageState(true, true, baseURL, 1, 1, fullResp)
		bothOut := renderPageWithScope(t, renderer, "/admin/resources/2/everyone-with-permission", "/layouts/menu_layout.html", "/admin_resources_everyone_with_permission.html",
			makeBind(bothState), nil, "openid authserver:admin-read", "en", settings)
		assert.Contains(t, bothOut, `href="/admin/resources/2/everyone-with-permission" aria-current="page"`)
		assert.Contains(t, bothOut, `id="usersAndGroupsTotal">15</span>`)
		assert.Contains(t, bothOut, `id="clientsTotal">14</span>`)
		assert.Contains(t, bothOut, `href="/admin/users/7/permissions"`)
		assert.Contains(t, bothOut, `href="/admin/groups/40/permissions"`)
		assert.Contains(t, bothOut, `href="/admin/groups/40/roles"`)
		assert.Contains(t, bothOut, `href="/admin/roles/12/permissions"`)
		assert.Contains(t, bothOut, `href="/admin/roles/13/permissions"`)
		assert.Contains(t, bothOut, `href="/admin/clients/21/permissions"`)
		userRow := tableRowContaining(t, bothOut, `href="/admin/users/7/permissions"`)
		assert.Contains(t, userRow, enEscapedText(t, "adminconsole.holders.reason.user_disabled"))
		disabledPublicRow := tableRowContaining(t, bothOut, `href="/admin/clients/21/permissions"`)
		assert.Contains(t, disabledPublicRow, enEscapedText(t, "adminconsole.holders.reason.client_disabled"))
		assert.Contains(t, disabledPublicRow, enEscapedText(t, "adminconsole.holders.reason.client_public"))
		assert.NotContains(t, disabledPublicRow, enEscapedText(t, "adminconsole.holders.reason.client_creds_off"))
		disabledFlowOffRow := tableRowContaining(t, bothOut, `href="/admin/clients/22/permissions"`)
		assert.Contains(t, disabledFlowOffRow, enEscapedText(t, "adminconsole.holders.reason.client_disabled"))
		assert.Contains(t, disabledFlowOffRow, enEscapedText(t, "adminconsole.holders.reason.client_creds_off"))
		assert.NotContains(t, disabledFlowOffRow, enEscapedText(t, "adminconsole.holders.reason.client_public"))
		activeClientRow := tableRowContaining(t, bothOut, `href="/admin/clients/23/permissions"`)
		assert.NotContains(t, activeClientRow, enEscapedText(t, "adminconsole.holders.reason.client_disabled"))
		assert.NotContains(t, activeClientRow, enEscapedText(t, "adminconsole.holders.reason.client_public"))
		assert.NotContains(t, activeClientRow, enEscapedText(t, "adminconsole.holders.reason.client_creds_off"))
		assertDistinctPagerLabels(t, bothOut,
			`href="/admin/resources/2/everyone-with-permission?clientsPage=1&amp;page=2&amp;permission=11"`,
			`href="/admin/resources/2/everyone-with-permission?clientsPage=2&amp;page=1&amp;permission=11"`,
		)
		assert.NotContains(t, bothOut, `id="usersAndGroupsRestrictedNotice"`)
		assert.NotContains(t, bothOut, `id="clientsRestrictedNotice"`)

		// Users-only reader (read-settings + read-users): sees users and groups, sees clients restricted notice with no count or client link.
		usersOnlyState := render.BuildHoldersPageState(true, false, baseURL, 1, 1, &api.GetHoldersResponse{
			UsersAndGroups: fullResp.UsersAndGroups,
		})
		usersOnlyOut := renderPageWithScope(t, renderer, "/admin/resources/2/everyone-with-permission", "/layouts/menu_layout.html", "/admin_resources_everyone_with_permission.html",
			makeBind(usersOnlyState), nil, "openid authserver:read-settings authserver:read-users", "en", settings)
		assert.Contains(t, usersOnlyOut, `id="usersAndGroupsTable"`)
		assert.Contains(t, usersOnlyOut, `id="clientsRestrictedNotice"`)
		assert.NotContains(t, usersOnlyOut, `id="clientsTable"`)
		assert.NotContains(t, usersOnlyOut, `id="clientsTotal"`)
		assert.NotContains(t, usersOnlyOut, `/admin/clients/`)

		// Clients-only reader (read-settings + read-clients): sees clients with named group as plain text (NO group link!),
		// role link still opens (read-clients holds roles.read), and users-and-groups restricted notice shows no count or user/group link.
		clientsOnlyState := render.BuildHoldersPageState(false, true, baseURL, 1, 1, &api.GetHoldersResponse{
			Clients: fullResp.Clients,
		})
		clientsOnlyOut := renderPageWithScope(t, renderer, "/admin/resources/2/everyone-with-permission", "/layouts/menu_layout.html", "/admin_resources_everyone_with_permission.html",
			makeBind(clientsOnlyState), nil, "openid authserver:read-settings authserver:read-clients", "en", settings)
		assert.Contains(t, clientsOnlyOut, `id="usersAndGroupsRestrictedNotice"`)
		assert.NotContains(t, clientsOnlyOut, `id="usersAndGroupsTable"`)
		assert.NotContains(t, clientsOnlyOut, `id="usersAndGroupsTotal"`)
		assert.NotContains(t, clientsOnlyOut, `/admin/users/`)
		assert.NotContains(t, clientsOnlyOut, `/admin/groups/`)
		assert.Contains(t, clientsOnlyOut, `id="clientsTable"`)
		assert.Contains(t, clientsOnlyOut, `href="/admin/clients/23/permissions"`)
		assert.Contains(t, clientsOnlyOut, `href="/admin/roles/13/permissions"`)
		assert.Contains(t, clientsOnlyOut, `><bdi dir="ltr">fulfilment</bdi></span>`)

		// Empty permitted parts show zero total and empty-state text.
		emptyState := render.BuildHoldersPageState(true, true, baseURL, 1, 1, &api.GetHoldersResponse{
			UsersAndGroups: &api.HolderPartResponse{Holders: []api.HolderResponse{}, Total: 0, Page: 1, Size: 10},
			Clients:        &api.HolderPartResponse{Holders: []api.HolderResponse{}, Total: 0, Page: 1, Size: 10},
		})
		emptyOut := renderPageWithScope(t, renderer, "/admin/resources/2/everyone-with-permission", "/layouts/menu_layout.html", "/admin_resources_everyone_with_permission.html",
			makeBind(emptyState), nil, "openid authserver:admin-read", "en", settings)
		assert.Contains(t, emptyOut, `id="usersAndGroupsTotal">0</span>`)
		assert.Contains(t, emptyOut, `id="clientsTotal">0</span>`)
		assert.NotContains(t, emptyOut, `id="usersAndGroupsTable"`)
		assert.NotContains(t, emptyOut, `id="clientsTable"`)
		assert.Contains(t, emptyOut, enEscapedText(t, "adminconsole.admin_resources.everyone_with_permission.users_and_groups_empty"))
		assert.Contains(t, emptyOut, enEscapedText(t, "adminconsole.admin_resources.everyone_with_permission.clients_empty"))

		// Resource with no permissions omits write-only hint for readers and shows it for writers.
		noPermsBind := map[string]interface{}{
			"resourceId":            int64(2),
			"resourceIdentifier":    "orders-api",
			"isSystemLevelResource": false,
			"permissions":           []api.ResourcePermissionResponse{},
		}
		noPermsReader := renderPageWithScope(t, renderer, "/admin/resources/2/everyone-with-permission", "/layouts/menu_layout.html", "/admin_resources_everyone_with_permission.html",
			noPermsBind, nil, "openid authserver:admin-read", "en", settings)
		assert.Contains(t, noPermsReader, enEscapedText(t, "adminconsole.admin_resources.common.no_permissions_readonly"))
		assert.NotContains(t, noPermsReader, enEscapedText(t, "adminconsole.admin_resources.everyone_with_permission.no_permissions"))

		noPermsWriter := renderPageWithScope(t, renderer, "/admin/resources/2/everyone-with-permission", "/layouts/menu_layout.html", "/admin_resources_everyone_with_permission.html",
			noPermsBind, nil, "openid authserver:manage-resources authserver:read-users", "en", settings)
		assert.Contains(t, noPermsWriter, enEscapedText(t, "adminconsole.admin_resources.everyone_with_permission.no_permissions"))
	})
}
