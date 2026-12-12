package renderintegration

import (
	"strings"
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminuserhandlers"
	"github.com/leodip/goiabada/adminconsole/internal/pagination"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/assert"
)

func TestRender_AdminUsers_AbilitiesAndCallerCan(t *testing.T) {
	settings := &api.PublicSettingsResponse{AppName: "Test", SMTPEnabled: true}
	renderer := partialAccessRenderer()
	const manageOnlySentence = "Only a person who holds authserver:manage can change this."
	const nextSignInNote = "If they are signed in, they get this the next time they sign in."

	t.Run("users list gates New user and per-row Delete on users.write", func(t *testing.T) {
		bind := func() map[string]interface{} {
			return map[string]interface{}{
				"pageResult": adminuserhandlers.PageResult{
					Users:    []api.UserResponse{{ID: 7, Email: "ada@example.com", Enabled: true}},
					Total:    1,
					Page:     1,
					PageSize: 10,
				},
				"paginator":     pagination.New(1, 10, 1, 5),
				"paginatorLink": "/admin/users",
			}
		}

		support := renderPageWithScope(t, renderer, "/admin/users", "/layouts/menu_layout.html", "/admin_users.html",
			bind(), nil, "openid authserver:support-users", "en", settings)
		assert.NotContains(t, support, `/admin/users/new`)
		assert.NotContains(t, support, `/admin/users/7/delete`)
		assert.Contains(t, support, `/admin/users/7/details`)

		writer := renderPageWithScope(t, renderer, "/admin/users", "/layouts/menu_layout.html", "/admin_users.html",
			bind(), nil, "openid authserver:manage-users", "en", settings)
		assert.Contains(t, writer, `/admin/users/new`)
		assert.Contains(t, writer, `/admin/users/7/delete`)
	})

	t.Run("user header and tabs match support-users vs paired export scopes", func(t *testing.T) {
		bind := func(change bool) map[string]interface{} {
			return map[string]interface{}{
				"user":         &api.UserResponse{ID: 7, Email: "ada@example.com", Enabled: true},
				"userFullName": "Ada Lovelace",
				"callerCan":    api.UserCallerCanResponse{Change: change},
				"page":         "1",
				"query":        "",
			}
		}

		support := renderPageWithScope(t, renderer, "/admin/users/7/details", "/layouts/menu_layout.html", "/admin_users_details.html",
			bind(true), nil, "openid authserver:support-users", "en", settings)
		assert.NotContains(t, support, `/admin/settings/audit-log-viewer?userId=7`)
		assert.NotContains(t, support, `/admin/users/7/export`)
		assert.Contains(t, support, `/admin/users/7/details`)
		assert.Contains(t, support, `/admin/users/7/authentication`)
		assert.Contains(t, support, `/admin/users/7/sessions`)
		assert.NotContains(t, support, `/admin/users/7/permissions`)
		assert.NotContains(t, support, `/admin/users/7/groups`)
		assert.NotContains(t, support, `/admin/users/7/roles`)
		assert.NotContains(t, support, `/admin/users/7/attributes`)
		assert.NotContains(t, support, `/admin/users/7/connected-clients`)
		assert.NotContains(t, support, `/admin/users/7/legal-documents`)
		assert.Contains(t, support, `id="enabledDisabled"`)
		assert.Contains(t, support, `id="btnSave"`)
		assert.NotContains(t, support, manageOnlySentence)

		supportOnAdmin := renderPageWithScope(t, renderer, "/admin/users/7/details", "/layouts/menu_layout.html", "/admin_users_details.html",
			bind(false), nil, "openid authserver:support-users", "en", settings)
		assert.Contains(t, supportOnAdmin, manageOnlySentence)
		assert.NotContains(t, supportOnAdmin, `id="enabledDisabled"`)
		assert.NotContains(t, supportOnAdmin, `id="btnSave"`)

		paired := renderPageWithScope(t, renderer, "/admin/users/7/details", "/layouts/menu_layout.html", "/admin_users_details.html",
			bind(true), nil, "openid authserver:read-users authserver:read-audit-log", "en", settings)
		assert.Contains(t, paired, `/admin/settings/audit-log-viewer?userId=7`)
		assert.Contains(t, paired, `/admin/users/7/export`)
		assert.NotContains(t, paired, `id="enabledDisabled"`)
		assert.NotContains(t, paired, `id="btnSave"`)
		assert.NotContains(t, paired, manageOnlySentence)
	})

	t.Run("email tab for support-users is read-only without Save or manage-only notice", func(t *testing.T) {
		out := renderPageWithScope(t, renderer, "/admin/users/7/email", "/layouts/menu_layout.html", "/admin_users_email.html",
			map[string]interface{}{
				"user":          &api.UserResponse{ID: 7, Email: "ada@example.com", EmailVerified: true},
				"callerCan":     api.UserCallerCanResponse{Change: true},
				"email":         "ada@example.com",
				"emailVerified": true,
				"page":          "1",
				"query":         "",
			}, nil, "openid authserver:support-users", "en", settings)
		assert.Contains(t, out, "ada@example.com")
		assert.NotContains(t, out, `id="btnSave"`)
		assert.NotContains(t, out, `<input `)
		assert.NotContains(t, out, manageOnlySentence)
	})

	t.Run("delete page shows the manage-only sentence when callerCan.change is false", func(t *testing.T) {
		out := renderPageWithScope(t, renderer, "/admin/users/7/delete", "/layouts/menu_layout.html", "/admin_users_delete.html",
			map[string]interface{}{
				"user":         &api.UserResponse{ID: 7, Email: "admin@example.com"},
				"userFullName": "Admin User",
				"callerCan":    api.UserCallerCanResponse{Change: false},
				"page":         "1",
				"query":        "",
			}, nil, "openid authserver:manage-users", "en", settings)
		assert.Contains(t, out, manageOnlySentence)
		assert.NotContains(t, out, `id="btnDelete"`)
		assert.NotContains(t, out, `id="email"`)
	})

	t.Run("permissions tab shows next-sign-in note and hides Remove on administrative permissions for non-full-admin", func(t *testing.T) {
		bind := func(change bool) map[string]interface{} {
			return map[string]interface{}{
				"user":      &api.UserResponse{ID: 7, Email: "ada@example.com"},
				"callerCan": api.UserCallerCanResponse{Change: change},
				"granted": []struct {
					ID               int64
					Scope            string
					IsAdministrative bool
				}{
					{ID: 1, Scope: "authserver:manage", IsAdministrative: true},
					{ID: 2, Scope: "orders:read", IsAdministrative: false},
				},
				"resources": []render.Choice{{ID: 1, Identifier: "orders", Label: "orders"}},
				"page":      "1",
				"query":     "",
			}
		}

		grantPerm := renderPageWithScope(t, renderer, "/admin/users/7/permissions", "/layouts/menu_layout.html", "/admin_users_permissions.html",
			bind(true), nil, "openid authserver:grant-permissions", "en", settings)
		assert.Contains(t, grantPerm, nextSignInNote)
		assert.Contains(t, grantPerm, "authserver:manage")
		assert.NotContains(t, grantPerm, "Remove<span class=\"sr-only\"> authserver:manage</span>")
		assert.Contains(t, grantPerm, "Remove<span class=\"sr-only\"> orders:read</span>")

		fullAdmin := renderPageWithScope(t, renderer, "/admin/users/7/permissions", "/layouts/menu_layout.html", "/admin_users_permissions.html",
			bind(true), nil, "openid authserver:manage", "en", settings)
		assert.Contains(t, fullAdmin, "Remove<span class=\"sr-only\"> authserver:manage</span>")
		assert.Contains(t, fullAdmin, "Remove<span class=\"sr-only\"> orders:read</span>")

		reader := renderPageWithScope(t, renderer, "/admin/users/7/permissions", "/layouts/menu_layout.html", "/admin_users_permissions.html",
			bind(true), nil, "openid authserver:read-users", "en", settings)
		assert.Contains(t, reader, nextSignInNote)
		assert.NotContains(t, reader, `id="btnSave"`)
		assert.NotContains(t, reader, `id="resourcesSelect"`)
		assert.NotContains(t, reader, `data-list-remove`)
	})

	t.Run("permissions tab shows effective permissions above direct grants, gates route links, explains disabled user, and isolates direct rows", func(t *testing.T) {
		effective := &api.GetEffectivePermissionsResponse{
			Permissions: []api.EffectivePermissionResponse{
				{
					ID:                   101,
					PermissionIdentifier: "refund",
					Description:          "Refund orders",
					ResourceID:           10,
					ResourceIdentifier:   "orders-api",
					Routes: []api.PermissionRouteResponse{
						{Kind: api.PermissionRouteKindDirect},
						{Kind: api.PermissionRouteKindGroupRole, RoleID: 20, RoleIdentifier: "order-manager", GroupID: 30, GroupIdentifier: "fulfilment"},
					},
				},
				{
					ID:                   102,
					PermissionIdentifier: "write",
					ResourceID:           11,
					ResourceIdentifier:   "blog-api",
					Routes: []api.PermissionRouteResponse{
						{Kind: api.PermissionRouteKindRole, RoleID: 21, RoleIdentifier: "blog-editor"},
					},
				},
				{
					ID:                   103,
					PermissionIdentifier: "read",
					ResourceID:           12,
					ResourceIdentifier:   "stock-api",
					Routes: []api.PermissionRouteResponse{
						{Kind: api.PermissionRouteKindGroup, GroupID: 30, GroupIdentifier: "fulfilment"},
					},
				},
			},
			Total: 12,
			Page:  1,
			Size:  10,
		}
		bind := func(enabled bool) map[string]interface{} {
			return map[string]interface{}{
				"user":      &api.UserResponse{ID: 7, Email: "ana@example.com", Enabled: enabled},
				"callerCan": api.UserCallerCanResponse{Change: true},
				"granted": []struct {
					ID               int64
					Scope            string
					IsAdministrative bool
				}{
					{ID: 101, Scope: "orders-api:refund", IsAdministrative: false},
				},
				"effectivePermissions":   effective,
				"effectivePaginator":     pagination.New(12, 10, 1, 5),
				"effectivePaginatorLink": "/admin/users/7/permissions?page=2&query=ana",
				"resources":              []render.Choice{{ID: 10, Identifier: "orders-api", Label: "orders-api"}},
				"page":                   "2",
				"query":                  "ana",
			}
		}

		// Writer with users.access.read + groups.read + roles.read sees effective section above direct form and all route links.
		writer := renderPageWithScope(t, renderer, "/admin/users/7/permissions", "/layouts/menu_layout.html", "/admin_users_permissions.html",
			bind(true), nil, "openid authserver:grant-permissions", "en", settings)
		effIdx := strings.Index(writer, `id="effectivePermissionsTable"`)
		formIdx := strings.Index(writer, `id="permissionListForm"`)
		assert.Positive(t, effIdx, "effective permissions table must render")
		assert.Greater(t, formIdx, effIdx, "effective permissions must appear above the direct form")
		assert.Contains(t, writer, `orders-api:refund`)
		assert.Contains(t, writer, `blog-api:write`)
		assert.Contains(t, writer, `stock-api:read`)
		assert.Contains(t, writer, `href="/admin/roles/20/permissions"`)
		assert.Contains(t, writer, `href="/admin/roles/21/permissions"`)
		assert.Contains(t, writer, `href="/admin/groups/30/permissions"`)
		assert.Contains(t, writer, `href="/admin/groups/30/roles"`)
		assert.Contains(t, writer, `effectivePage=2`)
		assert.Contains(t, writer, `page=2`)
		assert.Contains(t, writer, `query=ana`)
		// Only the direct grant (101) may carry data-id in the direct table; inherited rows (102, 103) must never enter the form.
		assert.Contains(t, writer, `<tr data-id="101">`)
		assert.NotContains(t, writer, `data-id="102"`)
		assert.NotContains(t, writer, `data-id="103"`)
		assert.NotContains(t, writer, `id="disabledUserEffectiveNotice"`)

		// Disabled user still lists effective permissions and explains why they cannot be used right now.
		disabled := renderPageWithScope(t, renderer, "/admin/users/7/permissions", "/layouts/menu_layout.html", "/admin_users_permissions.html",
			bind(false), nil, "openid authserver:read-users", "en", settings)
		assert.Contains(t, disabled, `id="disabledUserEffectiveNotice"`)
		assert.Contains(t, disabled, `id="effectivePermissionsTable"`)
		assert.Greater(t, strings.Index(disabled, `id="permissionsTable"`), strings.Index(disabled, `id="effectivePermissionsTable"`),
			"effective permissions must appear above the direct list for readers too")

		// A caller lacking groups.read and roles.read sees identifiers as plain text with no links.
		noLinks := renderPageWithScope(t, renderer, "/admin/users/7/permissions", "/layouts/menu_layout.html", "/admin_users_permissions.html",
			bind(true), nil, "openid authserver:support-users", "en", settings)
		assert.Contains(t, noLinks, "order-manager")
		assert.Contains(t, noLinks, "fulfilment")
		assert.NotContains(t, noLinks, `href="/admin/roles/20/permissions"`)
		assert.NotContains(t, noLinks, `href="/admin/groups/30/permissions"`)
		assert.NotContains(t, noLinks, `href="/admin/groups/30/roles"`)
	})

	t.Run("groups and roles tabs show next-sign-in note and gate links", func(t *testing.T) {
		groupsOut := renderPageWithScope(t, renderer, "/admin/users/7/groups", "/layouts/menu_layout.html", "/admin_users_groups.html",
			map[string]interface{}{
				"user":      &api.UserResponse{ID: 7, Email: "ada@example.com"},
				"callerCan": api.UserCallerCanResponse{Change: true},
				"memberships": []struct {
					ID              int64
					GroupIdentifier string
				}{{ID: 3, GroupIdentifier: "staff"}},
				"groupChoices": []render.Choice{{ID: 3, Identifier: "staff", Label: "staff"}},
				"page":         "1",
				"query":        "",
			}, nil, "openid authserver:read-users", "en", settings)
		assert.Contains(t, groupsOut, nextSignInNote)
		assert.Contains(t, groupsOut, `href="/admin/groups/3/settings"`)
		assert.NotContains(t, groupsOut, `id="btnSave"`)

		rolesWithoutRead := renderPageWithScope(t, renderer, "/admin/users/7/roles", "/layouts/menu_layout.html", "/admin_users_roles.html",
			map[string]interface{}{
				"user":      &api.UserResponse{ID: 7, Email: "ada@example.com"},
				"callerCan": api.UserCallerCanResponse{Change: true},
				"roles": []struct {
					ID             int64
					RoleIdentifier string
				}{{ID: 4, RoleIdentifier: "viewer"}},
				"page":  "1",
				"query": "",
			}, nil, "openid authserver:support-users", "en", settings)
		assert.Contains(t, rolesWithoutRead, nextSignInNote)
		assert.Contains(t, rolesWithoutRead, "viewer")
		assert.NotContains(t, rolesWithoutRead, `href="/admin/roles/4/details"`)
	})

	t.Run("legal documents tab gates View text on legal-documents.read", func(t *testing.T) {
		bind := func() map[string]interface{} {
			return map[string]interface{}{
				"user": &api.UserResponse{ID: 7, Email: "ada@example.com"},
				"acceptances": []api.LegalDocumentAcceptanceResponse{
					{LegalDocumentID: 2, Title: "Terms", ShortName: "terms", Version: 1},
				},
				"page":  "1",
				"query": "",
			}
		}

		noLegal := renderPageWithScope(t, renderer, "/admin/users/7/legal-documents", "/layouts/menu_layout.html", "/admin_users_legal_documents.html",
			bind(), nil, "openid authserver:read-users", "en", settings)
		assert.NotContains(t, noLegal, `/admin/legal-documents/2/versions/1`)

		withLegal := renderPageWithScope(t, renderer, "/admin/users/7/legal-documents", "/layouts/menu_layout.html", "/admin_users_legal_documents.html",
			bind(), nil, "openid authserver:read-users authserver:read-settings", "en", settings)
		assert.Contains(t, withLegal, `/admin/legal-documents/2/versions/1`)
	})
}
