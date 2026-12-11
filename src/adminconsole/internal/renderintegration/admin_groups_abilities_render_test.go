package renderintegration

import (
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/admingrouphandlers"
	"github.com/leodip/goiabada/adminconsole/internal/pagination"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/assert"
)

func TestRender_AdminGroups_AbilitiesAndCallerCan(t *testing.T) {
	settings := &api.PublicSettingsResponse{AppName: "Test", SMTPEnabled: true}
	renderer := partialAccessRenderer()
	const manageOnlySentence = "Only a person who holds authserver:manage can change this."
	const nextSignInNote = "If they are signed in, they get this the next time they sign in."

	t.Run("groups list gates New group and per-row Delete on groups.write", func(t *testing.T) {
		bind := func() map[string]interface{} {
			return map[string]interface{}{
				"groups": []api.GroupResponse{
					{ID: 7, GroupIdentifier: "staff", Description: "Staff members", MemberCount: 2, IncludeInAccessToken: true},
				},
			}
		}

		reader := renderPageWithScope(t, renderer, "/admin/groups", "/layouts/menu_layout.html", "/admin_groups.html",
			bind(), nil, "openid authserver:read-users", "en", settings)
		assert.NotContains(t, reader, `/admin/groups/new`)
		assert.NotContains(t, reader, `/admin/groups/7/delete`)
		assert.Contains(t, reader, `/admin/groups/7/settings`)

		grantPerm := renderPageWithScope(t, renderer, "/admin/groups", "/layouts/menu_layout.html", "/admin_groups.html",
			bind(), nil, "openid authserver:grant-permissions", "en", settings)
		assert.NotContains(t, grantPerm, `/admin/groups/new`)
		assert.NotContains(t, grantPerm, `/admin/groups/7/delete`)

		writer := renderPageWithScope(t, renderer, "/admin/groups", "/layouts/menu_layout.html", "/admin_groups.html",
			bind(), nil, "openid authserver:manage-users", "en", settings)
		assert.Contains(t, writer, `/admin/groups/new`)
		assert.Contains(t, writer, `/admin/groups/7/delete`)
	})

	t.Run("group tabs hide Attributes without groups.attributes.read and Settings draws read-only or manage-only notice", func(t *testing.T) {
		group := &api.GroupResponse{
			ID:                   7,
			GroupIdentifier:      "staff",
			Description:          "Staff members",
			IncludeInAccessToken: true,
			IncludeInIDToken:     false,
		}
		bind := func(change bool) map[string]interface{} {
			return map[string]interface{}{
				"groupId":              group.ID,
				"storedGroup":          group,
				"callerCan":            api.GroupCallerCanResponse{Change: change},
				"groupIdentifier":      group.GroupIdentifier,
				"description":          group.Description,
				"includeInAccessToken": group.IncludeInAccessToken,
				"includeInIdToken":     group.IncludeInIDToken,
			}
		}

		grantPerm := renderPageWithScope(t, renderer, "/admin/groups/7/settings", "/layouts/menu_layout.html", "/admin_groups_settings.html",
			bind(true), nil, "openid authserver:grant-permissions", "en", settings)
		assert.Contains(t, grantPerm, `/admin/groups/7/settings`)
		assert.NotContains(t, grantPerm, `/admin/groups/7/attributes`)
		assert.Contains(t, grantPerm, `/admin/groups/7/permissions`)
		assert.Contains(t, grantPerm, `/admin/groups/7/roles`)
		assert.Contains(t, grantPerm, `/admin/groups/7/members`)
		assert.Contains(t, grantPerm, "staff")
		assert.Contains(t, grantPerm, "Staff members")
		assert.NotContains(t, grantPerm, `id="btnSave"`)
		assert.NotContains(t, grantPerm, `<input `)
		assert.NotContains(t, grantPerm, manageOnlySentence)

		reader := renderPageWithScope(t, renderer, "/admin/groups/7/settings", "/layouts/menu_layout.html", "/admin_groups_settings.html",
			bind(true), nil, "openid authserver:read-users", "en", settings)
		assert.Contains(t, reader, `/admin/groups/7/attributes`)
		assert.NotContains(t, reader, `id="btnSave"`)
		assert.NotContains(t, reader, `<input `)
		assert.NotContains(t, reader, manageOnlySentence)

		writerAllowed := renderPageWithScope(t, renderer, "/admin/groups/7/settings", "/layouts/menu_layout.html", "/admin_groups_settings.html",
			bind(true), nil, "openid authserver:manage-users", "en", settings)
		assert.Contains(t, writerAllowed, `id="btnSave"`)
		assert.Contains(t, writerAllowed, `id="groupIdentifier"`)
		assert.NotContains(t, writerAllowed, manageOnlySentence)

		writerBlocked := renderPageWithScope(t, renderer, "/admin/groups/7/settings", "/layouts/menu_layout.html", "/admin_groups_settings.html",
			bind(false), nil, "openid authserver:manage-users", "en", settings)
		assert.Contains(t, writerBlocked, manageOnlySentence)
		assert.NotContains(t, writerBlocked, `id="btnSave"`)
		assert.NotContains(t, writerBlocked, `<input `)
	})

	t.Run("attributes tab gates Add, edit link and Remove on groups.write and callerCan.change", func(t *testing.T) {
		bind := func(change bool) map[string]interface{} {
			return map[string]interface{}{
				"groupId":         int64(7),
				"groupIdentifier": "staff",
				"callerCan":       api.GroupCallerCanResponse{Change: change},
				"attributes": []api.GroupAttributeResponse{
					{ID: 12, GroupID: 7, Key: "dept", Value: "engineering", IncludeInAccessToken: true},
				},
			}
		}

		reader := renderPageWithScope(t, renderer, "/admin/groups/7/attributes", "/layouts/menu_layout.html", "/admin_groups_attributes.html",
			bind(true), nil, "openid authserver:read-users", "en", settings)
		assert.Contains(t, reader, "dept")
		assert.NotContains(t, reader, `/admin/groups/7/attributes/add`)
		assert.NotContains(t, reader, `/admin/groups/7/attributes/edit/12`)
		assert.NotContains(t, reader, `/admin/groups/7/attributes/remove/12`)
		assert.NotContains(t, reader, manageOnlySentence)

		writerBlocked := renderPageWithScope(t, renderer, "/admin/groups/7/attributes", "/layouts/menu_layout.html", "/admin_groups_attributes.html",
			bind(false), nil, "openid authserver:manage-users", "en", settings)
		assert.Contains(t, writerBlocked, manageOnlySentence)
		assert.NotContains(t, writerBlocked, `/admin/groups/7/attributes/add`)
		assert.NotContains(t, writerBlocked, `/admin/groups/7/attributes/edit/12`)
		assert.NotContains(t, writerBlocked, `/admin/groups/7/attributes/remove/12`)

		writerAllowed := renderPageWithScope(t, renderer, "/admin/groups/7/attributes", "/layouts/menu_layout.html", "/admin_groups_attributes.html",
			bind(true), nil, "openid authserver:manage-users", "en", settings)
		assert.Contains(t, writerAllowed, `/admin/groups/7/attributes/add`)
		assert.Contains(t, writerAllowed, `/admin/groups/7/attributes/edit/12`)
		assert.Contains(t, writerAllowed, `/admin/groups/7/attributes/remove/12`)
	})

	t.Run("members tab shows next-sign-in note and gates Add and Remove on groups.access.write and callerCan.change", func(t *testing.T) {
		bind := func(change bool) map[string]interface{} {
			return map[string]interface{}{
				"groupId":         int64(7),
				"groupIdentifier": "staff",
				"callerCan":       api.GroupCallerCanResponse{Change: change},
				"holderCanChange": map[int64]bool{3: true, 4: false},
				"pageResult": admingrouphandlers.PageResult{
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

		reader := renderPageWithScope(t, renderer, "/admin/groups/7/members", "/layouts/menu_layout.html", "/admin_groups_members.html",
			bind(true), nil, "openid authserver:read-users", "en", settings)
		assert.Contains(t, reader, nextSignInNote)
		assert.Contains(t, reader, `/admin/users/3/details`)
		assert.Contains(t, reader, `/admin/users/4/details`)
		assert.NotContains(t, reader, `/admin/groups/7/members/add`)
		assert.NotContains(t, reader, `/admin/groups/7/members/remove/3`)
		assert.NotContains(t, reader, `/admin/groups/7/members/remove/4`)
		assert.NotContains(t, reader, manageOnlySentence)

		grantAllowed := renderPageWithScope(t, renderer, "/admin/groups/7/members", "/layouts/menu_layout.html", "/admin_groups_members.html",
			bind(true), nil, "openid authserver:grant-permissions", "en", settings)
		assert.Contains(t, grantAllowed, nextSignInNote)
		assert.Contains(t, grantAllowed, `/admin/groups/7/members/add`)
		assert.Contains(t, grantAllowed, `/admin/groups/7/members/remove/3`)
		assert.Contains(t, grantAllowed, `admin@example.com`)
		assert.NotContains(t, grantAllowed, `/admin/groups/7/members/remove/4`)
		assert.NotContains(t, grantAllowed, manageOnlySentence)

		grantBlocked := renderPageWithScope(t, renderer, "/admin/groups/7/members", "/layouts/menu_layout.html", "/admin_groups_members.html",
			bind(false), nil, "openid authserver:grant-permissions", "en", settings)
		assert.Contains(t, grantBlocked, manageOnlySentence)
		assert.Contains(t, grantBlocked, nextSignInNote)
		assert.NotContains(t, grantBlocked, `/admin/groups/7/members/add`)
		assert.NotContains(t, grantBlocked, `/admin/groups/7/members/remove/3`)
		assert.NotContains(t, grantBlocked, `/admin/groups/7/members/remove/4`)
	})

	t.Run("members add page shows manage-only notice when callerCan.change is false", func(t *testing.T) {
		blocked := renderPageWithScope(t, renderer, "/admin/groups/7/members/add", "/layouts/menu_layout.html", "/admin_groups_members_add.html",
			map[string]interface{}{
				"groupId":         int64(7),
				"groupIdentifier": "admins",
				"callerCan":       api.GroupCallerCanResponse{Change: false},
			}, nil, "openid authserver:grant-permissions", "en", settings)
		assert.Contains(t, blocked, manageOnlySentence)
		assert.NotContains(t, blocked, `id="userSearchForm"`)
		assert.NotContains(t, blocked, `user-search.js`)
	})

	t.Run("permissions tab shows next-sign-in note, hides Remove on administrative permissions for non-full-admin, and respects callerCan.change", func(t *testing.T) {
		bind := func(change bool) map[string]interface{} {
			return map[string]interface{}{
				"group": struct {
					GroupID         int64
					GroupIdentifier string
				}{GroupID: 7, GroupIdentifier: "staff"},
				"callerCan": api.GroupCallerCanResponse{Change: change},
				"granted": []struct {
					ID               int64
					Scope            string
					IsAdministrative bool
				}{
					{ID: 1, Scope: "authserver:manage", IsAdministrative: true},
					{ID: 2, Scope: "orders:read", IsAdministrative: false},
				},
				"resources": []render.Choice{{ID: 1, Identifier: "orders", Label: "orders"}},
			}
		}

		grantPerm := renderPageWithScope(t, renderer, "/admin/groups/7/permissions", "/layouts/menu_layout.html", "/admin_groups_permissions.html",
			bind(true), nil, "openid authserver:grant-permissions", "en", settings)
		assert.Contains(t, grantPerm, nextSignInNote)
		assert.Contains(t, grantPerm, "authserver:manage")
		assert.NotContains(t, grantPerm, "Remove<span class=\"sr-only\"> authserver:manage</span>")
		assert.Contains(t, grantPerm, "Remove<span class=\"sr-only\"> orders:read</span>")
		assert.Contains(t, grantPerm, `id="resourcesSelect"`)
		assert.Contains(t, grantPerm, `id="btnSave"`)

		fullAdmin := renderPageWithScope(t, renderer, "/admin/groups/7/permissions", "/layouts/menu_layout.html", "/admin_groups_permissions.html",
			bind(true), nil, "openid authserver:manage", "en", settings)
		assert.Contains(t, fullAdmin, "Remove<span class=\"sr-only\"> authserver:manage</span>")
		assert.Contains(t, fullAdmin, "Remove<span class=\"sr-only\"> orders:read</span>")

		grantBlocked := renderPageWithScope(t, renderer, "/admin/groups/7/permissions", "/layouts/menu_layout.html", "/admin_groups_permissions.html",
			bind(false), nil, "openid authserver:grant-permissions", "en", settings)
		assert.Contains(t, grantBlocked, manageOnlySentence)
		assert.Contains(t, grantBlocked, nextSignInNote)
		assert.NotContains(t, grantBlocked, `id="btnSave"`)
		assert.NotContains(t, grantBlocked, `id="resourcesSelect"`)

		reader := renderPageWithScope(t, renderer, "/admin/groups/7/permissions", "/layouts/menu_layout.html", "/admin_groups_permissions.html",
			bind(true), nil, "openid authserver:read-users", "en", settings)
		assert.Contains(t, reader, nextSignInNote)
		assert.NotContains(t, reader, `id="btnSave"`)
		assert.NotContains(t, reader, `id="resourcesSelect"`)
		assert.NotContains(t, reader, `data-list-remove`)
		assert.NotContains(t, reader, manageOnlySentence)
	})

	t.Run("roles tab shows next-sign-in note, respects callerCan.change and gates controls", func(t *testing.T) {
		bind := func(change bool) map[string]interface{} {
			return map[string]interface{}{
				"group": struct {
					GroupID         int64
					GroupIdentifier string
				}{GroupID: 7, GroupIdentifier: "staff"},
				"callerCan": api.GroupCallerCanResponse{Change: change},
				"roles": []struct {
					ID             int64
					RoleIdentifier string
				}{{ID: 4, RoleIdentifier: "viewer"}},
				"roleChoices": []render.Choice{{ID: 4, Identifier: "viewer", Label: "viewer"}},
			}
		}

		reader := renderPageWithScope(t, renderer, "/admin/groups/7/roles", "/layouts/menu_layout.html", "/admin_groups_roles.html",
			bind(true), nil, "openid authserver:read-users", "en", settings)
		assert.Contains(t, reader, nextSignInNote)
		assert.Contains(t, reader, `href="/admin/roles/4/details"`)
		assert.NotContains(t, reader, `id="btnSave"`)
		assert.NotContains(t, reader, `id="rolesSelect"`)
		assert.NotContains(t, reader, manageOnlySentence)

		grantAllowed := renderPageWithScope(t, renderer, "/admin/groups/7/roles", "/layouts/menu_layout.html", "/admin_groups_roles.html",
			bind(true), nil, "openid authserver:grant-permissions", "en", settings)
		assert.Contains(t, grantAllowed, nextSignInNote)
		assert.Contains(t, grantAllowed, `id="btnSave"`)
		assert.Contains(t, grantAllowed, `id="rolesSelect"`)

		grantBlocked := renderPageWithScope(t, renderer, "/admin/groups/7/roles", "/layouts/menu_layout.html", "/admin_groups_roles.html",
			bind(false), nil, "openid authserver:grant-permissions", "en", settings)
		assert.Contains(t, grantBlocked, manageOnlySentence)
		assert.Contains(t, grantBlocked, nextSignInNote)
		assert.NotContains(t, grantBlocked, `id="btnSave"`)
		assert.NotContains(t, grantBlocked, `id="rolesSelect"`)
	})

	t.Run("delete page shows manage-only sentence when callerCan.change is false", func(t *testing.T) {
		out := renderPageWithScope(t, renderer, "/admin/groups/7/delete", "/layouts/menu_layout.html", "/admin_groups_delete.html",
			map[string]interface{}{
				"group":        &api.GroupResponse{ID: 7, GroupIdentifier: "admins", Description: "Administrators"},
				"callerCan":    api.GroupCallerCanResponse{Change: false},
				"countOfUsers": 1,
			}, nil, "openid authserver:manage-users", "en", settings)
		assert.Contains(t, out, manageOnlySentence)
		assert.NotContains(t, out, `id="btnDelete"`)
		assert.NotContains(t, out, `id="groupIdentifier"`)
	})
}
