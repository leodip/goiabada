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

	t.Run("groups list gates New group on groups.write and per-row Delete on callerCan.delete", func(t *testing.T) {
		bind := func() map[string]interface{} {
			return map[string]interface{}{
				"groups": []api.GroupListItemResponse{
					{
						GroupResponse: api.GroupResponse{ID: 7, GroupIdentifier: "staff", Description: "Staff members", MemberCount: 2, IncludeInAccessToken: true},
						CallerCan:     api.GroupCallerCanResponse{Change: true, ChangeHoldings: true, Delete: true},
					},
					{
						GroupResponse: api.GroupResponse{ID: 8, GroupIdentifier: "warehouse", MemberCount: 1, ClientMemberCount: 2},
						CallerCan:     api.GroupCallerCanResponse{Change: true, ChangeHoldings: false, Delete: false},
					},
					{
						GroupResponse: api.GroupResponse{ID: 9, GroupIdentifier: "admins", MemberCount: 1},
						CallerCan:     api.GroupCallerCanResponse{Change: false, ChangeHoldings: false, Delete: false},
					},
				},
			}
		}

		reader := renderPageWithScope(t, renderer, "/admin/groups", "/layouts/menu_layout.html", "/admin_groups.html",
			bind(), nil, "openid authserver:read-users", "en", settings)
		assert.NotContains(t, reader, `/admin/groups/new`)
		assert.NotContains(t, reader, `/admin/groups/7/delete`)
		assert.NotContains(t, reader, `/admin/groups/8/delete`)
		assert.NotContains(t, reader, `/admin/groups/9/delete`)
		assert.Contains(t, reader, `/admin/groups/7/settings`)

		grantPerm := renderPageWithScope(t, renderer, "/admin/groups", "/layouts/menu_layout.html", "/admin_groups.html",
			bind(), nil, "openid authserver:grant-permissions", "en", settings)
		assert.NotContains(t, grantPerm, `/admin/groups/new`)
		assert.NotContains(t, grantPerm, `/admin/groups/7/delete`)

		writer := renderPageWithScope(t, renderer, "/admin/groups", "/layouts/menu_layout.html", "/admin_groups.html",
			bind(), nil, "openid authserver:manage-users", "en", settings)
		assert.Contains(t, writer, `/admin/groups/new`)
		assert.Contains(t, writer, `/admin/groups/7/delete`)
		assert.NotContains(t, writer, `/admin/groups/8/delete`)
		assert.NotContains(t, writer, `/admin/groups/9/delete`)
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

	t.Run("members tab shows next-sign-in note, separates users and clients, and gates controls by each area's abilities and callerCan", func(t *testing.T) {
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
				"paginator":             pagination.New(2, 10, 1, 5),
				"usersPaginatorLink":    "/admin/groups/7/members",
				"clientMemberCount":     2,
				"clientHolderCanChange": map[int64]bool{10: true, 11: false},
				"clientsPageResult": struct {
					Page     int
					PageSize int
					Total    int
					Clients  []api.ClientResponse
				}{
					Page:     1,
					PageSize: 10,
					Total:    2,
					Clients: []api.ClientResponse{
						{ID: 10, ClientIdentifier: "warehouse-sync", Description: "Warehouse sync", Enabled: true},
						{ID: 11, ClientIdentifier: "admin-tool", Description: "Admin tool", Enabled: true},
					},
				},
				"clientsPaginator":     pagination.New(2, 10, 1, 5),
				"clientsPaginatorLink": "/admin/groups/7/members",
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
		assert.Contains(t, reader, `id="clientMembersCountOnly"`)
		assert.Contains(t, reader, "2")
		assert.NotContains(t, reader, `id="clientsTable"`)
		assert.NotContains(t, reader, "warehouse-sync")
		assert.NotContains(t, reader, `/admin/groups/7/members/clients/add`)
		assert.NotContains(t, reader, `/admin/groups/7/members/clients/remove/10`)

		grantAllowed := renderPageWithScope(t, renderer, "/admin/groups/7/members", "/layouts/menu_layout.html", "/admin_groups_members.html",
			bind(true), nil, "openid authserver:grant-permissions", "en", settings)
		assert.Contains(t, grantAllowed, nextSignInNote)
		assert.Contains(t, grantAllowed, `/admin/groups/7/members/add`)
		assert.Contains(t, grantAllowed, `/admin/groups/7/members/remove/3`)
		assert.Contains(t, grantAllowed, `admin@example.com`)
		assert.NotContains(t, grantAllowed, `/admin/groups/7/members/remove/4`)
		assert.NotContains(t, grantAllowed, manageOnlySentence)
		assert.Contains(t, grantAllowed, `id="clientMembersCountOnly"`)
		assert.NotContains(t, grantAllowed, `id="clientsTable"`)
		assert.NotContains(t, grantAllowed, `/admin/groups/7/members/clients/add`)

		grantBlocked := renderPageWithScope(t, renderer, "/admin/groups/7/members", "/layouts/menu_layout.html", "/admin_groups_members.html",
			bind(false), nil, "openid authserver:grant-permissions", "en", settings)
		assert.Contains(t, grantBlocked, manageOnlySentence)
		assert.Contains(t, grantBlocked, nextSignInNote)
		assert.NotContains(t, grantBlocked, `/admin/groups/7/members/add`)
		assert.NotContains(t, grantBlocked, `/admin/groups/7/members/remove/3`)
		assert.NotContains(t, grantBlocked, `/admin/groups/7/members/remove/4`)

		clientReader := renderPageWithScope(t, renderer, "/admin/groups/7/members", "/layouts/menu_layout.html", "/admin_groups_members.html",
			bind(true), nil, "openid authserver:read-users authserver:read-clients", "en", settings)
		assert.Contains(t, clientReader, `id="clientsTable"`)
		assert.Contains(t, clientReader, `/admin/clients/10/settings`)
		assert.Contains(t, clientReader, `warehouse-sync`)
		assert.NotContains(t, clientReader, `id="clientMembersCountOnly"`)
		assert.NotContains(t, clientReader, `/admin/groups/7/members/clients/add`)
		assert.NotContains(t, clientReader, `/admin/groups/7/members/clients/remove/10`)
		assert.NotContains(t, clientReader, manageOnlySentence)

		clientWriterAllowed := renderPageWithScope(t, renderer, "/admin/groups/7/members", "/layouts/menu_layout.html", "/admin_groups_members.html",
			bind(true), nil, "openid authserver:read-users authserver:manage-clients", "en", settings)
		assert.NotContains(t, clientWriterAllowed, `/admin/groups/7/members/add`)
		assert.NotContains(t, clientWriterAllowed, `/admin/groups/7/members/remove/3`)
		assert.Contains(t, clientWriterAllowed, `/admin/groups/7/members/clients/add`)
		assert.Contains(t, clientWriterAllowed, `/admin/groups/7/members/clients/remove/10`)
		assert.NotContains(t, clientWriterAllowed, `/admin/groups/7/members/clients/remove/11`)
		assert.Contains(t, clientWriterAllowed, `row-actions.js`)
		assert.NotContains(t, clientWriterAllowed, manageOnlySentence)

		clientWriterBlocked := renderPageWithScope(t, renderer, "/admin/groups/7/members", "/layouts/menu_layout.html", "/admin_groups_members.html",
			bind(false), nil, "openid authserver:read-users authserver:manage-clients", "en", settings)
		assert.Contains(t, clientWriterBlocked, manageOnlySentence)
		assert.NotContains(t, clientWriterBlocked, `/admin/groups/7/members/clients/add`)
		assert.NotContains(t, clientWriterBlocked, `/admin/groups/7/members/clients/remove/10`)
		assert.NotContains(t, clientWriterBlocked, `row-actions.js`)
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

	t.Run("client members add page renders search form when allowed and manage-only notice when callerCan.change is false", func(t *testing.T) {
		allowed := renderPageWithScope(t, renderer, "/admin/groups/7/members/clients/add", "/layouts/menu_layout.html", "/admin_groups_members_clients_add.html",
			map[string]interface{}{
				"groupId":         int64(7),
				"groupIdentifier": "warehouse",
				"callerCan":       api.GroupCallerCanResponse{Change: true},
			}, nil, "openid authserver:read-users authserver:manage-clients", "en", settings)
		assert.Contains(t, allowed, `id="holderSearchForm"`)
		assert.Contains(t, allowed, `data-search-url="/admin/groups/7/members/clients/search"`)
		assert.Contains(t, allowed, `data-add-url="/admin/groups/7/members/clients/add?clientId={id}"`)
		assert.Contains(t, allowed, `role-holder-search.js`)
		assert.NotContains(t, allowed, manageOnlySentence)

		blocked := renderPageWithScope(t, renderer, "/admin/groups/7/members/clients/add", "/layouts/menu_layout.html", "/admin_groups_members_clients_add.html",
			map[string]interface{}{
				"groupId":         int64(7),
				"groupIdentifier": "admins",
				"callerCan":       api.GroupCallerCanResponse{Change: false},
			}, nil, "openid authserver:read-users authserver:manage-clients", "en", settings)
		assert.Contains(t, blocked, manageOnlySentence)
		assert.NotContains(t, blocked, `id="holderSearchForm"`)
		assert.NotContains(t, blocked, `role-holder-search.js`)
	})

	t.Run("members tab paginates users and clients independently with distinct nav labels", func(t *testing.T) {
		out := renderPageWithScope(t, renderer, "/admin/groups/7/members?page=2&clientsPage=2", "/layouts/menu_layout.html", "/admin_groups_members.html",
			map[string]interface{}{
				"groupId":              int64(7),
				"groupIdentifier":      "staff",
				"callerCan":            api.GroupCallerCanResponse{Change: true},
				"pageResult":           admingrouphandlers.PageResult{Page: 2, PageSize: 10, Total: 25, Users: []api.UserResponse{{ID: 3, Email: "ada@example.com", Subject: "sub-3"}}},
				"paginator":            pagination.New(25, 10, 2, 5),
				"usersPaginatorLink":   "/admin/groups/7/members?clientsPage=2",
				"clientMemberCount":    15,
				"clientsPageResult":    admingrouphandlers.ClientsPageResult{Page: 2, PageSize: 10, Total: 15, Clients: []api.ClientResponse{{ID: 10, ClientIdentifier: "warehouse-sync", Enabled: true}}},
				"clientsPaginator":     pagination.New(15, 10, 2, 5),
				"clientsPaginatorLink": "/admin/groups/7/members?page=2",
			}, nil, "openid authserver:read-users authserver:read-clients", "en", settings)

		assert.Contains(t, out, `aria-label="Users pagination"`)
		assert.Contains(t, out, `aria-label="Clients pagination"`)
		assert.Contains(t, out, `/admin/groups/7/members?clientsPage=2&amp;page=3`)
		assert.Contains(t, out, `/admin/groups/7/members?clientsPage=1&amp;page=2`)
	})

	t.Run("permissions tab shows next-sign-in note, hides Remove on administrative permissions for non-full-admin, and respects callerCan.changeHoldings", func(t *testing.T) {
		bind := func(cc api.GroupCallerCanResponse) map[string]interface{} {
			return map[string]interface{}{
				"group": struct {
					GroupID         int64
					GroupIdentifier string
				}{GroupID: 7, GroupIdentifier: "staff"},
				"callerCan": cc,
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
			bind(api.GroupCallerCanResponse{Change: true, ChangeHoldings: true}), nil, "openid authserver:grant-permissions", "en", settings)
		assert.Contains(t, grantPerm, nextSignInNote)
		assert.Contains(t, grantPerm, "authserver:manage")
		assert.NotContains(t, grantPerm, "Remove<span class=\"sr-only\"> authserver:manage</span>")
		assert.Contains(t, grantPerm, "Remove<span class=\"sr-only\"> orders:read</span>")
		assert.Contains(t, grantPerm, `id="resourcesSelect"`)
		assert.Contains(t, grantPerm, `id="btnSave"`)

		fullAdmin := renderPageWithScope(t, renderer, "/admin/groups/7/permissions", "/layouts/menu_layout.html", "/admin_groups_permissions.html",
			bind(api.GroupCallerCanResponse{Change: true, ChangeHoldings: true}), nil, "openid authserver:manage", "en", settings)
		assert.Contains(t, fullAdmin, "Remove<span class=\"sr-only\"> authserver:manage</span>")
		assert.Contains(t, fullAdmin, "Remove<span class=\"sr-only\"> orders:read</span>")

		grantBlockedByManage := renderPageWithScope(t, renderer, "/admin/groups/7/permissions", "/layouts/menu_layout.html", "/admin_groups_permissions.html",
			bind(api.GroupCallerCanResponse{Change: false, ChangeHoldings: false}), nil, "openid authserver:grant-permissions", "en", settings)
		assert.Contains(t, grantBlockedByManage, manageOnlySentence)
		assert.NotContains(t, grantBlockedByManage, "authserver:manage-clients")
		assert.Contains(t, grantBlockedByManage, nextSignInNote)
		assert.NotContains(t, grantBlockedByManage, `id="btnSave"`)
		assert.NotContains(t, grantBlockedByManage, `id="resourcesSelect"`)

		grantBlockedByClients := renderPageWithScope(t, renderer, "/admin/groups/7/permissions", "/layouts/menu_layout.html", "/admin_groups_permissions.html",
			bind(api.GroupCallerCanResponse{Change: true, ChangeHoldings: false}), nil, "openid authserver:grant-permissions", "en", settings)
		assert.NotContains(t, grantBlockedByClients, manageOnlySentence)
		assert.Contains(t, grantBlockedByClients, "authserver:manage-clients")
		assert.NotContains(t, grantBlockedByClients, `id="btnSave"`)
		assert.NotContains(t, grantBlockedByClients, `id="resourcesSelect"`)
		assert.NotContains(t, grantBlockedByClients, `permission-list.js`)

		reader := renderPageWithScope(t, renderer, "/admin/groups/7/permissions", "/layouts/menu_layout.html", "/admin_groups_permissions.html",
			bind(api.GroupCallerCanResponse{Change: true, ChangeHoldings: false}), nil, "openid authserver:read-users", "en", settings)
		assert.Contains(t, reader, nextSignInNote)
		assert.NotContains(t, reader, `id="btnSave"`)
		assert.NotContains(t, reader, `id="resourcesSelect"`)
		assert.NotContains(t, reader, `data-list-remove`)
		assert.NotContains(t, reader, manageOnlySentence)
		assert.NotContains(t, reader, "authserver:manage-clients")
	})

	t.Run("roles tab shows next-sign-in note, respects callerCan.changeHoldings and gates controls", func(t *testing.T) {
		bind := func(cc api.GroupCallerCanResponse) map[string]interface{} {
			return map[string]interface{}{
				"group": struct {
					GroupID         int64
					GroupIdentifier string
				}{GroupID: 7, GroupIdentifier: "staff"},
				"callerCan": cc,
				"roles": []struct {
					ID             int64
					RoleIdentifier string
				}{{ID: 4, RoleIdentifier: "viewer"}},
				"roleChoices": []render.Choice{{ID: 4, Identifier: "viewer", Label: "viewer"}},
			}
		}

		reader := renderPageWithScope(t, renderer, "/admin/groups/7/roles", "/layouts/menu_layout.html", "/admin_groups_roles.html",
			bind(api.GroupCallerCanResponse{Change: true, ChangeHoldings: false}), nil, "openid authserver:read-users", "en", settings)
		assert.Contains(t, reader, nextSignInNote)
		assert.Contains(t, reader, `href="/admin/roles/4/details"`)
		assert.NotContains(t, reader, `id="btnSave"`)
		assert.NotContains(t, reader, `id="rolesSelect"`)
		assert.NotContains(t, reader, manageOnlySentence)
		assert.NotContains(t, reader, "authserver:manage-clients")

		grantAllowed := renderPageWithScope(t, renderer, "/admin/groups/7/roles", "/layouts/menu_layout.html", "/admin_groups_roles.html",
			bind(api.GroupCallerCanResponse{Change: true, ChangeHoldings: true}), nil, "openid authserver:grant-permissions", "en", settings)
		assert.Contains(t, grantAllowed, nextSignInNote)
		assert.Contains(t, grantAllowed, `id="btnSave"`)
		assert.Contains(t, grantAllowed, `id="rolesSelect"`)

		grantBlockedByManage := renderPageWithScope(t, renderer, "/admin/groups/7/roles", "/layouts/menu_layout.html", "/admin_groups_roles.html",
			bind(api.GroupCallerCanResponse{Change: false, ChangeHoldings: false}), nil, "openid authserver:grant-permissions", "en", settings)
		assert.Contains(t, grantBlockedByManage, manageOnlySentence)
		assert.NotContains(t, grantBlockedByManage, "authserver:manage-clients")
		assert.Contains(t, grantBlockedByManage, nextSignInNote)
		assert.NotContains(t, grantBlockedByManage, `id="btnSave"`)
		assert.NotContains(t, grantBlockedByManage, `id="rolesSelect"`)

		grantBlockedByClients := renderPageWithScope(t, renderer, "/admin/groups/7/roles", "/layouts/menu_layout.html", "/admin_groups_roles.html",
			bind(api.GroupCallerCanResponse{Change: true, ChangeHoldings: false}), nil, "openid authserver:grant-permissions", "en", settings)
		assert.NotContains(t, grantBlockedByClients, manageOnlySentence)
		assert.Contains(t, grantBlockedByClients, "authserver:manage-clients")
		assert.NotContains(t, grantBlockedByClients, `id="btnSave"`)
		assert.NotContains(t, grantBlockedByClients, `id="rolesSelect"`)
		assert.NotContains(t, grantBlockedByClients, `holder-roles.js`)
	})

	t.Run("delete page distinguishes manage-only and client-members refusals and shows distinct user and client counts", func(t *testing.T) {
		manageBlocked := renderPageWithScope(t, renderer, "/admin/groups/7/delete", "/layouts/menu_layout.html", "/admin_groups_delete.html",
			map[string]interface{}{
				"group":          &api.GroupResponse{ID: 7, GroupIdentifier: "admins", Description: "Administrators"},
				"callerCan":      api.GroupCallerCanResponse{Change: false, Delete: false},
				"countOfUsers":   1,
				"countOfClients": 0,
			}, nil, "openid authserver:manage-users", "en", settings)
		assert.Contains(t, manageBlocked, manageOnlySentence)
		assert.NotContains(t, manageBlocked, "authserver:manage-clients")
		assert.NotContains(t, manageBlocked, `id="btnDelete"`)
		assert.NotContains(t, manageBlocked, `id="groupIdentifier"`)

		clientsBlocked := renderPageWithScope(t, renderer, "/admin/groups/7/delete", "/layouts/menu_layout.html", "/admin_groups_delete.html",
			map[string]interface{}{
				"group":          &api.GroupResponse{ID: 7, GroupIdentifier: "warehouse", Description: "Warehouse"},
				"callerCan":      api.GroupCallerCanResponse{Change: true, Delete: false},
				"countOfUsers":   3,
				"countOfClients": 2,
			}, nil, "openid authserver:manage-users", "en", settings)
		assert.NotContains(t, clientsBlocked, manageOnlySentence)
		assert.Contains(t, clientsBlocked, "authserver:manage-clients")
		assert.Contains(t, clientsBlocked, "<dt>Users</dt>")
		assert.Contains(t, clientsBlocked, "<dt>Clients</dt>")
		assert.Contains(t, clientsBlocked, "<dd>2</dd>")
		assert.NotContains(t, clientsBlocked, `id="btnDelete"`)
		assert.NotContains(t, clientsBlocked, `id="groupIdentifier"`)
	})
}
