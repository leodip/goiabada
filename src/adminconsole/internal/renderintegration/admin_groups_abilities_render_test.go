package renderintegration

import (
	"strings"
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/admingrouphandlers"
	"github.com/leodip/goiabada/adminconsole/internal/pagination"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	nethtml "golang.org/x/net/html"
)

// assertDetailListMultilineDescriptionBDI parses out with the HTML5 parser, locates the page's
// <dl class="detail-list"> elements, and verifies that a bare <bdi class="whitespace-pre-line">
// holds wantText directly inside its <dd> with no nested elements (confirming HTML escaping) and
// no ancestor carrying whitespace-pre-line. When termLabel is non-empty, it also checks that the
// preceding <dt> carries that label.
func assertDetailListMultilineDescriptionBDI(t *testing.T, out, termLabel, wantText string) {
	t.Helper()
	doc, err := nethtml.Parse(strings.NewReader(out))
	require.NoError(t, err)
	dls := elementsUnder(doc, func(n *nethtml.Node) bool {
		return n.Data == "dl" && hasClassToken(n, "detail-list")
	})
	require.NotEmpty(t, dls, "expected at least one <dl class=\"detail-list\">")
	var bdis []*nethtml.Node
	for _, dl := range dls {
		bdis = append(bdis, elementsUnder(dl, func(n *nethtml.Node) bool {
			return n.Data == "bdi" && rawNodeText(n) == wantText
		})...)
	}
	require.Len(t, bdis, 1, "expected one <bdi> with parsed text %q in detail-list", wantText)
	bdi := bdis[0]
	assert.True(t, hasClassToken(bdi, "whitespace-pre-line"), "description <bdi> must carry whitespace-pre-line: %s", startTag(bdi))
	assert.False(t, nodeHasAttr(bdi, "dir"), "description <bdi> must stay bare for automatic direction: %s", startTag(bdi))
	assert.Empty(t, elementsUnder(bdi, func(*nethtml.Node) bool { return true }), "description <bdi> must escape HTML and contain no child elements")

	dd := bdi.Parent
	require.NotNil(t, dd)
	require.Equal(t, "dd", dd.Data, "description <bdi> must sit directly inside <dd>")
	assert.Len(t, elementsUnder(dd, func(*nethtml.Node) bool { return true }), 1, "description <dd> must hold only its <bdi>")

	if termLabel != "" {
		var prev *nethtml.Node
		for s := dd.PrevSibling; s != nil; s = s.PrevSibling {
			if s.Type == nethtml.ElementNode {
				prev = s
				break
			}
		}
		require.NotNil(t, prev, "expected a preceding <dt> before description <dd>")
		assert.Equal(t, "dt", prev.Data)
		assert.Equal(t, termLabel, visibleText(prev))
	}

	for p := dd; p != nil; p = p.Parent {
		if p.Type == nethtml.ElementNode {
			assert.False(t, hasClassToken(p, "whitespace-pre-line"), "whitespace-pre-line must sit on <bdi> alone, not %s", startTag(p))
		}
	}
}

// assertDetailListOmitsTerm parses out and checks that the primary <dl class="detail-list">
// omits a <dt> with termLabel and that no <dl class="detail-list"> draws whitespace-pre-line.
func assertDetailListOmitsTerm(t *testing.T, out, termLabel string) {
	t.Helper()
	doc, err := nethtml.Parse(strings.NewReader(out))
	require.NoError(t, err)
	dls := elementsUnder(doc, func(n *nethtml.Node) bool {
		return n.Data == "dl" && hasClassToken(n, "detail-list")
	})
	require.NotEmpty(t, dls, "expected at least one <dl class=\"detail-list\">")
	for _, dt := range elementsUnder(dls[0], func(n *nethtml.Node) bool { return n.Data == "dt" }) {
		assert.NotEqual(t, termLabel, visibleText(dt), "empty description must omit %q term", termLabel)
	}
	for _, dl := range dls {
		assert.Empty(t, elementsUnder(dl, func(n *nethtml.Node) bool {
			return hasClassToken(n, "whitespace-pre-line")
		}), "empty description must not draw whitespace-pre-line in detail-list")
	}
}

// assertHintMultilineDescriptionBDI parses out, locates the element with id hintID, and verifies
// that it holds a single bare <bdi class="whitespace-pre-line"> with exact parsed text wantText,
// escaped HTML, no disclosure controls, and no ancestor carrying whitespace-pre-line.
func assertHintMultilineDescriptionBDI(t *testing.T, out, hintID, wantText string) {
	t.Helper()
	doc, err := nethtml.Parse(strings.NewReader(out))
	require.NoError(t, err)
	hints := elementsUnder(doc, func(n *nethtml.Node) bool {
		return nodeAttr(n, "id") == hintID
	})
	require.Len(t, hints, 1, "expected one hint element with id %q", hintID)
	hint := hints[0]
	assert.Empty(t, elementsUnder(hint, func(n *nethtml.Node) bool { return n.Data == "details" }),
		"hint %q must show full description without disclosure", hintID)
	bdis := elementsUnder(hint, func(n *nethtml.Node) bool { return n.Data == "bdi" })
	require.Len(t, bdis, 1, "expected one <bdi> inside hint %q", hintID)
	bdi := bdis[0]
	assert.Equal(t, wantText, rawNodeText(bdi))
	assert.True(t, hasClassToken(bdi, "whitespace-pre-line"), "hint %q <bdi> must carry whitespace-pre-line: %s", hintID, startTag(bdi))
	assert.False(t, nodeHasAttr(bdi, "dir"), "hint %q <bdi> must stay bare for automatic direction: %s", hintID, startTag(bdi))
	assert.Empty(t, elementsUnder(bdi, func(*nethtml.Node) bool { return true }), "hint %q <bdi> must escape HTML", hintID)
	for p := bdi.Parent; p != nil; p = p.Parent {
		if p.Type == nethtml.ElementNode {
			assert.False(t, hasClassToken(p, "whitespace-pre-line"), "whitespace-pre-line must sit on <bdi> alone, not %s", startTag(p))
		}
	}
}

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
		const rawDesc = "Staff members\n\nSales & <ops>\r\nSupport\rAudit"
		const parsedDesc = "Staff members\n\nSales & <ops>\nSupport\nAudit"
		group := &api.GroupResponse{
			ID:                   7,
			GroupIdentifier:      "staff",
			Description:          rawDesc,
			IncludeInAccessToken: true,
			IncludeInIDToken:     false,
		}
		bind := func(g *api.GroupResponse, change bool) map[string]interface{} {
			return map[string]interface{}{
				"groupId":              g.ID,
				"storedGroup":          g,
				"callerCan":            api.GroupCallerCanResponse{Change: change},
				"groupIdentifier":      g.GroupIdentifier,
				"description":          g.Description,
				"includeInAccessToken": g.IncludeInAccessToken,
				"includeInIdToken":     g.IncludeInIDToken,
			}
		}

		grantPerm := renderPageWithScope(t, renderer, "/admin/groups/7/settings", "/layouts/menu_layout.html", "/admin_groups_settings.html",
			bind(group, true), nil, "openid authserver:grant-permissions", "en", settings)
		assert.Contains(t, grantPerm, `/admin/groups/7/settings`)
		assert.NotContains(t, grantPerm, `/admin/groups/7/attributes`)
		assert.Contains(t, grantPerm, `/admin/groups/7/permissions`)
		assert.Contains(t, grantPerm, `/admin/groups/7/roles`)
		assert.Contains(t, grantPerm, `/admin/groups/7/members`)
		assert.Contains(t, grantPerm, "staff")
		assertDetailListMultilineDescriptionBDI(t, grantPerm, "Description", parsedDesc)
		assert.NotContains(t, grantPerm, `id="btnSave"`)
		assert.NotContains(t, grantPerm, `<input `)
		assert.NotContains(t, grantPerm, `<textarea`)
		assert.NotContains(t, grantPerm, manageOnlySentence)

		reader := renderPageWithScope(t, renderer, "/admin/groups/7/settings", "/layouts/menu_layout.html", "/admin_groups_settings.html",
			bind(group, true), nil, "openid authserver:read-users", "en", settings)
		assert.Contains(t, reader, `/admin/groups/7/attributes`)
		assertDetailListMultilineDescriptionBDI(t, reader, "Description", parsedDesc)
		assert.NotContains(t, reader, `id="btnSave"`)
		assert.NotContains(t, reader, `<input `)
		assert.NotContains(t, reader, `<textarea`)
		assert.NotContains(t, reader, manageOnlySentence)

		writerAllowed := renderPageWithScope(t, renderer, "/admin/groups/7/settings", "/layouts/menu_layout.html", "/admin_groups_settings.html",
			bind(group, true), nil, "openid authserver:manage-users", "en", settings)
		assert.Contains(t, writerAllowed, `id="btnSave"`)
		assert.Contains(t, writerAllowed, `id="groupIdentifier"`)
		assert.NotContains(t, writerAllowed, manageOnlySentence)

		writerBlocked := renderPageWithScope(t, renderer, "/admin/groups/7/settings", "/layouts/menu_layout.html", "/admin_groups_settings.html",
			bind(group, false), nil, "openid authserver:manage-users", "en", settings)
		assert.Contains(t, writerBlocked, manageOnlySentence)
		assertDetailListMultilineDescriptionBDI(t, writerBlocked, "Description", parsedDesc)
		assert.NotContains(t, writerBlocked, `id="btnSave"`)
		assert.NotContains(t, writerBlocked, `<input `)
		assert.NotContains(t, writerBlocked, `<textarea`)

		emptyGroup := &api.GroupResponse{
			ID:                   7,
			GroupIdentifier:      "staff",
			Description:          "",
			IncludeInAccessToken: true,
			IncludeInIDToken:     false,
		}
		readerEmpty := renderPageWithScope(t, renderer, "/admin/groups/7/settings", "/layouts/menu_layout.html", "/admin_groups_settings.html",
			bind(emptyGroup, true), nil, "openid authserver:read-users", "en", settings)
		assertDetailListOmitsTerm(t, readerEmpty, "Description")
		assert.NotContains(t, readerEmpty, manageOnlySentence)
		assert.NotContains(t, readerEmpty, `id="btnSave"`)

		writerBlockedEmpty := renderPageWithScope(t, renderer, "/admin/groups/7/settings", "/layouts/menu_layout.html", "/admin_groups_settings.html",
			bind(emptyGroup, false), nil, "openid authserver:manage-users", "en", settings)
		assertDetailListOmitsTerm(t, writerBlockedEmpty, "Description")
		assert.Contains(t, writerBlockedEmpty, manageOnlySentence)
		assert.NotContains(t, writerBlockedEmpty, `id="btnSave"`)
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
		const adminsRawDesc = "Administrators\n\nPrimary & <root>\r\nOn-call\rBackup"
		const adminsParsedDesc = "Administrators\n\nPrimary & <root>\nOn-call\nBackup"
		manageBlocked := renderPageWithScope(t, renderer, "/admin/groups/7/delete", "/layouts/menu_layout.html", "/admin_groups_delete.html",
			map[string]interface{}{
				"group":          &api.GroupResponse{ID: 7, GroupIdentifier: "admins", Description: adminsRawDesc},
				"callerCan":      api.GroupCallerCanResponse{Change: false, Delete: false},
				"countOfUsers":   1,
				"countOfClients": 0,
			}, nil, "openid authserver:manage-users", "en", settings)
		assert.Contains(t, manageBlocked, manageOnlySentence)
		assert.NotContains(t, manageBlocked, "authserver:manage-clients")
		assertDetailListMultilineDescriptionBDI(t, manageBlocked, "Description", adminsParsedDesc)
		assert.NotContains(t, manageBlocked, `id="btnDelete"`)
		assert.NotContains(t, manageBlocked, `id="groupIdentifier"`)

		const warehouseRawDesc = "Warehouse\n\nNorth & <dock>\r\nSouth\rWest"
		const warehouseParsedDesc = "Warehouse\n\nNorth & <dock>\nSouth\nWest"
		clientsBlocked := renderPageWithScope(t, renderer, "/admin/groups/7/delete", "/layouts/menu_layout.html", "/admin_groups_delete.html",
			map[string]interface{}{
				"group":          &api.GroupResponse{ID: 7, GroupIdentifier: "warehouse", Description: warehouseRawDesc},
				"callerCan":      api.GroupCallerCanResponse{Change: true, Delete: false},
				"countOfUsers":   3,
				"countOfClients": 2,
			}, nil, "openid authserver:manage-users", "en", settings)
		assert.NotContains(t, clientsBlocked, manageOnlySentence)
		assert.Contains(t, clientsBlocked, "authserver:manage-clients")
		assertDetailListMultilineDescriptionBDI(t, clientsBlocked, "Description", warehouseParsedDesc)
		assert.Contains(t, clientsBlocked, "<dt>Users</dt>")
		assert.Contains(t, clientsBlocked, "<dt>Clients</dt>")
		assert.Contains(t, clientsBlocked, "<dd>2</dd>")
		assert.NotContains(t, clientsBlocked, `id="btnDelete"`)
		assert.NotContains(t, clientsBlocked, `id="groupIdentifier"`)

		reader := renderPageWithScope(t, renderer, "/admin/groups/7/delete", "/layouts/menu_layout.html", "/admin_groups_delete.html",
			map[string]interface{}{
				"group":          &api.GroupResponse{ID: 7, GroupIdentifier: "warehouse", Description: warehouseRawDesc},
				"callerCan":      api.GroupCallerCanResponse{Change: true, Delete: true},
				"countOfUsers":   3,
				"countOfClients": 2,
			}, nil, "openid authserver:read-users", "en", settings)
		assertDetailListMultilineDescriptionBDI(t, reader, "Description", warehouseParsedDesc)
		assert.NotContains(t, reader, manageOnlySentence)
		assert.NotContains(t, reader, "authserver:manage-clients")
		assert.NotContains(t, reader, `id="btnDelete"`)
		assert.NotContains(t, reader, `id="groupIdentifier"`)

		manageBlockedEmpty := renderPageWithScope(t, renderer, "/admin/groups/7/delete", "/layouts/menu_layout.html", "/admin_groups_delete.html",
			map[string]interface{}{
				"group":          &api.GroupResponse{ID: 7, GroupIdentifier: "admins", Description: ""},
				"callerCan":      api.GroupCallerCanResponse{Change: false, Delete: false},
				"countOfUsers":   1,
				"countOfClients": 0,
			}, nil, "openid authserver:manage-users", "en", settings)
		assertDetailListOmitsTerm(t, manageBlockedEmpty, "Description")
		assert.Contains(t, manageBlockedEmpty, manageOnlySentence)
		assert.NotContains(t, manageBlockedEmpty, `id="btnDelete"`)
	})
}
