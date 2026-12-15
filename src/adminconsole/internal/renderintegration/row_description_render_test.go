package renderintegration

import (
	"strings"
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminclienthandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/admingrouphandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminresourcehandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminrolehandlers"
	"github.com/leodip/goiabada/adminconsole/internal/pagination"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	nethtml "golang.org/x/net/html"
)

// findTableRowByText locates the single <tr> inside tableID whose parsed text contains marker.
func findTableRowByText(t *testing.T, out, tableID, marker string) *nethtml.Node {
	t.Helper()
	doc, err := nethtml.Parse(strings.NewReader(out))
	require.NoError(t, err)
	tables := elementsUnder(doc, func(n *nethtml.Node) bool {
		return n.Data == "table" && nodeAttr(n, "id") == tableID
	})
	require.Len(t, tables, 1, "expected table #%s", tableID)
	rows := elementsUnder(tables[0], func(n *nethtml.Node) bool {
		return n.Data == "tr" && strings.Contains(rawNodeText(n), marker)
	})
	require.Len(t, rows, 1, "expected one row containing %q in #%s", marker, tableID)
	return rows[0]
}

// assertNotInsideInteractiveAncestor verifies node sits outside any <a> or <label> ancestor inside row.
func assertNotInsideLinkOrLabel(t *testing.T, node, row *nethtml.Node) {
	t.Helper()
	for p := node.Parent; p != nil && p != row; p = p.Parent {
		if p.Type == nethtml.ElementNode {
			assert.NotEqual(t, "a", p.Data, "row description must sit outside <a>")
			assert.NotEqual(t, "label", p.Data, "row description must sit outside <label>")
			assert.False(t, hasClassToken(p, "whitespace-pre-line"), "whitespace-pre-line must sit on <bdi> alone, not %s", startTag(p))
			assert.False(t, hasClassToken(p, "cell-secondary"), "row description must not sit inside .cell-secondary: %s", startTag(p))
		}
	}
}

// assertRowDescriptionShort checks that the row in tableID identified by rowMarker draws a
// non-truncated row description (at most 3 logical lines) inside a bare <bdi class="whitespace-pre-line">
// with no <details> disclosure and no .cell-secondary wrapper.
func assertRowDescriptionShort(t *testing.T, out, tableID, rowMarker, wantText string, secondary bool) {
	t.Helper()
	row := findTableRowByText(t, out, tableID, rowMarker)
	containers := elementsUnder(row, func(n *nethtml.Node) bool {
		return n.Data == "div" && hasClassToken(n, "row-description")
	})
	require.Len(t, containers, 1, "expected one .row-description in row %q of #%s", rowMarker, tableID)
	box := containers[0]
	assert.Equal(t, secondary, hasClassToken(box, "row-description-secondary"), "secondary class mismatch on row %q", rowMarker)
	assert.False(t, hasClassToken(box, "cell-secondary"), "row description must not use .cell-secondary")
	assertNotInsideLinkOrLabel(t, box, row)

	details := elementsUnder(box, func(n *nethtml.Node) bool { return n.Data == "details" })
	assert.Empty(t, details, "short row description (<=3 lines) must not render <details>")

	bdis := elementsUnder(box, func(n *nethtml.Node) bool { return n.Data == "bdi" })
	require.Len(t, bdis, 1, "expected one <bdi> inside short .row-description")
	assert.True(t, hasClassToken(bdis[0], "whitespace-pre-line"), "description <bdi> must carry whitespace-pre-line")
	assert.False(t, nodeHasAttr(bdis[0], "dir"), "unsplit description <bdi> must stay bare for automatic direction")
	assert.Equal(t, wantText, rawNodeText(bdis[0]))
}

// assertRowDescriptionExpanded checks that the row in tableID identified by rowMarker draws a
// bounded 3-line preview followed by a closed native <details>/<summary> disclosure naming
// wantRecord, with both portions inheriting wantDir and showing all text exactly once.
func assertRowDescriptionSplit(t *testing.T, out, tableID, rowMarker, wantPreview, wantRest, wantDir, wantShowMore, wantShowLess, wantRecord string, secondary bool) {
	t.Helper()
	row := findTableRowByText(t, out, tableID, rowMarker)
	containers := elementsUnder(row, func(n *nethtml.Node) bool {
		return n.Data == "div" && hasClassToken(n, "row-description")
	})
	require.Len(t, containers, 1, "expected one .row-description in row %q of #%s", rowMarker, tableID)
	box := containers[0]
	assert.Equal(t, secondary, hasClassToken(box, "row-description-secondary"), "secondary class mismatch on row %q", rowMarker)
	assert.False(t, hasClassToken(box, "cell-secondary"), "row description must not use .cell-secondary")
	assertNotInsideLinkOrLabel(t, box, row)

	previews := elementsUnder(box, func(n *nethtml.Node) bool {
		return n.Data == "div" && hasClassToken(n, "row-description-preview")
	})
	require.Len(t, previews, 1, "expected one .row-description-preview")
	previewBDIs := elementsUnder(previews[0], func(n *nethtml.Node) bool { return n.Data == "bdi" })
	require.Len(t, previewBDIs, 1)
	assert.True(t, hasClassToken(previewBDIs[0], "whitespace-pre-line"))
	assert.Equal(t, wantDir, nodeAttr(previewBDIs[0], "dir"), "preview <bdi> must inherit whole-description direction")
	assert.Equal(t, wantPreview, rawNodeText(previewBDIs[0]))

	detailsList := elementsUnder(box, func(n *nethtml.Node) bool {
		return n.Data == "details" && hasClassToken(n, "row-description-details")
	})
	require.Len(t, detailsList, 1, "expected one native <details class=\"row-description-details\">")
	details := detailsList[0]
	assert.False(t, nodeHasAttr(details, "open"), "disclosure must start closed")

	summaries := elementsUnder(details, func(n *nethtml.Node) bool {
		return n.Data == "summary" && hasClassToken(n, "row-description-summary")
	})
	require.Len(t, summaries, 1, "expected one <summary class=\"row-description-summary\">")
	summary := summaries[0]
	// Summary must be the first element child of details (HTML §4.11.1).
	var firstElem *nethtml.Node
	for c := details.FirstChild; c != nil; c = c.NextSibling {
		if c.Type == nethtml.ElementNode {
			firstElem = c
			break
		}
	}
	assert.Equal(t, summary, firstElem, "<summary> must be the first element child of <details>")

	moreSpans := elementsUnder(summary, func(n *nethtml.Node) bool {
		return n.Data == "span" && hasClassToken(n, "row-description-more")
	})
	require.Len(t, moreSpans, 1)
	assert.Equal(t, wantShowMore, rawNodeText(moreSpans[0]))

	lessSpans := elementsUnder(summary, func(n *nethtml.Node) bool {
		return n.Data == "span" && hasClassToken(n, "row-description-less")
	})
	require.Len(t, lessSpans, 1)
	assert.Equal(t, wantShowLess, rawNodeText(lessSpans[0]))

	srOnly := elementsUnder(summary, func(n *nethtml.Node) bool {
		return n.Data == "span" && hasClassToken(n, "sr-only")
	})
	require.Len(t, srOnly, 1, "summary must name the record for assistive technology")
	assert.Equal(t, " "+wantRecord, rawNodeText(srOnly[0]))

	rests := elementsUnder(details, func(n *nethtml.Node) bool {
		return n.Data == "div" && hasClassToken(n, "row-description-rest")
	})
	require.Len(t, rests, 1, "expected one .row-description-rest inside <details>")
	restBDIs := elementsUnder(rests[0], func(n *nethtml.Node) bool { return n.Data == "bdi" })
	require.Len(t, restBDIs, 1)
	assert.True(t, hasClassToken(restBDIs[0], "whitespace-pre-line"))
	assert.Equal(t, wantDir, nodeAttr(restBDIs[0], "dir"), "remainder <bdi> must inherit whole-description direction")
	assert.Equal(t, wantRest, rawNodeText(restBDIs[0]))

	// Preview must not be duplicated inside <details>.
	assert.Empty(t, elementsUnder(details, func(n *nethtml.Node) bool {
		return hasClassToken(n, "row-description-preview")
	}))
}

// assertRowDescriptionAbsent checks that the row in tableID identified by rowMarker draws no
// .row-description and no <details>.
func assertRowDescriptionAbsent(t *testing.T, out, tableID, rowMarker string) {
	t.Helper()
	row := findTableRowByText(t, out, tableID, rowMarker)
	assert.Empty(t, elementsUnder(row, func(n *nethtml.Node) bool {
		return hasClassToken(n, "row-description") || n.Data == "details"
	}), "empty description on row %q must render no .row-description or <details>", rowMarker)
}

func TestRender_PrimaryListsAndPermissionRows_BoundDescriptionsWithDisclosure(t *testing.T) {
	settings := &api.PublicSettingsResponse{AppName: "Test", SMTPEnabled: true}
	renderer := partialAccessRenderer()
	hundredBreaks := strings.Repeat("\n", 100)

	t.Run("groups list bounds descriptions to three lines with localized disclosure and shared direction", func(t *testing.T) {
		bind := map[string]interface{}{
			"groups": []api.GroupListItemResponse{
				{
					GroupResponse: api.GroupResponse{ID: 1, GroupIdentifier: "three-lines", Description: "One\r\nTwo\rThree"},
					CallerCan:     api.GroupCallerCanResponse{Change: true, Delete: true},
				},
				{
					GroupResponse: api.GroupResponse{ID: 2, GroupIdentifier: "four-lines", Description: "North\nSouth\r\nEast\rWest <ops>"},
					CallerCan:     api.GroupCallerCanResponse{Change: true, Delete: true},
				},
				{
					GroupResponse: api.GroupResponse{ID: 3, GroupIdentifier: "rtl-after-split", Description: "123!\n456!\n789!\nمرحبا بالعالم"},
					CallerCan:     api.GroupCallerCanResponse{Change: true, Delete: false},
				},
				{
					GroupResponse: api.GroupResponse{ID: 4, GroupIdentifier: "hundred-breaks", Description: hundredBreaks},
					CallerCan:     api.GroupCallerCanResponse{Change: false, Delete: false},
				},
				{
					GroupResponse: api.GroupResponse{ID: 5, GroupIdentifier: "no-desc", Description: ""},
					CallerCan:     api.GroupCallerCanResponse{Change: true, Delete: false},
				},
			},
		}

		for _, scope := range []string{"openid authserver:read-users", "openid authserver:manage-users"} {
			out := renderPageWithScope(t, renderer, "/admin/groups", "/layouts/menu_layout.html", "/admin_groups.html",
				bind, nil, scope, "en", settings)
			assertRowDescriptionShort(t, out, "groupsTable", "three-lines", "One\nTwo\nThree", true)
			assertRowDescriptionSplit(t, out, "groupsTable", "four-lines", "North\nSouth\nEast", "West <ops>", "ltr", "Show more", "Show less", "four-lines", true)
			assertRowDescriptionSplit(t, out, "groupsTable", "rtl-after-split", "123!\n456!\n789!", "مرحبا بالعالم", "rtl", "Show more", "Show less", "rtl-after-split", true)
			assertRowDescriptionSplit(t, out, "groupsTable", "hundred-breaks", "\n\n", strings.Repeat("\n", 97), "ltr", "Show more", "Show less", "hundred-breaks", true)
			assertRowDescriptionAbsent(t, out, "groupsTable", "no-desc")
		}

		arOut := renderPageWithScope(t, renderer, "/admin/groups", "/layouts/menu_layout.html", "/admin_groups.html",
			bind, nil, "openid authserver:read-users", "ar", settings)
		assertRowDescriptionSplit(t, arOut, "groupsTable", "rtl-after-split", "123!\n456!\n789!", "مرحبا بالعالم", "rtl", "عرض المزيد", "عرض أقل", "rtl-after-split", true)
	})

	t.Run("roles list bounds descriptions with disclosure", func(t *testing.T) {
		bind := map[string]interface{}{
			"pageResult": adminrolehandlers.PageResult{
				Page: 1, PageSize: 10, Total: 3,
				Roles: []api.RoleResponse{
					{ID: 1, RoleIdentifier: "short-role", Description: "Line 1\n\nLine 3"},
					{ID: 2, RoleIdentifier: "long-role", Description: "100\n200\n300\nשלום"},
					{ID: 3, RoleIdentifier: "empty-role", Description: ""},
				},
			},
			"paginator":     pagination.New(3, 10, 1, 5),
			"paginatorLink": "/admin/roles",
		}

		out := renderPageWithScope(t, renderer, "/admin/roles", "/layouts/menu_layout.html", "/admin_roles.html",
			bind, nil, "openid authserver:read-users", "en", settings)
		assertRowDescriptionShort(t, out, "rolesTable", "short-role", "Line 1\n\nLine 3", true)
		assertRowDescriptionSplit(t, out, "rolesTable", "long-role", "100\n200\n300", "שלום", "rtl", "Show more", "Show less", "long-role", true)
		assertRowDescriptionAbsent(t, out, "rolesTable", "empty-role")
	})

	t.Run("resources list bounds descriptions with disclosure", func(t *testing.T) {
		bind := map[string]interface{}{
			"resources": []api.ResourceResponse{
				{ID: 1, ResourceIdentifier: "orders-api", Description: "A\nB\nC"},
				{ID: 2, ResourceIdentifier: "billing-api", Description: "A\r\nB\rC\nD\nE"},
				{ID: 3, ResourceIdentifier: "empty-api", Description: ""},
			},
		}

		out := renderPageWithScope(t, renderer, "/admin/resources", "/layouts/menu_layout.html", "/admin_resources.html",
			bind, nil, "openid authserver:read-settings", "en", settings)
		assertRowDescriptionShort(t, out, "resourcesTable", "orders-api", "A\nB\nC", true)
		assertRowDescriptionSplit(t, out, "resourcesTable", "billing-api", "A\nB\nC", "D\nE", "ltr", "Show more", "Show less", "billing-api", true)
		assertRowDescriptionAbsent(t, out, "resourcesTable", "empty-api")
	})

	t.Run("clients list bounds descriptions with disclosure", func(t *testing.T) {
		bind := map[string]interface{}{
			"clients": []api.ClientResponse{
				{ID: 1, ClientIdentifier: "web-app", Description: "One\nTwo\nThree", Enabled: true},
				{ID: 2, ClientIdentifier: "sync-app", Description: "مرحبا\n123\n456\n789 (v2)", Enabled: true},
				{ID: 3, ClientIdentifier: "bare-app", Description: "", Enabled: true},
			},
		}

		out := renderPageWithScope(t, renderer, "/admin/clients", "/layouts/menu_layout.html", "/admin_clients.html",
			bind, nil, "openid authserver:read-clients", "en", settings)
		assertRowDescriptionShort(t, out, "clientsTable", "web-app", "One\nTwo\nThree", true)
		assertRowDescriptionSplit(t, out, "clientsTable", "sync-app", "مرحبا\n123\n456", "789 (v2)", "rtl", "Show more", "Show less", "sync-app", true)
		assertRowDescriptionAbsent(t, out, "clientsTable", "bare-app")
	})

	t.Run("user and client effective permissions bound descriptions with scope as record name", func(t *testing.T) {
		effective := &api.GetEffectivePermissionsResponse{
			Permissions: []api.EffectivePermissionResponse{
				{
					ID: 10, ResourceID: 1, ResourceIdentifier: "orders-api", PermissionIdentifier: "read",
					Description: "Line 1\nLine 2\nLine 3",
					Routes:      []api.PermissionRouteResponse{{Kind: api.PermissionRouteKindDirect}},
				},
				{
					ID: 11, ResourceID: 1, ResourceIdentifier: "orders-api", PermissionIdentifier: "export",
					Description: "North\nSouth\r\nEast\rWest",
					Routes:      []api.PermissionRouteResponse{{Kind: api.PermissionRouteKindDirect}},
				},
				{
					ID: 12, ResourceID: 1, ResourceIdentifier: "orders-api", PermissionIdentifier: "blank",
					Description: "",
					Routes:      []api.PermissionRouteResponse{{Kind: api.PermissionRouteKindDirect}},
				},
			},
			Total: 3, Page: 1, Size: 10,
		}

		userOut := renderPageWithScope(t, renderer, "/admin/users/7/permissions", "/layouts/menu_layout.html", "/admin_users_permissions.html",
			map[string]interface{}{
				"user":                   &api.UserResponse{ID: 7, Email: "ana@example.com", Enabled: true},
				"callerCan":              api.UserCallerCanResponse{Change: false},
				"effectivePermissions":   effective,
				"effectivePaginator":     pagination.New(3, 10, 1, 5),
				"effectivePaginatorLink": "/admin/users/7/permissions",
				"page":                   "1",
				"query":                  "",
			}, nil, "openid authserver:read-users", "en", settings)
		assertRowDescriptionShort(t, userOut, "effectivePermissionsTable", "orders-api:read", "Line 1\nLine 2\nLine 3", true)
		assertRowDescriptionSplit(t, userOut, "effectivePermissionsTable", "orders-api:export", "North\nSouth\nEast", "West", "ltr", "Show more", "Show less", "orders-api:export", true)
		assertRowDescriptionAbsent(t, userOut, "effectivePermissionsTable", "orders-api:blank")

		clientOut := renderPageWithScope(t, renderer, "/admin/clients/7/permissions", "/layouts/menu_layout.html", "/admin_clients_permissions.html",
			map[string]interface{}{
				"client": adminclienthandlers.ClientPermissions{
					ClientID: 7, ClientIdentifier: "warehouse-sync", Enabled: true, ClientCredentialsEnabled: true,
				},
				"callerCan":              api.ClientCallerCanResponse{Change: false},
				"effectivePermissions":   effective,
				"effectivePaginator":     pagination.New(3, 10, 1, 5),
				"effectivePaginatorLink": "/admin/clients/7/permissions",
				"resources":              []render.Choice{},
			}, nil, "openid authserver:read-clients", "en", settings)
		assertRowDescriptionShort(t, clientOut, "effectivePermissionsTable", "orders-api:read", "Line 1\nLine 2\nLine 3", true)
		assertRowDescriptionSplit(t, clientOut, "effectivePermissionsTable", "orders-api:export", "North\nSouth\nEast", "West", "ltr", "Show more", "Show less", "orders-api:export", true)
		assertRowDescriptionAbsent(t, clientOut, "effectivePermissionsTable", "orders-api:blank")
	})
}

func TestRender_RelatedListsAndHolderRows_BoundDescriptionsWithDisclosure(t *testing.T) {
	settings := &api.PublicSettingsResponse{AppName: "Test", SMTPEnabled: true}
	renderer := partialAccessRenderer()
	shortDesc := "One\r\nTwo\rThree"
	longDesc := "North\nSouth\r\nEast\rWest <ops>"
	rtlSplitDesc := "123!\n456!\n789!\nمرحبا بالعالم"

	t.Run("group client members bound descriptions with disclosure", func(t *testing.T) {
		bind := map[string]interface{}{
			"groupId":               int64(7),
			"groupIdentifier":       "ops-team",
			"callerCan":             api.GroupCallerCanResponse{Change: true},
			"holderCanChange":       map[int64]bool{},
			"pageResult":            admingrouphandlers.PageResult{Page: 1, PageSize: 10},
			"paginator":             pagination.New(0, 10, 1, 5),
			"clientMemberCount":     4,
			"clientHolderCanChange": map[int64]bool{1: true, 2: true, 3: false, 4: true},
			"clientsPageResult": admingrouphandlers.ClientsPageResult{
				Page: 1, PageSize: 10, Total: 4,
				Clients: []api.ClientResponse{
					{ID: 1, ClientIdentifier: "short-cli", Description: shortDesc, Enabled: true},
					{ID: 2, ClientIdentifier: "long-cli", Description: longDesc, Enabled: true},
					{ID: 3, ClientIdentifier: "rtl-cli", Description: rtlSplitDesc, Enabled: false},
					{ID: 4, ClientIdentifier: "empty-cli", Description: "", Enabled: true},
				},
			},
			"clientsPaginator": pagination.New(4, 10, 1, 5),
		}

		for _, scope := range []string{"openid authserver:read-users authserver:read-clients", "openid authserver:manage"} {
			out := renderPageWithScope(t, renderer, "/admin/groups/7/members", "/layouts/menu_layout.html", "/admin_groups_members.html",
				bind, nil, scope, "en", settings)
			assertRowDescriptionShort(t, out, "clientsTable", "short-cli", "One\nTwo\nThree", true)
			assertRowDescriptionSplit(t, out, "clientsTable", "long-cli", "North\nSouth\nEast", "West <ops>", "ltr", "Show more", "Show less", "long-cli", true)
			assertRowDescriptionSplit(t, out, "clientsTable", "rtl-cli", "123!\n456!\n789!", "مرحبا بالعالم", "rtl", "Show more", "Show less", "rtl-cli", true)
			assertRowDescriptionAbsent(t, out, "clientsTable", "empty-cli")
		}

		arOut := renderPageWithScope(t, renderer, "/admin/groups/7/members", "/layouts/menu_layout.html", "/admin_groups_members.html",
			bind, nil, "openid authserver:read-users authserver:read-clients", "ar", settings)
		assertRowDescriptionSplit(t, arOut, "clientsTable", "rtl-cli", "123!\n456!\n789!", "مرحبا بالعالم", "rtl", "عرض المزيد", "عرض أقل", "rtl-cli", true)
	})

	t.Run("client group memberships bound descriptions in both editable and read-only views", func(t *testing.T) {
		groups := []adminclienthandlers.ClientGroupMembership{
			{ID: 1, GroupIdentifier: "short-grp", Description: shortDesc, CanRemove: true},
			{ID: 2, GroupIdentifier: "long-grp", Description: longDesc, CanRemove: true},
			{ID: 3, GroupIdentifier: "rtl-grp", Description: rtlSplitDesc, CanRemove: false},
			{ID: 4, GroupIdentifier: "empty-grp", Description: "", CanRemove: true},
		}
		for _, tc := range []struct {
			name   string
			scope  string
			change bool
		}{
			{"editable", "openid authserver:manage", true},
			{"read-only", "openid authserver:read-clients", false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				bind := map[string]interface{}{
					"client": adminclienthandlers.ClientGroups{
						ClientID:                 7,
						ClientIdentifier:         "warehouse-sync",
						ClientCredentialsEnabled: true,
						Groups:                   groups,
					},
					"callerCan":    api.ClientCallerCanResponse{Change: tc.change},
					"groupChoices": []render.Choice{},
				}
				out := renderPageWithScope(t, renderer, "/admin/clients/7/groups", "/layouts/menu_layout.html", "/admin_clients_groups.html",
					bind, nil, tc.scope, "en", settings)
				assertRowDescriptionShort(t, out, "groupsTable", "short-grp", "One\nTwo\nThree", true)
				assertRowDescriptionSplit(t, out, "groupsTable", "long-grp", "North\nSouth\nEast", "West <ops>", "ltr", "Show more", "Show less", "long-grp", true)
				assertRowDescriptionSplit(t, out, "groupsTable", "rtl-grp", "123!\n456!\n789!", "مرحبا بالعالم", "rtl", "Show more", "Show less", "rtl-grp", true)
				assertRowDescriptionAbsent(t, out, "groupsTable", "empty-grp")
			})
		}
	})

	t.Run("role group and client holders bound descriptions with disclosure", func(t *testing.T) {
		groupsBind := map[string]interface{}{
			"roleId":          int64(4),
			"roleIdentifier":  "editors",
			"callerCan":       api.RoleCallerCanResponse{Change: true},
			"holderCanChange": map[int64]bool{1: true, 2: true, 3: false, 4: true},
			"pageResult": adminrolehandlers.GroupsPageResult{
				Page: 1, PageSize: 10, Total: 4,
				Groups: []api.GroupResponse{
					{ID: 1, GroupIdentifier: "short-grp", Description: shortDesc, MemberCount: 2},
					{ID: 2, GroupIdentifier: "long-grp", Description: longDesc, MemberCount: 1},
					{ID: 3, GroupIdentifier: "rtl-grp", Description: rtlSplitDesc, MemberCount: 0},
					{ID: 4, GroupIdentifier: "empty-grp", Description: "", MemberCount: 0},
				},
			},
			"paginator": pagination.New(4, 10, 1, 5),
		}
		for _, scope := range []string{"openid authserver:read-users", "openid authserver:manage"} {
			out := renderPageWithScope(t, renderer, "/admin/roles/4/groups", "/layouts/menu_layout.html", "/admin_roles_groups.html",
				groupsBind, nil, scope, "en", settings)
			assertRowDescriptionShort(t, out, "groupsTable", "short-grp", "One\nTwo\nThree", true)
			assertRowDescriptionSplit(t, out, "groupsTable", "long-grp", "North\nSouth\nEast", "West <ops>", "ltr", "Show more", "Show less", "long-grp", true)
			assertRowDescriptionSplit(t, out, "groupsTable", "rtl-grp", "123!\n456!\n789!", "مرحبا بالعالم", "rtl", "Show more", "Show less", "rtl-grp", true)
			assertRowDescriptionAbsent(t, out, "groupsTable", "empty-grp")
		}

		clientsBind := map[string]interface{}{
			"roleId":          int64(4),
			"roleIdentifier":  "editors",
			"callerCan":       api.RoleCallerCanResponse{Change: true},
			"holderCanChange": map[int64]bool{1: true, 2: true, 3: false, 4: true},
			"pageResult": adminrolehandlers.ClientsPageResult{
				Page: 1, PageSize: 10, Total: 4,
				Clients: []api.ClientResponse{
					{ID: 1, ClientIdentifier: "short-cli", Description: shortDesc, Enabled: true},
					{ID: 2, ClientIdentifier: "long-cli", Description: longDesc, Enabled: true},
					{ID: 3, ClientIdentifier: "rtl-cli", Description: rtlSplitDesc, Enabled: false},
					{ID: 4, ClientIdentifier: "empty-cli", Description: "", Enabled: true},
				},
			},
			"paginator": pagination.New(4, 10, 1, 5),
		}
		for _, scope := range []string{"openid authserver:read-clients", "openid authserver:manage"} {
			out := renderPageWithScope(t, renderer, "/admin/roles/4/clients", "/layouts/menu_layout.html", "/admin_roles_clients.html",
				clientsBind, nil, scope, "en", settings)
			assertRowDescriptionShort(t, out, "clientsTable", "short-cli", "One\nTwo\nThree", true)
			assertRowDescriptionSplit(t, out, "clientsTable", "long-cli", "North\nSouth\nEast", "West <ops>", "ltr", "Show more", "Show less", "long-cli", true)
			assertRowDescriptionSplit(t, out, "clientsTable", "rtl-cli", "123!\n456!\n789!", "مرحبا بالعالم", "rtl", "Show more", "Show less", "rtl-cli", true)
			assertRowDescriptionAbsent(t, out, "clientsTable", "empty-cli")
		}
	})

	t.Run("holder sections bound group and client descriptions on role holders and everyone with permission", func(t *testing.T) {
		bTrue := true
		bFalse := false
		holders := &api.GetHoldersResponse{
			UsersAndGroups: &api.HolderPartResponse{
				Holders: []api.HolderResponse{
					{Kind: api.HolderKindGroup, ID: 1, GroupIdentifier: "short-grp", Description: shortDesc, Routes: []api.PermissionRouteResponse{{Kind: api.PermissionRouteKindDirect}}},
					{Kind: api.HolderKindGroup, ID: 2, GroupIdentifier: "long-grp", Description: longDesc, Routes: []api.PermissionRouteResponse{{Kind: api.PermissionRouteKindDirect}}},
					{Kind: api.HolderKindGroup, ID: 3, GroupIdentifier: "rtl-grp", Description: rtlSplitDesc, Routes: []api.PermissionRouteResponse{{Kind: api.PermissionRouteKindDirect}}},
					{Kind: api.HolderKindGroup, ID: 4, GroupIdentifier: "empty-grp", Description: "", Routes: []api.PermissionRouteResponse{{Kind: api.PermissionRouteKindDirect}}},
				},
				Total: 4, Page: 1, Size: 10,
			},
			Clients: &api.HolderPartResponse{
				Holders: []api.HolderResponse{
					{Kind: api.HolderKindClient, ID: 11, ClientIdentifier: "short-cli", Description: shortDesc, Enabled: &bTrue, IsPublic: &bFalse, ClientCredentialsEnabled: &bTrue, Routes: []api.PermissionRouteResponse{{Kind: api.PermissionRouteKindDirect}}},
					{Kind: api.HolderKindClient, ID: 12, ClientIdentifier: "long-cli", Description: longDesc, Enabled: &bTrue, IsPublic: &bFalse, ClientCredentialsEnabled: &bTrue, Routes: []api.PermissionRouteResponse{{Kind: api.PermissionRouteKindDirect}}},
					{Kind: api.HolderKindClient, ID: 13, ClientIdentifier: "rtl-cli", Description: rtlSplitDesc, Enabled: &bFalse, IsPublic: &bFalse, ClientCredentialsEnabled: &bTrue, Routes: []api.PermissionRouteResponse{{Kind: api.PermissionRouteKindDirect}}},
					{Kind: api.HolderKindClient, ID: 14, ClientIdentifier: "empty-cli", Description: "", Enabled: &bTrue, IsPublic: &bFalse, ClientCredentialsEnabled: &bTrue, Routes: []api.PermissionRouteResponse{{Kind: api.PermissionRouteKindDirect}}},
				},
				Total: 4, Page: 1, Size: 10,
			},
		}

		roleState := render.BuildHoldersPageState(true, true, "/admin/roles/4/holders", 1, 1, holders)
		roleOut := renderPageWithScope(t, renderer, "/admin/roles/4/holders", "/layouts/menu_layout.html", "/admin_roles_holders.html",
			map[string]interface{}{
				"roleId":         int64(4),
				"roleIdentifier": "order-manager",
				"holdersState":   roleState,
			}, nil, "openid authserver:admin-read", "en", settings)

		permState := render.BuildHoldersPageState(true, true, "/admin/resources/2/everyone-with-permission?permission=11", 1, 1, holders)
		permOut := renderPageWithScope(t, renderer, "/admin/resources/2/everyone-with-permission", "/layouts/menu_layout.html", "/admin_resources_everyone_with_permission.html",
			map[string]interface{}{
				"resourceId":                   int64(2),
				"resourceIdentifier":           "orders-api",
				"isSystemLevelResource":        false,
				"permissions":                  []api.ResourcePermissionResponse{{PermissionResponse: api.PermissionResponse{ID: 11, PermissionIdentifier: "refund"}}},
				"permissionChoices":            []render.Choice{{ID: 11, Label: "refund"}},
				"selectedPermission":           int64(11),
				"selectedPermissionIdentifier": "refund",
				"holdersState":                 permState,
			}, nil, "openid authserver:admin-read", "en", settings)

		for _, out := range []string{roleOut, permOut} {
			assertRowDescriptionShort(t, out, "usersAndGroupsTable", "short-grp", "One\nTwo\nThree", true)
			assertRowDescriptionSplit(t, out, "usersAndGroupsTable", "long-grp", "North\nSouth\nEast", "West <ops>", "ltr", "Show more", "Show less", "long-grp", true)
			assertRowDescriptionSplit(t, out, "usersAndGroupsTable", "rtl-grp", "123!\n456!\n789!", "مرحبا بالعالم", "rtl", "Show more", "Show less", "rtl-grp", true)
			assertRowDescriptionAbsent(t, out, "usersAndGroupsTable", "empty-grp")

			assertRowDescriptionShort(t, out, "clientsTable", "short-cli", "One\nTwo\nThree", true)
			assertRowDescriptionSplit(t, out, "clientsTable", "long-cli", "North\nSouth\nEast", "West <ops>", "ltr", "Show more", "Show less", "long-cli", true)
			assertRowDescriptionSplit(t, out, "clientsTable", "rtl-cli", "123!\n456!\n789!", "مرحبا بالعالم", "rtl", "Show more", "Show less", "rtl-cli", true)
			assertRowDescriptionAbsent(t, out, "clientsTable", "empty-cli")
		}

		arOut := renderPageWithScope(t, renderer, "/admin/roles/4/holders", "/layouts/menu_layout.html", "/admin_roles_holders.html",
			map[string]interface{}{
				"roleId":         int64(4),
				"roleIdentifier": "order-manager",
				"holdersState":   roleState,
			}, nil, "openid authserver:admin-read", "ar", settings)
		assertRowDescriptionSplit(t, arOut, "usersAndGroupsTable", "rtl-grp", "123!\n456!\n789!", "مرحبا بالعالم", "rtl", "عرض المزيد", "عرض أقل", "rtl-grp", true)
		assertRowDescriptionSplit(t, arOut, "clientsTable", "rtl-cli", "123!\n456!\n789!", "مرحبا بالعالم", "rtl", "عرض المزيد", "عرض أقل", "rtl-cli", true)
	})

	t.Run("resource groups and roles with permission bound descriptions with disclosure", func(t *testing.T) {
		perms := []api.ResourcePermissionResponse{
			{PermissionResponse: api.PermissionResponse{ID: 11, PermissionIdentifier: "read", Description: "Read orders"}},
		}
		groupsBind := map[string]interface{}{
			"resourceId":                         int64(2),
			"resourceIdentifier":                 "orders-api",
			"isSystemLevelResource":              false,
			"permissions":                        perms,
			"permissionChoices":                  render.PermissionChoices(perms),
			"selectedPermission":                 int64(11),
			"selectedPermissionIdentifier":       "read",
			"selectedPermissionIsAdministrative": false,
			"holderCanChange":                    map[int64]bool{1: true, 2: true, 3: false, 4: true},
			"pageResult": adminresourcehandlers.GroupsWithPermissionPageResult{
				Page: 1, PageSize: 10, Total: 4,
				Groups: []adminresourcehandlers.GroupInfo{
					{ID: 1, GroupIdentifier: "short-grp", Description: shortDesc, HasPermission: true},
					{ID: 2, GroupIdentifier: "long-grp", Description: longDesc, HasPermission: false},
					{ID: 3, GroupIdentifier: "rtl-grp", Description: rtlSplitDesc, HasPermission: true},
					{ID: 4, GroupIdentifier: "empty-grp", Description: "", HasPermission: false},
				},
			},
			"paginator": pagination.New(4, 10, 1, 5),
		}
		groupsOut := renderPageWithScope(t, renderer, "/admin/resources/2/groups-with-permission", "/layouts/menu_layout.html", "/admin_resources_groups_with_permission.html",
			groupsBind, nil, "openid authserver:manage", "en", settings)
		assertRowDescriptionShort(t, groupsOut, "groupsTable", "short-grp", "One\nTwo\nThree", true)
		assertRowDescriptionSplit(t, groupsOut, "groupsTable", "long-grp", "North\nSouth\nEast", "West <ops>", "ltr", "Show more", "Show less", "long-grp", true)
		assertRowDescriptionSplit(t, groupsOut, "groupsTable", "rtl-grp", "123!\n456!\n789!", "مرحبا بالعالم", "rtl", "Show more", "Show less", "rtl-grp", true)
		assertRowDescriptionAbsent(t, groupsOut, "groupsTable", "empty-grp")

		rolesBind := map[string]interface{}{
			"resourceId":                   int64(2),
			"resourceIdentifier":           "orders-api",
			"isSystemLevelResource":        false,
			"permissions":                  perms,
			"permissionChoices":            render.PermissionChoices(perms),
			"selectedPermission":           int64(11),
			"selectedPermissionIdentifier": "read",
			"pageResult": adminresourcehandlers.RolesWithPermissionPageResult{
				Page: 1, PageSize: 10, Total: 4,
				Roles: []api.RoleResponse{
					{ID: 1, RoleIdentifier: "short-role", Description: shortDesc},
					{ID: 2, RoleIdentifier: "long-role", Description: longDesc},
					{ID: 3, RoleIdentifier: "rtl-role", Description: rtlSplitDesc},
					{ID: 4, RoleIdentifier: "empty-role", Description: ""},
				},
			},
			"paginator": pagination.New(4, 10, 1, 5),
		}
		rolesOut := renderPageWithScope(t, renderer, "/admin/resources/2/roles-with-permission", "/layouts/menu_layout.html", "/admin_resources_roles_with_permission.html",
			rolesBind, nil, "openid authserver:admin-read", "en", settings)
		assertRowDescriptionShort(t, rolesOut, "rolesTable", "short-role", "One\nTwo\nThree", true)
		assertRowDescriptionSplit(t, rolesOut, "rolesTable", "long-role", "North\nSouth\nEast", "West <ops>", "ltr", "Show more", "Show less", "long-role", true)
		assertRowDescriptionSplit(t, rolesOut, "rolesTable", "rtl-role", "123!\n456!\n789!", "مرحبا بالعالم", "rtl", "Show more", "Show less", "rtl-role", true)
		assertRowDescriptionAbsent(t, rolesOut, "rolesTable", "empty-role")
	})

	t.Run("user connected clients bound descriptions with disclosure and avoid duplicating self-registered name", func(t *testing.T) {
		bind := connectedClientsBind([]render.ConnectedClientInfo{
			{ClientID: 1, Client: "short-cli", ClientName: "Short App", ClientDescription: shortDesc, GrantScope: "openid"},
			{ClientID: 2, Client: "long-cli", ClientName: "Long App", ClientDescription: longDesc, GrantScope: "openid"},
			{ClientID: 3, Client: "rtl-cli", ClientName: "RTL App", ClientDescription: rtlSplitDesc, GrantScope: "openid"},
			{ClientID: 4, Client: "dcr-cli", ClientName: longDesc, ClientNameUnverified: true, ClientDescription: longDesc, GrantScope: "openid"},
			{ClientID: 5, Client: "empty-cli", ClientName: "empty-cli", ClientDescription: "", GrantScope: "openid"},
		})
		out := renderPageWithScope(t, renderer, "/admin/users/7/connected-clients", "/layouts/menu_layout.html", "/admin_users_connected_clients.html",
			bind, nil, "openid authserver:manage", "en", settings)
		assertRowDescriptionShort(t, out, "connectedClientsTable", "short-cli", "One\nTwo\nThree", true)
		assertRowDescriptionSplit(t, out, "connectedClientsTable", "long-cli", "North\nSouth\nEast", "West <ops>", "ltr", "Show more", "Show less", "long-cli", true)
		assertRowDescriptionSplit(t, out, "connectedClientsTable", "rtl-cli", "123!\n456!\n789!", "مرحبا بالعالم", "rtl", "Show more", "Show less", "rtl-cli", true)
		assertRowDescriptionSplit(t, out, "connectedClientsTable", "dcr-cli", "North\nSouth\nEast", "West <ops>", "ltr", "Show more", "Show less", "dcr-cli", true)
		assertRowDescriptionAbsent(t, out, "connectedClientsTable", "empty-cli")

		dcrRow := findTableRowByText(t, out, "connectedClientsTable", "dcr-cli")
		assert.Empty(t, elementsUnder(dcrRow, func(n *nethtml.Node) bool { return hasClassToken(n, "font-semibold") }),
			"self-registered client whose name equals its description must not repeat the description as a bold name")
	})

	t.Run("legal document read-only apps table bounds descriptions while writable app selection keeps full hints", func(t *testing.T) {
		type appChoice struct {
			ID          int64
			Identifier  string
			Description string
			Selected    bool
		}
		doc := legalDocumentAt(7, "terms-of-use", "must_accept", "Terms of use", 1)
		doc.AppliesTo = "selected_apps"
		doc.ClientIDs = []int64{1, 2, 3, 4}
		bind := map[string]interface{}{
			"doc":     doc,
			"allApps": false,
			"apps": []appChoice{
				{ID: 1, Identifier: "short-app", Description: shortDesc, Selected: true},
				{ID: 2, Identifier: "long-app", Description: longDesc, Selected: true},
				{ID: 3, Identifier: "rtl-app", Description: rtlSplitDesc, Selected: true},
				{ID: 4, Identifier: "empty-app", Description: "", Selected: true},
			},
			"expectedClientIds": doc.ClientIDs,
			"noApps":            false,
		}

		readOut := renderPageWithScope(t, renderer, "/admin/legal-documents/7/apps", "/layouts/menu_layout.html", "/admin_legal_documents_apps.html",
			bind, nil, "openid authserver:read-settings", "en", settings)
		assertRowDescriptionShort(t, readOut, "appsList", "short-app", "One\nTwo\nThree", true)
		assertRowDescriptionSplit(t, readOut, "appsList", "long-app", "North\nSouth\nEast", "West <ops>", "ltr", "Show more", "Show less", "long-app", true)
		assertRowDescriptionSplit(t, readOut, "appsList", "rtl-app", "123!\n456!\n789!", "مرحبا بالعالم", "rtl", "Show more", "Show less", "rtl-app", true)
		assertRowDescriptionAbsent(t, readOut, "appsList", "empty-app")

		writeOut := renderPageWithScope(t, renderer, "/admin/legal-documents/7/apps", "/layouts/menu_layout.html", "/admin_legal_documents_apps.html",
			bind, nil, "openid authserver:manage-legal-documents", "en", settings)
		assert.NotContains(t, writeOut, "row-description", "writable app selection keeps full checkbox hints, not bounded row disclosures")
		assert.NotContains(t, writeOut, "<details", "writable app selection must not place <details> inside checkbox labels")
	})

	t.Run("role permissions confirmation table keeps full client description without disclosure", func(t *testing.T) {
		bind := map[string]interface{}{
			"role":                         &api.RoleResponse{ID: 4, RoleIdentifier: "admins"},
			"callerCan":                    api.RoleCallerCanResponse{Change: true},
			"draftId":                      "draft-1",
			"confirmLink":                  "/admin/roles/4/permissions/confirm?draft=draft-1",
			"addedPermissions":             []adminrolehandlers.GrantedPermission{{ID: 101, Scope: "authserver:manage"}},
			"userCount":                    0,
			"groupCount":                   0,
			"clientCount":                  1,
			"reachFingerprint":             "fp-1",
			"addsAdministrativePermission": true,
			"newAdministratorsSentence":    "1 client will become an administrator.",
			"newAdmins": []adminrolehandlers.NewAdminEntry{
				{Kind: "client", Primary: "sync-cli", Description: longDesc},
			},
			"remainingNewAdmins": 0,
			"newAdminsPaginator": pagination.New(1, 10, 1, 5),
		}
		out := renderPageWithScope(t, renderer, "/admin/roles/4/permissions/confirm", "/layouts/menu_layout.html", "/admin_roles_permissions_confirm.html",
			bind, nil, "openid authserver:manage", "en", settings)
		row := findTableRowByText(t, out, "newAdminsTable", "sync-cli")
		assert.Empty(t, elementsUnder(row, func(n *nethtml.Node) bool {
			return hasClassToken(n, "row-description") || n.Data == "details"
		}), "permission confirmation table must keep client descriptions in full without bounded disclosure")
	})
}
