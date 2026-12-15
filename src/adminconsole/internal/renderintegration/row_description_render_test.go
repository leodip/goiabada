package renderintegration

import (
	"strings"
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminclienthandlers"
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
