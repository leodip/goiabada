package renderintegration

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminclienthandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/admingrouphandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminrolehandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminsettingshandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminuserhandlers"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/pagination"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/oauth"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// drawAdminValues renders an admin page in the menu layout as a full administrator, in the
// language language attaches, so every editor and write-gated control the page owns is drawn.
func drawAdminValues(t *testing.T, language func(context.Context) context.Context, path, page string,
	bind map[string]interface{}) string {
	t.Helper()
	ctx := reqctx.WithSettings(language(context.Background()), acmeSettings(nil))
	ctx = reqctx.WithJWTInfo(ctx, oauthclient.JWTInfo{
		TokenResponse: oauth.TokenResponse{Scope: "openid authserver:manage"},
	})
	req := httptest.NewRequest(http.MethodGet, path, nil).WithContext(ctx)
	w := httptest.NewRecorder()
	require.NoError(t, sharedRenderer.RenderTemplate(w, req, "/layouts/menu_layout.html", page, bind))
	return w.Body.String()
}

// The console's admin pages classify every value they show or take by its direction, as its
// Account pages do (#936 decisions 3, 4 and 6): an identifier, an email, a username, a subject, an
// IP address, a key, an event name or a formatted date reads left to right in an inline
// <bdi dir="ltr">, so its cell or line stays aligned with the page; a name, a description or a
// title is isolated in a <bdi> of its own; a value in a <title>, a tooltip or an option goes
// through Isolate; and text in a named language other than the page's, the email template editor's
// and each footer link label's, carries that language's lang and dir. Email, URL, telephone and
// one-time-code fields carry dir="ltr" and monospace elements state a direction by convention,
// sampled by the values-direction render tests (see docs/development/ui.md).

// Each admin page's values as it shows them, in every built-in language and right to left.
func TestRender_EveryValueAnAdminPageShowsIsMarkedByItsDirection(t *testing.T) {
	at := time.Date(2026, 10, 21, 14, 5, 0, 0, time.UTC)
	userID := int64(42)
	rania := api.UserResponse{ID: 9, Email: "rania@example.com", Username: "rania",
		Subject: "1f0c6b4a-0000-4000-8000-000000000009", CreatedAt: &at, UpdatedAt: &at}
	raniaNamed := rania
	raniaNamed.GivenName, raniaNamed.FamilyName = "رانيا", "حداد"
	for _, tc := range []struct {
		name, path, page string
		bind             map[string]interface{}
		shown            []string
		shownLike        []string
	}{
		{"the clients list", "/admin/clients", "/admin_clients.html",
			map[string]interface{}{"clients": []api.ClientResponse{{ID: 7, ClientIdentifier: "orders-web", Description: "طلبات (الويب)"}}},
			[]string{
				`<a class="text-link" href="/admin/clients/7/settings"><bdi dir="ltr">orders-web</bdi></a>`,
				`<div class="row-description row-description-secondary"><bdi class="whitespace-pre-line">طلبات (الويب)</bdi></div>`,
			}, nil},
		{"a client's groups", "/admin/clients/7/groups", "/admin_clients_groups.html",
			map[string]interface{}{
				"client": adminclienthandlers.ClientGroups{
					ClientID:                 7,
					ClientIdentifier:         "orders-web",
					ClientCredentialsEnabled: true,
					Groups: []adminclienthandlers.ClientGroupMembership{{
						ID:              5,
						GroupIdentifier: "ops-team",
						Description:     "فريق العمليات (v2)",
						Permissions:     []adminclienthandlers.GroupPermission{{Scope: "orders-api:read"}},
						Roles:           []adminclienthandlers.AssignedRole{{ID: 9, RoleIdentifier: "order-manager"}},
						CanRemove:       true,
					}},
				},
				"callerCan":    api.ClientCallerCanResponse{Change: true},
				"groupChoices": []render.Choice{{ID: 8, Identifier: "billing-team", Label: "billing-team – الفوترة"}},
			},
			[]string{
				`<a class="text-link font-mono text-sm" href="/admin/groups/5/settings"><bdi dir="ltr">ops-team</bdi></a>`,
				`<div class="row-description row-description-secondary"><bdi class="whitespace-pre-line">فريق العمليات (v2)</bdi></div>`,
				`<li class="break-words"><bdi dir="ltr">orders-api:read</bdi></li>`,
				`<a class="text-link" href="/admin/roles/9/details"><bdi dir="ltr">order-manager</bdi></a>`,
			}, nil},
		{"a group's read-only settings", "/admin/groups/5/settings", "/admin_groups_settings.html",
			map[string]interface{}{
				"groupId": int64(5),
				"storedGroup": &api.GroupResponse{
					ID:                   5,
					GroupIdentifier:      "ops-team",
					Description:          "فريق العمليات (v2)\n\nالدعم\r\nالمبيعات\rالتدقيق",
					IncludeInAccessToken: true,
				},
				"callerCan": api.GroupCallerCanResponse{Change: false},
			},
			[]string{
				`<dd class="font-mono text-sm break-words"><bdi dir="ltr">ops-team</bdi></dd>`,
			}, nil},
		{"a group's delete confirmation", "/admin/groups/5/delete", "/admin_groups_delete.html",
			map[string]interface{}{
				"group": &api.GroupResponse{
					ID:              5,
					GroupIdentifier: "ops-team",
					Description:     "فريق العمليات (v2)\n\nالدعم\r\nالمبيعات\rالتدقيق",
				},
				"callerCan":      api.GroupCallerCanResponse{Change: true, Delete: true},
				"countOfUsers":   2,
				"countOfClients": 1,
			},
			[]string{
				`<dd class="font-mono text-sm break-words"><bdi dir="ltr">ops-team</bdi></dd>`,
			}, nil},
		{"a resource's delete confirmation", "/admin/resources/2/delete", "/admin_resources_delete.html",
			map[string]interface{}{
				"resource": &api.ResourceResponse{
					ID:                 2,
					ResourceIdentifier: "orders-api",
					Description:        "فريق العمليات (v2)\n\nالدعم\r\nالمبيعات\rالتدقيق",
				},
				"isSystemLevelResource": false,
				"permissions":           []api.PermissionResponse{{ID: 10, PermissionIdentifier: "read"}},
			},
			[]string{
				`<dd class="font-mono text-sm break-words"><bdi dir="ltr">orders-api</bdi></dd>`,
			}, nil},
		{"a client's delete confirmation", "/admin/clients/7/delete", "/admin_clients_delete.html",
			map[string]interface{}{
				"client": struct {
					api.ClientResponse
					Permissions []api.PermissionResponse
				}{
					ClientResponse: api.ClientResponse{
						ID:               7,
						ClientIdentifier: "orders-web",
						Description:      "فريق العمليات (v2)\n\nالدعم\r\nالمبيعات\rالتدقيق",
						Enabled:          true,
					},
				},
				"callerCan": api.ClientCallerCanResponse{Change: true},
			},
			[]string{
				`<dd class="font-mono text-sm"><bdi dir="ltr">orders-web</bdi></dd>`,
			}, nil},
		{"a role's read-only details", "/admin/roles/4/details", "/admin_roles_details.html",
			map[string]interface{}{
				"roleId": int64(4),
				"storedRole": &api.RoleResponse{
					ID:                  4,
					RoleIdentifier:      "editors",
					Description:         "فريق العمليات (v2)\n\nالدعم\r\nالمبيعات\rالتدقيق",
					VisibleToAllClients: true,
				},
				"callerCan": api.RoleCallerCanResponse{Change: false},
			},
			[]string{
				`<dd class="font-mono text-sm break-words"><bdi dir="ltr">editors</bdi></dd>`,
			}, nil},
		{"a role's delete confirmation", "/admin/roles/4/delete", "/admin_roles_delete.html",
			map[string]interface{}{
				"role": &api.RoleResponse{
					ID:             4,
					RoleIdentifier: "editors",
					Description:    "فريق العمليات (v2)\n\nالدعم\r\nالمبيعات\rالتدقيق",
				},
				"callerCan":   api.RoleCallerCanResponse{Change: true},
				"userCount":   1,
				"groupCount":  2,
				"clientCount": 0,
			},
			[]string{
				`<dd class="font-mono text-sm break-words"><bdi dir="ltr">editors</bdi></dd>`,
			}, nil},
		{"a role's visibility hints", "/admin/roles/4/details", "/admin_roles_details.html",
			map[string]interface{}{
				"roleId":                 int64(4),
				"storedRole":             &api.RoleResponse{ID: 4, RoleIdentifier: "editors", VisibleToAllClients: false},
				"callerCan":              api.RoleCallerCanResponse{Change: true},
				"roleIdentifier":         "editors",
				"expectedRoleIdentifier": "editors",
				"expectedDescription":    "",
				"visibleToAllClients":    false,
				"clients": []adminrolehandlers.RoleVisibleClientChoice{
					{ID: 7, Identifier: "orders-web", Description: "فريق العمليات (v2)\n\nالدعم\r\nالمبيعات\rالتدقيق", Selected: true},
				},
				"expectedClientIds": []int64{7},
			},
			[]string{
				`<bdi dir="ltr">orders-web</bdi>`,
			}, nil},
		{"new user defaults hints", "/admin/settings/general", "/admin_settings_general.html",
			map[string]interface{}{
				"settings":       adminsettingshandlers.SettingsGeneral{PasswordPolicy: "nist"},
				"storedSettings": adminsettingshandlers.SettingsGeneral{PasswordPolicy: "nist"},
				"newUserDefaultRoleChoices": []adminsettingshandlers.NewUserDefaultChoice{
					{ID: 4, Identifier: "editors", Description: "فريق العمليات (v2)\n\nالدعم\r\nالمبيعات\rالتدقيق", Selected: true},
				},
				"newUserDefaultGroupChoices": []adminsettingshandlers.NewUserDefaultChoice{
					{ID: 5, Identifier: "ops-team", Description: "فريق العمليات (v2)\n\nالدعم\r\nالمبيعات\rالتدقيق", Selected: false},
				},
				"expectedDefaultRoleIds":  []int64{4},
				"expectedDefaultGroupIds": []int64{},
			},
			[]string{
				`<bdi dir="ltr">editors</bdi>`,
				`<bdi dir="ltr">ops-team</bdi>`,
			}, nil},
		{"a legal document's app selection hints", "/admin/legal-documents/7/apps", "/admin_legal_documents_apps.html",
			map[string]interface{}{
				"doc":     legalDocumentAt(7, "terms-of-use", "must_accept", "سياسة الخصوصية", 2),
				"allApps": false,
				"apps": []struct {
					ID          int64
					Identifier  string
					Description string
					Selected    bool
				}{
					{ID: 7, Identifier: "orders-web", Description: "فريق العمليات (v2)\n\nالدعم\r\nالمبيعات\rالتدقيق", Selected: true},
				},
				"expectedClientIds": []int64{7},
			},
			[]string{
				`<bdi dir="ltr">orders-web</bdi>`,
			}, nil},
		{"a role's permission confirmation", "/admin/roles/4/permissions/confirm", "/admin_roles_permissions_confirm.html",
			map[string]interface{}{
				"role":                         &api.RoleResponse{ID: 4, RoleIdentifier: "editors"},
				"callerCan":                    api.RoleCallerCanResponse{Change: true},
				"draftId":                      "draft-1",
				"confirmLink":                  "/admin/roles/4/permissions/confirm?draft=draft-1",
				"addedPermissions":             []adminrolehandlers.GrantedPermission{{ID: 101, Scope: "authserver:manage"}},
				"addsAdministrativePermission": true,
				"newAdministratorsSentence":    "1 client",
				"newAdmins": []adminrolehandlers.NewAdminEntry{
					{Kind: "client", Primary: "orders-bot", Description: "فريق العمليات (v2)\n\nالدعم\r\nالمبيعات\rالتدقيق"},
				},
				"remainingNewAdmins": 0,
				"newAdminsPaginator": pagination.New(1, 10, 1, 5),
			},
			[]string{
				`<bdi dir="ltr">orders-bot</bdi>`,
				`<span class="cell-secondary"><bdi class="whitespace-pre-line">فريق العمليات (v2)` + "\n\n" + `الدعم` + "\r\n" + `المبيعات` + "\r" + `التدقيق</bdi></span>`,
			}, nil},
		{"a group's members", "/admin/groups/5/members", "/admin_groups_members.html",
			map[string]interface{}{
				"groupId":         int64(5),
				"groupIdentifier": "ops-team",
				"callerCan":       api.GroupCallerCanResponse{Change: true},
				"holderCanChange": map[int64]bool{9: true},
				"pageResult": admingrouphandlers.PageResult{
					Page: 1, PageSize: 10, Total: 1, Users: []api.UserResponse{raniaNamed},
				},
				"paginator":             pagination.New(1, 10, 1, 5),
				"clientMemberCount":     1,
				"clientHolderCanChange": map[int64]bool{7: true},
				"clientsPageResult": admingrouphandlers.ClientsPageResult{
					Page: 1, PageSize: 10, Total: 1,
					Clients: []api.ClientResponse{{ID: 7, ClientIdentifier: "orders-sync", Description: "مزامنة الطلبات (v2)", Enabled: true}},
				},
				"clientsPaginator": pagination.New(1, 10, 1, 5),
			},
			[]string{
				`<a class="text-link" href="/admin/users/9/details"><bdi dir="ltr">rania@example.com</bdi></a>`,
				`<a class="text-link font-mono text-sm" href="/admin/clients/7/settings"><bdi dir="ltr">orders-sync</bdi></a>`,
				`<div class="row-description row-description-secondary"><bdi class="whitespace-pre-line">مزامنة الطلبات (v2)</bdi></div>`,
			}, nil},
		{"the users list", "/admin/users", "/admin_users.html",
			map[string]interface{}{"pageResult": adminuserhandlers.PageResult{Users: []api.UserResponse{raniaNamed}, Total: 1, Page: 1, PageSize: 20},
				"paginator": pagination.New(1, 20, 1, 5), "paginatorLink": "/admin/users"},
			[]string{
				`<bdi dir="ltr">rania@example.com</bdi></a>`,
				`<bdi>رانيا حداد</bdi>`,
				`<span class="cell-secondary"><bdi dir="ltr">rania</bdi></span>`,
			},
			[]string{`<td class="cell-mono" data-label="[^"]+"><bdi dir="ltr">1f0c6b4a-0000-4000-8000-000000000009</bdi></td>`}},
		{"a user's details", "/admin/users/9/details", "/admin_users_details.html",
			map[string]interface{}{"user": &rania, "userFullName": "رانيا حداد", "page": "1", "query": ""},
			[]string{
				`<dd class="font-mono text-sm"><bdi dir="ltr">9</bdi></dd>`,
				`<dd class="font-mono text-sm"><bdi dir="ltr">1f0c6b4a-0000-4000-8000-000000000009</bdi></dd>`,
				`<dd><bdi>رانيا حداد</bdi></dd>`,
				`<dd class="break-words"><bdi dir="ltr">rania@example.com</bdi></dd>`,
				`<dd><bdi dir="ltr">rania</bdi></dd>`,
			},
			[]string{`<dd><bdi dir="ltr">[^<]*2026[^<]*</bdi></dd>`}},
		{"a user's sessions", "/admin/users/9/sessions", "/admin_users_sessions.html",
			map[string]interface{}{
				"user":  &rania,
				"page":  "1",
				"query": "",
				"sessions": []render.SessionInfo{{
					UserSessionID: 1, DeviceName: "Firefox", DeviceType: "Desktop", DeviceOS: "Linux", UserAgent: "Mozilla/5.0 (X11)",
					IPAddress: "203.0.113.7", Started: &at, LastAccessed: &at, Clients: []string{"orders-web"},
				}},
				"rememberedBrowsers": []render.RememberedBrowserInfo{{
					ManagementID: "0123456789abcdef0123456789abcdef",
					BrowserName:  "Firefox 132",
					BrowserOS:    "Linux",
					CreatedAt:    at,
					LastUsedAt:   &at,
					ExpiresAt:    at.Add(24 * time.Hour),
				}},
			},
			[]string{
				`<li><bdi dir="ltr">orders-web</bdi></li>`,
				`"><bdi dir="ltr">203.0.113.7</bdi></td>`,
				`<bdi>Firefox 132</bdi>`,
				`<span class="cell-secondary"><bdi>Linux</bdi></span>`,
			},
			[]string{
				`<bdi(?: dir="rtl")?>[^<]*Firefox[^<]*Linux[^<]*</bdi>`,
				`"><bdi dir="ltr">[^<]*2026[^<]*</bdi><span class="cell-secondary cell-since">`,
				`"><bdi dir="ltr">[^<]*2026[^<]*</bdi></td>`,
			}},
		{"a user's permissions", "/admin/users/9/permissions", "/admin_users_permissions.html",
			map[string]interface{}{
				"user":      &rania,
				"callerCan": api.UserCallerCanResponse{Change: true},
				"effectivePermissions": &api.GetEffectivePermissionsResponse{
					Permissions: []api.EffectivePermissionResponse{
						{
							ID:                   101,
							PermissionIdentifier: "refund",
							Description:          "استرداد الطلبات (v2)",
							ResourceID:           10,
							ResourceIdentifier:   "orders-api",
							Routes: []api.PermissionRouteResponse{
								{Kind: api.PermissionRouteKindDirect},
								{Kind: api.PermissionRouteKindGroupRole, RoleID: 20, RoleIdentifier: "order-manager", GroupID: 30, GroupIdentifier: "fulfilment"},
							},
						},
						{
							ID:                   102,
							PermissionIdentifier: "export",
							Description:          "North\nSouth\r\nEast\rWest",
							ResourceID:           10,
							ResourceIdentifier:   "orders-api",
							Routes:               []api.PermissionRouteResponse{{Kind: api.PermissionRouteKindDirect}},
						},
					},
					Total: 2, Page: 1, Size: 10,
				},
				"effectivePaginator":     pagination.New(2, 10, 1, 5),
				"effectivePaginatorLink": "/admin/users/9/permissions",
				"granted": []struct {
					ID               int64
					Scope            string
					IsAdministrative bool
				}{{ID: 101, Scope: "orders-api:refund"}},
				"resources": []render.Choice{},
				"page":      "1",
				"query":     "",
			},
			[]string{
				`<bdi dir="ltr">orders-api:refund</bdi>`,
				`<div class="row-description row-description-secondary"><bdi class="whitespace-pre-line">استرداد الطلبات (v2)</bdi></div>`,
				`href="/admin/roles/20/permissions"><bdi dir="ltr">order-manager</bdi></a>`,
				`href="/admin/groups/30/roles"><bdi dir="ltr">fulfilment</bdi></a>`,
			}, nil},
		{"a client's permissions", "/admin/clients/9/permissions", "/admin_clients_permissions.html",
			map[string]interface{}{
				"client": adminclienthandlers.ClientPermissions{
					ClientID:                 9,
					ClientIdentifier:         "warehouse-sync",
					Enabled:                  true,
					ClientCredentialsEnabled: true,
					Permissions:              []adminclienthandlers.GrantedPermission{{ID: 101, Scope: "orders-api:refund"}},
				},
				"callerCan": api.ClientCallerCanResponse{Change: true},
				"effectivePermissions": &api.GetEffectivePermissionsResponse{
					Permissions: []api.EffectivePermissionResponse{
						{
							ID:                   101,
							PermissionIdentifier: "refund",
							Description:          "استرداد الطلبات (v2)",
							ResourceID:           10,
							ResourceIdentifier:   "orders-api",
							Routes: []api.PermissionRouteResponse{
								{Kind: api.PermissionRouteKindDirect},
								{Kind: api.PermissionRouteKindGroupRole, RoleID: 20, RoleIdentifier: "order-manager", GroupID: 30, GroupIdentifier: "fulfilment"},
							},
						},
						{
							ID:                   102,
							PermissionIdentifier: "export",
							Description:          "North\nSouth\r\nEast\rWest",
							ResourceID:           10,
							ResourceIdentifier:   "orders-api",
							Routes:               []api.PermissionRouteResponse{{Kind: api.PermissionRouteKindDirect}},
						},
					},
					Total: 2, Page: 1, Size: 10,
				},
				"effectivePaginator":     pagination.New(2, 10, 1, 5),
				"effectivePaginatorLink": "/admin/clients/9/permissions",
				"resources":              []render.Choice{},
			},
			[]string{
				`<bdi dir="ltr">orders-api:refund</bdi>`,
				`<div class="row-description row-description-secondary"><bdi class="whitespace-pre-line">استرداد الطلبات (v2)</bdi></div>`,
				`href="/admin/roles/20/permissions"><bdi dir="ltr">order-manager</bdi></a>`,
				`href="/admin/groups/30/roles"><bdi dir="ltr">fulfilment</bdi></a>`,
			}, nil},
		{"everyone with a role", "/admin/roles/4/holders", "/admin_roles_holders.html",
			func() map[string]interface{} {
				bTrue := true
				bFalse := false
				state := render.BuildHoldersPageState(true, true, "/admin/roles/4/holders", 1, 1, &api.GetHoldersResponse{
					UsersAndGroups: &api.HolderPartResponse{
						Holders: []api.HolderResponse{
							{
								Kind:       api.HolderKindUser,
								ID:         7,
								Email:      "ana@example.com",
								Username:   "ana_user",
								GivenName:  "فاطمة",
								FamilyName: "أحمد",
								Enabled:    &bFalse,
								Routes: []api.PermissionRouteResponse{
									{Kind: api.PermissionRouteKindDirect},
									{Kind: api.PermissionRouteKindGroup, GroupID: 30, GroupIdentifier: "fulfilment"},
								},
							},
							{
								Kind:            api.HolderKindGroup,
								ID:              30,
								GroupIdentifier: "fulfilment",
								Description:     "فريق التجهيز",
								Routes:          []api.PermissionRouteResponse{{Kind: api.PermissionRouteKindDirect}},
							},
						},
						Total: 2, Page: 1, Size: 10,
					},
					Clients: &api.HolderPartResponse{
						Holders: []api.HolderResponse{
							{
								Kind:                     api.HolderKindClient,
								ID:                       21,
								ClientIdentifier:         "warehouse-sync",
								Description:              "مزامنة المستودع",
								Enabled:                  &bTrue,
								IsPublic:                 &bFalse,
								ClientCredentialsEnabled: &bTrue,
								Routes: []api.PermissionRouteResponse{
									{Kind: api.PermissionRouteKindGroup, GroupID: 30, GroupIdentifier: "fulfilment"},
								},
							},
						},
						Total: 1, Page: 1, Size: 10,
					},
				})
				return map[string]interface{}{
					"roleId":         int64(4),
					"roleIdentifier": "order-manager",
					"holdersState":   state,
				}
			}(),
			[]string{
				`href="/admin/users/7/roles"><bdi dir="ltr">ana@example.com</bdi></a>`,
				`<bdi dir="ltr">ana_user</bdi>`,
				`<bdi>فاطمة أحمد</bdi>`,
				`href="/admin/groups/30/roles"><bdi dir="ltr">fulfilment</bdi></a>`,
				`<div class="row-description row-description-secondary"><bdi class="whitespace-pre-line">فريق التجهيز</bdi></div>`,
				`href="/admin/clients/21/roles"><bdi dir="ltr">warehouse-sync</bdi></a>`,
				`<div class="row-description row-description-secondary"><bdi class="whitespace-pre-line">مزامنة المستودع</bdi></div>`,
			}, nil},
		{"everyone with a permission", "/admin/resources/2/everyone-with-permission", "/admin_resources_everyone_with_permission.html",
			func() map[string]interface{} {
				bTrue := true
				bFalse := false
				state := render.BuildHoldersPageState(true, true, "/admin/resources/2/everyone-with-permission?permission=11", 1, 1, &api.GetHoldersResponse{
					UsersAndGroups: &api.HolderPartResponse{
						Holders: []api.HolderResponse{
							{
								Kind:       api.HolderKindUser,
								ID:         7,
								Email:      "ana@example.com",
								Username:   "ana_user",
								GivenName:  "فاطمة",
								FamilyName: "أحمد",
								Enabled:    &bFalse,
								Routes: []api.PermissionRouteResponse{
									{Kind: api.PermissionRouteKindDirect},
									{Kind: api.PermissionRouteKindGroupRole, RoleID: 20, RoleIdentifier: "order-manager", GroupID: 30, GroupIdentifier: "fulfilment"},
								},
							},
							{
								Kind:            api.HolderKindGroup,
								ID:              30,
								GroupIdentifier: "fulfilment",
								Description:     "فريق التجهيز",
								Routes: []api.PermissionRouteResponse{
									{Kind: api.PermissionRouteKindRole, RoleID: 20, RoleIdentifier: "order-manager"},
								},
							},
						},
						Total: 2, Page: 1, Size: 10,
					},
					Clients: &api.HolderPartResponse{
						Holders: []api.HolderResponse{
							{
								Kind:                     api.HolderKindClient,
								ID:                       21,
								ClientIdentifier:         "warehouse-sync",
								Description:              "مزامنة المستودع",
								Enabled:                  &bTrue,
								IsPublic:                 &bFalse,
								ClientCredentialsEnabled: &bTrue,
								Routes: []api.PermissionRouteResponse{
									{Kind: api.PermissionRouteKindGroupRole, RoleID: 20, RoleIdentifier: "order-manager", GroupID: 30, GroupIdentifier: "fulfilment"},
								},
							},
						},
						Total: 1, Page: 1, Size: 10,
					},
				})
				return map[string]interface{}{
					"resourceId":                   int64(2),
					"resourceIdentifier":           "orders-api",
					"isSystemLevelResource":        false,
					"permissions":                  []api.ResourcePermissionResponse{{PermissionResponse: api.PermissionResponse{ID: 11, PermissionIdentifier: "refund"}}},
					"permissionChoices":            []render.Choice{{ID: 11, Label: "refund"}},
					"selectedPermission":           int64(11),
					"selectedPermissionIdentifier": "refund",
					"holdersState":                 state,
				}
			}(),
			[]string{
				`href="/admin/users/7/permissions"><bdi dir="ltr">ana@example.com</bdi></a>`,
				`<bdi dir="ltr">ana_user</bdi>`,
				`<bdi>فاطمة أحمد</bdi>`,
				`href="/admin/groups/30/permissions"><bdi dir="ltr">fulfilment</bdi></a>`,
				`<div class="row-description row-description-secondary"><bdi class="whitespace-pre-line">فريق التجهيز</bdi></div>`,
				`href="/admin/clients/21/permissions"><bdi dir="ltr">warehouse-sync</bdi></a>`,
				`<div class="row-description row-description-secondary"><bdi class="whitespace-pre-line">مزامنة المستودع</bdi></div>`,
				`href="/admin/roles/20/permissions"><bdi dir="ltr">order-manager</bdi></a>`,
				`href="/admin/groups/30/roles"><bdi dir="ltr">fulfilment</bdi></a>`,
			}, nil},
		{"the signing keys", "/admin/settings/keys", "/admin_settings_keys.html",
			map[string]interface{}{"keys": []adminsettingshandlers.SettingsKey{{ID: 1, CreatedAt: &at, State: "current",
				KeyIdentifier: "c0ffee-1", Type: "RSA", Algorithm: "RS256"}}},
			[]string{
				`<td class="cell-mono cell-wrap"><bdi dir="ltr">c0ffee-1</bdi></td>`,
				`"><bdi dir="ltr">RS256 (RSA)</bdi></td>`,
				`id="publicKeyDialogKeyId" dir="ltr"></span>`,
				`id="publicKeyContent" dir="ltr"`,
			}, nil},
		{"the audit log", "/admin/settings/audit-log-viewer", "/admin_settings_audit_log_viewer.html",
			map[string]interface{}{"pageResult": adminsettingshandlers.AuditLogsPageResult{Rows: []adminsettingshandlers.AuditLogRow{
				{AuditLogResponse: api.AuditLogResponse{ID: 1, CreatedAt: at, AuditEvent: "user_login", RequestID: "host/abc-1", UserID: &userID},
					DetailsParsed: true, DetailPairs: []adminsettingshandlers.AuditLogDetail{{Key: "client_identifier", Value: "طلبات"}}},
				{AuditLogResponse: api.AuditLogResponse{ID: 2, CreatedAt: at, AuditEvent: "user_login", Details: "not json"}},
			}, Total: 2, Page: 1, PageSize: 20},
				"paginator": pagination.New(2, 20, 1, 5), "paginatorLink": "/admin/settings/audit-log-viewer", "auditLogsInDatabase": true},
			[]string{
				`<time dir="ltr" datetime="2026-10-21T14:05:00Z">`,
				`<span class="font-mono text-sm wrap-anywhere sm:whitespace-nowrap"><bdi dir="ltr">user_<wbr>login</bdi></span>`,
				`<a class="text-link inline-block max-w-full font-mono wrap-anywhere" dir="ltr" href="/admin/settings/audit-log-viewer?requestId=host%2fabc-1">host/abc-1`,
				`<a class="text-link inline-block font-mono" dir="ltr" href="/admin/settings/audit-log-viewer?userId=42">42`,
				`<dt class="shrink-0 font-semibold"><bdi dir="ltr">client_identifier</bdi></dt><dd class="min-w-0 wrap-anywhere"><bdi>طلبات</bdi></dd>`,
				`<span class="font-mono text-sm wrap-anywhere" dir="auto">not json</span>`,
			}, nil},
		{"a legal document's draft", "/admin/legal-documents/7/draft", "/admin_legal_documents_draft.html",
			map[string]interface{}{"doc": legalDocumentAt(7, "terms-of-use", "must_accept", "سياسة الخصوصية", 2),
				"shortName": "terms-of-use", "title": "سياسة الخصوصية", "markdown": "# سياسة", "hasDraft": true,
				"shortNameFixed": true, "nextVersion": 3, "mustAccept": true},
			[]string{`<div class="legal-text" dir="auto" id="legalDocumentPreview"`}, nil},
		{"a legal document's version", "/admin/legal-documents/7/versions/1", "/admin_legal_documents_version.html",
			map[string]interface{}{"doc": legalDocumentAt(7, "terms-of-use", "must_accept", "سياسة الخصوصية", 2),
				"version": api.LegalDocumentVersionResponse{Version: 1, Title: "سياسة الخصوصية", Markdown: "# سياسة", PublishedAt: &at}},
			[]string{
				`<div class="legal-text" dir="auto" id="legalDocumentPreview"`,
				`<pre class="legal-source" id="versionMarkdown" dir="auto"># سياسة</pre>`,
			}, nil},
	} {
		for language, attach := range consoleValueLanguages() {
			t.Run(tc.name+", "+language, func(t *testing.T) {
				out := drawAdminValues(t, attach, tc.path, tc.page, tc.bind)
				assertConsoleValueMarks(t, out, valueMarks{shown: tc.shown, shownLike: tc.shownLike})
				if tc.page == "/admin_users_permissions.html" || tc.page == "/admin_clients_permissions.html" {
					langCtx := attach(context.Background())
					assertRowDescriptionSplit(t, out, "effectivePermissionsTable", "orders-api:export",
						"North\nSouth\nEast", "West", "ltr",
						i18n.T(langCtx, "js.row_description.show_more"),
						i18n.T(langCtx, "js.row_description.show_less"),
						"orders-api:export", true)
				}
				switch tc.name {
				case "a group's read-only settings", "a group's delete confirmation",
					"a resource's delete confirmation", "a client's delete confirmation",
					"a role's read-only details", "a role's delete confirmation":
					assertDetailListMultilineDescriptionBDI(t, out, "", "فريق العمليات (v2)\n\nالدعم\nالمبيعات\nالتدقيق")
				case "a role's visibility hints":
					assertHintMultilineDescriptionBDI(t, out, "visible-client-7-hint", "فريق العمليات (v2)\n\nالدعم\nالمبيعات\nالتدقيق")
				case "new user defaults hints":
					assertHintMultilineDescriptionBDI(t, out, "default-role-4-hint", "فريق العمليات (v2)\n\nالدعم\nالمبيعات\nالتدقيق")
					assertHintMultilineDescriptionBDI(t, out, "default-group-5-hint", "فريق العمليات (v2)\n\nالدعم\nالمبيعات\nالتدقيق")
				case "a legal document's app selection hints":
					assertHintMultilineDescriptionBDI(t, out, "app-7-hint", "فريق العمليات (v2)\n\nالدعم\nالمبيعات\nالتدقيق")
				}
			})
		}
	}
}

// An admin page's <title> and a session's tooltip, where markup cannot go, isolate their values in
// Arabic, read right to left, by T's rule: an address or an identifier as left to right, a title in
// Arabic by its first strong letter. In a left-to-right language they are the values as given.
func TestRender_AdminPagesIsolateTheValuesInTheirTitlesAndTooltips(t *testing.T) {
	at := time.Date(2026, 10, 21, 14, 5, 0, 0, time.UTC)
	user := &api.UserResponse{ID: 9, Email: "rania@example.com"}
	for _, tc := range []struct {
		name, path, page string
		bind             map[string]interface{}
		// want is a pattern the page must match, with LRI, FSI and PDI standing for the isolate
		// characters, which are written only right to left.
		want string
	}{
		{"a user's page", "/admin/users/9/details", "/admin_users_details.html",
			map[string]interface{}{"user": user, "page": "1", "query": ""},
			`<title>[^<–]+ – LRIrania@example\.comPDI – LRIAcme PortalPDI</title>`},
		{"a client's page", "/admin/clients/7/user-sessions", "/admin_clients_usersessions.html",
			map[string]interface{}{"client": &api.ClientResponse{ID: 7, ClientIdentifier: "orders-web"}},
			`<title>[^<–]+ – LRIorders-webPDI – LRIAcme PortalPDI</title>`},
		{"a legal document's page", "/admin/legal-documents/3/versions", "/admin_legal_documents_versions.html",
			map[string]interface{}{"doc": &api.LegalDocumentResponse{ID: 3, Title: "سياسة الخصوصية", ShortName: "privacy"}},
			`<title>[^<–]+ – FSIسياسة الخصوصيةPDI – LRIAcme PortalPDI</title>`},
		{"a session's device tooltip", "/admin/users/9/sessions", "/admin_users_sessions.html",
			map[string]interface{}{"user": user, "page": "1", "query": "", "sessions": []render.SessionInfo{{
				UserSessionID: 1, UserAgent: "Mozilla/5.0 (X11)", Started: &at, LastAccessed: &at}}},
			`<td class="cell-wrap sm:min-w-40" title="LRIMozilla/5.0 \(X11\)PDI">`},
		{"the audit log's event filter", "/admin/settings/audit-log-viewer", "/admin_settings_audit_log_viewer.html",
			map[string]interface{}{"auditEventTypes": []string{"user_login"}, "selectedEvent": "",
				"pageResult": adminsettingshandlers.AuditLogsPageResult{Page: 1, PageSize: 20},
				"paginator":  pagination.New(0, 20, 1, 5), "paginatorLink": "/admin/settings/audit-log-viewer"},
			`<option value="user_login">LRIuser_loginPDI</option>`},
		{"a client's introspection resource option", "/admin/clients/7/introspection", "/admin_clients_introspection.html",
			map[string]interface{}{
				"client": struct {
					ClientID            int64
					ClientIdentifier    string
					IsPublic            bool
					IsSystemLevelClient bool
					Resources           []struct {
						ID         int64
						Identifier string
					}
				}{ClientID: 7, ClientIdentifier: "orders-web"},
				"callerCan": api.ClientCallerCanResponse{Change: true},
				"resources": render.LookupResourceChoices([]api.LookupResourceResponse{{
					ID: 2, ResourceIdentifier: "orders-api", Description: "طلبات\n\nالويب\r\nالفوترة",
				}}),
			},
			`<option value="2" data-resource-identifier="orders-api" data-description="طلبات\n\nالويب\r\nالفوترة">FSIorders-api – طلبات الويب الفوترةPDI</option>`},
	} {
		for language, attach := range map[string]func(context.Context) context.Context{
			"ar": inLanguage("ar"), "en": inLanguage("en"), "pt-BR": inLanguage("pt-BR"),
		} {
			t.Run(tc.name+", "+language, func(t *testing.T) {
				lri, fsi, pdi := "", "", ""
				if language == "ar" {
					lri, fsi, pdi = consoleLRI, consoleFSI, consolePDI
				}
				want := strings.NewReplacer("LRI", lri, "FSI", fsi, "PDI", pdi).Replace(tc.want)
				out := drawAdminValues(t, attach, tc.path, tc.page, tc.bind)
				assert.Regexp(t, want, out)
			})
		}
	}
}

// openingTagOf is the opening tag of the element whose id is id.
func openingTagOf(t *testing.T, out, id string) string {
	t.Helper()
	tag := regexp.MustCompile(`<[a-z]+ [^>]*\bid="` + regexp.QuoteMeta(id) + `"[^>]*>`).FindString(out)
	require.NotEmpty(t, tag, "no element with id %q", id)
	return tag
}

// The email template editor edits one language whatever the console's (#936 decision 6): its
// subject, button label and body fields, and the preview's subject and plain-text part, carry the
// edited language's lang and its dir, an Arabic text right to left in a console read left to right
// and a German one left to right in a console read in Arabic, right to left. The page itself keeps the
// console's direction.
func TestRender_TheEmailTemplateEditorWritesTheEditedLanguagesLangAndDir(t *testing.T) {
	for _, tc := range []struct {
		name, console, edited, dir, page string
		attach                           func(context.Context) context.Context
	}{
		{"Arabic edited in an English console", "en", "ar", "rtl", "ltr", inLanguage("en")},
		{"German edited in an Arabic console", "ar", "de", "ltr", "rtl", inLanguage("ar")},
		{"French edited in a Portuguese console", "pt-BR", "fr", "ltr", "ltr", inLanguage("pt-BR")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := drawAdminValues(t, tc.attach, "/admin/settings/email/templates/password_reset_link/"+tc.edited,
				"/admin_settings_email_template.html", map[string]interface{}{
					"email": "password_reset_link", "known": true, "language": tc.edited, "hasButton": true,
					"form":     adminsettingshandlers.EmailTemplateText{Subject: "Reset", ButtonLabel: "Reset", Body: "Hello"},
					"pagePath": "/admin/settings/email/templates/password_reset_link/" + tc.edited,
				})

			assert.Contains(t, out, ` dir="`+tc.page+`" data-catalog-lang=`, "the page keeps the console's direction")
			for _, id := range []string{"subject", "buttonLabel", "body", "previewSubject", "previewText"} {
				assert.Contains(t, openingTagOf(t, out, id), ` lang="`+tc.edited+`" dir="`+tc.dir+`"`, "#%s", id)
			}
		})
	}
}

// Each footer link label of a language carries that language's dir beside its lang (#936 decision
// 6), whatever the console's direction, and each picker entry carries its language's lang.
func TestRender_TheBrandEditorsFooterLabelsCarryTheirLanguagesDir(t *testing.T) {
	langs := []adminsettingshandlers.FooterLanguage{{Tag: "ar", Name: "Arabic"}, {Tag: "de", Name: "German"}}
	links := [3]adminsettingshandlers.BrandFooterLinkRow{{Label: "Privacy", URL: "https://autumn.example/privacy",
		Labels: map[string]string{"ar": "الخصوصية", "de": "Datenschutz"}}}
	for language, attach := range map[string]func(context.Context) context.Context{
		"ar": inLanguage("ar"), "en": inLanguage("en"),
	} {
		t.Run(language, func(t *testing.T) {
			out := drawAdminValues(t, attach, "/admin/settings/branding/4/edit", "/admin_settings_branding_brand.html",
				map[string]interface{}{
					"isNew":       false,
					"storedBrand": api.BrandResponse{ID: 4, Name: "Autumn", Appearance: "auto", Theme: "plum"},
					"callerCan":   api.BrandCallerCanResponse{ChangeContent: true},
					"brand": adminsettingshandlers.BrandForm{Name: "Autumn", Appearance: "auto", Theme: "plum",
						Corners: "rounded", Font: "system-ui", BackgroundFit: "cover",
						FooterLinks: links},
					"brandThemes":         renderThemes,
					"appearanceTheme":     renderThemes[1],
					"footerLinkLanguages": adminsettingshandlers.NewBrandFooterLanguagesView(links, langs, ""),
				})

			assert.Contains(t, openingTagOf(t, out, "footerLinks-0-labels-ar"), ` value="الخصوصية" lang="ar" dir="rtl" `)
			assert.Contains(t, openingTagOf(t, out, "footerLinks-0-labels-de"), ` value="Datenschutz" lang="de" dir="ltr" `)
			assert.NotContains(t, openingTagOf(t, out, "footerLinks-0-label"), " dir=", "the label for every language follows the page")

			row1 := footerRow(t, out, 1)
			sel1 := pickerSelect(t, row1, 1)
			assert.Contains(t, sel1, `<option value="ar" lang="ar">العربية (Arabic)</option>`)
			assert.Contains(t, sel1, `<option value="de" lang="de">Deutsch (German)</option>`)
		})
	}
}
