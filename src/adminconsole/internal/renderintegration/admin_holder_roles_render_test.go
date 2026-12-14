package renderintegration

import (
	"context"
	"html"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/admingrouphandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminuserhandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	web "github.com/leodip/goiabada/adminconsole/web"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/oauth"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type renderUserRolesAPI struct {
	user     *api.UserResponse
	roles    []api.RoleResponse
	allRoles []api.RoleResponse
}

func (a *renderUserRolesAPI) GetUser(context.Context, string, int64) (*api.GetUserResponse, error) {
	if a.user == nil {
		return nil, nil
	}
	return &api.GetUserResponse{User: *a.user, CallerCan: api.UserCallerCanResponse{Change: true}}, nil
}

func (a *renderUserRolesAPI) GetUserRoles(context.Context, string, int64) (*api.UserResponse, []api.RoleResponse, error) {
	return a.user, a.roles, nil
}

func (a *renderUserRolesAPI) GetRoles(context.Context, string) ([]api.RoleListItemResponse, error) {
	items := make([]api.RoleListItemResponse, len(a.allRoles))
	for i, r := range a.allRoles {
		items[i] = api.RoleListItemResponse{
			RoleResponse: r,
			CallerCan:    api.RoleCallerCanResponse{Change: true},
		}
	}
	return items, nil
}

func (*renderUserRolesAPI) UpdateUserRoles(context.Context, string, int64, *api.UpdateUserRolesRequest) error {
	panic("unexpected UpdateUserRoles")
}

type renderGroupRolesAPI struct {
	group    *api.GroupResponse
	roles    []api.RoleResponse
	allRoles []api.RoleResponse
}

func (a *renderGroupRolesAPI) GetGroup(context.Context, string, int64) (*api.GetGroupResponse, error) {
	if a.group == nil {
		return nil, nil
	}
	return &api.GetGroupResponse{Group: *a.group, CallerCan: api.GroupCallerCanResponse{Change: true, ChangeHoldings: true}}, nil
}

func (a *renderGroupRolesAPI) GetGroupRoles(context.Context, string, int64) (*api.GroupResponse, []api.RoleResponse, error) {
	return a.group, a.roles, nil
}

func (a *renderGroupRolesAPI) GetRoles(context.Context, string) ([]api.RoleListItemResponse, error) {
	items := make([]api.RoleListItemResponse, len(a.allRoles))
	for i, r := range a.allRoles {
		items[i] = api.RoleListItemResponse{
			RoleResponse: r,
			CallerCan:    api.RoleCallerCanResponse{Change: true},
		}
	}
	return items, nil
}

func (*renderGroupRolesAPI) UpdateGroupRoles(context.Context, string, int64, *api.UpdateGroupRolesRequest) error {
	panic("unexpected UpdateGroupRoles")
}

func TestRender_UserRolesTab_FollowsPermissionsAndDrawsDirectRoles(t *testing.T) {
	apiClient := &renderUserRolesAPI{
		user:  &api.UserResponse{ID: 5, Email: "ana@example.com"},
		roles: []api.RoleResponse{{ID: 9, RoleIdentifier: "order-manager"}},
		allRoles: []api.RoleResponse{
			{ID: 4, RoleIdentifier: "billing-viewer", Description: "View invoices"},
			{ID: 9, RoleIdentifier: "order-manager", Description: "Manage orders"},
		},
	}
	req := handlertest.Request(http.MethodGet, "/admin/users/5/roles?page=2&query=ana",
		handlertest.WithJWTInfo(oauthclient.JWTInfo{
			TokenResponse: oauth.TokenResponse{
				AccessToken: handlertest.AccessToken,
				Scope:       "openid authserver:manage",
			},
		}),
		handlertest.WithPathValue("userId", "5"),
		handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}))
	req = req.WithContext(i18n.WithLocale(req.Context(), true, "en"))
	rec := httptest.NewRecorder()

	adminuserhandlers.HandleRolesGet(render.New(web.TemplateFS(), web.StaticFS()), newRenderSessionStore(t), apiClient).ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	out := rec.Body.String()
	permsIdx := strings.Index(out, `href="/admin/users/5/permissions?page=2&query=ana"`)
	rolesIdx := strings.Index(out, `href="/admin/users/5/roles?page=2&query=ana" aria-current="page"`)
	groupsIdx := strings.Index(out, `href="/admin/users/5/groups?page=2&query=ana"`)
	require.Positive(t, permsIdx)
	require.Greater(t, rolesIdx, permsIdx, "Roles tab must follow Permissions")
	require.Greater(t, groupsIdx, rolesIdx, "Groups tab must follow Roles")

	assert.Contains(t, out, `id="roleListForm"`)
	assert.Contains(t, out, `data-save-url="/admin/users/5/roles"`)
	assert.Contains(t, out, `data-reload-url="/admin/users/5/roles?page=2&query=ana"`)
	assert.Contains(t, out, `data-list-key="roleIds" data-expected-key="expectedRoleIds"`)
	assert.Contains(t, out, `<tr data-id="9" data-identifier="order-manager">`)
	assert.Contains(t, out, `href="/admin/roles/9/details"`)
	assert.Contains(t, out, `<bdi dir="ltr">order-manager</bdi>`)
	assert.Contains(t, out, `src="/static/pages/holder-roles.js`)
}

func TestRender_GroupRolesTab_FollowsPermissionsAndDrawsDirectRoles(t *testing.T) {
	apiClient := &renderGroupRolesAPI{
		group: &api.GroupResponse{ID: 11, GroupIdentifier: "finance"},
		roles: []api.RoleResponse{{ID: 4, RoleIdentifier: "billing-viewer"}},
		allRoles: []api.RoleResponse{
			{ID: 4, RoleIdentifier: "billing-viewer", Description: "View invoices"},
			{ID: 9, RoleIdentifier: "order-manager", Description: "Manage orders"},
		},
	}
	req := handlertest.Request(http.MethodGet, "/admin/groups/11/roles",
		handlertest.WithJWTInfo(oauthclient.JWTInfo{
			TokenResponse: oauth.TokenResponse{
				AccessToken: handlertest.AccessToken,
				Scope:       "openid authserver:manage",
			},
		}),
		handlertest.WithPathValue("groupId", "11"),
		handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}))
	req = req.WithContext(i18n.WithLocale(req.Context(), true, "en"))
	rec := httptest.NewRecorder()

	admingrouphandlers.HandleRolesGet(render.New(web.TemplateFS(), web.StaticFS()), newRenderSessionStore(t), apiClient).ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	out := rec.Body.String()
	permsIdx := strings.Index(out, `href="/admin/groups/11/permissions"`)
	rolesIdx := strings.Index(out, `href="/admin/groups/11/roles" aria-current="page"`)
	membersIdx := strings.Index(out, `href="/admin/groups/11/members"`)
	require.Positive(t, permsIdx)
	require.Greater(t, rolesIdx, permsIdx, "Roles tab must follow Permissions")
	require.Greater(t, membersIdx, rolesIdx, "Members tab must follow Roles")

	assert.Contains(t, out, `id="roleListForm"`)
	assert.Contains(t, out, `data-save-url="/admin/groups/11/roles"`)
	assert.Contains(t, out, `data-list-key="roleIds" data-expected-key="expectedRoleIds"`)
	assert.Contains(t, out, `<tr data-id="4" data-identifier="billing-viewer">`)
	assert.Contains(t, out, `href="/admin/roles/4/details"`)
	assert.Contains(t, out, `src="/static/pages/holder-roles.js`)
}

// A client's Roles tab sits right after Permissions (including for public clients), draws the form,
// list and holder-roles.js in every state under a lead true in every state, and shows at most one
// notice in the Permissions tab's precedence:
//  1. recovery caution for admin-console-client with client credentials flow off;
//  2. public client note linking to Authentication;
//  3. confidential client with flow off note linking to OAuth2 flows;
//  4. no notice for a confidential client with the flow on.
//
// None of the notices claims the client's roles give it nothing, because a role carrying an
// administrative permission still makes the client an administrator (#1117 decision 11).
func TestRender_ClientRolesTab_NoticesAndPrecedence(t *testing.T) {
	roles := []api.RoleResponse{{ID: 9, RoleIdentifier: "order-manager"}}

	assertCommon := func(t *testing.T, out string) {
		t.Helper()
		permsIdx := strings.Index(out, `href="/admin/clients/7/permissions"`)
		rolesIdx := strings.Index(out, `href="/admin/clients/7/roles" aria-current="page"`)
		require.Positive(t, permsIdx)
		require.Greater(t, rolesIdx, permsIdx, "Roles tab must follow Permissions")
		assert.Contains(t, out, `id="roleListForm"`)
		assert.Contains(t, out, `id="btnSave"`)
		assert.Contains(t, out, `src="/static/pages/holder-roles.js`)
		assert.Contains(t, out, `<tr data-id="9" data-identifier="order-manager">`)
		assert.Contains(t, out, `<bdi dir="ltr">order-manager</bdi>`)
		unescaped := html.UnescapeString(out)
		assert.Contains(t, unescaped, "own tokens")
		assert.NotContains(t, strings.ToLower(unescaped), "give it nothing")
	}

	t.Run("confidential client with flow on shows no notice", func(t *testing.T) {
		client := ordinaryConfidentialClient()
		out := serveClientTab(t, clientTabs(t, &clientPagesAPI{client: client, roles: roles})["roles"], "roles", "en")

		assertCommon(t, out)
		assert.NotContains(t, out, `id="clientCredentialsRecoverNotice"`)
		assert.NotContains(t, out, `id="publicClientRolesNotice"`)
		assert.NotContains(t, out, `id="clientCredentialsOffNotice"`)
		assert.NotContains(t, out, `data-confirm-always=`)
	})

	t.Run("confidential client with flow off shows flow-off notice linking to OAuth2 flows", func(t *testing.T) {
		client := ordinaryConfidentialClient()
		client.ClientCredentialsEnabled = false
		out := serveClientTab(t, clientTabs(t, &clientPagesAPI{client: client, roles: roles})["roles"], "roles", "en")

		assertCommon(t, out)
		notice := regexp.MustCompile(`(?s)<div class="notice notice-note" id="clientCredentialsOffNotice">.*?</div>`).FindString(out)
		require.NotEmpty(t, notice)
		assert.Contains(t, html.UnescapeString(notice), "own tokens")
		assert.Contains(t, notice, `<a class="text-link" href="/admin/clients/7/oauth2-flows">OAuth2 flows</a>`)
		assert.NotContains(t, out, `id="publicClientRolesNotice"`)
		assert.NotContains(t, out, `id="clientCredentialsRecoverNotice"`)
	})

	for _, flowOn := range []bool{false, true} {
		name := "public client with flow off"
		if flowOn {
			name = "public client with flow on"
		}
		t.Run(name+" shows public notice linking to Authentication", func(t *testing.T) {
			client := ordinaryConfidentialClient()
			client.IsPublic = true
			client.ClientCredentialsEnabled = flowOn
			out := serveClientTab(t, clientTabs(t, &clientPagesAPI{client: client, roles: roles})["roles"], "roles", "en")

			assertCommon(t, out)
			notice := regexp.MustCompile(`(?s)<div class="notice notice-note" id="publicClientRolesNotice">.*?</div>`).FindString(out)
			require.NotEmpty(t, notice)
			assert.Contains(t, html.UnescapeString(notice), "own tokens")
			assert.Contains(t, notice, `<a class="text-link" href="/admin/clients/7/authentication">Authentication</a>`)
			assert.NotContains(t, out, `id="clientCredentialsOffNotice"`)
			assert.NotContains(t, out, `id="clientCredentialsRecoverNotice"`)
		})
	}

	t.Run("admin console client with flow off shows recovery caution over public or flow-off notes", func(t *testing.T) {
		client := healthyAdminConsoleClient()
		client.ClientCredentialsEnabled = false
		client.IsPublic = true // broken row: recovery caution must still take precedence
		out := serveClientTab(t, clientTabs(t, &clientPagesAPI{client: client, roles: roles})["roles"], "roles", "en")

		assertCommon(t, out)
		notice := regexp.MustCompile(`(?s)<div class="notice notice-caution" id="clientCredentialsRecoverNotice">.*?</div>`).FindString(out)
		require.NotEmpty(t, notice)
		assert.Contains(t, html.UnescapeString(notice), "own tokens")
		assert.NotContains(t, out, `id="publicClientRolesNotice"`)
		assert.NotContains(t, out, `id="clientCredentialsOffNotice"`)
		assert.Contains(t, out, `data-confirm-always=`)
	})

	t.Run("Italian public-client notice uses Riservato matching the Authentication tab", func(t *testing.T) {
		client := ordinaryConfidentialClient()
		client.IsPublic = true
		client.ClientCredentialsEnabled = false
		out := serveClientTab(t, clientTabs(t, &clientPagesAPI{client: client, roles: roles})["roles"], "roles", "it")

		notice := regexp.MustCompile(`(?s)<div class="notice notice-note" id="publicClientRolesNotice">.*?</div>`).FindString(out)
		require.NotEmpty(t, notice)
		assert.Contains(t, html.UnescapeString(notice), "Rendi il client riservato")
		assert.NotContains(t, html.UnescapeString(out), "confidenziale")
	})
}

func TestRender_FoldedLeadsNameRoles(t *testing.T) {
	t.Run("user Groups tab lead names roles", func(t *testing.T) {
		out := renderMenuPageIn(t, "/admin_users_groups.html", map[string]interface{}{
			"user": &api.UserResponse{ID: 5, Email: "ana@example.com"},
		}, "en", true)
		assert.Contains(t, html.UnescapeString(out), "roles")
	})

	t.Run("New group lead names roles", func(t *testing.T) {
		out := renderMenuPageIn(t, "/admin_groups_new.html", map[string]interface{}{}, "en", true)
		assert.Contains(t, html.UnescapeString(out), "roles")
	})
}

func rolesSelectHTML(t *testing.T, page string) string {
	t.Helper()
	assert.Contains(t, openingTagOf(t, page, "rolesSelect"), `aria-describedby="rolesSelect-error rolesSelect-description"`)
	hint := openingTagOf(t, page, "rolesSelect-description")
	assert.Contains(t, hint, `data-role-description`)
	assert.Contains(t, hint, `aria-live="polite"`)

	sel := regexp.MustCompile(`(?s)<select[^>]*id="rolesSelect"[^>]*>.*?</select>`).FindString(page)
	require.NotEmpty(t, sel, "expected #rolesSelect in rendered page")
	return sel
}

// Each editable Roles tab (user, group and client) shows every role's stored description in the
// ordinary "role – description" format with the full trimmed stored description in data-description,
// including all five original standard administrator role defaults, edited descriptions and copied
// descriptions, across languages, with ordinary 50-character preview shortening, bare labels for
// empty descriptions, and directional isolation on Arabic pages (#1192 decision 2).
func TestRender_HolderRolesTabs_FormatStandardAndCustomRoleChoices(t *testing.T) {
	t.Run("user Roles tab in pt-BR shows stored descriptions for original, edited, copied, long and empty roles", func(t *testing.T) {
		apiClient := &renderUserRolesAPI{
			user: &api.UserResponse{ID: 5, Email: "ana@example.com"},
			allRoles: []api.RoleResponse{
				{ID: 1, RoleIdentifier: "authserver-administrator", Description: "Holds authserver:manage"},
				{ID: 3, RoleIdentifier: "authserver-user-administrator", Description: "Holds authserver:manage-users"},
				{ID: 10, RoleIdentifier: "custom-user-admin", Description: "Holds authserver:manage-users"},
				{ID: 11, RoleIdentifier: "authserver-user-administrator", Description: "Holds user admin access for support"},
				{ID: 12, RoleIdentifier: "billing-auditor", Description: "Holds internal reporting, dashboards and scheduled exports for finance"},
				{ID: 13, RoleIdentifier: "empty-role", Description: ""},
			},
		}
		req := handlertest.Request(http.MethodGet, "/admin/users/5/roles",
			handlertest.WithJWTInfo(oauthclient.JWTInfo{
				TokenResponse: oauth.TokenResponse{
					AccessToken: handlertest.AccessToken,
					Scope:       "openid authserver:manage",
				},
			}),
			handlertest.WithPathValue("userId", "5"),
			handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}))
		req = req.WithContext(i18n.WithLocale(req.Context(), true, "pt-BR"))
		rec := httptest.NewRecorder()

		adminuserhandlers.HandleRolesGet(render.New(web.TemplateFS(), web.StaticFS()), newRenderSessionStore(t), apiClient).ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		out := rec.Body.String()
		assert.Contains(t, out, `<html lang="pt-BR" dir="ltr"`)

		sel := rolesSelectHTML(t, out)
		assert.Contains(t, sel, `<option value="1" data-role-identifier="authserver-administrator" data-description="Holds authserver:manage">authserver-administrator – Holds authserver:manage</option>`)
		assert.Contains(t, sel, `<option value="3" data-role-identifier="authserver-user-administrator" data-description="Holds authserver:manage-users">authserver-user-administrator – Holds authserver:manage-users</option>`)
		assert.NotContains(t, sel, `authserver-user-administrator (authserver:manage-users)`)
		assert.NotContains(t, sel, `authserver-administrator (authserver:manage)`)
		assert.Contains(t, sel, `<option value="10" data-role-identifier="custom-user-admin" data-description="Holds authserver:manage-users">custom-user-admin – Holds authserver:manage-users</option>`)
		assert.Contains(t, sel, `<option value="11" data-role-identifier="authserver-user-administrator" data-description="Holds user admin access for support">authserver-user-administrator – Holds user admin access for support</option>`)
		assert.Contains(t, sel, `<option value="12" data-role-identifier="billing-auditor" data-description="Holds internal reporting, dashboards and scheduled exports for finance">billing-auditor – Holds internal reporting, dashboards and schedule…</option>`)
		assert.Contains(t, sel, `<option value="13" data-role-identifier="empty-role" data-description="">empty-role</option>`)
	})

	t.Run("group Roles tab in English shows stored descriptions for original, edited, copied, padded and empty roles", func(t *testing.T) {
		apiClient := &renderGroupRolesAPI{
			group: &api.GroupResponse{ID: 11, GroupIdentifier: "finance"},
			allRoles: []api.RoleResponse{
				{ID: 2, RoleIdentifier: "authserver-read-only-administrator", Description: "Holds authserver:admin-read"},
				{ID: 4, RoleIdentifier: "authserver-client-administrator", Description: "Holds authserver:manage-clients"},
				{ID: 13, RoleIdentifier: "authserver-client-administrator", Description: "Manages OAuth2 partner apps"},
				{ID: 14, RoleIdentifier: "partner-client-admin", Description: "Holds authserver:manage-clients"},
				{ID: 15, RoleIdentifier: "authserver-client-administrator", Description: " Holds authserver:manage-clients "},
				{ID: 16, RoleIdentifier: "quiet-role", Description: "   "},
			},
		}
		req := handlertest.Request(http.MethodGet, "/admin/groups/11/roles",
			handlertest.WithJWTInfo(oauthclient.JWTInfo{
				TokenResponse: oauth.TokenResponse{
					AccessToken: handlertest.AccessToken,
					Scope:       "openid authserver:manage",
				},
			}),
			handlertest.WithPathValue("groupId", "11"),
			handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}))
		req = req.WithContext(i18n.WithLocale(req.Context(), true, "en"))
		rec := httptest.NewRecorder()

		admingrouphandlers.HandleRolesGet(render.New(web.TemplateFS(), web.StaticFS()), newRenderSessionStore(t), apiClient).ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		out := rec.Body.String()
		assert.Contains(t, out, `<html lang="en" dir="ltr"`)

		sel := rolesSelectHTML(t, out)
		assert.Contains(t, sel, `<option value="2" data-role-identifier="authserver-read-only-administrator" data-description="Holds authserver:admin-read">authserver-read-only-administrator – Holds authserver:admin-read</option>`)
		assert.Contains(t, sel, `<option value="4" data-role-identifier="authserver-client-administrator" data-description="Holds authserver:manage-clients">authserver-client-administrator – Holds authserver:manage-clients</option>`)
		assert.NotContains(t, sel, `authserver-read-only-administrator (authserver:admin-read)`)
		assert.NotContains(t, sel, `authserver-client-administrator (authserver:manage-clients)`)
		assert.Contains(t, sel, `<option value="13" data-role-identifier="authserver-client-administrator" data-description="Manages OAuth2 partner apps">authserver-client-administrator – Manages OAuth2 partner apps</option>`)
		assert.Contains(t, sel, `<option value="14" data-role-identifier="partner-client-admin" data-description="Holds authserver:manage-clients">partner-client-admin – Holds authserver:manage-clients</option>`)
		assert.Contains(t, sel, `<option value="15" data-role-identifier="authserver-client-administrator" data-description="Holds authserver:manage-clients">authserver-client-administrator – Holds authserver:manage-clients</option>`)
		assert.Contains(t, sel, `<option value="16" data-role-identifier="quiet-role" data-description="">quiet-role</option>`)
	})

	t.Run("client Roles tab in Arabic isolates stored descriptions and keeps underlying values unchanged", func(t *testing.T) {
		client := ordinaryConfidentialClient()
		pages := &clientPagesAPI{
			client: client,
			allRoles: []api.RoleResponse{
				{ID: 5, RoleIdentifier: "authserver-settings-administrator", Description: "Holds authserver:manage-settings"},
				{ID: 17, RoleIdentifier: "authserver-settings-administrator", Description: "Settings desk operator"},
				{ID: 18, RoleIdentifier: "ops-settings-copy", Description: "Holds authserver:manage-settings"},
				{ID: 19, RoleIdentifier: "order-manager", Description: "Manage customer orders"},
				{ID: 20, RoleIdentifier: "bare-role", Description: "   "},
			},
		}
		out := serveClientTab(t, clientTabs(t, pages)["roles"], "roles", "ar")

		assert.Contains(t, out, `<html lang="ar" dir="rtl"`)

		sel := rolesSelectHTML(t, out)
		assert.Contains(t, sel, `<option value="5" data-role-identifier="authserver-settings-administrator" data-description="Holds authserver:manage-settings">`+consoleLRI+`authserver-settings-administrator – Holds authserver:manage-settings`+consolePDI+`</option>`)
		assert.NotContains(t, sel, `authserver-settings-administrator (authserver:manage-settings)`)
		assert.Contains(t, sel, `<option value="17" data-role-identifier="authserver-settings-administrator" data-description="Settings desk operator">`+consoleLRI+`authserver-settings-administrator – Settings desk operator`+consolePDI+`</option>`)
		assert.Contains(t, sel, `<option value="18" data-role-identifier="ops-settings-copy" data-description="Holds authserver:manage-settings">`+consoleLRI+`ops-settings-copy – Holds authserver:manage-settings`+consolePDI+`</option>`)
		assert.Contains(t, sel, `<option value="19" data-role-identifier="order-manager" data-description="Manage customer orders">`+consoleLRI+`order-manager – Manage customer orders`+consolePDI+`</option>`)
		assert.Contains(t, sel, `<option value="20" data-role-identifier="bare-role" data-description="">`+consoleLRI+`bare-role`+consolePDI+`</option>`)
	})
}
