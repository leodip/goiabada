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

func (a *renderUserRolesAPI) GetAllRoles(context.Context, string) ([]api.RoleResponse, error) {
	return a.allRoles, nil
}

func (a *renderUserRolesAPI) GetRole(_ context.Context, _ string, roleID int64) (*api.GetRoleResponse, error) {
	return &api.GetRoleResponse{Role: api.RoleResponse{ID: roleID}, CallerCan: api.RoleCallerCanResponse{Change: true}}, nil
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
	return &api.GetGroupResponse{Group: *a.group, CallerCan: api.GroupCallerCanResponse{Change: true}}, nil
}

func (a *renderGroupRolesAPI) GetGroupRoles(context.Context, string, int64) (*api.GroupResponse, []api.RoleResponse, error) {
	return a.group, a.roles, nil
}

func (a *renderGroupRolesAPI) GetAllRoles(context.Context, string) ([]api.RoleResponse, error) {
	return a.allRoles, nil
}

func (a *renderGroupRolesAPI) GetRole(_ context.Context, _ string, roleID int64) (*api.GetRoleResponse, error) {
	return &api.GetRoleResponse{Role: api.RoleResponse{ID: roleID}, CallerCan: api.RoleCallerCanResponse{Change: true}}, nil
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
