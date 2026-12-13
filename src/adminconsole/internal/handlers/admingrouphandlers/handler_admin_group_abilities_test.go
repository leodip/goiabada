package admingrouphandlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/oauth"
)

func jwtWithScope(scope string) handlertest.Option {
	return handlertest.WithJWTInfo(oauthclient.JWTInfo{
		TokenResponse: oauth.TokenResponse{
			AccessToken: handlertest.AccessToken,
			Scope:       scope,
		},
	})
}

type abilitiesGroupPermissionsAPI struct {
	group           api.GroupResponse
	callerCan       api.GroupCallerCanResponse
	perms           []api.PermissionResponse
	lookupResources []api.LookupResourceResponse
	getGroupCalls   int
	lookupCalls     int
}

func (a *abilitiesGroupPermissionsAPI) GetGroup(context.Context, string, int64) (*api.GetGroupResponse, error) {
	a.getGroupCalls++
	return &api.GetGroupResponse{Group: a.group, CallerCan: a.callerCan}, nil
}

func (a *abilitiesGroupPermissionsAPI) GetGroupPermissions(context.Context, string, int64) (*api.GroupResponse, []api.PermissionResponse, error) {
	return &a.group, a.perms, nil
}

func (a *abilitiesGroupPermissionsAPI) GetLookupResources(context.Context, string) ([]api.LookupResourceResponse, error) {
	a.lookupCalls++
	return a.lookupResources, nil
}

func TestHandlePermissionsGet_ReadsGroupForCallerCanAndLookupResourcesOnlyWhenPermitted(t *testing.T) {
	perms := []api.PermissionResponse{
		{ID: 1, PermissionIdentifier: "manage", Resource: api.ResourceResponse{ResourceIdentifier: "authserver"}},
		{ID: 2, PermissionIdentifier: "support-users", Resource: api.ResourceResponse{ResourceIdentifier: "authserver"}},
		{ID: 3, PermissionIdentifier: "manage-account", Resource: api.ResourceResponse{ResourceIdentifier: "authserver"}},
		{ID: 4, PermissionIdentifier: "read", Resource: api.ResourceResponse{ResourceIdentifier: "orders-api"}},
	}
	resources := []api.LookupResourceResponse{
		{ID: 10, ResourceIdentifier: "orders-api", Description: "Orders"},
	}

	t.Run("grant-permissions with callerCan.changeHoldings loads lookup resources and binds callerCan", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_groups_permissions.html").Once()

		apiClient := &abilitiesGroupPermissionsAPI{
			group:           api.GroupResponse{ID: 5, GroupIdentifier: "staff"},
			callerCan:       api.GroupCallerCanResponse{Change: true, ChangeHoldings: true},
			perms:           perms,
			lookupResources: resources,
		}
		req := handlertest.Request(http.MethodGet, "/admin/groups/5/permissions",
			jwtWithScope("openid authserver:grant-permissions"),
			handlertest.WithPathValue("groupId", "5"),
		)

		HandlePermissionsGet(httpHelper, newGroupRolesTestStore(), apiClient).ServeHTTP(httptest.NewRecorder(), req)

		assert.Equal(t, 1, apiClient.getGroupCalls)
		assert.Equal(t, 1, apiClient.lookupCalls)
		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, api.GroupCallerCanResponse{Change: true, ChangeHoldings: true}, bind["callerCan"])
		choices, ok := bind["resources"].([]render.Choice)
		require.True(t, ok)
		require.Len(t, choices, 1)
		assert.Equal(t, "orders-api", choices[0].Identifier)

		granted, ok := bind["granted"].([]grantedPermission)
		require.True(t, ok)
		assert.Equal(t, []grantedPermission{
			{ID: 1, Scope: "authserver:manage", IsAdministrative: true},
			{ID: 3, Scope: "authserver:manage-account", IsAdministrative: false},
			{ID: 2, Scope: "authserver:support-users", IsAdministrative: true},
			{ID: 4, Scope: "orders-api:read", IsAdministrative: false},
		}, granted)
	})

	t.Run("callerCan.change false skips GetLookupResources", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_groups_permissions.html").Once()

		apiClient := &abilitiesGroupPermissionsAPI{
			group:           api.GroupResponse{ID: 5, GroupIdentifier: "admins"},
			callerCan:       api.GroupCallerCanResponse{Change: false},
			perms:           perms,
			lookupResources: resources,
		}
		req := handlertest.Request(http.MethodGet, "/admin/groups/5/permissions",
			jwtWithScope("openid authserver:grant-permissions"),
			handlertest.WithPathValue("groupId", "5"),
		)

		HandlePermissionsGet(httpHelper, newGroupRolesTestStore(), apiClient).ServeHTTP(httptest.NewRecorder(), req)

		assert.Equal(t, 1, apiClient.getGroupCalls)
		assert.Zero(t, apiClient.lookupCalls)
		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, api.GroupCallerCanResponse{Change: false}, bind["callerCan"])
		assert.Empty(t, bind["resources"])
	})

	t.Run("callerCan.changeHoldings false on ordinary group with clients skips GetLookupResources", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_groups_permissions.html").Once()

		apiClient := &abilitiesGroupPermissionsAPI{
			group:           api.GroupResponse{ID: 5, GroupIdentifier: "warehouse", ClientMemberCount: 2},
			callerCan:       api.GroupCallerCanResponse{Change: true, ChangeHoldings: false},
			perms:           perms,
			lookupResources: resources,
		}
		req := handlertest.Request(http.MethodGet, "/admin/groups/5/permissions",
			jwtWithScope("openid authserver:grant-permissions"),
			handlertest.WithPathValue("groupId", "5"),
		)

		HandlePermissionsGet(httpHelper, newGroupRolesTestStore(), apiClient).ServeHTTP(httptest.NewRecorder(), req)

		assert.Equal(t, 1, apiClient.getGroupCalls)
		assert.Zero(t, apiClient.lookupCalls)
		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, api.GroupCallerCanResponse{Change: true, ChangeHoldings: false}, bind["callerCan"])
		assert.Empty(t, bind["resources"])
	})

	t.Run("read-only caller skips GetLookupResources", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_groups_permissions.html").Once()

		apiClient := &abilitiesGroupPermissionsAPI{
			group:           api.GroupResponse{ID: 5, GroupIdentifier: "staff"},
			callerCan:       api.GroupCallerCanResponse{Change: true},
			perms:           perms,
			lookupResources: resources,
		}
		req := handlertest.Request(http.MethodGet, "/admin/groups/5/permissions",
			jwtWithScope("openid authserver:read-users"),
			handlertest.WithPathValue("groupId", "5"),
		)

		HandlePermissionsGet(httpHelper, newGroupRolesTestStore(), apiClient).ServeHTTP(httptest.NewRecorder(), req)

		assert.Equal(t, 1, apiClient.getGroupCalls)
		assert.Zero(t, apiClient.lookupCalls)
		assert.Empty(t, handlertest.Bind(t, httpHelper)["resources"])
	})
}

type abilitiesGroupRolesAPI struct {
	group         api.GroupResponse
	callerCan     api.GroupCallerCanResponse
	groupRoles    []api.RoleResponse
	allRoles      []api.RoleResponse
	roleCan       map[int64]bool
	getGroupCalls int
	getAllCalls   int
}

func (a *abilitiesGroupRolesAPI) GetGroup(context.Context, string, int64) (*api.GetGroupResponse, error) {
	a.getGroupCalls++
	return &api.GetGroupResponse{Group: a.group, CallerCan: a.callerCan}, nil
}

func (a *abilitiesGroupRolesAPI) GetGroupRoles(context.Context, string, int64) (*api.GroupResponse, []api.RoleResponse, error) {
	return &a.group, a.groupRoles, nil
}

func (a *abilitiesGroupRolesAPI) GetRoles(context.Context, string) ([]api.RoleListItemResponse, error) {
	a.getAllCalls++
	items := make([]api.RoleListItemResponse, len(a.allRoles))
	for i, r := range a.allRoles {
		change := true
		if a.roleCan != nil {
			change = a.roleCan[r.ID]
		}
		items[i] = api.RoleListItemResponse{
			RoleResponse: r,
			CallerCan:    api.RoleCallerCanResponse{Change: change},
		}
	}
	return items, nil
}

func TestHandleRolesGet_ReadsGroupForCallerCanAndSkipsGetAllRolesWithoutWriteOrChange(t *testing.T) {
	allRoles := []api.RoleResponse{{ID: 1, RoleIdentifier: "billing-viewer"}}

	t.Run("read-only caller reads GetGroup and skips GetAllRoles", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_groups_roles.html").Once()

		apiClient := &abilitiesGroupRolesAPI{
			group:     api.GroupResponse{ID: 5, GroupIdentifier: "staff"},
			callerCan: api.GroupCallerCanResponse{Change: true},
			allRoles:  allRoles,
		}
		req := handlertest.Request(http.MethodGet, "/admin/groups/5/roles",
			jwtWithScope("openid authserver:read-users"),
			handlertest.WithPathValue("groupId", "5"),
		)

		HandleRolesGet(httpHelper, newGroupRolesTestStore(), apiClient).ServeHTTP(httptest.NewRecorder(), req)

		assert.Equal(t, 1, apiClient.getGroupCalls)
		assert.Zero(t, apiClient.getAllCalls)
		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, api.GroupCallerCanResponse{Change: true}, bind["callerCan"])
		assert.Empty(t, bind["roleChoices"])
	})

	t.Run("callerCan.change false skips GetAllRoles", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_groups_roles.html").Once()

		apiClient := &abilitiesGroupRolesAPI{
			group:     api.GroupResponse{ID: 5, GroupIdentifier: "admins"},
			callerCan: api.GroupCallerCanResponse{Change: false},
			allRoles:  allRoles,
		}
		req := handlertest.Request(http.MethodGet, "/admin/groups/5/roles",
			jwtWithScope("openid authserver:grant-permissions"),
			handlertest.WithPathValue("groupId", "5"),
		)

		HandleRolesGet(httpHelper, newGroupRolesTestStore(), apiClient).ServeHTTP(httptest.NewRecorder(), req)

		assert.Equal(t, 1, apiClient.getGroupCalls)
		assert.Zero(t, apiClient.getAllCalls)
		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, api.GroupCallerCanResponse{Change: false}, bind["callerCan"])
		assert.Empty(t, bind["roleChoices"])
	})

	t.Run("callerCan.changeHoldings false on ordinary group with clients skips GetRoles", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_groups_roles.html").Once()

		apiClient := &abilitiesGroupRolesAPI{
			group:     api.GroupResponse{ID: 5, GroupIdentifier: "warehouse", ClientMemberCount: 1},
			callerCan: api.GroupCallerCanResponse{Change: true, ChangeHoldings: false},
			allRoles:  allRoles,
		}
		req := handlertest.Request(http.MethodGet, "/admin/groups/5/roles",
			jwtWithScope("openid authserver:grant-permissions"),
			handlertest.WithPathValue("groupId", "5"),
		)

		HandleRolesGet(httpHelper, newGroupRolesTestStore(), apiClient).ServeHTTP(httptest.NewRecorder(), req)

		assert.Equal(t, 1, apiClient.getGroupCalls)
		assert.Zero(t, apiClient.getAllCalls)
		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, api.GroupCallerCanResponse{Change: true, ChangeHoldings: false}, bind["callerCan"])
		assert.Empty(t, bind["roleChoices"])
	})

	t.Run("non-full-admin filters out protected candidate roles while keeping ordinary candidates and existing assignments", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_groups_roles.html").Once()

		apiClient := &abilitiesGroupRolesAPI{
			group:      api.GroupResponse{ID: 5, GroupIdentifier: "staff"},
			callerCan:  api.GroupCallerCanResponse{Change: true, ChangeHoldings: true},
			groupRoles: []api.RoleResponse{{ID: 1, RoleIdentifier: "billing-viewer"}},
			allRoles: []api.RoleResponse{
				{ID: 1, RoleIdentifier: "billing-viewer"},
				{ID: 2, RoleIdentifier: "settings-reader"},
			},
			roleCan: map[int64]bool{1: true, 2: false},
		}
		req := handlertest.Request(http.MethodGet, "/admin/groups/5/roles",
			jwtWithScope("openid authserver:grant-permissions"),
			handlertest.WithPathValue("groupId", "5"),
		)

		HandleRolesGet(httpHelper, newGroupRolesTestStore(), apiClient).ServeHTTP(httptest.NewRecorder(), req)

		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, 1, apiClient.getAllCalls)
		choices, ok := bind["roleChoices"].([]render.Choice)
		require.True(t, ok)
		require.Len(t, choices, 1)
		assert.Equal(t, "billing-viewer", choices[0].Identifier)
		assert.Equal(t, []assignedRole{{ID: 1, RoleIdentifier: "billing-viewer"}}, bind["roles"])
	})
}

type abilitiesGroupDeleteAPI struct {
	group     api.GroupResponse
	callerCan api.GroupCallerCanResponse
	deleteErr error
}

func (a *abilitiesGroupDeleteAPI) GetGroup(context.Context, string, int64) (*api.GetGroupResponse, error) {
	return &api.GetGroupResponse{Group: a.group, CallerCan: a.callerCan}, nil
}

func (a *abilitiesGroupDeleteAPI) DeleteGroup(context.Context, string, int64) error {
	return a.deleteErr
}

// A 403 refusal on deleting a group stays on the confirmation page with callerCan bound,
// keeps what was typed, and renders the refusal at page level (not as a field error).
func TestHandleDeletePost_AccessRefusalKeepsTypedInputAndBindsCallerCan(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_groups_delete.html").Once()

	apiClient := &abilitiesGroupDeleteAPI{
		group:     api.GroupResponse{ID: 7, GroupIdentifier: "admins", MemberCount: 1},
		callerCan: api.GroupCallerCanResponse{Change: false},
		deleteErr: &apiclient.APIError{
			Code:       "MANAGE_SCOPE_REQUIRED",
			Message:    "Only a full administrator can delete this group.",
			StatusCode: http.StatusForbidden,
		},
	}

	req := handlertest.Request(http.MethodPost, "/admin/groups/7/delete",
		jwtWithScope("openid authserver:manage-users"),
		handlertest.WithPathValue("groupId", "7"),
		handlertest.WithForm(url.Values{"groupIdentifier": {"admins"}}),
	)

	HandleDeletePost(httpHelper, apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

	bind := handlertest.Bind(t, httpHelper)
	assert.Equal(t, api.GroupCallerCanResponse{Change: false}, bind["callerCan"])
	assert.Equal(t, "admins", bind["typedGroupIdentifier"])
	assert.Contains(t, bind["error"], "authserver:manage")
	assert.Empty(t, bind["errorField"], "access refusal is page-level, not bound to the confirmation input")
}

func TestHandleDeleteGet_BindsDistinctUserAndClientCountsAndCallerCan(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_groups_delete.html").Once()

	wantCallerCan := api.GroupCallerCanResponse{Change: true, ChangeHoldings: false, Delete: false}
	apiClient := &abilitiesGroupDeleteAPI{
		group:     api.GroupResponse{ID: 7, GroupIdentifier: "warehouse", MemberCount: 3, ClientMemberCount: 2},
		callerCan: wantCallerCan,
	}
	req := handlertest.Request(http.MethodGet, "/admin/groups/7/delete",
		jwtWithScope("openid authserver:manage-users"),
		handlertest.WithPathValue("groupId", "7"),
	)

	HandleDeleteGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

	bind := handlertest.Bind(t, httpHelper)
	assert.Equal(t, 3, bind["countOfUsers"])
	assert.Equal(t, 2, bind["countOfClients"])
	assert.Equal(t, wantCallerCan, bind["callerCan"])
}

func TestHandleDeletePost_StaleClientMemberInsufficientScopeStaysOnPage(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_groups_delete.html").Once()

	wantCallerCan := api.GroupCallerCanResponse{Change: true, ChangeHoldings: false, Delete: false}
	apiClient := &abilitiesGroupDeleteAPI{
		group:     api.GroupResponse{ID: 7, GroupIdentifier: "warehouse", MemberCount: 1, ClientMemberCount: 1},
		callerCan: wantCallerCan,
		deleteErr: &apiclient.APIError{
			Code:       "INSUFFICIENT_SCOPE",
			Message:    "This group has client members, so this operation also requires the authserver:manage-clients scope.",
			StatusCode: http.StatusForbidden,
		},
	}

	req := handlertest.Request(http.MethodPost, "/admin/groups/7/delete",
		jwtWithScope("openid authserver:manage-users"),
		handlertest.WithPathValue("groupId", "7"),
		handlertest.WithForm(url.Values{"groupIdentifier": {"warehouse"}}),
	)

	HandleDeletePost(httpHelper, apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

	bind := handlertest.Bind(t, httpHelper)
	assert.Equal(t, wantCallerCan, bind["callerCan"])
	assert.Equal(t, 1, bind["countOfUsers"])
	assert.Equal(t, 1, bind["countOfClients"])
	assert.Equal(t, "warehouse", bind["typedGroupIdentifier"])
	assert.NotEmpty(t, bind["error"])
	assert.Empty(t, bind["errorField"], "stale insufficient-scope refusal is page-level, not bound to the confirmation input")
}

type abilitiesGroupMembersAPI struct {
	group           api.GroupResponse
	callerCan       api.GroupCallerCanResponse
	members         []api.UserResponse
	clientMembers   []api.ClientResponse
	searchUsers     []api.UserWithGroupMembershipResponse
	userCanChange   map[int64]bool
	clientCanChange map[int64]bool
	getUserCalls    int
	getClientsCalls int
	getClientCalls  int
}

func (a *abilitiesGroupMembersAPI) GetGroup(context.Context, string, int64) (*api.GetGroupResponse, error) {
	return &api.GetGroupResponse{Group: a.group, CallerCan: a.callerCan}, nil
}

func (a *abilitiesGroupMembersAPI) GetGroupMembers(context.Context, string, int64, int, int) ([]api.UserResponse, int, error) {
	return a.members, len(a.members), nil
}

func (a *abilitiesGroupMembersAPI) GetGroupClientMembers(context.Context, string, int64, int, int) ([]api.ClientResponse, int, error) {
	a.getClientsCalls++
	return a.clientMembers, len(a.clientMembers), nil
}

func (a *abilitiesGroupMembersAPI) SearchUsersWithGroupAnnotation(context.Context, string, string, int64, int, int) ([]api.UserWithGroupMembershipResponse, int, error) {
	return a.searchUsers, len(a.searchUsers), nil
}

func (a *abilitiesGroupMembersAPI) GetUser(_ context.Context, _ string, userID int64) (*api.GetUserResponse, error) {
	a.getUserCalls++
	return &api.GetUserResponse{
		User:      api.UserResponse{ID: userID},
		CallerCan: api.UserCallerCanResponse{Change: a.userCanChange[userID]},
	}, nil
}

func (a *abilitiesGroupMembersAPI) GetClient(_ context.Context, _ string, clientID int64) (*api.GetClientResponse, error) {
	a.getClientCalls++
	return &api.GetClientResponse{
		Client:    api.ClientResponse{ID: clientID},
		CallerCan: api.ClientCallerCanResponse{Change: a.clientCanChange[clientID]},
	}, nil
}

func TestHandleMembersGetAndSearch_UseAffectedHoldersCallerCan(t *testing.T) {
	t.Run("members list marks ordinary member editable and protected administrator non-editable for grant-permissions", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_groups_members.html").Once()

		apiClient := &abilitiesGroupMembersAPI{
			group:     api.GroupResponse{ID: 7, GroupIdentifier: "staff"},
			callerCan: api.GroupCallerCanResponse{Change: true},
			members: []api.UserResponse{
				{ID: 3, Email: "ordinary@example.com"},
				{ID: 4, Email: "admin@example.com"},
			},
			userCanChange: map[int64]bool{3: true, 4: false},
		}
		req := handlertest.Request(http.MethodGet, "/admin/groups/7/members",
			jwtWithScope("openid authserver:grant-permissions authserver:read-users"),
			handlertest.WithPathValue("groupId", "7"),
		)

		HandleMembersGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

		assert.Equal(t, 2, apiClient.getUserCalls)
		got := handlertest.Bind(t, httpHelper)["holderCanChange"].(map[int64]bool)
		assert.True(t, got[3])
		assert.False(t, got[4])
	})

	t.Run("members list skips per-user GetUser reads for full-administrator", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_groups_members.html").Once()

		apiClient := &abilitiesGroupMembersAPI{
			group:     api.GroupResponse{ID: 7, GroupIdentifier: "staff"},
			callerCan: api.GroupCallerCanResponse{Change: true},
			members:   []api.UserResponse{{ID: 3}, {ID: 4}},
		}
		req := handlertest.Request(http.MethodGet, "/admin/groups/7/members",
			jwtWithScope("openid authserver:manage"),
			handlertest.WithPathValue("groupId", "7"),
		)

		HandleMembersGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

		assert.Zero(t, apiClient.getUserCalls)
		got := handlertest.Bind(t, httpHelper)["holderCanChange"].(map[int64]bool)
		assert.True(t, got[3])
		assert.True(t, got[4])
	})

	t.Run("member search marks ordinary candidate changeable and protected administrator non-changeable", func(t *testing.T) {
		apiClient := &abilitiesGroupMembersAPI{
			group:     api.GroupResponse{ID: 7, GroupIdentifier: "staff"},
			callerCan: api.GroupCallerCanResponse{Change: true},
			searchUsers: []api.UserWithGroupMembershipResponse{
				{UserResponse: api.UserResponse{ID: 3, Email: "ordinary@example.com"}, InGroup: false},
				{UserResponse: api.UserResponse{ID: 4, Email: "admin@example.com"}, InGroup: false},
			},
			userCanChange: map[int64]bool{3: true, 4: false},
		}
		req := handlertest.Request(http.MethodGet, "/admin/groups/7/members/search?query=a",
			jwtWithScope("openid authserver:grant-permissions authserver:read-users"),
			handlertest.WithPathValue("groupId", "7"),
		)
		rec := httptest.NewRecorder()

		HandleMembersSearchGet(render.New(fstest.MapFS{}, nil), apiClient).ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)
		var out SearchResult
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
		require.Len(t, out.Users, 2)
		assert.True(t, out.Users[0].CanChange)
		assert.False(t, out.Users[1].CanChange)
	})

	t.Run("ordinary group with client members keeps user moves editable when callerCan.change is true", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_groups_members.html").Once()

		apiClient := &abilitiesGroupMembersAPI{
			group:     api.GroupResponse{ID: 7, GroupIdentifier: "warehouse", ClientMemberCount: 2},
			callerCan: api.GroupCallerCanResponse{Change: true, ChangeHoldings: false, Delete: false},
			members: []api.UserResponse{
				{ID: 3, Email: "ordinary@example.com"},
			},
			searchUsers: []api.UserWithGroupMembershipResponse{
				{UserResponse: api.UserResponse{ID: 5, Email: "candidate@example.com"}, InGroup: false},
			},
			userCanChange: map[int64]bool{3: true, 5: true},
		}
		req := handlertest.Request(http.MethodGet, "/admin/groups/7/members",
			jwtWithScope("openid authserver:grant-permissions authserver:read-users"),
			handlertest.WithPathValue("groupId", "7"),
		)

		HandleMembersGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

		got := handlertest.Bind(t, httpHelper)["holderCanChange"].(map[int64]bool)
		assert.True(t, got[3], "user removal remains allowed on an ordinary group with client members")

		searchReq := handlertest.Request(http.MethodGet, "/admin/groups/7/members/search?query=candidate",
			jwtWithScope("openid authserver:grant-permissions authserver:read-users"),
			handlertest.WithPathValue("groupId", "7"),
		)
		rec := httptest.NewRecorder()
		HandleMembersSearchGet(render.New(fstest.MapFS{}, nil), apiClient).ServeHTTP(rec, searchReq)
		require.Equal(t, http.StatusOK, rec.Code)
		var out SearchResult
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
		require.Len(t, out.Users, 1)
		assert.True(t, out.Users[0].CanChange, "user addition remains allowed on an ordinary group with client members")
	})

	t.Run("members list skips client-members read without clients.read and binds count alone", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_groups_members.html").Once()

		apiClient := &abilitiesGroupMembersAPI{
			group:         api.GroupResponse{ID: 7, GroupIdentifier: "warehouse", ClientMemberCount: 4},
			callerCan:     api.GroupCallerCanResponse{Change: true},
			clientMembers: []api.ClientResponse{{ID: 10, ClientIdentifier: "warehouse-sync"}},
		}
		req := handlertest.Request(http.MethodGet, "/admin/groups/7/members",
			jwtWithScope("openid authserver:read-users"),
			handlertest.WithPathValue("groupId", "7"),
		)

		HandleMembersGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

		assert.Zero(t, apiClient.getClientsCalls, "must not call GetGroupClientMembers without clients.read")
		assert.Zero(t, apiClient.getClientCalls)
		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, 4, bind["clientMemberCount"])
		assert.Empty(t, bind["clientsPageResult"].(ClientsPageResult).Clients)
	})

	t.Run("members list checks each client's callerCan for manage-clients and skips GetClient for full-administrator", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_groups_members.html").Once()

		apiClient := &abilitiesGroupMembersAPI{
			group:     api.GroupResponse{ID: 7, GroupIdentifier: "warehouse", ClientMemberCount: 2},
			callerCan: api.GroupCallerCanResponse{Change: true},
			clientMembers: []api.ClientResponse{
				{ID: 10, ClientIdentifier: "warehouse-sync"},
				{ID: 11, ClientIdentifier: "admin-tool"},
			},
			clientCanChange: map[int64]bool{10: true, 11: false},
		}
		req := handlertest.Request(http.MethodGet, "/admin/groups/7/members",
			jwtWithScope("openid authserver:read-users authserver:manage-clients"),
			handlertest.WithPathValue("groupId", "7"),
		)

		HandleMembersGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

		assert.Equal(t, 1, apiClient.getClientsCalls)
		assert.Equal(t, 2, apiClient.getClientCalls)
		got := handlertest.Bind(t, httpHelper)["clientHolderCanChange"].(map[int64]bool)
		assert.True(t, got[10])
		assert.False(t, got[11])

		httpHelperFull := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelperFull)
		handlertest.ExpectRender(httpHelperFull, "/layouts/menu_layout.html", "/admin_groups_members.html").Once()
		apiClient.getClientCalls = 0
		fullReq := handlertest.Request(http.MethodGet, "/admin/groups/7/members",
			jwtWithScope("openid authserver:manage"),
			handlertest.WithPathValue("groupId", "7"),
		)

		HandleMembersGet(httpHelperFull, apiClient).ServeHTTP(httptest.NewRecorder(), fullReq)

		assert.Zero(t, apiClient.getClientCalls)
		gotFull := handlertest.Bind(t, httpHelperFull)["clientHolderCanChange"].(map[int64]bool)
		assert.True(t, gotFull[10])
		assert.True(t, gotFull[11])
	})

	t.Run("members list skips per-client GetClient reads for read-clients without write or when callerCan.change is false", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			scope     string
			canChange bool
		}{
			{"read-only client reader", "openid authserver:read-users authserver:read-clients", true},
			{"manage-clients on administrative group", "openid authserver:read-users authserver:manage-clients", false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				httpHelper := handlersmocks.NewHTTPHelper(t)
				handlertest.RefuseInternalServerError(t, httpHelper)
				handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_groups_members.html").Once()

				apiClient := &abilitiesGroupMembersAPI{
					group:           api.GroupResponse{ID: 7, GroupIdentifier: "admins", ClientMemberCount: 1},
					callerCan:       api.GroupCallerCanResponse{Change: tc.canChange},
					clientMembers:   []api.ClientResponse{{ID: 10, ClientIdentifier: "warehouse-sync"}},
					clientCanChange: map[int64]bool{10: true},
				}
				req := handlertest.Request(http.MethodGet, "/admin/groups/7/members",
					jwtWithScope(tc.scope),
					handlertest.WithPathValue("groupId", "7"),
				)

				HandleMembersGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

				assert.Equal(t, 1, apiClient.getClientsCalls)
				assert.Zero(t, apiClient.getClientCalls)
				assert.Empty(t, handlertest.Bind(t, httpHelper)["clientHolderCanChange"])
			})
		}
	})
}

type abilitiesGroupsListAPI struct {
	items []api.GroupListItemResponse
}

func (a *abilitiesGroupsListAPI) GetGroups(context.Context, string) ([]api.GroupListItemResponse, error) {
	return a.items, nil
}

func TestHandleListGet_RetainsCallerCanPerGroup(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_groups.html").Once()

	want := []api.GroupListItemResponse{
		{
			GroupResponse: api.GroupResponse{ID: 1, GroupIdentifier: "staff", MemberCount: 2},
			CallerCan:     api.GroupCallerCanResponse{Change: true, ChangeHoldings: true, Delete: true},
		},
		{
			GroupResponse: api.GroupResponse{ID: 2, GroupIdentifier: "warehouse", MemberCount: 1, ClientMemberCount: 3},
			CallerCan:     api.GroupCallerCanResponse{Change: true, ChangeHoldings: false, Delete: false},
		},
	}
	req := handlertest.Request(http.MethodGet, "/admin/groups",
		jwtWithScope("openid authserver:manage-users"),
	)

	HandleListGet(httpHelper, &abilitiesGroupsListAPI{items: want}).ServeHTTP(httptest.NewRecorder(), req)

	assert.Equal(t, want, handlertest.Bind(t, httpHelper)["groups"])
}
