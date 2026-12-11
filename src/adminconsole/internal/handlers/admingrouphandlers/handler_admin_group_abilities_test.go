package admingrouphandlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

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

	t.Run("grant-permissions with callerCan.change loads lookup resources and binds callerCan", func(t *testing.T) {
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
			jwtWithScope("openid authserver:grant-permissions"),
			handlertest.WithPathValue("groupId", "5"),
		)

		HandlePermissionsGet(httpHelper, newGroupRolesTestStore(), apiClient).ServeHTTP(httptest.NewRecorder(), req)

		assert.Equal(t, 1, apiClient.getGroupCalls)
		assert.Equal(t, 1, apiClient.lookupCalls)
		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, api.GroupCallerCanResponse{Change: true}, bind["callerCan"])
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

func (a *abilitiesGroupRolesAPI) GetAllRoles(context.Context, string) ([]api.RoleResponse, error) {
	a.getAllCalls++
	return a.allRoles, nil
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

	HandleDeletePost(httpHelper, apiClient, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

	bind := handlertest.Bind(t, httpHelper)
	assert.Equal(t, api.GroupCallerCanResponse{Change: false}, bind["callerCan"])
	assert.Equal(t, "admins", bind["typedGroupIdentifier"])
	assert.Contains(t, bind["error"], "authserver:manage")
	assert.Empty(t, bind["errorField"], "access refusal is page-level, not bound to the confirmation input")
}
