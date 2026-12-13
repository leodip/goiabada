package adminuserhandlers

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

type abilitiesDetailsAPI struct {
	user      api.UserResponse
	callerCan api.UserCallerCanResponse
	updateErr error
}

func (a *abilitiesDetailsAPI) GetUser(context.Context, string, int64) (*api.GetUserResponse, error) {
	return &api.GetUserResponse{User: a.user, CallerCan: a.callerCan}, nil
}

func (a *abilitiesDetailsAPI) UpdateUserEnabled(context.Context, string, int64, bool) (*api.UserResponse, error) {
	return nil, a.updateErr
}

// On a 403 refusal (such as MANAGE_SCOPE_REQUIRED), Details keeps the stored Enabled state,
// binds callerCan from the fresh read, and shows the refusal at page level (not as a field error).
func TestHandleDetailsPost_AccessRefusalKeepsStoredEnabledAndBindsCallerCan(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_users_details.html").Once()

	apiClient := &abilitiesDetailsAPI{
		user:      api.UserResponse{ID: 7, Email: "admin@example.com", Enabled: true},
		callerCan: api.UserCallerCanResponse{Change: false},
		updateErr: &apiclient.APIError{
			Code:       "MANAGE_SCOPE_REQUIRED",
			Message:    "Only a full administrator can change this user.",
			StatusCode: http.StatusForbidden,
		},
	}

	req := handlertest.Request(http.MethodPost, "/admin/users/7/details",
		jwtWithScope("openid authserver:support-users"),
		handlertest.WithPathValue("userId", "7"),
		handlertest.WithForm(url.Values{}), // submitted with enabled unchecked
	)

	HandleDetailsPost(httpHelper, nil, apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

	bind := handlertest.Bind(t, httpHelper)
	user, ok := bind["user"].(*api.UserResponse)
	require.True(t, ok)
	assert.True(t, user.Enabled, "Details refusal must keep stored Enabled state")
	assert.Equal(t, api.UserCallerCanResponse{Change: false}, bind["callerCan"])
	assert.Contains(t, bind["error"], "authserver:manage")
	assert.Empty(t, bind["errorField"], "access refusal is page-level, not bound to the enabled checkbox")
}

type abilitiesNewUserAPI struct {
	err error
}

func (a *abilitiesNewUserAPI) CreateUserAdmin(context.Context, string, *api.CreateUserAdminRequest) (*api.CreateUserResponse, error) {
	return nil, a.err
}

// A 403 refusal on creating a user keeps typed non-password fields and never echoes the password.
func TestHandleNewPost_AccessRefusalKeepsTypedInputWithoutPassword(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_users_new.html").Once()

	apiClient := &abilitiesNewUserAPI{
		err: &apiclient.APIError{
			Code:       "INSUFFICIENT_SCOPE",
			Message:    "Forbidden",
			StatusCode: http.StatusForbidden,
		},
	}

	req := handlertest.Request(http.MethodPost, "/admin/users/new",
		jwtWithScope("openid authserver:manage-users"),
		handlertest.WithSettings(&api.PublicSettingsResponse{}),
		handlertest.WithForm(url.Values{
			"email":           {"newuser@example.com"},
			"givenName":       {"Ana"},
			"familyName":      {"Silva"},
			"setPasswordType": {"now"},
			"password":        {"secret-password-never-echoed"},
		}),
	)

	HandleNewPost(httpHelper, nil, apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

	bind := handlertest.Bind(t, httpHelper)
	assert.Equal(t, "newuser@example.com", bind["email"])
	assert.Equal(t, "Ana", bind["givenName"])
	assert.Equal(t, "Silva", bind["familyName"])
	assert.NotContains(t, bind, "password")
	assert.NotEmpty(t, bind["error"])
}

type abilitiesPermissionsAPI struct {
	user            api.UserResponse
	callerCan       api.UserCallerCanResponse
	perms           []api.PermissionResponse
	effectiveResp   *api.GetEffectivePermissionsResponse
	effectiveErr    error
	effectivePages  []int
	lookupResources []api.LookupResourceResponse
	lookupCalls     int
}

func (a *abilitiesPermissionsAPI) GetUser(context.Context, string, int64) (*api.GetUserResponse, error) {
	return &api.GetUserResponse{User: a.user, CallerCan: a.callerCan}, nil
}

func (a *abilitiesPermissionsAPI) GetUserPermissions(context.Context, string, int64) (*api.UserResponse, []api.PermissionResponse, error) {
	return &a.user, a.perms, nil
}

func (a *abilitiesPermissionsAPI) GetUserEffectivePermissions(_ context.Context, _ string, _ int64, page, size int) (*api.GetEffectivePermissionsResponse, error) {
	a.effectivePages = append(a.effectivePages, page)
	if a.effectiveErr != nil {
		return nil, a.effectiveErr
	}
	if a.effectiveResp != nil {
		resp := *a.effectiveResp
		resp.Page = page
		resp.Size = size
		return &resp, nil
	}
	return &api.GetEffectivePermissionsResponse{
		Permissions: []api.EffectivePermissionResponse{},
		Total:       0,
		Page:        page,
		Size:        size,
	}, nil
}

func (a *abilitiesPermissionsAPI) GetLookupResources(context.Context, string) ([]api.LookupResourceResponse, error) {
	a.lookupCalls++
	return a.lookupResources, nil
}

func TestHandlePermissionsGet_ReadsLookupResourcesOnlyWhenPermittedAndMarksAdministrative(t *testing.T) {
	perms := []api.PermissionResponse{
		{ID: 1, PermissionIdentifier: "manage", Resource: api.ResourceResponse{ResourceIdentifier: "authserver"}},
		{ID: 2, PermissionIdentifier: "support-users", Resource: api.ResourceResponse{ResourceIdentifier: "authserver"}},
		{ID: 3, PermissionIdentifier: "manage-account", Resource: api.ResourceResponse{ResourceIdentifier: "authserver"}},
		{ID: 4, PermissionIdentifier: "read", Resource: api.ResourceResponse{ResourceIdentifier: "orders-api"}},
	}
	resources := []api.LookupResourceResponse{
		{ID: 10, ResourceIdentifier: "orders-api", Description: "Orders"},
	}

	t.Run("grant-permissions with callerCan.change loads lookup resources and flags administrative grants", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_users_permissions.html").Once()

		apiClient := &abilitiesPermissionsAPI{
			user:            api.UserResponse{ID: 5, Email: "ada@example.com"},
			callerCan:       api.UserCallerCanResponse{Change: true},
			perms:           perms,
			lookupResources: resources,
		}
		req := handlertest.Request(http.MethodGet, "/admin/users/5/permissions",
			jwtWithScope("openid authserver:grant-permissions"),
			handlertest.WithPathValue("userId", "5"),
		)

		HandlePermissionsGet(httpHelper, newFlashTestStore(), apiClient).ServeHTTP(httptest.NewRecorder(), req)

		assert.Equal(t, 1, apiClient.lookupCalls)
		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, api.UserCallerCanResponse{Change: true}, bind["callerCan"])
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
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_users_permissions.html").Once()

		apiClient := &abilitiesPermissionsAPI{
			user:            api.UserResponse{ID: 5, Email: "admin@example.com"},
			callerCan:       api.UserCallerCanResponse{Change: false},
			perms:           perms,
			lookupResources: resources,
		}
		req := handlertest.Request(http.MethodGet, "/admin/users/5/permissions",
			jwtWithScope("openid authserver:grant-permissions"),
			handlertest.WithPathValue("userId", "5"),
		)

		HandlePermissionsGet(httpHelper, newFlashTestStore(), apiClient).ServeHTTP(httptest.NewRecorder(), req)

		assert.Zero(t, apiClient.lookupCalls)
		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, api.UserCallerCanResponse{Change: false}, bind["callerCan"])
		assert.Empty(t, bind["resources"])
	})

	t.Run("view-only caller skips GetLookupResources", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_users_permissions.html").Once()

		apiClient := &abilitiesPermissionsAPI{
			user:            api.UserResponse{ID: 5, Email: "ada@example.com"},
			callerCan:       api.UserCallerCanResponse{Change: true},
			perms:           perms,
			lookupResources: resources,
		}
		req := handlertest.Request(http.MethodGet, "/admin/users/5/permissions",
			jwtWithScope("openid authserver:read-users"),
			handlertest.WithPathValue("userId", "5"),
		)

		HandlePermissionsGet(httpHelper, newFlashTestStore(), apiClient).ServeHTTP(httptest.NewRecorder(), req)

		assert.Zero(t, apiClient.lookupCalls)
		assert.Empty(t, handlertest.Bind(t, httpHelper)["resources"])
	})
}

type abilitiesGroupsAPI struct {
	user          api.UserResponse
	callerCan     api.UserCallerCanResponse
	groups        []api.GroupResponse
	allGroups     []api.GroupResponse
	groupCan      map[int64]bool
	getAllCalls   int
	getUserCalled bool
}

func (a *abilitiesGroupsAPI) GetUser(context.Context, string, int64) (*api.GetUserResponse, error) {
	a.getUserCalled = true
	return &api.GetUserResponse{User: a.user, CallerCan: a.callerCan}, nil
}

func (a *abilitiesGroupsAPI) GetUserGroups(context.Context, string, int64) (*api.UserResponse, []api.GroupResponse, error) {
	return &a.user, a.groups, nil
}

func (a *abilitiesGroupsAPI) GetGroups(context.Context, string) ([]api.GroupListItemResponse, error) {
	a.getAllCalls++
	items := make([]api.GroupListItemResponse, len(a.allGroups))
	for i, g := range a.allGroups {
		change := true
		if a.groupCan != nil {
			change = a.groupCan[g.ID]
		}
		items[i] = api.GroupListItemResponse{
			GroupResponse: g,
			CallerCan:     api.GroupCallerCanResponse{Change: change},
		}
	}
	return items, nil
}

func TestHandleGroupsGet_CallsGetUserForCallerCanAndGatesAllGroupsRead(t *testing.T) {
	allGroups := []api.GroupResponse{{ID: 1, GroupIdentifier: "support"}}

	t.Run("writable caller with callerCan.change loads group choices", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_users_groups.html").Once()

		apiClient := &abilitiesGroupsAPI{
			user:      api.UserResponse{ID: 5, Email: "ada@example.com"},
			callerCan: api.UserCallerCanResponse{Change: true},
			allGroups: allGroups,
		}
		req := handlertest.Request(http.MethodGet, "/admin/users/5/groups",
			jwtWithScope("openid authserver:manage"),
			handlertest.WithPathValue("userId", "5"),
		)

		HandleGroupsGet(httpHelper, newFlashTestStore(), apiClient).ServeHTTP(httptest.NewRecorder(), req)

		assert.True(t, apiClient.getUserCalled)
		assert.Equal(t, 1, apiClient.getAllCalls)
		assert.Len(t, handlertest.Bind(t, httpHelper)["groupChoices"], 1)
	})

	t.Run("callerCan.change false skips GetAllGroups", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_users_groups.html").Once()

		apiClient := &abilitiesGroupsAPI{
			user:      api.UserResponse{ID: 5, Email: "admin@example.com"},
			callerCan: api.UserCallerCanResponse{Change: false},
			allGroups: allGroups,
		}
		req := handlertest.Request(http.MethodGet, "/admin/users/5/groups",
			jwtWithScope("openid authserver:manage"),
			handlertest.WithPathValue("userId", "5"),
		)

		HandleGroupsGet(httpHelper, newFlashTestStore(), apiClient).ServeHTTP(httptest.NewRecorder(), req)

		assert.True(t, apiClient.getUserCalled)
		assert.Zero(t, apiClient.getAllCalls)
		assert.Empty(t, handlertest.Bind(t, httpHelper)["groupChoices"])
	})

	t.Run("read-only caller skips GetAllGroups", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_users_groups.html").Once()

		apiClient := &abilitiesGroupsAPI{
			user:      api.UserResponse{ID: 5, Email: "ada@example.com"},
			callerCan: api.UserCallerCanResponse{Change: true},
			allGroups: allGroups,
		}
		req := handlertest.Request(http.MethodGet, "/admin/users/5/groups",
			jwtWithScope("openid authserver:read-users"),
			handlertest.WithPathValue("userId", "5"),
		)

		HandleGroupsGet(httpHelper, newFlashTestStore(), apiClient).ServeHTTP(httptest.NewRecorder(), req)

		assert.True(t, apiClient.getUserCalled)
		assert.Zero(t, apiClient.getAllCalls)
		assert.Empty(t, handlertest.Bind(t, httpHelper)["groupChoices"])
	})

	t.Run("non-full-admin filters out protected candidate groups while keeping ordinary candidates and existing memberships", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_users_groups.html").Once()

		apiClient := &abilitiesGroupsAPI{
			user:      api.UserResponse{ID: 5, Email: "ada@example.com"},
			callerCan: api.UserCallerCanResponse{Change: true},
			groups:    []api.GroupResponse{{ID: 1, GroupIdentifier: "support"}},
			allGroups: []api.GroupResponse{
				{ID: 1, GroupIdentifier: "support"},
				{ID: 2, GroupIdentifier: "settings-readers"},
			},
			groupCan: map[int64]bool{1: true, 2: false},
		}
		req := handlertest.Request(http.MethodGet, "/admin/users/5/groups",
			jwtWithScope("openid authserver:grant-permissions authserver:read-users"),
			handlertest.WithPathValue("userId", "5"),
		)

		HandleGroupsGet(httpHelper, newFlashTestStore(), apiClient).ServeHTTP(httptest.NewRecorder(), req)

		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, 1, apiClient.getAllCalls)
		choices, ok := bind["groupChoices"].([]render.Choice)
		require.True(t, ok)
		require.Len(t, choices, 1)
		assert.Equal(t, "support", choices[0].Identifier)
		assert.Equal(t, []groupMembership{{ID: 1, GroupIdentifier: "support"}}, bind["memberships"])
	})
}

func TestHandleRolesGet_SkipsGetAllRolesWithoutWriteAbilityOrCallerCanChange(t *testing.T) {
	allRoles := []api.RoleResponse{{ID: 1, RoleIdentifier: "billing-viewer"}}

	t.Run("read-only caller skips GetAllRoles", func(t *testing.T) {
		fakeAPI := &userRolesFakeAPI{
			user:     &api.UserResponse{ID: 5, Email: "ada@example.com"},
			allRoles: allRoles,
		}
		var gotBind map[string]interface{}
		helper := &capturingHTTPHelper{
			onRender: func(_ string, _ string, data map[string]interface{}) { gotBind = data },
		}
		req := handlertest.Request(http.MethodGet, "/admin/users/5/roles",
			jwtWithScope("openid authserver:read-users"),
			handlertest.WithPathValue("userId", "5"),
		)

		HandleRolesGet(helper, newFlashTestStore(), fakeAPI).ServeHTTP(httptest.NewRecorder(), req)

		assert.Zero(t, fakeAPI.getAllCalls)
		assert.Empty(t, gotBind["roleChoices"])
	})

	t.Run("callerCan.change false skips GetAllRoles", func(t *testing.T) {
		fakeAPI := &abilitiesRolesAPI{
			user:      api.UserResponse{ID: 5, Email: "admin@example.com"},
			callerCan: api.UserCallerCanResponse{Change: false},
			allRoles:  allRoles,
		}
		var gotBind map[string]interface{}
		helper := &capturingHTTPHelper{
			onRender: func(_ string, _ string, data map[string]interface{}) { gotBind = data },
		}
		req := handlertest.Request(http.MethodGet, "/admin/users/5/roles",
			jwtWithScope("openid authserver:grant-permissions"),
			handlertest.WithPathValue("userId", "5"),
		)

		HandleRolesGet(helper, newFlashTestStore(), fakeAPI).ServeHTTP(httptest.NewRecorder(), req)

		assert.Zero(t, fakeAPI.getAllCalls)
		assert.Equal(t, api.UserCallerCanResponse{Change: false}, gotBind["callerCan"])
		assert.Empty(t, gotBind["roleChoices"])
	})

	t.Run("non-full-admin filters out protected candidate roles while keeping ordinary candidates and existing assignments", func(t *testing.T) {
		fakeAPI := &abilitiesRolesAPI{
			user:      api.UserResponse{ID: 5, Email: "ada@example.com"},
			callerCan: api.UserCallerCanResponse{Change: true},
			userRoles: []api.RoleResponse{{ID: 1, RoleIdentifier: "billing-viewer"}},
			allRoles: []api.RoleResponse{
				{ID: 1, RoleIdentifier: "billing-viewer"},
				{ID: 2, RoleIdentifier: "settings-reader"},
			},
			roleCan: map[int64]bool{1: true, 2: false},
		}
		var gotBind map[string]interface{}
		helper := &capturingHTTPHelper{
			onRender: func(_ string, _ string, data map[string]interface{}) { gotBind = data },
		}
		req := handlertest.Request(http.MethodGet, "/admin/users/5/roles",
			jwtWithScope("openid authserver:grant-permissions authserver:read-users"),
			handlertest.WithPathValue("userId", "5"),
		)

		HandleRolesGet(helper, newFlashTestStore(), fakeAPI).ServeHTTP(httptest.NewRecorder(), req)

		assert.Equal(t, 1, fakeAPI.getAllCalls)
		choices, ok := gotBind["roleChoices"].([]render.Choice)
		require.True(t, ok)
		require.Len(t, choices, 1)
		assert.Equal(t, "billing-viewer", choices[0].Identifier)
		assert.Equal(t, []assignedRole{{ID: 1, RoleIdentifier: "billing-viewer"}}, gotBind["roles"])
	})
}

type abilitiesRolesAPI struct {
	user        api.UserResponse
	callerCan   api.UserCallerCanResponse
	userRoles   []api.RoleResponse
	allRoles    []api.RoleResponse
	roleCan     map[int64]bool
	getAllCalls int
}

func (a *abilitiesRolesAPI) GetUser(context.Context, string, int64) (*api.GetUserResponse, error) {
	return &api.GetUserResponse{User: a.user, CallerCan: a.callerCan}, nil
}

func (a *abilitiesRolesAPI) GetUserRoles(context.Context, string, int64) (*api.UserResponse, []api.RoleResponse, error) {
	return &a.user, a.userRoles, nil
}

func (a *abilitiesRolesAPI) GetRoles(context.Context, string) ([]api.RoleListItemResponse, error) {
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
