package adminrolehandlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	handlersmocks "github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/leodip/goiabada/core/sessionstore"
	sessionstoremocks "github.com/leodip/goiabada/core/sessionstore/mocks"
)

func jwtWithScope(scope string) handlertest.Option {
	return handlertest.WithJWTInfo(oauthclient.JWTInfo{
		TokenResponse: oauth.TokenResponse{
			AccessToken: handlertest.AccessToken,
			Scope:       scope,
		},
	})
}

type abilitiesRolePermissionsAPI struct {
	role                 api.RoleResponse
	callerCan            api.RoleCallerCanResponse
	perms                []api.PermissionResponse
	lookupResources      []api.LookupResourceResponse
	lookupPermsByRes     map[int64][]api.LookupPermissionResponse
	updateErr            error
	getRoleCalls         int
	lookupResourcesCalls int
	lookupPermsCalls     int
	reachCalls           int
}

func (a *abilitiesRolePermissionsAPI) GetRole(context.Context, string, int64) (*api.GetRoleResponse, error) {
	a.getRoleCalls++
	return &api.GetRoleResponse{Role: a.role, CallerCan: a.callerCan}, nil
}

func (a *abilitiesRolePermissionsAPI) GetRolePermissions(context.Context, string, int64) (*api.RoleResponse, []api.PermissionResponse, error) {
	return &a.role, a.perms, nil
}

func (a *abilitiesRolePermissionsAPI) GetLookupResources(context.Context, string) ([]api.LookupResourceResponse, error) {
	a.lookupResourcesCalls++
	return a.lookupResources, nil
}

func (a *abilitiesRolePermissionsAPI) GetLookupResourcePermissions(_ context.Context, _ string, resourceID int64) ([]api.LookupPermissionResponse, error) {
	a.lookupPermsCalls++
	return a.lookupPermsByRes[resourceID], nil
}

func (a *abilitiesRolePermissionsAPI) GetRoleReach(context.Context, string, int64, int, int) (*api.GetRoleReachResponse, error) {
	a.reachCalls++
	return &api.GetRoleReachResponse{Fingerprint: "fp-1", Page: 1, Size: 200}, nil
}

func (a *abilitiesRolePermissionsAPI) UpdateRolePermissions(context.Context, string, int64, *api.UpdateRolePermissionsRequest) error {
	return a.updateErr
}

func TestHandlePermissionsGet_ReadsRoleForCallerCanAndLookupResourcesOnlyWhenPermitted(t *testing.T) {
	perms := []api.PermissionResponse{
		{ID: 1, PermissionIdentifier: "manage", Resource: api.ResourceResponse{ResourceIdentifier: "authserver"}},
		{ID: 2, PermissionIdentifier: "support-users", Resource: api.ResourceResponse{ResourceIdentifier: "authserver"}},
		{ID: 3, PermissionIdentifier: "manage-account", Resource: api.ResourceResponse{ResourceIdentifier: "authserver"}},
		{ID: 4, PermissionIdentifier: "read", Resource: api.ResourceResponse{ResourceIdentifier: "orders-api"}},
	}
	resources := []api.LookupResourceResponse{
		{ID: 10, ResourceIdentifier: "orders-api", Description: "Orders"},
	}

	newSessionStore := func(t *testing.T) *sessionstoremocks.Store {
		t.Helper()
		sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
		s := sessionstoremocks.NewStore(t)
		s.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()
		return s
	}

	t.Run("manage-roles with callerCan.change reads lookup resources and marks administrative permissions", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_permissions.html").Once()

		apiClient := &abilitiesRolePermissionsAPI{
			role:            api.RoleResponse{ID: 4, RoleIdentifier: "editors"},
			callerCan:       api.RoleCallerCanResponse{Change: true},
			perms:           perms,
			lookupResources: resources,
		}
		req := handlertest.Request(http.MethodGet, "/admin/roles/4/permissions",
			jwtWithScope("openid authserver:manage-roles"),
			handlertest.WithPathValue("roleId", "4"),
		)

		HandlePermissionsGet(httpHelper, newSessionStore(t), apiClient).ServeHTTP(httptest.NewRecorder(), req)

		assert.Equal(t, 1, apiClient.getRoleCalls)
		assert.Equal(t, 1, apiClient.lookupResourcesCalls)
		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, api.RoleCallerCanResponse{Change: true}, bind["callerCan"])
		choices, ok := bind["resources"].([]render.Choice)
		require.True(t, ok)
		require.Len(t, choices, 1)
		assert.Equal(t, "orders-api", choices[0].Identifier)

		granted, ok := bind["granted"].([]GrantedPermission)
		require.True(t, ok)
		assert.Equal(t, []GrantedPermission{
			{ID: 1, Scope: "authserver:manage", IsAdministrative: true},
			{ID: 3, Scope: "authserver:manage-account", IsAdministrative: false},
			{ID: 2, Scope: "authserver:support-users", IsAdministrative: true},
			{ID: 4, Scope: "orders-api:read", IsAdministrative: false},
		}, granted)
	})

	t.Run("callerCan.change false skips GetLookupResources", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_permissions.html").Once()

		apiClient := &abilitiesRolePermissionsAPI{
			role:            api.RoleResponse{ID: 4, RoleIdentifier: "admins"},
			callerCan:       api.RoleCallerCanResponse{Change: false},
			perms:           perms,
			lookupResources: resources,
		}
		req := handlertest.Request(http.MethodGet, "/admin/roles/4/permissions",
			jwtWithScope("openid authserver:manage-roles"),
			handlertest.WithPathValue("roleId", "4"),
		)

		HandlePermissionsGet(httpHelper, newSessionStore(t), apiClient).ServeHTTP(httptest.NewRecorder(), req)

		assert.Equal(t, 1, apiClient.getRoleCalls)
		assert.Zero(t, apiClient.lookupResourcesCalls)
		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, api.RoleCallerCanResponse{Change: false}, bind["callerCan"])
		assert.Empty(t, bind["resources"])
	})

	t.Run("read-only caller skips GetLookupResources", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_permissions.html").Once()

		apiClient := &abilitiesRolePermissionsAPI{
			role:            api.RoleResponse{ID: 4, RoleIdentifier: "editors"},
			callerCan:       api.RoleCallerCanResponse{Change: true},
			perms:           perms,
			lookupResources: resources,
		}
		req := handlertest.Request(http.MethodGet, "/admin/roles/4/permissions",
			jwtWithScope("openid authserver:read-users"),
			handlertest.WithPathValue("roleId", "4"),
		)

		HandlePermissionsGet(httpHelper, newSessionStore(t), apiClient).ServeHTTP(httptest.NewRecorder(), req)

		assert.Equal(t, 1, apiClient.getRoleCalls)
		assert.Zero(t, apiClient.lookupResourcesCalls)
		assert.Empty(t, handlertest.Bind(t, httpHelper)["resources"])
	})
}

func TestHandlePermissionsConfirm_ReadsRoleForCallerCanAndGuardsReachOnAbility(t *testing.T) {
	seedSession := func(t *testing.T, draft rolePermissionsDraft) *sessionstoremocks.Store {
		t.Helper()
		sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
		require.NoError(t, upsertRolePermissionsDraft(sess, draft, time.Now().UTC()))
		s := sessionstoremocks.NewStore(t)
		s.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()
		return s
	}

	t.Run("manage-roles adding administrative permission skips GetRoleReach and binds callerCan", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_permissions_confirm.html").Once()

		draft := rolePermissionsDraft{
			ID:                    "draft-admin",
			RoleID:                4,
			PermissionIDs:         []int64{101},
			ExpectedPermissionIDs: []int64{},
			ExpiresAt:             time.Now().UTC().Add(10 * time.Minute).Unix(),
		}
		apiClient := &abilitiesRolePermissionsAPI{
			role:      api.RoleResponse{ID: 4, RoleIdentifier: "editors"},
			callerCan: api.RoleCallerCanResponse{Change: true},
			lookupResources: []api.LookupResourceResponse{
				{ID: 1, ResourceIdentifier: "authserver"},
			},
			lookupPermsByRes: map[int64][]api.LookupPermissionResponse{
				1: {{ID: 101, PermissionIdentifier: "manage"}},
			},
		}
		req := handlertest.Request(http.MethodGet, "/admin/roles/4/permissions/confirm?draft=draft-admin",
			jwtWithScope("openid authserver:manage-roles"),
			handlertest.WithPathValue("roleId", "4"),
		)

		HandlePermissionsConfirmGet(httpHelper, seedSession(t, draft), apiClient, "https://console.example.com").ServeHTTP(httptest.NewRecorder(), req)

		assert.Equal(t, 1, apiClient.getRoleCalls)
		assert.Equal(t, 1, apiClient.lookupResourcesCalls)
		assert.Equal(t, 1, apiClient.lookupPermsCalls)
		assert.Zero(t, apiClient.reachCalls, "must not call GetRoleReach without roles.reach.read")
		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, api.RoleCallerCanResponse{Change: true}, bind["callerCan"])
		assert.Equal(t, true, bind["addsAdministrativePermission"])
		assert.Empty(t, bind["reachFingerprint"])
	})

	t.Run("confirm POST 403 MANAGE_SCOPE_REQUIRED stays on page with callerCan and skips reach", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_permissions_confirm.html").Once()

		draft := rolePermissionsDraft{
			ID:                    "draft-refused",
			RoleID:                4,
			PermissionIDs:         []int64{101},
			ExpectedPermissionIDs: []int64{},
			ExpiresAt:             time.Now().UTC().Add(10 * time.Minute).Unix(),
		}
		apiClient := &abilitiesRolePermissionsAPI{
			role:      api.RoleResponse{ID: 4, RoleIdentifier: "editors"},
			callerCan: api.RoleCallerCanResponse{Change: false},
			lookupResources: []api.LookupResourceResponse{
				{ID: 1, ResourceIdentifier: "authserver"},
			},
			lookupPermsByRes: map[int64][]api.LookupPermissionResponse{
				1: {{ID: 101, PermissionIdentifier: "manage"}},
			},
			updateErr: &apiclient.APIError{
				Code:       "MANAGE_SCOPE_REQUIRED",
				Message:    "Only authserver:manage can change this role.",
				StatusCode: http.StatusForbidden,
			},
		}
		req := handlertest.Request(http.MethodPost, "/admin/roles/4/permissions/confirm",
			jwtWithScope("openid authserver:manage-roles"),
			handlertest.WithPathValue("roleId", "4"),
			handlertest.WithForm(url.Values{
				"draft":                    {"draft-refused"},
				"expectedUserCount":        {"0"},
				"expectedGroupCount":       {"0"},
				"expectedClientCount":      {"0"},
				"expectedReachFingerprint": {""},
			}),
		)

		HandlePermissionsConfirmPost(httpHelper, seedSession(t, draft), apiClient, nil, "https://console.example.com").ServeHTTP(httptest.NewRecorder(), req)

		assert.Equal(t, 1, apiClient.getRoleCalls)
		assert.Zero(t, apiClient.reachCalls)
		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, api.RoleCallerCanResponse{Change: false}, bind["callerCan"])
		assert.Contains(t, bind["error"], "authserver:manage")
	})

	t.Run("missing lookup.permissions skips lookup calls and preserves drafted permissions from scope labels", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_permissions_confirm.html").Once()

		draft := rolePermissionsDraft{
			ID:                    "draft-nolookup",
			RoleID:                4,
			PermissionIDs:         []int64{202},
			ExpectedPermissionIDs: []int64{},
			PermissionScopes:      map[string]string{"202": "orders-api:write"},
			ExpiresAt:             time.Now().UTC().Add(10 * time.Minute).Unix(),
		}
		apiClient := &abilitiesRolePermissionsAPI{
			role:      api.RoleResponse{ID: 4, RoleIdentifier: "editors"},
			callerCan: api.RoleCallerCanResponse{Change: true},
		}
		req := handlertest.Request(http.MethodGet, "/admin/roles/4/permissions/confirm?draft=draft-nolookup",
			jwtWithScope("openid authserver:read-users"),
			handlertest.WithPathValue("roleId", "4"),
		)

		HandlePermissionsConfirmGet(httpHelper, seedSession(t, draft), apiClient, "https://console.example.com").ServeHTTP(httptest.NewRecorder(), req)

		assert.Zero(t, apiClient.lookupResourcesCalls, "must not call lookup without lookup.permissions")
		assert.Zero(t, apiClient.lookupPermsCalls)
		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, []GrantedPermission{{ID: 202, Scope: "orders-api:write"}}, bind["addedPermissions"])
	})
}

type abilitiesRoleDeleteAPI struct {
	role      api.RoleResponse
	callerCan api.RoleCallerCanResponse
	deleteErr error
}

func (a *abilitiesRoleDeleteAPI) GetRole(context.Context, string, int64) (*api.GetRoleResponse, error) {
	return &api.GetRoleResponse{Role: a.role, CallerCan: a.callerCan}, nil
}

func (a *abilitiesRoleDeleteAPI) DeleteRole(context.Context, string, int64, int, int, int) error {
	return a.deleteErr
}

// A 403 refusal on deleting a role stays on the confirmation page with callerCan bound,
// keeps what was typed, and renders the refusal at page level.
func TestHandleDeletePost_AccessRefusalKeepsTypedInputAndBindsCallerCan(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_delete.html").Once()

	apiClient := &abilitiesRoleDeleteAPI{
		role:      api.RoleResponse{ID: 4, RoleIdentifier: "admins", UserCount: 1},
		callerCan: api.RoleCallerCanResponse{Change: false},
		deleteErr: &apiclient.APIError{
			Code:       "MANAGE_SCOPE_REQUIRED",
			Message:    "Only a full administrator can delete this role.",
			StatusCode: http.StatusForbidden,
		},
	}

	req := handlertest.Request(http.MethodPost, "/admin/roles/4/delete",
		jwtWithScope("openid authserver:manage-roles"),
		handlertest.WithPathValue("roleId", "4"),
		handlertest.WithForm(url.Values{
			"roleIdentifier":      {"admins"},
			"expectedUserCount":   {"1"},
			"expectedGroupCount":  {"0"},
			"expectedClientCount": {"0"},
		}),
	)

	HandleDeletePost(httpHelper, apiClient, nil, "https://console.example.com").ServeHTTP(httptest.NewRecorder(), req)

	bind := handlertest.Bind(t, httpHelper)
	assert.Equal(t, api.RoleCallerCanResponse{Change: false}, bind["callerCan"])
	assert.Equal(t, "admins", bind["roleIdentifier"])
	assert.Contains(t, bind["error"], "authserver:manage")
	assert.Empty(t, bind["errorField"], "access refusal is page-level, not bound to the confirmation input")
}
