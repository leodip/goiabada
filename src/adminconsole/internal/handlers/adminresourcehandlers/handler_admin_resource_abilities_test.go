package adminresourcehandlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"testing/fstest"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type renderedCall struct {
	Template string
	Data     map[string]interface{}
}

type recordingHTTPHelper struct {
	rendered []renderedCall
}

func (h *recordingHTTPHelper) InternalServerError(w http.ResponseWriter, _ *http.Request, _ error) {
	w.WriteHeader(http.StatusInternalServerError)
}

func (h *recordingHTTPHelper) NotFound(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusNotFound)
}

func (h *recordingHTTPHelper) JSONError(w http.ResponseWriter, _ *http.Request, _ error) {
	w.WriteHeader(http.StatusInternalServerError)
}

func (h *recordingHTTPHelper) RenderTemplate(_ http.ResponseWriter, _ *http.Request, _, templateName string, data map[string]interface{}) error {
	h.rendered = append(h.rendered, renderedCall{Template: templateName, Data: data})
	return nil
}

func (h *recordingHTTPHelper) EncodeJSON(w http.ResponseWriter, _ *http.Request, _ interface{}) {
	w.WriteHeader(http.StatusOK)
}

type resourceDeleteRefusalStub struct {
	resource *api.ResourceResponse
	perms    []api.ResourcePermissionResponse
	err      error
}

func (s *resourceDeleteRefusalStub) GetResourceByID(_ context.Context, _ string, _ int64) (*api.ResourceResponse, error) {
	return s.resource, nil
}

func (s *resourceDeleteRefusalStub) GetPermissionsByResource(_ context.Context, _ string, _ int64) ([]api.ResourcePermissionResponse, error) {
	return s.perms, nil
}

func (s *resourceDeleteRefusalStub) DeleteResource(_ context.Context, _ string, _ int64) error {
	return s.err
}

func TestHandleDeletePost_AccessRefusalRendersOnFormAndKeepsTypedIdentifier(t *testing.T) {
	helper := &recordingHTTPHelper{}
	apiClient := &resourceDeleteRefusalStub{
		resource: &api.ResourceResponse{ID: 7, ResourceIdentifier: "orders-api"},
		err: &apiclient.APIError{
			StatusCode: http.StatusForbidden,
			Code:       "INSUFFICIENT_SCOPE",
			Message:    "Insufficient scope.",
		},
	}

	req := handlertest.Request(http.MethodPost, "/admin/resources/7/delete",
		handlertest.WithAccessToken(),
		handlertest.WithPathValue("resourceId", "7"),
		handlertest.WithForm(url.Values{"resourceIdentifier": {"orders-api"}}))
	rec := httptest.NewRecorder()

	HandleDeletePost(helper, apiClient, nil, "https://console.example").ServeHTTP(rec, req)

	require.Len(t, helper.rendered, 1, "access refusal on delete form must render on the form, not redirect to /unauthorized")
	assert.Equal(t, "/admin_resources_delete.html", helper.rendered[0].Template)
	assert.Equal(t, "orders-api", helper.rendered[0].Data["typedResourceIdentifier"])
	assert.Empty(t, helper.rendered[0].Data["errorField"])
	assert.NotEmpty(t, helper.rendered[0].Data["error"])
}

type resourceAdminPermFlagStub struct {
	resource        *api.ResourceResponse
	perms           []api.ResourcePermissionResponse
	users           []api.UserResponse
	annotatedUsers  []api.UserWithPermissionResponse
	annotatedGroups []api.GroupWithPermissionResponse
	userCanChange   map[int64]bool
	groupCanChange  map[int64]bool
	groupCallerCan  map[int64]api.GroupCallerCanResponse
}

func (s *resourceAdminPermFlagStub) GetResourceByID(_ context.Context, _ string, _ int64) (*api.ResourceResponse, error) {
	return s.resource, nil
}

func (s *resourceAdminPermFlagStub) GetPermissionsByResource(_ context.Context, _ string, _ int64) ([]api.ResourcePermissionResponse, error) {
	return s.perms, nil
}

func (s *resourceAdminPermFlagStub) GetUsersByPermission(_ context.Context, _ string, _ int64, _, _ int) ([]api.UserResponse, int, error) {
	return s.users, len(s.users), nil
}

func (s *resourceAdminPermFlagStub) GetUser(_ context.Context, _ string, userID int64) (*api.GetUserResponse, error) {
	change := true
	if s.userCanChange != nil {
		change = s.userCanChange[userID]
	}
	return &api.GetUserResponse{User: api.UserResponse{ID: userID}, CallerCan: api.UserCallerCanResponse{Change: change}}, nil
}

func (s *resourceAdminPermFlagStub) GetGroup(_ context.Context, _ string, groupID int64) (*api.GetGroupResponse, error) {
	if s.groupCallerCan != nil {
		if cc, ok := s.groupCallerCan[groupID]; ok {
			return &api.GetGroupResponse{Group: api.GroupResponse{ID: groupID}, CallerCan: cc}, nil
		}
	}
	change := true
	if s.groupCanChange != nil {
		change = s.groupCanChange[groupID]
	}
	return &api.GetGroupResponse{Group: api.GroupResponse{ID: groupID}, CallerCan: api.GroupCallerCanResponse{Change: change, ChangeHoldings: change}}, nil
}

func (s *resourceAdminPermFlagStub) GetUserPermissions(_ context.Context, _ string, _ int64) (*api.UserResponse, []api.PermissionResponse, error) {
	return nil, nil, nil
}

func (s *resourceAdminPermFlagStub) SearchUsersWithPermissionAnnotation(_ context.Context, _ string, _ int64, _ string, _, _ int) ([]api.UserWithPermissionResponse, int, error) {
	return s.annotatedUsers, len(s.annotatedUsers), nil
}

func (s *resourceAdminPermFlagStub) UpdateUserPermissions(_ context.Context, _ string, _ int64, _ *api.UpdateUserPermissionsRequest) error {
	return nil
}

func (s *resourceAdminPermFlagStub) GetAllGroups(_ context.Context, _ string) ([]api.GroupResponse, error) {
	return nil, nil
}

func (s *resourceAdminPermFlagStub) GetGroupPermissions(_ context.Context, _ string, _ int64) (*api.GroupResponse, []api.PermissionResponse, error) {
	return nil, nil, nil
}

func (s *resourceAdminPermFlagStub) SearchGroupsWithPermissionAnnotation(_ context.Context, _ string, _ int64, _, _ int) ([]api.GroupWithPermissionResponse, int, error) {
	return s.annotatedGroups, len(s.annotatedGroups), nil
}

func (s *resourceAdminPermFlagStub) UpdateGroupPermissions(_ context.Context, _ string, _ int64, _ *api.UpdateGroupPermissionsRequest) error {
	return nil
}

func TestWithPermissionHandlers_BindSelectedPermissionIsAdministrative(t *testing.T) {
	authserver := &api.ResourceResponse{ID: 1, ResourceIdentifier: "authserver", IsSystemLevelResource: true}
	perms := []api.ResourcePermissionResponse{
		{PermissionResponse: api.PermissionResponse{ID: 1, PermissionIdentifier: "manage"}},
		{PermissionResponse: api.PermissionResponse{ID: 2, PermissionIdentifier: "manage-account"}},
	}
	stub := &resourceAdminPermFlagStub{resource: authserver, perms: perms}

	t.Run("users with permission marks authserver:manage as administrative and manage-account as non-administrative", func(t *testing.T) {
		for _, tc := range []struct {
			permID string
			want   bool
		}{
			{"1", true},
			{"2", false},
		} {
			helper := &recordingHTTPHelper{}
			req := handlertest.Request(http.MethodGet, "/admin/resources/1/users-with-permission?permission="+tc.permID,
				handlertest.WithAccessToken(),
				handlertest.WithPathValue("resourceId", "1"))
			HandleUsersWithPermissionGet(helper, stub).ServeHTTP(httptest.NewRecorder(), req)
			require.Len(t, helper.rendered, 1)
			assert.Equal(t, tc.want, helper.rendered[0].Data["selectedPermissionIsAdministrative"], "permID=%s", tc.permID)
		}
	})

	t.Run("users with permission add page marks authserver:manage as administrative", func(t *testing.T) {
		helper := &recordingHTTPHelper{}
		req := handlertest.Request(http.MethodGet, "/admin/resources/1/users-with-permission/add/1",
			handlertest.WithAccessToken(),
			handlertest.WithPathValue("resourceId", "1"),
			handlertest.WithPathValue("permissionId", "1"))
		HandleUsersWithPermissionAddGet(helper, stub).ServeHTTP(httptest.NewRecorder(), req)
		require.Len(t, helper.rendered, 1)
		assert.Equal(t, true, helper.rendered[0].Data["selectedPermissionIsAdministrative"])
	})

	t.Run("groups with permission marks authserver:manage as administrative and manage-account as non-administrative", func(t *testing.T) {
		for _, tc := range []struct {
			permID string
			want   bool
		}{
			{"1", true},
			{"2", false},
		} {
			helper := &recordingHTTPHelper{}
			req := handlertest.Request(http.MethodGet, "/admin/resources/1/groups-with-permission?permission="+tc.permID,
				handlertest.WithAccessToken(),
				handlertest.WithPathValue("resourceId", "1"))
			HandleGroupsWithPermissionGet(helper, stub).ServeHTTP(httptest.NewRecorder(), req)
			require.Len(t, helper.rendered, 1)
			assert.Equal(t, tc.want, helper.rendered[0].Data["selectedPermissionIsAdministrative"], "permID=%s", tc.permID)
		}
	})
}

func TestWithPermissionHandlers_UseAffectedHoldersCallerCan(t *testing.T) {
	orders := &api.ResourceResponse{ID: 2, ResourceIdentifier: "orders-api"}
	perms := []api.ResourcePermissionResponse{{PermissionResponse: api.PermissionResponse{ID: 10, PermissionIdentifier: "read"}}}
	grantScope := handlertest.WithJWTInfo(oauthclient.JWTInfo{
		TokenResponse: oauth.TokenResponse{
			AccessToken: handlertest.AccessToken,
			Scope:       "openid authserver:read-settings authserver:grant-permissions",
		},
	})

	t.Run("users with permission list marks ordinary user changeable and protected user non-changeable", func(t *testing.T) {
		stub := &resourceAdminPermFlagStub{
			resource: orders,
			perms:    perms,
			users: []api.UserResponse{
				{ID: 3, Email: "ordinary@example.com"},
				{ID: 4, Email: "admin@example.com"},
			},
			userCanChange: map[int64]bool{3: true, 4: false},
		}
		helper := &recordingHTTPHelper{}
		req := handlertest.Request(http.MethodGet, "/admin/resources/2/users-with-permission?permission=10",
			grantScope, handlertest.WithPathValue("resourceId", "2"))

		HandleUsersWithPermissionGet(helper, stub).ServeHTTP(httptest.NewRecorder(), req)

		require.Len(t, helper.rendered, 1)
		got := helper.rendered[0].Data["holderCanChange"].(map[int64]bool)
		assert.True(t, got[3])
		assert.False(t, got[4])
	})

	t.Run("users with permission search marks ordinary candidate changeable and protected candidate non-changeable", func(t *testing.T) {
		stub := &resourceAdminPermFlagStub{
			resource: orders,
			perms:    perms,
			annotatedUsers: []api.UserWithPermissionResponse{
				{UserResponse: api.UserResponse{ID: 3, Email: "ordinary@example.com"}, HasPermission: false},
				{UserResponse: api.UserResponse{ID: 4, Email: "admin@example.com"}, HasPermission: false},
			},
			userCanChange: map[int64]bool{3: true, 4: false},
		}
		req := handlertest.Request(http.MethodGet, "/admin/resources/2/users-with-permission/search/10?query=example",
			grantScope, handlertest.WithPathValue("resourceId", "2"), handlertest.WithPathValue("permissionId", "10"))
		rec := httptest.NewRecorder()

		HandleUsersWithPermissionSearchGet(render.New(fstest.MapFS{}, nil), stub).ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)
		var out SearchResult
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
		require.Len(t, out.Users, 2)
		assert.True(t, out.Users[0].CanChange)
		assert.False(t, out.Users[1].CanChange)
	})

	t.Run("groups with permission list marks ordinary group changeable and protected group non-changeable", func(t *testing.T) {
		stub := &resourceAdminPermFlagStub{
			resource: orders,
			perms:    perms,
			annotatedGroups: []api.GroupWithPermissionResponse{
				{GroupResponse: api.GroupResponse{ID: 7, GroupIdentifier: "staff"}, HasPermission: true},
				{GroupResponse: api.GroupResponse{ID: 8, GroupIdentifier: "admins"}, HasPermission: true},
			},
			groupCanChange: map[int64]bool{7: true, 8: false},
		}
		helper := &recordingHTTPHelper{}
		req := handlertest.Request(http.MethodGet, "/admin/resources/2/groups-with-permission?permission=10",
			grantScope, handlertest.WithPathValue("resourceId", "2"))

		HandleGroupsWithPermissionGet(helper, stub).ServeHTTP(httptest.NewRecorder(), req)

		require.Len(t, helper.rendered, 1)
		got := helper.rendered[0].Data["holderCanChange"].(map[int64]bool)
		assert.True(t, got[7])
		assert.False(t, got[8])
	})

	t.Run("groups with permission list marks group with client members non-changeable when callerCan.changeHoldings is false", func(t *testing.T) {
		stub := &resourceAdminPermFlagStub{
			resource: orders,
			perms:    perms,
			annotatedGroups: []api.GroupWithPermissionResponse{
				{GroupResponse: api.GroupResponse{ID: 7, GroupIdentifier: "staff"}, HasPermission: true},
				{GroupResponse: api.GroupResponse{ID: 8, GroupIdentifier: "warehouse", ClientMemberCount: 1}, HasPermission: true},
			},
			groupCallerCan: map[int64]api.GroupCallerCanResponse{
				7: {Change: true, ChangeHoldings: true},
				8: {Change: true, ChangeHoldings: false},
			},
		}
		helper := &recordingHTTPHelper{}
		req := handlertest.Request(http.MethodGet, "/admin/resources/2/groups-with-permission?permission=10",
			grantScope, handlertest.WithPathValue("resourceId", "2"))

		HandleGroupsWithPermissionGet(helper, stub).ServeHTTP(httptest.NewRecorder(), req)

		require.Len(t, helper.rendered, 1)
		got := helper.rendered[0].Data["holderCanChange"].(map[int64]bool)
		assert.True(t, got[7])
		assert.False(t, got[8])
		assert.Equal(t, true, helper.rendered[0].Data["hasClientBlockedGroups"])
	})
}
