package adminresourcehandlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/core/api"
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

	HandleDeletePost(helper, apiClient, "https://console.example").ServeHTTP(rec, req)

	require.Len(t, helper.rendered, 1, "access refusal on delete form must render on the form, not redirect to /unauthorized")
	assert.Equal(t, "/admin_resources_delete.html", helper.rendered[0].Template)
	assert.Equal(t, "orders-api", helper.rendered[0].Data["typedResourceIdentifier"])
	assert.Empty(t, helper.rendered[0].Data["errorField"])
	assert.NotEmpty(t, helper.rendered[0].Data["error"])
}

type resourceAdminPermFlagStub struct {
	resource *api.ResourceResponse
	perms    []api.ResourcePermissionResponse
}

func (s *resourceAdminPermFlagStub) GetResourceByID(_ context.Context, _ string, _ int64) (*api.ResourceResponse, error) {
	return s.resource, nil
}

func (s *resourceAdminPermFlagStub) GetPermissionsByResource(_ context.Context, _ string, _ int64) ([]api.ResourcePermissionResponse, error) {
	return s.perms, nil
}

func (s *resourceAdminPermFlagStub) GetUsersByPermission(_ context.Context, _ string, _ int64, _, _ int) ([]api.UserResponse, int, error) {
	return nil, 0, nil
}

func (s *resourceAdminPermFlagStub) GetUserPermissions(_ context.Context, _ string, _ int64) (*api.UserResponse, []api.PermissionResponse, error) {
	return nil, nil, nil
}

func (s *resourceAdminPermFlagStub) SearchUsersWithPermissionAnnotation(_ context.Context, _ string, _ int64, _ string, _, _ int) ([]api.UserWithPermissionResponse, int, error) {
	return nil, 0, nil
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
	return nil, 0, nil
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
