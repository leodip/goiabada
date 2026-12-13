package adminresourcehandlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
)

// Seam 4 for the resource pages (#386 stages 11 and 12). See admingrouphandlers' file of the same
// name for what this owns and why the context is the assertion.
//
// GetResourceByID and GetPermissionsByResource record and then succeed rather than refusing,
// because most of this package's pages read one or both of them first and everything below would
// otherwise be unreachable.

type resourceCtxMarkerKey struct{}

type resourceCtxRecordingAPIClient struct {

	// permissions is what the resource has. Empty is the arm of the Get that reads every group;
	// one permission is the arm that asks the auth server to annotate them.
	permissions []api.PermissionResponse
	seen        []context.Context
}

func (s *resourceCtxRecordingAPIClient) record(ctx context.Context) error {
	s.seen = append(s.seen, ctx)
	return errs.New("the auth server refused")
}

func (s *resourceCtxRecordingAPIClient) GetResourceByID(ctx context.Context, _ string, resourceID int64) (*api.ResourceResponse, error) {
	s.seen = append(s.seen, ctx)
	return &api.ResourceResponse{ID: resourceID, ResourceIdentifier: "some-resource"}, nil
}

func (s *resourceCtxRecordingAPIClient) GetPermissionsByResource(ctx context.Context, _ string, _ int64) ([]api.ResourcePermissionResponse, error) {
	s.seen = append(s.seen, ctx)
	out := make([]api.ResourcePermissionResponse, len(s.permissions))
	for i, p := range s.permissions {
		out[i] = api.ResourcePermissionResponse{PermissionResponse: p}
	}
	return out, nil
}

func (s *resourceCtxRecordingAPIClient) GetAllResources(ctx context.Context, _ string) ([]api.ResourceResponse, error) {
	return nil, s.record(ctx)
}

func (s *resourceCtxRecordingAPIClient) UpdateResource(ctx context.Context, _ string, _ int64, _ *api.UpdateResourceRequest) (*api.ResourceResponse, error) {
	return nil, s.record(ctx)
}

func (s *resourceCtxRecordingAPIClient) DeleteResource(ctx context.Context, _ string, _ int64) error {
	return s.record(ctx)
}

func (s *resourceCtxRecordingAPIClient) UpdateResourcePermissions(ctx context.Context, _ string, _ int64, _ *api.UpdateResourcePermissionsRequest) error {
	return s.record(ctx)
}

func (s *resourceCtxRecordingAPIClient) GetUsersByPermission(ctx context.Context, _ string, _ int64, _, _ int) ([]api.UserResponse, int, error) {
	return nil, 0, s.record(ctx)
}

func (s *resourceCtxRecordingAPIClient) GetUser(ctx context.Context, _ string, _ int64) (*api.GetUserResponse, error) {
	return nil, s.record(ctx)
}

func (s *resourceCtxRecordingAPIClient) GetGroup(ctx context.Context, _ string, _ int64) (*api.GetGroupResponse, error) {
	return nil, s.record(ctx)
}

func (s *resourceCtxRecordingAPIClient) GetRolesByPermission(ctx context.Context, _ string, _ int64, _, _ int) ([]api.RoleResponse, int, error) {
	return nil, 0, s.record(ctx)
}

func (s *resourceCtxRecordingAPIClient) SearchUsersWithPermissionAnnotation(ctx context.Context, _ string, _ int64, _ string, _, _ int) ([]api.UserWithPermissionResponse, int, error) {
	return nil, 0, s.record(ctx)
}

func (s *resourceCtxRecordingAPIClient) GetUserPermissions(ctx context.Context, _ string, _ int64) (*api.UserResponse, []api.PermissionResponse, error) {
	return nil, nil, s.record(ctx)
}

func (s *resourceCtxRecordingAPIClient) GetAllGroups(ctx context.Context, _ string) ([]api.GroupResponse, error) {
	return nil, s.record(ctx)
}

func (s *resourceCtxRecordingAPIClient) SearchGroupsWithPermissionAnnotation(ctx context.Context, _ string, _ int64, _, _ int) ([]api.GroupWithPermissionResponse, int, error) {
	return nil, 0, s.record(ctx)
}

func (s *resourceCtxRecordingAPIClient) GetGroupPermissions(ctx context.Context, _ string, _ int64) (*api.GroupResponse, []api.PermissionResponse, error) {
	return nil, nil, s.record(ctx)
}

func (s *resourceCtxRecordingAPIClient) CreateResource(ctx context.Context, _ string, _ *api.CreateResourceRequest) (*api.ResourceResponse, error) {
	return nil, s.record(ctx)
}

func (s *resourceCtxRecordingAPIClient) UpdateGroupPermissions(ctx context.Context, _ string, _ int64, _ *api.UpdateGroupPermissionsRequest) error {
	return s.record(ctx)
}

func (s *resourceCtxRecordingAPIClient) UpdateUserPermissions(ctx context.Context, _ string, _ int64, _ *api.UpdateUserPermissionsRequest) error {
	return s.record(ctx)
}

func TestAdminResourceHandlers_TheMovedCallsCarryTheRequestsContext(t *testing.T) {
	testCases := []struct {
		name        string
		permissions []api.PermissionResponse
		build       func(httpHelper *handlersmocks.HTTPHelper, apiClient *resourceCtxRecordingAPIClient) http.HandlerFunc
		request     *http.Request
	}{
		{
			name: "HandleListGet",
			build: func(h *handlersmocks.HTTPHelper, c *resourceCtxRecordingAPIClient) http.HandlerFunc {
				return HandleListGet(h, c)
			},
			request: handlertest.Request(http.MethodGet, "/admin/resources", handlertest.WithAccessToken()),
		},
		{
			name: "HandleSettingsGet",
			build: func(h *handlersmocks.HTTPHelper, c *resourceCtxRecordingAPIClient) http.HandlerFunc {
				return HandleSettingsGet(h, testStore(), c)
			},
			request: handlertest.Request(http.MethodGet, "/admin/resources/3/settings",
				handlertest.WithAccessToken(), handlertest.WithPathValue("resourceId", "3")),
		},
		{
			name: "HandleDeleteGet",
			build: func(h *handlersmocks.HTTPHelper, c *resourceCtxRecordingAPIClient) http.HandlerFunc {
				return HandleDeleteGet(h, c)
			},
			request: handlertest.Request(http.MethodGet, "/admin/resources/3/delete",
				handlertest.WithAccessToken(), handlertest.WithPathValue("resourceId", "3")),
		},
		{
			name: "HandlePermissionsGet",
			build: func(h *handlersmocks.HTTPHelper, c *resourceCtxRecordingAPIClient) http.HandlerFunc {
				return HandlePermissionsGet(h, testStore(), c)
			},
			request: handlertest.Request(http.MethodGet, "/admin/resources/3/permissions",
				handlertest.WithAccessToken(), handlertest.WithPathValue("resourceId", "3")),
		},
		{
			name:        "HandleUsersWithPermissionGet",
			permissions: []api.PermissionResponse{{ID: 8, PermissionIdentifier: "read"}},
			build: func(h *handlersmocks.HTTPHelper, c *resourceCtxRecordingAPIClient) http.HandlerFunc {
				return HandleUsersWithPermissionGet(h, c)
			},
			request: handlertest.Request(http.MethodGet, "/admin/resources/3/users-with-permission",
				handlertest.WithAccessToken(), handlertest.WithPathValue("resourceId", "3")),
		},
		{
			name: "HandleGroupsWithPermissionGet, no permission to annotate",
			build: func(h *handlersmocks.HTTPHelper, c *resourceCtxRecordingAPIClient) http.HandlerFunc {
				return HandleGroupsWithPermissionGet(h, c)
			},
			request: handlertest.Request(http.MethodGet, "/admin/resources/3/groups-with-permission",
				handlertest.WithAccessToken(), handlertest.WithPathValue("resourceId", "3")),
		},
		{
			name:        "HandleGroupsWithPermissionGet, one to annotate",
			permissions: []api.PermissionResponse{{ID: 8, PermissionIdentifier: "read"}},
			build: func(h *handlersmocks.HTTPHelper, c *resourceCtxRecordingAPIClient) http.HandlerFunc {
				return HandleGroupsWithPermissionGet(h, c)
			},
			request: handlertest.Request(http.MethodGet, "/admin/resources/3/groups-with-permission",
				handlertest.WithAccessToken(), handlertest.WithPathValue("resourceId", "3")),
		},
		{
			name: "HandleGroupsWithPermissionAddPermissionPost",
			build: func(h *handlersmocks.HTTPHelper, c *resourceCtxRecordingAPIClient) http.HandlerFunc {
				return HandleGroupsWithPermissionAddPermissionPost(h, c, nil, "")
			},
			request: handlertest.Request(http.MethodPost, "/admin/resources/3/groups-with-permission/5/add/8",
				handlertest.WithAccessToken(), handlertest.WithPathValue("resourceId", "3"),
				handlertest.WithPathValue("groupId", "5"), handlertest.WithPathValue("permissionId", "8")),
		},
		{
			name: "HandleGroupsWithPermissionRemovePermissionPost",
			build: func(h *handlersmocks.HTTPHelper, c *resourceCtxRecordingAPIClient) http.HandlerFunc {
				return HandleGroupsWithPermissionRemovePermissionPost(h, c, nil, "")
			},
			request: handlertest.Request(http.MethodPost, "/admin/resources/3/groups-with-permission/5/remove/8",
				handlertest.WithAccessToken(), handlertest.WithPathValue("resourceId", "3"),
				handlertest.WithPathValue("groupId", "5"), handlertest.WithPathValue("permissionId", "8")),
		},
		{
			name:        "HandleRolesWithPermissionGet",
			permissions: []api.PermissionResponse{{ID: 8, PermissionIdentifier: "read"}},
			build: func(h *handlersmocks.HTTPHelper, c *resourceCtxRecordingAPIClient) http.HandlerFunc {
				return HandleRolesWithPermissionGet(h, c)
			},
			request: handlertest.Request(http.MethodGet, "/admin/resources/3/roles-with-permission",
				handlertest.WithAccessToken(), handlertest.WithPathValue("resourceId", "3")),
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			httpHelper.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).Maybe()
			httpHelper.On("JSONError", mock.Anything, mock.Anything, mock.Anything).Maybe()
			httpHelper.On("EncodeJSON", mock.Anything, mock.Anything, mock.Anything).Maybe()
			httpHelper.On("NotFound", mock.Anything, mock.Anything).Maybe()
			httpHelper.On("RenderTemplate", mock.Anything, mock.Anything, mock.Anything,
				mock.Anything, mock.Anything).Return(nil).Maybe()

			apiClient := &resourceCtxRecordingAPIClient{permissions: testCase.permissions}

			marked := testCase.request.WithContext(
				context.WithValue(testCase.request.Context(), resourceCtxMarkerKey{}, testCase.name))

			testCase.build(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), marked)

			require.NotEmpty(t, apiClient.seen, "the handler must consult its API client")
			for i, seen := range apiClient.seen {
				assert.Equal(t, testCase.name, seen.Value(resourceCtxMarkerKey{}),
					"call %d carried a context that is not the request's", i)
			}
		})
	}
}
