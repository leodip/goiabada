package adminresourcehandlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	handlersmocks "github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

type permHoldersCall struct {
	PermissionID int64
	Page         int
	ClientsPage  int
	Size         int
}

type fakeResourceEveryoneWithPermissionAPI struct {
	resource    *api.ResourceResponse
	resourceErr error
	permissions []api.PermissionResponse
	permErr     error
	responses   []*api.GetHoldersResponse
	holdersErr  error
	calls       []permHoldersCall
}

func (f *fakeResourceEveryoneWithPermissionAPI) GetResourceByID(_ context.Context, _ string, _ int64) (*api.ResourceResponse, error) {
	if f.resourceErr != nil {
		return nil, f.resourceErr
	}
	return f.resource, nil
}

func (f *fakeResourceEveryoneWithPermissionAPI) GetPermissionsByResource(_ context.Context, _ string, _ int64) ([]api.ResourcePermissionResponse, error) {
	if f.permErr != nil {
		return nil, f.permErr
	}
	out := make([]api.ResourcePermissionResponse, len(f.permissions))
	for i, p := range f.permissions {
		out[i] = api.ResourcePermissionResponse{PermissionResponse: p}
	}
	return out, nil
}

func (f *fakeResourceEveryoneWithPermissionAPI) GetPermissionHolders(_ context.Context, _ string, permissionID int64, page, clientsPage, size int) (*api.GetHoldersResponse, error) {
	f.calls = append(f.calls, permHoldersCall{PermissionID: permissionID, Page: page, ClientsPage: clientsPage, Size: size})
	if f.holdersErr != nil {
		return nil, f.holdersErr
	}
	idx := len(f.calls) - 1
	if idx < len(f.responses) {
		return f.responses[idx], nil
	}
	if len(f.responses) > 0 {
		return f.responses[len(f.responses)-1], nil
	}
	return &api.GetHoldersResponse{}, nil
}

func jwtWithResourceScope(scope string) handlertest.Option {
	return handlertest.WithJWTInfo(oauthclient.JWTInfo{
		TokenResponse: oauth.TokenResponse{
			AccessToken: handlertest.AccessToken,
			Scope:       scope,
		},
	})
}

func TestHandleEveryoneWithPermissionGet(t *testing.T) {
	t.Parallel()

	resource := &api.ResourceResponse{
		ID:                    7,
		ResourceIdentifier:    "orders-api",
		Description:           "Orders API",
		IsSystemLevelResource: false,
	}
	perms := []api.PermissionResponse{
		{ID: 10, PermissionIdentifier: "read", Description: "Read orders"},
		{ID: 11, PermissionIdentifier: "refund", Description: "Refund orders"},
	}

	t.Run("defaults to first permission and forwards page=3&clientsPage=1 preserving permission in both pagers", func(t *testing.T) {
		apiClient := &fakeResourceEveryoneWithPermissionAPI{
			resource:    resource,
			permissions: perms,
			responses: []*api.GetHoldersResponse{
				{
					UsersAndGroups: &api.HolderPartResponse{Holders: []api.HolderResponse{}, Total: 35, Page: 3, Size: 10},
					Clients:        &api.HolderPartResponse{Holders: []api.HolderResponse{}, Total: 25, Page: 1, Size: 10},
				},
			},
		}
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_resources_everyone_with_permission.html").Once()

		req := handlertest.Request(http.MethodGet, "/admin/resources/7/everyone-with-permission?page=3",
			jwtWithResourceScope("openid authserver:admin-read"),
			handlertest.WithPathValue("resourceId", "7"),
		)
		HandleEveryoneWithPermissionGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

		require.Len(t, apiClient.calls, 1)
		assert.Equal(t, permHoldersCall{PermissionID: 10, Page: 3, ClientsPage: 1, Size: 10}, apiClient.calls[0])

		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, int64(7), bind["resourceId"])
		assert.Equal(t, "orders-api", bind["resourceIdentifier"])
		assert.Equal(t, int64(10), bind["selectedPermission"])
		assert.Equal(t, "read", bind["selectedPermissionIdentifier"])

		state, ok := bind["holdersState"].(render.HoldersPageState)
		require.True(t, ok)
		assert.True(t, state.CanReadUsersAndGroups)
		assert.True(t, state.CanReadClients)
		assert.Equal(t, 3, state.UsersPage)
		assert.Equal(t, 1, state.ClientsPage)
		assert.Equal(t, "/admin/resources/7/everyone-with-permission?clientsPage=1&permission=10", state.UsersPaginatorLink)
		assert.Equal(t, "/admin/resources/7/everyone-with-permission?page=3&permission=10", state.ClientsPaginatorLink)
	})

	t.Run("chosen permission preserves selection across clamping and reloads with both pages explicit", func(t *testing.T) {
		apiClient := &fakeResourceEveryoneWithPermissionAPI{
			resource:    resource,
			permissions: perms,
			responses: []*api.GetHoldersResponse{
				{
					UsersAndGroups: &api.HolderPartResponse{Holders: []api.HolderResponse{}, Total: 12, Page: 9, Size: 10},
					Clients:        &api.HolderPartResponse{Holders: []api.HolderResponse{}, Total: 25, Page: 2, Size: 10},
				},
				{
					UsersAndGroups: &api.HolderPartResponse{Holders: []api.HolderResponse{}, Total: 12, Page: 2, Size: 10},
					Clients:        &api.HolderPartResponse{Holders: []api.HolderResponse{}, Total: 25, Page: 2, Size: 10},
				},
			},
		}
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_resources_everyone_with_permission.html").Once()

		req := handlertest.Request(http.MethodGet, "/admin/resources/7/everyone-with-permission?permission=11&page=9&clientsPage=2",
			jwtWithResourceScope("openid authserver:admin-read"),
			handlertest.WithPathValue("resourceId", "7"),
		)
		HandleEveryoneWithPermissionGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

		require.Len(t, apiClient.calls, 2)
		assert.Equal(t, permHoldersCall{PermissionID: 11, Page: 9, ClientsPage: 2, Size: 10}, apiClient.calls[0])
		assert.Equal(t, permHoldersCall{PermissionID: 11, Page: 2, ClientsPage: 2, Size: 10}, apiClient.calls[1])

		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, int64(11), bind["selectedPermission"])
		assert.Equal(t, "refund", bind["selectedPermissionIdentifier"])
		state, ok := bind["holdersState"].(render.HoldersPageState)
		require.True(t, ok)
		assert.Equal(t, 2, state.UsersPage)
		assert.Equal(t, 2, state.ClientsPage)
		assert.Equal(t, "/admin/resources/7/everyone-with-permission?clientsPage=2&permission=11", state.UsersPaginatorLink)
		assert.Equal(t, "/admin/resources/7/everyone-with-permission?page=2&permission=11", state.ClientsPaginatorLink)
	})

	t.Run("resource with no permissions renders empty state without calling GetPermissionHolders", func(t *testing.T) {
		apiClient := &fakeResourceEveryoneWithPermissionAPI{
			resource:    resource,
			permissions: nil,
		}
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_resources_everyone_with_permission.html").Once()

		req := handlertest.Request(http.MethodGet, "/admin/resources/7/everyone-with-permission?page=4",
			jwtWithResourceScope("openid authserver:admin-read"),
			handlertest.WithPathValue("resourceId", "7"),
		)
		HandleEveryoneWithPermissionGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

		assert.Empty(t, apiClient.calls, "GetPermissionHolders must not be called when resource has no permissions")
		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, int64(0), bind["selectedPermission"])
	})

	t.Run("users-only and clients-only partial readers set matching capability flags", func(t *testing.T) {
		t.Run("users-only", func(t *testing.T) {
			apiClient := &fakeResourceEveryoneWithPermissionAPI{
				resource:    resource,
				permissions: perms,
				responses: []*api.GetHoldersResponse{
					{UsersAndGroups: &api.HolderPartResponse{Holders: []api.HolderResponse{}, Total: 0, Page: 1, Size: 10}},
				},
			}
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_resources_everyone_with_permission.html").Once()

			req := handlertest.Request(http.MethodGet, "/admin/resources/7/everyone-with-permission",
				jwtWithResourceScope("openid authserver:read-settings authserver:read-users"),
				handlertest.WithPathValue("resourceId", "7"),
			)
			HandleEveryoneWithPermissionGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

			bind := handlertest.Bind(t, httpHelper)
			state, ok := bind["holdersState"].(render.HoldersPageState)
			require.True(t, ok)
			assert.True(t, state.CanReadUsersAndGroups)
			assert.False(t, state.CanReadClients)
			assert.NotNil(t, state.UsersAndGroups)
			assert.Nil(t, state.Clients)
		})

		t.Run("clients-only", func(t *testing.T) {
			apiClient := &fakeResourceEveryoneWithPermissionAPI{
				resource:    resource,
				permissions: perms,
				responses: []*api.GetHoldersResponse{
					{Clients: &api.HolderPartResponse{Holders: []api.HolderResponse{}, Total: 0, Page: 1, Size: 10}},
				},
			}
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_resources_everyone_with_permission.html").Once()

			req := handlertest.Request(http.MethodGet, "/admin/resources/7/everyone-with-permission",
				jwtWithResourceScope("openid authserver:read-settings authserver:read-clients"),
				handlertest.WithPathValue("resourceId", "7"),
			)
			HandleEveryoneWithPermissionGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

			bind := handlertest.Bind(t, httpHelper)
			state, ok := bind["holdersState"].(render.HoldersPageState)
			require.True(t, ok)
			assert.False(t, state.CanReadUsersAndGroups)
			assert.True(t, state.CanReadClients)
			assert.Nil(t, state.UsersAndGroups)
			assert.NotNil(t, state.Clients)
		})
	})

	t.Run("foreign, invalid, or missing selections return 404 without calling GetPermissionHolders", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			resourceID  string
			resource    *api.ResourceResponse
			permissions []api.PermissionResponse
			target      string
		}{
			{"permission of another resource", "7", resource, perms, "/admin/resources/7/everyone-with-permission?permission=999"},
			{"non-numeric permission", "7", resource, perms, "/admin/resources/7/everyone-with-permission?permission=abc"},
			{"zero permission when resource has permissions", "7", resource, perms, "/admin/resources/7/everyone-with-permission?permission=0"},
			{"negative permission", "7", resource, perms, "/admin/resources/7/everyone-with-permission?permission=-1"},
			{"permission asked on resource with no permissions", "7", resource, nil, "/admin/resources/7/everyone-with-permission?permission=10"},
			{"non-numeric resourceId", "abc", resource, perms, "/admin/resources/abc/everyone-with-permission"},
			{"nil resource from API", "7", nil, perms, "/admin/resources/7/everyone-with-permission"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				apiClient := &fakeResourceEveryoneWithPermissionAPI{
					resource:    tc.resource,
					permissions: tc.permissions,
				}
				httpHelper := handlersmocks.NewHTTPHelper(t)
				handlertest.RefuseInternalServerError(t, httpHelper)
				httpHelper.On("NotFound", mock.Anything, mock.Anything).Return().Once()

				req := handlertest.Request(http.MethodGet, tc.target,
					jwtWithResourceScope("openid authserver:admin-read"),
					handlertest.WithPathValue("resourceId", tc.resourceID),
				)
				HandleEveryoneWithPermissionGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

				assert.Empty(t, apiClient.calls, "GetPermissionHolders must not be called")
				httpHelper.AssertExpectations(t)
			})
		}
	})

	t.Run("API errors go through HandleAPIError classifier", func(t *testing.T) {
		t.Run("404 from GetPermissionHolders answers NotFound", func(t *testing.T) {
			apiClient := &fakeResourceEveryoneWithPermissionAPI{
				resource:    resource,
				permissions: perms,
				holdersErr:  &apiclient.APIError{StatusCode: http.StatusNotFound, Code: "NOT_FOUND", Message: "Permission not found"},
			}
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			httpHelper.On("NotFound", mock.Anything, mock.Anything).Return().Once()

			req := handlertest.Request(http.MethodGet, "/admin/resources/7/everyone-with-permission",
				jwtWithResourceScope("openid authserver:admin-read"),
				handlertest.WithPathValue("resourceId", "7"),
			)
			HandleEveryoneWithPermissionGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)
			httpHelper.AssertExpectations(t)
		})

		t.Run("403 INSUFFICIENT_SCOPE redirects to unauthorized", func(t *testing.T) {
			apiClient := &fakeResourceEveryoneWithPermissionAPI{
				resource:    resource,
				permissions: perms,
				holdersErr:  &apiclient.APIError{StatusCode: http.StatusForbidden, Code: "INSUFFICIENT_SCOPE", Message: "Insufficient scope"},
			}
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)

			req := handlertest.Request(http.MethodGet, "/admin/resources/7/everyone-with-permission",
				jwtWithResourceScope("openid authserver:admin-read"),
				handlertest.WithPathValue("resourceId", "7"),
			)
			rec := httptest.NewRecorder()
			HandleEveryoneWithPermissionGet(httpHelper, apiClient).ServeHTTP(rec, req)
			assert.Equal(t, http.StatusFound, rec.Code)
			assert.Contains(t, rec.Header().Get("Location"), "/unauthorized")
		})

		t.Run("500 from GetPermissionHolders answers InternalServerError", func(t *testing.T) {
			apiClient := &fakeResourceEveryoneWithPermissionAPI{
				resource:    resource,
				permissions: perms,
				holdersErr:  &apiclient.APIError{StatusCode: http.StatusInternalServerError, Code: "INTERNAL_ERROR", Message: "boom"},
			}
			httpHelper := handlersmocks.NewHTTPHelper(t)
			httpHelper.On("InternalServerError", mock.Anything, mock.Anything, mock.MatchedBy(func(err error) bool {
				return err != nil && strings.Contains(err.Error(), "boom")
			})).Return().Once()

			req := handlertest.Request(http.MethodGet, "/admin/resources/7/everyone-with-permission",
				jwtWithResourceScope("openid authserver:admin-read"),
				handlertest.WithPathValue("resourceId", "7"),
			)
			HandleEveryoneWithPermissionGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)
			httpHelper.AssertExpectations(t)
		})
	})
}
