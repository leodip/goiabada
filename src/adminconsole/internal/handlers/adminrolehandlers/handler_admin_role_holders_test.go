package adminrolehandlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	handlersmocks "github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

type holdersCall struct {
	RoleID      int64
	Page        int
	ClientsPage int
	Size        int
}

type stubRoleHoldersAPI struct {
	roleResp   *api.GetRoleResponse
	roleErr    error
	responses  []*api.GetHoldersResponse
	holdersErr error
	calls      []holdersCall
}

func (s *stubRoleHoldersAPI) GetRole(_ context.Context, _ string, _ int64) (*api.GetRoleResponse, error) {
	if s.roleErr != nil {
		return nil, s.roleErr
	}
	return s.roleResp, nil
}

func (s *stubRoleHoldersAPI) GetRoleHolders(_ context.Context, _ string, roleID int64, page, clientsPage, size int) (*api.GetHoldersResponse, error) {
	s.calls = append(s.calls, holdersCall{RoleID: roleID, Page: page, ClientsPage: clientsPage, Size: size})
	if s.holdersErr != nil {
		return nil, s.holdersErr
	}
	idx := len(s.calls) - 1
	if idx < len(s.responses) {
		return s.responses[idx], nil
	}
	if len(s.responses) > 0 {
		return s.responses[len(s.responses)-1], nil
	}
	return &api.GetHoldersResponse{}, nil
}

func TestHandleHoldersGet(t *testing.T) {
	t.Parallel()

	roleResp := &api.GetRoleResponse{
		Role:      api.RoleResponse{ID: 4, RoleIdentifier: "order-manager", Description: "Manage orders"},
		CallerCan: api.RoleCallerCanResponse{Change: true},
	}

	t.Run("missing or invalid roleId returns 404 without calling API", func(t *testing.T) {
		for _, id := range []string{"", "not-a-number"} {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			httpHelper.On("NotFound", mock.Anything, mock.Anything).Once()

			apiClient := &stubRoleHoldersAPI{roleResp: roleResp}
			req := handlertest.Request(http.MethodGet, "/admin/roles/x/holders",
				jwtWithScope("openid authserver:admin-read"),
				handlertest.WithPathValue("roleId", id),
			)

			HandleHoldersGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)
			assert.Empty(t, apiClient.calls)
		}
	})

	t.Run("forwards page=3&clientsPage=1 when console URL has only page=3 and sets explicit pager links", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_holders.html").Once()

		apiClient := &stubRoleHoldersAPI{
			roleResp: roleResp,
			responses: []*api.GetHoldersResponse{
				{
					UsersAndGroups: &api.HolderPartResponse{Holders: []api.HolderResponse{}, Total: 35, Page: 3, Size: 10},
					Clients:        &api.HolderPartResponse{Holders: []api.HolderResponse{}, Total: 25, Page: 1, Size: 10},
				},
			},
		}
		req := handlertest.Request(http.MethodGet, "/admin/roles/4/holders?page=3",
			jwtWithScope("openid authserver:admin-read"),
			handlertest.WithPathValue("roleId", "4"),
		)

		HandleHoldersGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

		require.Len(t, apiClient.calls, 1)
		assert.Equal(t, holdersCall{RoleID: 4, Page: 3, ClientsPage: 1, Size: 10}, apiClient.calls[0])

		bind := handlertest.Bind(t, httpHelper)
		state, ok := bind["holdersState"].(render.HoldersPageState)
		require.True(t, ok)
		assert.True(t, state.CanReadUsersAndGroups)
		assert.True(t, state.CanReadClients)
		assert.Equal(t, 3, state.UsersPage)
		assert.Equal(t, 1, state.ClientsPage)
		assert.Equal(t, "/admin/roles/4/holders?clientsPage=1", state.UsersPaginatorLink)
		assert.Equal(t, "/admin/roles/4/holders?page=3", state.ClientsPaginatorLink)
	})

	t.Run("clamping one out-of-range pager reloads with both pages explicit and leaves the other page in place", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_holders.html").Once()

		apiClient := &stubRoleHoldersAPI{
			roleResp: roleResp,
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
		req := handlertest.Request(http.MethodGet, "/admin/roles/4/holders?page=9&clientsPage=2",
			jwtWithScope("openid authserver:admin-read"),
			handlertest.WithPathValue("roleId", "4"),
		)

		HandleHoldersGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

		require.Len(t, apiClient.calls, 2)
		assert.Equal(t, holdersCall{RoleID: 4, Page: 9, ClientsPage: 2, Size: 10}, apiClient.calls[0])
		assert.Equal(t, holdersCall{RoleID: 4, Page: 2, ClientsPage: 2, Size: 10}, apiClient.calls[1])

		bind := handlertest.Bind(t, httpHelper)
		state, ok := bind["holdersState"].(render.HoldersPageState)
		require.True(t, ok)
		assert.Equal(t, 2, state.UsersPage)
		assert.Equal(t, 2, state.ClientsPage)
		assert.Equal(t, "/admin/roles/4/holders?clientsPage=2", state.UsersPaginatorLink)
		assert.Equal(t, "/admin/roles/4/holders?page=2", state.ClientsPaginatorLink)
	})

	t.Run("users-only reader sets partial capability flags", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_holders.html").Once()

		apiClient := &stubRoleHoldersAPI{
			roleResp: roleResp,
			responses: []*api.GetHoldersResponse{
				{
					UsersAndGroups: &api.HolderPartResponse{Holders: []api.HolderResponse{}, Total: 0, Page: 1, Size: 10},
				},
			},
		}
		req := handlertest.Request(http.MethodGet, "/admin/roles/4/holders",
			jwtWithScope("openid authserver:read-users"),
			handlertest.WithPathValue("roleId", "4"),
		)

		HandleHoldersGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

		bind := handlertest.Bind(t, httpHelper)
		state, ok := bind["holdersState"].(render.HoldersPageState)
		require.True(t, ok)
		assert.True(t, state.CanReadUsersAndGroups)
		assert.False(t, state.CanReadClients)
		assert.NotNil(t, state.UsersAndGroups)
		assert.Nil(t, state.Clients)
	})

	t.Run("API 404 and 403 refusals go through HandleAPIError", func(t *testing.T) {
		t.Run("role 404", func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			httpHelper.On("NotFound", mock.Anything, mock.Anything).Once()

			apiClient := &stubRoleHoldersAPI{
				roleErr: &apiclient.APIError{Code: "NOT_FOUND", StatusCode: http.StatusNotFound},
			}
			req := handlertest.Request(http.MethodGet, "/admin/roles/99/holders",
				jwtWithScope("openid authserver:admin-read"),
				handlertest.WithPathValue("roleId", "99"),
			)

			HandleHoldersGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)
		})

		t.Run("holders 403 insufficient scope redirects to unauthorized", func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)

			apiClient := &stubRoleHoldersAPI{
				roleResp:   roleResp,
				holdersErr: &apiclient.APIError{Code: "INSUFFICIENT_SCOPE", StatusCode: http.StatusForbidden},
			}
			req := handlertest.Request(http.MethodGet, "/admin/roles/4/holders",
				jwtWithScope("openid authserver:admin-read"),
				handlertest.WithPathValue("roleId", "4"),
			)
			rec := httptest.NewRecorder()
			HandleHoldersGet(httpHelper, apiClient).ServeHTTP(rec, req)
			assert.Equal(t, http.StatusFound, rec.Code)
			assert.Contains(t, rec.Header().Get("Location"), "/unauthorized")
		})
	})
}
