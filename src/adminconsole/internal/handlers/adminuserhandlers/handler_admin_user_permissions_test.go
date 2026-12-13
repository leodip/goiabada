package adminuserhandlers

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/pagination"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/core/api"
)

// userPermissionsSaveAPIClient records the request the save hands the API and answers it with err.
type userPermissionsSaveAPIClient struct {
	err  error
	sent *api.UpdateUserPermissionsRequest
}

func (s *userPermissionsSaveAPIClient) UpdateUserPermissions(_ context.Context, _ string, _ int64, request *api.UpdateUserPermissionsRequest) error {
	s.sent = request
	return s.err
}

// The page posts the set as it loaded it beside the set it wants, and the handler hands both to
// the API unchanged: the auth server compares the loaded set with the stored grants and refuses a
// save from an outdated page (#428). The empty and absent rows pin the distinction the API reads:
// [] is a page that loaded no grants and must reach the wire as [], and a body without the field
// must reach it as null, which the API refuses, rather than be defaulted to a set that would pass.
func TestHandlePermissionsPost_SendsTheLoadedList(t *testing.T) {
	testCases := []struct {
		name         string
		body         string
		wantWanted   []int64
		wantExpected []int64
		wantWire     string
	}{
		{
			name:         "the loaded set passes through beside the wanted one",
			body:         `{"assignedPermissionsIds":[4,6],"expectedPermissionIds":[3,4]}`,
			wantWanted:   []int64{4, 6},
			wantExpected: []int64{3, 4},
			wantWire:     `"expectedPermissionIds":[3,4]`,
		},
		{
			name:         "an empty loaded set stays an empty list",
			body:         `{"assignedPermissionsIds":[6],"expectedPermissionIds":[]}`,
			wantWanted:   []int64{6},
			wantExpected: []int64{},
			wantWire:     `"expectedPermissionIds":[]`,
		},
		{
			name:         "an absent loaded set stays absent",
			body:         `{"assignedPermissionsIds":[6]}`,
			wantWanted:   []int64{6},
			wantExpected: nil,
			wantWire:     `"expectedPermissionIds":null`,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			httpHelper := render.New(nil, nil)
			req := handlertest.Request(http.MethodPost, "/admin/users/5/permissions",
				handlertest.WithAccessToken(),
				handlertest.WithPathValue("userId", "5"),
				handlertest.WithBody(bytes.NewBufferString(tc.body)),
			)

			// The API refuses, so the handler returns before the nil session is touched; the
			// request it sent is what is under test.
			stub := &userPermissionsSaveAPIClient{err: &apiclient.APIError{Code: "VALIDATION_ERROR", Message: "refused", StatusCode: http.StatusBadRequest}}
			HandlePermissionsPost(httpHelper, nil, stub, nil, "").ServeHTTP(httptest.NewRecorder(), req)

			require.NotNil(t, stub.sent)
			assert.Equal(t, tc.wantWanted, stub.sent.PermissionIDs)
			assert.Equal(t, tc.wantExpected, stub.sent.ExpectedPermissionIDs)
			wire, err := json.Marshal(stub.sent)
			require.NoError(t, err)
			assert.Contains(t, string(wire), tc.wantWire)
		})
	}
}

// A save from an outdated page reaches the administrator as the API's own sentence and status,
// telling them to reload, rather than the generic error (#428).
func TestHandlePermissionsPost_AConflictReachesTheBrowser(t *testing.T) {
	const sentence = "The list was changed by another save after it was loaded."
	httpHelper := render.New(nil, nil)
	req := handlertest.Request(http.MethodPost, "/admin/users/5/permissions",
		handlertest.WithAccessToken(),
		handlertest.WithPathValue("userId", "5"),
		handlertest.WithBody(bytes.NewBufferString(`{"assignedPermissionsIds":[6],"expectedPermissionIds":[3]}`)),
	)
	rec := httptest.NewRecorder()

	stub := &userPermissionsSaveAPIClient{err: &apiclient.APIError{Code: "CONCURRENT_UPDATE", Message: sentence, StatusCode: http.StatusConflict}}
	HandlePermissionsPost(httpHelper, nil, stub, nil, "").ServeHTTP(rec, req)

	assert.Equal(t, http.StatusConflict, rec.Code)
	var response map[string]string
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &response))
	assert.Equal(t, "CONCURRENT_UPDATE", response["error"])
	assert.Equal(t, sentence, response["error_description"])
}

func TestHandlePermissionsGet_EffectivePermissionsPagingAndClamping(t *testing.T) {
	t.Run("reads effectivePage separately from return page and query and keeps direct grants separate", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_users_permissions.html").Once()

		apiClient := &abilitiesPermissionsAPI{
			user:      api.UserResponse{ID: 5, Email: "ana@example.com", Enabled: true},
			callerCan: api.UserCallerCanResponse{Change: true},
			perms: []api.PermissionResponse{
				{ID: 1, PermissionIdentifier: "refund", Resource: api.ResourceResponse{ResourceIdentifier: "orders-api"}},
			},
			effectiveResp: &api.GetEffectivePermissionsResponse{
				Permissions: []api.EffectivePermissionResponse{
					{
						ID:                   1,
						PermissionIdentifier: "refund",
						ResourceID:           10,
						ResourceIdentifier:   "orders-api",
						Routes: []api.PermissionRouteResponse{
							{Kind: api.PermissionRouteKindDirect},
							{Kind: api.PermissionRouteKindGroupRole, RoleID: 20, RoleIdentifier: "order-manager", GroupID: 30, GroupIdentifier: "fulfilment"},
						},
					},
					{
						ID:                   2,
						PermissionIdentifier: "read",
						ResourceID:           11,
						ResourceIdentifier:   "stock-api",
						Routes: []api.PermissionRouteResponse{
							{Kind: api.PermissionRouteKindGroup, GroupID: 30, GroupIdentifier: "fulfilment"},
						},
					},
				},
				Total: 25,
			},
		}

		req := handlertest.Request(http.MethodGet, "/admin/users/5/permissions?page=3&query=ana&effectivePage=2",
			jwtWithScope("openid authserver:read-users"),
			handlertest.WithPathValue("userId", "5"),
		)

		HandlePermissionsGet(httpHelper, newFlashTestStore(), apiClient).ServeHTTP(httptest.NewRecorder(), req)

		assert.Equal(t, []int{2}, apiClient.effectivePages)
		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, "3", bind["page"])
		assert.Equal(t, "ana", bind["query"])
		assert.Equal(t, "/admin/users/5/permissions?page=3&query=ana", bind["effectivePaginatorLink"])

		effective, ok := bind["effectivePermissions"].(*api.GetEffectivePermissionsResponse)
		require.True(t, ok, "expected effectivePermissions in bind")
		assert.Equal(t, 25, effective.Total)
		assert.Equal(t, 2, effective.Page)
		require.Len(t, effective.Permissions, 2)

		p, ok := bind["effectivePaginator"].(*pagination.Paginator)
		require.True(t, ok, "expected effectivePaginator in bind")
		assert.True(t, p.HasPrevious)
		assert.True(t, p.HasNext)

		// Direct grants stay completely separate from inherited effective permissions.
		granted, ok := bind["granted"].([]grantedPermission)
		require.True(t, ok)
		assert.Equal(t, []grantedPermission{
			{ID: 1, Scope: "orders-api:refund", IsAdministrative: false},
		}, granted)
	})

	t.Run("clamps out-of-range effectivePage and reloads at the last page", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_users_permissions.html").Once()

		apiClient := &abilitiesPermissionsAPI{
			user:      api.UserResponse{ID: 5, Email: "ana@example.com", Enabled: true},
			callerCan: api.UserCallerCanResponse{Change: true},
			effectiveResp: &api.GetEffectivePermissionsResponse{
				Permissions: []api.EffectivePermissionResponse{
					{ID: 2, PermissionIdentifier: "read", ResourceID: 11, ResourceIdentifier: "stock-api", Routes: []api.PermissionRouteResponse{{Kind: api.PermissionRouteKindDirect}}},
				},
				Total: 15, // 2 pages of 10
			},
		}

		req := handlertest.Request(http.MethodGet, "/admin/users/5/permissions?effectivePage=9",
			jwtWithScope("openid authserver:read-users"),
			handlertest.WithPathValue("userId", "5"),
		)

		HandlePermissionsGet(httpHelper, newFlashTestStore(), apiClient).ServeHTTP(httptest.NewRecorder(), req)

		assert.Equal(t, []int{9, 2}, apiClient.effectivePages)
		bind := handlertest.Bind(t, httpHelper)
		effective, ok := bind["effectivePermissions"].(*api.GetEffectivePermissionsResponse)
		require.True(t, ok)
		assert.Equal(t, 2, effective.Page)
	})

	t.Run("classifies effective permissions API errors", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		httpHelper.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).Once()

		apiClient := &abilitiesPermissionsAPI{
			user:         api.UserResponse{ID: 5, Email: "ana@example.com", Enabled: true},
			callerCan:    api.UserCallerCanResponse{Change: true},
			effectiveErr: &apiclient.APIError{Code: "INTERNAL_SERVER_ERROR", Message: "boom", StatusCode: http.StatusInternalServerError},
		}

		req := handlertest.Request(http.MethodGet, "/admin/users/5/permissions",
			jwtWithScope("openid authserver:read-users"),
			handlertest.WithPathValue("userId", "5"),
		)

		HandlePermissionsGet(httpHelper, newFlashTestStore(), apiClient).ServeHTTP(httptest.NewRecorder(), req)
	})
}
