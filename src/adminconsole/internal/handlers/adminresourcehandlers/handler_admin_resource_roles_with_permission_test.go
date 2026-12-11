package adminresourcehandlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/pagination"
	"github.com/leodip/goiabada/core/api"
)

type fakeResourceRolesWithPermissionAPI struct {
	resource      *api.ResourceResponse
	resourceErr   error
	permissions   []api.PermissionResponse
	permErr       error
	roles         []api.RoleResponse
	total         int
	rolesErr      error
	askedPermID   int64
	askedPages    []int
	askedPageSize int
}

func (f *fakeResourceRolesWithPermissionAPI) GetResourceByID(_ context.Context, _ string, _ int64) (*api.ResourceResponse, error) {
	if f.resourceErr != nil {
		return nil, f.resourceErr
	}
	return f.resource, nil
}

func (f *fakeResourceRolesWithPermissionAPI) GetPermissionsByResource(_ context.Context, _ string, _ int64) ([]api.ResourcePermissionResponse, error) {
	if f.permErr != nil {
		return nil, f.permErr
	}
	out := make([]api.ResourcePermissionResponse, len(f.permissions))
	for i, p := range f.permissions {
		out[i] = api.ResourcePermissionResponse{PermissionResponse: p}
	}
	return out, nil
}

func (f *fakeResourceRolesWithPermissionAPI) GetRolesByPermission(_ context.Context, _ string, permissionID int64, page, size int) ([]api.RoleResponse, int, error) {
	f.askedPermID = permissionID
	f.askedPages = append(f.askedPages, page)
	f.askedPageSize = size
	if f.rolesErr != nil {
		return nil, 0, f.rolesErr
	}
	if f.roles != nil {
		return f.roles, f.total, nil
	}
	start, end, ok := window(f.total, page, size)
	if !ok {
		return nil, f.total, nil
	}
	roles := make([]api.RoleResponse, 0, end-start)
	for i := start; i < end; i++ {
		roles = append(roles, api.RoleResponse{
			ID:             int64(i + 1),
			RoleIdentifier: "role-" + strconv.Itoa(i+1),
		})
	}
	return roles, f.total, nil
}

func TestHandleRolesWithPermissionGet_ListsRolesForDefaultAndChosenPermission(t *testing.T) {
	resource := &api.ResourceResponse{
		ID:                    7,
		ResourceIdentifier:    "billing",
		Description:           "Billing API",
		IsSystemLevelResource: false,
	}
	perms := []api.PermissionResponse{
		{ID: 10, PermissionIdentifier: "read", Description: "Read invoices"},
		{ID: 11, PermissionIdentifier: "write", Description: "Write invoices"},
	}
	roles := []api.RoleResponse{
		{ID: 3, RoleIdentifier: "billing-editors", Description: "Can edit invoices"},
		{ID: 4, RoleIdentifier: "auditors", Description: "Can view invoices"},
	}

	t.Run("defaults to first permission when query omits permission", func(t *testing.T) {
		apiClient := &fakeResourceRolesWithPermissionAPI{
			resource:    resource,
			permissions: perms,
			roles:       roles,
			total:       2,
		}
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_resources_roles_with_permission.html")

		req := handlertest.Request(http.MethodGet, "/admin/resources/7/roles-with-permission",
			handlertest.WithAccessToken(), handlertest.WithPathValue("resourceId", "7"))
		HandleRolesWithPermissionGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

		assert.Equal(t, int64(10), apiClient.askedPermID)
		assert.Equal(t, []int{1}, apiClient.askedPages)
		assert.Equal(t, 10, apiClient.askedPageSize)

		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, int64(7), bind["resourceId"])
		assert.Equal(t, "billing", bind["resourceIdentifier"])
		assert.Equal(t, "Billing API", bind["description"])
		assert.Equal(t, false, bind["isSystemLevelResource"])
		assert.Equal(t, int64(10), bind["selectedPermission"])
		assert.Equal(t, "read", bind["selectedPermissionIdentifier"])

		pageResult, ok := bind["pageResult"].(RolesWithPermissionPageResult)
		require.True(t, ok)
		assert.Equal(t, RolesWithPermissionPageResult{Page: 1, PageSize: 10, Total: 2, Roles: roles}, pageResult)
	})

	t.Run("uses chosen permission belonging to the resource", func(t *testing.T) {
		apiClient := &fakeResourceRolesWithPermissionAPI{
			resource:    resource,
			permissions: perms,
			roles:       roles[:1],
			total:       1,
		}
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_resources_roles_with_permission.html")

		req := handlertest.Request(http.MethodGet, "/admin/resources/7/roles-with-permission?permission=11",
			handlertest.WithAccessToken(), handlertest.WithPathValue("resourceId", "7"))
		HandleRolesWithPermissionGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

		assert.Equal(t, int64(11), apiClient.askedPermID)
		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, int64(11), bind["selectedPermission"])
		assert.Equal(t, "write", bind["selectedPermissionIdentifier"])
		pageResult, ok := bind["pageResult"].(RolesWithPermissionPageResult)
		require.True(t, ok)
		assert.Equal(t, roles[:1], pageResult.Roles)
	})
}

func TestHandleRolesWithPermissionGet_NotFoundForForeignOrInvalidPermission(t *testing.T) {
	resource := &api.ResourceResponse{ID: 7, ResourceIdentifier: "billing"}
	perms := []api.PermissionResponse{
		{ID: 10, PermissionIdentifier: "read"},
		{ID: 11, PermissionIdentifier: "write"},
	}

	testCases := []struct {
		name        string
		resourceID  string
		resource    *api.ResourceResponse
		permissions []api.PermissionResponse
		target      string
	}{
		{"permission of another resource", "7", resource, perms, "/admin/resources/7/roles-with-permission?permission=999"},
		{"non-numeric permission", "7", resource, perms, "/admin/resources/7/roles-with-permission?permission=abc"},
		{"zero permission when resource has permissions", "7", resource, perms, "/admin/resources/7/roles-with-permission?permission=0"},
		{"negative permission", "7", resource, perms, "/admin/resources/7/roles-with-permission?permission=-1"},
		{"permission asked on resource with no permissions", "7", resource, nil, "/admin/resources/7/roles-with-permission?permission=10"},
		{"non-numeric resourceId", "abc", resource, perms, "/admin/resources/abc/roles-with-permission"},
		{"nil resource from API", "7", nil, perms, "/admin/resources/7/roles-with-permission"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			apiClient := &fakeResourceRolesWithPermissionAPI{
				resource:    tc.resource,
				permissions: tc.permissions,
			}
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			httpHelper.On("NotFound", mock.Anything, mock.Anything).Return().Once()

			req := handlertest.Request(http.MethodGet, tc.target,
				handlertest.WithAccessToken(), handlertest.WithPathValue("resourceId", tc.resourceID))
			HandleRolesWithPermissionGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

			assert.Empty(t, apiClient.askedPages, "GetRolesByPermission must not be called")
			httpHelper.AssertExpectations(t)
		})
	}
}

func TestHandleRolesWithPermissionGet_PageQueryParameter(t *testing.T) {
	const pageSize = 10

	testCases := []struct {
		name          string
		raw           string
		noPermissions bool
		total         int
		wantPage      int
		wantAsked     []int
		why           string
	}{
		{"a word", "abc", false, 25, 1, []int{1}, "unparseable is page 1, not 500"},
		{"zero", "0", false, 25, 1, []int{1}, "zero is page 1, not 500"},
		{"negative", "-5", false, 25, 1, []int{1}, "negative is page 1, not 500"},
		{"past the largest int", "9223372036854775808", false, 25, 1, []int{1}, "out of range is page 1, not 500"},

		{"absent", "", false, 25, 1, []int{1}, "no parameter is page 1"},
		{"a middle page", "2", false, 25, 2, []int{2}, "asked once, no second query"},
		{"the last page", "3", false, 25, 3, []int{3}, "asked once"},
		{"one past the last", "4", false, 25, 3, []int{4, 3}, "clamped to the last page"},
		{"far past the last", "99", false, 25, 3, []int{99, 3}, "clamped to the last page"},
		{"no role contains the permission", "5", false, 0, 1, []int{5, 1}, "an empty list still has a page 1"},
		{"the largest int", "9223372036854775807", false, 25, 3, nil, "bounded, then clamped"},

		{"no permissions", "", true, 0, 1, []int{}, "nothing to list"},
		{"no permissions, a page", "4", true, 0, 1, []int{}, "still the lone page 1"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			apiClient := &fakeResourceRolesWithPermissionAPI{
				resource: &api.ResourceResponse{ID: 7, ResourceIdentifier: "some-resource"},
				total:    tc.total,
			}
			if !tc.noPermissions {
				apiClient.permissions = aPermission()
			}

			httpHelper := newHelper(t)
			handler := HandleRolesWithPermissionGet(httpHelper, apiClient)
			bind := renderPermissionPage(t, handler, "roles-with-permission", tc.raw, httpHelper)

			assertAsked(t, tc.wantAsked, apiClient.askedPages, tc.why)
			for i, page := range apiClient.askedPages {
				assert.GreaterOrEqual(t, page, 1, "call %d asked for page %d", i, page)
				assert.GreaterOrEqual(t, (page-1)*pageSize, 0,
					"call %d asked for page %d, whose offset wrapped", i, page)
			}

			result, ok := bind["pageResult"].(RolesWithPermissionPageResult)
			require.True(t, ok, "pageResult")
			assert.Equal(t, tc.wantPage, result.Page, "pageResult.Page: %s", tc.why)
			assert.Equal(t, tc.total, result.Total, "pageResult.Total")

			paginator, ok := bind["paginator"].(*pagination.Paginator)
			require.True(t, ok, "paginator")
			assert.Equal(t, tc.wantPage, currentPage(t, paginator),
				"the bar highlights a different page than the rows came from: %s", tc.why)

			if tc.total > 0 {
				require.NotEmpty(t, result.Roles, "page %d rendered no rows at all", tc.wantPage)
				assert.Equal(t, int64((tc.wantPage-1)*pageSize+1), result.Roles[0].ID,
					"the first row is not the first of page %d", tc.wantPage)
			} else {
				assert.Empty(t, result.Roles)
			}
		})
	}
}

func TestHandleRolesWithPermissionGet_APIErrorsGoThroughClassifier(t *testing.T) {
	t.Run("not found from GetRolesByPermission answers 404", func(t *testing.T) {
		apiClient := &fakeResourceRolesWithPermissionAPI{
			resource:    &api.ResourceResponse{ID: 7, ResourceIdentifier: "billing"},
			permissions: aPermission(),
			rolesErr:    &apiclient.APIError{StatusCode: http.StatusNotFound, Code: "NOT_FOUND", Message: "Permission not found"},
		}
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		httpHelper.On("NotFound", mock.Anything, mock.Anything).Return().Once()

		req := handlertest.Request(http.MethodGet, "/admin/resources/7/roles-with-permission",
			handlertest.WithAccessToken(), handlertest.WithPathValue("resourceId", "7"))
		HandleRolesWithPermissionGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

		httpHelper.AssertExpectations(t)
	})

	t.Run("server error from GetRolesByPermission answers 500", func(t *testing.T) {
		apiErr := &apiclient.APIError{StatusCode: http.StatusInternalServerError, Code: "INTERNAL_ERROR", Message: "boom"}
		apiClient := &fakeResourceRolesWithPermissionAPI{
			resource:    &api.ResourceResponse{ID: 7, ResourceIdentifier: "billing"},
			permissions: aPermission(),
			rolesErr:    apiErr,
		}
		httpHelper := handlersmocks.NewHTTPHelper(t)
		httpHelper.On("InternalServerError", mock.Anything, mock.Anything, mock.MatchedBy(func(err error) bool {
			return err != nil && strings.Contains(err.Error(), "boom")
		})).Return().Once()

		req := handlertest.Request(http.MethodGet, "/admin/resources/7/roles-with-permission",
			handlertest.WithAccessToken(), handlertest.WithPathValue("resourceId", "7"))
		HandleRolesWithPermissionGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

		httpHelper.AssertExpectations(t)
	})
}
