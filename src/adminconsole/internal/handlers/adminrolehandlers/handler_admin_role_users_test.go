package adminrolehandlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/pagination"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
)

// ---- Role Users tab ----

type roleUsersPagingFakeAPI struct {
	role          *api.RoleResponse
	err           error
	total         int
	asked         []int
	userCanChange map[int64]bool
	getUserCalls  int
}

func (f *roleUsersPagingFakeAPI) GetRole(_ context.Context, _ string, roleID int64) (*api.GetRoleResponse, error) {
	if f.err != nil {
		return nil, f.err
	}
	role := api.RoleResponse{ID: roleID, RoleIdentifier: "order-managers", Description: "Manage orders"}
	if f.role != nil {
		role = *f.role
	}
	return &api.GetRoleResponse{Role: role, CallerCan: api.RoleCallerCanResponse{Change: true}}, nil
}

func (f *roleUsersPagingFakeAPI) GetRoleUsers(_ context.Context, _ string, _ int64, page, size int) ([]api.UserResponse, int, error) {
	f.asked = append(f.asked, page)
	return roleUsersOnPage(f.total, page, size), f.total, nil
}

func (f *roleUsersPagingFakeAPI) GetUser(_ context.Context, _ string, userID int64) (*api.GetUserResponse, error) {
	f.getUserCalls++
	change := true
	if f.userCanChange != nil {
		change = f.userCanChange[userID]
	}
	return &api.GetUserResponse{User: api.UserResponse{ID: userID}, CallerCan: api.UserCallerCanResponse{Change: change}}, nil
}

func roleUsersOnPage(total, page, pageSize int) []api.UserResponse {
	start := (page - 1) * pageSize
	if start < 0 || start >= total {
		return nil
	}
	end := start + pageSize
	if end > total {
		end = total
	}
	users := make([]api.UserResponse, 0, end-start)
	for i := start; i < end; i++ {
		users = append(users, api.UserResponse{
			ID:      int64(i + 1),
			Email:   fmt.Sprintf("user%d@example.com", i+1),
			Subject: fmt.Sprintf("sub-%d", i+1),
		})
	}
	return users
}

func currentPaginatorPage(t *testing.T, p *pagination.Paginator) int {
	t.Helper()
	current := 0
	for _, page := range p.Pages {
		if page.IsCurrent {
			require.Equal(t, 0, current, "the bar highlights more than one page")
			require.NotEqual(t, -1, page.Num, "the bar highlights an ellipsis")
			current = page.Num
		}
	}
	require.NotZero(t, current, "the bar highlights nothing")
	return current
}

func TestHandleUsersGet_PagesAndClamps(t *testing.T) {
	const pageSize = 10

	testCases := []struct {
		name      string
		raw       string
		total     int
		wantPage  int
		wantAsked []int
	}{
		{"a word", "abc", 25, 1, []int{1}},
		{"zero", "0", 25, 1, []int{1}},
		{"negative", "-5", 25, 1, []int{1}},
		{"past largest int", "9223372036854775808", 25, 1, []int{1}},
		{"absent", "", 25, 1, []int{1}},
		{"middle page", "2", 25, 2, []int{2}},
		{"last page", "3", 25, 3, []int{3}},
		{"past end clamps", "99", 25, 3, []int{99, 3}},
		{"empty list clamps to page 1", "5", 0, 1, []int{5, 1}},
		{"largest int clamps", "9223372036854775807", 25, 3, nil},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_users.html").Once()

			target := "/admin/roles/4/users"
			if tc.raw != "" {
				target += "?page=" + tc.raw
			}
			req := handlertest.Request(http.MethodGet, target,
				handlertest.WithAccessToken(), handlertest.WithPathValue("roleId", "4"))

			apiClient := &roleUsersPagingFakeAPI{total: tc.total}
			HandleUsersGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

			if tc.wantAsked != nil {
				assert.Equal(t, tc.wantAsked, apiClient.asked)
			}
			require.NotEmpty(t, apiClient.asked)
			require.LessOrEqual(t, len(apiClient.asked), 2)

			bind := handlertest.Bind(t, httpHelper)
			assert.Equal(t, int64(4), bind["roleId"])
			assert.Equal(t, "order-managers", bind["roleIdentifier"])

			result, ok := bind["pageResult"].(UsersPageResult)
			require.True(t, ok, "pageResult")
			assert.Equal(t, tc.wantPage, result.Page)
			assert.Equal(t, pageSize, result.PageSize)
			assert.Equal(t, tc.total, result.Total)
			assert.Equal(t, roleUsersOnPage(tc.total, tc.wantPage, pageSize), result.Users)

			paginator, ok := bind["paginator"].(*pagination.Paginator)
			require.True(t, ok, "paginator")
			assert.Equal(t, tc.wantPage, currentPaginatorPage(t, paginator))
		})
	}
}

func TestHandleUsersGet_NotFoundOnMissingOrInvalidRole(t *testing.T) {
	t.Run("invalid roleId", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		rec := httptest.NewRecorder()
		req := handlertest.Request(http.MethodGet, "/admin/roles/nope/users",
			handlertest.WithAccessToken(), handlertest.WithPathValue("roleId", "nope"))
		httpHelper.EXPECT().NotFound(rec, req).Once()

		HandleUsersGet(httpHelper, &roleUsersPagingFakeAPI{}).ServeHTTP(rec, req)
	})

	t.Run("API 404 renders NotFound", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		rec := httptest.NewRecorder()
		req := handlertest.Request(http.MethodGet, "/admin/roles/99/users",
			handlertest.WithAccessToken(), handlertest.WithPathValue("roleId", "99"))
		httpHelper.EXPECT().NotFound(rec, req).Once()

		HandleUsersGet(httpHelper, &roleUsersPagingFakeAPI{
			err: &apiclient.APIError{Code: "NOT_FOUND", Message: "Role not found", StatusCode: http.StatusNotFound},
		}).ServeHTTP(rec, req)
	})
}

// ---- Remove user from role ----

type roleUsersRemoveFakeAPI struct {
	calls          int
	roleID, userID int64
	err            error
}

func (f *roleUsersRemoveFakeAPI) RemoveRoleUser(_ context.Context, _ string, roleID, userID int64) error {
	f.calls++
	f.roleID, f.userID = roleID, userID
	return f.err
}

func TestHandleUsersRemovePost_RemovesNamedUserAndForwardsRefusals(t *testing.T) {
	t.Run("calls single-holder delete with roleId and userId from path", func(t *testing.T) {
		apiClient := &roleUsersRemoveFakeAPI{}
		req := handlertest.Request(http.MethodPost, "/admin/roles/5/users/remove/42",
			handlertest.WithAccessToken(),
			handlertest.WithPathValue("roleId", "5"),
			handlertest.WithPathValue("userId", "42"),
		)
		rec := httptest.NewRecorder()

		HandleUsersRemovePost(render.New(fstest.MapFS{}, nil), apiClient, nil, "").ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, 1, apiClient.calls)
		assert.Equal(t, int64(5), apiClient.roleID)
		assert.Equal(t, int64(42), apiClient.userID)
		assert.JSONEq(t, `{"Success":true}`, rec.Body.String())
	})

	t.Run("forwards not-holder refusal", func(t *testing.T) {
		apiClient := &roleUsersRemoveFakeAPI{
			err: &apiclient.APIError{
				Code:       i18n.ErrCodeRoleUserNotHolder,
				Message:    "User does not hold this role.",
				StatusCode: http.StatusBadRequest,
			},
		}
		req := handlertest.Request(http.MethodPost, "/admin/roles/5/users/remove/42",
			handlertest.WithAccessToken(),
			handlertest.WithPathValue("roleId", "5"),
			handlertest.WithPathValue("userId", "42"),
		)
		rec := httptest.NewRecorder()

		HandleUsersRemovePost(render.New(fstest.MapFS{}, nil), apiClient, nil, "").ServeHTTP(rec, req)

		require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
		var body map[string]interface{}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
		assert.Equal(t, i18n.ErrCodeRoleUserNotHolder, body["error"])
		assert.Equal(t, "User does not hold this role.", body["error_description"])
	})

	t.Run("forwards LAST_ADMINISTRATOR refusal", func(t *testing.T) {
		apiClient := &roleUsersRemoveFakeAPI{
			err: &apiclient.APIError{
				Code:       "LAST_ADMINISTRATOR",
				Message:    "Cannot remove last administrator.",
				StatusCode: http.StatusConflict,
			},
		}
		req := handlertest.Request(http.MethodPost, "/admin/roles/5/users/remove/42",
			handlertest.WithAccessToken(),
			handlertest.WithPathValue("roleId", "5"),
			handlertest.WithPathValue("userId", "42"),
		)
		rec := httptest.NewRecorder()

		HandleUsersRemovePost(render.New(fstest.MapFS{}, nil), apiClient, nil, "").ServeHTTP(rec, req)

		require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
		var body map[string]interface{}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
		assert.Equal(t, "LAST_ADMINISTRATOR", body["error"])
		assert.Equal(t, "Cannot remove last administrator.", body["error_description"])
	})

	t.Run("invalid ids return JSON 404 without calling API", func(t *testing.T) {
		apiClient := &roleUsersRemoveFakeAPI{}
		req := handlertest.Request(http.MethodPost, "/admin/roles/5/users/remove/bad",
			handlertest.WithAccessToken(),
			handlertest.WithPathValue("roleId", "5"),
			handlertest.WithPathValue("userId", "bad"),
		)
		rec := httptest.NewRecorder()

		HandleUsersRemovePost(render.New(fstest.MapFS{}, nil), apiClient, nil, "").ServeHTTP(rec, req)

		require.Equal(t, http.StatusNotFound, rec.Code)
		assert.Equal(t, 0, apiClient.calls)
	})
}

// ---- Add users page, search and single-user add ----

type roleUsersAddFakeAPI struct {
	role            *api.RoleResponse
	getRoleErr      error
	searchUsers     []api.UserResponse
	searchErr       error
	searchCalls     int
	gotQuery        string
	gotPage         int
	gotPageSize     int
	userRoles       map[int64][]api.RoleResponse
	userRolesErr    error
	userRolesReadID []int64
	userCanChange   map[int64]bool
	addCalls        int
	addRoleID       int64
	addUserID       int64
	addErr          error
}

func (f *roleUsersAddFakeAPI) GetRole(_ context.Context, _ string, roleID int64) (*api.GetRoleResponse, error) {
	role, err := f.GetRoleByID(context.Background(), "", roleID)
	if err != nil || role == nil {
		return nil, err
	}
	return &api.GetRoleResponse{Role: *role, CallerCan: api.RoleCallerCanResponse{Change: true}}, nil
}

func (f *roleUsersAddFakeAPI) GetRoleByID(_ context.Context, _ string, roleID int64) (*api.RoleResponse, error) {
	if f.getRoleErr != nil {
		return nil, f.getRoleErr
	}
	if f.role != nil {
		return f.role, nil
	}
	return &api.RoleResponse{ID: roleID, RoleIdentifier: "order-managers", Description: "Manage orders"}, nil
}

func (f *roleUsersAddFakeAPI) SearchUsersPaginated(_ context.Context, _ string, query string, page, pageSize int) ([]api.UserResponse, int, error) {
	f.searchCalls++
	f.gotQuery = query
	f.gotPage = page
	f.gotPageSize = pageSize
	if f.searchErr != nil {
		return nil, 0, f.searchErr
	}
	return f.searchUsers, len(f.searchUsers), nil
}

func (f *roleUsersAddFakeAPI) GetUserRoles(_ context.Context, _ string, userID int64) (*api.UserResponse, []api.RoleResponse, error) {
	f.userRolesReadID = append(f.userRolesReadID, userID)
	if f.userRolesErr != nil {
		return nil, nil, f.userRolesErr
	}
	return &api.UserResponse{ID: userID}, f.userRoles[userID], nil
}

func (f *roleUsersAddFakeAPI) GetUser(_ context.Context, _ string, userID int64) (*api.GetUserResponse, error) {
	change := true
	if f.userCanChange != nil {
		change = f.userCanChange[userID]
	}
	return &api.GetUserResponse{User: api.UserResponse{ID: userID}, CallerCan: api.UserCallerCanResponse{Change: change}}, nil
}

func (f *roleUsersAddFakeAPI) AddRoleUser(_ context.Context, _ string, roleID, userID int64) error {
	f.addCalls++
	f.addRoleID, f.addUserID = roleID, userID
	return f.addErr
}

func TestHandleUsersAddGet_RendersAddPage(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_users_add.html").Once()

	req := handlertest.Request(http.MethodGet, "/admin/roles/4/users/add",
		handlertest.WithAccessToken(), handlertest.WithPathValue("roleId", "4"))

	HandleUsersAddGet(httpHelper, &roleUsersAddFakeAPI{}).ServeHTTP(httptest.NewRecorder(), req)

	bind := handlertest.Bind(t, httpHelper)
	assert.Equal(t, int64(4), bind["roleId"])
	assert.Equal(t, "order-managers", bind["roleIdentifier"])
	assert.Equal(t, "Manage orders", bind["description"])
}

func TestHandleUsersSearchGet_MarksDirectHoldersAndCapsRoleReadsAt15(t *testing.T) {
	t.Run("marks direct holders and sends the keys user-search.js reads", func(t *testing.T) {
		apiClient := &roleUsersAddFakeAPI{
			searchUsers: []api.UserResponse{
				{
					ID: 7, Subject: "5e0b1c9a-sub", Username: "ana", Email: "ana@example.com",
					GivenName: "Ana", MiddleName: "Maria", FamilyName: "Silva",
				},
				{
					ID: 8, Subject: "9c1d2e3f-sub", Username: "yamada", Email: "yamada@example.com",
					GivenName: "太郎", FamilyName: "山田",
				},
			},
			userRoles: map[int64][]api.RoleResponse{
				7: {{ID: 1, RoleIdentifier: "other"}, {ID: 4, RoleIdentifier: "order-managers"}},
				8: {{ID: 1, RoleIdentifier: "other"}},
			},
		}

		req := handlertest.Request(http.MethodGet, "/admin/roles/4/users/search?query=a",
			handlertest.WithAccessToken(), handlertest.WithPathValue("roleId", "4"))
		rec := httptest.NewRecorder()

		HandleUsersSearchGet(render.New(fstest.MapFS{}, nil), apiClient).ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, 1, apiClient.searchCalls)
		assert.Equal(t, "a", apiClient.gotQuery)
		assert.Equal(t, 1, apiClient.gotPage)
		assert.Equal(t, 15, apiClient.gotPageSize)
		assert.Equal(t, []int64{7, 8}, apiClient.userRolesReadID, "exactly one role read per found user")

		const wantJSON = `{"Users":[{"Id":7,"Subject":"5e0b1c9a-sub","Username":"ana","Email":"ana@example.com","GivenName":"Ana","MiddleName":"Maria","FamilyName":"Silva","FullName":"Ana Maria Silva","HoldsRole":true,"CanChange":false},{"Id":8,"Subject":"9c1d2e3f-sub","Username":"yamada","Email":"yamada@example.com","GivenName":"太郎","MiddleName":"","FamilyName":"山田","FullName":"山田太郎","HoldsRole":false,"CanChange":true}]}` + "\n"
		assert.Equal(t, wantJSON, rec.Body.String())
	})

	t.Run("caps role reads at 15 even when search returns more", func(t *testing.T) {
		many := make([]api.UserResponse, 20)
		for i := range many {
			many[i] = api.UserResponse{ID: int64(i + 1), Email: fmt.Sprintf("u%d@example.com", i+1)}
		}
		apiClient := &roleUsersAddFakeAPI{
			searchUsers: many,
			userRoles:   map[int64][]api.RoleResponse{15: {{ID: 4}}},
		}

		req := handlertest.Request(http.MethodGet, "/admin/roles/4/users/search?query=u",
			handlertest.WithAccessToken(), handlertest.WithPathValue("roleId", "4"))
		rec := httptest.NewRecorder()

		HandleUsersSearchGet(render.New(fstest.MapFS{}, nil), apiClient).ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)
		assert.Len(t, apiClient.userRolesReadID, 15, "at most 15 user role reads per search")

		var got UserSearchResult
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
		require.Len(t, got.Users, 15)
		assert.True(t, got.Users[14].HoldsRole)
		assert.False(t, got.Users[0].HoldsRole)
	})

	t.Run("blank query returns empty result without searching", func(t *testing.T) {
		apiClient := &roleUsersAddFakeAPI{}
		req := handlertest.Request(http.MethodGet, "/admin/roles/4/users/search?query=%20%20",
			handlertest.WithAccessToken(), handlertest.WithPathValue("roleId", "4"))
		rec := httptest.NewRecorder()

		HandleUsersSearchGet(render.New(fstest.MapFS{}, nil), apiClient).ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, 0, apiClient.searchCalls)
		assert.Empty(t, apiClient.userRolesReadID)
	})

	t.Run("forwards API error when reading a user's roles fails", func(t *testing.T) {
		apiClient := &roleUsersAddFakeAPI{
			searchUsers:  []api.UserResponse{{ID: 7, Email: "ana@example.com"}},
			userRolesErr: &apiclient.APIError{Code: "TOO_MANY_REQUESTS", Message: "Slow down", StatusCode: http.StatusTooManyRequests},
		}
		req := handlertest.Request(http.MethodGet, "/admin/roles/4/users/search?query=ana",
			handlertest.WithAccessToken(), handlertest.WithPathValue("roleId", "4"))
		rec := httptest.NewRecorder()

		HandleUsersSearchGet(render.New(fstest.MapFS{}, nil), apiClient).ServeHTTP(rec, req)

		assert.Equal(t, http.StatusTooManyRequests, rec.Code)
	})

	t.Run("marks ordinary user changeable and protected user non-changeable for grant-permissions", func(t *testing.T) {
		apiClient := &roleUsersAddFakeAPI{
			searchUsers: []api.UserResponse{
				{ID: 7, Email: "ordinary@example.com"},
				{ID: 8, Email: "admin@example.com"},
			},
			userCanChange: map[int64]bool{7: true, 8: false},
		}
		req := handlertest.Request(http.MethodGet, "/admin/roles/4/users/search?query=example",
			jwtWithScope("openid authserver:grant-permissions authserver:read-users"),
			handlertest.WithPathValue("roleId", "4"))
		rec := httptest.NewRecorder()

		HandleUsersSearchGet(render.New(fstest.MapFS{}, nil), apiClient).ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)
		var got UserSearchResult
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
		require.Len(t, got.Users, 2)
		assert.True(t, got.Users[0].CanChange)
		assert.False(t, got.Users[1].CanChange)
	})
}

func TestHandleUsersGet_UsesHolderCallerCanForNonFullAdmin(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_users.html").Once()

	apiClient := &roleUsersPagingFakeAPI{
		total:         2,
		userCanChange: map[int64]bool{1: true, 2: false},
	}
	req := handlertest.Request(http.MethodGet, "/admin/roles/4/users",
		jwtWithScope("openid authserver:grant-permissions authserver:read-users"),
		handlertest.WithPathValue("roleId", "4"))

	HandleUsersGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

	assert.Equal(t, 2, apiClient.getUserCalls)
	got := handlertest.Bind(t, httpHelper)["holderCanChange"].(map[int64]bool)
	assert.True(t, got[1])
	assert.False(t, got[2])
}

func TestUserResult_EveryFieldDeclaresItsKey(t *testing.T) {
	structType := reflect.TypeOf(UserResult{})
	tags := make([]string, 0, structType.NumField())
	for i := range structType.NumField() {
		field := structType.Field(i)
		tag, ok := field.Tag.Lookup("json")
		assert.True(t, ok, "%s.%s declares no json tag", structType.Name(), field.Name)
		tags = append(tags, tag)
	}
	assert.Equal(t,
		[]string{"Id", "Subject", "Username", "Email", "GivenName", "MiddleName", "FamilyName", "FullName", "HoldsRole", "CanChange"},
		tags)
}

func TestHandleUsersAddPost_AddsOneUserAndForwardsAlreadyHolds(t *testing.T) {
	t.Run("calls single-holder POST with path roleId and query userId", func(t *testing.T) {
		apiClient := &roleUsersAddFakeAPI{}
		req := handlertest.Request(http.MethodPost, "/admin/roles/4/users/add?userId=42",
			handlertest.WithAccessToken(), handlertest.WithPathValue("roleId", "4"))
		rec := httptest.NewRecorder()

		HandleUsersAddPost(render.New(fstest.MapFS{}, nil), apiClient, nil, "").ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, 1, apiClient.addCalls)
		assert.Equal(t, int64(4), apiClient.addRoleID)
		assert.Equal(t, int64(42), apiClient.addUserID)
		assert.JSONEq(t, `{"Success":true}`, rec.Body.String())
	})

	t.Run("forwards already-holds refusal", func(t *testing.T) {
		apiClient := &roleUsersAddFakeAPI{
			addErr: &apiclient.APIError{
				Code:       i18n.ErrCodeRoleUserAlreadyHolds,
				Message:    "User already holds this role.",
				StatusCode: http.StatusBadRequest,
			},
		}
		req := handlertest.Request(http.MethodPost, "/admin/roles/4/users/add?userId=42",
			handlertest.WithAccessToken(), handlertest.WithPathValue("roleId", "4"))
		rec := httptest.NewRecorder()

		HandleUsersAddPost(render.New(fstest.MapFS{}, nil), apiClient, nil, "").ServeHTTP(rec, req)

		require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
		var body map[string]interface{}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
		assert.Equal(t, i18n.ErrCodeRoleUserAlreadyHolds, body["error"])
		assert.Equal(t, "User already holds this role.", body["error_description"])
	})

	t.Run("missing or invalid userId returns JSON 404 without calling API", func(t *testing.T) {
		apiClient := &roleUsersAddFakeAPI{}
		req := handlertest.Request(http.MethodPost, "/admin/roles/4/users/add",
			handlertest.WithAccessToken(), handlertest.WithPathValue("roleId", "4"))
		rec := httptest.NewRecorder()

		HandleUsersAddPost(render.New(fstest.MapFS{}, nil), apiClient, nil, "").ServeHTTP(rec, req)

		require.Equal(t, http.StatusNotFound, rec.Code)
		assert.Equal(t, 0, apiClient.addCalls)
	})
}
