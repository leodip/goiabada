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

// ---- Role Groups tab ----

type roleGroupsPagingFakeAPI struct {
	role           *api.RoleResponse
	err            error
	total          int
	asked          []int
	groupCanChange map[int64]bool
	groupCallerCan map[int64]api.GroupCallerCanResponse
	getGroupCalls  int
}

func (f *roleGroupsPagingFakeAPI) GetRole(_ context.Context, _ string, roleID int64) (*api.GetRoleResponse, error) {
	if f.err != nil {
		return nil, f.err
	}
	role := api.RoleResponse{ID: roleID, RoleIdentifier: "order-managers", Description: "Manage orders"}
	if f.role != nil {
		role = *f.role
	}
	return &api.GetRoleResponse{Role: role, CallerCan: api.RoleCallerCanResponse{Change: true}}, nil
}

func (f *roleGroupsPagingFakeAPI) GetRoleGroups(_ context.Context, _ string, _ int64, page, size int) ([]api.GroupResponse, int, error) {
	f.asked = append(f.asked, page)
	return roleGroupsOnPage(f.total, page, size), f.total, nil
}

func (f *roleGroupsPagingFakeAPI) GetGroup(_ context.Context, _ string, groupID int64) (*api.GetGroupResponse, error) {
	f.getGroupCalls++
	if f.groupCallerCan != nil {
		if cc, ok := f.groupCallerCan[groupID]; ok {
			return &api.GetGroupResponse{Group: api.GroupResponse{ID: groupID}, CallerCan: cc}, nil
		}
	}
	change := true
	if f.groupCanChange != nil {
		change = f.groupCanChange[groupID]
	}
	return &api.GetGroupResponse{Group: api.GroupResponse{ID: groupID}, CallerCan: api.GroupCallerCanResponse{Change: change, ChangeHoldings: change}}, nil
}

func roleGroupsOnPage(total, page, pageSize int) []api.GroupResponse {
	start := (page - 1) * pageSize
	if start < 0 || start >= total {
		return nil
	}
	end := start + pageSize
	if end > total {
		end = total
	}
	groups := make([]api.GroupResponse, 0, end-start)
	for i := start; i < end; i++ {
		groups = append(groups, api.GroupResponse{
			ID:              int64(i + 1),
			GroupIdentifier: fmt.Sprintf("group-%d", i+1),
			Description:     fmt.Sprintf("Group %d", i+1),
			MemberCount:     i + 2,
		})
	}
	return groups
}

func TestHandleGroupsGet_PagesAndClamps(t *testing.T) {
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
		{"absent", "", 25, 1, []int{1}},
		{"middle page", "2", 25, 2, []int{2}},
		{"last page", "3", 25, 3, []int{3}},
		{"past end clamps", "99", 25, 3, []int{99, 3}},
		{"empty list clamps to page 1", "5", 0, 1, []int{5, 1}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_groups.html").Once()

			target := "/admin/roles/4/groups"
			if tc.raw != "" {
				target += "?page=" + tc.raw
			}
			req := handlertest.Request(http.MethodGet, target,
				handlertest.WithAccessToken(), handlertest.WithPathValue("roleId", "4"))

			apiClient := &roleGroupsPagingFakeAPI{total: tc.total}
			HandleGroupsGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

			assert.Equal(t, tc.wantAsked, apiClient.asked)

			bind := handlertest.Bind(t, httpHelper)
			assert.Equal(t, int64(4), bind["roleId"])
			assert.Equal(t, "order-managers", bind["roleIdentifier"])

			result, ok := bind["pageResult"].(GroupsPageResult)
			require.True(t, ok, "pageResult")
			assert.Equal(t, tc.wantPage, result.Page)
			assert.Equal(t, pageSize, result.PageSize)
			assert.Equal(t, tc.total, result.Total)
			assert.Equal(t, roleGroupsOnPage(tc.total, tc.wantPage, pageSize), result.Groups)

			paginator, ok := bind["paginator"].(*pagination.Paginator)
			require.True(t, ok, "paginator")
			assert.Equal(t, tc.wantPage, currentPaginatorPage(t, paginator))
		})
	}
}

func TestHandleGroupsGet_NotFoundOnMissingOrInvalidRole(t *testing.T) {
	t.Run("invalid roleId", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		rec := httptest.NewRecorder()
		req := handlertest.Request(http.MethodGet, "/admin/roles/nope/groups",
			handlertest.WithAccessToken(), handlertest.WithPathValue("roleId", "nope"))
		httpHelper.EXPECT().NotFound(rec, req).Once()

		HandleGroupsGet(httpHelper, &roleGroupsPagingFakeAPI{}).ServeHTTP(rec, req)
	})

	t.Run("API 404 renders NotFound", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		rec := httptest.NewRecorder()
		req := handlertest.Request(http.MethodGet, "/admin/roles/99/groups",
			handlertest.WithAccessToken(), handlertest.WithPathValue("roleId", "99"))
		httpHelper.EXPECT().NotFound(rec, req).Once()

		HandleGroupsGet(httpHelper, &roleGroupsPagingFakeAPI{
			err: &apiclient.APIError{Code: "NOT_FOUND", Message: "Role not found", StatusCode: http.StatusNotFound},
		}).ServeHTTP(rec, req)
	})
}

// ---- Remove group from role ----

type roleGroupsRemoveFakeAPI struct {
	calls           int
	roleID, groupID int64
	err             error
}

func (f *roleGroupsRemoveFakeAPI) RemoveRoleGroup(_ context.Context, _ string, roleID, groupID int64) error {
	f.calls++
	f.roleID, f.groupID = roleID, groupID
	return f.err
}

func TestHandleGroupsRemovePost_RemovesNamedGroupAndForwardsRefusals(t *testing.T) {
	t.Run("calls single-holder delete with roleId and groupId from path", func(t *testing.T) {
		apiClient := &roleGroupsRemoveFakeAPI{}
		req := handlertest.Request(http.MethodPost, "/admin/roles/5/groups/remove/11",
			handlertest.WithAccessToken(),
			handlertest.WithPathValue("roleId", "5"),
			handlertest.WithPathValue("groupId", "11"),
		)
		rec := httptest.NewRecorder()

		HandleGroupsRemovePost(render.New(fstest.MapFS{}, nil), apiClient, nil, "").ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, 1, apiClient.calls)
		assert.Equal(t, int64(5), apiClient.roleID)
		assert.Equal(t, int64(11), apiClient.groupID)
		assert.JSONEq(t, `{"Success":true}`, rec.Body.String())
	})

	t.Run("forwards not-holder refusal", func(t *testing.T) {
		apiClient := &roleGroupsRemoveFakeAPI{
			err: &apiclient.APIError{
				Code:       i18n.ErrCodeRoleGroupNotHolder,
				Message:    "Group does not hold this role.",
				StatusCode: http.StatusBadRequest,
			},
		}
		req := handlertest.Request(http.MethodPost, "/admin/roles/5/groups/remove/11",
			handlertest.WithAccessToken(),
			handlertest.WithPathValue("roleId", "5"),
			handlertest.WithPathValue("groupId", "11"),
		)
		rec := httptest.NewRecorder()

		HandleGroupsRemovePost(render.New(fstest.MapFS{}, nil), apiClient, nil, "").ServeHTTP(rec, req)

		require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
		var body map[string]interface{}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
		assert.Equal(t, i18n.ErrCodeRoleGroupNotHolder, body["error"])
		assert.Equal(t, "Group does not hold this role.", body["error_description"])
	})

	t.Run("forwards LAST_ADMINISTRATOR refusal", func(t *testing.T) {
		apiClient := &roleGroupsRemoveFakeAPI{
			err: &apiclient.APIError{
				Code:       "LAST_ADMINISTRATOR",
				Message:    "Cannot remove last administrator.",
				StatusCode: http.StatusConflict,
			},
		}
		req := handlertest.Request(http.MethodPost, "/admin/roles/5/groups/remove/11",
			handlertest.WithAccessToken(),
			handlertest.WithPathValue("roleId", "5"),
			handlertest.WithPathValue("groupId", "11"),
		)
		rec := httptest.NewRecorder()

		HandleGroupsRemovePost(render.New(fstest.MapFS{}, nil), apiClient, nil, "").ServeHTTP(rec, req)

		require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
		var body map[string]interface{}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
		assert.Equal(t, "LAST_ADMINISTRATOR", body["error"])
		assert.Equal(t, "Cannot remove last administrator.", body["error_description"])
	})

	t.Run("invalid ids return JSON 404 without calling API", func(t *testing.T) {
		apiClient := &roleGroupsRemoveFakeAPI{}
		req := handlertest.Request(http.MethodPost, "/admin/roles/5/groups/remove/bad",
			handlertest.WithAccessToken(),
			handlertest.WithPathValue("roleId", "5"),
			handlertest.WithPathValue("groupId", "bad"),
		)
		rec := httptest.NewRecorder()

		HandleGroupsRemovePost(render.New(fstest.MapFS{}, nil), apiClient, nil, "").ServeHTTP(rec, req)

		require.Equal(t, http.StatusNotFound, rec.Code)
		assert.Equal(t, 0, apiClient.calls)
	})
}

// ---- Add groups page, search and single-group add ----

type holderPageCall struct {
	Page int
	Size int
}

type roleGroupsAddFakeAPI struct {
	role            *api.RoleResponse
	getRoleErr      error
	allGroups       []api.GroupResponse
	allGroupsErr    error
	allGroupsCalls  int
	roleHolders     []api.GroupResponse
	roleHoldersErr  error
	holderPageCalls []holderPageCall
	groupCanChange  map[int64]bool
	groupCallerCan  map[int64]api.GroupCallerCanResponse
	addCalls        int
	addRoleID       int64
	addGroupID      int64
	addErr          error
}

func (f *roleGroupsAddFakeAPI) GetRole(_ context.Context, _ string, roleID int64) (*api.GetRoleResponse, error) {
	role, err := f.GetRoleByID(context.Background(), "", roleID)
	if err != nil || role == nil {
		return nil, err
	}
	return &api.GetRoleResponse{Role: *role, CallerCan: api.RoleCallerCanResponse{Change: true}}, nil
}

func (f *roleGroupsAddFakeAPI) GetRoleByID(_ context.Context, _ string, roleID int64) (*api.RoleResponse, error) {
	if f.getRoleErr != nil {
		return nil, f.getRoleErr
	}
	if f.role != nil {
		return f.role, nil
	}
	return &api.RoleResponse{ID: roleID, RoleIdentifier: "order-managers", Description: "Manage orders"}, nil
}

func (f *roleGroupsAddFakeAPI) GetGroups(_ context.Context, _ string) ([]api.GroupListItemResponse, error) {
	f.allGroupsCalls++
	if f.allGroupsErr != nil {
		return nil, f.allGroupsErr
	}
	items := make([]api.GroupListItemResponse, len(f.allGroups))
	for i, g := range f.allGroups {
		cc := api.GroupCallerCanResponse{Change: true, ChangeHoldings: true, Delete: true}
		if f.groupCallerCan != nil {
			if custom, ok := f.groupCallerCan[g.ID]; ok {
				cc = custom
			}
		} else if f.groupCanChange != nil {
			change := f.groupCanChange[g.ID]
			cc = api.GroupCallerCanResponse{Change: change, ChangeHoldings: change}
		}
		items[i] = api.GroupListItemResponse{GroupResponse: g, CallerCan: cc}
	}
	return items, nil
}

func (f *roleGroupsAddFakeAPI) GetRoleGroups(_ context.Context, _ string, _ int64, page, size int) ([]api.GroupResponse, int, error) {
	f.holderPageCalls = append(f.holderPageCalls, holderPageCall{Page: page, Size: size})
	if f.roleHoldersErr != nil {
		return nil, 0, f.roleHoldersErr
	}
	effectiveSize := size
	if effectiveSize <= 0 || effectiveSize > 200 {
		effectiveSize = 200
	}
	total := len(f.roleHolders)
	start := (page - 1) * effectiveSize
	if start >= total {
		return []api.GroupResponse{}, total, nil
	}
	end := start + effectiveSize
	if end > total {
		end = total
	}
	return f.roleHolders[start:end], total, nil
}

func (f *roleGroupsAddFakeAPI) AddRoleGroup(_ context.Context, _ string, roleID, groupID int64) error {
	f.addCalls++
	f.addRoleID, f.addGroupID = roleID, groupID
	return f.addErr
}

func TestHandleGroupsAddGet_RendersAddPage(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_groups_add.html").Once()

	req := handlertest.Request(http.MethodGet, "/admin/roles/4/groups/add",
		handlertest.WithAccessToken(), handlertest.WithPathValue("roleId", "4"))

	HandleGroupsAddGet(httpHelper, &roleGroupsAddFakeAPI{}).ServeHTTP(httptest.NewRecorder(), req)

	bind := handlertest.Bind(t, httpHelper)
	assert.Equal(t, int64(4), bind["roleId"])
	assert.Equal(t, "order-managers", bind["roleIdentifier"])
	assert.Equal(t, "Manage orders", bind["description"])
}

func TestHandleGroupsSearchGet_SearchesFullListAndMarksHoldersPastFirstPage(t *testing.T) {
	t.Run("matches identifier and description case-insensitively and marks a holder past page 1", func(t *testing.T) {
		// 205 direct holders: the matching group (ID 205) sits on page 2 of the 200-per-page list.
		holders := make([]api.GroupResponse, 205)
		for i := range holders {
			holders[i] = api.GroupResponse{
				ID:              int64(i + 1),
				GroupIdentifier: fmt.Sprintf("team-%03d", i+1),
			}
		}
		holders[204] = api.GroupResponse{
			ID:              205,
			GroupIdentifier: "billing-reviewers",
			Description:     "Approve customer orders",
		}

		apiClient := &roleGroupsAddFakeAPI{
			allGroups: []api.GroupResponse{
				{ID: 205, GroupIdentifier: "billing-reviewers", Description: "Approve customer orders"},
				{ID: 300, GroupIdentifier: "order-ops", Description: "Fulfillment desk"},
				{ID: 301, GroupIdentifier: "unrelated-team", Description: "Nothing matching"},
			},
			roleHolders: holders,
		}

		req := handlertest.Request(http.MethodGet, "/admin/roles/4/groups/search?query=ORDER",
			handlertest.WithAccessToken(), handlertest.WithPathValue("roleId", "4"))
		rec := httptest.NewRecorder()

		HandleGroupsSearchGet(render.New(fstest.MapFS{}, nil), apiClient).ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, 1, apiClient.allGroupsCalls)
		assert.Equal(t, []holderPageCall{{Page: 1, Size: 200}, {Page: 2, Size: 200}}, apiClient.holderPageCalls,
			"must read holder pages at 200 per page through the total so page-2 holders are marked")

		const wantJSON = `{"Holders":[{"Id":205,"Identifier":"billing-reviewers","Description":"Approve customer orders","HoldsRole":true,"CanChange":false},{"Id":300,"Identifier":"order-ops","Description":"Fulfillment desk","HoldsRole":false,"CanChange":true}]}` + "\n"
		assert.Equal(t, wantJSON, rec.Body.String())
	})

	t.Run("stops reading holder pages once every matched candidate is already found", func(t *testing.T) {
		holders := make([]api.GroupResponse, 450)
		for i := range holders {
			holders[i] = api.GroupResponse{ID: int64(i + 1), GroupIdentifier: fmt.Sprintf("g-%d", i+1)}
		}
		apiClient := &roleGroupsAddFakeAPI{
			allGroups: []api.GroupResponse{
				{ID: 3, GroupIdentifier: "finance-leads", Description: "Finance"},
			},
			roleHolders: holders,
		}

		req := handlertest.Request(http.MethodGet, "/admin/roles/4/groups/search?query=finance",
			handlertest.WithAccessToken(), handlertest.WithPathValue("roleId", "4"))
		rec := httptest.NewRecorder()

		HandleGroupsSearchGet(render.New(fstest.MapFS{}, nil), apiClient).ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, []holderPageCall{{Page: 1, Size: 200}}, apiClient.holderPageCalls,
			"must stop after page 1 once every matched candidate is known to hold the role")
		var got HolderSearchResult
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
		require.Len(t, got.Holders, 1)
		assert.True(t, got.Holders[0].HoldsRole)
	})

	t.Run("no matches skips reading role holders", func(t *testing.T) {
		apiClient := &roleGroupsAddFakeAPI{
			allGroups:   []api.GroupResponse{{ID: 1, GroupIdentifier: "admins"}},
			roleHolders: []api.GroupResponse{{ID: 1, GroupIdentifier: "admins"}},
		}

		req := handlertest.Request(http.MethodGet, "/admin/roles/4/groups/search?query=nomatch",
			handlertest.WithAccessToken(), handlertest.WithPathValue("roleId", "4"))
		rec := httptest.NewRecorder()

		HandleGroupsSearchGet(render.New(fstest.MapFS{}, nil), apiClient).ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)
		assert.Empty(t, apiClient.holderPageCalls)
		var got HolderSearchResult
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
		assert.Empty(t, got.Holders)
	})

	t.Run("blank query returns empty result without calling list APIs", func(t *testing.T) {
		apiClient := &roleGroupsAddFakeAPI{}
		req := handlertest.Request(http.MethodGet, "/admin/roles/4/groups/search?query=%20%20",
			handlertest.WithAccessToken(), handlertest.WithPathValue("roleId", "4"))
		rec := httptest.NewRecorder()

		HandleGroupsSearchGet(render.New(fstest.MapFS{}, nil), apiClient).ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, 0, apiClient.allGroupsCalls)
		assert.Empty(t, apiClient.holderPageCalls)
	})

	t.Run("caps returned matches while keeping enough to signal truncation", func(t *testing.T) {
		all := make([]api.GroupResponse, 20)
		for i := range all {
			all[i] = api.GroupResponse{ID: int64(i + 1), GroupIdentifier: fmt.Sprintf("ops-%02d", i+1)}
		}
		apiClient := &roleGroupsAddFakeAPI{
			allGroups:   all,
			roleHolders: []api.GroupResponse{{ID: 11, GroupIdentifier: "ops-11"}},
		}

		req := handlertest.Request(http.MethodGet, "/admin/roles/4/groups/search?query=ops",
			handlertest.WithAccessToken(), handlertest.WithPathValue("roleId", "4"))
		rec := httptest.NewRecorder()

		HandleGroupsSearchGet(render.New(fstest.MapFS{}, nil), apiClient).ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)
		var got HolderSearchResult
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
		assert.Greater(t, len(got.Holders), 10, "must return more than 10 so the page shows its truncation note")
		assert.LessOrEqual(t, len(got.Holders), 15)
		assert.True(t, got.Holders[10].HoldsRole)
	})

	t.Run("forwards API error when reading role holder pages fails", func(t *testing.T) {
		apiClient := &roleGroupsAddFakeAPI{
			allGroups:      []api.GroupResponse{{ID: 1, GroupIdentifier: "admins"}},
			roleHoldersErr: &apiclient.APIError{Code: "TOO_MANY_REQUESTS", Message: "Slow down", StatusCode: http.StatusTooManyRequests},
		}
		req := handlertest.Request(http.MethodGet, "/admin/roles/4/groups/search?query=admins",
			handlertest.WithAccessToken(), handlertest.WithPathValue("roleId", "4"))
		rec := httptest.NewRecorder()

		HandleGroupsSearchGet(render.New(fstest.MapFS{}, nil), apiClient).ServeHTTP(rec, req)

		assert.Equal(t, http.StatusTooManyRequests, rec.Code)
	})
}

func TestHolderResult_EveryFieldDeclaresItsKey(t *testing.T) {
	structType := reflect.TypeOf(HolderResult{})
	tags := make([]string, 0, structType.NumField())
	for i := range structType.NumField() {
		field := structType.Field(i)
		tag, ok := field.Tag.Lookup("json")
		assert.True(t, ok, "%s.%s declares no json tag", structType.Name(), field.Name)
		tags = append(tags, tag)
	}
	assert.Equal(t, []string{"Id", "Identifier", "Description", "HoldsRole", "CanChange"}, tags)
}

func TestHandleGroupsGetAndSearch_UseHolderCallerCanForNonFullAdmin(t *testing.T) {
	t.Run("groups tab marks ordinary group changeable and protected group non-changeable", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_groups.html").Once()

		apiClient := &roleGroupsPagingFakeAPI{
			total:          2,
			groupCanChange: map[int64]bool{1: true, 2: false},
		}
		req := handlertest.Request(http.MethodGet, "/admin/roles/4/groups",
			jwtWithScope("openid authserver:grant-permissions"),
			handlertest.WithPathValue("roleId", "4"))

		HandleGroupsGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

		assert.Equal(t, 2, apiClient.getGroupCalls)
		got := handlertest.Bind(t, httpHelper)["holderCanChange"].(map[int64]bool)
		assert.True(t, got[1])
		assert.False(t, got[2])
	})

	t.Run("groups tab marks group with client members non-changeable when callerCan.changeHoldings is false", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_groups.html").Once()

		apiClient := &roleGroupsPagingFakeAPI{
			total: 2,
			groupCallerCan: map[int64]api.GroupCallerCanResponse{
				1: {Change: true, ChangeHoldings: true},
				2: {Change: true, ChangeHoldings: false},
			},
		}
		req := handlertest.Request(http.MethodGet, "/admin/roles/4/groups",
			jwtWithScope("openid authserver:grant-permissions"),
			handlertest.WithPathValue("roleId", "4"))

		HandleGroupsGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

		bind := handlertest.Bind(t, httpHelper)
		got := bind["holderCanChange"].(map[int64]bool)
		assert.True(t, got[1])
		assert.False(t, got[2])
		assert.Equal(t, true, bind["hasClientBlockedGroups"])
	})

	t.Run("groups search marks ordinary candidate changeable and protected candidate non-changeable", func(t *testing.T) {
		apiClient := &roleGroupsAddFakeAPI{
			allGroups: []api.GroupResponse{
				{ID: 11, GroupIdentifier: "ops-team"},
				{ID: 12, GroupIdentifier: "ops-admins"},
			},
			groupCanChange: map[int64]bool{11: true, 12: false},
		}
		req := handlertest.Request(http.MethodGet, "/admin/roles/4/groups/search?query=ops",
			jwtWithScope("openid authserver:grant-permissions"),
			handlertest.WithPathValue("roleId", "4"))
		rec := httptest.NewRecorder()

		HandleGroupsSearchGet(render.New(fstest.MapFS{}, nil), apiClient).ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)
		var got HolderSearchResult
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
		require.Len(t, got.Holders, 2)
		assert.True(t, got.Holders[0].CanChange)
		assert.False(t, got.Holders[1].CanChange)
	})

	t.Run("groups search marks group with client members non-changeable when callerCan.changeHoldings is false", func(t *testing.T) {
		apiClient := &roleGroupsAddFakeAPI{
			allGroups: []api.GroupResponse{
				{ID: 11, GroupIdentifier: "ops-team"},
				{ID: 12, GroupIdentifier: "ops-warehouse", ClientMemberCount: 1},
			},
			groupCallerCan: map[int64]api.GroupCallerCanResponse{
				11: {Change: true, ChangeHoldings: true},
				12: {Change: true, ChangeHoldings: false},
			},
		}
		req := handlertest.Request(http.MethodGet, "/admin/roles/4/groups/search?query=ops",
			jwtWithScope("openid authserver:grant-permissions"),
			handlertest.WithPathValue("roleId", "4"))
		rec := httptest.NewRecorder()

		HandleGroupsSearchGet(render.New(fstest.MapFS{}, nil), apiClient).ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)
		var got HolderSearchResult
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
		require.Len(t, got.Holders, 2)
		assert.True(t, got.Holders[0].CanChange)
		assert.False(t, got.Holders[1].CanChange)
	})
}

func TestHandleGroupsAddPost_AddsOneGroupAndForwardsAlreadyHolds(t *testing.T) {
	t.Run("calls single-holder POST with path roleId and query groupId", func(t *testing.T) {
		apiClient := &roleGroupsAddFakeAPI{}
		req := handlertest.Request(http.MethodPost, "/admin/roles/4/groups/add?groupId=11",
			handlertest.WithAccessToken(), handlertest.WithPathValue("roleId", "4"))
		rec := httptest.NewRecorder()

		HandleGroupsAddPost(render.New(fstest.MapFS{}, nil), apiClient, nil, "").ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, 1, apiClient.addCalls)
		assert.Equal(t, int64(4), apiClient.addRoleID)
		assert.Equal(t, int64(11), apiClient.addGroupID)
		assert.JSONEq(t, `{"Success":true}`, rec.Body.String())
	})

	t.Run("forwards already-holds refusal", func(t *testing.T) {
		apiClient := &roleGroupsAddFakeAPI{
			addErr: &apiclient.APIError{
				Code:       i18n.ErrCodeRoleGroupAlreadyHolds,
				Message:    "Group already holds this role.",
				StatusCode: http.StatusBadRequest,
			},
		}
		req := handlertest.Request(http.MethodPost, "/admin/roles/4/groups/add?groupId=11",
			handlertest.WithAccessToken(), handlertest.WithPathValue("roleId", "4"))
		rec := httptest.NewRecorder()

		HandleGroupsAddPost(render.New(fstest.MapFS{}, nil), apiClient, nil, "").ServeHTTP(rec, req)

		require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
		var body map[string]interface{}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
		assert.Equal(t, i18n.ErrCodeRoleGroupAlreadyHolds, body["error"])
		assert.Equal(t, "Group already holds this role.", body["error_description"])
	})

	t.Run("missing or invalid groupId returns JSON 404 without calling API", func(t *testing.T) {
		apiClient := &roleGroupsAddFakeAPI{}
		req := handlertest.Request(http.MethodPost, "/admin/roles/4/groups/add",
			handlertest.WithAccessToken(), handlertest.WithPathValue("roleId", "4"))
		rec := httptest.NewRecorder()

		HandleGroupsAddPost(render.New(fstest.MapFS{}, nil), apiClient, nil, "").ServeHTTP(rec, req)

		require.Equal(t, http.StatusNotFound, rec.Code)
		assert.Equal(t, 0, apiClient.addCalls)
	})
}
