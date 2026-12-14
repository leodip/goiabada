package adminrolehandlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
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

// ---- Role Clients tab ----

type roleClientsPagingFakeAPI struct {
	role            *api.RoleResponse
	err             error
	total           int
	asked           []int
	clientCanChange map[int64]bool
	getClientCalls  int
}

func (f *roleClientsPagingFakeAPI) GetRole(_ context.Context, _ string, roleID int64) (*api.GetRoleResponse, error) {
	if f.err != nil {
		return nil, f.err
	}
	role := api.RoleResponse{ID: roleID, RoleIdentifier: "order-managers", Description: "Manage orders"}
	if f.role != nil {
		role = *f.role
	}
	return &api.GetRoleResponse{Role: role, CallerCan: api.RoleCallerCanResponse{Change: true}}, nil
}

func (f *roleClientsPagingFakeAPI) GetRoleClients(_ context.Context, _ string, _ int64, page, size int) ([]api.ClientResponse, int, error) {
	f.asked = append(f.asked, page)
	return roleClientsOnPage(f.total, page, size), f.total, nil
}

func (f *roleClientsPagingFakeAPI) GetClient(_ context.Context, _ string, clientID int64) (*api.GetClientResponse, error) {
	f.getClientCalls++
	change := true
	if f.clientCanChange != nil {
		change = f.clientCanChange[clientID]
	}
	return &api.GetClientResponse{Client: api.ClientResponse{ID: clientID}, CallerCan: api.ClientCallerCanResponse{Change: change}}, nil
}

func roleClientsOnPage(total, page, pageSize int) []api.ClientResponse {
	start := (page - 1) * pageSize
	if start < 0 || start >= total {
		return nil
	}
	end := start + pageSize
	if end > total {
		end = total
	}
	clients := make([]api.ClientResponse, 0, end-start)
	for i := start; i < end; i++ {
		clients = append(clients, api.ClientResponse{
			ID:               int64(i + 1),
			ClientIdentifier: fmt.Sprintf("client-%d", i+1),
			Description:      fmt.Sprintf("Client %d", i+1),
			Enabled:          true,
		})
	}
	return clients
}

func TestHandleClientsGet_PagesAndClamps(t *testing.T) {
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
			handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_clients.html").Once()

			target := "/admin/roles/4/clients"
			if tc.raw != "" {
				target += "?page=" + tc.raw
			}
			req := handlertest.Request(http.MethodGet, target,
				handlertest.WithAccessToken(), handlertest.WithPathValue("roleId", "4"))

			apiClient := &roleClientsPagingFakeAPI{total: tc.total}
			HandleClientsGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

			assert.Equal(t, tc.wantAsked, apiClient.asked)

			bind := handlertest.Bind(t, httpHelper)
			assert.Equal(t, int64(4), bind["roleId"])
			assert.Equal(t, "order-managers", bind["roleIdentifier"])

			result, ok := bind["pageResult"].(ClientsPageResult)
			require.True(t, ok, "pageResult")
			assert.Equal(t, tc.wantPage, result.Page)
			assert.Equal(t, pageSize, result.PageSize)
			assert.Equal(t, tc.total, result.Total)
			assert.Equal(t, roleClientsOnPage(tc.total, tc.wantPage, pageSize), result.Clients)

			paginator, ok := bind["paginator"].(*pagination.Paginator)
			require.True(t, ok, "paginator")
			assert.Equal(t, tc.wantPage, currentPaginatorPage(t, paginator))
		})
	}
}

func TestHandleClientsGet_NotFoundOnMissingOrInvalidRole(t *testing.T) {
	t.Run("invalid roleId", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		rec := httptest.NewRecorder()
		req := handlertest.Request(http.MethodGet, "/admin/roles/nope/clients",
			handlertest.WithAccessToken(), handlertest.WithPathValue("roleId", "nope"))
		httpHelper.EXPECT().NotFound(rec, req).Once()

		HandleClientsGet(httpHelper, &roleClientsPagingFakeAPI{}).ServeHTTP(rec, req)
	})

	t.Run("API 404 renders NotFound", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		rec := httptest.NewRecorder()
		req := handlertest.Request(http.MethodGet, "/admin/roles/99/clients",
			handlertest.WithAccessToken(), handlertest.WithPathValue("roleId", "99"))
		httpHelper.EXPECT().NotFound(rec, req).Once()

		HandleClientsGet(httpHelper, &roleClientsPagingFakeAPI{
			err: &apiclient.APIError{Code: "NOT_FOUND", Message: "Role not found", StatusCode: http.StatusNotFound},
		}).ServeHTTP(rec, req)
	})
}

// ---- Remove client from role ----

type roleClientsRemoveFakeAPI struct {
	calls            int
	roleID, clientID int64
	err              error
}

func (f *roleClientsRemoveFakeAPI) RemoveRoleClient(_ context.Context, _ string, roleID, clientID int64) error {
	f.calls++
	f.roleID, f.clientID = roleID, clientID
	return f.err
}

func TestHandleClientsRemovePost_RemovesNamedClientAndForwardsRefusals(t *testing.T) {
	t.Run("calls single-holder delete with roleId and clientId from path", func(t *testing.T) {
		apiClient := &roleClientsRemoveFakeAPI{}
		req := handlertest.Request(http.MethodPost, "/admin/roles/5/clients/remove/21",
			handlertest.WithAccessToken(),
			handlertest.WithPathValue("roleId", "5"),
			handlertest.WithPathValue("clientId", "21"),
		)
		rec := httptest.NewRecorder()

		HandleClientsRemovePost(render.New(fstest.MapFS{}, nil), apiClient, nil, "").ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, 1, apiClient.calls)
		assert.Equal(t, int64(5), apiClient.roleID)
		assert.Equal(t, int64(21), apiClient.clientID)
		assert.JSONEq(t, `{"Success":true}`, rec.Body.String())
	})

	t.Run("forwards not-holder refusal", func(t *testing.T) {
		apiClient := &roleClientsRemoveFakeAPI{
			err: &apiclient.APIError{
				Code:       i18n.ErrCodeRoleClientNotHolder,
				Message:    "Client does not hold this role.",
				StatusCode: http.StatusBadRequest,
			},
		}
		req := handlertest.Request(http.MethodPost, "/admin/roles/5/clients/remove/21",
			handlertest.WithAccessToken(),
			handlertest.WithPathValue("roleId", "5"),
			handlertest.WithPathValue("clientId", "21"),
		)
		rec := httptest.NewRecorder()

		HandleClientsRemovePost(render.New(fstest.MapFS{}, nil), apiClient, nil, "").ServeHTTP(rec, req)

		require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
		var body map[string]interface{}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
		assert.Equal(t, i18n.ErrCodeRoleClientNotHolder, body["error"])
		assert.Equal(t, "Client does not hold this role.", body["error_description"])
	})

	t.Run("invalid ids return JSON 404 without calling API", func(t *testing.T) {
		apiClient := &roleClientsRemoveFakeAPI{}
		req := handlertest.Request(http.MethodPost, "/admin/roles/5/clients/remove/bad",
			handlertest.WithAccessToken(),
			handlertest.WithPathValue("roleId", "5"),
			handlertest.WithPathValue("clientId", "bad"),
		)
		rec := httptest.NewRecorder()

		HandleClientsRemovePost(render.New(fstest.MapFS{}, nil), apiClient, nil, "").ServeHTTP(rec, req)

		require.Equal(t, http.StatusNotFound, rec.Code)
		assert.Equal(t, 0, apiClient.calls)
	})
}

// ---- Add clients page, search and single-client add ----

type roleClientsAddFakeAPI struct {
	role            *api.RoleResponse
	getRoleErr      error
	allClients      []api.ClientResponse
	allClientsErr   error
	allClientsCalls int
	roleHolders     []api.ClientResponse
	roleHoldersErr  error
	holderPageCalls []holderPageCall
	clientCanChange map[int64]bool
	addCalls        int
	addRoleID       int64
	addClientID     int64
	addErr          error
}

func (f *roleClientsAddFakeAPI) GetRole(_ context.Context, _ string, roleID int64) (*api.GetRoleResponse, error) {
	role, err := f.GetRoleByID(context.Background(), "", roleID)
	if err != nil || role == nil {
		return nil, err
	}
	return &api.GetRoleResponse{Role: *role, CallerCan: api.RoleCallerCanResponse{Change: true}}, nil
}

func (f *roleClientsAddFakeAPI) GetRoleByID(_ context.Context, _ string, roleID int64) (*api.RoleResponse, error) {
	if f.getRoleErr != nil {
		return nil, f.getRoleErr
	}
	if f.role != nil {
		return f.role, nil
	}
	return &api.RoleResponse{ID: roleID, RoleIdentifier: "order-managers", Description: "Manage orders"}, nil
}

func (f *roleClientsAddFakeAPI) GetAllClients(_ context.Context, _ string) ([]api.ClientResponse, error) {
	f.allClientsCalls++
	if f.allClientsErr != nil {
		return nil, f.allClientsErr
	}
	return f.allClients, nil
}

func (f *roleClientsAddFakeAPI) GetClient(_ context.Context, _ string, clientID int64) (*api.GetClientResponse, error) {
	change := true
	if f.clientCanChange != nil {
		change = f.clientCanChange[clientID]
	}
	return &api.GetClientResponse{Client: api.ClientResponse{ID: clientID}, CallerCan: api.ClientCallerCanResponse{Change: change}}, nil
}

func (f *roleClientsAddFakeAPI) GetRoleClients(_ context.Context, _ string, _ int64, page, size int) ([]api.ClientResponse, int, error) {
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
		return []api.ClientResponse{}, total, nil
	}
	end := start + effectiveSize
	if end > total {
		end = total
	}
	return f.roleHolders[start:end], total, nil
}

func (f *roleClientsAddFakeAPI) AddRoleClient(_ context.Context, _ string, roleID, clientID int64) error {
	f.addCalls++
	f.addRoleID, f.addClientID = roleID, clientID
	return f.addErr
}

func TestHandleClientsAddGet_RendersAddPage(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_clients_add.html").Once()

	req := handlertest.Request(http.MethodGet, "/admin/roles/4/clients/add",
		handlertest.WithAccessToken(), handlertest.WithPathValue("roleId", "4"))

	HandleClientsAddGet(httpHelper, &roleClientsAddFakeAPI{}).ServeHTTP(httptest.NewRecorder(), req)

	bind := handlertest.Bind(t, httpHelper)
	assert.Equal(t, int64(4), bind["roleId"])
	assert.Equal(t, "order-managers", bind["roleIdentifier"])
	assert.Equal(t, "Manage orders", bind["description"])
}

func TestHandleClientsSearchGet_SearchesFullListAndMarksHoldersPastFirstPage(t *testing.T) {
	t.Run("matches identifier and description case-insensitively and marks a holder past page 1", func(t *testing.T) {
		// 203 direct holders: the matching client (ID 203) sits on page 2 of the 200-per-page list.
		holders := make([]api.ClientResponse, 203)
		for i := range holders {
			holders[i] = api.ClientResponse{
				ID:               int64(i + 1),
				ClientIdentifier: fmt.Sprintf("svc-%03d", i+1),
			}
		}
		holders[202] = api.ClientResponse{
			ID:               203,
			ClientIdentifier: "billing-worker",
			Description:      "Syncs customer orders",
		}

		apiClient := &roleClientsAddFakeAPI{
			allClients: []api.ClientResponse{
				{ID: 203, ClientIdentifier: "billing-worker", Description: "Syncs customer orders"},
				{ID: 300, ClientIdentifier: "orders-cli", Description: "Internal tool"},
				{ID: 301, ClientIdentifier: "unrelated-app", Description: "Nothing matching"},
			},
			roleHolders: holders,
		}

		req := handlertest.Request(http.MethodGet, "/admin/roles/4/clients/search?query=ORDER",
			handlertest.WithAccessToken(), handlertest.WithPathValue("roleId", "4"))
		rec := httptest.NewRecorder()

		HandleClientsSearchGet(render.New(fstest.MapFS{}, nil), apiClient).ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, 1, apiClient.allClientsCalls)
		assert.Equal(t, []holderPageCall{{Page: 1, Size: 200}, {Page: 2, Size: 200}}, apiClient.holderPageCalls,
			"must read holder pages at 200 per page through the total so page-2 holders are marked")

		const wantJSON = `{"Holders":[{"Id":203,"Identifier":"billing-worker","Description":"Syncs customer orders","HoldsRole":true,"CanChange":false},{"Id":300,"Identifier":"orders-cli","Description":"Internal tool","HoldsRole":false,"CanChange":true}]}` + "\n"
		assert.Equal(t, wantJSON, rec.Body.String())
	})

	t.Run("matches setup and copied client descriptions by words absent from identifier and returns stored descriptions", func(t *testing.T) {
		apiClient := &roleClientsAddFakeAPI{
			allClients: []api.ClientResponse{
				{ID: 1, ClientIdentifier: "admin-console-client", Description: "Admin console client (system-level)", IsSystemLevelClient: true},
				{ID: 2, ClientIdentifier: "partner-portal", Description: "Admin console client (system-level)"},
				{ID: 3, ClientIdentifier: "worker-svc", Description: "Nightly ledger sync"},
			},
		}

		req := handlertest.Request(http.MethodGet, "/admin/roles/4/clients/search?query=system-level",
			handlertest.WithAccessToken(), handlertest.WithPathValue("roleId", "4"))
		rec := httptest.NewRecorder()
		HandleClientsSearchGet(render.New(fstest.MapFS{}, nil), apiClient).ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		const wantJSON = `{"Holders":[{"Id":1,"Identifier":"admin-console-client","Description":"Admin console client (system-level)","HoldsRole":false,"CanChange":true},{"Id":2,"Identifier":"partner-portal","Description":"Admin console client (system-level)","HoldsRole":false,"CanChange":true}]}` + "\n"
		assert.Equal(t, wantJSON, rec.Body.String())
	})

	t.Run("marks ordinary client changeable and protected client non-changeable for manage-clients", func(t *testing.T) {
		apiClient := &roleClientsAddFakeAPI{
			allClients: []api.ClientResponse{
				{ID: 21, ClientIdentifier: "orders-api"},
				{ID: 22, ClientIdentifier: "orders-admin"},
			},
			clientCanChange: map[int64]bool{21: true, 22: false},
		}
		req := handlertest.Request(http.MethodGet, "/admin/roles/4/clients/search?query=orders",
			jwtWithScope("openid authserver:manage-clients"),
			handlertest.WithPathValue("roleId", "4"))
		rec := httptest.NewRecorder()

		HandleClientsSearchGet(render.New(fstest.MapFS{}, nil), apiClient).ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)
		var got HolderSearchResult
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
		require.Len(t, got.Holders, 2)
		assert.True(t, got.Holders[0].CanChange)
		assert.False(t, got.Holders[1].CanChange)
	})

	t.Run("clients tab marks ordinary client changeable and protected client non-changeable", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_clients.html").Once()

		apiClient := &roleClientsPagingFakeAPI{
			total:           2,
			clientCanChange: map[int64]bool{1: true, 2: false},
		}
		req := handlertest.Request(http.MethodGet, "/admin/roles/4/clients",
			jwtWithScope("openid authserver:manage-clients"),
			handlertest.WithPathValue("roleId", "4"))

		HandleClientsGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

		assert.Equal(t, 2, apiClient.getClientCalls)
		got := handlertest.Bind(t, httpHelper)["holderCanChange"].(map[int64]bool)
		assert.True(t, got[1])
		assert.False(t, got[2])
	})

	t.Run("stops reading holder pages once every matched candidate is already found", func(t *testing.T) {
		holders := make([]api.ClientResponse, 450)
		for i := range holders {
			holders[i] = api.ClientResponse{ID: int64(i + 1), ClientIdentifier: fmt.Sprintf("c-%d", i+1)}
		}
		apiClient := &roleClientsAddFakeAPI{
			allClients: []api.ClientResponse{
				{ID: 5, ClientIdentifier: "analytics-job", Description: "Reports"},
			},
			roleHolders: holders,
		}

		req := handlertest.Request(http.MethodGet, "/admin/roles/4/clients/search?query=analytics",
			handlertest.WithAccessToken(), handlertest.WithPathValue("roleId", "4"))
		rec := httptest.NewRecorder()

		HandleClientsSearchGet(render.New(fstest.MapFS{}, nil), apiClient).ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, []holderPageCall{{Page: 1, Size: 200}}, apiClient.holderPageCalls,
			"must stop after page 1 once every matched candidate is known to hold the role")
		var got HolderSearchResult
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
		require.Len(t, got.Holders, 1)
		assert.True(t, got.Holders[0].HoldsRole)
	})

	t.Run("no matches skips reading role holders", func(t *testing.T) {
		apiClient := &roleClientsAddFakeAPI{
			allClients:  []api.ClientResponse{{ID: 1, ClientIdentifier: "web-app"}},
			roleHolders: []api.ClientResponse{{ID: 1, ClientIdentifier: "web-app"}},
		}

		req := handlertest.Request(http.MethodGet, "/admin/roles/4/clients/search?query=nomatch",
			handlertest.WithAccessToken(), handlertest.WithPathValue("roleId", "4"))
		rec := httptest.NewRecorder()

		HandleClientsSearchGet(render.New(fstest.MapFS{}, nil), apiClient).ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)
		assert.Empty(t, apiClient.holderPageCalls)
		var got HolderSearchResult
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
		assert.Empty(t, got.Holders)
	})

	t.Run("blank query returns empty result without calling list APIs", func(t *testing.T) {
		apiClient := &roleClientsAddFakeAPI{}
		req := handlertest.Request(http.MethodGet, "/admin/roles/4/clients/search?query=%20%20",
			handlertest.WithAccessToken(), handlertest.WithPathValue("roleId", "4"))
		rec := httptest.NewRecorder()

		HandleClientsSearchGet(render.New(fstest.MapFS{}, nil), apiClient).ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, 0, apiClient.allClientsCalls)
		assert.Empty(t, apiClient.holderPageCalls)
	})

	t.Run("forwards API error when reading role holder pages fails", func(t *testing.T) {
		apiClient := &roleClientsAddFakeAPI{
			allClients:     []api.ClientResponse{{ID: 1, ClientIdentifier: "web-app"}},
			roleHoldersErr: &apiclient.APIError{Code: "TOO_MANY_REQUESTS", Message: "Slow down", StatusCode: http.StatusTooManyRequests},
		}
		req := handlertest.Request(http.MethodGet, "/admin/roles/4/clients/search?query=web",
			handlertest.WithAccessToken(), handlertest.WithPathValue("roleId", "4"))
		rec := httptest.NewRecorder()

		HandleClientsSearchGet(render.New(fstest.MapFS{}, nil), apiClient).ServeHTTP(rec, req)

		assert.Equal(t, http.StatusTooManyRequests, rec.Code)
	})
}

func TestHandleClientsAddPost_AddsOneClientAndForwardsAlreadyHolds(t *testing.T) {
	t.Run("calls single-holder POST with path roleId and query clientId", func(t *testing.T) {
		apiClient := &roleClientsAddFakeAPI{}
		req := handlertest.Request(http.MethodPost, "/admin/roles/4/clients/add?clientId=21",
			handlertest.WithAccessToken(), handlertest.WithPathValue("roleId", "4"))
		rec := httptest.NewRecorder()

		HandleClientsAddPost(render.New(fstest.MapFS{}, nil), apiClient, nil, "").ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, 1, apiClient.addCalls)
		assert.Equal(t, int64(4), apiClient.addRoleID)
		assert.Equal(t, int64(21), apiClient.addClientID)
		assert.JSONEq(t, `{"Success":true}`, rec.Body.String())
	})

	t.Run("forwards already-holds refusal", func(t *testing.T) {
		apiClient := &roleClientsAddFakeAPI{
			addErr: &apiclient.APIError{
				Code:       i18n.ErrCodeRoleClientAlreadyHolds,
				Message:    "Client already holds this role.",
				StatusCode: http.StatusBadRequest,
			},
		}
		req := handlertest.Request(http.MethodPost, "/admin/roles/4/clients/add?clientId=21",
			handlertest.WithAccessToken(), handlertest.WithPathValue("roleId", "4"))
		rec := httptest.NewRecorder()

		HandleClientsAddPost(render.New(fstest.MapFS{}, nil), apiClient, nil, "").ServeHTTP(rec, req)

		require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
		var body map[string]interface{}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
		assert.Equal(t, i18n.ErrCodeRoleClientAlreadyHolds, body["error"])
		assert.Equal(t, "Client already holds this role.", body["error_description"])
	})

	t.Run("missing or invalid clientId returns JSON 404 without calling API", func(t *testing.T) {
		apiClient := &roleClientsAddFakeAPI{}
		req := handlertest.Request(http.MethodPost, "/admin/roles/4/clients/add",
			handlertest.WithAccessToken(), handlertest.WithPathValue("roleId", "4"))
		rec := httptest.NewRecorder()

		HandleClientsAddPost(render.New(fstest.MapFS{}, nil), apiClient, nil, "").ServeHTTP(rec, req)

		require.Equal(t, http.StatusNotFound, rec.Code)
		assert.Equal(t, 0, apiClient.addCalls)
	})
}
