package adminclienthandlers

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
)

type clientGroupsFakeAPI struct {
	client         *api.ClientResponse
	callerCan      api.ClientCallerCanResponse
	clientGroups   []api.LookupGroupResponse
	holdingsByID   map[int64]*api.GetGroupHoldingsResponse
	lookupGroups   []api.LookupGroupResponse
	getClientErr   error
	getGroupsErr   error
	getHoldingsErr error
	getLookupErr   error
	updateErr      error
	lookupCalls    int
	holdingsCalls  []int64
	sentClientID   int64
	sentRequest    *api.UpdateClientGroupsRequest
}

func (f *clientGroupsFakeAPI) GetClient(_ context.Context, _ string, _ int64) (*api.GetClientResponse, error) {
	if f.getClientErr != nil {
		return nil, f.getClientErr
	}
	if f.client == nil {
		return nil, nil
	}
	return &api.GetClientResponse{
		Client:    *f.client,
		CallerCan: f.callerCan,
	}, nil
}

func (f *clientGroupsFakeAPI) GetClientGroups(_ context.Context, _ string, _ int64) (*api.ClientResponse, []api.LookupGroupResponse, error) {
	if f.getGroupsErr != nil {
		return nil, nil, f.getGroupsErr
	}
	return f.client, f.clientGroups, nil
}

func (f *clientGroupsFakeAPI) GetGroupHoldings(_ context.Context, _ string, groupID int64) (*api.GetGroupHoldingsResponse, error) {
	f.holdingsCalls = append(f.holdingsCalls, groupID)
	if f.getHoldingsErr != nil {
		return nil, f.getHoldingsErr
	}
	if f.holdingsByID == nil {
		return nil, nil
	}
	return f.holdingsByID[groupID], nil
}

func (f *clientGroupsFakeAPI) GetLookupGroups(_ context.Context, _ string) ([]api.LookupGroupResponse, error) {
	f.lookupCalls++
	if f.getLookupErr != nil {
		return nil, f.getLookupErr
	}
	return f.lookupGroups, nil
}

func (f *clientGroupsFakeAPI) UpdateClientGroups(_ context.Context, _ string, clientID int64, request *api.UpdateClientGroupsRequest) (*api.ClientResponse, []api.LookupGroupResponse, error) {
	f.sentClientID = clientID
	f.sentRequest = request
	if f.updateErr != nil {
		return nil, nil, f.updateErr
	}
	return f.client, f.clientGroups, nil
}

func TestHandleGroupsGet_BindsSortedHoldingsAndGatesLookup(t *testing.T) {
	client := &api.ClientResponse{
		ID:                       7,
		ClientIdentifier:         "warehouse-sync",
		ClientCredentialsEnabled: false,
		IsPublic:                 true,
		IsSystemLevelClient:      false,
	}
	holdings := map[int64]*api.GetGroupHoldingsResponse{
		5: {
			Group: api.LookupGroupResponse{ID: 5, GroupIdentifier: "ops-team", Description: "Operations"},
			Permissions: []api.PermissionResponse{
				{ID: 2, PermissionIdentifier: "write", Resource: api.ResourceResponse{ResourceIdentifier: "orders"}},
				{ID: 1, PermissionIdentifier: "read", Resource: api.ResourceResponse{ResourceIdentifier: "billing"}},
			},
			Roles: []api.RoleResponse{
				{ID: 9, RoleIdentifier: "support-agent"},
				{ID: 4, RoleIdentifier: "billing-viewer"},
			},
			CallerCan: api.GroupHoldingsCallerCanResponse{ChangeClientMembers: true},
		},
		2: {
			Group:       api.LookupGroupResponse{ID: 2, GroupIdentifier: "alpha-admins", Description: "Admins"},
			Permissions: []api.PermissionResponse{{ID: 3, PermissionIdentifier: "manage", Resource: api.ResourceResponse{ResourceIdentifier: "authserver"}}},
			CallerCan:   api.GroupHoldingsCallerCanResponse{ChangeClientMembers: false},
		},
	}

	t.Run("manage-clients with callerCan.change loads sorted holdings and group lookup choices", func(t *testing.T) {
		fakeAPI := &clientGroupsFakeAPI{
			client:    client,
			callerCan: api.ClientCallerCanResponse{Change: true},
			clientGroups: []api.LookupGroupResponse{
				{ID: 5, GroupIdentifier: "ops-team", Description: "Operations"},
				{ID: 2, GroupIdentifier: "alpha-admins", Description: "Admins"},
			},
			holdingsByID: holdings,
			lookupGroups: []api.LookupGroupResponse{
				{ID: 2, GroupIdentifier: "alpha-admins", Description: "Admins"},
				{ID: 5, GroupIdentifier: "ops-team", Description: "Operations"},
				{ID: 8, GroupIdentifier: "warehouse", Description: "Warehouse services"},
			},
		}
		httpHelper := &stubHTTPHelper{}
		req := handlertest.Request(http.MethodGet, "/admin/clients/7/groups",
			withTestScope("openid authserver:manage-clients"), handlertest.WithPathValue("clientId", "7"))

		rec := httptest.NewRecorder()
		HandleGroupsGet(httpHelper, newTestSessionStore(), fakeAPI).ServeHTTP(rec, req)

		require.NoError(t, httpHelper.err)
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, 1, fakeAPI.lookupCalls)
		assert.Equal(t, []int64{2, 5}, fakeAPI.holdingsCalls)

		bound := httpHelper.bind["client"].(ClientGroups)
		assert.Equal(t, int64(7), bound.ClientID)
		assert.Equal(t, "warehouse-sync", bound.ClientIdentifier)
		assert.False(t, bound.ClientCredentialsEnabled)
		assert.True(t, bound.IsPublic)
		require.Len(t, bound.Groups, 2)
		assert.Equal(t, "alpha-admins", bound.Groups[0].GroupIdentifier)
		assert.False(t, bound.Groups[0].CanRemove)
		assert.Equal(t, []GroupPermission{{Scope: "authserver:manage"}}, bound.Groups[0].Permissions)
		assert.Equal(t, "ops-team", bound.Groups[1].GroupIdentifier)
		assert.True(t, bound.Groups[1].CanRemove)
		assert.Equal(t, []GroupPermission{{Scope: "billing:read"}, {Scope: "orders:write"}}, bound.Groups[1].Permissions)
		assert.Equal(t, []AssignedRole{
			{ID: 4, RoleIdentifier: "billing-viewer"},
			{ID: 9, RoleIdentifier: "support-agent"},
		}, bound.Groups[1].Roles)

		choices := httpHelper.bind["groupChoices"].([]render.Choice)
		require.Len(t, choices, 3)
		assert.Equal(t, "alpha-admins", choices[0].Identifier)
		assert.Equal(t, "warehouse", choices[2].Identifier)
	})

	t.Run("read-clients reads current holdings and skips lookup groups", func(t *testing.T) {
		fakeAPI := &clientGroupsFakeAPI{
			client:       client,
			callerCan:    api.ClientCallerCanResponse{Change: true},
			clientGroups: []api.LookupGroupResponse{{ID: 5, GroupIdentifier: "ops-team"}},
			holdingsByID: holdings,
			lookupGroups: []api.LookupGroupResponse{{ID: 8, GroupIdentifier: "warehouse"}},
		}
		httpHelper := &stubHTTPHelper{}
		req := handlertest.Request(http.MethodGet, "/admin/clients/7/groups",
			withTestScope("openid authserver:read-clients"), handlertest.WithPathValue("clientId", "7"))

		HandleGroupsGet(httpHelper, newTestSessionStore(), fakeAPI).ServeHTTP(httptest.NewRecorder(), req)

		require.NoError(t, httpHelper.err)
		assert.Zero(t, fakeAPI.lookupCalls, "read-clients does not hold lookup.groups or clients.write")
		assert.Equal(t, []int64{5}, fakeAPI.holdingsCalls)
		choices := httpHelper.bind["groupChoices"].([]render.Choice)
		assert.Empty(t, choices)
	})

	t.Run("manage-clients on blocked administrator client skips lookup groups", func(t *testing.T) {
		fakeAPI := &clientGroupsFakeAPI{
			client:       client,
			callerCan:    api.ClientCallerCanResponse{Change: false},
			clientGroups: []api.LookupGroupResponse{{ID: 2, GroupIdentifier: "alpha-admins"}},
			holdingsByID: holdings,
			lookupGroups: []api.LookupGroupResponse{{ID: 8, GroupIdentifier: "warehouse"}},
		}
		httpHelper := &stubHTTPHelper{}
		req := handlertest.Request(http.MethodGet, "/admin/clients/7/groups",
			withTestScope("openid authserver:manage-clients"), handlertest.WithPathValue("clientId", "7"))

		HandleGroupsGet(httpHelper, newTestSessionStore(), fakeAPI).ServeHTTP(httptest.NewRecorder(), req)

		require.NoError(t, httpHelper.err)
		assert.Zero(t, fakeAPI.lookupCalls, "blocked client draws no picker and must skip lookup.groups")
		assert.Equal(t, []int64{2}, fakeAPI.holdingsCalls)
	})

	t.Run("not found client answers 404", func(t *testing.T) {
		fakeAPI := &clientGroupsFakeAPI{
			getClientErr: &apiclient.APIError{StatusCode: http.StatusNotFound, Code: "NOT_FOUND", Message: "Client not found"},
		}
		httpHelper := &stubHTTPHelper{}
		req := handlertest.Request(http.MethodGet, "/admin/clients/999/groups",
			withTestScope("openid authserver:read-clients"), handlertest.WithPathValue("clientId", "999"))

		rec := httptest.NewRecorder()
		HandleGroupsGet(httpHelper, newTestSessionStore(), fakeAPI).ServeHTTP(rec, req)

		assert.Equal(t, http.StatusNotFound, rec.Code)
	})
}

func TestHandleGroupHoldingsGet_ReturnsSortedPreviewAndHandlesErrors(t *testing.T) {
	t.Run("returns sorted permissions, sorted roles and changeClientMembers flag", func(t *testing.T) {
		fakeAPI := &clientGroupsFakeAPI{
			holdingsByID: map[int64]*api.GetGroupHoldingsResponse{
				5: {
					Group: api.LookupGroupResponse{ID: 5, GroupIdentifier: "ops-team", Description: "Operations"},
					Permissions: []api.PermissionResponse{
						{ID: 2, PermissionIdentifier: "write", Resource: api.ResourceResponse{ResourceIdentifier: "orders"}},
						{ID: 1, PermissionIdentifier: "read", Resource: api.ResourceResponse{ResourceIdentifier: "billing"}},
					},
					Roles: []api.RoleResponse{
						{ID: 9, RoleIdentifier: "support-agent"},
						{ID: 4, RoleIdentifier: "billing-viewer"},
					},
					CallerCan: api.GroupHoldingsCallerCanResponse{ChangeClientMembers: false},
				},
			},
		}
		rec := httptest.NewRecorder()
		req := handlertest.Request(http.MethodGet, "/admin/clients/7/groups/5/holdings",
			withTestScope("openid authserver:manage-clients"),
			handlertest.WithPathValue("clientId", "7"),
			handlertest.WithPathValue("groupId", "5"))

		HandleGroupHoldingsGet(render.New(nil, nil), fakeAPI).ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.JSONEq(t, `{
			"id": 5,
			"groupIdentifier": "ops-team",
			"description": "Operations",
			"permissions": ["billing:read", "orders:write"],
			"roles": [{"id": 4, "roleIdentifier": "billing-viewer"}, {"id": 9, "roleIdentifier": "support-agent"}],
			"canChangeMembership": false
		}`, rec.Body.String())
	})

	t.Run("empty holdings serialize as empty arrays rather than null", func(t *testing.T) {
		fakeAPI := &clientGroupsFakeAPI{
			holdingsByID: map[int64]*api.GetGroupHoldingsResponse{
				5: {
					Group:     api.LookupGroupResponse{ID: 5, GroupIdentifier: "empty-team"},
					CallerCan: api.GroupHoldingsCallerCanResponse{ChangeClientMembers: true},
				},
			},
		}
		rec := httptest.NewRecorder()
		req := handlertest.Request(http.MethodGet, "/admin/clients/7/groups/5/holdings",
			withTestScope("openid authserver:manage-clients"),
			handlertest.WithPathValue("clientId", "7"),
			handlertest.WithPathValue("groupId", "5"))

		HandleGroupHoldingsGet(render.New(nil, nil), fakeAPI).ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.JSONEq(t, `{
			"id": 5,
			"groupIdentifier": "empty-team",
			"description": "",
			"permissions": [],
			"roles": [],
			"canChangeMembership": true
		}`, rec.Body.String())
	})

	t.Run("invalid ids and missing group answer 404 JSON", func(t *testing.T) {
		fakeAPI := &clientGroupsFakeAPI{
			getHoldingsErr: &apiclient.APIError{StatusCode: http.StatusNotFound, Code: "NOT_FOUND", Message: "Group not found"},
		}
		for _, tc := range []struct{ name, clientID, groupID string }{
			{"bad clientId", "abc", "5"},
			{"bad groupId", "7", "xyz"},
			{"missing group", "7", "999"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rec := httptest.NewRecorder()
				req := handlertest.Request(http.MethodGet, "/admin/clients/"+tc.clientID+"/groups/"+tc.groupID+"/holdings",
					withTestScope("openid authserver:manage-clients"),
					handlertest.WithPathValue("clientId", tc.clientID),
					handlertest.WithPathValue("groupId", tc.groupID))

				HandleGroupHoldingsGet(render.New(nil, nil), fakeAPI).ServeHTTP(rec, req)

				assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
				assert.Contains(t, rec.Body.String(), `"not_found"`)
			})
		}
	})
}

func TestHandleGroupsPost_ForwardsRequestSetsFlashAndClassifiesRefusals(t *testing.T) {
	postReq := func(clientID, body string) *http.Request {
		return handlertest.Request(http.MethodPost, "/admin/clients/"+clientID+"/groups",
			withTestScope("openid authserver:manage-clients"),
			handlertest.WithPathValue("clientId", clientID),
			handlertest.WithBody(bytes.NewBufferString(body)),
		)
	}

	t.Run("saves groupIds and expectedGroupIds and sets savedSuccessfully flash", func(t *testing.T) {
		fakeAPI := &clientGroupsFakeAPI{client: &api.ClientResponse{ID: 7}}
		store := newTestSessionStore()
		rec := httptest.NewRecorder()

		HandleGroupsPost(render.New(nil, nil), store, fakeAPI, nil, "").ServeHTTP(rec, postReq("7", `{"groupIds":[5,8],"expectedGroupIds":[]}`))

		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.JSONEq(t, `{"Success":true}`, rec.Body.String())
		assert.Equal(t, int64(7), fakeAPI.sentClientID)
		require.NotNil(t, fakeAPI.sentRequest)
		assert.Equal(t, []int64{5, 8}, fakeAPI.sentRequest.GroupIDs)
		assert.Equal(t, []int64{}, fakeAPI.sentRequest.ExpectedGroupIDs)

		reloadReq := httptest.NewRequest(http.MethodGet, "/admin/clients/7/groups", nil)
		for _, c := range rec.Result().Cookies() {
			reloadReq.AddCookie(c)
		}
		sess, err := store.Get(reloadReq, builtin.AdminConsoleSessionName)
		require.NoError(t, err)
		val, ok := sess.TakeFlash("/admin/clients/7/groups", "savedSuccessfully")
		assert.True(t, ok)
		assert.Equal(t, "true", val)
	})

	t.Run("stale 409 CONCURRENT_UPDATE and 403 MANAGE_SCOPE_REQUIRED pass through JSON error classifier", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			apiErr     *apiclient.APIError
			wantStatus int
		}{
			{
				name:       "concurrent update",
				apiErr:     &apiclient.APIError{StatusCode: http.StatusConflict, Code: "CONCURRENT_UPDATE", Message: "Groups were updated elsewhere."},
				wantStatus: http.StatusConflict,
			},
			{
				name:       "manage scope required",
				apiErr:     &apiclient.APIError{StatusCode: http.StatusForbidden, Code: "MANAGE_SCOPE_REQUIRED", Message: "Requires authserver:manage"},
				wantStatus: http.StatusForbidden,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				fakeAPI := &clientGroupsFakeAPI{updateErr: tc.apiErr}
				rec := httptest.NewRecorder()
				HandleGroupsPost(render.New(nil, nil), newTestSessionStore(), fakeAPI, nil, "").ServeHTTP(rec, postReq("7", `{"groupIds":[5],"expectedGroupIds":[]}`))
				assert.Equal(t, tc.wantStatus, rec.Code, rec.Body.String())
			})
		}
	})

	t.Run("malformed JSON answers 400", func(t *testing.T) {
		fakeAPI := &clientGroupsFakeAPI{}
		rec := httptest.NewRecorder()
		HandleGroupsPost(render.New(nil, nil), newTestSessionStore(), fakeAPI, nil, "").ServeHTTP(rec, postReq("7", `{not-json`))
		assert.Equal(t, http.StatusBadRequest, rec.Code)
	})
}
