package admingrouphandlers

import (
	"context"
	"encoding/json"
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
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/core/api"
)

type groupClientMembersSearchFake struct {
	group           api.GroupResponse
	callerCan       api.GroupCallerCanResponse
	allClients      []api.ClientResponse
	memberPages     [][]api.ClientResponse
	memberTotal     int
	clientCanChange map[int64]bool
	clientNotFound  map[int64]bool
	getAllCalls     int
	getClientCalls  int
	memberPagesRead int
}

func (f *groupClientMembersSearchFake) GetGroup(context.Context, string, int64) (*api.GetGroupResponse, error) {
	return &api.GetGroupResponse{Group: f.group, CallerCan: f.callerCan}, nil
}

func (f *groupClientMembersSearchFake) GetAllClients(context.Context, string) ([]api.ClientResponse, error) {
	f.getAllCalls++
	return f.allClients, nil
}

func (f *groupClientMembersSearchFake) GetGroupClientMembers(_ context.Context, _ string, _ int64, page, _ int) ([]api.ClientResponse, int, error) {
	f.memberPagesRead++
	idx := page - 1
	if idx < 0 || idx >= len(f.memberPages) {
		return nil, f.memberTotal, nil
	}
	return f.memberPages[idx], f.memberTotal, nil
}

func (f *groupClientMembersSearchFake) GetClient(_ context.Context, _ string, clientID int64) (*api.GetClientResponse, error) {
	f.getClientCalls++
	if f.clientNotFound[clientID] {
		return nil, &apiclient.APIError{Code: "NOT_FOUND", Message: "Client not found", StatusCode: http.StatusNotFound}
	}
	return &api.GetClientResponse{
		Client:    api.ClientResponse{ID: clientID},
		CallerCan: api.ClientCallerCanResponse{Change: f.clientCanChange[clientID]},
	}, nil
}

type groupClientMembersWriteFake struct {
	addCalls    int
	removeCalls int
	groupID     int64
	clientID    int64
	err         error
}

func (f *groupClientMembersWriteFake) AddClientToGroup(_ context.Context, _ string, groupID, clientID int64) error {
	f.addCalls++
	f.groupID, f.clientID = groupID, clientID
	return f.err
}

func (f *groupClientMembersWriteFake) RemoveClientFromGroup(_ context.Context, _ string, groupID, clientID int64) error {
	f.removeCalls++
	f.groupID, f.clientID = groupID, clientID
	return f.err
}

func TestHandleClientMembersAddGet_BindsGroupAndCallerCan(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_groups_members_clients_add.html").Once()

	apiClient := &groupClientMembersSearchFake{
		group:     api.GroupResponse{ID: 7, GroupIdentifier: "warehouse", Description: "Warehouse"},
		callerCan: api.GroupCallerCanResponse{Change: true},
	}
	req := handlertest.Request(http.MethodGet, "/admin/groups/7/members/clients/add",
		jwtWithScope("openid authserver:read-users authserver:manage-clients"),
		handlertest.WithPathValue("groupId", "7"),
	)

	HandleClientMembersAddGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

	bind := handlertest.Bind(t, httpHelper)
	assert.Equal(t, int64(7), bind["groupId"])
	assert.Equal(t, "warehouse", bind["groupIdentifier"])
	assert.Equal(t, api.GroupCallerCanResponse{Change: true}, bind["callerCan"])
}

func TestHandleClientMembersSearchGet_FiltersChecksBothEndsAndMatchesScriptContract(t *testing.T) {
	t.Run("empty query skips GetAllClients", func(t *testing.T) {
		apiClient := &groupClientMembersSearchFake{
			group:     api.GroupResponse{ID: 7},
			callerCan: api.GroupCallerCanResponse{Change: true},
		}
		req := handlertest.Request(http.MethodGet, "/admin/groups/7/members/clients/search?query=+++",
			jwtWithScope("openid authserver:read-users authserver:manage-clients"),
			handlertest.WithPathValue("groupId", "7"),
		)
		rec := httptest.NewRecorder()
		HandleClientMembersSearchGet(render.New(fstest.MapFS{}, nil), apiClient).ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)
		assert.Zero(t, apiClient.getAllCalls)
		assert.Equal(t, `{"Holders":null}`+"\n", rec.Body.String())
	})

	t.Run("marks existing members across pages and judges candidate client callerCan", func(t *testing.T) {
		apiClient := &groupClientMembersSearchFake{
			group:     api.GroupResponse{ID: 7, GroupIdentifier: "warehouse"},
			callerCan: api.GroupCallerCanResponse{Change: true},
			allClients: []api.ClientResponse{
				{ID: 10, ClientIdentifier: "warehouse-sync", Description: "Sync job"},
				{ID: 11, ClientIdentifier: "warehouse-admin", Description: "Admin tool"},
				{ID: 12, ClientIdentifier: "warehouse-member", Description: "Already in group"},
				{ID: 13, ClientIdentifier: "warehouse-gone", Description: "Deleted concurrently"},
				{ID: 14, ClientIdentifier: "billing-app", Description: "Other area"},
			},
			memberPages: [][]api.ClientResponse{
				{{ID: 99}},
				{{ID: 12}},
			},
			memberTotal:     2,
			clientCanChange: map[int64]bool{10: true, 11: false},
			clientNotFound:  map[int64]bool{13: true},
		}
		req := handlertest.Request(http.MethodGet, "/admin/groups/7/members/clients/search?query=WAREHOUSE",
			jwtWithScope("openid authserver:read-users authserver:manage-clients"),
			handlertest.WithPathValue("groupId", "7"),
		)
		rec := httptest.NewRecorder()

		HandleClientMembersSearchGet(render.New(fstest.MapFS{}, nil), apiClient).ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, 2, apiClient.memberPagesRead)
		assert.Equal(t, 3, apiClient.getClientCalls, "must skip GetClient for already-in-group member")

		var out ClientHolderSearchResult
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
		assert.Equal(t, []ClientHolderResult{
			{ID: 10, Identifier: "warehouse-sync", Description: "Sync job", AddedToGroup: false, CanChange: true},
			{ID: 11, Identifier: "warehouse-admin", Description: "Admin tool", AddedToGroup: false, CanChange: false},
			{ID: 12, Identifier: "warehouse-member", Description: "Already in group", AddedToGroup: true, CanChange: false},
			{ID: 13, Identifier: "warehouse-gone", Description: "Deleted concurrently", AddedToGroup: false, CanChange: false},
		}, out.Holders)
	})

	t.Run("administrative group sets CanChange false and skips GetClient", func(t *testing.T) {
		apiClient := &groupClientMembersSearchFake{
			group:           api.GroupResponse{ID: 7, GroupIdentifier: "admins"},
			callerCan:       api.GroupCallerCanResponse{Change: false},
			allClients:      []api.ClientResponse{{ID: 10, ClientIdentifier: "warehouse-sync"}},
			clientCanChange: map[int64]bool{10: true},
		}
		req := handlertest.Request(http.MethodGet, "/admin/groups/7/members/clients/search?query=sync",
			jwtWithScope("openid authserver:read-users authserver:manage-clients"),
			handlertest.WithPathValue("groupId", "7"),
		)
		rec := httptest.NewRecorder()

		HandleClientMembersSearchGet(render.New(fstest.MapFS{}, nil), apiClient).ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)
		assert.Zero(t, apiClient.getClientCalls)
		var out ClientHolderSearchResult
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
		require.Len(t, out.Holders, 1)
		assert.False(t, out.Holders[0].CanChange)
	})

	t.Run("full administrator marks non-member candidates changeable without calling GetClient", func(t *testing.T) {
		apiClient := &groupClientMembersSearchFake{
			group:      api.GroupResponse{ID: 7, GroupIdentifier: "admins"},
			callerCan:  api.GroupCallerCanResponse{Change: true},
			allClients: []api.ClientResponse{{ID: 10, ClientIdentifier: "warehouse-sync"}},
		}
		req := handlertest.Request(http.MethodGet, "/admin/groups/7/members/clients/search?query=sync",
			jwtWithScope("openid authserver:manage"),
			handlertest.WithPathValue("groupId", "7"),
		)
		rec := httptest.NewRecorder()

		HandleClientMembersSearchGet(render.New(fstest.MapFS{}, nil), apiClient).ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)
		assert.Zero(t, apiClient.getClientCalls)
		var out ClientHolderSearchResult
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
		require.Len(t, out.Holders, 1)
		assert.True(t, out.Holders[0].CanChange)
	})
}

func TestClientHolderResult_EveryFieldDeclaresItsKey(t *testing.T) {
	assert.Equal(t,
		[]string{"Id", "Identifier", "Description", "AddedToGroup", "CanChange"},
		jsonTags(t, reflect.TypeOf(ClientHolderResult{})))
}

func TestHandleClientMembersAddAndRemovePost_PassIDsAndClassifyStaleRefusals(t *testing.T) {
	t.Run("add forwards groupId and clientId", func(t *testing.T) {
		apiClient := &groupClientMembersWriteFake{}
		req := handlertest.Request(http.MethodPost, "/admin/groups/5/members/clients/add?clientId=13",
			handlertest.WithAccessToken(),
			handlertest.WithPathValue("groupId", "5"),
		)
		rec := httptest.NewRecorder()
		HandleClientMembersAddPost(render.New(nil, nil), apiClient, nil, "").ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, 1, apiClient.addCalls)
		assert.Equal(t, int64(5), apiClient.groupID)
		assert.Equal(t, int64(13), apiClient.clientID)
	})

	t.Run("remove forwards groupId and clientId", func(t *testing.T) {
		apiClient := &groupClientMembersWriteFake{}
		req := handlertest.Request(http.MethodPost, "/admin/groups/5/members/clients/remove/13",
			handlertest.WithAccessToken(),
			handlertest.WithPathValue("groupId", "5"),
			handlertest.WithPathValue("clientId", "13"),
		)
		rec := httptest.NewRecorder()
		HandleClientMembersRemovePost(render.New(nil, nil), apiClient, nil, "").ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, 1, apiClient.removeCalls)
		assert.Equal(t, int64(5), apiClient.groupID)
		assert.Equal(t, int64(13), apiClient.clientID)
	})

	t.Run("stale 403 manage-only refusal returns 403 JSON error", func(t *testing.T) {
		refusal := &apiclient.APIError{
			Code:       "MANAGE_SCOPE_REQUIRED",
			Message:    "Only a full administrator can perform this operation.",
			StatusCode: http.StatusForbidden,
		}
		for _, tc := range []struct {
			name string
			call func(*groupClientMembersWriteFake, *httptest.ResponseRecorder)
		}{
			{
				name: "add",
				call: func(f *groupClientMembersWriteFake, rec *httptest.ResponseRecorder) {
					req := handlertest.Request(http.MethodPost, "/admin/groups/5/members/clients/add?clientId=13",
						handlertest.WithAccessToken(),
						handlertest.WithPathValue("groupId", "5"),
					)
					HandleClientMembersAddPost(render.New(nil, nil), f, nil, "").ServeHTTP(rec, req)
				},
			},
			{
				name: "remove",
				call: func(f *groupClientMembersWriteFake, rec *httptest.ResponseRecorder) {
					req := handlertest.Request(http.MethodPost, "/admin/groups/5/members/clients/remove/13",
						handlertest.WithAccessToken(),
						handlertest.WithPathValue("groupId", "5"),
						handlertest.WithPathValue("clientId", "13"),
					)
					HandleClientMembersRemovePost(render.New(nil, nil), f, nil, "").ServeHTTP(rec, req)
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				apiClient := &groupClientMembersWriteFake{err: refusal}
				rec := httptest.NewRecorder()
				tc.call(apiClient, rec)
				assert.Equal(t, http.StatusForbidden, rec.Code)
				assert.Contains(t, rec.Body.String(), "authserver:manage")
			})
		}
	})
}
