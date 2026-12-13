package adminclienthandlers

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/pagination"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/core/api"
)

// clientPermissionsSaveAPIClient records the request the save hands the API and answers it with err.
type clientPermissionsSaveAPIClient struct {
	client        *api.ClientResponse
	perms         []api.PermissionResponse
	resources     []api.ResourceResponse
	resourcePerms map[int64][]api.PermissionResponse
	err           error
	sent          *api.UpdateClientPermissionsRequest
}

func (s *clientPermissionsSaveAPIClient) UpdateClientPermissions(_ context.Context, _ string, _ int64, request *api.UpdateClientPermissionsRequest) error {
	s.sent = request
	return s.err
}

func (s *clientPermissionsSaveAPIClient) GetLookupResources(context.Context, string) ([]api.LookupResourceResponse, error) {
	out := make([]api.LookupResourceResponse, len(s.resources))
	for i, r := range s.resources {
		out[i] = api.LookupResourceResponse{ID: r.ID, ResourceIdentifier: r.ResourceIdentifier, Description: r.Description}
	}
	return out, nil
}

func (s *clientPermissionsSaveAPIClient) GetLookupResourcePermissions(_ context.Context, _ string, resourceID int64) ([]api.LookupPermissionResponse, error) {
	perms := s.resourcePerms[resourceID]
	out := make([]api.LookupPermissionResponse, len(perms))
	for i, p := range perms {
		out[i] = api.LookupPermissionResponse{ID: p.ID, PermissionIdentifier: p.PermissionIdentifier, Description: p.Description}
	}
	return out, nil
}

func (s *clientPermissionsSaveAPIClient) GetClientPermissions(context.Context, string, int64) (*api.ClientResponse, []api.PermissionResponse, error) {
	if s.client != nil {
		return s.client, s.perms, nil
	}
	return &api.ClientResponse{ID: 5, ClientIdentifier: "portal"}, nil, nil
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
			body:         `{"clientId":5,"assignedPermissionsIds":[4,6],"expectedPermissionIds":[3,4]}`,
			wantWanted:   []int64{4, 6},
			wantExpected: []int64{3, 4},
			wantWire:     `"expectedPermissionIds":[3,4]`,
		},
		{
			name:         "an empty loaded set stays an empty list",
			body:         `{"clientId":5,"assignedPermissionsIds":[6],"expectedPermissionIds":[]}`,
			wantWanted:   []int64{6},
			wantExpected: []int64{},
			wantWire:     `"expectedPermissionIds":[]`,
		},
		{
			name:         "an absent loaded set stays absent",
			body:         `{"clientId":5,"assignedPermissionsIds":[6]}`,
			wantWanted:   []int64{6},
			wantExpected: nil,
			wantWire:     `"expectedPermissionIds":null`,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			httpHelper := render.New(nil, nil)
			req := handlertest.Request(http.MethodPost, "/admin/clients/5/permissions",
				handlertest.WithAccessToken(),
				handlertest.WithBody(bytes.NewBufferString(tc.body)),
			)

			// The API refuses, so the handler returns before the nil session is touched; the
			// request it sent is what is under test.
			stub := &clientPermissionsSaveAPIClient{err: &apiclient.APIError{Code: "VALIDATION_ERROR", Message: "refused", StatusCode: http.StatusBadRequest}}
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
	req := handlertest.Request(http.MethodPost, "/admin/clients/5/permissions",
		handlertest.WithAccessToken(),
		handlertest.WithBody(bytes.NewBufferString(`{"clientId":5,"assignedPermissionsIds":[6],"expectedPermissionIds":[3]}`)),
	)
	rec := httptest.NewRecorder()

	stub := &clientPermissionsSaveAPIClient{err: &apiclient.APIError{Code: "CONCURRENT_UPDATE", Message: sentence, StatusCode: http.StatusConflict}}
	HandlePermissionsPost(httpHelper, nil, stub, nil, "").ServeHTTP(rec, req)

	assert.Equal(t, http.StatusConflict, rec.Code)
	var response map[string]string
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &response))
	assert.Equal(t, "CONCURRENT_UPDATE", response["error"])
	assert.Equal(t, sentence, response["error_description"])
}

// On the admin console's own client, authserver:browser-sessions is locked in the list and the
// save keeps the stored grant even if a crafted request omits it (#1033 decisions 5 and 11). On a
// broken row missing authserver:browser-sessions, the save sends the posted set without it and
// forwards the API's 400 refusal to the browser.
func TestHandlePermissionsPost_KeepsBrowserSessionsOnAdminConsoleClient(t *testing.T) {
	browserSessionsPerm := api.PermissionResponse{
		ID:                   5,
		PermissionIdentifier: "browser-sessions",
		Resource:             api.ResourceResponse{ResourceIdentifier: "authserver"},
	}
	otherPerm := api.PermissionResponse{
		ID:                   9,
		PermissionIdentifier: "read",
		Resource:             api.ResourceResponse{ResourceIdentifier: "orders-api"},
	}

	t.Run("healthy console client keeps stored browser-sessions grant even if omitted", func(t *testing.T) {
		httpHelper := render.New(nil, nil)
		req := handlertest.Request(http.MethodPost, "/admin/clients/1/permissions",
			handlertest.WithAccessToken(),
			handlertest.WithBody(bytes.NewBufferString(`{"clientId":1,"assignedPermissionsIds":[9],"expectedPermissionIds":[5,9]}`)),
		)
		stub := &clientPermissionsSaveAPIClient{
			client: &api.ClientResponse{ID: 1, ClientIdentifier: "admin-console-client", IsSystemLevelClient: true},
			perms:  []api.PermissionResponse{browserSessionsPerm, otherPerm},
			err:    &apiclient.APIError{Code: "VALIDATION_ERROR", Message: "stopped after capture", StatusCode: http.StatusBadRequest},
		}

		HandlePermissionsPost(httpHelper, nil, stub, nil, "").ServeHTTP(httptest.NewRecorder(), req)

		require.NotNil(t, stub.sent)
		assert.ElementsMatch(t, []int64{5, 9}, stub.sent.PermissionIDs, "stored browser-sessions grant is kept")
		assert.Equal(t, []int64{5, 9}, stub.sent.ExpectedPermissionIDs)
	})

	t.Run("broken console client missing browser-sessions forwards the API refusal", func(t *testing.T) {
		const refusal = "The admin console's client requires the authserver:browser-sessions permission."
		httpHelper := render.New(nil, nil)
		req := handlertest.Request(http.MethodPost, "/admin/clients/1/permissions",
			handlertest.WithAccessToken(),
			handlertest.WithBody(bytes.NewBufferString(`{"clientId":1,"assignedPermissionsIds":[9],"expectedPermissionIds":[]}`)),
		)
		rec := httptest.NewRecorder()
		stub := &clientPermissionsSaveAPIClient{
			client:        &api.ClientResponse{ID: 1, ClientIdentifier: "admin-console-client", IsSystemLevelClient: true},
			perms:         nil,
			resources:     []api.ResourceResponse{{ID: 1, ResourceIdentifier: "authserver"}},
			resourcePerms: map[int64][]api.PermissionResponse{1: {browserSessionsPerm}},
			err: &apiclient.APIError{
				Code:       "handler.client_permissions.admin_console_browser_sessions_required",
				Message:    refusal,
				StatusCode: http.StatusBadRequest,
			},
		}

		HandlePermissionsPost(httpHelper, nil, stub, nil, "").ServeHTTP(rec, req)

		require.NotNil(t, stub.sent)
		assert.Equal(t, []int64{9}, stub.sent.PermissionIDs, "broken row does not invent the missing grant")
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		var response map[string]string
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &response))
		assert.Equal(t, "handler.client_permissions.admin_console_browser_sessions_required", response["error"])
		assert.Equal(t, refusal, response["error_description"])
	})

	t.Run("broken console client missing browser-sessions strips browser-sessions if submitted", func(t *testing.T) {
		const refusal = "The admin console's client requires the authserver:browser-sessions permission."
		for _, tc := range []struct {
			name     string
			body     string
			wantSent []int64
		}{
			{
				name:     "alongside another permission",
				body:     `{"clientId":1,"assignedPermissionsIds":[5,9],"expectedPermissionIds":[]}`,
				wantSent: []int64{9},
			},
			{
				name:     "submitted alone",
				body:     `{"clientId":1,"assignedPermissionsIds":[5],"expectedPermissionIds":[]}`,
				wantSent: []int64{},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				httpHelper := render.New(nil, nil)
				req := handlertest.Request(http.MethodPost, "/admin/clients/1/permissions",
					withTestScope("openid authserver:manage"),
					handlertest.WithBody(bytes.NewBufferString(tc.body)),
				)
				rec := httptest.NewRecorder()
				stub := &clientPermissionsSaveAPIClient{
					client:        &api.ClientResponse{ID: 1, ClientIdentifier: "admin-console-client", IsSystemLevelClient: true},
					perms:         nil,
					resources:     []api.ResourceResponse{{ID: 1, ResourceIdentifier: "authserver"}},
					resourcePerms: map[int64][]api.PermissionResponse{1: {browserSessionsPerm}},
					err: &apiclient.APIError{
						Code:       "handler.client_permissions.admin_console_browser_sessions_required",
						Message:    refusal,
						StatusCode: http.StatusBadRequest,
					},
				}

				HandlePermissionsPost(httpHelper, nil, stub, nil, "").ServeHTTP(rec, req)

				require.NotNil(t, stub.sent)
				assert.Equal(t, tc.wantSent, stub.sent.PermissionIDs, "stored absence of browser-sessions is preserved")
				assert.Equal(t, http.StatusBadRequest, rec.Code)
				var response map[string]string
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &response))
				assert.Equal(t, "handler.client_permissions.admin_console_browser_sessions_required", response["error"])
				assert.Equal(t, refusal, response["error_description"])
			})
		}
	})

	t.Run("ordinary client can remove browser-sessions", func(t *testing.T) {
		httpHelper := render.New(nil, nil)
		req := handlertest.Request(http.MethodPost, "/admin/clients/7/permissions",
			handlertest.WithAccessToken(),
			handlertest.WithBody(bytes.NewBufferString(`{"clientId":7,"assignedPermissionsIds":[9],"expectedPermissionIds":[5,9]}`)),
		)
		stub := &clientPermissionsSaveAPIClient{
			client: &api.ClientResponse{ID: 7, ClientIdentifier: "ops-tool", IsSystemLevelClient: false},
			perms:  []api.PermissionResponse{browserSessionsPerm, otherPerm},
			err:    &apiclient.APIError{Code: "VALIDATION_ERROR", Message: "stopped after capture", StatusCode: http.StatusBadRequest},
		}

		HandlePermissionsPost(httpHelper, nil, stub, nil, "").ServeHTTP(httptest.NewRecorder(), req)

		require.NotNil(t, stub.sent)
		assert.Equal(t, []int64{9}, stub.sent.PermissionIDs)
	})

	t.Run("ordinary client missing browser-sessions can add it", func(t *testing.T) {
		httpHelper := render.New(nil, nil)
		req := handlertest.Request(http.MethodPost, "/admin/clients/7/permissions",
			handlertest.WithAccessToken(),
			handlertest.WithBody(bytes.NewBufferString(`{"clientId":7,"assignedPermissionsIds":[5,9],"expectedPermissionIds":[]}`)),
		)
		stub := &clientPermissionsSaveAPIClient{
			client: &api.ClientResponse{ID: 7, ClientIdentifier: "ops-tool", IsSystemLevelClient: false},
			perms:  nil,
			err:    &apiclient.APIError{Code: "VALIDATION_ERROR", Message: "stopped after capture", StatusCode: http.StatusBadRequest},
		}

		HandlePermissionsPost(httpHelper, nil, stub, nil, "").ServeHTTP(httptest.NewRecorder(), req)

		require.NotNil(t, stub.sent)
		assert.Equal(t, []int64{5, 9}, stub.sent.PermissionIDs)
	})
}

func TestHandlePermissionsGet_EffectivePermissionsPagingAndClamping(t *testing.T) {
	t.Run("reads effectivePage, passes enabled flag, and keeps direct grants separate from inherited rows", func(t *testing.T) {
		stub := &abilityPermissionsAPI{
			envelope: &api.GetClientResponse{
				Client: api.ClientResponse{
					ID:                       7,
					ClientIdentifier:         "warehouse-sync",
					Enabled:                  false,
					ClientCredentialsEnabled: true,
				},
				CallerCan: api.ClientCallerCanResponse{Change: true},
			},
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

		httpHelper := &stubHTTPHelper{}
		req := handlertest.Request(http.MethodGet, "/admin/clients/7/permissions?effectivePage=2",
			withTestScope("openid authserver:read-clients"),
			handlertest.WithPathValue("clientId", "7"),
		)

		HandlePermissionsGet(httpHelper, newTestSessionStore(), stub).ServeHTTP(httptest.NewRecorder(), req)

		require.NoError(t, httpHelper.err)
		assert.Equal(t, []int{2}, stub.effectivePages)
		assert.Equal(t, "/admin/clients/7/permissions", httpHelper.bind["effectivePaginatorLink"])

		effective, ok := httpHelper.bind["effectivePermissions"].(*api.GetEffectivePermissionsResponse)
		require.True(t, ok, "expected effectivePermissions in bind")
		assert.Equal(t, 25, effective.Total)
		assert.Equal(t, 2, effective.Page)
		require.Len(t, effective.Permissions, 2)

		p, ok := httpHelper.bind["effectivePaginator"].(*pagination.Paginator)
		require.True(t, ok, "expected effectivePaginator in bind")
		assert.True(t, p.HasPrevious)
		assert.True(t, p.HasNext)

		bound := httpHelper.bind["client"].(ClientPermissions)
		assert.False(t, bound.Enabled, "disabled status must reach the template")
		assert.Equal(t, []GrantedPermission{
			{ID: 1, Scope: "orders-api:refund", IsAdministrative: false},
		}, bound.Permissions, "direct grants stay separate from inherited effective permissions")
	})

	t.Run("clamps out-of-range effectivePage and reloads at the last page", func(t *testing.T) {
		stub := &abilityPermissionsAPI{
			envelope: &api.GetClientResponse{
				Client:    api.ClientResponse{ID: 7, ClientIdentifier: "warehouse-sync", Enabled: true, ClientCredentialsEnabled: true},
				CallerCan: api.ClientCallerCanResponse{Change: true},
			},
			effectiveResp: &api.GetEffectivePermissionsResponse{
				Permissions: []api.EffectivePermissionResponse{
					{ID: 2, PermissionIdentifier: "read", ResourceID: 11, ResourceIdentifier: "stock-api", Routes: []api.PermissionRouteResponse{{Kind: api.PermissionRouteKindDirect}}},
				},
				Total: 15, // 2 pages of 10
			},
		}

		httpHelper := &stubHTTPHelper{}
		req := handlertest.Request(http.MethodGet, "/admin/clients/7/permissions?effectivePage=9",
			withTestScope("openid authserver:read-clients"),
			handlertest.WithPathValue("clientId", "7"),
		)

		HandlePermissionsGet(httpHelper, newTestSessionStore(), stub).ServeHTTP(httptest.NewRecorder(), req)

		require.NoError(t, httpHelper.err)
		assert.Equal(t, []int{9, 2}, stub.effectivePages)
		effective, ok := httpHelper.bind["effectivePermissions"].(*api.GetEffectivePermissionsResponse)
		require.True(t, ok)
		assert.Equal(t, 2, effective.Page)
	})

	t.Run("classifies effective permissions API errors", func(t *testing.T) {
		stub := &abilityPermissionsAPI{
			envelope: &api.GetClientResponse{
				Client:    api.ClientResponse{ID: 7, ClientIdentifier: "warehouse-sync", Enabled: true, ClientCredentialsEnabled: true},
				CallerCan: api.ClientCallerCanResponse{Change: true},
			},
			effectiveErr: &apiclient.APIError{Code: "INTERNAL_SERVER_ERROR", Message: "boom", StatusCode: http.StatusInternalServerError},
		}

		httpHelper := &stubHTTPHelper{}
		req := handlertest.Request(http.MethodGet, "/admin/clients/7/permissions",
			withTestScope("openid authserver:read-clients"),
			handlertest.WithPathValue("clientId", "7"),
		)

		HandlePermissionsGet(httpHelper, newTestSessionStore(), stub).ServeHTTP(httptest.NewRecorder(), req)

		require.Error(t, httpHelper.err)
	})
}
