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
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
)

type clientRolesFakeAPI struct {
	client       *api.ClientResponse
	clientRoles  []api.RoleResponse
	getClientErr error
	allRoles     []api.RoleResponse
	roleCan      map[int64]bool
	getAllErr    error
	updateErr    error
	sentClientID int64
	sentRequest  *api.UpdateClientRolesRequest
	getAllCalls  int
}

func (f *clientRolesFakeAPI) GetClient(_ context.Context, _ string, _ int64) (*api.GetClientResponse, error) {
	if f.getClientErr != nil {
		return nil, f.getClientErr
	}
	if f.client == nil {
		return nil, nil
	}
	return &api.GetClientResponse{
		Client:    *f.client,
		CallerCan: api.ClientCallerCanResponse{Change: true},
	}, nil
}

func (f *clientRolesFakeAPI) GetClientRoles(_ context.Context, _ string, _ int64) (*api.ClientResponse, []api.RoleResponse, error) {
	return f.client, f.clientRoles, f.getClientErr
}

func (f *clientRolesFakeAPI) GetAllRoles(_ context.Context, _ string) ([]api.RoleResponse, error) {
	f.getAllCalls++
	return f.allRoles, f.getAllErr
}

func (f *clientRolesFakeAPI) GetRoles(_ context.Context, _ string) ([]api.RoleListItemResponse, error) {
	f.getAllCalls++
	if f.getAllErr != nil {
		return nil, f.getAllErr
	}
	items := make([]api.RoleListItemResponse, len(f.allRoles))
	for i, r := range f.allRoles {
		change := true
		if f.roleCan != nil {
			change = f.roleCan[r.ID]
		}
		items[i] = api.RoleListItemResponse{
			RoleResponse: r,
			CallerCan:    api.RoleCallerCanResponse{Change: change},
		}
	}
	return items, nil
}

func (f *clientRolesFakeAPI) UpdateClientRoles(_ context.Context, _ string, clientID int64, request *api.UpdateClientRolesRequest) error {
	f.sentClientID = clientID
	f.sentRequest = request
	return f.updateErr
}

func postClientRoles(clientID, body string) *http.Request {
	return handlertest.Request(http.MethodPost, "/admin/clients/"+clientID+"/roles",
		withTestScope("openid authserver:manage"),
		handlertest.WithPathValue("clientId", clientID),
		handlertest.WithBody(bytes.NewBufferString(body)),
	)
}

func TestHandleRolesGet_BindsSortedDirectRolesClientFlagsAndAllRoleChoices(t *testing.T) {
	fakeAPI := &clientRolesFakeAPI{
		client: &api.ClientResponse{
			ID:                       7,
			ClientIdentifier:         "portal",
			ClientCredentialsEnabled: false,
			IsPublic:                 true,
			IsSystemLevelClient:      false,
		},
		clientRoles: []api.RoleResponse{
			{ID: 9, RoleIdentifier: "support-agent"},
			{ID: 4, RoleIdentifier: "billing-viewer"},
		},
		allRoles: []api.RoleResponse{
			{ID: 9, RoleIdentifier: "support-agent", Description: "Support"},
			{ID: 4, RoleIdentifier: "billing-viewer", Description: "Billing"},
		},
	}
	var gotTemplate string
	var gotBind map[string]interface{}
	helper := &capturingClientHTTPHelper{
		onRender: func(_ string, templateName string, data map[string]interface{}) {
			gotTemplate = templateName
			gotBind = data
		},
	}
	req := handlertest.Request(http.MethodGet, "/admin/clients/7/roles",
		withTestScope("openid authserver:manage"),
		handlertest.WithPathValue("clientId", "7"),
	)

	HandleRolesGet(helper, newTestSessionStore(), fakeAPI).ServeHTTP(httptest.NewRecorder(), req)

	assert.Equal(t, "/admin_clients_roles.html", gotTemplate)
	require.NotNil(t, gotBind)
	client, ok := gotBind["client"].(ClientRoles)
	require.True(t, ok)
	assert.Equal(t, int64(7), client.ClientID)
	assert.Equal(t, "portal", client.ClientIdentifier)
	assert.True(t, client.IsPublic)
	assert.False(t, client.ClientCredentialsEnabled)
	assert.False(t, client.IsSystemLevelClient)
	assert.Equal(t, []AssignedRole{
		{ID: 4, RoleIdentifier: "billing-viewer"},
		{ID: 9, RoleIdentifier: "support-agent"},
	}, client.Roles)
	choices, ok := gotBind["roleChoices"].([]render.Choice)
	require.True(t, ok)
	require.Len(t, choices, 2)
	assert.Equal(t, "billing-viewer", choices[0].Identifier)
	assert.Equal(t, "support-agent", choices[1].Identifier)
}

func TestHandleRolesGet_MissingClientShowsNotFound(t *testing.T) {
	fakeAPI := &clientRolesFakeAPI{
		getClientErr: &apiclient.APIError{Code: "NOT_FOUND", Message: "Client not found", StatusCode: http.StatusNotFound},
	}
	notFoundCalled := false
	helper := &capturingClientHTTPHelper{onNotFound: func() { notFoundCalled = true }}
	req := handlertest.Request(http.MethodGet, "/admin/clients/999/roles",
		handlertest.WithAccessToken(),
		handlertest.WithPathValue("clientId", "999"),
	)

	HandleRolesGet(helper, newTestSessionStore(), fakeAPI).ServeHTTP(httptest.NewRecorder(), req)

	assert.True(t, notFoundCalled)
	assert.Zero(t, fakeAPI.getAllCalls)
}

func TestHandleRolesPost_SendsTheLoadedList(t *testing.T) {
	testCases := []struct {
		name         string
		body         string
		wantWanted   []int64
		wantExpected []int64
		wantWire     string
	}{
		{
			name:         "the loaded set passes through beside the wanted one",
			body:         `{"roleIds":[4,6],"expectedRoleIds":[3,4]}`,
			wantWanted:   []int64{4, 6},
			wantExpected: []int64{3, 4},
			wantWire:     `"expectedRoleIds":[3,4]`,
		},
		{
			name:         "an empty loaded set stays an empty list",
			body:         `{"roleIds":[6],"expectedRoleIds":[]}`,
			wantWanted:   []int64{6},
			wantExpected: []int64{},
			wantWire:     `"expectedRoleIds":[]`,
		},
		{
			name:         "an absent loaded set stays absent",
			body:         `{"roleIds":[6]}`,
			wantWanted:   []int64{6},
			wantExpected: nil,
			wantWire:     `"expectedRoleIds":null`,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			stub := &clientRolesFakeAPI{
				updateErr: &apiclient.APIError{Code: "VALIDATION_ERROR", Message: "refused", StatusCode: http.StatusBadRequest},
			}
			HandleRolesPost(render.New(nil, nil), nil, stub, nil, "").ServeHTTP(httptest.NewRecorder(), postClientRoles("7", tc.body))

			require.NotNil(t, stub.sentRequest)
			assert.Equal(t, int64(7), stub.sentClientID)
			assert.Equal(t, tc.wantWanted, stub.sentRequest.RoleIDs)
			assert.Equal(t, tc.wantExpected, stub.sentRequest.ExpectedRoleIDs)
			wire, err := json.Marshal(stub.sentRequest)
			require.NoError(t, err)
			assert.Contains(t, string(wire), tc.wantWire)
		})
	}
}

func TestHandleRolesPost_ForwardsRefusals(t *testing.T) {
	apiErr := &apiclient.APIError{
		Code:       "CONCURRENT_UPDATE",
		Message:    "The list was changed by another save after it was loaded.",
		StatusCode: http.StatusConflict,
	}
	rec := httptest.NewRecorder()
	stub := &clientRolesFakeAPI{updateErr: apiErr}

	HandleRolesPost(render.New(nil, nil), nil, stub, nil, "").ServeHTTP(rec, postClientRoles("7", `{"roleIds":[6],"expectedRoleIds":[3]}`))

	assert.Equal(t, http.StatusConflict, rec.Code)
	var response map[string]string
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &response))
	assert.Equal(t, "CONCURRENT_UPDATE", response["error"])
	assert.Equal(t, apiErr.Message, response["error_description"])
}

func TestHandleRolesPost_ChosenRoleDeletedMeanwhileIsNamedWhileGoneClientIsNotFound(t *testing.T) {
	notFoundAPI := &apiclient.APIError{Code: "NOT_FOUND", Message: "not found", StatusCode: http.StatusNotFound}

	t.Run("chosen role deleted meanwhile is refused with a sentence naming it", func(t *testing.T) {
		stub := &clientRolesFakeAPI{
			client:    &api.ClientResponse{ID: 7, ClientIdentifier: "portal"},
			allRoles:  []api.RoleResponse{{ID: 4, RoleIdentifier: "billing-viewer"}},
			updateErr: notFoundAPI,
		}
		rec := httptest.NewRecorder()
		body := `{"roleIds":[4,9],"expectedRoleIds":[4],"roleIdentifiers":{"4":"billing-viewer","9":"order-manager"}}`

		HandleRolesPost(render.New(nil, nil), nil, stub, nil, "").ServeHTTP(rec, postClientRoles("7", body))

		assert.Equal(t, http.StatusConflict, rec.Code)
		var response struct {
			Error            string  `json:"error"`
			ErrorDescription string  `json:"error_description"`
			MissingRoleIDs   []int64 `json:"missingRoleIds"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &response))
		assert.Equal(t, "role_not_found", response.Error)
		assert.Contains(t, response.ErrorDescription, "order-manager")
		assert.Equal(t, []int64{9}, response.MissingRoleIDs)
	})

	t.Run("client gone answers not found", func(t *testing.T) {
		stub := &clientRolesFakeAPI{
			updateErr:    notFoundAPI,
			getClientErr: notFoundAPI,
		}
		rec := httptest.NewRecorder()
		body := `{"roleIds":[4,9],"expectedRoleIds":[4],"roleIdentifiers":{"4":"billing-viewer","9":"order-manager"}}`

		HandleRolesPost(render.New(nil, nil), nil, stub, nil, "").ServeHTTP(rec, postClientRoles("7", body))

		assert.Equal(t, http.StatusNotFound, rec.Code)
		var response map[string]string
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &response))
		assert.Equal(t, "not_found", response["error"])
		assert.Zero(t, stub.getAllCalls)
	})
}

func TestHandleRolesPost_SuccessSetsFlash(t *testing.T) {
	store := newTestSessionStore()
	stub := &clientRolesFakeAPI{}
	rec := httptest.NewRecorder()

	HandleRolesPost(render.New(nil, nil), store, stub, nil, "").ServeHTTP(rec, postClientRoles("7", `{"roleIds":[4],"expectedRoleIds":[]}`))

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.JSONEq(t, `{"Success":true}`, rec.Body.String())

	reloadReq := httptest.NewRequest(http.MethodGet, "/admin/clients/7/roles", nil)
	for _, c := range rec.Result().Cookies() {
		reloadReq.AddCookie(c)
	}
	sess, err := store.Get(reloadReq, builtin.AdminConsoleSessionName)
	require.NoError(t, err)
	val, ok := sess.TakeFlash("/admin/clients/7/roles", "savedSuccessfully")
	assert.True(t, ok)
	assert.Equal(t, "true", val)
}

type capturingClientHTTPHelper struct {
	onRender   func(layoutName, templateName string, data map[string]interface{})
	onNotFound func()
}

func (h *capturingClientHTTPHelper) RenderTemplate(_ http.ResponseWriter, _ *http.Request, layoutName, templateName string, data map[string]interface{}) error {
	if h.onRender != nil {
		h.onRender(layoutName, templateName, data)
	}
	return nil
}

func (*capturingClientHTTPHelper) InternalServerError(_ http.ResponseWriter, _ *http.Request, err error) {
	panic("unexpected InternalServerError: " + err.Error())
}

func (h *capturingClientHTTPHelper) NotFound(w http.ResponseWriter, _ *http.Request) {
	if h.onNotFound != nil {
		h.onNotFound()
	}
	w.WriteHeader(http.StatusNotFound)
}

func (*capturingClientHTTPHelper) JSONError(_ http.ResponseWriter, _ *http.Request, err error) {
	panic("unexpected JSONError: " + err.Error())
}

func (*capturingClientHTTPHelper) EncodeJSON(_ http.ResponseWriter, _ *http.Request, _ interface{}) {
	panic("unexpected EncodeJSON")
}
