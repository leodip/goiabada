package admingrouphandlers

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
	"github.com/leodip/goiabada/adminconsole/internal/sessionkeys"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/sessionstore"
	"github.com/leodip/goiabada/core/sessionstore/sessiontest"
)

type groupRolesFakeAPI struct {
	group       *api.GroupResponse
	groupRoles  []api.RoleResponse
	getGroupErr error
	allRoles    []api.RoleResponse
	getAllErr   error
	updateErr   error
	sentGroupID int64
	sentRequest *api.UpdateGroupRolesRequest
	getAllCalls int
}

func (f *groupRolesFakeAPI) GetGroup(_ context.Context, _ string, _ int64) (*api.GetGroupResponse, error) {
	if f.getGroupErr != nil {
		return nil, f.getGroupErr
	}
	if f.group == nil {
		return nil, nil
	}
	return &api.GetGroupResponse{Group: *f.group, CallerCan: api.GroupCallerCanResponse{Change: true, ChangeHoldings: true}}, nil
}

func (f *groupRolesFakeAPI) GetGroupRoles(_ context.Context, _ string, _ int64) (*api.GroupResponse, []api.RoleResponse, error) {
	return f.group, f.groupRoles, f.getGroupErr
}

func (f *groupRolesFakeAPI) GetAllRoles(_ context.Context, _ string) ([]api.RoleResponse, error) {
	f.getAllCalls++
	return f.allRoles, f.getAllErr
}

func (f *groupRolesFakeAPI) GetRoles(_ context.Context, _ string) ([]api.RoleListItemResponse, error) {
	f.getAllCalls++
	if f.getAllErr != nil {
		return nil, f.getAllErr
	}
	items := make([]api.RoleListItemResponse, len(f.allRoles))
	for i, r := range f.allRoles {
		items[i] = api.RoleListItemResponse{
			RoleResponse: r,
			CallerCan:    api.RoleCallerCanResponse{Change: true},
		}
	}
	return items, nil
}

func (f *groupRolesFakeAPI) UpdateGroupRoles(_ context.Context, _ string, groupID int64, request *api.UpdateGroupRolesRequest) error {
	f.sentGroupID = groupID
	f.sentRequest = request
	return f.updateErr
}

func newGroupRolesTestStore() *sessionstore.ServerSideStore {
	store, err := sessionstore.NewServerSideStore(
		sessiontest.NewMemoryBackend(),
		sessionkeys.JWT,
		false,
		sessionstore.BrowserSessionCookie,
		sessionstore.KeyPair{
			AuthenticationKey: []byte("12345678901234567890123456789012"),
			EncryptionKey:     []byte("abcdefghijklmnopqrstuvwxyz123456"),
		},
		nil,
	)
	if err != nil {
		panic(err)
	}
	return store
}

func postGroupRoles(groupID, body string) *http.Request {
	return handlertest.Request(http.MethodPost, "/admin/groups/"+groupID+"/roles",
		handlertest.WithAccessToken(),
		handlertest.WithPathValue("groupId", groupID),
		handlertest.WithBody(bytes.NewBufferString(body)),
	)
}

func TestHandleRolesGet_BindsSortedDirectRolesAndAllRoleChoices(t *testing.T) {
	fakeAPI := &groupRolesFakeAPI{
		group: &api.GroupResponse{ID: 11, GroupIdentifier: "finance"},
		groupRoles: []api.RoleResponse{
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
	helper := &capturingGroupHTTPHelper{
		onRender: func(_ string, templateName string, data map[string]interface{}) {
			gotTemplate = templateName
			gotBind = data
		},
	}
	req := handlertest.Request(http.MethodGet, "/admin/groups/11/roles",
		jwtWithScope("openid authserver:manage"),
		handlertest.WithPathValue("groupId", "11"),
	)

	HandleRolesGet(helper, newGroupRolesTestStore(), fakeAPI).ServeHTTP(httptest.NewRecorder(), req)

	assert.Equal(t, "/admin_groups_roles.html", gotTemplate)
	require.NotNil(t, gotBind)
	assert.Equal(t, []assignedRole{
		{ID: 4, RoleIdentifier: "billing-viewer"},
		{ID: 9, RoleIdentifier: "support-agent"},
	}, gotBind["roles"])
	choices, ok := gotBind["roleChoices"].([]render.Choice)
	require.True(t, ok)
	require.Len(t, choices, 2)
	assert.Equal(t, "billing-viewer", choices[0].Identifier)
	assert.Equal(t, "support-agent", choices[1].Identifier)
}

func TestHandleRolesGet_MissingGroupShowsNotFound(t *testing.T) {
	fakeAPI := &groupRolesFakeAPI{
		getGroupErr: &apiclient.APIError{Code: "NOT_FOUND", Message: "Group not found", StatusCode: http.StatusNotFound},
	}
	notFoundCalled := false
	helper := &capturingGroupHTTPHelper{onNotFound: func() { notFoundCalled = true }}
	req := handlertest.Request(http.MethodGet, "/admin/groups/999/roles",
		handlertest.WithAccessToken(),
		handlertest.WithPathValue("groupId", "999"),
	)

	HandleRolesGet(helper, newGroupRolesTestStore(), fakeAPI).ServeHTTP(httptest.NewRecorder(), req)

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
			stub := &groupRolesFakeAPI{
				updateErr: &apiclient.APIError{Code: "VALIDATION_ERROR", Message: "refused", StatusCode: http.StatusBadRequest},
			}
			HandleRolesPost(render.New(nil, nil), nil, stub, nil, "").ServeHTTP(httptest.NewRecorder(), postGroupRoles("11", tc.body))

			require.NotNil(t, stub.sentRequest)
			assert.Equal(t, int64(11), stub.sentGroupID)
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
		Code:       "LAST_ADMINISTRATOR",
		Message:    "Removing this role would leave no administrator.",
		StatusCode: http.StatusConflict,
	}
	rec := httptest.NewRecorder()
	stub := &groupRolesFakeAPI{updateErr: apiErr}

	HandleRolesPost(render.New(nil, nil), nil, stub, nil, "").ServeHTTP(rec, postGroupRoles("11", `{"roleIds":[],"expectedRoleIds":[3]}`))

	assert.Equal(t, http.StatusConflict, rec.Code)
	var response map[string]string
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &response))
	assert.Equal(t, "LAST_ADMINISTRATOR", response["error"])
	assert.Equal(t, apiErr.Message, response["error_description"])
}

func TestHandleRolesPost_ChosenRoleDeletedMeanwhileIsNamedWhileGoneGroupIsNotFound(t *testing.T) {
	notFoundAPI := &apiclient.APIError{Code: "NOT_FOUND", Message: "not found", StatusCode: http.StatusNotFound}

	t.Run("chosen role deleted meanwhile is refused with a sentence naming it", func(t *testing.T) {
		stub := &groupRolesFakeAPI{
			group:     &api.GroupResponse{ID: 11, GroupIdentifier: "finance"},
			allRoles:  []api.RoleResponse{{ID: 4, RoleIdentifier: "billing-viewer"}},
			updateErr: notFoundAPI,
		}
		rec := httptest.NewRecorder()
		body := `{"roleIds":[4,9],"expectedRoleIds":[4],"roleIdentifiers":{"4":"billing-viewer","9":"order-manager"}}`

		HandleRolesPost(render.New(nil, nil), nil, stub, nil, "").ServeHTTP(rec, postGroupRoles("11", body))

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

	t.Run("group gone answers not found", func(t *testing.T) {
		stub := &groupRolesFakeAPI{
			updateErr:   notFoundAPI,
			getGroupErr: notFoundAPI,
		}
		rec := httptest.NewRecorder()
		body := `{"roleIds":[4,9],"expectedRoleIds":[4],"roleIdentifiers":{"4":"billing-viewer","9":"order-manager"}}`

		HandleRolesPost(render.New(nil, nil), nil, stub, nil, "").ServeHTTP(rec, postGroupRoles("11", body))

		assert.Equal(t, http.StatusNotFound, rec.Code)
		var response map[string]string
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &response))
		assert.Equal(t, "not_found", response["error"])
		assert.Zero(t, stub.getAllCalls)
	})
}

func TestHandleRolesPost_SuccessSetsFlash(t *testing.T) {
	store := newGroupRolesTestStore()
	stub := &groupRolesFakeAPI{}
	rec := httptest.NewRecorder()

	HandleRolesPost(render.New(nil, nil), store, stub, nil, "").ServeHTTP(rec, postGroupRoles("11", `{"roleIds":[4],"expectedRoleIds":[]}`))

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.JSONEq(t, `{"Success":true}`, rec.Body.String())

	reloadReq := httptest.NewRequest(http.MethodGet, "/admin/groups/11/roles", nil)
	for _, c := range rec.Result().Cookies() {
		reloadReq.AddCookie(c)
	}
	sess, err := store.Get(reloadReq, builtin.AdminConsoleSessionName)
	require.NoError(t, err)
	val, ok := sess.TakeFlash("/admin/groups/11/roles", "savedSuccessfully")
	assert.True(t, ok)
	assert.Equal(t, "true", val)
}

type capturingGroupHTTPHelper struct {
	onRender   func(layoutName, templateName string, data map[string]interface{})
	onNotFound func()
}

func (h *capturingGroupHTTPHelper) RenderTemplate(_ http.ResponseWriter, _ *http.Request, layoutName, templateName string, data map[string]interface{}) error {
	if h.onRender != nil {
		h.onRender(layoutName, templateName, data)
	}
	return nil
}

func (*capturingGroupHTTPHelper) InternalServerError(_ http.ResponseWriter, _ *http.Request, err error) {
	panic("unexpected InternalServerError: " + err.Error())
}

func (h *capturingGroupHTTPHelper) NotFound(w http.ResponseWriter, _ *http.Request) {
	if h.onNotFound != nil {
		h.onNotFound()
	}
	w.WriteHeader(http.StatusNotFound)
}

func (*capturingGroupHTTPHelper) JSONError(_ http.ResponseWriter, _ *http.Request, err error) {
	panic("unexpected JSONError: " + err.Error())
}

func (*capturingGroupHTTPHelper) EncodeJSON(_ http.ResponseWriter, _ *http.Request, _ interface{}) {
	panic("unexpected EncodeJSON")
}
