package adminuserhandlers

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
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/oauth"
)

type userRolesFakeAPI struct {
	user        *api.UserResponse
	userRoles   []api.RoleResponse
	getUserErr  error
	allRoles    []api.RoleResponse
	getAllErr   error
	updateErr   error
	sentUserID  int64
	sentRequest *api.UpdateUserRolesRequest
	getAllCalls int
}

func (f *userRolesFakeAPI) GetUser(_ context.Context, _ string, _ int64) (*api.GetUserResponse, error) {
	if f.getUserErr != nil {
		return nil, f.getUserErr
	}
	if f.user == nil {
		return nil, nil
	}
	return &api.GetUserResponse{User: *f.user, CallerCan: api.UserCallerCanResponse{Change: true}}, nil
}

func (f *userRolesFakeAPI) GetUserRoles(_ context.Context, _ string, _ int64) (*api.UserResponse, []api.RoleResponse, error) {
	return f.user, f.userRoles, f.getUserErr
}

func (f *userRolesFakeAPI) GetAllRoles(_ context.Context, _ string) ([]api.RoleResponse, error) {
	f.getAllCalls++
	return f.allRoles, f.getAllErr
}

func (f *userRolesFakeAPI) GetRoles(_ context.Context, _ string) ([]api.RoleListItemResponse, error) {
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

func (f *userRolesFakeAPI) UpdateUserRoles(_ context.Context, _ string, userID int64, request *api.UpdateUserRolesRequest) error {
	f.sentUserID = userID
	f.sentRequest = request
	return f.updateErr
}

func postUserRoles(userID, body string) *http.Request {
	return handlertest.Request(http.MethodPost, "/admin/users/"+userID+"/roles",
		handlertest.WithAccessToken(),
		handlertest.WithPathValue("userId", userID),
		handlertest.WithBody(bytes.NewBufferString(body)),
	)
}

func TestHandleRolesGet_BindsSortedDirectRolesAndAllRoleChoices(t *testing.T) {
	fakeAPI := &userRolesFakeAPI{
		user: &api.UserResponse{ID: 5, Email: "ana@example.com"},
		userRoles: []api.RoleResponse{
			{ID: 9, RoleIdentifier: "support-agent"},
			{ID: 4, RoleIdentifier: "billing-viewer"},
		},
		allRoles: []api.RoleResponse{
			{ID: 9, RoleIdentifier: "support-agent", Description: "Support"},
			{ID: 4, RoleIdentifier: "billing-viewer", Description: "Billing"},
			{ID: 7, RoleIdentifier: "order-manager", Description: "Orders"},
		},
	}
	var gotTemplate string
	var gotBind map[string]interface{}
	helper := &capturingHTTPHelper{
		onRender: func(_ string, templateName string, data map[string]interface{}) {
			gotTemplate = templateName
			gotBind = data
		},
	}
	req := handlertest.Request(http.MethodGet, "/admin/users/5/roles?page=2&query=ana",
		handlertest.WithJWTInfo(oauthclient.JWTInfo{
			TokenResponse: oauth.TokenResponse{
				AccessToken: handlertest.AccessToken,
				Scope:       "openid authserver:manage",
			},
		}),
		handlertest.WithPathValue("userId", "5"),
	)
	rec := httptest.NewRecorder()

	HandleRolesGet(helper, newFlashTestStore(), fakeAPI).ServeHTTP(rec, req)

	assert.Equal(t, "/admin_users_roles.html", gotTemplate)
	require.NotNil(t, gotBind)
	assert.Equal(t, fakeAPI.user, gotBind["user"])
	assert.Equal(t, "2", gotBind["page"])
	assert.Equal(t, "ana", gotBind["query"])
	assert.Equal(t, []assignedRole{
		{ID: 4, RoleIdentifier: "billing-viewer"},
		{ID: 9, RoleIdentifier: "support-agent"},
	}, gotBind["roles"])
	choices, ok := gotBind["roleChoices"].([]render.Choice)
	require.True(t, ok)
	require.Len(t, choices, 3)
	assert.Equal(t, "billing-viewer", choices[0].Identifier)
	assert.Equal(t, "order-manager", choices[1].Identifier)
	assert.Equal(t, "support-agent", choices[2].Identifier)
}

func TestHandleRolesGet_MissingUserShowsNotFound(t *testing.T) {
	fakeAPI := &userRolesFakeAPI{
		getUserErr: &apiclient.APIError{Code: "NOT_FOUND", Message: "User not found", StatusCode: http.StatusNotFound},
	}
	notFoundCalled := false
	helper := &capturingHTTPHelper{
		onNotFound: func() { notFoundCalled = true },
	}
	req := handlertest.Request(http.MethodGet, "/admin/users/999/roles",
		handlertest.WithAccessToken(),
		handlertest.WithPathValue("userId", "999"),
	)

	HandleRolesGet(helper, newFlashTestStore(), fakeAPI).ServeHTTP(httptest.NewRecorder(), req)

	assert.True(t, notFoundCalled, "a missing user must answer 404 Not Found")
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
			stub := &userRolesFakeAPI{
				updateErr: &apiclient.APIError{Code: "VALIDATION_ERROR", Message: "refused", StatusCode: http.StatusBadRequest},
			}
			HandleRolesPost(render.New(nil, nil), nil, stub, nil, "").ServeHTTP(httptest.NewRecorder(), postUserRoles("5", tc.body))

			require.NotNil(t, stub.sentRequest)
			assert.Equal(t, int64(5), stub.sentUserID)
			assert.Equal(t, tc.wantWanted, stub.sentRequest.RoleIDs)
			assert.Equal(t, tc.wantExpected, stub.sentRequest.ExpectedRoleIDs)
			wire, err := json.Marshal(stub.sentRequest)
			require.NoError(t, err)
			assert.Contains(t, string(wire), tc.wantWire)
		})
	}
}

func TestHandleRolesPost_ForwardsRefusals(t *testing.T) {
	testCases := []struct {
		name   string
		apiErr *apiclient.APIError
	}{
		{
			name: "concurrent update",
			apiErr: &apiclient.APIError{
				Code:       "CONCURRENT_UPDATE",
				Message:    "The list was changed by another save after it was loaded.",
				StatusCode: http.StatusConflict,
			},
		},
		{
			name: "last administrator",
			apiErr: &apiclient.APIError{
				Code:       "LAST_ADMINISTRATOR",
				Message:    "Removing this role would leave no administrator.",
				StatusCode: http.StatusConflict,
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			stub := &userRolesFakeAPI{updateErr: tc.apiErr}
			HandleRolesPost(render.New(nil, nil), nil, stub, nil, "").ServeHTTP(rec, postUserRoles("5", `{"roleIds":[6],"expectedRoleIds":[3]}`))

			assert.Equal(t, tc.apiErr.StatusCode, rec.Code)
			var response map[string]string
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &response))
			assert.Equal(t, tc.apiErr.Code, response["error"])
			assert.Equal(t, tc.apiErr.Message, response["error_description"])
		})
	}
}

func TestHandleRolesPost_ChosenRoleDeletedMeanwhileIsNamedWhileGoneUserIsNotFound(t *testing.T) {
	notFoundAPI := &apiclient.APIError{Code: "NOT_FOUND", Message: "not found", StatusCode: http.StatusNotFound}

	t.Run("one chosen role deleted meanwhile is refused with a sentence naming it", func(t *testing.T) {
		stub := &userRolesFakeAPI{
			user:      &api.UserResponse{ID: 5, Email: "ana@example.com"},
			allRoles:  []api.RoleResponse{{ID: 4, RoleIdentifier: "billing-viewer"}},
			updateErr: notFoundAPI,
		}
		rec := httptest.NewRecorder()
		body := `{"roleIds":[4,9],"expectedRoleIds":[4,9],"roleIdentifiers":{"4":"billing-viewer","9":"order-manager"}}`

		HandleRolesPost(render.New(nil, nil), nil, stub, nil, "").ServeHTTP(rec, postUserRoles("5", body))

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

	t.Run("multiple chosen roles deleted meanwhile name all of them", func(t *testing.T) {
		stub := &userRolesFakeAPI{
			user:      &api.UserResponse{ID: 5, Email: "ana@example.com"},
			allRoles:  []api.RoleResponse{{ID: 4, RoleIdentifier: "billing-viewer"}},
			updateErr: notFoundAPI,
		}
		rec := httptest.NewRecorder()
		body := `{"roleIds":[4,9,12],"expectedRoleIds":[4],"roleIdentifiers":{"4":"billing-viewer","9":"order-manager","12":"support-agent"}}`

		HandleRolesPost(render.New(nil, nil), nil, stub, nil, "").ServeHTTP(rec, postUserRoles("5", body))

		assert.Equal(t, http.StatusConflict, rec.Code)
		var response struct {
			Error            string  `json:"error"`
			ErrorDescription string  `json:"error_description"`
			MissingRoleIDs   []int64 `json:"missingRoleIds"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &response))
		assert.Equal(t, "role_not_found", response.Error)
		assert.Contains(t, response.ErrorDescription, "order-manager")
		assert.Contains(t, response.ErrorDescription, "support-agent")
		assert.Equal(t, []int64{9, 12}, response.MissingRoleIDs)
	})

	t.Run("deleted role without submitted identifier still refuses as role_not_found", func(t *testing.T) {
		stub := &userRolesFakeAPI{
			user:      &api.UserResponse{ID: 5, Email: "ana@example.com"},
			allRoles:  []api.RoleResponse{{ID: 4, RoleIdentifier: "billing-viewer"}},
			updateErr: notFoundAPI,
		}
		rec := httptest.NewRecorder()
		body := `{"roleIds":[4,9],"expectedRoleIds":[4]}`

		HandleRolesPost(render.New(nil, nil), nil, stub, nil, "").ServeHTTP(rec, postUserRoles("5", body))

		assert.Equal(t, http.StatusConflict, rec.Code)
		var response struct {
			Error            string  `json:"error"`
			ErrorDescription string  `json:"error_description"`
			MissingRoleIDs   []int64 `json:"missingRoleIds"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &response))
		assert.Equal(t, "role_not_found", response.Error)
		assert.NotEmpty(t, response.ErrorDescription)
		assert.Equal(t, []int64{9}, response.MissingRoleIDs)
	})

	t.Run("holder gone answers not found", func(t *testing.T) {
		stub := &userRolesFakeAPI{
			updateErr:  notFoundAPI,
			getUserErr: notFoundAPI,
		}
		rec := httptest.NewRecorder()
		body := `{"roleIds":[4,9],"expectedRoleIds":[4],"roleIdentifiers":{"4":"billing-viewer","9":"order-manager"}}`

		HandleRolesPost(render.New(nil, nil), nil, stub, nil, "").ServeHTTP(rec, postUserRoles("5", body))

		assert.Equal(t, http.StatusNotFound, rec.Code)
		var response map[string]string
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &response))
		assert.Equal(t, "not_found", response["error"])
		assert.Zero(t, stub.getAllCalls)
	})
}

func TestHandleRolesPost_SuccessSetsFlash(t *testing.T) {
	store := newFlashTestStore()
	stub := &userRolesFakeAPI{}
	rec := httptest.NewRecorder()

	HandleRolesPost(render.New(nil, nil), store, stub, nil, "").ServeHTTP(rec, postUserRoles("5", `{"roleIds":[4],"expectedRoleIds":[]}`))

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.JSONEq(t, `{"Success":true}`, rec.Body.String())

	reloadReq := httptest.NewRequest(http.MethodGet, "/admin/users/5/roles", nil)
	for _, c := range rec.Result().Cookies() {
		reloadReq.AddCookie(c)
	}
	sess, err := store.Get(reloadReq, builtin.AdminConsoleSessionName)
	require.NoError(t, err)
	val, ok := sess.TakeFlash("/admin/users/5/roles", "savedSuccessfully")
	assert.True(t, ok)
	assert.Equal(t, "true", val)
}

type capturingHTTPHelper struct {
	onRender   func(layoutName, templateName string, data map[string]interface{})
	onNotFound func()
}

func (h *capturingHTTPHelper) RenderTemplate(_ http.ResponseWriter, _ *http.Request, layoutName, templateName string, data map[string]interface{}) error {
	if h.onRender != nil {
		h.onRender(layoutName, templateName, data)
	}
	return nil
}

func (*capturingHTTPHelper) InternalServerError(_ http.ResponseWriter, _ *http.Request, err error) {
	panic("unexpected InternalServerError: " + err.Error())
}

func (h *capturingHTTPHelper) NotFound(w http.ResponseWriter, _ *http.Request) {
	if h.onNotFound != nil {
		h.onNotFound()
	}
	w.WriteHeader(http.StatusNotFound)
}

func (*capturingHTTPHelper) JSONError(_ http.ResponseWriter, _ *http.Request, err error) {
	panic("unexpected JSONError: " + err.Error())
}

func (*capturingHTTPHelper) EncodeJSON(_ http.ResponseWriter, _ *http.Request, _ interface{}) {
	panic("unexpected EncodeJSON")
}

func (*capturingHTTPHelper) GetTemplateFS() http.FileSystem { return nil }
