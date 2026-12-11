package adminrolehandlers

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/sessionstore"
	sessionstoremocks "github.com/leodip/goiabada/core/sessionstore/mocks"
)

func intPtr(v int) *int { return &v }

// ---- List ----

type listRolesFakeAPI struct {
	roles []api.RoleResponse
	err   error
}

func (f *listRolesFakeAPI) GetAllRoles(context.Context, string) ([]api.RoleResponse, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.roles, nil
}

func makeRoles(n int) []api.RoleResponse {
	roles := make([]api.RoleResponse, n)
	for i := 0; i < n; i++ {
		roles[i] = api.RoleResponse{
			ID:             int64(i + 1),
			RoleIdentifier: fmt.Sprintf("role-%02d", i+1),
			Description:    fmt.Sprintf("Role number %02d", i+1),
		}
	}
	return roles
}

func TestHandleListGet_PagesTenAtATimeAndClampsPastEnd(t *testing.T) {
	roles := makeRoles(23)

	t.Run("first page returns first ten roles", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles.html").Once()

		req := handlertest.Request(http.MethodGet, "/admin/roles", handlertest.WithAccessToken())
		HandleListGet(httpHelper, &listRolesFakeAPI{roles: roles}).ServeHTTP(httptest.NewRecorder(), req)

		bind := handlertest.Bind(t, httpHelper)
		pr, ok := bind["pageResult"].(PageResult)
		require.True(t, ok)
		assert.Equal(t, 1, pr.Page)
		assert.Equal(t, 10, pr.PageSize)
		assert.Equal(t, 23, pr.Total)
		require.Len(t, pr.Roles, 10)
		assert.Equal(t, "role-01", pr.Roles[0].RoleIdentifier)
		assert.Equal(t, "role-10", pr.Roles[9].RoleIdentifier)
		assert.Equal(t, "/admin/roles", bind["paginatorLink"])
	})

	t.Run("page past end clamps to last page without panicking", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles.html").Once()

		req := handlertest.Request(http.MethodGet, "/admin/roles?page=9223372036854775807", handlertest.WithAccessToken())
		HandleListGet(httpHelper, &listRolesFakeAPI{roles: roles}).ServeHTTP(httptest.NewRecorder(), req)

		bind := handlertest.Bind(t, httpHelper)
		pr, ok := bind["pageResult"].(PageResult)
		require.True(t, ok)
		assert.Equal(t, 3, pr.Page)
		assert.Equal(t, 23, pr.Total)
		require.Len(t, pr.Roles, 3)
		assert.Equal(t, "role-21", pr.Roles[0].RoleIdentifier)
		assert.Equal(t, "role-23", pr.Roles[2].RoleIdentifier)
	})
}

func TestHandleListGet_SearchMatchesIdentifierAndDescription(t *testing.T) {
	roles := []api.RoleResponse{
		{ID: 1, RoleIdentifier: "order-managers", Description: "Manage customer orders"},
		{ID: 2, RoleIdentifier: "billing-viewers", Description: "Read invoices and receipts"},
		{ID: 3, RoleIdentifier: "support-agents", Description: "Answer order questions"},
	}

	t.Run("matches identifier and description case-insensitively", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles.html").Once()

		req := handlertest.Request(http.MethodGet, "/admin/roles?query=ORDER", handlertest.WithAccessToken())
		HandleListGet(httpHelper, &listRolesFakeAPI{roles: roles}).ServeHTTP(httptest.NewRecorder(), req)

		bind := handlertest.Bind(t, httpHelper)
		pr, ok := bind["pageResult"].(PageResult)
		require.True(t, ok)
		assert.Equal(t, "ORDER", pr.Query)
		assert.Equal(t, 2, pr.Total)
		require.Len(t, pr.Roles, 2)
		assert.Equal(t, "order-managers", pr.Roles[0].RoleIdentifier)
		assert.Equal(t, "support-agents", pr.Roles[1].RoleIdentifier)
		assert.Equal(t, "/admin/roles?query=ORDER", bind["paginatorLink"])
	})

	t.Run("encodes special characters in paginator link", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles.html").Once()

		req := handlertest.Request(http.MethodGet, "/admin/roles?query=a%2Bb%26c", handlertest.WithAccessToken())
		HandleListGet(httpHelper, &listRolesFakeAPI{roles: roles}).ServeHTTP(httptest.NewRecorder(), req)

		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, "/admin/roles?query=a%2Bb%26c", bind["paginatorLink"])
	})

	t.Run("empty list binds zero total and empty roles", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles.html").Once()

		req := handlertest.Request(http.MethodGet, "/admin/roles", handlertest.WithAccessToken())
		HandleListGet(httpHelper, &listRolesFakeAPI{roles: nil}).ServeHTTP(httptest.NewRecorder(), req)

		bind := handlertest.Bind(t, httpHelper)
		pr, ok := bind["pageResult"].(PageResult)
		require.True(t, ok)
		assert.Equal(t, 1, pr.Page)
		assert.Equal(t, 0, pr.Total)
		assert.Empty(t, pr.Roles)
	})
}

// ---- New role ----

type newRoleFakeAPI struct {
	gotReq  *api.CreateRoleRequest
	created *api.RoleResponse
	err     error
}

func (f *newRoleFakeAPI) CreateRole(_ context.Context, _ string, req *api.CreateRoleRequest) (*api.RoleResponse, error) {
	f.gotReq = req
	if f.err != nil {
		return nil, f.err
	}
	return f.created, nil
}

func TestHandleNewPost_SuccessRedirectsToPermissionsWithCreatedFlash(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)

	sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
	sessStore := sessionstoremocks.NewStore(t)
	sessStore.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()
	sessStore.On("Save", mock.Anything, mock.Anything, sess).Return(nil).Once()

	apiClient := &newRoleFakeAPI{
		created: &api.RoleResponse{ID: 14, RoleIdentifier: "editors", Description: "Edit content"},
	}

	req := handlertest.Request(http.MethodPost, "/admin/roles/new",
		handlertest.WithAccessToken(),
		handlertest.WithForm(url.Values{
			"roleIdentifier": {"  editors  "},
			"description":    {"  Edit content  "},
		}),
	)
	rec := httptest.NewRecorder()

	HandleNewPost(httpHelper, sessStore, apiClient, "https://console.example.com").ServeHTTP(rec, req)

	require.NotNil(t, apiClient.gotReq)
	assert.Equal(t, "editors", apiClient.gotReq.RoleIdentifier)
	assert.Equal(t, "Edit content", apiClient.gotReq.Description)
	assert.Equal(t, http.StatusFound, rec.Code)
	assert.Equal(t, "https://console.example.com/admin/roles/14/permissions", rec.Header().Get("Location"))

	val, ok := sess.TakeFlash("/admin/roles/14/permissions", "roleCreated")
	assert.True(t, ok, "roleCreated flash must be set on the new role's Permissions path")
	assert.Equal(t, "true", val)
}

func TestHandleNewPost_RefusalsMapToFieldsAndKeepTypedValues(t *testing.T) {
	cases := []struct {
		name      string
		code      string
		wantField string
	}{
		{"identifier required", i18n.ErrCodeRoleIdentifierRequired, "roleIdentifier"},
		{"identifier in use", i18n.ErrCodeRoleIdentifierInUse, "roleIdentifier"},
		{"identifier format", i18n.ErrCodeIdentifierInvalidFormat, "roleIdentifier"},
		{"identifier too short", i18n.ErrCodeIdentifierTooShort, "roleIdentifier"},
		{"identifier too long", i18n.ErrCodeIdentifierTooLong, "roleIdentifier"},
		{"description too long", i18n.ErrCodeRoleDescriptionTooLong, "description"},
		{"description angle brackets", i18n.ErrCodeDescriptionAngleBrackets, "description"},
		{"unfielded refusal", "SOME_OTHER_CODE", ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_new.html").Once()

			apiClient := &newRoleFakeAPI{
				err: &apiclient.APIError{Code: tc.code, Message: "Refused message.", StatusCode: http.StatusBadRequest},
			}
			req := handlertest.Request(http.MethodPost, "/admin/roles/new",
				handlertest.WithAccessToken(),
				handlertest.WithForm(url.Values{
					"roleIdentifier": {"typed-role"},
					"description":    {"Typed description"},
				}),
			)
			rec := httptest.NewRecorder()

			HandleNewPost(httpHelper, nil, apiClient, "https://console.example.com").ServeHTTP(rec, req)

			assert.Empty(t, rec.Header().Get("Location"))
			bind := handlertest.Bind(t, httpHelper)
			assert.Equal(t, "Refused message.", bind["error"])
			assert.Equal(t, tc.wantField, bind["errorField"])
			assert.Equal(t, "typed-role", bind["roleIdentifier"])
			assert.Equal(t, "Typed description", bind["description"])
		})
	}
}

// ---- Details ----

type roleDetailsFakeAPI struct {
	stored    *api.RoleResponse
	getErr    error
	gotID     int64
	gotUpdate *api.UpdateRoleRequest
	updateErr error
}

func (f *roleDetailsFakeAPI) GetRole(_ context.Context, _ string, _ int64) (*api.GetRoleResponse, error) {
	if f.getErr != nil {
		return nil, f.getErr
	}
	if f.stored == nil {
		return nil, nil
	}
	return &api.GetRoleResponse{Role: *f.stored, CallerCan: api.RoleCallerCanResponse{Change: true}}, nil
}

func (f *roleDetailsFakeAPI) UpdateRole(_ context.Context, _ string, roleID int64, req *api.UpdateRoleRequest) (*api.RoleResponse, error) {
	f.gotID = roleID
	f.gotUpdate = req
	if f.updateErr != nil {
		return nil, f.updateErr
	}
	return f.stored, nil
}

func TestHandleDetailsGet_BindsRoleAndConsumesFlash(t *testing.T) {
	role := &api.RoleResponse{ID: 7, RoleIdentifier: "editors", Description: "Edit content"}

	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_details.html").Once()

	sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
	sess.SetFlash("/admin/roles/7/details", "savedSuccessfully", "true")
	sessStore := sessionstoremocks.NewStore(t)
	sessStore.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()
	sessStore.On("Save", mock.Anything, mock.Anything, sess).Return(nil).Once()

	req := handlertest.Request(http.MethodGet, "/admin/roles/7/details",
		handlertest.WithAccessToken(),
		handlertest.WithPathValue("roleId", "7"),
	)
	HandleDetailsGet(httpHelper, sessStore, &roleDetailsFakeAPI{stored: role}).ServeHTTP(httptest.NewRecorder(), req)

	bind := handlertest.Bind(t, httpHelper)
	assert.Equal(t, int64(7), bind["roleId"])
	assert.Equal(t, role, bind["storedRole"])
	assert.Equal(t, "editors", bind["roleIdentifier"])
	assert.Equal(t, "Edit content", bind["description"])
	assert.Equal(t, true, bind["savedSuccessfully"])
}

func TestHandleDetailsPost_SuccessSavesAndRedirectsWithSavedFlash(t *testing.T) {
	role := &api.RoleResponse{ID: 7, RoleIdentifier: "editors", Description: "Old"}

	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)

	sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
	sessStore := sessionstoremocks.NewStore(t)
	sessStore.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()
	sessStore.On("Save", mock.Anything, mock.Anything, sess).Return(nil).Once()

	apiClient := &roleDetailsFakeAPI{stored: role}
	req := handlertest.Request(http.MethodPost, "/admin/roles/7/details",
		handlertest.WithAccessToken(),
		handlertest.WithPathValue("roleId", "7"),
		handlertest.WithForm(url.Values{
			"roleIdentifier": {"  content-editors  "},
			"description":    {"  Manage articles  "},
		}),
	)
	rec := httptest.NewRecorder()

	HandleDetailsPost(httpHelper, sessStore, apiClient, "https://console.example.com").ServeHTTP(rec, req)

	assert.Equal(t, int64(7), apiClient.gotID)
	require.NotNil(t, apiClient.gotUpdate)
	assert.Equal(t, "content-editors", apiClient.gotUpdate.RoleIdentifier)
	assert.Equal(t, "Manage articles", apiClient.gotUpdate.Description)
	assert.Equal(t, http.StatusFound, rec.Code)
	assert.Equal(t, "https://console.example.com/admin/roles/7/details", rec.Header().Get("Location"))

	val, ok := sess.TakeFlash("/admin/roles/7/details", "savedSuccessfully")
	assert.True(t, ok)
	assert.Equal(t, "true", val)
}

func TestHandleDetailsPost_RefusalMapsFieldKeepsTypedValuesAndStoredRole(t *testing.T) {
	stored := &api.RoleResponse{ID: 7, RoleIdentifier: "editors", Description: "Old"}

	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_details.html").Once()

	apiClient := &roleDetailsFakeAPI{
		stored:    stored,
		updateErr: &apiclient.APIError{Code: i18n.ErrCodeRoleIdentifierInUse, Message: "The role identifier is already in use.", StatusCode: http.StatusBadRequest},
	}
	req := handlertest.Request(http.MethodPost, "/admin/roles/7/details",
		handlertest.WithAccessToken(),
		handlertest.WithPathValue("roleId", "7"),
		handlertest.WithForm(url.Values{
			"roleIdentifier": {"admins"},
			"description":    {"New description"},
		}),
	)
	rec := httptest.NewRecorder()

	HandleDetailsPost(httpHelper, nil, apiClient, "https://console.example.com").ServeHTTP(rec, req)

	assert.Empty(t, rec.Header().Get("Location"))
	bind := handlertest.Bind(t, httpHelper)
	assert.Equal(t, stored, bind["storedRole"])
	assert.Equal(t, "admins", bind["roleIdentifier"])
	assert.Equal(t, "New description", bind["description"])
	assert.Equal(t, "roleIdentifier", bind["errorField"])
	assert.Equal(t, "The role identifier is already in use.", bind["error"])
}

// ---- Delete ----

type roleDeleteFakeAPI struct {
	stored      *api.RoleResponse
	getErr      error
	deleteCalls []deleteRoleCall
	deleteErrs  []error
}

type deleteRoleCall struct {
	RoleID              int64
	ExpectedUserCount   int
	ExpectedGroupCount  int
	ExpectedClientCount int
}

func (f *roleDeleteFakeAPI) GetRole(_ context.Context, _ string, _ int64) (*api.GetRoleResponse, error) {
	if f.getErr != nil {
		return nil, f.getErr
	}
	if f.stored == nil {
		return nil, nil
	}
	return &api.GetRoleResponse{Role: *f.stored, CallerCan: api.RoleCallerCanResponse{Change: true}}, nil
}

func (f *roleDeleteFakeAPI) DeleteRole(_ context.Context, _ string, roleID int64, users, groups, clients int) error {
	idx := len(f.deleteCalls)
	f.deleteCalls = append(f.deleteCalls, deleteRoleCall{
		RoleID:              roleID,
		ExpectedUserCount:   users,
		ExpectedGroupCount:  groups,
		ExpectedClientCount: clients,
	})
	if idx < len(f.deleteErrs) {
		return f.deleteErrs[idx]
	}
	return nil
}

func TestHandleDeleteGet_BindsRoleAndDirectHolderCounts(t *testing.T) {
	role := &api.RoleResponse{ID: 9, RoleIdentifier: "editors", Description: "Edit", UserCount: 3, GroupCount: 2, ClientCount: 1}

	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_delete.html").Once()

	req := handlertest.Request(http.MethodGet, "/admin/roles/9/delete",
		handlertest.WithAccessToken(),
		handlertest.WithPathValue("roleId", "9"),
	)
	HandleDeleteGet(httpHelper, &roleDeleteFakeAPI{stored: role}).ServeHTTP(httptest.NewRecorder(), req)

	bind := handlertest.Bind(t, httpHelper)
	assert.Equal(t, role, bind["role"])
	assert.Equal(t, 3, bind["userCount"])
	assert.Equal(t, 2, bind["groupCount"])
	assert.Equal(t, 1, bind["clientCount"])
}

func TestHandleDeletePost_RefusesMissingOrMismatchedIdentifierWithoutCallingAPI(t *testing.T) {
	role := &api.RoleResponse{ID: 9, RoleIdentifier: "editors", UserCount: 3, GroupCount: 2, ClientCount: 1}

	for _, tc := range []struct {
		name  string
		typed string
	}{
		{"missing identifier", ""},
		{"mismatched identifier", "other-role"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_delete.html").Once()

			apiClient := &roleDeleteFakeAPI{stored: role}
			req := handlertest.Request(http.MethodPost, "/admin/roles/9/delete",
				handlertest.WithAccessToken(),
				handlertest.WithPathValue("roleId", "9"),
				handlertest.WithForm(url.Values{
					"roleIdentifier":      {tc.typed},
					"expectedUserCount":   {"3"},
					"expectedGroupCount":  {"2"},
					"expectedClientCount": {"1"},
				}),
			)
			rec := httptest.NewRecorder()

			HandleDeletePost(httpHelper, apiClient, "https://console.example.com").ServeHTTP(rec, req)

			assert.Empty(t, apiClient.deleteCalls, "DeleteRole must not be called when confirmation fails")
			assert.Empty(t, rec.Header().Get("Location"))
			bind := handlertest.Bind(t, httpHelper)
			assert.Equal(t, "roleIdentifier", bind["errorField"])
			assert.NotEmpty(t, bind["error"])
			assert.Equal(t, tc.typed, bind["roleIdentifier"])
		})
	}
}

func TestHandleDeletePost_SendsSubmittedCountsNotFreshCountsFromGet(t *testing.T) {
	// Even if GetRole now sees 99 users, the POST must send the counts that were shown on the
	// page (3, 2, 1), so the auth server's ROLE_HOLDERS_CHANGED guard sees the drift.
	role := &api.RoleResponse{ID: 9, RoleIdentifier: "editors", UserCount: 99, GroupCount: 88, ClientCount: 77}

	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)

	apiClient := &roleDeleteFakeAPI{stored: role}
	req := handlertest.Request(http.MethodPost, "/admin/roles/9/delete",
		handlertest.WithAccessToken(),
		handlertest.WithPathValue("roleId", "9"),
		handlertest.WithForm(url.Values{
			"roleIdentifier":      {"editors"},
			"expectedUserCount":   {"3"},
			"expectedGroupCount":  {"2"},
			"expectedClientCount": {"1"},
		}),
	)
	rec := httptest.NewRecorder()

	HandleDeletePost(httpHelper, apiClient, "https://console.example.com").ServeHTTP(rec, req)

	require.Len(t, apiClient.deleteCalls, 1)
	assert.Equal(t, deleteRoleCall{
		RoleID:              9,
		ExpectedUserCount:   3,
		ExpectedGroupCount:  2,
		ExpectedClientCount: 1,
	}, apiClient.deleteCalls[0])
	assert.Equal(t, http.StatusFound, rec.Code)
	assert.Equal(t, "https://console.example.com/admin/roles", rec.Header().Get("Location"))
}

func TestHandleDeletePost_RoleHoldersChangedRedrawsWithAnswerCountsAndSecondDeleteSendsThem(t *testing.T) {
	// Stored role returned by GetRole has stale/different counts (5, 5, 5) to prove the redraw
	// takes the counts from the ROLE_HOLDERS_CHANGED answer (0, 4, 0), including explicit zeros.
	role := &api.RoleResponse{ID: 9, RoleIdentifier: "editors", UserCount: 5, GroupCount: 5, ClientCount: 5}
	apiClient := &roleDeleteFakeAPI{
		stored: role,
		deleteErrs: []error{
			&apiclient.APIError{
				Code:        "ROLE_HOLDERS_CHANGED",
				Message:     "Who holds this role changed.",
				StatusCode:  http.StatusConflict,
				UserCount:   intPtr(0),
				GroupCount:  intPtr(4),
				ClientCount: intPtr(0),
			},
			nil,
		},
	}

	// First attempt: stale counts (3, 2, 1) -> refused with ROLE_HOLDERS_CHANGED (0, 4, 0).
	httpHelper1 := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper1)
	handlertest.ExpectRender(httpHelper1, "/layouts/menu_layout.html", "/admin_roles_delete.html").Once()

	req1 := handlertest.Request(http.MethodPost, "/admin/roles/9/delete",
		handlertest.WithAccessToken(),
		handlertest.WithPathValue("roleId", "9"),
		handlertest.WithForm(url.Values{
			"roleIdentifier":      {"editors"},
			"expectedUserCount":   {"3"},
			"expectedGroupCount":  {"2"},
			"expectedClientCount": {"1"},
		}),
	)
	rec1 := httptest.NewRecorder()
	HandleDeletePost(httpHelper1, apiClient, "https://console.example.com").ServeHTTP(rec1, req1)

	assert.Empty(t, rec1.Header().Get("Location"))
	bind1 := handlertest.Bind(t, httpHelper1)
	assert.Equal(t, 0, bind1["userCount"])
	assert.Equal(t, 4, bind1["groupCount"])
	assert.Equal(t, 0, bind1["clientCount"])
	assert.Equal(t, "editors", bind1["roleIdentifier"], "typed identifier must be kept on redraw")
	assert.NotEmpty(t, bind1["error"])
	assert.Empty(t, bind1["errorField"])

	// Second attempt: sends the counts from the redrawn page (0, 4, 0) and succeeds.
	httpHelper2 := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper2)

	req2 := handlertest.Request(http.MethodPost, "/admin/roles/9/delete",
		handlertest.WithAccessToken(),
		handlertest.WithPathValue("roleId", "9"),
		handlertest.WithForm(url.Values{
			"roleIdentifier":      {bind1["roleIdentifier"].(string)},
			"expectedUserCount":   {fmt.Sprintf("%d", bind1["userCount"])},
			"expectedGroupCount":  {fmt.Sprintf("%d", bind1["groupCount"])},
			"expectedClientCount": {fmt.Sprintf("%d", bind1["clientCount"])},
		}),
	)
	rec2 := httptest.NewRecorder()
	HandleDeletePost(httpHelper2, apiClient, "https://console.example.com").ServeHTTP(rec2, req2)

	require.Len(t, apiClient.deleteCalls, 2)
	assert.Equal(t, deleteRoleCall{RoleID: 9, ExpectedUserCount: 0, ExpectedGroupCount: 4, ExpectedClientCount: 0}, apiClient.deleteCalls[1])
	assert.Equal(t, http.StatusFound, rec2.Code)
	assert.Equal(t, "https://console.example.com/admin/roles", rec2.Header().Get("Location"))
}

func TestHandleDeletePost_LastAdministratorRefusalIsShownOnPage(t *testing.T) {
	const lastAdminSentence = "This change would leave no enabled user holding authserver:manage. Grant it to another user first."
	role := &api.RoleResponse{ID: 9, RoleIdentifier: "admins", UserCount: 1, GroupCount: 0, ClientCount: 0}

	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_delete.html").Once()

	apiClient := &roleDeleteFakeAPI{
		stored: role,
		deleteErrs: []error{
			&apiclient.APIError{Code: "LAST_ADMINISTRATOR", Message: lastAdminSentence, StatusCode: http.StatusConflict},
		},
	}

	req := handlertest.Request(http.MethodPost, "/admin/roles/9/delete",
		handlertest.WithAccessToken(),
		handlertest.WithPathValue("roleId", "9"),
		handlertest.WithForm(url.Values{
			"roleIdentifier":      {"admins"},
			"expectedUserCount":   {"1"},
			"expectedGroupCount":  {"0"},
			"expectedClientCount": {"0"},
		}),
	)
	rec := httptest.NewRecorder()

	HandleDeletePost(httpHelper, apiClient, "https://console.example.com").ServeHTTP(rec, req)

	assert.Empty(t, rec.Header().Get("Location"))
	bind := handlertest.Bind(t, httpHelper)
	assert.Equal(t, lastAdminSentence, bind["error"])
	assert.Empty(t, bind["errorField"])
	assert.Equal(t, "admins", bind["roleIdentifier"])
	assert.Equal(t, 1, bind["userCount"])
	assert.Equal(t, 0, bind["groupCount"])
	assert.Equal(t, 0, bind["clientCount"])
}
