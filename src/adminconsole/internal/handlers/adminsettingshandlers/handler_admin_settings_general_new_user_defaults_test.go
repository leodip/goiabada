package adminsettingshandlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	handlersmocks "github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
)

type newUserDefaultsTestAPI struct {
	general        *api.SettingsGeneralResponse
	generalErr     error
	defaults       *api.SettingsNewUserDefaultsResponse
	defaultsErr    error
	roles          []api.RoleListItemResponse
	rolesErr       error
	groups         []api.GroupListItemResponse
	groupsErr      error
	updateGenErr   error
	updateDefErr   error
	sentDefaults   *api.UpdateSettingsNewUserDefaultsRequest
	getRolesCalls  int
	getGroupsCalls int
}

func (a *newUserDefaultsTestAPI) GetSettingsGeneral(context.Context, string) (*api.SettingsGeneralResponse, error) {
	if a.generalErr != nil {
		return nil, a.generalErr
	}
	if a.general != nil {
		return a.general, nil
	}
	return &api.SettingsGeneralResponse{AppName: "Goiabada", Issuer: "https://auth.example.test", PasswordPolicy: "nist", PKCERequired: true}, nil
}

func (a *newUserDefaultsTestAPI) GetSettingsNewUserDefaults(context.Context, string) (*api.SettingsNewUserDefaultsResponse, error) {
	if a.defaultsErr != nil {
		return nil, a.defaultsErr
	}
	if a.defaults != nil {
		return a.defaults, nil
	}
	return &api.SettingsNewUserDefaultsResponse{Roles: []api.NewUserDefaultRoleResponse{}, Groups: []api.NewUserDefaultGroupResponse{}}, nil
}

func (a *newUserDefaultsTestAPI) GetRoles(context.Context, string) ([]api.RoleListItemResponse, error) {
	a.getRolesCalls++
	if a.rolesErr != nil {
		return nil, a.rolesErr
	}
	return a.roles, nil
}

func (a *newUserDefaultsTestAPI) GetGroups(context.Context, string) ([]api.GroupListItemResponse, error) {
	a.getGroupsCalls++
	if a.groupsErr != nil {
		return nil, a.groupsErr
	}
	return a.groups, nil
}

func (a *newUserDefaultsTestAPI) UpdateSettingsGeneral(_ context.Context, _ string, req *api.UpdateSettingsGeneralRequest) (*api.SettingsGeneralResponse, error) {
	if a.updateGenErr != nil {
		return nil, a.updateGenErr
	}
	return &api.SettingsGeneralResponse{AppName: req.AppName, Issuer: req.Issuer, PasswordPolicy: req.PasswordPolicy}, nil
}

func (a *newUserDefaultsTestAPI) UpdateSettingsNewUserDefaults(_ context.Context, _ string, req *api.UpdateSettingsNewUserDefaultsRequest) (*api.SettingsNewUserDefaultsResponse, error) {
	a.sentDefaults = req
	if a.updateDefErr != nil {
		return nil, a.updateDefErr
	}
	return &api.SettingsNewUserDefaultsResponse{Roles: []api.NewUserDefaultRoleResponse{}, Groups: []api.NewUserDefaultGroupResponse{}}, nil
}

func sampleDefaultsResponse() *api.SettingsNewUserDefaultsResponse {
	return &api.SettingsNewUserDefaultsResponse{
		Roles: []api.NewUserDefaultRoleResponse{
			{ID: 20, RoleIdentifier: "viewer"},
			{ID: 10, RoleIdentifier: "customer"},
		},
		Groups: []api.NewUserDefaultGroupResponse{
			{ID: 40, GroupIdentifier: "support"},
			{ID: 30, GroupIdentifier: "everyone"},
		},
	}
}

func sampleRoleListItems() []api.RoleListItemResponse {
	return []api.RoleListItemResponse{
		{
			RoleResponse:               api.RoleResponse{ID: 20, RoleIdentifier: "viewer", Description: "Read-only"},
			CallerCan:                  api.RoleCallerCanResponse{Change: false},
			EligibleForNewUserDefaults: true,
		},
		{
			RoleResponse:               api.RoleResponse{ID: 10, RoleIdentifier: "customer", Description: "Standard customer"},
			CallerCan:                  api.RoleCallerCanResponse{Change: false},
			EligibleForNewUserDefaults: true,
		},
		{
			RoleResponse:               api.RoleResponse{ID: 99, RoleIdentifier: "super-admin", Description: "Admin"},
			CallerCan:                  api.RoleCallerCanResponse{Change: true},
			EligibleForNewUserDefaults: false,
		},
	}
}

func sampleGroupListItems() []api.GroupListItemResponse {
	return []api.GroupListItemResponse{
		{
			GroupResponse:              api.GroupResponse{ID: 40, GroupIdentifier: "support", Description: "Support team"},
			CallerCan:                  api.GroupCallerCanResponse{Change: true, ChangeHoldings: false, Delete: false},
			EligibleForNewUserDefaults: true,
		},
		{
			GroupResponse:              api.GroupResponse{ID: 30, GroupIdentifier: "everyone", Description: "All users"},
			CallerCan:                  api.GroupCallerCanResponse{Change: true, ChangeHoldings: true, Delete: true},
			EligibleForNewUserDefaults: true,
		},
		{
			GroupResponse:              api.GroupResponse{ID: 88, GroupIdentifier: "admins", Description: "Admins group"},
			CallerCan:                  api.GroupCallerCanResponse{Change: true, ChangeHoldings: true, Delete: true},
			EligibleForNewUserDefaults: false,
		},
	}
}

// Readers without new-user-defaults.write (including manage-settings alone and readers who can
// independently browse roles and groups such as admin-read or read-settings+manage-users) see the
// stored identifiers from the settings read alone, with zero picker calls (#1122 decision 13).
func TestHandleGeneralGet_NewUserDefaultsReaderDoesNotFetchPickers(t *testing.T) {
	scopes := []string{
		"openid authserver:read-settings",
		"openid authserver:manage-settings",
		"openid authserver:admin-read",
		"openid authserver:read-settings authserver:manage-users",
		"openid authserver:read-settings authserver:grant-permissions",
		"openid authserver:manage-settings authserver:read-users",
	}

	for _, scope := range scopes {
		t.Run(scope, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_settings_general.html").Once()

			apiClient := &newUserDefaultsTestAPI{
				defaults: sampleDefaultsResponse(),
				roles:    sampleRoleListItems(),
				groups:   sampleGroupListItems(),
			}
			req := handlertest.Request(http.MethodGet, "/admin/settings/general", withScopeJWT(scope))
			HandleGeneralGet(httpHelper, newSettingsTestStore(), apiClient).ServeHTTP(httptest.NewRecorder(), req)

			assert.Equal(t, 0, apiClient.getRolesCalls, "readers must not fetch roles")
			assert.Equal(t, 0, apiClient.getGroupsCalls, "readers must not fetch groups")

			bind := handlertest.Bind(t, httpHelper)
			assert.Equal(t, []api.NewUserDefaultRoleResponse{
				{ID: 10, RoleIdentifier: "customer"},
				{ID: 20, RoleIdentifier: "viewer"},
			}, bind["newUserDefaultRoles"])
			assert.Equal(t, []api.NewUserDefaultGroupResponse{
				{ID: 30, GroupIdentifier: "everyone"},
				{ID: 40, GroupIdentifier: "support"},
			}, bind["newUserDefaultGroups"])
			assert.Empty(t, bind["newUserDefaultRoleChoices"])
			assert.Empty(t, bind["newUserDefaultGroupChoices"])
		})
	}
}

// Authorized writers fetch both choice lists, offer only items with EligibleForNewUserDefaults
// regardless of CallerCan, sort by identifier, mark selected items, and bind original expected IDs
// (#1122 decisions 12 and 13).
func TestHandleGeneralGet_NewUserDefaultsWriterGetsEligibleChoicesIndependentOfCallerCan(t *testing.T) {
	scopes := []string{
		"openid authserver:manage",
		"openid authserver:manage-settings authserver:manage-users",
		"openid authserver:manage-settings authserver:grant-permissions",
	}

	for _, scope := range scopes {
		t.Run(scope, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_settings_general.html").Once()

			apiClient := &newUserDefaultsTestAPI{
				defaults: &api.SettingsNewUserDefaultsResponse{
					Roles:  []api.NewUserDefaultRoleResponse{{ID: 10, RoleIdentifier: "customer"}},
					Groups: []api.NewUserDefaultGroupResponse{{ID: 40, GroupIdentifier: "support"}},
				},
				roles:  sampleRoleListItems(),
				groups: sampleGroupListItems(),
			}
			req := handlertest.Request(http.MethodGet, "/admin/settings/general", withScopeJWT(scope))
			HandleGeneralGet(httpHelper, newSettingsTestStore(), apiClient).ServeHTTP(httptest.NewRecorder(), req)

			assert.Equal(t, 1, apiClient.getRolesCalls)
			assert.Equal(t, 1, apiClient.getGroupsCalls)

			bind := handlertest.Bind(t, httpHelper)
			assert.Equal(t, []NewUserDefaultChoice{
				{ID: 10, Identifier: "customer", Description: "Standard customer", Selected: true},
				{ID: 20, Identifier: "viewer", Description: "Read-only", Selected: false},
			}, bind["newUserDefaultRoleChoices"], "ineligible role excluded even with CallerCan.Change=true; eligible roles included even with CallerCan.Change=false")
			assert.Equal(t, []NewUserDefaultChoice{
				{ID: 30, Identifier: "everyone", Description: "All users", Selected: false},
				{ID: 40, Identifier: "support", Description: "Support team", Selected: true},
			}, bind["newUserDefaultGroupChoices"], "ineligible group excluded; eligible group with client members included even with CallerCan.ChangeHoldings=false")
			assert.Equal(t, []int64{10}, bind["expectedDefaultRoleIds"])
			assert.Equal(t, []int64{40}, bind["expectedDefaultGroupIds"])
		})
	}

	t.Run("eligible role carrying setup-style or copied description preserves stored description verbatim", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_settings_general.html").Once()

		apiClient := &newUserDefaultsTestAPI{
			defaults: &api.SettingsNewUserDefaultsResponse{
				Roles:  []api.NewUserDefaultRoleResponse{},
				Groups: []api.NewUserDefaultGroupResponse{},
			},
			roles: []api.RoleListItemResponse{
				{
					RoleResponse:               api.RoleResponse{ID: 3, RoleIdentifier: "authserver-user-administrator", Description: "Holds authserver:manage-users"},
					EligibleForNewUserDefaults: true,
				},
				{
					RoleResponse:               api.RoleResponse{ID: 10, RoleIdentifier: "custom-support", Description: "Holds authserver:manage-users"},
					EligibleForNewUserDefaults: true,
				},
			},
		}
		req := handlertest.Request(http.MethodGet, "/admin/settings/general", withScopeJWT("openid authserver:manage"))
		HandleGeneralGet(httpHelper, newSettingsTestStore(), apiClient).ServeHTTP(httptest.NewRecorder(), req)

		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, []NewUserDefaultChoice{
			{ID: 3, Identifier: "authserver-user-administrator", Description: "Holds authserver:manage-users", Selected: false},
			{ID: 10, Identifier: "custom-support", Description: "Holds authserver:manage-users", Selected: false},
		}, bind["newUserDefaultRoleChoices"])
	})
}

// Ordinary General saves with manage-settings alone never fetch role/group pickers, even on an
// error redraw; a writer redrawing General after an ordinary General refusal still gets its pickers.
func TestHandleGeneralPost_RedrawHonorsNewUserDefaultsWriteAbility(t *testing.T) {
	t.Run("manage-settings alone redraws without picker reads", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_settings_general.html").Once()

		apiClient := &newUserDefaultsTestAPI{
			defaults: sampleDefaultsResponse(),
			roles:    sampleRoleListItems(),
			groups:   sampleGroupListItems(),
			updateGenErr: &apiclient.APIError{
				Code:       i18n.ErrCodeSettingsGeneralAppNameRequired,
				Message:    "App name is required.",
				StatusCode: http.StatusBadRequest,
			},
		}
		req := handlertest.Request(http.MethodPost, "/admin/settings/general",
			withScopeJWT("openid authserver:manage-settings"),
			handlertest.WithForm(url.Values{"appName": {""}, "issuer": {"https://auth.example.test"}, "passwordPolicy": {"nist"}}))
		HandleGeneralPost(httpHelper, newSettingsTestStore(), apiClient, &invalidationRecorder{}, nil, consoleBaseURL).
			ServeHTTP(httptest.NewRecorder(), req)

		assert.Equal(t, 0, apiClient.getRolesCalls)
		assert.Equal(t, 0, apiClient.getGroupsCalls)
		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, "App name is required.", bind["error"])
		assert.Equal(t, "appName", bind["errorField"])
		assert.Len(t, bind["newUserDefaultRoles"], 2)
		assert.Len(t, bind["newUserDefaultGroups"], 2)
		assert.Empty(t, bind["newUserDefaultRoleChoices"])
		assert.Empty(t, bind["newUserDefaultGroupChoices"])
	})

	t.Run("writer redraws with eligible pickers", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_settings_general.html").Once()

		apiClient := &newUserDefaultsTestAPI{
			defaults: sampleDefaultsResponse(),
			roles:    sampleRoleListItems(),
			groups:   sampleGroupListItems(),
			updateGenErr: &apiclient.APIError{
				Code:       i18n.ErrCodeSettingsGeneralAppNameRequired,
				Message:    "App name is required.",
				StatusCode: http.StatusBadRequest,
			},
		}
		req := handlertest.Request(http.MethodPost, "/admin/settings/general",
			withScopeJWT("openid authserver:manage"),
			handlertest.WithForm(url.Values{"appName": {""}, "issuer": {"https://auth.example.test"}, "passwordPolicy": {"nist"}}))
		HandleGeneralPost(httpHelper, newSettingsTestStore(), apiClient, &invalidationRecorder{}, nil, consoleBaseURL).
			ServeHTTP(httptest.NewRecorder(), req)

		assert.Equal(t, 1, apiClient.getRolesCalls)
		assert.Equal(t, 1, apiClient.getGroupsCalls)
		bind := handlertest.Bind(t, httpHelper)
		assert.Len(t, bind["newUserDefaultRoleChoices"], 2)
		assert.Len(t, bind["newUserDefaultGroupChoices"], 2)
	})
}

// Saving new-user defaults sends explicit arrays (including [] when empty) for both desired and
// original sets, flashes the save on /admin/settings/general, and redirects back to General.
func TestHandleNewUserDefaultsPost_SavesExplicitArraysAndFlashes(t *testing.T) {
	t.Run("selected roles and groups with original sets", func(t *testing.T) {
		store := newSettingsTestStore()
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)

		apiClient := &newUserDefaultsTestAPI{
			defaults: sampleDefaultsResponse(),
			roles:    sampleRoleListItems(),
			groups:   sampleGroupListItems(),
		}
		req := handlertest.Request(http.MethodPost, "/admin/settings/new-user-defaults",
			withScopeJWT("openid authserver:manage-settings authserver:manage-users"),
			handlertest.WithForm(url.Values{
				"roleId":          {"10", "20"},
				"groupId":         {"30"},
				"expectedRoleId":  {"10"},
				"expectedGroupId": {"30", "40"},
			}))
		w := httptest.NewRecorder()
		HandleNewUserDefaultsPost(httpHelper, store, apiClient, nil, consoleBaseURL).ServeHTTP(w, req)

		require.Equal(t, http.StatusFound, w.Code)
		assert.Equal(t, consoleBaseURL+"/admin/settings/general#formNewUserDefaults", w.Header().Get("Location"))
		require.NotNil(t, apiClient.sentDefaults)
		assert.Equal(t, []int64{10, 20}, apiClient.sentDefaults.RoleIDs)
		assert.Equal(t, []int64{30}, apiClient.sentDefaults.GroupIDs)
		assert.Equal(t, []int64{10}, apiClient.sentDefaults.ExpectedRoleIDs)
		assert.Equal(t, []int64{30, 40}, apiClient.sentDefaults.ExpectedGroupIDs)

		// Follow the redirect to confirm the flash is taken on General GET.
		getHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, getHelper)
		handlertest.ExpectRender(getHelper, "/layouts/menu_layout.html", "/admin_settings_general.html").Once()
		getReq := handlertest.Request(http.MethodGet, "/admin/settings/general",
			withScopeJWT("openid authserver:manage-settings authserver:manage-users"))
		for _, c := range w.Result().Cookies() {
			getReq.AddCookie(c)
		}
		HandleGeneralGet(getHelper, store, apiClient).ServeHTTP(httptest.NewRecorder(), getReq)
		bind := handlertest.Bind(t, getHelper)
		assert.Equal(t, true, bind["newUserDefaultsSaved"])
		assert.Equal(t, false, bind["savedSuccessfully"])
	})

	t.Run("empty lists serialize as explicit JSON arrays", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		apiClient := &newUserDefaultsTestAPI{}

		req := handlertest.Request(http.MethodPost, "/admin/settings/new-user-defaults",
			withScopeJWT("openid authserver:manage"),
			handlertest.WithForm(url.Values{}))
		w := httptest.NewRecorder()
		HandleNewUserDefaultsPost(httpHelper, newSettingsTestStore(), apiClient, nil, consoleBaseURL).ServeHTTP(w, req)

		require.Equal(t, http.StatusFound, w.Code)
		require.NotNil(t, apiClient.sentDefaults)
		raw, err := json.Marshal(apiClient.sentDefaults)
		require.NoError(t, err)
		assert.JSONEq(t, `{"roleIds":[],"groupIds":[],"expectedRoleIds":[],"expectedGroupIds":[]}`, string(raw))
	})
}

// Missing-selection and administrative refusals redraw General with the affected list identified
// while keeping the submitted choices and original expected sets (#1122 decisions 8 and 13).
func TestHandleNewUserDefaultsPost_RefusalsIdentifyAffectedListAndKeepOriginalExpectations(t *testing.T) {
	cases := []struct {
		name      string
		code      string
		message   string
		wantField string
	}{
		{
			name:      "missing role identifies roles list",
			code:      i18n.ErrCodeNewUserDefaultsRoleNotFound,
			message:   "One or more selected roles were not found.",
			wantField: "newUserDefaultRoles",
		},
		{
			name:      "missing group identifies groups list",
			code:      i18n.ErrCodeNewUserDefaultsGroupNotFound,
			message:   "One or more selected groups were not found.",
			wantField: "newUserDefaultGroups",
		},
		{
			name:      "administrative role identifies roles list",
			code:      i18n.ErrCodeNewUserDefaultsRoleAdministrative,
			message:   "Roles that include administrative permissions cannot be given to new users.",
			wantField: "newUserDefaultRoles",
		},
		{
			name:      "administrative group identifies groups list",
			code:      i18n.ErrCodeNewUserDefaultsGroupAdministrative,
			message:   "Groups that include administrative permissions, directly or through their roles, cannot be given to new users.",
			wantField: "newUserDefaultGroups",
		},
		{
			name:      "too many groups identifies groups list",
			code:      i18n.ErrCodeNewUserDefaultsGroupsTooMany,
			message:   "Too many group ids",
			wantField: "newUserDefaultGroups",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_settings_general.html").Once()

			apiClient := &newUserDefaultsTestAPI{
				defaults: &api.SettingsNewUserDefaultsResponse{
					Roles:  []api.NewUserDefaultRoleResponse{},
					Groups: []api.NewUserDefaultGroupResponse{},
				},
				roles:  sampleRoleListItems(),
				groups: sampleGroupListItems(),
				updateDefErr: &apiclient.APIError{
					Code:       tc.code,
					Message:    tc.message,
					StatusCode: http.StatusBadRequest,
				},
			}
			req := handlertest.Request(http.MethodPost, "/admin/settings/new-user-defaults",
				withScopeJWT("openid authserver:manage"),
				handlertest.WithForm(url.Values{
					"roleId":          {"20"},
					"groupId":         {"30"},
					"expectedRoleId":  {"10"},
					"expectedGroupId": {"40"},
				}))
			HandleNewUserDefaultsPost(httpHelper, newSettingsTestStore(), apiClient, nil, consoleBaseURL).
				ServeHTTP(httptest.NewRecorder(), req)

			bind := handlertest.Bind(t, httpHelper)
			assert.Equal(t, tc.message, bind["newUserDefaultsError"])
			assert.Equal(t, tc.wantField, bind["newUserDefaultsErrorField"])
			assert.Nil(t, bind["error"], "ordinary General form carries no error")
			assert.Equal(t, []int64{10}, bind["expectedDefaultRoleIds"], "original role expectations are preserved")
			assert.Equal(t, []int64{40}, bind["expectedDefaultGroupIds"], "original group expectations are preserved")
			assert.Equal(t, []NewUserDefaultChoice{
				{ID: 10, Identifier: "customer", Description: "Standard customer", Selected: false},
				{ID: 20, Identifier: "viewer", Description: "Read-only", Selected: true},
			}, bind["newUserDefaultRoleChoices"], "submitted role selection is preserved")
			assert.Equal(t, []NewUserDefaultChoice{
				{ID: 30, Identifier: "everyone", Description: "All users", Selected: true},
				{ID: 40, Identifier: "support", Description: "Support team", Selected: false},
			}, bind["newUserDefaultGroupChoices"], "submitted group selection is preserved")
		})
	}
}

// A 409 CONCURRENT_UPDATE flashes the conflict notice and redirects to General (#formNewUserDefaults)
// so the administrator sees the fresh stored selections and expected sets without silently rebasing
// their stale edit, browser Reload fetches General cleanly, and a subsequent Save succeeds
// (#1122 decisions 8 and 13).
func TestHandleNewUserDefaultsPost_ConflictDoesNotSilentlyRebase(t *testing.T) {
	store := newSettingsTestStore()
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)

	const conflictMsg = "The list was changed by another save after it was loaded. Nothing was saved: reload it and make the change again."
	apiClient := &newUserDefaultsTestAPI{
		defaults: &api.SettingsNewUserDefaultsResponse{
			Roles:  []api.NewUserDefaultRoleResponse{{ID: 10, RoleIdentifier: "customer"}},
			Groups: []api.NewUserDefaultGroupResponse{{ID: 40, GroupIdentifier: "support"}},
		},
		roles:  sampleRoleListItems(),
		groups: sampleGroupListItems(),
		updateDefErr: &apiclient.APIError{
			Code:       "CONCURRENT_UPDATE",
			Message:    conflictMsg,
			StatusCode: http.StatusConflict,
		},
	}

	req := handlertest.Request(http.MethodPost, "/admin/settings/new-user-defaults",
		withScopeJWT("openid authserver:manage"),
		handlertest.WithForm(url.Values{
			"roleId":  {"20"},
			"groupId": {"30"},
			// Original loaded lists were empty while another editor concurrently saved role 10 and group 40.
		}))
	w := httptest.NewRecorder()
	HandleNewUserDefaultsPost(httpHelper, store, apiClient, nil, consoleBaseURL).ServeHTTP(w, req)

	require.Equal(t, http.StatusFound, w.Code)
	assert.Equal(t, consoleBaseURL+"/admin/settings/general#formNewUserDefaults", w.Header().Get("Location"))

	// Follow the redirect to General GET: stored defaults and fresh expected sets are shown with
	// the conflict notice, and the stale submission is dropped rather than rebased.
	getHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, getHelper)
	handlertest.ExpectRender(getHelper, "/layouts/menu_layout.html", "/admin_settings_general.html").Once()
	getReq := handlertest.Request(http.MethodGet, "/admin/settings/general",
		withScopeJWT("openid authserver:manage"))
	for _, c := range w.Result().Cookies() {
		getReq.AddCookie(c)
	}
	getW := httptest.NewRecorder()
	HandleGeneralGet(getHelper, store, apiClient).ServeHTTP(getW, getReq)

	bind := handlertest.Bind(t, getHelper)
	assert.Equal(t, conflictMsg, bind["newUserDefaultsError"])
	assert.Empty(t, bind["newUserDefaultsErrorField"])
	assert.Equal(t, false, bind["newUserDefaultsSaved"])
	assert.Equal(t, []int64{10}, bind["expectedDefaultRoleIds"], "fresh stored role expectations replace stale ones")
	assert.Equal(t, []int64{40}, bind["expectedDefaultGroupIds"], "fresh stored group expectations replace stale ones")
	assert.Equal(t, []NewUserDefaultChoice{
		{ID: 10, Identifier: "customer", Description: "Standard customer", Selected: true},
		{ID: 20, Identifier: "viewer", Description: "Read-only", Selected: false},
	}, bind["newUserDefaultRoleChoices"])
	assert.Equal(t, []NewUserDefaultChoice{
		{ID: 30, Identifier: "everyone", Description: "All users", Selected: false},
		{ID: 40, Identifier: "support", Description: "Support team", Selected: true},
	}, bind["newUserDefaultGroupChoices"])

	// A subsequent Save using the fresh expected sets succeeds.
	apiClient.updateDefErr = nil
	apiClient.sentDefaults = nil
	retryHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, retryHelper)
	retryReq := handlertest.Request(http.MethodPost, "/admin/settings/new-user-defaults",
		withScopeJWT("openid authserver:manage"),
		handlertest.WithForm(url.Values{
			"roleId":          {"10", "20"},
			"groupId":         {"40"},
			"expectedRoleId":  {"10"},
			"expectedGroupId": {"40"},
		}))
	for _, c := range getW.Result().Cookies() {
		retryReq.AddCookie(c)
	}
	retryW := httptest.NewRecorder()
	HandleNewUserDefaultsPost(retryHelper, store, apiClient, nil, consoleBaseURL).ServeHTTP(retryW, retryReq)

	require.Equal(t, http.StatusFound, retryW.Code)
	assert.Equal(t, consoleBaseURL+"/admin/settings/general#formNewUserDefaults", retryW.Header().Get("Location"))
	require.NotNil(t, apiClient.sentDefaults)
	assert.Equal(t, []int64{10, 20}, apiClient.sentDefaults.RoleIDs)
	assert.Equal(t, []int64{40}, apiClient.sentDefaults.GroupIDs)
	assert.Equal(t, []int64{10}, apiClient.sentDefaults.ExpectedRoleIDs)
	assert.Equal(t, []int64{40}, apiClient.sentDefaults.ExpectedGroupIDs)
}

// Invalid submitted IDs are refused locally without calling UpdateSettingsNewUserDefaults,
// redrawing General with the stored defaults and localized guidance.
func TestHandleNewUserDefaultsPost_InvalidSubmittedIDsRefuseLocally(t *testing.T) {
	cases := map[string]url.Values{
		"non-numeric roleId":         {"roleId": {"abc"}},
		"zero roleId":                {"roleId": {"0"}},
		"negative groupId":           {"groupId": {"-5"}},
		"non-numeric expectedRoleId": {"expectedRoleId": {"bad"}},
		"zero expectedGroupId":       {"expectedGroupId": {"0"}},
	}

	for name, form := range cases {
		t.Run(name, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_settings_general.html").Once()

			apiClient := &newUserDefaultsTestAPI{
				defaults: &api.SettingsNewUserDefaultsResponse{
					Roles:  []api.NewUserDefaultRoleResponse{{ID: 10, RoleIdentifier: "customer"}},
					Groups: []api.NewUserDefaultGroupResponse{{ID: 30, GroupIdentifier: "everyone"}},
				},
				roles:  sampleRoleListItems(),
				groups: sampleGroupListItems(),
			}
			req := handlertest.Request(http.MethodPost, "/admin/settings/new-user-defaults",
				withScopeJWT("openid authserver:manage"),
				handlertest.WithForm(form))
			HandleNewUserDefaultsPost(httpHelper, newSettingsTestStore(), apiClient, nil, consoleBaseURL).
				ServeHTTP(httptest.NewRecorder(), req)

			assert.Nil(t, apiClient.sentDefaults, "invalid form values must not reach the Admin API")
			bind := handlertest.Bind(t, httpHelper)
			assert.Equal(t, "Choose valid roles and groups and try again.", bind["newUserDefaultsError"])
			assert.Empty(t, bind["newUserDefaultsErrorField"])
			assert.Equal(t, []int64{10}, bind["expectedDefaultRoleIds"])
			assert.Equal(t, []int64{30}, bind["expectedDefaultGroupIds"])
		})
	}
}

// API errors from UpdateSettingsNewUserDefaults and read calls flow through the existing error
// classifiers: 401 session-ended, 403 insufficient/manage refusal, 429 rate limit, and 500 error.
func TestHandleNewUserDefaultsPost_ClassifiesAPIErrors(t *testing.T) {
	t.Run("401 invalid_token redirects to session-ended", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		apiClient := &newUserDefaultsTestAPI{
			updateDefErr: &apiclient.APIError{Code: "invalid_token", Message: "expired", StatusCode: http.StatusUnauthorized},
		}
		w := httptest.NewRecorder()
		req := handlertest.Request(http.MethodPost, "/admin/settings/new-user-defaults",
			withScopeJWT("openid authserver:manage"), handlertest.WithForm(url.Values{}))
		HandleNewUserDefaultsPost(httpHelper, newSettingsTestStore(), apiClient, nil, consoleBaseURL).ServeHTTP(w, req)

		require.Equal(t, http.StatusFound, w.Code)
		assert.Contains(t, w.Header().Get("Location"), "/auth/session-ended")
	})

	t.Run("403 INSUFFICIENT_SCOPE redraws with localized refusal", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_settings_general.html").Once()
		apiClient := &newUserDefaultsTestAPI{
			roles:        sampleRoleListItems(),
			groups:       sampleGroupListItems(),
			updateDefErr: &apiclient.APIError{Code: "INSUFFICIENT_SCOPE", Message: "denied", StatusCode: http.StatusForbidden},
		}
		req := handlertest.Request(http.MethodPost, "/admin/settings/new-user-defaults",
			withScopeJWT("openid authserver:manage"), handlertest.WithForm(url.Values{}))
		HandleNewUserDefaultsPost(httpHelper, newSettingsTestStore(), apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, "You don't have permission to perform this action.", bind["newUserDefaultsError"])
		assert.Empty(t, bind["newUserDefaultsErrorField"])
	})

	t.Run("429 rate limited redraws with localized rate-limit sentence", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_settings_general.html").Once()
		apiClient := &newUserDefaultsTestAPI{
			roles:        sampleRoleListItems(),
			groups:       sampleGroupListItems(),
			updateDefErr: &apiclient.APIError{Code: "TOO_MANY_REQUESTS", Message: "slow down", StatusCode: http.StatusTooManyRequests},
		}
		req := handlertest.Request(http.MethodPost, "/admin/settings/new-user-defaults",
			withScopeJWT("openid authserver:manage"), handlertest.WithForm(url.Values{}))
		HandleNewUserDefaultsPost(httpHelper, newSettingsTestStore(), apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, i18n.T(req.Context(), "auth_error.rate_limited.message"), bind["newUserDefaultsError"])
	})

	t.Run("500 escalates to InternalServerError", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		httpHelper.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).Once()
		apiClient := &newUserDefaultsTestAPI{
			updateDefErr: &apiclient.APIError{Code: "INTERNAL_ERROR", Message: "boom", StatusCode: http.StatusInternalServerError},
		}
		req := handlertest.Request(http.MethodPost, "/admin/settings/new-user-defaults",
			withScopeJWT("openid authserver:manage"), handlertest.WithForm(url.Values{}))
		HandleNewUserDefaultsPost(httpHelper, newSettingsTestStore(), apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)
	})

	t.Run("GetSettingsNewUserDefaults 403 redirects to unauthorized on GET", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		apiClient := &newUserDefaultsTestAPI{
			defaultsErr: &apiclient.APIError{Code: "INSUFFICIENT_SCOPE", Message: "denied", StatusCode: http.StatusForbidden},
		}
		w := httptest.NewRecorder()
		req := handlertest.Request(http.MethodGet, "/admin/settings/general", withScopeJWT("openid authserver:read-settings"))
		HandleGeneralGet(httpHelper, newSettingsTestStore(), apiClient).ServeHTTP(w, req)

		require.Equal(t, http.StatusFound, w.Code)
		assert.Contains(t, w.Header().Get("Location"), "/unauthorized")
	})
}
