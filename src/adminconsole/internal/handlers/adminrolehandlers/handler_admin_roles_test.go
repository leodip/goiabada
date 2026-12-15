package adminrolehandlers

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/inputvalidation"
	"github.com/leodip/goiabada/core/oauth"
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

	t.Run("matches stored original, edited and copied role descriptions by words absent from identifier and ignores help prose", func(t *testing.T) {
		storedRoles := []api.RoleResponse{
			{ID: 2, RoleIdentifier: "authserver-read-only-administrator", Description: "Holds authserver:admin-read"},
			{ID: 10, RoleIdentifier: "custom-support", Description: "Holds authserver:manage-users"},
			{ID: 11, RoleIdentifier: "authserver-user-administrator", Description: "Support desk triage"},
		}
		search := func(query string) []string {
			t.Helper()
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles.html").Once()

			req := handlertest.Request(http.MethodGet, "/admin/roles?query="+url.QueryEscape(query), handlertest.WithAccessToken())
			HandleListGet(httpHelper, &listRolesFakeAPI{roles: storedRoles}).ServeHTTP(httptest.NewRecorder(), req)

			bind := handlertest.Bind(t, httpHelper)
			pr, ok := bind["pageResult"].(PageResult)
			require.True(t, ok)
			ids := make([]string, 0, len(pr.Roles))
			for _, r := range pr.Roles {
				ids = append(ids, r.RoleIdentifier)
			}
			return ids
		}

		assert.Equal(t, []string{"authserver-read-only-administrator", "custom-support"}, search("holds"))
		assert.Equal(t, []string{"custom-support"}, search("manage-users"), "copied description matches by words absent from identifier")
		assert.Equal(t, []string{"authserver-user-administrator"}, search("triage"), "edited description matches by words absent from identifier")
		assert.Empty(t, search("client secrets"), "English built-in permission help prose alone must not produce a match")
		assert.Empty(t, search("segredos de cliente"), "Portuguese built-in permission help prose alone must not produce a match")
	})
}

// ---- New role ----

type newRoleFakeAPI struct {
	lookupResources      []api.LookupResourceResponse
	lookupResourcesErr   error
	lookupResourcesCalls int

	lookupPermsByRes map[int64][]api.LookupPermissionResponse
	lookupPermsErr   error
	lookupPermsCalls int
	gotPermResIDs    []int64

	createCalls int
	gotReq      *api.CreateRoleRequest
	created     *api.RoleResponse
	err         error
}

func (f *newRoleFakeAPI) GetLookupResources(context.Context, string) ([]api.LookupResourceResponse, error) {
	f.lookupResourcesCalls++
	if f.lookupResourcesErr != nil {
		return nil, f.lookupResourcesErr
	}
	return f.lookupResources, nil
}

func (f *newRoleFakeAPI) GetLookupResourcePermissions(_ context.Context, _ string, resourceID int64) ([]api.LookupPermissionResponse, error) {
	f.lookupPermsCalls++
	f.gotPermResIDs = append(f.gotPermResIDs, resourceID)
	if f.lookupPermsErr != nil {
		return nil, f.lookupPermsErr
	}
	return f.lookupPermsByRes[resourceID], nil
}

func (f *newRoleFakeAPI) CreateRole(_ context.Context, _ string, req *api.CreateRoleRequest) (*api.RoleResponse, error) {
	f.createCalls++
	f.gotReq = req
	if f.err != nil {
		return nil, f.err
	}
	return f.created, nil
}

func presetLookupFixture() ([]api.LookupResourceResponse, map[int64][]api.LookupPermissionResponse) {
	// Arbitrary non-sequential IDs, a decoy resource carrying identical permission identifiers,
	// and unrelated permissions on authserver so tests catch guessed IDs or wrong-resource matches.
	resources := []api.LookupResourceResponse{
		{ID: 404, ResourceIdentifier: "decoy-api", Description: "Decoy"},
		{ID: 73, ResourceIdentifier: "authserver", Description: "Auth server"},
		{ID: 505, ResourceIdentifier: "orders-api", Description: "Orders"},
	}
	perms := map[int64][]api.LookupPermissionResponse{
		404: {
			{ID: 9001, PermissionIdentifier: "support-users"},
			{ID: 9002, PermissionIdentifier: "grant-permissions"},
			{ID: 9003, PermissionIdentifier: "read-users"},
		},
		73: {
			{ID: 301, PermissionIdentifier: "manage"},
			{ID: 317, PermissionIdentifier: "support-users"},
			{ID: 329, PermissionIdentifier: "manage-account"},
			{ID: 341, PermissionIdentifier: "read-users"},
			{ID: 353, PermissionIdentifier: "grant-permissions"},
		},
		505: {
			{ID: 801, PermissionIdentifier: "read"},
		},
	}
	return resources, perms
}

func TestHandleNewPost_SuccessRedirectsToPermissionsWithCreatedFlash(t *testing.T) {
	newSession := func(t *testing.T) (*sessionstore.Session, *sessionstoremocks.Store) {
		t.Helper()
		sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
		store := sessionstoremocks.NewStore(t)
		store.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()
		store.On("Save", mock.Anything, mock.Anything, sess).Return(nil).Once()
		return sess, store
	}

	t.Run("empty role without preset trims fields, skips lookups and redirects with flash", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		sess, sessStore := newSession(t)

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

		HandleNewPost(httpHelper, sessStore, apiClient, nil, "https://console.example.com").ServeHTTP(rec, req)

		assert.Zero(t, apiClient.lookupResourcesCalls)
		assert.Zero(t, apiClient.lookupPermsCalls)
		assert.Equal(t, 1, apiClient.createCalls)
		require.NotNil(t, apiClient.gotReq)
		assert.Equal(t, "editors", apiClient.gotReq.RoleIdentifier)
		assert.Equal(t, "Edit content", apiClient.gotReq.Description)
		assert.Empty(t, apiClient.gotReq.PermissionIDs)
		assert.Equal(t, http.StatusFound, rec.Code)
		assert.Equal(t, "https://console.example.com/admin/roles/14/permissions", rec.Header().Get("Location"))

		val, ok := sess.TakeFlash("/admin/roles/14/permissions", "roleCreated")
		assert.True(t, ok, "roleCreated flash must be set on the new role's Permissions path")
		assert.Equal(t, "true", val)
	})

	t.Run("empty or omitted preset skips lookups even when identifier matches a suggestion, query carries preset, or permissionIds are injected", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			target string
			form   url.Values
			scope  string
		}{
			{
				name:   "omitted preset with user-support identifier",
				target: "/admin/roles/new",
				form:   url.Values{"roleIdentifier": {"user-support"}, "description": {"Custom empty"}},
				scope:  "openid authserver:manage",
			},
			{
				name:   "explicit empty preset with access-manager identifier",
				target: "/admin/roles/new",
				form:   url.Values{"preset": {""}, "roleIdentifier": {"access-manager"}, "description": {"Custom empty"}},
				scope:  "openid authserver:manage",
			},
			{
				name:   "query-only preset and injected permissionIds are ignored",
				target: "/admin/roles/new?preset=user-support",
				form:   url.Values{"roleIdentifier": {"editors"}, "description": {"Edit content"}, "permissionIds": {"317", "353"}},
				scope:  "openid authserver:manage",
			},
			{
				name:   "narrower role writer with empty preset creates ordinary role without lookups",
				target: "/admin/roles/new",
				form:   url.Values{"preset": {""}, "roleIdentifier": {"editors"}, "description": {"Edit content"}},
				scope:  "openid authserver:manage-roles",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				httpHelper := handlersmocks.NewHTTPHelper(t)
				handlertest.RefuseInternalServerError(t, httpHelper)
				_, sessStore := newSession(t)
				resources, perms := presetLookupFixture()

				apiClient := &newRoleFakeAPI{
					lookupResources:  resources,
					lookupPermsByRes: perms,
					created:          &api.RoleResponse{ID: 19, RoleIdentifier: tc.form.Get("roleIdentifier")},
				}
				req := handlertest.Request(http.MethodPost, tc.target,
					jwtWithScope(tc.scope),
					handlertest.WithForm(tc.form),
				)
				rec := httptest.NewRecorder()

				HandleNewPost(httpHelper, sessStore, apiClient, nil, "https://console.example.com").ServeHTTP(rec, req)

				assert.Zero(t, apiClient.lookupResourcesCalls)
				assert.Zero(t, apiClient.lookupPermsCalls)
				assert.Equal(t, 1, apiClient.createCalls)
				require.NotNil(t, apiClient.gotReq)
				assert.Empty(t, apiClient.gotReq.PermissionIDs)
				assert.Equal(t, http.StatusFound, rec.Code)
				assert.Equal(t, "https://console.example.com/admin/roles/19/permissions", rec.Header().Get("Location"))
			})
		}
	})

	t.Run("User support preset resolves authserver:support-users and creates in one write with edited fields", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		sess, sessStore := newSession(t)
		resources, perms := presetLookupFixture()

		apiClient := &newRoleFakeAPI{
			lookupResources:  resources,
			lookupPermsByRes: perms,
			created:          &api.RoleResponse{ID: 21, RoleIdentifier: "helpdesk-support"},
		}
		req := handlertest.Request(http.MethodPost, "/admin/roles/new",
			jwtWithScope("openid authserver:manage"),
			handlertest.WithForm(url.Values{
				"preset":         {"user-support"},
				"roleIdentifier": {"  helpdesk-support  "},
				"description":    {"  Tier 1 user helpdesk  "},
				"permissionIds":  {"9001", "301"},
			}),
		)
		rec := httptest.NewRecorder()

		HandleNewPost(httpHelper, sessStore, apiClient, nil, "https://console.example.com").ServeHTTP(rec, req)

		assert.Equal(t, 1, apiClient.lookupResourcesCalls)
		assert.Equal(t, 1, apiClient.lookupPermsCalls)
		assert.Equal(t, []int64{73}, apiClient.gotPermResIDs)
		assert.Equal(t, 1, apiClient.createCalls)
		require.NotNil(t, apiClient.gotReq)
		assert.Equal(t, "helpdesk-support", apiClient.gotReq.RoleIdentifier)
		assert.Equal(t, "Tier 1 user helpdesk", apiClient.gotReq.Description)
		assert.Equal(t, []int64{317}, apiClient.gotReq.PermissionIDs)
		assert.Equal(t, http.StatusFound, rec.Code)
		assert.Equal(t, "https://console.example.com/admin/roles/21/permissions", rec.Header().Get("Location"))

		val, ok := sess.TakeFlash("/admin/roles/21/permissions", "roleCreated")
		assert.True(t, ok)
		assert.Equal(t, "true", val)
	})

	t.Run("Access manager preset resolves authserver:grant-permissions and authserver:read-users in one write", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		sess, sessStore := newSession(t)
		resources, perms := presetLookupFixture()

		apiClient := &newRoleFakeAPI{
			lookupResources:  resources,
			lookupPermsByRes: perms,
			created:          &api.RoleResponse{ID: 22, RoleIdentifier: "team-access-manager"},
		}
		req := handlertest.Request(http.MethodPost, "/admin/roles/new",
			jwtWithScope("openid authserver:manage"),
			handlertest.WithForm(url.Values{
				"preset":         {"access-manager"},
				"roleIdentifier": {"  team-access-manager  "},
				"description":    {"  Manage app access for EMEA  "},
			}),
		)
		rec := httptest.NewRecorder()

		HandleNewPost(httpHelper, sessStore, apiClient, nil, "https://console.example.com").ServeHTTP(rec, req)

		assert.Equal(t, 1, apiClient.lookupResourcesCalls)
		assert.Equal(t, 1, apiClient.lookupPermsCalls)
		assert.Equal(t, []int64{73}, apiClient.gotPermResIDs)
		assert.Equal(t, 1, apiClient.createCalls)
		require.NotNil(t, apiClient.gotReq)
		assert.Equal(t, "team-access-manager", apiClient.gotReq.RoleIdentifier)
		assert.Equal(t, "Manage app access for EMEA", apiClient.gotReq.Description)
		assert.Equal(t, []int64{353, 341}, apiClient.gotReq.PermissionIDs)
		assert.Equal(t, http.StatusFound, rec.Code)
		assert.Equal(t, "https://console.example.com/admin/roles/22/permissions", rec.Header().Get("Location"))

		val, ok := sess.TakeFlash("/admin/roles/22/permissions", "roleCreated")
		assert.True(t, ok)
		assert.Equal(t, "true", val)
	})

	t.Run("multiline creation normalizes CRLF and lone CR to LF with outer trimming at 100-unit boundary", func(t *testing.T) {
		hundredLF := strings.Repeat("a", 98) + "\nb"
		hundredCRLF := strings.Repeat("a", 98) + "\r\nb"

		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)

		sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
		sessStore := sessionstoremocks.NewStore(t)
		sessStore.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()
		sessStore.On("Save", mock.Anything, mock.Anything, sess).Return(nil).Once()

		apiClient := &newRoleFakeAPI{created: &api.RoleResponse{ID: 23, RoleIdentifier: "editors"}}
		req := handlertest.Request(http.MethodPost, "/admin/roles/new",
			jwtWithScope("openid authserver:manage-roles"),
			handlertest.WithForm(url.Values{
				"roleIdentifier": {"editors"},
				"description":    {hundredCRLF},
			}),
		)
		rec := httptest.NewRecorder()
		HandleNewPost(httpHelper, sessStore, apiClient, nil, "https://console.example.com").ServeHTTP(rec, req)

		require.Equal(t, http.StatusFound, rec.Code)
		require.NotNil(t, apiClient.gotReq)
		assert.Equal(t, hundredLF, apiClient.gotReq.Description)
	})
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

			HandleNewPost(httpHelper, nil, apiClient, nil, "https://console.example.com").ServeHTTP(rec, req)

			assert.Empty(t, rec.Header().Get("Location"))
			bind := handlertest.Bind(t, httpHelper)
			assert.Equal(t, "Refused message.", bind["error"])
			assert.Equal(t, tc.wantField, bind["errorField"])
			assert.Equal(t, "typed-role", bind["roleIdentifier"])
			assert.Equal(t, "Typed description", bind["description"])
		})
	}

	t.Run("multiline refusal normalizes browser CRLF to LF while keeping outer spaces and leading blank lines", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_new.html").Once()

		apiClient := &newRoleFakeAPI{
			err: &apiclient.APIError{Code: i18n.ErrCodeRoleIdentifierInUse, Message: "The role identifier is already in use.", StatusCode: http.StatusBadRequest},
		}
		req := handlertest.Request(http.MethodPost, "/admin/roles/new",
			handlertest.WithAccessToken(),
			handlertest.WithForm(url.Values{
				"roleIdentifier": {"typed-role"},
				"description":    {"\r\n  Line 1\r\nLine 2  \r\n"},
			}),
		)
		HandleNewPost(httpHelper, nil, apiClient, nil, "https://console.example.com").ServeHTTP(httptest.NewRecorder(), req)

		require.NotNil(t, apiClient.gotReq)
		assert.Equal(t, "Line 1\nLine 2", apiClient.gotReq.Description)
		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, "\n  Line 1\nLine 2  \n", bind["description"])
	})

	t.Run("forged preset from narrower writer is refused without lookups or writes", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			scope  string
			preset []string
		}{
			{"manage-roles forging user-support", "openid authserver:manage-roles", []string{"user-support"}},
			{"manage-users + manage-clients forging access-manager", "openid authserver:manage-users authserver:manage-clients", []string{"access-manager"}},
			{"manage-roles forging unknown preset", "openid authserver:manage-roles", []string{"unknown-preset"}},
			{"manage-roles forging repeated preset", "openid authserver:manage-roles", []string{"", "user-support"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				httpHelper := handlersmocks.NewHTTPHelper(t)
				handlertest.RefuseInternalServerError(t, httpHelper)
				handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_new.html").Once()
				resources, perms := presetLookupFixture()

				apiClient := &newRoleFakeAPI{lookupResources: resources, lookupPermsByRes: perms}
				req := handlertest.Request(http.MethodPost, "/admin/roles/new",
					jwtWithScope(tc.scope),
					handlertest.WithForm(url.Values{
						"preset":         tc.preset,
						"roleIdentifier": {"my-role"},
						"description":    {"My description"},
					}),
				)
				rec := httptest.NewRecorder()

				HandleNewPost(httpHelper, nil, apiClient, nil, "https://console.example.com").ServeHTTP(rec, req)

				assert.Zero(t, apiClient.lookupResourcesCalls)
				assert.Zero(t, apiClient.lookupPermsCalls)
				assert.Zero(t, apiClient.createCalls)
				assert.Empty(t, rec.Header().Get("Location"))
				bind := handlertest.Bind(t, httpHelper)
				assert.NotEmpty(t, bind["error"])
				assert.Empty(t, bind["errorField"], "narrower writer has no preset fieldset so refusal must render at top")
				assert.Empty(t, bind["preset"])
				assert.Equal(t, "my-role", bind["roleIdentifier"])
				assert.Equal(t, "My description", bind["description"])
			})
		}
	})

	t.Run("unknown or repeated preset from full admin is refused without lookups or writes", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			preset []string
		}{
			{"unknown value", []string{"super-admin"}},
			{"whitespace padded value", []string{" user-support "}},
			{"case mismatch", []string{"User-Support"}},
			{"repeated different presets", []string{"user-support", "access-manager"}},
			{"repeated same preset", []string{"user-support", "user-support"}},
			{"repeated empty and preset", []string{"", "user-support"}},
			{"repeated empty values", []string{"", ""}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				httpHelper := handlersmocks.NewHTTPHelper(t)
				handlertest.RefuseInternalServerError(t, httpHelper)
				handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_new.html").Once()
				resources, perms := presetLookupFixture()

				apiClient := &newRoleFakeAPI{lookupResources: resources, lookupPermsByRes: perms}
				req := handlertest.Request(http.MethodPost, "/admin/roles/new",
					jwtWithScope("openid authserver:manage"),
					handlertest.WithForm(url.Values{
						"preset":         tc.preset,
						"roleIdentifier": {"my-role"},
						"description":    {"My description"},
					}),
				)
				rec := httptest.NewRecorder()

				HandleNewPost(httpHelper, nil, apiClient, nil, "https://console.example.com").ServeHTTP(rec, req)

				assert.Zero(t, apiClient.lookupResourcesCalls)
				assert.Zero(t, apiClient.lookupPermsCalls)
				assert.Zero(t, apiClient.createCalls)
				assert.Empty(t, rec.Header().Get("Location"))
				bind := handlertest.Bind(t, httpHelper)
				assert.NotEmpty(t, bind["error"])
				assert.Equal(t, "preset", bind["errorField"])
				assert.Empty(t, bind["preset"])
				assert.Equal(t, "my-role", bind["roleIdentifier"])
				assert.Equal(t, "My description", bind["description"])
			})
		}
	})

	t.Run("missing or ambiguous lookup matches refuse with zero writes", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			preset    string
			resources []api.LookupResourceResponse
			perms     map[int64][]api.LookupPermissionResponse
			wantPerms int
		}{
			{
				name:   "missing authserver resource even with decoy",
				preset: "user-support",
				resources: []api.LookupResourceResponse{
					{ID: 404, ResourceIdentifier: "decoy-api"},
				},
				perms: map[int64][]api.LookupPermissionResponse{
					404: {{ID: 9001, PermissionIdentifier: "support-users"}},
				},
				wantPerms: 0,
			},
			{
				name:   "ambiguous duplicate authserver resources",
				preset: "user-support",
				resources: []api.LookupResourceResponse{
					{ID: 73, ResourceIdentifier: "authserver"},
					{ID: 74, ResourceIdentifier: "authserver"},
				},
				wantPerms: 0,
			},
			{
				name:      "missing support-users on authserver",
				preset:    "user-support",
				resources: []api.LookupResourceResponse{{ID: 73, ResourceIdentifier: "authserver"}},
				perms: map[int64][]api.LookupPermissionResponse{
					73: {{ID: 301, PermissionIdentifier: "manage"}},
				},
				wantPerms: 1,
			},
			{
				name:      "ambiguous duplicate support-users on authserver",
				preset:    "user-support",
				resources: []api.LookupResourceResponse{{ID: 73, ResourceIdentifier: "authserver"}},
				perms: map[int64][]api.LookupPermissionResponse{
					73: {
						{ID: 317, PermissionIdentifier: "support-users"},
						{ID: 318, PermissionIdentifier: "support-users"},
					},
				},
				wantPerms: 1,
			},
			{
				name:      "missing second permission read-users for Access manager",
				preset:    "access-manager",
				resources: []api.LookupResourceResponse{{ID: 73, ResourceIdentifier: "authserver"}},
				perms: map[int64][]api.LookupPermissionResponse{
					73: {{ID: 353, PermissionIdentifier: "grant-permissions"}},
				},
				wantPerms: 1,
			},
			{
				name:      "ambiguous duplicate read-users for Access manager",
				preset:    "access-manager",
				resources: []api.LookupResourceResponse{{ID: 73, ResourceIdentifier: "authserver"}},
				perms: map[int64][]api.LookupPermissionResponse{
					73: {
						{ID: 353, PermissionIdentifier: "grant-permissions"},
						{ID: 341, PermissionIdentifier: "read-users"},
						{ID: 342, PermissionIdentifier: "read-users"},
					},
				},
				wantPerms: 1,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				httpHelper := handlersmocks.NewHTTPHelper(t)
				handlertest.RefuseInternalServerError(t, httpHelper)
				handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_new.html").Once()

				apiClient := &newRoleFakeAPI{
					lookupResources:  tc.resources,
					lookupPermsByRes: tc.perms,
				}
				req := handlertest.Request(http.MethodPost, "/admin/roles/new",
					jwtWithScope("openid authserver:manage"),
					handlertest.WithForm(url.Values{
						"preset":         {tc.preset},
						"roleIdentifier": {"edited-role"},
						"description":    {"Edited description"},
					}),
				)
				rec := httptest.NewRecorder()

				HandleNewPost(httpHelper, nil, apiClient, nil, "https://console.example.com").ServeHTTP(rec, req)

				assert.Equal(t, 1, apiClient.lookupResourcesCalls)
				assert.Equal(t, tc.wantPerms, apiClient.lookupPermsCalls)
				assert.Zero(t, apiClient.createCalls)
				assert.Empty(t, rec.Header().Get("Location"))
				bind := handlertest.Bind(t, httpHelper)
				assert.NotEmpty(t, bind["error"])
				assert.Empty(t, bind["errorField"])
				assert.Equal(t, tc.preset, bind["preset"])
				assert.Equal(t, "edited-role", bind["roleIdentifier"])
				assert.Equal(t, "Edited description", bind["description"])
			})
		}
	})

	t.Run("lookup API errors route through form classifier with zero writes", func(t *testing.T) {
		t.Run("GetLookupResources 403 INSUFFICIENT_SCOPE redraws form", func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_new.html").Once()

			apiClient := &newRoleFakeAPI{
				lookupResourcesErr: &apiclient.APIError{Code: "INSUFFICIENT_SCOPE", Message: "Denied", StatusCode: http.StatusForbidden},
			}
			req := handlertest.Request(http.MethodPost, "/admin/roles/new",
				jwtWithScope("openid authserver:manage"),
				handlertest.WithForm(url.Values{
					"preset":         {"user-support"},
					"roleIdentifier": {"helpdesk"},
					"description":    {"Helpdesk"},
				}),
			)
			HandleNewPost(httpHelper, nil, apiClient, nil, "https://console.example.com").ServeHTTP(httptest.NewRecorder(), req)

			assert.Zero(t, apiClient.lookupPermsCalls)
			assert.Zero(t, apiClient.createCalls)
			bind := handlertest.Bind(t, httpHelper)
			assert.NotEmpty(t, bind["error"])
			assert.Equal(t, "user-support", bind["preset"])
			assert.Equal(t, "helpdesk", bind["roleIdentifier"])
			assert.Equal(t, "Helpdesk", bind["description"])
		})

		t.Run("GetLookupResourcePermissions 429 redraws form with rate-limit message", func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_new.html").Once()
			resources, _ := presetLookupFixture()

			apiClient := &newRoleFakeAPI{
				lookupResources: resources,
				lookupPermsErr:  &apiclient.APIError{Code: "TOO_MANY_REQUESTS", Message: "Slow down", StatusCode: http.StatusTooManyRequests},
			}
			req := handlertest.Request(http.MethodPost, "/admin/roles/new",
				jwtWithScope("openid authserver:manage"),
				handlertest.WithForm(url.Values{
					"preset":         {"access-manager"},
					"roleIdentifier": {"team-access"},
					"description":    {"Team access"},
				}),
			)
			HandleNewPost(httpHelper, nil, apiClient, nil, "https://console.example.com").ServeHTTP(httptest.NewRecorder(), req)

			assert.Equal(t, 1, apiClient.lookupResourcesCalls)
			assert.Equal(t, 1, apiClient.lookupPermsCalls)
			assert.Zero(t, apiClient.createCalls)
			bind := handlertest.Bind(t, httpHelper)
			assert.NotEmpty(t, bind["error"])
			assert.Equal(t, "access-manager", bind["preset"])
			assert.Equal(t, "team-access", bind["roleIdentifier"])
			assert.Equal(t, "Team access", bind["description"])
		})

		t.Run("GetLookupResources 500 escalates to InternalServerError with zero writes", func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			httpHelper.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).Once()

			apiClient := &newRoleFakeAPI{
				lookupResourcesErr: &apiclient.APIError{Code: "INTERNAL", Message: "Boom", StatusCode: http.StatusInternalServerError},
			}
			req := handlertest.Request(http.MethodPost, "/admin/roles/new",
				jwtWithScope("openid authserver:manage"),
				handlertest.WithForm(url.Values{
					"preset":         {"user-support"},
					"roleIdentifier": {"helpdesk"},
				}),
			)
			HandleNewPost(httpHelper, nil, apiClient, nil, "https://console.example.com").ServeHTTP(httptest.NewRecorder(), req)

			assert.Zero(t, apiClient.createCalls)
		})
	})

	t.Run("create refusal with preset keeps selection and typed values with no fallback write", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_new.html").Once()
		resources, perms := presetLookupFixture()

		apiClient := &newRoleFakeAPI{
			lookupResources:  resources,
			lookupPermsByRes: perms,
			err:              &apiclient.APIError{Code: i18n.ErrCodeRoleIdentifierInUse, Message: "The role identifier is already in use.", StatusCode: http.StatusBadRequest},
		}
		req := handlertest.Request(http.MethodPost, "/admin/roles/new",
			jwtWithScope("openid authserver:manage"),
			handlertest.WithForm(url.Values{
				"preset":         {"access-manager"},
				"roleIdentifier": {"access-manager"},
				"description":    {"Custom access manager"},
			}),
		)
		rec := httptest.NewRecorder()

		HandleNewPost(httpHelper, nil, apiClient, nil, "https://console.example.com").ServeHTTP(rec, req)

		assert.Equal(t, 1, apiClient.createCalls, "must make only one CreateRole call with no fallback write")
		assert.Equal(t, []int64{353, 341}, apiClient.gotReq.PermissionIDs)
		assert.Empty(t, rec.Header().Get("Location"))
		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, "The role identifier is already in use.", bind["error"])
		assert.Equal(t, "roleIdentifier", bind["errorField"])
		assert.Equal(t, "access-manager", bind["preset"])
		assert.Equal(t, "access-manager", bind["roleIdentifier"])
		assert.Equal(t, "Custom access manager", bind["description"])
	})
}

// ---- Details ----

type roleDetailsFakeAPI struct {
	stored         *api.RoleResponse
	storedSeq      []*api.GetRoleResponse
	callerCan      *api.RoleCallerCanResponse
	visibleClients []api.RoleVisibleClientResponse
	getRoleCalls   int
	getErr         error
	getErrSeq      []error
	lookupClients  []api.LookupClientResponse
	lookupCalls    int
	lookupErr      error
	gotID          int64
	gotUpdate      *api.UpdateRoleRequest
	updateCalls    int
	updateErr      error
}

func (f *roleDetailsFakeAPI) GetRole(_ context.Context, _ string, _ int64) (*api.GetRoleResponse, error) {
	callIdx := f.getRoleCalls
	f.getRoleCalls++
	if callIdx < len(f.getErrSeq) && f.getErrSeq[callIdx] != nil {
		return nil, f.getErrSeq[callIdx]
	}
	if f.getErr != nil {
		return nil, f.getErr
	}
	if len(f.storedSeq) > 0 {
		if callIdx < len(f.storedSeq) {
			return f.storedSeq[callIdx], nil
		}
		return f.storedSeq[len(f.storedSeq)-1], nil
	}
	if f.stored == nil {
		return nil, nil
	}
	callerCan := api.RoleCallerCanResponse{Change: true}
	if f.callerCan != nil {
		callerCan = *f.callerCan
	}
	return &api.GetRoleResponse{
		Role:           *f.stored,
		CallerCan:      callerCan,
		VisibleClients: f.visibleClients,
	}, nil
}

func (f *roleDetailsFakeAPI) GetLookupClients(_ context.Context, _ string) ([]api.LookupClientResponse, error) {
	f.lookupCalls++
	if f.lookupErr != nil {
		return nil, f.lookupErr
	}
	return f.lookupClients, nil
}

func (f *roleDetailsFakeAPI) UpdateRole(_ context.Context, _ string, roleID int64, req *api.UpdateRoleRequest) (*api.RoleResponse, error) {
	f.updateCalls++
	f.gotID = roleID
	f.gotUpdate = req
	if f.updateErr != nil {
		return nil, f.updateErr
	}
	return f.stored, nil
}

func detailsLookupClients() []api.LookupClientResponse {
	return []api.LookupClientResponse{
		{ID: 6, ClientIdentifier: "payroll", Description: "Payroll app"},
		{ID: 1, ClientIdentifier: builtin.AdminConsoleClientIdentifier, Description: "Admin console", IsSystemLevelClient: true},
		{ID: 4, ClientIdentifier: "blog", Description: "Blog app"},
	}
}

func TestHandleDetailsGet_BindsRoleAndConsumesFlash(t *testing.T) {
	t.Run("editor with lookup binds switches, chosen clients including console client, and consumes flash", func(t *testing.T) {
		role := &api.RoleResponse{
			ID:                   7,
			RoleIdentifier:       "editors",
			Description:          "Edit content",
			IncludeInAccessToken: true,
			IncludeInIDToken:     false,
			VisibleToAllClients:  false,
			ClientIDs:            []int64{1, 6},
		}
		visible := []api.RoleVisibleClientResponse{
			{ID: 6, ClientIdentifier: "payroll"},
			{ID: 1, ClientIdentifier: builtin.AdminConsoleClientIdentifier},
		}

		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_details.html").Once()

		sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
		sess.SetFlash("/admin/roles/7/details", "savedSuccessfully", "true")
		sessStore := sessionstoremocks.NewStore(t)
		sessStore.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()
		sessStore.On("Save", mock.Anything, mock.Anything, sess).Return(nil).Once()

		apiClient := &roleDetailsFakeAPI{
			stored:         role,
			visibleClients: visible,
			lookupClients:  detailsLookupClients(),
		}
		req := handlertest.Request(http.MethodGet, "/admin/roles/7/details",
			jwtWithScope("openid authserver:manage-roles"),
			handlertest.WithPathValue("roleId", "7"),
		)
		HandleDetailsGet(httpHelper, sessStore, apiClient).ServeHTTP(httptest.NewRecorder(), req)

		assert.Equal(t, 1, apiClient.lookupCalls, "authorized editor with lookup.clients should fetch client choices")
		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, int64(7), bind["roleId"])
		assert.Equal(t, role, bind["storedRole"])
		assert.Equal(t, "editors", bind["roleIdentifier"])
		assert.Equal(t, "editors", bind["expectedRoleIdentifier"])
		assert.Equal(t, "Edit content", bind["description"])
		assert.Equal(t, "RWRpdCBjb250ZW50", bind["expectedDescription"])
		assert.Equal(t, true, bind["includeInAccessToken"])
		assert.Equal(t, false, bind["includeInIdToken"])
		assert.Equal(t, false, bind["visibleToAllClients"])
		assert.Equal(t, true, bind["expectedIncludeInAccessToken"])
		assert.Equal(t, false, bind["expectedIncludeInIdToken"])
		assert.Equal(t, false, bind["expectedVisibleToAllClients"])
		assert.Equal(t, []int64{1, 6}, bind["expectedClientIds"])
		assert.Equal(t, false, bind["noVisibleClients"])
		assert.Equal(t, true, bind["savedSuccessfully"])
		assert.Equal(t, []api.RoleVisibleClientResponse{
			{ID: 1, ClientIdentifier: builtin.AdminConsoleClientIdentifier},
			{ID: 6, ClientIdentifier: "payroll"},
		}, bind["visibleClients"])

		// Console client is eligible and choices are sorted by identifier with stored selections checked.
		assert.Equal(t, []RoleVisibleClientChoice{
			{ID: 1, Identifier: builtin.AdminConsoleClientIdentifier, Description: "Admin console", Selected: true},
			{ID: 4, Identifier: "blog", Description: "Blog app", Selected: false},
			{ID: 6, Identifier: "payroll", Description: "Payroll app", Selected: true},
		}, bind["clients"])
	})

	t.Run("restricted role with empty selection flags noVisibleClients", func(t *testing.T) {
		role := &api.RoleResponse{
			ID:                  7,
			RoleIdentifier:      "editors",
			VisibleToAllClients: false,
			ClientIDs:           []int64{},
		}
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_details.html").Once()

		sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
		sessStore := sessionstoremocks.NewStore(t)
		sessStore.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()

		apiClient := &roleDetailsFakeAPI{stored: role, lookupClients: detailsLookupClients()}
		req := handlertest.Request(http.MethodGet, "/admin/roles/7/details",
			jwtWithScope("openid authserver:manage-roles"),
			handlertest.WithPathValue("roleId", "7"),
		)
		HandleDetailsGet(httpHelper, sessStore, apiClient).ServeHTTP(httptest.NewRecorder(), req)

		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, false, bind["visibleToAllClients"])
		assert.Equal(t, true, bind["noVisibleClients"])
		gotExpectedDesc, hasExpectedDesc := bind["expectedDescription"].(string)
		require.True(t, hasExpectedDesc)
		assert.Empty(t, gotExpectedDesc)
		assert.Equal(t, []int64{}, bind["expectedClientIds"])
	})

	t.Run("stored description encodes as canonical unpadded base64url without conditional multiline flag", func(t *testing.T) {
		cases := []struct {
			name        string
			storedDesc  string
			wantEncoded string
		}{
			{"single line", "Edit content", "RWRpdCBjb250ZW50"},
			{"bare LF", "a\nb", "YQpi"},
			{"internal CRLF", "a\r\nb", "YQ0KYg"},
			{"internal lone CR", "a\rb", "YQ1i"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				role := &api.RoleResponse{
					ID:                  7,
					RoleIdentifier:      "editors",
					Description:         tc.storedDesc,
					VisibleToAllClients: true,
					ClientIDs:           []int64{},
				}
				httpHelper := handlersmocks.NewHTTPHelper(t)
				handlertest.RefuseInternalServerError(t, httpHelper)
				handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_details.html").Once()

				sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
				sessStore := sessionstoremocks.NewStore(t)
				sessStore.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()

				apiClient := &roleDetailsFakeAPI{stored: role, lookupClients: detailsLookupClients()}
				req := handlertest.Request(http.MethodGet, "/admin/roles/7/details",
					jwtWithScope("openid authserver:manage-roles"),
					handlertest.WithPathValue("roleId", "7"),
				)
				HandleDetailsGet(httpHelper, sessStore, apiClient).ServeHTTP(httptest.NewRecorder(), req)

				bind := handlertest.Bind(t, httpHelper)
				assert.Equal(t, tc.storedDesc, bind["description"])
				assert.Equal(t, tc.wantEncoded, bind["expectedDescription"])
				_, hasMultilineKey := bind["multilineDescription"]
				assert.False(t, hasMultilineKey)
			})
		}
	})

	t.Run("readers and protected-role writers skip GetLookupClients and bind stored visibleClients", func(t *testing.T) {
		cases := []struct {
			name      string
			scope     string
			callerCan bool
		}{
			{"read-users without lookup", "openid authserver:read-users", true},
			{"read-clients with lookup but no roles.write", "openid authserver:read-clients", true},
			{"manage-roles on protected administrative role", "openid authserver:manage-roles", false},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				role := &api.RoleResponse{
					ID:                   7,
					RoleIdentifier:       "admins",
					IncludeInAccessToken: false,
					IncludeInIDToken:     false,
					VisibleToAllClients:  false,
					ClientIDs:            []int64{6},
				}
				visible := []api.RoleVisibleClientResponse{{ID: 6, ClientIdentifier: "payroll"}}

				httpHelper := handlersmocks.NewHTTPHelper(t)
				handlertest.RefuseInternalServerError(t, httpHelper)
				handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_details.html").Once()

				sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
				sessStore := sessionstoremocks.NewStore(t)
				sessStore.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()

				apiClient := &roleDetailsFakeAPI{
					stored:         role,
					callerCan:      &api.RoleCallerCanResponse{Change: tc.callerCan},
					visibleClients: visible,
					lookupClients:  detailsLookupClients(),
				}
				req := handlertest.Request(http.MethodGet, "/admin/roles/7/details",
					jwtWithScope(tc.scope),
					handlertest.WithPathValue("roleId", "7"),
				)
				HandleDetailsGet(httpHelper, sessStore, apiClient).ServeHTTP(httptest.NewRecorder(), req)

				assert.Zero(t, apiClient.lookupCalls, "read-only or blocked view must not call GetLookupClients")
				bind := handlertest.Bind(t, httpHelper)
				assert.Equal(t, visible, bind["visibleClients"])
				assert.Empty(t, bind["clients"])
			})
		}
	})

	t.Run("lookup failure on GET fails cleanly without rendering an editable form", func(t *testing.T) {
		role := &api.RoleResponse{ID: 7, RoleIdentifier: "editors", VisibleToAllClients: false, ClientIDs: []int64{6}}
		httpHelper := handlersmocks.NewHTTPHelper(t)
		httpHelper.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).Once()

		apiClient := &roleDetailsFakeAPI{
			stored:    role,
			lookupErr: &apiclient.APIError{Code: "INTERNAL", Message: "boom", StatusCode: http.StatusInternalServerError},
		}
		req := handlertest.Request(http.MethodGet, "/admin/roles/7/details",
			jwtWithScope("openid authserver:manage-roles"),
			handlertest.WithPathValue("roleId", "7"),
		)
		HandleDetailsGet(httpHelper, nil, apiClient).ServeHTTP(httptest.NewRecorder(), req)

		assert.Equal(t, 1, apiClient.lookupCalls)
		httpHelper.AssertNotCalled(t, "RenderTemplate", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})
}

func TestHandleDetailsPost_SuccessSavesAndRedirectsWithSavedFlash(t *testing.T) {
	t.Run("saves unchecked switches, chosen clients including console client, and submitted expectedClientIds", func(t *testing.T) {
		// Stored role now has a newer description and [99], while the page displayed "Old" and [4]
		// before someone edited; POST must forward the displayed expectedDescription ("Old") and
		// expectedClientIds [4], not the fresh POST-read values.
		role := &api.RoleResponse{ID: 7, RoleIdentifier: "editors", Description: "Changed concurrently", VisibleToAllClients: false, ClientIDs: []int64{99}}

		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)

		sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
		sessStore := sessionstoremocks.NewStore(t)
		sessStore.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()
		sessStore.On("Save", mock.Anything, mock.Anything, sess).Return(nil).Once()

		apiClient := &roleDetailsFakeAPI{stored: role, lookupClients: detailsLookupClients()}
		req := handlertest.Request(http.MethodPost, "/admin/roles/7/details",
			jwtWithScope("openid authserver:manage-roles"),
			handlertest.WithPathValue("roleId", "7"),
			handlertest.WithForm(url.Values{
				"roleIdentifier":               {"  content-editors  "},
				"expectedRoleIdentifier":       {"editors"},
				"description":                  {"  Manage articles  "},
				"expectedDescription":          {"T2xk"},
				"visibility":                   {"selected_clients"},
				"clientId":                     {"1", "6"},
				"expectedIncludeInAccessToken": {"true"},
				"expectedIncludeInIdToken":     {"true"},
				"expectedVisibility":           {"selected_clients"},
				"expectedClientId":             {"4"},
			}),
		)
		rec := httptest.NewRecorder()

		HandleDetailsPost(httpHelper, sessStore, apiClient, nil, "https://console.example.com").ServeHTTP(rec, req)

		assert.Equal(t, int64(7), apiClient.gotID)
		require.NotNil(t, apiClient.gotUpdate)
		assert.Equal(t, "content-editors", apiClient.gotUpdate.RoleIdentifier)
		assert.Equal(t, "editors", apiClient.gotUpdate.ExpectedRoleIdentifier)
		require.NotNil(t, apiClient.gotUpdate.Description)
		assert.Equal(t, "Manage articles", *apiClient.gotUpdate.Description)
		require.NotNil(t, apiClient.gotUpdate.ExpectedDescription)
		assert.Equal(t, "Old", *apiClient.gotUpdate.ExpectedDescription)
		require.NotNil(t, apiClient.gotUpdate.IncludeInAccessToken)
		assert.False(t, *apiClient.gotUpdate.IncludeInAccessToken)
		require.NotNil(t, apiClient.gotUpdate.ExpectedIncludeInAccessToken)
		assert.True(t, *apiClient.gotUpdate.ExpectedIncludeInAccessToken, "must forward form-loaded expectedIncludeInAccessToken, not fresh POST-read value")
		require.NotNil(t, apiClient.gotUpdate.IncludeInIDToken)
		assert.False(t, *apiClient.gotUpdate.IncludeInIDToken)
		require.NotNil(t, apiClient.gotUpdate.ExpectedIncludeInIDToken)
		assert.True(t, *apiClient.gotUpdate.ExpectedIncludeInIDToken, "must forward form-loaded expectedIncludeInIdToken, not fresh POST-read value")
		require.NotNil(t, apiClient.gotUpdate.VisibleToAllClients)
		assert.False(t, *apiClient.gotUpdate.VisibleToAllClients)
		require.NotNil(t, apiClient.gotUpdate.ClientIDs)
		assert.Equal(t, []int64{1, 6}, *apiClient.gotUpdate.ClientIDs)
		require.NotNil(t, apiClient.gotUpdate.ExpectedVisibleToAllClients)
		assert.False(t, *apiClient.gotUpdate.ExpectedVisibleToAllClients)
		require.NotNil(t, apiClient.gotUpdate.ExpectedClientIDs)
		assert.Equal(t, []int64{4}, *apiClient.gotUpdate.ExpectedClientIDs)
		assert.Equal(t, http.StatusFound, rec.Code)
		assert.Equal(t, "https://console.example.com/admin/roles/7/details", rec.Header().Get("Location"))

		val, ok := sess.TakeFlash("/admin/roles/7/details", "savedSuccessfully")
		assert.True(t, ok)
		assert.Equal(t, "true", val)
	})

	t.Run("selected clients with none ticked sends explicit empty slice", func(t *testing.T) {
		role := &api.RoleResponse{ID: 7, RoleIdentifier: "editors", VisibleToAllClients: true, ClientIDs: []int64{}}

		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
		sessStore := sessionstoremocks.NewStore(t)
		sessStore.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()
		sessStore.On("Save", mock.Anything, mock.Anything, sess).Return(nil).Once()

		apiClient := &roleDetailsFakeAPI{stored: role}
		req := handlertest.Request(http.MethodPost, "/admin/roles/7/details",
			jwtWithScope("openid authserver:manage-roles"),
			handlertest.WithPathValue("roleId", "7"),
			handlertest.WithForm(url.Values{
				"roleIdentifier":               {"editors"},
				"expectedRoleIdentifier":       {"editors"},
				"description":                  {""},
				"expectedDescription":          {""},
				"includeInAccessToken":         {"on"},
				"includeInIdToken":             {"on"},
				"visibility":                   {"selected_clients"},
				"expectedIncludeInAccessToken": {"false"},
				"expectedIncludeInIdToken":     {"false"},
				"expectedVisibility":           {"all_clients"},
			}),
		)
		rec := httptest.NewRecorder()
		HandleDetailsPost(httpHelper, sessStore, apiClient, nil, "https://console.example.com").ServeHTTP(rec, req)

		require.Equal(t, http.StatusFound, rec.Code)
		require.NotNil(t, apiClient.gotUpdate)
		assert.Equal(t, "editors", apiClient.gotUpdate.ExpectedRoleIdentifier)
		assert.Nil(t, apiClient.gotUpdate.Description, "unchanged empty description must be omitted")
		assert.Nil(t, apiClient.gotUpdate.ExpectedDescription, "unchanged empty description must omit expectedDescription")
		assert.True(t, *apiClient.gotUpdate.IncludeInAccessToken)
		require.NotNil(t, apiClient.gotUpdate.ExpectedIncludeInAccessToken)
		assert.False(t, *apiClient.gotUpdate.ExpectedIncludeInAccessToken)
		assert.True(t, *apiClient.gotUpdate.IncludeInIDToken)
		require.NotNil(t, apiClient.gotUpdate.ExpectedIncludeInIDToken)
		assert.False(t, *apiClient.gotUpdate.ExpectedIncludeInIDToken)
		assert.False(t, *apiClient.gotUpdate.VisibleToAllClients)
		require.NotNil(t, apiClient.gotUpdate.ClientIDs)
		assert.NotNil(t, *apiClient.gotUpdate.ClientIDs)
		assert.Empty(t, *apiClient.gotUpdate.ClientIDs)
		require.NotNil(t, apiClient.gotUpdate.ExpectedVisibleToAllClients)
		assert.True(t, *apiClient.gotUpdate.ExpectedVisibleToAllClients)
		require.NotNil(t, apiClient.gotUpdate.ExpectedClientIDs)
		assert.NotNil(t, *apiClient.gotUpdate.ExpectedClientIDs)
		assert.Empty(t, *apiClient.gotUpdate.ExpectedClientIDs)
	})

	t.Run("all clients clears any left-ticked clientId and sends empty clientIds", func(t *testing.T) {
		role := &api.RoleResponse{ID: 7, RoleIdentifier: "editors", VisibleToAllClients: false, ClientIDs: []int64{4}}

		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
		sessStore := sessionstoremocks.NewStore(t)
		sessStore.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()
		sessStore.On("Save", mock.Anything, mock.Anything, sess).Return(nil).Once()

		apiClient := &roleDetailsFakeAPI{stored: role}
		req := handlertest.Request(http.MethodPost, "/admin/roles/7/details",
			jwtWithScope("openid authserver:manage-roles"),
			handlertest.WithPathValue("roleId", "7"),
			handlertest.WithForm(url.Values{
				"roleIdentifier":               {"editors"},
				"expectedRoleIdentifier":       {"editors"},
				"description":                  {""},
				"expectedDescription":          {""},
				"visibility":                   {"all_clients"},
				"clientId":                     {"4", "6"},
				"expectedIncludeInAccessToken": {"false"},
				"expectedIncludeInIdToken":     {"false"},
				"expectedVisibility":           {"selected_clients"},
				"expectedClientId":             {"4"},
			}),
		)
		rec := httptest.NewRecorder()
		HandleDetailsPost(httpHelper, sessStore, apiClient, nil, "https://console.example.com").ServeHTTP(rec, req)

		require.Equal(t, http.StatusFound, rec.Code)
		require.NotNil(t, apiClient.gotUpdate)
		assert.Equal(t, "editors", apiClient.gotUpdate.ExpectedRoleIdentifier)
		assert.Nil(t, apiClient.gotUpdate.IncludeInAccessToken, "unchanged switch must be omitted")
		assert.Nil(t, apiClient.gotUpdate.ExpectedIncludeInAccessToken, "unchanged switch must omit expectedIncludeInAccessToken")
		assert.Nil(t, apiClient.gotUpdate.IncludeInIDToken, "unchanged switch must be omitted")
		assert.Nil(t, apiClient.gotUpdate.ExpectedIncludeInIDToken, "unchanged switch must omit expectedIncludeInIdToken")
		require.NotNil(t, apiClient.gotUpdate.VisibleToAllClients)
		assert.True(t, *apiClient.gotUpdate.VisibleToAllClients)
		require.NotNil(t, apiClient.gotUpdate.ClientIDs)
		assert.Equal(t, []int64{}, *apiClient.gotUpdate.ClientIDs)
		require.NotNil(t, apiClient.gotUpdate.ExpectedVisibleToAllClients)
		assert.False(t, *apiClient.gotUpdate.ExpectedVisibleToAllClients)
		require.NotNil(t, apiClient.gotUpdate.ExpectedClientIDs)
		assert.Equal(t, []int64{4}, *apiClient.gotUpdate.ExpectedClientIDs)
	})

	t.Run("unrelated description edit omits unchanged switches and visibility so concurrent restriction and switch-off survive", func(t *testing.T) {
		// Tab 1 opened on All clients with both switches on. Tab 2 then restricted the role to
		// Selected clients with none checked and turned off includeInAccessToken. Tab 1 edits only
		// the description and saves: unchanged disclosure fields must be omitted from UpdateRole.
		role := &api.RoleResponse{
			ID:                   7,
			RoleIdentifier:       "editors",
			Description:          "Old",
			IncludeInAccessToken: false,
			IncludeInIDToken:     true,
			VisibleToAllClients:  false,
			ClientIDs:            []int64{},
		}

		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
		sessStore := sessionstoremocks.NewStore(t)
		sessStore.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()
		sessStore.On("Save", mock.Anything, mock.Anything, sess).Return(nil).Once()

		apiClient := &roleDetailsFakeAPI{stored: role}
		req := handlertest.Request(http.MethodPost, "/admin/roles/7/details",
			jwtWithScope("openid authserver:manage-roles"),
			handlertest.WithPathValue("roleId", "7"),
			handlertest.WithForm(url.Values{
				"roleIdentifier":               {"editors"},
				"expectedRoleIdentifier":       {"editors"},
				"description":                  {"Updated description"},
				"expectedDescription":          {"T2xk"},
				"includeInAccessToken":         {"on"},
				"includeInIdToken":             {"on"},
				"visibility":                   {"all_clients"},
				"expectedIncludeInAccessToken": {"true"},
				"expectedIncludeInIdToken":     {"true"},
				"expectedVisibility":           {"all_clients"},
			}),
		)
		rec := httptest.NewRecorder()
		HandleDetailsPost(httpHelper, sessStore, apiClient, nil, "https://console.example.com").ServeHTTP(rec, req)

		require.Equal(t, http.StatusFound, rec.Code)
		require.NotNil(t, apiClient.gotUpdate)
		assert.Equal(t, "editors", apiClient.gotUpdate.ExpectedRoleIdentifier)
		require.NotNil(t, apiClient.gotUpdate.Description)
		assert.Equal(t, "Updated description", *apiClient.gotUpdate.Description)
		require.NotNil(t, apiClient.gotUpdate.ExpectedDescription)
		assert.Equal(t, "Old", *apiClient.gotUpdate.ExpectedDescription)
		assert.Nil(t, apiClient.gotUpdate.IncludeInAccessToken, "unchanged access switch must not undo concurrent switch-off")
		assert.Nil(t, apiClient.gotUpdate.ExpectedIncludeInAccessToken, "unchanged access switch must omit expectedIncludeInAccessToken")
		assert.Nil(t, apiClient.gotUpdate.IncludeInIDToken, "unchanged ID switch must be omitted")
		assert.Nil(t, apiClient.gotUpdate.ExpectedIncludeInIDToken, "unchanged ID switch must omit expectedIncludeInIdToken")
		assert.Nil(t, apiClient.gotUpdate.VisibleToAllClients, "unchanged visibility mode must not reopen restricted role")
		assert.Nil(t, apiClient.gotUpdate.ClientIDs, "unchanged visibility must omit clientIds")
		assert.Nil(t, apiClient.gotUpdate.ExpectedVisibleToAllClients, "unchanged visibility must omit expectedVisibleToAllClients")
		assert.Nil(t, apiClient.gotUpdate.ExpectedClientIDs, "unchanged visibility must omit expectedClientIds")
	})

	t.Run("changing only one switch sends that switch and omits the unchanged switch and visibility", func(t *testing.T) {
		role := &api.RoleResponse{
			ID:                   7,
			RoleIdentifier:       "editors",
			IncludeInAccessToken: false,
			IncludeInIDToken:     true,
			VisibleToAllClients:  false,
			ClientIDs:            []int64{4},
		}

		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
		sessStore := sessionstoremocks.NewStore(t)
		sessStore.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()
		sessStore.On("Save", mock.Anything, mock.Anything, sess).Return(nil).Once()

		apiClient := &roleDetailsFakeAPI{stored: role}
		req := handlertest.Request(http.MethodPost, "/admin/roles/7/details",
			jwtWithScope("openid authserver:manage-roles"),
			handlertest.WithPathValue("roleId", "7"),
			handlertest.WithForm(url.Values{
				"roleIdentifier":               {"editors"},
				"expectedRoleIdentifier":       {"editors"},
				"description":                  {""},
				"expectedDescription":          {""},
				"includeInAccessToken":         {"on"},
				"visibility":                   {"selected_clients"},
				"clientId":                     {"4"},
				"expectedIncludeInAccessToken": {"true"},
				"expectedIncludeInIdToken":     {"true"},
				"expectedVisibility":           {"selected_clients"},
				"expectedClientId":             {"4"},
			}),
		)
		rec := httptest.NewRecorder()
		HandleDetailsPost(httpHelper, sessStore, apiClient, nil, "https://console.example.com").ServeHTTP(rec, req)

		require.Equal(t, http.StatusFound, rec.Code)
		require.NotNil(t, apiClient.gotUpdate)
		assert.Equal(t, "editors", apiClient.gotUpdate.ExpectedRoleIdentifier)
		assert.Nil(t, apiClient.gotUpdate.Description, "unchanged description must be omitted")
		assert.Nil(t, apiClient.gotUpdate.ExpectedDescription, "unchanged description must omit expectedDescription")
		assert.Nil(t, apiClient.gotUpdate.IncludeInAccessToken, "unchanged access switch must not undo concurrent switch-off")
		assert.Nil(t, apiClient.gotUpdate.ExpectedIncludeInAccessToken, "unchanged access switch must omit expectedIncludeInAccessToken")
		require.NotNil(t, apiClient.gotUpdate.IncludeInIDToken)
		assert.False(t, *apiClient.gotUpdate.IncludeInIDToken)
		require.NotNil(t, apiClient.gotUpdate.ExpectedIncludeInIDToken)
		assert.True(t, *apiClient.gotUpdate.ExpectedIncludeInIDToken)
		assert.Nil(t, apiClient.gotUpdate.VisibleToAllClients)
		assert.Nil(t, apiClient.gotUpdate.ClientIDs)
		assert.Nil(t, apiClient.gotUpdate.ExpectedVisibleToAllClients)
		assert.Nil(t, apiClient.gotUpdate.ExpectedClientIDs)
	})

	t.Run("unrelated save omits unchanged copied or edited description while real edit sends stored expectedDescription", func(t *testing.T) {
		const copiedDesc = "Holds authserver:manage-users"
		copiedEncoded := base64.RawURLEncoding.EncodeToString([]byte(copiedDesc))
		role := &api.RoleResponse{
			ID:                   10,
			RoleIdentifier:       "custom-support",
			Description:          copiedDesc,
			IncludeInAccessToken: false,
			IncludeInIDToken:     false,
			VisibleToAllClients:  true,
			ClientIDs:            []int64{},
		}

		post := func(postedDesc string, includeAccess bool) *api.UpdateRoleRequest {
			t.Helper()
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
			sessStore := sessionstoremocks.NewStore(t)
			sessStore.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()
			sessStore.On("Save", mock.Anything, mock.Anything, sess).Return(nil).Once()

			form := url.Values{
				"roleIdentifier":               {"custom-support"},
				"expectedRoleIdentifier":       {"custom-support"},
				"description":                  {postedDesc},
				"expectedDescription":          {copiedEncoded},
				"visibility":                   {"all_clients"},
				"expectedIncludeInAccessToken": {"false"},
				"expectedIncludeInIdToken":     {"false"},
				"expectedVisibility":           {"all_clients"},
			}
			if includeAccess {
				form.Set("includeInAccessToken", "on")
			}
			apiClient := &roleDetailsFakeAPI{stored: role}
			req := handlertest.Request(http.MethodPost, "/admin/roles/10/details",
				jwtWithScope("openid authserver:manage-roles"),
				handlertest.WithPathValue("roleId", "10"),
				handlertest.WithForm(form),
			)
			rec := httptest.NewRecorder()
			HandleDetailsPost(httpHelper, sessStore, apiClient, nil, "https://console.example.com").ServeHTTP(rec, req)
			require.Equal(t, http.StatusFound, rec.Code)
			require.NotNil(t, apiClient.gotUpdate)
			return apiClient.gotUpdate
		}

		unrelated := post(copiedDesc, true)
		assert.Nil(t, unrelated.Description, "unrelated save must omit unchanged stored description")
		assert.Nil(t, unrelated.ExpectedDescription, "unrelated save must omit expectedDescription")
		require.NotNil(t, unrelated.IncludeInAccessToken)
		assert.True(t, *unrelated.IncludeInAccessToken)
		require.NotNil(t, unrelated.ExpectedIncludeInAccessToken)
		assert.False(t, *unrelated.ExpectedIncludeInAccessToken)
		assert.Nil(t, unrelated.IncludeInIDToken)
		assert.Nil(t, unrelated.ExpectedIncludeInIDToken)

		edited := post("Support desk triage", false)
		require.NotNil(t, edited.Description)
		assert.Equal(t, "Support desk triage", *edited.Description)
		require.NotNil(t, edited.ExpectedDescription)
		assert.Equal(t, copiedDesc, *edited.ExpectedDescription)
	})

	t.Run("multiline original omits unchanged browser CRLF for LF/CRLF/CR, treats ab as real edit, normalizes genuine edits to LF and respects 100-unit boundary", func(t *testing.T) {
		hundredWithLF := strings.Repeat("a", 98) + "\nb"
		hundredWithCRLF := strings.Repeat("a", 98) + "\r\nb"
		require.Equal(t, 100, inputvalidation.TextLength(hundredWithLF))
		require.Equal(t, 101, inputvalidation.TextLength(hundredWithCRLF))
		hundredWithLFEncoded := base64.RawURLEncoding.EncodeToString([]byte(hundredWithLF))
		cases := []struct {
			name            string
			storedDesc      string
			postedDesc      string
			expectedEncoded string
			wantOmitted     bool
			wantDesc        string
			wantExpected    string
		}{
			{
				name:            "unchanged browser CRLF for stored bare LF omits pair to preserve stored LF and concurrent description edits",
				storedDesc:      "Newer from another tab",
				postedDesc:      "a\r\nb",
				expectedEncoded: "YQpi",
				wantOmitted:     true,
			},
			{
				name:            "unchanged browser CRLF for stored CRLF omits pair",
				storedDesc:      "a\r\nb",
				postedDesc:      "a\r\nb",
				expectedEncoded: "YQ0KYg",
				wantOmitted:     true,
			},
			{
				name:            "unchanged browser CRLF for stored lone CR omits pair",
				storedDesc:      "a\rb",
				postedDesc:      "a\r\nb",
				expectedEncoded: "YQ1i",
				wantOmitted:     true,
			},
			{
				name:            "removing line break to ab is now a real edit sending exact bare LF original",
				storedDesc:      "Newer from another tab",
				postedDesc:      "ab",
				expectedEncoded: "YQpi",
				wantDesc:        "ab",
				wantExpected:    "a\nb",
			},
			{
				name:            "editing multiline description normalizes CRLF and lone CR to LF with outer trimming and sends exact CRLF original",
				storedDesc:      "a\r\nb",
				postedDesc:      "  Line 1\r\nLine 2\rLine 3  ",
				expectedEncoded: "YQ0KYg",
				wantDesc:        "Line 1\nLine 2\nLine 3",
				wantExpected:    "a\r\nb",
			},
			{
				name:            "editing description sends exact decoded bare LF original",
				storedDesc:      "Newer from another tab",
				postedDesc:      "  Updated single line  ",
				expectedEncoded: "YQpi",
				wantDesc:        "Updated single line",
				wantExpected:    "a\nb",
			},
			{
				name:            "clearing description sends empty description and exact decoded bare LF original",
				storedDesc:      "a\nb",
				postedDesc:      "",
				expectedEncoded: "YQpi",
				wantDesc:        "",
				wantExpected:    "a\nb",
			},
			{
				name:            "valid 100 UTF-16 unit original with bare LF submitted as 101-unit CRLF omits pair",
				storedDesc:      hundredWithLF,
				postedDesc:      hundredWithCRLF,
				expectedEncoded: hundredWithLFEncoded,
				wantOmitted:     true,
			},
			{
				name:            "genuine 100 UTF-16 unit edit with internal LF submitted as 101-unit CRLF sends 100-unit LF and exact decoded original",
				storedDesc:      "a\nb",
				postedDesc:      hundredWithCRLF,
				expectedEncoded: "YQpi",
				wantDesc:        hundredWithLF,
				wantExpected:    "a\nb",
			},
			{
				name:            "valid 100 UTF-16 unit original with bare LF sends exact decoded original on edit",
				storedDesc:      hundredWithLF,
				postedDesc:      "Short",
				expectedEncoded: hundredWithLFEncoded,
				wantDesc:        "Short",
				wantExpected:    hundredWithLF,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				role := &api.RoleResponse{ID: 7, RoleIdentifier: "editors", Description: tc.storedDesc, VisibleToAllClients: true, ClientIDs: []int64{}}

				httpHelper := handlersmocks.NewHTTPHelper(t)
				handlertest.RefuseInternalServerError(t, httpHelper)
				sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
				sessStore := sessionstoremocks.NewStore(t)
				sessStore.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()
				sessStore.On("Save", mock.Anything, mock.Anything, sess).Return(nil).Once()

				apiClient := &roleDetailsFakeAPI{stored: role}
				req := handlertest.Request(http.MethodPost, "/admin/roles/7/details",
					jwtWithScope("openid authserver:manage-roles"),
					handlertest.WithPathValue("roleId", "7"),
					handlertest.WithForm(url.Values{
						"roleIdentifier":               {"writers"},
						"expectedRoleIdentifier":       {"editors"},
						"description":                  {tc.postedDesc},
						"expectedDescription":          {tc.expectedEncoded},
						"visibility":                   {"all_clients"},
						"expectedIncludeInAccessToken": {"false"},
						"expectedIncludeInIdToken":     {"false"},
						"expectedVisibility":           {"all_clients"},
					}),
				)
				rec := httptest.NewRecorder()
				HandleDetailsPost(httpHelper, sessStore, apiClient, nil, "https://console.example.com").ServeHTTP(rec, req)

				require.Equal(t, http.StatusFound, rec.Code)
				require.NotNil(t, apiClient.gotUpdate)
				if tc.wantOmitted {
					assert.Nil(t, apiClient.gotUpdate.Description)
					assert.Nil(t, apiClient.gotUpdate.ExpectedDescription)
				} else {
					require.NotNil(t, apiClient.gotUpdate.Description)
					assert.Equal(t, tc.wantDesc, *apiClient.gotUpdate.Description)
					assert.LessOrEqual(t, inputvalidation.TextLength(*apiClient.gotUpdate.Description), 100)
					require.NotNil(t, apiClient.gotUpdate.ExpectedDescription)
					assert.Equal(t, tc.wantExpected, *apiClient.gotUpdate.ExpectedDescription)
				}
			})
		}
	})
}

func TestHandleDetailsPost_RefusalMapsFieldKeepsTypedValuesAndStoredRole(t *testing.T) {
	t.Run("correctable validation error keeps submitted switches, visibility, clients and expectedClientIds", func(t *testing.T) {
		stored := &api.RoleResponse{
			ID:                   7,
			RoleIdentifier:       "editors",
			Description:          "Old",
			IncludeInAccessToken: true,
			IncludeInIDToken:     true,
			VisibleToAllClients:  false,
			ClientIDs:            []int64{99},
		}

		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_details.html").Once()

		apiClient := &roleDetailsFakeAPI{
			stored:        stored,
			lookupClients: detailsLookupClients(),
			updateErr:     &apiclient.APIError{Code: i18n.ErrCodeRoleIdentifierInUse, Message: "The role identifier is already in use.", StatusCode: http.StatusBadRequest},
		}
		req := handlertest.Request(http.MethodPost, "/admin/roles/7/details",
			jwtWithScope("openid authserver:manage-roles"),
			handlertest.WithPathValue("roleId", "7"),
			handlertest.WithForm(url.Values{
				"roleIdentifier":               {"admins"},
				"expectedRoleIdentifier":       {"editors"},
				"description":                  {"New description"},
				"expectedDescription":          {"YQpi"},
				"includeInAccessToken":         {"on"},
				"visibility":                   {"selected_clients"},
				"clientId":                     {"6"},
				"expectedIncludeInAccessToken": {"false"},
				"expectedIncludeInIdToken":     {"true"},
				"expectedVisibility":           {"selected_clients"},
				"expectedClientId":             {"4"},
			}),
		)
		rec := httptest.NewRecorder()

		HandleDetailsPost(httpHelper, nil, apiClient, nil, "https://console.example.com").ServeHTTP(rec, req)

		assert.Empty(t, rec.Header().Get("Location"))
		require.NotNil(t, apiClient.gotUpdate)
		require.NotNil(t, apiClient.gotUpdate.ExpectedDescription)
		assert.Equal(t, "a\nb", *apiClient.gotUpdate.ExpectedDescription, "UpdateRole must receive decoded form original, not POST-read description")
		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, stored, bind["storedRole"])
		assert.Equal(t, "admins", bind["roleIdentifier"])
		assert.Equal(t, "editors", bind["expectedRoleIdentifier"])
		assert.Equal(t, "New description", bind["description"])
		assert.Equal(t, "YQpi", bind["expectedDescription"], "correctable refusal must keep original expectedDescription rather than replacing from POST read")
		assert.Equal(t, true, bind["includeInAccessToken"])
		assert.Equal(t, false, bind["includeInIdToken"])
		assert.Equal(t, false, bind["visibleToAllClients"])
		assert.Equal(t, false, bind["expectedIncludeInAccessToken"])
		assert.Equal(t, true, bind["expectedIncludeInIdToken"])
		assert.Equal(t, false, bind["expectedVisibleToAllClients"])
		assert.Equal(t, []int64{4}, bind["expectedClientIds"])
		assert.Equal(t, "roleIdentifier", bind["errorField"])
		assert.Equal(t, "The role identifier is already in use.", bind["error"])
		_, hasMultilineKey := bind["multilineDescription"]
		assert.False(t, hasMultilineKey)
	})

	t.Run("over-limit and angle-bracket description refusals keep typed draft without conditional multiline flag", func(t *testing.T) {
		overLimitCRLF := strings.Repeat("a", 99) + "\r\nb"
		overLimitLF := strings.Repeat("a", 99) + "\nb"
		require.Equal(t, 101, inputvalidation.TextLength(overLimitLF))

		cases := []struct {
			name            string
			storedDesc      string
			expectedEncoded string
			wantExpected    string
			postedDesc      string
			wantSent        string
			wantDraft       string
			errCode         string
			errMsg          string
		}{
			{
				name:            "over-limit multiline edit",
				storedDesc:      "a\nb",
				expectedEncoded: "YQpi",
				wantExpected:    "a\nb",
				postedDesc:      overLimitCRLF,
				wantSent:        overLimitLF,
				wantDraft:       overLimitLF,
				errCode:         i18n.ErrCodeRoleDescriptionTooLong,
				errMsg:          "The description cannot exceed a maximum length of 100 characters.",
			},
			{
				name:            "angle brackets with leading blank line keeps untrimmed draft",
				storedDesc:      "a\nb",
				expectedEncoded: "YQpi",
				wantExpected:    "a\nb",
				postedDesc:      "\r\n  <b>One line</b>  \r\n",
				wantSent:        "<b>One line</b>",
				wantDraft:       "\n  <b>One line</b>  \n",
				errCode:         i18n.ErrCodeDescriptionAngleBrackets,
				errMsg:          "The description cannot contain the characters < or >.",
			},
			{
				name:            "ordinary single-line refusal keeps typed draft",
				storedDesc:      "Old",
				expectedEncoded: "T2xk",
				wantExpected:    "Old",
				postedDesc:      "<b>Bad</b>",
				wantSent:        "<b>Bad</b>",
				wantDraft:       "<b>Bad</b>",
				errCode:         i18n.ErrCodeDescriptionAngleBrackets,
				errMsg:          "The description cannot contain the characters < or >.",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				stored := &api.RoleResponse{ID: 7, RoleIdentifier: "editors", Description: tc.storedDesc, VisibleToAllClients: true, ClientIDs: []int64{}}
				httpHelper := handlersmocks.NewHTTPHelper(t)
				handlertest.RefuseInternalServerError(t, httpHelper)
				handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_details.html").Once()

				apiClient := &roleDetailsFakeAPI{
					stored:        stored,
					lookupClients: detailsLookupClients(),
					updateErr:     &apiclient.APIError{Code: tc.errCode, Message: tc.errMsg, StatusCode: http.StatusBadRequest},
				}
				req := handlertest.Request(http.MethodPost, "/admin/roles/7/details",
					jwtWithScope("openid authserver:manage-roles"),
					handlertest.WithPathValue("roleId", "7"),
					handlertest.WithForm(url.Values{
						"roleIdentifier":               {"editors"},
						"expectedRoleIdentifier":       {"editors"},
						"description":                  {tc.postedDesc},
						"expectedDescription":          {tc.expectedEncoded},
						"visibility":                   {"all_clients"},
						"expectedIncludeInAccessToken": {"false"},
						"expectedIncludeInIdToken":     {"false"},
						"expectedVisibility":           {"all_clients"},
					}),
				)
				HandleDetailsPost(httpHelper, nil, apiClient, nil, "https://console.example.com").ServeHTTP(httptest.NewRecorder(), req)

				require.NotNil(t, apiClient.gotUpdate)
				require.NotNil(t, apiClient.gotUpdate.Description)
				assert.Equal(t, tc.wantSent, *apiClient.gotUpdate.Description)
				require.NotNil(t, apiClient.gotUpdate.ExpectedDescription)
				assert.Equal(t, tc.wantExpected, *apiClient.gotUpdate.ExpectedDescription)
				bind := handlertest.Bind(t, httpHelper)
				_, hasMultilineKey := bind["multilineDescription"]
				assert.False(t, hasMultilineKey)
				assert.Equal(t, tc.wantDraft, bind["description"])
				assert.Equal(t, tc.expectedEncoded, bind["expectedDescription"])
				assert.Equal(t, "description", bind["errorField"])
				assert.Equal(t, tc.errMsg, bind["error"])
			})
		}
	})

	t.Run("malformed visibility or IDs refuses without calling UpdateRole and never widens visibility", func(t *testing.T) {
		stored := &api.RoleResponse{
			ID:                   7,
			RoleIdentifier:       "editors",
			Description:          "Old",
			IncludeInAccessToken: true,
			IncludeInIDToken:     false,
			VisibleToAllClients:  false,
			ClientIDs:            []int64{6},
		}
		baseExpect := func(extra url.Values) url.Values {
			v := url.Values{
				"roleIdentifier":               {"editors-draft"},
				"expectedRoleIdentifier":       {"editors"},
				"description":                  {"Draft\r\nLine 2"},
				"expectedDescription":          {"T2xk"},
				"includeInIdToken":             {"on"},
				"expectedIncludeInAccessToken": {"true"},
				"expectedIncludeInIdToken":     {"false"},
				"expectedVisibility":           {"selected_clients"},
				"expectedClientId":             {"6"},
			}
			for k, vals := range extra {
				if vals == nil {
					delete(v, k)
				} else {
					v[k] = vals
				}
			}
			return v
		}
		cases := []struct {
			name string
			form url.Values
		}{
			{"missing visibility", baseExpect(nil)},
			{"unknown visibility", baseExpect(url.Values{"visibility": {"everyone"}})},
			{"duplicate conflicting visibility values all_clients first", baseExpect(url.Values{"visibility": {"all_clients", "selected_clients"}})},
			{"duplicate conflicting visibility values selected_clients first", baseExpect(url.Values{"visibility": {"selected_clients", "all_clients"}})},
			{"malformed clientId", baseExpect(url.Values{"visibility": {"selected_clients"}, "clientId": {"abc"}})},
			{"non-positive clientId", baseExpect(url.Values{"visibility": {"selected_clients"}, "clientId": {"0"}})},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				httpHelper := handlersmocks.NewHTTPHelper(t)
				handlertest.RefuseInternalServerError(t, httpHelper)
				handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_details.html").Once()

				apiClient := &roleDetailsFakeAPI{stored: stored, lookupClients: detailsLookupClients()}
				req := handlertest.Request(http.MethodPost, "/admin/roles/7/details",
					jwtWithScope("openid authserver:manage-roles"),
					handlertest.WithPathValue("roleId", "7"),
					handlertest.WithForm(tc.form),
				)
				HandleDetailsPost(httpHelper, nil, apiClient, nil, "https://console.example.com").ServeHTTP(httptest.NewRecorder(), req)

				assert.Zero(t, apiClient.updateCalls, "malformed form must not call UpdateRole")
				bind := handlertest.Bind(t, httpHelper)
				assert.Equal(t, "Choose who can see this role and try again.", bind["error"])
				assert.Empty(t, bind["errorField"])
				assert.Equal(t, "editors-draft", bind["roleIdentifier"])
				assert.Equal(t, "Draft\nLine 2", bind["description"])
				assert.Equal(t, false, bind["includeInAccessToken"])
				assert.Equal(t, true, bind["includeInIdToken"])
				assert.Equal(t, true, bind["expectedIncludeInAccessToken"])
				assert.Equal(t, false, bind["expectedIncludeInIdToken"])
				assert.Equal(t, false, bind["visibleToAllClients"], "must never widen a restricted role to all clients")
				assert.Equal(t, "T2xk", bind["expectedDescription"], "malformed visibility redraw must preserve expectedDescription")
				assert.Equal(t, false, bind["expectedVisibleToAllClients"], "redrawn expected mode must match stored visibility")
				assert.Equal(t, []int64{6}, bind["expectedClientIds"], "redrawn expected client IDs must match stored visibility")
				choices, ok := bind["clients"].([]RoleVisibleClientChoice)
				require.True(t, ok)
				var selectedIDs []int64
				for _, c := range choices {
					if c.Selected {
						selectedIDs = append(selectedIDs, c.ID)
					}
				}
				assert.Equal(t, []int64{6}, selectedIDs, "redrawn picker must preserve stored selected clients")
			})
		}
	})

	t.Run("missing, repeated, query-only, malformed or contradictory visibility baselines refuse locally discarding draft with stale-form alert", func(t *testing.T) {
		stored := &api.RoleResponse{
			ID:                   7,
			RoleIdentifier:       "editors",
			Description:          "Stored\nLine 2",
			IncludeInAccessToken: false,
			IncludeInIDToken:     true,
			VisibleToAllClients:  false,
			ClientIDs:            []int64{6},
		}
		storedDescEncoded := base64.RawURLEncoding.EncodeToString([]byte(stored.Description))
		baseForm := func(extra url.Values) url.Values {
			v := url.Values{
				"roleIdentifier":               {"renamed-draft"},
				"expectedRoleIdentifier":       {"editors"},
				"description":                  {"Draft\r\nLine 2"},
				"expectedDescription":          {storedDescEncoded},
				"includeInAccessToken":         {"on"},
				"visibility":                   {"all_clients"},
				"expectedIncludeInAccessToken": {"false"},
				"expectedIncludeInIdToken":     {"true"},
				"expectedVisibility":           {"selected_clients"},
				"expectedClientId":             {"6"},
			}
			for k, vals := range extra {
				if vals == nil {
					delete(v, k)
				} else {
					v[k] = vals
				}
			}
			return v
		}
		cases := []struct {
			name   string
			target string
			form   url.Values
		}{
			{"missing expectedVisibility", "/admin/roles/7/details", baseForm(url.Values{"expectedVisibility": nil})},
			{"query-only expectedVisibility ignored", "/admin/roles/7/details?expectedVisibility=selected_clients", baseForm(url.Values{"expectedVisibility": nil})},
			{"unknown expectedVisibility", "/admin/roles/7/details", baseForm(url.Values{"expectedVisibility": {"everyone"}})},
			{"duplicate expectedVisibility", "/admin/roles/7/details", baseForm(url.Values{"expectedVisibility": {"selected_clients", "selected_clients"}})},
			{"malformed expectedClientId in selected_clients", "/admin/roles/7/details", baseForm(url.Values{"visibility": {"selected_clients"}, "clientId": {"6"}, "expectedClientId": {"bad"}})},
			{"malformed expectedClientId with all_clients selected", "/admin/roles/7/details", baseForm(url.Values{"expectedClientId": {"bad"}})},
			{"non-positive expectedClientId", "/admin/roles/7/details", baseForm(url.Values{"expectedClientId": {"0"}})},
			{"contradictory all_clients expectedVisibility with expectedClientId", "/admin/roles/7/details", baseForm(url.Values{"expectedVisibility": {"all_clients"}, "expectedClientId": {"6"}})},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				httpHelper := handlersmocks.NewHTTPHelper(t)
				handlertest.RefuseInternalServerError(t, httpHelper)
				handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_details.html").Once()

				apiClient := &roleDetailsFakeAPI{stored: stored, lookupClients: detailsLookupClients()}
				req := handlertest.Request(http.MethodPost, tc.target,
					jwtWithScope("openid authserver:manage-roles"),
					handlertest.WithPathValue("roleId", "7"),
					handlertest.WithForm(tc.form),
				)
				HandleDetailsPost(httpHelper, nil, apiClient, nil, "https://console.example.com").ServeHTTP(httptest.NewRecorder(), req)

				assert.Zero(t, apiClient.updateCalls, "tampered visibility baseline must not call UpdateRole")
				bind := handlertest.Bind(t, httpHelper)
				assert.Equal(t, "This page is out of date or incomplete. Nothing was saved: review the current details and reapply your changes.", bind["error"])
				assert.Empty(t, bind["errorField"])
				assert.Equal(t, stored, bind["storedRole"])
				assert.Equal(t, "editors", bind["roleIdentifier"])
				assert.Equal(t, "editors", bind["expectedRoleIdentifier"])
				assert.Equal(t, "Stored\nLine 2", bind["description"], "tampered visibility baseline must discard stale draft")
				assert.Equal(t, storedDescEncoded, bind["expectedDescription"])
				assert.Equal(t, false, bind["includeInAccessToken"])
				assert.Equal(t, true, bind["includeInIdToken"])
				assert.Equal(t, false, bind["expectedIncludeInAccessToken"])
				assert.Equal(t, true, bind["expectedIncludeInIdToken"])
				assert.Equal(t, false, bind["visibleToAllClients"], "must never widen a restricted role to all clients")
				assert.Equal(t, false, bind["expectedVisibleToAllClients"])
				assert.Equal(t, []int64{6}, bind["expectedClientIds"])
				choices, ok := bind["clients"].([]RoleVisibleClientChoice)
				require.True(t, ok)
				var selectedIDs []int64
				for _, c := range choices {
					if c.Selected {
						selectedIDs = append(selectedIDs, c.ID)
					}
				}
				assert.Equal(t, []int64{6}, selectedIDs)

				// Clicking Save again from the redrawn form without editing must send no discarded pair.
				secondForm := url.Values{
					"roleIdentifier":               {bind["roleIdentifier"].(string)},
					"expectedRoleIdentifier":       {bind["expectedRoleIdentifier"].(string)},
					"description":                  {strings.ReplaceAll(bind["description"].(string), "\n", "\r\n")},
					"expectedDescription":          {bind["expectedDescription"].(string)},
					"expectedIncludeInAccessToken": {strconv.FormatBool(bind["expectedIncludeInAccessToken"].(bool))},
					"expectedIncludeInIdToken":     {strconv.FormatBool(bind["expectedIncludeInIdToken"].(bool))},
				}
				if bind["includeInAccessToken"].(bool) {
					secondForm.Set("includeInAccessToken", "on")
				}
				if bind["includeInIdToken"].(bool) {
					secondForm.Set("includeInIdToken", "on")
				}
				if bind["visibleToAllClients"].(bool) {
					secondForm.Set("visibility", "all_clients")
				} else {
					secondForm.Set("visibility", "selected_clients")
					for _, id := range selectedIDs {
						secondForm.Add("clientId", strconv.FormatInt(id, 10))
					}
				}
				if bind["expectedVisibleToAllClients"].(bool) {
					secondForm.Set("expectedVisibility", "all_clients")
				} else {
					secondForm.Set("expectedVisibility", "selected_clients")
					for _, id := range bind["expectedClientIds"].([]int64) {
						secondForm.Add("expectedClientId", strconv.FormatInt(id, 10))
					}
				}

				secondHelper := handlersmocks.NewHTTPHelper(t)
				handlertest.RefuseInternalServerError(t, secondHelper)
				sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
				sessStore := sessionstoremocks.NewStore(t)
				sessStore.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()
				sessStore.On("Save", mock.Anything, mock.Anything, sess).Return(nil).Once()

				secondAPI := &roleDetailsFakeAPI{stored: stored, lookupClients: detailsLookupClients()}
				secondReq := handlertest.Request(http.MethodPost, "/admin/roles/7/details",
					jwtWithScope("openid authserver:manage-roles"),
					handlertest.WithPathValue("roleId", "7"),
					handlertest.WithForm(secondForm),
				)
				secondRec := httptest.NewRecorder()
				HandleDetailsPost(secondHelper, sessStore, secondAPI, nil, "https://console.example.com").ServeHTTP(secondRec, secondReq)

				require.Equal(t, http.StatusFound, secondRec.Code)
				require.NotNil(t, secondAPI.gotUpdate)
				assert.Equal(t, "editors", secondAPI.gotUpdate.RoleIdentifier)
				assert.Equal(t, "editors", secondAPI.gotUpdate.ExpectedRoleIdentifier)
				assert.Nil(t, secondAPI.gotUpdate.Description)
				assert.Nil(t, secondAPI.gotUpdate.ExpectedDescription)
				assert.Nil(t, secondAPI.gotUpdate.IncludeInAccessToken)
				assert.Nil(t, secondAPI.gotUpdate.ExpectedIncludeInAccessToken)
				assert.Nil(t, secondAPI.gotUpdate.IncludeInIDToken)
				assert.Nil(t, secondAPI.gotUpdate.ExpectedIncludeInIDToken)
				assert.Nil(t, secondAPI.gotUpdate.VisibleToAllClients)
				assert.Nil(t, secondAPI.gotUpdate.ExpectedVisibleToAllClients)
				assert.Nil(t, secondAPI.gotUpdate.ClientIDs)
				assert.Nil(t, secondAPI.gotUpdate.ExpectedClientIDs)
			})
		}
	})

	t.Run("stale visibility mode conflict refuses without UpdateRole and redraws fresh stored state", func(t *testing.T) {
		cases := []struct {
			name               string
			storedVisibleAll   bool
			expectedVisibility string
			submittedMode      string
			submittedClients   []string
		}{
			{
				name:               "tab opened on all_clients while another tab saved empty selected_clients",
				storedVisibleAll:   false,
				expectedVisibility: "all_clients",
				submittedMode:      "selected_clients",
				submittedClients:   []string{"6"},
			},
			{
				name:               "tab opened on empty selected_clients while another tab saved all_clients",
				storedVisibleAll:   true,
				expectedVisibility: "selected_clients",
				submittedMode:      "selected_clients",
				submittedClients:   []string{"6"},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				stored := &api.RoleResponse{
					ID:                   7,
					RoleIdentifier:       "editors",
					Description:          "Fresh from other tab",
					IncludeInAccessToken: false,
					IncludeInIDToken:     true,
					VisibleToAllClients:  tc.storedVisibleAll,
					ClientIDs:            []int64{},
				}
				httpHelper := handlersmocks.NewHTTPHelper(t)
				handlertest.RefuseInternalServerError(t, httpHelper)
				handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_details.html").Once()

				apiClient := &roleDetailsFakeAPI{stored: stored, lookupClients: detailsLookupClients()}
				req := handlertest.Request(http.MethodPost, "/admin/roles/7/details",
					jwtWithScope("openid authserver:manage-roles"),
					handlertest.WithPathValue("roleId", "7"),
					handlertest.WithForm(url.Values{
						"roleIdentifier":               {"editors"},
						"expectedRoleIdentifier":       {"editors"},
						"description":                  {"My edit"},
						"expectedDescription":          {"T2xk"},
						"includeInAccessToken":         {"on"},
						"includeInIdToken":             {"on"},
						"visibility":                   {tc.submittedMode},
						"clientId":                     tc.submittedClients,
						"expectedIncludeInAccessToken": {"true"},
						"expectedIncludeInIdToken":     {"true"},
						"expectedVisibility":           {tc.expectedVisibility},
					}),
				)
				HandleDetailsPost(httpHelper, nil, apiClient, nil, "https://console.example.com").ServeHTTP(httptest.NewRecorder(), req)

				assert.Zero(t, apiClient.updateCalls, "stale visibility mode must be refused before UpdateRole")
				bind := handlertest.Bind(t, httpHelper)
				assert.Equal(t, "This role's client visibility changed after this page loaded. Nothing was saved: review the current details and reapply your changes.", bind["error"])
				assert.Empty(t, bind["errorField"])
				assert.Equal(t, "Fresh from other tab", bind["description"])
				assert.Equal(t, false, bind["includeInAccessToken"])
				assert.Equal(t, false, bind["expectedIncludeInAccessToken"])
				assert.Equal(t, tc.storedVisibleAll, bind["visibleToAllClients"])
				assert.Equal(t, tc.storedVisibleAll, bind["expectedVisibleToAllClients"])
				assert.Equal(t, []int64{}, bind["expectedClientIds"])
			})
		}
	})

	t.Run("lookup failure on redraw fails cleanly without rendering an empty picker", func(t *testing.T) {
		stored := &api.RoleResponse{ID: 7, RoleIdentifier: "editors", VisibleToAllClients: false, ClientIDs: []int64{6}}
		httpHelper := handlersmocks.NewHTTPHelper(t)
		httpHelper.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).Once()

		apiClient := &roleDetailsFakeAPI{
			stored:    stored,
			lookupErr: &apiclient.APIError{Code: "INTERNAL", Message: "boom", StatusCode: http.StatusInternalServerError},
			updateErr: &apiclient.APIError{Code: i18n.ErrCodeRoleIdentifierInUse, Message: "The role identifier is already in use.", StatusCode: http.StatusBadRequest},
		}
		req := handlertest.Request(http.MethodPost, "/admin/roles/7/details",
			jwtWithScope("openid authserver:manage-roles"),
			handlertest.WithPathValue("roleId", "7"),
			handlertest.WithForm(url.Values{
				"roleIdentifier":               {"admins"},
				"expectedRoleIdentifier":       {"editors"},
				"description":                  {""},
				"expectedDescription":          {""},
				"visibility":                   {"selected_clients"},
				"clientId":                     {"6"},
				"expectedIncludeInAccessToken": {"false"},
				"expectedIncludeInIdToken":     {"false"},
				"expectedVisibility":           {"selected_clients"},
				"expectedClientId":             {"6"},
			}),
		)
		HandleDetailsPost(httpHelper, nil, apiClient, nil, "https://console.example.com").ServeHTTP(httptest.NewRecorder(), req)

		assert.Equal(t, 1, apiClient.lookupCalls)
		httpHelper.AssertNotCalled(t, "RenderTemplate", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("409 CONCURRENT_UPDATE reloads fresh stored state so administrator reviews it before saving again", func(t *testing.T) {
		initial := &api.GetRoleResponse{
			Role: api.RoleResponse{
				ID:                   7,
				RoleIdentifier:       "editors",
				Description:          "Old",
				IncludeInAccessToken: true,
				IncludeInIDToken:     true,
				VisibleToAllClients:  false,
				ClientIDs:            []int64{4},
			},
			CallerCan:      api.RoleCallerCanResponse{Change: true},
			VisibleClients: []api.RoleVisibleClientResponse{{ID: 4, ClientIdentifier: "blog"}},
		}
		fresh := &api.GetRoleResponse{
			Role: api.RoleResponse{
				ID:                   7,
				RoleIdentifier:       "editors-v2",
				Description:          "Changed by another admin",
				IncludeInAccessToken: false,
				IncludeInIDToken:     true,
				VisibleToAllClients:  false,
				ClientIDs:            []int64{6},
			},
			CallerCan:      api.RoleCallerCanResponse{Change: true},
			VisibleClients: []api.RoleVisibleClientResponse{{ID: 6, ClientIdentifier: "payroll"}},
		}

		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_details.html").Once()

		apiClient := &roleDetailsFakeAPI{
			storedSeq:     []*api.GetRoleResponse{initial, fresh},
			lookupClients: detailsLookupClients(),
			updateErr:     &apiclient.APIError{Code: "CONCURRENT_UPDATE", Message: "The list was changed by another save after it was loaded.", StatusCode: http.StatusConflict},
		}
		req := handlertest.Request(http.MethodPost, "/admin/roles/7/details",
			jwtWithScope("openid authserver:manage-roles"),
			handlertest.WithPathValue("roleId", "7"),
			handlertest.WithForm(url.Values{
				"roleIdentifier":               {"my-typed-name"},
				"expectedRoleIdentifier":       {"editors"},
				"description":                  {"My typed description"},
				"expectedDescription":          {"T2xk"},
				"includeInAccessToken":         {"on"},
				"visibility":                   {"all_clients"},
				"expectedIncludeInAccessToken": {"true"},
				"expectedIncludeInIdToken":     {"true"},
				"expectedVisibility":           {"selected_clients"},
				"expectedClientId":             {"4"},
			}),
		)
		HandleDetailsPost(httpHelper, nil, apiClient, nil, "https://console.example.com").ServeHTTP(httptest.NewRecorder(), req)

		assert.Equal(t, 2, apiClient.getRoleCalls, "conflict must reload fresh stored role")
		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, "The list was changed by another save after it was loaded.", bind["error"])
		assert.Empty(t, bind["errorField"])
		assert.Equal(t, &fresh.Role, bind["storedRole"])
		assert.Equal(t, "editors-v2", bind["roleIdentifier"])
		assert.Equal(t, "Changed by another admin", bind["description"])
		assert.Equal(t, "Q2hhbmdlZCBieSBhbm90aGVyIGFkbWlu", bind["expectedDescription"])
		assert.Equal(t, false, bind["includeInAccessToken"])
		assert.Equal(t, true, bind["includeInIdToken"])
		assert.Equal(t, false, bind["visibleToAllClients"])
		assert.Equal(t, false, bind["expectedIncludeInAccessToken"])
		assert.Equal(t, true, bind["expectedIncludeInIdToken"])
		assert.Equal(t, false, bind["expectedVisibleToAllClients"])
		assert.Equal(t, []int64{6}, bind["expectedClientIds"])
		assert.Equal(t, "editors-v2", bind["expectedRoleIdentifier"])
	})

	t.Run("missing, repeated, malformed or query-only expectedRoleIdentifier refuses locally with current stored state", func(t *testing.T) {
		stored := &api.RoleResponse{
			ID:                   7,
			RoleIdentifier:       "writers",
			Description:          "Current description",
			IncludeInAccessToken: false,
			IncludeInIDToken:     true,
			VisibleToAllClients:  false,
			ClientIDs:            []int64{6},
		}
		baseForm := func(extra url.Values) url.Values {
			v := url.Values{
				"roleIdentifier":               {"editors"},
				"description":                  {"Stale draft"},
				"expectedDescription":          {"Q3VycmVudCBkZXNjcmlwdGlvbg"},
				"includeInAccessToken":         {"on"},
				"visibility":                   {"all_clients"},
				"expectedIncludeInAccessToken": {"true"},
				"expectedIncludeInIdToken":     {"true"},
				"expectedVisibility":           {"all_clients"},
			}
			for k, vals := range extra {
				if vals == nil {
					delete(v, k)
				} else {
					v[k] = vals
				}
			}
			return v
		}
		cases := []struct {
			name   string
			target string
			form   url.Values
		}{
			{"missing expectedRoleIdentifier (old tab)", "/admin/roles/7/details", baseForm(nil)},
			{"query-only expectedRoleIdentifier ignored", "/admin/roles/7/details?expectedRoleIdentifier=writers", baseForm(nil)},
			{"duplicate equal expectedRoleIdentifier", "/admin/roles/7/details", baseForm(url.Values{"expectedRoleIdentifier": {"writers", "writers"}})},
			{"duplicate differing expectedRoleIdentifier", "/admin/roles/7/details", baseForm(url.Values{"expectedRoleIdentifier": {"editors", "writers"}})},
			{"empty expectedRoleIdentifier", "/admin/roles/7/details", baseForm(url.Values{"expectedRoleIdentifier": {""}})},
			{"padded expectedRoleIdentifier", "/admin/roles/7/details", baseForm(url.Values{"expectedRoleIdentifier": {" writers "}})},
			{"too short expectedRoleIdentifier", "/admin/roles/7/details", baseForm(url.Values{"expectedRoleIdentifier": {"ab"}})},
			{"invalid format expectedRoleIdentifier", "/admin/roles/7/details", baseForm(url.Values{"expectedRoleIdentifier": {"1bad"}})},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				httpHelper := handlersmocks.NewHTTPHelper(t)
				handlertest.RefuseInternalServerError(t, httpHelper)
				handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_details.html").Once()

				apiClient := &roleDetailsFakeAPI{stored: stored, lookupClients: detailsLookupClients()}
				req := handlertest.Request(http.MethodPost, tc.target,
					jwtWithScope("openid authserver:manage-roles"),
					handlertest.WithPathValue("roleId", "7"),
					handlertest.WithForm(tc.form),
				)
				HandleDetailsPost(httpHelper, nil, apiClient, nil, "https://console.example.com").ServeHTTP(httptest.NewRecorder(), req)

				assert.Zero(t, apiClient.updateCalls, "malformed or missing original must not call UpdateRole")
				bind := handlertest.Bind(t, httpHelper)
				assert.Equal(t, "This page is out of date or incomplete. Nothing was saved: review the current details and reapply your changes.", bind["error"])
				assert.Empty(t, bind["errorField"])
				assert.Equal(t, stored, bind["storedRole"])
				assert.Equal(t, "writers", bind["roleIdentifier"])
				assert.Equal(t, "writers", bind["expectedRoleIdentifier"])
				assert.Equal(t, "Current description", bind["description"])
				assert.Equal(t, "Q3VycmVudCBkZXNjcmlwdGlvbg", bind["expectedDescription"])
				assert.Equal(t, false, bind["includeInAccessToken"])
				assert.Equal(t, true, bind["includeInIdToken"])
				assert.Equal(t, false, bind["visibleToAllClients"])
				assert.Equal(t, false, bind["expectedVisibleToAllClients"])
				assert.Equal(t, []int64{6}, bind["expectedClientIds"])
			})
		}
	})

	t.Run("already renamed role detected on POST read refuses locally with current stored state", func(t *testing.T) {
		stored := &api.RoleResponse{
			ID:                   7,
			RoleIdentifier:       "writers",
			Description:          "Fresh from tab 1",
			IncludeInAccessToken: false,
			IncludeInIDToken:     true,
			VisibleToAllClients:  false,
			ClientIDs:            []int64{6},
		}
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_details.html").Once()

		apiClient := &roleDetailsFakeAPI{stored: stored, lookupClients: detailsLookupClients()}
		req := handlertest.Request(http.MethodPost, "/admin/roles/7/details",
			jwtWithScope("openid authserver:manage-roles"),
			handlertest.WithPathValue("roleId", "7"),
			handlertest.WithForm(url.Values{
				"roleIdentifier":               {"editors"},
				"expectedRoleIdentifier":       {"editors"},
				"description":                  {"Description edit from stale tab"},
				"expectedDescription":          {"T2xk"},
				"includeInAccessToken":         {"on"},
				"includeInIdToken":             {"on"},
				"visibility":                   {"all_clients"},
				"expectedIncludeInAccessToken": {"true"},
				"expectedIncludeInIdToken":     {"true"},
				"expectedVisibility":           {"all_clients"},
			}),
		)
		HandleDetailsPost(httpHelper, nil, apiClient, nil, "https://console.example.com").ServeHTTP(httptest.NewRecorder(), req)

		assert.Zero(t, apiClient.updateCalls, "already-renamed role must refuse locally before UpdateRole")
		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, "This role's identifier changed after this page loaded. Nothing was saved: review the current details and reapply your changes.", bind["error"])
		assert.Empty(t, bind["errorField"])
		assert.Equal(t, stored, bind["storedRole"])
		assert.Equal(t, "writers", bind["roleIdentifier"])
		assert.Equal(t, "writers", bind["expectedRoleIdentifier"])
		assert.Equal(t, "Fresh from tab 1", bind["description"])
		assert.Equal(t, false, bind["includeInAccessToken"])
		assert.Equal(t, true, bind["includeInIdToken"])
		assert.Equal(t, false, bind["visibleToAllClients"])
		assert.Equal(t, false, bind["expectedVisibleToAllClients"])
		assert.Equal(t, []int64{6}, bind["expectedClientIds"])
	})

	t.Run("409 CONCURRENT_UPDATE reload returning restricted callerCan skips lookup and renders fresh read-only state", func(t *testing.T) {
		initial := &api.GetRoleResponse{
			Role:      api.RoleResponse{ID: 7, RoleIdentifier: "editors", Description: "Old", VisibleToAllClients: true, ClientIDs: []int64{}},
			CallerCan: api.RoleCallerCanResponse{Change: true},
		}
		fresh := &api.GetRoleResponse{
			Role:           api.RoleResponse{ID: 7, RoleIdentifier: "writers", Description: "Now admin", VisibleToAllClients: false, ClientIDs: []int64{6}},
			CallerCan:      api.RoleCallerCanResponse{Change: false},
			VisibleClients: []api.RoleVisibleClientResponse{{ID: 6, ClientIdentifier: "payroll"}},
		}

		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_details.html").Once()

		apiClient := &roleDetailsFakeAPI{
			storedSeq:     []*api.GetRoleResponse{initial, fresh},
			lookupClients: detailsLookupClients(),
			updateErr:     &apiclient.APIError{Code: "CONCURRENT_UPDATE", Message: "This role's identifier changed after it was loaded.", StatusCode: http.StatusConflict},
		}
		req := handlertest.Request(http.MethodPost, "/admin/roles/7/details",
			jwtWithScope("openid authserver:manage-roles"),
			handlertest.WithPathValue("roleId", "7"),
			handlertest.WithForm(url.Values{
				"roleIdentifier":               {"editors"},
				"expectedRoleIdentifier":       {"editors"},
				"description":                  {"My edit"},
				"expectedDescription":          {"T2xk"},
				"visibility":                   {"all_clients"},
				"expectedIncludeInAccessToken": {"false"},
				"expectedIncludeInIdToken":     {"false"},
				"expectedVisibility":           {"all_clients"},
			}),
		)
		HandleDetailsPost(httpHelper, nil, apiClient, nil, "https://console.example.com").ServeHTTP(httptest.NewRecorder(), req)

		assert.Equal(t, 2, apiClient.getRoleCalls)
		assert.Zero(t, apiClient.lookupCalls, "restricted role after conflict must not call GetLookupClients")
		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, "This role's identifier changed after it was loaded.", bind["error"])
		assert.Empty(t, bind["errorField"])
		assert.Equal(t, api.RoleCallerCanResponse{Change: false}, bind["callerCan"])
		assert.Equal(t, &fresh.Role, bind["storedRole"])
		assert.Equal(t, "writers", bind["roleIdentifier"])
		assert.Equal(t, "writers", bind["expectedRoleIdentifier"])
		assert.Equal(t, []api.RoleVisibleClientResponse{{ID: 6, ClientIdentifier: "payroll"}}, bind["visibleClients"])
		assert.Empty(t, bind["clients"])
	})

	t.Run("409 CONCURRENT_UPDATE reload failure follows HandleAPIError", func(t *testing.T) {
		initial := &api.GetRoleResponse{
			Role:      api.RoleResponse{ID: 7, RoleIdentifier: "editors", Description: "Old", VisibleToAllClients: true, ClientIDs: []int64{}},
			CallerCan: api.RoleCallerCanResponse{Change: true},
		}
		httpHelper := handlersmocks.NewHTTPHelper(t)
		httpHelper.On("NotFound", mock.Anything, mock.Anything).Once()

		apiClient := &roleDetailsFakeAPI{
			storedSeq: []*api.GetRoleResponse{initial},
			getErrSeq: []error{nil, &apiclient.APIError{Code: "NOT_FOUND", Message: "Role not found", StatusCode: http.StatusNotFound}},
			updateErr: &apiclient.APIError{Code: "CONCURRENT_UPDATE", Message: "This role's identifier changed.", StatusCode: http.StatusConflict},
		}
		req := handlertest.Request(http.MethodPost, "/admin/roles/7/details",
			jwtWithScope("openid authserver:manage-roles"),
			handlertest.WithPathValue("roleId", "7"),
			handlertest.WithForm(url.Values{
				"roleIdentifier":               {"editors"},
				"expectedRoleIdentifier":       {"editors"},
				"description":                  {"My edit"},
				"expectedDescription":          {"T2xk"},
				"visibility":                   {"all_clients"},
				"expectedIncludeInAccessToken": {"false"},
				"expectedIncludeInIdToken":     {"false"},
				"expectedVisibility":           {"all_clients"},
			}),
		)
		HandleDetailsPost(httpHelper, nil, apiClient, nil, "https://console.example.com").ServeHTTP(httptest.NewRecorder(), req)

		assert.Equal(t, 2, apiClient.getRoleCalls)
		httpHelper.AssertNotCalled(t, "RenderTemplate", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("missing, repeated, query-only or malformed expectedDescription and missing description refuse locally with current stored state", func(t *testing.T) {
		stored := &api.RoleResponse{
			ID:                   7,
			RoleIdentifier:       "editors",
			Description:          "a\nb",
			IncludeInAccessToken: false,
			IncludeInIDToken:     true,
			VisibleToAllClients:  false,
			ClientIDs:            []int64{6},
		}
		over100ASCIIEncoded := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("a", 101)))
		over100AstralEncoded := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("\U0001F600", 51)))
		baseForm := func(extra url.Values) url.Values {
			v := url.Values{
				"roleIdentifier":               {"editors"},
				"expectedRoleIdentifier":       {"editors"},
				"description":                  {"ab"},
				"expectedDescription":          {"YQpi"},
				"includeInAccessToken":         {"on"},
				"visibility":                   {"all_clients"},
				"expectedIncludeInAccessToken": {"true"},
				"expectedIncludeInIdToken":     {"true"},
				"expectedVisibility":           {"all_clients"},
			}
			for k, vals := range extra {
				if vals == nil {
					delete(v, k)
				} else {
					v[k] = vals
				}
			}
			return v
		}
		cases := []struct {
			name   string
			target string
			form   url.Values
		}{
			{"missing expectedDescription (old tab)", "/admin/roles/7/details", baseForm(url.Values{"expectedDescription": nil})},
			{"query-only expectedDescription ignored", "/admin/roles/7/details?expectedDescription=YQpi", baseForm(url.Values{"expectedDescription": nil})},
			{"duplicate equal expectedDescription", "/admin/roles/7/details", baseForm(url.Values{"expectedDescription": {"YQpi", "YQpi"}})},
			{"duplicate differing expectedDescription", "/admin/roles/7/details", baseForm(url.Values{"expectedDescription": {"YQpi", ""}})},
			{"padded expectedDescription", "/admin/roles/7/details", baseForm(url.Values{"expectedDescription": {"YQ=="}})},
			{"leading space expectedDescription", "/admin/roles/7/details", baseForm(url.Values{"expectedDescription": {" YQpi"}})},
			{"trailing space expectedDescription", "/admin/roles/7/details", baseForm(url.Values{"expectedDescription": {"YQpi "}})},
			{"embedded space expectedDescription", "/admin/roles/7/details", baseForm(url.Values{"expectedDescription": {"YQ pi"}})},
			{"embedded LF expectedDescription", "/admin/roles/7/details", baseForm(url.Values{"expectedDescription": {"YQ\npi"}})},
			{"embedded CR expectedDescription", "/admin/roles/7/details", baseForm(url.Values{"expectedDescription": {"YQ\rpi"}})},
			{"standard base64 plus/slash expectedDescription", "/admin/roles/7/details", baseForm(url.Values{"expectedDescription": {"YSA+IGI"}})},
			{"noncanonical trailing pad bits expectedDescription", "/admin/roles/7/details", baseForm(url.Values{"expectedDescription": {"YR"}})},
			{"invalid length expectedDescription", "/admin/roles/7/details", baseForm(url.Values{"expectedDescription": {"A"}})},
			{"invalid chars expectedDescription", "/admin/roles/7/details", baseForm(url.Values{"expectedDescription": {"!!!"}})},
			{"invalid UTF-8 bytes expectedDescription", "/admin/roles/7/details", baseForm(url.Values{"expectedDescription": {"__4"}})},
			{"decoded over 100 ASCII units expectedDescription", "/admin/roles/7/details", baseForm(url.Values{"expectedDescription": {over100ASCIIEncoded}})},
			{"decoded over 100 UTF-16 astral units expectedDescription", "/admin/roles/7/details", baseForm(url.Values{"expectedDescription": {over100AstralEncoded}})},
			{"decoded angle brackets expectedDescription", "/admin/roles/7/details", baseForm(url.Values{"expectedDescription": {"PGJhZD4"}})},
			{"decoded closing angle bracket expectedDescription", "/admin/roles/7/details", baseForm(url.Values{"expectedDescription": {"YSA-IGI"}})},
			{"missing submitted description", "/admin/roles/7/details", baseForm(url.Values{"description": nil})},
			{"query-only submitted description ignored", "/admin/roles/7/details?description=ab", baseForm(url.Values{"description": nil})},
			{"duplicate submitted description", "/admin/roles/7/details", baseForm(url.Values{"description": {"ab", "ab"}})},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				httpHelper := handlersmocks.NewHTTPHelper(t)
				handlertest.RefuseInternalServerError(t, httpHelper)
				handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_details.html").Once()

				apiClient := &roleDetailsFakeAPI{stored: stored, lookupClients: detailsLookupClients()}
				req := handlertest.Request(http.MethodPost, tc.target,
					jwtWithScope("openid authserver:manage-roles"),
					handlertest.WithPathValue("roleId", "7"),
					handlertest.WithForm(tc.form),
				)
				HandleDetailsPost(httpHelper, nil, apiClient, nil, "https://console.example.com").ServeHTTP(httptest.NewRecorder(), req)

				assert.Zero(t, apiClient.updateCalls, "malformed or missing description/original must not call UpdateRole")
				bind := handlertest.Bind(t, httpHelper)
				assert.Equal(t, "This page is out of date or incomplete. Nothing was saved: review the current details and reapply your changes.", bind["error"])
				assert.Empty(t, bind["errorField"])
				assert.Equal(t, stored, bind["storedRole"])
				assert.Equal(t, "editors", bind["roleIdentifier"])
				assert.Equal(t, "editors", bind["expectedRoleIdentifier"])
				assert.Equal(t, "a\nb", bind["description"])
				assert.Equal(t, "YQpi", bind["expectedDescription"])
				assert.Equal(t, false, bind["visibleToAllClients"])
				assert.Equal(t, false, bind["expectedVisibleToAllClients"])
				assert.Equal(t, []int64{6}, bind["expectedClientIds"])
			})
		}
	})

	t.Run("missing, repeated, malformed or query-only token switch expectations refuse locally discarding draft with stale-form alert", func(t *testing.T) {
		stored := &api.RoleResponse{
			ID:                   7,
			RoleIdentifier:       "editors",
			Description:          "Stored description",
			IncludeInAccessToken: false,
			IncludeInIDToken:     true,
			VisibleToAllClients:  false,
			ClientIDs:            []int64{6},
		}
		baseForm := func(extra url.Values) url.Values {
			v := url.Values{
				"roleIdentifier":               {"renamed-draft"},
				"expectedRoleIdentifier":       {"editors"},
				"description":                  {"Tampered draft"},
				"expectedDescription":          {"U3RvcmVkIGRlc2NyaXB0aW9u"},
				"includeInAccessToken":         {"on"},
				"visibility":                   {"all_clients"},
				"expectedIncludeInAccessToken": {"false"},
				"expectedIncludeInIdToken":     {"true"},
				"expectedVisibility":           {"selected_clients"},
				"expectedClientId":             {"6"},
			}
			for k, vals := range extra {
				if vals == nil {
					delete(v, k)
				} else {
					v[k] = vals
				}
			}
			return v
		}
		cases := []struct {
			name   string
			target string
			form   url.Values
		}{
			{"missing expectedIncludeInAccessToken", "/admin/roles/7/details", baseForm(url.Values{"expectedIncludeInAccessToken": nil})},
			{"query-only expectedIncludeInAccessToken ignored", "/admin/roles/7/details?expectedIncludeInAccessToken=false", baseForm(url.Values{"expectedIncludeInAccessToken": nil})},
			{"repeated expectedIncludeInAccessToken", "/admin/roles/7/details", baseForm(url.Values{"expectedIncludeInAccessToken": {"false", "true"}})},
			{"malformed expectedIncludeInAccessToken", "/admin/roles/7/details", baseForm(url.Values{"expectedIncludeInAccessToken": {"yes"}})},
			{"missing expectedIncludeInIdToken", "/admin/roles/7/details", baseForm(url.Values{"expectedIncludeInIdToken": nil})},
			{"query-only expectedIncludeInIdToken ignored", "/admin/roles/7/details?expectedIncludeInIdToken=true", baseForm(url.Values{"expectedIncludeInIdToken": nil})},
			{"repeated expectedIncludeInIdToken", "/admin/roles/7/details", baseForm(url.Values{"expectedIncludeInIdToken": {"true", "true"}})},
			{"malformed expectedIncludeInIdToken", "/admin/roles/7/details", baseForm(url.Values{"expectedIncludeInIdToken": {"1"}})},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				httpHelper := handlersmocks.NewHTTPHelper(t)
				handlertest.RefuseInternalServerError(t, httpHelper)
				handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_details.html").Once()

				apiClient := &roleDetailsFakeAPI{stored: stored, lookupClients: detailsLookupClients()}
				req := handlertest.Request(http.MethodPost, tc.target,
					jwtWithScope("openid authserver:manage-roles"),
					handlertest.WithPathValue("roleId", "7"),
					handlertest.WithForm(tc.form),
				)
				HandleDetailsPost(httpHelper, nil, apiClient, nil, "https://console.example.com").ServeHTTP(httptest.NewRecorder(), req)

				assert.Zero(t, apiClient.updateCalls, "tampered switch baseline must not call UpdateRole")
				bind := handlertest.Bind(t, httpHelper)
				assert.Equal(t, "This page is out of date or incomplete. Nothing was saved: review the current details and reapply your changes.", bind["error"])
				assert.Empty(t, bind["errorField"])
				assert.Equal(t, "editors", bind["roleIdentifier"])
				assert.Equal(t, "Stored description", bind["description"], "tampered baseline must discard stale draft")
				assert.Equal(t, false, bind["includeInAccessToken"])
				assert.Equal(t, true, bind["includeInIdToken"])
				assert.Equal(t, false, bind["expectedIncludeInAccessToken"])
				assert.Equal(t, true, bind["expectedIncludeInIdToken"])
				assert.Equal(t, false, bind["visibleToAllClients"])
			})
		}
	})

	t.Run("409 CONCURRENT_UPDATE reload requiring step-up redirects to step-up sign-in", func(t *testing.T) {
		initial := &api.GetRoleResponse{
			Role:      api.RoleResponse{ID: 7, RoleIdentifier: "editors", Description: "Old", IncludeInIDToken: true, VisibleToAllClients: true, ClientIDs: []int64{}},
			CallerCan: api.RoleCallerCanResponse{Change: true},
		}
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		signIn := &roleStepUpPreparerStub{}

		apiClient := &roleDetailsFakeAPI{
			storedSeq: []*api.GetRoleResponse{initial},
			getErrSeq: []error{nil, &apiclient.APIError{Code: "INSUFFICIENT_USER_AUTHENTICATION", Message: "Step up", StatusCode: http.StatusUnauthorized}},
			updateErr: &apiclient.APIError{Code: "CONCURRENT_UPDATE", Message: "This role's token settings changed after they were loaded.", StatusCode: http.StatusConflict},
		}
		req := handlertest.Request(http.MethodPost, "/admin/roles/7/details",
			handlertest.WithJWTInfo(oauthclient.JWTInfo{
				TokenResponse: oauth.TokenResponse{AccessToken: "tok", Scope: "openid authserver:manage-roles"},
				IDToken:       &oauth.JWTToken{Claims: map[string]any{"sub": "admin-sub"}},
			}),
			handlertest.WithPathValue("roleId", "7"),
			handlertest.WithForm(url.Values{
				"roleIdentifier":               {"editors"},
				"expectedRoleIdentifier":       {"editors"},
				"description":                  {"Old"},
				"expectedDescription":          {"T2xk"},
				"visibility":                   {"all_clients"},
				"expectedIncludeInAccessToken": {"false"},
				"expectedIncludeInIdToken":     {"true"},
				"expectedVisibility":           {"all_clients"},
			}),
		)
		rec := httptest.NewRecorder()
		HandleDetailsPost(httpHelper, nil, apiClient, signIn, "https://console.example.com").ServeHTTP(rec, req)

		assert.Equal(t, http.StatusFound, rec.Code)
		assert.Equal(t, "https://auth.example/authorize?prompt=login", rec.Header().Get("Location"))
		assert.Equal(t, "https://console.example.com/admin/roles/7/details?signed_in_again=1", signIn.returnTo)
	})
}

type roleStepUpPreparerStub struct {
	returnTo string
}

func (s *roleStepUpPreparerStub) PrepareSignIn(
	_ context.Context,
	_ string,
	_ string,
	redirectBack string,
	_ oauthclient.SignInOptions,
) (oauthclient.PreparedSignIn, error) {
	s.returnTo = redirectBack
	return oauthclient.PreparedSignIn{
		AuthorizeURL:    "https://auth.example/authorize?prompt=login",
		HandshakeCookie: &http.Cookie{Name: oauthclient.SignInHandshakeCookie, Value: "sealed", Path: "/auth/callback"},
	}, nil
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

			HandleDeletePost(httpHelper, apiClient, nil, "https://console.example.com").ServeHTTP(rec, req)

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

	HandleDeletePost(httpHelper, apiClient, nil, "https://console.example.com").ServeHTTP(rec, req)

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
	HandleDeletePost(httpHelper1, apiClient, nil, "https://console.example.com").ServeHTTP(rec1, req1)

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
	HandleDeletePost(httpHelper2, apiClient, nil, "https://console.example.com").ServeHTTP(rec2, req2)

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

	HandleDeletePost(httpHelper, apiClient, nil, "https://console.example.com").ServeHTTP(rec, req)

	assert.Empty(t, rec.Header().Get("Location"))
	bind := handlertest.Bind(t, httpHelper)
	assert.Equal(t, lastAdminSentence, bind["error"])
	assert.Empty(t, bind["errorField"])
	assert.Equal(t, "admins", bind["roleIdentifier"])
	assert.Equal(t, 1, bind["userCount"])
	assert.Equal(t, 0, bind["groupCount"])
	assert.Equal(t, 0, bind["clientCount"])
}
