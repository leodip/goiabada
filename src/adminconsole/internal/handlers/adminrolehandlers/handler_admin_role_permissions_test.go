package adminrolehandlers

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	handlersmocks "github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/pagination"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/sessionkeys"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/leodip/goiabada/core/sessionstore"
	sessionstoremocks "github.com/leodip/goiabada/core/sessionstore/mocks"
)

type rolePermissionsFakeAPI struct {
	role            *api.RoleResponse
	getRoleErr      error
	rolePerms       []api.PermissionResponse
	getPermsErr     error
	getPermsCalls   int
	getPermsFunc    func(call int) (*api.RoleResponse, []api.PermissionResponse, error)
	resources       []api.ResourceResponse
	getResourcesErr error
	permsByResource map[int64][]api.PermissionResponse
	getResPermsErr  error

	reachCalls []reachCall
	reachFunc  func(call int, page, size int) (*api.GetRoleReachResponse, error)

	updateCalls []updateRolePermsCall
	updateErrs  []error
}

type reachCall struct {
	RoleID int64
	Page   int
	Size   int
}

type updateRolePermsCall struct {
	RoleID int64
	Req    api.UpdateRolePermissionsRequest
}

func (f *rolePermissionsFakeAPI) GetRole(_ context.Context, _ string, _ int64) (*api.GetRoleResponse, error) {
	if f.getRoleErr != nil {
		return nil, f.getRoleErr
	}
	if f.role == nil {
		if f.getPermsErr != nil {
			return nil, f.getPermsErr
		}
		return nil, nil
	}
	return &api.GetRoleResponse{Role: *f.role, CallerCan: api.RoleCallerCanResponse{Change: true}}, nil
}

func (f *rolePermissionsFakeAPI) GetRolePermissions(_ context.Context, _ string, _ int64) (*api.RoleResponse, []api.PermissionResponse, error) {
	f.getPermsCalls++
	if f.getPermsFunc != nil {
		return f.getPermsFunc(f.getPermsCalls)
	}
	if f.getPermsErr != nil {
		return nil, nil, f.getPermsErr
	}
	return f.role, f.rolePerms, nil
}

func (f *rolePermissionsFakeAPI) GetLookupResources(_ context.Context, _ string) ([]api.LookupResourceResponse, error) {
	if f.getResourcesErr != nil {
		return nil, f.getResourcesErr
	}
	out := make([]api.LookupResourceResponse, len(f.resources))
	for i, r := range f.resources {
		out[i] = api.LookupResourceResponse{
			ID:                 r.ID,
			ResourceIdentifier: r.ResourceIdentifier,
			Description:        r.Description,
		}
	}
	return out, nil
}

func (f *rolePermissionsFakeAPI) GetLookupResourcePermissions(_ context.Context, _ string, resourceID int64) ([]api.LookupPermissionResponse, error) {
	if f.getResPermsErr != nil {
		return nil, f.getResPermsErr
	}
	perms := f.permsByResource[resourceID]
	out := make([]api.LookupPermissionResponse, len(perms))
	for i, p := range perms {
		out[i] = api.LookupPermissionResponse{
			ID:                   p.ID,
			PermissionIdentifier: p.PermissionIdentifier,
			Description:          p.Description,
		}
	}
	return out, nil
}

func (f *rolePermissionsFakeAPI) GetRoleReach(_ context.Context, _ string, roleID int64, page, size int) (*api.GetRoleReachResponse, error) {
	f.reachCalls = append(f.reachCalls, reachCall{RoleID: roleID, Page: page, Size: size})
	if f.reachFunc != nil {
		return f.reachFunc(len(f.reachCalls), page, size)
	}
	return &api.GetRoleReachResponse{Fingerprint: "fp-empty", Page: page, Size: size}, nil
}

func (f *rolePermissionsFakeAPI) UpdateRolePermissions(_ context.Context, _ string, roleID int64, req *api.UpdateRolePermissionsRequest) error {
	idx := len(f.updateCalls)
	f.updateCalls = append(f.updateCalls, updateRolePermsCall{RoleID: roleID, Req: *req})
	if idx < len(f.updateErrs) {
		return f.updateErrs[idx]
	}
	return nil
}

func testRolePermissionsFixtures() (*api.RoleResponse, []api.ResourceResponse, map[int64][]api.PermissionResponse) {
	authRes := api.ResourceResponse{ID: 1, ResourceIdentifier: "authserver", Description: "Auth server"}
	ordersRes := api.ResourceResponse{ID: 2, ResourceIdentifier: "orders-api", Description: "Orders API"}
	role := &api.RoleResponse{
		ID:             7,
		RoleIdentifier: "order-managers",
		Description:    "Manage orders",
		UserCount:      2,
		GroupCount:     1,
		ClientCount:    3,
	}
	permsByRes := map[int64][]api.PermissionResponse{
		1: {
			{ID: 101, PermissionIdentifier: "manage", ResourceID: 1, Resource: authRes},
			{ID: 102, PermissionIdentifier: "admin-read", ResourceID: 1, Resource: authRes},
			{ID: 103, PermissionIdentifier: "manage-account", ResourceID: 1, Resource: authRes},
		},
		2: {
			{ID: 201, PermissionIdentifier: "read", ResourceID: 2, Resource: ordersRes},
			{ID: 202, PermissionIdentifier: "write", ResourceID: 2, Resource: ordersRes},
			{ID: 203, PermissionIdentifier: "delete", ResourceID: 2, Resource: ordersRes},
		},
	}
	return role, []api.ResourceResponse{ordersRes, authRes}, permsByRes
}

// postDraftHelper calls HandlePermissionsPost against sess and returns the parsed draft ID from
// the returned redirectUrl, verifying the address carries only the draft identifier.
func postDraftHelper(t *testing.T, sess *sessionstore.Session, roleID int64, input PermissionsPostInput) string {
	t.Helper()
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	var encoded any
	httpHelper.On("EncodeJSON", mock.Anything, mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) { encoded = args.Get(2) }).
		Return().Once()

	sessStore := sessionstoremocks.NewStore(t)
	sessStore.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()
	sessStore.On("Save", mock.Anything, mock.Anything, sess).Return(nil).Once()

	bodyBytes, err := json.Marshal(input)
	require.NoError(t, err)
	req := handlertest.Request(http.MethodPost, fmt.Sprintf("/admin/roles/%d/permissions", roleID),
		jwtWithScope("openid authserver:manage"),
		handlertest.WithPathValue("roleId", fmt.Sprintf("%d", roleID)),
		handlertest.WithBody(bytes.NewReader(bodyBytes)),
	)
	HandlePermissionsPost(httpHelper, sessStore).ServeHTTP(httptest.NewRecorder(), req)

	result, ok := encoded.(PermissionsDraftResult)
	require.True(t, ok, "expected PermissionsDraftResult, got %T", encoded)
	require.True(t, result.Success)
	parsed, err := url.Parse(result.RedirectURL)
	require.NoError(t, err)
	assert.Equal(t, fmt.Sprintf("/admin/roles/%d/permissions/confirm", roleID), parsed.Path)
	assert.Equal(t, []string{"draft"}, sortedQueryKeys(parsed.Query()), "confirmation URL must carry only the draft identifier")
	draftID := parsed.Query().Get("draft")
	require.NotEmpty(t, draftID)
	return draftID
}

func sortedQueryKeys(q url.Values) []string {
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	return keys
}

// ---- Permissions tab GET ----

func TestHandlePermissionsGet_BindsSortedPermissionsResourcesAndFlashes(t *testing.T) {
	role, resources, permsByRes := testRolePermissionsFixtures()
	apiClient := &rolePermissionsFakeAPI{
		role:      role,
		rolePerms: []api.PermissionResponse{permsByRes[2][1], permsByRes[2][0]},
		resources: resources,
	}

	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_permissions.html").Once()

	sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
	sess.SetFlash("/admin/roles/7/permissions", "roleCreated", "true")
	sess.SetFlash("/admin/roles/7/permissions", "draftExpired", "true")
	sessStore := sessionstoremocks.NewStore(t)
	sessStore.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()
	sessStore.On("Save", mock.Anything, mock.Anything, sess).Return(nil).Once()

	req := handlertest.Request(http.MethodGet, "/admin/roles/7/permissions",
		jwtWithScope("openid authserver:manage"),
		handlertest.WithPathValue("roleId", "7"),
	)
	HandlePermissionsGet(httpHelper, sessStore, apiClient).ServeHTTP(httptest.NewRecorder(), req)

	bind := handlertest.Bind(t, httpHelper)
	assert.Equal(t, RolePermissionsDisplay{RoleID: 7, RoleIdentifier: "order-managers"}, bind["role"])
	assert.Equal(t, []GrantedPermission{
		{ID: 201, Scope: "orders-api:read"},
		{ID: 202, Scope: "orders-api:write"},
	}, bind["granted"])
	choices, ok := bind["resources"].([]render.Choice)
	require.True(t, ok)
	require.Len(t, choices, 2)
	assert.Equal(t, "authserver", choices[0].Identifier)
	assert.Equal(t, "orders-api", choices[1].Identifier)
	assert.Equal(t, true, bind["roleCreated"])
	assert.Equal(t, false, bind["savedSuccessfully"])
	assert.Equal(t, true, bind["draftExpired"])
}

func TestHandlePermissionsGet_GoneRoleShowsNotFound(t *testing.T) {
	apiClient := &rolePermissionsFakeAPI{
		getPermsErr: &apiclient.APIError{Code: "NOT_FOUND", Message: "Role not found", StatusCode: http.StatusNotFound},
	}

	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	httpHelper.On("NotFound", mock.Anything, mock.Anything).Return().Once()

	req := handlertest.Request(http.MethodGet, "/admin/roles/7/permissions",
		jwtWithScope("openid authserver:manage"),
		handlertest.WithPathValue("roleId", "7"),
	)
	HandlePermissionsGet(httpHelper, nil, apiClient).ServeHTTP(httptest.NewRecorder(), req)
}

// ---- Permissions tab POST (creates session draft) ----

func TestHandlePermissionsPost_StoresDraftWithinBoundedSessionBudget(t *testing.T) {
	sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)

	// Create 7 drafts sequentially in the same session; only the newest 5 stay within the session
	// budget, and the oldest ones are evicted.
	ids := make([]string, 0, 7)
	for i := 0; i < 7; i++ {
		id := postDraftHelper(t, sess, 7, PermissionsPostInput{
			PermissionIDs:         []int64{int64(201 + i)},
			ExpectedPermissionIDs: []int64{201},
		})
		ids = append(ids, id)
	}

	raw, ok := sess.Values[sessionkeys.RolePermissionsDrafts].(string)
	require.True(t, ok, "drafts must be stored as a plain string in session.Values")
	var stored []storedRolePermissionsDraft
	require.NoError(t, json.Unmarshal([]byte(raw), &stored))
	require.Len(t, stored, maxRolePermissionsDrafts)

	storedIDs := make([]string, 0, len(stored))
	for _, d := range stored {
		storedIDs = append(storedIDs, d.ID)
	}
	assert.Equal(t, ids[2:], storedIDs, "oldest two drafts must be evicted and newest five kept in order")
	assert.NotContains(t, storedIDs, ids[0], "oldest draft must be evicted when session budget is exceeded")
	assert.NotContains(t, storedIDs, ids[1], "second oldest draft must be evicted when session budget is exceeded")
}

// ---- Confirmation GET ----

func TestHandlePermissionsConfirmGet_NonAdminChangeListsAddedRemovedAndCountsWithoutReadingReach(t *testing.T) {
	role, resources, permsByRes := testRolePermissionsFixtures()
	apiClient := &rolePermissionsFakeAPI{
		role:            role,
		rolePerms:       []api.PermissionResponse{permsByRes[2][0]}, // orders-api:read
		resources:       resources,
		permsByResource: permsByRes,
	}

	sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
	draftID := postDraftHelper(t, sess, 7, PermissionsPostInput{
		PermissionIDs:         []int64{202, 103}, // adding orders-api:write and non-admin authserver:manage-account; removing orders-api:read
		ExpectedPermissionIDs: []int64{201},
	})

	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_permissions_confirm.html").Once()

	sessStore := sessionstoremocks.NewStore(t)
	sessStore.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()

	req := handlertest.Request(http.MethodGet, "/admin/roles/7/permissions/confirm?draft="+draftID,
		jwtWithScope("openid authserver:manage"),
		handlertest.WithPathValue("roleId", "7"),
	)
	HandlePermissionsConfirmGet(httpHelper, sessStore, apiClient, "https://console.example.com").ServeHTTP(httptest.NewRecorder(), req)

	assert.Empty(t, apiClient.reachCalls, "GetRoleReach must not be called when no administrative permission is added")
	bind := handlertest.Bind(t, httpHelper)
	assert.Equal(t, draftID, bind["draftId"])
	assert.Equal(t, role, bind["role"])
	assert.Equal(t, 2, bind["userCount"])
	assert.Equal(t, 1, bind["groupCount"])
	assert.Equal(t, 3, bind["clientCount"])
	assert.Equal(t, []GrantedPermission{
		{ID: 103, Scope: "authserver:manage-account"},
		{ID: 202, Scope: "orders-api:write"},
	}, bind["addedPermissions"])
	assert.Equal(t, []GrantedPermission{
		{ID: 201, Scope: "orders-api:read"},
	}, bind["removedPermissions"])
	assert.Equal(t, false, bind["addsAdministrativePermission"])
	assert.Empty(t, bind["reachFingerprint"])
}

func TestHandlePermissionsConfirmGet_NoChangesStillOpensConfirmation(t *testing.T) {
	role, resources, permsByRes := testRolePermissionsFixtures()
	apiClient := &rolePermissionsFakeAPI{
		role:            role,
		rolePerms:       []api.PermissionResponse{permsByRes[2][0]},
		resources:       resources,
		permsByResource: permsByRes,
	}

	sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
	draftID := postDraftHelper(t, sess, 7, PermissionsPostInput{
		PermissionIDs:         []int64{201},
		ExpectedPermissionIDs: []int64{201},
	})

	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_permissions_confirm.html").Once()

	sessStore := sessionstoremocks.NewStore(t)
	sessStore.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()

	req := handlertest.Request(http.MethodGet, "/admin/roles/7/permissions/confirm?draft="+draftID,
		jwtWithScope("openid authserver:manage"),
		handlertest.WithPathValue("roleId", "7"),
	)
	HandlePermissionsConfirmGet(httpHelper, sessStore, apiClient, "https://console.example.com").ServeHTTP(httptest.NewRecorder(), req)

	assert.Empty(t, apiClient.reachCalls)
	bind := handlertest.Bind(t, httpHelper)
	assert.Empty(t, bind["addedPermissions"])
	assert.Empty(t, bind["removedPermissions"])
	assert.Equal(t, false, bind["addsAdministrativePermission"])
}

func TestHandlePermissionsConfirmGet_AddingAdminPermissionReadsWholeReachExcludesAdminsAndPagesTen(t *testing.T) {
	role, resources, permsByRes := testRolePermissionsFixtures()

	// Build 205 reached users across 2 pages of 200: 193 are already admins, 12 are NOT admins.
	// Plus 2 reached clients: 1 already admin, 1 NOT admin.
	// Total becoming administrators: 12 users and 1 client = 13 entries (page 1 has 10 + "and 3 more"; page 2 has 3).
	page1Users := make([]api.RoleReachUserResponse, 200)
	for i := 0; i < 200; i++ {
		isAdmin := i >= 10 // first 10 on page 1 are non-admins; remaining 190 are already admins
		page1Users[i] = api.RoleReachUserResponse{
			UserResponse: api.UserResponse{
				ID:        int64(i + 1),
				Email:     fmt.Sprintf("user%03d@example.com", i+1),
				GivenName: fmt.Sprintf("User%03d", i+1),
			},
			IsAdministrator: isAdmin,
		}
	}
	page2Users := make([]api.RoleReachUserResponse, 5)
	for i := 0; i < 5; i++ {
		isAdmin := i >= 2 // first 2 on page 2 are non-admins; remaining 3 are already admins
		page2Users[i] = api.RoleReachUserResponse{
			UserResponse: api.UserResponse{
				ID:        int64(201 + i),
				Email:     fmt.Sprintf("user%03d@example.com", 201+i),
				GivenName: fmt.Sprintf("User%03d", 201+i),
			},
			IsAdministrator: isAdmin,
		}
	}
	page1Clients := []api.RoleReachClientResponse{
		{ClientResponse: api.ClientResponse{ID: 50, ClientIdentifier: "already-admin-cli"}, IsAdministrator: true},
		{ClientResponse: api.ClientResponse{ID: 51, ClientIdentifier: "new-admin-cli", Description: "Orders bot"}, IsAdministrator: false},
	}

	apiClient := &rolePermissionsFakeAPI{
		role:            role,
		rolePerms:       []api.PermissionResponse{permsByRes[2][0]},
		resources:       resources,
		permsByResource: permsByRes,
		reachFunc: func(_ int, page, size int) (*api.GetRoleReachResponse, error) {
			if page == 1 {
				return &api.GetRoleReachResponse{
					Users:       page1Users,
					UserTotal:   205,
					Clients:     page1Clients,
					ClientTotal: 2,
					Page:        1,
					Size:        size,
					Fingerprint: "fp-consistent",
				}, nil
			}
			return &api.GetRoleReachResponse{
				Users:       page2Users,
				UserTotal:   205,
				Clients:     nil,
				ClientTotal: 2,
				Page:        2,
				Size:        size,
				Fingerprint: "fp-consistent",
			}, nil
		},
	}

	sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
	draftID := postDraftHelper(t, sess, 7, PermissionsPostInput{
		PermissionIDs:         []int64{201, 102}, // adding authserver:admin-read (administrative)
		ExpectedPermissionIDs: []int64{201},
	})

	t.Run("page 1 names first ten and reports 3 more", func(t *testing.T) {
		apiClient.reachCalls = nil
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_permissions_confirm.html").Once()

		sessStore := sessionstoremocks.NewStore(t)
		sessStore.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()

		req := handlertest.Request(http.MethodGet, "/admin/roles/7/permissions/confirm?draft="+draftID,
			jwtWithScope("openid authserver:manage"),
			handlertest.WithPathValue("roleId", "7"),
		)
		HandlePermissionsConfirmGet(httpHelper, sessStore, apiClient, "https://console.example.com").ServeHTTP(httptest.NewRecorder(), req)

		require.Equal(t, []reachCall{
			{RoleID: 7, Page: 1, Size: 200},
			{RoleID: 7, Page: 2, Size: 200},
		}, apiClient.reachCalls)

		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, true, bind["addsAdministrativePermission"])
		assert.Equal(t, "fp-consistent", bind["reachFingerprint"])
		assert.Equal(t, "These 12 users and 1 client will become administrators.", bind["newAdministratorsSentence"])
		assert.Equal(t, 3, bind["remainingNewAdmins"])
		assert.Equal(t, 2, bind["nextNewAdminsPage"])
		entries, ok := bind["newAdmins"].([]NewAdminEntry)
		require.True(t, ok)
		require.Len(t, entries, 10)
		assert.Equal(t, "user001@example.com", entries[0].Primary)
		assert.Equal(t, "user010@example.com", entries[9].Primary)
		assert.Equal(t, "/admin/roles/7/permissions/confirm?draft="+draftID, bind["confirmLink"])
		p, ok := bind["newAdminsPaginator"].(*pagination.Paginator)
		require.True(t, ok)
		assert.False(t, p.HasPrevious)
		assert.True(t, p.HasNext)
		assert.Equal(t, 2, p.Next)
	})

	t.Run("page 2 names remaining 2 users and 1 client", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_permissions_confirm.html").Once()

		sessStore := sessionstoremocks.NewStore(t)
		sessStore.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()

		req := handlertest.Request(http.MethodGet, "/admin/roles/7/permissions/confirm?draft="+draftID+"&page=2",
			jwtWithScope("openid authserver:manage"),
			handlertest.WithPathValue("roleId", "7"),
		)
		HandlePermissionsConfirmGet(httpHelper, sessStore, apiClient, "https://console.example.com").ServeHTTP(httptest.NewRecorder(), req)

		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, 0, bind["remainingNewAdmins"])
		entries, ok := bind["newAdmins"].([]NewAdminEntry)
		require.True(t, ok)
		require.Len(t, entries, 3)
		assert.Equal(t, "user201@example.com", entries[0].Primary)
		assert.Equal(t, "user202@example.com", entries[1].Primary)
		assert.Equal(t, "client", entries[2].Kind)
		assert.Equal(t, "new-admin-cli", entries[2].Primary)
		assert.Equal(t, "Orders bot", entries[2].Description)
	})
}

// The reach is paged by the larger of the two totals: a role reaching one user and 201 clients is
// read to page 2, and the one client there that is not yet an administrator is named.
func TestHandlePermissionsConfirmGet_AddingAdminPermissionReadsClientPagesPastTheUsers(t *testing.T) {
	role, resources, permsByRes := testRolePermissionsFixtures()

	page1Clients := make([]api.RoleReachClientResponse, 200)
	for i := range page1Clients {
		page1Clients[i] = api.RoleReachClientResponse{
			ClientResponse:  api.ClientResponse{ID: int64(i + 1), ClientIdentifier: fmt.Sprintf("admin-cli-%03d", i+1)},
			IsAdministrator: true,
		}
	}
	apiClient := &rolePermissionsFakeAPI{
		role:            role,
		rolePerms:       []api.PermissionResponse{permsByRes[2][0]},
		resources:       resources,
		permsByResource: permsByRes,
		reachFunc: func(_ int, page, size int) (*api.GetRoleReachResponse, error) {
			if page == 1 {
				return &api.GetRoleReachResponse{
					Users: []api.RoleReachUserResponse{{
						UserResponse:    api.UserResponse{ID: 1, Email: "admin@example.com"},
						IsAdministrator: true,
					}},
					UserTotal:   1,
					Clients:     page1Clients,
					ClientTotal: 201,
					Page:        1,
					Size:        size,
					Fingerprint: "fp-clients",
				}, nil
			}
			return &api.GetRoleReachResponse{
				UserTotal: 1,
				Clients: []api.RoleReachClientResponse{{
					ClientResponse:  api.ClientResponse{ID: 201, ClientIdentifier: "late-cli"},
					IsAdministrator: false,
				}},
				ClientTotal: 201,
				Page:        2,
				Size:        size,
				Fingerprint: "fp-clients",
			}, nil
		},
	}

	sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
	draftID := postDraftHelper(t, sess, 7, PermissionsPostInput{
		PermissionIDs:         []int64{201, 102}, // adding authserver:admin-read (administrative)
		ExpectedPermissionIDs: []int64{201},
	})

	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_permissions_confirm.html").Once()

	sessStore := sessionstoremocks.NewStore(t)
	sessStore.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()

	req := handlertest.Request(http.MethodGet, "/admin/roles/7/permissions/confirm?draft="+draftID,
		jwtWithScope("openid authserver:manage"),
		handlertest.WithPathValue("roleId", "7"),
	)
	HandlePermissionsConfirmGet(httpHelper, sessStore, apiClient, "https://console.example.com").ServeHTTP(httptest.NewRecorder(), req)

	require.Equal(t, []reachCall{
		{RoleID: 7, Page: 1, Size: 200},
		{RoleID: 7, Page: 2, Size: 200},
	}, apiClient.reachCalls)
	bind := handlertest.Bind(t, httpHelper)
	assert.Equal(t, "This 1 client will become an administrator.", bind["newAdministratorsSentence"])
	entries, ok := bind["newAdmins"].([]NewAdminEntry)
	require.True(t, ok)
	require.Len(t, entries, 1)
	assert.Equal(t, "client", entries[0].Kind)
	assert.Equal(t, "late-cli", entries[0].Primary)
}

func TestHandlePermissionsConfirmGet_AddingAdminPermissionWithZeroHoldersStillReadsReachForFingerprint(t *testing.T) {
	role, resources, permsByRes := testRolePermissionsFixtures()
	role.UserCount, role.GroupCount, role.ClientCount = 0, 0, 0
	apiClient := &rolePermissionsFakeAPI{
		role:            role,
		rolePerms:       nil,
		resources:       resources,
		permsByResource: permsByRes,
		reachFunc: func(_ int, page, size int) (*api.GetRoleReachResponse, error) {
			return &api.GetRoleReachResponse{
				UserTotal:   0,
				ClientTotal: 0,
				Page:        page,
				Size:        size,
				Fingerprint: "fp-zero",
			}, nil
		},
	}

	sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
	draftID := postDraftHelper(t, sess, 7, PermissionsPostInput{
		PermissionIDs:         []int64{101}, // authserver:manage
		ExpectedPermissionIDs: []int64{},
	})

	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_permissions_confirm.html").Once()

	sessStore := sessionstoremocks.NewStore(t)
	sessStore.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()

	req := handlertest.Request(http.MethodGet, "/admin/roles/7/permissions/confirm?draft="+draftID,
		jwtWithScope("openid authserver:manage"),
		handlertest.WithPathValue("roleId", "7"),
	)
	HandlePermissionsConfirmGet(httpHelper, sessStore, apiClient, "https://console.example.com").ServeHTTP(httptest.NewRecorder(), req)

	require.Len(t, apiClient.reachCalls, 1)
	bind := handlertest.Bind(t, httpHelper)
	assert.Equal(t, true, bind["addsAdministrativePermission"])
	assert.Equal(t, "fp-zero", bind["reachFingerprint"])
	assert.Equal(t, "No users or clients will become administrators.", bind["newAdministratorsSentence"])
	assert.Empty(t, bind["newAdmins"])
}

func TestHandlePermissionsConfirmGet_FingerprintMismatchBetweenReachPagesRetriesFromPageOne(t *testing.T) {
	role, resources, permsByRes := testRolePermissionsFixtures()
	apiClient := &rolePermissionsFakeAPI{
		role:            role,
		rolePerms:       nil,
		resources:       resources,
		permsByResource: permsByRes,
		reachFunc: func(call int, page, size int) (*api.GetRoleReachResponse, error) {
			switch call {
			case 1:
				// Attempt 1, page 1: fp-old
				return &api.GetRoleReachResponse{
					Users:       []api.RoleReachUserResponse{{UserResponse: api.UserResponse{ID: 1, Email: "old@example.com"}}},
					UserTotal:   201,
					Page:        1,
					Size:        size,
					Fingerprint: "fp-old",
				}, nil
			case 2:
				// Attempt 1, page 2: fingerprint changed mid-read to fp-new!
				return &api.GetRoleReachResponse{
					Users:       []api.RoleReachUserResponse{{UserResponse: api.UserResponse{ID: 201, Email: "late@example.com"}}},
					UserTotal:   201,
					Page:        2,
					Size:        size,
					Fingerprint: "fp-new",
				}, nil
			case 3:
				// Attempt 2, page 1: fp-new
				return &api.GetRoleReachResponse{
					Users:       []api.RoleReachUserResponse{{UserResponse: api.UserResponse{ID: 2, Email: "fresh1@example.com"}}},
					UserTotal:   201,
					Page:        1,
					Size:        size,
					Fingerprint: "fp-new",
				}, nil
			default:
				// Attempt 2, page 2: fp-new (matches!)
				return &api.GetRoleReachResponse{
					Users:       []api.RoleReachUserResponse{{UserResponse: api.UserResponse{ID: 202, Email: "fresh2@example.com"}}},
					UserTotal:   201,
					Page:        2,
					Size:        size,
					Fingerprint: "fp-new",
				}, nil
			}
		},
	}

	sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
	draftID := postDraftHelper(t, sess, 7, PermissionsPostInput{
		PermissionIDs:         []int64{101},
		ExpectedPermissionIDs: []int64{},
	})

	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_permissions_confirm.html").Once()

	sessStore := sessionstoremocks.NewStore(t)
	sessStore.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()

	req := handlertest.Request(http.MethodGet, "/admin/roles/7/permissions/confirm?draft="+draftID,
		jwtWithScope("openid authserver:manage"),
		handlertest.WithPathValue("roleId", "7"),
	)
	HandlePermissionsConfirmGet(httpHelper, sessStore, apiClient, "https://console.example.com").ServeHTTP(httptest.NewRecorder(), req)

	require.Equal(t, []reachCall{
		{RoleID: 7, Page: 1, Size: 200},
		{RoleID: 7, Page: 2, Size: 200},
		{RoleID: 7, Page: 1, Size: 200},
		{RoleID: 7, Page: 2, Size: 200},
	}, apiClient.reachCalls)

	bind := handlertest.Bind(t, httpHelper)
	assert.Equal(t, "fp-new", bind["reachFingerprint"])
	entries, ok := bind["newAdmins"].([]NewAdminEntry)
	require.True(t, ok)
	require.Len(t, entries, 2)
	assert.Equal(t, "fresh1@example.com", entries[0].Primary)
	assert.Equal(t, "fresh2@example.com", entries[1].Primary)
}

func TestHandlePermissionsConfirmGet_UnknownExpiredWrongSessionOrWrongRoleDraftReturnsToTab(t *testing.T) {
	sessA := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
	draftID := postDraftHelper(t, sessA, 7, PermissionsPostInput{
		PermissionIDs:         []int64{202},
		ExpectedPermissionIDs: []int64{201},
	})

	expiredSess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
	require.NoError(t, saveRolePermissionsDrafts(expiredSess, []rolePermissionsDraft{{
		ID:                    "expired-id",
		RoleID:                7,
		PermissionIDs:         []int64{202},
		ExpectedPermissionIDs: []int64{201},
		ExpiresAt:             time.Now().Add(-time.Minute).Unix(),
	}}))

	cases := []struct {
		name    string
		roleID  string
		draftID string
		sess    *sessionstore.Session
	}{
		{"unknown draft id", "7", "no-such-draft", sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)},
		{"draft from another session", "7", draftID, sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)},
		{"expired draft", "7", "expired-id", expiredSess},
		{"draft belonging to another role", "8", draftID, sessA},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)

			sessStore := sessionstoremocks.NewStore(t)
			sessStore.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(tc.sess, nil).Once()
			sessStore.On("Save", mock.Anything, mock.Anything, tc.sess).Return(nil).Once()

			req := handlertest.Request(http.MethodGet, "/admin/roles/"+tc.roleID+"/permissions/confirm?draft="+tc.draftID,
				jwtWithScope("openid authserver:manage"),
				handlertest.WithPathValue("roleId", tc.roleID),
			)
			rec := httptest.NewRecorder()
			HandlePermissionsConfirmGet(httpHelper, sessStore, &rolePermissionsFakeAPI{}, "https://console.example.com").ServeHTTP(rec, req)

			assert.Equal(t, http.StatusFound, rec.Code)
			wantPath := "/admin/roles/" + tc.roleID + "/permissions"
			assert.Equal(t, "https://console.example.com"+wantPath, rec.Header().Get("Location"))
			val, ok := tc.sess.TakeFlash(wantPath, "draftExpired")
			assert.True(t, ok, "draftExpired flash must be set on the Permissions tab path")
			assert.Equal(t, "true", val)
			if tc.name == "expired draft" {
				assert.NotContains(t, tc.sess.Values, sessionkeys.RolePermissionsDrafts,
					"pruning the last expired draft removes the session key")
			}
		})
	}
}

func parseConfirmRedirectDraftID(t *testing.T, location, wantBase string, roleID int64, wantPage string) string {
	t.Helper()
	require.NotEmpty(t, location, "expected redirect Location header")
	parsed, err := url.Parse(location)
	require.NoError(t, err)
	wantBaseURL, err := url.Parse(wantBase)
	require.NoError(t, err)
	assert.Equal(t, wantBaseURL.Scheme, parsed.Scheme)
	assert.Equal(t, wantBaseURL.Host, parsed.Host)
	assert.Equal(t, fmt.Sprintf("/admin/roles/%d/permissions/confirm", roleID), parsed.Path)
	q := parsed.Query()
	draftID := q.Get("draft")
	require.NotEmpty(t, draftID)
	if wantPage == "" {
		assert.Equal(t, []string{"draft"}, sortedQueryKeys(q), "redirect URL must carry only the draft identifier")
	} else {
		assert.ElementsMatch(t, []string{"draft", "page"}, sortedQueryKeys(q))
		assert.Equal(t, wantPage, q.Get("page"))
	}
	return draftID
}

func TestHandlePermissionsConfirmGet_DeletedChosenPermissionRedrawsWithoutItSayingItIsGone(t *testing.T) {
	t.Run("redirects to revised draft id, shows missing permission once, and reloads cleanly", func(t *testing.T) {
		role, resources, permsByRes := testRolePermissionsFixtures()
		// Permission 999 was deleted meanwhile (absent from permsByRes and rolePerms).
		apiClient := &rolePermissionsFakeAPI{
			role:            role,
			rolePerms:       []api.PermissionResponse{permsByRes[2][0]}, // orders-api:read
			resources:       resources,
			permsByResource: permsByRes,
		}

		sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
		draftID := postDraftHelper(t, sess, 7, PermissionsPostInput{
			PermissionIDs:         []int64{201, 202, 999},
			ExpectedPermissionIDs: []int64{201},
			PermissionScopes:      map[string]string{"201": "orders-api:read", "202": "orders-api:write", "999": "orders-api:gone"},
		})

		// First GET detects deleted permission 999 -> replaces draft and redirects to new draft ID.
		httpHelper1 := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper1)
		sessStore1 := sessionstoremocks.NewStore(t)
		sessStore1.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()
		sessStore1.On("Save", mock.Anything, mock.Anything, sess).Return(nil).Once()

		req1 := handlertest.Request(http.MethodGet, "/admin/roles/7/permissions/confirm?draft="+draftID,
			jwtWithScope("openid authserver:manage"),
			handlertest.WithPathValue("roleId", "7"),
		)
		rec1 := httptest.NewRecorder()
		HandlePermissionsConfirmGet(httpHelper1, sessStore1, apiClient, "https://console.example.com").ServeHTTP(rec1, req1)

		assert.Equal(t, http.StatusFound, rec1.Code)
		revisedDraftID := parseConfirmRedirectDraftID(t, rec1.Header().Get("Location"), "https://console.example.com", 7, "")
		assert.NotEqual(t, draftID, revisedDraftID)

		// Following the redirect renders the revised draft and names the deleted permission.
		httpHelper2 := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper2)
		handlertest.ExpectRender(httpHelper2, "/layouts/menu_layout.html", "/admin_roles_permissions_confirm.html").Once()
		sessStore2 := sessionstoremocks.NewStore(t)
		sessStore2.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()
		sessStore2.On("Save", mock.Anything, mock.Anything, sess).Return(nil).Once()

		req2 := handlertest.Request(http.MethodGet, "/admin/roles/7/permissions/confirm?draft="+revisedDraftID,
			jwtWithScope("openid authserver:manage"),
			handlertest.WithPathValue("roleId", "7"),
		)
		rec2 := httptest.NewRecorder()
		HandlePermissionsConfirmGet(httpHelper2, sessStore2, apiClient, "https://console.example.com").ServeHTTP(rec2, req2)

		assert.Equal(t, http.StatusOK, rec2.Code)
		bind2 := handlertest.Bind(t, httpHelper2)
		assert.Equal(t, revisedDraftID, bind2["draftId"])
		assert.Contains(t, bind2["error"], "orders-api:gone")
		assert.Equal(t, []GrantedPermission{{ID: 202, Scope: "orders-api:write"}}, bind2["addedPermissions"])
		assert.Empty(t, bind2["removedPermissions"])

		// Reloading the resulting GET URL stays on the revised confirmation (no expiry redirect).
		httpHelper3 := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper3)
		handlertest.ExpectRender(httpHelper3, "/layouts/menu_layout.html", "/admin_roles_permissions_confirm.html").Once()
		sessStore3 := sessionstoremocks.NewStore(t)
		sessStore3.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()

		req3 := handlertest.Request(http.MethodGet, "/admin/roles/7/permissions/confirm?draft="+revisedDraftID,
			jwtWithScope("openid authserver:manage"),
			handlertest.WithPathValue("roleId", "7"),
		)
		rec3 := httptest.NewRecorder()
		HandlePermissionsConfirmGet(httpHelper3, sessStore3, apiClient, "https://console.example.com").ServeHTTP(rec3, req3)

		assert.Equal(t, http.StatusOK, rec3.Code)
		bind3 := handlertest.Bind(t, httpHelper3)
		assert.Equal(t, revisedDraftID, bind3["draftId"])
		assert.Empty(t, bind3["error"])
		assert.Equal(t, []GrantedPermission{{ID: 202, Scope: "orders-api:write"}}, bind3["addedPermissions"])
		assert.Empty(t, bind3["removedPermissions"])
	})

	t.Run("preserves selected page across missing-permission redirect and reload", func(t *testing.T) {
		role, resources, permsByRes := testRolePermissionsFixtures()
		users := make([]api.RoleReachUserResponse, 12)
		for i := range users {
			users[i] = api.RoleReachUserResponse{
				UserResponse: api.UserResponse{ID: int64(i + 1), Email: fmt.Sprintf("u%02d@example.com", i+1)},
			}
		}
		apiClient := &rolePermissionsFakeAPI{
			role:            role,
			rolePerms:       []api.PermissionResponse{permsByRes[2][0]},
			resources:       resources,
			permsByResource: permsByRes,
			reachFunc: func(_ int, page, size int) (*api.GetRoleReachResponse, error) {
				return &api.GetRoleReachResponse{
					Users:       users,
					UserTotal:   len(users),
					Page:        page,
					Size:        size,
					Fingerprint: "fp-page2",
				}, nil
			},
		}

		sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
		draftID := postDraftHelper(t, sess, 7, PermissionsPostInput{
			PermissionIDs:         []int64{201, 102, 999}, // adding admin perm 102 + missing perm 999
			ExpectedPermissionIDs: []int64{201},
			PermissionScopes:      map[string]string{"201": "orders-api:read", "102": "authserver:admin-read", "999": "orders-api:gone"},
		})

		httpHelper1 := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper1)
		sessStore1 := sessionstoremocks.NewStore(t)
		sessStore1.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()
		sessStore1.On("Save", mock.Anything, mock.Anything, sess).Return(nil).Once()

		req1 := handlertest.Request(http.MethodGet, "/admin/roles/7/permissions/confirm?draft="+draftID+"&page=2",
			jwtWithScope("openid authserver:manage"),
			handlertest.WithPathValue("roleId", "7"),
		)
		rec1 := httptest.NewRecorder()
		HandlePermissionsConfirmGet(httpHelper1, sessStore1, apiClient, "https://console.example.com").ServeHTTP(rec1, req1)

		assert.Equal(t, http.StatusFound, rec1.Code)
		revisedDraftID := parseConfirmRedirectDraftID(t, rec1.Header().Get("Location"), "https://console.example.com", 7, "2")

		// Follow redirect to page 2: shows notice and page 2 entries (u11, u12).
		httpHelper2 := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper2)
		handlertest.ExpectRender(httpHelper2, "/layouts/menu_layout.html", "/admin_roles_permissions_confirm.html").Once()
		sessStore2 := sessionstoremocks.NewStore(t)
		sessStore2.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()
		sessStore2.On("Save", mock.Anything, mock.Anything, sess).Return(nil).Once()

		req2 := handlertest.Request(http.MethodGet, "/admin/roles/7/permissions/confirm?draft="+revisedDraftID+"&page=2",
			jwtWithScope("openid authserver:manage"),
			handlertest.WithPathValue("roleId", "7"),
		)
		HandlePermissionsConfirmGet(httpHelper2, sessStore2, apiClient, "https://console.example.com").ServeHTTP(httptest.NewRecorder(), req2)

		bind2 := handlertest.Bind(t, httpHelper2)
		assert.Contains(t, bind2["error"], "orders-api:gone")
		entries, ok := bind2["newAdmins"].([]NewAdminEntry)
		require.True(t, ok)
		require.Len(t, entries, 2)
		assert.Equal(t, "u11@example.com", entries[0].Primary)
		assert.Equal(t, "u12@example.com", entries[1].Primary)

		// Reloading page 2 stays on page 2 with no expiry redirect.
		httpHelper3 := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper3)
		handlertest.ExpectRender(httpHelper3, "/layouts/menu_layout.html", "/admin_roles_permissions_confirm.html").Once()
		sessStore3 := sessionstoremocks.NewStore(t)
		sessStore3.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()

		req3 := handlertest.Request(http.MethodGet, "/admin/roles/7/permissions/confirm?draft="+revisedDraftID+"&page=2",
			jwtWithScope("openid authserver:manage"),
			handlertest.WithPathValue("roleId", "7"),
		)
		HandlePermissionsConfirmGet(httpHelper3, sessStore3, apiClient, "https://console.example.com").ServeHTTP(httptest.NewRecorder(), req3)

		bind3 := handlertest.Bind(t, httpHelper3)
		assert.Empty(t, bind3["error"])
		entries3, ok := bind3["newAdmins"].([]NewAdminEntry)
		require.True(t, ok)
		require.Len(t, entries3, 2)
		assert.Equal(t, "u11@example.com", entries3[0].Primary)
	})
}

func TestHandlePermissionsConfirmGet_GoneRoleShowsNotFound(t *testing.T) {
	sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
	draftID := postDraftHelper(t, sess, 7, PermissionsPostInput{
		PermissionIDs:         []int64{202},
		ExpectedPermissionIDs: []int64{201},
	})

	apiClient := &rolePermissionsFakeAPI{
		getPermsErr: &apiclient.APIError{Code: "NOT_FOUND", Message: "Role not found", StatusCode: http.StatusNotFound},
	}

	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	httpHelper.On("NotFound", mock.Anything, mock.Anything).Return().Once()

	sessStore := sessionstoremocks.NewStore(t)
	sessStore.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()

	req := handlertest.Request(http.MethodGet, "/admin/roles/7/permissions/confirm?draft="+draftID,
		jwtWithScope("openid authserver:manage"),
		handlertest.WithPathValue("roleId", "7"),
	)
	HandlePermissionsConfirmGet(httpHelper, sessStore, apiClient, "https://console.example.com").ServeHTTP(httptest.NewRecorder(), req)
}

// ---- Confirmation POST ----

func TestHandlePermissionsConfirmPost_SendsExpectedSetCountsAndFingerprintAndClearsDraft(t *testing.T) {
	sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
	draftID := postDraftHelper(t, sess, 7, PermissionsPostInput{
		PermissionIDs:         []int64{201, 101},
		ExpectedPermissionIDs: []int64{201},
	})

	apiClient := &rolePermissionsFakeAPI{}
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)

	sessStore := sessionstoremocks.NewStore(t)
	sessStore.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()
	sessStore.On("Save", mock.Anything, mock.Anything, sess).Return(nil).Once()

	req := handlertest.Request(http.MethodPost, "/admin/roles/7/permissions/confirm",
		jwtWithScope("openid authserver:manage"),
		handlertest.WithPathValue("roleId", "7"),
		handlertest.WithForm(url.Values{
			"draft":                    {draftID},
			"expectedUserCount":        {"2"},
			"expectedGroupCount":       {"1"},
			"expectedClientCount":      {"3"},
			"expectedReachFingerprint": {"fp-shown"},
		}),
	)
	rec := httptest.NewRecorder()
	HandlePermissionsConfirmPost(httpHelper, sessStore, apiClient, nil, "https://console.example.com").ServeHTTP(rec, req)

	require.Len(t, apiClient.updateCalls, 1)
	got := apiClient.updateCalls[0]
	assert.Equal(t, int64(7), got.RoleID)
	assert.Equal(t, []int64{201, 101}, got.Req.PermissionIDs)
	assert.Equal(t, []int64{201}, got.Req.ExpectedPermissionIDs)
	require.NotNil(t, got.Req.ExpectedUserCount)
	assert.Equal(t, 2, *got.Req.ExpectedUserCount)
	require.NotNil(t, got.Req.ExpectedGroupCount)
	assert.Equal(t, 1, *got.Req.ExpectedGroupCount)
	require.NotNil(t, got.Req.ExpectedClientCount)
	assert.Equal(t, 3, *got.Req.ExpectedClientCount)
	assert.Equal(t, "fp-shown", got.Req.ExpectedReachFingerprint)

	assert.Equal(t, http.StatusFound, rec.Code)
	assert.Equal(t, "https://console.example.com/admin/roles/7/permissions", rec.Header().Get("Location"))
	val, ok := sess.TakeFlash("/admin/roles/7/permissions", "savedSuccessfully")
	assert.True(t, ok)
	assert.Equal(t, "true", val)

	// Draft must be removed after a successful save.
	raw, _ := sess.Values[sessionkeys.RolePermissionsDrafts].(string)
	if raw != "" {
		var remaining []storedRolePermissionsDraft
		require.NoError(t, json.Unmarshal([]byte(raw), &remaining))
		assert.Empty(t, remaining)
	}
}

func TestHandlePermissionsConfirmPost_RoleHoldersChangedRedrawsWithIssueSentenceAndAnswerCountsAndSecondConfirmSendsThem(t *testing.T) {
	role, resources, permsByRes := testRolePermissionsFixtures()
	// Give GetRolePermissions different counts (9, 9, 9) to prove the redraw uses the answer's
	// counts (1, 2, 0), including explicit zero.
	role.UserCount, role.GroupCount, role.ClientCount = 9, 9, 9

	apiClient := &rolePermissionsFakeAPI{
		role:            role,
		rolePerms:       []api.PermissionResponse{permsByRes[2][0]},
		resources:       resources,
		permsByResource: permsByRes,
		reachFunc: func(_ int, page, size int) (*api.GetRoleReachResponse, error) {
			return &api.GetRoleReachResponse{
				Users:       []api.RoleReachUserResponse{{UserResponse: api.UserResponse{ID: 1, Email: "ana@example.com"}}},
				UserTotal:   1,
				Page:        page,
				Size:        size,
				Fingerprint: "fp-after-holders-changed",
			}, nil
		},
		updateErrs: []error{
			&apiclient.APIError{
				Code:        "ROLE_HOLDERS_CHANGED",
				Message:     "Who holds this role changed.",
				StatusCode:  http.StatusConflict,
				UserCount:   intPtr(1),
				GroupCount:  intPtr(2),
				ClientCount: intPtr(0),
			},
			nil,
		},
	}

	sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
	draftID := postDraftHelper(t, sess, 7, PermissionsPostInput{
		PermissionIDs:         []int64{201, 101}, // adding authserver:manage
		ExpectedPermissionIDs: []int64{201},
	})

	// First Confirm -> ROLE_HOLDERS_CHANGED (1, 2, 0).
	httpHelper1 := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper1)
	handlertest.ExpectRender(httpHelper1, "/layouts/menu_layout.html", "/admin_roles_permissions_confirm.html").Once()

	sessStore1 := sessionstoremocks.NewStore(t)
	sessStore1.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()

	req1 := handlertest.Request(http.MethodPost, "/admin/roles/7/permissions/confirm",
		jwtWithScope("openid authserver:manage"),
		handlertest.WithPathValue("roleId", "7"),
		handlertest.WithForm(url.Values{
			"draft":                    {draftID},
			"expectedUserCount":        {"0"},
			"expectedGroupCount":       {"0"},
			"expectedClientCount":      {"0"},
			"expectedReachFingerprint": {"fp-initial"},
		}),
	)
	rec1 := httptest.NewRecorder()
	HandlePermissionsConfirmPost(httpHelper1, sessStore1, apiClient, nil, "https://console.example.com").ServeHTTP(rec1, req1)

	assert.Empty(t, rec1.Header().Get("Location"))
	bind1 := handlertest.Bind(t, httpHelper1)
	assert.Equal(t, "This role changed while you were editing. It is now held by 1 user, 2 groups and 0 clients. Check and save again.", bind1["error"])
	assert.Equal(t, 1, bind1["userCount"])
	assert.Equal(t, 2, bind1["groupCount"])
	assert.Equal(t, 0, bind1["clientCount"])
	assert.Equal(t, "fp-after-holders-changed", bind1["reachFingerprint"])
	assert.Equal(t, []GrantedPermission{{ID: 101, Scope: "authserver:manage"}}, bind1["addedPermissions"])

	// Second Confirm -> sends (1, 2, 0) and the fingerprint now shown -> succeeds.
	httpHelper2 := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper2)
	sessStore2 := sessionstoremocks.NewStore(t)
	sessStore2.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()
	sessStore2.On("Save", mock.Anything, mock.Anything, sess).Return(nil).Once()

	req2 := handlertest.Request(http.MethodPost, "/admin/roles/7/permissions/confirm",
		jwtWithScope("openid authserver:manage"),
		handlertest.WithPathValue("roleId", "7"),
		handlertest.WithForm(url.Values{
			"draft":                    {draftID},
			"expectedUserCount":        {fmt.Sprintf("%d", bind1["userCount"])},
			"expectedGroupCount":       {fmt.Sprintf("%d", bind1["groupCount"])},
			"expectedClientCount":      {fmt.Sprintf("%d", bind1["clientCount"])},
			"expectedReachFingerprint": {bind1["reachFingerprint"].(string)},
		}),
	)
	rec2 := httptest.NewRecorder()
	HandlePermissionsConfirmPost(httpHelper2, sessStore2, apiClient, nil, "https://console.example.com").ServeHTTP(rec2, req2)

	require.Len(t, apiClient.updateCalls, 2)
	second := apiClient.updateCalls[1].Req
	assert.Equal(t, 1, *second.ExpectedUserCount)
	assert.Equal(t, 2, *second.ExpectedGroupCount)
	assert.Equal(t, 0, *second.ExpectedClientCount)
	assert.Equal(t, "fp-after-holders-changed", second.ExpectedReachFingerprint)
	assert.Equal(t, http.StatusFound, rec2.Code)
}

func TestHandlePermissionsConfirmPost_RoleReachChangedRedrawsWithNewListAndFingerprint(t *testing.T) {
	role, resources, permsByRes := testRolePermissionsFixtures()
	const reachChangedSentence = "Who this role reaches changed after it was loaded. Nothing was saved: review who it reaches and try again."

	apiClient := &rolePermissionsFakeAPI{
		role:            role,
		rolePerms:       []api.PermissionResponse{permsByRes[2][0]},
		resources:       resources,
		permsByResource: permsByRes,
		reachFunc: func(_ int, page, size int) (*api.GetRoleReachResponse, error) {
			return &api.GetRoleReachResponse{
				Users: []api.RoleReachUserResponse{
					{UserResponse: api.UserResponse{ID: 1, Email: "ana@example.com"}, IsAdministrator: false},
					{UserResponse: api.UserResponse{ID: 2, Email: "bruno@example.com"}, IsAdministrator: false},
				},
				UserTotal:   2,
				Page:        page,
				Size:        size,
				Fingerprint: "fp-updated-reach",
			}, nil
		},
		updateErrs: []error{
			&apiclient.APIError{Code: "ROLE_REACH_CHANGED", Message: reachChangedSentence, StatusCode: http.StatusConflict},
		},
	}

	sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
	draftID := postDraftHelper(t, sess, 7, PermissionsPostInput{
		PermissionIDs:         []int64{201, 101},
		ExpectedPermissionIDs: []int64{201},
	})

	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_permissions_confirm.html").Once()

	sessStore := sessionstoremocks.NewStore(t)
	sessStore.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()

	req := handlertest.Request(http.MethodPost, "/admin/roles/7/permissions/confirm",
		jwtWithScope("openid authserver:manage"),
		handlertest.WithPathValue("roleId", "7"),
		handlertest.WithForm(url.Values{
			"draft":                    {draftID},
			"expectedUserCount":        {"2"},
			"expectedGroupCount":       {"1"},
			"expectedClientCount":      {"3"},
			"expectedReachFingerprint": {"fp-stale"},
		}),
	)
	HandlePermissionsConfirmPost(httpHelper, sessStore, apiClient, nil, "https://console.example.com").ServeHTTP(httptest.NewRecorder(), req)

	bind := handlertest.Bind(t, httpHelper)
	assert.Equal(t, reachChangedSentence, bind["error"])
	assert.Equal(t, "fp-updated-reach", bind["reachFingerprint"])
	assert.Equal(t, "These 2 users will become administrators.", bind["newAdministratorsSentence"])
	entries, ok := bind["newAdmins"].([]NewAdminEntry)
	require.True(t, ok)
	require.Len(t, entries, 2)
	assert.Equal(t, "bruno@example.com", entries[1].Primary)
}

func TestHandlePermissionsConfirmPost_ConcurrentUpdateAndLastAdministratorAreShown(t *testing.T) {
	role, resources, permsByRes := testRolePermissionsFixtures()

	cases := []struct {
		name    string
		code    string
		message string
	}{
		{"CONCURRENT_UPDATE", "CONCURRENT_UPDATE", "The list was changed by another save after it was loaded. Nothing was saved: reload it and make the change again."},
		{"LAST_ADMINISTRATOR", "LAST_ADMINISTRATOR", "This change would leave no enabled user holding authserver:manage. Grant it to another user first."},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			apiClient := &rolePermissionsFakeAPI{
				role:            role,
				rolePerms:       []api.PermissionResponse{permsByRes[1][0]}, // authserver:manage
				resources:       resources,
				permsByResource: permsByRes,
				updateErrs: []error{
					&apiclient.APIError{Code: tc.code, Message: tc.message, StatusCode: http.StatusConflict},
				},
			}

			sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
			draftID := postDraftHelper(t, sess, 7, PermissionsPostInput{
				PermissionIDs:         []int64{},
				ExpectedPermissionIDs: []int64{101},
			})

			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_permissions_confirm.html").Once()

			sessStore := sessionstoremocks.NewStore(t)
			sessStore.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()

			req := handlertest.Request(http.MethodPost, "/admin/roles/7/permissions/confirm",
				jwtWithScope("openid authserver:manage"),
				handlertest.WithPathValue("roleId", "7"),
				handlertest.WithForm(url.Values{
					"draft":                    {draftID},
					"expectedUserCount":        {"2"},
					"expectedGroupCount":       {"1"},
					"expectedClientCount":      {"3"},
					"expectedReachFingerprint": {""},
				}),
			)
			HandlePermissionsConfirmPost(httpHelper, sessStore, apiClient, nil, "https://console.example.com").ServeHTTP(httptest.NewRecorder(), req)

			bind := handlertest.Bind(t, httpHelper)
			assert.Equal(t, tc.message, bind["error"])
			assert.Equal(t, []GrantedPermission{{ID: 101, Scope: "authserver:manage"}}, bind["removedPermissions"])
		})
	}
}

func TestHandlePermissionsConfirmPost_DeletedChosenPermissionRedrawsFromFreshReadsAndSecondConfirmSucceeds(t *testing.T) {
	role, resources, permsByRes := testRolePermissionsFixtures()
	// Role currently holds orders-api:read (201). Draft wanted [201, 202, 999], where 999 was deleted meanwhile.
	apiClient := &rolePermissionsFakeAPI{
		role:            role,
		rolePerms:       []api.PermissionResponse{permsByRes[2][0]},
		resources:       resources,
		permsByResource: permsByRes,
		updateErrs: []error{
			&apiclient.APIError{Code: "NOT_FOUND", Message: "Permission not found", StatusCode: http.StatusNotFound},
			nil,
		},
	}

	sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
	draftID := postDraftHelper(t, sess, 7, PermissionsPostInput{
		PermissionIDs:         []int64{201, 202, 999},
		ExpectedPermissionIDs: []int64{201},
		PermissionScopes:      map[string]string{"201": "orders-api:read", "202": "orders-api:write", "999": "orders-api:gone"},
	})

	// First Confirm gets 404 -> sees role exists, permission 999 is gone -> replaces draft and redirects to GET with new draft ID.
	httpHelper1 := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper1)

	sessStore1 := sessionstoremocks.NewStore(t)
	sessStore1.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()
	sessStore1.On("Save", mock.Anything, mock.Anything, sess).Return(nil).Once()

	req1 := handlertest.Request(http.MethodPost, "/admin/roles/7/permissions/confirm",
		jwtWithScope("openid authserver:manage"),
		handlertest.WithPathValue("roleId", "7"),
		handlertest.WithForm(url.Values{
			"draft":                    {draftID},
			"expectedUserCount":        {"2"},
			"expectedGroupCount":       {"1"},
			"expectedClientCount":      {"3"},
			"expectedReachFingerprint": {""},
		}),
	)
	rec1 := httptest.NewRecorder()
	HandlePermissionsConfirmPost(httpHelper1, sessStore1, apiClient, nil, "https://console.example.com").ServeHTTP(rec1, req1)

	assert.Equal(t, http.StatusFound, rec1.Code)
	revisedDraftID := parseConfirmRedirectDraftID(t, rec1.Header().Get("Location"), "https://console.example.com", 7, "")
	assert.NotEqual(t, draftID, revisedDraftID)

	// Following the redirect renders the revised confirmation naming the deleted permission.
	httpHelperGet1 := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelperGet1)
	handlertest.ExpectRender(httpHelperGet1, "/layouts/menu_layout.html", "/admin_roles_permissions_confirm.html").Once()
	sessStoreGet1 := sessionstoremocks.NewStore(t)
	sessStoreGet1.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()
	sessStoreGet1.On("Save", mock.Anything, mock.Anything, sess).Return(nil).Once()

	reqGet1 := handlertest.Request(http.MethodGet, "/admin/roles/7/permissions/confirm?draft="+revisedDraftID,
		jwtWithScope("openid authserver:manage"),
		handlertest.WithPathValue("roleId", "7"),
	)
	HandlePermissionsConfirmGet(httpHelperGet1, sessStoreGet1, apiClient, "https://console.example.com").ServeHTTP(httptest.NewRecorder(), reqGet1)
	bindGet1 := handlertest.Bind(t, httpHelperGet1)
	assert.Contains(t, bindGet1["error"], "orders-api:gone")
	assert.Equal(t, []GrantedPermission{{ID: 202, Scope: "orders-api:write"}}, bindGet1["addedPermissions"])
	assert.Equal(t, revisedDraftID, bindGet1["draftId"])

	// Reloading the redirected GET URL still renders the revised confirmation cleanly.
	httpHelperGet2 := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelperGet2)
	handlertest.ExpectRender(httpHelperGet2, "/layouts/menu_layout.html", "/admin_roles_permissions_confirm.html").Once()
	sessStoreGet2 := sessionstoremocks.NewStore(t)
	sessStoreGet2.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()

	reqGet2 := handlertest.Request(http.MethodGet, "/admin/roles/7/permissions/confirm?draft="+revisedDraftID,
		jwtWithScope("openid authserver:manage"),
		handlertest.WithPathValue("roleId", "7"),
	)
	recGet2 := httptest.NewRecorder()
	HandlePermissionsConfirmGet(httpHelperGet2, sessStoreGet2, apiClient, "https://console.example.com").ServeHTTP(recGet2, reqGet2)
	assert.Equal(t, http.StatusOK, recGet2.Code)
	bindGet2 := handlertest.Bind(t, httpHelperGet2)
	assert.Equal(t, revisedDraftID, bindGet2["draftId"])
	assert.Equal(t, []GrantedPermission{{ID: 202, Scope: "orders-api:write"}}, bindGet2["addedPermissions"])

	// Second Confirm sends the revised draft ID and only the remaining permissions [201, 202] against fresh expected [201] and succeeds.
	httpHelper2 := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper2)
	sessStore2 := sessionstoremocks.NewStore(t)
	sessStore2.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()
	sessStore2.On("Save", mock.Anything, mock.Anything, sess).Return(nil).Once()

	req2 := handlertest.Request(http.MethodPost, "/admin/roles/7/permissions/confirm",
		jwtWithScope("openid authserver:manage"),
		handlertest.WithPathValue("roleId", "7"),
		handlertest.WithForm(url.Values{
			"draft":                    {revisedDraftID},
			"expectedUserCount":        {"2"},
			"expectedGroupCount":       {"1"},
			"expectedClientCount":      {"3"},
			"expectedReachFingerprint": {""},
		}),
	)
	rec2 := httptest.NewRecorder()
	HandlePermissionsConfirmPost(httpHelper2, sessStore2, apiClient, nil, "https://console.example.com").ServeHTTP(rec2, req2)

	require.Len(t, apiClient.updateCalls, 2)
	assert.Equal(t, []int64{201, 202}, apiClient.updateCalls[1].Req.PermissionIDs)
	assert.Equal(t, []int64{201}, apiClient.updateCalls[1].Req.ExpectedPermissionIDs)
	assert.Equal(t, http.StatusFound, rec2.Code)
}

func TestHandlePermissionsConfirmPost_GoneRoleShowsNotFound(t *testing.T) {
	apiClient := &rolePermissionsFakeAPI{
		getPermsErr: &apiclient.APIError{Code: "NOT_FOUND", Message: "Role not found", StatusCode: http.StatusNotFound},
		updateErrs: []error{
			&apiclient.APIError{Code: "NOT_FOUND", Message: "Role not found", StatusCode: http.StatusNotFound},
		},
	}

	sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
	draftID := postDraftHelper(t, sess, 7, PermissionsPostInput{
		PermissionIDs:         []int64{202},
		ExpectedPermissionIDs: []int64{201},
	})

	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	httpHelper.On("NotFound", mock.Anything, mock.Anything).Return().Once()

	sessStore := sessionstoremocks.NewStore(t)
	sessStore.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()

	req := handlertest.Request(http.MethodPost, "/admin/roles/7/permissions/confirm",
		jwtWithScope("openid authserver:manage"),
		handlertest.WithPathValue("roleId", "7"),
		handlertest.WithForm(url.Values{
			"draft":                    {draftID},
			"expectedUserCount":        {"2"},
			"expectedGroupCount":       {"1"},
			"expectedClientCount":      {"3"},
			"expectedReachFingerprint": {""},
		}),
	)
	HandlePermissionsConfirmPost(httpHelper, sessStore, apiClient, nil, "https://console.example.com").ServeHTTP(httptest.NewRecorder(), req)
}

func TestHandlePermissionsConfirmPost_OlderConfirmationCannotSubmitRevisedDraft(t *testing.T) {
	t.Run("GET missing-permission redraw invalidates older confirmation draft id", func(t *testing.T) {
		role, resources, permsByRes := testRolePermissionsFixtures()
		// Initially role holds [201] and orders-api has [201, 202, 203].
		// Tab 1 opens confirmation for adding 202 (orders-api:write).
		sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
		originalDraftID := postDraftHelper(t, sess, 7, PermissionsPostInput{
			PermissionIDs:         []int64{201, 202},
			ExpectedPermissionIDs: []int64{201},
			PermissionScopes:      map[string]string{"201": "orders-api:read", "202": "orders-api:write"},
		})

		apiClient := &rolePermissionsFakeAPI{
			role:            role,
			rolePerms:       []api.PermissionResponse{permsByRes[2][0]},
			resources:       resources,
			permsByResource: permsByRes,
		}

		// Tab 1 renders original confirmation: only adds orders-api:write.
		httpHelper1 := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper1)
		handlertest.ExpectRender(httpHelper1, "/layouts/menu_layout.html", "/admin_roles_permissions_confirm.html").Once()
		sessStore1 := sessionstoremocks.NewStore(t)
		sessStore1.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()

		req1 := handlertest.Request(http.MethodGet, "/admin/roles/7/permissions/confirm?draft="+originalDraftID,
			jwtWithScope("openid authserver:manage"),
			handlertest.WithPathValue("roleId", "7"),
		)
		HandlePermissionsConfirmGet(httpHelper1, sessStore1, apiClient, "https://console.example.com").ServeHTTP(httptest.NewRecorder(), req1)
		bind1 := handlertest.Bind(t, httpHelper1)
		assert.Equal(t, originalDraftID, bind1["draftId"])
		assert.Empty(t, bind1["removedPermissions"])

		// Meanwhile, orders-api:delete (203) is added to the role and orders-api:write (202) is deleted.
		apiClient.rolePerms = []api.PermissionResponse{permsByRes[2][0], permsByRes[2][2]}
		apiClient.permsByResource = map[int64][]api.PermissionResponse{
			1: permsByRes[1],
			2: {permsByRes[2][0], permsByRes[2][2]},
		}

		// Tab 2 reloads the draft -> redirects to a new draft ID without 202 and with removal of 203.
		httpHelper2 := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper2)
		sessStore2 := sessionstoremocks.NewStore(t)
		sessStore2.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()
		sessStore2.On("Save", mock.Anything, mock.Anything, sess).Return(nil).Once()

		req2 := handlertest.Request(http.MethodGet, "/admin/roles/7/permissions/confirm?draft="+originalDraftID,
			jwtWithScope("openid authserver:manage"),
			handlertest.WithPathValue("roleId", "7"),
		)
		rec2 := httptest.NewRecorder()
		HandlePermissionsConfirmGet(httpHelper2, sessStore2, apiClient, "https://console.example.com").ServeHTTP(rec2, req2)
		assert.Equal(t, http.StatusFound, rec2.Code)
		revisedDraftID := parseConfirmRedirectDraftID(t, rec2.Header().Get("Location"), "https://console.example.com", 7, "")
		assert.NotEqual(t, originalDraftID, revisedDraftID, "a revised draft must get a new draft identifier")

		// Tab 1 now tries to confirm using the original draft ID -> MUST NOT write the revised selection!
		httpHelperOld := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelperOld)
		sessStoreOld := sessionstoremocks.NewStore(t)
		sessStoreOld.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()
		sessStoreOld.On("Save", mock.Anything, mock.Anything, sess).Return(nil).Maybe()

		reqOld := handlertest.Request(http.MethodPost, "/admin/roles/7/permissions/confirm",
			jwtWithScope("openid authserver:manage"),
			handlertest.WithPathValue("roleId", "7"),
			handlertest.WithForm(url.Values{
				"draft":                    {originalDraftID},
				"expectedUserCount":        {"2"},
				"expectedGroupCount":       {"1"},
				"expectedClientCount":      {"3"},
				"expectedReachFingerprint": {""},
			}),
		)
		recOld := httptest.NewRecorder()
		HandlePermissionsConfirmPost(httpHelperOld, sessStoreOld, apiClient, nil, "https://console.example.com").ServeHTTP(recOld, reqOld)

		assert.Empty(t, apiClient.updateCalls, "confirming an older form must not submit a revised permission list")
		assert.Equal(t, http.StatusFound, recOld.Code)
		assert.Equal(t, "https://console.example.com/admin/roles/7/permissions", recOld.Header().Get("Location"))
		val, ok := sess.TakeFlash("/admin/roles/7/permissions", "draftExpired")
		assert.True(t, ok)
		assert.Equal(t, "true", val)

		// Tab 2 confirms with the revised draft ID -> succeeds with the selection it actually displayed.
		httpHelperNew := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelperNew)
		sessStoreNew := sessionstoremocks.NewStore(t)
		sessStoreNew.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()
		sessStoreNew.On("Save", mock.Anything, mock.Anything, sess).Return(nil).Once()

		reqNew := handlertest.Request(http.MethodPost, "/admin/roles/7/permissions/confirm",
			jwtWithScope("openid authserver:manage"),
			handlertest.WithPathValue("roleId", "7"),
			handlertest.WithForm(url.Values{
				"draft":                    {revisedDraftID},
				"expectedUserCount":        {"2"},
				"expectedGroupCount":       {"1"},
				"expectedClientCount":      {"3"},
				"expectedReachFingerprint": {""},
			}),
		)
		recNew := httptest.NewRecorder()
		HandlePermissionsConfirmPost(httpHelperNew, sessStoreNew, apiClient, nil, "https://console.example.com").ServeHTTP(recNew, reqNew)
		require.Len(t, apiClient.updateCalls, 1)
		assert.Equal(t, []int64{201}, apiClient.updateCalls[0].Req.PermissionIDs)
		assert.Equal(t, []int64{201, 203}, apiClient.updateCalls[0].Req.ExpectedPermissionIDs)
		assert.Equal(t, http.StatusFound, recNew.Code)
	})

	t.Run("POST 404 missing-permission redraw invalidates older confirmation draft id", func(t *testing.T) {
		role, resources, permsByRes := testRolePermissionsFixtures()
		sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
		originalDraftID := postDraftHelper(t, sess, 7, PermissionsPostInput{
			PermissionIDs:         []int64{201, 202},
			ExpectedPermissionIDs: []int64{201},
			PermissionScopes:      map[string]string{"201": "orders-api:read", "202": "orders-api:write"},
		})

		apiClient := &rolePermissionsFakeAPI{
			role:      role,
			rolePerms: []api.PermissionResponse{permsByRes[2][0], permsByRes[2][2]}, // 203 added to role
			resources: resources,
			permsByResource: map[int64][]api.PermissionResponse{
				1: permsByRes[1],
				2: {permsByRes[2][0], permsByRes[2][2]}, // 202 deleted
			},
			updateErrs: []error{
				&apiclient.APIError{Code: "NOT_FOUND", Message: "Permission not found", StatusCode: http.StatusNotFound},
				nil,
			},
		}

		// Tab 2 confirms originalDraftID -> 404 -> handleConfirmNotFound redirects to a new draft ID.
		httpHelper1 := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper1)
		sessStore1 := sessionstoremocks.NewStore(t)
		sessStore1.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()
		sessStore1.On("Save", mock.Anything, mock.Anything, sess).Return(nil).Once()

		req1 := handlertest.Request(http.MethodPost, "/admin/roles/7/permissions/confirm",
			jwtWithScope("openid authserver:manage"),
			handlertest.WithPathValue("roleId", "7"),
			handlertest.WithForm(url.Values{
				"draft":                    {originalDraftID},
				"expectedUserCount":        {"2"},
				"expectedGroupCount":       {"1"},
				"expectedClientCount":      {"3"},
				"expectedReachFingerprint": {""},
			}),
		)
		rec1 := httptest.NewRecorder()
		HandlePermissionsConfirmPost(httpHelper1, sessStore1, apiClient, nil, "https://console.example.com").ServeHTTP(rec1, req1)
		assert.Equal(t, http.StatusFound, rec1.Code)
		revisedDraftID := parseConfirmRedirectDraftID(t, rec1.Header().Get("Location"), "https://console.example.com", 7, "")
		assert.NotEqual(t, originalDraftID, revisedDraftID)
		require.Len(t, apiClient.updateCalls, 1)

		// Tab 1 submits the older originalDraftID -> MUST NOT call UpdateRolePermissions again.
		httpHelperOld := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelperOld)
		sessStoreOld := sessionstoremocks.NewStore(t)
		sessStoreOld.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()
		sessStoreOld.On("Save", mock.Anything, mock.Anything, sess).Return(nil).Maybe()

		reqOld := handlertest.Request(http.MethodPost, "/admin/roles/7/permissions/confirm",
			jwtWithScope("openid authserver:manage"),
			handlertest.WithPathValue("roleId", "7"),
			handlertest.WithForm(url.Values{
				"draft":                    {originalDraftID},
				"expectedUserCount":        {"2"},
				"expectedGroupCount":       {"1"},
				"expectedClientCount":      {"3"},
				"expectedReachFingerprint": {""},
			}),
		)
		recOld := httptest.NewRecorder()
		HandlePermissionsConfirmPost(httpHelperOld, sessStoreOld, apiClient, nil, "https://console.example.com").ServeHTTP(recOld, reqOld)

		require.Len(t, apiClient.updateCalls, 1, "confirming an older form after a POST 404 redraw must not submit the revised draft")
		assert.Equal(t, http.StatusFound, recOld.Code)
		assert.Equal(t, "https://console.example.com/admin/roles/7/permissions", recOld.Header().Get("Location"))
	})
}

func TestHandlePermissionsPost_LargeValidRoleFitsInSessionBudgetAndOversizedGivesSpecificRefusal(t *testing.T) {
	t.Run("799 existing permissions plus 1 added with 38-char identifiers opens confirmation and saves", func(t *testing.T) {
		const existingCount = 799
		expectedIDs := make([]int64, existingCount)
		chosenIDs := make([]int64, existingCount+1)
		scopes := make(map[string]string, existingCount+1)
		storedPerms := make([]api.PermissionResponse, existingCount)
		resources := make([]api.ResourceResponse, 0, existingCount+1)
		permsByRes := make(map[int64][]api.PermissionResponse, existingCount+1)

		for i := 0; i < existingCount+1; i++ {
			id := int64(i + 1)
			resID := int64(i + 1)
			resIdent := fmt.Sprintf("resource-%029d", i+1)    // 38 chars
			permIdent := fmt.Sprintf("permission-%027d", i+1) // 38 chars
			res := api.ResourceResponse{ID: resID, ResourceIdentifier: resIdent}
			perm := api.PermissionResponse{ID: id, PermissionIdentifier: permIdent, ResourceID: resID, Resource: res}
			resources = append(resources, res)
			permsByRes[resID] = []api.PermissionResponse{perm}
			chosenIDs[i] = id
			scopes[fmt.Sprintf("%d", id)] = resIdent + ":" + permIdent
			if i < existingCount {
				expectedIDs[i] = id
				storedPerms[i] = perm
			}
		}

		sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
		draftID := postDraftHelper(t, sess, 7, PermissionsPostInput{
			PermissionIDs:         chosenIDs,
			ExpectedPermissionIDs: expectedIDs,
			PermissionScopes:      scopes,
		})

		raw, ok := sess.Values[sessionkeys.RolePermissionsDrafts].(string)
		require.True(t, ok)
		assert.LessOrEqual(t, len(raw), maxRolePermissionsDraftsBytes)

		// Opening confirmation succeeds and lists only the 1 added permission.
		role := &api.RoleResponse{ID: 7, RoleIdentifier: "large-role", UserCount: 1}
		apiClient := &rolePermissionsFakeAPI{
			role:            role,
			rolePerms:       storedPerms,
			resources:       resources,
			permsByResource: permsByRes,
		}
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_roles_permissions_confirm.html").Once()
		sessStore := sessionstoremocks.NewStore(t)
		sessStore.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()

		reqGet := handlertest.Request(http.MethodGet, "/admin/roles/7/permissions/confirm?draft="+draftID,
			jwtWithScope("openid authserver:manage"),
			handlertest.WithPathValue("roleId", "7"),
		)
		HandlePermissionsConfirmGet(httpHelper, sessStore, apiClient, "https://console.example.com").ServeHTTP(httptest.NewRecorder(), reqGet)
		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, []GrantedPermission{{
			ID:    800,
			Scope: fmt.Sprintf("resource-%029d:permission-%027d", 800, 800),
		}}, bind["addedPermissions"])
		assert.Empty(t, bind["removedPermissions"])

		// Confirming sends all 800 chosen and 799 expected IDs.
		httpHelperPost := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelperPost)
		sessStorePost := sessionstoremocks.NewStore(t)
		sessStorePost.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()
		sessStorePost.On("Save", mock.Anything, mock.Anything, sess).Return(nil).Once()

		reqPost := handlertest.Request(http.MethodPost, "/admin/roles/7/permissions/confirm",
			jwtWithScope("openid authserver:manage"),
			handlertest.WithPathValue("roleId", "7"),
			handlertest.WithForm(url.Values{
				"draft":                    {draftID},
				"expectedUserCount":        {"1"},
				"expectedGroupCount":       {"0"},
				"expectedClientCount":      {"0"},
				"expectedReachFingerprint": {""},
			}),
		)
		recPost := httptest.NewRecorder()
		HandlePermissionsConfirmPost(httpHelperPost, sessStorePost, apiClient, nil, "https://console.example.com").ServeHTTP(recPost, reqPost)
		assert.Equal(t, http.StatusFound, recPost.Code)
		require.Len(t, apiClient.updateCalls, 1)
		assert.Equal(t, chosenIDs, apiClient.updateCalls[0].Req.PermissionIDs)
		assert.Equal(t, expectedIDs, apiClient.updateCalls[0].Req.ExpectedPermissionIDs)
	})

	t.Run("deleting a previously held permission still in a large 800-permission draft names it on redraw", func(t *testing.T) {
		const existingCount = 799
		const deletedID int64 = 400
		expectedIDs := make([]int64, existingCount)
		chosenIDs := make([]int64, existingCount+1)
		scopes := make(map[string]string, existingCount+1)
		storedPerms := make([]api.PermissionResponse, 0, existingCount-1)
		resources := make([]api.ResourceResponse, 0, existingCount+1)
		permsByRes := make(map[int64][]api.PermissionResponse, existingCount+1)

		var deletedScope string
		for i := 0; i < existingCount+1; i++ {
			id := int64(i + 1)
			resID := int64(i + 1)
			resIdent := fmt.Sprintf("resource-%029d", i+1)    // 38 chars
			permIdent := fmt.Sprintf("permission-%027d", i+1) // 38 chars
			scope := resIdent + ":" + permIdent
			res := api.ResourceResponse{ID: resID, ResourceIdentifier: resIdent}
			perm := api.PermissionResponse{ID: id, PermissionIdentifier: permIdent, ResourceID: resID, Resource: res}
			resources = append(resources, res)
			chosenIDs[i] = id
			scopes[fmt.Sprintf("%d", id)] = scope
			if i < existingCount {
				expectedIDs[i] = id
			}
			if id == deletedID {
				deletedScope = scope
				// Permission 400 was deleted from its resource before confirmation was drawn.
				permsByRes[resID] = nil
				continue
			}
			permsByRes[resID] = []api.PermissionResponse{perm}
			if i < existingCount {
				storedPerms = append(storedPerms, perm)
			}
		}

		sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
		draftID := postDraftHelper(t, sess, 7, PermissionsPostInput{
			PermissionIDs:         chosenIDs,
			ExpectedPermissionIDs: expectedIDs,
			PermissionScopes:      scopes,
		})

		role := &api.RoleResponse{ID: 7, RoleIdentifier: "large-role", UserCount: 1}
		apiClient := &rolePermissionsFakeAPI{
			role:            role,
			rolePerms:       storedPerms,
			resources:       resources,
			permsByResource: permsByRes,
		}

		// Opening confirmation sees previously held permission 400 is gone -> redirects to revised draft.
		httpHelper1 := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper1)
		sessStore1 := sessionstoremocks.NewStore(t)
		sessStore1.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()
		sessStore1.On("Save", mock.Anything, mock.Anything, sess).Return(nil).Once()

		req1 := handlertest.Request(http.MethodGet, "/admin/roles/7/permissions/confirm?draft="+draftID,
			jwtWithScope("openid authserver:manage"),
			handlertest.WithPathValue("roleId", "7"),
		)
		rec1 := httptest.NewRecorder()
		HandlePermissionsConfirmGet(httpHelper1, sessStore1, apiClient, "https://console.example.com").ServeHTTP(rec1, req1)

		assert.Equal(t, http.StatusFound, rec1.Code)
		revisedDraftID := parseConfirmRedirectDraftID(t, rec1.Header().Get("Location"), "https://console.example.com", 7, "")

		// Following the redirect names the deleted previously held permission explicitly and keeps the rest.
		httpHelper2 := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper2)
		handlertest.ExpectRender(httpHelper2, "/layouts/menu_layout.html", "/admin_roles_permissions_confirm.html").Once()
		sessStore2 := sessionstoremocks.NewStore(t)
		sessStore2.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()
		sessStore2.On("Save", mock.Anything, mock.Anything, sess).Return(nil).Once()

		req2 := handlertest.Request(http.MethodGet, "/admin/roles/7/permissions/confirm?draft="+revisedDraftID,
			jwtWithScope("openid authserver:manage"),
			handlertest.WithPathValue("roleId", "7"),
		)
		HandlePermissionsConfirmGet(httpHelper2, sessStore2, apiClient, "https://console.example.com").ServeHTTP(httptest.NewRecorder(), req2)
		bind2 := handlertest.Bind(t, httpHelper2)
		assert.Contains(t, bind2["error"], deletedScope, "revised confirmation must name the deleted previously held permission")
		assert.Equal(t, []GrantedPermission{{
			ID:    800,
			Scope: fmt.Sprintf("resource-%029d:permission-%027d", 800, 800),
		}}, bind2["addedPermissions"])
		assert.Empty(t, bind2["removedPermissions"])

		// Confirming sends the remaining 799 chosen IDs and 798 expected IDs.
		httpHelperPost := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelperPost)
		sessStorePost := sessionstoremocks.NewStore(t)
		sessStorePost.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()
		sessStorePost.On("Save", mock.Anything, mock.Anything, sess).Return(nil).Once()

		reqPost := handlertest.Request(http.MethodPost, "/admin/roles/7/permissions/confirm",
			jwtWithScope("openid authserver:manage"),
			handlertest.WithPathValue("roleId", "7"),
			handlertest.WithForm(url.Values{
				"draft":                    {revisedDraftID},
				"expectedUserCount":        {"1"},
				"expectedGroupCount":       {"0"},
				"expectedClientCount":      {"0"},
				"expectedReachFingerprint": {""},
			}),
		)
		recPost := httptest.NewRecorder()
		HandlePermissionsConfirmPost(httpHelperPost, sessStorePost, apiClient, nil, "https://console.example.com").ServeHTTP(recPost, reqPost)
		assert.Equal(t, http.StatusFound, recPost.Code)
		require.Len(t, apiClient.updateCalls, 1)
		assert.Len(t, apiClient.updateCalls[0].Req.PermissionIDs, existingCount)
		assert.NotContains(t, apiClient.updateCalls[0].Req.PermissionIDs, deletedID)
		assert.Len(t, apiClient.updateCalls[0].Req.ExpectedPermissionIDs, existingCount-1)
	})

	t.Run("deleting a resource with 3400 permissions redraws an accepted large draft and stays reloadable", func(t *testing.T) {
		const deletedCount = 3400
		res1 := api.ResourceResponse{ID: 1, ResourceIdentifier: fmt.Sprintf("resource-%029d", 1)}
		res2 := api.ResourceResponse{ID: 2, ResourceIdentifier: fmt.Sprintf("resource-%029d", 2)}

		expectedIDs := make([]int64, deletedCount)
		chosenIDs := make([]int64, deletedCount+1)
		scopes := make(map[string]string, deletedCount+1)
		res1Perms := make([]api.PermissionResponse, deletedCount)

		for i := 0; i < deletedCount; i++ {
			id := int64(i + 1)
			permIdent := fmt.Sprintf("permission-%027d", i+1)
			perm := api.PermissionResponse{ID: id, PermissionIdentifier: permIdent, ResourceID: res1.ID, Resource: res1}
			res1Perms[i] = perm
			expectedIDs[i] = id
			chosenIDs[i] = id
			scopes[fmt.Sprintf("%d", id)] = res1.ResourceIdentifier + ":" + permIdent
		}

		survivingID := int64(deletedCount + 1)
		survivingPerm := api.PermissionResponse{
			ID:                   survivingID,
			PermissionIdentifier: fmt.Sprintf("permission-%027d", survivingID),
			ResourceID:           res2.ID,
			Resource:             res2,
		}
		survivingScope := res2.ResourceIdentifier + ":" + survivingPerm.PermissionIdentifier
		chosenIDs[deletedCount] = survivingID
		scopes[fmt.Sprintf("%d", survivingID)] = survivingScope

		sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
		draftID := postDraftHelper(t, sess, 7, PermissionsPostInput{
			PermissionIDs:         chosenIDs,
			ExpectedPermissionIDs: expectedIDs,
			PermissionScopes:      scopes,
		})

		role := &api.RoleResponse{ID: 7, RoleIdentifier: "large-role", UserCount: 1}
		apiClient := &rolePermissionsFakeAPI{
			role:      role,
			rolePerms: res1Perms,
			resources: []api.ResourceResponse{res1, res2},
			permsByResource: map[int64][]api.PermissionResponse{
				res1.ID: res1Perms,
				res2.ID: {survivingPerm},
			},
		}

		// Initial confirmation succeeds before the resource is deleted.
		httpHelperInit := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelperInit)
		handlertest.ExpectRender(httpHelperInit, "/layouts/menu_layout.html", "/admin_roles_permissions_confirm.html").Once()
		sessStoreInit := sessionstoremocks.NewStore(t)
		sessStoreInit.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()

		reqInit := handlertest.Request(http.MethodGet, "/admin/roles/7/permissions/confirm?draft="+draftID,
			jwtWithScope("openid authserver:manage"),
			handlertest.WithPathValue("roleId", "7"),
		)
		HandlePermissionsConfirmGet(httpHelperInit, sessStoreInit, apiClient, "https://console.example.com").ServeHTTP(httptest.NewRecorder(), reqInit)
		bindInit := handlertest.Bind(t, httpHelperInit)
		assert.Equal(t, []GrantedPermission{{ID: survivingID, Scope: survivingScope}}, bindInit["addedPermissions"])
		assert.Empty(t, bindInit["removedPermissions"])

		// Delete resource 1 in one operation, removing all 3,400 permissions it owned.
		apiClient.rolePerms = nil
		apiClient.resources = []api.ResourceResponse{res2}
		apiClient.permsByResource = map[int64][]api.PermissionResponse{
			res2.ID: {survivingPerm},
		}

		// Next confirmation GET must fit in the session budget and redirect to a revised draft.
		httpHelperRedraw := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelperRedraw)
		sessStoreRedraw := sessionstoremocks.NewStore(t)
		sessStoreRedraw.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()
		sessStoreRedraw.On("Save", mock.Anything, mock.Anything, sess).Return(nil).Once()

		reqRedraw := handlertest.Request(http.MethodGet, "/admin/roles/7/permissions/confirm?draft="+draftID,
			jwtWithScope("openid authserver:manage"),
			handlertest.WithPathValue("roleId", "7"),
		)
		recRedraw := httptest.NewRecorder()
		HandlePermissionsConfirmGet(httpHelperRedraw, sessStoreRedraw, apiClient, "https://console.example.com").ServeHTTP(recRedraw, reqRedraw)

		assert.Equal(t, http.StatusFound, recRedraw.Code)
		revisedDraftID := parseConfirmRedirectDraftID(t, recRedraw.Header().Get("Location"), "https://console.example.com", 7, "")
		assert.NotEqual(t, draftID, revisedDraftID)
		rawAfterRedirect, ok := sess.Values[sessionkeys.RolePermissionsDrafts].(string)
		require.True(t, ok)
		assert.LessOrEqual(t, len(rawAfterRedirect), maxRolePermissionsDraftsBytes)

		// Following the redirect names the removed choices and keeps the surviving choice.
		httpHelperFollow := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelperFollow)
		handlertest.ExpectRender(httpHelperFollow, "/layouts/menu_layout.html", "/admin_roles_permissions_confirm.html").Once()
		sessStoreFollow := sessionstoremocks.NewStore(t)
		sessStoreFollow.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()
		sessStoreFollow.On("Save", mock.Anything, mock.Anything, sess).Return(nil).Once()

		reqFollow := handlertest.Request(http.MethodGet, "/admin/roles/7/permissions/confirm?draft="+revisedDraftID,
			jwtWithScope("openid authserver:manage"),
			handlertest.WithPathValue("roleId", "7"),
		)
		recFollow := httptest.NewRecorder()
		HandlePermissionsConfirmGet(httpHelperFollow, sessStoreFollow, apiClient, "https://console.example.com").ServeHTTP(recFollow, reqFollow)

		assert.Equal(t, http.StatusOK, recFollow.Code)
		bindFollow := handlertest.Bind(t, httpHelperFollow)
		assert.Equal(t, revisedDraftID, bindFollow["draftId"])
		assert.Contains(t, bindFollow["error"], scopes["1"])
		assert.Contains(t, bindFollow["error"], scopes["1700"])
		assert.Contains(t, bindFollow["error"], scopes["3400"])
		assert.NotContains(t, bindFollow["error"], survivingScope)
		assert.Equal(t, []GrantedPermission{{ID: survivingID, Scope: survivingScope}}, bindFollow["addedPermissions"])
		assert.Empty(t, bindFollow["removedPermissions"])

		rawAfterFollow, ok := sess.Values[sessionkeys.RolePermissionsDrafts].(string)
		require.True(t, ok)
		assert.Less(t, len(rawAfterFollow), len(rawAfterRedirect), "consuming the notice must prune the deleted scopes from the session draft")
		var storedAfterFollow []storedRolePermissionsDraft
		require.NoError(t, json.Unmarshal([]byte(rawAfterFollow), &storedAfterFollow))
		require.Len(t, storedAfterFollow, 1)
		assert.Empty(t, storedAfterFollow[0].MissingIDs)

		// Reloading the revised address renders cleanly without the one-time notice.
		httpHelperReload := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelperReload)
		handlertest.ExpectRender(httpHelperReload, "/layouts/menu_layout.html", "/admin_roles_permissions_confirm.html").Once()
		sessStoreReload := sessionstoremocks.NewStore(t)
		sessStoreReload.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()

		reqReload := handlertest.Request(http.MethodGet, "/admin/roles/7/permissions/confirm?draft="+revisedDraftID,
			jwtWithScope("openid authserver:manage"),
			handlertest.WithPathValue("roleId", "7"),
		)
		recReload := httptest.NewRecorder()
		HandlePermissionsConfirmGet(httpHelperReload, sessStoreReload, apiClient, "https://console.example.com").ServeHTTP(recReload, reqReload)

		assert.Equal(t, http.StatusOK, recReload.Code)
		bindReload := handlertest.Bind(t, httpHelperReload)
		assert.Equal(t, revisedDraftID, bindReload["draftId"])
		assert.Empty(t, bindReload["error"])
		assert.Equal(t, []GrantedPermission{{ID: survivingID, Scope: survivingScope}}, bindReload["addedPermissions"])
		assert.Empty(t, bindReload["removedPermissions"])

		// Confirming saves only the surviving choice against the fresh empty stored set.
		httpHelperPost := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelperPost)
		sessStorePost := sessionstoremocks.NewStore(t)
		sessStorePost.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()
		sessStorePost.On("Save", mock.Anything, mock.Anything, sess).Return(nil).Once()

		reqPost := handlertest.Request(http.MethodPost, "/admin/roles/7/permissions/confirm",
			jwtWithScope("openid authserver:manage"),
			handlertest.WithPathValue("roleId", "7"),
			handlertest.WithForm(url.Values{
				"draft":                    {revisedDraftID},
				"expectedUserCount":        {"1"},
				"expectedGroupCount":       {"0"},
				"expectedClientCount":      {"0"},
				"expectedReachFingerprint": {""},
			}),
		)
		recPost := httptest.NewRecorder()
		HandlePermissionsConfirmPost(httpHelperPost, sessStorePost, apiClient, nil, "https://console.example.com").ServeHTTP(recPost, reqPost)
		assert.Equal(t, http.StatusFound, recPost.Code)
		require.Len(t, apiClient.updateCalls, 1)
		assert.Equal(t, []int64{survivingID}, apiClient.updateCalls[0].Req.PermissionIDs)
		assert.Empty(t, apiClient.updateCalls[0].Req.ExpectedPermissionIDs)
	})

	t.Run("a draft that genuinely exceeds the session budget gets a specific refusal", func(t *testing.T) {
		// 40,000 widely-spaced IDs cannot fit even in compact delta encoding within the 256 KiB budget.
		const n = 40000
		chosenIDs := make([]int64, n)
		for i := 0; i < n; i++ {
			chosenIDs[i] = int64(i+1) * 1000000
		}
		bodyBytes, err := json.Marshal(PermissionsPostInput{
			PermissionIDs:         chosenIDs,
			ExpectedPermissionIDs: chosenIDs,
		})
		require.NoError(t, err)

		sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
		sessStore := sessionstoremocks.NewStore(t)
		sessStore.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()

		rec := httptest.NewRecorder()
		req := handlertest.Request(http.MethodPost, "/admin/roles/7/permissions",
			jwtWithScope("openid authserver:manage"),
			handlertest.WithPathValue("roleId", "7"),
			handlertest.WithBody(bytes.NewReader(bodyBytes)),
		)
		HandlePermissionsPost(render.New(nil, nil), sessStore).ServeHTTP(rec, req)

		assert.Equal(t, http.StatusRequestEntityTooLarge, rec.Code)
		var resp map[string]string
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		assert.Equal(t, "role_permissions_draft_too_large", resp["error"])
		assert.NotContains(t, resp["error_description"], "valid JSON")
		assert.NotEmpty(t, resp["error_description"])
	})
}

func TestHandlePermissionsConfirmPost_StepUpMissingSubjectLeavesSessionDraftUntouched(t *testing.T) {
	sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
	draftID := postDraftHelper(t, sess, 7, PermissionsPostInput{
		PermissionIDs:         []int64{201, 202},
		ExpectedPermissionIDs: []int64{201},
	})
	rawBefore := sess.Values[sessionkeys.RolePermissionsDrafts]

	apiClient := &rolePermissionsFakeAPI{
		updateErrs: []error{
			&apiclient.APIError{
				Code:       "INSUFFICIENT_USER_AUTHENTICATION",
				Message:    "Sign in again.",
				StatusCode: http.StatusUnauthorized,
			},
		},
	}

	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/no_menu_layout.html", "/sign_in_error.html").Once()

	// Save must NOT be called when the verified ID-token subject is missing.
	sessStore := sessionstoremocks.NewStore(t)
	sessStore.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()

	req := handlertest.Request(http.MethodPost, "/admin/roles/7/permissions/confirm",
		jwtWithScope("openid authserver:manage"), // no IDToken -> missing verified subject
		handlertest.WithPathValue("roleId", "7"),
		handlertest.WithForm(url.Values{
			"draft":                    {draftID},
			"expectedUserCount":        {"2"},
			"expectedGroupCount":       {"1"},
			"expectedClientCount":      {"3"},
			"expectedReachFingerprint": {""},
		}),
	)
	rec := httptest.NewRecorder()
	HandlePermissionsConfirmPost(httpHelper, sessStore, apiClient, nil, "https://console.example.com").ServeHTTP(rec, req)

	bind := handlertest.Bind(t, httpHelper)
	assert.Equal(t, http.StatusBadRequest, bind["_httpStatus"])
	assert.Empty(t, rec.Header().Get("Location"))
	assert.Equal(t, rawBefore, sess.Values[sessionkeys.RolePermissionsDrafts],
		"draft in console session must stay untouched when step-up cannot bind a verified subject")
}

type roleStepUpStub struct {
	prepared     oauthclient.PreparedSignIn
	redirectBack string
}

func (s *roleStepUpStub) PrepareSignIn(_ context.Context, _, _, redirectBack string, _ oauthclient.SignInOptions) (oauthclient.PreparedSignIn, error) {
	s.redirectBack = redirectBack
	return s.prepared, nil
}

func TestHandlePermissionsConfirmPost_StepUpDeletesOnlyChallengedDraftAndKeepsSecondDraft(t *testing.T) {
	sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
	challengedDraftID := postDraftHelper(t, sess, 7, PermissionsPostInput{
		PermissionIDs:         []int64{201, 202},
		ExpectedPermissionIDs: []int64{201},
	})
	unrelatedDraftID := postDraftHelper(t, sess, 9, PermissionsPostInput{
		PermissionIDs:         []int64{301, 302},
		ExpectedPermissionIDs: []int64{301},
	})

	apiClient := &rolePermissionsFakeAPI{
		updateErrs: []error{
			&apiclient.APIError{
				Code:       "INSUFFICIENT_USER_AUTHENTICATION",
				Message:    "Sign in again.",
				StatusCode: http.StatusUnauthorized,
			},
		},
	}

	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	sessStore := sessionstoremocks.NewStore(t)
	sessStore.On("Get", mock.Anything, builtin.AdminConsoleSessionName).Return(sess, nil).Once()
	sessStore.On("Save", mock.Anything, mock.Anything, sess).Return(nil).Once()

	signIn := &roleStepUpStub{
		prepared: oauthclient.PreparedSignIn{
			AuthorizeURL:    "https://auth.example.test/auth/authorize?prompt=login",
			HandshakeCookie: &http.Cookie{Name: oauthclient.SignInHandshakeCookie, Value: "sealed"},
		},
	}

	req := handlertest.Request(http.MethodPost, "/admin/roles/7/permissions/confirm",
		handlertest.WithJWTInfo(oauthclient.JWTInfo{
			TokenResponse: oauth.TokenResponse{AccessToken: handlertest.AccessToken, Scope: "openid authserver:manage"},
			IDToken:       &oauth.JWTToken{Claims: jwt.MapClaims{"sub": "admin-sub-1"}},
		}),
		handlertest.WithSettings(&api.PublicSettingsResponse{}),
		handlertest.WithPathValue("roleId", "7"),
		handlertest.WithForm(url.Values{
			"draft":                    {challengedDraftID},
			"expectedUserCount":        {"2"},
			"expectedGroupCount":       {"1"},
			"expectedClientCount":      {"3"},
			"expectedReachFingerprint": {""},
		}),
	)
	rec := httptest.NewRecorder()
	HandlePermissionsConfirmPost(httpHelper, sessStore, apiClient, signIn, "https://console.example.com").ServeHTTP(rec, req)

	assert.Equal(t, http.StatusFound, rec.Code)
	assert.Equal(t, "https://auth.example.test/auth/authorize?prompt=login", rec.Header().Get("Location"))
	assert.Equal(t, "https://console.example.com/admin/roles/7/permissions?signed_in_again=1", signIn.redirectBack)

	remaining, _ := loadRolePermissionsDrafts(sess, time.Now())
	require.Len(t, remaining, 1, "only the challenged draft is removed; the second draft survives")
	assert.Equal(t, unrelatedDraftID, remaining[0].ID)
}
