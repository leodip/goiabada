package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every /admin/users route opens for the narrowest scope that satisfies its declared abilities
// (including AND-of-two-scopes for export) and refuses a scope without them (#1127 slice 3).
func TestInitRoutes_UsersRoutesOpenForDeclaredAbilities(t *testing.T) {
	t.Run("support-users lands on /admin/users from /admin", func(t *testing.T) {
		s, cookies := newSignedInConsole(t, "openid authserver:support-users", func(w http.ResponseWriter, r *http.Request) {
			http.NotFound(w, r)
		})

		rec := serveRouting(s, http.MethodGet, "/admin", nil, cookies...)
		require.Equal(t, http.StatusFound, rec.Code)
		assert.Equal(t, "https://console.example.test/admin/users", rec.Header().Get("Location"))
	})

	const userJSON = `{"id":7,"email":"ada@example.com","enabled":true}`

	apiStub := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/users/search":
			_, _ = w.Write([]byte(`{"users":[],"total":0,"page":1,"size":10}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/admin/users/create":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"user":` + userJSON + `}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/users/7":
			_, _ = w.Write([]byte(`{"user":` + userJSON + `,"callerCan":{"change":true}}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/admin/users/7":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/users/7/enabled":
			_, _ = w.Write([]byte(`{"user":` + userJSON + `}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/users/7/profile":
			_, _ = w.Write([]byte(`{"user":` + userJSON + `}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/users/7/email":
			_, _ = w.Write([]byte(`{"user":` + userJSON + `}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/users/7/phone":
			_, _ = w.Write([]byte(`{"user":` + userJSON + `}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/users/7/address":
			_, _ = w.Write([]byte(`{"user":` + userJSON + `}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/users/7/password":
			_, _ = w.Write([]byte(`{"user":` + userJSON + `}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/users/7/recovery-codes":
			_, _ = w.Write([]byte(`{"total":10,"remaining":4,"lockedOut":false}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/admin/users/7/recovery-codes":
			_, _ = w.Write([]byte(`{"success":true}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/users/7/otp":
			_, _ = w.Write([]byte(`{"user":` + userJSON + `}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/users/7/profile-picture":
			_, _ = w.Write([]byte(`{"hasPicture":false}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/admin/users/7/profile-picture":
			_, _ = w.Write([]byte(`{"success":true,"pictureUrl":"https://auth.example.test/userinfo/picture/sub-7"}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/admin/users/7/profile-picture":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/users/7/sessions":
			_, _ = w.Write([]byte(`{"sessions":[]}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/admin/user-sessions/99":
			_, _ = w.Write([]byte(`{"success":true}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/users/7/remembered-browsers":
			_, _ = w.Write([]byte(`{"rememberedBrowsers":[]}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/admin/users/7/remembered-browsers/0123456789abcdef0123456789abcdef":
			_, _ = w.Write([]byte(`{"success":true}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/admin/users/7/remembered-browsers/forget-all":
			_, _ = w.Write([]byte(`{"success":true}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/users/7/connected-clients":
			_, _ = w.Write([]byte(`{"connectedClients":[]}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/admin/users/7/connected-clients/3":
			_, _ = w.Write([]byte(`{"success":true}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/users/7/legal-document-acceptances":
			_, _ = w.Write([]byte(`{"acceptances":[]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/users/7/attributes":
			_, _ = w.Write([]byte(`{"attributes":[{"id":12,"userId":7,"key":"dept","value":"eng"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/admin/user-attributes":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"attribute":{"id":12,"userId":7,"key":"dept","value":"eng"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/user-attributes/12":
			_, _ = w.Write([]byte(`{"attribute":{"id":12,"userId":7,"key":"dept","value":"eng"}}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/user-attributes/12":
			_, _ = w.Write([]byte(`{"attribute":{"id":12,"userId":7,"key":"dept","value":"ops"}}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/admin/user-attributes/12":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/users/7/permissions":
			_, _ = w.Write([]byte(`{"user":` + userJSON + `,"permissions":[]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/users/7/effective-permissions":
			_, _ = w.Write([]byte(`{"permissions":[],"total":0,"page":1,"size":10}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/users/7/permissions":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/lookups/resources":
			_, _ = w.Write([]byte(`{"resources":[{"id":1,"resourceIdentifier":"orders","description":"Orders"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/users/7/groups":
			_, _ = w.Write([]byte(`{"user":` + userJSON + `,"groups":[]}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/users/7/groups":
			_, _ = w.Write([]byte(`{"user":` + userJSON + `,"groups":[]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/groups":
			_, _ = w.Write([]byte(`{"groups":[]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/users/7/roles":
			_, _ = w.Write([]byte(`{"user":` + userJSON + `,"roles":[]}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/users/7/roles":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/roles":
			_, _ = w.Write([]byte(`{"roles":[]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/users/7/export":
			w.Header().Set("Content-Disposition", `attachment; filename="user-7.json"`)
			_, _ = w.Write([]byte(`{"formatVersion":1}`))
		default:
			http.NotFound(w, r)
		}
	}

	const multipartBoundary = "userpicturetestboundary"
	const multipartBody = "--" + multipartBoundary + "\r\nContent-Disposition: form-data; name=\"picture\"; filename=\"avatar.png\"\r\nContent-Type: image/png\r\n\r\nPNGDATA\r\n--" + multipartBoundary + "--\r\n"

	cases := []struct {
		name         string
		method       string
		path         string
		body         string
		contentType  string
		allowedScope string
		refusedScope string
		wantStatus   int
		xhr          bool
	}{
		{"users list", http.MethodGet, "/admin/users", "", "", "openid authserver:support-users", "openid authserver:read-settings", http.StatusOK, false},
		{"new user get", http.MethodGet, "/admin/users/new", "", "", "openid authserver:manage-users", "openid authserver:support-users", http.StatusOK, false},
		{"new user post", http.MethodPost, "/admin/users/new", "email=new@example.com&setPasswordType=now&password=Password123!", "application/x-www-form-urlencoded", "openid authserver:manage-users", "openid authserver:support-users", http.StatusFound, false},
		{"details get", http.MethodGet, "/admin/users/7/details", "", "", "openid authserver:support-users", "openid authserver:read-clients", http.StatusOK, false},
		{"details post", http.MethodPost, "/admin/users/7/details", "enabled=on", "application/x-www-form-urlencoded", "openid authserver:support-users", "openid authserver:read-users", http.StatusFound, false},
		{"profile get", http.MethodGet, "/admin/users/7/profile", "", "", "openid authserver:support-users", "openid authserver:read-clients", http.StatusOK, false},
		{"profile post", http.MethodPost, "/admin/users/7/profile", "givenName=Ada&familyName=Lovelace", "application/x-www-form-urlencoded", "openid authserver:manage-users", "openid authserver:support-users", http.StatusFound, false},
		{"picture get", http.MethodGet, "/admin/users/7/picture", "", "", "openid authserver:support-users", "openid authserver:read-clients", http.StatusOK, false},
		{"picture post", http.MethodPost, "/admin/users/7/picture", multipartBody, "multipart/form-data; boundary=" + multipartBoundary, "openid authserver:manage-users", "openid authserver:support-users", http.StatusOK, true},
		{"picture delete", http.MethodDelete, "/admin/users/7/picture", "", "", "openid authserver:manage-users", "openid authserver:support-users", http.StatusOK, true},
		{"email get", http.MethodGet, "/admin/users/7/email", "", "", "openid authserver:support-users", "openid authserver:read-clients", http.StatusOK, false},
		{"email post", http.MethodPost, "/admin/users/7/email", "email=ada@example.com&emailVerified=on", "application/x-www-form-urlencoded", "openid authserver:manage-users", "openid authserver:support-users", http.StatusFound, false},
		{"phone get", http.MethodGet, "/admin/users/7/phone", "", "", "openid authserver:support-users", "openid authserver:read-clients", http.StatusOK, false},
		{"phone post", http.MethodPost, "/admin/users/7/phone", "phoneCountryUniqueId=&phoneNumber=", "application/x-www-form-urlencoded", "openid authserver:manage-users", "openid authserver:support-users", http.StatusFound, false},
		{"address get", http.MethodGet, "/admin/users/7/address", "", "", "openid authserver:support-users", "openid authserver:read-clients", http.StatusOK, false},
		{"address post", http.MethodPost, "/admin/users/7/address", "addressLine1=1+Main", "application/x-www-form-urlencoded", "openid authserver:manage-users", "openid authserver:support-users", http.StatusFound, false},
		{"authentication get", http.MethodGet, "/admin/users/7/authentication", "", "", "openid authserver:support-users", "openid authserver:read-clients", http.StatusOK, false},
		{"recovery codes removal", http.MethodPost, "/admin/users/7/authentication/remove-recovery-codes", "", "application/x-www-form-urlencoded", "openid authserver:support-users", "openid authserver:read-users", http.StatusFound, false},
		{"authentication post", http.MethodPost, "/admin/users/7/authentication", "formAction=password&newPassword=Password123!", "application/x-www-form-urlencoded", "openid authserver:support-users", "openid authserver:read-users", http.StatusFound, false},
		{"sessions get", http.MethodGet, "/admin/users/7/sessions", "", "", "openid authserver:support-users", "openid authserver:grant-permissions", http.StatusOK, false},
		{"sessions post", http.MethodPost, "/admin/users/7/sessions", `{"userSessionId":99}`, "application/json", "openid authserver:support-users", "openid authserver:read-users", http.StatusOK, true},
		{"sessions forget remembered browser post", http.MethodPost, "/admin/users/7/sessions/remembered-browsers/forget", `{"managementId":"0123456789abcdef0123456789abcdef"}`, "application/json", "openid authserver:support-users", "openid authserver:read-users", http.StatusOK, true},
		{"sessions forget all remembered browsers post", http.MethodPost, "/admin/users/7/sessions/remembered-browsers/forget-all", "", "application/json", "openid authserver:support-users", "openid authserver:read-users", http.StatusOK, true},
		{"connected clients get", http.MethodGet, "/admin/users/7/connected-clients", "", "", "openid authserver:read-users", "openid authserver:support-users", http.StatusOK, false},
		{"connected clients post", http.MethodPost, "/admin/users/7/connected-clients", `{"clientId":3}`, "application/json", "openid authserver:manage-users", "openid authserver:read-users", http.StatusOK, true},
		{"legal documents get", http.MethodGet, "/admin/users/7/legal-documents", "", "", "openid authserver:read-users", "openid authserver:support-users", http.StatusOK, false},
		{"attributes get", http.MethodGet, "/admin/users/7/attributes", "", "", "openid authserver:read-users", "openid authserver:support-users", http.StatusOK, false},
		{"attributes add get", http.MethodGet, "/admin/users/7/attributes/add", "", "", "openid authserver:manage-users", "openid authserver:read-users", http.StatusOK, false},
		{"attributes add post", http.MethodPost, "/admin/users/7/attributes/add", "attributeKey=dept&attributeValue=eng", "application/x-www-form-urlencoded", "openid authserver:manage-users", "openid authserver:read-users", http.StatusFound, false},
		{"attributes edit get", http.MethodGet, "/admin/users/7/attributes/edit/12", "", "", "openid authserver:manage-users", "openid authserver:read-users", http.StatusOK, false},
		{"attributes edit post", http.MethodPost, "/admin/users/7/attributes/edit/12", "attributeKey=dept&attributeValue=ops", "application/x-www-form-urlencoded", "openid authserver:manage-users", "openid authserver:read-users", http.StatusFound, false},
		{"attributes remove post", http.MethodPost, "/admin/users/7/attributes/remove/12", "", "", "openid authserver:manage-users", "openid authserver:read-users", http.StatusOK, true},
		{"permissions get", http.MethodGet, "/admin/users/7/permissions", "", "", "openid authserver:read-users", "openid authserver:support-users", http.StatusOK, false},
		{"permissions post", http.MethodPost, "/admin/users/7/permissions", `{"userId":7,"assignedPermissionsIds":[],"expectedPermissionIds":[]}`, "application/json", "openid authserver:grant-permissions", "openid authserver:read-users", http.StatusOK, true},
		{"groups get", http.MethodGet, "/admin/users/7/groups", "", "", "openid authserver:grant-permissions", "openid authserver:support-users", http.StatusOK, false},
		{"groups post", http.MethodPost, "/admin/users/7/groups", `{"assignedGroupsIds":[],"expectedGroupIds":[]}`, "application/json", "openid authserver:grant-permissions", "openid authserver:read-users", http.StatusOK, true},
		{"roles get", http.MethodGet, "/admin/users/7/roles", "", "", "openid authserver:grant-permissions", "openid authserver:support-users", http.StatusOK, false},
		{"roles post", http.MethodPost, "/admin/users/7/roles", `{"roleIds":[],"expectedRoleIds":[]}`, "application/json", "openid authserver:grant-permissions", "openid authserver:read-users", http.StatusOK, true},
		{"delete get", http.MethodGet, "/admin/users/7/delete", "", "", "openid authserver:manage-users", "openid authserver:support-users", http.StatusOK, false},
		{"delete post", http.MethodPost, "/admin/users/7/delete", "email=ada@example.com", "application/x-www-form-urlencoded", "openid authserver:manage-users", "openid authserver:grant-permissions", http.StatusFound, false},
		// Export requires two scopes together (AND inside a scope set), such as read-users + read-audit-log.
		{"export post with paired scopes", http.MethodPost, "/admin/users/7/export", "", "", "openid authserver:read-users authserver:read-audit-log", "openid authserver:read-users", http.StatusOK, false},
		{"export post refused with audit log alone", http.MethodPost, "/admin/users/7/export", "", "", "openid authserver:admin-read", "openid authserver:read-audit-log", http.StatusOK, false},
	}

	serveReq := func(s *Server, method, path, body, contentType string, cookies []*http.Cookie, xhr bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		if method == http.MethodPost || method == http.MethodDelete {
			req.Header.Set("Sec-Fetch-Site", "same-origin")
		}
		if xhr {
			req.Header.Set("X-Requested-With", "XMLHttpRequest")
		}
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		s.router.ServeHTTP(rec, req)
		return rec
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sAllowed, cookiesAllowed := newSignedInConsole(t, tc.allowedScope, apiStub)
			gotAllowed := serveReq(sAllowed, tc.method, tc.path, tc.body, tc.contentType, cookiesAllowed, tc.xhr)
			assert.Equal(t, tc.wantStatus, gotAllowed.Code, "allowed scope %q on %s %s: %s", tc.allowedScope, tc.method, tc.path, gotAllowed.Body.String())
			if tc.wantStatus == http.StatusFound {
				assert.False(t, strings.HasPrefix(gotAllowed.Header().Get("Location"), "/unauthorized"),
					"allowed scope %q must not redirect to /unauthorized, got %q", tc.allowedScope, gotAllowed.Header().Get("Location"))
			}

			called := false
			sRefused, cookiesRefused := newSignedInConsole(t, tc.refusedScope, func(w http.ResponseWriter, r *http.Request) {
				called = true
				apiStub(w, r)
			})
			gotRefused := serveReq(sRefused, tc.method, tc.path, tc.body, tc.contentType, cookiesRefused, tc.xhr)
			if tc.xhr {
				assert.Equal(t, http.StatusForbidden, gotRefused.Code, "refused XHR scope %q on %s %s", tc.refusedScope, tc.method, tc.path)
				assert.Contains(t, gotRefused.Body.String(), `"insufficient_scope"`)
			} else {
				assert.Equal(t, http.StatusFound, gotRefused.Code, "refused scope %q on %s %s", tc.refusedScope, tc.method, tc.path)
				assert.True(t, strings.HasPrefix(gotRefused.Header().Get("Location"), "/unauthorized"),
					"refused scope %q should redirect to /unauthorized, got %q", tc.refusedScope, gotRefused.Header().Get("Location"))
			}
			assert.False(t, called, "refused route must not call the Admin API")
		})
	}

	t.Run("permissions tab calls lookups/resources for grant-permissions and skips it for read-users", func(t *testing.T) {
		var mu sync.Mutex
		var paths []string
		record := func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			paths = append(paths, r.URL.Path)
			mu.Unlock()
			apiStub(w, r)
		}

		sGrant, cookiesGrant := newSignedInConsole(t, "openid authserver:grant-permissions", record)
		recGrant := serveRouting(sGrant, http.MethodGet, "/admin/users/7/permissions", nil, cookiesGrant...)
		require.Equal(t, http.StatusOK, recGrant.Code)
		mu.Lock()
		assert.Contains(t, paths, "/api/v1/admin/lookups/resources")
		assert.Contains(t, paths, "/api/v1/admin/users/7")
		assert.Contains(t, paths, "/api/v1/admin/users/7/effective-permissions")
		assert.NotContains(t, paths, "/api/v1/admin/resources")
		paths = nil
		mu.Unlock()

		sRead, cookiesRead := newSignedInConsole(t, "openid authserver:read-users", record)
		recRead := serveRouting(sRead, http.MethodGet, "/admin/users/7/permissions", nil, cookiesRead...)
		require.Equal(t, http.StatusOK, recRead.Code)
		mu.Lock()
		assert.Contains(t, paths, "/api/v1/admin/users/7")
		assert.Contains(t, paths, "/api/v1/admin/users/7/effective-permissions")
		assert.NotContains(t, paths, "/api/v1/admin/lookups/resources")
		assert.NotContains(t, paths, "/api/v1/admin/resources")
		mu.Unlock()
	})
}

// Regression test for #1127 R2-1 / D1: the four assignment pickers (user Roles, user Groups,
// group Roles, client Roles) must filter protected candidates using the list response's callerCan
// in one upstream list call rather than fetching each candidate's detail endpoint in a loop.
func TestAssignmentTabs_FilterProtectedCandidatesWithoutPerItemDetailCalls(t *testing.T) {
	const (
		userJSON   = `{"id":7,"email":"ada@example.com","enabled":true}`
		groupJSON  = `{"id":7,"groupIdentifier":"staff","description":"Staff"}`
		clientJSON = `{"id":7,"clientIdentifier":"orders-app","enabled":true,"clientCredentialsEnabled":true}`
	)

	rolesJSON := `{"roles":[` +
		`{"id":101,"roleIdentifier":"role-ordinary-1","description":"Ordinary 1","callerCan":{"change":true}},` +
		`{"id":102,"roleIdentifier":"role-ordinary-2","description":"Ordinary 2","callerCan":{"change":true}},` +
		`{"id":103,"roleIdentifier":"role-ordinary-3","description":"Ordinary 3","callerCan":{"change":true}},` +
		`{"id":104,"roleIdentifier":"role-admin-1","description":"Admin 1","callerCan":{"change":false}},` +
		`{"id":105,"roleIdentifier":"role-admin-2","description":"Admin 2","callerCan":{"change":false}}` +
		`]}`
	groupsJSON := `{"groups":[` +
		`{"id":201,"groupIdentifier":"group-ordinary-1","description":"Ordinary 1","callerCan":{"change":true}},` +
		`{"id":202,"groupIdentifier":"group-ordinary-2","description":"Ordinary 2","callerCan":{"change":true}},` +
		`{"id":203,"groupIdentifier":"group-ordinary-3","description":"Ordinary 3","callerCan":{"change":true}},` +
		`{"id":204,"groupIdentifier":"group-admin-1","description":"Admin 1","callerCan":{"change":false}},` +
		`{"id":205,"groupIdentifier":"group-admin-2","description":"Admin 2","callerCan":{"change":false}}` +
		`]}`

	cases := []struct {
		name            string
		route           string
		scope           string
		wantListPath    string
		forbiddenPrefix string
		allowedTarget   string
		wantPresent     []string
		wantAbsent      []string
	}{
		{
			name:            "user roles tab",
			route:           "/admin/users/7/roles",
			scope:           "openid authserver:grant-permissions authserver:read-users",
			wantListPath:    "/api/v1/admin/roles",
			forbiddenPrefix: "/api/v1/admin/roles/",
			wantPresent:     []string{"role-ordinary-1", "role-ordinary-2", "role-ordinary-3"},
			wantAbsent:      []string{"role-admin-1", "role-admin-2"},
		},
		{
			name:            "user groups tab",
			route:           "/admin/users/7/groups",
			scope:           "openid authserver:grant-permissions authserver:read-users",
			wantListPath:    "/api/v1/admin/groups",
			forbiddenPrefix: "/api/v1/admin/groups/",
			wantPresent:     []string{"group-ordinary-1", "group-ordinary-2", "group-ordinary-3"},
			wantAbsent:      []string{"group-admin-1", "group-admin-2"},
		},
		{
			name:            "group roles tab",
			route:           "/admin/groups/7/roles",
			scope:           "openid authserver:grant-permissions",
			wantListPath:    "/api/v1/admin/roles",
			forbiddenPrefix: "/api/v1/admin/roles/",
			wantPresent:     []string{"role-ordinary-1", "role-ordinary-2", "role-ordinary-3"},
			wantAbsent:      []string{"role-admin-1", "role-admin-2"},
		},
		{
			name:            "client roles tab",
			route:           "/admin/clients/7/roles",
			scope:           "openid authserver:manage-clients",
			wantListPath:    "/api/v1/admin/roles",
			forbiddenPrefix: "/api/v1/admin/roles/",
			wantPresent:     []string{"role-ordinary-1", "role-ordinary-2", "role-ordinary-3"},
			wantAbsent:      []string{"role-admin-1", "role-admin-2"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var paths []string
			apiStub := func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				paths = append(paths, r.URL.Path)
				mu.Unlock()

				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/api/v1/admin/users/7":
					_, _ = w.Write([]byte(`{"user":` + userJSON + `,"callerCan":{"change":true}}`))
				case "/api/v1/admin/users/7/roles":
					_, _ = w.Write([]byte(`{"user":` + userJSON + `,"roles":[]}`))
				case "/api/v1/admin/users/7/groups":
					_, _ = w.Write([]byte(`{"user":` + userJSON + `,"groups":[]}`))
				case "/api/v1/admin/groups/7":
					_, _ = w.Write([]byte(`{"group":` + groupJSON + `,"callerCan":{"change":true,"changeHoldings":true}}`))
				case "/api/v1/admin/groups/7/roles":
					_, _ = w.Write([]byte(`{"group":` + groupJSON + `,"roles":[]}`))
				case "/api/v1/admin/clients/7":
					_, _ = w.Write([]byte(`{"client":` + clientJSON + `,"callerCan":{"change":true}}`))
				case "/api/v1/admin/clients/7/roles":
					_, _ = w.Write([]byte(`{"client":` + clientJSON + `,"roles":[]}`))
				case "/api/v1/admin/roles":
					_, _ = w.Write([]byte(rolesJSON))
				case "/api/v1/admin/groups":
					_, _ = w.Write([]byte(groupsJSON))
				default:
					http.NotFound(w, r)
				}
			}

			s, cookies := newSignedInConsole(t, tc.scope, apiStub)
			rec := serveRouting(s, http.MethodGet, tc.route, nil, cookies...)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

			body := rec.Body.String()
			for _, id := range tc.wantPresent {
				assert.Contains(t, body, id)
			}
			for _, id := range tc.wantAbsent {
				assert.NotContains(t, body, id)
			}

			mu.Lock()
			gotPaths := append([]string(nil), paths...)
			mu.Unlock()

			listCalls := 0
			for _, p := range gotPaths {
				if p == tc.wantListPath {
					listCalls++
				}
				if p != tc.allowedTarget {
					assert.False(t, strings.HasPrefix(p, tc.forbiddenPrefix),
						"assignment tab must not fetch candidate detail endpoint %q (paths=%v)", p, gotPaths)
				}
			}
			assert.Equal(t, 1, listCalls, "expected exactly one candidate list call (paths=%v)", gotPaths)
		})
	}
}
