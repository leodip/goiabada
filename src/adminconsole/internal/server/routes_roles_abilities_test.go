package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every /admin/roles route opens for the narrowest scope that satisfies its declared abilities
// (including permissions draft/confirm, Users/Groups/Clients add/search/remove, and the two-scope
// combination for roles.write) and refuses a scope without them (#1127 slice 5).
func TestInitRoutes_RolesRoutesOpenForDeclaredAbilities(t *testing.T) {
	t.Run("manage-roles lands on /admin/roles from /admin", func(t *testing.T) {
		s, cookies := newSignedInConsole(t, "openid authserver:manage-roles", func(w http.ResponseWriter, r *http.Request) {
			http.NotFound(w, r)
		})

		rec := serveRouting(s, http.MethodGet, "/admin", nil, cookies...)
		require.Equal(t, http.StatusFound, rec.Code)
		assert.Equal(t, "https://console.example.test/admin/roles", rec.Header().Get("Location"))
	})

	apiStub := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/roles":
			_, _ = w.Write([]byte(`{"roles":[]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/admin/roles":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"role":{"id":4,"roleIdentifier":"editors"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/roles/4":
			_, _ = w.Write([]byte(`{"role":{"id":4,"roleIdentifier":"editors","description":"Editors","includeInIdToken":true,"includeInAccessToken":true,"visibleToAllClients":false,"clientIds":[9],"userCount":1,"groupCount":0,"clientCount":0},"callerCan":{"change":true},"visibleClients":[{"id":9,"clientIdentifier":"orders-app"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/lookups/clients":
			_, _ = w.Write([]byte(`{"clients":[{"id":1,"clientIdentifier":"admin-console-client","isSystemLevelClient":true},{"id":9,"clientIdentifier":"orders-app","description":"Orders"}]}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/roles/4":
			_, _ = w.Write([]byte(`{"role":{"id":4,"roleIdentifier":"editors","description":"Updated"}}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/admin/roles/4":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/roles/4/permissions":
			_, _ = w.Write([]byte(`{"role":{"id":4,"roleIdentifier":"editors","userCount":1,"groupCount":0,"clientCount":0},"permissions":[{"id":201,"permissionIdentifier":"read","resource":{"id":2,"resourceIdentifier":"orders-api"}}]}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/roles/4/permissions":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/roles/4/reach":
			_, _ = w.Write([]byte(`{"users":[],"userTotal":0,"clients":[],"clientTotal":0,"page":1,"size":200,"fingerprint":"fp-1"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/roles/4/holders":
			_, _ = w.Write([]byte(`{"usersAndGroups":{"holders":[],"total":0,"page":1,"size":10},"clients":{"holders":[],"total":0,"page":1,"size":10}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/lookups/resources":
			_, _ = w.Write([]byte(`{"resources":[{"id":1,"resourceIdentifier":"authserver","description":"Auth server"},{"id":2,"resourceIdentifier":"orders-api","description":"Orders"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/lookups/resources/1/permissions":
			_, _ = w.Write([]byte(`{"permissions":[{"id":101,"permissionIdentifier":"manage","description":"Full administration"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/lookups/resources/2/permissions":
			_, _ = w.Write([]byte(`{"permissions":[{"id":201,"permissionIdentifier":"read","description":"Read"},{"id":202,"permissionIdentifier":"write","description":"Write"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/roles/4/users":
			_, _ = w.Write([]byte(`{"users":[],"total":0,"page":1,"size":10}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/users/search":
			_, _ = w.Write([]byte(`{"users":[{"id":3,"email":"ada@example.com"}],"total":1,"page":1,"size":15}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/users/3/roles":
			_, _ = w.Write([]byte(`{"user":{"id":3,"email":"ada@example.com"},"roles":[]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/admin/roles/4/users":
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/admin/roles/4/users/3":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/roles/4/groups":
			_, _ = w.Write([]byte(`{"groups":[],"total":0,"page":1,"size":10}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/groups":
			_, _ = w.Write([]byte(`{"groups":[{"id":7,"groupIdentifier":"staff","description":"Staff"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/admin/roles/4/groups":
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/admin/roles/4/groups/7":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/roles/4/clients":
			_, _ = w.Write([]byte(`{"clients":[],"total":0,"page":1,"size":10}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/clients":
			_, _ = w.Write([]byte(`{"clients":[{"id":9,"clientIdentifier":"orders-app","description":"Orders"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/admin/roles/4/clients":
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/admin/roles/4/clients/9":
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}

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
		{"roles list", http.MethodGet, "/admin/roles", "", "", "openid authserver:read-clients", "openid authserver:support-users", http.StatusOK, false},
		{"new role get", http.MethodGet, "/admin/roles/new", "", "", "openid authserver:manage-roles", "openid authserver:read-users", http.StatusOK, false},
		{"new role get via manage-users + manage-clients", http.MethodGet, "/admin/roles/new", "", "", "openid authserver:manage-users authserver:manage-clients", "openid authserver:manage-users", http.StatusOK, false},
		{"new role post", http.MethodPost, "/admin/roles/new", "roleIdentifier=editors&description=Editors", "application/x-www-form-urlencoded", "openid authserver:manage-roles", "openid authserver:manage-clients", http.StatusFound, false},
		{"details get", http.MethodGet, "/admin/roles/4/details", "", "", "openid authserver:read-users", "openid authserver:support-users", http.StatusOK, false},
		{"details post", http.MethodPost, "/admin/roles/4/details", "roleIdentifier=editors&expectedRoleIdentifier=editors&description=Updated&expectedDescription=RWRpdG9ycw&visibility=all_clients&expectedIncludeInAccessToken=true&expectedIncludeInIdToken=true&expectedVisibility=selected_clients&expectedClientId=9", "application/x-www-form-urlencoded", "openid authserver:manage-roles", "openid authserver:read-users", http.StatusFound, false},
		{"permissions get", http.MethodGet, "/admin/roles/4/permissions", "", "", "openid authserver:read-clients", "openid authserver:support-users", http.StatusOK, false},
		{"permissions draft post", http.MethodPost, "/admin/roles/4/permissions", `{"permissionIds":[201,202],"expectedPermissionIds":[201]}`, "application/json", "openid authserver:manage-roles", "openid authserver:read-users", http.StatusOK, true},
		{"permissions confirm get (expired redirects to permissions)", http.MethodGet, "/admin/roles/4/permissions/confirm?draft=missing", "", "", "openid authserver:manage-roles", "openid authserver:read-users", http.StatusFound, false},
		{"permissions confirm post (expired redirects to permissions)", http.MethodPost, "/admin/roles/4/permissions/confirm", "draft=missing", "application/x-www-form-urlencoded", "openid authserver:manage-roles", "openid authserver:read-users", http.StatusFound, false},
		{"users get", http.MethodGet, "/admin/roles/4/users", "", "", "openid authserver:read-users", "openid authserver:manage-roles", http.StatusOK, false},
		{"users add get", http.MethodGet, "/admin/roles/4/users/add", "", "", "openid authserver:grant-permissions", "openid authserver:read-users", http.StatusOK, false},
		{"users search get", http.MethodGet, "/admin/roles/4/users/search?query=ada", "", "", "openid authserver:grant-permissions", "openid authserver:read-users", http.StatusOK, true},
		{"users add post", http.MethodPost, "/admin/roles/4/users/add?userId=3", "{}", "application/json", "openid authserver:grant-permissions", "openid authserver:read-users", http.StatusOK, true},
		{"users remove post", http.MethodPost, "/admin/roles/4/users/remove/3", "", "", "openid authserver:grant-permissions", "openid authserver:read-users", http.StatusOK, true},
		{"groups get", http.MethodGet, "/admin/roles/4/groups", "", "", "openid authserver:read-users", "openid authserver:manage-roles", http.StatusOK, false},
		{"groups add get", http.MethodGet, "/admin/roles/4/groups/add", "", "", "openid authserver:grant-permissions", "openid authserver:read-users", http.StatusOK, false},
		{"groups search get", http.MethodGet, "/admin/roles/4/groups/search?query=staff", "", "", "openid authserver:grant-permissions", "openid authserver:read-users", http.StatusOK, true},
		{"groups add post", http.MethodPost, "/admin/roles/4/groups/add?groupId=7", "{}", "application/json", "openid authserver:grant-permissions", "openid authserver:read-users", http.StatusOK, true},
		{"groups remove post", http.MethodPost, "/admin/roles/4/groups/remove/7", "", "", "openid authserver:grant-permissions", "openid authserver:read-users", http.StatusOK, true},
		{"clients get", http.MethodGet, "/admin/roles/4/clients", "", "", "openid authserver:read-clients", "openid authserver:manage-roles", http.StatusOK, false},
		{"clients add get", http.MethodGet, "/admin/roles/4/clients/add", "", "", "openid authserver:manage-clients", "openid authserver:read-clients", http.StatusOK, false},
		{"clients search get", http.MethodGet, "/admin/roles/4/clients/search?query=orders", "", "", "openid authserver:manage-clients", "openid authserver:read-clients", http.StatusOK, true},
		{"clients add post", http.MethodPost, "/admin/roles/4/clients/add?clientId=9", "{}", "application/json", "openid authserver:manage-clients", "openid authserver:read-clients", http.StatusOK, true},
		{"clients remove post", http.MethodPost, "/admin/roles/4/clients/remove/9", "", "", "openid authserver:manage-clients", "openid authserver:read-clients", http.StatusOK, true},
		{"holders get via read-users", http.MethodGet, "/admin/roles/4/holders", "", "", "openid authserver:read-users", "openid authserver:manage-roles", http.StatusOK, false},
		{"holders get via read-clients", http.MethodGet, "/admin/roles/4/holders", "", "", "openid authserver:read-clients", "openid authserver:support-users", http.StatusOK, false},
		{"delete get", http.MethodGet, "/admin/roles/4/delete", "", "", "openid authserver:manage-roles", "openid authserver:read-users", http.StatusOK, false},
		{"delete post", http.MethodPost, "/admin/roles/4/delete", "roleIdentifier=editors&expectedUserCount=1&expectedGroupCount=0&expectedClientCount=0", "application/x-www-form-urlencoded", "openid authserver:manage-roles", "openid authserver:read-users", http.StatusFound, false},
	}

	serveReq := func(s *Server, method, path, body, contentType string, cookies []*http.Cookie, xhr bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		if method == http.MethodPost {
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
			} else {
				assert.Equal(t, http.StatusFound, gotRefused.Code, "refused scope %q on %s %s", tc.refusedScope, tc.method, tc.path)
				assert.True(t, strings.HasPrefix(gotRefused.Header().Get("Location"), "/unauthorized"),
					"refused scope %q should redirect to /unauthorized, got %q", tc.refusedScope, gotRefused.Header().Get("Location"))
			}
			assert.False(t, called, "refused route must not call the Admin API")
		})
	}

	t.Run("details tab reads lookups/clients for manage-roles and skips it for readers and protected roles", func(t *testing.T) {
		var mu sync.Mutex
		var paths []string
		record := func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			paths = append(paths, r.URL.Path)
			mu.Unlock()
			apiStub(w, r)
		}

		sWrite, cookiesWrite := newSignedInConsole(t, "openid authserver:manage-roles", record)
		recWrite := serveRouting(sWrite, http.MethodGet, "/admin/roles/4/details", nil, cookiesWrite...)
		require.Equal(t, http.StatusOK, recWrite.Code)
		mu.Lock()
		assert.Contains(t, paths, "/api/v1/admin/roles/4")
		assert.Contains(t, paths, "/api/v1/admin/lookups/clients")
		assert.NotContains(t, paths, "/api/v1/admin/clients")
		paths = nil
		mu.Unlock()

		sReadUsers, cookiesReadUsers := newSignedInConsole(t, "openid authserver:read-users", record)
		recReadUsers := serveRouting(sReadUsers, http.MethodGet, "/admin/roles/4/details", nil, cookiesReadUsers...)
		require.Equal(t, http.StatusOK, recReadUsers.Code)
		assert.Contains(t, recReadUsers.Body.String(), "orders-app")
		mu.Lock()
		assert.Contains(t, paths, "/api/v1/admin/roles/4")
		assert.NotContains(t, paths, "/api/v1/admin/lookups/clients")
		assert.NotContains(t, paths, "/api/v1/admin/clients")
		paths = nil
		mu.Unlock()

		sReadClients, cookiesReadClients := newSignedInConsole(t, "openid authserver:read-clients", record)
		recReadClients := serveRouting(sReadClients, http.MethodGet, "/admin/roles/4/details", nil, cookiesReadClients...)
		require.Equal(t, http.StatusOK, recReadClients.Code)
		mu.Lock()
		assert.Contains(t, paths, "/api/v1/admin/roles/4")
		assert.NotContains(t, paths, "/api/v1/admin/lookups/clients")
		assert.NotContains(t, paths, "/api/v1/admin/clients")
		mu.Unlock()
	})

	t.Run("permissions tab reads GetRole and lookups/resources for manage-roles and skips lookup for read-users", func(t *testing.T) {
		var mu sync.Mutex
		var paths []string
		record := func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			paths = append(paths, r.URL.Path)
			mu.Unlock()
			apiStub(w, r)
		}

		sWrite, cookiesWrite := newSignedInConsole(t, "openid authserver:manage-roles", record)
		recWrite := serveRouting(sWrite, http.MethodGet, "/admin/roles/4/permissions", nil, cookiesWrite...)
		require.Equal(t, http.StatusOK, recWrite.Code)
		mu.Lock()
		assert.Contains(t, paths, "/api/v1/admin/roles/4")
		assert.Contains(t, paths, "/api/v1/admin/lookups/resources")
		assert.NotContains(t, paths, "/api/v1/admin/resources")
		paths = nil
		mu.Unlock()

		sRead, cookiesRead := newSignedInConsole(t, "openid authserver:read-users", record)
		recRead := serveRouting(sRead, http.MethodGet, "/admin/roles/4/permissions", nil, cookiesRead...)
		require.Equal(t, http.StatusOK, recRead.Code)
		mu.Lock()
		assert.Contains(t, paths, "/api/v1/admin/roles/4")
		assert.NotContains(t, paths, "/api/v1/admin/lookups/resources")
		assert.NotContains(t, paths, "/api/v1/admin/resources")
		mu.Unlock()
	})

	t.Run("permissions confirmation reads GetRole and lookups, and reads reach only for roles.reach.read", func(t *testing.T) {
		var mu sync.Mutex
		var paths []string
		record := func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			paths = append(paths, r.URL.Path)
			mu.Unlock()
			apiStub(w, r)
		}

		// manage-roles drafting a non-admin permission reads GetRole and lookups, never full resources or reach.
		sRoles, cookiesRoles := newSignedInConsole(t, "openid authserver:manage-roles", record)
		draftRec := serveReq(sRoles, http.MethodPost, "/admin/roles/4/permissions",
			`{"permissionIds":[201,202],"expectedPermissionIds":[201]}`, "application/json", cookiesRoles, true)
		require.Equal(t, http.StatusOK, draftRec.Code, draftRec.Body.String())
		var draftResp struct {
			RedirectURL string `json:"redirectUrl"`
		}
		require.NoError(t, json.Unmarshal(draftRec.Body.Bytes(), &draftResp))
		require.NotEmpty(t, draftResp.RedirectURL)
		confirmCookies := mergeCookies(cookiesRoles, draftRec.Result().Cookies())

		confirmGet := serveReq(sRoles, http.MethodGet, draftResp.RedirectURL, "", "", confirmCookies, false)
		require.Equal(t, http.StatusOK, confirmGet.Code, confirmGet.Body.String())
		mu.Lock()
		assert.Contains(t, paths, "/api/v1/admin/roles/4")
		assert.Contains(t, paths, "/api/v1/admin/lookups/resources")
		assert.Contains(t, paths, "/api/v1/admin/lookups/resources/2/permissions")
		assert.NotContains(t, paths, "/api/v1/admin/resources")
		assert.NotContains(t, paths, "/api/v1/admin/roles/4/reach")
		paths = nil
		mu.Unlock()

		// Even if manage-roles hand-crafts a draft adding an administrative permission, confirm must not call reach.
		adminDraftRec := serveReq(sRoles, http.MethodPost, "/admin/roles/4/permissions",
			`{"permissionIds":[201,101],"expectedPermissionIds":[201]}`, "application/json", cookiesRoles, true)
		require.Equal(t, http.StatusOK, adminDraftRec.Code, adminDraftRec.Body.String())
		var adminDraftResp struct {
			RedirectURL string `json:"redirectUrl"`
		}
		require.NoError(t, json.Unmarshal(adminDraftRec.Body.Bytes(), &adminDraftResp))
		adminConfirmCookies := mergeCookies(cookiesRoles, adminDraftRec.Result().Cookies())

		adminConfirmGet := serveReq(sRoles, http.MethodGet, adminDraftResp.RedirectURL, "", "", adminConfirmCookies, false)
		require.Equal(t, http.StatusOK, adminConfirmGet.Code, adminConfirmGet.Body.String())
		mu.Lock()
		assert.Contains(t, paths, "/api/v1/admin/roles/4")
		assert.NotContains(t, paths, "/api/v1/admin/roles/4/reach")
		paths = nil
		mu.Unlock()

		// Full administrator (authserver:manage) adding an administrative permission does read reach via lookups.
		sManage, cookiesManage := newSignedInConsole(t, "openid authserver:manage", record)
		manageDraftRec := serveReq(sManage, http.MethodPost, "/admin/roles/4/permissions",
			`{"permissionIds":[201,101],"expectedPermissionIds":[201]}`, "application/json", cookiesManage, true)
		require.Equal(t, http.StatusOK, manageDraftRec.Code, manageDraftRec.Body.String())
		var manageDraftResp struct {
			RedirectURL string `json:"redirectUrl"`
		}
		require.NoError(t, json.Unmarshal(manageDraftRec.Body.Bytes(), &manageDraftResp))
		manageConfirmCookies := mergeCookies(cookiesManage, manageDraftRec.Result().Cookies())

		manageConfirmGet := serveReq(sManage, http.MethodGet, manageDraftResp.RedirectURL, "", "", manageConfirmCookies, false)
		require.Equal(t, http.StatusOK, manageConfirmGet.Code, manageConfirmGet.Body.String())
		mu.Lock()
		assert.Contains(t, paths, "/api/v1/admin/roles/4")
		assert.Contains(t, paths, "/api/v1/admin/lookups/resources")
		assert.Contains(t, paths, "/api/v1/admin/roles/4/reach")
		assert.NotContains(t, paths, "/api/v1/admin/resources")
		mu.Unlock()

		// Confirming the non-admin draft with manage-roles succeeds via POST.
		parsedDraftURL, err := url.Parse(draftResp.RedirectURL)
		require.NoError(t, err)
		form := url.Values{
			"draft":                    {parsedDraftURL.Query().Get("draft")},
			"expectedUserCount":        {"1"},
			"expectedGroupCount":       {"0"},
			"expectedClientCount":      {"0"},
			"expectedReachFingerprint": {""},
		}
		confirmPost := serveReq(sRoles, http.MethodPost, "/admin/roles/4/permissions/confirm",
			form.Encode(), "application/x-www-form-urlencoded", confirmCookies, false)
		require.Equal(t, http.StatusFound, confirmPost.Code, confirmPost.Body.String())
		assert.Equal(t, "https://console.example.test/admin/roles/4/permissions", confirmPost.Header().Get("Location"))
	})
}

func mergeCookies(base, updates []*http.Cookie) []*http.Cookie {
	byName := make(map[string]*http.Cookie, len(base)+len(updates))
	order := make([]string, 0, len(base)+len(updates))
	for _, c := range base {
		if _, exists := byName[c.Name]; !exists {
			order = append(order, c.Name)
		}
		byName[c.Name] = c
	}
	for _, c := range updates {
		if _, exists := byName[c.Name]; !exists {
			order = append(order, c.Name)
		}
		byName[c.Name] = c
	}
	out := make([]*http.Cookie, 0, len(order))
	for _, name := range order {
		out = append(out, byName[name])
	}
	return out
}
