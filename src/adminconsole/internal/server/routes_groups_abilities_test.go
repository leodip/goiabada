package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every /admin/groups route opens for the narrowest scope that satisfies its declared abilities
// (including users.find on the member search) and refuses a scope without them (#1127 slice 4).
func TestInitRoutes_GroupsRoutesOpenForDeclaredAbilities(t *testing.T) {
	t.Run("Access manager preset lands on /admin/groups from /admin", func(t *testing.T) {
		s, cookies := newSignedInConsole(t, "openid authserver:grant-permissions authserver:read-users", func(w http.ResponseWriter, r *http.Request) {
			http.NotFound(w, r)
		})

		rec := serveRouting(s, http.MethodGet, "/admin", nil, cookies...)
		require.Equal(t, http.StatusFound, rec.Code)
		assert.Equal(t, "https://console.example.test/admin/groups", rec.Header().Get("Location"))
	})

	apiStub := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/groups":
			_, _ = w.Write([]byte(`{"groups":[]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/admin/groups":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"group":{"id":7,"groupIdentifier":"staff","description":"Staff"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/groups/7":
			_, _ = w.Write([]byte(`{"group":{"id":7,"groupIdentifier":"staff","description":"Staff"},"callerCan":{"change":true,"changeHoldings":true,"delete":true}}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/groups/7":
			_, _ = w.Write([]byte(`{"group":{"id":7,"groupIdentifier":"staff","description":"Updated"}}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/admin/groups/7":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/groups/7/attributes":
			_, _ = w.Write([]byte(`{"attributes":[]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/admin/group-attributes":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"attribute":{"id":12,"groupId":7,"key":"dept","value":"eng"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/group-attributes/12":
			_, _ = w.Write([]byte(`{"attribute":{"id":12,"groupId":7,"key":"dept","value":"eng"}}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/group-attributes/12":
			_, _ = w.Write([]byte(`{"attribute":{"id":12,"groupId":7,"key":"dept","value":"ops"}}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/admin/group-attributes/12":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/groups/7/members":
			_, _ = w.Write([]byte(`{"members":[],"total":0,"page":1,"size":10}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/groups/7/client-members":
			_, _ = w.Write([]byte(`{"members":[],"total":0,"page":1,"size":10}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/admin/groups/7/client-members":
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/admin/groups/7/client-members/9":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/clients":
			_, _ = w.Write([]byte(`{"clients":[]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/users/search":
			_, _ = w.Write([]byte(`{"users":[],"total":0,"page":1,"size":15}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/admin/groups/7/members":
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/admin/groups/7/members/3":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/groups/7/permissions":
			_, _ = w.Write([]byte(`{"group":{"id":7,"groupIdentifier":"staff"},"permissions":[]}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/groups/7/permissions":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/lookups/resources":
			_, _ = w.Write([]byte(`{"resources":[{"id":1,"resourceIdentifier":"orders","description":"Orders"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/groups/7/roles":
			_, _ = w.Write([]byte(`{"group":{"id":7,"groupIdentifier":"staff"},"roles":[]}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/groups/7/roles":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/roles":
			_, _ = w.Write([]byte(`{"roles":[]}`))
		default:
			http.NotFound(w, r)
		}
	}

	expectedGroupSettings, err := render.EncodeExpectedSettings(api.ExpectedGroupSettings{
		GroupIdentifier: "staff",
		Description:     "Staff",
	})
	require.NoError(t, err)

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
		{"groups list", http.MethodGet, "/admin/groups", "", "", "openid authserver:grant-permissions", "openid authserver:support-users", http.StatusOK, false},
		{"new group get", http.MethodGet, "/admin/groups/new", "", "", "openid authserver:manage-users", "openid authserver:grant-permissions", http.StatusOK, false},
		{"new group post", http.MethodPost, "/admin/groups/new", "groupIdentifier=staff&description=Staff", "application/x-www-form-urlencoded", "openid authserver:manage-users", "openid authserver:grant-permissions", http.StatusFound, false},
		{"settings get", http.MethodGet, "/admin/groups/7/settings", "", "", "openid authserver:read-users", "openid authserver:support-users", http.StatusOK, false},
		{"settings post", http.MethodPost, "/admin/groups/7/settings", url.Values{"groupIdentifier": {"staff"}, "description": {"Updated"}, "expectedSettings": {expectedGroupSettings}}.Encode(), "application/x-www-form-urlencoded", "openid authserver:manage-users", "openid authserver:grant-permissions", http.StatusFound, false},
		{"attributes get", http.MethodGet, "/admin/groups/7/attributes", "", "", "openid authserver:read-users", "openid authserver:grant-permissions", http.StatusOK, false},
		{"attributes add get", http.MethodGet, "/admin/groups/7/attributes/add", "", "", "openid authserver:manage-users", "openid authserver:read-users", http.StatusOK, false},
		{"attributes add post", http.MethodPost, "/admin/groups/7/attributes/add", "attributeKey=dept&attributeValue=eng", "application/x-www-form-urlencoded", "openid authserver:manage-users", "openid authserver:read-users", http.StatusFound, false},
		{"attributes edit get", http.MethodGet, "/admin/groups/7/attributes/edit/12", "", "", "openid authserver:manage-users", "openid authserver:read-users", http.StatusOK, false},
		{"attributes edit post", http.MethodPost, "/admin/groups/7/attributes/edit/12", "attributeKey=dept&attributeValue=ops", "application/x-www-form-urlencoded", "openid authserver:manage-users", "openid authserver:read-users", http.StatusFound, false},
		{"attributes remove post", http.MethodPost, "/admin/groups/7/attributes/remove/12", "", "", "openid authserver:manage-users", "openid authserver:read-users", http.StatusOK, true},
		{"members get", http.MethodGet, "/admin/groups/7/members", "", "", "openid authserver:read-users", "openid authserver:support-users", http.StatusOK, false},
		{"members add get", http.MethodGet, "/admin/groups/7/members/add", "", "", "openid authserver:grant-permissions", "openid authserver:read-users", http.StatusOK, false},
		{"members search get", http.MethodGet, "/admin/groups/7/members/search?query=ada", "", "", "openid authserver:grant-permissions", "openid authserver:read-users", http.StatusOK, true},
		{"members add post", http.MethodPost, "/admin/groups/7/members/add?userId=3", "", "", "openid authserver:grant-permissions", "openid authserver:read-users", http.StatusOK, true},
		{"members remove post", http.MethodPost, "/admin/groups/7/members/remove/3", "", "", "openid authserver:grant-permissions", "openid authserver:read-users", http.StatusOK, true},
		{"client members add get", http.MethodGet, "/admin/groups/7/members/clients/add", "", "", "openid authserver:read-users authserver:manage-clients", "openid authserver:read-users authserver:read-clients", http.StatusOK, false},
		{"client members add get without groups.read", http.MethodGet, "/admin/groups/7/members/clients/add", "", "", "openid authserver:read-users authserver:manage-clients", "openid authserver:manage-clients", http.StatusOK, false},
		{"client members search get", http.MethodGet, "/admin/groups/7/members/clients/search?query=sync", "", "", "openid authserver:read-users authserver:manage-clients", "openid authserver:read-users authserver:read-clients", http.StatusOK, true},
		{"client members add post", http.MethodPost, "/admin/groups/7/members/clients/add?clientId=9", "", "", "openid authserver:read-users authserver:manage-clients", "openid authserver:manage-users", http.StatusOK, true},
		{"client members remove post", http.MethodPost, "/admin/groups/7/members/clients/remove/9", "", "", "openid authserver:read-users authserver:manage-clients", "openid authserver:manage-users", http.StatusOK, true},
		{"permissions get", http.MethodGet, "/admin/groups/7/permissions", "", "", "openid authserver:read-users", "openid authserver:support-users", http.StatusOK, false},
		{"permissions post", http.MethodPost, "/admin/groups/7/permissions", `{"groupId":7,"assignedPermissionsIds":[],"expectedPermissionIds":[]}`, "application/json", "openid authserver:grant-permissions", "openid authserver:read-users", http.StatusOK, true},
		{"roles get", http.MethodGet, "/admin/groups/7/roles", "", "", "openid authserver:read-users", "openid authserver:support-users", http.StatusOK, false},
		{"roles post", http.MethodPost, "/admin/groups/7/roles", `{"roleIds":[],"expectedRoleIds":[]}`, "application/json", "openid authserver:grant-permissions", "openid authserver:read-users", http.StatusOK, true},
		{"delete get", http.MethodGet, "/admin/groups/7/delete", "", "", "openid authserver:manage-users", "openid authserver:grant-permissions", http.StatusOK, false},
		{"delete post", http.MethodPost, "/admin/groups/7/delete", "groupIdentifier=staff", "application/x-www-form-urlencoded", "openid authserver:manage-users", "openid authserver:grant-permissions", http.StatusFound, false},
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
				assert.Contains(t, gotRefused.Body.String(), `"insufficient_scope"`)
			} else {
				assert.Equal(t, http.StatusFound, gotRefused.Code, "refused scope %q on %s %s", tc.refusedScope, tc.method, tc.path)
				assert.True(t, strings.HasPrefix(gotRefused.Header().Get("Location"), "/unauthorized"),
					"refused scope %q should redirect to /unauthorized, got %q", tc.refusedScope, gotRefused.Header().Get("Location"))
			}
			assert.False(t, called, "refused route must not call the Admin API")
		})
	}

	t.Run("permissions tab calls lookups/resources and GetGroup for grant-permissions and skips lookup for read-users", func(t *testing.T) {
		var mu sync.Mutex
		var paths []string
		record := func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			paths = append(paths, r.URL.Path)
			mu.Unlock()
			apiStub(w, r)
		}

		sGrant, cookiesGrant := newSignedInConsole(t, "openid authserver:grant-permissions", record)
		recGrant := serveRouting(sGrant, http.MethodGet, "/admin/groups/7/permissions", nil, cookiesGrant...)
		require.Equal(t, http.StatusOK, recGrant.Code)
		mu.Lock()
		assert.Contains(t, paths, "/api/v1/admin/groups/7")
		assert.Contains(t, paths, "/api/v1/admin/lookups/resources")
		assert.NotContains(t, paths, "/api/v1/admin/resources")
		paths = nil
		mu.Unlock()

		sRead, cookiesRead := newSignedInConsole(t, "openid authserver:read-users", record)
		recRead := serveRouting(sRead, http.MethodGet, "/admin/groups/7/permissions", nil, cookiesRead...)
		require.Equal(t, http.StatusOK, recRead.Code)
		mu.Lock()
		assert.Contains(t, paths, "/api/v1/admin/groups/7")
		assert.NotContains(t, paths, "/api/v1/admin/lookups/resources")
		assert.NotContains(t, paths, "/api/v1/admin/resources")
		mu.Unlock()
	})

	t.Run("roles tab calls GetGroup and skips GetAllRoles for read-users", func(t *testing.T) {
		var mu sync.Mutex
		var paths []string
		record := func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			paths = append(paths, r.URL.Path)
			mu.Unlock()
			apiStub(w, r)
		}

		sGrant, cookiesGrant := newSignedInConsole(t, "openid authserver:grant-permissions", record)
		recGrant := serveRouting(sGrant, http.MethodGet, "/admin/groups/7/roles", nil, cookiesGrant...)
		require.Equal(t, http.StatusOK, recGrant.Code)
		mu.Lock()
		assert.Contains(t, paths, "/api/v1/admin/groups/7")
		assert.Contains(t, paths, "/api/v1/admin/roles")
		paths = nil
		mu.Unlock()

		sRead, cookiesRead := newSignedInConsole(t, "openid authserver:read-users", record)
		recRead := serveRouting(sRead, http.MethodGet, "/admin/groups/7/roles", nil, cookiesRead...)
		require.Equal(t, http.StatusOK, recRead.Code)
		mu.Lock()
		assert.Contains(t, paths, "/api/v1/admin/groups/7")
		assert.NotContains(t, paths, "/api/v1/admin/roles")
		mu.Unlock()
	})

	t.Run("members tab reads client-members only when clients.read is held", func(t *testing.T) {
		var mu sync.Mutex
		var paths []string
		record := func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			paths = append(paths, r.URL.Path)
			mu.Unlock()
			apiStub(w, r)
		}

		sUsersOnly, cookiesUsersOnly := newSignedInConsole(t, "openid authserver:read-users", record)
		recUsersOnly := serveRouting(sUsersOnly, http.MethodGet, "/admin/groups/7/members", nil, cookiesUsersOnly...)
		require.Equal(t, http.StatusOK, recUsersOnly.Code)
		mu.Lock()
		assert.Contains(t, paths, "/api/v1/admin/groups/7")
		assert.Contains(t, paths, "/api/v1/admin/groups/7/members")
		assert.NotContains(t, paths, "/api/v1/admin/groups/7/client-members")
		paths = nil
		mu.Unlock()

		sWithClients, cookiesWithClients := newSignedInConsole(t, "openid authserver:read-users authserver:read-clients", record)
		recWithClients := serveRouting(sWithClients, http.MethodGet, "/admin/groups/7/members", nil, cookiesWithClients...)
		require.Equal(t, http.StatusOK, recWithClients.Code)
		mu.Lock()
		assert.Contains(t, paths, "/api/v1/admin/groups/7")
		assert.Contains(t, paths, "/api/v1/admin/groups/7/members")
		assert.Contains(t, paths, "/api/v1/admin/groups/7/client-members")
		mu.Unlock()
	})
}
