package server

import (
	"net/http"
	"strings"
	"sync"
	"testing"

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
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/groups/7":
			_, _ = w.Write([]byte(`{"group":{"id":7,"groupIdentifier":"staff","description":"Staff"},"callerCan":{"change":true}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/groups/7/attributes":
			_, _ = w.Write([]byte(`{"attributes":[]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/group-attributes/12":
			_, _ = w.Write([]byte(`{"attribute":{"id":12,"groupId":7,"key":"dept","value":"eng"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/groups/7/members":
			_, _ = w.Write([]byte(`{"members":[],"total":0,"page":1,"size":10}`))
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
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/admin/group-attributes/12":
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}

	cases := []struct {
		name         string
		method       string
		path         string
		allowedScope string
		refusedScope string
		wantStatus   int
		xhr          bool
	}{
		{"groups list", http.MethodGet, "/admin/groups", "openid authserver:grant-permissions", "openid authserver:support-users", http.StatusOK, false},
		{"new group get", http.MethodGet, "/admin/groups/new", "openid authserver:manage-users", "openid authserver:grant-permissions", http.StatusOK, false},
		{"settings get", http.MethodGet, "/admin/groups/7/settings", "openid authserver:read-users", "openid authserver:support-users", http.StatusOK, false},
		{"attributes get", http.MethodGet, "/admin/groups/7/attributes", "openid authserver:read-users", "openid authserver:grant-permissions", http.StatusOK, false},
		{"attributes add get", http.MethodGet, "/admin/groups/7/attributes/add", "openid authserver:manage-users", "openid authserver:read-users", http.StatusOK, false},
		{"attributes edit get", http.MethodGet, "/admin/groups/7/attributes/edit/12", "openid authserver:manage-users", "openid authserver:read-users", http.StatusOK, false},
		{"attributes remove post", http.MethodPost, "/admin/groups/7/attributes/remove/12", "openid authserver:manage-users", "openid authserver:read-users", http.StatusOK, true},
		{"members get", http.MethodGet, "/admin/groups/7/members", "openid authserver:read-users", "openid authserver:support-users", http.StatusOK, false},
		{"members add get", http.MethodGet, "/admin/groups/7/members/add", "openid authserver:grant-permissions", "openid authserver:read-users", http.StatusOK, false},
		{"members search get", http.MethodGet, "/admin/groups/7/members/search?query=ada", "openid authserver:grant-permissions", "openid authserver:read-users", http.StatusOK, true},
		{"members add post", http.MethodPost, "/admin/groups/7/members/add?userId=3", "openid authserver:grant-permissions", "openid authserver:read-users", http.StatusOK, true},
		{"members remove post", http.MethodPost, "/admin/groups/7/members/remove/3", "openid authserver:grant-permissions", "openid authserver:read-users", http.StatusOK, true},
		{"permissions get", http.MethodGet, "/admin/groups/7/permissions", "openid authserver:read-users", "openid authserver:support-users", http.StatusOK, false},
		{"roles get", http.MethodGet, "/admin/groups/7/roles", "openid authserver:read-users", "openid authserver:support-users", http.StatusOK, false},
		{"delete get", http.MethodGet, "/admin/groups/7/delete", "openid authserver:manage-users", "openid authserver:grant-permissions", http.StatusOK, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			headers := map[string]string{}
			if tc.method == http.MethodPost {
				headers["Sec-Fetch-Site"] = "same-origin"
			}
			if tc.xhr {
				headers["X-Requested-With"] = "XMLHttpRequest"
			}

			sAllowed, cookiesAllowed := newSignedInConsole(t, tc.allowedScope, apiStub)
			gotAllowed := serveWithCookies(sAllowed, tc.method, tc.path, cookiesAllowed, headers)
			assert.Equal(t, tc.wantStatus, gotAllowed.Code, "allowed scope %q on %s %s: %s", tc.allowedScope, tc.method, tc.path, gotAllowed.Body.String())

			called := false
			sRefused, cookiesRefused := newSignedInConsole(t, tc.refusedScope, func(w http.ResponseWriter, r *http.Request) {
				called = true
				apiStub(w, r)
			})
			gotRefused := serveWithCookies(sRefused, tc.method, tc.path, cookiesRefused, headers)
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
}
