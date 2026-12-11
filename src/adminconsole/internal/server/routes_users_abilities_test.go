package server

import (
	"net/http"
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

	apiStub := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/users/search":
			_, _ = w.Write([]byte(`{"users":[],"total":0,"page":1,"size":10}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/users/7":
			_, _ = w.Write([]byte(`{"user":{"id":7,"email":"ada@example.com","enabled":true},"callerCan":{"change":true}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/users/7/profile-picture":
			_, _ = w.Write([]byte(`{"hasPicture":false}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/users/7/sessions":
			_, _ = w.Write([]byte(`{"sessions":[]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/users/7/connected-clients":
			_, _ = w.Write([]byte(`{"connectedClients":[]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/users/7/legal-document-acceptances":
			_, _ = w.Write([]byte(`{"acceptances":[]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/users/7/attributes":
			_, _ = w.Write([]byte(`{"attributes":[]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/user-attributes/12":
			_, _ = w.Write([]byte(`{"attribute":{"id":12,"userId":7,"key":"dept","value":"eng"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/users/7/permissions":
			_, _ = w.Write([]byte(`{"user":{"id":7,"email":"ada@example.com"},"permissions":[]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/lookups/resources":
			_, _ = w.Write([]byte(`{"resources":[{"id":1,"resourceIdentifier":"orders","description":"Orders"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/users/7/groups":
			_, _ = w.Write([]byte(`{"user":{"id":7,"email":"ada@example.com"},"groups":[]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/groups":
			_, _ = w.Write([]byte(`{"groups":[]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/users/7/roles":
			_, _ = w.Write([]byte(`{"user":{"id":7,"email":"ada@example.com"},"roles":[]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/roles":
			_, _ = w.Write([]byte(`{"roles":[]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/users/7/export":
			w.Header().Set("Content-Disposition", `attachment; filename="user-7.json"`)
			_, _ = w.Write([]byte(`{"formatVersion":1}`))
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
	}{
		{"users list", http.MethodGet, "/admin/users", "openid authserver:support-users", "openid authserver:read-settings", http.StatusOK},
		{"new user get", http.MethodGet, "/admin/users/new", "openid authserver:manage-users", "openid authserver:support-users", http.StatusOK},
		{"details get", http.MethodGet, "/admin/users/7/details", "openid authserver:support-users", "openid authserver:read-clients", http.StatusOK},
		{"profile get", http.MethodGet, "/admin/users/7/profile", "openid authserver:support-users", "openid authserver:read-clients", http.StatusOK},
		{"picture get", http.MethodGet, "/admin/users/7/picture", "openid authserver:support-users", "openid authserver:read-clients", http.StatusOK},
		{"email get", http.MethodGet, "/admin/users/7/email", "openid authserver:support-users", "openid authserver:read-clients", http.StatusOK},
		{"phone get", http.MethodGet, "/admin/users/7/phone", "openid authserver:support-users", "openid authserver:read-clients", http.StatusOK},
		{"address get", http.MethodGet, "/admin/users/7/address", "openid authserver:support-users", "openid authserver:read-clients", http.StatusOK},
		{"authentication get", http.MethodGet, "/admin/users/7/authentication", "openid authserver:support-users", "openid authserver:read-clients", http.StatusOK},
		{"sessions get", http.MethodGet, "/admin/users/7/sessions", "openid authserver:support-users", "openid authserver:grant-permissions", http.StatusOK},
		{"connected clients get", http.MethodGet, "/admin/users/7/connected-clients", "openid authserver:read-users", "openid authserver:support-users", http.StatusOK},
		{"legal documents get", http.MethodGet, "/admin/users/7/legal-documents", "openid authserver:read-users", "openid authserver:support-users", http.StatusOK},
		{"attributes get", http.MethodGet, "/admin/users/7/attributes", "openid authserver:read-users", "openid authserver:support-users", http.StatusOK},
		{"attributes add get", http.MethodGet, "/admin/users/7/attributes/add", "openid authserver:manage-users", "openid authserver:read-users", http.StatusOK},
		{"attributes edit get", http.MethodGet, "/admin/users/7/attributes/edit/12", "openid authserver:manage-users", "openid authserver:read-users", http.StatusOK},
		{"permissions get", http.MethodGet, "/admin/users/7/permissions", "openid authserver:read-users", "openid authserver:support-users", http.StatusOK},
		{"groups get", http.MethodGet, "/admin/users/7/groups", "openid authserver:grant-permissions", "openid authserver:support-users", http.StatusOK},
		{"roles get", http.MethodGet, "/admin/users/7/roles", "openid authserver:grant-permissions", "openid authserver:support-users", http.StatusOK},
		{"delete get", http.MethodGet, "/admin/users/7/delete", "openid authserver:manage-users", "openid authserver:support-users", http.StatusOK},
		// Export requires two scopes together (AND inside a scope set), such as read-users + read-audit-log.
		{"export post with paired scopes", http.MethodPost, "/admin/users/7/export", "openid authserver:read-users authserver:read-audit-log", "openid authserver:read-users", http.StatusOK},
		{"export post refused with audit log alone", http.MethodPost, "/admin/users/7/export", "openid authserver:admin-read", "openid authserver:read-audit-log", http.StatusOK},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sAllowed, cookiesAllowed := newSignedInConsole(t, tc.allowedScope, apiStub)
			var rec *http.Response
			_ = rec
			headers := map[string]string{}
			if tc.method == http.MethodPost {
				headers["Sec-Fetch-Site"] = "same-origin"
			}
			gotAllowed := serveWithCookies(sAllowed, tc.method, tc.path, cookiesAllowed, headers)
			assert.Equal(t, tc.wantStatus, gotAllowed.Code, "allowed scope %q on %s %s: %s", tc.allowedScope, tc.method, tc.path, gotAllowed.Body.String())

			called := false
			sRefused, cookiesRefused := newSignedInConsole(t, tc.refusedScope, func(w http.ResponseWriter, r *http.Request) {
				called = true
				apiStub(w, r)
			})
			gotRefused := serveWithCookies(sRefused, tc.method, tc.path, cookiesRefused, headers)
			assert.Equal(t, http.StatusFound, gotRefused.Code, "refused scope %q on %s %s", tc.refusedScope, tc.method, tc.path)
			assert.True(t, strings.HasPrefix(gotRefused.Header().Get("Location"), "/unauthorized"),
				"refused scope %q should redirect to /unauthorized, got %q", tc.refusedScope, gotRefused.Header().Get("Location"))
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
		assert.NotContains(t, paths, "/api/v1/admin/resources")
		paths = nil
		mu.Unlock()

		sRead, cookiesRead := newSignedInConsole(t, "openid authserver:read-users", record)
		recRead := serveRouting(sRead, http.MethodGet, "/admin/users/7/permissions", nil, cookiesRead...)
		require.Equal(t, http.StatusOK, recRead.Code)
		mu.Lock()
		assert.Contains(t, paths, "/api/v1/admin/users/7")
		assert.NotContains(t, paths, "/api/v1/admin/lookups/resources")
		assert.NotContains(t, paths, "/api/v1/admin/resources")
		mu.Unlock()
	})
}
