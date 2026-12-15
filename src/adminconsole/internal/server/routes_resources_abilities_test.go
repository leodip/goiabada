package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every /admin/resources route opens for the narrowest scope (or scope pair) that satisfies its
// declared abilities and refuses a scope without them (#1127 slice 7).
func TestInitRoutes_ResourcesRoutesOpenForDeclaredAbilities(t *testing.T) {
	t.Run("manage-resources and read-settings land on /admin/resources from /admin", func(t *testing.T) {
		for _, scope := range []string{"openid authserver:manage-resources", "openid authserver:read-settings"} {
			s, cookies := newSignedInConsole(t, scope, func(w http.ResponseWriter, r *http.Request) {
				http.NotFound(w, r)
			})

			rec := serveRouting(s, http.MethodGet, "/admin", nil, cookies...)
			require.Equal(t, http.StatusFound, rec.Code, scope)
			assert.Equal(t, "https://console.example.test/admin/resources", rec.Header().Get("Location"), scope)
		}
	})

	apiStub := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/resources":
			_, _ = w.Write([]byte(`{"resources":[{"id":2,"resourceIdentifier":"orders-api","description":"Orders"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/admin/resources":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"resource":{"id":5,"resourceIdentifier":"billing","description":"Billing"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/resources/2":
			_, _ = w.Write([]byte(`{"resource":{"id":2,"resourceIdentifier":"orders-api","description":"Orders"}}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/resources/2":
			_, _ = w.Write([]byte(`{"resource":{"id":2,"resourceIdentifier":"orders-api","description":"Updated"}}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/admin/resources/2":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/resources/2/permissions":
			_, _ = w.Write([]byte(`{"permissions":[{"id":10,"permissionIdentifier":"read","description":"Read orders","resourceId":2}]}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/resources/2/permissions":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/permissions/10/users":
			_, _ = w.Write([]byte(`{"users":[{"id":3,"email":"ada@example.com","subject":"sub-3"}],"total":1,"page":1,"size":10}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/users/search":
			_, _ = w.Write([]byte(`{"users":[{"id":3,"email":"ada@example.com","subject":"sub-3","hasPermission":false}],"total":1,"page":1,"size":15}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/users/3/permissions":
			_, _ = w.Write([]byte(`{"user":{"id":3,"email":"ada@example.com"},"permissions":[]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/users/4/permissions":
			_, _ = w.Write([]byte(`{"user":{"id":4,"email":"grace@example.com"},"permissions":[{"id":10,"permissionIdentifier":"read","resourceId":2}]}`))
		case r.Method == http.MethodPut && (r.URL.Path == "/api/v1/admin/users/3/permissions" || r.URL.Path == "/api/v1/admin/users/4/permissions"):
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/groups/search":
			_, _ = w.Write([]byte(`{"groups":[{"id":7,"groupIdentifier":"staff","description":"Staff","hasPermission":false}],"total":1,"page":1,"size":10}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/groups/7/permissions":
			_, _ = w.Write([]byte(`{"group":{"id":7,"groupIdentifier":"staff"},"permissions":[]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/groups/8/permissions":
			_, _ = w.Write([]byte(`{"group":{"id":8,"groupIdentifier":"ops"},"permissions":[{"id":10,"permissionIdentifier":"read","resourceId":2}]}`))
		case r.Method == http.MethodPut && (r.URL.Path == "/api/v1/admin/groups/7/permissions" || r.URL.Path == "/api/v1/admin/groups/8/permissions"):
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/permissions/10/roles":
			_, _ = w.Write([]byte(`{"roles":[{"id":9,"roleIdentifier":"editors","description":"Editors"}],"total":1,"page":1,"size":10}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/permissions/10/holders":
			_, _ = w.Write([]byte(`{"usersAndGroups":{"holders":[],"total":0,"page":1,"size":10},"clients":{"holders":[],"total":0,"page":1,"size":10}}`))
		default:
			http.NotFound(w, r)
		}
	}

	expectedResourceSettings, err := render.EncodeExpectedSettings(api.ExpectedResourceSettings{
		ResourceIdentifier: "orders-api",
		Description:        "Orders",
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
		{"resources list", http.MethodGet, "/admin/resources", "", "", "openid authserver:read-settings", "openid authserver:read-users", http.StatusOK, false},
		{"new resource get", http.MethodGet, "/admin/resources/new", "", "", "openid authserver:manage-resources", "openid authserver:read-settings", http.StatusOK, false},
		{"new resource post", http.MethodPost, "/admin/resources/new", "resourceIdentifier=billing&description=Billing", "application/x-www-form-urlencoded", "openid authserver:manage-resources", "openid authserver:read-settings", http.StatusFound, false},
		{"validate permission post", http.MethodPost, "/admin/resources/validate-permission", `{"permissionIdentifier":"read","description":"Read"}`, "application/json", "openid authserver:manage-resources", "openid authserver:read-settings", http.StatusOK, true},
		{"settings get", http.MethodGet, "/admin/resources/2/settings", "", "", "openid authserver:read-settings", "openid authserver:read-users", http.StatusOK, false},
		{"settings post", http.MethodPost, "/admin/resources/2/settings", url.Values{"resourceIdentifier": {"orders-api"}, "description": {"Updated"}, "expectedSettings": {expectedResourceSettings}}.Encode(), "application/x-www-form-urlencoded", "openid authserver:manage-resources", "openid authserver:read-settings", http.StatusFound, false},
		{"permissions get", http.MethodGet, "/admin/resources/2/permissions", "", "", "openid authserver:read-settings", "openid authserver:read-users", http.StatusOK, false},
		{"permissions post", http.MethodPost, "/admin/resources/2/permissions", `{"resourceId":2,"permissions":[{"id":10,"permissionIdentifier":"read","description":"Read orders"}],"expectedPermissions":[{"id":10,"permissionIdentifier":"read","description":"Read orders"}]}`, "application/json", "openid authserver:manage-resources", "openid authserver:read-settings", http.StatusOK, true},
		{"users with permission get", http.MethodGet, "/admin/resources/2/users-with-permission", "", "", "openid authserver:read-settings authserver:read-users", "openid authserver:manage-resources", http.StatusOK, false},
		{"users with permission get without resources.read", http.MethodGet, "/admin/resources/2/users-with-permission", "", "", "openid authserver:admin-read", "openid authserver:read-users", http.StatusOK, false},
		{"users with permission add get", http.MethodGet, "/admin/resources/2/users-with-permission/add/10", "", "", "openid authserver:read-settings authserver:grant-permissions", "openid authserver:admin-read", http.StatusOK, false},
		{"users with permission search get", http.MethodGet, "/admin/resources/2/users-with-permission/search/10?query=ada", "", "", "openid authserver:read-settings authserver:grant-permissions", "openid authserver:admin-read", http.StatusOK, true},
		{"users with permission add post", http.MethodPost, "/admin/resources/2/users-with-permission/add/3/10", "", "", "openid authserver:read-settings authserver:grant-permissions", "openid authserver:admin-read", http.StatusOK, true},
		{"users with permission remove post", http.MethodPost, "/admin/resources/2/users-with-permission/remove/4/10", "", "", "openid authserver:read-settings authserver:grant-permissions", "openid authserver:admin-read", http.StatusOK, true},
		{"groups with permission get", http.MethodGet, "/admin/resources/2/groups-with-permission", "", "", "openid authserver:read-settings authserver:read-users", "openid authserver:manage-resources", http.StatusOK, false},
		{"groups with permission add post", http.MethodPost, "/admin/resources/2/groups-with-permission/add/7/10", "", "", "openid authserver:read-settings authserver:grant-permissions", "openid authserver:admin-read", http.StatusOK, true},
		{"groups with permission remove post", http.MethodPost, "/admin/resources/2/groups-with-permission/remove/8/10", "", "", "openid authserver:read-settings authserver:grant-permissions", "openid authserver:admin-read", http.StatusOK, true},
		{"roles with permission get", http.MethodGet, "/admin/resources/2/roles-with-permission", "", "", "openid authserver:read-settings authserver:read-clients", "openid authserver:manage-resources", http.StatusOK, false},
		{"everyone with permission get (users-only reader)", http.MethodGet, "/admin/resources/2/everyone-with-permission", "", "", "openid authserver:read-settings authserver:read-users", "openid authserver:manage-resources", http.StatusOK, false},
		{"everyone with permission get (clients-only reader)", http.MethodGet, "/admin/resources/2/everyone-with-permission", "", "", "openid authserver:manage-resources authserver:read-clients", "openid authserver:read-users", http.StatusOK, false},
		{"everyone with permission get (support-users rejected)", http.MethodGet, "/admin/resources/2/everyone-with-permission", "", "", "openid authserver:admin-read", "openid authserver:read-settings authserver:support-users", http.StatusOK, false},
		{"delete get", http.MethodGet, "/admin/resources/2/delete", "", "", "openid authserver:manage-resources", "openid authserver:read-settings", http.StatusOK, false},
		{"delete post", http.MethodPost, "/admin/resources/2/delete", "resourceIdentifier=orders-api", "application/x-www-form-urlencoded", "openid authserver:manage-resources", "openid authserver:read-settings", http.StatusFound, false},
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
}
