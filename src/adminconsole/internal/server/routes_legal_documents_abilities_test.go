package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every /admin/legal-documents route opens for the narrowest scope that satisfies its declared
// abilities and refuses a scope without them (#1127 slice 8). Apps reads the clients lookup, never
// the full clients list.
func TestInitRoutes_LegalDocumentsRoutesOpenForDeclaredAbilities(t *testing.T) {
	t.Run("manage-legal-documents lands on /admin/legal-documents from /admin", func(t *testing.T) {
		s, cookies := newSignedInConsole(t, "openid authserver:manage-legal-documents", func(w http.ResponseWriter, r *http.Request) {
			http.NotFound(w, r)
		})

		rec := serveRouting(s, http.MethodGet, "/admin", nil, cookies...)
		require.Equal(t, http.StatusFound, rec.Code)
		assert.Equal(t, "https://console.example.test/admin/legal-documents", rec.Header().Get("Location"))
	})

	apiStub := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/legal-documents":
			_, _ = w.Write([]byte(`{"legalDocuments":[{"id":7,"shortName":"terms","kind":"must_accept","title":"Terms","currentVersion":1,"hasDraft":true,"retired":false,"appliesTo":"all_apps","clientIds":[]}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/admin/legal-documents":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"legalDocument":{"id":9,"shortName":"privacy","kind":"for_information","title":"Privacy","currentVersion":0,"hasDraft":true,"retired":false,"appliesTo":"all_apps","clientIds":[]},"draft":{"title":"Privacy","markdown":""},"versions":[]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/admin/legal-documents/preview":
			_, _ = w.Write([]byte(`{"html":"<h2>Terms</h2>\n"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/legal-documents/7":
			_, _ = w.Write([]byte(`{"legalDocument":{"id":7,"shortName":"terms","kind":"must_accept","title":"Terms","currentVersion":1,"hasDraft":true,"retired":false,"appliesTo":"all_apps","clientIds":[]},"draft":{"title":"Terms","markdown":"# Terms","html":"<h2>Terms</h2>\n"},"versions":[{"version":1,"title":"Terms","publishedAt":"2026-10-01T09:00:00Z"}]}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/legal-documents/7/draft":
			_, _ = w.Write([]byte(`{"legalDocument":{"id":7,"shortName":"terms","kind":"must_accept","title":"Terms","currentVersion":1,"hasDraft":true,"retired":false,"appliesTo":"all_apps","clientIds":[]},"draft":{"title":"Terms","markdown":"Updated"},"versions":[]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/lookups/clients":
			_, _ = w.Write([]byte(`{"clients":[{"id":1,"clientIdentifier":"admin-console-client","description":"Admin console","isSystemLevelClient":true},{"id":4,"clientIdentifier":"shop","description":"Shop","isSystemLevelClient":false}]}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/legal-documents/7/apps":
			_, _ = w.Write([]byte(`{"legalDocument":{"id":7,"shortName":"terms","kind":"must_accept","title":"Terms","currentVersion":1,"hasDraft":true,"retired":false,"appliesTo":"selected_apps","clientIds":[4]},"draft":{"title":"Terms","markdown":"# Terms"},"versions":[]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/admin/legal-documents/7/publish":
			_, _ = w.Write([]byte(`{"legalDocument":{"id":7,"shortName":"terms","kind":"must_accept","title":"Terms","currentVersion":2,"hasDraft":false,"retired":false,"appliesTo":"all_apps","clientIds":[]},"draft":null,"versions":[{"version":1,"title":"Terms","publishedAt":"2026-10-01T09:00:00Z"},{"version":2,"title":"Terms","publishedAt":"2026-10-02T09:00:00Z"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/legal-documents/7/versions/1":
			_, _ = w.Write([]byte(`{"legalDocument":{"id":7,"shortName":"terms","kind":"must_accept","title":"Terms","currentVersion":1,"hasDraft":true,"retired":false,"appliesTo":"all_apps","clientIds":[]},"version":{"version":1,"title":"Terms","markdown":"First text.","html":"<p>First text.</p>\n","publishedAt":"2026-10-01T09:00:00Z"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/admin/legal-documents/7/retire":
			_, _ = w.Write([]byte(`{"legalDocument":{"id":7,"shortName":"terms","kind":"must_accept","title":"Terms","currentVersion":1,"hasDraft":true,"retired":true,"appliesTo":"all_apps","clientIds":[]},"draft":null,"versions":[]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/admin/legal-documents/7/restore":
			_, _ = w.Write([]byte(`{"legalDocument":{"id":7,"shortName":"terms","kind":"must_accept","title":"Terms","currentVersion":1,"hasDraft":true,"retired":false,"appliesTo":"all_apps","clientIds":[]},"draft":null,"versions":[]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/legal-documents/8":
			_, _ = w.Write([]byte(`{"legalDocument":{"id":8,"shortName":"privacy","kind":"for_information","title":"Privacy","currentVersion":0,"hasDraft":true,"retired":false,"appliesTo":"all_apps","clientIds":[]},"draft":{"title":"Privacy","markdown":""},"versions":[]}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/admin/legal-documents/8":
			_, _ = w.Write([]byte(`{"success":true}`))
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
		{"list", http.MethodGet, "/admin/legal-documents", "", "", "openid authserver:read-settings", "openid authserver:read-users", http.StatusOK, false},
		{"new get", http.MethodGet, "/admin/legal-documents/new", "", "", "openid authserver:manage-legal-documents", "openid authserver:read-settings", http.StatusOK, false},
		{"new post", http.MethodPost, "/admin/legal-documents/new", "kind=for_information&title=Privacy&shortName=privacy", "application/x-www-form-urlencoded", "openid authserver:manage-legal-documents", "openid authserver:read-settings", http.StatusFound, false},
		{"preview post", http.MethodPost, "/admin/legal-documents/preview", `{"markdown":"# Terms"}`, "application/json", "openid authserver:manage-legal-documents", "openid authserver:read-settings", http.StatusOK, true},
		{"draft get", http.MethodGet, "/admin/legal-documents/7/draft", "", "", "openid authserver:read-settings", "openid authserver:read-users", http.StatusOK, false},
		{"draft post", http.MethodPost, "/admin/legal-documents/7/draft", "title=Terms&markdown=Updated", "application/x-www-form-urlencoded", "openid authserver:manage-legal-documents", "openid authserver:read-settings", http.StatusFound, false},
		{"apps get", http.MethodGet, "/admin/legal-documents/7/apps", "", "", "openid authserver:read-settings", "openid authserver:read-users", http.StatusOK, false},
		{"apps post", http.MethodPost, "/admin/legal-documents/7/apps", "appliesTo=selected_apps&clientId=4", "application/x-www-form-urlencoded", "openid authserver:manage-legal-documents", "openid authserver:read-settings", http.StatusFound, false},
		{"publish post", http.MethodPost, "/admin/legal-documents/7/publish", "", "application/x-www-form-urlencoded", "openid authserver:manage-legal-documents", "openid authserver:read-settings", http.StatusFound, false},
		{"versions get", http.MethodGet, "/admin/legal-documents/7/versions", "", "", "openid authserver:read-settings", "openid authserver:read-users", http.StatusOK, false},
		{"version get", http.MethodGet, "/admin/legal-documents/7/versions/1", "", "", "openid authserver:read-settings", "openid authserver:read-users", http.StatusOK, false},
		{"retire post", http.MethodPost, "/admin/legal-documents/7/retire", "", "application/x-www-form-urlencoded", "openid authserver:manage-legal-documents", "openid authserver:read-settings", http.StatusFound, false},
		{"restore post", http.MethodPost, "/admin/legal-documents/7/restore", "", "application/x-www-form-urlencoded", "openid authserver:manage-legal-documents", "openid authserver:read-settings", http.StatusFound, false},
		{"delete get", http.MethodGet, "/admin/legal-documents/8/delete", "", "", "openid authserver:manage-legal-documents", "openid authserver:read-settings", http.StatusOK, false},
		{"delete post", http.MethodPost, "/admin/legal-documents/8/delete", "shortName=privacy", "application/x-www-form-urlencoded", "openid authserver:manage-legal-documents", "openid authserver:read-settings", http.StatusFound, false},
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
			var pathsCalled []string
			sAllowed, cookiesAllowed := newSignedInConsole(t, tc.allowedScope, func(w http.ResponseWriter, r *http.Request) {
				pathsCalled = append(pathsCalled, r.Method+" "+r.URL.Path)
				apiStub(w, r)
			})
			gotAllowed := serveReq(sAllowed, tc.method, tc.path, tc.body, tc.contentType, cookiesAllowed, tc.xhr)
			assert.Equal(t, tc.wantStatus, gotAllowed.Code, "allowed scope %q on %s %s: %s", tc.allowedScope, tc.method, tc.path, gotAllowed.Body.String())
			if tc.wantStatus == http.StatusFound {
				assert.False(t, strings.HasPrefix(gotAllowed.Header().Get("Location"), "/unauthorized"),
					"allowed scope %q must not redirect to /unauthorized, got %q", tc.allowedScope, gotAllowed.Header().Get("Location"))
			}
			if tc.path == "/admin/legal-documents/7/apps" && tc.method == http.MethodGet {
				assert.Contains(t, pathsCalled, "GET /api/v1/admin/lookups/clients")
				assert.NotContains(t, pathsCalled, "GET /api/v1/admin/clients")
				assert.NotContains(t, gotAllowed.Body.String(), "admin-console-client")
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
