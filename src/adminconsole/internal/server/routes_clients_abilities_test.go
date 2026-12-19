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

// Every /admin/clients route opens for the narrowest scope that satisfies its declared abilities
// and refuses a scope without them (#1127 slice 6).
func TestInitRoutes_ClientsRoutesOpenForDeclaredAbilities(t *testing.T) {
	t.Run("read-clients and manage-clients land on /admin/clients from /admin", func(t *testing.T) {
		for _, scope := range []string{"openid authserver:read-clients", "openid authserver:manage-clients"} {
			s, cookies := newSignedInConsole(t, scope, func(w http.ResponseWriter, r *http.Request) {
				http.NotFound(w, r)
			})
			rec := serveRouting(s, http.MethodGet, "/admin", nil, cookies...)
			require.Equal(t, http.StatusFound, rec.Code, scope)
			assert.Equal(t, "https://console.example.test/admin/clients", rec.Header().Get("Location"), scope)
		}
	})

	const clientJSON = `{"id":7,"clientIdentifier":"orders-app","description":"Orders","enabled":true,"authorizationCodeEnabled":true,"clientCredentialsEnabled":true,"isPublic":false,"tokenExpirationInSeconds":0,"refreshTokenOfflineIdleTimeoutInSeconds":0,"refreshTokenOfflineMaxLifetimeInSeconds":0,"includeOpenIDConnectClaimsInAccessToken":"default","includeOpenIDConnectClaimsInIdToken":"default","defaultAcrLevel":"urn:goiabada:level2_optional","redirectURIs":[],"postLogoutRedirectURIs":[],"webOrigins":[],"backchannelLogoutUri":"https://orders.example.com/bcl","backchannelLogoutSessionRequired":false,"backchannelLogoutUriProblems":[]}`
	const clientEnvelopeJSON = `{"client":` + clientJSON + `,"globalSettings":{"pkceRequired":true,"implicitFlowEnabled":false,"resourceOwnerPasswordCredentialsEnabled":false,"tokenExpirationInSeconds":300,"refreshTokenOfflineIdleTimeoutInSeconds":2592000,"refreshTokenOfflineMaxLifetimeInSeconds":31536000,"includeOpenIDConnectClaimsInAccessToken":true,"includeOpenIDConnectClaimsInIdToken":true},"callerCan":{"change":true,"readOrReplaceSecret":true,"switchAdministrativeScopes":false,"setBackchannelLogoutUri":false,"addAuthServerToIntrospection":false}}`

	apiStub := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/clients":
			_, _ = w.Write([]byte(`{"clients":[` + clientJSON + `]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/admin/clients":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"client":` + clientJSON + `}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/clients/7":
			_, _ = w.Write([]byte(clientEnvelopeJSON))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/clients/7":
			_, _ = w.Write([]byte(`{"client":` + clientJSON + `}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/admin/clients/7":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/lookups/brands":
			_, _ = w.Write([]byte(`{"brands":[{"id":1,"name":"Default","isDefault":true}]}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/clients/7/tokens":
			_, _ = w.Write([]byte(`{"client":` + clientJSON + `}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/clients/7/secret":
			_, _ = w.Write([]byte(`{"clientSecret":"s3cr3t-value-1234567890"}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/clients/7/authentication":
			_, _ = w.Write([]byte(`{"client":` + clientJSON + `}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/clients/7/oauth2-flows":
			_, _ = w.Write([]byte(`{"client":` + clientJSON + `}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/clients/7/redirect-uris":
			_, _ = w.Write([]byte(`{"client":` + clientJSON + `}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/clients/7/post-logout-redirect-uris":
			_, _ = w.Write([]byte(`{"client":` + clientJSON + `}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/clients/7/account-return-uris":
			_, _ = w.Write([]byte(`{"client":` + clientJSON + `}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/clients/7/backchannel-logout":
			_, _ = w.Write([]byte(`{"client":` + clientJSON + `}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/clients/7/web-origins":
			_, _ = w.Write([]byte(`{"client":` + clientJSON + `}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/clients/7/sessions":
			_, _ = w.Write([]byte(`{"sessions":[],"users":[]}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/admin/user-sessions/99":
			_, _ = w.Write([]byte(`{"success":true}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/clients/7/permissions":
			_, _ = w.Write([]byte(`{"client":` + clientJSON + `,"permissions":[]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/clients/7/effective-permissions":
			_, _ = w.Write([]byte(`{"permissions":[],"total":0,"page":1,"size":10}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/clients/7/permissions":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/clients/7/roles":
			_, _ = w.Write([]byte(`{"client":` + clientJSON + `,"roles":[]}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/clients/7/roles":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/roles":
			_, _ = w.Write([]byte(`{"roles":[]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/clients/7/groups":
			_, _ = w.Write([]byte(`{"client":` + clientJSON + `,"groups":[{"id":5,"groupIdentifier":"ops-team","description":"Operations"}]}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/clients/7/groups":
			_, _ = w.Write([]byte(`{"client":` + clientJSON + `,"groups":[]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/groups/5/holdings":
			_, _ = w.Write([]byte(`{"group":{"id":5,"groupIdentifier":"ops-team","description":"Operations"},"permissions":[{"id":11,"permissionIdentifier":"read","resource":{"id":2,"resourceIdentifier":"orders"}}],"roles":[{"id":3,"roleIdentifier":"viewer"}],"callerCan":{"changeClientMembers":true}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/lookups/groups":
			_, _ = w.Write([]byte(`{"groups":[{"id":5,"groupIdentifier":"ops-team","description":"Operations"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/clients/7/introspection-resources":
			_, _ = w.Write([]byte(`{"client":` + clientJSON + `,"resources":[]}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/clients/7/introspection-resources":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/lookups/resources":
			_, _ = w.Write([]byte(`{"resources":[{"id":1,"resourceIdentifier":"authserver","description":"Auth"},{"id":2,"resourceIdentifier":"orders","description":"Orders"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/clients/7/legal-documents":
			_, _ = w.Write([]byte(`{"client":` + clientJSON + `,"legalDocuments":[]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/clients/7/logo":
			_, _ = w.Write([]byte(`{"hasLogo":false}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/admin/clients/7/logo":
			_, _ = w.Write([]byte(`{"success":true,"pictureUrl":"https://auth.example.test/client/logo/orders-app"}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/admin/clients/7/logo":
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}

	const multipartBoundary = "clientlogotestboundary"
	const multipartBody = "--" + multipartBoundary + "\r\nContent-Disposition: form-data; name=\"picture\"; filename=\"logo.png\"\r\nContent-Type: image/png\r\n\r\nPNGDATA\r\n--" + multipartBoundary + "--\r\n"

	expectedClientSettings, err := render.EncodeExpectedSettings(render.ExpectedClientSettingsForm{
		ExpectedClientSettings: api.ExpectedClientSettings{
			DisabledSignInMethods:    []string{},
			ClientIdentifier:         "orders-app",
			Description:              "Orders",
			Enabled:                  true,
			DefaultACRLevel:          "urn:goiabada:level2_optional",
			AuthorizationCodeEnabled: true,
		},
	})
	require.NoError(t, err)
	settingsPostBody := url.Values{
		"clientIdentifier": {"orders-app"},
		"description":      {"Orders"},
		"displayName":      {""},
		"enabled":          {"on"},
		"defaultAcrLevel":  {"urn:goiabada:level2_optional"},
		"expectedSettings": {expectedClientSettings},
	}.Encode()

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
		{"clients list", http.MethodGet, "/admin/clients", "", "", "openid authserver:read-clients", "openid authserver:read-users", http.StatusOK, false},
		{"new client get", http.MethodGet, "/admin/clients/new", "", "", "openid authserver:manage-clients", "openid authserver:read-clients", http.StatusOK, false},
		{"new client post", http.MethodPost, "/admin/clients/new", "clientIdentifier=orders-app&displayName=Orders&authorizationCodeEnabled=on", "application/x-www-form-urlencoded", "openid authserver:manage-clients", "openid authserver:read-clients", http.StatusFound, false},
		{"settings get", http.MethodGet, "/admin/clients/7/settings", "", "", "openid authserver:read-clients", "openid authserver:read-users", http.StatusOK, false},
		{"settings post", http.MethodPost, "/admin/clients/7/settings", settingsPostBody, "application/x-www-form-urlencoded", "openid authserver:manage-clients", "openid authserver:read-clients", http.StatusFound, false},
		{"tokens get", http.MethodGet, "/admin/clients/7/tokens", "", "", "openid authserver:read-clients", "openid authserver:read-users", http.StatusOK, false},
		{"tokens post", http.MethodPost, "/admin/clients/7/tokens", "tokenExpirationAmount=0&tokenExpirationUnit=seconds&refreshTokenOfflineIdleTimeoutAmount=0&refreshTokenOfflineIdleTimeoutUnit=seconds&refreshTokenOfflineMaxLifetimeAmount=0&refreshTokenOfflineMaxLifetimeUnit=seconds&includeOpenIDConnectClaimsInAccessToken=default&includeOpenIDConnectClaimsInIdToken=default", "application/x-www-form-urlencoded", "openid authserver:manage-clients", "openid authserver:read-clients", http.StatusFound, false},
		{"authentication get", http.MethodGet, "/admin/clients/7/authentication", "", "", "openid authserver:read-clients", "openid authserver:read-users", http.StatusOK, false},
		{"authentication post", http.MethodPost, "/admin/clients/7/authentication", "publicConfidential=public", "application/x-www-form-urlencoded", "openid authserver:manage-clients", "openid authserver:read-clients", http.StatusFound, false},
		{"generate new secret", http.MethodGet, "/admin/clients/generate-new-secret", "", "", "openid authserver:manage-clients", "openid authserver:read-clients", http.StatusOK, true},
		{"oauth2 flows get", http.MethodGet, "/admin/clients/7/oauth2-flows", "", "", "openid authserver:read-clients", "openid authserver:read-users", http.StatusOK, false},
		{"oauth2 flows post", http.MethodPost, "/admin/clients/7/oauth2-flows", "authCodeEnabled=on&pkceRequired=global&implicitGrantEnabled=global&ropcEnabled=global", "application/x-www-form-urlencoded", "openid authserver:manage-clients", "openid authserver:read-clients", http.StatusFound, false},
		{"redirect uris get", http.MethodGet, "/admin/clients/7/redirect-uris", "", "", "openid authserver:read-clients", "openid authserver:read-users", http.StatusOK, false},
		{"redirect uris post", http.MethodPost, "/admin/clients/7/redirect-uris", `{"clientId":7,"redirectURIs":[],"expectedRedirectURIs":[]}`, "application/json", "openid authserver:manage-clients", "openid authserver:read-clients", http.StatusOK, true},
		{"sign-out redirect uris get", http.MethodGet, "/admin/clients/7/sign-out-redirect-uris", "", "", "openid authserver:read-clients", "openid authserver:read-users", http.StatusOK, false},
		{"sign-out redirect uris post", http.MethodPost, "/admin/clients/7/sign-out-redirect-uris", `{"clientId":7,"signOutRedirectURIs":[],"expectedSignOutRedirectURIs":[]}`, "application/json", "openid authserver:manage-clients", "openid authserver:read-clients", http.StatusOK, true},
		{"account return uris get", http.MethodGet, "/admin/clients/7/account-return-uris", "", "", "openid authserver:read-clients", "openid authserver:read-users", http.StatusOK, false},
		{"account return uris post", http.MethodPost, "/admin/clients/7/account-return-uris", `{"clientId":7,"accountReturnURIs":[],"expectedAccountReturnURIs":[]}`, "application/json", "openid authserver:manage-clients", "openid authserver:read-clients", http.StatusOK, true},
		{"backchannel logout get", http.MethodGet, "/admin/clients/7/backchannel-logout", "", "", "openid authserver:read-clients", "openid authserver:read-users", http.StatusOK, false},
		{"backchannel logout post", http.MethodPost, "/admin/clients/7/backchannel-logout", "backchannelLogoutSessionRequired=on", "application/x-www-form-urlencoded", "openid authserver:manage-clients", "openid authserver:read-clients", http.StatusFound, false},
		{"web origins get", http.MethodGet, "/admin/clients/7/web-origins", "", "", "openid authserver:read-clients", "openid authserver:read-users", http.StatusOK, false},
		{"web origins post", http.MethodPost, "/admin/clients/7/web-origins", `{"clientId":7,"webOrigins":[],"expectedWebOrigins":[]}`, "application/json", "openid authserver:manage-clients", "openid authserver:read-clients", http.StatusOK, true},
		{"user sessions get", http.MethodGet, "/admin/clients/7/user-sessions", "", "", "openid authserver:read-clients", "openid authserver:read-users", http.StatusOK, false},
		{"user sessions delete post", http.MethodPost, "/admin/clients/7/user-sessions/delete", `{"userSessionId":99}`, "application/json", "openid authserver:read-clients authserver:support-users", "openid authserver:manage-clients", http.StatusOK, true},
		{"permissions get", http.MethodGet, "/admin/clients/7/permissions", "", "", "openid authserver:read-clients", "openid authserver:read-users", http.StatusOK, false},
		{"permissions post", http.MethodPost, "/admin/clients/7/permissions", `{"clientId":7,"assignedPermissionsIds":[],"expectedPermissionIds":[]}`, "application/json", "openid authserver:manage-clients", "openid authserver:read-clients", http.StatusOK, true},
		{"roles get", http.MethodGet, "/admin/clients/7/roles", "", "", "openid authserver:read-clients", "openid authserver:read-users", http.StatusOK, false},
		{"roles post", http.MethodPost, "/admin/clients/7/roles", `{"roleIds":[],"expectedRoleIds":[]}`, "application/json", "openid authserver:manage-clients", "openid authserver:read-clients", http.StatusOK, true},
		{"groups get", http.MethodGet, "/admin/clients/7/groups", "", "", "openid authserver:read-clients", "openid authserver:read-users", http.StatusOK, false},
		{"groups holdings get", http.MethodGet, "/admin/clients/7/groups/5/holdings", "", "", "openid authserver:read-clients", "openid authserver:read-users", http.StatusOK, true},
		{"groups post", http.MethodPost, "/admin/clients/7/groups", `{"groupIds":[],"expectedGroupIds":[]}`, "application/json", "openid authserver:manage-clients", "openid authserver:read-clients", http.StatusOK, true},
		{"introspection get", http.MethodGet, "/admin/clients/7/introspection", "", "", "openid authserver:read-clients", "openid authserver:read-users", http.StatusOK, false},
		{"introspection post", http.MethodPost, "/admin/clients/7/introspection", `{"resourceIds":[],"expectedResourceIds":[]}`, "application/json", "openid authserver:manage-clients", "openid authserver:read-clients", http.StatusOK, true},
		{"legal documents get", http.MethodGet, "/admin/clients/7/legal-documents", "", "", "openid authserver:read-clients", "openid authserver:read-users", http.StatusOK, false},
		{"logo get", http.MethodGet, "/admin/clients/7/logo", "", "", "openid authserver:read-clients", "openid authserver:read-users", http.StatusOK, false},
		{"logo post", http.MethodPost, "/admin/clients/7/logo", multipartBody, "multipart/form-data; boundary=" + multipartBoundary, "openid authserver:manage-clients", "openid authserver:read-clients", http.StatusOK, true},
		{"logo delete", http.MethodDelete, "/admin/clients/7/logo", "", "", "openid authserver:manage-clients", "openid authserver:read-clients", http.StatusOK, true},
		{"delete get", http.MethodGet, "/admin/clients/7/delete", "", "", "openid authserver:manage-clients", "openid authserver:read-clients", http.StatusOK, false},
		{"delete post", http.MethodPost, "/admin/clients/7/delete", "clientIdentifier=orders-app", "application/x-www-form-urlencoded", "openid authserver:manage-clients", "openid authserver:read-clients", http.StatusFound, false},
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
					"refused scope %q must redirect to /unauthorized, got %q", tc.refusedScope, gotRefused.Header().Get("Location"))
			}
			assert.False(t, called, "refused route %s %s must not call the Admin API", tc.method, tc.path)
		})
	}

	t.Run("client tabs use lookups and globalSettings rather than full settings, brands, resources or secret reads", func(t *testing.T) {
		var mu sync.Mutex
		var paths []string
		recordAPI := func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			paths = append(paths, r.Method+" "+r.URL.Path)
			mu.Unlock()
			apiStub(w, r)
		}

		// read-clients reads no secret, no full settings, no full brands, no full resources, and no lookup resources.
		sReader, cookiesReader := newSignedInConsole(t, "openid authserver:read-clients", recordAPI)
		for _, path := range []string{
			"/admin/clients/7/settings",
			"/admin/clients/7/tokens",
			"/admin/clients/7/authentication",
			"/admin/clients/7/oauth2-flows",
			"/admin/clients/7/redirect-uris",
			"/admin/clients/7/sign-out-redirect-uris",
			"/admin/clients/7/account-return-uris",
			"/admin/clients/7/backchannel-logout",
			"/admin/clients/7/permissions",
			"/admin/clients/7/introspection",
			"/admin/clients/7/roles",
			"/admin/clients/7/groups",
		} {
			rec := serveReq(sReader, http.MethodGet, path, "", "", cookiesReader, false)
			require.Equal(t, http.StatusOK, rec.Code, path)
		}

		mu.Lock()
		gotReaderPaths := append([]string(nil), paths...)
		paths = nil
		mu.Unlock()

		assert.Contains(t, gotReaderPaths, "GET /api/v1/admin/lookups/brands")
		assert.Contains(t, gotReaderPaths, "GET /api/v1/admin/clients/7/effective-permissions")
		assert.Contains(t, gotReaderPaths, "GET /api/v1/admin/clients/7/groups")
		assert.Contains(t, gotReaderPaths, "GET /api/v1/admin/groups/5/holdings")
		for _, forbidden := range []string{
			"GET /api/v1/admin/brands",
			"GET /api/v1/admin/settings/general",
			"GET /api/v1/admin/settings/tokens",
			"GET /api/v1/admin/clients/7/secret",
			"GET /api/v1/admin/resources",
			"GET /api/v1/admin/lookups/resources",
			"GET /api/v1/admin/groups",
			"GET /api/v1/admin/groups/5",
			"GET /api/v1/admin/lookups/groups",
		} {
			assert.NotContains(t, gotReaderPaths, forbidden)
		}

		// manage-clients uses lookup resources on Permissions and Introspection (never /api/v1/admin/resources),
		// and lookup groups on Groups (never /api/v1/admin/groups or /api/v1/admin/groups/5).
		sWriter, cookiesWriter := newSignedInConsole(t, "openid authserver:manage-clients", recordAPI)
		for _, path := range []string{"/admin/clients/7/permissions", "/admin/clients/7/introspection", "/admin/clients/7/groups"} {
			rec := serveReq(sWriter, http.MethodGet, path, "", "", cookiesWriter, false)
			require.Equal(t, http.StatusOK, rec.Code, path)
		}

		mu.Lock()
		gotWriterPaths := append([]string(nil), paths...)
		mu.Unlock()
		assert.Contains(t, gotWriterPaths, "GET /api/v1/admin/lookups/resources")
		assert.Contains(t, gotWriterPaths, "GET /api/v1/admin/clients/7/effective-permissions")
		assert.NotContains(t, gotWriterPaths, "GET /api/v1/admin/resources")
		assert.Contains(t, gotWriterPaths, "GET /api/v1/admin/lookups/groups")
		assert.NotContains(t, gotWriterPaths, "GET /api/v1/admin/groups")
		assert.NotContains(t, gotWriterPaths, "GET /api/v1/admin/groups/5")
	})
}
