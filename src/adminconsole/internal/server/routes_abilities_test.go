package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/config"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient/oauthclienttest"
	"github.com/leodip/goiabada/adminconsole/internal/publicsettings"
	"github.com/leodip/goiabada/adminconsole/internal/sessionkeys"
	"github.com/leodip/goiabada/adminconsole/internal/upstreammetrics"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/metrics"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/leodip/goiabada/core/routing"
)

// The shared permission picker is Slice 1's tracer route: it declares lookup.permissions and reads
// the names-only permissions lookup rather than the full resources read (#1127).
func TestInitRoutes_GetPermissionsTracerRouteOpensForLookupPermissions(t *testing.T) {
	t.Run("holder of grant-permissions opens the picker and reads the lookup", func(t *testing.T) {
		var mu sync.Mutex
		var paths []string
		s, cookies := newSignedInConsole(t, "openid authserver:grant-permissions", func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			paths = append(paths, r.URL.Path)
			mu.Unlock()
			switch r.URL.Path {
			case "/api/v1/admin/lookups/resources":
				_, _ = w.Write([]byte(`{"resources":[{"id":7,"resourceIdentifier":"orders"}]}`))
			default:
				_, _ = w.Write([]byte(`{"permissions":[{"id":3,"permissionIdentifier":"read","description":"Read items"}]}`))
			}
		})

		rec := serveRouting(s, http.MethodGet, "/admin/get-permissions?resourceId=7", nil, cookies...)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.JSONEq(t, `{"Permissions":[{"id":3,"permissionIdentifier":"read","description":"Read items"}]}`, rec.Body.String())

		mu.Lock()
		gotPaths := append([]string(nil), paths...)
		mu.Unlock()
		assert.Equal(t, []string{"/api/v1/admin/lookups/resources/7/permissions", "/api/v1/admin/lookups/resources"}, gotPaths)
	})

	t.Run("holder without lookup.permissions is refused before calling the Admin API", func(t *testing.T) {
		called := false
		s, cookies := newSignedInConsole(t, "openid authserver:read-settings", func(w http.ResponseWriter, r *http.Request) {
			called = true
			w.WriteHeader(http.StatusOK)
		})

		rec := serveRouting(s, http.MethodGet, "/admin/get-permissions?resourceId=7", nil, cookies...)
		assert.Equal(t, http.StatusFound, rec.Code)
		assert.Equal(t, "/unauthorized?return_to=%2Fadmin%2Fget-permissions%3FresourceId%3D7", rec.Header().Get("Location"))
		assert.False(t, called, "refused route must not call the Admin API")
	})

	t.Run("page script refused at its route declaration gets 403 JSON refusal", func(t *testing.T) {
		called := false
		s, cookies := newSignedInConsole(t, "openid authserver:read-settings", func(w http.ResponseWriter, r *http.Request) {
			called = true
			w.WriteHeader(http.StatusOK)
		})

		rec := serveWithCookies(s, http.MethodGet, "/admin/get-permissions?resourceId=7", cookies, map[string]string{
			"X-Requested-With": "XMLHttpRequest",
		})
		assert.Equal(t, http.StatusForbidden, rec.Code)
		assert.Equal(t, "application/json", rec.Header().Get("Content-Type"))
		assert.JSONEq(t, `{"error":"insufficient_scope","error_description":"You don't have permission to perform this action."}`, rec.Body.String())
		assert.False(t, called, "refused route must not call the Admin API")
	})
}

// POST /auth/sign-in-again is under the origin check, drops the console session, and starts a new
// sign-in returning to the validated console path (or home when absent or invalid) (#1127 decision 19).
func TestInitRoutes_SignInAgainPost(t *testing.T) {
	t.Run("cross-site POST is refused by the origin check without dropping the session", func(t *testing.T) {
		s, cookies := newSignedInConsole(t, "openid authserver:manage-account", func(w http.ResponseWriter, r *http.Request) {
			http.NotFound(w, r)
		})

		rec := serveWithCookies(s, http.MethodPost, "/auth/sign-in-again", cookies, map[string]string{
			"Sec-Fetch-Site": "cross-site",
		})
		assert.Equal(t, http.StatusForbidden, rec.Code)
		assert.True(t, storedTokens(t, s, cookies), "cross-site POST must not drop the console session")
	})

	t.Run("same-origin POST drops the console session and re-authorizes with the return path", func(t *testing.T) {
		s, cookies := newSignedInConsole(t, "openid authserver:manage-account", func(w http.ResponseWriter, r *http.Request) {
			http.NotFound(w, r)
		})

		req := httptest.NewRequest(http.MethodPost, "/auth/sign-in-again", strings.NewReader("return_to=%2Fadmin%2Fusers%2F7%2Fauthentication"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		s.router.ServeHTTP(rec, req)

		require.Equal(t, http.StatusFound, rec.Code)
		loc := rec.Header().Get("Location")
		assert.Contains(t, loc, "/auth/authorize?")
		assert.False(t, storedTokens(t, s, cookies), "console session tokens must be dropped")

		// Check the sealed handshake cookie carries the return path.
		handshakeName := s.sessionStore.CookieName(oauthclient.SignInHandshakeCookie)
		var sealed string
		for _, c := range rec.Result().Cookies() {
			if c.Name == handshakeName {
				sealed = c.Value
			}
		}
		require.NotEmpty(t, sealed, "sign-in handshake cookie must be set")
		values, err := s.sessionStore.OpenCookieValues(oauthclient.SignInHandshakeCookie, sealed)
		require.NoError(t, err)
		assert.Equal(t, "https://console.example.test/admin/users/7/authentication", values[sessionkeys.RedirectBack])
	})

	t.Run("invalid return_to falls back to the console home page", func(t *testing.T) {
		s, cookies := newSignedInConsole(t, "openid authserver:manage-account", func(w http.ResponseWriter, r *http.Request) {
			http.NotFound(w, r)
		})

		req := httptest.NewRequest(http.MethodPost, "/auth/sign-in-again", strings.NewReader("return_to=https%3A%2F%2Fevil.example%2Fphish"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		s.router.ServeHTTP(rec, req)

		require.Equal(t, http.StatusFound, rec.Code)
		handshakeName := s.sessionStore.CookieName(oauthclient.SignInHandshakeCookie)
		var sealed string
		for _, c := range rec.Result().Cookies() {
			if c.Name == handshakeName {
				sealed = c.Value
			}
		}
		require.NotEmpty(t, sealed)
		values, err := s.sessionStore.OpenCookieValues(oauthclient.SignInHandshakeCookie, sealed)
		require.NoError(t, err)
		assert.Equal(t, "https://console.example.test/", values[sessionkeys.RedirectBack])
	})

	t.Run("session-ended return path survives reloading the home page before starting sign-in", func(t *testing.T) {
		s, cookies := newSignedInConsole(t, "openid authserver:support-users", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error_code":"invalid_token"}`))
		})

		page := serveWithCookies(s, http.MethodGet, "/admin/users/6/authentication?page=2", cookies, nil)
		require.Equal(t, http.StatusFound, page.Code)
		require.Equal(t, "/auth/session-ended?return_to=%2Fadmin%2Fusers%2F6%2Fauthentication%3Fpage%3D2", page.Header().Get("Location"))
		ended := serveWithCookies(s, http.MethodGet, page.Header().Get("Location"), cookies, nil)
		require.Equal(t, http.StatusFound, ended.Code)
		assert.Equal(t, "/", ended.Header().Get("Location"))

		firstHome := serveWithCookies(s, http.MethodGet, "/", cookies, nil)
		require.Equal(t, http.StatusOK, firstHome.Code)
		assert.Contains(t, firstHome.Body.String(), `href="/admin/users/6/authentication?page=2"`)

		secondHome := serveWithCookies(s, http.MethodGet, "/", cookies, nil)
		require.Equal(t, http.StatusOK, secondHome.Code)
		assert.Contains(t, secondHome.Body.String(), `href="/admin/users/6/authentication?page=2"`)

		startSignIn := serveWithCookies(s, http.MethodGet, "/admin/users/6/authentication?page=2", cookies, nil)
		require.Equal(t, http.StatusFound, startSignIn.Code)
		assert.Contains(t, startSignIn.Header().Get("Location"), "/auth/authorize?")

		handshakeName := s.sessionStore.CookieName(oauthclient.SignInHandshakeCookie)
		var sealed string
		for _, c := range startSignIn.Result().Cookies() {
			if c.Name == handshakeName {
				sealed = c.Value
			}
		}
		require.NotEmpty(t, sealed)
		values, err := s.sessionStore.OpenCookieValues(oauthclient.SignInHandshakeCookie, sealed)
		require.NoError(t, err)
		assert.Equal(t, "https://console.example.test/admin/users/6/authentication?page=2", values[sessionkeys.RedirectBack])
	})
}

// /admin lands on the first section in menu order, sends anonymous visitors to sign in (carrying
// safe mode), refuses visitors for whom no admin page opens, and Administration links to /admin
// signed in and signed out alike (#1127 decisions 8 and 9).
func TestInitRoutes_AdminLandingAndLinks(t *testing.T) {
	t.Run("signed out /admin starts sign-in and carries safe mode", func(t *testing.T) {
		s, authServerURL := newRoutingTestServer(t)

		rec := serveRouting(s, http.MethodGet, "/admin", nil)
		require.Equal(t, http.StatusFound, rec.Code)
		assert.True(t, strings.HasPrefix(rec.Header().Get("Location"), authServerURL+"/auth/authorize?"),
			"Location: %s", rec.Header().Get("Location"))
		assert.NotContains(t, rec.Header().Get("Location"), "goiabada_safe_mode")

		safe := serveRouting(s, http.MethodGet, "/admin?goiabada_safe_mode=true", nil)
		require.Equal(t, http.StatusFound, safe.Code)
		loc := safe.Header().Get("Location")
		require.True(t, strings.HasPrefix(loc, authServerURL+"/auth/authorize?"), "Location: %s", loc)
		q, err := url.ParseQuery(strings.TrimPrefix(loc, authServerURL+"/auth/authorize?"))
		require.NoError(t, err)
		assert.Equal(t, []string{"true"}, q["goiabada_safe_mode"])
	})

	t.Run("signed in with manage lands on /admin/clients", func(t *testing.T) {
		s, cookies := newSignedInConsole(t, "openid authserver:manage", func(w http.ResponseWriter, r *http.Request) {
			http.NotFound(w, r)
		})

		rec := serveRouting(s, http.MethodGet, "/admin", nil, cookies...)
		require.Equal(t, http.StatusFound, rec.Code)
		assert.Equal(t, "https://console.example.test/admin/clients", rec.Header().Get("Location"))
	})

	t.Run("signed in without any open admin page is sent to /unauthorized", func(t *testing.T) {
		for _, scope := range []string{"openid authserver:manage-account", "openid authserver:browser-sessions"} {
			s, cookies := newSignedInConsole(t, scope, func(w http.ResponseWriter, r *http.Request) {
				http.NotFound(w, r)
			})

			rec := serveRouting(s, http.MethodGet, "/admin", nil, cookies...)
			require.Equal(t, http.StatusFound, rec.Code, scope)
			assert.Equal(t, "/unauthorized?return_to=%2Fadmin", rec.Header().Get("Location"), scope)
		}
	})

	t.Run("home page and user menu link Administration to /admin", func(t *testing.T) {
		s, _ := newRoutingTestServer(t)

		homeOut := serveRouting(s, http.MethodGet, "/", nil)
		require.Equal(t, http.StatusOK, homeOut.Code)
		assert.Contains(t, homeOut.Body.String(), `href="/admin"`)
		assert.NotContains(t, homeOut.Body.String(), `href="/admin/clients"`)

		safeHome := serveRouting(s, http.MethodGet, "/?goiabada_safe_mode=true", nil)
		require.Equal(t, http.StatusOK, safeHome.Code)
		assert.Contains(t, safeHome.Body.String(), `href="/admin?goiabada_safe_mode=true"`)

		signedIn, cookies := newSignedInConsole(t, "openid authserver:manage authserver:manage-account", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"user":{"id":1,"email":"admin@example.test"}}`))
		})
		homeIn := serveRouting(signedIn, http.MethodGet, "/", nil, cookies...)
		require.Equal(t, http.StatusOK, homeIn.Code)
		assert.Contains(t, homeIn.Body.String(), `href="/admin"`)
		assert.NotContains(t, homeIn.Body.String(), `href="/admin/clients"`)

		accountPage := serveRouting(signedIn, http.MethodGet, "/account/profile", nil, cookies...)
		require.Equal(t, http.StatusOK, accountPage.Code)
		assert.Contains(t, accountPage.Body.String(), `<a class="user-menu-link" href="/admin">`)
		assert.NotContains(t, accountPage.Body.String(), `<a class="user-menu-link" href="/admin/clients">`)
	})
}

// Sign-in asks for the scopes /api/public/settings lists plus the four always-sent scopes, or the
// legacy five against an older auth server that lists none, never adding the route's scopes (#1127
// decisions 3 and 4). Both ordinary sign-in and the Your data step-up use the request's settings.
func TestInitRoutes_SignInScopeComesFromPublicSettings(t *testing.T) {
	allSixteen := abilities.AdminAPIScopes()
	expectedWithList := []string{
		"authserver:admin-read",
		"authserver:grant-permissions",
		"authserver:manage",
		"authserver:manage-account",
		"authserver:manage-branding",
		"authserver:manage-clients",
		"authserver:manage-keys",
		"authserver:manage-legal-documents",
		"authserver:manage-resources",
		"authserver:manage-roles",
		"authserver:manage-settings",
		"authserver:manage-users",
		"authserver:read-audit-log",
		"authserver:read-clients",
		"authserver:read-settings",
		"authserver:read-users",
		"authserver:support-users",
		"email",
		"openid",
		"profile",
	}
	expectedLegacy := []string{
		"authserver:manage",
		"authserver:manage-account",
		"email",
		"openid",
		"profile",
	}

	newServerWithConsoleScopes := func(t *testing.T, consoleScopes []string) (*Server, string) {
		t.Helper()
		authServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/public/settings" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			payload := map[string]any{
				"appName": "Goiabada Test",
				"issuer":  "https://auth.example.test",
			}
			if consoleScopes != nil {
				payload["adminConsoleScopes"] = consoleScopes
			}
			assert.NoError(t, json.NewEncoder(w).Encode(payload))
		}))
		t.Cleanup(authServer.Close)

		cfg := &config.Config{
			AdminConsole: config.AdminConsoleConfig{BaseURL: "https://console.example.test"},
			AuthServer:   config.AuthServerConfig{BaseURL: authServer.URL},
		}
		registry := metrics.NewRegistry()
		upstream := upstreammetrics.Register(registry)
		cache := publicsettings.NewCache(publicsettings.NewClient(authServer.URL, nil, upstream), publicsettings.DefaultTTL, registry)
		s := NewServer(routing.New(), newTestSessionStore(), cache, nil, cfg, oauthclient.NewAuthServerHTTPClient(nil), nil, nil, registry, upstream, nil)
		s.registerRoutes()
		return s, authServer.URL
	}

	t.Run("ordinary sign-in with sixteen console scopes", func(t *testing.T) {
		s, authURL := newServerWithConsoleScopes(t, allSixteen)
		rec := serveRouting(s, http.MethodGet, "/admin/users", nil)
		require.Equal(t, http.StatusFound, rec.Code)
		loc := rec.Header().Get("Location")
		require.True(t, strings.HasPrefix(loc, authURL+"/auth/authorize?"), loc)
		q, err := url.ParseQuery(strings.TrimPrefix(loc, authURL+"/auth/authorize?"))
		require.NoError(t, err)
		assert.Equal(t, strings.Join(expectedWithList, " "), q.Get("scope"))
	})

	t.Run("ordinary sign-in against older auth server listing no scopes", func(t *testing.T) {
		s, authURL := newServerWithConsoleScopes(t, nil)
		rec := serveRouting(s, http.MethodGet, "/admin/users", nil)
		require.Equal(t, http.StatusFound, rec.Code)
		loc := rec.Header().Get("Location")
		require.True(t, strings.HasPrefix(loc, authURL+"/auth/authorize?"), loc)
		q, err := url.ParseQuery(strings.TrimPrefix(loc, authURL+"/auth/authorize?"))
		require.NoError(t, err)
		assert.Equal(t, strings.Join(expectedLegacy, " "), q.Get("scope"))
	})

	newSignedInServerWithConsoleScopes := func(t *testing.T, consoleScopes []string) (*Server, []*http.Cookie, string) {
		t.Helper()
		signing, _ := oauthclienttest.Keys(t)
		authServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/api/public/settings":
				payload := map[string]any{
					"appName": "Goiabada Test",
					"issuer":  oauthclienttest.Issuer,
				}
				if consoleScopes != nil {
					payload["adminConsoleScopes"] = consoleScopes
				}
				assert.NoError(t, json.NewEncoder(w).Encode(payload))
			case "/certs":
				assert.NoError(t, json.NewEncoder(w).Encode(oauth.JWKS{
					Keys: []oauth.JWK{oauthclienttest.JWKFromPublicKey("key-1", &signing.PublicKey)},
				}))
			case "/api/v1/account/export":
				w.WriteHeader(http.StatusUnauthorized)
				assert.NoError(t, json.NewEncoder(w).Encode(api.ErrorResponse{
					ErrorCode:        "INSUFFICIENT_USER_AUTHENTICATION",
					ErrorDescription: "Please sign in again.",
				}))
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(authServer.Close)

		cfg := &config.Config{
			AdminConsole: config.AdminConsoleConfig{BaseURL: "https://console.example.test"},
			AuthServer:   config.AuthServerConfig{BaseURL: authServer.URL},
		}
		registry := metrics.NewRegistry()
		upstream := upstreammetrics.Register(registry)
		cache := publicsettings.NewCache(publicsettings.NewClient(authServer.URL, nil, upstream), publicsettings.DefaultTTL, registry)
		store := newTestSessionStore()
		s := NewServer(routing.New(), store, cache, nil, cfg, oauthclient.NewAuthServerHTTPClient(nil), nil, nil, registry, upstream, nil)
		s.registerRoutes()

		claims := oauthclienttest.ValidClaims()
		claims["aud"] = builtin.AdminConsoleClientIdentifier
		sessionkeys.RegisterStoredTokenResponse()
		seed := httptest.NewRequest(http.MethodGet, "/", nil)
		sess, err := store.Get(seed, builtin.AdminConsoleSessionName)
		require.NoError(t, err)
		sess.Values[sessionkeys.JWT] = sessionkeys.StoreTokenResponse(oauth.TokenResponse{
			AccessToken: "an-access-token",
			IDToken:     oauthclienttest.SignRS256(t, signing, "key-1", claims),
			TokenType:   "Bearer",
			Scope:       "openid email profile authserver:manage-account",
		})
		sess.Values[sessionkeys.JWTExpiresAt] = time.Now().Add(time.Hour).Unix()
		saved := httptest.NewRecorder()
		require.NoError(t, store.Save(seed, saved, sess))
		return s, saved.Result().Cookies(), authServer.URL
	}

	t.Run("Your data step-up computes scopes from the request's public settings", func(t *testing.T) {
		for _, tc := range []struct {
			name          string
			consoleScopes []string
			wantScope     string
		}{
			{"with sixteen console scopes", allSixteen, strings.Join(expectedWithList, " ")},
			{"against older auth server listing no scopes", nil, strings.Join(expectedLegacy, " ")},
		} {
			t.Run(tc.name, func(t *testing.T) {
				s, cookies, authURL := newSignedInServerWithConsoleScopes(t, tc.consoleScopes)
				rec := serveWithCookies(s, http.MethodPost, "/account/data", cookies, map[string]string{
					"Origin":         "https://console.example.test",
					"Sec-Fetch-Site": "same-origin",
				})
				require.Equal(t, http.StatusFound, rec.Code)
				loc := rec.Header().Get("Location")
				require.True(t, strings.HasPrefix(loc, authURL+"/auth/authorize?"), loc)
				q, err := url.ParseQuery(strings.TrimPrefix(loc, authURL+"/auth/authorize?"))
				require.NoError(t, err)
				assert.Equal(t, tc.wantScope, q.Get("scope"))
				assert.Equal(t, "login", q.Get("prompt"))
				assert.Equal(t, "urn:goiabada:level2_optional", q.Get("acr_values"))
			})
		}
	})

	t.Run("Sign in again computes scopes from the request's public settings", func(t *testing.T) {
		for _, tc := range []struct {
			name          string
			consoleScopes []string
			wantScope     string
		}{
			{"with sixteen console scopes", allSixteen, strings.Join(expectedWithList, " ")},
			{"against older auth server listing no scopes", nil, strings.Join(expectedLegacy, " ")},
		} {
			t.Run(tc.name, func(t *testing.T) {
				s, cookies, authURL := newSignedInServerWithConsoleScopes(t, tc.consoleScopes)
				rec := serveWithCookies(s, http.MethodPost, "/auth/sign-in-again", cookies, map[string]string{
					"Origin":         "https://console.example.test",
					"Sec-Fetch-Site": "same-origin",
				})
				require.Equal(t, http.StatusFound, rec.Code)
				loc := rec.Header().Get("Location")
				require.True(t, strings.HasPrefix(loc, authURL+"/auth/authorize?"), loc)
				q, err := url.ParseQuery(strings.TrimPrefix(loc, authURL+"/auth/authorize?"))
				require.NoError(t, err)
				assert.Equal(t, tc.wantScope, q.Get("scope"))
			})
		}
	})
}
