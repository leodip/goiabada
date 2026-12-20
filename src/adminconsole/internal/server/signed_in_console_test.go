package server

import (
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/leodip/goiabada/core/routing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/config"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient/oauthclienttest"
	"github.com/leodip/goiabada/adminconsole/internal/publicsettings"
	"github.com/leodip/goiabada/adminconsole/internal/sessionkeys"
	"github.com/leodip/goiabada/adminconsole/internal/upstreammetrics"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/metrics"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/leodip/goiabada/core/sessionstore"
)

// newSignedInConsole is the real route table over a registry composed as main composes it, and the
// cookies of a session it accepts: a signed ID token for the console's client and a token response
// granting scope, past the whole adminGroupAuth chain. The auth server behind it answers the public
// settings and the JWKS itself and hands every other request, the admin API's, to adminAPI. The
// tests that reach a page as a signed-in user build that user here, so a change to what the console
// accepts as a session is made once.
func newSignedInConsole(t *testing.T, scope string, adminAPI http.HandlerFunc) (*Server, []*http.Cookie) {
	t.Helper()
	return newSignedInConsoleServedBy(t, newTestSessionStore(), scope, adminAPI, httptest.NewServer, nil, "")
}

// newSignedInConsoleWithBrand is newSignedInConsole with the auth server publishing brand, the
// public settings' brand member as JSON.
func newSignedInConsoleWithBrand(t *testing.T, scope, brand string, adminAPI http.HandlerFunc) (*Server, []*http.Cookie) {
	t.Helper()
	return newSignedInConsoleServedBy(t, newTestSessionStore(), scope, adminAPI, httptest.NewServer, nil, brand)
}

// newSignedInConsoleOverTLS is newSignedInConsole with the auth server served over TLS under a
// certificate the system roots do not hold, and the root pool holding it handed to the server and
// the clients composed beside it, as main hands them the pool GOIABADA_ADMINCONSOLE_INTERNAL_CA_FILE
// names (#525).
func newSignedInConsoleOverTLS(t *testing.T, scope string, adminAPI http.HandlerFunc) (*Server, []*http.Cookie) {
	t.Helper()
	var roots *x509.CertPool
	serve := func(handler http.Handler) *httptest.Server {
		server := httptest.NewTLSServer(handler)
		roots = x509.NewCertPool()
		roots.AddCert(server.Certificate())
		return server
	}
	return newSignedInConsoleServedBy(t, newTestSessionStore(), scope, adminAPI, serve, func() *x509.CertPool { return roots }, "")
}

// newSignedInConsoleServedBy is newSignedInConsole with the auth server started by serve, and the
// root pool rootCAs answers, nil for the system roots, handed to everything that calls it. brand is
// the public settings' brand member as JSON, empty for none.
func newSignedInConsoleServedBy(t *testing.T, store *sessionstore.ServerSideStore, scope string, adminAPI http.HandlerFunc,
	serve func(http.Handler) *httptest.Server, rootCAs func() *x509.CertPool, brand string) (*Server, []*http.Cookie) {
	t.Helper()
	signing, _ := oauthclienttest.Keys(t)
	authServer := serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/public/settings":
			settings := `{"appName":"Goiabada Test","issuer":"` + oauthclienttest.Issuer + `"`
			if brand != "" {
				settings += `,"brand":` + brand
			}
			_, _ = w.Write([]byte(settings + `}`))
		case "/certs":
			assert.NoError(t, json.NewEncoder(w).Encode(oauth.JWKS{
				Keys: []oauth.JWK{oauthclienttest.JWKFromPublicKey("key-1", &signing.PublicKey)}}))
		default:
			adminAPI(w, r)
		}
	}))
	t.Cleanup(authServer.Close)

	cfg := &config.Config{
		AdminConsole: config.AdminConsoleConfig{BaseURL: "https://console.example.test"},
		AuthServer:   config.AuthServerConfig{BaseURL: authServer.URL},
	}
	var roots *x509.CertPool
	if rootCAs != nil {
		roots = rootCAs()
	}
	registry := metrics.NewRegistry()
	upstream := upstreammetrics.Register(registry)
	cache := publicsettings.NewCache(publicsettings.NewClient(authServer.URL, roots, upstream), publicsettings.DefaultTTL, registry)
	client := oauthclient.NewAuthServerHTTPClient(roots)
	tokenClient := oauthclient.NewTokenClient(oauthclient.TokenEndpointURL(authServer.URL), builtin.AdminConsoleClientIdentifier, "the-secret", client, upstream)
	s := NewServer(routing.New(), store, cache, nil, cfg, client, roots, tokenClient, registry, upstream, nil)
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
		Scope:       scope,
	})
	sess.Values[sessionkeys.JWTExpiresAt] = time.Now().Add(time.Hour).Unix()
	saved := httptest.NewRecorder()
	require.NoError(t, store.Save(seed, saved, sess))
	return s, saved.Result().Cookies()
}
