package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/config"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/parkedrequest"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/hashutil"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/routing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// TestLogoutRateLimiter_MountedChain verifies Decision 5 of #948 on the full production middleware
// chain (registerRoutes: RealIP, CORS, CSRF origin check, settings, session, LimitLogout and the
// logout handlers):
//
//   - a cross-site POST without an id_token_hint is still refused 403 by the origin check before
//     the route and spends none of the logout budget;
//   - every POST that reaches /auth/logout (valid hinted POST that parks a row, invalid hinted
//     POST, or same-origin hintless POST) spends the logout budget of 120 per minute per IPv4
//     address or IPv6 /64, refusing the 121st with 429 Too Many Requests, Retry-After: 60, the
//     "Too many attempts" page, goiabada_rate_limit_refusals_total{limiter="logout"}, and a
//     rate_limit_exceeded audit event naming limiter "logout";
//   - GET /auth/logout and GET /auth/logout/declined are never rate-limited and spend no budget;
//   - with GOIABADA_AUTHSERVER_RATELIMITER_ENABLED off, POST /auth/logout is not limited.
func TestLogoutRateLimiter_MountedChain(t *testing.T) {
	const (
		clientA   = "203.0.113.10:4000"
		clientB   = "198.51.100.20:4000"
		ipv6A1    = "[2001:db8:cafe:1::1]:4000"
		ipv6A2    = "[2001:db8:cafe:1::2]:5000"
		ipv6A3    = "[2001:db8:cafe:1::3]:6000"
		ipv6Other = "[2001:db8:cafe:2::1]:4000"
	)

	t.Run("cross-site POST without a hint is still 403 before the route and spends no budget", func(t *testing.T) {
		env := newLogoutRateLimitEnv(t, true)
		wantCSRF := i18n.T(context.Background(), "error.csrf_refused")

		// Send more than the full 120 budget as cross-site hintless POSTs: every one must be
		// refused 403 by the CSRF origin check ahead of the route, without parking or counting.
		for i := 0; i < logoutBudget+5; i++ {
			rr := env.serve(logoutCrossSitePost("", clientA))
			require.Equal(t, http.StatusForbidden, rr.Code, "cross-site hintless POST %d must be 403", i+1)
			require.Equal(t, wantCSRF, strings.TrimSpace(rr.Body.String()))
		}
		assert.Equal(t, int64(0), env.parked.Load(), "CSRF-refused POSTs must park nothing")
		assert.Empty(t, env.rateLimitAuditEvents(), "CSRF-refused POSTs must not trigger rate_limit_exceeded")
		assert.Contains(t, scrapeSamples(t, env.server, "goiabada_rate_limit_refusals_total"), `{limiter="logout"} 0`)

		// Immediately after, from the exact same IP, the full 120 budget is still intact.
		for i := 0; i < logoutBudget; i++ {
			rr := env.serve(logoutCrossSitePost("id_token_hint="+url.QueryEscape(env.validIDToken), clientA))
			require.Equal(t, http.StatusSeeOther, rr.Code, "admitted hinted POST %d must park and redirect 303", i+1)
		}
		require.Equal(t, int64(logoutBudget), env.parked.Load())

		// The 121st POST is refused 429 at the route, parks nothing, increments the logout metric,
		// and writes the rate_limit_exceeded audit event naming limiter "logout".
		refused := env.serve(logoutCrossSitePost("id_token_hint="+url.QueryEscape(env.validIDToken), clientA))
		assertRefused(t, refused, logoutWindow, shapeBrowser)
		assert.Empty(t, refused.Header().Get("Location"), "a 429 must not redirect")
		assert.Contains(t, refused.Body.String(), "Too many attempts")
		assert.Equal(t, int64(logoutBudget), env.parked.Load(), "the refused POST must park nothing")

		assert.Contains(t, scrapeSamples(t, env.server, "goiabada_rate_limit_refusals_total"), `{limiter="logout"} 1`)
		events := env.rateLimitAuditEvents()
		require.Len(t, events, 1, "exactly one rate_limit_exceeded audit event per key per window")
		assert.Equal(t, "logout", events[0]["limiter"])
		assert.Equal(t, "203.0.113.10", events[0]["ip"])
	})

	t.Run("counts every POST reaching the route, hinted or hintless, and isolates another IPv4", func(t *testing.T) {
		env := newLogoutRateLimitEnv(t, true)

		// Mix valid hinted cross-site POSTs, invalid hinted cross-site POSTs, and same-origin
		// hintless confirming POSTs: every one reaching /auth/logout spends the same 120 budget.
		for i := 0; i < logoutBudget; i++ {
			var req *http.Request
			switch i % 3 {
			case 0:
				req = logoutCrossSitePost("id_token_hint="+url.QueryEscape(env.validIDToken), clientA)
			case 1:
				req = logoutCrossSitePost("id_token_hint=not-a-jwt", clientA)
			default:
				req = logoutSameOriginPost("", clientA)
			}
			rr := env.serve(req)
			require.NotEqual(t, http.StatusTooManyRequests, rr.Code, "request %d must be admitted", i+1)
			require.NotEqual(t, http.StatusForbidden, rr.Code, "request %d must reach the route", i+1)
		}
		require.Equal(t, int64(logoutBudget/3), env.parked.Load(), "only valid hinted POSTs parked rows")

		// Both a hinted POST and a same-origin hintless POST are refused once the budget is spent.
		assertRefused(t, env.serve(logoutCrossSitePost("id_token_hint="+url.QueryEscape(env.validIDToken), clientA)), logoutWindow, shapeBrowser)
		assertRefused(t, env.serve(logoutSameOriginPost("", clientA)), logoutWindow, shapeBrowser)
		assert.Equal(t, int64(logoutBudget/3), env.parked.Load(), "refused POSTs park nothing")
		assert.Contains(t, scrapeSamples(t, env.server, "goiabada_rate_limit_refusals_total"), `{limiter="logout"} 2`)

		// A second IPv4 address has its own budget.
		rr := env.serve(logoutCrossSitePost("id_token_hint="+url.QueryEscape(env.validIDToken), clientB))
		assert.Equal(t, http.StatusSeeOther, rr.Code, "a second IPv4 address keeps its own budget")
		assert.Equal(t, int64(logoutBudget/3+1), env.parked.Load())
	})

	t.Run("groups IPv6 addresses by /64", func(t *testing.T) {
		env := newLogoutRateLimitEnv(t, true)

		// Split the 120 budget across two distinct host addresses in the same /64.
		for i := 0; i < logoutBudget/2; i++ {
			rr := env.serve(logoutCrossSitePost("id_token_hint=not-a-jwt", ipv6A1))
			require.Equal(t, http.StatusSeeOther, rr.Code, "first host request %d", i+1)
		}
		for i := 0; i < logoutBudget/2; i++ {
			rr := env.serve(logoutCrossSitePost("id_token_hint=not-a-jwt", ipv6A2))
			require.Equal(t, http.StatusSeeOther, rr.Code, "second host request %d", i+1)
		}

		// A third host in the same /64 is refused 429, and the audit event records the /64 block.
		assertRefused(t, env.serve(logoutCrossSitePost("id_token_hint=not-a-jwt", ipv6A3)), logoutWindow, shapeBrowser)
		events := env.rateLimitAuditEvents()
		require.Len(t, events, 1)
		assert.Equal(t, "logout", events[0]["limiter"])
		assert.Equal(t, "2001:db8:cafe:1::", events[0]["ip"])

		// A host in a different /64 keeps its own budget.
		rr := env.serve(logoutCrossSitePost("id_token_hint=not-a-jwt", ipv6Other))
		assert.Equal(t, http.StatusSeeOther, rr.Code, "a different IPv6 /64 has its own budget")
	})

	t.Run("GET /auth/logout and GET /auth/logout/declined are unaffected", func(t *testing.T) {
		env := newLogoutRateLimitEnv(t, true)

		// Sending more than 120 GETs first spends none of the POST budget.
		for i := 0; i < logoutBudget+5; i++ {
			rr := env.serve(logoutGet("/auth/logout", clientA))
			require.Equal(t, http.StatusOK, rr.Code, "GET /auth/logout %d must succeed", i+1)
		}

		// Exhaust POST /auth/logout's full 120 budget from the same IP.
		for i := 0; i < logoutBudget; i++ {
			rr := env.serve(logoutCrossSitePost("id_token_hint=not-a-jwt", clientA))
			require.Equal(t, http.StatusSeeOther, rr.Code, "POST %d must be admitted (GETs spent nothing)", i+1)
		}
		assertRefused(t, env.serve(logoutCrossSitePost("id_token_hint=not-a-jwt", clientA)), logoutWindow, shapeBrowser)

		// Even while POST /auth/logout is refusing this IP with 429, GET /auth/logout (bare, with
		// a well-formed unknown handle exercising the parked-request lookup, or with a hint) and
		// GET /auth/logout/declined keep answering normally.
		unknownHandle := strings.Repeat("A", 43)
		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(env.database, tx)
		env.database.On("GetParkedRequestByEndpointAndHandleHash",
			mock.Anything, tx, string(parkedrequest.EndpointLogout), hashutil.HashString(unknownHandle), mock.Anything).
			Return((*record.ParkedRequest)(nil), nil).Once()

		assert.Equal(t, http.StatusOK, env.serve(logoutGet("/auth/logout", clientA)).Code)
		assert.Equal(t, http.StatusOK, env.serve(logoutGet("/auth/logout?request_handle="+unknownHandle, clientA)).Code)
		assert.Equal(t, http.StatusOK, env.serve(logoutGet("/auth/logout?id_token_hint=not-a-jwt", clientA)).Code)
		assert.Equal(t, http.StatusOK, env.serve(logoutGet("/auth/logout/declined", clientA)).Code)
		env.database.AssertExpectations(t)
	})

	t.Run("with the rate limiter switch off, POST /auth/logout is not limited", func(t *testing.T) {
		env := newLogoutRateLimitEnv(t, false)

		for i := 0; i < logoutBudget+10; i++ {
			rr := env.serve(logoutCrossSitePost("id_token_hint="+url.QueryEscape(env.validIDToken), clientA))
			require.Equal(t, http.StatusSeeOther, rr.Code, "POST %d must succeed with switch off", i+1)
		}
		assert.Equal(t, int64(logoutBudget+10), env.parked.Load())
		assert.Empty(t, env.rateLimitAuditEvents())
	})
}

type logoutRateLimitEnv struct {
	server       *Server
	database     *datamocks.Database
	validIDToken string
	parked       *atomic.Int64
	lastParked   atomic.Pointer[record.ParkedRequest]

	auditMu sync.Mutex
	audits  []*record.AuditLog
}

func (e *logoutRateLimitEnv) serve(r *http.Request) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	e.server.router.ServeHTTP(rr, r)
	return rr
}

func (e *logoutRateLimitEnv) rateLimitAuditEvents() []map[string]any {
	e.auditMu.Lock()
	defer e.auditMu.Unlock()
	var out []map[string]any
	for _, entry := range e.audits {
		if entry.AuditEvent != audit.EventRateLimitExceeded {
			continue
		}
		var details map[string]any
		_ = json.Unmarshal([]byte(entry.Details), &details)
		out = append(out, details)
	}
	return out
}

func newLogoutRateLimitEnv(t *testing.T, rateLimiterEnabled bool) *logoutRateLimitEnv {
	t.Helper()
	return newLogoutRouteEnv(t, routesTestIssuer, rateLimiterEnabled)
}

func newLogoutRouteEnv(t *testing.T, baseURL string, rateLimiterEnabled bool) *logoutRateLimitEnv {
	t.Helper()

	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pubDER, err := x509.MarshalPKIXPublicKey(&privKey.PublicKey)
	require.NoError(t, err)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	now := time.Now().UTC()
	idToken := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": baseURL,
		"sub": routesTestSubject,
		"aud": routesTestClientID,
		"sid": "logout-rate-limit-sid",
		"iat": now.Unix(),
		"exp": now.Add(time.Hour).Unix(),
		"typ": "ID",
	})
	signedToken, err := idToken.SignedString(privKey)
	require.NoError(t, err)

	settings := routesTestSettings()
	settings.Issuer = baseURL
	settings.AuditLogsInDatabaseEnabled = true

	database := datamocks.NewDatabase(t)
	database.On("PoolStats").Return(testPoolStats).Maybe()
	database.On("WebOriginExists", mock.Anything, mock.Anything, mock.Anything).Return(false, nil).Maybe()
	database.On("GetSettingsByID", mock.Anything, mock.Anything, int64(1)).Return(settings, nil).Maybe()
	database.On("GetDefaultBrand", mock.Anything, mock.Anything).Return(nil, nil).Maybe()
	database.On("GetCurrentSigningKey", mock.Anything, mock.Anything).Return(&record.KeyPair{
		PublicKeyPEM: pubPEM,
	}, nil).Maybe()
	database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, routesTestClientID).
		Return(&record.Client{ID: 1, ClientIdentifier: routesTestClientID, Enabled: true}, nil).Maybe()
	database.On("ClientHasLogo", mock.Anything, mock.Anything, int64(1)).Return(false, nil).Maybe()
	database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "logout-rate-limit-sid").
		Return((*record.UserSession)(nil), nil).Maybe()

	env := &logoutRateLimitEnv{
		database:     database,
		validIDToken: signedToken,
		parked:       &atomic.Int64{},
	}
	database.On("CreateParkedRequest", mock.Anything, mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) {
			env.parked.Add(1)
			env.lastParked.Store(args.Get(2).(*record.ParkedRequest))
		}).Return(nil).Maybe()
	database.On("CreateAuditLog", mock.Anything, mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) {
			entry := args.Get(2).(*record.AuditLog)
			env.auditMu.Lock()
			env.audits = append(env.audits, entry)
			env.auditMu.Unlock()
		}).Return(nil).Maybe()

	cfg := &config.Config{}
	cfg.AuthServer.BaseURL = baseURL
	cfg.AuthServer.RateLimiterEnabled = rateLimiterEnabled
	cfg.AuthServer.ProfilePictureMaxSizeBytes = testProfilePictureMaxSizeBytes

	s := NewServer(routing.New(), database, newTestSessionStore(), nil, nil, cfg, testTokenProofs(t))
	s.registerRoutes()
	t.Cleanup(func() { s.jobs.Wait(10 * time.Second) })
	env.server = s
	return env
}

func logoutCrossSitePost(body, remoteAddr string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/auth/logout", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", foreignOrigin)
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	r.RemoteAddr = remoteAddr
	return r
}

func logoutSameOriginPost(body, remoteAddr string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/auth/logout", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.RemoteAddr = remoteAddr
	return r
}

func logoutGet(target, remoteAddr string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, target, nil)
	r.RemoteAddr = remoteAddr
	return r
}
