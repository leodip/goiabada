package server

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/handlers/accountcardhandlers"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestAccountCardRegistry_SlugsAndRoutesAreConsistent(t *testing.T) {
	cards := accountcardhandlers.Cards()
	require.Len(t, cards, 13, "expected 13 canonical account cards")

	forbidden := map[string]bool{
		"launch":   true,
		"register": true,
		"activate": true,
		"deleted":  true,
		"cancel":   true,
		"done":     true,
	}
	seen := make(map[string]bool, len(cards))
	for _, slug := range cards {
		assert.NotEmpty(t, slug)
		assert.False(t, forbidden[slug], "card slug %q collides with reserved account path", slug)
		assert.False(t, seen[slug], "duplicate card slug %q", slug)
		seen[slug] = true
		assert.True(t, accountcardhandlers.IsValidCard(slug))
	}
	assert.False(t, accountcardhandlers.IsValidCard("launch"))
	assert.False(t, accountcardhandlers.IsValidCard("change-password"))

	// CSRF policy must contain the exact 13 launch paths derived from the canonical registry
	// with no /account/launch/ prefix exemption and no /account/* conditional exemption.
	policy := csrfPolicy()
	for _, p := range policy.Prefixes {
		assert.False(t, strings.HasPrefix(p, "/account"), "account routes must never use CSRF prefix exemptions: %q", p)
	}
	for p := range policy.Conditional {
		assert.False(t, strings.HasPrefix(p, "/account"), "account routes must never use CSRF conditional exemptions: %q", p)
	}
	for _, path := range accountcardhandlers.LaunchExactPaths() {
		assert.Contains(t, policy.ExactPaths, path, "missing exact CSRF exemption for %s", path)
	}
}

func TestAccountRoutes_RouterWalkEveryRouteDeclaresAccessAndLimiter(t *testing.T) {
	s := newRoutingTestServer(t, newRoutingDatabase(t))

	wantRateLimitedPosts := map[string]accountcardhandlers.RateLimitKind{
		"/account/password":          accountcardhandlers.RateLimitCredentialChange,
		"/account/email":             accountcardhandlers.RateLimitEmailChange,
		"/account/email/username":    accountcardhandlers.RateLimitCredentialChange,
		"/account/email/remove":      accountcardhandlers.RateLimitCredentialChange,
		"/account/email/verify":      accountcardhandlers.RateLimitEmailVerification,
		"/account/email/verify/send": accountcardhandlers.RateLimitEmailVerificationSend,
		"/account/otp":               accountcardhandlers.RateLimitCredentialChange,
		"/account/recovery-codes":    accountcardhandlers.RateLimitCredentialChange,
		"/account/data":              accountcardhandlers.RateLimitExport,
	}

	type expectedRoute struct {
		Access accountcardhandlers.AccessLevel
		Card   string
	}
	wantRoutes := map[string]expectedRoute{
		"GET /account":                                          {accountcardhandlers.AccessLiveSession, ""},
		"GET /account/deleted":                                  {accountcardhandlers.AccessPublic, ""},
		"POST /account/cancel":                                  {accountcardhandlers.AccessReturnFlow, ""},
		"POST /account/done":                                    {accountcardhandlers.AccessReturnFlow, ""},
		"GET /account/password":                                 {accountcardhandlers.AccessFresh, accountcardhandlers.CardPassword},
		"POST /account/password":                                {accountcardhandlers.AccessFresh, accountcardhandlers.CardPassword},
		"GET /account/email":                                    {accountcardhandlers.AccessFresh, accountcardhandlers.CardEmail},
		"POST /account/email":                                   {accountcardhandlers.AccessFresh, accountcardhandlers.CardEmail},
		"POST /account/email/username":                          {accountcardhandlers.AccessFresh, accountcardhandlers.CardEmail},
		"POST /account/email/remove":                            {accountcardhandlers.AccessFresh, accountcardhandlers.CardEmail},
		"POST /account/email/pending/cancel":                    {accountcardhandlers.AccessNoRememberedBrowser, accountcardhandlers.CardEmail},
		"GET /account/email/verify":                             {accountcardhandlers.AccessNoRememberedBrowser, accountcardhandlers.CardEmail},
		"POST /account/email/verify":                            {accountcardhandlers.AccessNoRememberedBrowser, accountcardhandlers.CardEmail},
		"POST /account/email/verify/send":                       {accountcardhandlers.AccessNoRememberedBrowser, accountcardhandlers.CardEmail},
		"GET /account/otp":                                      {accountcardhandlers.AccessFresh, accountcardhandlers.CardOTP},
		"POST /account/otp":                                     {accountcardhandlers.AccessFresh, accountcardhandlers.CardOTP},
		"GET /account/recovery-codes":                           {accountcardhandlers.AccessLiveSession, accountcardhandlers.CardRecoveryCodes},
		"POST /account/recovery-codes":                          {accountcardhandlers.AccessFreshStrict, accountcardhandlers.CardRecoveryCodes},
		"GET /account/data":                                     {accountcardhandlers.AccessFresh, accountcardhandlers.CardData},
		"POST /account/data":                                    {accountcardhandlers.AccessFresh, accountcardhandlers.CardData},
		"GET /account/delete":                                   {accountcardhandlers.AccessDeleteFlow, accountcardhandlers.CardDelete},
		"POST /account/delete":                                  {accountcardhandlers.AccessDeleteFlow, accountcardhandlers.CardDelete},
		"GET /account/sessions":                                 {accountcardhandlers.AccessLiveSession, accountcardhandlers.CardSessions},
		"POST /account/sessions/end":                            {accountcardhandlers.AccessLiveSession, accountcardhandlers.CardSessions},
		"POST /account/sessions/remembered-browsers/forget":     {accountcardhandlers.AccessLiveSession, accountcardhandlers.CardSessions},
		"POST /account/sessions/remembered-browsers/forget-all": {accountcardhandlers.AccessLiveSession, accountcardhandlers.CardSessions},
		"GET /account/applications":                             {accountcardhandlers.AccessLiveSession, accountcardhandlers.CardApplications},
		"POST /account/applications/disconnect":                 {accountcardhandlers.AccessLiveSession, accountcardhandlers.CardApplications},
		"GET /account/profile":                                  {accountcardhandlers.AccessLiveSession, accountcardhandlers.CardProfile},
		"POST /account/profile":                                 {accountcardhandlers.AccessLiveSession, accountcardhandlers.CardProfile},
		"GET /account/picture":                                  {accountcardhandlers.AccessLiveSession, accountcardhandlers.CardPicture},
		"POST /account/picture":                                 {accountcardhandlers.AccessLiveSession, accountcardhandlers.CardPicture},
		"POST /account/picture/delete":                          {accountcardhandlers.AccessLiveSession, accountcardhandlers.CardPicture},
		"GET /account/phone":                                    {accountcardhandlers.AccessLiveSession, accountcardhandlers.CardPhone},
		"POST /account/phone":                                   {accountcardhandlers.AccessLiveSession, accountcardhandlers.CardPhone},
		"GET /account/address":                                  {accountcardhandlers.AccessLiveSession, accountcardhandlers.CardAddress},
		"POST /account/address":                                 {accountcardhandlers.AccessLiveSession, accountcardhandlers.CardAddress},
		"GET /account/legal-documents":                          {accountcardhandlers.AccessLiveSession, accountcardhandlers.CardLegalDocuments},
	}

	launchGetSeen := map[string]bool{}
	launchPostSeen := map[string]bool{}
	cardGetSeen := map[string]bool{}
	rateLimitedSeen := map[string]accountcardhandlers.RateLimitKind{}
	routesSeen := map[string]expectedRoute{}

	err := s.router.Walk(func(method string, route string, handler http.Handler, _ ...func(http.Handler) http.Handler) error {
		if route != "/account" && !strings.HasPrefix(route, "/account/") {
			return nil
		}
		// Pre-existing unauthenticated registration and activation routes.
		if route == "/account/register" || route == "/account/activate" {
			return nil
		}
		// Launch routes: mounted explicitly for each of the 13 canonical cards.
		if strings.HasPrefix(route, "/account/launch/") {
			slug := strings.TrimPrefix(route, "/account/launch/")
			assert.True(t, accountcardhandlers.IsValidCard(slug), "unexpected launch route %s %s", method, route)
			switch method {
			case http.MethodGet:
				launchGetSeen[slug] = true
			case http.MethodPost:
				launchPostSeen[slug] = true
			default:
				t.Errorf("unexpected method %s on launch route %s", method, route)
			}
			return nil
		}

		// Every other /account route MUST be wrapped in InspectedHandler with declared metadata.
		inspected, ok := handler.(accountcardhandlers.InspectedHandler)
		require.True(t, ok, "route %s %s is not wrapped in accountcardhandlers.InspectedHandler", method, route)

		assert.Equal(t, method, inspected.Meta.Method, "method mismatch on %s", route)
		assert.Equal(t, route, inspected.Meta.Pattern, "pattern mismatch on %s", route)
		routesSeen[method+" "+route] = expectedRoute{Access: inspected.Meta.AccessLevel, Card: inspected.Meta.Card}

		// Browser cards must never attach the API-only password-check failure limiter.
		assert.NotEqual(t, "account_password", string(inspected.Meta.RateLimit), "route %s %s must not attach account_password limiter", method, route)

		if method == http.MethodGet && inspected.Meta.Card != "" && route == "/account/"+inspected.Meta.Card {
			cardGetSeen[inspected.Meta.Card] = true
		}
		if method == http.MethodPost && inspected.Meta.RateLimit != accountcardhandlers.RateLimitNone {
			rateLimitedSeen[route] = inspected.Meta.RateLimit
		}
		return nil
	})
	require.NoError(t, err)

	assert.Equal(t, wantRoutes, routesSeen)
	for _, slug := range accountcardhandlers.Cards() {
		assert.True(t, launchGetSeen[slug], "missing GET /account/launch/%s", slug)
		assert.True(t, launchPostSeen[slug], "missing POST /account/launch/%s", slug)
		assert.True(t, cardGetSeen[slug], "missing GET /account/%s", slug)
	}
	assert.Equal(t, wantRateLimitedPosts, rateLimitedSeen)
}

func TestAccountCardCSRF_LaunchExemptAndCardPostsRefusedCrossSite(t *testing.T) {
	// Build a CSRF test server with all account card routes registered on the root branch so
	// we observe the exact middleware origin check without database/session noise.
	s := newCSRFTestServer(t)
	okHandler := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }

	for _, path := range accountcardhandlers.LaunchExactPaths() {
		s.router.Post(path, okHandler)
	}
	protectedCardPosts := []string{
		"/account/cancel",
		"/account/done",
		"/account/password",
		"/account/email",
		"/account/email/username",
		"/account/email/remove",
		"/account/email/pending/cancel",
		"/account/email/verify",
		"/account/email/verify/send",
		"/account/otp",
		"/account/recovery-codes",
		"/account/data",
		"/account/delete",
		"/account/sessions/end",
		"/account/sessions/remembered-browsers/forget",
		"/account/sessions/remembered-browsers/forget-all",
		"/account/applications/disconnect",
		"/account/profile",
		"/account/picture",
		"/account/picture/delete",
		"/account/phone",
		"/account/address",
	}
	for _, path := range protectedCardPosts {
		s.router.Post(path, okHandler)
	}

	wantCSRFBody := i18n.T(context.Background(), "error.csrf_refused")

	// All 13 exact launch paths accept cross-site POSTs.
	for _, path := range accountcardhandlers.LaunchExactPaths() {
		t.Run("cross-site launch "+path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader("client_id=app&return_to=https://app.example/cb"))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Origin", foreignOrigin)
			req.Header.Set("Sec-Fetch-Site", "cross-site")
			rr := httptest.NewRecorder()
			s.router.ServeHTTP(rr, req)
			assert.Equal(t, http.StatusOK, rr.Code)
		})
	}

	// Unknown launch path is refused 403 by CSRF (not routed).
	t.Run("cross-site unknown launch path refused by CSRF", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/account/launch/unknown-card", strings.NewReader("client_id=app"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", foreignOrigin)
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		rr := httptest.NewRecorder()
		s.router.ServeHTTP(rr, req)
		assert.Equal(t, http.StatusForbidden, rr.Code)
		assert.Equal(t, wantCSRFBody, strings.TrimSpace(rr.Body.String()))
	})

	// Every card POST and sub-action is refused 403 cross-site EVEN WITH id_token_hint in body.
	for _, path := range protectedCardPosts {
		t.Run("cross-site card POST refused "+path, func(t *testing.T) {
			body := url.Values{"id_token_hint": {"fake.jwt.token"}}.Encode()
			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Origin", foreignOrigin)
			req.Header.Set("Sec-Fetch-Site", "cross-site")
			rr := httptest.NewRecorder()
			s.router.ServeHTTP(rr, req)
			assert.Equal(t, http.StatusForbidden, rr.Code)
			assert.Equal(t, wantCSRFBody, strings.TrimSpace(rr.Body.String()))
		})
	}
}

func TestAccountLaunch_UnknownCardReturns404AndLimiterEnforces120PerMin(t *testing.T) {
	s := newRoutesTestServer(t)

	settings := &record.Settings{
		AppName:           "Test",
		Issuer:            routesTestIssuer,
		AccountHubEnabled: true,
	}

	// Unknown launch slug returns 404 on GET.
	req404 := httptest.NewRequest(http.MethodGet, "/account/launch/not-a-card", nil)
	req404 = req404.WithContext(reqctx.WithSettings(req404.Context(), settings))
	rr404 := httptest.NewRecorder()
	s.router.ServeHTTP(rr404, req404)
	assert.Equal(t, http.StatusNotFound, rr404.Code)

	// Per-IP account_launch limiter allows 120 requests/min and rejects the 121st with 429.
	const launchBudget = 120
	for i := range launchBudget {
		req := httptest.NewRequest(http.MethodPost, "/account/launch/password", strings.NewReader("client_id=missing"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = "203.0.113.42:12345"
		req = req.WithContext(reqctx.WithSettings(req.Context(), settings))
		rr := httptest.NewRecorder()
		s.router.ServeHTTP(rr, req)
		require.NotEqual(t, http.StatusTooManyRequests, rr.Code, "request %d/%d should not be rate limited", i+1, launchBudget)
	}

	reqOver := httptest.NewRequest(http.MethodPost, "/account/launch/password", strings.NewReader("client_id=missing"))
	reqOver.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqOver.RemoteAddr = "203.0.113.42:12345"
	reqOver = reqOver.WithContext(reqctx.WithSettings(reqOver.Context(), settings))
	rrOver := httptest.NewRecorder()
	s.router.ServeHTTP(rrOver, reqOver)
	assert.Equal(t, http.StatusTooManyRequests, rrOver.Code)
	assert.Equal(t, "60", rrOver.Header().Get("Retry-After"))
}

// TestAccountCards_WiredPerSubjectRateLimitersEnforceAfterGuard exercises the real
// accountcardhandlers.Register + middleware.RateLimiter wiring:
// (a) stale-session POST /account/password redirects to step-up without spending
// account_credential_change budget;
// (b) allowed requests on each of the 5 per-subject limiter kinds hit HTML 429 with their tier's
// Retry-After after their exact budget.
func TestAccountCards_WiredPerSubjectRateLimitersEnforceAfterGuard(t *testing.T) {
	t.Parallel()

	const (
		accountExportBudget = 5
		accountExportWindow = 3600
	)

	stubSessions := func(s *Server) (*record.Settings, string, string) {
		now := time.Now().UTC()
		settings := routesTestSettings()
		settings.AccountHubEnabled = true
		settings.UserSessionIdleTimeoutInSeconds = 7200
		settings.UserSessionMaxLifetimeInSeconds = 86400

		user := record.User{
			ID:            1,
			Enabled:       true,
			Subject:       routesTestSubject,
			Email:         "victim@example.com",
			EmailVerified: false,
		}
		freshID := "account-card-fresh-session"
		staleID := "account-card-stale-session"

		fresh := &record.UserSession{
			ID:                10,
			SessionIdentifier: freshID,
			UserID:            user.ID,
			User:              user,
			Started:           now.Add(-2 * time.Minute),
			LastAccessed:      now.Add(-10 * time.Second),
			AuthTime:          now.Add(-1 * time.Minute),
			Level1AuthTime:    now.Add(-1 * time.Minute),
			AuthMethods:       "pwd",
			ACRLevel:          record.ACRLevel2Optional,
		}
		stale := &record.UserSession{
			ID:                11,
			SessionIdentifier: staleID,
			UserID:            user.ID,
			User:              user,
			Started:           now.Add(-30 * time.Minute),
			LastAccessed:      now.Add(-1 * time.Minute),
			AuthTime:          now.Add(-20 * time.Minute),
			Level1AuthTime:    now.Add(-20 * time.Minute),
			AuthMethods:       "pwd",
			ACRLevel:          record.ACRLevel2Optional,
		}

		db := s.database.(*datamocks.Database)
		db.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, freshID).Return(fresh, nil).Maybe()
		db.On("UserSessionLoadUser", mock.Anything, mock.Anything, fresh).Return(nil).Maybe()
		db.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, staleID).Return(stale, nil).Maybe()
		db.On("UserSessionLoadUser", mock.Anything, mock.Anything, stale).Return(nil).Maybe()
		return settings, freshID, staleID
	}

	cardPost := func(path, body, sessionID string, settings *record.Settings) *http.Request {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		ctx := reqctx.WithSettings(req.Context(), settings)
		ctx = reqctx.WithSessionIdentifier(ctx, sessionID)
		return req.WithContext(ctx)
	}

	t.Run("stale-session POST /account/password redirects to step-up without spending credential change budget", func(t *testing.T) {
		t.Parallel()
		s := newRoutesTestServer(t)
		settings, freshID, staleID := stubSessions(s)

		for i := range accountCredentialChangeBudget + 2 {
			rr := serve(s, cardPost("/account/password", "", staleID, settings))
			require.Equal(t, http.StatusFound, rr.Code, "stale attempt %d must redirect to step-up, never 429", i+1)
			assert.True(t, strings.HasPrefix(rr.Header().Get("Location"), "/auth/level1?ceremony="),
				"stale attempt %d location = %q", i+1, rr.Header().Get("Location"))
		}

		for i := range accountCredentialChangeBudget {
			rr := serve(s, cardPost("/account/password", "", freshID, settings))
			require.Equal(t, http.StatusBadRequest, rr.Code, "fresh attempt %d/%d must reach handler", i+1, accountCredentialChangeBudget)
		}
		assertRefused(t, serve(s, cardPost("/account/password", "", freshID, settings)), accountCredentialChangeWindow, shapeBrowser)
	})

	cases := []struct {
		name           string
		path           string
		body           string
		budget         int
		window         int
		allowedStatus  int
		disableSMTP    bool
		stubExportRead bool
	}{
		{
			name:          "POST /account/password (account_credential_change)",
			path:          "/account/password",
			budget:        accountCredentialChangeBudget,
			window:        accountCredentialChangeWindow,
			allowedStatus: http.StatusBadRequest,
		},
		{
			name:          "POST /account/email (account_email_change)",
			path:          "/account/email",
			budget:        accountEmailChangeBudget,
			window:        accountEmailChangeWindow,
			allowedStatus: http.StatusBadRequest,
		},
		{
			name:          "POST /account/email/verify/send (email_verification_send)",
			path:          "/account/email/verify/send",
			budget:        emailVerificationSendBudget,
			window:        emailVerificationSendWindow,
			allowedStatus: http.StatusBadRequest,
			disableSMTP:   true,
		},
		{
			name:           "POST /account/data (account_export)",
			path:           "/account/data",
			budget:         accountExportBudget,
			window:         accountExportWindow,
			allowedStatus:  http.StatusOK,
			stubExportRead: true,
		},
		{
			name:          "failing POST /account/email/verify (email_verification)",
			path:          "/account/email/verify",
			body:          "verificationCode=ABCD1234",
			budget:        emailVerificationBudget,
			window:        emailVerificationWindow,
			allowedStatus: http.StatusBadRequest,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := newRoutesTestServer(t)
			settings, freshID, _ := stubSessions(s)
			if tc.disableSMTP {
				settings.SMTPEnabled = false
			}
			if tc.stubExportRead {
				settings.RememberBrowserLifetimeDays = 30
				tx := &sql.Tx{}
				user := record.User{ID: 1, Enabled: true, Subject: routesTestSubject, Email: "victim@example.com"}
				db := s.database.(*datamocks.Database)
				db.On("GetUserAttributesByUserID", mock.Anything, mock.Anything, int64(1)).Return([]record.UserAttribute{}, nil).Maybe()
				db.On("UserLoadGroups", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
				db.On("GetUserRolesByUserID", mock.Anything, mock.Anything, int64(1)).Return([]record.UserRole{}, nil).Maybe()
				db.On("UserLoadPermissions", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
				db.On("GetConsentsByUserID", mock.Anything, mock.Anything, int64(1)).Return([]record.UserConsent{}, nil).Maybe()
				db.On("UserConsentsLoadClients", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
				db.On("GetUserSessionsByUserID", mock.Anything, mock.Anything, int64(1)).Return([]record.UserSession{}, nil).Maybe()
				db.On("UserSessionsLoadClients", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
				for range tc.budget {
					datamocks.ExpectRunInTransaction(db, tx)
				}
				db.On("GetUserByIDForUpdate", mock.Anything, tx, int64(1)).Return(&user, nil).Maybe()
				db.On("GetSettingsByIDForShare", mock.Anything, tx, int64(1)).Return(settings, nil).Maybe()
				db.On("GetLegalDocumentAcceptancesByUserID", mock.Anything, mock.Anything, int64(1)).Return([]record.LegalDocumentAcceptance{}, nil).Maybe()
				db.On("GetUserProfilePictureByUserID", mock.Anything, mock.Anything, int64(1)).Return((*record.UserProfilePicture)(nil), nil).Maybe()
				db.On("GetRefreshTokensByUserID", mock.Anything, mock.Anything, int64(1)).Return([]*record.RefreshToken{}, nil).Maybe()
				db.On("GetClientsByIDs", mock.Anything, mock.Anything, mock.Anything).Return([]record.Client{}, nil).Maybe()
				db.On("GetAuditLogsByUserID", mock.Anything, mock.Anything, int64(1)).Return([]record.AuditLog{}, nil).Maybe()
			}

			for i := range tc.budget {
				rr := serve(s, cardPost(tc.path, tc.body, freshID, settings))
				require.Equal(t, tc.allowedStatus, rr.Code, "attempt %d/%d must reach handler", i+1, tc.budget)
			}
			assertRefused(t, serve(s, cardPost(tc.path, tc.body, freshID, settings)), tc.window, shapeBrowser)
		})
	}
}
