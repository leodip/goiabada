package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRateLimiter_AccountCardWrappersFailClosedWithoutSubject(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		m := newTestMiddleware(nil, enabled)
		wrappers := map[string]func(http.Handler) http.Handler{
			"credential_change":       m.LimitAccountCardCredentialChange,
			"email_change":            m.LimitAccountCardEmailChange,
			"email_verification_send": m.LimitAccountCardEmailVerificationSend,
			"email_verification":      m.LimitAccountCardEmailVerification,
			"export":                  m.LimitAccountCardExport,
		}
		for name, wrap := range wrappers {
			t.Run(name, func(t *testing.T) {
				called := false
				h := wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					called = true
					w.WriteHeader(http.StatusOK)
				}))

				for _, sub := range []string{"", "   "} {
					req := limiterRequest(http.MethodPost, "/account/password", nil)
					if sub != "" {
						req = req.WithContext(reqctx.WithAccountCardSubject(req.Context(), sub))
					}
					rr := httptest.NewRecorder()
					h.ServeHTTP(rr, req)
					assert.Equal(t, http.StatusInternalServerError, rr.Code, "missing/blank subject must fail closed with 500")
					assert.False(t, called, "handler must not run when account card subject is absent")
				}
			})
		}
	}
}

func TestRateLimiter_AccountCardRequestWrappersShareBucketsWithAccountAPI(t *testing.T) {
	const subject = "11111111-2222-3333-4444-555555555555"

	cases := []struct {
		name     string
		limit    int
		cardWrap func(*RateLimiter) func(http.Handler) http.Handler
		apiWrap  func(*RateLimiter) func(http.Handler) http.Handler
	}{
		{
			name:     "account_credential_change",
			limit:    10,
			cardWrap: func(m *RateLimiter) func(http.Handler) http.Handler { return m.LimitAccountCardCredentialChange },
			apiWrap:  func(m *RateLimiter) func(http.Handler) http.Handler { return m.LimitAccountCredentialChange },
		},
		{
			name:     "account_email_change",
			limit:    5,
			cardWrap: func(m *RateLimiter) func(http.Handler) http.Handler { return m.LimitAccountCardEmailChange },
			apiWrap:  func(m *RateLimiter) func(http.Handler) http.Handler { return m.LimitAccountEmailChange },
		},
		{
			name:     "email_verification_send",
			limit:    5,
			cardWrap: func(m *RateLimiter) func(http.Handler) http.Handler { return m.LimitAccountCardEmailVerificationSend },
			apiWrap:  func(m *RateLimiter) func(http.Handler) http.Handler { return m.LimitEmailVerificationSend },
		},
		{
			name:     "account_export",
			limit:    5,
			cardWrap: func(m *RateLimiter) func(http.Handler) http.Handler { return m.LimitAccountCardExport },
			apiWrap:  func(m *RateLimiter) func(http.Handler) http.Handler { return m.LimitAccountExport },
		},
	}

	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := newTestMiddleware(nil, false)
			apiH := tc.apiWrap(m)(okHandler)
			cardH := tc.cardWrap(m)(okHandler)

			// Spend the entire budget via the Account API.
			for i := 0; i < tc.limit; i++ {
				req := limiterRequest(http.MethodPut, "/api/v1/account/test", nil)
				req = req.WithContext(reqctx.WithValidatedToken(req.Context(), oauth.JWTToken{Claims: map[string]interface{}{"sub": subject}}))
				rr := httptest.NewRecorder()
				apiH.ServeHTTP(rr, req)
				require.Equal(t, http.StatusOK, rr.Code)
			}

			// The very next card POST for the same subject must hit 429 HTML (shared bucket).
			cardReq := limiterRequest(http.MethodPost, "/account/test", nil)
			cardReq = cardReq.WithContext(reqctx.WithAccountCardSubject(cardReq.Context(), subject))
			cardRR := httptest.NewRecorder()
			cardH.ServeHTTP(cardRR, cardReq)
			assert.Equal(t, http.StatusTooManyRequests, cardRR.Code)
			assert.Contains(t, cardRR.Header().Get("Content-Type"), "text/html")
			assert.NotEmpty(t, cardRR.Header().Get("Retry-After"))
		})
	}
}

func TestRateLimiter_AccountCardEmailVerificationSharesFailureBucketWithAPI(t *testing.T) {
	const subject = "22222222-3333-4444-5555-666666666666"
	m := newTestMiddleware(nil, false)

	failing := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.RecordCredentialFailure(r)
		w.WriteHeader(http.StatusBadRequest)
	})
	cardH := m.LimitAccountCardEmailVerification(failing)
	apiH := m.LimitEmailVerification(failing)

	// Spend 3 failures via the card and 2 via the API (limit is 5).
	for i := 0; i < 3; i++ {
		req := limiterRequest(http.MethodPost, "/account/email/verify", nil)
		req = req.WithContext(reqctx.WithAccountCardSubject(req.Context(), subject))
		rr := httptest.NewRecorder()
		cardH.ServeHTTP(rr, req)
		require.Equal(t, http.StatusBadRequest, rr.Code)
	}
	for i := 0; i < 2; i++ {
		req := limiterRequest(http.MethodPost, "/api/v1/account/email/verification", nil)
		req = req.WithContext(reqctx.WithValidatedToken(req.Context(), oauth.JWTToken{Claims: map[string]interface{}{"sub": subject}}))
		rr := httptest.NewRecorder()
		apiH.ServeHTTP(rr, req)
		require.Equal(t, http.StatusBadRequest, rr.Code)
	}

	// 6th attempt on the card gets HTML 429; 6th on API gets JSON 429.
	cardReq := limiterRequest(http.MethodPost, "/account/email/verify", nil)
	cardReq = cardReq.WithContext(reqctx.WithAccountCardSubject(cardReq.Context(), subject))
	cardRR := httptest.NewRecorder()
	cardH.ServeHTTP(cardRR, cardReq)
	assert.Equal(t, http.StatusTooManyRequests, cardRR.Code)
	assert.Contains(t, cardRR.Header().Get("Content-Type"), "text/html")

	apiReq := limiterRequest(http.MethodPost, "/api/v1/account/email/verification", nil)
	apiReq = apiReq.WithContext(reqctx.WithValidatedToken(apiReq.Context(), oauth.JWTToken{Claims: map[string]interface{}{"sub": subject}}))
	apiRR := httptest.NewRecorder()
	apiH.ServeHTTP(apiRR, apiReq)
	assert.Equal(t, http.StatusTooManyRequests, apiRR.Code)
	assert.Contains(t, apiRR.Header().Get("Content-Type"), "application/json")
}

func TestRateLimiter_LimitAccountLaunchPerIP(t *testing.T) {
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	t.Run("enforces 120/min per IP when enabled", func(t *testing.T) {
		m := newTestMiddleware(nil, true)
		h := m.LimitAccountLaunch(okHandler)
		for i := 0; i < 120; i++ {
			req := limiterRequest(http.MethodPost, "/account/launch/password", nil)
			req.RemoteAddr = "203.0.113.42:1234"
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, req)
			require.Equal(t, http.StatusOK, rr.Code)
		}
		req := limiterRequest(http.MethodGet, "/account/launch/password", nil)
		req.RemoteAddr = "203.0.113.42:1234"
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		assert.Equal(t, http.StatusTooManyRequests, rr.Code)
		assert.Contains(t, rr.Header().Get("Content-Type"), "text/html")
	})

	t.Run("passes through when switch is off", func(t *testing.T) {
		m := newTestMiddleware(nil, false)
		h := m.LimitAccountLaunch(okHandler)
		for i := 0; i < 125; i++ {
			req := limiterRequest(http.MethodPost, "/account/launch/password", nil)
			req.RemoteAddr = "203.0.113.43:1234"
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, req)
			require.Equal(t, http.StatusOK, rr.Code)
		}
	})
}
