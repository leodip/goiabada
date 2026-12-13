package middleware

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/dpop"
	"github.com/leodip/goiabada/authserver/internal/liveness"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/leodip/goiabada/core/requestid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// apiBearerForTest is the API surface's guard set. These tests drive the scope, user-bound and
// session guards with a token already in the context, so the parser is never reached; the whole
// chain from the header to the refusal, on both surfaces, is bearer_guard_chain_test.go's.
var apiBearerForTest = NewBearerTokenForAPI(nil, ResourceProofs{})

func TestRequireBearerTokenScope(t *testing.T) {
	t.Run("passes when token has required scope", func(t *testing.T) {
		handler := apiBearerForTest.RequireBearerTokenScope("authserver:manage")

		token := oauth.JWTToken{
			Claims: map[string]interface{}{
				"scope": "authserver:manage openid",
			},
		}

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		ctx := reqctx.WithBearerToken(req.Context(), token)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()
		nextCalled := false
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nextCalled = true
		})

		handler(next).ServeHTTP(rr, req)

		assert.True(t, nextCalled, "next handler should be called")
		assert.Equal(t, http.StatusOK, rr.Code)
	})

	t.Run("passes when token has only the required scope", func(t *testing.T) {
		handler := apiBearerForTest.RequireBearerTokenScope("authserver:manage")

		token := oauth.JWTToken{
			Claims: map[string]interface{}{
				"scope": "authserver:manage",
			},
		}

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		ctx := reqctx.WithBearerToken(req.Context(), token)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()
		nextCalled := false
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nextCalled = true
		})

		handler(next).ServeHTTP(rr, req)

		assert.True(t, nextCalled, "next handler should be called")
		assert.Equal(t, http.StatusOK, rr.Code)
	})

	t.Run("returns 403 when token lacks required scope", func(t *testing.T) {
		handler := apiBearerForTest.RequireBearerTokenScope("authserver:manage")

		token := oauth.JWTToken{
			Claims: map[string]interface{}{
				"scope": "openid",
			},
		}

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		ctx := reqctx.WithBearerToken(req.Context(), token)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()
		nextCalled := false
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nextCalled = true
		})

		handler(next).ServeHTTP(rr, req)

		assert.False(t, nextCalled, "next handler should not be called")
		assert.Equal(t, http.StatusForbidden, rr.Code)
	})

	t.Run("returns 403 when scope claim is empty string", func(t *testing.T) {
		handler := apiBearerForTest.RequireBearerTokenScope("authserver:manage")

		token := oauth.JWTToken{
			Claims: map[string]interface{}{
				"scope": "",
			},
		}

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		ctx := reqctx.WithBearerToken(req.Context(), token)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()
		nextCalled := false
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nextCalled = true
		})

		handler(next).ServeHTTP(rr, req)

		assert.False(t, nextCalled, "next handler should not be called")
		assert.Equal(t, http.StatusForbidden, rr.Code)
	})

	t.Run("returns 403 when scope claim is missing", func(t *testing.T) {
		handler := apiBearerForTest.RequireBearerTokenScope("authserver:manage")

		token := oauth.JWTToken{
			Claims: map[string]interface{}{
				"sub": "user123",
			},
		}

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		ctx := reqctx.WithBearerToken(req.Context(), token)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()
		nextCalled := false
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nextCalled = true
		})

		handler(next).ServeHTTP(rr, req)

		assert.False(t, nextCalled, "next handler should not be called")
		assert.Equal(t, http.StatusForbidden, rr.Code)
	})

	t.Run("returns 401 when token is missing", func(t *testing.T) {
		handler := apiBearerForTest.RequireBearerTokenScope("authserver:manage")

		req := httptest.NewRequest(http.MethodGet, "/test", nil)

		rr := httptest.NewRecorder()
		nextCalled := false
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nextCalled = true
		})

		handler(next).ServeHTTP(rr, req)

		assert.False(t, nextCalled, "next handler should not be called")
		assert.Equal(t, http.StatusUnauthorized, rr.Code)
	})

	t.Run("does not match partial scope names", func(t *testing.T) {
		handler := apiBearerForTest.RequireBearerTokenScope("authserver:manage")

		token := oauth.JWTToken{
			Claims: map[string]interface{}{
				"scope": "authserver:manage-users authserver:manage-clients",
			},
		}

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		ctx := reqctx.WithBearerToken(req.Context(), token)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()
		nextCalled := false
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nextCalled = true
		})

		handler(next).ServeHTTP(rr, req)

		assert.False(t, nextCalled, "next handler should not be called - partial match should fail")
		assert.Equal(t, http.StatusForbidden, rr.Code)
	})

	t.Run("adds validated token to context", func(t *testing.T) {
		handler := apiBearerForTest.RequireBearerTokenScope("authserver:manage")

		token := oauth.JWTToken{
			Claims: map[string]interface{}{
				"scope": "authserver:manage",
				"sub":   "user123",
			},
		}

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		ctx := reqctx.WithBearerToken(req.Context(), token)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()
		var validatedToken oauth.JWTToken
		var present bool
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			validatedToken, present = reqctx.ValidatedTokenFrom(r.Context())
		})

		handler(next).ServeHTTP(rr, req)

		require.True(t, present)
		assert.Equal(t, "user123", validatedToken.Claims["sub"])
	})
}

func TestRequireBearerTokenScopeAnyOf(t *testing.T) {
	t.Run("passes when token has first scope", func(t *testing.T) {
		handler := apiBearerForTest.RequireBearerTokenScopeAnyOf([]string{"authserver:admin-read", "authserver:manage"})

		token := oauth.JWTToken{
			Claims: map[string]interface{}{
				"scope": "authserver:admin-read",
			},
		}

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		ctx := reqctx.WithBearerToken(req.Context(), token)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()
		nextCalled := false
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nextCalled = true
		})

		handler(next).ServeHTTP(rr, req)

		assert.True(t, nextCalled, "next handler should be called")
		assert.Equal(t, http.StatusOK, rr.Code)
	})

	t.Run("passes when token has second scope", func(t *testing.T) {
		handler := apiBearerForTest.RequireBearerTokenScopeAnyOf([]string{"authserver:admin-read", "authserver:manage"})

		token := oauth.JWTToken{
			Claims: map[string]interface{}{
				"scope": "authserver:manage",
			},
		}

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		ctx := reqctx.WithBearerToken(req.Context(), token)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()
		nextCalled := false
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nextCalled = true
		})

		handler(next).ServeHTTP(rr, req)

		assert.True(t, nextCalled, "next handler should be called")
		assert.Equal(t, http.StatusOK, rr.Code)
	})

	t.Run("passes when token has any of three scopes", func(t *testing.T) {
		handler := apiBearerForTest.RequireBearerTokenScopeAnyOf([]string{
			"authserver:admin-read",
			"authserver:manage-users",
			"authserver:manage",
		})

		token := oauth.JWTToken{
			Claims: map[string]interface{}{
				"scope": "authserver:manage-users openid profile",
			},
		}

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		ctx := reqctx.WithBearerToken(req.Context(), token)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()
		nextCalled := false
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nextCalled = true
		})

		handler(next).ServeHTTP(rr, req)

		assert.True(t, nextCalled, "next handler should be called")
		assert.Equal(t, http.StatusOK, rr.Code)
	})

	t.Run("returns 403 when token has none of the required scopes", func(t *testing.T) {
		handler := apiBearerForTest.RequireBearerTokenScopeAnyOf([]string{"authserver:admin-read", "authserver:manage"})

		token := oauth.JWTToken{
			Claims: map[string]interface{}{
				"scope": "openid profile",
			},
		}

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		ctx := reqctx.WithBearerToken(req.Context(), token)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()
		nextCalled := false
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nextCalled = true
		})

		handler(next).ServeHTTP(rr, req)

		assert.False(t, nextCalled, "next handler should not be called")
		assert.Equal(t, http.StatusForbidden, rr.Code)
	})

	t.Run("returns 401 when token is missing", func(t *testing.T) {
		handler := apiBearerForTest.RequireBearerTokenScopeAnyOf([]string{"authserver:admin-read", "authserver:manage"})

		req := httptest.NewRequest(http.MethodGet, "/test", nil)

		rr := httptest.NewRecorder()
		nextCalled := false
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nextCalled = true
		})

		handler(next).ServeHTTP(rr, req)

		assert.False(t, nextCalled, "next handler should not be called")
		assert.Equal(t, http.StatusUnauthorized, rr.Code)
	})

	t.Run("adds validated token to context", func(t *testing.T) {
		handler := apiBearerForTest.RequireBearerTokenScopeAnyOf([]string{"authserver:manage"})

		token := oauth.JWTToken{
			Claims: map[string]interface{}{
				"scope": "authserver:manage",
				"sub":   "user123",
			},
		}

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		ctx := reqctx.WithBearerToken(req.Context(), token)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()
		var validatedToken oauth.JWTToken
		var present bool
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			validatedToken, present = reqctx.ValidatedTokenFrom(r.Context())
		})

		handler(next).ServeHTTP(rr, req)

		require.True(t, present)
		assert.Equal(t, "user123", validatedToken.Claims["sub"])
	})
}

func TestRequireBearerTokenScopeAnyOf_EdgeCases(t *testing.T) {
	t.Run("returns 403 when empty scope list is provided", func(t *testing.T) {
		handler := apiBearerForTest.RequireBearerTokenScopeAnyOf([]string{})

		token := oauth.JWTToken{
			Claims: map[string]interface{}{
				"scope": "authserver:manage",
			},
		}

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		ctx := reqctx.WithBearerToken(req.Context(), token)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()
		nextCalled := false
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nextCalled = true
		})

		handler(next).ServeHTTP(rr, req)

		assert.False(t, nextCalled, "next handler should not be called with empty required scopes")
		assert.Equal(t, http.StatusForbidden, rr.Code)
	})

	t.Run("returns 403 when scope claim is empty string", func(t *testing.T) {
		handler := apiBearerForTest.RequireBearerTokenScopeAnyOf([]string{"authserver:manage"})

		token := oauth.JWTToken{
			Claims: map[string]interface{}{
				"scope": "",
			},
		}

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		ctx := reqctx.WithBearerToken(req.Context(), token)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()
		nextCalled := false
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nextCalled = true
		})

		handler(next).ServeHTTP(rr, req)

		assert.False(t, nextCalled, "next handler should not be called")
		assert.Equal(t, http.StatusForbidden, rr.Code)
	})

	t.Run("returns 403 when scope claim is missing", func(t *testing.T) {
		handler := apiBearerForTest.RequireBearerTokenScopeAnyOf([]string{"authserver:manage"})

		token := oauth.JWTToken{
			Claims: map[string]interface{}{
				"sub": "user123",
			},
		}

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		ctx := reqctx.WithBearerToken(req.Context(), token)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()
		nextCalled := false
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nextCalled = true
		})

		handler(next).ServeHTTP(rr, req)

		assert.False(t, nextCalled, "next handler should not be called")
		assert.Equal(t, http.StatusForbidden, rr.Code)
	})

	t.Run("does not match partial scope names", func(t *testing.T) {
		handler := apiBearerForTest.RequireBearerTokenScopeAnyOf([]string{"authserver:manage"})

		token := oauth.JWTToken{
			Claims: map[string]interface{}{
				"scope": "authserver:manage-users authserver:manage-clients",
			},
		}

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		ctx := reqctx.WithBearerToken(req.Context(), token)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()
		nextCalled := false
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nextCalled = true
		})

		handler(next).ServeHTTP(rr, req)

		assert.False(t, nextCalled, "next handler should not be called - partial match should fail")
		assert.Equal(t, http.StatusForbidden, rr.Code)
	})

	t.Run("passes with single scope in list", func(t *testing.T) {
		handler := apiBearerForTest.RequireBearerTokenScopeAnyOf([]string{"authserver:manage"})

		token := oauth.JWTToken{
			Claims: map[string]interface{}{
				"scope": "authserver:manage",
			},
		}

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		ctx := reqctx.WithBearerToken(req.Context(), token)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()
		nextCalled := false
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nextCalled = true
		})

		handler(next).ServeHTTP(rr, req)

		assert.True(t, nextCalled, "next handler should be called")
		assert.Equal(t, http.StatusOK, rr.Code)
	})

	t.Run("passes when token has last scope in list", func(t *testing.T) {
		handler := apiBearerForTest.RequireBearerTokenScopeAnyOf([]string{
			"authserver:admin-read",
			"authserver:manage-users",
			"authserver:manage-clients",
			"authserver:manage",
		})

		token := oauth.JWTToken{
			Claims: map[string]interface{}{
				"scope": "authserver:manage",
			},
		}

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		ctx := reqctx.WithBearerToken(req.Context(), token)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()
		nextCalled := false
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nextCalled = true
		})

		handler(next).ServeHTTP(rr, req)

		assert.True(t, nextCalled, "next handler should be called")
		assert.Equal(t, http.StatusOK, rr.Code)
	})

	t.Run("passes when token has multiple matching scopes", func(t *testing.T) {
		handler := apiBearerForTest.RequireBearerTokenScopeAnyOf([]string{
			"authserver:admin-read",
			"authserver:manage",
		})

		token := oauth.JWTToken{
			Claims: map[string]interface{}{
				"scope": "authserver:admin-read authserver:manage openid",
			},
		}

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		ctx := reqctx.WithBearerToken(req.Context(), token)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()
		nextCalled := false
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nextCalled = true
		})

		handler(next).ServeHTTP(rr, req)

		assert.True(t, nextCalled, "next handler should be called")
		assert.Equal(t, http.StatusOK, rr.Code)
	})
}

func TestRequireValidSession(t *testing.T) {
	settingsInCtx := func(req *http.Request) *http.Request {
		ctx := reqctx.WithSettings(req.Context(), guardSettings())
		return req.WithContext(ctx)
	}

	t.Run("passes through when no bearer token in context", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		rr := httptest.NewRecorder()
		nextCalled := false
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nextCalled = true
		})

		apiBearerForTest.RequireValidSession(mockDB)(next).ServeHTTP(rr, req)

		assert.True(t, nextCalled, "next handler should be called")
		assert.Equal(t, http.StatusOK, rr.Code)
	})

	t.Run("passes through when token has no sid claim (client_credentials/ROPC)", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		armGuardClient(mockDB)
		mockDB.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(7)).
			Return([]string{"authserver:manage"}, nil).Once()

		token := issuedAccessToken(map[string]interface{}{
			"sub":   "client123",
			"scope": "authserver:manage",
		})

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		ctx := reqctx.WithBearerToken(req.Context(), token)
		req = req.WithContext(ctx)
		req = settingsInCtx(req)

		rr := httptest.NewRecorder()
		nextCalled := false
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nextCalled = true
		})

		apiBearerForTest.RequireValidSession(mockDB)(next).ServeHTTP(rr, req)

		assert.True(t, nextCalled, "next handler should be called")
		assert.Equal(t, http.StatusOK, rr.Code)
		// Its client and its administrative permissions are read; nothing about a user is.
	})

	t.Run("passes through when token sid resolves to a valid session", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		armGuardClient(mockDB)

		now := time.Now().UTC()
		mockDB.On("GetUserBySubject", mock.Anything, mock.Anything, mock.Anything).
			Return(&record.User{ID: 1, Enabled: true}, nil).Maybe()
		mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "sid-abc").
			Return(&record.UserSession{
				SessionIdentifier: "sid-abc",
				UserID:            1, // the same user the sub resolves to; see the owner check
				Started:           now.Add(-1 * time.Hour),
				LastAccessed:      now.Add(-5 * time.Minute),
			}, nil)

		token := issuedAccessToken(map[string]interface{}{
			"sid":       "sid-abc",
			"auth_time": float64(1),
			"sub":       "user-1",
		})

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		ctx := reqctx.WithBearerToken(req.Context(), token)
		req = req.WithContext(ctx)
		req = settingsInCtx(req)

		rr := httptest.NewRecorder()
		nextCalled := false
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nextCalled = true
		})

		apiBearerForTest.RequireValidSession(mockDB)(next).ServeHTTP(rr, req)

		assert.True(t, nextCalled, "next handler should be called")
		assert.Equal(t, http.StatusOK, rr.Code)
	})

	t.Run("returns 401 invalid_token when session has been deleted", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		armGuardClient(mockDB)

		mockDB.On("GetUserBySubject", mock.Anything, mock.Anything, mock.Anything).
			Return(&record.User{ID: 1, Enabled: true}, nil).Maybe()
		mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "sid-deleted").
			Return(nil, nil)

		token := issuedAccessToken(map[string]interface{}{
			"sid":       "sid-deleted",
			"auth_time": float64(1),
			"sub":       "user-1",
		})

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		ctx := reqctx.WithBearerToken(req.Context(), token)
		req = req.WithContext(ctx)
		req = settingsInCtx(req)

		rr := httptest.NewRecorder()
		nextCalled := false
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nextCalled = true
		})

		apiBearerForTest.RequireValidSession(mockDB)(next).ServeHTTP(rr, req)

		assert.False(t, nextCalled, "next handler should NOT be called")
		assert.Equal(t, http.StatusUnauthorized, rr.Code)
		wwwAuth := rr.Header().Get("WWW-Authenticate")
		assert.Contains(t, wwwAuth, `Bearer realm="goiabada", error="invalid_token"`)
		assert.Contains(t, wwwAuth, "Session has been terminated")
	})

	t.Run("returns 401 invalid_token when session has expired (idle timeout)", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		armGuardClient(mockDB)

		now := time.Now().UTC()
		mockDB.On("GetUserBySubject", mock.Anything, mock.Anything, mock.Anything).
			Return(&record.User{ID: 1, Enabled: true}, nil).Maybe()
		mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "sid-expired").
			Return(&record.UserSession{
				SessionIdentifier: "sid-expired",
				UserID:            1, // owned by the caller, so expiry is what refuses it
				Started:           now.Add(-2 * time.Hour),
				LastAccessed:      now.Add(-2 * time.Hour), // older than 1h idle timeout
			}, nil)

		token := issuedAccessToken(map[string]interface{}{
			"sid":       "sid-expired",
			"auth_time": float64(1),
			"sub":       "user-1",
		})

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		ctx := reqctx.WithBearerToken(req.Context(), token)
		req = req.WithContext(ctx)
		req = settingsInCtx(req)

		rr := httptest.NewRecorder()
		nextCalled := false
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nextCalled = true
		})

		apiBearerForTest.RequireValidSession(mockDB)(next).ServeHTTP(rr, req)

		assert.False(t, nextCalled, "next handler should NOT be called")
		assert.Equal(t, http.StatusUnauthorized, rr.Code)
		wwwAuth := rr.Header().Get("WWW-Authenticate")
		assert.Contains(t, wwwAuth, `Bearer realm="goiabada", error="invalid_token"`)
		assert.Contains(t, wwwAuth, "Session has expired")
	})

	t.Run("returns 500 when settings not in context", func(t *testing.T) {
		// Without settings we cannot check the issuer or enforce idle/max-lifetime limits.
		// Silently skipping would let a token from another issuer or an expired session
		// ride a still-valid JWT past us, so we fail closed with a 500 before reading anything.
		mockDB := datamocks.NewDatabase(t)
		armGuardClient(mockDB)

		mockDB.On("GetUserBySubject", mock.Anything, mock.Anything, mock.Anything).
			Return(&record.User{ID: 1, Enabled: true}, nil).Maybe()
		mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "sid-no-settings").
			Return(&record.UserSession{
				SessionIdentifier: "sid-no-settings",
				UserID:            1, // owned by the caller, so the settings gate is what fails
				Started:           time.Now().UTC().Add(-100 * time.Hour),
				LastAccessed:      time.Now().UTC().Add(-100 * time.Hour),
			}, nil).Maybe()

		token := issuedAccessToken(map[string]interface{}{
			"sid":       "sid-no-settings",
			"auth_time": float64(1),
			"sub":       "user-1",
		})

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		ctx := reqctx.WithBearerToken(req.Context(), token)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()
		nextCalled := false
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nextCalled = true
		})

		capture := logtest.CaptureSlog(t)
		apiBearerForTest.RequireValidSession(mockDB)(next).ServeHTTP(rr, req)

		assert.False(t, nextCalled, "next handler should NOT be called when settings are missing")
		assert.Equal(t, http.StatusInternalServerError, rr.Code)
		// The one sentinel every settings reader answers with (#433 decision 6).
		records := capture.Records()
		require.Len(t, records, 1)
		logged, isError := records[0].Attrs["error"].(error)
		require.True(t, isError, "the error attribute must carry the error value itself")
		require.ErrorIs(t, logged, reqctx.ErrNoSettings)
		// The 500 path answers a server fault, not a challenge, so no WWW-Authenticate.
		assert.Empty(t, rr.Header().Get("WWW-Authenticate"))
	})

	t.Run("returns 500 when the settings on the context are a nil pointer", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		armGuardClient(mockDB)

		mockDB.On("GetUserBySubject", mock.Anything, mock.Anything, mock.Anything).
			Return(&record.User{ID: 1, Enabled: true}, nil).Maybe()
		mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "sid-bad-settings").
			Return(&record.UserSession{
				SessionIdentifier: "sid-bad-settings",
				UserID:            1, // owned by the caller, so the settings gate is what fails
				Started:           time.Now().UTC(),
				LastAccessed:      time.Now().UTC(),
			}, nil).Maybe()

		token := issuedAccessToken(map[string]interface{}{
			"sid":       "sid-bad-settings",
			"auth_time": float64(1),
			"sub":       "user-1",
		})

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		ctx := reqctx.WithBearerToken(req.Context(), token)
		// A typed nil is the one wrong value the accessor can store, and it must read as absent.
		ctx = reqctx.WithSettings(ctx, nil)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()
		nextCalled := false
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nextCalled = true
		})

		apiBearerForTest.RequireValidSession(mockDB)(next).ServeHTTP(rr, req)

		assert.False(t, nextCalled, "next handler should NOT be called when the settings are a nil pointer")
		assert.Equal(t, http.StatusInternalServerError, rr.Code)
	})

	t.Run("returns 500 when database lookup fails", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		armGuardClient(mockDB)

		mockDB.On("GetUserBySubject", mock.Anything, mock.Anything, mock.Anything).
			Return(&record.User{ID: 1, Enabled: true}, nil).Maybe()
		mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "sid-boom").
			Return(nil, errors.New("connection refused"))

		token := issuedAccessToken(map[string]interface{}{
			"sid":       "sid-boom",
			"auth_time": float64(1),
			"sub":       "user-1",
		})

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		ctx := reqctx.WithBearerToken(req.Context(), token)
		req = req.WithContext(ctx)
		req = settingsInCtx(req)

		rr := httptest.NewRecorder()
		nextCalled := false
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nextCalled = true
		})

		apiBearerForTest.RequireValidSession(mockDB)(next).ServeHTTP(rr, req)

		assert.False(t, nextCalled, "next handler should NOT be called")
		assert.Equal(t, http.StatusInternalServerError, rr.Code)
		// The 500 path answers a server fault, not a challenge, so no WWW-Authenticate.
		assert.Empty(t, rr.Header().Get("WWW-Authenticate"))
	})

	t.Run("body matches WWW-Authenticate description on rejection", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		armGuardClient(mockDB)

		mockDB.On("GetUserBySubject", mock.Anything, mock.Anything, mock.Anything).
			Return(&record.User{ID: 1, Enabled: true}, nil).Maybe()
		mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "sid-x").
			Return(nil, nil)

		token := issuedAccessToken(map[string]interface{}{
			"sid":       "sid-x",
			"auth_time": float64(1),
			"sub":       "user-1",
		})

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		ctx := reqctx.WithBearerToken(req.Context(), token)
		req = req.WithContext(ctx)
		req = settingsInCtx(req)

		rr := httptest.NewRecorder()
		apiBearerForTest.RequireValidSession(mockDB)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})).
			ServeHTTP(rr, req)

		assert.Equal(t, http.StatusUnauthorized, rr.Code)
		assert.Contains(t, rr.Body.String(), "Session has been terminated")
	})
}

// TestRequireUserBoundToken covers the second vulnerability in #104: /userinfo and the
// Account API resolve the acting user from `sub`, which is the CLIENT identifier on a
// client_credentials token, and neither existing guard rejects that token type.
//
// The asymmetry this guard rests on is that every user access token carries auth_time
// (set unconditionally by generateAccessTokenCore) and the client_credentials claim set
// never does. That asymmetry is asserted end to end by the integration tests; these cases
// assert the guard's own contract.
// TestRequireValidSession_Table is the exhaustive owner of the middleware decision table
// for #106. The hand-written subtests above cover the pre-existing session behaviour; this
// covers the full matrix once the Enabled and generation checks are in play.
//
// Every negative row varies exactly ONE field from a passing row, so none of them can pass
// with its gate removed. The gate each row is meant to hit is named in its label. Every token is
// presented as issued, with the at+jwt header, the configured issuer and an enabled client, which
// TestRequireValidSession_RFC9068 varies.
//
// Two rows will look wrong to a reader and must not be "cleaned up":
//
//   - "session-bound, stale token generation claim is IGNORED" pins the asymmetry of
//     decision 11(c). A sid-bearing token defers to its SESSION's generation, because a
//     self-service password change promotes the preserved session forward while the access
//     tokens already issued from it still carry the old value. Also checking the claim would
//     sign that caller out, which decision 4 exists to prevent.
//   - "sid-less, absent claim passes while the user is at 0" is what keeps access tokens
//     issued before this feature shipped working. Deleting it would let a change silently
//     invalidate every legacy token at deploy time.
func TestRequireValidSession_Table(t *testing.T) {
	const sid = "sid-table"

	// Every user fixture in this table is ID 1, so a session left at the zero UserID would
	// read as belonging to somebody else. The harness gives each returned session the
	// caller's id unless the row asks for a foreign one.
	const callerID = int64(1)

	type sessionSpec struct {
		missing    bool
		lookupErrs bool
		generation int64
		expired    bool
		foreign    bool
	}

	tests := []struct {
		label      string
		noBearer   bool
		claims     map[string]interface{}
		noSettings bool
		userErrs   bool
		userNil    bool
		userState  *record.User
		session    *sessionSpec
		wantStatus int
		wantNext   bool
		// When set, the row also pins the refusal a caller actually sees: the RFC 6750
		// challenge and the JSON body, both carrying this exact description. Status alone
		// cannot tell one 401 from another, so a row whose subject is "this branch must
		// not get its own oracle" has to say what the oracle may say.
		wantDescription string
	}{
		// Pass-through gates: nothing to enforce, so no database call at all.
		{label: "no bearer token in context", noBearer: true, wantStatus: http.StatusOK, wantNext: true},
		{
			label:      "no auth_time: the client_credentials gate",
			claims:     map[string]interface{}{"sub": "some-client"},
			wantStatus: http.StatusOK, wantNext: true,
		},

		// Subject gate.
		{
			label:      "empty sub",
			claims:     map[string]interface{}{"auth_time": float64(1), "sub": ""},
			wantStatus: http.StatusUnauthorized,
		},
		{
			label:      "whitespace-only sub",
			claims:     map[string]interface{}{"auth_time": float64(1), "sub": "   "},
			wantStatus: http.StatusUnauthorized,
		},

		// User gate, fail-closed.
		{
			label:      "user lookup errors",
			claims:     map[string]interface{}{"auth_time": float64(1), "sub": "u"},
			userErrs:   true,
			wantStatus: http.StatusInternalServerError,
		},
		{
			label:      "subject does not resolve to a user",
			claims:     map[string]interface{}{"auth_time": float64(1), "sub": "u"},
			userNil:    true,
			wantStatus: http.StatusUnauthorized,
		},
		// The sibling-branch audit: a disabled user must be rejected on BOTH branches, not
		// only the one that happened to be written first.
		{
			label:      "disabled user, sid-less branch",
			claims:     map[string]interface{}{"auth_time": float64(1), "sub": "u"},
			userState:  &record.User{ID: 1, Enabled: false},
			wantStatus: http.StatusUnauthorized,
		},
		{
			label:      "disabled user, session-bound branch",
			claims:     map[string]interface{}{"auth_time": float64(1), "sub": "u", "sid": sid},
			userState:  &record.User{ID: 1, Enabled: false},
			wantStatus: http.StatusUnauthorized,
		},

		// Session-bound branch.
		{
			label:      "session-bound, everything current",
			claims:     map[string]interface{}{"auth_time": float64(1), "sub": "u", "sid": sid},
			session:    &sessionSpec{},
			wantStatus: http.StatusOK, wantNext: true,
		},
		{
			label:      "session terminated",
			claims:     map[string]interface{}{"auth_time": float64(1), "sub": "u", "sid": sid},
			session:    &sessionSpec{missing: true},
			wantStatus: http.StatusUnauthorized,
		},
		{
			label:      "session lookup errors",
			claims:     map[string]interface{}{"auth_time": float64(1), "sub": "u", "sid": sid},
			session:    &sessionSpec{lookupErrs: true},
			wantStatus: http.StatusInternalServerError,
		},
		{
			// The issuer is checked against the settings before anything is read.
			label:      "settings missing from context",
			claims:     map[string]interface{}{"auth_time": float64(1), "sub": "u", "sid": sid},
			noSettings: true,
			wantStatus: http.StatusInternalServerError,
		},
		{
			label:      "session expired past its idle timeout",
			claims:     map[string]interface{}{"auth_time": float64(1), "sub": "u", "sid": sid},
			session:    &sessionSpec{expired: true},
			wantStatus: http.StatusUnauthorized,
		},
		// #133. A token whose sid names a session belonging to someone else. Issuance can no
		// longer produce one, so this is the backstop for grants minted before that fix.
		//
		// Both rows assert the description as well as the status, and that is the point of
		// them rather than belt and braces. The refusal deliberately reuses the wording a
		// deleted session and a superseded generation already use, so a presenter cannot
		// learn from it that the session exists and belongs to somebody else. A branch-
		// specific message would be an invisible regression: it would keep the 401 and keep
		// the next handler unreached, so nothing but this assertion can catch it.
		{
			label:           "session belongs to a different user",
			claims:          map[string]interface{}{"auth_time": float64(1), "sub": "u", "sid": sid},
			session:         &sessionSpec{foreign: true},
			wantStatus:      http.StatusUnauthorized,
			wantDescription: "Session has been terminated",
		},
		{
			label:      "session generation behind the user's",
			claims:     map[string]interface{}{"auth_time": float64(1), "sub": "u", "sid": sid},
			userState:  &record.User{ID: 1, Enabled: true, AuthStateGeneration: 1},
			session:    &sessionSpec{generation: 0},
			wantStatus: http.StatusUnauthorized,
		},
		{
			label:      "session promoted to match the user",
			claims:     map[string]interface{}{"auth_time": float64(1), "sub": "u", "sid": sid},
			userState:  &record.User{ID: 1, Enabled: true, AuthStateGeneration: 1},
			session:    &sessionSpec{generation: 1},
			wantStatus: http.StatusOK, wantNext: true,
		},
		{
			// KEEP. Reverses the intuitive reading: see the note above the function.
			label: "session-bound, stale token generation claim is IGNORED",
			claims: map[string]interface{}{"auth_time": float64(1), "sub": "u", "sid": sid,
				"auth_state_generation": float64(0)},
			userState:  &record.User{ID: 1, Enabled: true, AuthStateGeneration: 1},
			session:    &sessionSpec{generation: 1},
			wantStatus: http.StatusOK, wantNext: true,
		},
		{
			label: "session-bound, malformed token generation claim is IGNORED",
			claims: map[string]interface{}{"auth_time": float64(1), "sub": "u", "sid": sid,
				"auth_state_generation": "not-a-number"},
			userState:  &record.User{ID: 1, Enabled: true, AuthStateGeneration: 1},
			session:    &sessionSpec{generation: 1},
			wantStatus: http.StatusOK, wantNext: true,
		},

		// Sid-less branch: offline grants and ROPC, where the token's own claim decides.
		{
			label: "sid-less, claim matches",
			claims: map[string]interface{}{"auth_time": float64(1), "sub": "u",
				"auth_state_generation": float64(3)},
			userState:  &record.User{ID: 1, Enabled: true, AuthStateGeneration: 3},
			wantStatus: http.StatusOK, wantNext: true,
		},
		{
			label: "sid-less, claim behind",
			claims: map[string]interface{}{"auth_time": float64(1), "sub": "u",
				"auth_state_generation": float64(2)},
			userState:  &record.User{ID: 1, Enabled: true, AuthStateGeneration: 3},
			wantStatus: http.StatusUnauthorized,
		},
		{
			label: "sid-less, claim ahead",
			claims: map[string]interface{}{"auth_time": float64(1), "sub": "u",
				"auth_state_generation": float64(4)},
			userState:  &record.User{ID: 1, Enabled: true, AuthStateGeneration: 3},
			wantStatus: http.StatusUnauthorized,
		},
		{
			// KEEP. The legacy-token row: see the note above the function.
			label:      "sid-less, absent claim passes while the user is at 0",
			claims:     map[string]interface{}{"auth_time": float64(1), "sub": "u"},
			userState:  &record.User{ID: 1, Enabled: true, AuthStateGeneration: 0},
			wantStatus: http.StatusOK, wantNext: true,
		},
		{
			label:      "sid-less, absent claim rejected once the user has advanced",
			claims:     map[string]interface{}{"auth_time": float64(1), "sub": "u"},
			userState:  &record.User{ID: 1, Enabled: true, AuthStateGeneration: 1},
			wantStatus: http.StatusUnauthorized,
		},
		{
			label: "sid-less, explicit float64 zero while the user is at 0",
			claims: map[string]interface{}{"auth_time": float64(1), "sub": "u",
				"auth_state_generation": float64(0)},
			userState:  &record.User{ID: 1, Enabled: true, AuthStateGeneration: 0},
			wantStatus: http.StatusOK, wantNext: true,
		},

		// Malformed claim shapes, each rejected. A malformed claim must never be read as 0,
		// or a forged-looking token would inherit the legacy-token exemption.
		{
			label: "sid-less, malformed claim: string",
			claims: map[string]interface{}{"auth_time": float64(1), "sub": "u",
				"auth_state_generation": "0"},
			userState:  &record.User{ID: 1, Enabled: true, AuthStateGeneration: 0},
			wantStatus: http.StatusUnauthorized,
		},
		{
			label: "sid-less, malformed claim: bool",
			claims: map[string]interface{}{"auth_time": float64(1), "sub": "u",
				"auth_state_generation": true},
			userState:  &record.User{ID: 1, Enabled: true, AuthStateGeneration: 0},
			wantStatus: http.StatusUnauthorized,
		},
		{
			label: "sid-less, malformed claim: nil",
			claims: map[string]interface{}{"auth_time": float64(1), "sub": "u",
				"auth_state_generation": nil},
			userState:  &record.User{ID: 1, Enabled: true, AuthStateGeneration: 0},
			wantStatus: http.StatusUnauthorized,
		},
		{
			label: "sid-less, malformed claim: non-integral",
			claims: map[string]interface{}{"auth_time": float64(1), "sub": "u",
				"auth_state_generation": float64(1.5)},
			userState:  &record.User{ID: 1, Enabled: true, AuthStateGeneration: 1},
			wantStatus: http.StatusUnauthorized,
		},
		{
			label: "sid-less, malformed claim: negative",
			claims: map[string]interface{}{"auth_time": float64(1), "sub": "u",
				"auth_state_generation": float64(-1)},
			userState:  &record.User{ID: 1, Enabled: true, AuthStateGeneration: 0},
			wantStatus: http.StatusUnauthorized,
		},
		{
			label: "sid-less, malformed claim: beyond exact float64 integer range",
			claims: map[string]interface{}{"auth_time": float64(1), "sub": "u",
				"auth_state_generation": float64(1<<53) + 2},
			userState:  &record.User{ID: 1, Enabled: true, AuthStateGeneration: 0},
			wantStatus: http.StatusUnauthorized,
		},
		{
			// KEEP, and do not "tidy" the -1 away as an impossible value. This row exists
			// because an earlier version of tokenGeneration returned -1 in band to mean
			// malformed, then compared it with the persisted generation like any other
			// value. auth_state_generation is a signed BIGINT/INTEGER on all four engines
			// with no nonnegative constraint, so a user row CAN hold -1, and such a user
			// accepted every malformed claim. The helper now reports validity separately
			// and callers reject on !ok before comparing, which is what this row pins.
			// It is the only row where malformed input meets a stored value that a
			// sentinel could collide with.
			label: "sid-less, malformed claim cannot collide with a persisted -1",
			claims: map[string]interface{}{"auth_time": float64(1), "sub": "u",
				"auth_state_generation": "-1"},
			userState:  &record.User{ID: 1, Enabled: true, AuthStateGeneration: -1},
			wantStatus: http.StatusUnauthorized,
		},
	}

	for _, tc := range tests {
		t.Run(tc.label, func(t *testing.T) {
			logs := logtest.CaptureSlog(t)
			mockDB := datamocks.NewDatabase(t)
			armGuardClient(mockDB)
			now := time.Now().UTC()

			if !tc.noBearer && !tc.noSettings && tc.claims["auth_time"] != nil &&
				strings.TrimSpace(fmt.Sprint(tc.claims["sub"])) != "" {
				switch {
				case tc.userErrs:
					mockDB.On("GetUserBySubject", mock.Anything, mock.Anything, mock.Anything).
						Return(nil, assert.AnError)
				case tc.userNil:
					mockDB.On("GetUserBySubject", mock.Anything, mock.Anything, mock.Anything).Return(nil, nil)
				default:
					user := tc.userState
					if user == nil {
						user = &record.User{ID: 1, Enabled: true}
					}
					mockDB.On("GetUserBySubject", mock.Anything, mock.Anything, mock.Anything).Return(user, nil)
				}
			}

			if tc.session != nil {
				switch {
				case tc.session.lookupErrs:
					mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sid).
						Return(nil, assert.AnError)
				case tc.session.missing:
					mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sid).
						Return(nil, nil)
				default:
					lastAccessed := now.Add(-5 * time.Minute)
					if tc.session.expired {
						// Past the 3600s idle timeout the harness puts in context.
						lastAccessed = now.Add(-2 * time.Hour)
					}
					owner := callerID
					if tc.session.foreign {
						owner = callerID + 1
					}
					mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sid).
						Return(&record.UserSession{
							ID:                  9,
							SessionIdentifier:   sid,
							UserID:              owner,
							Started:             now.Add(-1 * time.Hour),
							LastAccessed:        lastAccessed,
							AuthStateGeneration: tc.session.generation,
						}, nil)
				}
			}

			req := httptest.NewRequest(http.MethodGet, "/test", nil)
			switch {
			case tc.noBearer:
				// nothing in context
			default:
				req = req.WithContext(reqctx.WithBearerToken(req.Context(), issuedAccessToken(tc.claims)))
			}
			if !tc.noSettings {
				req = req.WithContext(reqctx.WithSettings(req.Context(), guardSettings()))
			}

			rr := httptest.NewRecorder()
			nextCalled := false
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { nextCalled = true })

			apiBearerForTest.RequireValidSession(mockDB)(next).ServeHTTP(rr, req)

			assert.Equal(t, tc.wantStatus, rr.Code, "status")
			assert.Equal(t, tc.wantNext, nextCalled, "next handler called")

			if tc.wantDescription != "" {
				// Both surfaces, because the refusal writer writes the description twice
				// and a specialised message could be introduced in either one alone.
				assert.Equal(t,
					`Bearer realm="goiabada", error="invalid_token", error_description="`+tc.wantDescription+`"`+`, DPoP realm="goiabada", algs="ES256 ES384 ES512 PS256 PS384 PS512 RS256 RS384 RS512 Ed25519 EdDSA"`,
					rr.Header().Get("WWW-Authenticate"), "challenge")

				var body api.ErrorResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body),
					"response body should be the standard error envelope")
				assert.Equal(t, "INVALID_TOKEN", body.ErrorCode, "error_code")
				assert.Equal(t, tc.wantDescription, body.ErrorDescription, "error_description")
			}

			assertBearerRejectionsAreWarnings(t, logs, tc.wantStatus)
		})
	}
}

// assertBearerRejectionsAreWarnings pins the level of every bearer rejection this middleware
// writes, across every row of the table above, which is where all nine of them are reached.
//
// It is a pin rather than a moved level: these were already Warn and they stay Warn. Decision 5
// names them as the sites its rule most protects, and nothing in the text of a record can hold a
// level, so without this a later edit could raise the whole set to Error and no test would notice.
// That raise is the plausible one: each of these lines refuses a caller, which reads like a fault
// until you notice that an expired session and a revoked grant produce them by design, and that
// this endpoint is reachable by anyone holding any token. At Error they would be the loudest thing
// in the log and none of them would need anybody to act.
//
// The empty half matters as much: a row that lets the request through must write no rejection at
// all, or an operator counting refusals would be counting successes too.
func assertBearerRejectionsAreWarnings(t *testing.T, logs *logtest.SlogCapture, wantStatus int) {
	t.Helper()

	var rejections []logtest.CapturedRecord
	for _, logRecord := range logs.Records() {
		if strings.HasPrefix(logRecord.Message, "rejecting bearer token") {
			rejections = append(rejections, logRecord)
		}
	}

	if wantStatus == http.StatusUnauthorized {
		require.NotEmpty(t, rejections,
			"a refusal an operator cannot find in the log is a refusal they cannot explain")
	} else {
		assert.Empty(t, rejections,
			"nothing was refused here, so nothing may be logged as a refusal")
	}

	for _, logRecord := range rejections {
		assert.Equal(t, slog.LevelWarn, logRecord.Level,
			"a refused token is a condition met and handled, not a server failure: %q", logRecord.Message)
	}
}

func TestRequireUserBoundToken(t *testing.T) {
	// Assert the ErrorCode and not merely the status, since all three failure modes here
	// would otherwise be indistinguishable to a caller.
	decodeErrorCode := func(t *testing.T, rr *httptest.ResponseRecorder) string {
		t.Helper()
		var body api.ErrorResponse
		err := json.Unmarshal(rr.Body.Bytes(), &body)
		assert.NoError(t, err, "response body should be the standard error envelope")
		return body.ErrorCode
	}

	t.Run("passes a token carrying auth_time", func(t *testing.T) {
		token := oauth.JWTToken{
			Claims: map[string]interface{}{
				"sub":       "a1b2c3d4-5e6f-4a7b-8c9d-0e1f2a3b4c5d",
				"scope":     "authserver:manage-account",
				"auth_time": float64(time.Now().Unix()),
			},
		}

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		req = req.WithContext(reqctx.WithBearerToken(req.Context(), token))

		rr := httptest.NewRecorder()
		nextCalled := false
		apiBearerForTest.RequireUserBoundToken()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nextCalled = true
		})).ServeHTTP(rr, req)

		assert.True(t, nextCalled, "a user-bound token must reach the handler")
		assert.Equal(t, http.StatusOK, rr.Code)
	})

	t.Run("rejects a client credentials token, which has no auth_time", func(t *testing.T) {
		// Exactly the claim set IssueClientCredentialsGrant produces: sub is the
		// client identifier, and the scope required by the route is present. Only the
		// absence of auth_time distinguishes it.
		token := oauth.JWTToken{
			Claims: map[string]interface{}{
				"sub":   "a1b2c3d4-5e6f-4a7b-8c9d-0e1f2a3b4c5d",
				"scope": "authserver:manage-account",
				"typ":   "Bearer",
			},
		}

		logs := logtest.CaptureSlog(t)

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		req = req.WithContext(reqctx.WithBearerToken(req.Context(), token))

		rr := httptest.NewRecorder()
		nextCalled := false
		apiBearerForTest.RequireUserBoundToken()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nextCalled = true
		})).ServeHTTP(rr, req)

		assert.False(t, nextCalled, "the handler must not run: it would resolve a user from sub")
		assert.Equal(t, http.StatusForbidden, rr.Code)
		assert.Equal(t, "USER_CONTEXT_REQUIRED", decodeErrorCode(t, rr))
		// RFC 6750 §3.1 has no code for "wrong token type", so the 403 reuses
		// insufficient_scope in the header while ErrorCode carries the precise reason.
		assert.Contains(t, rr.Header().Get("WWW-Authenticate"), `error="insufficient_scope"`)

		// The ninth bearer rejection, and the only one outside RequireValidSession's table.
		// Pinned at Warn for the same reason as the other eight: a client_credentials token
		// arriving at a user endpoint is an integration mistake the server refuses and
		// handles, and every deployment running a machine client makes it eventually.
		assertBearerRejectionsAreWarnings(t, logs, http.StatusUnauthorized)
	})

	t.Run("rejects when no bearer token is in context", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/test", nil)

		rr := httptest.NewRecorder()
		nextCalled := false
		apiBearerForTest.RequireUserBoundToken()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nextCalled = true
		})).ServeHTTP(rr, req)

		assert.False(t, nextCalled)
		assert.Equal(t, http.StatusUnauthorized, rr.Code)
		assert.Equal(t, "ACCESS_TOKEN_REQUIRED", decodeErrorCode(t, rr))
		// RFC 6750 section 3.1: a request with no credential is told the realm and no error, in both
		// schemes (RFC 9449 section 7.2).
		assert.Equal(t, `Bearer realm="goiabada"`+`, DPoP realm="goiabada", algs="ES256 ES384 ES512 PS256 PS384 PS512 RS256 RS384 RS512 Ed25519 EdDSA"`, rr.Header().Get("WWW-Authenticate"))
	})

	t.Run("a zero auth_time is present and therefore accepted", func(t *testing.T) {
		// The guard reads presence, never the value, and this pins that deliberately. On the
		// ROPC refresh path the value is already wrong (it reports the refresh moment), so a
		// guard that validated the value would be asserting a property the issuer does not
		// currently hold.
		token := oauth.JWTToken{
			Claims: map[string]interface{}{
				"sub":       "some-user-subject",
				"auth_time": float64(0),
			},
		}

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		req = req.WithContext(reqctx.WithBearerToken(req.Context(), token))

		rr := httptest.NewRecorder()
		nextCalled := false
		apiBearerForTest.RequireUserBoundToken()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nextCalled = true
		})).ServeHTTP(rr, req)

		assert.True(t, nextCalled)
		assert.Equal(t, http.StatusOK, rr.Code)
	})
}

// The bearer middleware's three 500s answered INTERNAL_ERROR with no request id on the wire and
// logged without one, so an operator holding a caller's report had nothing to join it to. They now
// go through the same primitive every handler 500 goes through (#279 decision 7, plan finding 9).
func TestRequireValidSession_AFiveHundredCarriesTheRequestIDAndLogsOnce(t *testing.T) {
	const requestID = "req-bearer-1"

	mockDB := datamocks.NewDatabase(t)
	armGuardClient(mockDB)
	mockDB.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), "user-1").
		Return(&record.User{ID: 1, Subject: "user-1", Enabled: true}, nil)
	mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), "sid-boom").
		Return(nil, errors.New("the database is down"))

	token := issuedAccessToken(map[string]interface{}{
		"sid": "sid-boom", "auth_time": float64(1), "sub": "user-1",
	})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/users", nil)
	ctx := reqctx.WithBearerToken(req.Context(), token)
	ctx = reqctx.WithSettings(ctx, guardSettings())
	ctx = requestid.NewContext(ctx, requestID)
	req = req.WithContext(ctx)

	rr := httptest.NewRecorder()
	nextCalled := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { nextCalled = true })

	capture := logtest.CaptureSlog(t)
	apiBearerForTest.RequireValidSession(mockDB)(next).ServeHTTP(rr, req)

	assert.False(t, nextCalled)
	assert.Equal(t, http.StatusInternalServerError, rr.Code)
	assert.Equal(t, "application/json", rr.Header().Get("Content-Type"))

	var body api.ErrorResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
	assert.Equal(t, "INTERNAL_SERVER_ERROR", body.ErrorCode)
	assert.Contains(t, body.ErrorDescription, requestID)

	logged := capture.Text()
	assert.Equal(t, 1, strings.Count(logged, "internal server error"))
	assert.Contains(t, logged, "the database is down")
	assert.Contains(t, logged, "request_id="+requestID)
	assert.Contains(t, logged, "sid=sid-boom", "the site's own attribute survives the move")
}

// TestRequireValidSession_ReadsTheUserUnderTheRequestsContext is the middleware arm of #386's
// seam 4. The middleware holds no context of its own, only the request, so the read it makes has
// to reach for r.Context(); a context.Background() here would be the uncorrelated record the
// acceptance criterion forbids below a request boundary, and would also outlive the request it
// serves.
//
// The accept arm matches on the request id, which nothing but this request's context carries, on
// the client read and the user read. The other arm is a token with no auth_time --
// client_credentials, no user -- which reads its client under the request's context and no user.
func TestRequireValidSession_ReadsTheUserUnderTheRequestsContext(t *testing.T) {
	const requestID = "goiabada/req-valid-session-1"

	requestWithID := func() *http.Request {
		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		ctx := requestid.NewContext(req.Context(), requestID)
		ctx = reqctx.WithSettings(ctx, guardSettings())
		return req.WithContext(ctx)
	}
	theRequestsContext := mock.MatchedBy(func(ctx context.Context) bool {
		return requestid.FromContext(ctx) == requestID
	})
	enabledClient := &record.Client{
		ID:                       7,
		ClientIdentifier:         guardClientIdentifier,
		Enabled:                  true,
		ClientCredentialsEnabled: true,
		ImplicitGrantEnabled:     &guardImplicitEnabled,
	}

	t.Run("a user token reads the subject under the request's own context", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)

		now := time.Now().UTC()
		mockDB.On("GetClientByClientIdentifier", theRequestsContext, mock.Anything, guardClientIdentifier).Return(enabledClient, nil).Once()
		mockDB.On("GetUserBySubject", theRequestsContext, mock.Anything, "user-1").Return(&record.User{ID: 1, Enabled: true}, nil).Once()
		mockDB.On("GetUserSessionBySessionIdentifier", theRequestsContext, mock.Anything, "sid-abc").
			Return(&record.UserSession{
				SessionIdentifier: "sid-abc",
				UserID:            1,
				Started:           now.Add(-1 * time.Hour),
				LastAccessed:      now.Add(-5 * time.Minute),
			}, nil).Once()
		mockDB.On("IsAccessTokenRevoked", theRequestsContext, mock.Anything, guardJTI).Return(false, nil).Once()

		req := requestWithID()
		req = req.WithContext(reqctx.WithBearerToken(req.Context(), issuedAccessToken(
			map[string]interface{}{"sid": "sid-abc", "auth_time": float64(1), "sub": "user-1"},
		)))

		rr := httptest.NewRecorder()
		nextCalled := false
		apiBearerForTest.RequireValidSession(mockDB)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			nextCalled = true
		})).ServeHTTP(rr, req)

		assert.True(t, nextCalled)
		assert.Equal(t, http.StatusOK, rr.Code)
		mockDB.AssertExpectations(t)
	})

	t.Run("a client_credentials token reads its client, its jti and no user", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		mockDB.On("GetClientByClientIdentifier", theRequestsContext, mock.Anything, guardClientIdentifier).Return(enabledClient, nil).Once()
		mockDB.On("IsAccessTokenRevoked", theRequestsContext, mock.Anything, guardJTI).Return(false, nil).Once()

		req := requestWithID()
		req = req.WithContext(reqctx.WithBearerToken(req.Context(), issuedAccessToken(
			map[string]interface{}{"sub": guardClientIdentifier},
		)))

		rr := httptest.NewRecorder()
		nextCalled := false
		apiBearerForTest.RequireValidSession(mockDB)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			nextCalled = true
		})).ServeHTTP(rr, req)

		assert.True(t, nextCalled)
		assert.Equal(t, http.StatusOK, rr.Code)
		mockDB.AssertNotCalled(t, "GetUserBySubject", mock.Anything, mock.Anything, mock.Anything)
	})
}

func TestRefuseAPIAccessTokenVerdict(t *testing.T) {
	client := &record.Client{ID: 7, ClientIdentifier: guardClientIdentifier}
	user := &record.User{ID: 42, Subject: "user-42"}
	session := &record.UserSession{ID: 99, SessionIdentifier: "sid-99", UserID: 42}
	foreignSession := &record.UserSession{ID: 100, SessionIdentifier: "sid-100", UserID: 77}

	token := oauth.JWTToken{
		Header: map[string]interface{}{"alg": "RS256", "typ": "JWT"},
		Claims: map[string]interface{}{
			"iss":       "https://other.example.com",
			"client_id": guardClientIdentifier,
			"grant_id":  "grant-1",
			"jti":       "jti-1",
			"sub":       "user-42",
		},
	}

	cases := []struct {
		name            string
		verdict         liveness.Verdict
		wantDescription string
		wantLog         string
		wantAttrs       map[string]any
	}{
		{
			name:            "not an access token header",
			verdict:         liveness.Verdict{Refusal: liveness.NotAnAccessTokenHeader},
			wantDescription: "The access token is invalid.",
			wantLog:         "rejecting bearer token: the header's typ is not at+jwt",
			wantAttrs:       map[string]any{"typ": "JWT"},
		},
		{
			name:            "foreign issuer",
			verdict:         liveness.Verdict{Refusal: liveness.ForeignIssuer},
			wantDescription: "The access token is invalid.",
			wantLog:         "rejecting bearer token: iss is not the configured issuer",
			wantAttrs:       map[string]any{"iss": "https://other.example.com"},
		},
		{
			name:            "client not found",
			verdict:         liveness.Verdict{Refusal: liveness.ClientNotFound},
			wantDescription: "The access token is invalid.",
			wantLog:         "rejecting bearer token: client_id does not resolve to a client",
			wantAttrs:       map[string]any{"client_id": guardClientIdentifier},
		},
		{
			name:            "client disabled",
			verdict:         liveness.Verdict{Refusal: liveness.ClientDisabled, Client: client},
			wantDescription: "The access token is invalid.",
			wantLog:         "rejecting bearer token: client is disabled",
			wantAttrs:       map[string]any{"client_id": guardClientIdentifier},
		},
		{
			name:            "grant revoked",
			verdict:         liveness.Verdict{Refusal: liveness.GrantRevoked},
			wantDescription: "The access token is invalid.",
			wantLog:         "rejecting bearer token: its grant has been revoked",
			wantAttrs:       map[string]any{"grant_id": "grant-1"},
		},
		{
			name:            "access token revoked",
			verdict:         liveness.Verdict{Refusal: liveness.AccessTokenRevoked},
			wantDescription: "The access token is invalid.",
			wantLog:         "rejecting bearer token: it has been revoked",
			wantAttrs:       map[string]any{"jti": "jti-1"},
		},
		{
			name:            "permission renamed for user",
			verdict:         liveness.Verdict{Refusal: liveness.PermissionRenamed, Client: client, User: user, Scope: "authserver:support-users"},
			wantDescription: "The access token is invalid.",
			wantLog:         "rejecting bearer token: carries a renamed authserver permission from before the rename",
			wantAttrs:       map[string]any{"user_id": int64(42), "scope": "authserver:support-users"},
		},
		{
			name:            "permission renamed for client",
			verdict:         liveness.Verdict{Refusal: liveness.PermissionRenamed, Client: client, Scope: "authserver:support-users"},
			wantDescription: "The access token is invalid.",
			wantLog:         "rejecting bearer token: carries a renamed authserver permission from before the rename",
			wantAttrs:       map[string]any{"client_identifier": guardClientIdentifier, "scope": "authserver:support-users"},
		},
		{
			name:            "flow disabled",
			verdict:         liveness.Verdict{Refusal: liveness.FlowDisabled, Client: client, Flow: liveness.FlowAuthorizationCode},
			wantDescription: "The access token is invalid.",
			wantLog:         "rejecting bearer token: issuing flow is disabled for client",
			wantAttrs:       map[string]any{"client_identifier": guardClientIdentifier, "flow": "authorization_code"},
		},
		{
			name:            "administrative scope not allowed",
			verdict:         liveness.Verdict{Refusal: liveness.AdministrativeScopeNotAllowed, Client: client, User: user, Scope: "authserver:manage-users"},
			wantDescription: "The access token is invalid.",
			wantLog:         "rejecting bearer token: client is no longer allowed to request administrative scopes",
			wantAttrs:       map[string]any{"client_id": guardClientIdentifier, "user_id": int64(42), "scope": "authserver:manage-users"},
		},
		{
			name:            "permission not held by user",
			verdict:         liveness.Verdict{Refusal: liveness.PermissionNotHeld, Client: client, User: user, Scope: "authserver:manage-account"},
			wantDescription: "The access token is invalid.",
			wantLog:         "rejecting bearer token: user no longer holds permission",
			wantAttrs:       map[string]any{"user_id": int64(42), "scope": "authserver:manage-account"},
		},
		{
			name:            "permission not held by client",
			verdict:         liveness.Verdict{Refusal: liveness.PermissionNotHeld, Client: client, Scope: "authserver:manage"},
			wantDescription: "The access token is invalid.",
			wantLog:         "rejecting bearer token: client no longer holds permission",
			wantAttrs:       map[string]any{"client_identifier": guardClientIdentifier, "scope": "authserver:manage"},
		},
		{
			name:            "blank subject",
			verdict:         liveness.Verdict{Refusal: liveness.BlankSubject},
			wantDescription: "Invalid token subject",
			wantLog:         "rejecting bearer token: user token has no sub claim",
		},
		{
			name:            "user not found",
			verdict:         liveness.Verdict{Refusal: liveness.UserNotFound},
			wantDescription: "Session has been terminated",
			wantLog:         "rejecting bearer token: subject does not resolve to a user",
		},
		{
			name:            "user disabled",
			verdict:         liveness.Verdict{Refusal: liveness.UserDisabled, User: user},
			wantDescription: "Session has been terminated",
			wantLog:         "rejecting bearer token: user account is disabled",
			wantAttrs:       map[string]any{"user_id": int64(42)},
		},
		{
			name:            "token generation superseded",
			verdict:         liveness.Verdict{Refusal: liveness.TokenGenerationSuperseded, User: user},
			wantDescription: "Session has been terminated",
			wantLog:         "rejecting bearer token: superseded authentication generation",
			wantAttrs:       map[string]any{"user_id": int64(42)},
		},
		{
			name:            "session not found",
			verdict:         liveness.Verdict{Refusal: liveness.SessionNotFound, User: user, SessionIdentifier: "sid-99"},
			wantDescription: "Session has been terminated",
			wantLog:         "rejecting bearer token: underlying user session has been terminated",
			wantAttrs:       map[string]any{"session_identifier": "sid-99"},
		},
		{
			name:            "session of another user",
			verdict:         liveness.Verdict{Refusal: liveness.SessionOfAnotherUser, User: user, SessionIdentifier: "sid-100", Session: foreignSession},
			wantDescription: "Session has been terminated",
			wantLog:         "rejecting bearer token: session belongs to a different user",
			wantAttrs: map[string]any{
				"session_identifier": "sid-100",
				"session_id":         int64(100),
				"session_user_id":    int64(77),
				"user_id":            int64(42),
			},
		},
		{
			name:            "session expired",
			verdict:         liveness.Verdict{Refusal: liveness.SessionExpired, User: user, SessionIdentifier: "sid-99", Session: session},
			wantDescription: "Session has expired",
			wantLog:         "rejecting bearer token: underlying user session has expired",
			wantAttrs:       map[string]any{"session_identifier": "sid-99", "session_id": int64(99)},
		},
		{
			name:            "session generation superseded",
			verdict:         liveness.Verdict{Refusal: liveness.SessionGenerationSuperseded, User: user, SessionIdentifier: "sid-99", Session: session},
			wantDescription: "Session has been terminated",
			wantLog:         "rejecting bearer token: session is on a superseded authentication generation",
			wantAttrs:       map[string]any{"session_identifier": "sid-99", "session_id": int64(99), "user_id": int64(42)},
		},
		{
			name:            "unexpected refusal fails closed",
			verdict:         liveness.Verdict{Refusal: liveness.Refusal(999)},
			wantDescription: "Session has been terminated",
			wantLog:         "rejecting bearer token: liveness check refused it",
			wantAttrs:       map[string]any{"refusal": int64(999)},
		},
		{
			name:            "partial verdict without client or user does not panic",
			verdict:         liveness.Verdict{Refusal: liveness.AdministrativeScopeNotAllowed, Scope: "authserver:manage"},
			wantDescription: "The access token is invalid.",
			wantLog:         "rejecting bearer token: client is no longer allowed to request administrative scopes",
			wantAttrs:       map[string]any{"client_id": guardClientIdentifier, "scope": "authserver:manage"},
		},
	}

	schemes := []struct {
		name        string
		withDPoP    bool
		challengeOf func(desc string) string
	}{
		{
			name:     "bearer",
			withDPoP: false,
			challengeOf: func(desc string) string {
				return fmt.Sprintf(`Bearer realm="goiabada", error="invalid_token", error_description=%q, %s`, desc, dpopChallengeBare)
			},
		},
		{
			name:     "dpop",
			withDPoP: true,
			challengeOf: func(desc string) string {
				return fmt.Sprintf(`Bearer realm="goiabada", %s, error="invalid_token", error_description=%q`, dpopChallengeBare, desc)
			},
		},
	}

	for _, scheme := range schemes {
		for _, tc := range cases {
			t.Run(scheme.name+"/"+tc.name, func(t *testing.T) {
				logs := logtest.CaptureSlog(t)

				req := httptest.NewRequest(http.MethodDelete, "/api/v1/account/remembered-browsers/abc", nil)
				if scheme.withDPoP {
					req = req.WithContext(reqctx.WithDPoPProof(req.Context(), &dpop.Proof{Thumbprint: "jkt"}))
				}
				rr := httptest.NewRecorder()

				RefuseAPIAccessTokenVerdict(rr, req, token, tc.verdict)

				assert.Equal(t, http.StatusUnauthorized, rr.Code)
				assert.Equal(t, scheme.challengeOf(tc.wantDescription), rr.Header().Get("WWW-Authenticate"))

				var body api.ErrorResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
				assert.Equal(t, api.ErrorResponse{
					ErrorCode:        "INVALID_TOKEN",
					ErrorDescription: tc.wantDescription,
				}, body)

				records := logs.Records()
				require.Len(t, records, 1)
				assert.Equal(t, slog.LevelWarn, records[0].Level)
				assert.Equal(t, tc.wantLog, records[0].Message)
				for key, want := range tc.wantAttrs {
					assert.Equal(t, want, records[0].Attrs[key], "attr %s", key)
				}
			})
		}
	}
}

func TestRefuseAPIUserContextRequired(t *testing.T) {
	const wantDescription = "This endpoint requires an access token issued for a user. Tokens obtained through the client credentials grant are not accepted."
	token := oauth.JWTToken{Claims: map[string]interface{}{"sub": "service-client"}}

	cases := []struct {
		name          string
		withDPoP      bool
		wantChallenge string
	}{
		{
			name:          "bearer",
			withDPoP:      false,
			wantChallenge: fmt.Sprintf(`Bearer realm="goiabada", error="insufficient_scope", error_description=%q`, wantDescription),
		},
		{
			name:          "dpop",
			withDPoP:      true,
			wantChallenge: fmt.Sprintf(`%s, error="insufficient_scope", error_description=%q`, dpopChallengeBare, wantDescription),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logs := logtest.CaptureSlog(t)

			req := httptest.NewRequest(http.MethodPost, "/api/v1/account/remembered-browsers/forget-all", nil)
			if tc.withDPoP {
				req = req.WithContext(reqctx.WithDPoPProof(req.Context(), &dpop.Proof{Thumbprint: "jkt"}))
			}
			rr := httptest.NewRecorder()

			RefuseAPIUserContextRequired(rr, req, token)

			assert.Equal(t, http.StatusForbidden, rr.Code)
			assert.Equal(t, tc.wantChallenge, rr.Header().Get("WWW-Authenticate"))

			var body api.ErrorResponse
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
			assert.Equal(t, api.ErrorResponse{
				ErrorCode:        "USER_CONTEXT_REQUIRED",
				ErrorDescription: wantDescription,
			}, body)

			records := logs.Records()
			require.Len(t, records, 1)
			assert.Equal(t, slog.LevelWarn, records[0].Level)
			assert.Equal(t, "rejecting bearer token on a user-context endpoint: no auth_time claim, so the token was not issued for a user", records[0].Message)
			assert.Equal(t, "service-client", records[0].Attrs["sub"])
		})
	}
}

func TestRefuseAPIInsufficientScope(t *testing.T) {
	cases := []struct {
		name          string
		withDPoP      bool
		wantChallenge string
	}{
		{
			name:          "bearer",
			withDPoP:      false,
			wantChallenge: `Bearer realm="goiabada", error="insufficient_scope", error_description="Insufficient scope."`,
		},
		{
			name:          "dpop",
			withDPoP:      true,
			wantChallenge: dpopChallengeBare + `, error="insufficient_scope", error_description="Insufficient scope."`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logs := logtest.CaptureSlog(t)

			req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/users/42/remembered-browsers/forget-all", nil)
			if tc.withDPoP {
				req = req.WithContext(reqctx.WithDPoPProof(req.Context(), &dpop.Proof{Thumbprint: "jkt"}))
			}
			rr := httptest.NewRecorder()

			RefuseAPIInsufficientScope(rr, req)

			assert.Equal(t, http.StatusForbidden, rr.Code)
			assert.Equal(t, tc.wantChallenge, rr.Header().Get("WWW-Authenticate"))

			var body api.ErrorResponse
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
			assert.Equal(t, api.ErrorResponse{
				ErrorCode:        "INSUFFICIENT_SCOPE",
				ErrorDescription: "Insufficient scope.",
			}, body)
			assert.Empty(t, logs.Records())
		})
	}
}
