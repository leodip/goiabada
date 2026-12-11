package middleware

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRequireAbility_AdmitsAndRefusesScopes(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		ability  abilities.Ability
		scope    string
		admitted bool
	}{
		{"single scope admitted", abilities.UsersExport, "authserver:admin-read", true},
		{"pair admitted", abilities.UsersExport, "authserver:manage-users authserver:manage-settings", true},
		{"partial pair refused", abilities.UsersExport, "authserver:manage-users", false},
		{"unrelated scope refused", abilities.FullAdministrator, "authserver:admin-read", false},
		{"manage admitted", abilities.FullAdministrator, "authserver:manage", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			token := oauth.JWTToken{Claims: map[string]any{"scope": tc.scope}}
			req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/users/1/export", nil)
			req = req.WithContext(reqctx.WithBearerToken(req.Context(), token))
			rr := httptest.NewRecorder()
			var validated bool

			apiBearerForTest.RequireAbility(tc.ability)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, validated = reqctx.ValidatedTokenFrom(r.Context())
				w.WriteHeader(http.StatusOK)
			})).ServeHTTP(rr, req)

			if tc.admitted {
				assert.Equal(t, http.StatusOK, rr.Code)
				assert.True(t, validated)
				return
			}
			assert.Equal(t, http.StatusForbidden, rr.Code)
			var body map[string]string
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
			assert.Equal(t, "INSUFFICIENT_SCOPE", body["error_code"])
			assert.Contains(t, rr.Header().Get("WWW-Authenticate"), `error="insufficient_scope"`)
		})
	}
}

func TestRequireAbility_NoTokenReturnsBareChallenge(t *testing.T) {
	t.Parallel()

	req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/users/1", nil)
	rr := httptest.NewRecorder()
	nextCalled := false

	apiBearerForTest.RequireAbility(abilities.UsersFind)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		nextCalled = true
	})).ServeHTTP(rr, req)

	assert.False(t, nextCalled)
	assert.Equal(t, http.StatusUnauthorized, rr.Code)
	assert.Equal(t, `Bearer realm="goiabada", DPoP realm="goiabada", algs="ES256 ES384 ES512 PS256 PS384 PS512 RS256 RS384 RS512 Ed25519 EdDSA"`, rr.Header().Get("WWW-Authenticate"))
	var body map[string]string
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
	assert.Equal(t, "ACCESS_TOKEN_REQUIRED", body["error_code"])
	assert.Equal(t, "Access token required.", body["error_description"])
}

func TestRequireAbility_UnknownAbilityPanics(t *testing.T) {
	t.Parallel()

	assert.Panics(t, func() { apiBearerForTest.RequireAbility("") })
	assert.Panics(t, func() { apiBearerForTest.RequireAbility("unknown.ability") })
}

func TestRequireAbilityWhen(t *testing.T) {
	t.Parallel()

	hasMark := func(r *http.Request) bool {
		q := r.URL.Query()
		return q.Get("annotateGroupMembership") != "" || q.Get("annotatePermissionId") != ""
	}

	t.Run("predicate false skips secondary gate", func(t *testing.T) {
		t.Parallel()

		token := oauth.JWTToken{Claims: map[string]any{"scope": "authserver:support-users"}}
		req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/users/search?query=ada", nil)
		req = req.WithContext(reqctx.WithBearerToken(req.Context(), token))
		rr := httptest.NewRecorder()
		reached := false

		apiBearerForTest.RequireAbilityWhen(abilities.UsersAccessRead, hasMark)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			reached = true
			w.WriteHeader(http.StatusOK)
		})).ServeHTTP(rr, req)

		assert.True(t, reached)
		assert.Equal(t, http.StatusOK, rr.Code)
	})

	t.Run("predicate true refuses token lacking secondary ability", func(t *testing.T) {
		t.Parallel()

		token := oauth.JWTToken{Claims: map[string]any{"scope": "authserver:support-users"}}
		req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/users/search?annotateGroupMembership=1&annotatePermissionId=2", nil)
		req = req.WithContext(reqctx.WithBearerToken(req.Context(), token))
		rr := httptest.NewRecorder()
		reached := false

		apiBearerForTest.RequireAbilityWhen(abilities.UsersAccessRead, hasMark)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			reached = true
			w.WriteHeader(http.StatusOK)
		})).ServeHTTP(rr, req)

		assert.False(t, reached)
		assert.Equal(t, http.StatusForbidden, rr.Code)
		var body map[string]string
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
		assert.Equal(t, "INSUFFICIENT_SCOPE", body["error_code"])
		assert.Equal(t, "Insufficient scope.", body["error_description"])
		assert.Contains(t, rr.Header().Get("WWW-Authenticate"), `error="insufficient_scope"`)
	})

	t.Run("predicate true admits token holding secondary ability", func(t *testing.T) {
		t.Parallel()

		token := oauth.JWTToken{Claims: map[string]any{"scope": "authserver:read-users"}}
		req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/users/search?annotatePermissionId=9", nil)
		req = req.WithContext(reqctx.WithBearerToken(req.Context(), token))
		rr := httptest.NewRecorder()
		reached := false

		apiBearerForTest.RequireAbilityWhen(abilities.UsersAccessRead, hasMark)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			reached = true
			w.WriteHeader(http.StatusOK)
		})).ServeHTTP(rr, req)

		assert.True(t, reached)
		assert.Equal(t, http.StatusOK, rr.Code)
	})

	t.Run("unknown ability panics at registration", func(t *testing.T) {
		t.Parallel()

		assert.Panics(t, func() { apiBearerForTest.RequireAbilityWhen("unknown.ability", hasMark) })
	})
}
