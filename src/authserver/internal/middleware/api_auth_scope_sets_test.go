package middleware

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// RequireBearerTokenScopeSetAnyOf admits a token holding every scope of at least one of the sets.
// The user export exercises it across singletons and pairs: admin-read or manage alone, or any of
// the four pairs joining a user reader (manage-users or read-users) with an audit-log reader
// (manage-settings or read-audit-log) (#781 decision 1, #1131 decision 4).
var userExportScopeSets = [][]string{
	{"authserver:admin-read"},
	{"authserver:manage"},
	{"authserver:manage-users", "authserver:manage-settings"},
	{"authserver:manage-users", "authserver:read-audit-log"},
	{"authserver:read-users", "authserver:manage-settings"},
	{"authserver:read-users", "authserver:read-audit-log"},
}

func TestRequireBearerTokenScopeSetAnyOf_TheUserExportsSets(t *testing.T) {
	for _, c := range []struct {
		scope    string
		admitted bool
	}{
		{"authserver:admin-read", true},
		{"authserver:manage", true},
		{"authserver:manage-users authserver:manage-settings", true},
		{"authserver:manage-users authserver:read-audit-log", true},
		{"authserver:read-users authserver:manage-settings", true},
		{"authserver:read-users authserver:read-audit-log", true},
		{"openid authserver:manage-settings profile authserver:manage-users", true},
		{"authserver:manage-users", false},
		{"authserver:manage-settings", false},
		{"authserver:read-users", false},
		{"authserver:read-audit-log", false},
		{"authserver:manage-users authserver:manage-clients", false},
		{"authserver:read-users authserver:read-settings", false},
		{"authserver:manage-clients", false},
		{"authserver:manage-account", false},
		{"openid profile", false},
		{"", false},
	} {
		t.Run(c.scope, func(t *testing.T) {
			token := oauth.JWTToken{Claims: map[string]interface{}{"scope": c.scope}}
			req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/users/42/export", nil)
			req = req.WithContext(reqctx.WithBearerToken(req.Context(), token))
			rr := httptest.NewRecorder()
			var validated bool

			apiBearerForTest.RequireBearerTokenScopeSetAnyOf(userExportScopeSets)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, validated = reqctx.ValidatedTokenFrom(r.Context())
				w.WriteHeader(http.StatusOK)
			})).ServeHTTP(rr, req)

			if c.admitted {
				assert.Equal(t, http.StatusOK, rr.Code)
				assert.True(t, validated, "an admitted token reaches the handler as the validated token")
				return
			}
			assert.Equal(t, http.StatusForbidden, rr.Code)
			var body map[string]string
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
			assert.Equal(t, "INSUFFICIENT_SCOPE", body["error_code"],
				"refused as a token with none of a route's scopes is (decision 1)")
		})
	}
}

// A request that presented no token is the 401 with no error in its challenges, as on every other
// scope guard.
func TestRequireBearerTokenScopeSetAnyOf_NoTokenIsTheBareChallenge(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/users/42/export", nil)
	rr := httptest.NewRecorder()
	nextCalled := false

	apiBearerForTest.RequireBearerTokenScopeSetAnyOf(userExportScopeSets)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
	})).ServeHTTP(rr, req)

	assert.False(t, nextCalled)
	assert.Equal(t, http.StatusUnauthorized, rr.Code)
	assert.Equal(t, `Bearer realm="goiabada"`+`, DPoP realm="goiabada", algs="ES256 ES384 ES512 PS256 PS384 PS512 RS256 RS384 RS512 Ed25519 EdDSA"`, rr.Header().Get("WWW-Authenticate"))
	var body map[string]string
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
	assert.Equal(t, "ACCESS_TOKEN_REQUIRED", body["error_code"])
}

// An empty set would admit every token, so the guard refuses to be built with one.
func TestRequireBearerTokenScopeSetAnyOf_AnEmptySetIsAWiringFault(t *testing.T) {
	assert.Panics(t, func() { apiBearerForTest.RequireBearerTokenScopeSetAnyOf([][]string{{"authserver:manage"}, {}}) })
	assert.Panics(t, func() { apiBearerForTest.RequireBearerTokenScopeSetAnyOf(nil) })
}
