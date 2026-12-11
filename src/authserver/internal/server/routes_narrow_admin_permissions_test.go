package server

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/leodip/goiabada/authserver/internal/config"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/routing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// adminRouteWalkFloor is below the Admin API's total route count so ordinary removals do not churn
// it while a broken prefix or empty walk stops loudly instead of passing vacuously.
const adminRouteWalkFloor = 90

var routeParamPattern = regexp.MustCompile(`\{[^}]+\}`)

// TestAdminRoutes_NarrowPermissionsOpenNoRoute walks every route under /api/v1/admin on the real
// router and asserts that a valid bearer token carrying any one of the eleven narrow
// administrative permissions alone, or all eleven together, is refused 403 INSUFFICIENT_SCOPE by
// the route's scope gate (#1126 decision 4).
func TestAdminRoutes_NarrowPermissionsOpenNoRoute(t *testing.T) {
	narrowScopes := []string{
		"authserver:read-users",
		"authserver:read-clients",
		"authserver:read-settings",
		"authserver:read-audit-log",
		"authserver:support-users",
		"authserver:grant-permissions",
		"authserver:manage-branding",
		"authserver:manage-legal-documents",
		"authserver:manage-resources",
		"authserver:manage-keys",
		"authserver:manage-roles",
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pubBytes, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubBytes})

	mintClientToken := func(t *testing.T, scopes []string) string {
		t.Helper()
		now := time.Now().UTC()
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
			"iss":       "http://localhost:9090",
			"sub":       "narrow-scope-client",
			"client_id": "narrow-scope-client",
			"aud":       builtin.AuthServerResourceIdentifier,
			"typ":       "Bearer",
			"jti":       "jti-" + strings.Join(scopes, "-"),
			"iat":       now.Unix(),
			"exp":       now.Add(time.Hour).Unix(),
			"scope":     strings.Join(scopes, " "),
		})
		token.Header["typ"] = "at+jwt"
		token.Header["kid"] = "k-narrow"
		signed, signErr := token.SignedString(key)
		require.NoError(t, signErr)
		return signed
	}

	db := newRoutingDatabase(t)
	db.On("GetSettingsByID", mock.Anything, mock.Anything, int64(1)).Unset()
	db.On("GetSettingsByID", mock.Anything, mock.Anything, int64(1)).Return(&record.Settings{
		ID:      1,
		AppName: "Goiabada",
		Issuer:  "http://localhost:9090",
	}, nil).Maybe()
	keyPair := record.KeyPair{ID: 1, KeyIdentifier: "k-narrow", State: record.KeyStateCurrent.String(), PublicKeyPEM: pubPEM}
	db.On("GetCurrentSigningKey", mock.Anything, mock.Anything).Return(&keyPair, nil).Maybe()
	db.On("GetAllSigningKeys", mock.Anything, mock.Anything).Return([]record.KeyPair{keyPair}, nil).Maybe()
	db.On("IsAccessTokenRevoked", mock.Anything, mock.Anything, mock.Anything).Return(false, nil).Maybe()
	db.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "narrow-scope-client").Return(&record.Client{
		ID:                       88,
		ClientIdentifier:         "narrow-scope-client",
		Enabled:                  true,
		ClientCredentialsEnabled: true,
	}, nil).Maybe()
	db.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(88)).Return(narrowScopes, nil).Maybe()
	db.On("GetPermissionRenamesByOldIdentifiers", mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil, nil).Maybe()

	db.On("PoolStats").Return(testPoolStats).Maybe()
	cfg := &config.Config{}
	cfg.AuthServer.ProfilePictureMaxSizeBytes = testProfilePictureMaxSizeBytes
	s := NewServer(routing.New(), db, newTestSessionStore(), nil, nil, cfg, testTokenProofs(t))
	s.registerRoutes()

	type walkedRoute struct {
		method string
		route  string
		path   string
	}
	var adminRoutes []walkedRoute
	err = s.router.Walk(func(method string, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if route != adminAPIGroupRoute && !strings.HasPrefix(route, adminAPISubtreeStart) {
			return nil
		}
		adminRoutes = append(adminRoutes, walkedRoute{
			method: method,
			route:  route,
			path:   routeParamPattern.ReplaceAllString(route, "1"),
		})
		return nil
	})
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(adminRoutes), adminRouteWalkFloor,
		"walked %d %s route(s), below floor %d", len(adminRoutes), adminAPIGroupRoute, adminRouteWalkFloor)

	type tokenCase struct {
		name  string
		token string
	}
	tokens := make([]tokenCase, 0, len(narrowScopes)+1)
	for _, scope := range narrowScopes {
		tokens = append(tokens, tokenCase{name: scope, token: mintClientToken(t, []string{scope})})
	}
	tokens = append(tokens, tokenCase{name: "all eleven", token: mintClientToken(t, narrowScopes)})

	for _, rt := range adminRoutes {
		t.Run(rt.method+" "+rt.route, func(t *testing.T) {
			for _, tc := range tokens {
				req := httptest.NewRequest(rt.method, rt.path, strings.NewReader("{}"))
				req.Header.Set("Authorization", "Bearer "+tc.token)
				rr := httptest.NewRecorder()
				s.router.ServeHTTP(rr, req)

				require.Equal(t, http.StatusForbidden, rr.Code, "%s %s with %s: %s", rt.method, rt.route, tc.name, rr.Body.String())
				var errResp api.ErrorResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp), "%s %s with %s", rt.method, rt.route, tc.name)
				assert.Equal(t, "INSUFFICIENT_SCOPE", errResp.ErrorCode, "%s %s with %s", rt.method, rt.route, tc.name)
			}
		})
	}
}
