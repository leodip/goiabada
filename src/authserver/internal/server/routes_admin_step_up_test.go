package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/leodip/goiabada/authserver/internal/config"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/routing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	rememberBrowserPolicyGetRoute = "GET /api/v1/admin/settings/remember-browser"
	rememberBrowserPolicyPutRoute = "PUT /api/v1/admin/settings/remember-browser"

	adminStepUpErrorDescription = "This endpoint requires a more recent sign-in, or a stronger one."
)

// expectedAdminStepUpExemptWrites is the independent list of the only two Admin API write-method
// routes exempt from RequireNoRememberedBrowser because they are pure previews with no side
// effects (#1171 decision 4).
var expectedAdminStepUpExemptWrites = []string{
	"POST /api/v1/admin/legal-documents/preview",
	"POST /api/v1/admin/email-templates/{email}/{language}/preview",
}

// expectedAdminStepUpSensitiveReads is the independent list of the two Admin API GET routes that
// disclose credentials or full personal data and therefore require step-up (#1171 decision 4).
var expectedAdminStepUpSensitiveReads = []string{
	"GET /api/v1/admin/clients/{id}/secret",
	"GET /api/v1/admin/users/{id}/export",
}

// expectedProtectedAdminRoutesBase is the independent inventory of the 101 protected Admin API
// operations outside #1168's policy route (99 writes with side effects, including #1170's two
// user remembered-browser forget writes and both sign-in policy PUTs, + 2 sensitive reads).
// With #1168's policy routes registered (detected independently via rememberBrowserPolicyGetRoute
// and expectedAdminRouteScopes), PUT /api/v1/admin/settings/remember-browser makes 102 (#1171
// decision 4, #1170 decision 11, #1110 decision 4).
var expectedProtectedAdminRoutesBase = []string{
	// Sensitive GETs (2)
	"GET /api/v1/admin/clients/{id}/secret",
	"GET /api/v1/admin/users/{id}/export",

	// PUTs (46 on base; 47 with #1168's PUT /api/v1/admin/settings/remember-browser)
	"PUT /api/v1/admin/users/{id}/enabled",
	"PUT /api/v1/admin/users/{id}/profile",
	"PUT /api/v1/admin/users/{id}/address",
	"PUT /api/v1/admin/users/{id}/email",
	"PUT /api/v1/admin/users/{id}/phone",
	"PUT /api/v1/admin/users/{id}/password",
	"PUT /api/v1/admin/users/{id}/otp",
	"PUT /api/v1/admin/user-attributes/{id}",
	"PUT /api/v1/admin/groups/{id}",
	"PUT /api/v1/admin/users/{id}/groups",
	"PUT /api/v1/admin/clients/{id}/groups",
	"PUT /api/v1/admin/group-attributes/{id}",
	"PUT /api/v1/admin/users/{id}/permissions",
	"PUT /api/v1/admin/groups/{id}/permissions",
	"PUT /api/v1/admin/roles/{id}",
	"PUT /api/v1/admin/roles/{id}/permissions",
	"PUT /api/v1/admin/users/{id}/roles",
	"PUT /api/v1/admin/groups/{id}/roles",
	"PUT /api/v1/admin/clients/{id}/roles",
	"PUT /api/v1/admin/resources/{id}",
	"PUT /api/v1/admin/resources/{resourceId}/permissions",
	"PUT /api/v1/admin/legal-documents/{id}/draft",
	"PUT /api/v1/admin/legal-documents/{id}/apps",
	"PUT /api/v1/admin/clients/{id}",
	"PUT /api/v1/admin/clients/{id}/authentication",
	"PUT /api/v1/admin/clients/{id}/oauth2-flows",
	"PUT /api/v1/admin/clients/{id}/redirect-uris",
	"PUT /api/v1/admin/clients/{id}/post-logout-redirect-uris",
	"PUT /api/v1/admin/clients/{id}/account-return-uris",
	"PUT /api/v1/admin/clients/{id}/backchannel-logout",
	"PUT /api/v1/admin/clients/{id}/dpop",
	"PUT /api/v1/admin/clients/{id}/brand",
	"PUT /api/v1/admin/clients/{id}/web-origins",
	"PUT /api/v1/admin/clients/{id}/tokens",
	"PUT /api/v1/admin/clients/{id}/permissions",
	"PUT /api/v1/admin/clients/{id}/introspection-resources",
	"PUT /api/v1/admin/clients/{id}/administrative-scopes",
	"PUT /api/v1/admin/clients/{id}/trusted-first-party",
	"PUT /api/v1/admin/settings/general",
	"PUT /api/v1/admin/settings/sign-in-identifier",
	"PUT /api/v1/admin/settings/sign-in-methods",
	"PUT /api/v1/admin/settings/new-user-defaults",
	"PUT /api/v1/admin/settings/email",
	"PUT /api/v1/admin/email-templates/{email}/{language}",
	"PUT /api/v1/admin/settings/turnstile",
	"PUT /api/v1/admin/settings/sessions",
	"PUT /api/v1/admin/brands/{id}",
	"PUT /api/v1/admin/settings/tokens",
	"PUT /api/v1/admin/settings/audit-logs",

	// POSTs (29)
	"POST /api/v1/admin/users/{id}/remembered-browsers/forget-all",
	"POST /api/v1/admin/users/{id}/email/verification-code",
	"POST /api/v1/admin/users/{id}/profile-picture",
	"POST /api/v1/admin/users/create",
	"POST /api/v1/admin/user-attributes",
	"POST /api/v1/admin/groups",
	"POST /api/v1/admin/groups/{id}/members",
	"POST /api/v1/admin/groups/{id}/client-members",
	"POST /api/v1/admin/group-attributes",
	"POST /api/v1/admin/roles",
	"POST /api/v1/admin/roles/{id}/users",
	"POST /api/v1/admin/roles/{id}/groups",
	"POST /api/v1/admin/roles/{id}/clients",
	"POST /api/v1/admin/resources",
	"POST /api/v1/admin/legal-documents",
	"POST /api/v1/admin/legal-documents/{id}/publish",
	"POST /api/v1/admin/legal-documents/{id}/retire",
	"POST /api/v1/admin/legal-documents/{id}/restore",
	"POST /api/v1/admin/clients",
	"POST /api/v1/admin/clients/{id}/logo",
	"POST /api/v1/admin/settings/email/send-test",
	"POST /api/v1/admin/email-templates/{email}/{language}/send-test",
	"POST /api/v1/admin/brands",
	"POST /api/v1/admin/brands/{id}/make-default",
	"POST /api/v1/admin/brand-assets/logo",
	"POST /api/v1/admin/brand-assets/favicon",
	"POST /api/v1/admin/brand-assets/background",
	"POST /api/v1/admin/brand-assets/font",
	"POST /api/v1/admin/settings/keys/rotate",

	// DELETEs (23)
	"DELETE /api/v1/admin/users/{id}/recovery-codes",
	"DELETE /api/v1/admin/users/{id}/profile-picture",
	"DELETE /api/v1/admin/users/{id}",
	"DELETE /api/v1/admin/user-attributes/{id}",
	"DELETE /api/v1/admin/user-sessions/{id}",
	"DELETE /api/v1/admin/users/{id}/remembered-browsers/{managementId}",
	"DELETE /api/v1/admin/user-consents/{id}",
	"DELETE /api/v1/admin/users/{id}/connected-clients/{clientId}",
	"DELETE /api/v1/admin/groups/{id}",
	"DELETE /api/v1/admin/groups/{id}/members/{userId}",
	"DELETE /api/v1/admin/groups/{id}/client-members/{clientId}",
	"DELETE /api/v1/admin/group-attributes/{id}",
	"DELETE /api/v1/admin/roles/{id}",
	"DELETE /api/v1/admin/roles/{id}/users/{userId}",
	"DELETE /api/v1/admin/roles/{id}/groups/{groupId}",
	"DELETE /api/v1/admin/roles/{id}/clients/{clientId}",
	"DELETE /api/v1/admin/resources/{id}",
	"DELETE /api/v1/admin/legal-documents/{id}",
	"DELETE /api/v1/admin/clients/{id}",
	"DELETE /api/v1/admin/clients/{id}/logo",
	"DELETE /api/v1/admin/email-templates/{email}/{language}",
	"DELETE /api/v1/admin/brands/{id}",
	"DELETE /api/v1/admin/settings/keys/{id}",
}

// adminStepUpStubDB extends adminGateStubDB with the user-token liveness reads so
// TestAdminRoutes_StepUpInventory can exercise every walked /api/v1/admin route's real middleware
// chain with both user grants (marked, malformed, unmarked) and machine grants.
type adminStepUpStubDB struct {
	adminGateStubDB
	user *record.User
}

func (d *adminStepUpStubDB) GetUserBySubject(_ context.Context, _ *sql.Tx, _ string) (*record.User, error) {
	return d.user, nil
}

func (d *adminStepUpStubDB) GetRefreshTokenFamilyLiveness(_ context.Context, _ *sql.Tx, _ string) (record.RefreshTokenFamilyLiveness, error) {
	return record.RefreshTokenFamilyLiveness{Live: true}, nil
}

func (d *adminStepUpStubDB) GetUserPermissionScopes(_ context.Context, _ *sql.Tx, _ int64) ([]string, error) {
	return d.scopes, nil
}

// expectedProtectedAdminRoutes builds the expected protected Admin API route inventory from the
// independent base table plus independent route evidence for #1168's remember-browser policy
// endpoints. If either policy route exists on the router (or in expectedAdminRouteScopes), both
// MUST exist and the expected protected count is 102; otherwise it is 101 (#1171 decision 4,
// #1170 decision 11).
func expectedProtectedAdminRoutes(t *testing.T, walkedKeys map[string]bool) []string {
	t.Helper()

	scopeTableHasGet := false
	scopeTableHasPut := false
	for _, exp := range expectedAdminRouteScopes {
		switch exp.route {
		case rememberBrowserPolicyGetRoute:
			scopeTableHasGet = true
		case rememberBrowserPolicyPutRoute:
			scopeTableHasPut = true
		}
	}
	require.Equal(t, scopeTableHasGet, scopeTableHasPut,
		"expectedAdminRouteScopes must include both GET and PUT /api/v1/admin/settings/remember-browser when either exists")

	routerHasGet := walkedKeys[rememberBrowserPolicyGetRoute]
	routerHasPut := walkedKeys[rememberBrowserPolicyPutRoute]
	require.Equal(t, routerHasGet, routerHasPut,
		"if either GET or PUT /api/v1/admin/settings/remember-browser is registered on the router, both must be registered")
	require.Equal(t, routerHasGet, scopeTableHasGet,
		"router registration and expectedAdminRouteScopes must agree on /api/v1/admin/settings/remember-browser")

	expected := append([]string(nil), expectedProtectedAdminRoutesBase...)
	if routerHasGet {
		expected = append(expected, rememberBrowserPolicyPutRoute)
		require.Len(t, expected, 104, "combined build with #1168, #1170, #1110, #1275 and #1278 must protect all 104 admin operations")
	} else {
		require.Len(t, expected, 103, "pre-#1168 base with #1170, #1110, #1275 and #1278 must protect all 103 admin operations")
	}
	return expected
}

// The selective inventory covers operations whose sensitivity is known at routing
// time. Credential resets and client settings updates depend on the target or changed fields.
var selectiveAdminOperations = map[string]bool{
	"DELETE /api/v1/admin/clients/{id}":                          true,
	"DELETE /api/v1/admin/groups/{id}":                           true,
	"DELETE /api/v1/admin/groups/{id}/client-members/{clientId}": true,
	"DELETE /api/v1/admin/groups/{id}/members/{userId}":          true,
	"DELETE /api/v1/admin/roles/{id}":                            true,
	"DELETE /api/v1/admin/roles/{id}/clients/{clientId}":         true,
	"DELETE /api/v1/admin/roles/{id}/groups/{groupId}":           true,
	"DELETE /api/v1/admin/roles/{id}/users/{userId}":             true,
	"DELETE /api/v1/admin/settings/keys/{id}":                    true,
	"DELETE /api/v1/admin/users/{id}":                            true,
	"GET /api/v1/admin/clients/{id}/secret":                      true,
	"GET /api/v1/admin/users/{id}/export":                        true,
	"POST /api/v1/admin/clients":                                 true,
	"POST /api/v1/admin/groups/{id}/client-members":              true,
	"POST /api/v1/admin/groups/{id}/members":                     true,
	"POST /api/v1/admin/roles":                                   true,
	"POST /api/v1/admin/roles/{id}/clients":                      true,
	"POST /api/v1/admin/roles/{id}/groups":                       true,
	"POST /api/v1/admin/roles/{id}/users":                        true,
	"POST /api/v1/admin/settings/keys/rotate":                    true,
	"PUT /api/v1/admin/clients/{id}/administrative-scopes":       true,
	"PUT /api/v1/admin/clients/{id}/trusted-first-party":         true,
	"PUT /api/v1/admin/clients/{id}/authentication":              true,
	"PUT /api/v1/admin/clients/{id}/account-return-uris":         true,
	"PUT /api/v1/admin/clients/{id}/backchannel-logout":          true,
	"PUT /api/v1/admin/clients/{id}/dpop":                        true,
	"PUT /api/v1/admin/clients/{id}/groups":                      true,
	"PUT /api/v1/admin/clients/{id}/introspection-resources":     true,
	"PUT /api/v1/admin/clients/{id}/oauth2-flows":                true,
	"PUT /api/v1/admin/clients/{id}/permissions":                 true,
	"PUT /api/v1/admin/clients/{id}/post-logout-redirect-uris":   true,
	"PUT /api/v1/admin/clients/{id}/redirect-uris":               true,
	"PUT /api/v1/admin/clients/{id}/roles":                       true,
	"PUT /api/v1/admin/clients/{id}/tokens":                      true,
	"PUT /api/v1/admin/clients/{id}/web-origins":                 true,
	"PUT /api/v1/admin/groups/{id}/permissions":                  true,
	"PUT /api/v1/admin/groups/{id}/roles":                        true,
	"PUT /api/v1/admin/roles/{id}/permissions":                   true,
	"PUT /api/v1/admin/settings/audit-logs":                      true,
	"PUT /api/v1/admin/settings/email":                           true,
	"PUT /api/v1/admin/settings/general":                         true,
	"PUT /api/v1/admin/settings/new-user-defaults":               true,
	"PUT /api/v1/admin/settings/remember-browser":                true,
	"PUT /api/v1/admin/settings/sessions":                        true,
	"PUT /api/v1/admin/settings/sign-in-identifier":              true,
	"PUT /api/v1/admin/settings/sign-in-methods":                 true,
	"PUT /api/v1/admin/settings/tokens":                          true,
	"PUT /api/v1/admin/settings/turnstile":                       true,
	"PUT /api/v1/admin/users/{id}/enabled":                       true,
	"PUT /api/v1/admin/users/{id}/groups":                        true,
	"PUT /api/v1/admin/users/{id}/permissions":                   true,
	"PUT /api/v1/admin/users/{id}/roles":                         true,
}

// TestAdminRoutes_StepUpInventory checks all three policies against real route
// middleware, including the ability check and malformed method claims.
func TestAdminRoutes_StepUpInventory(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pubBytes, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubBytes})

	signToken := func(claims jwt.MapClaims) string {
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		token.Header["typ"] = "at+jwt"
		token.Header["kid"] = "k-step-up-table"
		signed, signErr := token.SignedString(key)
		require.NoError(t, signErr)
		return signed
	}

	now := time.Now().UTC()
	allAdminScopeStr := strings.Join(scopeTableAllSixteen, " ")

	markedUserToken := signToken(jwt.MapClaims{
		"iss":       "http://localhost:9090",
		"sub":       "admin-step-up-user",
		"client_id": "step-up-table-client",
		"aud":       builtin.AuthServerResourceIdentifier,
		"typ":       "Bearer",
		"jti":       "jti-marked",
		"grant_id":  "grant-marked",
		"iat":       now.Unix(),
		"exp":       now.Add(time.Hour).Unix(),
		"auth_time": now.Unix(),
		"acr":       record.ACRLevel2Optional.String(),
		"amr":       []string{"pwd", oidc.AMRRememberedBrowser},
		"scope":     allAdminScopeStr,
	})

	malformedAMRUserToken := signToken(jwt.MapClaims{
		"iss":       "http://localhost:9090",
		"sub":       "admin-step-up-user",
		"client_id": "step-up-table-client",
		"aud":       builtin.AuthServerResourceIdentifier,
		"typ":       "Bearer",
		"jti":       "jti-malformed",
		"grant_id":  "grant-malformed",
		"iat":       now.Unix(),
		"exp":       now.Add(time.Hour).Unix(),
		"auth_time": now.Unix(),
		"acr":       record.ACRLevel2Optional.String(),
		"amr":       nil,
		"scope":     allAdminScopeStr,
	})

	underScopedMarkedToken := signToken(jwt.MapClaims{
		"iss":       "http://localhost:9090",
		"sub":       "admin-step-up-user",
		"client_id": "step-up-table-client",
		"aud":       builtin.AuthServerResourceIdentifier,
		"typ":       "Bearer",
		"jti":       "jti-underscoped",
		"grant_id":  "grant-underscoped",
		"iat":       now.Unix(),
		"exp":       now.Add(time.Hour).Unix(),
		"auth_time": now.Unix(),
		"acr":       record.ACRLevel2Optional.String(),
		"amr":       []string{"pwd", oidc.AMRRememberedBrowser},
		"scope":     scopeTableManageAccount,
	})

	// Deliberately 2 hours old and at level1: trust and entry have no maximum age.
	unmarkedUserToken := signToken(jwt.MapClaims{
		"iss":       "http://localhost:9090",
		"sub":       "admin-step-up-user",
		"client_id": "step-up-table-client",
		"aud":       builtin.AuthServerResourceIdentifier,
		"typ":       "Bearer",
		"jti":       "jti-unmarked",
		"grant_id":  "grant-unmarked",
		"iat":       now.Unix(),
		"exp":       now.Add(time.Hour).Unix(),
		"auth_time": now.Add(-2 * time.Hour).Unix(),
		"acr":       record.ACRLevel1.String(),
		"amr":       []string{"pwd"},
		"scope":     allAdminScopeStr,
	})

	machineToken := signToken(jwt.MapClaims{
		"iss":       "http://localhost:9090",
		"sub":       "step-up-table-client",
		"client_id": "step-up-table-client",
		"aud":       builtin.AuthServerResourceIdentifier,
		"typ":       "Bearer",
		"jti":       "jti-machine",
		"iat":       now.Unix(),
		"exp":       now.Add(time.Hour).Unix(),
		"scope":     allAdminScopeStr,
	})

	db := &adminStepUpStubDB{
		adminGateStubDB: adminGateStubDB{
			settings: &record.Settings{
				ID:                1,
				AdminVerification: record.AdminTrust,
				AppName:           "Goiabada",
				Issuer:            "http://localhost:9090",
			},
			keyPair: record.KeyPair{
				ID:            1,
				KeyIdentifier: "k-step-up-table",
				State:         record.KeyStateCurrent.String(),
				PublicKeyPEM:  pubPEM,
			},
			client: &record.Client{
				ID:                          89,
				ClientIdentifier:            "step-up-table-client",
				Enabled:                     true,
				ClientCredentialsEnabled:    true,
				AuthorizationCodeEnabled:    true,
				AdministrativeScopesAllowed: true,
			},
			scopes: scopeTableAllEighteen,
		},
		user: &record.User{
			ID:      42,
			Subject: "admin-step-up-user",
			Enabled: true,
		},
	}

	cfg := &config.Config{}
	cfg.AuthServer.ProfilePictureMaxSizeBytes = testProfilePictureMaxSizeBytes
	s := NewServer(routing.New(), db, newTestSessionStore(), nil, nil, cfg, testTokenProofs(t))
	s.registerRoutes()

	type walkedAdminRoute struct {
		key     string
		method  string
		path    string
		chained http.Handler
		called  *bool
	}

	var walked []walkedAdminRoute
	walkedKeys := make(map[string]bool)
	err = s.router.Walk(func(method string, route string, _ http.Handler, middlewares ...func(http.Handler) http.Handler) error {
		if route != adminAPIGroupRoute && !strings.HasPrefix(route, adminAPISubtreeStart) {
			return nil
		}
		called := false
		var h http.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			called = true
			w.WriteHeader(http.StatusOK)
		})
		for i := len(middlewares) - 1; i >= 0; i-- {
			h = middlewares[i](h)
		}
		key := method + " " + route
		walked = append(walked, walkedAdminRoute{
			key:     key,
			method:  method,
			path:    scopeTableParamPattern.ReplaceAllString(route, "1"),
			chained: h,
			called:  &called,
		})
		walkedKeys[key] = true
		return nil
	})
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(walked), adminAbilityRouteFloor)

	expectedProtectedList := expectedProtectedAdminRoutes(t, walkedKeys)
	expectedProtected := make(map[string]bool, len(expectedProtectedList))
	for _, k := range expectedProtectedList {
		require.False(t, expectedProtected[k], "duplicate route %q in expectedProtectedAdminRoutes", k)
		expectedProtected[k] = true
	}

	exemptWrites := make(map[string]bool, len(expectedAdminStepUpExemptWrites))
	for _, k := range expectedAdminStepUpExemptWrites {
		require.True(t, walkedKeys[k], "exempt preview route %q must exist on the router", k)
		exemptWrites[k] = true
	}
	sensitiveReads := make(map[string]bool, len(expectedAdminStepUpSensitiveReads))
	for _, k := range expectedAdminStepUpSensitiveReads {
		require.True(t, walkedKeys[k], "sensitive read route %q must exist on the router", k)
		sensitiveReads[k] = true
	}

	// Derive the protected set purely from real route enumeration: every write method except the
	// two pure preview exceptions, plus the two sensitive reads. Comparing against the independent
	// inventory ensures a newly added admin write cannot be missed.
	var derivedProtected []string
	for _, wr := range walked {
		isWrite := wr.method != http.MethodGet && wr.method != http.MethodHead && wr.method != http.MethodOptions
		if (isWrite && !exemptWrites[wr.key]) || sensitiveReads[wr.key] {
			derivedProtected = append(derivedProtected, wr.key)
		}
	}
	require.ElementsMatch(t, expectedProtectedList, derivedProtected,
		"independent protected admin inventory must match every non-preview admin write plus the two sensitive GETs")

	const wantStepUpChallenge = `Bearer realm="goiabada", error="insufficient_user_authentication", ` +
		`error_description="` + adminStepUpErrorDescription + `", ` +
		`acr_values="urn:goiabada:level2_optional", max_age="300", ` +
		`DPoP realm="goiabada", algs="ES256 ES384 ES512 PS256 PS384 PS512 RS256 RS384 RS512 Ed25519 EdDSA"`

	send := func(wr walkedAdminRoute, token string) *httptest.ResponseRecorder {
		*wr.called = false
		req := httptest.NewRequest(wr.method, wr.path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rr := httptest.NewRecorder()
		wr.chained.ServeHTTP(rr, req)
		return rr
	}

	for _, wr := range walked {
		// 1. Under-scoped remembered_browser token must hit 403 INSUFFICIENT_SCOPE first on every
		//    admin route, proving RequireAbility runs before verification.
		rr := send(wr, underScopedMarkedToken)
		assert.Equal(t, http.StatusForbidden, rr.Code, "%s: under-scoped remembered_browser token must get 403 before step-up", wr.key)
		assert.Contains(t, rr.Body.String(), `"INSUFFICIENT_SCOPE"`, "%s: body=%s", wr.key, rr.Body.String())
		assert.False(t, *wr.called, "%s: handler must not run on 403", wr.key)

		// Trust allows remembered tokens, while entry applies even to direct reads.
		assert.Equal(t, http.StatusOK, send(wr, markedUserToken).Code, wr.key)
		db.settings.AdminVerification = record.AdminVerifyAtEntry
		assert.Equal(t, http.StatusUnauthorized, send(wr, markedUserToken).Code, wr.key)
		db.settings.AdminVerification = record.AdminSelective
		want := http.StatusOK
		if selectiveAdminOperations[wr.key] {
			want = http.StatusUnauthorized
		}
		assert.Equal(t, want, send(wr, markedUserToken).Code, wr.key)
		assert.Equal(t, want, send(wr, unmarkedUserToken).Code, wr.key)
		assert.Equal(t, http.StatusOK, send(wr, machineToken).Code, wr.key)
		db.settings.AdminVerification = record.AdminTrust
		// Malformed methods still fail on the guarded inventory.
		if expectedProtected[wr.key] {
			rr := send(wr, malformedAMRUserToken)
			assert.Equal(t, http.StatusUnauthorized, rr.Code, wr.key)
			assert.Equal(t, wantStepUpChallenge, rr.Header().Get("WWW-Authenticate"), wr.key)
			assert.JSONEq(t, `{"error_code":"INSUFFICIENT_USER_AUTHENTICATION","error_description":"`+adminStepUpErrorDescription+`"}`, rr.Body.String(), wr.key)
			assert.False(t, *wr.called, wr.key)
		} else {
			rr := send(wr, markedUserToken)
			assert.Equal(t, http.StatusOK, rr.Code, "%s: ordinary read or pure preview must admit remembered_browser token (body=%s)", wr.key, rr.Body.String())
			assert.True(t, *wr.called, "%s: handler must run for admitted remembered_browser token", wr.key)

			rrMalformed := send(wr, malformedAMRUserToken)
			assert.Equal(t, http.StatusOK, rrMalformed.Code, "%s: ordinary read or pure preview must not challenge malformed amr", wr.key)
			assert.True(t, *wr.called, "%s: handler must run on unguarded route", wr.key)
		}

		// 3. Unmarked user grant (even old/level1) and machine grant must pass every admin route.
		rrUnmarked := send(wr, unmarkedUserToken)
		assert.Equal(t, http.StatusOK, rrUnmarked.Code, "%s: unmarked user grant must pass", wr.key)
		assert.True(t, *wr.called, "%s: handler must run for unmarked user grant", wr.key)

		rrMachine := send(wr, machineToken)
		assert.Equal(t, http.StatusOK, rrMachine.Code, "%s: machine client_credentials grant must pass", wr.key)
		assert.True(t, *wr.called, "%s: handler must run for machine grant", wr.key)
	}
}

// Entry can challenge every operation. Only the selective inventory requires
// a recent sign-in independent of the target.
func TestOpenAPI_AdminStepUpMatchesRouter(t *testing.T) {
	doc := specDocument(t)
	checked := 0
	var findings []string
	for _, op := range specOperations(doc) {
		if op.path != adminAPIGroupRoute && !strings.HasPrefix(op.path, adminAPISubtreeStart) {
			continue
		}
		checked++
		label := strings.ToUpper(op.method) + " " + op.path
		resp401 := yamlMapField(yamlMapField(&op.node, "responses"), "401")
		ref401 := yamlString(yamlMapField(resp401, "$ref"))
		desc := yamlString(yamlMapField(&op.node, "description"))

		if ref401 != "#/components/responses/UnauthorizedStepUp" {
			findings = append(findings, fmt.Sprintf("%s: 401 response does not cover verification at entry", label))
		}
		if strings.Contains(desc, "Selective verification requires") != selectiveAdminOperations[label] {
			findings = append(findings, fmt.Sprintf("%s: incorrect selective verification requirement", label))
		}
	}
	slices.Sort(findings)
	assertOpenAPIFindings(t, "Admin API OpenAPI step-up operations", checked, adminAbilityRouteFloor, findings)
}
