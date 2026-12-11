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
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// The role route gates (#1116 decision 13), exercised through the real router:
//   - GET /roles, /roles/{id}, /roles/{id}/permissions, /permissions/{id}/roles:
//     authserver:admin-read, authserver:manage-users, authserver:manage-clients, or authserver:manage.
//   - POST /roles, PUT /roles/{id}, DELETE /roles/{id}, PUT /roles/{id}/permissions:
//     authserver:manage, or authserver:manage-users together with authserver:manage-clients;
//     either granular scope alone is refused 403 INSUFFICIENT_SCOPE at the gate.
//   - GET /roles/{id}/reach: authserver:manage alone.
func TestRoleRoutes_ScopeGates(t *testing.T) {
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
			"sub":       "role-gate-client",
			"client_id": "role-gate-client",
			"aud":       builtin.AuthServerResourceIdentifier,
			"typ":       "Bearer",
			"jti":       "jti-" + strings.Join(scopes, "-"),
			"iat":       now.Unix(),
			"exp":       now.Add(time.Hour).Unix(),
			"scope":     strings.Join(scopes, " "),
		})
		token.Header["typ"] = "at+jwt"
		token.Header["kid"] = "k-roles"
		signed, signErr := token.SignedString(key)
		require.NoError(t, signErr)
		return signed
	}

	const (
		sAdminRead      = "authserver:admin-read"
		sManageUsers    = "authserver:manage-users"
		sManageClients  = "authserver:manage-clients"
		sManageSettings = "authserver:manage-settings"
		sManage         = "authserver:manage"
	)

	routes := []struct {
		method, path string
		allowed      [][]string
		refused      [][]string
	}{
		{
			method:  http.MethodGet,
			path:    "/api/v1/admin/roles",
			allowed: [][]string{{sAdminRead}, {sManageUsers}, {sManageClients}, {sManage}},
			refused: [][]string{{sManageSettings}},
		},
		{
			method:  http.MethodGet,
			path:    "/api/v1/admin/roles/1",
			allowed: [][]string{{sAdminRead}, {sManageUsers}, {sManageClients}, {sManage}},
			refused: [][]string{{sManageSettings}},
		},
		{
			method:  http.MethodGet,
			path:    "/api/v1/admin/roles/1/permissions",
			allowed: [][]string{{sAdminRead}, {sManageUsers}, {sManageClients}, {sManage}},
			refused: [][]string{{sManageSettings}},
		},
		{
			method:  http.MethodGet,
			path:    "/api/v1/admin/permissions/1/roles",
			allowed: [][]string{{sAdminRead}, {sManageUsers}, {sManageClients}, {sManage}},
			refused: [][]string{{sManageSettings}},
		},
		{
			method:  http.MethodPost,
			path:    "/api/v1/admin/roles",
			allowed: [][]string{{sManage}, {sManageUsers, sManageClients}},
			refused: [][]string{{sManageUsers}, {sManageClients}, {sAdminRead}, {sManageSettings}},
		},
		{
			method:  http.MethodPut,
			path:    "/api/v1/admin/roles/1",
			allowed: [][]string{{sManage}, {sManageUsers, sManageClients}},
			refused: [][]string{{sManageUsers}, {sManageClients}, {sAdminRead}, {sManageSettings}},
		},
		{
			method:  http.MethodDelete,
			path:    "/api/v1/admin/roles/1",
			allowed: [][]string{{sManage}, {sManageUsers, sManageClients}},
			refused: [][]string{{sManageUsers}, {sManageClients}, {sAdminRead}, {sManageSettings}},
		},
		{
			method:  http.MethodPut,
			path:    "/api/v1/admin/roles/1/permissions",
			allowed: [][]string{{sManage}, {sManageUsers, sManageClients}},
			refused: [][]string{{sManageUsers}, {sManageClients}, {sAdminRead}, {sManageSettings}},
		},
		{
			method:  http.MethodGet,
			path:    "/api/v1/admin/roles/1/reach",
			allowed: [][]string{{sManage}},
			refused: [][]string{{sAdminRead}, {sManageUsers}, {sManageClients}, {sManageUsers, sManageClients}, {sManageSettings}},
		},
		// Giving and taking roles (#1116 decision 13):
		// - user/group roles & role users/groups reads: admin-read, manage-users, manage.
		// - client roles & role clients reads: admin-read, manage-clients, manage.
		// - user/group role writes & role user/group writes: manage-users, manage.
		// - client role writes & role client writes: manage-clients, manage.
		{
			method:  http.MethodGet,
			path:    "/api/v1/admin/users/1/roles",
			allowed: [][]string{{sAdminRead}, {sManageUsers}, {sManage}},
			refused: [][]string{{sManageClients}, {sManageSettings}},
		},
		{
			method:  http.MethodPut,
			path:    "/api/v1/admin/users/1/roles",
			allowed: [][]string{{sManageUsers}, {sManage}},
			refused: [][]string{{sAdminRead}, {sManageClients}, {sManageSettings}},
		},
		{
			method:  http.MethodGet,
			path:    "/api/v1/admin/groups/1/roles",
			allowed: [][]string{{sAdminRead}, {sManageUsers}, {sManage}},
			refused: [][]string{{sManageClients}, {sManageSettings}},
		},
		{
			method:  http.MethodPut,
			path:    "/api/v1/admin/groups/1/roles",
			allowed: [][]string{{sManageUsers}, {sManage}},
			refused: [][]string{{sAdminRead}, {sManageClients}, {sManageSettings}},
		},
		{
			method:  http.MethodGet,
			path:    "/api/v1/admin/clients/1/roles",
			allowed: [][]string{{sAdminRead}, {sManageClients}, {sManage}},
			refused: [][]string{{sManageUsers}, {sManageSettings}},
		},
		{
			method:  http.MethodPut,
			path:    "/api/v1/admin/clients/1/roles",
			allowed: [][]string{{sManageClients}, {sManage}},
			refused: [][]string{{sAdminRead}, {sManageUsers}, {sManageSettings}},
		},
		{
			method:  http.MethodGet,
			path:    "/api/v1/admin/roles/1/users",
			allowed: [][]string{{sAdminRead}, {sManageUsers}, {sManage}},
			refused: [][]string{{sManageClients}, {sManageSettings}},
		},
		{
			method:  http.MethodPost,
			path:    "/api/v1/admin/roles/1/users",
			allowed: [][]string{{sManageUsers}, {sManage}},
			refused: [][]string{{sAdminRead}, {sManageClients}, {sManageSettings}},
		},
		{
			method:  http.MethodDelete,
			path:    "/api/v1/admin/roles/1/users/2",
			allowed: [][]string{{sManageUsers}, {sManage}},
			refused: [][]string{{sAdminRead}, {sManageClients}, {sManageSettings}},
		},
		{
			method:  http.MethodGet,
			path:    "/api/v1/admin/roles/1/groups",
			allowed: [][]string{{sAdminRead}, {sManageUsers}, {sManage}},
			refused: [][]string{{sManageClients}, {sManageSettings}},
		},
		{
			method:  http.MethodPost,
			path:    "/api/v1/admin/roles/1/groups",
			allowed: [][]string{{sManageUsers}, {sManage}},
			refused: [][]string{{sAdminRead}, {sManageClients}, {sManageSettings}},
		},
		{
			method:  http.MethodDelete,
			path:    "/api/v1/admin/roles/1/groups/2",
			allowed: [][]string{{sManageUsers}, {sManage}},
			refused: [][]string{{sAdminRead}, {sManageClients}, {sManageSettings}},
		},
		{
			method:  http.MethodGet,
			path:    "/api/v1/admin/roles/1/clients",
			allowed: [][]string{{sAdminRead}, {sManageClients}, {sManage}},
			refused: [][]string{{sManageUsers}, {sManageSettings}},
		},
		{
			method:  http.MethodPost,
			path:    "/api/v1/admin/roles/1/clients",
			allowed: [][]string{{sManageClients}, {sManage}},
			refused: [][]string{{sAdminRead}, {sManageUsers}, {sManageSettings}},
		},
		{
			method:  http.MethodDelete,
			path:    "/api/v1/admin/roles/1/clients/2",
			allowed: [][]string{{sManageClients}, {sManage}},
			refused: [][]string{{sAdminRead}, {sManageUsers}, {sManageSettings}},
		},
	}

	buildServer := func(t *testing.T, grantedScopes []string) *Server {
		t.Helper()
		db := newRoutingDatabase(t)
		db.On("GetSettingsByID", mock.Anything, mock.Anything, int64(1)).Unset()
		db.On("GetSettingsByID", mock.Anything, mock.Anything, int64(1)).Return(&record.Settings{
			ID:      1,
			AppName: "Goiabada",
			Issuer:  "http://localhost:9090",
		}, nil).Maybe()
		keyPair := record.KeyPair{ID: 1, KeyIdentifier: "k-roles", State: record.KeyStateCurrent.String(), PublicKeyPEM: pubPEM}
		db.On("GetCurrentSigningKey", mock.Anything, mock.Anything).Return(&keyPair, nil).Maybe()
		db.On("GetAllSigningKeys", mock.Anything, mock.Anything).Return([]record.KeyPair{keyPair}, nil).Maybe()
		db.On("IsAccessTokenRevoked", mock.Anything, mock.Anything, mock.Anything).Return(false, nil).Maybe()
		db.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "role-gate-client").Return(&record.Client{
			ID:                       77,
			ClientIdentifier:         "role-gate-client",
			Enabled:                  true,
			ClientCredentialsEnabled: true,
		}, nil).Maybe()
		db.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(77)).Return(grantedScopes, nil).Maybe()

		// Stub handler reads so allowed requests reach the real handler and return a non-501 answer.
		db.On("GetAllRoles", mock.Anything, (*sql.Tx)(nil)).Return([]record.Role{}, nil).Maybe()
		db.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(1)).Return((*record.Role)(nil), nil).Maybe()
		db.On("GetPermissionByID", mock.Anything, (*sql.Tx)(nil), int64(1)).Return((*record.Permission)(nil), nil).Maybe()
		db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(1)).Return((*record.User)(nil), nil).Maybe()
		db.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(1)).Return((*record.Group)(nil), nil).Maybe()
		db.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(1)).Return((*record.Client)(nil), nil).Maybe()

		return newRoutingTestServer(t, db)
	}

	for _, rt := range routes {
		for _, scopes := range rt.refused {
			t.Run("refused "+rt.method+" "+rt.path+" with "+strings.Join(scopes, "+"), func(t *testing.T) {
				s := buildServer(t, scopes)
				req := httptest.NewRequest(rt.method, rt.path, strings.NewReader("{}"))
				req.Header.Set("Authorization", "Bearer "+mintClientToken(t, scopes))
				rr := httptest.NewRecorder()
				s.router.ServeHTTP(rr, req)

				require.Equal(t, http.StatusForbidden, rr.Code, rr.Body.String())
				var errResp api.ErrorResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
				assert.Equal(t, "INSUFFICIENT_SCOPE", errResp.ErrorCode)
			})
		}
		for _, scopes := range rt.allowed {
			t.Run("allowed "+rt.method+" "+rt.path+" with "+strings.Join(scopes, "+"), func(t *testing.T) {
				s := buildServer(t, scopes)
				req := httptest.NewRequest(rt.method, rt.path, strings.NewReader("{bad"))
				req.Header.Set("Authorization", "Bearer "+mintClientToken(t, scopes))
				rr := httptest.NewRecorder()
				s.router.ServeHTTP(rr, req)

				assert.NotEqual(t, http.StatusForbidden, rr.Code, "gate must admit %v: %s", scopes, rr.Body.String())
				assert.NotEqual(t, http.StatusUnauthorized, rr.Code, "token must validate: %s", rr.Body.String())
				assert.NotEqual(t, http.StatusNotImplemented, rr.Code, "handler must be implemented")
			})
		}
	}
}
