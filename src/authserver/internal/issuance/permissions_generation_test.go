package issuance

import (
	"context"
	"testing"
	"time"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// Every access token carrying one of the eleven narrower built-in authserver scopes carries the
// reserved marker authserver_permissions_generation: 1, stamped in finishAccessToken with no
// database read, from both a user grant and the client credentials grant (#1126 decision 15).
// Tokens carrying none of the eleven carry no such claim and keep their exact form.

func TestAccessToken_AuthServerPermissionsGenerationMarker_UserGrant(t *testing.T) {
	markedScopes := []string{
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

	unmarkedScopes := []string{
		"openid",
		"openid authserver:manage",
		"openid authserver:admin-read",
		"openid authserver:manage-users",
		"openid authserver:manage-clients",
		"openid authserver:manage-settings",
		"openid authserver:browser-sessions",
		"openid authserver:manage-account",
		"openid authserver:read-users-custom",
		"openid other-api:read-users",
		"openid product-api:read",
	}

	now := fixedIssuanceNow
	publicKeyBytes := getTestPublicKey(t)

	for _, scope := range markedScopes {
		t.Run("stamped for "+scope, func(t *testing.T) {
			mockDB := datamocks.NewDatabase(t)
			tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)
			pinIssuerClock(tokenIssuer, now)

			code := sessionBoundCode(now)
			code.Scope = "openid " + scope

			mockDB.On("MarkCodeAsUsed", mock.Anything, mock.Anything, code.ID).Return(true, nil).Once()
			mockDB.On("CodeLoadClient", mock.Anything, mock.Anything, code).Return(nil).Once()
			mockDB.On("CodeLoadUser", mock.Anything, mock.Anything, code).Return(nil).Once()
			expectCodeGrantUserRow(mockDB, code)
			mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "session-1").
				Return(&record.UserSession{ID: 1, UserID: 1, Started: now.Add(-10 * time.Minute)}, nil).Once()
			expectSigningKey(t, mockDB)
			captureRefreshTokenRow(mockDB)

			response, err := tokenIssuer.IssueAuthorizationCodeGrant(context.Background(), rfc9068Settings(), code, "")
			require.NoError(t, err)

			claims := verifyAndDecodeTokenAt(t, response.AccessToken, publicKeyBytes, now)
			gen, ok := claims["authserver_permissions_generation"].(float64)
			require.True(t, ok, "authserver_permissions_generation must be a JSON number")
			assert.InDelta(t, 1.0, gen, 0)
			mockDB.AssertExpectations(t)
		})
	}

	for _, scope := range unmarkedScopes {
		t.Run("omitted for "+scope, func(t *testing.T) {
			mockDB := datamocks.NewDatabase(t)
			tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)
			pinIssuerClock(tokenIssuer, now)

			code := sessionBoundCode(now)
			code.Scope = scope

			mockDB.On("MarkCodeAsUsed", mock.Anything, mock.Anything, code.ID).Return(true, nil).Once()
			mockDB.On("CodeLoadClient", mock.Anything, mock.Anything, code).Return(nil).Once()
			mockDB.On("CodeLoadUser", mock.Anything, mock.Anything, code).Return(nil).Once()
			expectCodeGrantUserRow(mockDB, code)
			mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "session-1").
				Return(&record.UserSession{ID: 1, UserID: 1, Started: now.Add(-10 * time.Minute)}, nil).Once()
			expectSigningKey(t, mockDB)
			captureRefreshTokenRow(mockDB)

			response, err := tokenIssuer.IssueAuthorizationCodeGrant(context.Background(), rfc9068Settings(), code, "")
			require.NoError(t, err)

			claims := verifyAndDecodeTokenAt(t, response.AccessToken, publicKeyBytes, now)
			assert.NotContains(t, claims, "authserver_permissions_generation")
			mockDB.AssertExpectations(t)
		})
	}
}

func TestAccessToken_AuthServerPermissionsGenerationMarker_ClientCredentialsGrant(t *testing.T) {
	markedScopes := []string{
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

	unmarkedScopes := []string{
		"authserver:manage",
		"authserver:admin-read",
		"authserver:browser-sessions",
		"authserver:read-users-custom",
		"other-api:read-users",
		"product-api:read",
	}

	now := fixedIssuanceNow
	publicKeyBytes := getTestPublicKey(t)
	client := &record.Client{ID: 9, ClientIdentifier: "cc-client"}

	for _, scope := range markedScopes {
		t.Run("stamped for "+scope, func(t *testing.T) {
			mockDB := datamocks.NewDatabase(t)
			tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)
			pinIssuerClock(tokenIssuer, now)
			mockDB.On("GetCurrentSigningKey", mock.Anything, mock.Anything).Return(&record.KeyPair{
				KeyIdentifier: "test-key-id",
				PrivateKeyPEM: encryptPEM(t, getTestPrivateKey(t)),
			}, nil).Once()

			response, err := tokenIssuer.IssueClientCredentialsGrant(context.Background(), rfc9068Settings(), client, scope, "")
			require.NoError(t, err)

			claims := verifyAndDecodeTokenAt(t, response.AccessToken, publicKeyBytes, now)
			gen, ok := claims["authserver_permissions_generation"].(float64)
			require.True(t, ok, "authserver_permissions_generation must be a JSON number")
			assert.InDelta(t, 1.0, gen, 0)
			mockDB.AssertExpectations(t)
		})
	}

	for _, scope := range unmarkedScopes {
		t.Run("omitted for "+scope, func(t *testing.T) {
			mockDB := datamocks.NewDatabase(t)
			tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)
			pinIssuerClock(tokenIssuer, now)
			mockDB.On("GetCurrentSigningKey", mock.Anything, mock.Anything).Return(&record.KeyPair{
				KeyIdentifier: "test-key-id",
				PrivateKeyPEM: encryptPEM(t, getTestPrivateKey(t)),
			}, nil).Once()

			response, err := tokenIssuer.IssueClientCredentialsGrant(context.Background(), rfc9068Settings(), client, scope, "")
			require.NoError(t, err)

			claims := verifyAndDecodeTokenAt(t, response.AccessToken, publicKeyBytes, now)
			assert.NotContains(t, claims, "authserver_permissions_generation")
			mockDB.AssertExpectations(t)
		})
	}
}
