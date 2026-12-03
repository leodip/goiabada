package issuance

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// TestIssuePasswordGrant_OfflineLifetimes verifies that a password grant resolves its first
// refresh token's idle timeout and maximum lifetime against the global settings: a client value
// above 0 wins, and 0 inherits the global setting (#911).
func TestIssuePasswordGrant_OfflineLifetimes(t *testing.T) {
	publicKeyBytes := getTestPublicKey(t)

	tests := []struct {
		name               string
		clientIdle         int
		clientMax          int
		globalIdle         int
		globalMax          int
		wantMaxSeconds     int64
		wantExpiresSeconds int64
	}{
		{
			name:               "client overrides both lifetimes",
			clientIdle:         7200,
			clientMax:          172800,
			globalIdle:         3600,
			globalMax:          86400,
			wantMaxSeconds:     172800,
			wantExpiresSeconds: 7200,
		},
		{
			name:               "client overrides idle timeout and inherits global max lifetime",
			clientIdle:         604800,
			clientMax:          0,
			globalIdle:         2592000,
			globalMax:          31536000,
			wantMaxSeconds:     31536000,
			wantExpiresSeconds: 604800,
		},
		{
			name:               "client inherits both global lifetimes",
			clientIdle:         0,
			clientMax:          0,
			globalIdle:         3600,
			globalMax:          86400,
			wantMaxSeconds:     86400,
			wantExpiresSeconds: 3600,
		},
		{
			name:               "client inherits idle timeout capped at shorter client max lifetime",
			clientIdle:         0,
			clientMax:          1800,
			globalIdle:         3600,
			globalMax:          86400,
			wantMaxSeconds:     1800,
			wantExpiresSeconds: 1800,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			issuer, db, input, settings := passwordGrantIssuer(t)
			settings.RefreshTokenOfflineIdleTimeoutInSeconds = tt.globalIdle
			settings.RefreshTokenOfflineMaxLifetimeInSeconds = tt.globalMax
			input.Client.RefreshTokenOfflineIdleTimeoutInSeconds = tt.clientIdle
			input.Client.RefreshTokenOfflineMaxLifetimeInSeconds = tt.clientMax

			expectPasswordGrantClientRow(db, input.Client.ID, input.Client)
			var written *record.RefreshToken
			db.On("CreateRefreshToken", mock.Anything, passwordGrantTx, mock.AnythingOfType("*record.RefreshToken")).
				Run(func(args mock.Arguments) { written = args.Get(2).(*record.RefreshToken) }).
				Return(nil).Once()

			before := time.Now().UTC()
			response, err := issuer.IssuePasswordGrant(context.Background(), settings, input)
			after := time.Now().UTC()

			require.NoError(t, err)
			require.NotNil(t, response)
			require.NotNil(t, written)

			assert.Equal(t, tt.wantExpiresSeconds, response.RefreshExpiresIn)

			claims := verifyAndDecodeToken(t, response.RefreshToken, publicKeyBytes)
			iat := int64(claims["iat"].(float64))
			expiresAtClaim := int64(claims["exp"].(float64))
			maxLifetimeClaim := int64(claims["offline_access_max_lifetime"].(float64))

			assert.Equal(t, iat+tt.wantExpiresSeconds, expiresAtClaim)
			assert.Equal(t, iat+tt.wantMaxSeconds, maxLifetimeClaim)

			assert.True(t, written.ExpiresAt.Valid)
			assert.Equal(t, time.Unix(expiresAtClaim, 0), written.ExpiresAt.Time)
			assert.True(t, written.MaxLifetime.Valid)
			assert.Equal(t, time.Unix(maxLifetimeClaim, 0), written.MaxLifetime.Time)
			assert.WithinRange(t, written.IssuedAt.Time, before, after)

			db.AssertExpectations(t)
		})
	}
}

// TestIssueRefreshTokenGrant_ROPCPreservesOriginalMaxLifetime verifies that refreshing a password
// grant's refresh token keeps the grant's original maximum lifetime deadline rather than resolving
// the maximum again from the client or global settings, while resolving the idle timeout (#911).
func TestIssueRefreshTokenGrant_ROPCPreservesOriginalMaxLifetime(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	issuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)

	privateKeyBytes := getTestPrivateKey(t)
	publicKeyBytes := getTestPublicKey(t)

	now := time.Now().UTC().Truncate(time.Second)
	originalDeadline := now.Add(5000 * time.Second)

	settings := &record.Settings{
		Issuer:                                  "https://test-issuer.com",
		TokenExpirationInSeconds:                600,
		RefreshTokenOfflineIdleTimeoutInSeconds: 1800,
		RefreshTokenOfflineMaxLifetimeInSeconds: 86400,
		ResourceOwnerPasswordCredentialsEnabled: true,
	}

	user := &record.User{
		ID:      7,
		Subject: fake.UUID(),
		Email:   "ropc@example.com",
	}
	client := &record.Client{
		ID:                                      3,
		ClientIdentifier:                        "ropc-client",
		RefreshTokenOfflineIdleTimeoutInSeconds: 3600,
		RefreshTokenOfflineMaxLifetimeInSeconds: 172800,
	}
	parent := &record.RefreshToken{
		ID:                   11,
		RefreshTokenJTI:      "parent-jti",
		FirstRefreshTokenJTI: "first-jti",
		UserID:               sql.NullInt64{Int64: user.ID, Valid: true},
		ClientID:             sql.NullInt64{Int64: client.ID, Valid: true},
		Scope:                "openid",
		RefreshTokenType:     TokenTypeOffline.String(),
		MaxLifetime:          sql.NullTime{Time: originalDeadline, Valid: true},
		AuthenticatedAt:      sql.NullTime{Time: now.Add(-2 * time.Hour), Valid: true},
		User:                 *user,
		Client:               *client,
	}

	input := &RefreshTokenGrantInput{
		Client:       client,
		RefreshToken: parent,
		IsROPC:       true,
	}

	rotationTx := &sql.Tx{}
	datamocks.ExpectRunInTransaction(mockDB, rotationTx)
	mockDB.On("AcquireUserRow", mock.Anything, rotationTx, user.ID).Return(nil).Once()
	mockDB.On("MarkRefreshTokenAsRevoked", mock.Anything, rotationTx, parent.ID).Return(true, nil).Once()
	mockDB.On("IsRefreshTokenFamilyRevoked", mock.Anything, rotationTx, parent.FirstRefreshTokenJTI).Return(false, nil).Once()
	mockDB.On("GetRefreshTokenByID", mock.Anything, rotationTx, parent.ID).Return(&record.RefreshToken{ID: parent.ID}, nil).Once()
	mockDB.On("RefreshTokenLoadUser", mock.Anything, rotationTx, mock.AnythingOfType("*record.RefreshToken")).Return(nil).Once()
	mockDB.On("RefreshTokenLoadClient", mock.Anything, rotationTx, mock.AnythingOfType("*record.RefreshToken")).Return(nil).Once()
	mockDB.On("UserLoadGroups", mock.Anything, rotationTx, mock.AnythingOfType("*record.User")).Return(nil).Once()
	mockDB.On("GroupsLoadAttributes", mock.Anything, rotationTx, mock.Anything).Return(nil).Once()
	mockDB.On("UserLoadAttributes", mock.Anything, rotationTx, mock.AnythingOfType("*record.User")).Return(nil).Once()
	mockDB.On("GetCurrentSigningKey", mock.Anything, rotationTx).Return(&record.KeyPair{
		KeyIdentifier: "test-key-id",
		PrivateKeyPEM: encryptPEM(t, privateKeyBytes),
	}, nil).Once()

	var written *record.RefreshToken
	mockDB.On("CreateRefreshToken", mock.Anything, rotationTx, mock.AnythingOfType("*record.RefreshToken")).
		Run(func(args mock.Arguments) { written = args.Get(2).(*record.RefreshToken) }).
		Return(nil).Once()

	response, _, err := issuer.IssueRefreshTokenGrant(context.Background(), settings, input)

	require.NoError(t, err)
	require.NotNil(t, response)
	require.NotNil(t, written)

	// Client idle timeout (3600s) fits within the original deadline (~5000s away).
	assert.Equal(t, int64(3600), response.RefreshExpiresIn)

	claims := verifyAndDecodeToken(t, response.RefreshToken, publicKeyBytes)
	iat := int64(claims["iat"].(float64))
	assert.Equal(t, iat+3600, int64(claims["exp"].(float64)))
	assert.Equal(t, originalDeadline.Unix(), int64(claims["offline_access_max_lifetime"].(float64)))
	assert.Equal(t, time.Unix(originalDeadline.Unix(), 0), written.MaxLifetime.Time)

	mockDB.AssertExpectations(t)
}
