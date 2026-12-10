package issuance

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/uuid"
	"github.com/leodip/goiabada/authserver/internal/uuid/uuidtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestGenerateRefreshToken_Offline(t *testing.T) {
	now := fixedIssuanceNow
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)

	settings := &record.Settings{
		Issuer:                                  "https://test-issuer.com",
		RefreshTokenOfflineIdleTimeoutInSeconds: 3600,
		RefreshTokenOfflineMaxLifetimeInSeconds: 86400,
	}

	sub := fake.UUID()
	sessionIdentifier := "test-session-123"

	privateKeyBytes := getTestPrivateKey(t)
	publicKeyBytes := getTestPublicKey(t)

	privKey, err := jwt.ParseRSAPrivateKeyFromPEM(privateKeyBytes)
	require.NoError(t, err)

	code := &record.Code{
		ID:                1,
		ClientID:          1,
		UserID:            1,
		Scope:             "openid offline_access",
		Nonce:             "test-nonce",
		AuthenticatedAt:   now.Add(-5 * time.Minute),
		SessionIdentifier: sessionIdentifier,
	}
	client := &record.Client{
		ID:                                      1,
		ClientIdentifier:                        "test-client",
		RefreshTokenOfflineIdleTimeoutInSeconds: 7200,
		RefreshTokenOfflineMaxLifetimeInSeconds: 172800,
	}
	user := &record.User{
		ID:      1,
		Subject: sub,
	}

	code.Client = *client
	code.User = *user

	mockDB.On("CreateRefreshToken", mock.Anything, mock.Anything, mock.AnythingOfType("*record.RefreshToken")).Return(nil)

	refreshToken, refreshExpiresIn, err := tokenIssuer.generateRefreshToken(context.Background(), nil, settings, code, code.Scope, now, privKey, "test-key-id", nil, uuid.New(), "")

	require.NoError(t, err)
	assert.NotEmpty(t, refreshToken)
	assert.Equal(t, int64(7200), refreshExpiresIn)

	claims := verifyAndDecodeTokenAt(t, refreshToken, publicKeyBytes, now)

	assert.Equal(t, settings.Issuer, claims["iss"])
	assert.Equal(t, settings.Issuer, claims["aud"])
	assert.Equal(t, user.Subject, claims["sub"])
	assert.Equal(t, "Offline", claims["typ"])
	assert.Equal(t, code.Scope, claims["scope"])

	assertTimeClaimEqual(t, claims, "iat", now, "iat should be now")
	assertTimeClaimEqual(t, claims, "nbf", now, "nbf should be now")
	assertTimeClaimEqual(t, claims, "exp", now.Add(7200*time.Second), "exp should be 7200 seconds from now")
	assertTimeClaimEqual(t, claims, "offline_access_max_lifetime", now.Add(172800*time.Second), "offline_access_max_lifetime should be 172800 seconds from now")

	_, err = uuidtest.Parse(claims["jti"].(string))
	require.NoError(t, err)

	mockDB.AssertExpectations(t)
}

func TestGenerateRefreshToken_Refresh(t *testing.T) {
	now := fixedIssuanceNow
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)

	settings := &record.Settings{
		Issuer:                          "https://test-issuer.com",
		UserSessionIdleTimeoutInSeconds: 1800,
		UserSessionMaxLifetimeInSeconds: 43200,
	}

	sub := fake.UUID()
	sessionIdentifier := "test-session-456"

	privateKeyBytes := getTestPrivateKey(t)
	publicKeyBytes := getTestPublicKey(t)

	privKey, err := jwt.ParseRSAPrivateKeyFromPEM(privateKeyBytes)
	require.NoError(t, err)

	code := &record.Code{
		ID:                2,
		ClientID:          2,
		UserID:            2,
		Scope:             "openid",
		Nonce:             "refresh-nonce",
		AuthenticatedAt:   now.Add(-10 * time.Minute),
		SessionIdentifier: sessionIdentifier,
	}
	client := &record.Client{
		ID:               2,
		ClientIdentifier: "refresh-client",
	}
	user := &record.User{
		ID:      2,
		Subject: sub,
	}

	code.Client = *client
	code.User = *user

	mockDB.On("CreateRefreshToken", mock.Anything, mock.Anything, mock.AnythingOfType("*record.RefreshToken")).Return(nil)
	mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(&record.UserSession{
		ID:           1,
		UserID:       2,
		Started:      now.Add(-30 * time.Minute),
		LastAccessed: now.Add(-5 * time.Minute),
	}, nil)

	refreshToken, refreshExpiresIn, err := tokenIssuer.generateRefreshToken(context.Background(), nil, settings, code, code.Scope, now, privKey, "test-key-id", nil, uuid.New(), "")

	require.NoError(t, err)
	assert.NotEmpty(t, refreshToken)
	assert.Equal(t, int64(1800), refreshExpiresIn)

	claims := verifyAndDecodeTokenAt(t, refreshToken, publicKeyBytes, now)

	assert.Equal(t, settings.Issuer, claims["iss"])
	assert.Equal(t, settings.Issuer, claims["aud"])
	assert.Equal(t, user.Subject, claims["sub"])
	assert.Equal(t, "Refresh", claims["typ"])
	assert.Equal(t, code.Scope, claims["scope"])
	assert.Equal(t, sessionIdentifier, claims["sid"])

	assertTimeClaimEqual(t, claims, "iat", now, "iat should be now")
	assertTimeClaimEqual(t, claims, "nbf", now, "nbf should be now")
	assertTimeClaimEqual(t, claims, "exp", now.Add(1800*time.Second), "exp should be 1800 seconds from now")

	_, err = uuidtest.Parse(claims["jti"].(string))
	require.NoError(t, err)

	mockDB.AssertExpectations(t)
}

func TestGenerateRefreshToken_WithExistingRefreshToken(t *testing.T) {
	now := fixedIssuanceNow
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)

	settings := &record.Settings{
		Issuer:                                  "https://test-issuer.com",
		RefreshTokenOfflineIdleTimeoutInSeconds: 3600,
		RefreshTokenOfflineMaxLifetimeInSeconds: 86400,
	}

	sub := fake.UUID()
	sessionIdentifier := "test-session-789"

	privateKeyBytes := getTestPrivateKey(t)
	publicKeyBytes := getTestPublicKey(t)

	privKey, err := jwt.ParseRSAPrivateKeyFromPEM(privateKeyBytes)
	require.NoError(t, err)

	code := &record.Code{
		ID:                3,
		ClientID:          3,
		UserID:            3,
		Scope:             "openid offline_access",
		Nonce:             "existing-nonce",
		AuthenticatedAt:   now.Add(-15 * time.Minute),
		SessionIdentifier: sessionIdentifier,
	}
	client := &record.Client{
		ID:               3,
		ClientIdentifier: "existing-client",
	}
	user := &record.User{
		ID:      3,
		Subject: sub,
	}

	code.Client = *client
	code.User = *user

	existingRefreshToken := &record.RefreshToken{
		ID:                   1,
		RefreshTokenJTI:      "existing-jti",
		FirstRefreshTokenJTI: "first-jti",
		MaxLifetime:          sql.NullTime{Time: now.Add(24 * time.Hour), Valid: true},
	}

	mockDB.On("CreateRefreshToken", mock.Anything, mock.Anything, mock.AnythingOfType("*record.RefreshToken")).Return(nil)

	refreshToken, refreshExpiresIn, err := tokenIssuer.generateRefreshToken(context.Background(), nil, settings, code, code.Scope, now, privKey, "test-key-id", existingRefreshToken, uuid.New(), "")

	require.NoError(t, err)
	assert.NotEmpty(t, refreshToken)
	assert.Equal(t, int64(3600), refreshExpiresIn)

	claims := verifyAndDecodeTokenAt(t, refreshToken, publicKeyBytes, now)

	assert.Equal(t, settings.Issuer, claims["iss"])
	assert.Equal(t, settings.Issuer, claims["aud"])
	assert.Equal(t, user.Subject, claims["sub"])
	assert.Equal(t, "Offline", claims["typ"])
	assert.Equal(t, code.Scope, claims["scope"])

	assertTimeClaimEqual(t, claims, "iat", now, "iat should be now")
	assertTimeClaimEqual(t, claims, "nbf", now, "nbf should be now")
	assertTimeClaimEqual(t, claims, "exp", now.Add(3600*time.Second), "exp should be 3600 seconds from now")
	assertTimeClaimEqual(t, claims, "offline_access_max_lifetime", now.Add(24*time.Hour), "offline_access_max_lifetime should match existing refresh token")

	_, err = uuidtest.Parse(claims["jti"].(string))
	require.NoError(t, err)

	mockDB.AssertExpectations(t)

	mockDB.AssertCalled(t, "CreateRefreshToken", mock.Anything, mock.Anything, mock.MatchedBy(func(rt *record.RefreshToken) bool {
		return rt.PreviousRefreshTokenJTI == "existing-jti" &&
			rt.FirstRefreshTokenJTI == "first-jti"
	}))
}

func TestGenerateRefreshToken_OfflineMaxLifetimeLimit(t *testing.T) {
	initialTime := fixedIssuanceNow
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)

	settings := &record.Settings{
		Issuer:                                  "https://test-issuer.com",
		RefreshTokenOfflineIdleTimeoutInSeconds: 3600,  // 1 hour
		RefreshTokenOfflineMaxLifetimeInSeconds: 86400, // 24 hours
	}

	sub := fake.UUID()
	sessionIdentifier := "test-session-max-lifetime"

	privateKeyBytes := getTestPrivateKey(t)
	publicKeyBytes := getTestPublicKey(t)

	privKey, err := jwt.ParseRSAPrivateKeyFromPEM(privateKeyBytes)
	require.NoError(t, err)

	code := &record.Code{
		ID:                4,
		ClientID:          4,
		UserID:            4,
		Scope:             "openid offline_access",
		Nonce:             "max-lifetime-nonce",
		AuthenticatedAt:   initialTime.Add(-22 * time.Hour), // 22 hours ago
		SessionIdentifier: sessionIdentifier,
	}
	client := &record.Client{
		ID:                                      4,
		ClientIdentifier:                        "max-lifetime-client",
		RefreshTokenOfflineIdleTimeoutInSeconds: 7200,   // 2 hours
		RefreshTokenOfflineMaxLifetimeInSeconds: 172800, // 48 hours (client setting)
	}
	user := &record.User{
		ID:      4,
		Subject: sub,
	}

	code.Client = *client
	code.User = *user

	mockDB.On("CreateRefreshToken", mock.Anything, mock.Anything, mock.AnythingOfType("*record.RefreshToken")).Return(nil)

	// Simulate two previous refresh token generations
	secondRefreshTime := initialTime.Add(-1 * time.Hour)

	secondRefreshToken := &record.RefreshToken{
		ID:                      2,
		RefreshTokenJTI:         "second-jti",
		FirstRefreshTokenJTI:    "first-jti",
		PreviousRefreshTokenJTI: "first-jti",
		MaxLifetime:             sql.NullTime{Time: initialTime.Add(1 * time.Hour), Valid: true},
		IssuedAt:                sql.NullTime{Time: secondRefreshTime, Valid: true},
	}

	// Now generate the third refresh token
	thirdRefreshTime := initialTime
	refreshToken, refreshExpiresIn, err := tokenIssuer.generateRefreshToken(context.Background(), nil, settings, code, code.Scope, thirdRefreshTime, privKey, "test-key-id", secondRefreshToken, uuid.New(), "")

	require.NoError(t, err)
	assert.NotEmpty(t, refreshToken)

	// The remaining time is exactly 1 hour (3600 seconds)
	expectedRemainingTime := int64(3600)
	assert.Equal(t, expectedRemainingTime, refreshExpiresIn, "refreshExpiresIn should equal the remaining time in the max lifetime")

	claims := verifyAndDecodeTokenAt(t, refreshToken, publicKeyBytes, initialTime)

	assert.Equal(t, settings.Issuer, claims["iss"])
	assert.Equal(t, settings.Issuer, claims["aud"])
	assert.Equal(t, user.Subject, claims["sub"])
	assert.Equal(t, "Offline", claims["typ"])
	assert.Equal(t, code.Scope, claims["scope"])

	assertTimeClaimEqual(t, claims, "iat", initialTime, "iat should be now")
	assertTimeClaimEqual(t, claims, "nbf", initialTime, "nbf should be now")
	assertTimeClaimEqual(t, claims, "exp", initialTime.Add(time.Duration(expectedRemainingTime)*time.Second), "exp should match the remaining time in the max lifetime")
	assertTimeClaimEqual(t, claims, "offline_access_max_lifetime", initialTime.Add(time.Duration(expectedRemainingTime)*time.Second), "offline_access_max_lifetime is not correct")

	_, err = uuidtest.Parse(claims["jti"].(string))
	require.NoError(t, err)

	mockDB.AssertExpectations(t)

	// Verify that the refresh token's expiration doesn't exceed the max lifetime
	expUnix := int64(claims["exp"].(float64))
	maxLifetimeUnix := int64(claims["offline_access_max_lifetime"].(float64))
	assert.LessOrEqual(t, expUnix, maxLifetimeUnix, "Refresh token expiration should not exceed the max lifetime")

	// Verify that the correct previous and first refresh token JTIs are used
	mockDB.AssertCalled(t, "CreateRefreshToken", mock.Anything, mock.Anything, mock.MatchedBy(func(rt *record.RefreshToken) bool {
		return rt.PreviousRefreshTokenJTI == "second-jti" &&
			rt.FirstRefreshTokenJTI == "first-jti"
	}))
}

func TestGetRefreshTokenExpiration(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)

	now := time.Now().UTC()
	settings := &record.Settings{
		KeepSignedIn:                            record.KeepSignedInAsk,
		RefreshTokenOfflineIdleTimeoutInSeconds: 3600,
		UserSessionIdleTimeoutInSeconds:         1800,
		KeepSignedInIdleTimeoutInSeconds:        604800,
	}
	client := &record.Client{
		RefreshTokenOfflineIdleTimeoutInSeconds: 7200,
	}

	tests := []struct {
		name               string
		refreshTokenType   TokenType
		userSession        *record.UserSession
		expectedExpiration int64
		expectedError      bool
	}{
		{
			name:               "Offline token with client override",
			refreshTokenType:   TokenTypeOffline,
			expectedExpiration: now.Add(7200 * time.Second).Unix(),
			expectedError:      false,
		},
		{
			name:               "Offline token without client override",
			refreshTokenType:   TokenTypeOffline,
			expectedExpiration: now.Add(3600 * time.Second).Unix(),
			expectedError:      false,
		},
		{
			name:               "Refresh token for regular session",
			refreshTokenType:   TokenTypeRefresh,
			userSession:        &record.UserSession{Started: now, KeepSignedIn: false},
			expectedExpiration: now.Add(1800 * time.Second).Unix(),
			expectedError:      false,
		},
		{
			name:               "Refresh token for kept session",
			refreshTokenType:   TokenTypeRefresh,
			userSession:        &record.UserSession{Started: now, KeepSignedIn: true},
			expectedExpiration: now.Add(604800 * time.Second).Unix(),
			expectedError:      false,
		},
		{
			name:               "A type that is not a refresh token",
			refreshTokenType:   TokenTypeBearer,
			expectedExpiration: 0,
			expectedError:      true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.name == "Offline token without client override" {
				client.RefreshTokenOfflineIdleTimeoutInSeconds = 0
			}

			exp, err := tokenIssuer.getRefreshTokenExpiration(tt.refreshTokenType, now, settings, client, tt.userSession)

			if tt.expectedError {
				assert.Error(t, err)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tt.expectedExpiration, exp)
			}
		})
	}
}

func TestGetRefreshTokenMaxLifetime(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)

	now := time.Now().UTC()
	settings := &record.Settings{
		KeepSignedIn:                            record.KeepSignedInAsk,
		RefreshTokenOfflineMaxLifetimeInSeconds: 86400,
		UserSessionMaxLifetimeInSeconds:         43200,
		KeepSignedInMaxLifetimeInSeconds:        2592000,
	}
	client := &record.Client{
		RefreshTokenOfflineMaxLifetimeInSeconds: 172800,
	}

	tests := []struct {
		name             string
		refreshTokenType TokenType
		userSession      *record.UserSession
		expectedLifetime int64
		expectedError    bool
	}{
		{
			name:             "Offline token with client override",
			refreshTokenType: TokenTypeOffline,
			expectedLifetime: now.Add(172800 * time.Second).Unix(),
			expectedError:    false,
		},
		{
			name:             "Offline token without client override",
			refreshTokenType: TokenTypeOffline,
			expectedLifetime: now.Add(86400 * time.Second).Unix(),
			expectedError:    false,
		},
		{
			name:             "Refresh token for regular session",
			refreshTokenType: TokenTypeRefresh,
			expectedLifetime: now.Add(43200 * time.Second).Unix(),
			expectedError:    false,
			userSession: &record.UserSession{
				Started:      now,
				KeepSignedIn: false,
			},
		},
		{
			name:             "Refresh token for kept session",
			refreshTokenType: TokenTypeRefresh,
			expectedLifetime: now.Add(2592000 * time.Second).Unix(),
			expectedError:    false,
			userSession: &record.UserSession{
				Started:      now,
				KeepSignedIn: true,
			},
		},
		{
			name:             "Refresh token without session",
			refreshTokenType: TokenTypeRefresh,
			expectedLifetime: 0,
			expectedError:    true,
		},
		{
			name:             "A type that is not a refresh token",
			refreshTokenType: TokenTypeBearer,
			expectedLifetime: 0,
			expectedError:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.name == "Offline token without client override" {
				client.RefreshTokenOfflineMaxLifetimeInSeconds = 0
			}

			maxLifetime, err := tokenIssuer.getRefreshTokenMaxLifetime(tt.refreshTokenType, now, settings, client, tt.userSession)

			if tt.expectedError {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tt.expectedLifetime, maxLifetime)
			}
		})
	}
}

// TestGetRefreshTokenUserSession_SessionRowGone holds the gone row's error to what a 500 on the
// rotation path needs to be traced: the named condition the code exchange refuses on, the
// session identifier, and the origin's stack under %+v (#530).
func TestGetRefreshTokenUserSession_SessionRowGone(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)

	sessionIdentifier := "swept-session-123"
	mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(nil, nil)

	_, err := tokenIssuer.getRefreshTokenUserSession(context.Background(), nil, sessionIdentifier)

	require.ErrorIs(t, err, errSessionRowGone)
	assert.Contains(t, err.Error(), sessionIdentifier)
	assert.Contains(t, fmt.Sprintf("%+v", err), "getRefreshTokenUserSession", "the error should carry its origin's stack")

	mockDB.AssertExpectations(t)
}

// TestGenerateRefreshToken_RefreshFollowsKeptSessionLifetimes verifies that a normal (session-bound)
// refresh token's expiry and maximum lifetime follow its session's pair under the lifetimes rule,
// both on initial issuance and on rotation (#1107 decision 3).
func TestGenerateRefreshToken_RefreshFollowsKeptSessionLifetimes(t *testing.T) {
	now := fixedIssuanceNow
	privateKeyBytes := getTestPrivateKey(t)
	publicKeyBytes := getTestPublicKey(t)
	privKey, err := jwt.ParseRSAPrivateKeyFromPEM(privateKeyBytes)
	require.NoError(t, err)

	settings := &record.Settings{
		Issuer:                           "https://test-issuer.com",
		KeepSignedIn:                     record.KeepSignedInAsk,
		UserSessionIdleTimeoutInSeconds:  7200,    // 2 hours
		UserSessionMaxLifetimeInSeconds:  86400,   // 24 hours
		KeepSignedInIdleTimeoutInSeconds: 604800,  // 7 days
		KeepSignedInMaxLifetimeInSeconds: 2592000, // 30 days
	}

	tests := []struct {
		name           string
		sessionKept    bool
		sessionStarted time.Time
		parent         *record.RefreshToken
		wantExpiresIn  int64
	}{
		{
			name:           "kept session gets kept idle timeout",
			sessionKept:    true,
			sessionStarted: now.Add(-time.Hour),
			wantExpiresIn:  604800,
		},
		{
			name:           "kept session caps expiry at kept maximum lifetime",
			sessionKept:    true,
			sessionStarted: now.Add(-29 * 24 * time.Hour),
			wantExpiresIn:  86400, // 1 day left of 30 days (< 7 days kept idle)
		},
		{
			name:           "unticked session gets regular idle timeout",
			sessionKept:    false,
			sessionStarted: now.Add(-time.Hour),
			wantExpiresIn:  7200,
		},
		{
			name:           "unticked session caps expiry at regular maximum lifetime",
			sessionKept:    false,
			sessionStarted: now.Add(-23 * time.Hour),
			wantExpiresIn:  3600, // 1 hour left of 24 hours (< 2 hours regular idle)
		},
		{
			name:           "rotation on a session that became kept takes the kept idle timeout",
			sessionKept:    true,
			sessionStarted: now.Add(-2 * time.Hour),
			parent: &record.RefreshToken{
				RefreshTokenJTI:      "parent-jti",
				FirstRefreshTokenJTI: "first-jti",
				AuthStateGeneration:  3,
			},
			wantExpiresIn: 604800,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mockDB := datamocks.NewDatabase(t)
			tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)

			sessionIdentifier := "session-kept-lifetimes"
			code := &record.Code{
				ID:                10,
				ClientID:          10,
				UserID:            10,
				Scope:             "openid",
				SessionIdentifier: sessionIdentifier,
				Client:            record.Client{ID: 10, ClientIdentifier: "test-client"},
				User:              record.User{ID: 10, Subject: fake.UUID()},
			}

			var created *record.RefreshToken
			mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(&record.UserSession{
				ID:                10,
				UserID:            10,
				SessionIdentifier: sessionIdentifier,
				Started:           tc.sessionStarted,
				LastAccessed:      now.Add(-5 * time.Minute),
				KeepSignedIn:      tc.sessionKept,
			}, nil)
			mockDB.On("CreateRefreshToken", mock.Anything, mock.Anything, mock.AnythingOfType("*record.RefreshToken")).
				Run(func(args mock.Arguments) {
					created = args.Get(2).(*record.RefreshToken)
				}).Return(nil)

			rt, expiresIn, genErr := tokenIssuer.generateRefreshToken(
				context.Background(), nil, settings, code, code.Scope, now, privKey, "test-key-id", tc.parent, uuid.New(), "")

			require.NoError(t, genErr)
			assert.Equal(t, tc.wantExpiresIn, expiresIn)
			require.NotNil(t, created)
			assert.Equal(t, now.Add(time.Duration(tc.wantExpiresIn)*time.Second).Unix(), created.ExpiresAt.Time.Unix())

			claims := verifyAndDecodeTokenAt(t, rt, publicKeyBytes, now)
			assertTimeClaimEqual(t, claims, "exp", now.Add(time.Duration(tc.wantExpiresIn)*time.Second),
				"normal refresh token exp must follow the session's lifetime pair")
			mockDB.AssertExpectations(t)
		})
	}
}
