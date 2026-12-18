package issuance

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/uuid/uuidtest"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/personname"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestMintCodeRefreshTokens(t *testing.T) {
	now := fixedIssuanceNow
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)
	pinIssuerClock(tokenIssuer, now)

	settings := &record.Settings{
		Issuer:                                  "https://test-issuer.com",
		TokenExpirationInSeconds:                600,
		UserSessionIdleTimeoutInSeconds:         1200, // 20 minutes
		UserSessionMaxLifetimeInSeconds:         2400, // 40 minutes
		IncludeOpenIDConnectClaimsInIDToken:     true,
		IncludeOpenIDConnectClaimsInAccessToken: true,
	}

	ctx := context.Background()

	sub := fake.UUID()
	sessionIdentifier := "test-session-123"

	privateKeyBytes := getTestPrivateKey(t)
	publicKeyBytes := getTestPublicKey(t)

	code := &record.Code{
		ID:                1,
		ClientID:          1,
		UserID:            1,
		Scope:             "openid profile resource1:read",
		Nonce:             "test-nonce",
		AuthenticatedAt:   now.Add(-5 * time.Minute),
		SessionIdentifier: sessionIdentifier,
		ACRLevel:          "urn:goiabada:pwd",
		AuthMethods:       "pwd",
	}
	client := &record.Client{
		ID:                       1,
		ClientIdentifier:         "test-client",
		TokenExpirationInSeconds: 900,
	}
	user := &record.User{
		ID:            1,
		Subject:       sub,
		Email:         "test@example.com",
		EmailVerified: true,
		Username:      "testuser",
		GivenName:     "Test",
		FamilyName:    "User",
		UpdatedAt:     sql.NullTime{Time: now.Add(-1 * time.Hour), Valid: true},
	}

	refreshToken := &record.RefreshToken{
		ID:                   1,
		RefreshTokenJTI:      "existing-jti",
		FirstRefreshTokenJTI: "first-jti",
		MaxLifetime:          sql.NullTime{Time: now.Add(24 * time.Hour), Valid: true},
		Scope:                "openid profile resource1:read",
	}

	mockDB.On("CodeLoadClient", mock.Anything, mock.Anything, code).Return(nil)
	code.Client = *client
	mockDB.On("CodeLoadUser", mock.Anything, mock.Anything, code).Return(nil)
	code.User = *user
	mockDB.On("UserHasProfilePicture", mock.Anything, mock.Anything, user.ID).Return(false, nil)
	var capturedRefreshToken *record.RefreshToken
	mockDB.On("CreateRefreshToken", mock.Anything, mock.Anything, mock.AnythingOfType("*record.RefreshToken")).
		Run(func(args mock.Arguments) {
			capturedRefreshToken = args.Get(2).(*record.RefreshToken)
		}).
		Return(nil)
	mockDB.On("GetCurrentSigningKey", mock.Anything, mock.Anything).Return(&record.KeyPair{
		KeyIdentifier: "test-key-id",
		PrivateKeyPEM: encryptPEM(t, privateKeyBytes),
	}, nil)
	// Add the missing mock expectation
	mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(&record.UserSession{
		ID:           1,
		UserID:       1,
		Started:      now.Add(-30 * time.Minute),
		LastAccessed: now.Add(-5 * time.Minute),
	}, nil)

	response, err := tokenIssuer.mintCodeRefreshTokens(ctx, nil, settings, code, refreshToken, "openid profile resource1:read", "")

	require.NoError(t, err)
	assert.NotNil(t, response)
	assert.Equal(t, "Bearer", response.TokenType)
	assert.Equal(t, int64(900), response.ExpiresIn) // client override
	assert.NotEmpty(t, response.AccessToken)
	assert.NotEmpty(t, response.IDToken)
	assert.NotEmpty(t, response.RefreshToken)
	assert.Equal(t, "openid profile resource1:read", response.Scope)
	assert.Equal(t, int64(600), response.RefreshExpiresIn, "remaining time based on session max lifetime")

	// validate ID token --------------------------------------------

	idClaims := verifyAndDecodeTokenAt(t, response.IDToken, publicKeyBytes, now)
	assert.Equal(t, settings.Issuer, idClaims["iss"])
	assert.Equal(t, user.Subject, idClaims["sub"])
	assert.Equal(t, client.ClientIdentifier, idClaims["aud"])
	assert.NotContains(t, idClaims, "nonce", "a refreshed ID token has no nonce (OpenID Connect Core 1.0 section 12.2)")
	assert.Equal(t, code.ACRLevel.String(), idClaims["acr"])
	assert.Equal(t, []interface{}{"pwd"}, idClaims["amr"])
	assert.Equal(t, sessionIdentifier, idClaims["sid"])
	assertTimeClaimEqual(t, idClaims, "auth_time", now.Add(-300*time.Second), "auth_time should be 300 seconds ago")
	assertTimeClaimEqual(t, idClaims, "exp", now.Add(900*time.Second), "exp should be 900 seconds from now")
	assertTimeClaimEqual(t, idClaims, "iat", now, "iat should be now")
	assertTimeClaimEqual(t, idClaims, "nbf", now, "nbf should be now")
	assert.Equal(t, user.FamilyName, idClaims["family_name"])
	assert.Equal(t, user.GivenName, idClaims["given_name"])
	assert.Equal(t, personname.FullName(user.GivenName, user.MiddleName, user.FamilyName), idClaims["name"])
	assert.Equal(t, user.Username, idClaims["preferred_username"])
	assert.Equal(t, "http://localhost:9091/account/profile", idClaims["profile"])
	_, err = uuidtest.Parse(idClaims["jti"].(string))
	require.NoError(t, err)
	assertTimeClaimEqual(t, idClaims, "updated_at", now.Add(-1*time.Hour), "updated_at should be 1 hour ago")

	// validate Access token --------------------------------------------

	accessClaims := verifyAndDecodeTokenAt(t, response.AccessToken, publicKeyBytes, now)
	assert.Equal(t, settings.Issuer, accessClaims["iss"])
	assert.Equal(t, user.Subject, accessClaims["sub"])
	assert.ElementsMatch(t, []string{builtin.AuthServerResourceIdentifier, "resource1"}, accessClaims["aud"])
	assert.NotContains(t, accessClaims, "nonce", "no access token carries the sign-in's nonce")
	assert.Equal(t, code.ACRLevel.String(), accessClaims["acr"])
	assert.Equal(t, []interface{}{"pwd"}, accessClaims["amr"])
	assert.Equal(t, sessionIdentifier, accessClaims["sid"])
	assert.Equal(t, "Bearer", accessClaims["typ"])
	assert.Equal(t, user.FamilyName, accessClaims["family_name"])
	assert.Equal(t, user.GivenName, accessClaims["given_name"])
	assert.Equal(t, personname.FullName(user.GivenName, user.MiddleName, user.FamilyName), accessClaims["name"])
	assert.Equal(t, user.Username, accessClaims["preferred_username"])
	assert.Equal(t, "http://localhost:9091/account/profile", accessClaims["profile"])
	assert.Equal(t, "openid profile resource1:read", accessClaims["scope"])
	_, err = uuidtest.Parse(accessClaims["jti"].(string))
	require.NoError(t, err)
	assertTimeClaimEqual(t, accessClaims, "updated_at", now.Add(-1*time.Hour), "updated_at should be 1 hour ago")

	assertTimeClaimEqual(t, accessClaims, "iat", now, "iat should be now")
	assertTimeClaimEqual(t, accessClaims, "nbf", now, "nbf should be now")
	assertTimeClaimEqual(t, accessClaims, "exp", now.Add(900*time.Second), "exp should be 900 seconds from now")
	assertTimeClaimEqual(t, accessClaims, "auth_time", now.Add(-300*time.Second), "auth_time should be 300 seconds ago")

	// validate Refresh token --------------------------------------------
	// RFC 6749 Section 6: New refresh token scope MUST be identical to original refresh token's scope

	refreshClaims := verifyAndDecodeTokenAt(t, response.RefreshToken, publicKeyBytes, now)
	assert.Equal(t, user.Subject, refreshClaims["sub"])
	assert.Equal(t, "https://test-issuer.com", refreshClaims["aud"])
	assert.Equal(t, "https://test-issuer.com", refreshClaims["iss"])
	assert.Equal(t, "Refresh", refreshClaims["typ"])
	assert.Equal(t, "openid profile resource1:read", refreshClaims["scope"])
	_, err = uuidtest.Parse(refreshClaims["jti"].(string))
	require.NoError(t, err)
	assert.Equal(t, sessionIdentifier, refreshClaims["sid"])

	assertTimeClaimEqual(t, refreshClaims, "exp", now.Add(600*time.Second), "exp should be 600 seconds from now")
	assertTimeClaimEqual(t, refreshClaims, "iat", now, "iat should be now")
	assertTimeClaimEqual(t, refreshClaims, "nbf", now, "nbf should be now")

	// validate Refresh token passed to CreateRefreshToken --------------------------------------------
	// RFC 6749 Section 6: New refresh token scope MUST be identical to original refresh token's scope

	assert.NotNil(t, capturedRefreshToken)
	assert.True(t, capturedRefreshToken.CodeID.Valid)
	assert.Equal(t, code.ID, capturedRefreshToken.CodeID.Int64)
	assert.NotEmpty(t, capturedRefreshToken.RefreshTokenJTI)
	assert.Equal(t, refreshToken.FirstRefreshTokenJTI, capturedRefreshToken.FirstRefreshTokenJTI)
	assert.Equal(t, refreshToken.RefreshTokenJTI, capturedRefreshToken.PreviousRefreshTokenJTI)
	assert.Equal(t, "Refresh", capturedRefreshToken.RefreshTokenType)
	assert.Equal(t, "openid profile resource1:read", capturedRefreshToken.Scope)
	assert.Equal(t, sessionIdentifier, capturedRefreshToken.SessionIdentifier)
	assert.False(t, capturedRefreshToken.Revoked)
	assert.True(t, capturedRefreshToken.IssuedAt.Valid)
	assert.True(t, now.Equal(capturedRefreshToken.IssuedAt.Time))
	assert.True(t, capturedRefreshToken.ExpiresAt.Valid)
	assert.True(t, now.Truncate(time.Second).Add(600*time.Second).Equal(capturedRefreshToken.ExpiresAt.Time))

	mockDB.AssertExpectations(t)

	// Saved code auth_methods are reproduced verbatim in order on refresh without re-projecting
	// (#1109 decision 1).
	amrRefreshCases := []struct {
		name        string
		saved       string
		wantOrdered []interface{}
	}{
		{name: "pre-upgrade pwd otp stays two words", saved: "pwd otp", wantOrdered: []interface{}{"pwd", "otp"}},
		{name: "pre-upgrade pwd recovery_code stays two words", saved: "pwd recovery_code", wantOrdered: []interface{}{"pwd", "recovery_code"}},
		{name: "new pwd otp mfa stays three words", saved: "pwd otp mfa", wantOrdered: []interface{}{"pwd", "otp", "mfa"}},
		{name: "new pwd recovery_code mfa stays three words", saved: "pwd recovery_code mfa", wantOrdered: []interface{}{"pwd", "recovery_code", "mfa"}},
		{name: "remembered browser skip stays two words", saved: "pwd remembered_browser", wantOrdered: []interface{}{"pwd", "remembered_browser"}},
	}
	for _, tc := range amrRefreshCases {
		t.Run("preserves saved AMR on refresh: "+tc.name, func(t *testing.T) {
			caseDB := datamocks.NewDatabase(t)
			caseIssuer := NewTokenIssuer(caseDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)
			pinIssuerClock(caseIssuer, now)

			caseCode := *code
			caseCode.AuthMethods = tc.saved
			caseCode.Client = *client
			caseCode.User = *user

			caseDB.On("CodeLoadClient", mock.Anything, mock.Anything, &caseCode).Return(nil).Once()
			caseDB.On("CodeLoadUser", mock.Anything, mock.Anything, &caseCode).Return(nil).Once()
			caseDB.On("UserHasProfilePicture", mock.Anything, mock.Anything, user.ID).Return(false, nil).Times(2)
			caseDB.On("CreateRefreshToken", mock.Anything, mock.Anything, mock.AnythingOfType("*record.RefreshToken")).Return(nil).Once()
			caseDB.On("GetCurrentSigningKey", mock.Anything, mock.Anything).Return(&record.KeyPair{
				KeyIdentifier: "test-key-id",
				PrivateKeyPEM: encryptPEM(t, privateKeyBytes),
			}, nil).Once()
			caseDB.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(&record.UserSession{
				ID:           1,
				UserID:       1,
				Started:      now.Add(-30 * time.Minute),
				LastAccessed: now.Add(-5 * time.Minute),
			}, nil).Once()

			resp, refreshErr := caseIssuer.mintCodeRefreshTokens(ctx, nil, settings, &caseCode, refreshToken, "openid profile resource1:read", "")
			require.NoError(t, refreshErr)

			caseIDClaims := verifyAndDecodeTokenAt(t, resp.IDToken, publicKeyBytes, now)
			assert.Equal(t, tc.wantOrdered, caseIDClaims["amr"])

			caseAccessClaims := verifyAndDecodeTokenAt(t, resp.AccessToken, publicKeyBytes, now)
			assert.Equal(t, tc.wantOrdered, caseAccessClaims["amr"])

			caseDB.AssertExpectations(t)
		})
	}
}

func TestMintCodeRefreshTokens_Offline_NoIDToken(t *testing.T) {
	now := fixedIssuanceNow
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)
	pinIssuerClock(tokenIssuer, now)

	settings := &record.Settings{
		Issuer:                                  "https://test-issuer.com",
		TokenExpirationInSeconds:                600,
		IncludeOpenIDConnectClaimsInAccessToken: true,
		RefreshTokenOfflineIdleTimeoutInSeconds: 3600,
		RefreshTokenOfflineMaxLifetimeInSeconds: 86400,
	}

	ctx := context.Background()

	sub := fake.UUID()
	sessionIdentifier := "test-session-offline"

	privateKeyBytes := getTestPrivateKey(t)
	publicKeyBytes := getTestPublicKey(t)

	code := &record.Code{
		ID:                1,
		ClientID:          1,
		UserID:            1,
		Scope:             "openid profile offline_access",
		Nonce:             "test-nonce-offline",
		AuthenticatedAt:   now.Add(-10 * time.Minute),
		SessionIdentifier: sessionIdentifier,
		ACRLevel:          "urn:goiabada:pwd",
		AuthMethods:       "pwd",
	}
	client := &record.Client{
		ID:                                      1,
		ClientIdentifier:                        "test-client-offline",
		TokenExpirationInSeconds:                1200,
		RefreshTokenOfflineIdleTimeoutInSeconds: 7200,
		RefreshTokenOfflineMaxLifetimeInSeconds: 172800,
	}
	user := &record.User{
		ID:            1,
		Subject:       sub,
		Email:         "test@example.com",
		EmailVerified: true,
		Username:      "testuser",
		GivenName:     "Test",
		FamilyName:    "User",
		UpdatedAt:     sql.NullTime{Time: now.Add(-2 * time.Hour), Valid: true},
	}

	refreshToken := &record.RefreshToken{
		ID:                   1,
		RefreshTokenJTI:      "existing-jti-offline",
		FirstRefreshTokenJTI: "first-jti-offline",
		MaxLifetime:          sql.NullTime{Time: now.Add(48 * time.Hour), Valid: true},
		Scope:                "openid profile offline_access",
		// Set explicitly. Without it this fixture was an empty string, which production
		// classifies as session-bound, so a test named for the offline case was exercising
		// the session-bound one and its sid assertion passed for the wrong reason.
		RefreshTokenType: TokenTypeOffline.String(),
		// Deliberately conflicting with the code's generation below, so this public entry
		// point proves the parent is forwarded rather than the code being re-read (#106
		// decision 13). The direct helper tables pass even if the wrapper stops forwarding.
		AuthStateGeneration: 7,
	}

	mockDB.On("CodeLoadClient", mock.Anything, mock.Anything, code).Return(nil)
	code.Client = *client
	mockDB.On("CodeLoadUser", mock.Anything, mock.Anything, code).Return(nil)
	code.User = *user
	var capturedRefreshToken *record.RefreshToken
	mockDB.On("CreateRefreshToken", mock.Anything, mock.Anything, mock.AnythingOfType("*record.RefreshToken")).
		Run(func(args mock.Arguments) {
			capturedRefreshToken = args.Get(2).(*record.RefreshToken)
		}).
		Return(nil)
	mockDB.On("GetCurrentSigningKey", mock.Anything, mock.Anything).Return(&record.KeyPair{
		KeyIdentifier: "test-key-id",
		PrivateKeyPEM: encryptPEM(t, privateKeyBytes),
	}, nil)

	response, err := tokenIssuer.mintCodeRefreshTokens(ctx, nil, settings, code, refreshToken, "resource1:write offline_access", "")

	require.NoError(t, err)
	assert.NotNil(t, response)
	assert.Equal(t, "Bearer", response.TokenType)
	assert.Equal(t, int64(1200), response.ExpiresIn)
	assert.NotEmpty(t, response.AccessToken)
	assert.Empty(t, response.IDToken)
	assert.NotEmpty(t, response.RefreshToken)
	assert.Equal(t, "resource1:write offline_access", response.Scope)
	assert.Equal(t, int64(7200), response.RefreshExpiresIn)

	// validate Access token --------------------------------------------

	accessClaims := verifyAndDecodeTokenAt(t, response.AccessToken, publicKeyBytes, now)
	assert.Equal(t, settings.Issuer, accessClaims["iss"])
	assert.Equal(t, user.Subject, accessClaims["sub"])
	// offline_access names authserver (#676 decision 3).
	assert.Equal(t, []interface{}{"resource1", "authserver"}, accessClaims["aud"])
	assert.NotContains(t, accessClaims, "nonce", "no access token carries the sign-in's nonce")
	assert.Equal(t, code.ACRLevel.String(), accessClaims["acr"])
	assert.ElementsMatch(t, strings.Fields(code.AuthMethods), accessClaims["amr"])
	// Reversed: the parent is genuinely Offline now, so no sid. An offline grant outlives
	// the browser session, and this is the public entry point proving the suppression is
	// wired through mintCodeRefreshTokens and not only in the helper (#106
	// decision 9).
	assert.NotContains(t, accessClaims, "sid")
	// Provenance at the public entry point: the PARENT is at 7 while the code stays at its
	// own value, so this fails if the wrapper stops forwarding the parent and the code gets
	// re-read (#106 decision 13).
	assert.EqualValues(t, 7, accessClaims["auth_state_generation"])
	assert.Equal(t, "Bearer", accessClaims["typ"])
	assert.Equal(t, "resource1:write offline_access", accessClaims["scope"])
	assertTimeClaimEqual(t, accessClaims, "iat", now, "iat should be now")
	assertTimeClaimEqual(t, accessClaims, "nbf", now, "nbf should be now")
	assertTimeClaimEqual(t, accessClaims, "exp", now.Add(1200*time.Second), "exp should be 1200 seconds from now")
	assertTimeClaimEqual(t, accessClaims, "auth_time", now.Add(-600*time.Second), "auth_time should be 600 seconds ago")
	_, err = uuidtest.Parse(accessClaims["jti"].(string))
	require.NoError(t, err, "Access token jti should be a valid UUID")

	// validate Refresh token --------------------------------------------
	// RFC 6749 Section 6: New refresh token scope MUST be identical to original refresh token's scope

	refreshClaims := verifyAndDecodeTokenAt(t, response.RefreshToken, publicKeyBytes, now)
	assert.Equal(t, user.Subject, refreshClaims["sub"])
	assert.Equal(t, settings.Issuer, refreshClaims["aud"])
	assert.Equal(t, settings.Issuer, refreshClaims["iss"])
	assert.Equal(t, "Offline", refreshClaims["typ"])
	assert.Equal(t, "openid profile offline_access", refreshClaims["scope"]) // Original scope preserved
	assertTimeClaimEqual(t, refreshClaims, "iat", now, "iat should be now")
	assertTimeClaimEqual(t, refreshClaims, "nbf", now, "nbf should be now")
	assertTimeClaimEqual(t, refreshClaims, "exp", now.Add(7200*time.Second), "exp should be 7200 seconds from now")
	assertTimeClaimEqual(t, refreshClaims, "offline_access_max_lifetime", now.Add(172800*time.Second), "offline_access_max_lifetime should be 172800 seconds from now")
	_, err = uuidtest.Parse(refreshClaims["jti"].(string))
	require.NoError(t, err, "Refresh token jti should be a valid UUID")

	// validate Refresh token passed to CreateRefreshToken --------------------------------------------
	// RFC 6749 Section 6: New refresh token scope MUST be identical to original refresh token's scope

	assert.NotNil(t, capturedRefreshToken)
	assert.True(t, capturedRefreshToken.CodeID.Valid)
	assert.Equal(t, code.ID, capturedRefreshToken.CodeID.Int64)
	assert.NotEmpty(t, capturedRefreshToken.RefreshTokenJTI)
	assert.Equal(t, refreshToken.FirstRefreshTokenJTI, capturedRefreshToken.FirstRefreshTokenJTI)
	assert.Equal(t, refreshToken.RefreshTokenJTI, capturedRefreshToken.PreviousRefreshTokenJTI)
	assert.Equal(t, "Offline", capturedRefreshToken.RefreshTokenType)
	// The CHILD token inherits the parent's generation, not the code's. Same reason as the
	// access-token assertion above: this is the seam the helper tables cannot reach.
	assert.EqualValues(t, 7, capturedRefreshToken.AuthStateGeneration)
	assert.Equal(t, "openid profile offline_access", capturedRefreshToken.Scope) // Original scope preserved
	assert.Empty(t, capturedRefreshToken.SessionIdentifier)
	assert.False(t, capturedRefreshToken.Revoked)
	assert.True(t, capturedRefreshToken.IssuedAt.Valid)
	assert.True(t, now.Equal(capturedRefreshToken.IssuedAt.Time))
	assert.True(t, capturedRefreshToken.ExpiresAt.Valid)
	assert.True(t, now.Truncate(time.Second).Add(7200*time.Second).Equal(capturedRefreshToken.ExpiresAt.Time))
	assert.True(t, capturedRefreshToken.MaxLifetime.Valid)
	assert.True(t, now.Truncate(time.Second).Add(172800*time.Second).Equal(capturedRefreshToken.MaxLifetime.Time))

	mockDB.AssertExpectations(t)
}

// TestMintROPCRefreshTokens tests ROPC refresh token flow
func TestMintROPCRefreshTokens(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)

	privateKeyBytes := getTestPrivateKey(t)
	publicKeyBytes := getTestPublicKey(t)

	settings := &record.Settings{
		Issuer:                                  "https://test-issuer.com",
		TokenExpirationInSeconds:                600,
		RefreshTokenOfflineIdleTimeoutInSeconds: 3600,
		RefreshTokenOfflineMaxLifetimeInSeconds: 86400,
	}

	ctx := context.Background()
	now := fixedIssuanceNow
	pinIssuerClock(tokenIssuer, now)
	authenticatedAt := now.Add(-72 * time.Hour).Truncate(time.Second)
	userSubject := fake.UUID()

	user := &record.User{
		ID:        1,
		Subject:   userSubject,
		Email:     "ropc@example.com",
		UpdatedAt: sql.NullTime{Time: now, Valid: true},
	}

	client := &record.Client{
		ID:               1,
		ClientIdentifier: "ropc-client",
	}

	refreshToken := &record.RefreshToken{
		ID:                   1,
		RefreshTokenJTI:      "original-jti",
		FirstRefreshTokenJTI: "first-jti",
		UserID:               sql.NullInt64{Int64: user.ID, Valid: true},
		ClientID:             sql.NullInt64{Int64: client.ID, Valid: true},
		Scope:                "openid email resource:read",
		RefreshTokenType:     "Offline",
		MaxLifetime:          sql.NullTime{Time: now.Add(86400 * time.Second), Valid: true},
		// Deliberately conflicting with the user below, who is set to 9. The ROPC refresh
		// path RELOADS the user, so reading that reloaded user would stamp a grant
		// authenticated at 7 with 9 and launder it forward. This is the public entry point
		// proving the wrapper forwards the parent (#106 decision 13); the helper table
		// passes even if it stops.
		AuthStateGeneration: 7,
		// Three days before this refresh, when the family's password grant checked the password.
		// Every token the refresh issues has to report that, not the refresh (#125).
		AuthenticatedAt: sql.NullTime{Time: authenticatedAt, Valid: true},
		User:            *user,
		Client:          *client,
	}
	refreshToken.User.AuthStateGeneration = 9

	// Set up mocks
	mockDB.On("RefreshTokenLoadUser", mock.Anything, mock.Anything, refreshToken).Return(nil)
	mockDB.On("RefreshTokenLoadClient", mock.Anything, mock.Anything, refreshToken).Return(nil)
	mockDB.On("GetCurrentSigningKey", mock.Anything, mock.Anything).Return(&record.KeyPair{
		KeyIdentifier: "test-key-id",
		PrivateKeyPEM: encryptPEM(t, privateKeyBytes),
	}, nil)
	var capturedChild *record.RefreshToken
	mockDB.On("CreateRefreshToken", mock.Anything, mock.Anything, mock.AnythingOfType("*record.RefreshToken")).
		Run(func(args mock.Arguments) {
			capturedChild = args.Get(2).(*record.RefreshToken)
		}).
		Return(nil)
	mockDB.On("UserHasProfilePicture", mock.Anything, mock.Anything, mock.Anything).Return(false, nil).Maybe()

	response, err := tokenIssuer.mintROPCRefreshTokens(ctx, nil, settings, refreshToken, "openid email resource:read", "")

	require.NoError(t, err)
	assert.NotNil(t, response)
	assert.NotEmpty(t, response.AccessToken)
	assert.NotEmpty(t, response.IDToken)
	assert.NotEmpty(t, response.RefreshToken)
	assert.Equal(t, "Bearer", response.TokenType)

	// Verify access token claims
	accessClaims := verifyAndDecodeTokenAt(t, response.AccessToken, publicKeyBytes, now)
	assert.Equal(t, userSubject, accessClaims["sub"])
	// Level 1, the advertised meaning of password-only, not the unadvertised urn:goiabada:pwd (#433).
	assert.Equal(t, "urn:goiabada:level1", accessClaims["acr"])
	assert.ElementsMatch(t, []string{"pwd"}, accessClaims["amr"])
	// From the parent (7), not the reloaded user (9).
	assert.EqualValues(t, 7, accessClaims["auth_state_generation"])
	// The password grant's instant, which RFC 9068 section 2.2.1 holds fixed across refreshes,
	// while iat is this refresh.
	assert.EqualValues(t, authenticatedAt.Unix(), accessClaims["auth_time"])
	assert.EqualValues(t, now.Unix(), accessClaims["iat"], "iat is the refresh")
	// ROPC is sessionless, so no sid on either token.
	assert.NotContains(t, accessClaims, "sid")

	// Verify id token claims
	idClaims := verifyAndDecodeTokenAt(t, response.IDToken, publicKeyBytes, now)
	assert.Equal(t, userSubject, idClaims["sub"])
	assert.Equal(t, "ropc-client", idClaims["aud"])
	assert.Equal(t, "urn:goiabada:level1", idClaims["acr"])
	assert.ElementsMatch(t, []string{"pwd"}, idClaims["amr"])
	assert.NotContains(t, idClaims, "sid", "a ROPC ID token must never carry a session identifier")
	// OpenID Connect Core 1.0 section 12.2: "the time of the original authentication - not the
	// time that the new ID token is issued".
	assert.EqualValues(t, authenticatedAt.Unix(), idClaims["auth_time"])
	assert.EqualValues(t, now.Unix(), idClaims["iat"], "iat is the refresh")

	// The CHILD refresh token must inherit the parent's generation too. Without this, a
	// regression that forwards the parent to generateROPCAccessToken but not to
	// generateRefreshTokenForROPC would pass: the access token would read 7 while the new
	// refresh token silently took the reloaded user's 9 and laundered the grant forward on
	// the NEXT refresh. Mirrors the auth-code offline test, which captures its child for the
	// same reason.
	require.NotNil(t, capturedChild, "CreateRefreshToken was never called")
	assert.EqualValues(t, 7, capturedChild.AuthStateGeneration,
		"the child refresh token must inherit the parent's generation, not the reloaded user's")
	// And the parent's instant, or the NEXT refresh would report this one (#125).
	assert.Equal(t, sql.NullTime{Time: authenticatedAt, Valid: true}, capturedChild.AuthenticatedAt,
		"the child refresh token must inherit the parent's authentication instant")

	mockDB.AssertExpectations(t)
}

// TestMintROPCRefreshTokens_ScopeDowngrade tests requesting fewer scopes on refresh
func TestMintROPCRefreshTokens_ScopeDowngrade(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)

	privateKeyBytes := getTestPrivateKey(t)
	publicKeyBytes := getTestPublicKey(t)

	settings := &record.Settings{
		Issuer:                                  "https://test-issuer.com",
		TokenExpirationInSeconds:                600,
		RefreshTokenOfflineIdleTimeoutInSeconds: 3600,
		RefreshTokenOfflineMaxLifetimeInSeconds: 86400,
	}

	ctx := context.Background()
	now := time.Now().UTC()
	userSubject := fake.UUID()

	user := &record.User{
		ID:        1,
		Subject:   userSubject,
		Email:     "ropc@example.com",
		UpdatedAt: sql.NullTime{Time: now, Valid: true},
	}

	client := &record.Client{
		ID:               1,
		ClientIdentifier: "ropc-client",
	}

	refreshToken := &record.RefreshToken{
		ID:                   1,
		RefreshTokenJTI:      "original-jti",
		FirstRefreshTokenJTI: "first-jti",
		UserID:               sql.NullInt64{Int64: user.ID, Valid: true},
		ClientID:             sql.NullInt64{Int64: client.ID, Valid: true},
		AuthenticatedAt:      sql.NullTime{Time: now.Add(-time.Hour), Valid: true},
		Scope:                "openid email profile resource:read resource:write",
		RefreshTokenType:     "Offline",
		MaxLifetime:          sql.NullTime{Time: now.Add(86400 * time.Second), Valid: true},
		User:                 *user,
		Client:               *client,
	}

	mockDB.On("RefreshTokenLoadUser", mock.Anything, mock.Anything, refreshToken).Return(nil)
	mockDB.On("RefreshTokenLoadClient", mock.Anything, mock.Anything, refreshToken).Return(nil)
	mockDB.On("GetCurrentSigningKey", mock.Anything, mock.Anything).Return(&record.KeyPair{
		KeyIdentifier: "test-key-id",
		PrivateKeyPEM: encryptPEM(t, privateKeyBytes),
	}, nil)
	mockDB.On("CreateRefreshToken", mock.Anything, mock.Anything, mock.AnythingOfType("*record.RefreshToken")).Return(nil)
	mockDB.On("UserHasProfilePicture", mock.Anything, mock.Anything, mock.Anything).Return(false, nil).Maybe()

	// Request only a subset of the original scopes
	response, err := tokenIssuer.mintROPCRefreshTokens(ctx, nil, settings, refreshToken, "resource:read", "")

	require.NoError(t, err)
	assert.NotNil(t, response)

	// Verify scope was downgraded
	accessClaims := verifyAndDecodeToken(t, response.AccessToken, publicKeyBytes)
	assert.Equal(t, "resource:read", accessClaims["scope"])

	// Should not have id_token since openid scope not requested
	assert.Empty(t, response.IDToken)

	mockDB.AssertExpectations(t)
}
