package issuance

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/userclaims"
	"github.com/leodip/goiabada/core/personname"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// ============================================================================
// Tests for IncludeOpenIDConnectClaimsInIDToken Setting
// ============================================================================

func TestGenerateIDToken_IncludeOpenIDConnectClaimsInIDToken_GlobalEnabled(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)

	settings := &record.Settings{
		Issuer:                              "https://test-issuer.com",
		TokenExpirationInSeconds:            600,
		IncludeOpenIDConnectClaimsInIDToken: true, // Global setting enabled
	}

	now := time.Now().UTC()
	sub := fake.UUID()
	sessionIdentifier := "test-session-123"

	privateKeyBytes := getTestPrivateKey(t)
	publicKeyBytes := getTestPublicKey(t)

	privKey, err := jwt.ParseRSAPrivateKeyFromPEM(privateKeyBytes)
	require.NoError(t, err)

	input := &tokenGenerationInput{
		User: &record.User{
			Subject:                       sub,
			Email:                         "test@example.com",
			EmailVerified:                 true,
			Username:                      "testuser",
			GivenName:                     "Test",
			MiddleName:                    "Middle",
			FamilyName:                    "User",
			Nickname:                      "Testy",
			Website:                       "https://test.com",
			Gender:                        "male",
			BirthDate:                     sql.NullTime{Time: time.Date(1990, 1, 1, 0, 0, 0, 0, time.UTC), Valid: true},
			ZoneInfo:                      "Europe/London",
			Locale:                        "en-GB",
			PhoneNumberCountryUniqueID:    "PRT_0",
			PhoneNumberCountryCallingCode: "+351",
			PhoneNumber:                   "912 345 678",
			PhoneNumberVerified:           true,
			AddressLine1:                  "123 Test St",
			AddressLine2:                  "Apt 1",
			AddressLocality:               "Test City",
			AddressRegion:                 "Test Region",
			AddressPostalCode:             "12345",
			AddressCountry:                "Test Country",
			UpdatedAt:                     sql.NullTime{Time: now.Add(-1 * time.Minute), Valid: true},
		},
		Client: &record.Client{
			ClientIdentifier: "test-client",
			// IncludeOpenIDConnectClaimsInIDToken is "default", so uses global setting
			IncludeOpenIDConnectClaimsInIDToken: record.ThreeStateSettingDefault.String(),
		},
		Scope:             "openid profile email address phone",
		Nonce:             "test-nonce",
		ACRLevel:          "urn:goiabada:pwd",
		AuthMethods:       []string{"pwd"},
		SessionIdentifier: sessionIdentifier,
		AuthenticatedAt:   now.Add(-5 * time.Minute),
		AccessToken:       "",
	}

	mockDB.On("UserHasProfilePicture", mock.Anything, mock.AnythingOfType("*sql.Tx"), mock.AnythingOfType("int64")).Return(false, nil)

	idToken, err := tokenIssuer.generateIDTokenCore(context.Background(), nil, settings, input, now, privKey, "test-key-id")
	require.NoError(t, err)
	assert.NotEmpty(t, idToken)

	// Verify OIDC claims ARE included
	claims := verifyAndDecodeToken(t, idToken, publicKeyBytes)

	// Standard claims
	assert.Equal(t, settings.Issuer, claims["iss"])
	assert.Equal(t, sub, claims["sub"])
	assert.Equal(t, input.Client.ClientIdentifier, claims["aud"])
	assert.Equal(t, input.Nonce, claims["nonce"])

	// OIDC profile scope claims
	assert.Equal(t, personname.FullName(input.User.GivenName, input.User.MiddleName, input.User.FamilyName), claims["name"])
	assert.Equal(t, input.User.GivenName, claims["given_name"])
	assert.Equal(t, input.User.MiddleName, claims["middle_name"])
	assert.Equal(t, input.User.FamilyName, claims["family_name"])
	assert.Equal(t, input.User.Nickname, claims["nickname"])
	assert.Equal(t, input.User.Username, claims["preferred_username"])
	assert.Equal(t, "http://localhost:9091/account/profile", claims["profile"])
	assert.Equal(t, input.User.Website, claims["website"])
	assert.Equal(t, input.User.Gender, claims["gender"])
	assert.Equal(t, "1990-01-01", claims["birthdate"])
	assert.Equal(t, input.User.ZoneInfo, claims["zoneinfo"])
	assert.Equal(t, input.User.Locale, claims["locale"])

	// OIDC email scope claims
	assert.Equal(t, input.User.Email, claims["email"])
	assert.Equal(t, input.User.EmailVerified, claims["email_verified"])

	// OIDC phone scope claims
	assert.Equal(t, "+351912345678", claims["phone_number"])
	assert.Equal(t, input.User.PhoneNumberVerified, claims["phone_number_verified"])

	// OIDC address scope claims
	address, ok := claims["address"].(map[string]interface{})
	assert.True(t, ok)
	assert.Equal(t, input.User.AddressLine1+"\r\n"+input.User.AddressLine2, address["street_address"])
	assert.Equal(t, input.User.AddressLocality, address["locality"])
	assert.Equal(t, input.User.AddressRegion, address["region"])
	assert.Equal(t, input.User.AddressPostalCode, address["postal_code"])
	assert.Equal(t, input.User.AddressCountry, address["country"])
}

func TestGenerateIDToken_IncludeOpenIDConnectClaimsInIDToken_GlobalDisabled(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)

	settings := &record.Settings{
		Issuer:                              "https://test-issuer.com",
		TokenExpirationInSeconds:            600,
		IncludeOpenIDConnectClaimsInIDToken: false, // Global setting disabled
	}

	now := time.Now().UTC()
	sub := fake.UUID()
	sessionIdentifier := "test-session-456"

	privateKeyBytes := getTestPrivateKey(t)
	publicKeyBytes := getTestPublicKey(t)

	privKey, err := jwt.ParseRSAPrivateKeyFromPEM(privateKeyBytes)
	require.NoError(t, err)

	input := &tokenGenerationInput{
		User: &record.User{
			Subject:                       sub,
			Email:                         "test@example.com",
			EmailVerified:                 true,
			Username:                      "testuser",
			GivenName:                     "Test",
			FamilyName:                    "User",
			PhoneNumberCountryUniqueID:    "PRT_0",
			PhoneNumberCountryCallingCode: "+351",
			PhoneNumber:                   "912 345 678",
			PhoneNumberVerified:           true,
			AddressLine1:                  "123 Test St",
			UpdatedAt:                     sql.NullTime{Time: now.Add(-1 * time.Minute), Valid: true},
		},
		Client: &record.Client{
			ClientIdentifier: "test-client",
			// IncludeOpenIDConnectClaimsInIDToken is "default", so uses global setting
			IncludeOpenIDConnectClaimsInIDToken: record.ThreeStateSettingDefault.String(),
		},
		Scope:             "openid profile email address phone",
		Nonce:             "test-nonce",
		ACRLevel:          "urn:goiabada:pwd",
		AuthMethods:       []string{"pwd"},
		SessionIdentifier: sessionIdentifier,
		AuthenticatedAt:   now.Add(-5 * time.Minute),
		AccessToken:       "",
	}

	// NOTE: No UserHasProfilePicture mock needed when setting is disabled
	// because the code doesn't check for pictures when OIDC claims aren't included

	idToken, err := tokenIssuer.generateIDTokenCore(context.Background(), nil, settings, input, now, privKey, "test-key-id")
	require.NoError(t, err)
	assert.NotEmpty(t, idToken)

	// Verify OIDC claims ARE NOT included
	claims := verifyAndDecodeToken(t, idToken, publicKeyBytes)

	// Standard claims should still be present
	assert.Equal(t, settings.Issuer, claims["iss"])
	assert.Equal(t, sub, claims["sub"])
	assert.Equal(t, input.Client.ClientIdentifier, claims["aud"])
	assert.Equal(t, input.Nonce, claims["nonce"])

	// OIDC scope claims should NOT be present
	assert.NotContains(t, claims, "name")
	assert.NotContains(t, claims, "given_name")
	assert.NotContains(t, claims, "family_name")
	assert.NotContains(t, claims, "nickname")
	assert.NotContains(t, claims, "preferred_username")
	assert.NotContains(t, claims, "profile")
	assert.NotContains(t, claims, "website")
	assert.NotContains(t, claims, "gender")
	assert.NotContains(t, claims, "birthdate")
	assert.NotContains(t, claims, "zoneinfo")
	assert.NotContains(t, claims, "locale")
	assert.NotContains(t, claims, "middle_name")
	assert.NotContains(t, claims, "email")
	assert.NotContains(t, claims, "email_verified")
	assert.NotContains(t, claims, "phone_number")
	assert.NotContains(t, claims, "phone_number_verified")
	assert.NotContains(t, claims, "address")
	assert.NotContains(t, claims, "updated_at")
	assert.NotContains(t, claims, "picture")
}

func TestGenerateIDToken_IncludeOpenIDConnectClaimsInIDToken_ClientOverrideOn(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)

	settings := &record.Settings{
		Issuer:                              "https://test-issuer.com",
		TokenExpirationInSeconds:            600,
		IncludeOpenIDConnectClaimsInIDToken: false, // Global setting disabled
	}

	now := time.Now().UTC()
	sub := fake.UUID()
	sessionIdentifier := "test-session-789"

	privateKeyBytes := getTestPrivateKey(t)
	publicKeyBytes := getTestPublicKey(t)

	privKey, err := jwt.ParseRSAPrivateKeyFromPEM(privateKeyBytes)
	require.NoError(t, err)

	input := &tokenGenerationInput{
		User: &record.User{
			Subject:       sub,
			Email:         "test@example.com",
			EmailVerified: true,
			GivenName:     "Test",
			FamilyName:    "User",
			UpdatedAt:     sql.NullTime{Time: now.Add(-1 * time.Minute), Valid: true},
		},
		Client: &record.Client{
			ClientIdentifier: "test-client",
			// Client override: ON (should include claims despite global disabled)
			IncludeOpenIDConnectClaimsInIDToken: record.ThreeStateSettingOn.String(),
		},
		Scope:             "openid profile email",
		Nonce:             "test-nonce",
		ACRLevel:          "urn:goiabada:pwd",
		AuthMethods:       []string{"pwd"},
		SessionIdentifier: sessionIdentifier,
		AuthenticatedAt:   now.Add(-5 * time.Minute),
		AccessToken:       "",
	}

	mockDB.On("UserHasProfilePicture", mock.Anything, mock.AnythingOfType("*sql.Tx"), mock.AnythingOfType("int64")).Return(false, nil)

	idToken, err := tokenIssuer.generateIDTokenCore(context.Background(), nil, settings, input, now, privKey, "test-key-id")
	require.NoError(t, err)
	assert.NotEmpty(t, idToken)

	// Verify OIDC claims ARE included (client override wins)
	claims := verifyAndDecodeToken(t, idToken, publicKeyBytes)

	assert.Equal(t, settings.Issuer, claims["iss"])
	assert.Equal(t, sub, claims["sub"])

	// OIDC profile scope claims should be present
	assert.Equal(t, input.User.GivenName, claims["given_name"])
	assert.Equal(t, input.User.FamilyName, claims["family_name"])
	assert.Equal(t, personname.FullName(input.User.GivenName, input.User.MiddleName, input.User.FamilyName), claims["name"])

	// OIDC email scope claims should be present
	assert.Equal(t, input.User.Email, claims["email"])
	assert.Equal(t, input.User.EmailVerified, claims["email_verified"])
}

func TestGenerateIDToken_IncludeOpenIDConnectClaimsInIDToken_ClientOverrideOff(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)

	settings := &record.Settings{
		Issuer:                              "https://test-issuer.com",
		TokenExpirationInSeconds:            600,
		IncludeOpenIDConnectClaimsInIDToken: true, // Global setting enabled
	}

	now := time.Now().UTC()
	sub := fake.UUID()
	sessionIdentifier := "test-session-321"

	privateKeyBytes := getTestPrivateKey(t)
	publicKeyBytes := getTestPublicKey(t)

	privKey, err := jwt.ParseRSAPrivateKeyFromPEM(privateKeyBytes)
	require.NoError(t, err)

	input := &tokenGenerationInput{
		User: &record.User{
			Subject:       sub,
			Email:         "test@example.com",
			EmailVerified: true,
			GivenName:     "Test",
			FamilyName:    "User",
			UpdatedAt:     sql.NullTime{Time: now.Add(-1 * time.Minute), Valid: true},
		},
		Client: &record.Client{
			ClientIdentifier: "test-client",
			// Client override: OFF (should NOT include claims despite global enabled)
			IncludeOpenIDConnectClaimsInIDToken: record.ThreeStateSettingOff.String(),
		},
		Scope:             "openid profile email",
		Nonce:             "test-nonce",
		ACRLevel:          "urn:goiabada:pwd",
		AuthMethods:       []string{"pwd"},
		SessionIdentifier: sessionIdentifier,
		AuthenticatedAt:   now.Add(-5 * time.Minute),
		AccessToken:       "",
	}

	// NOTE: No UserHasProfilePicture mock needed - email scope doesn't check for pictures

	idToken, err := tokenIssuer.generateIDTokenCore(context.Background(), nil, settings, input, now, privKey, "test-key-id")
	require.NoError(t, err)
	assert.NotEmpty(t, idToken)

	// Verify OIDC claims ARE NOT included (client override wins)
	claims := verifyAndDecodeToken(t, idToken, publicKeyBytes)

	assert.Equal(t, settings.Issuer, claims["iss"])
	assert.Equal(t, sub, claims["sub"])

	// OIDC scope claims should NOT be present
	assert.NotContains(t, claims, "given_name")
	assert.NotContains(t, claims, "family_name")
	assert.NotContains(t, claims, "name")
	assert.NotContains(t, claims, "email")
	assert.NotContains(t, claims, "email_verified")
}

func TestGenerateIDToken_IncludeOpenIDConnectClaimsInIDToken_GroupsAndAttributesAlwaysIncluded(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)

	settings := &record.Settings{
		Issuer:                              "https://test-issuer.com",
		TokenExpirationInSeconds:            600,
		IncludeOpenIDConnectClaimsInIDToken: false, // Disabled - but groups/attributes should still work
	}

	now := time.Now().UTC()
	sub := fake.UUID()
	sessionIdentifier := "test-session-groups"

	privateKeyBytes := getTestPrivateKey(t)
	publicKeyBytes := getTestPublicKey(t)

	privKey, err := jwt.ParseRSAPrivateKeyFromPEM(privateKeyBytes)
	require.NoError(t, err)

	input := &tokenGenerationInput{
		User: &record.User{
			Subject:   sub,
			UpdatedAt: sql.NullTime{Time: now.Add(-1 * time.Minute), Valid: true},
			Groups: []record.Group{
				{GroupIdentifier: "group1", IncludeInIDToken: true},
				{GroupIdentifier: "group2", IncludeInIDToken: true},
				{GroupIdentifier: "group3", IncludeInIDToken: false},
			},
			Attributes: []record.UserAttribute{
				{Key: "attr1", Value: "value1", IncludeInIDToken: true},
				{Key: "attr2", Value: "value2", IncludeInIDToken: true},
				{Key: "attr3", Value: "value3", IncludeInIDToken: false},
			},
		},
		Client: &record.Client{
			ID:                                      7,
			ClientIdentifier:                        "test-client",
			IncludeOpenIDConnectClaimsInIDToken:     record.ThreeStateSettingDefault.String(),
			IncludeOpenIDConnectClaimsInAccessToken: record.ThreeStateSettingOff.String(),
		},
		Roles: []userclaims.Role{
			{
				Role: record.Role{
					ID:                   1,
					RoleIdentifier:       "blog-editor",
					IncludeInIDToken:     true,
					IncludeInAccessToken: true,
					VisibleToAllClients:  true,
				},
			},
			{
				Role: record.Role{
					ID:                   2,
					RoleIdentifier:       "payroll-approver",
					IncludeInIDToken:     true,
					IncludeInAccessToken: true,
					VisibleToAllClients:  false,
				},
				VisibleClientIDs: []int64{7},
			},
			{
				Role: record.Role{
					ID:                   3,
					RoleIdentifier:       "hidden-role",
					IncludeInIDToken:     false,
					IncludeInAccessToken: false,
					VisibleToAllClients:  true,
				},
			},
		},
		Scope:             "openid profile email groups attributes roles",
		Nonce:             "test-nonce",
		ACRLevel:          "urn:goiabada:pwd",
		AuthMethods:       []string{"pwd"},
		SessionIdentifier: sessionIdentifier,
		AuthenticatedAt:   now.Add(-5 * time.Minute),
		AccessToken:       "",
	}

	// NOTE: No UserHasProfilePicture mock needed when setting is disabled

	idToken, err := tokenIssuer.generateIDTokenCore(context.Background(), nil, settings, input, now, privKey, "test-key-id")
	require.NoError(t, err)
	assert.NotEmpty(t, idToken)

	claims := verifyAndDecodeToken(t, idToken, publicKeyBytes)

	// OIDC scope claims should NOT be present (setting disabled)
	assert.NotContains(t, claims, "name")
	assert.NotContains(t, claims, "email")

	// But groups and attributes should ALWAYS be included (custom Goiabada scopes)
	groups, ok := claims["groups"].([]interface{})
	assert.True(t, ok, "groups claim should be present")
	assert.ElementsMatch(t, []string{"group1", "group2"}, groups)

	attributes, ok := claims["attributes"].(map[string]interface{})
	assert.True(t, ok, "attributes claim should be present")
	assert.Equal(t, "value1", attributes["attr1"])
	assert.Equal(t, "value2", attributes["attr2"])
	assert.NotContains(t, attributes, "attr3")

	roles, ok := claims["roles"].([]interface{})
	assert.True(t, ok, "roles claim should be present even when OIDC profile claims are off")
	assert.Equal(t, []interface{}{"blog-editor", "payroll-approver"}, roles)

	// Access token with OIDC claims globally and per-client off still emits roles.
	accessToken, err := tokenIssuer.generateAccessTokenCore(context.Background(), nil, settings, input, now, privKey, "test-key-id")
	require.NoError(t, err)
	accessClaims := verifyAndDecodeToken(t, accessToken, publicKeyBytes)
	assert.NotContains(t, accessClaims, "name")
	assert.NotContains(t, accessClaims, "email")
	assert.Equal(t, []interface{}{"blog-editor", "payroll-approver"}, accessClaims["roles"])
}

func TestMintAuthorizationCodeTokens_IncludeOpenIDConnectClaimsInIDToken_FullFlow(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)

	settings := &record.Settings{
		Issuer:                                  "https://test-issuer.com",
		TokenExpirationInSeconds:                600,
		UserSessionIdleTimeoutInSeconds:         1200,
		UserSessionMaxLifetimeInSeconds:         2400,
		IncludeOpenIDConnectClaimsInAccessToken: true,
		IncludeOpenIDConnectClaimsInIDToken:     false, // ID token claims disabled
		RefreshTokenOfflineIdleTimeoutInSeconds: 1800,
		RefreshTokenOfflineMaxLifetimeInSeconds: 3600,
	}

	ctx := context.Background()

	now := time.Now().UTC()
	sub := fake.UUID()
	sessionIdentifier := "test-session-full-flow"

	privateKeyBytes := getTestPrivateKey(t)
	publicKeyBytes := getTestPublicKey(t)

	code := &record.Code{
		ID:                1,
		ClientID:          1,
		UserID:            1,
		Scope:             "openid profile email",
		Nonce:             "test-nonce",
		AuthenticatedAt:   now.Add(-5 * time.Minute),
		SessionIdentifier: sessionIdentifier,
		ACRLevel:          "urn:goiabada:pwd",
		AuthMethods:       "pwd",
	}
	client := &record.Client{
		ID:                                      1,
		ClientIdentifier:                        "test-client",
		TokenExpirationInSeconds:                900,
		RefreshTokenOfflineIdleTimeoutInSeconds: 3600,
		RefreshTokenOfflineMaxLifetimeInSeconds: 7200,
		// Client uses default (which is global disabled)
		IncludeOpenIDConnectClaimsInIDToken: record.ThreeStateSettingDefault.String(),
	}
	user := &record.User{
		ID:            1,
		UpdatedAt:     sql.NullTime{Time: now.Add(-1 * time.Minute), Valid: true},
		Subject:       sub,
		Email:         "test@example.com",
		EmailVerified: true,
		Username:      "testuser",
		GivenName:     "Test",
		FamilyName:    "User",
	}

	mockDB.On("CodeLoadClient", mock.Anything, mock.Anything, code).Return(nil)
	code.Client = *client
	mockDB.On("CodeLoadUser", mock.Anything, mock.Anything, code).Return(nil)
	code.User = *user
	mockDB.On("UserHasProfilePicture", mock.Anything, mock.Anything, user.ID).Return(false, nil)
	expectCodeGrantUserRow(mockDB, code)
	mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(&record.UserSession{
		ID:           1,
		UserID:       1,
		Started:      now.Add(-30 * time.Minute),
		LastAccessed: now.Add(-5 * time.Minute),
	}, nil)
	mockDB.On("CreateRefreshToken", mock.Anything, mock.Anything, mock.AnythingOfType("*record.RefreshToken")).Return(nil)
	mockDB.On("GetCurrentSigningKey", mock.Anything, mock.Anything).Return(&record.KeyPair{
		KeyIdentifier: "test-key-id",
		PrivateKeyPEM: encryptPEM(t, privateKeyBytes),
	}, nil)

	response, err := tokenIssuer.mintAuthorizationCodeTokens(ctx, settings, code, "")

	require.NoError(t, err)
	assert.NotNil(t, response)
	assert.Equal(t, "Bearer", response.TokenType)
	assert.NotEmpty(t, response.AccessToken)
	assert.NotEmpty(t, response.IDToken)

	// Verify ID token does NOT have OIDC claims
	idClaims := verifyAndDecodeToken(t, response.IDToken, publicKeyBytes)
	assert.Equal(t, settings.Issuer, idClaims["iss"])
	assert.Equal(t, user.Subject, idClaims["sub"])
	assert.Equal(t, client.ClientIdentifier, idClaims["aud"])
	assert.Equal(t, code.Nonce, idClaims["nonce"])
	assert.Equal(t, code.ACRLevel.String(), idClaims["acr"])
	assert.ElementsMatch(t, strings.Fields(code.AuthMethods), idClaims["amr"])

	// OIDC scope claims should NOT be in ID token
	assert.NotContains(t, idClaims, "email")
	assert.NotContains(t, idClaims, "email_verified")
	assert.NotContains(t, idClaims, "given_name")
	assert.NotContains(t, idClaims, "family_name")
	assert.NotContains(t, idClaims, "name")

	// But access token SHOULD have them (IncludeOpenIDConnectClaimsInAccessToken is true)
	accessClaims := verifyAndDecodeToken(t, response.AccessToken, publicKeyBytes)
	assert.Equal(t, user.Email, accessClaims["email"])
	assert.Equal(t, user.EmailVerified, accessClaims["email_verified"])
	assert.Equal(t, user.GivenName, accessClaims["given_name"])
	assert.Equal(t, user.FamilyName, accessClaims["family_name"])

	mockDB.AssertExpectations(t)
}

func TestMintAuthorizationCodeTokens_IncludeOpenIDConnectClaimsInIDToken_ClientOverrideFullFlow(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)

	settings := &record.Settings{
		Issuer:                                  "https://test-issuer.com",
		TokenExpirationInSeconds:                600,
		UserSessionIdleTimeoutInSeconds:         1200,
		UserSessionMaxLifetimeInSeconds:         2400,
		IncludeOpenIDConnectClaimsInAccessToken: false,
		IncludeOpenIDConnectClaimsInIDToken:     false, // Global disabled
		RefreshTokenOfflineIdleTimeoutInSeconds: 1800,
		RefreshTokenOfflineMaxLifetimeInSeconds: 3600,
	}

	ctx := context.Background()

	now := time.Now().UTC()
	sub := fake.UUID()
	sessionIdentifier := "test-session-override-flow"

	privateKeyBytes := getTestPrivateKey(t)
	publicKeyBytes := getTestPublicKey(t)

	code := &record.Code{
		ID:                2,
		ClientID:          2,
		UserID:            2,
		Scope:             "openid profile email",
		Nonce:             "test-nonce-override",
		AuthenticatedAt:   now.Add(-5 * time.Minute),
		SessionIdentifier: sessionIdentifier,
		ACRLevel:          "urn:goiabada:pwd",
		AuthMethods:       "pwd",
	}
	client := &record.Client{
		ID:                       2,
		ClientIdentifier:         "test-client-override",
		TokenExpirationInSeconds: 900,
		// Client override: ON
		IncludeOpenIDConnectClaimsInIDToken: record.ThreeStateSettingOn.String(),
	}
	user := &record.User{
		ID:            2,
		UpdatedAt:     sql.NullTime{Time: now.Add(-1 * time.Minute), Valid: true},
		Subject:       sub,
		Email:         "override@example.com",
		EmailVerified: true,
		Username:      "overrideuser",
		GivenName:     "Override",
		FamilyName:    "User",
	}

	mockDB.On("CodeLoadClient", mock.Anything, mock.Anything, code).Return(nil)
	code.Client = *client
	mockDB.On("CodeLoadUser", mock.Anything, mock.Anything, code).Return(nil)
	code.User = *user
	mockDB.On("UserHasProfilePicture", mock.Anything, mock.Anything, user.ID).Return(false, nil)
	expectCodeGrantUserRow(mockDB, code)
	mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(&record.UserSession{
		ID:           1,
		UserID:       2,
		Started:      now.Add(-30 * time.Minute),
		LastAccessed: now.Add(-5 * time.Minute),
	}, nil)
	mockDB.On("CreateRefreshToken", mock.Anything, mock.Anything, mock.AnythingOfType("*record.RefreshToken")).Return(nil)
	mockDB.On("GetCurrentSigningKey", mock.Anything, mock.Anything).Return(&record.KeyPair{
		KeyIdentifier: "test-key-id",
		PrivateKeyPEM: encryptPEM(t, privateKeyBytes),
	}, nil)

	response, err := tokenIssuer.mintAuthorizationCodeTokens(ctx, settings, code, "")

	require.NoError(t, err)
	assert.NotNil(t, response)
	assert.NotEmpty(t, response.IDToken)

	// Verify ID token DOES have OIDC claims (client override wins)
	idClaims := verifyAndDecodeToken(t, response.IDToken, publicKeyBytes)
	assert.Equal(t, user.Email, idClaims["email"])
	assert.Equal(t, user.EmailVerified, idClaims["email_verified"])
	assert.Equal(t, user.GivenName, idClaims["given_name"])
	assert.Equal(t, user.FamilyName, idClaims["family_name"])
	assert.Equal(t, personname.FullName(user.GivenName, user.MiddleName, user.FamilyName), idClaims["name"])

	// Access token should NOT have them (global setting is false, no client override for access token)
	accessClaims := verifyAndDecodeToken(t, response.AccessToken, publicKeyBytes)
	assert.NotContains(t, accessClaims, "email")
	assert.NotContains(t, accessClaims, "given_name")

	mockDB.AssertExpectations(t)
}

func TestGenerateIDToken_IncludeOpenIDConnectClaimsInIDToken_MinimalScope_NotAffected(t *testing.T) {
	// When scope is just "openid" with no profile/email/etc, setting should have no effect
	// since there are no OIDC claims to include anyway
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)

	settings := &record.Settings{
		Issuer:                              "https://test-issuer.com",
		TokenExpirationInSeconds:            600,
		IncludeOpenIDConnectClaimsInIDToken: false, // Disabled
	}

	now := time.Now().UTC()
	sub := fake.UUID()

	privateKeyBytes := getTestPrivateKey(t)
	publicKeyBytes := getTestPublicKey(t)

	privKey, err := jwt.ParseRSAPrivateKeyFromPEM(privateKeyBytes)
	require.NoError(t, err)

	input := &tokenGenerationInput{
		User: &record.User{
			Subject:   sub,
			Email:     "test@example.com",
			GivenName: "Test",
			UpdatedAt: sql.NullTime{Time: now, Valid: true},
		},
		Client: &record.Client{
			ClientIdentifier:                    "minimal-client",
			IncludeOpenIDConnectClaimsInIDToken: record.ThreeStateSettingDefault.String(),
		},
		Scope:             "openid", // Minimal scope - no profile/email scopes
		Nonce:             "test-nonce",
		ACRLevel:          "urn:goiabada:pwd",
		AuthMethods:       []string{"pwd"},
		SessionIdentifier: "session-123",
		AuthenticatedAt:   now.Add(-5 * time.Minute),
	}

	// NOTE: No UserHasProfilePicture mock needed when setting is disabled

	idToken, err := tokenIssuer.generateIDTokenCore(context.Background(), nil, settings, input, now, privKey, "test-key-id")
	require.NoError(t, err)
	assert.NotEmpty(t, idToken)

	claims := verifyAndDecodeToken(t, idToken, publicKeyBytes)

	// Standard claims present
	assert.Equal(t, settings.Issuer, claims["iss"])
	assert.Equal(t, sub, claims["sub"])

	// No OIDC scope claims (because scope doesn't include them)
	assert.NotContains(t, claims, "email")
	assert.NotContains(t, claims, "given_name")
	assert.NotContains(t, claims, "name")

	// Setting has no effect in this case - result is the same whether true or false
}

func TestGenerateIDToken_IncludeOpenIDConnectClaimsInIDToken_MinimalScope_GlobalEnabled(t *testing.T) {
	// When scope is just "openid" with no profile/email/etc, setting should have no effect
	// even when global setting is enabled
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)

	settings := &record.Settings{
		Issuer:                              "https://test-issuer.com",
		TokenExpirationInSeconds:            600,
		IncludeOpenIDConnectClaimsInIDToken: true, // Enabled
	}

	now := time.Now().UTC()
	sub := fake.UUID()

	privateKeyBytes := getTestPrivateKey(t)
	publicKeyBytes := getTestPublicKey(t)

	privKey, err := jwt.ParseRSAPrivateKeyFromPEM(privateKeyBytes)
	require.NoError(t, err)

	input := &tokenGenerationInput{
		User: &record.User{
			Subject:   sub,
			Email:     "test@example.com",
			GivenName: "Test",
			UpdatedAt: sql.NullTime{Time: now, Valid: true},
		},
		Client: &record.Client{
			ClientIdentifier:                    "minimal-enabled-client",
			IncludeOpenIDConnectClaimsInIDToken: record.ThreeStateSettingDefault.String(),
		},
		Scope:             "openid", // Minimal scope - no profile/email scopes
		Nonce:             "test-nonce",
		ACRLevel:          "urn:goiabada:pwd",
		AuthMethods:       []string{"pwd"},
		SessionIdentifier: "session-456",
		AuthenticatedAt:   now.Add(-5 * time.Minute),
	}

	// NOTE: No UserHasProfilePicture mock needed when scope excludes profile

	idToken, err := tokenIssuer.generateIDTokenCore(context.Background(), nil, settings, input, now, privKey, "test-key-id")
	require.NoError(t, err)
	assert.NotEmpty(t, idToken)

	claims := verifyAndDecodeToken(t, idToken, publicKeyBytes)

	// Standard claims present
	assert.Equal(t, settings.Issuer, claims["iss"])
	assert.Equal(t, sub, claims["sub"])

	// No OIDC scope claims (because scope doesn't include them)
	assert.NotContains(t, claims, "email")
	assert.NotContains(t, claims, "given_name")
	assert.NotContains(t, claims, "name")
}

func TestGenerateIDToken_IncludeOpenIDConnectClaimsInIDToken_PartialScope_EmailOnly(t *testing.T) {
	// Test with only email scope (not profile, address, phone)
	// Should only include email claims, not other OIDC claims
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)

	settings := &record.Settings{
		Issuer:                              "https://test-issuer.com",
		TokenExpirationInSeconds:            600,
		IncludeOpenIDConnectClaimsInIDToken: true, // Enabled
	}

	now := time.Now().UTC()
	sub := fake.UUID()

	privateKeyBytes := getTestPrivateKey(t)
	publicKeyBytes := getTestPublicKey(t)

	privKey, err := jwt.ParseRSAPrivateKeyFromPEM(privateKeyBytes)
	require.NoError(t, err)

	input := &tokenGenerationInput{
		User: &record.User{
			Subject:                       sub,
			Email:                         "test@example.com",
			EmailVerified:                 true,
			GivenName:                     "Test",
			FamilyName:                    "User",
			PhoneNumberCountryUniqueID:    "PRT_0",
			PhoneNumberCountryCallingCode: "+351",
			PhoneNumber:                   "912 345 678",
			PhoneNumberVerified:           true,
			AddressLine1:                  "123 Test St",
			UpdatedAt:                     sql.NullTime{Time: now.Add(-1 * time.Minute), Valid: true},
		},
		Client: &record.Client{
			ClientIdentifier:                    "email-only-client",
			IncludeOpenIDConnectClaimsInIDToken: record.ThreeStateSettingDefault.String(),
		},
		Scope:             "openid email", // Only email scope, NOT profile/address/phone
		Nonce:             "test-nonce",
		ACRLevel:          "urn:goiabada:pwd",
		AuthMethods:       []string{"pwd"},
		SessionIdentifier: "session-email-only",
		AuthenticatedAt:   now.Add(-5 * time.Minute),
		AccessToken:       "",
	}

	// NOTE: No UserHasProfilePicture mock needed - email scope doesn't check for pictures

	idToken, err := tokenIssuer.generateIDTokenCore(context.Background(), nil, settings, input, now, privKey, "test-key-id")
	require.NoError(t, err)
	assert.NotEmpty(t, idToken)

	claims := verifyAndDecodeToken(t, idToken, publicKeyBytes)

	// Standard claims
	assert.Equal(t, settings.Issuer, claims["iss"])
	assert.Equal(t, sub, claims["sub"])

	// Email scope claims SHOULD be present
	assert.Equal(t, input.User.Email, claims["email"])
	assert.Equal(t, input.User.EmailVerified, claims["email_verified"])

	// Profile scope claims should NOT be present (scope doesn't include profile)
	assert.NotContains(t, claims, "given_name")
	assert.NotContains(t, claims, "family_name")
	assert.NotContains(t, claims, "name")
	assert.NotContains(t, claims, "preferred_username")
	assert.NotContains(t, claims, "profile")

	// Phone scope claims should NOT be present (scope doesn't include phone)
	assert.NotContains(t, claims, "phone_number")
	assert.NotContains(t, claims, "phone_number_verified")

	// Address scope claims should NOT be present (scope doesn't include address)
	assert.NotContains(t, claims, "address")
}

func TestGenerateIDToken_IncludeOpenIDConnectClaimsInIDToken_WithProfilePicture(t *testing.T) {
	// Test that picture claim is included when user has profile picture
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)

	settings := &record.Settings{
		Issuer:                              "https://test-issuer.com",
		TokenExpirationInSeconds:            600,
		IncludeOpenIDConnectClaimsInIDToken: true, // Enabled
	}

	now := time.Now().UTC()
	sub := fake.UUID()
	userID := int64(999)

	privateKeyBytes := getTestPrivateKey(t)
	publicKeyBytes := getTestPublicKey(t)

	privKey, err := jwt.ParseRSAPrivateKeyFromPEM(privateKeyBytes)
	require.NoError(t, err)

	input := &tokenGenerationInput{
		User: &record.User{
			ID:            userID,
			Subject:       sub,
			Email:         "picture@example.com",
			EmailVerified: true,
			GivenName:     "Picture",
			FamilyName:    "User",
			UpdatedAt:     sql.NullTime{Time: now.Add(-1 * time.Minute), Valid: true},
		},
		Client: &record.Client{
			ClientIdentifier:                    "picture-client",
			IncludeOpenIDConnectClaimsInIDToken: record.ThreeStateSettingDefault.String(),
		},
		Scope:             "openid profile email",
		Nonce:             "test-nonce",
		ACRLevel:          "urn:goiabada:pwd",
		AuthMethods:       []string{"pwd"},
		SessionIdentifier: "session-picture",
		AuthenticatedAt:   now.Add(-5 * time.Minute),
		AccessToken:       "",
	}

	// Mock: User HAS a profile picture
	mockDB.On("UserHasProfilePicture", mock.Anything, mock.AnythingOfType("*sql.Tx"), userID).Return(true, nil)

	idToken, err := tokenIssuer.generateIDTokenCore(context.Background(), nil, settings, input, now, privKey, "test-key-id")
	require.NoError(t, err)
	assert.NotEmpty(t, idToken)

	claims := verifyAndDecodeToken(t, idToken, publicKeyBytes)

	// Standard claims
	assert.Equal(t, settings.Issuer, claims["iss"])
	assert.Equal(t, sub, claims["sub"])

	// Profile claims should be present
	assert.Equal(t, input.User.GivenName, claims["given_name"])
	assert.Equal(t, input.User.FamilyName, claims["family_name"])

	// Picture claim SHOULD be present (user has profile picture)
	// URL format: {baseURL}/userinfo/picture/{userSubject}
	expectedPictureURL := fmt.Sprintf("http://localhost:8081/userinfo/picture/%s", sub)
	assert.Equal(t, expectedPictureURL, claims["picture"])
}

func TestGenerateIDToken_IncludeOpenIDConnectClaimsInIDToken_EmptyUserFields(t *testing.T) {
	// Test with user having empty/null optional fields
	// Should only include non-empty claims
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)

	settings := &record.Settings{
		Issuer:                              "https://test-issuer.com",
		TokenExpirationInSeconds:            600,
		IncludeOpenIDConnectClaimsInIDToken: true, // Enabled
	}

	now := time.Now().UTC()
	sub := fake.UUID()

	privateKeyBytes := getTestPrivateKey(t)
	publicKeyBytes := getTestPublicKey(t)

	privKey, err := jwt.ParseRSAPrivateKeyFromPEM(privateKeyBytes)
	require.NoError(t, err)

	input := &tokenGenerationInput{
		User: &record.User{
			Subject:       sub,
			Email:         "minimal@example.com",
			EmailVerified: true,
			GivenName:     "Minimal",
			// FamilyName: empty
			// MiddleName: empty
			// Nickname: empty
			// Website: empty
			// Gender: empty
			// BirthDate: null (not valid)
			// ZoneInfo: empty
			// Locale: empty
			// PhoneNumber: empty
			// AddressLine1: empty
			UpdatedAt: sql.NullTime{Time: now.Add(-1 * time.Minute), Valid: true},
		},
		Client: &record.Client{
			ClientIdentifier:                    "minimal-fields-client",
			IncludeOpenIDConnectClaimsInIDToken: record.ThreeStateSettingDefault.String(),
		},
		Scope:             "openid profile email address phone",
		Nonce:             "test-nonce",
		ACRLevel:          "urn:goiabada:pwd",
		AuthMethods:       []string{"pwd"},
		SessionIdentifier: "session-minimal",
		AuthenticatedAt:   now.Add(-5 * time.Minute),
		AccessToken:       "",
	}

	mockDB.On("UserHasProfilePicture", mock.Anything, mock.AnythingOfType("*sql.Tx"), mock.AnythingOfType("int64")).Return(false, nil)

	idToken, err := tokenIssuer.generateIDTokenCore(context.Background(), nil, settings, input, now, privKey, "test-key-id")
	require.NoError(t, err)
	assert.NotEmpty(t, idToken)

	claims := verifyAndDecodeToken(t, idToken, publicKeyBytes)

	// Standard claims
	assert.Equal(t, settings.Issuer, claims["iss"])
	assert.Equal(t, sub, claims["sub"])

	// Email claims SHOULD be present (non-empty)
	assert.Equal(t, input.User.Email, claims["email"])
	assert.Equal(t, input.User.EmailVerified, claims["email_verified"])

	// GivenName SHOULD be present (non-empty)
	assert.Equal(t, input.User.GivenName, claims["given_name"])

	// Name SHOULD be present (derived from GivenName)
	assert.Equal(t, "Minimal", claims["name"])

	// Empty/null fields should NOT be present
	assert.NotContains(t, claims, "family_name")
	assert.NotContains(t, claims, "middle_name")
	assert.NotContains(t, claims, "nickname")
	assert.NotContains(t, claims, "website")
	assert.NotContains(t, claims, "gender")
	assert.NotContains(t, claims, "birthdate")
	assert.NotContains(t, claims, "zoneinfo")
	assert.NotContains(t, claims, "locale")
	assert.NotContains(t, claims, "phone_number")
	// NOTE: phone_number_verified IS included (always present when phone scope exists, defaults to false)
	assert.Equal(t, false, claims["phone_number_verified"])
	assert.NotContains(t, claims, "address")

	// Updated_at SHOULD be present (has valid timestamp)
	assert.Contains(t, claims, "updated_at")
}
