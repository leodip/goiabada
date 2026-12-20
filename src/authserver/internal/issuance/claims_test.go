package issuance

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/authserver/internal/userclaims"
	"github.com/leodip/goiabada/authserver/internal/uuid/uuidtest"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/personname"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestGenerateAccessToken(t *testing.T) {
	now := fixedIssuanceNow
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", testDataCipher, nil)

	settings := &record.Settings{
		Issuer:                                  "https://test-issuer.com",
		TokenExpirationInSeconds:                600,
		IncludeOpenIDConnectClaimsInAccessToken: true,
		AccountHubEnabled:                       true,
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
		IncludeOpenIDConnectClaimsInAccessToken: "on",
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

	code.Client = *client
	code.User = *user

	mockDB.On("UserHasProfilePicture", mock.Anything, mock.Anything, user.ID).Return(false, nil)

	accessToken, err := tokenIssuer.generateAccessToken(context.Background(), nil, settings, code, nil, code.Scope, now, privKey, "test-key-id", nil, "", "")
	require.NoError(t, err)
	assert.NotEmpty(t, accessToken)

	claims := verifyAndDecodeTokenAt(t, accessToken, publicKeyBytes, now)

	assert.Equal(t, settings.Issuer, claims["iss"])
	assert.Equal(t, user.Subject, claims["sub"])
	assert.Equal(t, builtin.AuthServerResourceIdentifier, claims["aud"])
	assert.NotContains(t, claims, "nonce", "no access token carries the sign-in's nonce")
	assert.Equal(t, code.ACRLevel.String(), claims["acr"])
	assert.ElementsMatch(t, strings.Fields(code.AuthMethods), claims["amr"])
	assert.Equal(t, sessionIdentifier, claims["sid"])
	assert.Equal(t, "Bearer", claims["typ"])

	assertTimeClaimEqual(t, claims, "iat", now, "iat should be now")
	assertTimeClaimEqual(t, claims, "nbf", now, "nbf should be now")
	assertTimeClaimEqual(t, claims, "exp", now.Add(900*time.Second), "exp should be 900 seconds from now")
	assertTimeClaimEqual(t, claims, "auth_time", now.Add(-300*time.Second), "auth_time should be 300 seconds ago")

	_, err = uuidtest.Parse(claims["jti"].(string))
	require.NoError(t, err)

	assert.Equal(t, personname.FullName(user.GivenName, user.MiddleName, user.FamilyName), claims["name"])
	assert.Equal(t, user.GivenName, claims["given_name"])
	assert.Equal(t, user.FamilyName, claims["family_name"])
	assert.Equal(t, user.Username, claims["preferred_username"])
	assert.Equal(t, "http://localhost:8081/account/profile", claims["profile"])
	assert.Equal(t, user.Email, claims["email"])
	assert.Equal(t, user.EmailVerified, claims["email_verified"])
	assert.Equal(t, "openid profile email", claims["scope"])

	assertTimeClaimEqual(t, claims, "updated_at", now.Add(-1*time.Hour), "updated_at should be 1 hour ago")
}

func TestGenerateAccessToken_CustomScope(t *testing.T) {
	now := fixedIssuanceNow
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", testDataCipher, nil)

	settings := &record.Settings{
		Issuer:                                  "https://test-issuer.com",
		TokenExpirationInSeconds:                600,
		IncludeOpenIDConnectClaimsInAccessToken: false,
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
		Scope:             "resource1:read resource2:write",
		Nonce:             "custom-nonce",
		AuthenticatedAt:   now.Add(-10 * time.Minute),
		SessionIdentifier: sessionIdentifier,
		ACRLevel:          "urn:goiabada:pwd:otp_mandatory",
		AuthMethods:       "pwd otp",
	}
	client := &record.Client{
		ID:               2,
		ClientIdentifier: "custom-client",
	}
	user := &record.User{
		ID:      2,
		Subject: sub,
	}

	code.Client = *client
	code.User = *user

	accessToken, err := tokenIssuer.generateAccessToken(context.Background(), nil, settings, code, nil, code.Scope, now, privKey, "test-key-id", nil, "", "")
	require.NoError(t, err)
	assert.NotEmpty(t, accessToken)

	claims := verifyAndDecodeTokenAt(t, accessToken, publicKeyBytes, now)

	assert.Equal(t, settings.Issuer, claims["iss"])
	assert.Equal(t, user.Subject, claims["sub"])
	assert.Equal(t, []interface{}{"resource1", "resource2"}, claims["aud"])
	assert.NotContains(t, claims, "nonce", "no access token carries the sign-in's nonce")
	assert.Equal(t, code.ACRLevel.String(), claims["acr"])
	assert.ElementsMatch(t, strings.Fields(code.AuthMethods), claims["amr"])
	assert.Equal(t, sessionIdentifier, claims["sid"])
	assert.Equal(t, "Bearer", claims["typ"])

	assertTimeClaimEqual(t, claims, "iat", now, "iat should be now")
	assertTimeClaimEqual(t, claims, "nbf", now, "nbf should be now")
	assertTimeClaimEqual(t, claims, "exp", now.Add(600*time.Second), "exp should be 600 seconds from now")
	assertTimeClaimEqual(t, claims, "auth_time", now.Add(-600*time.Second), "auth_time should be 600 seconds ago")

	_, err = uuidtest.Parse(claims["jti"].(string))
	require.NoError(t, err)

	assert.Equal(t, "resource1:read resource2:write", claims["scope"])

	// Verify that no OpenID Connect claims are included
	assert.NotContains(t, claims, "name")
	assert.NotContains(t, claims, "email")
	assert.NotContains(t, claims, "profile")
}

func TestGenerateAccessToken_WithGroupsAndAttributes(t *testing.T) {
	now := fixedIssuanceNow
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", testDataCipher, nil)

	settings := &record.Settings{
		Issuer:                                  "https://test-issuer.com",
		TokenExpirationInSeconds:                600,
		IncludeOpenIDConnectClaimsInAccessToken: true,
		AccountHubEnabled:                       true,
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
		Scope:             "openid profile email groups attributes",
		Nonce:             "groups-attributes-nonce",
		AuthenticatedAt:   now.Add(-15 * time.Minute),
		SessionIdentifier: sessionIdentifier,
		ACRLevel:          "urn:goiabada:pwd",
		AuthMethods:       "pwd",
	}
	client := &record.Client{
		ID:                                      3,
		ClientIdentifier:                        "groups-attributes-client",
		TokenExpirationInSeconds:                1200,
		IncludeOpenIDConnectClaimsInAccessToken: "on",
	}
	user := &record.User{
		ID:            3,
		Subject:       sub,
		Email:         "groups.attributes@example.com",
		EmailVerified: true,
		Username:      "groupsuser",
		GivenName:     "Groups",
		FamilyName:    "User",
		UpdatedAt:     sql.NullTime{Time: now.Add(-2 * time.Hour), Valid: true},
		Groups: []record.Group{
			{GroupIdentifier: "group1", IncludeInAccessToken: true},
			{GroupIdentifier: "group2", IncludeInAccessToken: false},
			{GroupIdentifier: "group3", IncludeInAccessToken: true},
		},
		Attributes: []record.UserAttribute{
			{Key: "attr1", Value: "value1", IncludeInAccessToken: true},
			{Key: "attr2", Value: "value2", IncludeInAccessToken: false},
			{Key: "attr3", Value: "value3", IncludeInAccessToken: true},
		},
	}

	code.Client = *client
	code.User = *user

	mockDB.On("UserHasProfilePicture", mock.Anything, mock.Anything, user.ID).Return(false, nil)

	accessToken, err := tokenIssuer.generateAccessToken(context.Background(), nil, settings, code, nil, code.Scope, now, privKey, "test-key-id", nil, "", "")
	require.NoError(t, err)
	assert.NotEmpty(t, accessToken)

	claims := verifyAndDecodeTokenAt(t, accessToken, publicKeyBytes, now)

	assert.Equal(t, settings.Issuer, claims["iss"])
	assert.Equal(t, user.Subject, claims["sub"])
	assert.Equal(t, builtin.AuthServerResourceIdentifier, claims["aud"])
	assert.NotContains(t, claims, "nonce", "no access token carries the sign-in's nonce")
	assert.Equal(t, code.ACRLevel.String(), claims["acr"])
	assert.ElementsMatch(t, strings.Fields(code.AuthMethods), claims["amr"])
	assert.Equal(t, sessionIdentifier, claims["sid"])
	assert.Equal(t, "Bearer", claims["typ"])

	assertTimeClaimEqual(t, claims, "iat", now, "iat should be now")
	assertTimeClaimEqual(t, claims, "nbf", now, "nbf should be now")
	assertTimeClaimEqual(t, claims, "exp", now.Add(1200*time.Second), "exp should be 1200 seconds from now")
	assertTimeClaimEqual(t, claims, "auth_time", now.Add(-900*time.Second), "auth_time should be 900 seconds ago")

	_, err = uuidtest.Parse(claims["jti"].(string))
	require.NoError(t, err)

	assert.Equal(t, personname.FullName(user.GivenName, user.MiddleName, user.FamilyName), claims["name"])
	assert.Equal(t, user.GivenName, claims["given_name"])
	assert.Equal(t, user.FamilyName, claims["family_name"])
	assert.Equal(t, user.Username, claims["preferred_username"])
	assert.Equal(t, "http://localhost:8081/account/profile", claims["profile"])
	assert.Equal(t, user.Email, claims["email"])
	assert.Equal(t, user.EmailVerified, claims["email_verified"])

	assert.Equal(t, "openid profile email groups attributes", claims["scope"])

	assertTimeClaimEqual(t, claims, "updated_at", now.Add(-2*time.Hour), "updated_at should be 2 hours ago")

	// Check groups claim
	groups, ok := claims["groups"].([]interface{})
	assert.True(t, ok)
	assert.ElementsMatch(t, []string{"group1", "group3"}, groups)

	// Check attributes claim
	attributes, ok := claims["attributes"].(map[string]interface{})
	assert.True(t, ok)
	assert.Equal(t, "value1", attributes["attr1"])
	assert.Equal(t, "value3", attributes["attr3"])
	assert.NotContains(t, attributes, "attr2")
}

func TestGenerateAccessToken_InvalidScope(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", testDataCipher, nil)

	settings := &record.Settings{
		Issuer:                              "https://test-issuer.com",
		TokenExpirationInSeconds:            600,
		IncludeOpenIDConnectClaimsInIDToken: true,
		AccountHubEnabled:                   true,
	}

	now := time.Now().UTC()
	sub := fake.UUID()
	sessionIdentifier := "test-session-invalid"

	privateKeyBytes := getTestPrivateKey(t)

	privKey, err := jwt.ParseRSAPrivateKeyFromPEM(privateKeyBytes)
	require.NoError(t, err)

	code := &record.Code{
		ID:                4,
		ClientID:          4,
		UserID:            4,
		Scope:             "invalid-scope",
		Nonce:             "invalid-nonce",
		AuthenticatedAt:   now.Add(-5 * time.Minute),
		SessionIdentifier: sessionIdentifier,
		ACRLevel:          "urn:goiabada:pwd",
		AuthMethods:       "pwd",
	}
	client := &record.Client{
		ID:               4,
		ClientIdentifier: "invalid-client",
	}
	user := &record.User{
		ID:      4,
		Subject: sub,
	}

	code.Client = *client
	code.User = *user

	_, err = tokenIssuer.generateAccessToken(context.Background(), nil, settings, code, nil, code.Scope, now, privKey, "test-key-id", nil, "", "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid scope")
}

func TestGenerateIDToken_FullScope(t *testing.T) {
	now := fixedIssuanceNow
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", testDataCipher, nil)

	settings := &record.Settings{
		Issuer:                              "https://test-issuer.com",
		TokenExpirationInSeconds:            600,
		IncludeOpenIDConnectClaimsInIDToken: true,
		AccountHubEnabled:                   true,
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
		Scope:             "openid profile email address phone groups attributes",
		Nonce:             "test-nonce",
		AuthenticatedAt:   now.Add(-5 * time.Minute),
		SessionIdentifier: sessionIdentifier,
		ACRLevel:          "urn:goiabada:pwd:otp_mandatory",
		AuthMethods:       "pwd otp",
	}
	client := &record.Client{
		ID:                                  1,
		ClientIdentifier:                    "test-client",
		IncludeOpenIDConnectClaimsInIDToken: "on",
	}
	user := &record.User{
		ID:                            1,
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
		AddressLine2:                  "Apt 4",
		AddressLocality:               "Testville",
		AddressRegion:                 "Testshire",
		AddressPostalCode:             "TE1 2ST",
		AddressCountry:                "Testland",
		UpdatedAt:                     sql.NullTime{Time: now.Add(-1 * time.Hour), Valid: true},
		Groups: []record.Group{
			{GroupIdentifier: "group1", IncludeInIDToken: true},
			{GroupIdentifier: "group2", IncludeInIDToken: false},
		},
		Attributes: []record.UserAttribute{
			{Key: "attr1", Value: "value1", IncludeInIDToken: true},
			{Key: "attr2", Value: "value2", IncludeInIDToken: false},
		},
	}

	code.Client = *client
	code.User = *user

	mockDB.On("UserHasProfilePicture", mock.Anything, mock.Anything, user.ID).Return(false, nil)

	idToken, err := tokenIssuer.generateIDToken(context.Background(), nil, settings, code, nil, code.Scope, now, privKey, "test-key-id", nil)
	require.NoError(t, err)
	assert.NotEmpty(t, idToken)

	claims := verifyAndDecodeTokenAt(t, idToken, publicKeyBytes, now)

	assert.Equal(t, settings.Issuer, claims["iss"])
	assert.Equal(t, user.Subject, claims["sub"])
	assert.Equal(t, client.ClientIdentifier, claims["aud"])
	assert.Equal(t, code.Nonce, claims["nonce"])
	assert.Equal(t, code.ACRLevel.String(), claims["acr"])
	assert.ElementsMatch(t, strings.Fields(code.AuthMethods), claims["amr"])
	assert.Equal(t, sessionIdentifier, claims["sid"])

	assertTimeClaimEqual(t, claims, "iat", now, "iat should be now")
	assertTimeClaimEqual(t, claims, "nbf", now, "nbf should be now")
	assertTimeClaimEqual(t, claims, "exp", now.Add(600*time.Second), "exp should be 600 seconds from now")
	assertTimeClaimEqual(t, claims, "auth_time", now.Add(-300*time.Second), "auth_time should be 300 seconds ago")

	_, err = uuidtest.Parse(claims["jti"].(string))
	require.NoError(t, err)

	assert.Equal(t, personname.FullName(user.GivenName, user.MiddleName, user.FamilyName), claims["name"])
	assert.Equal(t, user.GivenName, claims["given_name"])
	assert.Equal(t, user.MiddleName, claims["middle_name"])
	assert.Equal(t, user.FamilyName, claims["family_name"])
	assert.Equal(t, user.Nickname, claims["nickname"])
	assert.Equal(t, user.Username, claims["preferred_username"])
	assert.Equal(t, "http://localhost:8081/account/profile", claims["profile"])
	assert.Equal(t, user.Website, claims["website"])
	assert.Equal(t, user.Gender, claims["gender"])
	assert.Equal(t, "1990-01-01", claims["birthdate"])
	assert.Equal(t, user.ZoneInfo, claims["zoneinfo"])
	assert.Equal(t, user.Locale, claims["locale"])
	assert.Equal(t, user.Email, claims["email"])
	assert.Equal(t, user.EmailVerified, claims["email_verified"])
	assert.Equal(t, "+351912345678", claims["phone_number"])
	assert.Equal(t, user.PhoneNumberVerified, claims["phone_number_verified"])

	address := claims["address"].(map[string]interface{})
	assert.Equal(t, user.AddressLine1+"\r\n"+user.AddressLine2, address["street_address"])
	assert.Equal(t, user.AddressLocality, address["locality"])
	assert.Equal(t, user.AddressRegion, address["region"])
	assert.Equal(t, user.AddressPostalCode, address["postal_code"])
	assert.Equal(t, user.AddressCountry, address["country"])

	groups := claims["groups"].([]interface{})
	assert.Contains(t, groups, "group1")
	assert.NotContains(t, groups, "group2")

	attributes := claims["attributes"].(map[string]interface{})
	assert.Equal(t, "value1", attributes["attr1"])
	assert.NotContains(t, attributes, "attr2")

	assertTimeClaimEqual(t, claims, "updated_at", now.Add(-1*time.Hour), "updated_at should be 1 hour ago")
}

func TestGenerateIDToken_MinimalScope(t *testing.T) {
	now := fixedIssuanceNow
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", testDataCipher, nil)

	settings := &record.Settings{
		Issuer:                   "https://test-issuer.com",
		TokenExpirationInSeconds: 300,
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
		Nonce:             "minimal-nonce",
		AuthenticatedAt:   now.Add(-1 * time.Minute),
		SessionIdentifier: sessionIdentifier,
		ACRLevel:          "urn:goiabada:pwd",
		AuthMethods:       "pwd",
	}
	client := &record.Client{
		ID:               2,
		ClientIdentifier: "minimal-client",
	}
	user := &record.User{
		ID:      2,
		Subject: sub,
	}

	code.Client = *client
	code.User = *user

	idToken, err := tokenIssuer.generateIDToken(context.Background(), nil, settings, code, nil, code.Scope, now, privKey, "test-key-id", nil)
	require.NoError(t, err)
	assert.NotEmpty(t, idToken)

	claims := verifyAndDecodeTokenAt(t, idToken, publicKeyBytes, now)

	assert.Equal(t, settings.Issuer, claims["iss"])
	assert.Equal(t, user.Subject, claims["sub"])
	assert.Equal(t, client.ClientIdentifier, claims["aud"])
	assert.Equal(t, code.Nonce, claims["nonce"])
	assert.Equal(t, code.ACRLevel.String(), claims["acr"])
	assert.ElementsMatch(t, strings.Fields(code.AuthMethods), claims["amr"])
	assert.Equal(t, sessionIdentifier, claims["sid"])

	assertTimeClaimEqual(t, claims, "iat", now, "iat should be now")
	assertTimeClaimEqual(t, claims, "nbf", now, "nbf should be now")
	assertTimeClaimEqual(t, claims, "exp", now.Add(300*time.Second), "exp should be 300 seconds from now")
	assertTimeClaimEqual(t, claims, "auth_time", now.Add(-60*time.Second), "auth_time should be 60 seconds ago")

	_, err = uuidtest.Parse(claims["jti"].(string))
	require.NoError(t, err)

	assert.NotContains(t, claims, "name")
	assert.NotContains(t, claims, "email")
	assert.NotContains(t, claims, "address")
	assert.NotContains(t, claims, "phone_number")
	assert.NotContains(t, claims, "groups")
	assert.NotContains(t, claims, "attributes")
}

func TestGenerateIDToken_ClientOverride(t *testing.T) {
	now := fixedIssuanceNow
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", testDataCipher, nil)

	settings := &record.Settings{
		Issuer:                              "https://test-issuer.com",
		TokenExpirationInSeconds:            600,
		IncludeOpenIDConnectClaimsInIDToken: true,
		AccountHubEnabled:                   true,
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
		Scope:             "openid profile email",
		Nonce:             "override-nonce",
		AuthenticatedAt:   now.Add(-2 * time.Minute),
		SessionIdentifier: sessionIdentifier,
		ACRLevel:          "urn:goiabada:pwd:otp_ifpossible",
		AuthMethods:       "pwd otp",
	}
	client := &record.Client{
		ID:                       3,
		ClientIdentifier:         "override-client",
		TokenExpirationInSeconds: 1200,
	}
	user := &record.User{
		ID:            3,
		Subject:       sub,
		Email:         "override@example.com",
		EmailVerified: true,
		Username:      "overrideuser",
		GivenName:     "Override",
		FamilyName:    "User",
		UpdatedAt:     sql.NullTime{Time: now.Add(-30 * time.Minute), Valid: true},
	}

	code.Client = *client
	code.User = *user

	mockDB.On("UserHasProfilePicture", mock.Anything, mock.Anything, user.ID).Return(false, nil)

	idToken, err := tokenIssuer.generateIDToken(context.Background(), nil, settings, code, nil, code.Scope, now, privKey, "test-key-id", nil)
	require.NoError(t, err)
	assert.NotEmpty(t, idToken)

	claims := verifyAndDecodeTokenAt(t, idToken, publicKeyBytes, now)

	assert.Equal(t, settings.Issuer, claims["iss"])
	assert.Equal(t, user.Subject, claims["sub"])
	assert.Equal(t, client.ClientIdentifier, claims["aud"])
	assert.Equal(t, code.Nonce, claims["nonce"])
	assert.Equal(t, code.ACRLevel.String(), claims["acr"])
	assert.ElementsMatch(t, strings.Fields(code.AuthMethods), claims["amr"])
	assert.Equal(t, sessionIdentifier, claims["sid"])

	assertTimeClaimEqual(t, claims, "iat", now, "iat should be now")
	assertTimeClaimEqual(t, claims, "nbf", now, "nbf should be now")
	assertTimeClaimEqual(t, claims, "exp", now.Add(1200*time.Second), "exp should be 1200 seconds from now (client override)")
	assertTimeClaimEqual(t, claims, "auth_time", now.Add(-120*time.Second), "auth_time should be 120 seconds ago")

	_, err = uuidtest.Parse(claims["jti"].(string))
	require.NoError(t, err)

	assert.Equal(t, personname.FullName(user.GivenName, user.MiddleName, user.FamilyName), claims["name"])
	assert.Equal(t, user.GivenName, claims["given_name"])
	assert.Equal(t, user.FamilyName, claims["family_name"])
	assert.Equal(t, user.Username, claims["preferred_username"])
	assert.Equal(t, "http://localhost:8081/account/profile", claims["profile"])
	assert.Equal(t, user.Email, claims["email"])
	assert.Equal(t, user.EmailVerified, claims["email_verified"])

	assertTimeClaimEqual(t, claims, "updated_at", now.Add(-30*time.Minute), "updated_at should be 30 minutes ago")
}

// The one lifetime rule every grant reads (#437 decision 11): a client's positive lifetime wins,
// and anything else inherits the server's.
func TestTokenLifetimeSeconds(t *testing.T) {
	settings := &record.Settings{TokenExpirationInSeconds: 3600}

	tests := []struct {
		name           string
		clientLifetime int
		expected       int
	}{
		{name: "client override wins", clientLifetime: 900, expected: 900},
		{name: "override longer than the setting wins too", clientLifetime: 7200, expected: 7200},
		{name: "zero inherits the setting", clientLifetime: 0, expected: 3600},
		{name: "a negative value inherits the setting", clientLifetime: -1, expected: 3600},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := &record.Client{TokenExpirationInSeconds: tt.clientLifetime}
			assert.Equal(t, tt.expected, tokenLifetimeSeconds(settings, client))
		})
	}
}

func TestCalculateAtHash(t *testing.T) {
	tokenIssuer := &TokenIssuer{}

	// want is base64url, unpadded, of the left half of the token's SHA-256 (OIDC Core 1.0
	// section 3.2.2.10), computed outside Go. An empty token still has one: the empty string's.
	testCases := []struct {
		name        string
		accessToken string
		want        string
	}{
		{
			name:        "Standard access token",
			accessToken: "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature",
			want:        "m3jOY-uKmta2P5VtFCvVVA",
		},
		{
			name:        "Empty token",
			accessToken: "",
			want:        "47DEQpj8HBSa-_TImW-5JA",
		},
		{
			name:        "Short token",
			accessToken: "abc",
			want:        "ungWv48Bz-pBQUDeXa4iIw",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			atHash := tokenIssuer.calculateAtHash(tc.accessToken)

			assert.Equal(t, tc.want, atHash)

			// Verify it's base64url encoded (no padding, no + or /)
			assert.NotContains(t, atHash, "=")
			assert.NotContains(t, atHash, "+")
			assert.NotContains(t, atHash, "/")

			// Verify consistency - same input produces same output
			atHash2 := tokenIssuer.calculateAtHash(tc.accessToken)
			assert.Equal(t, atHash, atHash2)
		})
	}
}

// TestAuthMethodsToArray tests the authMethodsToArray helper function
// which converts space-separated auth methods to a JSON array per OIDC Core 1.0 Section 2
func TestAuthMethodsToArray(t *testing.T) {
	tests := []struct {
		name        string
		authMethods string
		expected    []string
	}{
		{
			name:        "empty string returns empty array",
			authMethods: "",
			expected:    []string{},
		},
		{
			name:        "single method pwd",
			authMethods: "pwd",
			expected:    []string{"pwd"},
		},
		{
			name:        "single method otp",
			authMethods: "otp",
			expected:    []string{"otp"},
		},
		{
			name:        "two methods pwd otp",
			authMethods: "pwd otp",
			expected:    []string{"pwd", "otp"},
		},
		{
			name:        "two methods otp pwd (reversed order)",
			authMethods: "otp pwd",
			expected:    []string{"otp", "pwd"},
		},
		{
			name:        "multiple spaces between methods",
			authMethods: "pwd   otp",
			expected:    []string{"pwd", "otp"},
		},
		{
			name:        "leading and trailing spaces",
			authMethods: "  pwd otp  ",
			expected:    []string{"pwd", "otp"},
		},
		{
			name:        "tabs and mixed whitespace",
			authMethods: "pwd\totp",
			expected:    []string{"pwd", "otp"},
		},
		{
			name:        "three hypothetical methods",
			authMethods: "pwd otp sms",
			expected:    []string{"pwd", "otp", "sms"},
		},
		{
			name:        "whitespace only returns empty array",
			authMethods: "   ",
			expected:    []string{},
		},
		{
			name:        "newlines and tabs",
			authMethods: "pwd\n\totp",
			expected:    []string{"pwd", "otp"},
		},
		{
			name:        "mixed whitespace variations",
			authMethods: " \t pwd \n otp \t ",
			expected:    []string{"pwd", "otp"},
		},
		{
			name:        "single newline",
			authMethods: "\n",
			expected:    []string{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := authMethodsToArray(tt.authMethods)
			assert.NotNil(t, result, "amr should be a JSON array, never nil")
			assert.Equal(t, tt.expected, result)
		})
	}
}

// TestAMR_IsArrayType_InGeneratedTokens verifies that AMR claim in JWT is always an array type.
// OIDC Core 1.0 Section 2 requires amr to be a JSON array of strings.
// This test explicitly checks the type, not just the values.
func TestAMR_IsArrayType_InGeneratedTokens(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", testDataCipher, nil)

	settings := &record.Settings{
		Issuer:                                  "https://test-issuer.com",
		TokenExpirationInSeconds:                600,
		UserSessionIdleTimeoutInSeconds:         1200,
		UserSessionMaxLifetimeInSeconds:         2400,
		IncludeOpenIDConnectClaimsInAccessToken: true,
		RefreshTokenOfflineIdleTimeoutInSeconds: 1800,
		RefreshTokenOfflineMaxLifetimeInSeconds: 3600,
	}

	ctx := context.Background()

	privateKeyBytes := getTestPrivateKey(t)
	publicKeyBytes := getTestPublicKey(t)

	sub := fake.UUID()
	sessionIdentifier := "test-session-123"

	client := &record.Client{
		ID:               1,
		ClientIdentifier: "test-client",
	}
	user := &record.User{
		ID:            1,
		Subject:       sub,
		Email:         "test@example.com",
		EmailVerified: true,
	}

	keyPair := &record.KeyPair{
		ID:            1,
		KeyIdentifier: "test-key-id",
		PrivateKeyPEM: encryptPEM(t, privateKeyBytes),
		PublicKeyPEM:  publicKeyBytes,
	}

	t.Run("AuthCode flow - single method (pwd)", func(t *testing.T) {
		code := &record.Code{
			ID:                1,
			ClientID:          1,
			UserID:            1,
			Scope:             "openid",
			Nonce:             "test-nonce",
			AuthenticatedAt:   time.Now().UTC().Add(-5 * time.Minute),
			SessionIdentifier: sessionIdentifier,
			ACRLevel:          "urn:goiabada:level1",
			AuthMethods:       "pwd",
			Client:            *client,
			User:              *user,
		}

		mockDB.On("CodeLoadClient", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
		mockDB.On("CodeLoadUser", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
		mockDB.On("GetCurrentSigningKey", mock.Anything, mock.Anything).Return(keyPair, nil).Once()
		expectCodeGrantUserRow(mockDB, code)
		mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(&record.UserSession{
			Started: time.Now().UTC().Add(-10 * time.Minute),
		}, nil).Once()
		mockDB.On("CreateRefreshToken", mock.Anything, mock.Anything, mock.AnythingOfType("*record.RefreshToken")).Return(nil).Once()

		response, err := tokenIssuer.mintAuthorizationCodeTokens(ctx, settings, code, "")
		require.NoError(t, err)

		// Verify access_token AMR is an ordered array
		accessClaims := verifyAndDecodeToken(t, response.AccessToken, publicKeyBytes)
		amrAccess := accessClaims["amr"]
		_, isArray := amrAccess.([]interface{})
		assert.True(t, isArray, "amr in access_token must be a JSON array, got %T", amrAccess)
		assert.Equal(t, []interface{}{"pwd"}, amrAccess)

		// Verify id_token AMR is an ordered array
		idClaims := verifyAndDecodeToken(t, response.IDToken, publicKeyBytes)
		amrID := idClaims["amr"]
		_, isArray = amrID.([]interface{})
		assert.True(t, isArray, "amr in id_token must be a JSON array, got %T", amrID)
		assert.Equal(t, []interface{}{"pwd"}, amrID)
	})

	t.Run("AuthCode flow - pre-upgrade saved code (pwd otp) preserves two words without re-projecting", func(t *testing.T) {
		code := &record.Code{
			ID:                2,
			ClientID:          1,
			UserID:            1,
			Scope:             "openid",
			Nonce:             "test-nonce-2",
			AuthenticatedAt:   time.Now().UTC().Add(-5 * time.Minute),
			SessionIdentifier: sessionIdentifier,
			ACRLevel:          "urn:goiabada:level2_mandatory",
			AuthMethods:       "pwd otp",
			Client:            *client,
			User:              *user,
		}

		mockDB.On("CodeLoadClient", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
		mockDB.On("CodeLoadUser", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
		mockDB.On("GetCurrentSigningKey", mock.Anything, mock.Anything).Return(keyPair, nil).Once()
		expectCodeGrantUserRow(mockDB, code)
		mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(&record.UserSession{
			Started: time.Now().UTC().Add(-10 * time.Minute),
		}, nil).Once()
		mockDB.On("CreateRefreshToken", mock.Anything, mock.Anything, mock.AnythingOfType("*record.RefreshToken")).Return(nil).Once()

		response, err := tokenIssuer.mintAuthorizationCodeTokens(ctx, settings, code, "")
		require.NoError(t, err)

		// Verify access_token AMR preserves the exact saved two-word list
		accessClaims := verifyAndDecodeToken(t, response.AccessToken, publicKeyBytes)
		amrAccess := accessClaims["amr"]
		_, isArray := amrAccess.([]interface{})
		assert.True(t, isArray, "amr in access_token must be a JSON array, got %T", amrAccess)
		assert.Equal(t, []interface{}{"pwd", "otp"}, amrAccess)

		// Verify id_token AMR preserves the exact saved two-word list
		idClaims := verifyAndDecodeToken(t, response.IDToken, publicKeyBytes)
		amrID := idClaims["amr"]
		_, isArray = amrID.([]interface{})
		assert.True(t, isArray, "amr in id_token must be a JSON array, got %T", amrID)
		assert.Equal(t, []interface{}{"pwd", "otp"}, amrID)
	})

	t.Run("AuthCode flow - new saved code (pwd otp mfa) preserves ordered three words", func(t *testing.T) {
		code := &record.Code{
			ID:                3,
			ClientID:          1,
			UserID:            1,
			Scope:             "openid",
			Nonce:             "test-nonce-3",
			AuthenticatedAt:   time.Now().UTC().Add(-5 * time.Minute),
			SessionIdentifier: sessionIdentifier,
			ACRLevel:          record.ACRLevel2Mandatory,
			AuthMethods:       "pwd otp mfa",
			Client:            *client,
			User:              *user,
		}

		mockDB.On("CodeLoadClient", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
		mockDB.On("CodeLoadUser", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
		mockDB.On("GetCurrentSigningKey", mock.Anything, mock.Anything).Return(keyPair, nil).Once()
		expectCodeGrantUserRow(mockDB, code)
		mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(&record.UserSession{
			Started: time.Now().UTC().Add(-10 * time.Minute),
		}, nil).Once()
		mockDB.On("CreateRefreshToken", mock.Anything, mock.Anything, mock.AnythingOfType("*record.RefreshToken")).Return(nil).Once()

		response, err := tokenIssuer.mintAuthorizationCodeTokens(ctx, settings, code, "")
		require.NoError(t, err)

		accessClaims := verifyAndDecodeToken(t, response.AccessToken, publicKeyBytes)
		assert.Equal(t, []interface{}{"pwd", "otp", "mfa"}, accessClaims["amr"])

		idClaims := verifyAndDecodeToken(t, response.IDToken, publicKeyBytes)
		assert.Equal(t, []interface{}{"pwd", "otp", "mfa"}, idClaims["amr"])
	})

	t.Run("ROPC flow - always pwd array", func(t *testing.T) {
		mockDB.On("GetCurrentSigningKey", mock.Anything, mock.Anything).Return(keyPair, nil).Once()
		mockDB.On("CreateRefreshToken", mock.Anything, mock.Anything, mock.AnythingOfType("*record.RefreshToken")).Return(nil).Once()

		input := &ROPCGrantInput{
			Client: client,
			User:   user,
			Scope:  "openid",
		}

		expectPasswordGrantClientRow(mockDB, input.Client.ID, input.Client)
		response, err := tokenIssuer.IssuePasswordGrant(ctx, settings, input)
		require.NoError(t, err)

		// Verify access_token AMR is an ordered array
		accessClaims := verifyAndDecodeToken(t, response.AccessToken, publicKeyBytes)
		amrAccess := accessClaims["amr"]
		_, isArray := amrAccess.([]interface{})
		assert.True(t, isArray, "amr in ROPC access_token must be a JSON array, got %T", amrAccess)
		assert.Equal(t, []interface{}{"pwd"}, amrAccess)

		// Verify id_token AMR is an ordered array
		idClaims := verifyAndDecodeToken(t, response.IDToken, publicKeyBytes)
		amrID := idClaims["amr"]
		_, isArray = amrID.([]interface{})
		assert.True(t, isArray, "amr in ROPC id_token must be a JSON array, got %T", amrID)
		assert.Equal(t, []interface{}{"pwd"}, amrID)
	})

	t.Run("Implicit flow - projects ordered AMR array with mfa", func(t *testing.T) {
		mockDB.On("GetCurrentSigningKey", mock.Anything, mock.Anything).Return(keyPair, nil).Once()

		input := &ImplicitGrantInput{
			Client:            client,
			User:              user,
			Scope:             "openid",
			ACRLevel:          "urn:goiabada:level2_optional",
			AuthMethods:       "pwd otp",
			SessionIdentifier: sessionIdentifier,
			Nonce:             "test-nonce",
			AuthenticatedAt:   time.Now().UTC().Add(-5 * time.Minute),
		}

		armImplicitTransaction(mockDB, input.SessionIdentifier)

		response, err := tokenIssuer.IssueImplicitTx(ctx, settings, input, true, true)
		require.NoError(t, err)

		// Verify access_token AMR is an ordered array with mfa appended
		accessClaims := verifyAndDecodeToken(t, response.AccessToken, publicKeyBytes)
		amrAccess := accessClaims["amr"]
		_, isArray := amrAccess.([]interface{})
		assert.True(t, isArray, "amr in implicit access_token must be a JSON array, got %T", amrAccess)
		assert.Equal(t, []interface{}{"pwd", "otp", "mfa"}, amrAccess)

		// Verify id_token AMR is an ordered array with mfa appended
		idClaims := verifyAndDecodeToken(t, response.IDToken, publicKeyBytes)
		amrID := idClaims["amr"]
		_, isArray = amrID.([]interface{})
		assert.True(t, isArray, "amr in implicit id_token must be a JSON array, got %T", amrID)
		assert.Equal(t, []interface{}{"pwd", "otp", "mfa"}, amrID)
	})

	mockDB.AssertExpectations(t)
}

// TestAMR_OmittedWhenNoAuthMethodRecorded verifies that the amr claim is absent from both the
// access token and the id_token when no authentication method was recorded, rather than present
// and empty. OIDC Core 1.0 section 2 makes amr OPTIONAL, so absent says nothing, where "amr": []
// asserts that the authentication used no methods at all (#240).
//
// The claim is observed only through the decoded signed token, and absence is asserted with the
// comma-ok form: claims["amr"] returns nil for a missing key, and an empty array decodes to a
// non-nil []interface{}{}, so assert.Nil would pass for either and pin nothing.
func TestAMR_OmittedWhenNoAuthMethodRecorded(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", testDataCipher, nil)

	settings := &record.Settings{
		Issuer:                                  "https://test-issuer.com",
		TokenExpirationInSeconds:                600,
		UserSessionIdleTimeoutInSeconds:         1200,
		UserSessionMaxLifetimeInSeconds:         2400,
		IncludeOpenIDConnectClaimsInAccessToken: true,
		RefreshTokenOfflineIdleTimeoutInSeconds: 1800,
		RefreshTokenOfflineMaxLifetimeInSeconds: 3600,
	}

	ctx := context.Background()

	privateKeyBytes := getTestPrivateKey(t)
	publicKeyBytes := getTestPublicKey(t)

	sub := fake.UUID()
	sessionIdentifier := "test-session-amr-absent"

	client := &record.Client{
		ID:               1,
		ClientIdentifier: "test-client",
	}
	user := &record.User{
		ID:            1,
		Subject:       sub,
		Email:         "test@example.com",
		EmailVerified: true,
	}

	keyPair := &record.KeyPair{
		ID:            1,
		KeyIdentifier: "test-key-id",
		PrivateKeyPEM: encryptPEM(t, privateKeyBytes),
		PublicKeyPEM:  publicKeyBytes,
	}

	expectAuthCodeCalls := func(code *record.Code) {
		mockDB.On("CodeLoadClient", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
		mockDB.On("CodeLoadUser", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
		mockDB.On("GetCurrentSigningKey", mock.Anything, mock.Anything).Return(keyPair, nil).Once()
		expectCodeGrantUserRow(mockDB, code)
		mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(&record.UserSession{
			Started: time.Now().UTC().Add(-10 * time.Minute),
		}, nil).Once()
		mockDB.On("CreateRefreshToken", mock.Anything, mock.Anything, mock.AnythingOfType("*record.RefreshToken")).Return(nil).Once()
	}

	expectImplicitCalls := func() {
		mockDB.On("GetCurrentSigningKey", mock.Anything, mock.Anything).Return(keyPair, nil).Once()
	}

	// An empty auth_methods is what a user_sessions row with no recorded method produces: the
	// column is a plain string with no constraint, and handler_authorize copies it into the auth
	// context, which stamps it onto the code.
	t.Run("AuthCode flow - no method recorded, amr absent from both tokens", func(t *testing.T) {
		code := &record.Code{
			ID:                10,
			ClientID:          1,
			UserID:            1,
			Scope:             "openid",
			Nonce:             "test-nonce-amr-absent",
			AuthenticatedAt:   time.Now().UTC().Add(-5 * time.Minute),
			SessionIdentifier: sessionIdentifier,
			ACRLevel:          "urn:goiabada:level1",
			AuthMethods:       "",
			Client:            *client,
			User:              *user,
		}
		expectAuthCodeCalls(code)

		response, err := tokenIssuer.mintAuthorizationCodeTokens(ctx, settings, code, "")
		require.NoError(t, err)

		accessClaims := verifyAndDecodeToken(t, response.AccessToken, publicKeyBytes)
		_, present := accessClaims["amr"]
		assert.False(t, present, "amr must be absent from the access_token, not an empty array")

		idClaims := verifyAndDecodeToken(t, response.IDToken, publicKeyBytes)
		_, present = idClaims["amr"]
		assert.False(t, present, "amr must be absent from the id_token, not an empty array")
	})

	t.Run("AuthCode flow - whitespace-only code omits amr from both tokens", func(t *testing.T) {
		code := &record.Code{
			ID:                12,
			ClientID:          1,
			UserID:            1,
			Scope:             "openid",
			Nonce:             "test-nonce-amr-ws",
			AuthenticatedAt:   time.Now().UTC().Add(-5 * time.Minute),
			SessionIdentifier: sessionIdentifier,
			ACRLevel:          "urn:goiabada:level1",
			AuthMethods:       "  \t\n ",
			Client:            *client,
			User:              *user,
		}
		expectAuthCodeCalls(code)

		response, err := tokenIssuer.mintAuthorizationCodeTokens(ctx, settings, code, "")
		require.NoError(t, err)

		accessClaims := verifyAndDecodeToken(t, response.AccessToken, publicKeyBytes)
		_, present := accessClaims["amr"]
		assert.False(t, present, "amr must be absent from the access_token for whitespace-only code.AuthMethods")

		idClaims := verifyAndDecodeToken(t, response.IDToken, publicKeyBytes)
		_, present = idClaims["amr"]
		assert.False(t, present, "amr must be absent from the id_token for whitespace-only code.AuthMethods")
	})

	// Keep this: without it the guard could be written as an unconditional delete, or as
	// `if false`, and every absence case above would still be green.
	t.Run("AuthCode flow - method recorded, amr still present", func(t *testing.T) {
		code := &record.Code{
			ID:                11,
			ClientID:          1,
			UserID:            1,
			Scope:             "openid",
			Nonce:             "test-nonce-amr-present",
			AuthenticatedAt:   time.Now().UTC().Add(-5 * time.Minute),
			SessionIdentifier: sessionIdentifier,
			ACRLevel:          "urn:goiabada:level1",
			AuthMethods:       "pwd",
			Client:            *client,
			User:              *user,
		}
		expectAuthCodeCalls(code)

		response, err := tokenIssuer.mintAuthorizationCodeTokens(ctx, settings, code, "")
		require.NoError(t, err)

		accessClaims := verifyAndDecodeToken(t, response.AccessToken, publicKeyBytes)
		amrAccess, present := accessClaims["amr"]
		assert.True(t, present, "amr must still be present in the access_token when a method was recorded")
		assert.Equal(t, []interface{}{"pwd"}, amrAccess)

		idClaims := verifyAndDecodeToken(t, response.IDToken, publicKeyBytes)
		amrID, present := idClaims["amr"]
		assert.True(t, present, "amr must still be present in the id_token when a method was recorded")
		assert.Equal(t, []interface{}{"pwd"}, amrID)
	})

	t.Run("Implicit flow - no method recorded, amr absent from both tokens", func(t *testing.T) {
		expectImplicitCalls()

		input := &ImplicitGrantInput{
			Client:            client,
			User:              user,
			Scope:             "openid",
			ACRLevel:          "urn:goiabada:level1",
			AuthMethods:       "",
			SessionIdentifier: sessionIdentifier,
			Nonce:             "test-nonce-implicit-absent",
			AuthenticatedAt:   time.Now().UTC().Add(-5 * time.Minute),
		}

		armImplicitTransaction(mockDB, input.SessionIdentifier)

		response, err := tokenIssuer.IssueImplicitTx(ctx, settings, input, true, true)
		require.NoError(t, err)

		accessClaims := verifyAndDecodeToken(t, response.AccessToken, publicKeyBytes)
		_, present := accessClaims["amr"]
		assert.False(t, present, "amr must be absent from the implicit access_token, not an empty array")

		idClaims := verifyAndDecodeToken(t, response.IDToken, publicKeyBytes)
		_, present = idClaims["amr"]
		assert.False(t, present, "amr must be absent from the implicit id_token, not an empty array")
	})

	t.Run("Implicit flow - literal mfa alone is discarded and amr omitted", func(t *testing.T) {
		expectImplicitCalls()

		input := &ImplicitGrantInput{
			Client:            client,
			User:              user,
			Scope:             "openid",
			ACRLevel:          "urn:goiabada:level1",
			AuthMethods:       "mfa",
			SessionIdentifier: sessionIdentifier,
			Nonce:             "test-nonce-implicit-mfa-only",
			AuthenticatedAt:   time.Now().UTC().Add(-5 * time.Minute),
		}

		armImplicitTransaction(mockDB, input.SessionIdentifier)

		response, err := tokenIssuer.IssueImplicitTx(ctx, settings, input, true, true)
		require.NoError(t, err)

		accessClaims := verifyAndDecodeToken(t, response.AccessToken, publicKeyBytes)
		_, present := accessClaims["amr"]
		assert.False(t, present, "amr must be absent when projection discards the only token")

		idClaims := verifyAndDecodeToken(t, response.IDToken, publicKeyBytes)
		_, present = idClaims["amr"]
		assert.False(t, present, "amr must be absent when projection discards the only token")
	})

	// Keep this, for the reason given on the auth code control case above.
	t.Run("Implicit flow - methods recorded, amr still present", func(t *testing.T) {
		expectImplicitCalls()

		input := &ImplicitGrantInput{
			Client:            client,
			User:              user,
			Scope:             "openid",
			ACRLevel:          "urn:goiabada:level2_optional",
			AuthMethods:       "pwd otp",
			SessionIdentifier: sessionIdentifier,
			Nonce:             "test-nonce-implicit-present",
			AuthenticatedAt:   time.Now().UTC().Add(-5 * time.Minute),
		}

		armImplicitTransaction(mockDB, input.SessionIdentifier)

		response, err := tokenIssuer.IssueImplicitTx(ctx, settings, input, true, true)
		require.NoError(t, err)

		accessClaims := verifyAndDecodeToken(t, response.AccessToken, publicKeyBytes)
		amrAccess, present := accessClaims["amr"]
		assert.True(t, present, "amr must still be present in the implicit access_token when methods were recorded")
		assert.Equal(t, []interface{}{"pwd", "otp", "mfa"}, amrAccess)

		idClaims := verifyAndDecodeToken(t, response.IDToken, publicKeyBytes)
		amrID, present := idClaims["amr"]
		assert.True(t, present, "amr must still be present in the implicit id_token when methods were recorded")
		assert.Equal(t, []interface{}{"pwd", "otp", "mfa"}, amrID)
	})

	mockDB.AssertExpectations(t)
}

// =============================================================================
// Tests for unified core token generation functions
// =============================================================================

// TestCreateTokenInputFromCode verifies the factory function for auth code flow
func TestCreateTokenInputFromCode(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", testDataCipher, nil)

	now := time.Now().UTC()
	userSubject := fake.UUID()

	code := &record.Code{
		Scope:             "openid profile email",
		ACRLevel:          "urn:goiabada:level2",
		AuthMethods:       "pwd otp",
		AuthenticatedAt:   now.Add(-5 * time.Minute),
		SessionIdentifier: "session-123",
		Nonce:             "nonce-abc",
		User: record.User{
			Subject: userSubject,
			Email:   "test@example.com",
		},
		Client: record.Client{
			ClientIdentifier: "test-client",
		},
	}

	input := tokenIssuer.createTokenInputFromCode(code)

	assert.Same(t, &code.User, input.User)
	assert.Same(t, &code.Client, input.Client)
	assert.Equal(t, code.Scope, input.Scope)
	assert.Equal(t, code.ACRLevel, input.ACRLevel)
	assert.Equal(t, []string{"pwd", "otp"}, input.AuthMethods)
	assert.Equal(t, code.AuthenticatedAt, input.AuthenticatedAt)
	assert.Equal(t, code.SessionIdentifier, input.SessionIdentifier)
	assert.Equal(t, code.Nonce, input.Nonce)
	assert.Empty(t, input.AccessToken) // Not set by factory
}

// TestCreateTokenInputFromImplicit verifies the factory function for implicit flow
func TestCreateTokenInputFromImplicit(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", testDataCipher, nil)

	now := time.Now().UTC()
	userSubject := fake.UUID()

	implicitInput := &ImplicitGrantInput{
		Client: &record.Client{
			ClientIdentifier: "implicit-client",
		},
		User: &record.User{
			Subject: userSubject,
			Email:   "implicit@example.com",
		},
		Scope:             "openid profile",
		ACRLevel:          "urn:goiabada:level1",
		AuthMethods:       "pwd",
		SessionIdentifier: "implicit-session",
		Nonce:             "implicit-nonce",
		AuthenticatedAt:   now.Add(-2 * time.Minute),
	}

	input := tokenIssuer.createTokenInputFromImplicit(implicitInput)

	assert.Equal(t, implicitInput.User, input.User)
	assert.Equal(t, implicitInput.Client, input.Client)
	assert.Equal(t, implicitInput.Scope, input.Scope)
	assert.Equal(t, implicitInput.ACRLevel, input.ACRLevel)
	assert.Equal(t, []string{"pwd"}, input.AuthMethods)
	assert.Equal(t, implicitInput.AuthenticatedAt, input.AuthenticatedAt)
	assert.Equal(t, implicitInput.SessionIdentifier, input.SessionIdentifier)
	assert.Equal(t, implicitInput.Nonce, input.Nonce)

	implicitInput.AuthMethods = "pwd otp"
	projected := tokenIssuer.createTokenInputFromImplicit(implicitInput)
	assert.Equal(t, []string{"pwd", "otp", "mfa"}, projected.AuthMethods)
}

// TestCreateTokenInputFromROPC verifies the factory function for ROPC flow
func TestCreateTokenInputFromROPC(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", testDataCipher, nil)

	now := time.Now().UTC()
	userSubject := fake.UUID()

	ropcInput := &ROPCGrantInput{
		Client: &record.Client{
			ClientIdentifier: "ropc-client",
		},
		User: &record.User{
			Subject: userSubject,
			Email:   "ropc@example.com",
		},
		Scope:           "openid email",
		AuthenticatedAt: now,
	}

	input := tokenIssuer.createTokenInputFromROPC(ropcInput)

	assert.Equal(t, ropcInput.User, input.User)
	assert.Equal(t, ropcInput.Client, input.Client)
	assert.Equal(t, ropcInput.Scope, input.Scope)
	// ROPC-specific values projected through the sign-in method registry
	assert.Equal(t, record.ACRLevel1, input.ACRLevel)
	assert.Equal(t, []string{"pwd"}, input.AuthMethods)
	assert.Equal(t, now, input.AuthenticatedAt)
	// Reversed deliberately. This used to assert the session identifier was forwarded from
	// ROPCGrantInput, which is how a password grant could be handed an ID token carrying an
	// unrelated browser session's identifier. ROPC is sessionless now and the field is gone,
	// so the only correct expectation is empty (#106).
	assert.Empty(t, input.SessionIdentifier, "ROPC tokens must never carry a session identifier")
	assert.Empty(t, input.Nonce) // ROPC doesn't use nonce

	customReg, err := signinmethods.NewRegistry(
		signinmethods.Method{
			Protocol: signinmethods.Protocol{
				ID:          signinmethods.IDPassword,
				FactorKinds: signinmethods.FactorKnowledge,
				AMRValues:   []string{"pwd", "kba"},
			},
			Flow: signinmethods.Flow{
				AllowedLevels: signinmethods.Level1,
				Step:          signinmethods.Step{State: "level1_password", Path: "/auth/pwd"},
			},
		},
	)
	require.NoError(t, err)
	customIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", testDataCipher, nil).WithRegistry(customReg)
	customInput := customIssuer.createTokenInputFromROPC(ropcInput)
	assert.Equal(t, []string{"pwd", "kba"}, customInput.AuthMethods, "ROPC must project pwd through the registry")
}

// TestGenerateAccessTokenCore_InvalidScope tests error handling for invalid scopes
func TestGenerateAccessTokenCore_InvalidScope(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", testDataCipher, nil)

	privateKeyBytes := getTestPrivateKey(t)
	privKey, err := jwt.ParseRSAPrivateKeyFromPEM(privateKeyBytes)
	require.NoError(t, err)

	settings := &record.Settings{
		Issuer:                   "https://test-issuer.com",
		TokenExpirationInSeconds: 600,
	}

	now := time.Now().UTC()
	userSubject := fake.UUID()

	t.Run("Invalid scope format - no colon", func(t *testing.T) {
		input := &tokenGenerationInput{
			User: &record.User{
				Subject: userSubject,
			},
			Client: &record.Client{
				ClientIdentifier: "test-client",
			},
			Scope:           "invalidscope", // Missing colon separator
			ACRLevel:        "urn:goiabada:pwd",
			AuthMethods:     []string{"pwd"},
			AuthenticatedAt: now,
		}

		_, err := tokenIssuer.generateAccessTokenCore(context.Background(), nil, settings, input, now, privKey, "key-id")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid scope")
	})

	t.Run("Empty audience - only openid scope", func(t *testing.T) {
		// This should not error - openid adds authserver as audience
		mockDB.On("UserHasProfilePicture", mock.Anything, mock.Anything, mock.Anything).Return(false, nil).Maybe()

		input := &tokenGenerationInput{
			User: &record.User{
				Subject: userSubject,
			},
			Client: &record.Client{
				ClientIdentifier: "test-client",
			},
			Scope:           "openid",
			ACRLevel:        "urn:goiabada:pwd",
			AuthMethods:     []string{"pwd"},
			AuthenticatedAt: now,
		}

		token, err := tokenIssuer.generateAccessTokenCore(context.Background(), nil, settings, input, now, privKey, "key-id")
		require.NoError(t, err)
		assert.NotEmpty(t, token)
		claims := verifyAndDecodeToken(t, token, getTestPublicKey(t))
		assert.Equal(t, "openid", claims["scope"])
	})
}

// TestGenerateAccessTokenCore_MultipleAudiences tests handling of multiple resource audiences
func TestGenerateAccessTokenCore_MultipleAudiences(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", testDataCipher, nil)

	privateKeyBytes := getTestPrivateKey(t)
	publicKeyBytes := getTestPublicKey(t)
	privKey, err := jwt.ParseRSAPrivateKeyFromPEM(privateKeyBytes)
	require.NoError(t, err)

	settings := &record.Settings{
		Issuer:                   "https://test-issuer.com",
		TokenExpirationInSeconds: 600,
	}

	now := time.Now().UTC()
	userSubject := fake.UUID()

	input := &tokenGenerationInput{
		User: &record.User{
			Subject: userSubject,
		},
		Client: &record.Client{
			ClientIdentifier: "test-client",
		},
		Scope:           "resource1:read resource2:write resource3:admin",
		ACRLevel:        "urn:goiabada:pwd",
		AuthMethods:     []string{"pwd"},
		AuthenticatedAt: now,
	}

	token, err := tokenIssuer.generateAccessTokenCore(context.Background(), nil, settings, input, now, privKey, "key-id")
	require.NoError(t, err)

	claims := verifyAndDecodeToken(t, token, publicKeyBytes)
	aud := claims["aud"].([]interface{})
	assert.Len(t, aud, 3)
	assert.Contains(t, aud, "resource1")
	assert.Contains(t, aud, "resource2")
	assert.Contains(t, aud, "resource3")
}

// TestGenerateAccessTokenCore_OptionalClaims tests optional claims (nonce, sid)
func TestGenerateAccessTokenCore_OptionalClaims(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", testDataCipher, nil)

	privateKeyBytes := getTestPrivateKey(t)
	publicKeyBytes := getTestPublicKey(t)
	privKey, err := jwt.ParseRSAPrivateKeyFromPEM(privateKeyBytes)
	require.NoError(t, err)

	settings := &record.Settings{
		Issuer:                   "https://test-issuer.com",
		TokenExpirationInSeconds: 600,
	}

	now := time.Now().UTC()
	userSubject := fake.UUID()

	t.Run("With a nonce in the input and sid", func(t *testing.T) {
		input := &tokenGenerationInput{
			User: &record.User{
				Subject: userSubject,
			},
			Client: &record.Client{
				ClientIdentifier: "test-client",
			},
			Scope:             "resource:read",
			ACRLevel:          "urn:goiabada:pwd",
			AuthMethods:       []string{"pwd"},
			AuthenticatedAt:   now,
			Nonce:             "test-nonce",
			SessionIdentifier: "test-session",
		}

		token, err := tokenIssuer.generateAccessTokenCore(context.Background(), nil, settings, input, now, privKey, "key-id")
		require.NoError(t, err)

		claims := verifyAndDecodeToken(t, token, publicKeyBytes)
		assert.NotContains(t, claims, "nonce", "no access token carries the sign-in's nonce, even when the input has one")
		assert.Equal(t, "test-session", claims["sid"])
	})

	t.Run("Without nonce and sid", func(t *testing.T) {
		input := &tokenGenerationInput{
			User: &record.User{
				Subject: userSubject,
			},
			Client: &record.Client{
				ClientIdentifier: "test-client",
			},
			Scope:           "resource:read",
			ACRLevel:        "urn:goiabada:pwd",
			AuthMethods:     []string{"pwd"},
			AuthenticatedAt: now,
			Nonce:           "",
		}

		token, err := tokenIssuer.generateAccessTokenCore(context.Background(), nil, settings, input, now, privKey, "key-id")
		require.NoError(t, err)

		claims := verifyAndDecodeToken(t, token, publicKeyBytes)
		_, hasNonce := claims["nonce"]
		_, hasSid := claims["sid"]
		assert.False(t, hasNonce, "nonce should not be present when empty")
		assert.False(t, hasSid, "sid should not be present when empty")
	})
}

// TestGenerateIDTokenCore_WithAtHash tests at_hash claim for implicit flow
func TestGenerateIDTokenCore_WithAtHash(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", testDataCipher, nil)

	privateKeyBytes := getTestPrivateKey(t)
	publicKeyBytes := getTestPublicKey(t)
	privKey, err := jwt.ParseRSAPrivateKeyFromPEM(privateKeyBytes)
	require.NoError(t, err)

	mockDB.On("UserHasProfilePicture", mock.Anything, mock.Anything, mock.Anything).Return(false, nil).Maybe()

	settings := &record.Settings{
		Issuer:                   "https://test-issuer.com",
		TokenExpirationInSeconds: 600,
	}

	now := time.Now().UTC()
	userSubject := fake.UUID()

	t.Run("With access token - at_hash included", func(t *testing.T) {
		input := &tokenGenerationInput{
			User: &record.User{
				Subject:   userSubject,
				UpdatedAt: sql.NullTime{Time: now, Valid: true},
			},
			Client: &record.Client{
				ClientIdentifier: "test-client",
			},
			Scope:           "openid",
			ACRLevel:        "urn:goiabada:pwd",
			AuthMethods:     []string{"pwd"},
			AuthenticatedAt: now,
			AccessToken:     "fake-access-token-for-hash",
		}

		token, err := tokenIssuer.generateIDTokenCore(context.Background(), nil, settings, input, now, privKey, "key-id")
		require.NoError(t, err)

		claims := verifyAndDecodeToken(t, token, publicKeyBytes)
		atHash, hasAtHash := claims["at_hash"]
		assert.True(t, hasAtHash, "at_hash should be present when access token is provided")
		assert.NotEmpty(t, atHash)
	})

	t.Run("Without access token - no at_hash", func(t *testing.T) {
		input := &tokenGenerationInput{
			User: &record.User{
				Subject:   userSubject,
				UpdatedAt: sql.NullTime{Time: now, Valid: true},
			},
			Client: &record.Client{
				ClientIdentifier: "test-client",
			},
			Scope:           "openid",
			ACRLevel:        "urn:goiabada:pwd",
			AuthMethods:     []string{"pwd"},
			AuthenticatedAt: now,
			AccessToken:     "",
		}

		token, err := tokenIssuer.generateIDTokenCore(context.Background(), nil, settings, input, now, privKey, "key-id")
		require.NoError(t, err)

		claims := verifyAndDecodeToken(t, token, publicKeyBytes)
		_, hasAtHash := claims["at_hash"]
		assert.False(t, hasAtHash, "at_hash should not be present when access token is empty")
	})
}

// TestGenerateIDTokenCore_GroupsAndAttributes tests groups/attributes with IncludeInIDToken
func TestGenerateIDTokenCore_GroupsAndAttributes(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", testDataCipher, nil)

	privateKeyBytes := getTestPrivateKey(t)
	publicKeyBytes := getTestPublicKey(t)
	privKey, err := jwt.ParseRSAPrivateKeyFromPEM(privateKeyBytes)
	require.NoError(t, err)

	mockDB.On("UserHasProfilePicture", mock.Anything, mock.Anything, mock.Anything).Return(false, nil).Maybe()

	settings := &record.Settings{
		Issuer:                   "https://test-issuer.com",
		TokenExpirationInSeconds: 600,
	}

	now := time.Now().UTC()
	userSubject := fake.UUID()

	user := &record.User{
		Subject:   userSubject,
		UpdatedAt: sql.NullTime{Time: now, Valid: true},
		Groups: []record.Group{
			{GroupIdentifier: "group1", IncludeInIDToken: true, IncludeInAccessToken: false},
			{GroupIdentifier: "group2", IncludeInIDToken: false, IncludeInAccessToken: true},
			{GroupIdentifier: "group3", IncludeInIDToken: true, IncludeInAccessToken: true},
		},
		Attributes: []record.UserAttribute{
			{Key: "attr1", Value: "value1", IncludeInIDToken: true, IncludeInAccessToken: false},
			{Key: "attr2", Value: "value2", IncludeInIDToken: false, IncludeInAccessToken: true},
		},
	}

	input := &tokenGenerationInput{
		User: user,
		Client: &record.Client{
			ClientIdentifier: "test-client",
		},
		Scope:           "openid groups attributes",
		ACRLevel:        "urn:goiabada:pwd",
		AuthMethods:     []string{"pwd"},
		AuthenticatedAt: now,
	}

	token, err := tokenIssuer.generateIDTokenCore(context.Background(), nil, settings, input, now, privKey, "key-id")
	require.NoError(t, err)

	claims := verifyAndDecodeToken(t, token, publicKeyBytes)

	// Check groups - only IncludeInIDToken=true
	groups := claims["groups"].([]interface{})
	assert.Len(t, groups, 2)
	assert.Contains(t, groups, "group1")
	assert.Contains(t, groups, "group3")
	assert.NotContains(t, groups, "group2")

	// Check attributes - only IncludeInIDToken=true
	attrs := claims["attributes"].(map[string]interface{})
	assert.Equal(t, "value1", attrs["attr1"])
	_, hasAttr2 := attrs["attr2"]
	assert.False(t, hasAttr2)
}

// TestGenerateAccessTokenCore_ClientOverrideExpiration tests client-specific token expiration
func TestGenerateAccessTokenCore_ClientOverrideExpiration(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", testDataCipher, nil)

	privateKeyBytes := getTestPrivateKey(t)
	publicKeyBytes := getTestPublicKey(t)
	privKey, err := jwt.ParseRSAPrivateKeyFromPEM(privateKeyBytes)
	require.NoError(t, err)

	settings := &record.Settings{
		Issuer:                   "https://test-issuer.com",
		TokenExpirationInSeconds: 600, // Default 10 minutes
	}

	now := time.Now().UTC()
	userSubject := fake.UUID()

	t.Run("Uses client override when set", func(t *testing.T) {
		input := &tokenGenerationInput{
			User: &record.User{
				Subject: userSubject,
			},
			Client: &record.Client{
				ClientIdentifier:         "override-client",
				TokenExpirationInSeconds: 1800, // 30 minutes override
			},
			Scope:           "resource:read",
			ACRLevel:        "urn:goiabada:pwd",
			AuthMethods:     []string{"pwd"},
			AuthenticatedAt: now,
		}

		token, err := tokenIssuer.generateAccessTokenCore(context.Background(), nil, settings, input, now, privKey, "key-id")
		require.NoError(t, err)

		claims := verifyAndDecodeToken(t, token, publicKeyBytes)
		exp := int64(claims["exp"].(float64))
		iat := int64(claims["iat"].(float64))
		assert.Equal(t, int64(1800), exp-iat, "Token should expire in 1800 seconds (client override)")
	})

	t.Run("Uses settings default when client not set", func(t *testing.T) {
		input := &tokenGenerationInput{
			User: &record.User{
				Subject: userSubject,
			},
			Client: &record.Client{
				ClientIdentifier:         "default-client",
				TokenExpirationInSeconds: 0, // Not set
			},
			Scope:           "resource:read",
			ACRLevel:        "urn:goiabada:pwd",
			AuthMethods:     []string{"pwd"},
			AuthenticatedAt: now,
		}

		token, err := tokenIssuer.generateAccessTokenCore(context.Background(), nil, settings, input, now, privKey, "key-id")
		require.NoError(t, err)

		claims := verifyAndDecodeToken(t, token, publicKeyBytes)
		exp := int64(claims["exp"].(float64))
		iat := int64(claims["iat"].(float64))
		assert.Equal(t, int64(600), exp-iat, "Token should expire in 600 seconds (settings default)")
	})
}

// TestGenerateAccessTokenCore_OIDCClaimsInAccessToken tests includeOpenIDConnectClaimsInAccessToken setting
func TestGenerateAccessTokenCore_OIDCClaimsInAccessToken(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", testDataCipher, nil)

	privateKeyBytes := getTestPrivateKey(t)
	publicKeyBytes := getTestPublicKey(t)
	privKey, err := jwt.ParseRSAPrivateKeyFromPEM(privateKeyBytes)
	require.NoError(t, err)

	now := time.Now().UTC()
	userSubject := fake.UUID()

	mockDB.On("UserHasProfilePicture", mock.Anything, mock.Anything, mock.Anything).Return(false, nil).Maybe()

	t.Run("Global setting ON - includes OIDC claims", func(t *testing.T) {
		settings := &record.Settings{
			Issuer:                                  "https://test-issuer.com",
			TokenExpirationInSeconds:                600,
			IncludeOpenIDConnectClaimsInAccessToken: true,
		}

		input := &tokenGenerationInput{
			User: &record.User{
				Subject:   userSubject,
				Email:     "test@example.com",
				UpdatedAt: sql.NullTime{Time: now, Valid: true},
			},
			Client: &record.Client{
				ClientIdentifier: "test-client",
			},
			Scope:           "openid email resource:read",
			ACRLevel:        "urn:goiabada:pwd",
			AuthMethods:     []string{"pwd"},
			AuthenticatedAt: now,
		}

		token, err := tokenIssuer.generateAccessTokenCore(context.Background(), nil, settings, input, now, privKey, "key-id")
		require.NoError(t, err)

		claims := verifyAndDecodeToken(t, token, publicKeyBytes)
		assert.Equal(t, "test@example.com", claims["email"])
	})

	t.Run("Global setting OFF - no OIDC claims", func(t *testing.T) {
		settings := &record.Settings{
			Issuer:                                  "https://test-issuer.com",
			TokenExpirationInSeconds:                600,
			IncludeOpenIDConnectClaimsInAccessToken: false,
		}

		input := &tokenGenerationInput{
			User: &record.User{
				Subject:   userSubject,
				Email:     "test@example.com",
				UpdatedAt: sql.NullTime{Time: now, Valid: true},
			},
			Client: &record.Client{
				ClientIdentifier: "test-client",
			},
			Scope:           "openid email resource:read",
			ACRLevel:        "urn:goiabada:pwd",
			AuthMethods:     []string{"pwd"},
			AuthenticatedAt: now,
		}

		token, err := tokenIssuer.generateAccessTokenCore(context.Background(), nil, settings, input, now, privKey, "key-id")
		require.NoError(t, err)

		claims := verifyAndDecodeToken(t, token, publicKeyBytes)
		_, hasEmail := claims["email"]
		assert.False(t, hasEmail, "email should not be in access token when OIDC claims disabled")
	})

	t.Run("Client override ON overrides global OFF", func(t *testing.T) {
		settings := &record.Settings{
			Issuer:                                  "https://test-issuer.com",
			TokenExpirationInSeconds:                600,
			IncludeOpenIDConnectClaimsInAccessToken: false,
		}

		input := &tokenGenerationInput{
			User: &record.User{
				Subject:   userSubject,
				Email:     "test@example.com",
				UpdatedAt: sql.NullTime{Time: now, Valid: true},
			},
			Client: &record.Client{
				ClientIdentifier:                        "override-client",
				IncludeOpenIDConnectClaimsInAccessToken: "on",
			},
			Scope:           "openid email resource:read",
			ACRLevel:        "urn:goiabada:pwd",
			AuthMethods:     []string{"pwd"},
			AuthenticatedAt: now,
		}

		token, err := tokenIssuer.generateAccessTokenCore(context.Background(), nil, settings, input, now, privKey, "key-id")
		require.NoError(t, err)

		claims := verifyAndDecodeToken(t, token, publicKeyBytes)
		assert.Equal(t, "test@example.com", claims["email"])
	})

	t.Run("Client override OFF overrides global ON", func(t *testing.T) {
		settings := &record.Settings{
			Issuer:                                  "https://test-issuer.com",
			TokenExpirationInSeconds:                600,
			IncludeOpenIDConnectClaimsInAccessToken: true,
		}

		input := &tokenGenerationInput{
			User: &record.User{
				Subject:   userSubject,
				Email:     "test@example.com",
				UpdatedAt: sql.NullTime{Time: now, Valid: true},
			},
			Client: &record.Client{
				ClientIdentifier:                        "override-client",
				IncludeOpenIDConnectClaimsInAccessToken: "off",
			},
			Scope:           "openid email resource:read",
			ACRLevel:        "urn:goiabada:pwd",
			AuthMethods:     []string{"pwd"},
			AuthenticatedAt: now,
		}

		token, err := tokenIssuer.generateAccessTokenCore(context.Background(), nil, settings, input, now, privKey, "key-id")
		require.NoError(t, err)

		claims := verifyAndDecodeToken(t, token, publicKeyBytes)
		_, hasEmail := claims["email"]
		assert.False(t, hasEmail, "email should not be in access token when client override is off")
	})
}

// TestClaimMapper_CarriesTheCallersContext is the claim path's arm of #386's seam 4. It is the
// one place a token's claims are assembled from a database read, and the read is three hops
// below the entry point that holds the request's context, so a hop that dropped it would be
// invisible at every other seam.
//
// It drives the mapper this package hands its context to rather than a method of its own, since
// #387 moved the claim block to authserver/internal/userclaims. What it holds here is the wiring
// claimMapper performs -- this issuer's port, this issuer's base URL, and the caller's context
// reaching the port through both -- which is exactly what the private method used to do.
//
// The reject arm is the same call without the profile scope: no picture claim is owed, so the
// port is not reached and there is no context to carry.
func TestClaimMapper_CarriesTheCallersContext(t *testing.T) {
	type marker struct{}
	ctx := context.WithValue(context.Background(), marker{}, "the caller's own")
	callersContext := mock.MatchedBy(func(got context.Context) bool {
		return got.Value(marker{}) == "the caller's own"
	})

	user := &record.User{ID: 42, Subject: "sub-42", GivenName: "Ada", FamilyName: "Lovelace"}

	t.Run("the profile scope reads the picture flag under the caller's context", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		mockDB.On("UserHasProfilePicture", callersContext, mock.Anything, int64(42)).Return(true, nil).Once()

		issuer := NewTokenIssuer(mockDB, "https://auth.example.com", testDataCipher, nil)
		claims := jwt.MapClaims{}
		issuer.claimMapper(&record.Settings{AccountHubEnabled: true}, userclaims.InclusionIDToken).AddOpenIDConnectClaims(ctx, nil, claims, user, []string{"openid", "profile"})

		assert.Equal(t, "https://auth.example.com/userinfo/picture/sub-42", claims["picture"])
		assert.Equal(t, "https://auth.example.com/account/profile", claims["profile"])
		mockDB.AssertExpectations(t)
	})

	t.Run("without the profile scope the port is not reached", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)

		issuer := NewTokenIssuer(mockDB, "https://auth.example.com", testDataCipher, nil)
		claims := jwt.MapClaims{}
		issuer.claimMapper(&record.Settings{AccountHubEnabled: true}, userclaims.InclusionIDToken).AddOpenIDConnectClaims(ctx, nil, claims, user, []string{"openid", "email"})

		assert.NotContains(t, claims, "picture")
		mockDB.AssertNotCalled(t, "UserHasProfilePicture", mock.Anything, mock.Anything, mock.Anything)
	})
}

// ============================================================================
// Claim characterization for #387
//
// The three tests below are issuance's half of the characterization decision 6 of #387
// requires before the claims mapper that will serve this package and /userinfo from one
// implementation. Each names a place where the two deliberately disagree today, and the
// counterpart case lives in handlers/handler_userinfo_test.go. They are written against the
// public generation path rather than against the claim block itself, because part of what
// diverges is the scope slice each token type hands it.
// ============================================================================

// issueCharacterizationTokens drives mintAuthorizationCodeTokens once for one scope string
// and returns the decoded ID and access token claims. Both OIDC claim settings are on, so the
// two token types differ only where the code makes them differ.
//
// The profile-picture port is registered only for a scope that carries "profile", so a lookup
// from any other arm fails the case as an unexpected call.
func issueCharacterizationTokens(t *testing.T, scope string, baseURL string, accountHubEnabled bool,
	user *record.User, hasProfilePicture bool) (jwt.MapClaims, jwt.MapClaims) {
	t.Helper()

	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, baseURL, testDataCipher, nil)

	settings := &record.Settings{
		Issuer:                                  "https://test-issuer.com",
		TokenExpirationInSeconds:                600,
		UserSessionIdleTimeoutInSeconds:         1200,
		UserSessionMaxLifetimeInSeconds:         2400,
		IncludeOpenIDConnectClaimsInIDToken:     true,
		IncludeOpenIDConnectClaimsInAccessToken: true,
		AccountHubEnabled:                       accountHubEnabled,
	}
	ctx := context.Background()

	now := time.Now().UTC()
	sessionIdentifier := "test-session-characterization"

	code := &record.Code{
		ID:                1,
		ClientID:          1,
		UserID:            user.ID,
		Scope:             scope,
		AuthenticatedAt:   now.Add(-1 * time.Minute),
		SessionIdentifier: sessionIdentifier,
		ACRLevel:          "urn:goiabada:pwd",
		AuthMethods:       "pwd",
	}
	client := &record.Client{ID: 1, ClientIdentifier: "characterization-client"}

	mockDB.On("CodeLoadClient", mock.Anything, mock.Anything, code).Return(nil)
	code.Client = *client
	mockDB.On("CodeLoadUser", mock.Anything, mock.Anything, code).Return(nil)
	code.User = *user
	scopes := strings.Split(scope, " ")
	if slices.Contains(scopes, "groups") || slices.Contains(scopes, "attributes") {
		mockDB.On("UserLoadGroups", mock.Anything, mock.Anything, &code.User).Return(nil)
	}
	if slices.Contains(scopes, "attributes") {
		mockDB.On("GroupsLoadAttributes", mock.Anything, mock.Anything, code.User.Groups).Return(nil)
		mockDB.On("UserLoadAttributes", mock.Anything, mock.Anything, &code.User).Return(nil)
	}
	if slices.Contains(scopes, "profile") {
		mockDB.On("UserHasProfilePicture", mock.Anything, mock.Anything, user.ID).
			Return(hasProfilePicture, nil)
	}
	expectCodeGrantUserRow(mockDB, code)
	mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).
		Return(&record.UserSession{
			ID:           1,
			UserID:       user.ID,
			Started:      now.Add(-30 * time.Minute),
			LastAccessed: now.Add(-5 * time.Minute),
		}, nil)
	mockDB.On("CreateRefreshToken", mock.Anything, mock.Anything, mock.AnythingOfType("*record.RefreshToken")).
		Return(nil)
	mockDB.On("GetCurrentSigningKey", mock.Anything, mock.Anything).Return(&record.KeyPair{
		KeyIdentifier: "test-key-id",
		PrivateKeyPEM: encryptPEM(t, getTestPrivateKey(t)),
	}, nil)

	response, err := tokenIssuer.mintAuthorizationCodeTokens(ctx, settings, code, "")
	require.NoError(t, err)
	require.NotNil(t, response)

	publicKeyBytes := getTestPublicKey(t)
	idClaims := verifyAndDecodeToken(t, response.IDToken, publicKeyBytes)
	accessClaims := verifyAndDecodeToken(t, response.AccessToken, publicKeyBytes)

	mockDB.AssertExpectations(t)
	return idClaims, accessClaims
}

// updated_at is a profile-scope claim at both token types, which is what OIDC Core 5.4 lists it
// as and what this repository's own documentation has always said it is. This test was written by
// #387 stage 1 as a characterization: it recorded issuance's gate, "any scope beyond openid
// alone", and the access token's extra row on top of it, where a lone openid still carried the
// claim because generateAccessTokenCore then appended authserver:userinfo to the scope slice for
// the audience before the claim block read it. Both were defects rather than choices, and the rows
// below are what each grant carries now that the gate is the profile scope at all three sites.
//
// The two rows that changed are the tripwire the characterization was for: "openid alone" stopped
// disagreeing between the two token types, and "openid email" stopped emitting a profile claim for
// a grant that was never given the profile scope.
func TestClaims_UpdatedAtRidesWithTheProfileScope(t *testing.T) {
	tests := []struct {
		name                    string
		scope                   string
		idTokenHasUpdatedAt     bool
		accessTokenHasUpdatedAt bool
	}{
		{
			// Was id=false, access=true: the same grant, two answers, because only one of the
			// two slices had authserver:userinfo appended to it.
			name:                    "openid alone",
			scope:                   "openid",
			idTokenHasUpdatedAt:     false,
			accessTokenHasUpdatedAt: false,
		},
		{
			// Was true/true: a profile claim with no profile scope granted, on the default path,
			// since IncludeOpenIDConnectClaimsInIDToken is seeded on.
			name:                    "openid email",
			scope:                   "openid email",
			idTokenHasUpdatedAt:     false,
			accessTokenHasUpdatedAt: false,
		},
		{
			name:                    "openid profile",
			scope:                   "openid profile",
			idTokenHasUpdatedAt:     true,
			accessTokenHasUpdatedAt: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			updatedAt := time.Now().UTC().Add(-1 * time.Minute)
			user := &record.User{
				ID:            1,
				Subject:       fake.UUID(),
				Email:         "characterization@example.com",
				EmailVerified: true,
				GivenName:     "Test",
				FamilyName:    "User",
				UpdatedAt:     sql.NullTime{Time: updatedAt, Valid: true},
			}

			idClaims, accessClaims := issueCharacterizationTokens(t, test.scope,
				"http://localhost:8081", true, user, false)

			if test.idTokenHasUpdatedAt {
				assert.InDelta(t, float64(updatedAt.Unix()), idClaims["updated_at"], 0)
			} else {
				assert.NotContains(t, idClaims, "updated_at")
			}

			if test.accessTokenHasUpdatedAt {
				assert.InDelta(t, float64(updatedAt.Unix()), accessClaims["updated_at"], 0)
			} else {
				assert.NotContains(t, accessClaims, "updated_at")
			}
		})
	}
}

// Divergence 3, issuance's side: the include predicate is per token type here, where /userinfo
// reads IncludeInIDToken at all three of its filter sites. A mapper taking one predicate would
// have to pick a token type, which is why #387 makes the predicate an input.
func TestClaimCharacterization_GroupsAndAttributesFollowThePerTokenTypeFlag(t *testing.T) {
	idTokenGroup := record.Group{
		ID:               1,
		GroupIdentifier:  "id-token-group",
		IncludeInIDToken: true, IncludeInAccessToken: false,
		Attributes: []record.GroupAttribute{
			{Key: "idTokenGroupAttr", Value: "idTokenGroupValue",
				IncludeInIDToken: true, IncludeInAccessToken: false},
		},
	}
	accessTokenGroup := record.Group{
		ID:               2,
		GroupIdentifier:  "access-token-group",
		IncludeInIDToken: false, IncludeInAccessToken: true,
		Attributes: []record.GroupAttribute{
			{Key: "accessTokenGroupAttr", Value: "accessTokenGroupValue",
				IncludeInIDToken: false, IncludeInAccessToken: true},
		},
	}

	user := &record.User{
		ID:      1,
		Subject: fake.UUID(),
		Groups:  []record.Group{idTokenGroup, accessTokenGroup},
		Attributes: []record.UserAttribute{
			{Key: "idTokenAttr", Value: "idTokenValue",
				IncludeInIDToken: true, IncludeInAccessToken: false},
			{Key: "accessTokenAttr", Value: "accessTokenValue",
				IncludeInIDToken: false, IncludeInAccessToken: true},
		},
	}

	idClaims, accessClaims := issueCharacterizationTokens(t, "openid groups attributes",
		"http://localhost:8081", true, user, false)

	idGroups, ok := idClaims["groups"].([]interface{})
	require.True(t, ok)
	assert.ElementsMatch(t, []interface{}{"id-token-group"}, idGroups)
	assert.Equal(t, map[string]interface{}{
		"idTokenAttr":      "idTokenValue",
		"idTokenGroupAttr": "idTokenGroupValue",
	}, idClaims["attributes"])

	accessGroups, ok := accessClaims["groups"].([]interface{})
	require.True(t, ok)
	assert.ElementsMatch(t, []interface{}{"access-token-group"}, accessGroups)
	assert.Equal(t, map[string]interface{}{
		"accessTokenAttr":      "accessTokenValue",
		"accessTokenGroupAttr": "accessTokenGroupValue",
	}, accessClaims["attributes"])
}

// Divergence 2, issuance's side: the base URLs are the ones injected into NewTokenIssuer, as
// /userinfo's are the ones its handler was handed (#434). Nothing in this package loads the
// process configuration, so a mapper that read a base URL from anywhere but its input would
// fail this case rather than pass it silently. The profile claim is the admin console's
// /account/profile, the user's profile page, and the picture stays on the auth server, which
// serves it (#527).
func TestClaimCharacterization_ProfileAndPictureComeFromTheInjectedBaseURLs(t *testing.T) {
	sub := fake.UUID()
	user := &record.User{
		ID:         1,
		Subject:    sub,
		GivenName:  "Test",
		FamilyName: "User",
		UpdatedAt:  sql.NullTime{Time: time.Now().UTC(), Valid: true},
	}

	t.Run("AccountHubEnabled true emits authserver profile URL", func(t *testing.T) {
		idClaims, accessClaims := issueCharacterizationTokens(t, "openid profile",
			"https://injected.example", true, user, true)

		for _, claims := range []jwt.MapClaims{idClaims, accessClaims} {
			assert.Equal(t, "https://injected.example/account/profile", claims["profile"])
			assert.Equal(t, "https://injected.example/userinfo/picture/"+sub, claims["picture"])
		}
	})

	t.Run("AccountHubEnabled false omits profile claim completely", func(t *testing.T) {
		idClaims, accessClaims := issueCharacterizationTokens(t, "openid profile",
			"https://injected.example", false, user, true)

		for _, claims := range []jwt.MapClaims{idClaims, accessClaims} {
			_, present := claims["profile"]
			assert.False(t, present, "profile claim key must be omitted when AccountHubEnabled is false")
			assert.Equal(t, "https://injected.example/userinfo/picture/"+sub, claims["picture"])
		}
	})
}

// scopeIsTheGrantIssue is what one flow of TestGenerateTokenResponse_ScopeIsTheGrant issued.
type scopeIsTheGrantIssue struct {
	reportedScope string
	accessToken   string
	idToken       string
	refreshToken  string
	storedRefresh *record.RefreshToken
}

// issueForScopeIsTheGrant runs one flow for one grant on a strict mock stubbed with the loads that
// flow makes. storedRefreshScope is the scope already recorded on the parent refresh token, read only
// by the two refresh flows; the code's scope and the ROPC grant are always the grant itself.
func issueForScopeIsTheGrant(t *testing.T, flow string, grant string, storedRefreshScope string) scopeIsTheGrantIssue {
	t.Helper()

	mockDB := datamocks.NewDatabase(t)
	tokenIssuer := NewTokenIssuer(mockDB, "http://localhost:8081", testDataCipher, nil)

	settings := &record.Settings{
		Issuer:                                  "https://test-issuer.com",
		TokenExpirationInSeconds:                600,
		UserSessionIdleTimeoutInSeconds:         1200,
		UserSessionMaxLifetimeInSeconds:         2400,
		IncludeOpenIDConnectClaimsInIDToken:     true,
		IncludeOpenIDConnectClaimsInAccessToken: true,
		RefreshTokenOfflineIdleTimeoutInSeconds: 1800,
		RefreshTokenOfflineMaxLifetimeInSeconds: 3600,
	}
	ctx := context.Background()
	now := time.Now().UTC()
	sessionIdentifier := "scope-is-the-grant-session"

	user := record.User{
		ID:      1,
		Subject: fake.UUID(),
		Email:   "grant@example.com",
		Groups:  []record.Group{{ID: 10, GroupIdentifier: "grant-group", IncludeInIDToken: true, IncludeInAccessToken: true}},
	}
	client := record.Client{ID: 1, ClientIdentifier: "grant-client"}

	mockDB.On("GetCurrentSigningKey", mock.Anything, mock.Anything).Return(&record.KeyPair{
		KeyIdentifier: "test-key-id",
		PrivateKeyPEM: encryptPEM(t, getTestPrivateKey(t)),
	}, nil)
	grantScopes := strings.Split(grant, " ")
	if slices.Contains(grantScopes, "groups") || slices.Contains(grantScopes, "attributes") || slices.Contains(grantScopes, "roles") {
		mockDB.On("UserLoadGroups", mock.Anything, mock.Anything, mock.Anything).Return(nil)
	}
	if slices.Contains(grantScopes, "attributes") {
		mockDB.On("GroupsLoadAttributes", mock.Anything, mock.Anything, mock.Anything).Return(nil)
		mockDB.On("UserLoadAttributes", mock.Anything, mock.Anything, mock.Anything).Return(nil)
	}
	if slices.Contains(grantScopes, "roles") {
		mockDB.On("GetUserRolesByUserID", mock.Anything, mock.Anything, user.ID).
			Return([]record.UserRole{{ID: 1, UserID: user.ID, RoleID: 50}}, nil)
		mockDB.On("GetGroupRolesByGroupIDs", mock.Anything, mock.Anything, []int64{10}).
			Return(nil, nil)
		mockDB.On("GetRolesByIDs", mock.Anything, mock.Anything, []int64{50}).
			Return([]record.Role{{
				ID:                   50,
				RoleIdentifier:       "grant-role",
				IncludeInIDToken:     true,
				IncludeInAccessToken: true,
				VisibleToAllClients:  true,
			}}, nil)
	}
	// Only a grant with the profile scope asks for the picture, and only a session-bound refresh
	// token asks for the session: both depend on the grant, not the flow.
	mockDB.On("UserHasProfilePicture", mock.Anything, mock.Anything, user.ID).Return(false, nil).Maybe()
	mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(&record.UserSession{
		ID:      1,
		UserID:  user.ID,
		Started: now.Add(-5 * time.Minute),
	}, nil).Maybe()

	var issued scopeIsTheGrantIssue
	captureRefresh := func() {
		mockDB.On("CreateRefreshToken", mock.Anything, mock.Anything, mock.AnythingOfType("*record.RefreshToken")).
			Run(func(args mock.Arguments) {
				issued.storedRefresh = args.Get(2).(*record.RefreshToken)
			}).
			Return(nil)
	}

	code := &record.Code{
		ID:                1,
		ClientID:          client.ID,
		UserID:            user.ID,
		Scope:             grant,
		AuthenticatedAt:   now.Add(-time.Minute),
		SessionIdentifier: sessionIdentifier,
		ACRLevel:          "urn:goiabada:level1",
		AuthMethods:       "pwd",
		Client:            client,
		User:              user,
	}
	parent := &record.RefreshToken{
		ID:                   1,
		RefreshTokenJTI:      "parent-jti",
		FirstRefreshTokenJTI: "first-jti",
		UserID:               sql.NullInt64{Int64: user.ID, Valid: true},
		ClientID:             sql.NullInt64{Int64: client.ID, Valid: true},
		AuthenticatedAt:      sql.NullTime{Time: now.Add(-time.Hour), Valid: true},
		Scope:                storedRefreshScope,
		RefreshTokenType:     TokenTypeOffline.String(),
		MaxLifetime:          sql.NullTime{Time: now.Add(time.Hour), Valid: true},
		User:                 user,
		Client:               client,
	}
	implicit := &ImplicitGrantInput{
		Client:            &client,
		User:              &user,
		Scope:             grant,
		ACRLevel:          "urn:goiabada:level1",
		AuthMethods:       "pwd",
		SessionIdentifier: sessionIdentifier,
		AuthenticatedAt:   now.Add(-time.Minute),
	}

	switch flow {
	case "auth code exchange":
		mockDB.On("CodeLoadClient", mock.Anything, mock.Anything, code).Return(nil)
		mockDB.On("CodeLoadUser", mock.Anything, mock.Anything, code).Return(nil)
		expectCodeGrantUserRow(mockDB, code)
		captureRefresh()
		response, err := tokenIssuer.mintAuthorizationCodeTokens(ctx, settings, code, "")
		require.NoError(t, err)
		issued.reportedScope, issued.accessToken, issued.idToken, issued.refreshToken =
			response.Scope, response.AccessToken, response.IDToken, response.RefreshToken
	case "auth code refresh":
		mockDB.On("CodeLoadClient", mock.Anything, mock.Anything, code).Return(nil)
		mockDB.On("CodeLoadUser", mock.Anything, mock.Anything, code).Return(nil)
		captureRefresh()
		response, err := tokenIssuer.mintCodeRefreshTokens(ctx, nil, settings, code, parent, "", "")
		require.NoError(t, err)
		issued.reportedScope, issued.accessToken, issued.idToken, issued.refreshToken =
			response.Scope, response.AccessToken, response.IDToken, response.RefreshToken
	case "implicit token", "implicit id_token token", "implicit id_token":
		issueAccessToken := flow != "implicit id_token"
		issueIDToken := flow != "implicit token"
		armImplicitTransaction(mockDB, implicit.SessionIdentifier)
		response, err := tokenIssuer.IssueImplicitTx(ctx, settings, implicit, issueAccessToken, issueIDToken)
		require.NoError(t, err)
		issued.reportedScope, issued.accessToken, issued.idToken = response.Scope, response.AccessToken, response.IDToken
	case "ROPC":
		captureRefresh()
		expectPasswordGrantClientRow(mockDB, client.ID, &client)
		response, err := tokenIssuer.IssuePasswordGrant(ctx, settings, &ROPCGrantInput{Client: &client, User: &user, Scope: grant})
		require.NoError(t, err)
		issued.reportedScope, issued.accessToken, issued.idToken, issued.refreshToken =
			response.Scope, response.AccessToken, response.IDToken, response.RefreshToken
	case "ROPC refresh":
		mockDB.On("RefreshTokenLoadUser", mock.Anything, mock.Anything, parent).Return(nil)
		mockDB.On("RefreshTokenLoadClient", mock.Anything, mock.Anything, parent).Return(nil)
		captureRefresh()
		response, err := tokenIssuer.mintROPCRefreshTokens(ctx, nil, settings, parent, "", "")
		require.NoError(t, err)
		issued.reportedScope, issued.accessToken, issued.idToken, issued.refreshToken =
			response.Scope, response.AccessToken, response.IDToken, response.RefreshToken
	default:
		t.Fatalf("unknown flow %q", flow)
	}
	return issued
}

// audienceOf reads aud as a list whether the token wrote one value or several.
func audienceOf(t *testing.T, claims jwt.MapClaims) []string {
	t.Helper()
	switch aud := claims["aud"].(type) {
	case string:
		return []string{aud}
	case []interface{}:
		values := make([]string, 0, len(aud))
		for _, v := range aud {
			values = append(values, v.(string))
		}
		return values
	default:
		t.Fatalf("aud is neither a string nor an array: %#v", claims["aud"])
		return nil
	}
}

// Every flow reports, and writes into the access token's scope claim, exactly the grant. Until #449
// any claim scope appended authserver:userinfo to both, a scope the client never asked for, which a
// refresh echoing the reported scope was then refused for (RFC 6749 section 6 lets a refresh request
// any scope "originally granted"). /userinfo gates on openid now, so the append bought nothing. The
// audience is unchanged: a claim scope still names authserver, whose /userinfo answers it, which a
// groups-only grant needs since it may name no other audience, and since #676 offline_access names it.
func TestGenerateTokenResponse_ScopeIsTheGrant(t *testing.T) {
	grants := []string{
		"openid",
		"openid profile email resource1:read",
		// A claim scope without openid, admitted as before (#449 decision 2).
		"groups",
		"roles",
		"openid roles",
		// No claim scope at all.
		"resource1:read offline_access",
	}
	flows := []string{"auth code exchange", "auth code refresh", "implicit token", "ROPC", "ROPC refresh"}

	publicKeyBytes := getTestPublicKey(t)

	for _, grant := range grants {
		grantScopes := strings.Split(grant, " ")
		// offline_access names authserver too, since the auth server is the one resource it means
		// anything to (#676 decision 3).
		namesAuthServer := slices.ContainsFunc(grantScopes, func(s string) bool {
			return slices.Contains([]string{"openid", "profile", "email", "address", "phone", "groups", "attributes", "roles", "offline_access"}, s)
		})
		for _, flow := range flows {
			t.Run(flow+"/"+grant, func(t *testing.T) {
				issued := issueForScopeIsTheGrant(t, flow, grant, grant)

				assert.Equal(t, grant, issued.reportedScope, "reported scope")
				accessClaims := verifyAndDecodeToken(t, issued.accessToken, publicKeyBytes)
				assert.Equal(t, grant, accessClaims["scope"], "access token scope claim")

				audience := audienceOf(t, accessClaims)
				assert.Equal(t, namesAuthServer, slices.Contains(audience, builtin.AuthServerResourceIdentifier),
					"aud names authserver exactly when the grant has a claim scope or offline_access: %v", audience)
				assert.Equal(t, slices.Contains(grantScopes, "resource1:read"), slices.Contains(audience, "resource1"),
					"aud names resource1 exactly when the grant does: %v", audience)

				if slices.Contains(grantScopes, "groups") {
					assert.Equal(t, []interface{}{"grant-group"}, accessClaims["groups"])
				}
				if slices.Contains(grantScopes, "roles") {
					assert.Equal(t, []interface{}{"grant-role"}, accessClaims["roles"])
				} else {
					assert.NotContains(t, accessClaims, "roles")
				}

				if flow != "implicit token" {
					assert.Equal(t, slices.Contains(grantScopes, "openid"), issued.idToken != "",
						"an ID token is issued exactly when the grant carries openid")
					if issued.idToken != "" && slices.Contains(grantScopes, "roles") {
						idClaims := verifyAndDecodeToken(t, issued.idToken, publicKeyBytes)
						assert.Equal(t, []interface{}{"grant-role"}, idClaims["roles"])
					}
				}

				if flow == "auth code exchange" {
					refreshClaims := verifyAndDecodeToken(t, issued.refreshToken, publicKeyBytes)
					assert.Equal(t, grant, refreshClaims["scope"], "refresh token scope claim")
					assert.NotContains(t, refreshClaims, "roles")
					require.NotNil(t, issued.storedRefresh)
					assert.Equal(t, grant, issued.storedRefresh.Scope, "stored refresh token scope")
				}
			})
		}
	}

	// The two implicit response types that issue an ID token are reachable only with openid, so
	// they run on the openid grants alone. The id_token row issues no access token: it is here
	// because the reported scope's two assignments are one now.
	for _, grant := range []string{"openid", "openid roles", "openid profile email resource1:read"} {
		for _, flow := range []string{"implicit id_token token", "implicit id_token"} {
			t.Run(flow+"/"+grant, func(t *testing.T) {
				issued := issueForScopeIsTheGrant(t, flow, grant, grant)

				assert.Equal(t, grant, issued.reportedScope, "reported scope")
				assert.NotEmpty(t, issued.idToken)
				if slices.Contains(strings.Split(grant, " "), "roles") {
					idClaims := verifyAndDecodeToken(t, issued.idToken, publicKeyBytes)
					assert.Equal(t, []interface{}{"grant-role"}, idClaims["roles"])
				}
				if flow == "implicit id_token" {
					assert.Empty(t, issued.accessToken)
					return
				}
				accessClaims := verifyAndDecodeToken(t, issued.accessToken, publicKeyBytes)
				assert.Equal(t, grant, accessClaims["scope"], "access token scope claim")
				assert.Contains(t, audienceOf(t, accessClaims), builtin.AuthServerResourceIdentifier)
				if slices.Contains(strings.Split(grant, " "), "roles") {
					assert.Equal(t, []interface{}{"grant-role"}, accessClaims["roles"])
				}
			})
		}
	}

	// An auth-code refresh token issued before #449 recorded the decorated scope. The refresh reports
	// and issues the code's grant, and copies the stored scope onto the new refresh token unchanged,
	// because RFC 6749 section 6 requires the new refresh token's scope to be identical; nothing reads
	// it for an auth-code grant, whose validator consults the code's scope.
	t.Run("auth code refresh/legacy stored scope carrying authserver:userinfo", func(t *testing.T) {
		legacyScope := "openid authserver:userinfo"
		issued := issueForScopeIsTheGrant(t, "auth code refresh", "openid", legacyScope)

		assert.Equal(t, "openid", issued.reportedScope)
		accessClaims := verifyAndDecodeToken(t, issued.accessToken, publicKeyBytes)
		assert.Equal(t, "openid", accessClaims["scope"])
		assert.NotEmpty(t, issued.idToken)

		refreshClaims := verifyAndDecodeToken(t, issued.refreshToken, publicKeyBytes)
		assert.Equal(t, legacyScope, refreshClaims["scope"])
		require.NotNil(t, issued.storedRefresh)
		assert.Equal(t, legacyScope, issued.storedRefresh.Scope)
	})
}
