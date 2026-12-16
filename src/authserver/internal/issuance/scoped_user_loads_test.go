package issuance

import (
	"context"
	"database/sql"
	"errors"
	"maps"
	"slices"
	"testing"
	"time"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// Seam 3 of #912 (extended for roles in #1119): every token-minting grant entry point delegates
// group, attribute and role reads to userclaims.LoadGroupsAttributesAndRoles on the transaction
// the grant already uses, decided by the scope the new access and ID tokens carry (the narrowed
// scope on a refresh; the replacement refresh token keeps the original scope and reads none of
// the rows).

func scopedLoadSettings(includeAccessOIDC, includeIDOIDC bool) *record.Settings {
	return &record.Settings{
		Issuer:                                  "https://test-issuer.com",
		TokenExpirationInSeconds:                600,
		UserSessionIdleTimeoutInSeconds:         1200,
		UserSessionMaxLifetimeInSeconds:         2400,
		IncludeOpenIDConnectClaimsInAccessToken: includeAccessOIDC,
		IncludeOpenIDConnectClaimsInIDToken:     includeIDOIDC,
		RefreshTokenOfflineIdleTimeoutInSeconds: 1800,
		RefreshTokenOfflineMaxLifetimeInSeconds: 3600,
		ResourceOwnerPasswordCredentialsEnabled: true,
	}
}

func scopedLoadSigningKey(t *testing.T) *record.KeyPair {
	t.Helper()
	return &record.KeyPair{
		ID:            1,
		KeyIdentifier: "test-key-id",
		PrivateKeyPEM: encryptPEM(t, getTestPrivateKey(t)),
		PublicKeyPEM:  getTestPublicKey(t),
	}
}

func scopedLoadUser(id int64, email string) record.User {
	return record.User{
		ID:            id,
		Subject:       fake.UUID(),
		Email:         email,
		EmailVerified: true,
		Enabled:       true,
	}
}

func scopedLoadCode(now time.Time, scope string, user record.User) *record.Code {
	return &record.Code{
		ID:                2,
		ClientID:          2,
		UserID:            user.ID,
		Scope:             scope,
		AuthenticatedAt:   now.Add(-2 * time.Minute),
		SessionIdentifier: "sid-scoped",
		ACRLevel:          record.ACRLevel1,
		AuthMethods:       "pwd",
		Client:            record.Client{ID: 2, ClientIdentifier: "web-app", AuthorizationCodeEnabled: true},
		User:              user,
	}
}

func scopedLoadCodeRefreshInput(now time.Time, originalScope, requestedScope string, user record.User) *RefreshTokenGrantInput {
	code := *scopedLoadCode(now, originalScope, user)
	return &RefreshTokenGrantInput{
		Client:         &code.Client,
		ScopeRequested: requestedScope,
		RefreshToken: &record.RefreshToken{
			ID:                   7,
			RefreshTokenJTI:      "jti-presented",
			FirstRefreshTokenJTI: "jti-family",
			SessionIdentifier:    code.SessionIdentifier,
			MaxLifetime:          sql.NullTime{Time: now.Add(24 * time.Hour), Valid: true},
			Scope:                originalScope,
			CodeID:               sql.NullInt64{Int64: code.ID, Valid: true},
			Code:                 code,
		},
	}
}

func scopedLoadROPCRefreshInput(now time.Time, originalScope, requestedScope string, user record.User) *RefreshTokenGrantInput {
	ropcOn := true
	client := record.Client{ID: 3, ClientIdentifier: "legacy-app", ResourceOwnerPasswordCredentialsEnabled: &ropcOn}
	return &RefreshTokenGrantInput{
		Client:         &client,
		ScopeRequested: requestedScope,
		IsROPC:         true,
		RefreshToken: &record.RefreshToken{
			ID:                   8,
			RefreshTokenJTI:      "jti-ropc-presented",
			FirstRefreshTokenJTI: "jti-ropc-family",
			UserID:               sql.NullInt64{Int64: user.ID, Valid: true},
			ClientID:             sql.NullInt64{Int64: client.ID, Valid: true},
			Scope:                originalScope,
			RefreshTokenType:     TokenTypeOffline.String(),
			MaxLifetime:          sql.NullTime{Time: now.Add(24 * time.Hour), Valid: true},
			AuthenticatedAt:      sql.NullTime{Time: now.Add(-time.Hour), Valid: true},
			User:                 user,
			Client:               client,
		},
	}
}

func armScopedAttributesReads(mockDB *datamocks.Database, tx *sql.Tx, userID int64,
	includeInAccessToken, includeInIDToken bool, groupAttrVal, userAttrVal string) {

	loadedGroups := []record.Group{
		{
			ID:                   10,
			GroupIdentifier:      "engineering",
			IncludeInAccessToken: includeInAccessToken,
			IncludeInIDToken:     includeInIDToken,
		},
	}
	userByID := mock.MatchedBy(func(u *record.User) bool { return u != nil && u.ID == userID })
	mockDB.On("UserLoadGroups", mock.Anything, tx, userByID).
		Run(func(args mock.Arguments) {
			groupsCopy := make([]record.Group, len(loadedGroups))
			copy(groupsCopy, loadedGroups)
			args.Get(2).(*record.User).Groups = groupsCopy
		}).
		Return(nil).Once()
	mockDB.On("GroupsLoadAttributes", mock.Anything, tx, loadedGroups).
		Run(func(args mock.Arguments) {
			groups := args.Get(2).([]record.Group)
			groups[0].Attributes = []record.GroupAttribute{
				{
					Key:                  "team",
					Value:                groupAttrVal,
					IncludeInAccessToken: includeInAccessToken,
					IncludeInIDToken:     includeInIDToken,
				},
			}
		}).
		Return(nil).Once()
	mockDB.On("UserLoadAttributes", mock.Anything, tx, userByID).
		Run(func(args mock.Arguments) {
			args.Get(2).(*record.User).Attributes = []record.UserAttribute{
				{
					Key:                  "role",
					Value:                userAttrVal,
					IncludeInAccessToken: includeInAccessToken,
					IncludeInIDToken:     includeInIDToken,
				},
			}
		}).
		Return(nil).Once()
}

func assertEmailOnlyTokenClaims(t *testing.T, token string, publicKey []byte, wantEmail string) {
	t.Helper()
	claims := verifyAndDecodeToken(t, token, publicKey)
	assert.Equal(t, wantEmail, claims["email"])
	assert.Equal(t, true, claims["email_verified"])
	assert.NotContains(t, claims, "groups")
	assert.NotContains(t, claims, "attributes")
}

func assertAttributesWithoutGroupsTokenClaims(t *testing.T, token string, publicKey []byte, want map[string]interface{}) {
	t.Helper()
	claims := verifyAndDecodeToken(t, token, publicKey)
	assert.Equal(t, want, claims["attributes"])
	assert.NotContains(t, claims, "groups")
}

// Under openid email, none of the five minting paths (or an implicit ID-token-only response) ask
// the database for groups, group attributes or user attributes: none of those three methods is
// stubbed, so any call fails the strict mock.
func TestScopedUserLoads_EmailOnlySkipsGroupAndAttributeReads(t *testing.T) {
	publicKey := getTestPublicKey(t)
	now := time.Now().UTC()

	t.Run("authorization code exchange", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		issuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)
		user := scopedLoadUser(11, "alice@example.com")
		code := scopedLoadCode(now, "openid email", user)
		code.Nonce = "n-0S6_WzA2Mj"

		mockDB.On("MarkCodeAsUsed", mock.Anything, (*sql.Tx)(nil), code.ID).Return(true, nil).Once()
		mockDB.On("CodeLoadClient", mock.Anything, (*sql.Tx)(nil), code).Return(nil).Once()
		mockDB.On("GetCurrentSigningKey", mock.Anything, (*sql.Tx)(nil)).Return(scopedLoadSigningKey(t), nil).Once()
		mockDB.On("CodeLoadUser", mock.Anything, (*sql.Tx)(nil), code).Return(nil).Once()
		expectCodeGrantUserRow(mockDB, code)
		mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, codeGrantTx, code.SessionIdentifier).
			Return(&record.UserSession{ID: 1, UserID: user.ID, Started: now.Add(-10 * time.Minute)}, nil).Once()
		mockDB.On("CreateRefreshToken", mock.Anything, codeGrantTx, mock.AnythingOfType("*record.RefreshToken")).
			Return(nil).Once()

		resp, err := issuer.IssueAuthorizationCodeGrant(context.Background(), scopedLoadSettings(true, true), code, "")
		require.NoError(t, err)
		assertEmailOnlyTokenClaims(t, resp.AccessToken, publicKey, "alice@example.com")
		idClaims := verifyAndDecodeToken(t, resp.IDToken, publicKey)
		assert.Equal(t, "alice@example.com", idClaims["email"])
		assert.Equal(t, true, idClaims["email_verified"])
		assert.ElementsMatch(t, []string{
			"iss", "sub", "aud", "iat", "nbf", "exp", "jti",
			"auth_time", "acr", "amr", "sid", "nonce", "email", "email_verified",
		}, slices.Collect(maps.Keys(idClaims)), "a code-flow ID token carries exactly these claims")
		mockDB.AssertExpectations(t)
	})

	t.Run("password grant", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		issuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)
		user := scopedLoadUser(12, "alice@example.com")
		client := &record.Client{ID: 3, ClientIdentifier: "legacy-app"}

		mockDB.On("GetCurrentSigningKey", mock.Anything, (*sql.Tx)(nil)).Return(scopedLoadSigningKey(t), nil).Once()
		expectPasswordGrantClientRow(mockDB, client.ID, client)
		mockDB.On("CreateRefreshToken", mock.Anything, passwordGrantTx, mock.AnythingOfType("*record.RefreshToken")).
			Return(nil).Once()

		resp, err := issuer.IssuePasswordGrant(context.Background(), scopedLoadSettings(true, true), &ROPCGrantInput{
			Client: client,
			User:   &user,
			Scope:  "openid email",
		})
		require.NoError(t, err)
		assertEmailOnlyTokenClaims(t, resp.AccessToken, publicKey, "alice@example.com")
		assertEmailOnlyTokenClaims(t, resp.IDToken, publicKey, "alice@example.com")
		mockDB.AssertExpectations(t)
	})

	t.Run("implicit both tokens", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		issuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)
		user := scopedLoadUser(13, "alice@example.com")
		input := &ImplicitGrantInput{
			Client:            &record.Client{ID: 4, ClientIdentifier: "spa"},
			User:              &user,
			Scope:             "openid email",
			ACRLevel:          record.ACRLevel1,
			AuthMethods:       "pwd",
			SessionIdentifier: "sid-implicit-email",
			Nonce:             "nonce-1",
			AuthenticatedAt:   now.Add(-time.Minute),
		}

		armImplicitTransaction(mockDB, input.SessionIdentifier)
		mockDB.On("GetCurrentSigningKey", mock.Anything, issueTx).Return(scopedLoadSigningKey(t), nil).Once()

		resp, err := issuer.IssueImplicitTx(context.Background(), scopedLoadSettings(true, true), input, true, true)
		require.NoError(t, err)
		assertEmailOnlyTokenClaims(t, resp.AccessToken, publicKey, "alice@example.com")
		assertEmailOnlyTokenClaims(t, resp.IDToken, publicKey, "alice@example.com")
		mockDB.AssertExpectations(t)
	})

	t.Run("implicit id_token alone", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		issuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)
		user := scopedLoadUser(14, "alice@example.com")
		input := &ImplicitGrantInput{
			Client:            &record.Client{ID: 4, ClientIdentifier: "spa"},
			User:              &user,
			Scope:             "openid email",
			ACRLevel:          record.ACRLevel1,
			AuthMethods:       "pwd",
			SessionIdentifier: "sid-implicit-id-only",
			Nonce:             "nonce-2",
			AuthenticatedAt:   now.Add(-time.Minute),
		}

		armImplicitTransaction(mockDB, input.SessionIdentifier)
		mockDB.On("GetCurrentSigningKey", mock.Anything, issueTx).Return(scopedLoadSigningKey(t), nil).Once()

		resp, err := issuer.IssueImplicitTx(context.Background(), scopedLoadSettings(false, true), input, false, true)
		require.NoError(t, err)
		assert.Empty(t, resp.AccessToken)
		assertEmailOnlyTokenClaims(t, resp.IDToken, publicKey, "alice@example.com")
		mockDB.AssertExpectations(t)
	})

	t.Run("authorization code refresh", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		sessions := &fakeSessions{session: &record.UserSession{ID: 1, UserID: 15}}
		issuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, sessions)
		user := scopedLoadUser(15, "alice@example.com")
		input := scopedLoadCodeRefreshInput(now, "openid email", "", user)

		armRotation(mockDB, input, true, false, func(string) {})
		mockDB.On("CodeLoadClient", mock.Anything, rotationTx, mock.AnythingOfType("*record.Code")).Return(nil).Once()
		mockDB.On("GetCurrentSigningKey", mock.Anything, rotationTx).Return(scopedLoadSigningKey(t), nil).Once()
		mockDB.On("CodeLoadUser", mock.Anything, rotationTx, mock.AnythingOfType("*record.Code")).Return(nil).Once()
		mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, rotationTx, input.RefreshToken.SessionIdentifier).
			Return(&record.UserSession{ID: 1, UserID: user.ID, Started: now.Add(-10 * time.Minute)}, nil).Once()
		mockDB.On("CreateRefreshToken", mock.Anything, rotationTx, mock.AnythingOfType("*record.RefreshToken")).
			Return(nil).Once()

		resp, _, err := issuer.IssueRefreshTokenGrant(context.Background(), scopedLoadSettings(true, true), input)
		require.NoError(t, err)
		assertEmailOnlyTokenClaims(t, resp.AccessToken, publicKey, "alice@example.com")
		assertEmailOnlyTokenClaims(t, resp.IDToken, publicKey, "alice@example.com")
		mockDB.AssertExpectations(t)
	})

	t.Run("password grant refresh", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		issuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)
		user := scopedLoadUser(16, "alice@example.com")
		input := scopedLoadROPCRefreshInput(now, "openid email", "", user)

		armRotation(mockDB, input, true, false, func(string) {})
		mockDB.On("RefreshTokenLoadUser", mock.Anything, rotationTx, mock.AnythingOfType("*record.RefreshToken")).Return(nil).Once()
		mockDB.On("RefreshTokenLoadClient", mock.Anything, rotationTx, mock.AnythingOfType("*record.RefreshToken")).Return(nil).Once()
		mockDB.On("GetCurrentSigningKey", mock.Anything, rotationTx).Return(scopedLoadSigningKey(t), nil).Once()
		mockDB.On("CreateRefreshToken", mock.Anything, rotationTx, mock.AnythingOfType("*record.RefreshToken")).
			Return(nil).Once()

		resp, _, err := issuer.IssueRefreshTokenGrant(context.Background(), scopedLoadSettings(true, true), input)
		require.NoError(t, err)
		assertEmailOnlyTokenClaims(t, resp.AccessToken, publicKey, "alice@example.com")
		assertEmailOnlyTokenClaims(t, resp.IDToken, publicKey, "alice@example.com")
		mockDB.AssertExpectations(t)
	})
}

// Under openid attributes (without groups), every path loads memberships, the loaded groups'
// attributes, and the user's attributes on the path's own transaction, and puts both the user's
// attribute and their group's attribute in the tokens without writing a groups claim.
func TestScopedUserLoads_AttributesWithoutGroupsLoadsAllThreeAndIncludesGroupAttribute(t *testing.T) {
	publicKey := getTestPublicKey(t)
	now := time.Now().UTC()
	wantAttrs := map[string]interface{}{
		"role": "maintainer",
		"team": "platform",
	}

	t.Run("authorization code exchange", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		issuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)
		user := scopedLoadUser(21, "alice@example.com")
		code := scopedLoadCode(now, "openid attributes", user)

		mockDB.On("MarkCodeAsUsed", mock.Anything, (*sql.Tx)(nil), code.ID).Return(true, nil).Once()
		mockDB.On("CodeLoadClient", mock.Anything, (*sql.Tx)(nil), code).Return(nil).Once()
		mockDB.On("GetCurrentSigningKey", mock.Anything, (*sql.Tx)(nil)).Return(scopedLoadSigningKey(t), nil).Once()
		mockDB.On("CodeLoadUser", mock.Anything, (*sql.Tx)(nil), code).Return(nil).Once()
		armScopedAttributesReads(mockDB, nil, user.ID, true, true, "platform", "maintainer")
		expectCodeGrantUserRow(mockDB, code)
		mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, codeGrantTx, code.SessionIdentifier).
			Return(&record.UserSession{ID: 1, UserID: user.ID, Started: now.Add(-10 * time.Minute)}, nil).Once()
		mockDB.On("CreateRefreshToken", mock.Anything, codeGrantTx, mock.AnythingOfType("*record.RefreshToken")).
			Return(nil).Once()

		resp, err := issuer.IssueAuthorizationCodeGrant(context.Background(), scopedLoadSettings(false, false), code, "")
		require.NoError(t, err)
		assertAttributesWithoutGroupsTokenClaims(t, resp.AccessToken, publicKey, wantAttrs)
		assertAttributesWithoutGroupsTokenClaims(t, resp.IDToken, publicKey, wantAttrs)
		mockDB.AssertExpectations(t)
	})

	t.Run("password grant", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		issuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)
		user := scopedLoadUser(22, "alice@example.com")
		client := &record.Client{ID: 3, ClientIdentifier: "legacy-app"}

		mockDB.On("GetCurrentSigningKey", mock.Anything, (*sql.Tx)(nil)).Return(scopedLoadSigningKey(t), nil).Once()
		armScopedAttributesReads(mockDB, nil, user.ID, true, true, "platform", "maintainer")
		expectPasswordGrantClientRow(mockDB, client.ID, client)
		mockDB.On("CreateRefreshToken", mock.Anything, passwordGrantTx, mock.AnythingOfType("*record.RefreshToken")).
			Return(nil).Once()

		resp, err := issuer.IssuePasswordGrant(context.Background(), scopedLoadSettings(false, false), &ROPCGrantInput{
			Client: client,
			User:   &user,
			Scope:  "openid attributes",
		})
		require.NoError(t, err)
		assertAttributesWithoutGroupsTokenClaims(t, resp.AccessToken, publicKey, wantAttrs)
		assertAttributesWithoutGroupsTokenClaims(t, resp.IDToken, publicKey, wantAttrs)
		mockDB.AssertExpectations(t)
	})

	t.Run("implicit both tokens", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		issuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)
		user := scopedLoadUser(23, "alice@example.com")
		input := &ImplicitGrantInput{
			Client:            &record.Client{ID: 4, ClientIdentifier: "spa"},
			User:              &user,
			Scope:             "openid attributes",
			ACRLevel:          record.ACRLevel1,
			AuthMethods:       "pwd",
			SessionIdentifier: "sid-implicit-attrs",
			Nonce:             "nonce-1",
			AuthenticatedAt:   now.Add(-time.Minute),
		}

		armImplicitTransaction(mockDB, input.SessionIdentifier)
		mockDB.On("GetCurrentSigningKey", mock.Anything, issueTx).Return(scopedLoadSigningKey(t), nil).Once()
		armScopedAttributesReads(mockDB, issueTx, user.ID, true, true, "platform", "maintainer")

		resp, err := issuer.IssueImplicitTx(context.Background(), scopedLoadSettings(false, false), input, true, true)
		require.NoError(t, err)
		assertAttributesWithoutGroupsTokenClaims(t, resp.AccessToken, publicKey, wantAttrs)
		assertAttributesWithoutGroupsTokenClaims(t, resp.IDToken, publicKey, wantAttrs)
		mockDB.AssertExpectations(t)
	})

	t.Run("implicit id_token alone", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		issuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)
		user := scopedLoadUser(24, "alice@example.com")
		input := &ImplicitGrantInput{
			Client:            &record.Client{ID: 4, ClientIdentifier: "spa"},
			User:              &user,
			Scope:             "openid attributes",
			ACRLevel:          record.ACRLevel1,
			AuthMethods:       "pwd",
			SessionIdentifier: "sid-implicit-id-attrs",
			Nonce:             "nonce-2",
			AuthenticatedAt:   now.Add(-time.Minute),
		}

		armImplicitTransaction(mockDB, input.SessionIdentifier)
		mockDB.On("GetCurrentSigningKey", mock.Anything, issueTx).Return(scopedLoadSigningKey(t), nil).Once()
		armScopedAttributesReads(mockDB, issueTx, user.ID, false, true, "platform", "maintainer")

		resp, err := issuer.IssueImplicitTx(context.Background(), scopedLoadSettings(false, false), input, false, true)
		require.NoError(t, err)
		assert.Empty(t, resp.AccessToken)
		assertAttributesWithoutGroupsTokenClaims(t, resp.IDToken, publicKey, wantAttrs)
		mockDB.AssertExpectations(t)
	})

	t.Run("authorization code refresh", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		sessions := &fakeSessions{session: &record.UserSession{ID: 1, UserID: 25}}
		issuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, sessions)
		user := scopedLoadUser(25, "alice@example.com")
		input := scopedLoadCodeRefreshInput(now, "openid attributes", "", user)

		armRotation(mockDB, input, true, false, func(string) {})
		mockDB.On("CodeLoadClient", mock.Anything, rotationTx, mock.AnythingOfType("*record.Code")).Return(nil).Once()
		mockDB.On("GetCurrentSigningKey", mock.Anything, rotationTx).Return(scopedLoadSigningKey(t), nil).Once()
		mockDB.On("CodeLoadUser", mock.Anything, rotationTx, mock.AnythingOfType("*record.Code")).Return(nil).Once()
		armScopedAttributesReads(mockDB, rotationTx, user.ID, true, true, "platform", "maintainer")
		mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, rotationTx, input.RefreshToken.SessionIdentifier).
			Return(&record.UserSession{ID: 1, UserID: user.ID, Started: now.Add(-10 * time.Minute)}, nil).Once()
		mockDB.On("CreateRefreshToken", mock.Anything, rotationTx, mock.AnythingOfType("*record.RefreshToken")).
			Return(nil).Once()

		resp, _, err := issuer.IssueRefreshTokenGrant(context.Background(), scopedLoadSettings(false, false), input)
		require.NoError(t, err)
		assertAttributesWithoutGroupsTokenClaims(t, resp.AccessToken, publicKey, wantAttrs)
		assertAttributesWithoutGroupsTokenClaims(t, resp.IDToken, publicKey, wantAttrs)
		mockDB.AssertExpectations(t)
	})

	t.Run("password grant refresh", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		issuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)
		user := scopedLoadUser(26, "alice@example.com")
		input := scopedLoadROPCRefreshInput(now, "openid attributes", "", user)

		armRotation(mockDB, input, true, false, func(string) {})
		mockDB.On("RefreshTokenLoadUser", mock.Anything, rotationTx, mock.AnythingOfType("*record.RefreshToken")).Return(nil).Once()
		mockDB.On("RefreshTokenLoadClient", mock.Anything, rotationTx, mock.AnythingOfType("*record.RefreshToken")).Return(nil).Once()
		mockDB.On("GetCurrentSigningKey", mock.Anything, rotationTx).Return(scopedLoadSigningKey(t), nil).Once()
		armScopedAttributesReads(mockDB, rotationTx, user.ID, true, true, "platform", "maintainer")
		mockDB.On("CreateRefreshToken", mock.Anything, rotationTx, mock.AnythingOfType("*record.RefreshToken")).
			Return(nil).Once()

		resp, _, err := issuer.IssueRefreshTokenGrant(context.Background(), scopedLoadSettings(false, false), input)
		require.NoError(t, err)
		assertAttributesWithoutGroupsTokenClaims(t, resp.AccessToken, publicKey, wantAttrs)
		assertAttributesWithoutGroupsTokenClaims(t, resp.IDToken, publicKey, wantAttrs)
		mockDB.AssertExpectations(t)
	})
}

// A refresh that narrows openid attributes to openid decides reads from the narrowed scope, so it
// skips all three reads even though the replacement refresh token keeps the original scope
// (RFC 6749 section 6).
func TestScopedUserLoads_NarrowedRefreshFromAttributesToOpenIDSkipsReads(t *testing.T) {
	publicKey := getTestPublicKey(t)
	now := time.Now().UTC()

	t.Run("authorization code refresh", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		sessions := &fakeSessions{session: &record.UserSession{ID: 1, UserID: 31}}
		issuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, sessions)
		user := scopedLoadUser(31, "alice@example.com")
		input := scopedLoadCodeRefreshInput(now, "openid attributes", "openid", user)

		armRotation(mockDB, input, true, false, func(string) {})
		mockDB.On("CodeLoadClient", mock.Anything, rotationTx, mock.AnythingOfType("*record.Code")).Return(nil).Once()
		mockDB.On("GetCurrentSigningKey", mock.Anything, rotationTx).Return(scopedLoadSigningKey(t), nil).Once()
		mockDB.On("CodeLoadUser", mock.Anything, rotationTx, mock.AnythingOfType("*record.Code")).Return(nil).Once()
		mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, rotationTx, input.RefreshToken.SessionIdentifier).
			Return(&record.UserSession{ID: 1, UserID: user.ID, Started: now.Add(-10 * time.Minute)}, nil).Once()
		var stored *record.RefreshToken
		mockDB.On("CreateRefreshToken", mock.Anything, rotationTx, mock.AnythingOfType("*record.RefreshToken")).
			Run(func(args mock.Arguments) { stored = args.Get(2).(*record.RefreshToken) }).
			Return(nil).Once()

		resp, _, err := issuer.IssueRefreshTokenGrant(context.Background(), scopedLoadSettings(false, false), input)
		require.NoError(t, err)
		assert.Equal(t, "openid", resp.Scope)

		accessClaims := verifyAndDecodeToken(t, resp.AccessToken, publicKey)
		assert.Equal(t, "openid", accessClaims["scope"])
		assert.NotContains(t, accessClaims, "groups")
		assert.NotContains(t, accessClaims, "attributes")

		idClaims := verifyAndDecodeToken(t, resp.IDToken, publicKey)
		assert.NotContains(t, idClaims, "groups")
		assert.NotContains(t, idClaims, "attributes")

		refreshClaims := verifyAndDecodeToken(t, resp.RefreshToken, publicKey)
		assert.Equal(t, "openid attributes", refreshClaims["scope"])
		require.NotNil(t, stored)
		assert.Equal(t, "openid attributes", stored.Scope)
		mockDB.AssertExpectations(t)
	})

	t.Run("password grant refresh", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		issuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)
		user := scopedLoadUser(32, "alice@example.com")
		input := scopedLoadROPCRefreshInput(now, "openid attributes", "openid", user)

		armRotation(mockDB, input, true, false, func(string) {})
		mockDB.On("RefreshTokenLoadUser", mock.Anything, rotationTx, mock.AnythingOfType("*record.RefreshToken")).Return(nil).Once()
		mockDB.On("RefreshTokenLoadClient", mock.Anything, rotationTx, mock.AnythingOfType("*record.RefreshToken")).Return(nil).Once()
		mockDB.On("GetCurrentSigningKey", mock.Anything, rotationTx).Return(scopedLoadSigningKey(t), nil).Once()
		var stored *record.RefreshToken
		mockDB.On("CreateRefreshToken", mock.Anything, rotationTx, mock.AnythingOfType("*record.RefreshToken")).
			Run(func(args mock.Arguments) { stored = args.Get(2).(*record.RefreshToken) }).
			Return(nil).Once()

		resp, _, err := issuer.IssueRefreshTokenGrant(context.Background(), scopedLoadSettings(false, false), input)
		require.NoError(t, err)
		assert.Equal(t, "openid", resp.Scope)

		accessClaims := verifyAndDecodeToken(t, resp.AccessToken, publicKey)
		assert.Equal(t, "openid", accessClaims["scope"])
		assert.NotContains(t, accessClaims, "groups")
		assert.NotContains(t, accessClaims, "attributes")

		idClaims := verifyAndDecodeToken(t, resp.IDToken, publicKey)
		assert.NotContains(t, idClaims, "groups")
		assert.NotContains(t, idClaims, "attributes")

		refreshClaims := verifyAndDecodeToken(t, resp.RefreshToken, publicKey)
		assert.Equal(t, "openid attributes", refreshClaims["scope"])
		require.NotNil(t, stored)
		assert.Equal(t, "openid attributes", stored.Scope)
		mockDB.AssertExpectations(t)
	})
}

// A failing membership read under openid attributes still stops minting on every path and returns
// the database error with nothing signed or inserted.
func TestScopedUserLoads_FailingMembershipReadUnderAttributesStopsMinting(t *testing.T) {
	now := time.Now().UTC()
	readErr := errors.New("membership read failed")

	t.Run("authorization code exchange", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		issuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)
		user := scopedLoadUser(41, "alice@example.com")
		code := scopedLoadCode(now, "openid attributes", user)

		mockDB.On("MarkCodeAsUsed", mock.Anything, (*sql.Tx)(nil), code.ID).Return(true, nil).Once()
		mockDB.On("CodeLoadClient", mock.Anything, (*sql.Tx)(nil), code).Return(nil).Once()
		mockDB.On("GetCurrentSigningKey", mock.Anything, (*sql.Tx)(nil)).Return(scopedLoadSigningKey(t), nil).Once()
		mockDB.On("CodeLoadUser", mock.Anything, (*sql.Tx)(nil), code).Return(nil).Once()
		mockDB.On("UserLoadGroups", mock.Anything, (*sql.Tx)(nil), &code.User).Return(readErr).Once()

		resp, err := issuer.IssueAuthorizationCodeGrant(context.Background(), scopedLoadSettings(false, false), code, "")
		require.ErrorIs(t, err, readErr)
		assert.Nil(t, resp)
		mockDB.AssertExpectations(t)
	})

	t.Run("password grant", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		issuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)
		user := scopedLoadUser(42, "alice@example.com")
		client := &record.Client{ID: 3, ClientIdentifier: "legacy-app"}

		mockDB.On("GetCurrentSigningKey", mock.Anything, (*sql.Tx)(nil)).Return(scopedLoadSigningKey(t), nil).Once()
		mockDB.On("UserLoadGroups", mock.Anything, (*sql.Tx)(nil), &user).Return(readErr).Once()

		resp, err := issuer.IssuePasswordGrant(context.Background(), scopedLoadSettings(false, false), &ROPCGrantInput{
			Client: client,
			User:   &user,
			Scope:  "openid attributes",
		})
		require.ErrorIs(t, err, readErr)
		assert.Nil(t, resp)
		mockDB.AssertExpectations(t)
	})

	t.Run("implicit", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		issuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)
		user := scopedLoadUser(43, "alice@example.com")
		input := &ImplicitGrantInput{
			Client:            &record.Client{ID: 4, ClientIdentifier: "spa"},
			User:              &user,
			Scope:             "openid attributes",
			ACRLevel:          record.ACRLevel1,
			AuthMethods:       "pwd",
			SessionIdentifier: "sid-implicit-fail",
			AuthenticatedAt:   now.Add(-time.Minute),
		}

		armImplicitTransaction(mockDB, input.SessionIdentifier)
		mockDB.On("GetCurrentSigningKey", mock.Anything, issueTx).Return(scopedLoadSigningKey(t), nil).Once()
		mockDB.On("UserLoadGroups", mock.Anything, issueTx, &user).Return(readErr).Once()

		resp, err := issuer.IssueImplicitTx(context.Background(), scopedLoadSettings(false, false), input, true, true)
		require.ErrorIs(t, err, readErr)
		assert.Nil(t, resp)
		mockDB.AssertExpectations(t)
	})

	t.Run("authorization code refresh", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		issuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)
		user := scopedLoadUser(44, "alice@example.com")
		input := scopedLoadCodeRefreshInput(now, "openid attributes", "", user)

		armRotation(mockDB, input, true, false, func(string) {})
		mockDB.On("CodeLoadClient", mock.Anything, rotationTx, mock.AnythingOfType("*record.Code")).Return(nil).Once()
		mockDB.On("GetCurrentSigningKey", mock.Anything, rotationTx).Return(scopedLoadSigningKey(t), nil).Once()
		mockDB.On("CodeLoadUser", mock.Anything, rotationTx, mock.AnythingOfType("*record.Code")).Return(nil).Once()
		mockDB.On("UserLoadGroups", mock.Anything, rotationTx, mock.MatchedBy(func(u *record.User) bool { return u.ID == user.ID })).
			Return(readErr).Once()

		resp, _, err := issuer.IssueRefreshTokenGrant(context.Background(), scopedLoadSettings(false, false), input)
		require.ErrorIs(t, err, readErr)
		assert.Nil(t, resp)
		mockDB.AssertExpectations(t)
	})

	t.Run("password grant refresh", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		issuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)
		user := scopedLoadUser(45, "alice@example.com")
		input := scopedLoadROPCRefreshInput(now, "openid attributes", "", user)

		armRotation(mockDB, input, true, false, func(string) {})
		mockDB.On("RefreshTokenLoadUser", mock.Anything, rotationTx, mock.AnythingOfType("*record.RefreshToken")).Return(nil).Once()
		mockDB.On("RefreshTokenLoadClient", mock.Anything, rotationTx, mock.AnythingOfType("*record.RefreshToken")).Return(nil).Once()
		mockDB.On("GetCurrentSigningKey", mock.Anything, rotationTx).Return(scopedLoadSigningKey(t), nil).Once()
		mockDB.On("UserLoadGroups", mock.Anything, rotationTx, mock.MatchedBy(func(u *record.User) bool { return u.ID == user.ID })).
			Return(readErr).Once()

		resp, _, err := issuer.IssueRefreshTokenGrant(context.Background(), scopedLoadSettings(false, false), input)
		require.ErrorIs(t, err, readErr)
		assert.Nil(t, resp)
		mockDB.AssertExpectations(t)
	})
}

// When RunInTransaction reruns a refresh after a deadlock, each attempt reads the user's groups
// and attributes afresh on its own transaction, so the committed tokens carry the second attempt's
// rows rather than stale rows from the rolled-back attempt.
func TestScopedUserLoads_RefreshRerunAfterDeadlockReadsAfresh(t *testing.T) {
	publicKey := getTestPublicKey(t)
	now := time.Now().UTC()
	wantFresh := map[string]interface{}{
		"role": "fresh-role",
		"team": "fresh-team",
	}

	armRotationTwice := func(mockDB *datamocks.Database, input *RefreshTokenGrantInput) {
		datamocks.ExpectRunInTransactionRerun(mockDB, rotationTx)
		mockDB.On("AcquireUserRow", mock.Anything, rotationTx, refreshOwnerUserID(input)).Return(nil).Twice()
		mockDB.On("MarkRefreshTokenAsRevoked", mock.Anything, rotationTx, input.RefreshToken.ID).Return(true, nil).Twice()
		mockDB.On("IsRefreshTokenFamilyRevoked", mock.Anything, rotationTx, input.RefreshToken.FirstRefreshTokenJTI).Return(false, nil).Twice()
		mockDB.On("GetRefreshTokenByID", mock.Anything, rotationTx, input.RefreshToken.ID).
			Return(&record.RefreshToken{ID: input.RefreshToken.ID, Revoked: true, AuthStateGeneration: input.RefreshToken.AuthStateGeneration}, nil).Twice()
	}

	t.Run("authorization code refresh", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		sessions := &fakeSessions{session: &record.UserSession{ID: 1, UserID: 51}}
		issuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, sessions)
		user := scopedLoadUser(51, "alice@example.com")
		input := scopedLoadCodeRefreshInput(now, "openid attributes", "", user)

		armRotationTwice(mockDB, input)
		mockDB.On("CodeLoadClient", mock.Anything, rotationTx, mock.AnythingOfType("*record.Code")).Return(nil).Twice()
		mockDB.On("GetCurrentSigningKey", mock.Anything, rotationTx).Return(scopedLoadSigningKey(t), nil).Twice()
		mockDB.On("CodeLoadUser", mock.Anything, rotationTx, mock.AnythingOfType("*record.Code")).Return(nil).Twice()
		armScopedAttributesReads(mockDB, rotationTx, user.ID, true, true, "stale-team", "stale-role")
		armScopedAttributesReads(mockDB, rotationTx, user.ID, true, true, "fresh-team", "fresh-role")
		mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, rotationTx, input.RefreshToken.SessionIdentifier).
			Return(&record.UserSession{ID: 1, UserID: user.ID, Started: now.Add(-10 * time.Minute)}, nil).Twice()
		mockDB.On("CreateRefreshToken", mock.Anything, rotationTx, mock.AnythingOfType("*record.RefreshToken")).
			Return(nil).Twice()

		resp, _, err := issuer.IssueRefreshTokenGrant(context.Background(), scopedLoadSettings(false, false), input)
		require.NoError(t, err)
		assertAttributesWithoutGroupsTokenClaims(t, resp.AccessToken, publicKey, wantFresh)
		assertAttributesWithoutGroupsTokenClaims(t, resp.IDToken, publicKey, wantFresh)
		mockDB.AssertExpectations(t)
	})

	t.Run("password grant refresh", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		issuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)
		user := scopedLoadUser(52, "alice@example.com")
		input := scopedLoadROPCRefreshInput(now, "openid attributes", "", user)

		armRotationTwice(mockDB, input)
		mockDB.On("RefreshTokenLoadUser", mock.Anything, rotationTx, mock.AnythingOfType("*record.RefreshToken")).Return(nil).Twice()
		mockDB.On("RefreshTokenLoadClient", mock.Anything, rotationTx, mock.AnythingOfType("*record.RefreshToken")).Return(nil).Twice()
		mockDB.On("GetCurrentSigningKey", mock.Anything, rotationTx).Return(scopedLoadSigningKey(t), nil).Twice()
		armScopedAttributesReads(mockDB, rotationTx, user.ID, true, true, "stale-team", "stale-role")
		armScopedAttributesReads(mockDB, rotationTx, user.ID, true, true, "fresh-team", "fresh-role")
		mockDB.On("CreateRefreshToken", mock.Anything, rotationTx, mock.AnythingOfType("*record.RefreshToken")).
			Return(nil).Twice()

		resp, _, err := issuer.IssueRefreshTokenGrant(context.Background(), scopedLoadSettings(false, false), input)
		require.NoError(t, err)
		assertAttributesWithoutGroupsTokenClaims(t, resp.AccessToken, publicKey, wantFresh)
		assertAttributesWithoutGroupsTokenClaims(t, resp.IDToken, publicKey, wantFresh)
		mockDB.AssertExpectations(t)
	})
}

func armScopedRolesReads(mockDB *datamocks.Database, tx *sql.Tx, userID, clientID int64,
	directIdent, restrictedIdent string) {

	loadedGroups := []record.Group{
		{ID: 10, GroupIdentifier: "hidden-group", IncludeInAccessToken: false, IncludeInIDToken: false},
	}
	userByID := mock.MatchedBy(func(u *record.User) bool { return u != nil && u.ID == userID })
	mockDB.On("UserLoadGroups", mock.Anything, tx, userByID).
		Run(func(args mock.Arguments) {
			groupsCopy := make([]record.Group, len(loadedGroups))
			copy(groupsCopy, loadedGroups)
			args.Get(2).(*record.User).Groups = groupsCopy
		}).
		Return(nil).Once()
	mockDB.On("GetUserRolesByUserID", mock.Anything, tx, userID).
		Return([]record.UserRole{{ID: 1, UserID: userID, RoleID: 100}}, nil).Once()
	mockDB.On("GetGroupRolesByGroupIDs", mock.Anything, tx, []int64{10}).
		Return([]record.GroupRole{{ID: 2, GroupID: 10, RoleID: 101}}, nil).Once()
	mockDB.On("GetRolesByIDs", mock.Anything, tx, []int64{100, 101}).
		Return([]record.Role{
			{ID: 100, RoleIdentifier: directIdent, IncludeInIDToken: true, IncludeInAccessToken: true, VisibleToAllClients: true},
			{ID: 101, RoleIdentifier: restrictedIdent, IncludeInIDToken: true, IncludeInAccessToken: true, VisibleToAllClients: false},
		}, nil).Once()
	mockDB.On("GetRoleVisibleClientsByRoleIDs", mock.Anything, tx, []int64{101}).
		Return([]record.RoleVisibleClient{{ID: 5, RoleID: 101, ClientID: clientID}}, nil).Once()
}

// Under openid roles, every user minting path reads memberships, direct and group roles, role rows
// and visibility links on its own transaction, skips attribute reads, and emits client-filtered
// roles into access and ID tokens without writing groups or attributes.
func TestScopedUserLoads_RolesLoadsRolesWithoutAttributesAcrossAllUserGrants(t *testing.T) {
	publicKey := getTestPublicKey(t)
	now := time.Now().UTC()
	wantRoles := []interface{}{"blog-editor", "payroll-approver"}

	assertRolesOnly := func(t *testing.T, token string) {
		t.Helper()
		claims := verifyAndDecodeToken(t, token, publicKey)
		assert.Equal(t, wantRoles, claims["roles"])
		assert.NotContains(t, claims, "groups")
		assert.NotContains(t, claims, "attributes")
	}

	t.Run("authorization code exchange", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		issuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)
		user := scopedLoadUser(61, "alice@example.com")
		code := scopedLoadCode(now, "openid roles", user)

		mockDB.On("MarkCodeAsUsed", mock.Anything, (*sql.Tx)(nil), code.ID).Return(true, nil).Once()
		mockDB.On("CodeLoadClient", mock.Anything, (*sql.Tx)(nil), code).Return(nil).Once()
		mockDB.On("GetCurrentSigningKey", mock.Anything, (*sql.Tx)(nil)).Return(scopedLoadSigningKey(t), nil).Once()
		mockDB.On("CodeLoadUser", mock.Anything, (*sql.Tx)(nil), code).Return(nil).Once()
		armScopedRolesReads(mockDB, nil, user.ID, code.Client.ID, "blog-editor", "payroll-approver")
		expectCodeGrantUserRow(mockDB, code)
		mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, codeGrantTx, code.SessionIdentifier).
			Return(&record.UserSession{ID: 1, UserID: user.ID, Started: now.Add(-10 * time.Minute)}, nil).Once()
		mockDB.On("CreateRefreshToken", mock.Anything, codeGrantTx, mock.AnythingOfType("*record.RefreshToken")).
			Return(nil).Once()

		resp, err := issuer.IssueAuthorizationCodeGrant(context.Background(), scopedLoadSettings(false, false), code, "")
		require.NoError(t, err)
		assertRolesOnly(t, resp.AccessToken)
		assertRolesOnly(t, resp.IDToken)
		mockDB.AssertExpectations(t)
	})

	t.Run("password grant", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		issuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)
		user := scopedLoadUser(62, "alice@example.com")
		client := &record.Client{ID: 3, ClientIdentifier: "legacy-app"}

		mockDB.On("GetCurrentSigningKey", mock.Anything, (*sql.Tx)(nil)).Return(scopedLoadSigningKey(t), nil).Once()
		armScopedRolesReads(mockDB, nil, user.ID, client.ID, "blog-editor", "payroll-approver")
		expectPasswordGrantClientRow(mockDB, client.ID, client)
		mockDB.On("CreateRefreshToken", mock.Anything, passwordGrantTx, mock.AnythingOfType("*record.RefreshToken")).
			Return(nil).Once()

		resp, err := issuer.IssuePasswordGrant(context.Background(), scopedLoadSettings(false, false), &ROPCGrantInput{
			Client: client,
			User:   &user,
			Scope:  "openid roles",
		})
		require.NoError(t, err)
		assertRolesOnly(t, resp.AccessToken)
		assertRolesOnly(t, resp.IDToken)
		mockDB.AssertExpectations(t)
	})

	t.Run("implicit both tokens", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		issuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)
		user := scopedLoadUser(63, "alice@example.com")
		input := &ImplicitGrantInput{
			Client:            &record.Client{ID: 4, ClientIdentifier: "spa"},
			User:              &user,
			Scope:             "openid roles",
			ACRLevel:          record.ACRLevel1,
			AuthMethods:       "pwd",
			SessionIdentifier: "sid-implicit-roles",
			Nonce:             "nonce-1",
			AuthenticatedAt:   now.Add(-time.Minute),
		}

		armImplicitTransaction(mockDB, input.SessionIdentifier)
		mockDB.On("GetCurrentSigningKey", mock.Anything, issueTx).Return(scopedLoadSigningKey(t), nil).Once()
		armScopedRolesReads(mockDB, issueTx, user.ID, input.Client.ID, "blog-editor", "payroll-approver")

		resp, err := issuer.IssueImplicitTx(context.Background(), scopedLoadSettings(false, false), input, true, true)
		require.NoError(t, err)
		assertRolesOnly(t, resp.AccessToken)
		assertRolesOnly(t, resp.IDToken)
		mockDB.AssertExpectations(t)
	})

	t.Run("authorization code refresh", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		sessions := &fakeSessions{session: &record.UserSession{ID: 1, UserID: 64}}
		issuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, sessions)
		user := scopedLoadUser(64, "alice@example.com")
		input := scopedLoadCodeRefreshInput(now, "openid roles", "", user)

		armRotation(mockDB, input, true, false, func(string) {})
		mockDB.On("CodeLoadClient", mock.Anything, rotationTx, mock.AnythingOfType("*record.Code")).Return(nil).Once()
		mockDB.On("GetCurrentSigningKey", mock.Anything, rotationTx).Return(scopedLoadSigningKey(t), nil).Once()
		mockDB.On("CodeLoadUser", mock.Anything, rotationTx, mock.AnythingOfType("*record.Code")).Return(nil).Once()
		armScopedRolesReads(mockDB, rotationTx, user.ID, input.Client.ID, "blog-editor", "payroll-approver")
		mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, rotationTx, input.RefreshToken.SessionIdentifier).
			Return(&record.UserSession{ID: 1, UserID: user.ID, Started: now.Add(-10 * time.Minute)}, nil).Once()
		mockDB.On("CreateRefreshToken", mock.Anything, rotationTx, mock.AnythingOfType("*record.RefreshToken")).
			Return(nil).Once()

		resp, _, err := issuer.IssueRefreshTokenGrant(context.Background(), scopedLoadSettings(false, false), input)
		require.NoError(t, err)
		assertRolesOnly(t, resp.AccessToken)
		assertRolesOnly(t, resp.IDToken)
		assert.NotContains(t, verifyAndDecodeToken(t, resp.RefreshToken, publicKey), "roles")
		mockDB.AssertExpectations(t)
	})

	t.Run("password grant refresh", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		issuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)
		user := scopedLoadUser(65, "alice@example.com")
		input := scopedLoadROPCRefreshInput(now, "openid roles", "", user)

		armRotation(mockDB, input, true, false, func(string) {})
		mockDB.On("RefreshTokenLoadUser", mock.Anything, rotationTx, mock.AnythingOfType("*record.RefreshToken")).Return(nil).Once()
		mockDB.On("RefreshTokenLoadClient", mock.Anything, rotationTx, mock.AnythingOfType("*record.RefreshToken")).Return(nil).Once()
		mockDB.On("GetCurrentSigningKey", mock.Anything, rotationTx).Return(scopedLoadSigningKey(t), nil).Once()
		armScopedRolesReads(mockDB, rotationTx, user.ID, input.Client.ID, "blog-editor", "payroll-approver")
		mockDB.On("CreateRefreshToken", mock.Anything, rotationTx, mock.AnythingOfType("*record.RefreshToken")).
			Return(nil).Once()

		resp, _, err := issuer.IssueRefreshTokenGrant(context.Background(), scopedLoadSettings(false, false), input)
		require.NoError(t, err)
		assertRolesOnly(t, resp.AccessToken)
		assertRolesOnly(t, resp.IDToken)
		assert.NotContains(t, verifyAndDecodeToken(t, resp.RefreshToken, publicKey), "roles")
		mockDB.AssertExpectations(t)
	})

	t.Run("narrowed refresh dropping roles skips role reads", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		sessions := &fakeSessions{session: &record.UserSession{ID: 1, UserID: 66}}
		issuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, sessions)
		user := scopedLoadUser(66, "alice@example.com")
		input := scopedLoadCodeRefreshInput(now, "openid roles", "openid", user)

		armRotation(mockDB, input, true, false, func(string) {})
		mockDB.On("CodeLoadClient", mock.Anything, rotationTx, mock.AnythingOfType("*record.Code")).Return(nil).Once()
		mockDB.On("GetCurrentSigningKey", mock.Anything, rotationTx).Return(scopedLoadSigningKey(t), nil).Once()
		mockDB.On("CodeLoadUser", mock.Anything, rotationTx, mock.AnythingOfType("*record.Code")).Return(nil).Once()
		mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, rotationTx, input.RefreshToken.SessionIdentifier).
			Return(&record.UserSession{ID: 1, UserID: user.ID, Started: now.Add(-10 * time.Minute)}, nil).Once()
		mockDB.On("CreateRefreshToken", mock.Anything, rotationTx, mock.AnythingOfType("*record.RefreshToken")).
			Return(nil).Once()

		resp, _, err := issuer.IssueRefreshTokenGrant(context.Background(), scopedLoadSettings(false, false), input)
		require.NoError(t, err)
		assert.NotContains(t, verifyAndDecodeToken(t, resp.AccessToken, publicKey), "roles")
		assert.NotContains(t, verifyAndDecodeToken(t, resp.IDToken, publicKey), "roles")
		assert.Equal(t, "openid roles", verifyAndDecodeToken(t, resp.RefreshToken, publicKey)["scope"])
		mockDB.AssertExpectations(t)
	})
}
