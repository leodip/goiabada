package protocolvalidation

import (
	"context"
	"database/sql"
	"net/http"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	protocolvalidationmocks "github.com/leodip/goiabada/authserver/internal/protocolvalidation/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// TestValidateTokenRequest_RefreshGrant_PasswordGrantTwoFactor pins #949 decision 5 at refresh:
// a live password-grant refresh token whose user has an authenticator is refused 400 invalid_grant,
// "The refresh token is invalid.", reading nothing past liveness.RefreshToken (strict mocks). The
// refusal applies to a live token only, after the replay hand-over, so a retired token of such a
// family still goes on to the redemption's replay containment. A browser sign-in's refresh token is
// never refused for two-factor authentication.
func TestValidateTokenRequest_RefreshGrant_PasswordGrantTwoFactor(t *testing.T) {
	recorded := sql.NullTime{Time: time.Now().UTC().Add(-time.Hour), Valid: true}
	futureMaxLifetime := float64(time.Now().UTC().Add(24 * time.Hour).Unix())
	settings := &record.Settings{
		Issuer:                          currentIssuer,
		UserSessionIdleTimeoutInSeconds: 3600,
		UserSessionMaxLifetimeInSeconds: 86400,
	}

	t.Run("live password-grant token for a user with an authenticator is refused", func(t *testing.T) {
		for _, tc := range []struct {
			name           string
			tokenScope     string
			requestedScope string
		}{
			{"ordinary refresh", "openid profile", ""},
			{"request with scope beyond the grant", "openid", "openid email"},
			{"grant holding only offline_access", "offline_access", ""},
		} {
			t.Run(tc.name, func(t *testing.T) {
				mockDB := datamocks.NewDatabase(t)
				mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
				validator := NewTokenValidator(mockDB, mockTokenParser,
					protocolvalidationmocks.NewPermissionChecker(t), testDataCipher)

				client := &record.Client{ID: 1, ClientIdentifier: "ropc_client", Enabled: true, IsPublic: true}
				user := record.User{ID: 7, Enabled: true, OTPEnabled: true}
				refreshToken := &record.RefreshToken{
					ID:                   21,
					RefreshTokenJTI:      "ropc_jti",
					FirstRefreshTokenJTI: "ropc_family",
					CodeID:               sql.NullInt64{Valid: false},
					UserID:               sql.NullInt64{Int64: 7, Valid: true},
					ClientID:             sql.NullInt64{Int64: 1, Valid: true},
					AuthenticatedAt:      recorded,
					Scope:                tc.tokenScope,
					User:                 user,
					Client:               *client,
				}

				mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "ropc_client").Return(client, nil).Once()
				mockTokenParser.On("DecodeAndValidateTokenString", mock.Anything, "ropc_rt", true).
					Return(&oauth.JWTToken{Claims: jwt.MapClaims{
						"jti": "ropc_jti", "typ": "Offline", "sub": "user-7",
						"iss": currentIssuer, "aud": currentIssuer,
						"offline_access_max_lifetime": futureMaxLifetime,
					}}, nil).Once()
				mockDB.On("GetRefreshTokenByJTI", mock.Anything, mock.Anything, "ropc_jti").Return(refreshToken, nil).Once()
				mockDB.On("RefreshTokenLoadUser", mock.Anything, mock.Anything, refreshToken).Return(nil).Once()
				mockDB.On("RefreshTokenLoadClient", mock.Anything, mock.Anything, refreshToken).Return(nil).Once()
				mockDB.On("IsRefreshTokenFamilyRevoked", mock.Anything, mock.Anything, "ropc_family").Return(false, nil).Once()
				// Strict mock: GetUserBySubject is NOT registered and must not be called.

				grant, err := validator.ValidateTokenRequest(context.Background(), settings, &ValidateTokenRequestInput{
					GrantType:    "refresh_token",
					ClientID:     "ropc_client",
					RefreshToken: "ropc_rt",
					Scope:        tc.requestedScope,
				})

				assert.Nil(t, grant)
				assertRefusal(t, err, wantRefusal{
					code:        "invalid_grant",
					description: "The refresh token is invalid.",
					status:      http.StatusBadRequest,
				})
			})
		}
	})

	t.Run("live password-grant token for a user without an authenticator is accepted", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
		validator := NewTokenValidator(mockDB, mockTokenParser,
			protocolvalidationmocks.NewPermissionChecker(t), testDataCipher)

		client := &record.Client{ID: 1, ClientIdentifier: "ropc_client", Enabled: true, IsPublic: true}
		user := record.User{ID: 7, Enabled: true, OTPEnabled: false}
		refreshToken := &record.RefreshToken{
			ID:                   21,
			RefreshTokenJTI:      "ropc_jti",
			FirstRefreshTokenJTI: "ropc_family",
			CodeID:               sql.NullInt64{Valid: false},
			UserID:               sql.NullInt64{Int64: 7, Valid: true},
			ClientID:             sql.NullInt64{Int64: 1, Valid: true},
			AuthenticatedAt:      recorded,
			Scope:                "openid",
			User:                 user,
			Client:               *client,
		}

		mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "ropc_client").Return(client, nil).Once()
		mockTokenParser.On("DecodeAndValidateTokenString", mock.Anything, "ropc_rt", true).
			Return(&oauth.JWTToken{Claims: jwt.MapClaims{
				"jti": "ropc_jti", "typ": "Offline", "sub": "user-7",
				"iss": currentIssuer, "aud": currentIssuer,
				"offline_access_max_lifetime": futureMaxLifetime,
			}}, nil).Once()
		mockDB.On("GetRefreshTokenByJTI", mock.Anything, mock.Anything, "ropc_jti").Return(refreshToken, nil).Once()
		mockDB.On("RefreshTokenLoadUser", mock.Anything, mock.Anything, refreshToken).Return(nil).Once()
		mockDB.On("RefreshTokenLoadClient", mock.Anything, mock.Anything, refreshToken).Return(nil).Once()
		mockDB.On("IsRefreshTokenFamilyRevoked", mock.Anything, mock.Anything, "ropc_family").Return(false, nil).Once()
		mockDB.On("GetUserBySubject", mock.Anything, mock.Anything, "user-7").Return(&user, nil).Once()

		result, err := validator.ValidateTokenRequest(context.Background(), settings, &ValidateTokenRequestInput{
			GrantType:    "refresh_token",
			ClientID:     "ropc_client",
			RefreshToken: "ropc_rt",
		})

		require.NoError(t, err)
		grant := grantAs[*RefreshTokenGrant](t, result)
		assert.Same(t, refreshToken, grant.RefreshToken)
		assert.True(t, grant.IsROPC)
	})

	t.Run("retired password-grant token for a user with an authenticator still goes to replay containment", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
		validator := NewTokenValidator(mockDB, mockTokenParser,
			protocolvalidationmocks.NewPermissionChecker(t), testDataCipher)

		client := &record.Client{ID: 1, ClientIdentifier: "ropc_client", Enabled: true, IsPublic: true}
		user := record.User{ID: 7, Enabled: true, OTPEnabled: true}
		refreshToken := &record.RefreshToken{
			ID:                   21,
			RefreshTokenJTI:      "ropc_retired_jti",
			FirstRefreshTokenJTI: "ropc_family",
			CodeID:               sql.NullInt64{Valid: false},
			UserID:               sql.NullInt64{Int64: 7, Valid: true},
			ClientID:             sql.NullInt64{Int64: 1, Valid: true},
			AuthenticatedAt:      recorded,
			Scope:                "openid",
			Revoked:              true,
			User:                 user,
			Client:               *client,
		}

		mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "ropc_client").Return(client, nil).Once()
		mockTokenParser.On("DecodeAndValidateTokenString", mock.Anything, "ropc_retired_rt", true).
			Return(&oauth.JWTToken{Claims: jwt.MapClaims{
				"jti": "ropc_retired_jti", "typ": "Offline", "sub": "user-7",
				"iss": currentIssuer, "aud": currentIssuer,
				"offline_access_max_lifetime": futureMaxLifetime,
			}}, nil).Once()
		mockDB.On("GetRefreshTokenByJTI", mock.Anything, mock.Anything, "ropc_retired_jti").Return(refreshToken, nil).Once()
		mockDB.On("RefreshTokenLoadUser", mock.Anything, mock.Anything, refreshToken).Return(nil).Once()
		mockDB.On("RefreshTokenLoadClient", mock.Anything, mock.Anything, refreshToken).Return(nil).Once()

		result, err := validator.ValidateTokenRequest(context.Background(), settings, &ValidateTokenRequestInput{
			GrantType:    "refresh_token",
			ClientID:     "ropc_client",
			RefreshToken: "ropc_retired_rt",
		})

		require.NoError(t, err)
		grant := grantAs[*RefreshTokenGrant](t, result)
		assert.Same(t, refreshToken, grant.RefreshToken)
		assert.True(t, grant.RefreshToken.Revoked, "the redemption must receive the revoked row to contain its family")
		assert.True(t, grant.IsROPC)
	})

	t.Run("browser sign-in refresh token for a user with an authenticator is accepted", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			typ  string
		}{
			{"session-bound refresh token", "Refresh"},
			{"offline refresh token", "Offline"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				mockDB := datamocks.NewDatabase(t)
				mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
				validator := NewTokenValidator(mockDB, mockTokenParser,
					protocolvalidationmocks.NewPermissionChecker(t), testDataCipher)

				clientSecretEncrypted, err := testDataCipher.Encrypt("client_secret")
				require.NoError(t, err)
				client := &record.Client{
					ID: 1, ClientIdentifier: "browser_client", Enabled: true,
					AuthorizationCodeEnabled: true, ClientSecretEncrypted: clientSecretEncrypted,
				}
				user := record.User{ID: 7, Enabled: true, OTPEnabled: true}
				refreshToken := &record.RefreshToken{
					ID:                   31,
					RefreshTokenJTI:      "browser_jti",
					FirstRefreshTokenJTI: "browser_family",
					CodeID:               sql.NullInt64{Int64: 5, Valid: true},
					SessionIdentifier:    "sid-1",
					Code: record.Code{
						ID: 5, ClientID: 1, UserID: 7, Scope: "openid", SessionIdentifier: "sid-1",
						AuthenticatedAt: recorded.Time, User: user,
					},
				}

				now := time.Now().UTC()
				claims := jwt.MapClaims{
					"jti": "browser_jti", "typ": tc.typ, "sub": "user-7",
					"iss": currentIssuer, "aud": currentIssuer,
				}
				if tc.typ == "Offline" {
					claims["offline_access_max_lifetime"] = futureMaxLifetime
				}

				mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "browser_client").Return(client, nil).Once()
				mockTokenParser.On("DecodeAndValidateTokenString", mock.Anything, "browser_rt", true).
					Return(&oauth.JWTToken{Claims: claims}, nil).Once()
				mockDB.On("GetRefreshTokenByJTI", mock.Anything, mock.Anything, "browser_jti").Return(refreshToken, nil).Once()
				mockDB.On("RefreshTokenLoadCode", mock.Anything, mock.Anything, refreshToken).Return(nil).Once()
				mockDB.On("CodeLoadUser", mock.Anything, mock.Anything, &refreshToken.Code).Return(nil).Once()
				mockDB.On("IsRefreshTokenFamilyRevoked", mock.Anything, mock.Anything, "browser_family").Return(false, nil).Once()
				mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "sid-1").
					Return(&record.UserSession{
						ID: 9, SessionIdentifier: "sid-1", UserID: 7,
						Started: now.Add(-10 * time.Minute), LastAccessed: now,
					}, nil).Once()
				mockDB.On("GetUserBySubject", mock.Anything, mock.Anything, "user-7").Return(&user, nil).Once()
				if tc.typ == "Offline" {
					mockDB.On("GetConsentByUserIDAndClientID", mock.Anything, mock.Anything, int64(7), int64(1)).
						Return(&record.UserConsent{Scope: "openid"}, nil).Once()
				}

				result, err := validator.ValidateTokenRequest(context.Background(), settings, &ValidateTokenRequestInput{
					GrantType:    "refresh_token",
					ClientID:     "browser_client",
					ClientSecret: "client_secret",
					RefreshToken: "browser_rt",
				})

				require.NoError(t, err)
				grant := grantAs[*RefreshTokenGrant](t, result)
				assert.Same(t, refreshToken, grant.RefreshToken)
				assert.False(t, grant.IsROPC)
			})
		}
	})

	t.Run("ownership and DPoP binding are checked before two-factor", func(t *testing.T) {
		for _, tc := range []struct {
			name             string
			clientIdentifier string
			binding          string
			wantDesc         string
		}{
			{
				name:             "another client's token",
				clientIdentifier: "stranger",
				wantDesc:         "The refresh token is invalid because it does not belong to the client.",
			},
			{
				name:             "bound token without proof",
				clientIdentifier: "owner",
				binding:          boundKey,
				wantDesc:         BoundRefreshTokenMessage,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				mockDB := datamocks.NewDatabase(t)
				mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
				validator := NewTokenValidator(mockDB, mockTokenParser,
					protocolvalidationmocks.NewPermissionChecker(t), testDataCipher)

				clients := map[string]*record.Client{
					"owner":    {ID: 1, ClientIdentifier: "owner", Enabled: true, IsPublic: true},
					"stranger": {ID: 2, ClientIdentifier: "stranger", Enabled: true, IsPublic: true},
				}
				user := record.User{ID: 7, Enabled: true, OTPEnabled: true}
				refreshToken := &record.RefreshToken{
					ID:                   21,
					RefreshTokenJTI:      "ropc_jti",
					FirstRefreshTokenJTI: "ropc_family",
					CodeID:               sql.NullInt64{Valid: false},
					UserID:               sql.NullInt64{Int64: 7, Valid: true},
					ClientID:             sql.NullInt64{Int64: 1, Valid: true},
					AuthenticatedAt:      recorded,
					Scope:                "openid",
					User:                 user,
					Client:               *clients["owner"],
				}
				if tc.binding != "" {
					refreshToken.DPoPJkt = sql.NullString{String: tc.binding, Valid: true}
				}

				mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, tc.clientIdentifier).
					Return(clients[tc.clientIdentifier], nil).Once()
				mockTokenParser.On("DecodeAndValidateTokenString", mock.Anything, "ropc_rt", true).
					Return(&oauth.JWTToken{Claims: jwt.MapClaims{
						"jti": "ropc_jti", "typ": "Offline", "sub": "user-7",
						"iss": currentIssuer, "aud": currentIssuer,
						"offline_access_max_lifetime": futureMaxLifetime,
					}}, nil).Once()
				mockDB.On("GetRefreshTokenByJTI", mock.Anything, mock.Anything, "ropc_jti").Return(refreshToken, nil).Once()
				mockDB.On("RefreshTokenLoadUser", mock.Anything, mock.Anything, refreshToken).Return(nil).Once()
				mockDB.On("RefreshTokenLoadClient", mock.Anything, mock.Anything, refreshToken).Return(nil).Once()

				grant, err := validator.ValidateTokenRequest(context.Background(), settings, &ValidateTokenRequestInput{
					GrantType:    "refresh_token",
					ClientID:     tc.clientIdentifier,
					RefreshToken: "ropc_rt",
				})

				assert.Nil(t, grant)
				assertRefusal(t, err, wantRefusal{
					code:        "invalid_grant",
					description: tc.wantDesc,
					status:      http.StatusBadRequest,
				})
			})
		}
	})

	t.Run("locked-out authenticator still refuses live password-grant token", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
		validator := NewTokenValidator(mockDB, mockTokenParser,
			protocolvalidationmocks.NewPermissionChecker(t), testDataCipher)

		client := &record.Client{ID: 1, ClientIdentifier: "ropc_client", Enabled: true, IsPublic: true}
		user := record.User{
			ID:                     7,
			Enabled:                true,
			OTPEnabled:             true,
			OTPConsecutiveFailures: record.OTPConsecutiveFailureLimit,
		}
		refreshToken := &record.RefreshToken{
			ID:                   21,
			RefreshTokenJTI:      "ropc_jti",
			FirstRefreshTokenJTI: "ropc_family",
			CodeID:               sql.NullInt64{Valid: false},
			UserID:               sql.NullInt64{Int64: 7, Valid: true},
			ClientID:             sql.NullInt64{Int64: 1, Valid: true},
			AuthenticatedAt:      recorded,
			Scope:                "openid",
			User:                 user,
			Client:               *client,
		}

		mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "ropc_client").Return(client, nil).Once()
		mockTokenParser.On("DecodeAndValidateTokenString", mock.Anything, "ropc_rt", true).
			Return(&oauth.JWTToken{Claims: jwt.MapClaims{
				"jti": "ropc_jti", "typ": "Offline", "sub": "user-7",
				"iss": currentIssuer, "aud": currentIssuer,
				"offline_access_max_lifetime": futureMaxLifetime,
			}}, nil).Once()
		mockDB.On("GetRefreshTokenByJTI", mock.Anything, mock.Anything, "ropc_jti").Return(refreshToken, nil).Once()
		mockDB.On("RefreshTokenLoadUser", mock.Anything, mock.Anything, refreshToken).Return(nil).Once()
		mockDB.On("RefreshTokenLoadClient", mock.Anything, mock.Anything, refreshToken).Return(nil).Once()
		mockDB.On("IsRefreshTokenFamilyRevoked", mock.Anything, mock.Anything, "ropc_family").Return(false, nil).Once()

		grant, err := validator.ValidateTokenRequest(context.Background(), settings, &ValidateTokenRequestInput{
			GrantType:    "refresh_token",
			ClientID:     "ropc_client",
			RefreshToken: "ropc_rt",
		})

		assert.Nil(t, grant)
		assertRefusal(t, err, wantRefusal{
			code:        "invalid_grant",
			description: "The refresh token is invalid.",
			status:      http.StatusBadRequest,
		})
	})

	t.Run("uses shared level-2 holding predicate independent of selection", func(t *testing.T) {
		reg, err := signinmethods.NewRegistryWithDefaults(
			signinmethods.LevelPolicy{Level1: []string{signinmethods.IDPassword}, Level2: nil},
			signinmethods.Method{
				Protocol: signinmethods.Protocol{ID: signinmethods.IDPassword, FactorKinds: signinmethods.FactorKnowledge, AMRValues: []string{"pwd"}},
				Flow: signinmethods.Flow{
					AllowedLevels: signinmethods.Level1,
					Held:          func(u *record.User) bool { return u != nil && u.PasswordHash != "" },
					Step:          signinmethods.Step{State: "level1_password", Path: "/auth/pwd"},
				},
			},
			signinmethods.Method{
				Protocol: signinmethods.Protocol{ID: "security_key", FactorKinds: signinmethods.FactorPossession, AMRValues: []string{"hwk"}},
				Flow: signinmethods.Flow{
					AllowedLevels:      signinmethods.Level2,
					RequiresEnrollment: true,
					Held:               func(u *record.User) bool { return u != nil && u.PhoneNumberVerified },
					Step:               signinmethods.Step{State: "level2_key", Path: "/auth/key"},
				},
			},
		)
		require.NoError(t, err)

		// User holds the unselected non-OTP level-2 method (OTPEnabled is false): ROPC refresh refused.
		mockDB := datamocks.NewDatabase(t)
		mockTokenParser := protocolvalidationmocks.NewTokenParser(t)
		validator := NewTokenValidator(mockDB, mockTokenParser,
			protocolvalidationmocks.NewPermissionChecker(t), testDataCipher).WithRegistry(reg)

		client := &record.Client{ID: 1, ClientIdentifier: "ropc_client", Enabled: true, IsPublic: true}
		keyUser := record.User{ID: 7, Enabled: true, OTPEnabled: false, PhoneNumberVerified: true}
		refreshToken := &record.RefreshToken{
			ID:                   21,
			RefreshTokenJTI:      "ropc_jti",
			FirstRefreshTokenJTI: "ropc_family",
			CodeID:               sql.NullInt64{Valid: false},
			UserID:               sql.NullInt64{Int64: 7, Valid: true},
			ClientID:             sql.NullInt64{Int64: 1, Valid: true},
			AuthenticatedAt:      recorded,
			Scope:                "openid",
			User:                 keyUser,
			Client:               *client,
		}

		mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "ropc_client").Return(client, nil).Once()
		mockTokenParser.On("DecodeAndValidateTokenString", mock.Anything, "ropc_rt", true).
			Return(&oauth.JWTToken{Claims: jwt.MapClaims{
				"jti": "ropc_jti", "typ": "Offline", "sub": "user-7",
				"iss": currentIssuer, "aud": currentIssuer,
				"offline_access_max_lifetime": futureMaxLifetime,
			}}, nil).Once()
		mockDB.On("GetRefreshTokenByJTI", mock.Anything, mock.Anything, "ropc_jti").Return(refreshToken, nil).Once()
		mockDB.On("RefreshTokenLoadUser", mock.Anything, mock.Anything, refreshToken).Return(nil).Once()
		mockDB.On("RefreshTokenLoadClient", mock.Anything, mock.Anything, refreshToken).Return(nil).Once()
		mockDB.On("IsRefreshTokenFamilyRevoked", mock.Anything, mock.Anything, "ropc_family").Return(false, nil).Once()

		grant, err := validator.ValidateTokenRequest(context.Background(), settings, &ValidateTokenRequestInput{
			GrantType:    "refresh_token",
			ClientID:     "ropc_client",
			RefreshToken: "ropc_rt",
		})
		assert.Nil(t, grant)
		assertRefusal(t, err, wantRefusal{
			code:        "invalid_grant",
			description: "The refresh token is invalid.",
			status:      http.StatusBadRequest,
		})

		// User has OTPEnabled=true, holds no registered level-2 method in this registry: ROPC refresh accepted.
		mockDB2 := datamocks.NewDatabase(t)
		mockTokenParser2 := protocolvalidationmocks.NewTokenParser(t)
		validator2 := NewTokenValidator(mockDB2, mockTokenParser2,
			protocolvalidationmocks.NewPermissionChecker(t), testDataCipher).WithRegistry(reg)

		nonHolder := record.User{ID: 8, Enabled: true, OTPEnabled: true, PhoneNumberVerified: false}
		rt2 := &record.RefreshToken{
			ID:                   22,
			RefreshTokenJTI:      "ropc_jti_2",
			FirstRefreshTokenJTI: "ropc_family_2",
			CodeID:               sql.NullInt64{Valid: false},
			UserID:               sql.NullInt64{Int64: 8, Valid: true},
			ClientID:             sql.NullInt64{Int64: 1, Valid: true},
			AuthenticatedAt:      recorded,
			Scope:                "openid",
			User:                 nonHolder,
			Client:               *client,
		}

		mockDB2.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "ropc_client").Return(client, nil).Once()
		mockTokenParser2.On("DecodeAndValidateTokenString", mock.Anything, "ropc_rt_2", true).
			Return(&oauth.JWTToken{Claims: jwt.MapClaims{
				"jti": "ropc_jti_2", "typ": "Offline", "sub": "user-8",
				"iss": currentIssuer, "aud": currentIssuer,
				"offline_access_max_lifetime": futureMaxLifetime,
			}}, nil).Once()
		mockDB2.On("GetRefreshTokenByJTI", mock.Anything, mock.Anything, "ropc_jti_2").Return(rt2, nil).Once()
		mockDB2.On("RefreshTokenLoadUser", mock.Anything, mock.Anything, rt2).Return(nil).Once()
		mockDB2.On("RefreshTokenLoadClient", mock.Anything, mock.Anything, rt2).Return(nil).Once()
		mockDB2.On("IsRefreshTokenFamilyRevoked", mock.Anything, mock.Anything, "ropc_family_2").Return(false, nil).Once()
		mockDB2.On("GetUserBySubject", mock.Anything, mock.Anything, "user-8").Return(&nonHolder, nil).Once()

		res2, err := validator2.ValidateTokenRequest(context.Background(), settings, &ValidateTokenRequestInput{
			GrantType:    "refresh_token",
			ClientID:     "ropc_client",
			RefreshToken: "ropc_rt_2",
		})
		require.NoError(t, err)
		g2 := grantAs[*RefreshTokenGrant](t, res2)
		assert.Same(t, rt2, g2.RefreshToken)
		assert.True(t, g2.IsROPC)
	})
}
