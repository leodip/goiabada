package handlers

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/reqctx"

	"github.com/leodip/goiabada/authserver/internal/dpop"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/render"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestHandleUserInfoGetPost(t *testing.T) {
	t.Run("No validated token in the context", func(t *testing.T) {
		jsonWriter := handlersmocks.NewJSONWriter(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleUserInfoGetPost(jsonWriter, database, auditLogger, testBaseURL, testAdminConsoleBaseURL)

		req, _ := http.NewRequest("GET", "/userinfo", nil)
		rr := httptest.NewRecorder()

		jsonWriter.On("JSONError", rr, req, mock.MatchedBy(func(err error) bool {
			return err.Error() == "unable to get validated token from context"
		})).Return()

		handler.ServeHTTP(rr, req)

		jsonWriter.AssertExpectations(t)
	})

	// Note: "User not authorized" test case is removed because authorization is now handled by middleware

	t.Run("JWTToken without sub claim", func(t *testing.T) {
		jsonWriter := handlersmocks.NewJSONWriter(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleUserInfoGetPost(jsonWriter, database, auditLogger, testBaseURL, testAdminConsoleBaseURL)

		req, _ := http.NewRequest("GET", "/userinfo", nil)
		jwtToken := oauth.JWTToken{
			Claims: map[string]interface{}{
				"scope": "openid",
			},
		}
		ctx := reqctx.WithValidatedToken(req.Context(), jwtToken)
		req = req.WithContext(ctx)
		rr := httptest.NewRecorder()

		jsonWriter.On("JSONError",
			mock.Anything,
			mock.Anything,
			mock.MatchedBy(func(err error) bool {
				return err.Error() == "unable to get the sub claim from the access token"
			}),
		).Return()

		handler.ServeHTTP(rr, req)

		jsonWriter.AssertExpectations(t)
	})

	t.Run("GetUserBySubject returns nil", func(t *testing.T) {
		jsonWriter := handlersmocks.NewJSONWriter(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleUserInfoGetPost(jsonWriter, database, auditLogger, testBaseURL, testAdminConsoleBaseURL)

		req, _ := http.NewRequest("GET", "/userinfo", nil)
		jwtToken := oauth.JWTToken{
			Claims: map[string]interface{}{
				"sub":   "user123",
				"scope": "openid",
			},
		}
		ctx := reqctx.WithValidatedToken(req.Context(), jwtToken)
		req = req.WithContext(ctx)
		rr := httptest.NewRecorder()

		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), "user123").Return(nil, nil)

		jsonWriter.On("JSONError", rr, req, mock.MatchedBy(func(err error) bool {
			return isUserInfoInvalidToken(err, "The user could not be found.")
		})).Return()

		handler.ServeHTTP(rr, req)

		jsonWriter.AssertExpectations(t)
		database.AssertExpectations(t)
	})

	t.Run("User is not enabled", func(t *testing.T) {
		jsonWriter := handlersmocks.NewJSONWriter(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleUserInfoGetPost(jsonWriter, database, auditLogger, testBaseURL, testAdminConsoleBaseURL)

		sub := fake.UUID()

		req, _ := http.NewRequest("GET", "/userinfo", nil)
		jwtToken := oauth.JWTToken{
			Claims: map[string]interface{}{
				"sub":   sub,
				"scope": "openid",
			},
		}
		ctx := reqctx.WithValidatedToken(req.Context(), jwtToken)
		req = req.WithContext(ctx)
		rr := httptest.NewRecorder()

		user := &record.User{ID: 1, Subject: sub, Enabled: false}
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), sub).Return(user, nil)

		auditLogger.On("Log", mock.Anything, audit.EventUserDisabled, map[string]interface{}{
			"user_id": user.ID,
		}).Return()

		jsonWriter.On("JSONError", rr, req, mock.MatchedBy(func(err error) bool {
			return isUserInfoInvalidToken(err, "The user account is disabled.")
		})).Return()

		handler.ServeHTTP(rr, req)

		jsonWriter.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	t.Run("Success path with all claims", func(t *testing.T) {
		jsonWriter := handlersmocks.NewJSONWriter(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleUserInfoGetPost(jsonWriter, database, auditLogger, testBaseURL, testAdminConsoleBaseURL)

		sub := fake.UUID()
		req, _ := http.NewRequest("GET", "/userinfo", nil)
		jwtToken := oauth.JWTToken{
			Claims: map[string]interface{}{
				"sub":   sub,
				"scope": "openid profile email address phone groups attributes",
			},
		}
		ctx := reqctx.WithValidatedToken(req.Context(), jwtToken)
		req = req.WithContext(ctx)
		rr := httptest.NewRecorder()

		birthDate := time.Date(1990, 1, 1, 0, 0, 0, 0, time.UTC)

		group1 := record.Group{ID: 1, GroupIdentifier: "group1", IncludeInIDToken: true}
		groupAttr := record.GroupAttribute{Key: "groupAttr", Value: "groupValue", IncludeInIDToken: true}
		group1.Attributes = []record.GroupAttribute{groupAttr}

		group2 := record.Group{ID: 2, GroupIdentifier: "group2", IncludeInIDToken: true}

		userAttr := record.UserAttribute{Key: "userAttr", Value: "userValue", IncludeInIDToken: true}

		user := &record.User{
			ID:                            1,
			Subject:                       sub,
			Enabled:                       true,
			Username:                      "testuser",
			Email:                         "test@example.com",
			EmailVerified:                 true,
			GivenName:                     "Test",
			MiddleName:                    "Middle",
			FamilyName:                    "User",
			Nickname:                      "Testy",
			Website:                       "https://example.com",
			Gender:                        "male",
			BirthDate:                     sql.NullTime{Time: birthDate, Valid: true},
			ZoneInfo:                      "Europe/London",
			ZoneInfoCountryName:           "United Kingdom",
			Locale:                        "en-GB",
			PhoneNumberCountryUniqueID:    "PRT_0",
			PhoneNumberCountryCallingCode: "+351",
			PhoneNumber:                   "912 345 678",
			PhoneNumberVerified:           true,
			AddressLine1:                  "123 Test St",
			AddressLine2:                  "Apt 4",
			AddressLocality:               "Test City",
			AddressRegion:                 "Test Region",
			AddressPostalCode:             "12345",
			AddressCountry:                "Test Country",
			UpdatedAt:                     sql.NullTime{Time: time.Now(), Valid: true},
			Groups:                        []record.Group{group1, group2},
			Attributes:                    []record.UserAttribute{userAttr},
		}

		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), sub).Return(user, nil)
		database.On("UserLoadGroups", mock.Anything, (*sql.Tx)(nil), user).Return(nil)
		database.On("GroupsLoadAttributes", mock.Anything, (*sql.Tx)(nil), user.Groups).Return(nil)
		database.On("UserLoadAttributes", mock.Anything, (*sql.Tx)(nil), user).Return(nil)
		database.On("UserHasProfilePicture", mock.Anything, (*sql.Tx)(nil), user.ID).Return(false, nil)

		jsonWriter.On("EncodeJSON", rr, req, mock.MatchedBy(func(claims map[string]interface{}) bool {
			assert.Equal(t, sub, claims["sub"])
			assert.Equal(t, user.Username, claims["preferred_username"])
			assert.Equal(t, user.Email, claims["email"])
			assert.Equal(t, user.EmailVerified, claims["email_verified"])
			assert.Equal(t, user.GivenName, claims["given_name"])
			assert.Equal(t, user.MiddleName, claims["middle_name"])
			assert.Equal(t, user.FamilyName, claims["family_name"])
			assert.Equal(t, user.Nickname, claims["nickname"])
			assert.Equal(t, user.Website, claims["website"])
			assert.Equal(t, user.Gender, claims["gender"])
			assert.Equal(t, "1990-01-01", claims["birthdate"])
			assert.Equal(t, user.ZoneInfo, claims["zoneinfo"])
			assert.Equal(t, user.Locale, claims["locale"])
			assert.Equal(t, "+351912345678", claims["phone_number"])
			assert.Equal(t, user.PhoneNumberVerified, claims["phone_number_verified"])
			assert.Equal(t, "Test Middle User", claims["name"])

			// A literal rather than the builder's own output: comparing the handler's
			// own input to the handler's output cannot fail, so this assertion held
			// nothing about how the claim is built. Spelled out, it characterizes the
			// map for #387, which moved the construction off the persistence record and
			// into userclaims.
			assert.Equal(t, map[string]string{
				"street_address": "123 Test St\r\nApt 4",
				"locality":       "Test City",
				"region":         "Test Region",
				"postal_code":    "12345",
				"country":        "Test Country",
				"formatted":      "123 Test St\r\nApt 4\r\nTest City\r\nTest Region\r\n12345\r\nTest Country",
			}, claims["address"])

			assert.Equal(t, user.UpdatedAt.Time.UTC().Unix(), claims["updated_at"])
			assert.ElementsMatch(t, []string{"group1", "group2"}, claims["groups"])
			attributes := claims["attributes"].(map[string]string)
			assert.Equal(t, "userValue", attributes["userAttr"])
			assert.Equal(t, "groupValue", attributes["groupAttr"])
			return true
		})).Return()

		handler.ServeHTTP(rr, req)

		jsonWriter.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	// The four cases below are characterization, written for #387 before the claims mapper
	// that will serve this endpoint and issuance from one implementation. Each pins a place
	// where userinfo and issuance/claims.go deliberately disagree today, so the
	// extraction has to carry the disagreement across as an input rather than merge it away.
	// Their counterparts live in issuance/claims_test.go.

	// Divergence 1, userinfo's side. updated_at sits inside the profile arm here, where
	// issuance emits it for any scope beyond openid alone, so at scope=openid email the two
	// endpoints answer differently. Neither tier reached this before: the success case above
	// asks for every scope at once, where the two sides agree.
	t.Run("userinfo at scope=openid email carries no updated_at", func(t *testing.T) {
		jsonWriter := handlersmocks.NewJSONWriter(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleUserInfoGetPost(jsonWriter, database, auditLogger, testBaseURL, testAdminConsoleBaseURL)

		sub := fake.UUID()
		req := userInfoRequestForScopes(t, sub, "email")
		rr := httptest.NewRecorder()

		user := &record.User{
			ID:            1,
			Subject:       sub,
			Enabled:       true,
			Username:      "testuser",
			Email:         "test@example.com",
			EmailVerified: true,
			GivenName:     "Test",
			FamilyName:    "User",
			AddressLine1:  "123 Test St",
			UpdatedAt:     sql.NullTime{Time: time.Now(), Valid: true},
			Groups:        []record.Group{{ID: 1, GroupIdentifier: "group1", IncludeInIDToken: true}},
			Attributes:    []record.UserAttribute{{Key: "userAttr", Value: "userValue", IncludeInIDToken: true}},
		}

		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), sub).Return(user, nil)

		// None of the profile-picture, group or attribute reads are registered, so asking for any
		// of them on openid email fails the case as an unexpected call.
		jsonWriter.On("EncodeJSON", rr, req, mock.MatchedBy(func(claims map[string]interface{}) bool {
			assert.Equal(t, sub, claims["sub"])
			assert.Equal(t, "test@example.com", claims["email"])
			assert.Equal(t, true, claims["email_verified"])
			for _, absent := range []string{"updated_at", "profile", "picture", "name",
				"preferred_username", "groups", "attributes", "address"} {
				assert.NotContains(t, claims, absent)
			}
			return true
		})).Return()

		handler.ServeHTTP(rr, req)

		jsonWriter.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	// Divergence 1 stated the other way round: the gate is the profile scope, not "any scope
	// but openid". Together with the case above this is userinfo's whole side of it.
	t.Run("userinfo puts updated_at inside the profile arm", func(t *testing.T) {
		jsonWriter := handlersmocks.NewJSONWriter(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleUserInfoGetPost(jsonWriter, database, auditLogger, testBaseURL, testAdminConsoleBaseURL)

		sub := fake.UUID()
		req := userInfoRequestForScopes(t, sub, "profile")
		rr := httptest.NewRecorder()

		updatedAt := time.Now()
		user := &record.User{
			ID:            1,
			Subject:       sub,
			Enabled:       true,
			Username:      "testuser",
			Email:         "test@example.com",
			EmailVerified: true,
			GivenName:     "Test",
			FamilyName:    "User",
			UpdatedAt:     sql.NullTime{Time: updatedAt, Valid: true},
		}

		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), sub).Return(user, nil)
		database.On("UserHasProfilePicture", mock.Anything, (*sql.Tx)(nil), user.ID).Return(false, nil)

		jsonWriter.On("EncodeJSON", rr, req, mock.MatchedBy(func(claims map[string]interface{}) bool {
			assert.Equal(t, updatedAt.UTC().Unix(), claims["updated_at"])
			assert.Equal(t, "Test User", claims["name"])
			assert.NotContains(t, claims, "email")
			assert.NotContains(t, claims, "email_verified")
			return true
		})).Return()

		handler.ServeHTTP(rr, req)

		jsonWriter.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	// Divergence 3, userinfo's side: all three filter sites here read IncludeInIDToken, where
	// issuance reads IncludeInAccessToken in the access token and IncludeInIDToken in the ID
	// token. The success case above cannot show it, because every flag in its fixture is
	// IncludeInIDToken: true.
	t.Run("userinfo filters groups and attributes by IncludeInIDToken", func(t *testing.T) {
		jsonWriter := handlersmocks.NewJSONWriter(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleUserInfoGetPost(jsonWriter, database, auditLogger, testBaseURL, testAdminConsoleBaseURL)

		sub := fake.UUID()
		req := userInfoRequestForScopes(t, sub, "groups attributes")
		rr := httptest.NewRecorder()

		idTokenGroup := record.Group{
			ID: 1, GroupIdentifier: "id-token-group",
			IncludeInIDToken: true, IncludeInAccessToken: false,
			Attributes: []record.GroupAttribute{
				{Key: "idTokenGroupAttr", Value: "idTokenGroupValue",
					IncludeInIDToken: true, IncludeInAccessToken: false},
			},
		}
		accessTokenGroup := record.Group{
			ID: 2, GroupIdentifier: "access-token-group",
			IncludeInIDToken: false, IncludeInAccessToken: true,
			Attributes: []record.GroupAttribute{
				{Key: "accessTokenGroupAttr", Value: "accessTokenGroupValue",
					IncludeInIDToken: false, IncludeInAccessToken: true},
			},
		}

		user := &record.User{
			ID:      1,
			Subject: sub,
			Enabled: true,
			Groups:  []record.Group{idTokenGroup, accessTokenGroup},
			Attributes: []record.UserAttribute{
				{Key: "idTokenAttr", Value: "idTokenValue",
					IncludeInIDToken: true, IncludeInAccessToken: false},
				{Key: "accessTokenAttr", Value: "accessTokenValue",
					IncludeInIDToken: false, IncludeInAccessToken: true},
			},
		}

		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), sub).Return(user, nil)
		database.On("UserLoadGroups", mock.Anything, (*sql.Tx)(nil), user).Return(nil)
		database.On("GroupsLoadAttributes", mock.Anything, (*sql.Tx)(nil), user.Groups).Return(nil)
		database.On("UserLoadAttributes", mock.Anything, (*sql.Tx)(nil), user).Return(nil)

		jsonWriter.On("EncodeJSON", rr, req, mock.MatchedBy(func(claims map[string]interface{}) bool {
			assert.Equal(t, []string{"id-token-group"}, claims["groups"])
			assert.Equal(t, map[string]string{
				"idTokenAttr":      "idTokenValue",
				"idTokenGroupAttr": "idTokenGroupValue",
			}, claims["attributes"])
			return true
		})).Return()

		handler.ServeHTTP(rr, req)

		jsonWriter.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	// Divergence 2, userinfo's side: the base URLs are the ones the handler was handed at
	// construction, as issuance's are the ones injected into NewTokenIssuer (#434). The mapper
	// takes them as inputs rather than reading them back, so each caller keeps the source it has.
	// profile is the admin console's /account/profile, the user's profile page, and picture stays
	// on the auth server, which serves it (#527).
	t.Run("userinfo builds profile and picture from the base URLs it was handed", func(t *testing.T) {
		jsonWriter := handlersmocks.NewJSONWriter(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleUserInfoGetPost(jsonWriter, database, auditLogger, testBaseURL, testAdminConsoleBaseURL)

		sub := fake.UUID()
		req := userInfoRequestForScopes(t, sub, "profile")
		rr := httptest.NewRecorder()

		user := &record.User{
			ID:        1,
			Subject:   sub,
			Enabled:   true,
			GivenName: "Test",
			UpdatedAt: sql.NullTime{Time: time.Now(), Valid: true},
		}

		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), sub).Return(user, nil)
		database.On("UserHasProfilePicture", mock.Anything, (*sql.Tx)(nil), user.ID).Return(true, nil)

		jsonWriter.On("EncodeJSON", rr, req, mock.MatchedBy(func(claims map[string]interface{}) bool {
			assert.Equal(t, "https://admin.test/account/profile", claims["profile"])
			assert.Equal(t, "https://auth.test/userinfo/picture/"+sub, claims["picture"])
			return true
		})).Return()

		handler.ServeHTTP(rr, req)

		jsonWriter.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	t.Run("userinfo at scope=openid groups reads only memberships", func(t *testing.T) {
		jsonWriter := handlersmocks.NewJSONWriter(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleUserInfoGetPost(jsonWriter, database, auditLogger, testBaseURL, testAdminConsoleBaseURL)

		sub := fake.UUID()
		req := userInfoRequestForScopes(t, sub, "groups")
		rr := httptest.NewRecorder()

		user := &record.User{ID: 1, Subject: sub, Enabled: true}
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), sub).Return(user, nil).Once()
		database.On("UserLoadGroups", mock.Anything, (*sql.Tx)(nil), user).
			Run(func(args mock.Arguments) {
				args.Get(2).(*record.User).Groups = []record.Group{
					{ID: 10, GroupIdentifier: "engineering", IncludeInIDToken: true},
				}
			}).
			Return(nil).Once()

		// GroupsLoadAttributes and UserLoadAttributes are not registered, so asking for either
		// on openid groups fails the case.
		jsonWriter.On("EncodeJSON", rr, req, mock.MatchedBy(func(claims map[string]interface{}) bool {
			assert.Equal(t, sub, claims["sub"])
			assert.Equal(t, []string{"engineering"}, claims["groups"])
			assert.NotContains(t, claims, "attributes")
			return true
		})).Return().Once()

		handler.ServeHTTP(rr, req)

		jsonWriter.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	t.Run("userinfo at scope=openid attributes without groups returns user and group attributes", func(t *testing.T) {
		jsonWriter := handlersmocks.NewJSONWriter(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleUserInfoGetPost(jsonWriter, database, auditLogger, testBaseURL, testAdminConsoleBaseURL)

		sub := fake.UUID()
		req := userInfoRequestForScopes(t, sub, "attributes")
		rr := httptest.NewRecorder()

		user := &record.User{ID: 1, Subject: sub, Enabled: true}
		loadedGroups := []record.Group{
			{ID: 10, GroupIdentifier: "engineering", IncludeInIDToken: true},
		}

		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), sub).Return(user, nil).Once()
		database.On("UserLoadGroups", mock.Anything, (*sql.Tx)(nil), user).
			Run(func(args mock.Arguments) {
				args.Get(2).(*record.User).Groups = loadedGroups
			}).
			Return(nil).Once()
		database.On("GroupsLoadAttributes", mock.Anything, (*sql.Tx)(nil), loadedGroups).
			Run(func(args mock.Arguments) {
				groups := args.Get(2).([]record.Group)
				groups[0].Attributes = []record.GroupAttribute{
					{Key: "team", Value: "platform", IncludeInIDToken: true},
				}
			}).
			Return(nil).Once()
		database.On("UserLoadAttributes", mock.Anything, (*sql.Tx)(nil), user).
			Run(func(args mock.Arguments) {
				args.Get(2).(*record.User).Attributes = []record.UserAttribute{
					{Key: "role", Value: "maintainer", IncludeInIDToken: true},
				}
			}).
			Return(nil).Once()

		jsonWriter.On("EncodeJSON", rr, req, mock.MatchedBy(func(claims map[string]interface{}) bool {
			assert.Equal(t, sub, claims["sub"])
			assert.Equal(t, map[string]string{
				"role": "maintainer",
				"team": "platform",
			}, claims["attributes"])
			assert.NotContains(t, claims, "groups")
			return true
		})).Return().Once()

		handler.ServeHTTP(rr, req)

		jsonWriter.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	t.Run("userinfo at scope=openid attributes fails when membership read fails", func(t *testing.T) {
		jsonWriter := handlersmocks.NewJSONWriter(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleUserInfoGetPost(jsonWriter, database, auditLogger, testBaseURL, testAdminConsoleBaseURL)

		sub := fake.UUID()
		req := userInfoRequestForScopes(t, sub, "attributes")
		rr := httptest.NewRecorder()

		readErr := errors.New("membership read failed")
		user := &record.User{ID: 1, Subject: sub, Enabled: true}
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), sub).Return(user, nil).Once()
		database.On("UserLoadGroups", mock.Anything, (*sql.Tx)(nil), user).Return(readErr).Once()
		jsonWriter.On("JSONError", rr, req, readErr).Return().Once()

		handler.ServeHTTP(rr, req)

		jsonWriter.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	t.Run("userinfo at scope=openid roles filters by IncludeInIDToken and validated client id, ignoring untrusted overrides", func(t *testing.T) {
		jsonWriter := handlersmocks.NewJSONWriter(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleUserInfoGetPost(jsonWriter, database, auditLogger, testBaseURL, testAdminConsoleBaseURL)

		sub := fake.UUID()
		// Attempt every untrusted override: query param client_id, token client_id, token
		// client_internal_id, and aud all point at Payroll (client 20), while the session guard
		// validated Blog (client 10).
		req, err := http.NewRequest("GET", "/userinfo?client_id=payroll-app", nil)
		require.NoError(t, err)
		jwtToken := oauth.JWTToken{
			Claims: map[string]interface{}{
				"sub":                sub,
				"scope":              "openid roles",
				"client_id":          "payroll-app",
				"client_internal_id": float64(20),
				"aud":                []interface{}{"authserver", "payroll-app"},
			},
		}
		ctx := reqctx.WithValidatedToken(req.Context(), jwtToken)
		ctx = reqctx.WithValidatedClientID(ctx, 10)
		req = req.WithContext(ctx)
		rr := httptest.NewRecorder()

		user := &record.User{ID: 1, Subject: sub, Enabled: true}
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), sub).Return(user, nil).Once()
		database.On("UserLoadGroups", mock.Anything, (*sql.Tx)(nil), user).
			Run(func(args mock.Arguments) {
				args.Get(2).(*record.User).Groups = []record.Group{
					{ID: 5, GroupIdentifier: "hidden-group", IncludeInIDToken: false, IncludeInAccessToken: false},
				}
			}).Return(nil).Once()
		database.On("GetUserRolesByUserID", mock.Anything, (*sql.Tx)(nil), user.ID).
			Return([]record.UserRole{
				{ID: 1, UserID: user.ID, RoleID: 100},
				{ID: 2, UserID: user.ID, RoleID: 101},
			}, nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{5}).
			Return([]record.GroupRole{
				{ID: 3, GroupID: 5, RoleID: 102},
				{ID: 4, GroupID: 5, RoleID: 103},
			}, nil).Once()
		database.On("GetRolesByIDs", mock.Anything, (*sql.Tx)(nil), []int64{100, 101, 102, 103}).
			Return([]record.Role{
				{ID: 100, RoleIdentifier: "blog-editor", IncludeInIDToken: true, IncludeInAccessToken: true, VisibleToAllClients: true},
				{ID: 101, RoleIdentifier: "payroll-approver", IncludeInIDToken: true, IncludeInAccessToken: true, VisibleToAllClients: false},
				{ID: 102, RoleIdentifier: "access-only-role", IncludeInIDToken: false, IncludeInAccessToken: true, VisibleToAllClients: true},
				{ID: 103, RoleIdentifier: "blog-restricted", IncludeInIDToken: true, IncludeInAccessToken: false, VisibleToAllClients: false},
			}, nil).Once()
		database.On("GetRoleVisibleClientsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{101, 103}).
			Return([]record.RoleVisibleClient{
				{ID: 10, RoleID: 101, ClientID: 20},
				{ID: 11, RoleID: 103, ClientID: 10},
			}, nil).Once()

		jsonWriter.On("EncodeJSON", rr, req, mock.MatchedBy(func(claims map[string]interface{}) bool {
			assert.Equal(t, sub, claims["sub"])
			assert.Equal(t, []string{"blog-editor", "blog-restricted"}, claims["roles"])
			assert.NotContains(t, claims, "groups")
			assert.NotContains(t, claims, "attributes")
			return true
		})).Return().Once()

		handler.ServeHTTP(rr, req)

		jsonWriter.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	t.Run("userinfo with unknown validated client identity cannot disclose restricted roles", func(t *testing.T) {
		jsonWriter := handlersmocks.NewJSONWriter(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleUserInfoGetPost(jsonWriter, database, auditLogger, testBaseURL, testAdminConsoleBaseURL)

		sub := fake.UUID()
		// Token claims client_internal_id 20, but ValidatedClientID is absent from context.
		req, err := http.NewRequest("GET", "/userinfo", nil)
		require.NoError(t, err)
		jwtToken := oauth.JWTToken{
			Claims: map[string]interface{}{
				"sub":                sub,
				"scope":              "openid roles",
				"client_internal_id": float64(20),
			},
		}
		req = req.WithContext(reqctx.WithValidatedToken(req.Context(), jwtToken))
		rr := httptest.NewRecorder()

		user := &record.User{ID: 1, Subject: sub, Enabled: true}
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), sub).Return(user, nil).Once()
		database.On("UserLoadGroups", mock.Anything, (*sql.Tx)(nil), user).Return(nil).Once()
		database.On("GetUserRolesByUserID", mock.Anything, (*sql.Tx)(nil), user.ID).
			Return([]record.UserRole{{ID: 1, UserID: user.ID, RoleID: 101}}, nil).Once()
		database.On("GetRolesByIDs", mock.Anything, (*sql.Tx)(nil), []int64{101}).
			Return([]record.Role{
				{ID: 101, RoleIdentifier: "payroll-approver", IncludeInIDToken: true, VisibleToAllClients: false},
			}, nil).Once()
		database.On("GetRoleVisibleClientsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{101}).
			Return([]record.RoleVisibleClient{{ID: 10, RoleID: 101, ClientID: 20}}, nil).Once()

		jsonWriter.On("EncodeJSON", rr, req, mock.MatchedBy(func(claims map[string]interface{}) bool {
			assert.Equal(t, sub, claims["sub"])
			assert.NotContains(t, claims, "roles")
			return true
		})).Return().Once()

		handler.ServeHTTP(rr, req)

		jsonWriter.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	t.Run("userinfo at scope=openid roles fails when role read fails without partial response", func(t *testing.T) {
		jsonWriter := handlersmocks.NewJSONWriter(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleUserInfoGetPost(jsonWriter, database, auditLogger, testBaseURL, testAdminConsoleBaseURL)

		sub := fake.UUID()
		req := userInfoRequestForScopes(t, sub, "roles")
		req = req.WithContext(reqctx.WithValidatedClientID(req.Context(), 10))
		rr := httptest.NewRecorder()

		readErr := errors.New("role read failed")
		user := &record.User{ID: 1, Subject: sub, Enabled: true}
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), sub).Return(user, nil).Once()
		database.On("UserLoadGroups", mock.Anything, (*sql.Tx)(nil), user).Return(nil).Once()
		database.On("GetUserRolesByUserID", mock.Anything, (*sql.Tx)(nil), user.ID).Return(nil, readErr).Once()
		jsonWriter.On("JSONError", rr, req, readErr).Return().Once()

		handler.ServeHTTP(rr, req)

		jsonWriter.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})
}

// userInfoRequestForScopes builds the /userinfo request the cases above drive, carrying a
// validated token for sub whose scope is openid plus the OIDC scopes named. openid is always
// there because the middleware would refuse the request without it; what each case varies is
// what follows.
func userInfoRequestForScopes(t *testing.T, sub string, oidcScopes string) *http.Request {
	t.Helper()
	scope := "openid"
	if len(oidcScopes) > 0 {
		scope += " " + oidcScopes
	}
	req, err := http.NewRequest("GET", "/userinfo", nil)
	require.NoError(t, err)
	jwtToken := oauth.JWTToken{
		Claims: map[string]interface{}{
			"sub":   sub,
			"scope": scope,
		},
	}
	return req.WithContext(reqctx.WithValidatedToken(req.Context(), jwtToken))
}

// isUserInfoInvalidToken is what both refusal branches of /userinfo now carry: RFC 6750 section
// 3.1's invalid_token, 401, and the challenge that tells the client which error it is, with the
// realm every bearer challenge on this server carries (#435).
//
// errors.As rather than the bare assertion these cases used, so a wrap on the way to JSONError
// could not turn the whole expectation into a panic in a mock matcher (#279 decision 6).
func isUserInfoInvalidToken(err error, description string) bool {
	var detail *oauth.ErrorDetail
	if !errors.As(err, &detail) {
		return false
	}
	return detail.Code() == "invalid_token" &&
		detail.Description() == description &&
		detail.HTTPStatus() == http.StatusUnauthorized &&
		detail.WWWAuthenticate() ==
			`Bearer realm="goiabada", error="invalid_token", error_description="`+description+`"`+`, DPoP realm="goiabada", algs="ES256 ES384 ES512 PS256 PS384 PS512 RS256 RS384 RS512 Ed25519 EdDSA"`
}

// The two cases above assert on the value handed to a mocked writer, which cannot say what a
// client receives. This drives the real render.Renderer, so the status line and the challenge header
// are asserted where the client reads them.
//
// It is the seam decision 14 actually moved: before it, both branches answered 500 server_error
// with no challenge at all, so a client had nothing to distinguish "your token is no good" from
// "this server is broken" and no instruction to obtain a new one (#279 decision 14, seam 8).
func TestHandleUserInfoGetPost_RefusalsAreInvalidTokenOnTheWire(t *testing.T) {
	tests := []struct {
		name        string
		user        *record.User
		description string
	}{
		{
			name:        "the subject has no row",
			user:        nil,
			description: "The user could not be found.",
		},
		{
			name:        "the account is disabled",
			user:        &record.User{ID: 1, Subject: "user123", Enabled: false},
			description: "The user account is disabled.",
		},
	}

	// The challenges name both schemes, Bearer first, with the error in the scheme the token was
	// presented with (RFC 9449 section 7.2, #42 decision 10).
	const dpopChallenge = `DPoP realm="goiabada", algs="ES256 ES384 ES512 PS256 PS384 PS512 RS256 RS384 RS512 Ed25519 EdDSA"`
	schemes := []struct {
		name      string
		viaDPoP   bool
		challenge func(description string) string
	}{
		{"bearer", false, func(description string) string {
			return `Bearer realm="goiabada", error="invalid_token", error_description="` + description + `", ` + dpopChallenge
		}},
		{"dpop", true, func(description string) string {
			return `Bearer realm="goiabada", ` + dpopChallenge + `, error="invalid_token", error_description="` + description + `"`
		}},
	}

	for _, scheme := range schemes {
		for _, test := range tests {
			t.Run(scheme.name+"/"+test.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				// templateFS is nil because JSONError renders no template; a 500 through the
				// page writer would panic here, which is the fail-loud direction.
				handler := HandleUserInfoGetPost(render.New(nil, nil, nil), database, auditLogger, testBaseURL, testAdminConsoleBaseURL)

				req, _ := http.NewRequest("GET", "/userinfo", nil)
				jwtToken := oauth.JWTToken{
					Claims: map[string]interface{}{
						"sub":   "user123",
						"scope": "openid",
					},
				}
				req = req.WithContext(reqctx.WithValidatedToken(req.Context(), jwtToken))
				if scheme.viaDPoP {
					req = req.WithContext(reqctx.WithDPoPProof(req.Context(), &dpop.Proof{Thumbprint: "jkt"}))
				}
				rr := httptest.NewRecorder()

				database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), "user123").Return(test.user, nil)
				if test.user != nil {
					auditLogger.On("Log", mock.Anything, audit.EventUserDisabled, map[string]interface{}{
						"user_id": test.user.ID,
					}).Return()
				}

				handler.ServeHTTP(rr, req)

				assert.Equal(t, http.StatusUnauthorized, rr.Code)
				assert.Equal(t, scheme.challenge(test.description), rr.Header().Get("WWW-Authenticate"))

				var body map[string]interface{}
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
				assert.Equal(t, "invalid_token", body["error"])
				assert.Equal(t, test.description, body["error_description"])
			})
		}
	}
}
