package userclaims

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/phonecountries"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// idTokenMapper is the shape /userinfo and the ID token share: the ID token's include flag, the
// auth server's base URL, and live settings with the Account Hub enabled.
func idTokenMapper(db Database) Mapper {
	return Mapper{Database: db, BaseURL: "http://localhost:8081",
		Settings:  &record.Settings{AccountHubEnabled: true},
		Inclusion: InclusionIDToken}
}

// TestAddOpenIDConnectClaims is the table that came with the code from
// issuance/token_issuer_test.go, where it drove the private addOpenIdConnectClaimsFromUser. Its
// three non-profile rows carried updated_at until the gate became the profile scope: that was
// issuance's "anything beyond a lone openid" rule, and it put a profile claim in a response that
// had not been granted the profile scope.
func TestAddOpenIDConnectClaims(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	mapper := idTokenMapper(mockDB)
	now := time.Now().UTC()

	// Set up mock for profile picture check - it will be called for tests with profile scope
	mockDB.On("UserHasProfilePicture", mock.Anything, mock.Anything, mock.Anything).Return(false, nil).Maybe()

	testCases := []struct {
		name     string
		user     *record.User
		scopes   []string
		expected jwt.MapClaims
	}{
		{
			name: "Full scope",
			user: &record.User{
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
				Locale:                        "sw-CD",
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
			},
			scopes: []string{"openid", "profile", "email", "address", "phone"},
			expected: jwt.MapClaims{
				"name":                  "Test Middle User",
				"given_name":            "Test",
				"middle_name":           "Middle",
				"family_name":           "User",
				"nickname":              "Testy",
				"preferred_username":    "testuser",
				"profile":               "http://localhost:8081/account/profile",
				"website":               "https://test.com",
				"gender":                "male",
				"birthdate":             "1990-01-01",
				"zoneinfo":              "Europe/London",
				"locale":                "sw-CD",
				"email":                 "test@example.com",
				"email_verified":        true,
				"phone_number":          "+351912345678",
				"phone_number_verified": true,
				"updated_at":            now.Add(-1 * time.Hour).Unix(),
			},
		},
		{
			name: "Minimal scope",
			user: &record.User{
				Email:     "minimal@example.com",
				Locale:    "sw-CD",
				UpdatedAt: sql.NullTime{Time: now.Add(-1 * time.Hour), Valid: true},
			},
			scopes:   []string{"openid"},
			expected: jwt.MapClaims{},
		},
		{
			name: "Profile scope only",
			user: &record.User{
				Username:   "profileuser",
				GivenName:  "Profile",
				FamilyName: "User",
				UpdatedAt:  sql.NullTime{Time: now.Add(-1 * time.Hour), Valid: true},
			},
			scopes: []string{"openid", "profile"},
			expected: jwt.MapClaims{
				"name":               "Profile User",
				"given_name":         "Profile",
				"family_name":        "User",
				"preferred_username": "profileuser",
				"profile":            "http://localhost:8081/account/profile",
				"updated_at":         now.Add(-1 * time.Hour).Unix(),
			},
		},
		{
			// The name claim is written family name first, with no space, for a name in kanji (#662
			// decision 1); the three parts it is written from do not change.
			name: "Profile scope with a name in kanji",
			user: &record.User{
				Username:   "yamada",
				GivenName:  "太郎",
				FamilyName: "山田",
				UpdatedAt:  sql.NullTime{Time: now.Add(-1 * time.Hour), Valid: true},
			},
			scopes: []string{"openid", "profile"},
			expected: jwt.MapClaims{
				"name":               "山田太郎",
				"given_name":         "太郎",
				"family_name":        "山田",
				"preferred_username": "yamada",
				"profile":            "http://localhost:8081/account/profile",
				"updated_at":         now.Add(-1 * time.Hour).Unix(),
			},
		},
		{
			name: "Email scope only",
			user: &record.User{
				Email:         "email@example.com",
				EmailVerified: true,
				UpdatedAt:     sql.NullTime{Time: now.Add(-1 * time.Hour), Valid: true},
			},
			scopes: []string{"openid", "email"},
			expected: jwt.MapClaims{
				"email":          "email@example.com",
				"email_verified": true,
			},
		},
		{
			name: "Empty email omits email and email_verified when unverified",
			user: &record.User{
				Username:      "noemail-unverified",
				Email:         "",
				EmailVerified: false,
				UpdatedAt:     sql.NullTime{Time: now.Add(-1 * time.Hour), Valid: true},
			},
			scopes: []string{"openid", "email", "profile"},
			expected: jwt.MapClaims{
				"preferred_username": "noemail-unverified",
				"profile":            "http://localhost:8081/account/profile",
				"updated_at":         now.Add(-1 * time.Hour).Unix(),
			},
		},
		{
			name: "Empty email omits email and email_verified even when EmailVerified is true",
			user: &record.User{
				Username:      "noemail-verified",
				Email:         "",
				EmailVerified: true,
				UpdatedAt:     sql.NullTime{Time: now.Add(-1 * time.Hour), Valid: true},
			},
			scopes: []string{"openid", "email", "profile"},
			expected: jwt.MapClaims{
				"preferred_username": "noemail-verified",
				"profile":            "http://localhost:8081/account/profile",
				"updated_at":         now.Add(-1 * time.Hour).Unix(),
			},
		},
		{
			name: "Address scope only",
			user: &record.User{
				AddressLine1:      "456 Address St",
				AddressLocality:   "Addressville",
				AddressRegion:     "Addressshire",
				AddressPostalCode: "AD1 3SS",
				AddressCountry:    "Addressland",
				UpdatedAt:         sql.NullTime{Time: now.Add(-1 * time.Hour), Valid: true},
			},
			scopes:   []string{"openid", "address"},
			expected: jwt.MapClaims{},
		},
		{
			name: "Phone scope only",
			user: &record.User{
				PhoneNumberCountryUniqueID:    "USA_0",
				PhoneNumberCountryCallingCode: "+1",
				PhoneNumber:                   "555-123-4567",
				PhoneNumberVerified:           false,
				UpdatedAt:                     sql.NullTime{Time: now.Add(-1 * time.Hour), Valid: true},
			},
			scopes: []string{"openid", "phone"},
			expected: jwt.MapClaims{
				"phone_number":          "+15551234567",
				"phone_number_verified": false,
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			claims := make(jwt.MapClaims)

			mapper.AddOpenIDConnectClaims(context.Background(), nil, claims, tc.user, tc.scopes)

			for key, expectedValue := range tc.expected {
				assert.Equal(t, expectedValue, claims[key], "Mismatch for claim: %s", key)
			}

			if slices.Contains(tc.scopes, "profile") {
				assert.NotZero(t, claims["updated_at"], "updated_at rides with the profile scope")
			}

			// Check for address claim separately
			if slices.Contains(tc.scopes, "address") {
				address, ok := claims["address"].(map[string]string)
				assert.True(t, ok, "Address claim should be of type map[string]string")
				if ok {
					assert.Equal(t, tc.user.AddressLine1+"\r\n"+tc.user.AddressLine2, address["street_address"])
					assert.Equal(t, tc.user.AddressLocality, address["locality"])
					assert.Equal(t, tc.user.AddressRegion, address["region"])
					assert.Equal(t, tc.user.AddressPostalCode, address["postal_code"])
					assert.Equal(t, tc.user.AddressCountry, address["country"])
					expectedFormatted := strings.TrimSpace(tc.user.AddressLine1 + "\r\n" + tc.user.AddressLine2 + "\r\n" +
						tc.user.AddressLocality + "\r\n" + tc.user.AddressRegion + "\r\n" +
						tc.user.AddressPostalCode + "\r\n" + tc.user.AddressCountry)
					assert.Equal(t, expectedFormatted, address["formatted"])
				}
			}

			for key := range claims {
				if key != "address" {
					_, expected := tc.expected[key]
					assert.True(t, expected, "Unexpected claim: %s", key)
				}
			}
		})
	}
}

// TestAddOpenIDConnectClaims_UpdatedAtRidesWithTheProfileScope is the one rule, where there were
// two gates. updated_at is a profile-scope claim: OIDC Core 5.4 lists it with name, family_name,
// birthdate and the rest, and this repository's own documentation has always assigned it there
// (site/src/content/docs/concepts/scopes.mdx, reference/endpoints/userinfo.mdx). /userinfo
// already gated on profile; issuance emitted it for any scope but a lone openid, so "openid email"
// carried it with no profile scope granted.
//
// The empty-element row is the scope claim a token can be missing entirely, which strings.Split
// turns into []string{""}. It used to open issuance's gate, since one element that is not "openid"
// satisfied it.
func TestAddOpenIDConnectClaims_UpdatedAtRidesWithTheProfileScope(t *testing.T) {
	updatedAt := time.Date(2026, 9, 22, 10, 0, 0, 0, time.UTC)

	tests := []struct {
		name    string
		scopes  []string
		carries bool
	}{
		{"openid alone", []string{"openid"}, false},
		{"openid email", []string{"openid", "email"}, false},
		{"openid address", []string{"openid", "address"}, false},
		{"openid phone", []string{"openid", "phone"}, false},
		{"openid profile", []string{"openid", "profile"}, true},
		{"profile alone", []string{"profile"}, true},
		{"no scope at all", []string{}, false},
		{"the empty element a missing scope claim splits into", []string{""}, false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			user := &record.User{ID: 7, Email: "a@example.com",
				UpdatedAt: sql.NullTime{Time: updatedAt, Valid: true}}
			mockDB := datamocks.NewDatabase(t)
			if slices.Contains(test.scopes, "profile") {
				mockDB.On("UserHasProfilePicture", mock.Anything, mock.Anything, int64(7)).
					Return(false, nil).Once()
			}

			claims := jwt.MapClaims{}
			idTokenMapper(mockDB).AddOpenIDConnectClaims(context.Background(), nil, claims, user, test.scopes)

			if test.carries {
				assert.Equal(t, updatedAt.Unix(), claims["updated_at"])
			} else {
				assert.NotContains(t, claims, "updated_at")
			}
		})
	}
}

// TestAddOpenIDConnectClaims_UpdatedAtDoesNotDependOnTheTokenType is the divergence's other half,
// refused at the mapper: the access token's mapper and the ID token's differ in which include flag
// filters groups and attributes, and in nothing else. A gate that reads the token type, or a scope
// slice one caller has extended and the other has not, would show up here.
func TestAddOpenIDConnectClaims_UpdatedAtDoesNotDependOnTheTokenType(t *testing.T) {
	updatedAt := time.Date(2026, 9, 22, 10, 0, 0, 0, time.UTC)
	user := &record.User{ID: 7, Email: "a@example.com", UpdatedAt: sql.NullTime{Time: updatedAt, Valid: true}}

	for _, inclusion := range []Inclusion{InclusionIDToken, InclusionAccessToken} {
		mapper := Mapper{Database: datamocks.NewDatabase(t), BaseURL: "http://localhost:8081",
			Inclusion: inclusion}

		claims := jwt.MapClaims{}
		mapper.AddOpenIDConnectClaims(context.Background(), nil, claims, user, []string{"openid", "email"})
		assert.NotContains(t, claims, "updated_at",
			"no profile scope, so neither token type carries the claim")
	}
}

// TestAddOpenIDConnectClaims_CarriesTheCallersContext is #386 seam 4 at the package the read
// moved into: the picture lookup is the one database call claim construction makes, and it runs
// under the context the caller handed in, not a fresh one.
func TestAddOpenIDConnectClaims_CarriesTheCallersContext(t *testing.T) {
	type marker struct{}
	ctx := context.WithValue(context.Background(), marker{}, "the caller's own")
	callersContext := mock.MatchedBy(func(got context.Context) bool {
		return got.Value(marker{}) == "the caller's own"
	})

	user := &record.User{ID: 42, Subject: "sub-42", GivenName: "Ada", FamilyName: "Lovelace"}

	t.Run("the profile scope reads the picture flag under the caller's context", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		mockDB.On("UserHasProfilePicture", callersContext, mock.Anything, int64(42)).Return(true, nil).Once()

		claims := jwt.MapClaims{}
		idTokenMapper(mockDB).
			AddOpenIDConnectClaims(ctx, nil, claims, user, []string{"openid", "profile"})

		assert.Equal(t, "http://localhost:8081/userinfo/picture/sub-42", claims["picture"])
		mockDB.AssertExpectations(t)
	})

	t.Run("without the profile scope the port is not reached", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)

		claims := jwt.MapClaims{}
		idTokenMapper(mockDB).
			AddOpenIDConnectClaims(ctx, nil, claims, user, []string{"openid", "email"})

		assert.NotContains(t, claims, "picture")
		mockDB.AssertNotCalled(t, "UserHasProfilePicture", mock.Anything, mock.Anything, mock.Anything)
	})
}

// TestAddOpenIDConnectClaims_ReadsThePictureOnTheTransactionItIsHanded is #437's: an issuance that
// holds a transaction hands it here, and the picture lookup is made on it. The lookup's failure is
// swallowed, so a read made on nil while the caller holds sqlitedb's one connection waits for that
// connection until the context expires and the picture claim is dropped without an error; only the
// claim's absence would show it. The expectations name the transaction, so the read on nil matches
// nothing and the case fails, and the nil case is the other half: /userinfo runs in no transaction
// and reads on none.
func TestAddOpenIDConnectClaims_ReadsThePictureOnTheTransactionItIsHanded(t *testing.T) {
	user := &record.User{ID: 42, Subject: "sub-42", GivenName: "Ada"}

	t.Run("the transaction it is handed", func(t *testing.T) {
		tx := &sql.Tx{}
		mockDB := datamocks.NewDatabase(t)
		mockDB.On("UserHasProfilePicture", mock.Anything, tx, int64(42)).Return(true, nil).Once()

		claims := jwt.MapClaims{}
		idTokenMapper(mockDB).AddOpenIDConnectClaims(context.Background(), tx, claims, user, []string{"openid", "profile"})

		assert.Equal(t, "http://localhost:8081/userinfo/picture/sub-42", claims["picture"])
		mockDB.AssertExpectations(t)
	})

	t.Run("no transaction, when it is handed none", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		mockDB.On("UserHasProfilePicture", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(true, nil).Once()

		claims := jwt.MapClaims{}
		idTokenMapper(mockDB).AddOpenIDConnectClaims(context.Background(), nil, claims, user, []string{"openid", "profile"})

		assert.Equal(t, "http://localhost:8081/userinfo/picture/sub-42", claims["picture"])
		mockDB.AssertExpectations(t)
	})
}

// TestAddOpenIDConnectClaims_PictureFailureLeavesTheRestStanding pins the arm both callers wrote
// before this package and neither logged: a failed lookup omits the claim and nothing else.
func TestAddOpenIDConnectClaims_PictureFailureLeavesTheRestStanding(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	mockDB.On("UserHasProfilePicture", mock.Anything, mock.Anything, int64(9)).
		Return(false, assert.AnError).Once()

	user := &record.User{ID: 9, Subject: "sub-9", GivenName: "Ada"}
	claims := jwt.MapClaims{}
	idTokenMapper(mockDB).
		AddOpenIDConnectClaims(context.Background(), nil, claims, user, []string{"openid", "profile"})

	assert.NotContains(t, claims, "picture")
	assert.Equal(t, "Ada", claims["given_name"])
	assert.Equal(t, "http://localhost:8081/account/profile", claims["profile"])
}

// groupsAndAttributesUser is one user whose group, user attribute and group attribute each carry
// one include flag and not the other, so a mapper reading the wrong flag cannot pass.
func groupsAndAttributesUser() *record.User {
	return &record.User{
		ID: 1,
		Groups: []record.Group{
			{
				GroupIdentifier:  "id-token-group",
				IncludeInIDToken: true, IncludeInAccessToken: false,
				Attributes: []record.GroupAttribute{
					{Key: "group-id-attr", Value: "id", IncludeInIDToken: true, IncludeInAccessToken: false},
					{Key: "group-access-attr", Value: "access", IncludeInIDToken: false, IncludeInAccessToken: true},
				},
			},
			{
				GroupIdentifier:  "access-token-group",
				IncludeInIDToken: false, IncludeInAccessToken: true,
			},
		},
		Attributes: []record.UserAttribute{
			{Key: "user-id-attr", Value: "id", IncludeInIDToken: true, IncludeInAccessToken: false},
			{Key: "user-access-attr", Value: "access", IncludeInIDToken: false, IncludeInAccessToken: true},
		},
	}
}

// TestGroupAndAttributeClaimsFollowTheInclusion holds the third divergence: the same user and the
// same scopes produce different group and attribute claims per token type, which is why Inclusion
// is an input. /userinfo and the ID token read the same flag; only the access token differs.
func TestGroupAndAttributeClaimsFollowTheInclusion(t *testing.T) {
	scopes := []string{"openid", "groups", "attributes"}
	user := groupsAndAttributesUser()

	t.Run("the ID token's flag", func(t *testing.T) {
		claims := jwt.MapClaims{}
		mapper := Mapper{Inclusion: InclusionIDToken}
		mapper.AddGroupClaims(claims, user, scopes)
		mapper.AddAttributeClaims(claims, user, scopes)

		assert.Equal(t, []string{"id-token-group"}, claims["groups"])
		assert.Equal(t, map[string]string{"user-id-attr": "id", "group-id-attr": "id"}, claims["attributes"])
	})

	t.Run("the access token's flag", func(t *testing.T) {
		claims := jwt.MapClaims{}
		mapper := Mapper{Inclusion: InclusionAccessToken}
		mapper.AddGroupClaims(claims, user, scopes)
		mapper.AddAttributeClaims(claims, user, scopes)

		assert.Equal(t, []string{"access-token-group"}, claims["groups"])
		assert.Equal(t, map[string]string{"user-access-attr": "access", "group-access-attr": "access"}, claims["attributes"])
	})

	t.Run("the zero value is the ID token's flag", func(t *testing.T) {
		claims := jwt.MapClaims{}
		var mapper Mapper
		mapper.AddGroupClaims(claims, user, scopes)
		mapper.AddAttributeClaims(claims, user, scopes)

		assert.Equal(t, []string{"id-token-group"}, claims["groups"])
		assert.Equal(t, map[string]string{"user-id-attr": "id", "group-id-attr": "id"}, claims["attributes"])
	})
}

// TestGroupAndAttributeClaimsWithoutTheirScopes: the two blocks are gated on their own scopes, and
// a scope whose filter matches nothing writes no claim at all rather than an empty array or map.
// Both callers relied on that before the move.
func TestGroupAndAttributeClaimsWithoutTheirScopes(t *testing.T) {
	user := groupsAndAttributesUser()

	t.Run("no groups or attributes scope", func(t *testing.T) {
		claims := jwt.MapClaims{}
		mapper := Mapper{Inclusion: InclusionIDToken}
		mapper.AddGroupClaims(claims, user, []string{"openid", "profile"})
		mapper.AddAttributeClaims(claims, user, []string{"openid", "profile"})

		assert.NotContains(t, claims, "groups")
		assert.NotContains(t, claims, "attributes")
	})

	t.Run("scoped but nothing carries the flag", func(t *testing.T) {
		none := &record.User{
			ID:         2,
			Groups:     []record.Group{{GroupIdentifier: "hidden", IncludeInIDToken: false}},
			Attributes: []record.UserAttribute{{Key: "hidden", Value: "x", IncludeInIDToken: false}},
		}

		claims := jwt.MapClaims{}
		mapper := Mapper{Inclusion: InclusionIDToken}
		mapper.AddGroupClaims(claims, none, []string{"groups", "attributes"})
		mapper.AddAttributeClaims(claims, none, []string{"groups", "attributes"})

		assert.NotContains(t, claims, "groups")
		assert.NotContains(t, claims, "attributes")
	})
}

// TestAttributeClaims_GroupPassWinsACollision pins the order both callers wrote: a group
// attribute sharing a key with a user attribute overwrites it, because the group pass runs
// second.
func TestAttributeClaims_GroupPassWinsACollision(t *testing.T) {
	user := &record.User{
		ID:         3,
		Attributes: []record.UserAttribute{{Key: "shared", Value: "from the user", IncludeInIDToken: true}},
		Groups: []record.Group{{
			GroupIdentifier: "g",
			Attributes:      []record.GroupAttribute{{Key: "shared", Value: "from the group", IncludeInIDToken: true}},
		}},
	}

	claims := jwt.MapClaims{}
	Mapper{Inclusion: InclusionIDToken}.AddAttributeClaims(claims, user, []string{"attributes"})

	assert.Equal(t, map[string]string{"shared": "from the group"}, claims["attributes"])
}

func TestRoleClaimsFollowInclusionAndClientVisibility(t *testing.T) {
	const (
		blogClientID    = int64(10)
		payrollClientID = int64(20)
		otherClientID   = int64(30)
	)

	roles := []Role{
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
			VisibleClientIDs: []int64{payrollClientID},
		},
		{
			Role: record.Role{
				ID:                   3,
				RoleIdentifier:       "id-only-role",
				IncludeInIDToken:     true,
				IncludeInAccessToken: false,
				VisibleToAllClients:  true,
			},
		},
		{
			Role: record.Role{
				ID:                   4,
				RoleIdentifier:       "access-only-role",
				IncludeInIDToken:     false,
				IncludeInAccessToken: true,
				VisibleToAllClients:  true,
			},
		},
		{
			Role: record.Role{
				ID:                   5,
				RoleIdentifier:       "both-off-role",
				IncludeInIDToken:     false,
				IncludeInAccessToken: false,
				VisibleToAllClients:  true,
			},
		},
		{
			Role: record.Role{
				ID:                   6,
				RoleIdentifier:       "empty-restricted-role",
				IncludeInIDToken:     true,
				IncludeInAccessToken: true,
				VisibleToAllClients:  false,
			},
			VisibleClientIDs: nil,
		},
	}

	t.Run("ID token filters by IncludeInIDToken and client visibility", func(t *testing.T) {
		blogClaims := jwt.MapClaims{}
		Mapper{Inclusion: InclusionIDToken}.AddRoleClaims(blogClaims, roles, blogClientID, []string{"openid", "roles"})
		assert.Equal(t, []string{"blog-editor", "id-only-role"}, blogClaims["roles"])

		payrollClaims := jwt.MapClaims{}
		Mapper{Inclusion: InclusionIDToken}.AddRoleClaims(payrollClaims, roles, payrollClientID, []string{"openid", "roles"})
		assert.Equal(t, []string{"blog-editor", "id-only-role", "payroll-approver"}, payrollClaims["roles"])

		otherClaims := jwt.MapClaims{}
		Mapper{Inclusion: InclusionIDToken}.AddRoleClaims(otherClaims, roles, otherClientID, []string{"openid", "roles"})
		assert.Equal(t, []string{"blog-editor", "id-only-role"}, otherClaims["roles"])
	})

	t.Run("access token filters by IncludeInAccessToken and client visibility", func(t *testing.T) {
		blogClaims := jwt.MapClaims{}
		Mapper{Inclusion: InclusionAccessToken}.AddRoleClaims(blogClaims, roles, blogClientID, []string{"roles"})
		assert.Equal(t, []string{"access-only-role", "blog-editor"}, blogClaims["roles"])

		payrollClaims := jwt.MapClaims{}
		Mapper{Inclusion: InclusionAccessToken}.AddRoleClaims(payrollClaims, roles, payrollClientID, []string{"roles"})
		assert.Equal(t, []string{"access-only-role", "blog-editor", "payroll-approver"}, payrollClaims["roles"])
	})

	t.Run("zero value Inclusion defaults to ID token flag", func(t *testing.T) {
		claims := jwt.MapClaims{}
		var mapper Mapper
		mapper.AddRoleClaims(claims, roles, payrollClientID, []string{"roles"})
		assert.Equal(t, []string{"blog-editor", "id-only-role", "payroll-approver"}, claims["roles"])
	})

	t.Run("no roles scope omits claim", func(t *testing.T) {
		claims := jwt.MapClaims{}
		Mapper{Inclusion: InclusionIDToken}.AddRoleClaims(claims, roles, payrollClientID, []string{"openid", "groups", "attributes"})
		assert.NotContains(t, claims, "roles")
	})

	t.Run("no matching roles omits claim rather than writing empty array", func(t *testing.T) {
		onlyHidden := []Role{
			{
				Role:             record.Role{ID: 10, RoleIdentifier: "restricted-other", IncludeInIDToken: true, VisibleToAllClients: false},
				VisibleClientIDs: []int64{payrollClientID},
			},
			{
				Role: record.Role{ID: 11, RoleIdentifier: "empty-list", IncludeInIDToken: true, VisibleToAllClients: false},
			},
			{
				Role: record.Role{ID: 12, RoleIdentifier: "switch-off", IncludeInIDToken: false, IncludeInAccessToken: true, VisibleToAllClients: true},
			},
		}
		claims := jwt.MapClaims{}
		Mapper{Inclusion: InclusionIDToken}.AddRoleClaims(claims, onlyHidden, blogClientID, []string{"openid", "roles"})
		assert.NotContains(t, claims, "roles")
	})

	t.Run("unknown client identity cannot see restricted roles", func(t *testing.T) {
		restricted := []Role{
			{
				Role:             record.Role{ID: 20, RoleIdentifier: "zero-listed", IncludeInIDToken: true, VisibleToAllClients: false},
				VisibleClientIDs: []int64{0, payrollClientID},
			},
			{
				Role: record.Role{ID: 21, RoleIdentifier: "open-role", IncludeInIDToken: true, VisibleToAllClients: true},
			},
		}
		claims := jwt.MapClaims{}
		Mapper{Inclusion: InclusionIDToken}.AddRoleClaims(claims, restricted, 0, []string{"openid", "roles"})
		assert.Equal(t, []string{"open-role"}, claims["roles"])

		negClaims := jwt.MapClaims{}
		Mapper{Inclusion: InclusionIDToken}.AddRoleClaims(negClaims, restricted, -1, []string{"openid", "roles"})
		assert.Equal(t, []string{"open-role"}, negClaims["roles"])
	})

	t.Run("case-sensitive identifiers preserved, duplicates collapsed, empty role qualifies", func(t *testing.T) {
		entries := []Role{
			{Role: record.Role{ID: 30, RoleIdentifier: "editor", IncludeInIDToken: true, VisibleToAllClients: true}},
			{Role: record.Role{ID: 31, RoleIdentifier: "Editor", IncludeInIDToken: true, VisibleToAllClients: true}},
			{Role: record.Role{ID: 30, RoleIdentifier: "editor", IncludeInIDToken: true, VisibleToAllClients: true}},
		}
		claims := jwt.MapClaims{}
		Mapper{Inclusion: InclusionIDToken}.AddRoleClaims(claims, entries, blogClientID, []string{"roles"})
		assert.Equal(t, []string{"Editor", "editor"}, claims["roles"])
	})
}

// TestAddClaimIfNotEmpty came with the helper from issuance/token_issuer_test.go, where it drove
// TokenIssuer.addClaimIfNotEmpty (#387).
func TestAddClaimIfNotEmpty(t *testing.T) {
	testCases := []struct {
		name           string
		claims         jwt.MapClaims
		claimName      string
		claimValue     string
		expectedClaims jwt.MapClaims
	}{
		{
			name:           "Non-empty claim",
			claims:         jwt.MapClaims{},
			claimName:      "test_claim",
			claimValue:     "test_value",
			expectedClaims: jwt.MapClaims{"test_claim": "test_value"},
		},
		{
			name:           "Empty claim",
			claims:         jwt.MapClaims{},
			claimName:      "empty_claim",
			claimValue:     "",
			expectedClaims: jwt.MapClaims{},
		},
		{
			name:           "Whitespace-only claim",
			claims:         jwt.MapClaims{},
			claimName:      "whitespace_claim",
			claimValue:     "   ",
			expectedClaims: jwt.MapClaims{},
		},
		{
			name:           "Claim with leading/trailing whitespace",
			claims:         jwt.MapClaims{},
			claimName:      "trimmed_claim",
			claimValue:     "  trimmed_value  ",
			expectedClaims: jwt.MapClaims{"trimmed_claim": "  trimmed_value  "},
		},
		{
			name:           "Adding to existing claims",
			claims:         jwt.MapClaims{"existing_claim": "existing_value"},
			claimName:      "new_claim",
			claimValue:     "new_value",
			expectedClaims: jwt.MapClaims{"existing_claim": "existing_value", "new_claim": "new_value"},
		},
		{
			name:           "Overwriting existing claim",
			claims:         jwt.MapClaims{"overwrite_claim": "old_value"},
			claimName:      "overwrite_claim",
			claimValue:     "new_value",
			expectedClaims: jwt.MapClaims{"overwrite_claim": "new_value"},
		},
		{
			name:           "Unicode claim value",
			claims:         jwt.MapClaims{},
			claimName:      "unicode_claim",
			claimValue:     "こんにちは",
			expectedClaims: jwt.MapClaims{"unicode_claim": "こんにちは"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			addClaimIfNotEmpty(tc.claims, tc.claimName, tc.claimValue)

			assert.Equal(t, tc.expectedClaims, tc.claims, "Claims do not match expected values")

			if len(strings.TrimSpace(tc.claimValue)) > 0 {
				assert.Contains(t, tc.claims, tc.claimName, "Claim should be added")
				assert.Equal(t, tc.claimValue, tc.claims[tc.claimName], "Claim value should match")
			} else {
				assert.NotContains(t, tc.claims, tc.claimName, "Claim should not be added")
			}
		})
	}
}

// TestHasAddress came with the predicate from record/user_test.go (#387).
func TestHasAddress(t *testing.T) {
	tests := []struct {
		name     string
		user     record.User
		expected bool
	}{
		{"Empty address", record.User{}, false},
		{"Only AddressLine1", record.User{AddressLine1: "123 Main St"}, true},
		{"Only AddressLine2", record.User{AddressLine2: "Apt 4B"}, true},
		{"Only AddressLocality", record.User{AddressLocality: "Springfield"}, true},
		{"Only AddressRegion", record.User{AddressRegion: "IL"}, true},
		{"Only AddressPostalCode", record.User{AddressPostalCode: "12345"}, true},
		{"Only AddressCountry", record.User{AddressCountry: "USA"}, true},
		{"Full address", record.User{
			AddressLine1:      "123 Main St",
			AddressLine2:      "Apt 4B",
			AddressLocality:   "Springfield",
			AddressRegion:     "IL",
			AddressPostalCode: "12345",
			AddressCountry:    "USA",
		}, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			user := tt.user
			assert.Equal(t, tt.expected, hasAddress(&user))
		})
	}
}

// TestAddressClaim came with the builder from record/user_test.go, where it was
// TestUser_GetAddressClaim (#387).
func TestAddressClaim(t *testing.T) {
	tests := []struct {
		name     string
		user     record.User
		expected map[string]string
	}{
		{"Empty address", record.User{}, map[string]string{}},
		{"Full address", record.User{
			AddressLine1:      "123 Main St",
			AddressLine2:      "Apt 4B",
			AddressLocality:   "Springfield",
			AddressRegion:     "IL",
			AddressPostalCode: "12345",
			AddressCountry:    "USA",
		}, map[string]string{
			"street_address": "123 Main St\r\nApt 4B",
			"locality":       "Springfield",
			"region":         "IL",
			"postal_code":    "12345",
			"country":        "USA",
			"formatted":      "123 Main St\r\nApt 4B\r\nSpringfield\r\nIL\r\n12345\r\nUSA",
		}},
		{"Partial address", record.User{
			AddressLine1:    "123 Main St",
			AddressLocality: "Springfield",
			AddressCountry:  "USA",
		}, map[string]string{
			"street_address": "123 Main St\r\n",
			"locality":       "Springfield",
			"country":        "USA",
			"formatted":      "123 Main St\r\n\r\nSpringfield\r\nUSA",
		}},
		{"No country, so no formatted rendering", record.User{
			AddressLine1:    "123 Main St",
			AddressLocality: "Springfield",
		}, map[string]string{
			"street_address": "123 Main St\r\n",
			"locality":       "Springfield",
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			user := tt.user
			result := addressClaim(&user)
			assert.Equal(t, tt.expected, result)

			// Additional check for the "formatted" field
			if formatted, ok := result["formatted"]; ok {
				assert.Equal(t, tt.expected["formatted"], formatted, "Formatted address mismatch")
			}
		})
	}
}

// TestAddOpenIDConnectClaims_AddressScopeWithoutAnAddress: the address claim is gated on the
// predicate as well as the scope, so a user with no address columns set carries no address member
// rather than an empty object.
func TestAddOpenIDConnectClaims_AddressScopeWithoutAnAddress(t *testing.T) {
	claims := jwt.MapClaims{}
	idTokenMapper(datamocks.NewDatabase(t)).
		AddOpenIDConnectClaims(context.Background(), nil, claims, &record.User{ID: 4}, []string{"openid", "address"})

	assert.NotContains(t, claims, "address")
}

// phone_number is strict E.164, the stored calling code followed by the stored number's digits
// (#563 decisions 4 and 5). A save stores the calling code in its own column and the number as
// typed after it, digits with spaces or hyphens, so those are the first rows. A save before v0.7
// stored the whole number with its "+" and left the calling code empty, and is sent with its
// separators removed. A number with neither carries no country anyone can tell, so it sends no
// phone_number, while phone_number_verified is still sent with the scope, as it always is. Nor
// does a legacy row that is not E.164 once assembled: more than the 15 digits ITU-T E.164 allows
// (stored before saves enforced the 15-digit international limit, #720), or a pre-v0.7 row
// holding anything but a "+", a code not starting with 0, and digits.
//
// The expected values are literals: a test that rebuilt them from the fixture the way the mapper
// does would pass with the mapper reverted to the stored number alone.
func TestAddOpenIDConnectClaims_PhoneNumberIsE164(t *testing.T) {
	tests := []struct {
		name        string
		callingCode string
		number      string
		verified    bool
		want        string
	}{
		{name: "calling code and a number with spaces", callingCode: "+351", number: "912 345 678", verified: true, want: "+351912345678"},
		{name: "calling code and a number with hyphens", callingCode: "+351", number: "912-345-678", verified: true, want: "+351912345678"},
		{name: "calling code and a number with both", callingCode: "+44", number: "7700 900-123", verified: false, want: "+447700900123"},
		{name: "calling code and a number of digits alone", callingCode: "+1", number: "5551234567", verified: false, want: "+15551234567"},
		{name: "short Niue four-digit number", callingCode: "+683", number: "4123", verified: false, want: "+6834123"},
		{name: "leading zero kept as typed", callingCode: "+44", number: "07911 123456", verified: false, want: "+4407911123456"},
		{name: "a pre-v0.7 number carrying its code, no calling code", callingCode: "", number: "+351 912345678", verified: true, want: "+351912345678"},
		{name: "a pre-v0.7 number with hyphens, no calling code", callingCode: "", number: "+351-912-345-678", verified: false, want: "+351912345678"},
		{name: "a national number with no calling code", callingCode: "", number: "912 345 678", verified: true, want: ""},
		{name: "calling code and number at fifteen digits", callingCode: "+351", number: "912 345 678 912", verified: true, want: "+351912345678912"},
		{name: "legacy calling code and number at sixteen digits", callingCode: "+351", number: "912 345 678 9123", verified: true, want: ""},
		{name: "a pre-v0.7 number at fifteen digits", callingCode: "", number: "+351 912345678912", verified: true, want: "+351912345678912"},
		{name: "a pre-v0.7 number at sixteen digits", callingCode: "", number: "+351 9123456789123", verified: true, want: ""},
		{name: "a pre-v0.7 number with parentheses", callingCode: "", number: "+351 (912) 345 678", verified: false, want: ""},
		{name: "a pre-v0.7 number whose code starts with zero", callingCode: "", number: "+0351 912345678", verified: false, want: ""},
		{name: "a pre-v0.7 plus sign and nothing else", callingCode: "", number: "+", verified: false, want: ""},
		{name: "a calling code and no number", callingCode: "+351", number: "", verified: false, want: ""},
		{name: "a calling code and a number of spaces", callingCode: "+351", number: "   ", verified: false, want: ""},
		{name: "neither", callingCode: "", number: "", verified: false, want: ""},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			user := &record.User{
				ID:                            3,
				PhoneNumberCountryCallingCode: test.callingCode,
				PhoneNumber:                   test.number,
				PhoneNumberVerified:           test.verified,
			}

			for _, inclusion := range []Inclusion{InclusionIDToken, InclusionAccessToken} {
				claims := jwt.MapClaims{}
				Mapper{Database: datamocks.NewDatabase(t), BaseURL: "https://auth.example.com", Inclusion: inclusion}.
					AddOpenIDConnectClaims(context.Background(), nil, claims, user, []string{"openid", "phone"})

				if test.want == "" {
					assert.NotContains(t, claims, "phone_number", "no number a client could dial")
				} else {
					assert.Equal(t, test.want, claims["phone_number"])
				}
				assert.Equal(t, test.verified, claims["phone_number_verified"],
					"phone_number_verified is sent with the phone scope whether or not phone_number is")
			}
		})
	}
}

// TestPhoneNumberClaim_AcceptsEveryNumberValidatePhoneAccepts holds ValidatePhone and
// phoneNumberClaim to the same rule (#720): every number ValidatePhone accepts with a country
// reaches the phone_number claim as the country's calling code followed by the raw digits,
// built independently of FormatE164.
func TestPhoneNumberClaim_AcceptsEveryNumberValidatePhoneAccepts(t *testing.T) {
	validator := accountvalidation.NewPhoneValidator()
	mapper := Mapper{Database: datamocks.NewDatabase(t), BaseURL: "https://auth.example.com", Inclusion: InclusionIDToken}

	cases := []struct {
		name      string
		countryID string
		number    string
		wantClaim string
	}{
		{name: "Portugal 15-digit max", countryID: "PRT_0", number: "912 345 678 912", wantClaim: "+351912345678912"},
		{name: "Niue 4123", countryID: "NIU_0", number: "4123", wantClaim: "+6834123"},
		{name: "Niue 4567", countryID: "NIU_0", number: "4567", wantClaim: "+6834567"},
		{name: "Niue 4444", countryID: "NIU_0", number: "4444", wantClaim: "+6834444"},
		{name: "UK leading zero", countryID: "GBR_0", number: "07911 123456", wantClaim: "+4407911123456"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pc, found := phonecountries.ByUniqueID(tc.countryID)
			require.True(t, found)

			err := validator.ValidatePhone(&accountvalidation.ValidatePhoneInput{
				PhoneCountryUniqueID: tc.countryID,
				PhoneNumber:          tc.number,
			})
			require.NoError(t, err)

			claims := jwt.MapClaims{}
			mapper.AddOpenIDConnectClaims(context.Background(), nil, claims, &record.User{
				PhoneNumberCountryUniqueID:    pc.UniqueID,
				PhoneNumberCountryCallingCode: pc.CallingCode,
				PhoneNumber:                   tc.number,
			}, []string{"openid", "phone"})
			assert.Equal(t, tc.wantClaim, claims["phone_number"])
		})
	}

	t.Run("every phonecountries entry at its 15-digit maximum", func(t *testing.T) {
		for _, pc := range phonecountries.All() {
			rawDigits := strings.Repeat("1", 15-len(strings.TrimPrefix(pc.CallingCode, "+")))
			formatted := strings.Join(strings.Split(rawDigits, ""), "-")
			err := validator.ValidatePhone(&accountvalidation.ValidatePhoneInput{
				PhoneCountryUniqueID: pc.UniqueID,
				PhoneNumber:          formatted,
			})
			require.NoErrorf(t, err, "%s max number must pass ValidatePhone", pc.UniqueID)

			claims := jwt.MapClaims{}
			mapper.AddOpenIDConnectClaims(context.Background(), nil, claims, &record.User{
				PhoneNumberCountryUniqueID:    pc.UniqueID,
				PhoneNumberCountryCallingCode: pc.CallingCode,
				PhoneNumber:                   formatted,
			}, []string{"openid", "phone"})
			assert.Equalf(t, pc.CallingCode+rawDigits, claims["phone_number"], "%s", pc.UniqueID)
		}
	})
}

// TestLoadGroupsAndAttributes_FollowsTheScopeRule holds the one read rule for every caller:
// groups reads memberships, attributes reads memberships, the groups' attributes (for the
// memberships just loaded) and the user's attributes, roles reads memberships, direct user roles,
// group roles, role rows and visibility links for restricted roles, and none of the three reads
// anything when its scope is absent. Membership is read once when several scopes need it.
// Any read not allowed by a row's scopes is left unstubbed so asking for it fails the test.
func TestLoadGroupsAndAttributes_FollowsTheScopeRule(t *testing.T) {
	tests := []struct {
		name               string
		scopes             []string
		wantGroups         bool
		wantAttributesRead bool
		wantRolesRead      bool
	}{
		{name: "openid alone", scopes: []string{"openid"}},
		{name: "openid email", scopes: []string{"openid", "email"}},
		{name: "profile", scopes: []string{"profile"}},
		{name: "resource scope", scopes: []string{"openid", "my-api:read"}},
		{name: "no scopes", scopes: []string{}},
		{name: "empty element from missing scope claim", scopes: []string{""}},
		{name: "groups alone", scopes: []string{"groups"}, wantGroups: true},
		{name: "openid groups", scopes: []string{"openid", "groups"}, wantGroups: true},
		{name: "attributes alone", scopes: []string{"attributes"}, wantGroups: true, wantAttributesRead: true},
		{name: "openid attributes", scopes: []string{"openid", "attributes"}, wantGroups: true, wantAttributesRead: true},
		{name: "groups and attributes", scopes: []string{"openid", "groups", "attributes"}, wantGroups: true, wantAttributesRead: true},
		{name: "roles alone", scopes: []string{"roles"}, wantGroups: true, wantRolesRead: true},
		{name: "openid roles", scopes: []string{"openid", "roles"}, wantGroups: true, wantRolesRead: true},
		{name: "groups and roles reuses membership", scopes: []string{"openid", "groups", "roles"}, wantGroups: true, wantRolesRead: true},
		{name: "attributes and roles reuses membership", scopes: []string{"openid", "attributes", "roles"}, wantGroups: true, wantAttributesRead: true, wantRolesRead: true},
		{name: "groups attributes and roles reuses membership", scopes: []string{"openid", "groups", "attributes", "roles"}, wantGroups: true, wantAttributesRead: true, wantRolesRead: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mockDB := datamocks.NewDatabase(t)
			user := &record.User{ID: 7}
			// Hidden group (both switches off) must still contribute its roles.
			loadedGroups := []record.Group{
				{ID: 10, GroupIdentifier: "engineering", IncludeInIDToken: true},
				{ID: 11, GroupIdentifier: "hidden-group", IncludeInIDToken: false, IncludeInAccessToken: false},
			}

			var callOrder []string
			if tc.wantGroups {
				mockDB.On("UserLoadGroups", mock.Anything, (*sql.Tx)(nil), user).
					Run(func(args mock.Arguments) {
						callOrder = append(callOrder, "UserLoadGroups")
						u := args.Get(2).(*record.User)
						u.Groups = loadedGroups
					}).
					Return(nil).Once()
			}
			if tc.wantAttributesRead {
				mockDB.On("GroupsLoadAttributes", mock.Anything, (*sql.Tx)(nil), loadedGroups).
					Run(func(args mock.Arguments) {
						callOrder = append(callOrder, "GroupsLoadAttributes")
					}).
					Return(nil).Once()
				mockDB.On("UserLoadAttributes", mock.Anything, (*sql.Tx)(nil), user).
					Run(func(args mock.Arguments) {
						callOrder = append(callOrder, "UserLoadAttributes")
					}).
					Return(nil).Once()
			}
			if tc.wantRolesRead {
				mockDB.On("GetUserRolesByUserID", mock.Anything, (*sql.Tx)(nil), user.ID).
					Run(func(args mock.Arguments) {
						callOrder = append(callOrder, "GetUserRolesByUserID")
					}).
					Return([]record.UserRole{
						{ID: 1, UserID: user.ID, RoleID: 100},
						{ID: 2, UserID: user.ID, RoleID: 101},
					}, nil).Once()
				mockDB.On("GetGroupRolesByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{10, 11}).
					Run(func(args mock.Arguments) {
						callOrder = append(callOrder, "GetGroupRolesByGroupIDs")
					}).
					Return([]record.GroupRole{
						// Role 101 overlaps direct + group; role 102 comes from hidden group 11.
						{ID: 3, GroupID: 10, RoleID: 101},
						{ID: 4, GroupID: 11, RoleID: 102},
					}, nil).Once()
				mockDB.On("GetRolesByIDs", mock.Anything, (*sql.Tx)(nil), []int64{100, 101, 102}).
					Run(func(args mock.Arguments) {
						callOrder = append(callOrder, "GetRolesByIDs")
					}).
					Return([]record.Role{
						{ID: 100, RoleIdentifier: "blog-editor", IncludeInIDToken: true, IncludeInAccessToken: true, VisibleToAllClients: true},
						{ID: 101, RoleIdentifier: "payroll-approver", IncludeInIDToken: true, IncludeInAccessToken: true, VisibleToAllClients: false},
						{ID: 102, RoleIdentifier: "hidden-group-role", IncludeInIDToken: true, IncludeInAccessToken: false, VisibleToAllClients: true},
					}, nil).Once()
				mockDB.On("GetRoleVisibleClientsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{101}).
					Run(func(args mock.Arguments) {
						callOrder = append(callOrder, "GetRoleVisibleClientsByRoleIDs")
					}).
					Return([]record.RoleVisibleClient{
						{ID: 50, RoleID: 101, ClientID: 20},
					}, nil).Once()
			}

			roles, err := LoadGroupsAttributesAndRoles(context.Background(), mockDB, nil, user, tc.scopes)
			require.NoError(t, err)
			mockDB.AssertExpectations(t)

			var wantOrder []string
			if tc.wantGroups {
				wantOrder = append(wantOrder, "UserLoadGroups")
			}
			if tc.wantAttributesRead {
				wantOrder = append(wantOrder, "GroupsLoadAttributes", "UserLoadAttributes")
			}
			if tc.wantRolesRead {
				wantOrder = append(wantOrder, "GetUserRolesByUserID", "GetGroupRolesByGroupIDs", "GetRolesByIDs", "GetRoleVisibleClientsByRoleIDs")
			}
			if len(wantOrder) == 0 {
				assert.Empty(t, callOrder)
			} else {
				assert.Equal(t, wantOrder, callOrder)
			}

			if tc.wantRolesRead {
				require.Len(t, roles, 3)
				claims := jwt.MapClaims{}
				Mapper{Inclusion: InclusionIDToken}.AddRoleClaims(claims, roles, 20, tc.scopes)
				assert.Equal(t, []string{"blog-editor", "hidden-group-role", "payroll-approver"}, claims["roles"])
			} else {
				assert.Empty(t, roles)
			}
		})
	}

	t.Run("roles skips group-role read when user has no groups", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		user := &record.User{ID: 8}
		mockDB.On("UserLoadGroups", mock.Anything, (*sql.Tx)(nil), user).Return(nil).Once()
		mockDB.On("GetUserRolesByUserID", mock.Anything, (*sql.Tx)(nil), user.ID).
			Return([]record.UserRole{{ID: 1, UserID: user.ID, RoleID: 100}}, nil).Once()
		mockDB.On("GetRolesByIDs", mock.Anything, (*sql.Tx)(nil), []int64{100}).
			Return([]record.Role{{ID: 100, RoleIdentifier: "blog-editor", IncludeInIDToken: true, VisibleToAllClients: true}}, nil).Once()

		roles, err := LoadGroupsAttributesAndRoles(context.Background(), mockDB, nil, user, []string{"roles"})
		require.NoError(t, err)
		require.Len(t, roles, 1)
		assert.Equal(t, "blog-editor", roles[0].Role.RoleIdentifier)
		mockDB.AssertExpectations(t)
	})

	t.Run("roles skips role and visibility reads when user holds no roles", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		user := &record.User{ID: 9}
		mockDB.On("UserLoadGroups", mock.Anything, (*sql.Tx)(nil), user).
			Run(func(args mock.Arguments) {
				args.Get(2).(*record.User).Groups = []record.Group{{ID: 10, GroupIdentifier: "eng"}}
			}).Return(nil).Once()
		mockDB.On("GetUserRolesByUserID", mock.Anything, (*sql.Tx)(nil), user.ID).Return(nil, nil).Once()
		mockDB.On("GetGroupRolesByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{10}).Return(nil, nil).Once()

		roles, err := LoadGroupsAttributesAndRoles(context.Background(), mockDB, nil, user, []string{"roles"})
		require.NoError(t, err)
		assert.Empty(t, roles)
		mockDB.AssertExpectations(t)
	})
}

// TestLoadGroupsAndAttributes_CarriesTheCallersContextAndTransaction pins that every read runs
// under the context and on the transaction the caller handed in (or nil when handed none).
func TestLoadGroupsAndAttributes_CarriesTheCallersContextAndTransaction(t *testing.T) {
	type marker struct{}
	ctx := context.WithValue(context.Background(), marker{}, "the caller's own")
	callersContext := mock.MatchedBy(func(got context.Context) bool {
		return got.Value(marker{}) == "the caller's own"
	})

	sameTx := func(tx *sql.Tx) any {
		return mock.MatchedBy(func(got *sql.Tx) bool { return got == tx })
	}

	t.Run("attributes on a transaction", func(t *testing.T) {
		tx := &sql.Tx{}
		mockDB := datamocks.NewDatabase(t)
		user := &record.User{ID: 42}
		loadedGroups := []record.Group{{ID: 11, GroupIdentifier: "ops"}}

		mockDB.On("UserLoadGroups", callersContext, sameTx(tx), user).
			Run(func(args mock.Arguments) {
				args.Get(2).(*record.User).Groups = loadedGroups
			}).
			Return(nil).Once()
		mockDB.On("GroupsLoadAttributes", callersContext, sameTx(tx), loadedGroups).Return(nil).Once()
		mockDB.On("UserLoadAttributes", callersContext, sameTx(tx), user).Return(nil).Once()

		_, err := LoadGroupsAttributesAndRoles(ctx, mockDB, tx, user, []string{"openid", "attributes"})
		require.NoError(t, err)
		mockDB.AssertExpectations(t)
	})

	t.Run("groups on a transaction", func(t *testing.T) {
		tx := &sql.Tx{}
		mockDB := datamocks.NewDatabase(t)
		user := &record.User{ID: 42}

		mockDB.On("UserLoadGroups", callersContext, sameTx(tx), user).Return(nil).Once()

		_, err := LoadGroupsAttributesAndRoles(ctx, mockDB, tx, user, []string{"openid", "groups"})
		require.NoError(t, err)
		mockDB.AssertExpectations(t)
	})

	t.Run("roles on a transaction", func(t *testing.T) {
		tx := &sql.Tx{}
		mockDB := datamocks.NewDatabase(t)
		user := &record.User{ID: 42}
		loadedGroups := []record.Group{{ID: 11, GroupIdentifier: "ops"}}

		mockDB.On("UserLoadGroups", callersContext, sameTx(tx), user).
			Run(func(args mock.Arguments) {
				args.Get(2).(*record.User).Groups = loadedGroups
			}).
			Return(nil).Once()
		mockDB.On("GetUserRolesByUserID", callersContext, sameTx(tx), user.ID).
			Return([]record.UserRole{{ID: 1, UserID: user.ID, RoleID: 5}}, nil).Once()
		mockDB.On("GetGroupRolesByGroupIDs", callersContext, sameTx(tx), []int64{11}).
			Return([]record.GroupRole{{ID: 2, GroupID: 11, RoleID: 6}}, nil).Once()
		mockDB.On("GetRolesByIDs", callersContext, sameTx(tx), []int64{5, 6}).
			Return([]record.Role{
				{ID: 5, RoleIdentifier: "r1", IncludeInIDToken: true, VisibleToAllClients: true},
				{ID: 6, RoleIdentifier: "r2", IncludeInIDToken: true, VisibleToAllClients: false},
			}, nil).Once()
		mockDB.On("GetRoleVisibleClientsByRoleIDs", callersContext, sameTx(tx), []int64{6}).
			Return([]record.RoleVisibleClient{{ID: 3, RoleID: 6, ClientID: 9}}, nil).Once()

		roles, err := LoadGroupsAttributesAndRoles(ctx, mockDB, tx, user, []string{"openid", "roles"})
		require.NoError(t, err)
		require.Len(t, roles, 2)
		mockDB.AssertExpectations(t)
	})

	t.Run("no transaction when handed none", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		user := &record.User{ID: 42}
		loadedGroups := []record.Group{{ID: 12, GroupIdentifier: "design"}}

		mockDB.On("UserLoadGroups", callersContext, (*sql.Tx)(nil), user).
			Run(func(args mock.Arguments) {
				args.Get(2).(*record.User).Groups = loadedGroups
			}).
			Return(nil).Once()
		mockDB.On("GroupsLoadAttributes", callersContext, (*sql.Tx)(nil), loadedGroups).Return(nil).Once()
		mockDB.On("UserLoadAttributes", callersContext, (*sql.Tx)(nil), user).Return(nil).Once()

		_, err := LoadGroupsAttributesAndRoles(ctx, mockDB, nil, user, []string{"openid", "attributes"})
		require.NoError(t, err)
		mockDB.AssertExpectations(t)
	})
}

// TestLoadGroupsAndAttributes_ReturnsAFailingRead pins that a failure in any read
// stops immediately and returns that error without making subsequent reads.
func TestLoadGroupsAndAttributes_ReturnsAFailingRead(t *testing.T) {
	readErr := errors.New("database read failed")

	t.Run("UserLoadGroups fails under groups", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		user := &record.User{ID: 5}
		mockDB.On("UserLoadGroups", mock.Anything, (*sql.Tx)(nil), user).Return(readErr).Once()

		_, err := LoadGroupsAttributesAndRoles(context.Background(), mockDB, nil, user, []string{"openid", "groups"})
		require.ErrorIs(t, err, readErr)
		mockDB.AssertExpectations(t)
	})

	t.Run("UserLoadGroups fails under attributes", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		user := &record.User{ID: 5}
		mockDB.On("UserLoadGroups", mock.Anything, (*sql.Tx)(nil), user).Return(readErr).Once()

		_, err := LoadGroupsAttributesAndRoles(context.Background(), mockDB, nil, user, []string{"openid", "attributes"})
		require.ErrorIs(t, err, readErr)
		mockDB.AssertExpectations(t)
	})

	t.Run("GroupsLoadAttributes fails under attributes", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		user := &record.User{ID: 5}
		loadedGroups := []record.Group{{ID: 20, GroupIdentifier: "eng"}}
		mockDB.On("UserLoadGroups", mock.Anything, (*sql.Tx)(nil), user).
			Run(func(args mock.Arguments) {
				args.Get(2).(*record.User).Groups = loadedGroups
			}).
			Return(nil).Once()
		mockDB.On("GroupsLoadAttributes", mock.Anything, (*sql.Tx)(nil), loadedGroups).Return(readErr).Once()

		_, err := LoadGroupsAttributesAndRoles(context.Background(), mockDB, nil, user, []string{"openid", "attributes"})
		require.ErrorIs(t, err, readErr)
		mockDB.AssertExpectations(t)
	})

	t.Run("UserLoadAttributes fails under attributes", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		user := &record.User{ID: 5}
		loadedGroups := []record.Group{{ID: 21, GroupIdentifier: "eng"}}
		mockDB.On("UserLoadGroups", mock.Anything, (*sql.Tx)(nil), user).
			Run(func(args mock.Arguments) {
				args.Get(2).(*record.User).Groups = loadedGroups
			}).
			Return(nil).Once()
		mockDB.On("GroupsLoadAttributes", mock.Anything, (*sql.Tx)(nil), loadedGroups).Return(nil).Once()
		mockDB.On("UserLoadAttributes", mock.Anything, (*sql.Tx)(nil), user).Return(readErr).Once()

		_, err := LoadGroupsAttributesAndRoles(context.Background(), mockDB, nil, user, []string{"openid", "attributes"})
		require.ErrorIs(t, err, readErr)
		mockDB.AssertExpectations(t)
	})

	t.Run("UserLoadGroups fails under roles", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		user := &record.User{ID: 5}
		mockDB.On("UserLoadGroups", mock.Anything, (*sql.Tx)(nil), user).Return(readErr).Once()

		roles, err := LoadGroupsAttributesAndRoles(context.Background(), mockDB, nil, user, []string{"openid", "roles"})
		require.ErrorIs(t, err, readErr)
		assert.Nil(t, roles)
		mockDB.AssertExpectations(t)
	})

	t.Run("GetUserRolesByUserID fails under roles", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		user := &record.User{ID: 5}
		mockDB.On("UserLoadGroups", mock.Anything, (*sql.Tx)(nil), user).Return(nil).Once()
		mockDB.On("GetUserRolesByUserID", mock.Anything, (*sql.Tx)(nil), user.ID).Return(nil, readErr).Once()

		roles, err := LoadGroupsAttributesAndRoles(context.Background(), mockDB, nil, user, []string{"openid", "roles"})
		require.ErrorIs(t, err, readErr)
		assert.Nil(t, roles)
		mockDB.AssertExpectations(t)
	})

	t.Run("GetGroupRolesByGroupIDs fails under roles", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		user := &record.User{ID: 5}
		mockDB.On("UserLoadGroups", mock.Anything, (*sql.Tx)(nil), user).
			Run(func(args mock.Arguments) {
				args.Get(2).(*record.User).Groups = []record.Group{{ID: 22, GroupIdentifier: "eng"}}
			}).
			Return(nil).Once()
		mockDB.On("GetUserRolesByUserID", mock.Anything, (*sql.Tx)(nil), user.ID).Return(nil, nil).Once()
		mockDB.On("GetGroupRolesByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{22}).Return(nil, readErr).Once()

		roles, err := LoadGroupsAttributesAndRoles(context.Background(), mockDB, nil, user, []string{"openid", "roles"})
		require.ErrorIs(t, err, readErr)
		assert.Nil(t, roles)
		mockDB.AssertExpectations(t)
	})

	t.Run("GetRolesByIDs fails under roles", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		user := &record.User{ID: 5}
		mockDB.On("UserLoadGroups", mock.Anything, (*sql.Tx)(nil), user).Return(nil).Once()
		mockDB.On("GetUserRolesByUserID", mock.Anything, (*sql.Tx)(nil), user.ID).
			Return([]record.UserRole{{ID: 1, UserID: user.ID, RoleID: 99}}, nil).Once()
		mockDB.On("GetRolesByIDs", mock.Anything, (*sql.Tx)(nil), []int64{99}).Return(nil, readErr).Once()

		roles, err := LoadGroupsAttributesAndRoles(context.Background(), mockDB, nil, user, []string{"openid", "roles"})
		require.ErrorIs(t, err, readErr)
		assert.Nil(t, roles)
		mockDB.AssertExpectations(t)
	})

	t.Run("GetRoleVisibleClientsByRoleIDs fails under roles", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		user := &record.User{ID: 5}
		mockDB.On("UserLoadGroups", mock.Anything, (*sql.Tx)(nil), user).Return(nil).Once()
		mockDB.On("GetUserRolesByUserID", mock.Anything, (*sql.Tx)(nil), user.ID).
			Return([]record.UserRole{{ID: 1, UserID: user.ID, RoleID: 99}}, nil).Once()
		mockDB.On("GetRolesByIDs", mock.Anything, (*sql.Tx)(nil), []int64{99}).
			Return([]record.Role{{ID: 99, RoleIdentifier: "restricted", IncludeInIDToken: true, VisibleToAllClients: false}}, nil).Once()
		mockDB.On("GetRoleVisibleClientsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{99}).Return(nil, readErr).Once()

		roles, err := LoadGroupsAttributesAndRoles(context.Background(), mockDB, nil, user, []string{"openid", "roles"})
		require.ErrorIs(t, err, readErr)
		assert.Nil(t, roles)
		mockDB.AssertExpectations(t)
	})
}

func TestAddOpenIDConnectClaims_ProfileClaimFollowsAccountHubEnabled(t *testing.T) {
	now := time.Now().UTC()
	user := &record.User{
		ID:        7,
		Subject:   "sub-7",
		GivenName: "Ada",
		UpdatedAt: sql.NullTime{Time: now, Valid: true},
	}

	t.Run("AccountHubEnabled true emits authserver profile URL", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		mockDB.On("UserHasProfilePicture", mock.Anything, mock.Anything, int64(7)).Return(true, nil).Once()
		m := Mapper{
			Database:  mockDB,
			BaseURL:   "https://auth.example.com",
			Settings:  &record.Settings{AccountHubEnabled: true},
			Inclusion: InclusionIDToken,
		}
		claims := jwt.MapClaims{}
		m.AddOpenIDConnectClaims(context.Background(), nil, claims, user, []string{"openid", "profile"})
		assert.Equal(t, "https://auth.example.com/account/profile", claims["profile"])
		assert.Equal(t, "https://auth.example.com/userinfo/picture/sub-7", claims["picture"])
		assert.Equal(t, "Ada", claims["name"])
	})

	for name, settings := range map[string]*record.Settings{
		"AccountHubEnabled false": {AccountHubEnabled: false},
		"nil settings":            nil,
	} {
		t.Run(name+" omits profile claim completely", func(t *testing.T) {
			mockDB := datamocks.NewDatabase(t)
			mockDB.On("UserHasProfilePicture", mock.Anything, mock.Anything, int64(7)).Return(true, nil).Once()
			m := Mapper{
				Database:  mockDB,
				BaseURL:   "https://auth.example.com",
				Settings:  settings,
				Inclusion: InclusionIDToken,
			}
			claims := jwt.MapClaims{}
			m.AddOpenIDConnectClaims(context.Background(), nil, claims, user, []string{"openid", "profile"})
			_, present := claims["profile"]
			assert.False(t, present, "profile claim key must be omitted when AccountHubEnabled is false")
			assert.Equal(t, "https://auth.example.com/userinfo/picture/sub-7", claims["picture"])
			assert.Equal(t, "Ada", claims["name"])
		})
	}
}
