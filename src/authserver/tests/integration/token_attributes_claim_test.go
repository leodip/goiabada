package integration

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The attributes claim merges the user's own attributes with the attributes of every group the
// user belongs to, even when the groups scope itself was not requested. Conversely, a request for
// openid email carries the email claim and neither a groups nor an attributes claim even when the
// user holds a group and attributes marked for both tokens (#912 decision 3).
//
// Both tests walk the six flows that issue a user an access token usable at /userinfo (code
// exchange, its refresh, implicit token, implicit id_token token, ROPC and its refresh); the
// implicit response of an ID token alone has no access token to take to /userinfo and is covered at
// the issuer. Both "include OpenID Connect claims" switches are turned on through changeSettings
// because the access token's switch is seeded off.

type issuedUserTokens struct {
	accessToken string
	idToken     string
	user        *record.User
}

type userTokenClaimFlow struct {
	name          string
	issuesIDToken bool
	issue         func(t *testing.T, scope string, prepareUser func(*record.User)) issuedUserTokens
}

var userTokenClaimFlows = []userTokenClaimFlow{
	{
		name:          "authorization code",
		issuesIDToken: true,
		issue: func(t *testing.T, scope string, prepareUser func(*record.User)) issuedUserTokens {
			t.Helper()
			data, code, _, _ := userTokenResponseWithScope(t, scope, prepareUser)
			accessToken, ok := data["access_token"].(string)
			require.True(t, ok, "code exchange should issue an access token: %v", data)
			idToken, ok := data["id_token"].(string)
			require.True(t, ok, "code exchange should issue an ID token: %v", data)
			return issuedUserTokens{accessToken: accessToken, idToken: idToken, user: &code.User}
		},
	},
	{
		name:          "authorization code refresh",
		issuesIDToken: true,
		issue: func(t *testing.T, scope string, prepareUser func(*record.User)) issuedUserTokens {
			t.Helper()
			data, code, httpClient, clientSecret := userTokenResponseWithScope(t, scope, prepareUser)
			refreshToken, ok := data["refresh_token"].(string)
			require.True(t, ok, "code exchange should issue a refresh token: %v", data)

			status, refreshed := refreshAuthCodeGrant(t, httpClient, code, clientSecret, refreshToken, "")
			require.Equal(t, http.StatusOK, status, "code refresh: %v", refreshed)
			accessToken, ok := refreshed["access_token"].(string)
			require.True(t, ok, "code refresh should issue an access token: %v", refreshed)
			idToken, ok := refreshed["id_token"].(string)
			require.True(t, ok, "code refresh should issue an ID token: %v", refreshed)
			return issuedUserTokens{accessToken: accessToken, idToken: idToken, user: &code.User}
		},
	},
	{
		name:          "implicit token",
		issuesIDToken: false,
		issue: func(t *testing.T, scope string, prepareUser func(*record.User)) issuedUserTokens {
			t.Helper()
			tokens, user, _ := implicitTokenResponse(t, "token", scope, prepareUser)
			require.NotEmpty(t, tokens["access_token"], "implicit token should issue an access token")
			require.Empty(t, tokens["id_token"], "implicit token should not issue an ID token")
			return issuedUserTokens{accessToken: tokens["access_token"], user: user}
		},
	},
	{
		name:          "implicit id_token token",
		issuesIDToken: true,
		issue: func(t *testing.T, scope string, prepareUser func(*record.User)) issuedUserTokens {
			t.Helper()
			tokens, user, _ := implicitTokenResponse(t, "id_token token", scope, prepareUser)
			require.NotEmpty(t, tokens["access_token"], "implicit id_token token should issue an access token")
			require.NotEmpty(t, tokens["id_token"], "implicit id_token token should issue an ID token")
			return issuedUserTokens{accessToken: tokens["access_token"], idToken: tokens["id_token"], user: user}
		},
	},
	{
		name:          "ROPC",
		issuesIDToken: true,
		issue: func(t *testing.T, scope string, prepareUser func(*record.User)) issuedUserTokens {
			t.Helper()
			data, user := ropcTokenResponse(t, scope, prepareUser)
			accessToken, ok := data["access_token"].(string)
			require.True(t, ok, "ROPC should issue an access token: %v", data)
			idToken, ok := data["id_token"].(string)
			require.True(t, ok, "ROPC should issue an ID token: %v", data)
			return issuedUserTokens{accessToken: accessToken, idToken: idToken, user: user}
		},
	},
	{
		name:          "ROPC refresh",
		issuesIDToken: true,
		issue: func(t *testing.T, scope string, prepareUser func(*record.User)) issuedUserTokens {
			t.Helper()
			data, user := ropcTokenResponse(t, scope, prepareUser)
			refreshToken, ok := data["refresh_token"].(string)
			require.True(t, ok, "ROPC should issue a refresh token: %v", data)

			status, refreshed := refreshROPCTokenResponse(t, refreshToken, "")
			require.Equal(t, http.StatusOK, status, "ROPC refresh: %v", refreshed)
			accessToken, ok := refreshed["access_token"].(string)
			require.True(t, ok, "ROPC refresh should issue an access token: %v", refreshed)
			idToken, ok := refreshed["id_token"].(string)
			require.True(t, ok, "ROPC refresh should issue an ID token: %v", refreshed)
			return issuedUserTokens{accessToken: accessToken, idToken: idToken, user: user}
		},
	},
}

// attachUserAndGroupAttributes gives user one attribute of their own and places them in a fresh
// group that holds one attribute, with the group and both attributes included in both token types.
// It returns the expected attributes claim map.
func attachUserAndGroupAttributes(t *testing.T, user *record.User) map[string]interface{} {
	t.Helper()

	userAttrKey := "user_attr_" + strings.ToLower(fake.LetterN(6))
	userAttrVal := "user_val_" + strings.ToLower(fake.LetterN(6))
	groupAttrKey := "group_attr_" + strings.ToLower(fake.LetterN(6))
	groupAttrVal := "group_val_" + strings.ToLower(fake.LetterN(6))

	require.NoError(t, database.CreateUserAttribute(context.Background(), nil, &record.UserAttribute{
		Key:                  userAttrKey,
		Value:                userAttrVal,
		IncludeInIDToken:     true,
		IncludeInAccessToken: true,
		UserID:               user.ID,
	}))

	group := &record.Group{
		GroupIdentifier:      "attr-group-" + strings.ToLower(fake.LetterN(8)),
		IncludeInIDToken:     true,
		IncludeInAccessToken: true,
	}
	require.NoError(t, database.CreateGroup(context.Background(), nil, group))
	require.NoError(t, database.CreateUserGroup(context.Background(), nil, &record.UserGroup{
		UserID:  user.ID,
		GroupID: group.ID,
	}))
	require.NoError(t, database.CreateGroupAttribute(context.Background(), nil, &record.GroupAttribute{
		Key:                  groupAttrKey,
		Value:                groupAttrVal,
		IncludeInIDToken:     true,
		IncludeInAccessToken: true,
		GroupID:              group.ID,
	}))

	return map[string]interface{}{
		userAttrKey:  userAttrVal,
		groupAttrKey: groupAttrVal,
	}
}

func getUserinfoClaims(t *testing.T, accessToken string) map[string]interface{} {
	t.Helper()

	resp := userinfoGet(t, accessToken)
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode, "GET /userinfo: %s", string(body))

	var claims map[string]interface{}
	require.NoError(t, json.Unmarshal(body, &claims), "GET /userinfo body: %s", string(body))
	return claims
}

func assertAttributesClaimOnly(t *testing.T, place string, claims map[string]interface{}, want map[string]interface{}) {
	t.Helper()
	assert.Equal(t, want, claims["attributes"], "%s must carry both user and group attributes", place)
	assert.NotContains(t, claims, "groups", "%s must not carry groups without the groups scope", place)
}

func assertEmailOnlyWithoutGroupsOrAttributes(t *testing.T, place string, claims map[string]interface{}, wantEmail string) {
	t.Helper()
	assert.Equal(t, wantEmail, claims["email"], "%s must carry the user's email", place)
	assert.NotContains(t, claims, "groups", "%s must not carry groups for an email-only request", place)
	assert.NotContains(t, claims, "attributes", "%s must not carry attributes for an email-only request", place)
}

// TestToken_AttributesClaim_IncludesUserAndGroupAttributesWithoutGroupsScope verifies that a
// request for "openid attributes" (without "groups") carries both the user's own attribute and
// their group's attribute in the access token, in the ID token where issued, and at /userinfo,
// with no groups claim.
func TestToken_AttributesClaim_IncludesUserAndGroupAttributesWithoutGroupsScope(t *testing.T) {
	changeSettings(t, func(settings *record.Settings) {
		settings.IncludeOpenIDConnectClaimsInAccessToken = true
		settings.IncludeOpenIDConnectClaimsInIDToken = true
	})

	for _, flow := range userTokenClaimFlows {
		t.Run(flow.name, func(t *testing.T) {
			var wantAttributes map[string]interface{}
			issued := flow.issue(t, "openid attributes", func(user *record.User) {
				wantAttributes = attachUserAndGroupAttributes(t, user)
			})
			require.NotEmpty(t, wantAttributes)

			assertAttributesClaimOnly(t, "access token", decodeJWTPayload(t, issued.accessToken), wantAttributes)
			if flow.issuesIDToken {
				assertAttributesClaimOnly(t, "ID token", decodeJWTPayload(t, issued.idToken), wantAttributes)
			}
			assertAttributesClaimOnly(t, "/userinfo", getUserinfoClaims(t, issued.accessToken), wantAttributes)
		})
	}
}

// TestToken_AttributesClaim_EmailOnlyOmitsGroupsAndAttributes verifies that a request for
// "openid email" carries the user's email in the access token, in the ID token where issued, and
// at /userinfo, and carries neither a groups nor an attributes claim even when the user has a
// group and attributes marked for both tokens.
func TestToken_AttributesClaim_EmailOnlyOmitsGroupsAndAttributes(t *testing.T) {
	changeSettings(t, func(settings *record.Settings) {
		settings.IncludeOpenIDConnectClaimsInAccessToken = true
		settings.IncludeOpenIDConnectClaimsInIDToken = true
	})

	for _, flow := range userTokenClaimFlows {
		t.Run(flow.name, func(t *testing.T) {
			issued := flow.issue(t, "openid email", func(user *record.User) {
				attachUserAndGroupAttributes(t, user)
			})
			require.NotEmpty(t, issued.user.Email)

			assertEmailOnlyWithoutGroupsOrAttributes(t, "access token", decodeJWTPayload(t, issued.accessToken), issued.user.Email)
			if flow.issuesIDToken {
				assertEmailOnlyWithoutGroupsOrAttributes(t, "ID token", decodeJWTPayload(t, issued.idToken), issued.user.Email)
			}
			assertEmailOnlyWithoutGroupsOrAttributes(t, "/userinfo", getUserinfoClaims(t, issued.accessToken), issued.user.Email)
		})
	}
}
