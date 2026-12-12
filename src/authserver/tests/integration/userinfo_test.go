package integration

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// /userinfo takes a user's access token whose scope carries openid (#449). OIDC Core 1.0 section 5.3
// describes the endpoint as the one a client reaches "using an Access Token obtained through OpenID
// Connect Authentication", and every such token carries openid. Until #449 it gated on an
// authserver:userinfo scope that issuance appended to any token with a claim scope, which put a
// scope in every reported scope the client never asked for, and a refresh echoing it was refused.

// userinfoGet calls GET /userinfo with the token in the Authorization header.
func userinfoGet(t *testing.T, accessToken string) *http.Response {
	t.Helper()
	return makeAPIRequest(t, "GET", appConfig.AuthServer.BaseURL+"/userinfo", accessToken, nil)
}

// userinfoPost calls POST /userinfo with the token as a form-body access_token, which OIDC Core 1.0
// section 5.3.1 permits and which reaches the bearer middleware by a separate extraction path.
func userinfoPost(t *testing.T, accessToken string) *http.Response {
	t.Helper()
	form := url.Values{"access_token": {accessToken}}
	req, err := http.NewRequest("POST", appConfig.AuthServer.BaseURL+"/userinfo", strings.NewReader(form.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := createHTTPClient(t).Do(req)
	require.NoError(t, err)
	return resp
}

// assertUserinfoAdmits calls /userinfo by GET and by POST and asserts each answers 200 for sub.
func assertUserinfoAdmits(t *testing.T, accessToken string, sub string) {
	t.Helper()
	for method, call := range map[string]func(*testing.T, string) *http.Response{"GET": userinfoGet, "POST": userinfoPost} {
		resp := call(t, accessToken)
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if !assert.Equal(t, http.StatusOK, resp.StatusCode, "%s /userinfo: %s", method, string(body)) {
			continue
		}
		var claims map[string]interface{}
		require.NoError(t, json.Unmarshal(body, &claims))
		assert.Equal(t, sub, claims["sub"], "%s /userinfo", method)
	}
}

// assertUserinfoRefuses calls /userinfo by GET and by POST and asserts each answers status, with
// the WWW-Authenticate error RFC 6750 section 3.1 names for it, under the server's realm, and the
// same error in the RFC 6749 {error, error_description} body the endpoint answers in (#435).
func assertUserinfoRefuses(t *testing.T, accessToken string, status int, bearerError string) {
	t.Helper()
	for method, call := range map[string]func(*testing.T, string) *http.Response{"GET": userinfoGet, "POST": userinfoPost} {
		resp := call(t, accessToken)
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		assert.Equal(t, status, resp.StatusCode, "%s /userinfo: %s", method, string(body))
		assert.Contains(t, resp.Header.Get("WWW-Authenticate"), `Bearer realm="goiabada", error="`+bearerError+`"`, "%s /userinfo", method)
		var errResp map[string]string
		require.NoError(t, json.Unmarshal(body, &errResp), "%s /userinfo: %s", method, string(body))
		assert.Equal(t, bearerError, errResp["error"], "%s /userinfo: %s", method, string(body))
	}
}

// joinGroupCarriedInAccessToken puts user in a fresh group whose identifier rides in the access
// token, and returns the identifier.
func joinGroupCarriedInAccessToken(t *testing.T, user *record.User) string {
	t.Helper()
	group := &record.Group{
		GroupIdentifier:      "userinfo-group-" + strings.ToLower(fake.LetterN(8)),
		IncludeInIDToken:     true,
		IncludeInAccessToken: true,
	}
	require.NoError(t, database.CreateGroup(context.Background(), nil, group))
	require.NoError(t, database.CreateUserGroup(context.Background(), nil, &record.UserGroup{UserID: user.ID, GroupID: group.ID}))
	return group.GroupIdentifier
}

// refreshAuthCodeGrant presents an authorization code grant's refresh token, with `scope` when
// scope is not empty, and returns the status and the response.
func refreshAuthCodeGrant(t *testing.T, httpClient *http.Client, code *record.Code, clientSecret string,
	refreshToken string, scope string) (int, map[string]interface{}) {
	t.Helper()
	return refreshWithScope(t, httpClient, code.Client.ClientIdentifier, clientSecret, refreshToken, scope)
}

// TestUserinfo_UserTokensWithOpenidAreAdmitted walks every flow that issues a user an access token
// with openid to /userinfo, by GET and by POST. Each reports exactly the scope it was granted, and
// writes exactly that into the access token: nothing is appended any more.
func TestUserinfo_UserTokensWithOpenidAreAdmitted(t *testing.T) {
	t.Run("authorization code", func(t *testing.T) {
		const grant = "openid profile email"
		data, code, _, _ := userTokenResponseWithScope(t, grant, nil)

		assert.Equal(t, grant, data["scope"])
		accessToken := data["access_token"].(string)
		assert.Equal(t, grant, decodeJWTPayload(t, accessToken)["scope"])
		assertUserinfoAdmits(t, accessToken, code.User.Subject)
	})

	t.Run("authorization code refresh", func(t *testing.T) {
		const grant = "openid profile email"
		data, code, httpClient, clientSecret := userTokenResponseWithScope(t, grant, nil)

		status, refreshed := refreshAuthCodeGrant(t, httpClient, code, clientSecret, data["refresh_token"].(string), "")
		require.Equal(t, http.StatusOK, status, "refresh: %v", refreshed)
		assert.Equal(t, grant, refreshed["scope"])
		accessToken := refreshed["access_token"].(string)
		assert.Equal(t, grant, decodeJWTPayload(t, accessToken)["scope"])
		assertUserinfoAdmits(t, accessToken, code.User.Subject)
	})

	t.Run("implicit token", func(t *testing.T) {
		const grant = "openid profile"
		tokens, user, _ := implicitTokenResponse(t, "token", grant, nil)

		assert.Equal(t, grant, tokens["scope"])
		assert.Equal(t, grant, decodeJWTPayload(t, tokens["access_token"])["scope"])
		assertUserinfoAdmits(t, tokens["access_token"], user.Subject)
	})

	t.Run("implicit id_token token", func(t *testing.T) {
		const grant = "openid email"
		tokens, user, _ := implicitTokenResponse(t, "id_token token", grant, nil)

		assert.NotEmpty(t, tokens["id_token"])
		assert.Equal(t, grant, tokens["scope"])
		assert.Equal(t, grant, decodeJWTPayload(t, tokens["access_token"])["scope"])
		assertUserinfoAdmits(t, tokens["access_token"], user.Subject)
	})

	t.Run("ROPC", func(t *testing.T) {
		data, user := ropcTokenResponse(t, "openid", nil)

		assert.Equal(t, "openid", data["scope"])
		accessToken := data["access_token"].(string)
		assert.Equal(t, "openid", decodeJWTPayload(t, accessToken)["scope"])
		assertUserinfoAdmits(t, accessToken, user.Subject)
	})

	t.Run("ROPC refresh", func(t *testing.T) {
		data, user := ropcTokenResponse(t, "openid", nil)

		status, refreshed := refreshROPCTokenResponse(t, data["refresh_token"].(string), "")
		require.Equal(t, http.StatusOK, status, "refresh: %v", refreshed)
		assert.Equal(t, "openid", refreshed["scope"])
		accessToken := refreshed["access_token"].(string)
		assert.Equal(t, "openid", decodeJWTPayload(t, accessToken)["scope"])
		assertUserinfoAdmits(t, accessToken, user.Subject)
	})
}

// TestUserinfo_RefreshEchoingTheReportedScope sends back, as the refresh's scope, exactly the scope
// the first response reported, which RFC 6749 section 6 permits for any scope "originally granted".
// Keep this: both answered invalid_scope before #449, because the reported scope carried an
// appended authserver:userinfo the grant did not hold.
func TestUserinfo_RefreshEchoingTheReportedScope(t *testing.T) {
	t.Run("authorization code", func(t *testing.T) {
		data, code, httpClient, clientSecret := userTokenResponseWithScope(t, "openid profile email", nil)
		reported := data["scope"].(string)

		status, refreshed := refreshAuthCodeGrant(t, httpClient, code, clientSecret, data["refresh_token"].(string), reported)
		require.Equal(t, http.StatusOK, status, "refresh: %v", refreshed)
		assert.Equal(t, reported, refreshed["scope"])
	})

	t.Run("ROPC", func(t *testing.T) {
		data, _ := ropcTokenResponse(t, "openid", nil)
		reported := data["scope"].(string)

		status, refreshed := refreshROPCTokenResponse(t, data["refresh_token"].(string), reported)
		require.Equal(t, http.StatusOK, status, "refresh: %v", refreshed)
		assert.Equal(t, reported, refreshed["scope"])
	})
}

// TestUserinfo_LegacyROPCGrantNamingUserinfo is an ROPC refresh token whose stored grant names
// authserver:userinfo, as one issued before its refresh token recorded the undecorated grant does.
// The refresh re-checks the scope against the user's permissions, finds none, and answers
// invalid_grant before the token is spent. The order is load-bearing: the refused refresh runs
// first, while the token is live, so the second refresh succeeding proves the first did not spend
// it, and narrowing the scope is the way out a client already has.
func TestUserinfo_LegacyROPCGrantNamingUserinfo(t *testing.T) {
	data, _ := ropcTokenResponse(t, "openid", nil)
	refreshToken := data["refresh_token"].(string)

	row := refreshTokenRowByJTI(t, refreshToken)
	row.Scope = "openid authserver:userinfo"
	require.NoError(t, database.UpdateRefreshToken(context.Background(), nil, row))

	status, refused := refreshROPCTokenResponse(t, refreshToken, "")
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "invalid_grant", refused["error"])
	assert.Equal(t,
		"Scope 'authserver:userinfo' is not recognized. The user does not have the 'authserver:userinfo' permission.",
		refused["error_description"])

	status, refreshed := refreshROPCTokenResponse(t, refreshToken, "openid")
	require.Equal(t, http.StatusOK, status, "the refused refresh must not have spent the token: %v", refreshed)
	assert.Equal(t, "openid", refreshed["scope"])
}

// TestUserinfo_TokenWithoutOpenidIsRefused is a user's access token that carries no openid: it is
// refused at the scope check with 403 insufficient_scope, RFC 6750 section 3.1's answer for a token
// that "requires higher privileges than provided by the access token".
func TestUserinfo_TokenWithoutOpenidIsRefused(t *testing.T) {
	accessToken, _ := createUserAccessTokenWithScope(t,
		builtin.AuthServerResourceIdentifier+":"+builtin.ManageAccountPermissionIdentifier)

	assertUserinfoRefuses(t, accessToken, http.StatusForbidden, "insufficient_scope")
}

// TestUserinfo_ClaimScopesWithoutOpenid pins #449 decision 2: a claim scope without openid is still
// issued, at the authorization endpoint and at ROPC, and cannot reach /userinfo. OIDC Core 1.0
// section 3.1.2.1 leaves such a request "entirely unspecified", and groups keeps putting its claim
// into the access token without openid, so the token is useful and refusing the request would break
// it. Each is issued with no ID token, reports the scope it asked for, and names authserver as an
// audience. Keep this: scope=profile reached /userinfo with 200 before #449.
func TestUserinfo_ClaimScopesWithoutOpenid(t *testing.T) {
	assignRoleCarriedInAccessToken := func(t *testing.T, user *record.User) string {
		t.Helper()
		role := &record.Role{
			RoleIdentifier:       "userinfo-role-" + strings.ToLower(fake.LetterN(8)),
			IncludeInIDToken:     true,
			IncludeInAccessToken: true,
			VisibleToAllClients:  true,
		}
		require.NoError(t, database.CreateRole(context.Background(), nil, role))
		t.Cleanup(func() { _ = database.DeleteRole(context.Background(), nil, role.ID) })
		require.NoError(t, database.CreateUserRole(context.Background(), nil, &record.UserRole{UserID: user.ID, RoleID: role.ID}))
		return role.RoleIdentifier
	}

	assertClaimScopeToken := func(t *testing.T, data map[string]interface{}, scope string, groupIdentifier string, roleIdentifier string) {
		t.Helper()
		assert.Nil(t, data["id_token"], "no ID token without openid")
		assert.Equal(t, scope, data["scope"])
		accessToken := data["access_token"].(string)
		claims := decodeJWTPayload(t, accessToken)
		assert.Equal(t, scope, claims["scope"])
		assert.Equal(t, builtin.AuthServerResourceIdentifier, claims["aud"])
		if groupIdentifier != "" {
			assert.Equal(t, []interface{}{groupIdentifier}, claims["groups"])
		}
		if roleIdentifier != "" {
			assert.Equal(t, []interface{}{roleIdentifier}, claims["roles"])
		}
		assertUserinfoRefuses(t, accessToken, http.StatusForbidden, "insufficient_scope")
	}

	for _, scope := range []string{"profile", "groups", "roles"} {
		t.Run("authorization endpoint/"+scope, func(t *testing.T) {
			var groupIdentifier, roleIdentifier string
			data, _, _, _ := userTokenResponseWithScope(t, scope, func(user *record.User) {
				switch scope {
				case "groups":
					groupIdentifier = joinGroupCarriedInAccessToken(t, user)
				case "roles":
					roleIdentifier = assignRoleCarriedInAccessToken(t, user)
				}
			})
			assertClaimScopeToken(t, data, scope, groupIdentifier, roleIdentifier)
		})

		t.Run("ROPC/"+scope, func(t *testing.T) {
			var groupIdentifier, roleIdentifier string
			data, _ := ropcTokenResponse(t, scope, func(user *record.User) {
				switch scope {
				case "groups":
					groupIdentifier = joinGroupCarriedInAccessToken(t, user)
				case "roles":
					roleIdentifier = assignRoleCarriedInAccessToken(t, user)
				}
			})
			assertClaimScopeToken(t, data, scope, groupIdentifier, roleIdentifier)
		})
	}
}

// TestUserinfo_EndedSessionIsRefused is a session-bound access token presented after its session
// ended: 401 invalid_token, RFC 6750 section 3.1's answer for a token that is "revoked ... or
// invalid for other reasons", on both registrations.
func TestUserinfo_EndedSessionIsRefused(t *testing.T) {
	data, code, _, _ := userTokenResponseWithScope(t, "openid", nil)
	accessToken := data["access_token"].(string)
	assertUserinfoAdmits(t, accessToken, code.User.Subject)

	session, err := database.GetUserSessionBySessionIdentifier(context.Background(), nil, code.SessionIdentifier)
	require.NoError(t, err)
	require.NotNil(t, session, "the code must be bound to a live session")
	require.NoError(t, database.DeleteUserSession(context.Background(), nil, session.ID))

	assertUserinfoRefuses(t, accessToken, http.StatusUnauthorized, "invalid_token")
}

// TestUserinfo_LegacyAppendedUserinfoScopeIsRefused checks that an access token carrying both
// openid and the authserver:userinfo scope that issuance appended before #449 is refused when the
// user does not hold authserver:userinfo (#969 decision 4). Every resource:permission scope is
// checked with no exception, matching TestUserinfo_LegacyROPCGrantNamingUserinfo, and real
// pre-#449 tokens already fail the at+jwt header check (#676). The token is a real one re-signed
// with the current signing key under its at+jwt header, its scope claim set to what issuance used
// to write.
func TestUserinfo_LegacyAppendedUserinfoScopeIsRefused(t *testing.T) {
	data, code, _, _ := userTokenResponseWithScope(t, "openid", nil)
	accessToken := data["access_token"].(string)
	assertUserinfoAdmits(t, accessToken, code.User.Subject)

	claims := jwt.MapClaims(decodeJWTPayload(t, accessToken))
	claims["scope"] = "openid authserver:userinfo"
	legacyAccessToken := resignWithCurrentKey(t, claims, "at+jwt")

	assertUserinfoRefuses(t, legacyAccessToken, http.StatusUnauthorized, "invalid_token")
}

// Security rule (RFC 6749 section 10.3): the authorization server MUST ensure that access tokens
// cannot be generated, modified, or guessed into valid ones. /userinfo refuses tokens whose
// payload was modified, whose signature was stripped, whose header declares alg:none, or that
// were signed with a key other than the server's own under the server's kid.
func TestUserinfo_ForgedAccessTokensAreRefused(t *testing.T) {
	accessToken, user := createUserAccessTokenWithScope(t, "openid")
	_, otherUser := createUserAccessTokenWithScope(t, "openid")
	assertUserinfoAdmits(t, accessToken, user.Subject)

	parts := strings.Split(accessToken, ".")
	require.Len(t, parts, 3)
	rawHeader, rawPayload, rawSignature := parts[0], parts[1], parts[2]

	decodePart := func(segment string) map[string]interface{} {
		raw, err := base64.RawURLEncoding.DecodeString(segment)
		require.NoError(t, err)
		var out map[string]interface{}
		require.NoError(t, json.Unmarshal(raw, &out))
		return out
	}
	encodePart := func(v map[string]interface{}) string {
		raw, err := json.Marshal(v)
		require.NoError(t, err)
		return base64.RawURLEncoding.EncodeToString(raw)
	}

	alteredPayload := decodePart(rawPayload)
	alteredPayload["sub"] = otherUser.Subject
	alteredToken := rawHeader + "." + encodePart(alteredPayload) + "." + rawSignature

	strippedSigToken := rawHeader + "." + rawPayload + "."

	algNoneHeader := decodePart(rawHeader)
	algNoneHeader["alg"] = "none"
	algNoneToken := encodePart(algNoneHeader) + "." + rawPayload + "."

	foreignKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	signingInput := rawHeader + "." + rawPayload
	digest := sha256.Sum256([]byte(signingInput))
	foreignSig, err := rsa.SignPKCS1v15(rand.Reader, foreignKey, crypto.SHA256, digest[:])
	require.NoError(t, err)
	foreignKeyToken := signingInput + "." + base64.RawURLEncoding.EncodeToString(foreignSig)

	for _, tc := range []struct {
		name  string
		token string
	}{
		{"another user's subject with signature kept", alteredToken},
		{"stripped signature", strippedSigToken},
		{"alg none", algNoneToken},
		{"signed by a foreign key under the server's kid", foreignKeyToken},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertUserinfoRefuses(t, tc.token, http.StatusUnauthorized, "invalid_token")
		})
	}
}
