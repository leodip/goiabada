package integration

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"database/sql"
	"fmt"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/otp/otptest"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signingkeys"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestToken_Refresh_ClientSecretBasic_Success(t *testing.T) {
	clientSecret := fake.Password(32)
	httpClient, code := createAuthCode(t, clientSecret, "openid profile email")

	destURL := appConfig.AuthServer.BaseURL + "/auth/token/"

	// First, get tokens using Basic auth
	formData := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code.Code},
		"redirect_uri":  {code.RedirectURI},
		"code_verifier": {testCodeVerifier},
	}

	data := postToTokenEndpointWithBasicAuth(t, httpClient, destURL, formData, code.Client.ClientIdentifier, clientSecret)

	assert.NotNil(t, data["refresh_token"])
	refreshToken := data["refresh_token"].(string)

	// Now refresh using Basic auth
	formData = url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
	}

	data = postToTokenEndpointWithBasicAuth(t, httpClient, destURL, formData, code.Client.ClientIdentifier, clientSecret)

	assert.NotNil(t, data["access_token"])
	assert.NotNil(t, data["refresh_token"])
	assert.Equal(t, "Bearer", data["token_type"])
	assert.NotNil(t, data["expires_in"])
}

func TestToken_Refresh_TokenWithBadSignature(t *testing.T) {
	clientSecret := fake.Password(32)
	httpClient, code := createAuthCode(t, clientSecret, "openid profile email")

	destURL := appConfig.AuthServer.BaseURL + "/auth/token/"

	// First, get a valid refresh token
	formData := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {code.Client.ClientIdentifier},
		"code":          {code.Code},
		"redirect_uri":  {code.RedirectURI},
		"code_verifier": {testCodeVerifier},
		"client_secret": {clientSecret},
	}

	data := postToTokenEndpoint(t, httpClient, destURL, formData)

	assert.NotNil(t, data["refresh_token"])
	validRefreshToken := data["refresh_token"].(string)

	// Parse the valid refresh token
	token, _, err := new(jwt.Parser).ParseUnverified(validRefreshToken, jwt.MapClaims{})
	if err != nil {
		t.Fatalf("Failed to parse token: %v", err)
	}

	// Get the claims
	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		t.Fatal("Failed to get claims from token")
	}

	// Create a new key pair for signing
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate private key: %v", err)
	}

	// Create a new token with the same claims but signed with the new key
	newToken := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	invalidRefreshToken, err := newToken.SignedString(privateKey)
	if err != nil {
		t.Fatalf("Failed to sign new token: %v", err)
	}

	// Now try to use the invalid refresh token
	status, body := replayRefreshToken(t, httpClient, code.Client.ClientIdentifier, clientSecret, invalidRefreshToken)

	// The grant's own sentence, which says nothing about which check failed (#680)
	assertRefusedAsInvalidGrant(t, status, body, "a refresh token signed by a key the server never stored")
	assert.Equal(t, "The refresh token is invalid.", body["error_description"])
	assertNoParserText(t, invalidRefreshToken, body)
}

// assertNoParserText checks that a refused refresh token's description carries none of the
// parser's own error for the same token, read from the parser directly so the check does not
// depend on the JWT library's wording (#680).
func assertNoParserText(t *testing.T, refreshToken string, body map[string]interface{}) {
	t.Helper()

	_, parserErr := signingkeys.NewTokenParser(database).DecodeAndValidateTokenString(
		context.Background(), refreshToken, true)
	require.Error(t, parserErr, "the parser must refuse the token")
	assert.NotContains(t, body["error_description"], parserErr.Error())
}

// TestToken_Refresh_MalformedToken: a refresh token that is not a JWT at all gets the grant's
// sentence that says nothing about why, never the parser's error (#680).
func TestToken_Refresh_MalformedToken(t *testing.T) {
	clientSecret := fake.Password(32)
	httpClient, code := createAuthCode(t, clientSecret, "openid profile email")

	status, body := replayRefreshToken(t, httpClient, code.Client.ClientIdentifier, clientSecret, "not-a-refresh-token")

	assertRefusedAsInvalidGrant(t, status, body, "a malformed refresh token")
	assert.Equal(t, "The refresh token is invalid.", body["error_description"])
	assertNoParserText(t, "not-a-refresh-token", body)
}

func TestToken_Refresh_TokenExpired(t *testing.T) {
	destURL := appConfig.AuthServer.BaseURL + "/auth/token"

	httpClient := createHTTPClient(t)

	clientSecret := fake.Password(32)
	settings, err := database.GetSettingsByID(context.Background(), nil, 1)
	if err != nil {
		t.Fatal(err)
	}

	client := &record.Client{
		ClientIdentifier:         "test-client-" + fake.LetterN(8),
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		IsPublic:                 false,
		ConsentRequired:          false,
		DefaultACRLevel:          record.ACRLevel2Optional,
	}

	clientSecretEncrypted, err := dataCipher.Encrypt(clientSecret)
	require.NoError(t, err)
	client.ClientSecretEncrypted = clientSecretEncrypted

	err = database.CreateClient(context.Background(), nil, client)
	if err != nil {
		t.Fatal(err)
	}

	claims := make(jwt.MapClaims)

	now := time.Now().UTC()

	jti := fake.UUID()
	exp := now.AddDate(-5, 0, 0)
	claims["iss"] = settings.Issuer
	claims["iat"] = now.Unix()
	claims["nbf"] = now.Unix()
	claims["jti"] = jti
	claims["aud"] = settings.Issuer
	claims["typ"] = "Refresh"
	claims["exp"] = exp.Unix()
	claims["sub"] = fake.UUID()

	keyPair, err := database.GetCurrentSigningKey(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	privKey, err := signingkeys.ParsePrivateKey(dataCipher, keyPair)
	if err != nil {
		t.Fatal("unable to parse private key from PEM")
	}
	refreshToken, err := jwt.NewWithClaims(jwt.SigningMethodRS256, claims).SignedString(privKey)
	if err != nil {
		t.Fatal("unable to sign refresh_token")
	}

	formData := url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {client.ClientIdentifier},
		"client_secret": {clientSecret},
		"refresh_token": {refreshToken},
	}
	status, respData, err := concurrentTokenPost(httpClient, destURL, formData)
	require.NoError(t, err)

	// Expiry is named, since the signature verified before the parser read exp (#680)
	assertRefusedAsInvalidGrant(t, status, respData, "an expired refresh token")
	assert.Equal(t, "The refresh token is invalid because it has expired.", respData["error_description"])
	assertNoParserText(t, refreshToken, respData)
}

// RFC 9700 section 4.14.2 SHOULD: an offline refresh token's exp follows the client's idle timeout,
// refreshing an earlier still-valid token restarts the idle window from now without extending the
// absolute max lifetime, and exp never exceeds the absolute max lifetime. No sleep is used:
// earlier tokens are signed with the server's key and stored as rows, matching how
// TestToken_Refresh_TokenExpired builds a token (which guards refusal of an expired one).
func TestToken_Refresh_OfflineIdleTimeoutRestartsAndStaysWithinMaxLifetime(t *testing.T) {
	grant := createOfflineGrant(t)
	t.Cleanup(func() {
		_ = database.DeleteClient(context.Background(), nil, grant.client.ID)
		_ = database.DeleteUser(context.Background(), nil, grant.user.ID)
	})

	// createOfflineGrant sets client idle timeout = 3600s and max lifetime = 86400s (distinct from
	// the seeded global defaults 2592000s / 31536000s).
	const (
		idleSeconds = int64(3600)
		maxSeconds  = int64(86400)
	)
	require.Equal(t, int(idleSeconds), grant.client.RefreshTokenOfflineIdleTimeoutInSeconds)
	require.Equal(t, int(maxSeconds), grant.client.RefreshTokenOfflineMaxLifetimeInSeconds)

	// Initial issuance sets exp to iat + idleSeconds and offline_access_max_lifetime to iat + maxSeconds.
	initialClaims := decodeJWTPayload(t, grant.refreshToken)
	require.Equal(t, "Offline", initialClaims["typ"])
	initialIat := int64(initialClaims["iat"].(float64))
	initialExpiry := int64(initialClaims["exp"].(float64))
	initialMaxLifetime := int64(initialClaims["offline_access_max_lifetime"].(float64))
	assert.Equal(t, initialIat+idleSeconds, initialExpiry, "initial offline refresh token exp must follow the client's idle timeout")
	assert.Equal(t, initialIat+maxSeconds, initialMaxLifetime, "initial offline refresh token max lifetime must follow the client's max lifetime")

	origRow := refreshTokenRowByJTI(t, grant.refreshToken)
	settings, err := database.GetSettingsByID(context.Background(), nil, 1)
	require.NoError(t, err)

	seedOfflineRefreshToken := func(t *testing.T, issuedAt, expiresAt, maxLifetime time.Time) string {
		t.Helper()
		jti := fake.UUID()
		row := &record.RefreshToken{
			CodeID:               origRow.CodeID,
			RefreshTokenJTI:      jti,
			FirstRefreshTokenJTI: jti,
			RefreshTokenType:     "Offline",
			Scope:                origRow.Scope,
			IssuedAt:             sql.NullTime{Time: issuedAt, Valid: true},
			ExpiresAt:            sql.NullTime{Time: expiresAt, Valid: true},
			MaxLifetime:          sql.NullTime{Time: maxLifetime, Valid: true},
			Revoked:              false,
			AuthStateGeneration:  origRow.AuthStateGeneration,
		}
		require.NoError(t, database.CreateRefreshToken(context.Background(), nil, row))

		claims := jwt.MapClaims{
			"iss":                         settings.Issuer,
			"iat":                         issuedAt.Unix(),
			"nbf":                         issuedAt.Unix(),
			"jti":                         jti,
			"aud":                         settings.Issuer,
			"sub":                         grant.user.Subject,
			"typ":                         "Offline",
			"scope":                       origRow.Scope,
			"exp":                         expiresAt.Unix(),
			"offline_access_max_lifetime": maxLifetime.Unix(),
		}
		return resignWithCurrentKey(t, claims, "")
	}

	t.Run("refreshing an earlier still-valid token restarts the idle window from now", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Second)
		earlierIssuedAt := now.Add(-1800 * time.Second)
		earlierExp := now.Add(1800 * time.Second) // 1800s earlier than a fresh now+3600s idle window
		maxLifetime := earlierIssuedAt.Add(time.Duration(maxSeconds) * time.Second)

		earlierToken := seedOfflineRefreshToken(t, earlierIssuedAt, earlierExp, maxLifetime)

		beforeRefresh := time.Now().UTC().Unix()
		refreshed := postToTokenEndpoint(t, createHTTPClient(t), appConfig.AuthServer.BaseURL+"/auth/token/", url.Values{
			"grant_type":    {"refresh_token"},
			"client_id":     {grant.client.ClientIdentifier},
			"client_secret": {grant.clientSecret},
			"refresh_token": {earlierToken},
		})
		afterRefresh := time.Now().UTC().Unix()

		replacement, ok := refreshed["refresh_token"].(string)
		require.True(t, ok, "refreshing an earlier valid offline token must issue a replacement: %v", refreshed)
		claims := decodeJWTPayload(t, replacement)
		gotExpiry := int64(claims["exp"].(float64))
		gotMaxLifetime := int64(claims["offline_access_max_lifetime"].(float64))

		assert.Greater(t, gotExpiry, earlierExp.Unix()+1700, "idle window must restart from now rather than keeping the earlier deadline")
		assert.GreaterOrEqual(t, gotExpiry, beforeRefresh+idleSeconds)
		assert.LessOrEqual(t, gotExpiry, afterRefresh+idleSeconds)
		assert.Equal(t, maxLifetime.Unix(), gotMaxLifetime, "absolute max lifetime must be carried from the original grant")
		assert.LessOrEqual(t, gotExpiry, gotMaxLifetime, "replacement exp must not exceed absolute max lifetime")
	})

	t.Run("idle window is clamped at the absolute max lifetime", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Second)
		earlierIssuedAt := now.Add(-time.Duration(maxSeconds-600) * time.Second)
		earlierExp := now.Add(300 * time.Second)
		nearMaxLifetime := now.Add(600 * time.Second) // shorter than idleSeconds (3600s)

		earlierToken := seedOfflineRefreshToken(t, earlierIssuedAt, earlierExp, nearMaxLifetime)

		refreshed := postToTokenEndpoint(t, createHTTPClient(t), appConfig.AuthServer.BaseURL+"/auth/token/", url.Values{
			"grant_type":    {"refresh_token"},
			"client_id":     {grant.client.ClientIdentifier},
			"client_secret": {grant.clientSecret},
			"refresh_token": {earlierToken},
		})

		replacement, ok := refreshed["refresh_token"].(string)
		require.True(t, ok, "refresh must succeed before max lifetime: %v", refreshed)
		claims := decodeJWTPayload(t, replacement)
		gotExpiry := int64(claims["exp"].(float64))
		gotMaxLifetime := int64(claims["offline_access_max_lifetime"].(float64))

		assert.Equal(t, nearMaxLifetime.Unix(), gotMaxLifetime)
		assert.Equal(t, nearMaxLifetime.Unix(), gotExpiry, "replacement exp must be clamped to the absolute max lifetime")
	})
}

func TestToken_Refresh_WrongClient(t *testing.T) {
	clientSecret := fake.Password(32)
	httpClient, code := createAuthCode(t, clientSecret, "openid profile email")

	destURL := appConfig.AuthServer.BaseURL + "/auth/token/"

	// First, get a valid refresh token
	formData := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {code.Client.ClientIdentifier},
		"code":          {code.Code},
		"redirect_uri":  {code.RedirectURI},
		"code_verifier": {testCodeVerifier},
		"client_secret": {clientSecret},
	}

	data := postToTokenEndpoint(t, httpClient, destURL, formData)

	assert.NotNil(t, data["refresh_token"])
	refreshToken := data["refresh_token"].(string)

	// Create a new client
	wrongClientSecret := fake.Password(32)
	wrongClientSecretEncrypted, err := dataCipher.Encrypt(wrongClientSecret)
	require.NoError(t, err)

	wrongClient := &record.Client{
		ClientIdentifier:         "wrong-client-" + fake.LetterN(8),
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		IsPublic:                 false,
		ConsentRequired:          false,
		DefaultACRLevel:          record.ACRLevel2Optional,
		ClientSecretEncrypted:    wrongClientSecretEncrypted,
	}
	err = database.CreateClient(context.Background(), nil, wrongClient)
	require.NoError(t, err)

	// Now try to use the refresh token with the wrong client
	formData = url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {wrongClient.ClientIdentifier},
		"refresh_token": {refreshToken},
		"client_secret": {wrongClientSecret},
	}

	data = postToTokenEndpoint(t, httpClient, destURL, formData)

	assert.Equal(t, "invalid_grant", data["error"])
	assert.Equal(t, "The refresh token is invalid because it does not belong to the client.", data["error_description"])
}

func TestToken_Refresh_WithAdditionalScope(t *testing.T) {
	clientSecret := fake.Password(32)
	httpClient, code := createAuthCode(t, clientSecret, "openid profile email")

	destURL := appConfig.AuthServer.BaseURL + "/auth/token/"

	// First, get the initial access token and refresh token
	formData := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {code.Client.ClientIdentifier},
		"code":          {code.Code},
		"redirect_uri":  {code.RedirectURI},
		"code_verifier": {testCodeVerifier},
		"client_secret": {clientSecret},
	}

	data := postToTokenEndpoint(t, httpClient, destURL, formData)

	assert.NotNil(t, data["refresh_token"])
	refreshToken := data["refresh_token"].(string)

	// Create a new resource and permission with randomized identifiers
	resourceIdentifier := "additional-resource-" + fake.LetterN(8)
	permissionIdentifier := "read-" + fake.LetterN(8)
	resource := createResourceWithID(t, resourceIdentifier)
	permission := createPermissionWithID(t, resource.ID, permissionIdentifier)

	// Assign the new permission to the user
	assignPermissionToUser(t, code.UserID, permission.ID)

	// Now, attempt to refresh the token with an additional scope
	newScope := fmt.Sprintf("%s:%s", resourceIdentifier, permissionIdentifier)
	formData = url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {code.Client.ClientIdentifier},
		"refresh_token": {refreshToken},
		"client_secret": {clientSecret},
		"scope":         {"openid profile email " + newScope},
	}

	data = postToTokenEndpoint(t, httpClient, destURL, formData)

	// Check that the request was denied due to the additional scope. invalid_scope since #425:
	// the request exceeds the grant, which RFC 6749 section 5.2 names invalid_scope for.
	assert.Equal(t, "invalid_scope", data["error"])
	assert.Contains(t, data["error_description"], fmt.Sprintf("Scope '%s' is not recognized. The original access token does not grant the '%s' permission.", newScope, newScope))

	// Now, try again with only the original scopes
	formData.Set("scope", "openid profile email")
	data = postToTokenEndpoint(t, httpClient, destURL, formData)

	// This time, the refresh should be successful
	assert.NotNil(t, data["access_token"])
	assert.NotNil(t, data["refresh_token"])
	assert.Equal(t, "Bearer", data["token_type"])
	assert.NotNil(t, data["expires_in"])

	assert.Equal(t, "openid profile email", data["scope"])
}

func TestToken_Refresh_ConsentRemoved(t *testing.T) {
	// Create a client with consent required

	clientSecret := fake.Password(32)
	clientSecretEncrypted, err := dataCipher.Encrypt(clientSecret)
	require.NoError(t, err)

	client := &record.Client{
		ClientIdentifier:         "test-client-" + fake.LetterN(8),
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		ConsentRequired:          true,
		DefaultACRLevel:          record.ACRLevel1,
		ClientSecretEncrypted:    clientSecretEncrypted,
	}
	err = database.CreateClient(context.Background(), nil, client)
	require.NoError(t, err)

	// Create a redirect URI for the client
	redirectURI := &record.RedirectURI{
		ClientID: client.ID,
		URI:      fake.URL(),
	}
	err = database.CreateRedirectURI(context.Background(), nil, redirectURI)
	require.NoError(t, err)

	// Create a user
	password := fake.Password(8)
	passwordHashed := hashTestPassword(t, password)
	user := &record.User{
		Subject:      fake.UUID(),
		Enabled:      true,
		Email:        fake.Email(),
		PasswordHash: passwordHashed,
	}
	err = database.CreateUser(context.Background(), nil, user)
	require.NoError(t, err)

	// Create a resource and permission, and assign it to the user
	resource := createResource(t)
	permission := createPermission(t, resource.ID)
	assignPermissionToUser(t, user.ID, permission.ID)

	// Set up the request scope
	requestScope := "openid profile email " + resource.ResourceIdentifier + ":" + permission.PermissionIdentifier

	// Start the authorization flow
	httpClient := createHTTPClient(t)
	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(redirectURI.URI) +
		"&response_type=code" +
		"&code_challenge_method=S256" +
		"&code_challenge=" + oauth.GeneratePKCECodeChallenge(testCodeVerifier) +
		"&scope=" + url.QueryEscape(requestScope) +
		"&state=" + fake.LetterN(8) +
		"&nonce=" + fake.LetterN(8)

	resp, err := httpClient.Get(destURL)
	require.NoError(t, err)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	// Follow redirects and authenticate
	redirectLocation := assertRedirect(t, resp, "/auth/level1")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/pwd")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	resp = authenticateWithPassword(t, httpClient, redirectLocation, resp, user.Email, password)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/level1completed")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/completed")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/consent")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	// Provide consent
	resp = postConsent(t, httpClient, redirectLocation, resp, []int{0, 1, 2, 3})
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/issue")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func() { _ = resp.Body.Close() }()

	// Get the authorization code
	codeVal, _ := getCodeAndStateFromURL(t, resp)

	// Exchange the code for tokens
	tokenURL := appConfig.AuthServer.BaseURL + "/auth/token"
	formData := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {codeVal},
		"redirect_uri":  {redirectURI.URI},
		"client_id":     {client.ClientIdentifier},
		"code_verifier": {testCodeVerifier},
		"client_secret": {clientSecret},
	}

	tokenResp := postToTokenEndpoint(t, httpClient, tokenURL, formData)

	assert.NotNil(t, tokenResp["refresh_token"])
	refreshToken := tokenResp["refresh_token"].(string)

	// Remove the consent
	consent, err := database.GetConsentByUserIDAndClientID(context.Background(), nil, user.ID, client.ID)
	require.NoError(t, err)
	assert.NotNil(t, consent)

	_, err = database.DeleteUserConsent(context.Background(), nil, consent.ID)
	require.NoError(t, err)

	// Attempt to use the refresh token
	formData = url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
		"client_id":     {client.ClientIdentifier},
		"client_secret": {clientSecret},
	}

	refreshResp := postToTokenEndpoint(t, httpClient, tokenURL, formData)

	// Assert that the request failed due to removed consent
	assert.Equal(t, "invalid_grant", refreshResp["error"])
	assert.Equal(t, "The user has either not given consent to this client or the previously granted consent has been revoked.", refreshResp["error_description"])
}

// TestToken_Refresh_MissingRowIsInvalidGrant pins that a validly signed, unexpired
// refresh token whose row is gone returns 400 invalid_grant, not 500 (#128).
//
// It used to return a plain error, which JSONError maps to server_error with a 500.
// RFC 6749 Section 5.2 classifies an invalid, expired or revoked refresh token as
// invalid_grant, and a client cannot act on a 500 the way it can act on invalid_grant:
// one says "retry later, the server is broken", the other says "reauthorize".
//
// The row is deleted DIRECTLY rather than by waiting for a sweep. That is deliberate and
// is a consequence of the retention change in the same stage: DeleteExpiredRefreshTokens
// no longer removes an unexpired row for any reason, so constructing the state is now the
// only way to reach it. In production it arrives through user deletion, a referential
// cascade or a database restore.
func TestToken_Refresh_MissingRowIsInvalidGrant(t *testing.T) {
	clientSecret := fake.Password(32)
	httpClient, code := createAuthCode(t, clientSecret, "openid profile email")

	refreshToken := exchangeAuthCode(t, httpClient, code.Client.ClientIdentifier, clientSecret,
		code.Code, code.RedirectURI, testCodeVerifier)

	row := refreshTokenRowByJTI(t, refreshToken)
	require.NoError(t, database.DeleteRefreshToken(context.Background(), nil, row.ID))

	gone, err := database.GetRefreshTokenByJTI(context.Background(), nil, refreshTokenJTI(t, refreshToken))
	require.NoError(t, err)
	require.Nil(t, gone, "the fixture must actually remove the row")

	status, body := replayRefreshToken(t, httpClient, code.Client.ClientIdentifier, clientSecret, refreshToken)
	assertRefusedAsInvalidGrant(t, status, body, "a signed refresh token with no row")

	// The message must not reveal that the row was missing: that would distinguish a
	// never-issued JTI from a revoked one.
	assert.NotContains(t, body["error_description"], "database")
}

// TestToken_Refresh_AMRPreservedAcrossOldAndNewGrants verifies #1109 decisions 1 and 4 end to end:
//   - a new multi-factor authorization fixes "pwd otp mfa" on the code while keeping "pwd otp" on
//     the browser session, reproduces ["pwd", "otp", "mfa"] in both ID and access tokens at
//     redemption and refresh, projects "pwd otp mfa" again on SSO reuse of that session, and keeps
//     the grant's AMR unchanged when the session is later lowered;
//   - pre-upgrade saved codes carrying "pwd otp" or "pwd recovery_code" keep their exact two-word
//     AMR list at redemption and on refresh without adding "mfa".
func TestToken_Refresh_AMRPreservedAcrossOldAndNewGrants(t *testing.T) {
	ctx := context.Background()
	parser := signingkeys.NewTokenParser(database)
	tokenURL := appConfig.AuthServer.BaseURL + "/auth/token/"

	decodeAMR := func(t *testing.T, rawToken string) []interface{} {
		t.Helper()
		tok, err := parser.DecodeAndValidateTokenString(ctx, rawToken, true)
		require.NoError(t, err)
		amr, ok := tok.Claims["amr"].([]interface{})
		require.True(t, ok, "expected amr array claim, got %T (%v)", tok.Claims["amr"], tok.Claims["amr"])
		return amr
	}

	t.Run("new OTP grant fixes mfa at issuance, omits mfa on session, projects on SSO, and ignores later session changes on refresh", func(t *testing.T) {
		clientSecret := fake.Password(32)
		clientSecretEncrypted, err := dataCipher.Encrypt(clientSecret)
		require.NoError(t, err)

		client := &record.Client{
			ClientIdentifier:         "amr-new-client-" + fake.LetterN(8),
			Enabled:                  true,
			AuthorizationCodeEnabled: true,
			ConsentRequired:          false,
			DefaultACRLevel:          record.ACRLevel2Mandatory,
			ClientSecretEncrypted:    clientSecretEncrypted,
		}
		require.NoError(t, database.CreateClient(ctx, nil, client))
		redirectURI := &record.RedirectURI{ClientID: client.ID, URI: fake.URL()}
		require.NoError(t, database.CreateRedirectURI(ctx, nil, redirectURI))

		password := fake.Password(12)
		email := fake.Email()
		otpSecret := newOTPSecretForTest(t, email)
		user := &record.User{
			Subject:            fake.UUID(),
			Enabled:            true,
			Email:              email,
			PasswordHash:       hashTestPassword(t, password),
			OTPSecretEncrypted: encryptOTPSecretForTest(t, otpSecret),
			OTPEnabled:         true,
		}
		require.NoError(t, database.CreateUser(ctx, nil, user))

		httpClient := createHTTPClient(t)
		codeChallenge := oauth.GeneratePKCECodeChallenge(testCodeVerifier)
		state := fake.LetterN(8)
		nonce := fake.LetterN(8)
		authURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
			"&redirect_uri=" + url.QueryEscape(redirectURI.URI) +
			"&response_type=code&code_challenge_method=S256&code_challenge=" + codeChallenge +
			"&scope=" + url.QueryEscape("openid profile") +
			"&state=" + state + "&nonce=" + nonce

		resp, err := httpClient.Get(authURL)
		require.NoError(t, err)
		loc := assertRedirect(t, resp, "/auth/level1")
		_ = resp.Body.Close()

		resp = loadPage(t, httpClient, loc)
		loc = assertRedirect(t, resp, "/auth/pwd")
		_ = resp.Body.Close()

		resp = loadPage(t, httpClient, loc)
		pwdResp := authenticateWithPassword(t, httpClient, loc, resp, user.Email, password)
		_ = resp.Body.Close()
		loc = assertRedirect(t, pwdResp, "/auth/level1completed")
		_ = pwdResp.Body.Close()

		resp = loadPage(t, httpClient, loc)
		loc = assertRedirect(t, resp, "/auth/level2")
		_ = resp.Body.Close()

		resp = loadPage(t, httpClient, loc)
		loc = assertRedirect(t, resp, "/auth/otp")
		_ = resp.Body.Close()

		resp = loadPage(t, httpClient, loc)
		otpResp := authenticateWithOTP(t, httpClient, loc, resp, otptest.Code(t, otpSecret, time.Now()))
		_ = resp.Body.Close()
		loc = assertRedirect(t, otpResp, "/auth/completed")
		_ = otpResp.Body.Close()

		resp = loadPage(t, httpClient, loc)
		loc = assertRedirect(t, resp, "/auth/issue")
		_ = resp.Body.Close()

		resp = loadPage(t, httpClient, loc)
		codeVal, returnedState := getCodeAndStateFromURL(t, resp)
		_ = resp.Body.Close()
		require.Equal(t, state, returnedState)

		storedCode := loadCodeFromDatabase(t, codeVal)
		assert.Equal(t, "pwd otp mfa", storedCode.AuthMethods)

		session, err := database.GetUserSessionBySessionIdentifier(ctx, nil, storedCode.SessionIdentifier)
		require.NoError(t, err)
		require.NotNil(t, session)
		assert.Equal(t, "pwd otp", session.AuthMethods, "session must keep proved methods without mfa")

		// Redeem the new code: both ID and access tokens carry ["pwd", "otp", "mfa"].
		redeemResp := postToTokenEndpoint(t, httpClient, tokenURL, url.Values{
			"grant_type":    {"authorization_code"},
			"client_id":     {client.ClientIdentifier},
			"client_secret": {clientSecret},
			"code":          {codeVal},
			"redirect_uri":  {redirectURI.URI},
			"code_verifier": {testCodeVerifier},
		})
		assert.Equal(t, []interface{}{"pwd", "otp", "mfa"}, decodeAMR(t, redeemResp["id_token"].(string)))
		assert.Equal(t, []interface{}{"pwd", "otp", "mfa"}, decodeAMR(t, redeemResp["access_token"].(string)))
		refreshToken := redeemResp["refresh_token"].(string)
		require.NotEmpty(t, refreshToken)

		// SSO reuse of the "pwd otp" session issues a new code carrying "pwd otp mfa" while
		// leaving the session itself at "pwd otp".
		ssoResp, err := httpClient.Get(authURL)
		require.NoError(t, err)
		ssoLoc := assertRedirect(t, ssoResp, "/auth/level1completed")
		_ = ssoResp.Body.Close()
		ssoResp = loadPage(t, httpClient, ssoLoc)
		ssoLoc = assertRedirect(t, ssoResp, "/auth/completed")
		_ = ssoResp.Body.Close()
		ssoResp = loadPage(t, httpClient, ssoLoc)
		ssoLoc = assertRedirect(t, ssoResp, "/auth/issue")
		_ = ssoResp.Body.Close()
		ssoResp = loadPage(t, httpClient, ssoLoc)
		ssoCodeVal, _ := getCodeAndStateFromURL(t, ssoResp)
		_ = ssoResp.Body.Close()

		ssoStoredCode := loadCodeFromDatabase(t, ssoCodeVal)
		assert.Equal(t, "pwd otp mfa", ssoStoredCode.AuthMethods)
		sessionAfterSSO, err := database.GetUserSessionBySessionIdentifier(ctx, nil, session.SessionIdentifier)
		require.NoError(t, err)
		require.NotNil(t, sessionAfterSSO)
		assert.Equal(t, "pwd otp", sessionAfterSSO.AuthMethods, "SSO reuse must not add mfa to the session")

		// Lower the live session to password-only after issuance; refreshing the earlier grant
		// must still reproduce ["pwd", "otp", "mfa"] and leave the lowered session untouched.
		sessionAfterSSO.AuthMethods = "pwd"
		sessionAfterSSO.ACRLevel = record.ACRLevel2Optional
		require.NoError(t, database.UpdateUserSession(ctx, nil, sessionAfterSSO))

		refreshed := postToTokenEndpoint(t, httpClient, tokenURL, url.Values{
			"grant_type":    {"refresh_token"},
			"client_id":     {client.ClientIdentifier},
			"client_secret": {clientSecret},
			"refresh_token": {refreshToken},
		})
		assert.Equal(t, []interface{}{"pwd", "otp", "mfa"}, decodeAMR(t, refreshed["id_token"].(string)))
		assert.Equal(t, []interface{}{"pwd", "otp", "mfa"}, decodeAMR(t, refreshed["access_token"].(string)))

		sessionAfterRefresh, err := database.GetUserSessionBySessionIdentifier(ctx, nil, session.SessionIdentifier)
		require.NoError(t, err)
		require.NotNil(t, sessionAfterRefresh)
		assert.Equal(t, "pwd", sessionAfterRefresh.AuthMethods, "refresh must not rewrite session auth_methods")
	})

	for _, tc := range []struct {
		name        string
		savedCode   string
		wantOrdered []interface{}
	}{
		{name: "pre-upgrade pwd otp", savedCode: "pwd otp", wantOrdered: []interface{}{"pwd", "otp"}},
		{name: "pre-upgrade pwd recovery_code", savedCode: "pwd recovery_code", wantOrdered: []interface{}{"pwd", "recovery_code"}},
	} {
		t.Run(tc.name+" stays two words at redemption and refresh", func(t *testing.T) {
			clientSecret := fake.Password(32)
			httpClient, code := createAuthCode(t, clientSecret, "openid profile")

			// Rewrite the persisted code row to the pre-upgrade two-word format before redemption.
			storedCode := loadCodeFromDatabase(t, code.Code)
			storedCode.ACRLevel = record.ACRLevel2Mandatory
			storedCode.AuthMethods = tc.savedCode
			require.NoError(t, database.UpdateCode(ctx, nil, storedCode))

			redeemResp := postToTokenEndpoint(t, httpClient, tokenURL, url.Values{
				"grant_type":    {"authorization_code"},
				"client_id":     {code.Client.ClientIdentifier},
				"client_secret": {clientSecret},
				"code":          {code.Code},
				"redirect_uri":  {code.RedirectURI},
				"code_verifier": {testCodeVerifier},
			})
			assert.Equal(t, tc.wantOrdered, decodeAMR(t, redeemResp["id_token"].(string)))
			assert.Equal(t, tc.wantOrdered, decodeAMR(t, redeemResp["access_token"].(string)))

			refreshToken := redeemResp["refresh_token"].(string)
			require.NotEmpty(t, refreshToken)

			refreshed := postToTokenEndpoint(t, httpClient, tokenURL, url.Values{
				"grant_type":    {"refresh_token"},
				"client_id":     {code.Client.ClientIdentifier},
				"client_secret": {clientSecret},
				"refresh_token": {refreshToken},
			})
			assert.Equal(t, tc.wantOrdered, decodeAMR(t, refreshed["id_token"].(string)))
			assert.Equal(t, tc.wantOrdered, decodeAMR(t, refreshed["access_token"].(string)))
		})
	}
}
