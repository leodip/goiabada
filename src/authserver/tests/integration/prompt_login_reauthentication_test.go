package integration

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/otp/otptest"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A ceremony that verifies the password itself is a new authentication, not an extension of the
// browser's session (#537). OIDC Core 1.0 section 3.1.2.3: with prompt=login the server "MUST
// reauthenticate the End-User even if the End-User is already authenticated", and section 2 has acr,
// amr and auth_time all describe "the authentication". So prompt=login:
//
//   - asks for every factor the requested level needs, whatever the session already gave;
//   - leaves the session holding that authentication's level, methods and time, which can be lower
//     than what the session held, so a later request at the higher level steps up again.
//
// Until #537 the session's code counted: prompt=login at level 3 over a level 3 session asked only
// for the password and issued acr level 3 beside amr ["pwd"], and the session kept level 3 with its
// methods cut to "pwd", so every later SSO token contradicted itself (#239 finding F4).
//
// Each test uses its own user, because a TOTP step can be spent once per user and only a step
// later than the last one is accepted: the first code is the previous step's, which the server's
// window still accepts, and the second the current step's.

// reauthFixture is a user with an authenticator, and a client at each end of the ACR range.
type reauthFixture struct {
	user          *record.User
	password      string
	otpSecret     string
	level3Client  *record.Client
	level3URI     *record.RedirectURI
	level1Client  *record.Client
	level1URI     *record.RedirectURI
	otpStepsTaken int
}

func newReauthFixture(t *testing.T) *reauthFixture {
	t.Helper()
	ctx := context.Background()
	fx := &reauthFixture{password: fake.Password(12)}

	newClient := func(level record.ACRLevel) (*record.Client, *record.RedirectURI) {
		client := &record.Client{
			ClientIdentifier:         "reauth-" + fake.LetterN(8),
			Enabled:                  true,
			AuthorizationCodeEnabled: true,
			DefaultACRLevel:          level,
		}
		require.NoError(t, database.CreateClient(ctx, nil, client))
		redirectURI := &record.RedirectURI{ClientID: client.ID, URI: fake.URL()}
		require.NoError(t, database.CreateRedirectURI(ctx, nil, redirectURI))
		return client, redirectURI
	}
	fx.level3Client, fx.level3URI = newClient(record.ACRLevel2Mandatory)
	fx.level1Client, fx.level1URI = newClient(record.ACRLevel1)

	email := fake.Email()
	fx.otpSecret = newOTPSecretForTest(t, email)
	passwordHashed := hashTestPassword(t, fx.password)
	fx.user = &record.User{
		Subject:            fake.UUID(),
		Enabled:            true,
		Email:              email,
		PasswordHash:       passwordHashed,
		OTPSecretEncrypted: encryptOTPSecretForTest(t, fx.otpSecret),
		OTPEnabled:         true,
	}
	require.NoError(t, database.CreateUser(ctx, nil, fx.user))
	return fx
}

// nextOTPCode is a code for a step later than any this user has spent: the previous step first, then
// the current one. The window accepts no later step, so no test asks for a third.
func (fx *reauthFixture) nextOTPCode(t *testing.T) string {
	t.Helper()
	require.Less(t, fx.otpStepsTaken, 2, "a third code would be outside the window")
	var code string
	if fx.otpStepsTaken == 0 {
		code = otptest.PreviousStepCode(t, fx.otpSecret)
	} else {
		code = otptest.Code(t, fx.otpSecret, time.Now())
	}
	fx.otpStepsTaken++
	return code
}

// signIn runs one authorization request in browser through to the code it issues, entering the
// password when the password page is shown and a code when the code page is shown, and answers the
// code as stored and the steps the user was asked for, in order ("pwd", "otp").
func (fx *reauthFixture) signIn(t *testing.T, browser *http.Client, client *record.Client,
	redirectURI *record.RedirectURI, prompt string) (*record.Code, []string) {
	t.Helper()

	authorizeURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(redirectURI.URI) +
		"&response_type=code&code_challenge_method=S256&code_challenge=" + oauth.GeneratePKCECodeChallenge(testCodeVerifier) +
		"&scope=" + url.QueryEscape("openid") + "&state=" + fake.LetterN(8) + "&nonce=" + fake.LetterN(8)
	if prompt != "" {
		authorizeURL += "&prompt=" + prompt
	}

	steps := []string{}
	resp := loadPage(t, browser, authorizeURL)
	for range 20 {
		_ = resp.Body.Close()
		require.Equal(t, ceremonyRedirectStatus(resp), resp.StatusCode, "steps so far: %v", steps)
		location := resp.Header.Get("Location")
		if strings.HasPrefix(location, redirectURI.URI) {
			parsed, err := url.Parse(location)
			require.NoError(t, err)
			require.Empty(t, parsed.Query().Get("error"), "the sign-in was refused: %s", location)
			issued := loadCodeFromDatabase(t, parsed.Query().Get("code"))
			issued.Code = parsed.Query().Get("code")
			return issued, steps
		}
		parsed, err := url.Parse(location)
		require.NoError(t, err)
		page := loadPage(t, browser, location)
		switch parsed.Path {
		case "/auth/pwd":
			steps = append(steps, "pwd")
			resp = authenticateWithPassword(t, browser, location, page, fx.user.Email, fx.password)
			_ = page.Body.Close()
		case "/auth/otp":
			steps = append(steps, "otp")
			resp = authenticateWithOTP(t, browser, location, page, fx.nextOTPCode(t))
			_ = page.Body.Close()
		default:
			resp = page
		}
	}
	t.Fatalf("the sign-in did not reach the client's redirect URI; steps so far: %v", steps)
	return nil, nil
}

// reauthSession loads the session a code was issued under, as stored.
func reauthSession(t *testing.T, code *record.Code) *record.UserSession {
	t.Helper()
	session, err := database.GetUserSessionBySessionIdentifier(context.Background(), nil, code.SessionIdentifier)
	require.NoError(t, err)
	require.NotNil(t, session, "the code names a session that does not exist")
	return session
}

// prompt=login at level 3 over the user's own level 3 session asks for the code again, and the code
// it issues says pwd and otp at a fresh auth_time, all of it about this sign-in.
func TestPromptLogin_AtLevel3OverALevel3SessionAsksForTheCodeAgain(t *testing.T) {
	fx := newReauthFixture(t)
	browser := createHTTPClient(t)

	first, steps := fx.signIn(t, browser, fx.level3Client, fx.level3URI, "")
	require.Equal(t, []string{"pwd", "otp"}, steps)
	require.Equal(t, record.ACRLevel2Mandatory, first.ACRLevel)

	second, steps := fx.signIn(t, browser, fx.level3Client, fx.level3URI, "login")

	assert.Equal(t, []string{"pwd", "otp"}, steps,
		"prompt=login is a new authentication: the session's earlier code does not count (#537)")
	assert.Equal(t, record.ACRLevel2Mandatory, second.ACRLevel)
	assert.Equal(t, "pwd otp mfa", second.AuthMethods)
	assert.False(t, second.AuthenticatedAt.Before(first.AuthenticatedAt), "auth_time is this sign-in's")

	assert.Equal(t, first.SessionIdentifier, second.SessionIdentifier,
		"the session is kept, so other clients' session-bound grants are not cut off")
	session := reauthSession(t, second)
	assert.Equal(t, record.ACRLevel2Mandatory, session.ACRLevel)
	assert.Equal(t, "pwd otp", session.AuthMethods)
	assert.True(t, session.AuthTime.Equal(second.AuthenticatedAt), "the session's auth time is this sign-in's")
}

// prompt=login at a level 1 client over a level 3 session asks for the password alone, which is all
// level 1 needs, and the session then holds that authentication: level 1, "pwd". The next request at
// level 3 is a step-up and asks for the code. Keeping level 3 beside "pwd" was #239 F4's
// contradiction, and merging the methods back to "pwd otp" beside the fresh auth time would claim a
// code nobody entered at that time (PR #238 decision 9).
func TestPromptLogin_AtALowerLevelReplacesTheSessionsAuthentication(t *testing.T) {
	fx := newReauthFixture(t)
	browser := createHTTPClient(t)

	first, steps := fx.signIn(t, browser, fx.level3Client, fx.level3URI, "")
	require.Equal(t, []string{"pwd", "otp"}, steps)

	lower, steps := fx.signIn(t, browser, fx.level1Client, fx.level1URI, "login")

	assert.Equal(t, []string{"pwd"}, steps)
	assert.Equal(t, record.ACRLevel1, lower.ACRLevel, "acr is the level this authentication reached")
	assert.Equal(t, "pwd", lower.AuthMethods)
	assert.Equal(t, first.SessionIdentifier, lower.SessionIdentifier)
	session := reauthSession(t, lower)
	assert.Equal(t, record.ACRLevel1, session.ACRLevel)
	assert.Equal(t, "pwd", session.AuthMethods)
	assert.True(t, session.AuthTime.Equal(lower.AuthenticatedAt))

	stepUp, steps := fx.signIn(t, browser, fx.level3Client, fx.level3URI, "")

	assert.Equal(t, []string{"otp"}, steps, "SSO keeps the password, and level 3 steps up for the code")
	assert.Equal(t, record.ACRLevel2Mandatory, stepUp.ACRLevel)
	assert.Equal(t, "pwd otp mfa", stepUp.AuthMethods)
	session = reauthSession(t, stepUp)
	assert.Equal(t, record.ACRLevel2Mandatory, session.ACRLevel)
	assert.Equal(t, "pwd otp", session.AuthMethods)
}

// SSO, with no prompt, never lowers a session: a level 1 client reusing a level 3 session asks for
// nothing, gets the session's level and methods, and leaves the session as it was. This is the path
// that kept its behaviour through #537, held here beside the one that changed.
func TestSSO_AtALowerLevelLeavesTheSessionAsItWas(t *testing.T) {
	fx := newReauthFixture(t)
	browser := createHTTPClient(t)

	first, steps := fx.signIn(t, browser, fx.level3Client, fx.level3URI, "")
	require.Equal(t, []string{"pwd", "otp"}, steps)

	sso, steps := fx.signIn(t, browser, fx.level1Client, fx.level1URI, "")

	assert.Empty(t, steps)
	assert.Equal(t, record.ACRLevel2Mandatory, sso.ACRLevel, "acr is the session's, which is higher than the target")
	assert.Equal(t, "pwd otp mfa", sso.AuthMethods)
	assert.True(t, sso.AuthenticatedAt.Equal(first.AuthenticatedAt), "auth_time is the sign-in that earned the session")
	session := reauthSession(t, sso)
	assert.Equal(t, record.ACRLevel2Mandatory, session.ACRLevel)
	assert.Equal(t, "pwd otp", session.AuthMethods)
}

// Simulate a session made before a level-1 method was retired. Only password
// ships at level 1, so a live client cannot turn it off without a replacement.
func TestSSO_ObsoleteFirstMethodRequiresFreshAuthentication(t *testing.T) {
	fx := newReauthFixture(t)
	browser := createHTTPClient(t)
	first, _ := fx.signIn(t, browser, fx.level3Client, fx.level3URI, "")
	session := reauthSession(t, first)
	session.AuthMethods = "retired otp"
	ctx := context.Background()
	require.NoError(t, database.UpdateUserSession(ctx, nil, session))

	secret := fake.Password(32)
	encrypted, err := dataCipher.Encrypt(secret)
	require.NoError(t, err)
	fx.level1Client.ClientSecretEncrypted = encrypted
	require.NoError(t, database.UpdateClient(ctx, nil, fx.level1Client))
	second, steps := fx.signIn(t, browser, fx.level1Client, fx.level1URI, "")
	require.Equal(t, []string{"pwd"}, steps)
	assert.Equal(t, first.SessionIdentifier, second.SessionIdentifier)
	assert.Equal(t, "pwd", reauthSession(t, second).AuthMethods)
	tokens := postToTokenEndpoint(t, browser, appConfig.AuthServer.BaseURL+"/auth/token", url.Values{
		"grant_type": {"authorization_code"}, "client_id": {fx.level1Client.ClientIdentifier},
		"client_secret": {secret}, "code": {second.Code}, "redirect_uri": {fx.level1URI.URI}, "code_verifier": {testCodeVerifier},
	})
	require.NotEmpty(t, tokens["id_token"])
	claims := decodeJWTPayload(t, tokens["id_token"].(string))
	assert.Equal(t, []any{"pwd"}, claims["amr"])
	assert.Equal(t, string(record.ACRLevel1), claims["acr"])
}

// Until there are two selectable second methods, a retired method on a
// historical session exercises the same filtering through the HTTP endpoints.
func TestSSO_ObsoleteSecondMethodOnlyLendsFirstProof(t *testing.T) {
	fx := newReauthFixture(t)
	browser := createHTTPClient(t)
	first, _ := fx.signIn(t, browser, fx.level3Client, fx.level3URI, "")
	session := reauthSession(t, first)
	session.AuthMethods = "pwd retired"
	session.Level1AuthTime = session.AuthTime.Add(-10 * time.Minute)
	require.NoError(t, database.UpdateUserSession(context.Background(), nil, session))

	for _, prompt := range []string{"", "none"} {
		grant, steps := fx.signIn(t, browser, fx.level1Client, fx.level1URI, prompt)
		require.Empty(t, steps)
		assert.Equal(t, record.ACRLevel1, grant.ACRLevel)
		assert.Equal(t, "pwd", grant.AuthMethods)
		assert.Equal(t, session.Level1AuthTime.Unix(), grant.AuthenticatedAt.Unix())
		stored := reauthSession(t, grant)
		assert.Equal(t, session.AuthMethods, stored.AuthMethods)
		assert.Equal(t, session.ACRLevel, stored.ACRLevel)
		assert.Equal(t, session.AuthTime.Unix(), stored.AuthTime.Unix())
	}

	// Only the excluded method was used in the last minute.
	assertReauthMaxAgeExpired(t, browser, fx.level1Client, fx.level1URI)

	// A mandatory request adds an accepted proof without removing the historical one.
	stepped, steps := fx.signIn(t, browser, fx.level3Client, fx.level3URI, "")
	require.Equal(t, []string{"otp"}, steps)
	assert.Equal(t, "pwd otp mfa", stepped.AuthMethods)
	assert.Equal(t, record.ACRLevel2Mandatory, stepped.ACRLevel)
	updated := reauthSession(t, stepped)
	assert.Equal(t, "pwd retired otp", updated.AuthMethods)
	require.True(t, updated.AuthTime.After(updated.Level1AuthTime))
	assert.Equal(t, updated.AuthTime.Unix(), stepped.AuthenticatedAt.Unix(), "fresh OTP carries its own proof time")

	// On later reuse, filtering removes one method even though the last listed
	// proof is accepted. Both forms of SSO keep the strength but use the older time.
	for _, prompt := range []string{"", "none"} {
		reused, prompts := fx.signIn(t, browser, fx.level3Client, fx.level3URI, prompt)
		require.Empty(t, prompts)
		assert.Equal(t, record.ACRLevel2Mandatory, reused.ACRLevel)
		assert.Equal(t, "pwd otp mfa", reused.AuthMethods)
		assert.Equal(t, updated.Level1AuthTime.Unix(), reused.AuthenticatedAt.Unix())
		stored := reauthSession(t, reused)
		assert.Equal(t, updated.AuthTime.Unix(), stored.AuthTime.Unix())
		assert.Equal(t, updated.AuthMethods, stored.AuthMethods)
	}
	assertReauthMaxAgeExpired(t, browser, fx.level3Client, fx.level3URI)
}

func assertReauthMaxAgeExpired(t *testing.T, browser *http.Client, client *record.Client, uri *record.RedirectURI) {
	t.Helper()
	params := url.Values{
		"client_id": {client.ClientIdentifier}, "redirect_uri": {uri.URI},
		"response_type": {"code"}, "scope": {"openid"}, "state": {fake.LetterN(8)}, "nonce": {fake.LetterN(8)},
		"code_challenge_method": {"S256"}, "code_challenge": {oauth.GeneratePKCECodeChallenge(testCodeVerifier)},
		"max_age": {"60"},
	}
	for _, silent := range []bool{true, false} {
		if silent {
			params.Set("prompt", "none")
		} else {
			params.Del("prompt")
		}
		resp := loadPage(t, browser, appConfig.AuthServer.BaseURL+"/auth/authorize/?"+params.Encode())
		require.NoError(t, resp.Body.Close())
		redirect, err := resp.Location()
		require.NoError(t, err)
		if silent {
			assert.Equal(t, "login_required", redirect.Query().Get("error"))
		} else {
			assert.Equal(t, "/auth/level1", redirect.Path)
		}
	}
}
