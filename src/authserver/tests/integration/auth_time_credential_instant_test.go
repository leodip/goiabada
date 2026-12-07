package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// browserPause is how long the ceremony sits after the password is accepted and before the
// redirect chain that completes it. It is the whole instrument of this file: the credential's
// instant and the completion's instant are the same number until something separates them, so
// without a pause a token carrying either one passes.
//
// Two seconds rather than something longer because auth_time is emitted as Unix seconds and the
// assertions compare on that grid: one second of truncation has to be small against the gap. It
// is also two seconds added to the integration tier, so it buys the separation and no more.
const browserPause = 2 * time.Second

// pausedCeremony is what one such ceremony observed: the claim, and the two windows it has to be
// told apart from.
type pausedCeremony struct {
	authTime  time.Time
	sid       string
	pwdBefore time.Time // just before the password POST
	pwdAfter  time.Time // just after it returned
	resumedAt time.Time // after the pause, when the browser went on to /auth/level1completed
}

// TestAuthTime_IsTheInstantTheCredentialWasAccepted drives the whole stack, both session arms,
// and asserts the ID token's auth_time names the moment the password was accepted rather than
// the moment the ceremony finished.
//
// OIDC Core 1.0 section 3.1.2.1 defines max_age as "the allowable elapsed time in seconds since
// the last time the End-User was actively authenticated by the OP", and section 2 defines
// auth_time as the "Time when the End-User authentication occurred". A relying party that wants
// a guaranteed-fresh sign-in before something sensitive sends max_age and then reads auth_time
// out of the token to check it got one.
//
// The two instants are milliseconds apart until a browser pauses, and the browser owns that gap:
// /auth/pwd accepts the credential, then the browser is redirected onward to /auth/completed,
// which is where the session row is written. A tab left sitting after the password was accepted
// and resumed later used to produce a token saying the user had actively authenticated just now,
// so a relying party asking for a fresh sign-in was told it got one, about whoever was holding
// that browser when it resumed (#252 decision 8).
//
// Unit coverage for the two writes is in handler_auth_completed_test.go and
// usersession_manager_start_test.go. This test exists because those mock the layer below them:
// only a real ceremony shows the value surviving the AuthContext, the code row and the token
// issuer to reach the claim a relying party actually reads.
func TestAuthTime_IsTheInstantTheCredentialWasAccepted(t *testing.T) {
	waitInParallel(t)
	client, clientSecret, redirectURI, user, password := newAuthTimeFixture(t)

	// One client for both ceremonies, so the second arrives carrying the first's cookie, which
	// is what makes it the reuse arm.
	httpClient := createHTTPClient(t)

	// The create arm: nothing in the jar yet, so /auth/completed mints a session and
	// StartNewUserSession stamps AuthTime.
	created := runPausedCeremony(t, httpClient, client.ClientIdentifier, clientSecret,
		redirectURI.URI, user.Email, password, "")
	assertAuthTimeIsTheCredentialInstant(t, created, "create arm")

	// The reuse arm: the same browser, prompt=login, so the ceremony re-authenticates against
	// the session it already holds and /auth/completed refreshes that row's AuthTime instead.
	reused := runPausedCeremony(t, httpClient, client.ClientIdentifier, clientSecret,
		redirectURI.URI, user.Email, password, "&prompt=login")
	assertAuthTimeIsTheCredentialInstant(t, reused, "reuse arm")

	// sid is the user session's identifier, and a bump leaves it alone where a fresh session
	// mints a new one. Equal here is what says the second ceremony really took the reuse arm
	// rather than quietly exercising the create arm twice.
	assert.NotEmpty(t, created.sid, "the ID token must carry sid for this comparison to mean anything")
	assert.Equal(t, created.sid, reused.sid,
		"prompt=login in the same browser must reuse the session, so that the second ceremony "+
			"exercises the bump arm of /auth/completed and not the create arm again")

	// And the refresh really moved: the two ceremonies are at least a pause apart, so a reuse
	// arm that failed to write at all would show up here as an unchanged claim.
	assert.True(t, reused.authTime.After(created.authTime),
		"re-authenticating must move auth_time forward (first=%v, second=%v)",
		created.authTime, reused.authTime)
}

// assertAuthTimeIsTheCredentialInstant holds the claim to the window the password was accepted
// in, and away from the window the ceremony completed in.
func assertAuthTimeIsTheCredentialInstant(t *testing.T, c pausedCeremony, arm string) {
	t.Helper()

	// auth_time is emitted as Unix seconds, so every comparison is on that grid: truncation
	// only ever moves a value down, which keeps both bounds below honest.
	assert.GreaterOrEqual(t, c.authTime.Unix(), c.pwdBefore.Unix(),
		"%s: auth_time %v must not predate the password submission at %v", arm, c.authTime, c.pwdBefore)
	assert.LessOrEqual(t, c.authTime.Unix(), c.pwdAfter.Unix(),
		"%s: auth_time %v must be the instant the password was accepted, and the POST had "+
			"returned by %v", arm, c.authTime, c.pwdAfter)

	// The one that fails if the handler reads its own clock: the ceremony did not resume until
	// resumedAt, so a completion-time stamp lands at or after it.
	assert.Less(t, c.authTime.Unix(), c.resumedAt.Unix(),
		"%s: auth_time %v names the completion of the ceremony rather than the credential; the "+
			"browser only resumed at %v, so a relying party sending max_age would be told this "+
			"sign-in was %v fresher than it is",
		arm, c.authTime, c.resumedAt, c.resumedAt.Sub(c.authTime))
}

// runPausedCeremony drives one authorization code ceremony to a token, pausing browserPause
// between the password being accepted and the redirect chain that completes it.
func runPausedCeremony(t *testing.T, httpClient *http.Client, clientIdentifier string,
	clientSecret string, redirectURI string, email string, password string,
	prompt string) pausedCeremony {
	t.Helper()
	return runCeremonyWithPause(t, httpClient, clientIdentifier, clientSecret, redirectURI,
		email, password, prompt, browserPause)
}

// runCeremonyWithPause drives one authorization code ceremony to a token, optionally pausing
// between the password being accepted and the redirect chain that completes it. prompt is appended
// to the authorization request verbatim, so "" is a plain sign-in and "&prompt=login" forces one.
func runCeremonyWithPause(t *testing.T, httpClient *http.Client, clientIdentifier string,
	clientSecret string, redirectURI string, email string, password string,
	prompt string, pause time.Duration) pausedCeremony {

	t.Helper()

	codeVerifier := testCodeVerifier + "-" + fake.LetterN(16)
	codeChallenge := oauth.GeneratePKCECodeChallenge(codeVerifier)

	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + clientIdentifier +
		"&redirect_uri=" + url.QueryEscape(redirectURI) +
		"&response_type=code" +
		"&code_challenge_method=S256" +
		"&code_challenge=" + codeChallenge +
		"&scope=" + url.QueryEscape("openid profile") +
		"&state=" + fake.LetterN(8) +
		"&nonce=" + fake.LetterN(8) +
		prompt

	resp, err := httpClient.Get(destURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation := assertRedirect(t, resp, "/auth/level1")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/pwd")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	// The credential's window. Bracketing the POST rather than reading the clock once is what
	// makes the assertions exact without depending on how long the hash took.
	pwdBefore := time.Now().UTC()
	resp = authenticateWithPassword(t, httpClient, redirectLocation, resp, email, password)
	pwdAfter := time.Now().UTC()
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/level1completed")

	// When pause > 0, the browser pauses here, holding a redirect it has not followed. Everything
	// after this point runs at least pause after the password was accepted.
	if pause > 0 {
		time.Sleep(pause)
	}
	resumedAt := time.Now().UTC()

	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/completed")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/issue")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func() { _ = resp.Body.Close() }()

	code, _ := getCodeAndStateFromURL(t, resp)

	data := postToTokenEndpoint(t, httpClient, appConfig.AuthServer.BaseURL+"/auth/token",
		url.Values{
			"grant_type":    {"authorization_code"},
			"client_id":     {clientIdentifier},
			"client_secret": {clientSecret},
			"code":          {code},
			"redirect_uri":  {redirectURI},
			"code_verifier": {codeVerifier},
		})

	idToken, ok := data["id_token"].(string)
	if !ok {
		t.Fatalf("the token response carried no id_token: %v", data)
	}
	claims := decodeJWTPayload(t, idToken)

	authTime, ok := claims["auth_time"].(float64)
	if !ok {
		t.Fatalf("the ID token carried no auth_time claim: %v", claims)
	}
	sid, _ := claims["sid"].(string)

	return pausedCeremony{
		authTime:  time.Unix(int64(authTime), 0).UTC(),
		sid:       sid,
		pwdBefore: pwdBefore,
		pwdAfter:  pwdAfter,
		resumedAt: resumedAt,
	}
}

// newAuthTimeFixture creates a confidential client with one registered redirect URI, and a user
// able to complete a level 1 ceremony for it, returning the secrets a ceremony needs.
func newAuthTimeFixture(t *testing.T) (*record.Client, string, *record.RedirectURI, *record.User, string) {
	t.Helper()

	clientSecret := fake.Password(32)
	clientSecretEncrypted, err := dataCipher.Encrypt(clientSecret)
	if err != nil {
		t.Fatal(err)
	}

	client := &record.Client{
		ClientIdentifier:                        "test-client-" + fake.LetterN(8),
		ClientSecretEncrypted:                   clientSecretEncrypted,
		Enabled:                                 true,
		AuthorizationCodeEnabled:                true,
		ConsentRequired:                         false,
		DefaultACRLevel:                         record.ACRLevel1,
		TokenExpirationInSeconds:                300,
		RefreshTokenOfflineIdleTimeoutInSeconds: 3600,
		RefreshTokenOfflineMaxLifetimeInSeconds: 86400,
	}
	if createClientErr := database.CreateClient(context.Background(), nil, client); createClientErr != nil {
		t.Fatal(createClientErr)
	}

	redirectURI := &record.RedirectURI{
		ClientID: client.ID,
		URI:      "https://example.com/callback",
	}
	if createRedirectURIErr := database.CreateRedirectURI(context.Background(), nil, redirectURI); createRedirectURIErr != nil {
		t.Fatal(createRedirectURIErr)
	}

	password := fake.Password(8)
	passwordHashed := hashTestPassword(t, password)

	user := &record.User{
		Subject:      fake.UUID(),
		Enabled:      true,
		Email:        fake.Email(),
		PasswordHash: passwordHashed,
	}
	if err := database.CreateUser(context.Background(), nil, user); err != nil {
		t.Fatal(err)
	}

	return client, clientSecret, redirectURI, user, password
}

// TestAuthTime_MaxAgeIsMeasuredFromTheLastSignIn drives #243 defect 1 through the real stack.
// OIDC Core 1.0 section 3.1.2.1 measures max_age from "the last time the End-User was actively
// authenticated by the OP", which is the session's AuthTime and the auth_time claim, not when the
// session started. The row is aged in the database, because the difference only shows once a
// session has outlived its user's last sign-in: started ten minutes inside the maximum lifetime,
// well over the hour max_age allows, and signed in to again five minutes ago, inside the idle
// timeout. The test sets the two lifetimes it depends on, the seeded ones.
func TestAuthTime_MaxAgeIsMeasuredFromTheLastSignIn(t *testing.T) {
	settings := changeSettings(t, func(settings *record.Settings) {
		settings.UserSessionIdleTimeoutInSeconds = 7200
		settings.UserSessionMaxLifetimeInSeconds = 86400
	})
	client, clientSecret, redirectURI, user, password := newAuthTimeFixture(t)
	httpClient := createHTTPClient(t)

	longAgo := time.Duration(settings.UserSessionMaxLifetimeInSeconds)*time.Second - 10*time.Minute

	// The session row's timestamps are aged directly in the database below, so the initial
	// sign-in needs no pause between password acceptance and completion.
	signedIn := runCeremonyWithPause(t, httpClient, client.ClientIdentifier, clientSecret,
		redirectURI.URI, user.Email, password, "", 0)
	if signedIn.sid == "" {
		t.Fatal("the ID token carried no sid, so the session row cannot be found")
	}

	// ageSession rewrites the row's two instants, relative to now, and returns the AuthTime written.
	ageSession := func(startedAgo, authenticatedAgo time.Duration) time.Time {
		t.Helper()
		session, err := database.GetUserSessionBySessionIdentifier(context.Background(), nil, signedIn.sid)
		if err != nil || session == nil {
			t.Fatalf("unable to load the session row: %v", err)
		}
		now := time.Now().UTC()
		session.Started = now.Add(-startedAgo)
		session.AuthTime = now.Add(-authenticatedAgo).Truncate(time.Second)
		session.LastAccessed = now.Add(-time.Minute)
		if err := database.UpdateUserSession(context.Background(), nil, session); err != nil {
			t.Fatal(err)
		}
		return session.AuthTime
	}

	// silentAuthorize asks for a code with prompt=none and max_age=3600, and returns the
	// /auth/authorize response and the verifier its challenge was made from.
	silentAuthorize := func() (*http.Response, string) {
		t.Helper()
		codeVerifier := testCodeVerifier + "-" + fake.LetterN(16)
		destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
			"&redirect_uri=" + url.QueryEscape(redirectURI.URI) +
			"&response_type=code" +
			"&code_challenge_method=S256" +
			"&code_challenge=" + oauth.GeneratePKCECodeChallenge(codeVerifier) +
			"&scope=" + url.QueryEscape("openid profile") +
			"&state=" + fake.LetterN(8) +
			"&nonce=" + fake.LetterN(8) +
			"&prompt=none&max_age=3600"
		resp, err := httpClient.Get(destURL)
		if err != nil {
			t.Fatal(err)
		}
		return resp, codeVerifier
	}

	t.Run("a long-lived session signed in to minutes ago satisfies max_age=3600", func(t *testing.T) {
		authTime := ageSession(longAgo, 5*time.Minute)

		resp, codeVerifier := silentAuthorize()
		defer func(r *http.Response) { _ = r.Body.Close() }(resp)
		redirectLocation := assertRedirect(t, resp, "/auth/issue")
		resp = loadPage(t, httpClient, redirectLocation)
		defer func() { _ = resp.Body.Close() }()
		code, _ := getCodeAndStateFromURL(t, resp)
		if code == "" {
			t.Fatalf("no code was issued; Location %q", resp.Header.Get("Location"))
		}

		data := postToTokenEndpoint(t, httpClient, appConfig.AuthServer.BaseURL+"/auth/token",
			url.Values{
				"grant_type":    {"authorization_code"},
				"client_id":     {client.ClientIdentifier},
				"client_secret": {clientSecret},
				"code":          {code},
				"redirect_uri":  {redirectURI.URI},
				"code_verifier": {codeVerifier},
			})
		idToken, ok := data["id_token"].(string)
		if !ok {
			t.Fatalf("the token response carried no id_token: %v", data)
		}
		claims := decodeJWTPayload(t, idToken)

		assert.Equal(t, signedIn.sid, claims["sid"], "the session was reused, not replaced")
		claimedAuthTime, ok := claims["auth_time"].(float64)
		if !ok {
			t.Fatalf("the ID token carried no auth_time claim: %v", claims)
		}
		assert.Equal(t, authTime.Unix(), int64(claimedAuthTime),
			"auth_time must be the instant max_age was measured from")
	})

	t.Run("a session signed in to two hours ago fails max_age=3600 however recently it started", func(t *testing.T) {
		ageSession(10*time.Minute, 2*time.Hour)

		resp, _ := silentAuthorize()
		defer func() { _ = resp.Body.Close() }()

		assert.Equal(t, http.StatusFound, resp.StatusCode)
		errorCode, errorDescription, _ := getErrorFromURL(t, resp)
		assert.Equal(t, "login_required", errorCode)
		assert.Equal(t, "Session age exceeds max_age", errorDescription)
	})
}

// TestReLogin_EndsTheSessionItReplaces drives #243 defect 3 through the real stack: a max_age
// sign-in on a browser whose own session is too old for it replaces that session, and the
// replacement ends the old one wherever it was last seen from, with nothing revoked.
//
// The old session is moved to another address, its device identifier cleared and its AuthTime two
// hours back, in the database, because the sign-in comes from the same browser, holding the same
// device cookie: left alone, the same-device sweep would remove the old row on its own and prove
// nothing about the replacement. Before the fix the moved row survived the sign-in, still listed and still refreshed
// by its session-bound token, with no browser able to reach it.
//
// What the replacement must not do is revoke: the offline grant issued through the old session
// keeps refreshing, as it does when that session expires, while the session-bound refresh token
// stops with the session it was bound to (#133's same-user policy, #243).
func TestReLogin_EndsTheSessionItReplaces(t *testing.T) {
	grant := createOfflineGrant(t)
	_, sessionBoundRefreshToken := sessionBoundGrantOnSameSession(t, grant)

	oldSession, err := database.GetUserSessionBySessionIdentifier(context.Background(), nil, grant.sessionIdentifier)
	require.NoError(t, err)
	require.NotNil(t, oldSession)
	oldSession.IPAddress = "203.0.113.77"
	oldSession.DeviceID = ""
	oldSession.AuthTime = time.Now().UTC().Add(-2 * time.Hour)
	require.NoError(t, database.UpdateUserSession(context.Background(), nil, oldSession))

	// The same browser signs in again under max_age=3600. The session its cookie names was
	// authenticated two hours ago, so the request goes to the password page rather than reusing it.
	const codeVerifier = testCodeVerifier + "-re-login"
	scope := "openid " + builtin.AuthServerResourceIdentifier + ":" + builtin.ManageAccountPermissionIdentifier
	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + grant.client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(grant.redirectURI) +
		"&response_type=code&code_challenge_method=S256" +
		"&code_challenge=" + oauth.GeneratePKCECodeChallenge(codeVerifier) +
		"&scope=" + url.QueryEscape(scope) +
		"&state=" + fake.LetterN(8) + "&nonce=" + fake.LetterN(8) +
		"&max_age=3600"
	code := signInWithPassword(t, grant.httpClient, destURL, grant.user.Email, grant.password, false, "")
	require.NotEmpty(t, code, "the sign-in must reach the client with a code")

	exchanged := grant.exchange(t, code, codeVerifier)
	accessToken, ok := exchanged["access_token"].(string)
	require.True(t, ok, "expected an access token: %v", exchanged)
	newSid := extractSidClaim(t, accessToken)
	require.NotEmpty(t, newSid)
	require.NotEqual(t, grant.sessionIdentifier, newSid, "the sign-in must have created a new session")

	t.Run("the account session list holds only the new session", func(t *testing.T) {
		resp := makeAPIRequest(t, "GET", appConfig.AuthServer.BaseURL+"/api/v1/account/sessions", accessToken, nil)
		defer func() { _ = resp.Body.Close() }()
		require.Equal(t, http.StatusOK, resp.StatusCode)

		var out api.GetUserSessionsResponse
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))
		identifiers := []string{}
		for _, s := range out.Sessions {
			identifiers = append(identifiers, s.SessionIdentifier)
		}
		assert.Equal(t, []string{newSid}, identifiers,
			"the replaced session, last seen from another address, must be gone")
	})

	t.Run("the offline grant from the replaced session still refreshes", func(t *testing.T) {
		refreshed := grant.refresh(t)
		assert.NotEmpty(t, refreshed["access_token"], "a re-login revokes nothing: %v", refreshed)
	})

	t.Run("the refresh token bound to the replaced session stops", func(t *testing.T) {
		refused := postToTokenEndpoint(t, createHTTPClient(t), appConfig.AuthServer.BaseURL+"/auth/token/", url.Values{
			"grant_type":    {"refresh_token"},
			"client_id":     {grant.client.ClientIdentifier},
			"client_secret": {grant.clientSecret},
			"refresh_token": {sessionBoundRefreshToken},
		})
		assert.Equal(t, "invalid_grant", refused["error"],
			"the session it was bound to is gone, as it would be on expiry: %v", refused)
		assert.Empty(t, refused["access_token"])
	})
}
