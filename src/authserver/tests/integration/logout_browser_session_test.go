package integration

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/sessionkeys"
	"github.com/leodip/goiabada/core/hashutil"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// logoutHintSession is a signed-in browser session with a confidential client's session-bound
// id_token carrying sid and a registered sign-out redirect URI, built in one openid ceremony
// without the offline_access consent screen or second SSO round-trip createOfflineGrant pays.
type logoutHintSession struct {
	httpClient         *http.Client
	client             *record.Client
	clientSecret       string
	signOutRedirectURI string
	idToken            string
	sessionIdentifier  string
}

func createLogoutHintSession(t *testing.T) *logoutHintSession {
	t.Helper()
	ctx := context.Background()

	clientSecret := fake.Password(32)
	clientSecretEncrypted, err := dataCipher.Encrypt(clientSecret)
	require.NoError(t, err)

	client := &record.Client{
		ClientIdentifier:         "logout-hint-" + fake.LetterN(8),
		ClientSecretEncrypted:    clientSecretEncrypted,
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		ConsentRequired:          false,
		DefaultACRLevel:          record.ACRLevel1,
	}
	require.NoError(t, database.CreateClient(ctx, nil, client))
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })

	redirectURI := &record.RedirectURI{ClientID: client.ID, URI: "https://example.com/callback"}
	require.NoError(t, database.CreateRedirectURI(ctx, nil, redirectURI))
	signOutRedirectURI := &record.PostLogoutRedirectURI{ClientID: client.ID, URI: "https://example.com/signed-out"}
	require.NoError(t, database.CreatePostLogoutRedirectURI(ctx, nil, signOutRedirectURI))

	password := fake.Password(12)
	user := &record.User{
		Subject:      fake.UUID(),
		Enabled:      true,
		Email:        strings.ToLower(fake.LetterN(12)) + "@example.com",
		PasswordHash: hashTestPassword(t, password),
	}
	require.NoError(t, database.CreateUser(ctx, nil, user))
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, user.ID) })

	httpClient := createHTTPClient(t)
	codeVerifier := testCodeVerifier
	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(redirectURI.URI) +
		"&response_type=code" +
		"&code_challenge_method=S256" +
		"&code_challenge=" + oauth.GeneratePKCECodeChallenge(codeVerifier) +
		"&scope=openid" +
		"&state=" + fake.LetterN(8) +
		"&nonce=" + fake.LetterN(8)

	code := signInWithPassword(t, httpClient, destURL, user.Email, password, false, "")
	require.NotEmpty(t, code)

	tokens := postToTokenEndpoint(t, httpClient, appConfig.AuthServer.BaseURL+"/auth/token/", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {client.ClientIdentifier},
		"client_secret": {clientSecret},
		"code":          {code},
		"redirect_uri":  {redirectURI.URI},
		"code_verifier": {codeVerifier},
	})
	idToken, ok := tokens["id_token"].(string)
	require.True(t, ok, "expected an id_token to use as the logout hint: %v", tokens)
	sessionID := claimString(t, idToken, "sid")
	require.NotEmpty(t, sessionID)

	return &logoutHintSession{
		httpClient:         httpClient,
		client:             client,
		clientSecret:       clientSecret,
		signOutRedirectURI: signOutRedirectURI.URI,
		idToken:            idToken,
		sessionIdentifier:  sessionID,
	}
}

var (
	cleanupHoldMu         sync.Mutex
	cleanupClaimedByTests bool
)

// holdOffCleanupSweep isolates a test that relies on a timed-out user_sessions row still existing
// from the running server's background cleanup worker (#948 decision 6).
//
// The worker only runs DeleteIdleSessions and DeleteExpiredSessions after winning
// Database.TryClaimCleanupRun for its 12-hour cleanup interval (internal/cleanup/background_worker.go).
// If the interval is not yet claimed, this claims it so the worker skips its sweep for the next 12
// hours. If the worker already won the claim before this test ran, this waits until that single
// sweep completes and increments goiabada_cleanup_runs_total, after which no further session sweep
// can run for 12 hours.
//
// Parallel waiting tests must call holdOffCleanupSweep in serial setup (before waitInParallel, or
// in a serial parent before parallel subtests) so TryClaimCleanupRun never writes the shared
// settings row during the parallel phase (#1056).
func holdOffCleanupSweep(t *testing.T) {
	t.Helper()
	require.NoError(t, tryHoldOffCleanupSweep(t))
}

func tryHoldOffCleanupSweep(t *testing.T) error {
	t.Helper()

	cleanupHoldMu.Lock()
	defer cleanupHoldMu.Unlock()

	if cleanupClaimedByTests {
		return nil
	}
	if parallelWaitingActive.Load() > 0 {
		return errors.New("holdOffCleanupSweep must be called in serial setup before waitInParallel so parallel tests never update the settings row")
	}

	now := time.Now().UTC()
	claimed, err := database.TryClaimCleanupRun(context.Background(), nil, now, now.Add(-12*time.Hour))
	if err != nil {
		return err
	}
	if claimed {
		cleanupClaimedByTests = true
		return nil
	}

	// The running server's cleanup worker already claimed this 12-hour interval. Wait until its
	// sweep finishes so DeleteIdleSessions / DeleteExpiredSessions cannot run mid-test.
	deadline := time.Now().Add(30 * time.Second)
	for {
		exposition := scrapeMetrics(t)
		runs := sampleValue(t, exposition, `goiabada_cleanup_runs_total{outcome="completed"}`) +
			sampleValue(t, exposition, `goiabada_cleanup_runs_total{outcome="failed"}`) +
			sampleValue(t, exposition, `goiabada_cleanup_runs_total{outcome="interrupted"}`)
		if runs >= 1 {
			cleanupClaimedByTests = true
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("background cleanup run was claimed but did not finish within 30s")
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// beginAuthorizeWithPromptLogin starts a new sign-in ceremony on httpClient even when the browser
// already holds a session pointer, leaving an AuthContext in the browser session waiting for the
// password step.
func beginAuthorizeWithPromptLogin(t *testing.T, httpClient *http.Client,
	client *record.Client, redirectURI *record.RedirectURI) *http.Response {
	t.Helper()

	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(redirectURI.URI) +
		"&response_type=code" +
		"&code_challenge_method=S256" +
		"&code_challenge=" + randomCodeChallenge() +
		"&scope=" + url.QueryEscape("openid profile email") +
		"&state=" + fake.LetterN(8) +
		"&nonce=" + fake.LetterN(8) +
		"&prompt=login"

	resp, err := httpClient.Get(destURL)
	require.NoError(t, err)
	return resp
}

// assertResponseCookiesKeepSameBrowserSession asserts that no Set-Cookie on resp deletes the auth
// server's session cookie, and any Set-Cookie for it names the same browser session identifier.
func assertResponseCookiesKeepSameBrowserSession(t *testing.T, resp *http.Response, expectedBrowserSessionID string) []*http.Cookie {
	t.Helper()
	name := browserSessionCookieName()
	var matched []*http.Cookie
	for _, cookie := range resp.Cookies() {
		if cookie.Name != name {
			continue
		}
		assert.GreaterOrEqual(t, cookie.MaxAge, 0, "the answer must not delete the session cookie")
		assert.NotEmpty(t, cookie.Value, "the answer must not clear the session cookie value")
		assert.Equal(t, expectedBrowserSessionID, decodeSessionIdentifier(t, cookie),
			"any session cookie sent must name the same browser session")
		matched = append(matched, cookie)
	}
	return matched
}

// TestLogout_ConfirmedHint_BrowserWithSignInInProgress_LeavesSignInIntact covers #948 decision 3:
// a browser that is not signed in (holding only a sign-in in progress) receives a confirmed
// id_token_hint for someone else's session, on GET and through cross-site POST -> GET. The hinted
// app's part ends on the server, the browser's session is not deleted, and the sign-in in progress
// still completes.
func TestLogout_ConfirmedHint_BrowserWithSignInInProgress_LeavesSignInIntact(t *testing.T) {
	for _, viaPost := range []bool{false, true} {
		name := "GET"
		if viaPost {
			name = "cross-origin POST followed by GET"
		}
		t.Run(name, func(t *testing.T) {
			other := createOfflineGrant(t)
			otherIDToken, _ := sessionBoundGrantOnSameSession(t, other)

			client, redirectURI, user, password := newLevel1Actors(t)
			visitor := createHTTPClient(t)
			authResp := beginAuthorize(t, visitor, client, redirectURI)
			defer func() { _ = authResp.Body.Close() }()

			cookieBefore := requireSessionCookie(t, visitor)
			browserSessionIDBefore := decodeSessionIdentifier(t, cookieBefore)

			var logoutResp *http.Response
			var err error
			if viaPost {
				postResp := crossOriginLogoutPost(t, createHTTPClient(t), url.Values{
					"id_token_hint": {otherIDToken},
				})
				_, handleURL := parkedLogoutHandle(t, postResp)
				_ = postResp.Body.Close()
				logoutResp, err = visitor.Get(handleURL)
				require.NoError(t, err)
			} else {
				logoutResp, err = visitor.Get(appConfig.AuthServer.BaseURL + "/auth/logout?id_token_hint=" + url.QueryEscape(otherIDToken))
				require.NoError(t, err)
			}
			defer func() { _ = logoutResp.Body.Close() }()

			require.Equal(t, http.StatusOK, logoutResp.StatusCode)
			assertSignedOutPage(t, logoutResp, signedOutEnglish, false)
			assertResponseCookiesKeepSameBrowserSession(t, logoutResp, browserSessionIDBefore)

			// The hinted session's app part ended (it was the only client, so the row is gone).
			otherSessionAfter, err := database.GetUserSessionBySessionIdentifier(context.Background(), nil, other.sessionIdentifier)
			require.NoError(t, err)
			assert.Nil(t, otherSessionAfter, "the hinted app's session must still be ended on the server")

			// The visitor's browser session cookie stayed intact and their sign-in in progress completes.
			cookieAfter := requireSessionCookie(t, visitor)
			assert.Equal(t, browserSessionIDBefore, decodeSessionIdentifier(t, cookieAfter))
			completeLevel1(t, visitor, authResp, user.Email, password)
		})
	}
}

// TestLogout_ConfirmedHint_AgedBrowserSessionAndDeadPointer_UpkeepKeepsContents verifies #948
// decisions 3 and 7 against the mounted route: the logout endpoint stays behind pageChain's shared
// session upkeep, so an aged browser session (>10s stale) is refreshed and a dead pointer to an
// ended user session is removed, while the sign-out itself writes nothing to the browser session:
// any cookie on the answer names the same session, the stored row keeps its sign-in in progress,
// and that sign-in still completes.
func TestLogout_ConfirmedHint_AgedBrowserSessionAndDeadPointer_UpkeepKeepsContents(t *testing.T) {
	t.Run("aged browser session past ten seconds", func(t *testing.T) {
		other := createOfflineGrant(t)
		otherIDToken, _ := sessionBoundGrantOnSameSession(t, other)

		client, redirectURI, user, password := newLevel1Actors(t)
		visitor := createHTTPClient(t)
		authResp := beginAuthorize(t, visitor, client, redirectURI)
		defer func() { _ = authResp.Body.Close() }()

		cookieBefore := requireSessionCookie(t, visitor)
		browserSessionIDBefore := decodeSessionIdentifier(t, cookieBefore)
		hash := hashutil.HashString(browserSessionIDBefore)

		now := time.Now().UTC()
		touched, err := database.TouchBrowserSession(context.Background(), nil, sessionkeys.AuthServerSessionName, hash,
			now.Add(-time.Minute), now.Add(5*time.Minute))
		require.NoError(t, err)
		require.True(t, touched, "the browser session row must exist")
		staleRow := readBrowserSessionRow(t, hash)

		logoutResp, err := visitor.Get(appConfig.AuthServer.BaseURL + "/auth/logout?id_token_hint=" + url.QueryEscape(otherIDToken))
		require.NoError(t, err)
		defer func() { _ = logoutResp.Body.Close() }()

		require.Equal(t, http.StatusOK, logoutResp.StatusCode)
		assertSignedOutPage(t, logoutResp, signedOutEnglish, false)
		reissued := assertResponseCookiesKeepSameBrowserSession(t, logoutResp, browserSessionIDBefore)
		require.Len(t, reissued, 1, "pageChain upkeep reissues the aged browser session cookie with a later expiry")
		assert.InDelta(t, 1800, reissued[0].MaxAge, 5, "a sign-in in progress is refreshed to 30 minutes")

		rowAfter := readBrowserSessionRow(t, hash)
		assert.True(t, rowAfter.LastAccessed.After(staleRow.LastAccessed), "the aged row was touched by upkeep")
		assert.Equal(t, staleRow.Data, rowAfter.Data, "the stored row kept its exact contents")

		otherSessionAfter, err := database.GetUserSessionBySessionIdentifier(context.Background(), nil, other.sessionIdentifier)
		require.NoError(t, err)
		assert.Nil(t, otherSessionAfter)

		completeLevel1(t, visitor, authResp, user.Email, password)
	})

	t.Run("dead pointer to an ended session beside a sign-in in progress", func(t *testing.T) {
		other := createOfflineGrant(t)
		otherIDToken, _ := sessionBoundGrantOnSameSession(t, other)

		// Visitor was signed in, started a fresh sign-in in progress (prompt=login), and then the
		// earlier user_sessions row was deleted out from under the browser session.
		deadGrant := createOfflineGrant(t)
		deadSession, err := database.GetUserSessionBySessionIdentifier(context.Background(), nil, deadGrant.sessionIdentifier)
		require.NoError(t, err)
		require.NotNil(t, deadSession)

		client, redirectURI, user, password := newLevel1Actors(t)
		authResp := beginAuthorizeWithPromptLogin(t, deadGrant.httpClient, client, redirectURI)
		defer func() { _ = authResp.Body.Close() }()

		require.NoError(t, database.DeleteUserSession(context.Background(), nil, deadSession.ID))

		cookieBefore := requireSessionCookie(t, deadGrant.httpClient)
		browserSessionIDBefore := decodeSessionIdentifier(t, cookieBefore)
		hash := hashutil.HashString(browserSessionIDBefore)

		logoutResp, err := deadGrant.httpClient.Get(appConfig.AuthServer.BaseURL + "/auth/logout?id_token_hint=" + url.QueryEscape(otherIDToken))
		require.NoError(t, err)
		defer func() { _ = logoutResp.Body.Close() }()

		require.Equal(t, http.StatusOK, logoutResp.StatusCode)
		assertSignedOutPage(t, logoutResp, signedOutEnglish, false)
		assertResponseCookiesKeepSameBrowserSession(t, logoutResp, browserSessionIDBefore)

		// The browser session row is still live (only the dangling session pointer was removed).
		rowAfter := readBrowserSessionRow(t, hash)
		assert.NotEmpty(t, rowAfter.Data)

		otherSessionAfter, err := database.GetUserSessionBySessionIdentifier(context.Background(), nil, other.sessionIdentifier)
		require.NoError(t, err)
		assert.Nil(t, otherSessionAfter)

		// The sign-in in progress stored beside the dead pointer still completes.
		completeLevel1(t, deadGrant.httpClient, authResp, user.Email, password)
	})
}

// TestLogout_ConfirmedHint_TimedOutSessionRowStillPresent verifies #948 decision 6 against the
// mounted route: a browser holding a user_sessions row past its idle timeout or maximum lifetime
// counts as not signed in. Both when the hint names that timed-out session (past idle timeout) and
// when it names another session (past max lifetime), no question is asked, the hinted app's part
// ends on the server, and the browser's session (with its sign-in in progress) is kept; the full
// 2x2 timeout-by-target matrix is held in handlers/handler_logout_browser_session_test.go.
func TestLogout_ConfirmedHint_TimedOutSessionRowStillPresent(t *testing.T) {
	holdOffCleanupSweep(t)

	settings, err := database.GetSettingsByID(context.Background(), nil, 1)
	require.NoError(t, err)
	require.NotNil(t, settings)

	idleTimeout := time.Duration(settings.UserSessionIdleTimeoutInSeconds) * time.Second
	maxLifetime := time.Duration(settings.UserSessionMaxLifetimeInSeconds) * time.Second

	t.Run("hint names the browser's own timed-out session (past idle timeout)", func(t *testing.T) {
		visitor := createLogoutHintSession(t)

		// Start a sign-in in progress on the same browser session before the user_sessions row
		// times out, so we can prove the browser session's contents survive.
		client, redirectURI, user, password := newLevel1Actors(t)
		authResp := beginAuthorizeWithPromptLogin(t, visitor.httpClient, client, redirectURI)
		defer func() { _ = authResp.Body.Close() }()

		visitorSession, err := database.GetUserSessionBySessionIdentifier(context.Background(), nil, visitor.sessionIdentifier)
		require.NoError(t, err)
		require.NotNil(t, visitorSession)
		past := time.Now().UTC().Add(-(idleTimeout + 5*time.Minute))
		visitorSession.Started = past
		visitorSession.LastAccessed = past
		require.NoError(t, database.UpdateUserSession(context.Background(), nil, visitorSession))

		cookieBefore := requireSessionCookie(t, visitor.httpClient)
		browserSessionIDBefore := decodeSessionIdentifier(t, cookieBefore)

		logoutResp, err := visitor.httpClient.Get(appConfig.AuthServer.BaseURL + "/auth/logout?id_token_hint=" + url.QueryEscape(visitor.idToken))
		require.NoError(t, err)
		defer func() { _ = logoutResp.Body.Close() }()

		require.Equal(t, http.StatusOK, logoutResp.StatusCode)
		assertSignedOutPage(t, logoutResp, signedOutEnglish, false)
		assertResponseCookiesKeepSameBrowserSession(t, logoutResp, browserSessionIDBefore)

		// The server-side session row was still ended by the confirmed hint.
		sessionAfter, err := database.GetUserSessionBySessionIdentifier(context.Background(), nil, visitor.sessionIdentifier)
		require.NoError(t, err)
		assert.Nil(t, sessionAfter, "the hinted app's part must still end on the server")

		// The browser's session stayed intact and its sign-in in progress completes.
		cookieAfter := requireSessionCookie(t, visitor.httpClient)
		assert.Equal(t, browserSessionIDBefore, decodeSessionIdentifier(t, cookieAfter))
		completeLevel1(t, visitor.httpClient, authResp, user.Email, password)
	})

	t.Run("hint names another session while browser holds a timed-out session (past max lifetime)", func(t *testing.T) {
		visitorBrowser, _, _, visitorUser := createSessionWithACRLevel1(t)
		visitorSessions, err := database.GetUserSessionsByUserID(context.Background(), nil, visitorUser.ID)
		require.NoError(t, err)
		require.Len(t, visitorSessions, 1)
		visitorSessionID := visitorSessions[0].SessionIdentifier

		client, redirectURI, user, password := newLevel1Actors(t)
		authResp := beginAuthorizeWithPromptLogin(t, visitorBrowser, client, redirectURI)
		defer func() { _ = authResp.Body.Close() }()

		other := createLogoutHintSession(t)

		visitorSession, err := database.GetUserSessionBySessionIdentifier(context.Background(), nil, visitorSessionID)
		require.NoError(t, err)
		require.NotNil(t, visitorSession)
		now := time.Now().UTC()
		visitorSession.Started = now.Add(-(maxLifetime + 5*time.Minute))
		visitorSession.LastAccessed = now.Add(-1 * time.Minute)
		require.NoError(t, database.UpdateUserSession(context.Background(), nil, visitorSession))

		cookieBefore := requireSessionCookie(t, visitorBrowser)
		browserSessionIDBefore := decodeSessionIdentifier(t, cookieBefore)

		logoutResp, err := visitorBrowser.Get(appConfig.AuthServer.BaseURL + "/auth/logout?id_token_hint=" + url.QueryEscape(other.idToken))
		require.NoError(t, err)
		defer func() { _ = logoutResp.Body.Close() }()

		// No question asked: the timed-out session is no current sign-in to conflict with.
		require.Equal(t, http.StatusOK, logoutResp.StatusCode)
		assertSignedOutPage(t, logoutResp, signedOutEnglish, false)
		assertResponseCookiesKeepSameBrowserSession(t, logoutResp, browserSessionIDBefore)

		// The hinted session ended; the visitor's timed-out row was untouched.
		otherSessionAfter, err := database.GetUserSessionBySessionIdentifier(context.Background(), nil, other.sessionIdentifier)
		require.NoError(t, err)
		assert.Nil(t, otherSessionAfter)
		visitorSessionAfter, err := database.GetUserSessionBySessionIdentifier(context.Background(), nil, visitorSessionID)
		require.NoError(t, err)
		assert.NotNil(t, visitorSessionAfter)

		// The visitor's browser session and sign-in in progress survived intact.
		cookieAfter := requireSessionCookie(t, visitorBrowser)
		assert.Equal(t, browserSessionIDBefore, decodeSessionIdentifier(t, cookieAfter))
		completeLevel1(t, visitorBrowser, authResp, user.Email, password)
	})
}
