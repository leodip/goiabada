package integration

import (
	"context"
	"net/http"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/sessionkeys"
	"github.com/leodip/goiabada/core/hashutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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
func holdOffCleanupSweep(t *testing.T) {
	t.Helper()

	cleanupHoldMu.Lock()
	defer cleanupHoldMu.Unlock()

	if cleanupClaimedByTests {
		return
	}

	now := time.Now().UTC()
	claimed, err := database.TryClaimCleanupRun(context.Background(), nil, now, now.Add(-12*time.Hour))
	require.NoError(t, err)
	if claimed {
		cleanupClaimedByTests = true
		return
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
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("background cleanup run was claimed but did not finish within 30s")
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
// counts as not signed in. Both when the hint names that timed-out session and when it names
// another session, no question is asked, the hinted app's part ends on the server, and the
// browser's session (with its sign-in in progress) is kept.
func TestLogout_ConfirmedHint_TimedOutSessionRowStillPresent(t *testing.T) {
	holdOffCleanupSweep(t)

	settings, err := database.GetSettingsByID(context.Background(), nil, 1)
	require.NoError(t, err)
	require.NotNil(t, settings)

	idleTimeout := time.Duration(settings.UserSessionIdleTimeoutInSeconds) * time.Second
	maxLifetime := time.Duration(settings.UserSessionMaxLifetimeInSeconds) * time.Second

	timeoutCases := []struct {
		name     string
		backdate func(s *record.UserSession)
	}{
		{
			name: "past idle timeout",
			backdate: func(s *record.UserSession) {
				past := time.Now().UTC().Add(-(idleTimeout + 5*time.Minute))
				s.Started = past
				s.LastAccessed = past
			},
		},
		{
			name: "past max lifetime",
			backdate: func(s *record.UserSession) {
				now := time.Now().UTC()
				s.Started = now.Add(-(maxLifetime + 5*time.Minute))
				s.LastAccessed = now.Add(-1 * time.Minute)
			},
		},
	}

	for _, tc := range timeoutCases {
		t.Run("hint names the browser's own timed-out session ("+tc.name+")", func(t *testing.T) {
			visitor := createOfflineGrant(t)
			visitorIDToken, _ := sessionBoundGrantOnSameSession(t, visitor)

			// Start a sign-in in progress on the same browser session before the user_sessions row
			// times out, so we can prove the browser session's contents survive.
			client, redirectURI, user, password := newLevel1Actors(t)
			authResp := beginAuthorizeWithPromptLogin(t, visitor.httpClient, client, redirectURI)
			defer func() { _ = authResp.Body.Close() }()

			visitorSession, err := database.GetUserSessionBySessionIdentifier(context.Background(), nil, visitor.sessionIdentifier)
			require.NoError(t, err)
			require.NotNil(t, visitorSession)
			tc.backdate(visitorSession)
			require.NoError(t, database.UpdateUserSession(context.Background(), nil, visitorSession))

			cookieBefore := requireSessionCookie(t, visitor.httpClient)
			browserSessionIDBefore := decodeSessionIdentifier(t, cookieBefore)

			logoutResp, err := visitor.httpClient.Get(appConfig.AuthServer.BaseURL + "/auth/logout?id_token_hint=" + url.QueryEscape(visitorIDToken))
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

		t.Run("hint names another session while browser holds a timed-out session ("+tc.name+")", func(t *testing.T) {
			visitor := createOfflineGrant(t)
			client, redirectURI, user, password := newLevel1Actors(t)
			authResp := beginAuthorizeWithPromptLogin(t, visitor.httpClient, client, redirectURI)
			defer func() { _ = authResp.Body.Close() }()

			other := createOfflineGrant(t)
			otherIDToken, _ := sessionBoundGrantOnSameSession(t, other)

			visitorSession, err := database.GetUserSessionBySessionIdentifier(context.Background(), nil, visitor.sessionIdentifier)
			require.NoError(t, err)
			require.NotNil(t, visitorSession)
			tc.backdate(visitorSession)
			require.NoError(t, database.UpdateUserSession(context.Background(), nil, visitorSession))

			cookieBefore := requireSessionCookie(t, visitor.httpClient)
			browserSessionIDBefore := decodeSessionIdentifier(t, cookieBefore)

			logoutResp, err := visitor.httpClient.Get(appConfig.AuthServer.BaseURL + "/auth/logout?id_token_hint=" + url.QueryEscape(otherIDToken))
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
			visitorSessionAfter, err := database.GetUserSessionBySessionIdentifier(context.Background(), nil, visitor.sessionIdentifier)
			require.NoError(t, err)
			assert.NotNil(t, visitorSessionAfter)

			// The visitor's browser session and sign-in in progress survived intact.
			cookieAfter := requireSessionCookie(t, visitor.httpClient)
			assert.Equal(t, browserSessionIDBefore, decodeSessionIdentifier(t, cookieAfter))
			completeLevel1(t, visitor.httpClient, authResp, user.Email, password)
		})
	}
}
