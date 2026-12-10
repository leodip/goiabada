package integration

import (
	"context"
	"database/sql"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/data/commondb"
	"github.com/leodip/goiabada/authserver/internal/data/mssqldb"
	"github.com/leodip/goiabada/authserver/internal/data/mysqldb"
	"github.com/leodip/goiabada/authserver/internal/data/postgresdb"
	"github.com/leodip/goiabada/authserver/internal/data/sqlitedb"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/sessionkeys"
	"github.com/leodip/goiabada/core/hashutil"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The refresh of a signed-in browser session, observed on the wire (#743 decisions 8 and 9, #1107
// decision 2): a page request that finds the session's row more than ten seconds stale touches the
// row, recomputing its expiry from its creation instant and current settings, and sends the session
// cookie again with the row's expiry, so a browser that only reads keeps its cookie as long as the
// row lives; every other request reads the session without touching the row, so no reissued cookie
// rides on an answer a shared cache may store.

// staleSignedInBrowserSession signs a user in and returns the browser's session cookie and its row's
// hash, with the row made a minute stale and five minutes from expiring: past the touch threshold,
// and with an expiry no touch would choose, so a touch shows in the row.
func staleSignedInBrowserSession(t *testing.T) (*http.Cookie, string, *record.Client) {
	t.Helper()

	httpClient, client, _, _ := createSessionWithACRLevel1(t)
	cookie := requireSessionCookie(t, httpClient)
	hash := hashutil.HashString(decodeSessionIdentifier(t, cookie))

	now := time.Now().UTC()
	touched, err := database.TouchBrowserSession(context.Background(), nil, sessionkeys.AuthServerSessionName, hash,
		now.Add(-time.Minute), now.Add(5*time.Minute))
	require.NoError(t, err)
	require.True(t, touched, "the signed-in session has a row")
	return cookie, hash, client
}

// readBrowserSessionRow reads the row the hash names, which must be live.
func readBrowserSessionRow(t *testing.T, hash string) *record.BrowserSession {
	t.Helper()
	row, err := database.GetBrowserSessionByOwnerAndSessionIDHash(context.Background(), nil,
		sessionkeys.AuthServerSessionName, hash, time.Now().UTC())
	require.NoError(t, err)
	require.NotNil(t, row, "the browser session is live")
	return row
}

// getWithSessionCookie sends a GET carrying only the session cookie, from a browser with nothing
// else, and returns the response, whose Set-Cookie fields are then the ones this request caused.
func getWithSessionCookie(t *testing.T, target string, cookie *http.Cookie) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, target, nil)
	require.NoError(t, err)
	req.AddCookie(&http.Cookie{Name: cookie.Name, Value: cookie.Value})
	resp, err := createHTTPClient(t).Do(req)
	require.NoError(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

// Under Always, where the sign-in cookie outlives the browser; TestKeepSignedIn_APageRefresh… holds
// the other modes.
func TestSessionRefresh_APageRequestPastTheThresholdSendsTheCookieWithTheRowsNewExpiry(t *testing.T) {
	setKeepSignedIn(t, record.KeepSignedInAlways)
	cookie, hash, _ := staleSignedInBrowserSession(t)
	staleRow := readBrowserSessionRow(t, hash)

	before := time.Now().UTC()
	resp := getWithSessionCookie(t, appConfig.AuthServer.BaseURL+"/auth/logout/declined", cookie)
	after := time.Now().UTC()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	var reissued []*http.Cookie
	for _, set := range resp.Cookies() {
		if set.Name == browserSessionCookieName() {
			reissued = append(reissued, set)
		}
	}
	require.Len(t, reissued, 1, "the page answer sends the session cookie again")
	assert.Equal(t, decodeSessionIdentifier(t, cookie), decodeSessionIdentifier(t, reissued[0]),
		"naming the same session")
	assert.InDelta(t, 86400, reissued[0].MaxAge, 3,
		"for the maximum lifetime from creation, 24 hours on a seeded deployment")
	assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"), "on an answer no cache may store")

	row := readBrowserSessionRow(t, hash)
	assert.True(t, row.LastAccessed.After(staleRow.LastAccessed), "the row was touched")
	cookieLifetime := time.Duration(reissued[0].MaxAge) * time.Second
	assert.WithinRange(t, row.ExpiresAt,
		before.Add(cookieLifetime-time.Minute), after.Add(cookieLifetime+time.Minute),
		"and the cookie expires with the row")
}

// A sign-in in progress whose row has gone stale gets its cookie again on a page request, with the
// 30 minutes the touch gave its row, in every mode of the Keep users signed in setting: a user who
// keeps loading a sign-in's pages does not lose its cookie while the row lives on.
func TestSessionRefresh_APageRequestSendsASignInInProgressItsCookieWithTheRowsNewExpiry(t *testing.T) {
	for _, mode := range keepSignedInModes {
		t.Run(string(mode), func(t *testing.T) {
			setKeepSignedIn(t, mode)
			client, redirectURI := newClientAndRedirectURI(t, record.ACRLevel1)
			httpClient := createHTTPClient(t)
			_ = beginAuthorize(t, httpClient, client, redirectURI).Body.Close()
			cookie := requireSessionCookie(t, httpClient)
			hash := hashutil.HashString(decodeSessionIdentifier(t, cookie))
			now := time.Now().UTC()
			touched, err := database.TouchBrowserSession(context.Background(), nil, sessionkeys.AuthServerSessionName, hash,
				now.Add(-time.Minute), now.Add(5*time.Minute))
			require.NoError(t, err)
			require.True(t, touched, "the sign-in in progress has a row")
			staleRow := readBrowserSessionRow(t, hash)

			before := time.Now().UTC()
			resp := getWithSessionCookie(t, appConfig.AuthServer.BaseURL+"/auth/logout/declined", cookie)
			after := time.Now().UTC()
			require.Equal(t, http.StatusOK, resp.StatusCode)

			var reissued []*http.Cookie
			for _, set := range resp.Cookies() {
				if set.Name == browserSessionCookieName() {
					reissued = append(reissued, set)
				}
			}
			require.Len(t, reissued, 1, "the page answer sends the sign-in's cookie again")
			assert.Equal(t, decodeSessionIdentifier(t, cookie), decodeSessionIdentifier(t, reissued[0]),
				"naming the same sign-in")
			assert.InDelta(t, 1800, reissued[0].MaxAge, 3, "for the 30 minutes a sign-in in progress has")

			row := readBrowserSessionRow(t, hash)
			assert.True(t, row.LastAccessed.After(staleRow.LastAccessed), "the row was touched")
			cookieLifetime := time.Duration(reissued[0].MaxAge) * time.Second
			assert.WithinRange(t, row.ExpiresAt,
				before.Add(cookieLifetime-time.Minute), after.Add(cookieLifetime+time.Minute),
				"and the cookie expires with the row")
		})
	}
}

// A client logo is answered cacheable, and the consent page loads one with the user's cookie: its
// answer carries no Set-Cookie and the row does not move, however stale. Discovery, on the protocol
// branch, the same.
func TestSessionRefresh_ACacheableAnswerSendsNoCookieAndLeavesTheRowAlone(t *testing.T) {
	cookie, hash, client := staleSignedInBrowserSession(t)
	require.NoError(t, database.CreateClientLogo(context.Background(), nil, &record.ClientLogo{
		ClientID: client.ID, Logo: createTestPNGImage(16, 16), ContentType: "image/png",
	}))
	staleRow := readBrowserSessionRow(t, hash)

	for name, test := range map[string]struct {
		path         string
		cacheControl string
	}{
		"a client logo": {path: "/client/logo/" + client.ClientIdentifier, cacheControl: "public, max-age=300, must-revalidate"},
		"discovery":     {path: "/.well-known/openid-configuration"},
	} {
		t.Run(name, func(t *testing.T) {
			resp := getWithSessionCookie(t, appConfig.AuthServer.BaseURL+test.path, cookie)
			require.Equal(t, http.StatusOK, resp.StatusCode)
			if test.cacheControl != "" {
				assert.Equal(t, test.cacheControl, resp.Header.Get("Cache-Control"), "the answer is cacheable")
			}
			assert.Empty(t, resp.Header.Values("Set-Cookie"), "and carries no cookie")

			row := readBrowserSessionRow(t, hash)
			assert.Equal(t, staleRow.LastAccessed, row.LastAccessed, "the row was not touched")
			assert.Equal(t, staleRow.ExpiresAt, row.ExpiresAt, "and its expiry did not move")
		})
	}
}

var rewindBrowserSessionSQL = map[data.Dialect]string{
	data.SQLite:   "UPDATE browser_sessions SET created_at = ?, last_accessed = ?, expires_at = ? WHERE owner = ? AND session_id_hash = ?",
	data.MySQL:    "UPDATE browser_sessions SET created_at = ?, last_accessed = ?, expires_at = ? WHERE owner = ? AND session_id_hash = ?",
	data.Postgres: "UPDATE browser_sessions SET created_at = $1, last_accessed = $2, expires_at = $3 WHERE owner = $4 AND session_id_hash = $5",
	data.MSSQL:    "UPDATE browser_sessions SET created_at = @p1, last_accessed = @p2, expires_at = @p3 WHERE owner = @p4 AND session_id_hash = @p5",
}

func commondbEngine(t *testing.T) *commondb.Database {
	t.Helper()
	switch d := database.(type) {
	case *sqlitedb.Database:
		return d.Database
	case *mysqldb.Database:
		return d.Database
	case *postgresdb.Database:
		return d.Database
	case *mssqldb.Database:
		return d.Database
	default:
		t.Fatalf("no engine for database type %T", database)
		return nil
	}
}

// rewindSessionTimestamps moves a user session's start and last activity and its browser session
// row's creation, last access and expiry back by shift, letting time pass without sleeping.
func rewindSessionTimestamps(t *testing.T, sessionIdentifier, browserSessionHash string, shift time.Duration) {
	t.Helper()
	ctx := context.Background()

	userSession, err := database.GetUserSessionBySessionIdentifier(ctx, nil, sessionIdentifier)
	require.NoError(t, err)
	require.NotNil(t, userSession, "the user session exists")
	userSession.Started = userSession.Started.Add(-shift)
	userSession.LastAccessed = userSession.LastAccessed.Add(-shift)
	require.NoError(t, database.UpdateUserSession(ctx, nil, userSession))

	row := readBrowserSessionRow(t, browserSessionHash)
	require.True(t, row.CreatedAt.Valid, "the browser session row carries created_at")
	engine := commondbEngine(t)
	result, err := engine.ExecSQL(ctx, nil, rewindBrowserSessionSQL[engine.Dialect],
		sql.NullTime{Time: row.CreatedAt.Time.Add(-shift), Valid: true},
		row.LastAccessed.Add(-shift),
		row.ExpiresAt.Add(-shift),
		sessionkeys.AuthServerSessionName,
		browserSessionHash,
	)
	require.NoError(t, err)
	affected, err := result.RowsAffected()
	require.NoError(t, err)
	require.Equal(t, int64(1), affected, "the browser session row was moved back")
}

// A browser whose app keeps refreshing with its normal refresh token stays signed in at the auth
// server past the idle timeout, ticked and unticked alike (#1107 decision 2): moving the stored
// timestamps back by more than half the idle timeout, refreshing the token (which carries no
// browser cookie and updates only user_sessions.last_accessed), and moving them back by as much
// again leaves the browser past its former idle deadline while the user session is still live;
// both an ordinary single sign-on and prompt=none still succeed without asking for the password.
func TestSessionRefresh_BrowserStaysSignedInWhileAppRefreshesTokens(t *testing.T) {
	for _, tick := range []bool{true, false} {
		t.Run(map[bool]string{true: "ticked", false: "unticked"}[tick], func(t *testing.T) {
			setKeepSignedIn(t, record.KeepSignedInAsk)
			f := newDeviceFixture(t)
			browser := newDeviceBrowser(t)
			appClient := createHTTPClient(t)

			_, code := f.signInAnsweringForCode(t, browser,
				f.authorizeURLFor("openid", oauth.GeneratePKCECodeChallenge(testCodeVerifier)), tick)

			tokens := postToTokenEndpoint(t, appClient, appConfig.AuthServer.BaseURL+"/auth/token/", url.Values{
				"grant_type":    {"authorization_code"},
				"client_id":     {f.client.ClientIdentifier},
				"client_secret": {f.clientSecret},
				"code":          {code},
				"redirect_uri":  {f.redirectURI.URI},
				"code_verifier": {testCodeVerifier},
			})
			refreshToken, _ := tokens["refresh_token"].(string)
			require.NotEmpty(t, refreshToken, "a normal refresh token is issued")

			sessions := f.storedSessions(t)
			require.Len(t, sessions, 1)
			sessionIdentifier := sessions[0].SessionIdentifier
			browserHash := hashutil.HashString(decodeSessionIdentifier(t, requireSessionCookie(t, browser.Client)))

			// Seeded defaults: regular 7200s (2h) idle / 86400s (24h) max; kept 604800s (7d) idle /
			// 2592000s (30d) max. Each shift stays inside the session's own idle timeout while two
			// shifts cross it and remain within its maximum lifetime: 70m per shift (140m > 2h) for
			// unticked, 4 days per shift (8d > 7d) for ticked.
			shift := 70 * time.Minute
			if tick {
				shift = 4 * 24 * time.Hour
			}

			rewindSessionTimestamps(t, sessionIdentifier, browserHash, shift)

			refreshed := postToTokenEndpoint(t, appClient, appConfig.AuthServer.BaseURL+"/auth/token/", url.Values{
				"grant_type":    {"refresh_token"},
				"client_id":     {f.client.ClientIdentifier},
				"client_secret": {f.clientSecret},
				"refresh_token": {refreshToken},
			})
			require.NotEmpty(t, refreshed["access_token"], "the refresh succeeds while the user session is within idle")
			require.NotEmpty(t, refreshed["refresh_token"], "and rotates the refresh token")

			rewindSessionTimestamps(t, sessionIdentifier, browserHash, shift)

			// Ordinary single sign-on from the same browser succeeds without a password.
			browser.sessions = nil
			f.signOnAgain(t, browser)
			require.NotEmpty(t, browser.sessions, "the single sign-on writes the session cookie")
			wantRemaining := 2592000 - int((2 * shift).Seconds())
			for _, set := range browser.sessions {
				if tick {
					assert.InDelta(t, wantRemaining, set.cookie.MaxAge, 5,
						"a kept cookie asks for the time left until creation + kept max lifetime, on %v", set.path)
				} else {
					assert.True(t, endsWithTheBrowser(set.cookie),
						"an unticked cookie still ends with the browser, on %v", set.path)
				}
			}

			// prompt=none from the same browser also succeeds with a code (not login_required).
			resp, err := browser.Get(f.authorizeURL() + "&prompt=none")
			require.NoError(t, err)
			defer func(r *http.Response) { _ = r.Body.Close() }(resp)
			issueLoc := assertRedirect(t, resp, "/auth/issue")
			issued := loadPage(t, browser.Client, issueLoc)
			defer func() { _ = issued.Body.Close() }()
			require.Equal(t, http.StatusFound, issued.StatusCode)
			location, err := issued.Location()
			require.NoError(t, err)
			assert.True(t, strings.HasPrefix(location.String(), f.redirectURI.URI), "back at the client")
			assert.Empty(t, location.Query().Get("error"), "prompt=none must not answer login_required")
			assert.NotEmpty(t, location.Query().Get("code"), "prompt=none issues a code")
			assert.Len(t, f.storedSessions(t), 1, "the same user session stayed alive throughout")
		})
	}
}
