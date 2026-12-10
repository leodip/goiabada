package integration

import (
	"context"
	"database/sql"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/PuerkitoBio/goquery"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/sessionkeys"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/hashutil"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The password page's Keep me signed in box, observed on the wire (#743 decisions 2 and 4): under
// Let each user choose the page shows it unticked, and the answer decides whether the sign-in cookie
// /auth/completed writes, and every write after it, outlives the browser. A single sign-on that
// reuses the session keeps the answer; a password entered again (prompt=login) replaces it, and one
// entered with no box, under Always or Never, leaves the session with no answer, which counts as
// unticked.

// keepSignedInBox is the box on a rendered password page: whether it is there, and whether it is
// ticked.
type keepSignedInBox struct {
	shown, ticked bool
}

// readKeepSignedInBox reads the box off the password page inside its form, and puts the body back for
// the next reader.
func readKeepSignedInBox(t *testing.T, pwdPage *http.Response) keepSignedInBox {
	t.Helper()
	body, err := io.ReadAll(pwdPage.Body)
	require.NoError(t, err)
	pwdPage.Body = io.NopCloser(strings.NewReader(string(body)))
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(string(body)))
	require.NoError(t, err)

	input := doc.Find(`form input[name="keepSignedIn"]`)
	if input.Length() == 0 {
		return keepSignedInBox{}
	}
	require.Equal(t, 1, input.Length(), "one box")
	inputType, _ := input.Attr("type")
	assert.Equal(t, "checkbox", inputType)
	_, ticked := input.Attr("checked")
	return keepSignedInBox{shown: true, ticked: ticked}
}

// signInAnswering signs the fixture's user in on browser through authorizeURL with the password,
// ticking the box when tick says so, and answers the box the password page showed. The browser's
// session cookies are noted from the authorization request on.
func (f *deviceFixture) signInAnswering(t *testing.T, browser *deviceBrowser, authorizeURL string,
	tick bool) keepSignedInBox {

	t.Helper()
	box, _ := f.signInAnsweringForCode(t, browser, authorizeURL, tick)
	return box
}

// signInAnsweringForCode is signInAnswering returning the authorization code the client received.
func (f *deviceFixture) signInAnsweringForCode(t *testing.T, browser *deviceBrowser, authorizeURL string,
	tick bool) (keepSignedInBox, string) {

	t.Helper()
	browser.sessions = nil
	// follow loads target and answers where it redirects to, which must be the path next.
	follow := func(target, next string) string {
		resp := loadPage(t, browser.Client, target)
		defer func() { _ = resp.Body.Close() }()
		return assertRedirect(t, resp, next)
	}
	loc := follow(follow(authorizeURL, "/auth/level1"), "/auth/pwd")
	pwdPage := loadPage(t, browser.Client, loc)
	defer func() { _ = pwdPage.Body.Close() }()
	require.Equal(t, http.StatusOK, pwdPage.StatusCode)
	box := readKeepSignedInBox(t, pwdPage)

	form := url.Values{
		"email":      {f.user.Email},
		"password":   {f.password},
		"ceremonyId": {getCeremonyIDFromPage(t, pwdPage)},
	}
	if tick {
		require.True(t, box.shown, "a box to tick")
		form.Set("keepSignedIn", "true")
	}
	request, err := http.NewRequest(http.MethodPost, loc, strings.NewReader(form.Encode()))
	require.NoError(t, err)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Referer", loc)
	request.Header.Set("Origin", appConfig.AuthServer.BaseURL)
	submitted, err := browser.Do(request)
	require.NoError(t, err)
	_ = submitted.Body.Close()

	loc = follow(follow(assertRedirect(t, submitted, "/auth/level1completed"), "/auth/completed"), "/auth/issue")
	issued := loadPage(t, browser.Client, loc)
	defer func() { _ = issued.Body.Close() }()
	code, _ := getCodeAndStateFromURL(t, issued)
	require.NotEmpty(t, code, "the sign-in reaches the client with a code")
	return box, code
}

// promptLogin is the fixture's authorization request asking for a fresh sign-in.
func (f *deviceFixture) promptLogin() string {
	return f.authorizeURL() + "&prompt=login"
}

// assertSignedInCookies holds every sign-in cookie /auth/completed and the steps after it wrote to
// outliving the browser, for the seeded kept maximum lifetime, or to ending with it.
func assertSignedInCookies(t *testing.T, signedIn []observedDeviceCookie, outlivesTheBrowser bool) {
	t.Helper()
	for _, set := range signedIn {
		if outlivesTheBrowser {
			assert.InDelta(t, 2592000, set.cookie.MaxAge, 3, "the sign-in cookie outlives the browser, on %v", set.path)
		} else {
			assert.True(t, endsWithTheBrowser(set.cookie),
				"the sign-in cookie ends with the browser, on %v: Max-Age %d, Expires %q",
				set.path, set.cookie.MaxAge, set.cookie.RawExpires)
		}
	}
}

// The page shows the box under Let each user choose alone, and unticked.
func TestKeepMeSignedIn_ThePasswordPageAsksUnderLetEachUserChooseAlone(t *testing.T) {
	for _, mode := range keepSignedInModes {
		t.Run(string(mode), func(t *testing.T) {
			setKeepSignedIn(t, mode)
			f := newDeviceFixture(t)

			box := f.signInAnswering(t, newDeviceBrowser(t), f.authorizeURL(), false)

			assert.Equal(t, mode == record.KeepSignedInAsk, box.shown)
			assert.False(t, box.ticked, "a pre-ticked box is not consent")
		})
	}
}

// Ticked, the sign-in cookie lasts as long as the session; unticked, it ends with the browser. The
// sign-in in progress keeps its 30 minutes and the device cookie its lifetime either way.
func TestKeepMeSignedIn_TheAnswerDecidesTheSignInCookie(t *testing.T) {
	for _, tick := range []bool{true, false} {
		t.Run(map[bool]string{true: "ticked", false: "unticked"}[tick], func(t *testing.T) {
			setKeepSignedIn(t, record.KeepSignedInAsk)
			f := newDeviceFixture(t)
			browser := newDeviceBrowser(t)
			browser.observed = nil

			f.signInAnswering(t, browser, f.authorizeURL(), tick)

			inProgress, signedIn := splitAtCompleted(t, browser.sessions)
			assert.Equal(t, "/auth/completed", signedIn[0].path, "the sign-in cookie is written where the session is bound")
			assertSignedInCookies(t, signedIn, tick)
			for _, set := range inProgress {
				assert.InDelta(t, 1800, set.cookie.MaxAge, 3, "the sign-in in progress keeps its 30 minutes, on %v", set.path)
			}
			wantDeviceMaxAge := 86400
			if tick {
				wantDeviceMaxAge = 2592000
			}
			assert.Equal(t, wantDeviceMaxAge, theDeviceCookieSet(t, browser).cookie.MaxAge,
				"the device cookie takes the session's maximum lifetime")
		})
	}
}

// A single sign-on that reuses the session enters no password, and keeps the answer.
func TestKeepMeSignedIn_ASingleSignOnKeepsTheAnswer(t *testing.T) {
	for _, tick := range []bool{true, false} {
		t.Run(map[bool]string{true: "ticked", false: "unticked"}[tick], func(t *testing.T) {
			setKeepSignedIn(t, record.KeepSignedInAsk)
			f := newDeviceFixture(t)
			browser := newDeviceBrowser(t)
			f.signInAnswering(t, browser, f.authorizeURL(), tick)

			browser.sessions = nil
			f.signOnAgain(t, browser)

			require.NotEmpty(t, browser.sessions, "the single sign-on writes the session cookie")
			assertSignedInCookies(t, browser.sessions, tick)
			assert.Len(t, f.storedSessions(t), 1, "the session is the same one, reused")
		})
	}
}

// A password entered again over the session (prompt=login) asks again, and the new answer replaces
// the old one from /auth/completed on.
func TestKeepMeSignedIn_PromptLoginReplacesTheAnswer(t *testing.T) {
	for _, tc := range []struct {
		name          string
		first, second bool
	}{
		{"ticked, then unticked", true, false},
		{"unticked, then ticked", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setKeepSignedIn(t, record.KeepSignedInAsk)
			f := newDeviceFixture(t)
			browser := newDeviceBrowser(t)
			f.signInAnswering(t, browser, f.authorizeURL(), tc.first)

			box := f.signInAnswering(t, browser, f.promptLogin(), tc.second)

			assert.Equal(t, keepSignedInBox{shown: true}, box, "asked again, unticked")
			_, signedIn := splitAtCompleted(t, browser.sessions)
			assertSignedInCookies(t, signedIn, tc.second)
			assert.Len(t, f.storedSessions(t), 1, "the session is the same one, reused")

			browser.sessions = nil
			f.signOnAgain(t, browser)
			assertSignedInCookies(t, browser.sessions, tc.second)
		})
	}
}

// A password entered under Always or Never shows no box and leaves the session with no answer: back
// under Let each user choose, the session counts as unticked, whatever an earlier sign-in ticked.
func TestKeepMeSignedIn_APasswordEnteredWithNoBoxLeavesNoAnswer(t *testing.T) {
	for _, mode := range []record.KeepSignedIn{record.KeepSignedInAlways, record.KeepSignedInNever} {
		t.Run(string(mode), func(t *testing.T) {
			setKeepSignedIn(t, record.KeepSignedInAsk)
			f := newDeviceFixture(t)
			browser := newDeviceBrowser(t)
			f.signInAnswering(t, browser, f.authorizeURL(), true)

			setKeepSignedIn(t, mode)
			box := f.signInAnswering(t, browser, f.promptLogin(), false)
			require.False(t, box.shown, "no box")

			setKeepSignedIn(t, record.KeepSignedInAsk)
			browser.sessions = nil
			f.signOnAgain(t, browser)

			require.NotEmpty(t, browser.sessions, "the single sign-on writes the session cookie")
			assertSignedInCookies(t, browser.sessions, false)
		})
	}
}

// A user holding an administrative permission—directly, through a role, or through a group (its
// own permissions or its roles)—never gets a sign-in cookie that outlives the browser (#778, #1107
// decision 7, #1116 decision 10): neither with Keep me signed in ticked under Let each user choose
// nor under Always, on the sign-in's own answer or on a later page request that refreshes the
// browser session and rewrites the cookie.
func TestKeepMeSignedIn_AdministratorsNeverGetAPersistentCookie(t *testing.T) {
	for _, tc := range []struct {
		name      string
		mode      record.KeepSignedIn
		tick      bool
		route     string // "direct", "group", "role", "group_role"
		permIdent string
	}{
		{
			name:      "direct manage permission, box ticked under ask",
			mode:      record.KeepSignedInAsk,
			tick:      true,
			route:     "direct",
			permIdent: builtin.ManagePermissionIdentifier,
		},
		{
			name:      "group admin-read permission, under always",
			mode:      record.KeepSignedInAlways,
			tick:      false,
			route:     "group",
			permIdent: builtin.AdminReadPermissionIdentifier,
		},
		{
			name:      "direct role manage permission, box ticked under ask",
			mode:      record.KeepSignedInAsk,
			tick:      true,
			route:     "role",
			permIdent: builtin.ManagePermissionIdentifier,
		},
		{
			name:      "group role admin-read permission, under always",
			mode:      record.KeepSignedInAlways,
			tick:      false,
			route:     "group_role",
			permIdent: builtin.AdminReadPermissionIdentifier,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setKeepSignedIn(t, tc.mode)
			f := newDeviceFixture(t)
			permID := authServerPermissionID(t, tc.permIdent)
			switch tc.route {
			case "direct":
				require.NoError(t, database.CreateUserPermission(context.Background(), nil, &record.UserPermission{
					UserID:       f.user.ID,
					PermissionID: permID,
				}))
			case "group":
				groupID := newGroupHolding(t, permID)
				require.NoError(t, database.CreateUserGroup(context.Background(), nil, &record.UserGroup{
					UserID:  f.user.ID,
					GroupID: groupID,
				}))
			case "role":
				role := createTestRoleWithPermissions(t, permID)
				require.NoError(t, database.CreateUserRole(context.Background(), nil, &record.UserRole{
					UserID: f.user.ID,
					RoleID: role.ID,
				}))
			case "group_role":
				role := createTestRoleWithPermissions(t, permID)
				groupID := newGroupHolding(t)
				require.NoError(t, database.CreateGroupRole(context.Background(), nil, &record.GroupRole{
					GroupID: groupID,
					RoleID:  role.ID,
				}))
				require.NoError(t, database.CreateUserGroup(context.Background(), nil, &record.UserGroup{
					UserID:  f.user.ID,
					GroupID: groupID,
				}))
			}

			browser := newDeviceBrowser(t)
			box := f.signInAnswering(t, browser, f.authorizeURL(), tc.tick)
			assert.Equal(t, tc.mode == record.KeepSignedInAsk, box.shown)

			_, signedIn := splitAtCompleted(t, browser.sessions)
			assertSignedInCookies(t, signedIn, false)

			sessions := f.storedSessions(t)
			require.Len(t, sessions, 1)
			assert.False(t, sessions[0].KeepSignedIn, "administrator's session is recorded as unticked")

			// Make the browser session row stale so the next page request touches it and rewrites
			// the session cookie, verifying the never-outlives mark still overrides the mode.
			cookie := signedIn[len(signedIn)-1].cookie
			hash := hashutil.HashString(decodeSessionIdentifier(t, cookie))
			now := time.Now().UTC()
			touched, err := database.TouchBrowserSession(context.Background(), nil,
				sessionkeys.AuthServerSessionName, hash, now.Add(-time.Minute), now.Add(5*time.Minute))
			require.NoError(t, err)
			require.True(t, touched, "the signed-in session has a row")
			staleRow := readBrowserSessionRow(t, hash)

			resp := getWithSessionCookie(t, appConfig.AuthServer.BaseURL+"/auth/logout/declined", cookie)
			require.Equal(t, http.StatusOK, resp.StatusCode)

			row := readBrowserSessionRow(t, hash)
			assert.True(t, row.LastAccessed.After(staleRow.LastAccessed), "the row was touched")
			var reissued []*http.Cookie
			for _, set := range resp.Cookies() {
				if set.Name == browserSessionCookieName() {
					reissued = append(reissued, set)
				}
			}
			require.Len(t, reissued, 1, "the page request rewrites the session cookie")
			assert.True(t, endsWithTheBrowser(reissued[0]),
				"the rewritten cookie still ends with the browser: Max-Age %d, Expires %q",
				reissued[0].MaxAge, reissued[0].RawExpires)
			assert.NotEmpty(t, reissued[0].Value, "still naming the session")
		})
	}
}

// Under Let each user choose, a session whose user ticked Keep me signed in keeps working past the
// regular idle timeout (2h) and past the regular maximum lifetime (24h) — for single sign-on,
// prompt=none, and a normal refresh token — while an unticked session stops working at both
// boundaries (#1107 decision 3). Time passes by moving both the user session and browser session
// timestamps back without sleeping.
func TestKeepMeSignedIn_KeptSessionWorksPastRegularLifetimesAndUntickedDoesNot(t *testing.T) {
	// Seeded defaults: regular 7200s (2h) idle / 86400s (24h) max; kept 604800s (7d) idle / 2592000s (30d) max.
	const keptMaxSeconds = 2592000

	scenarios := []struct {
		name           string
		shift          time.Duration
		rewindPerCheck bool // keep LastAccessed past the 2h regular idle after each check that bumps it
	}{
		{
			name:           "past regular idle timeout",
			shift:          3 * time.Hour, // 3h > 2h regular idle, < 24h regular max (even across 3 shifts = 9h), < 7d kept idle
			rewindPerCheck: true,
		},
		{
			name:           "past regular maximum lifetime",
			shift:          25 * time.Hour, // 25h > 24h regular max, < 7d kept idle, < 30d kept max
			rewindPerCheck: false,
		},
	}

	for _, sc := range scenarios {
		for _, tick := range []bool{true, false} {
			name := sc.name + "/" + map[bool]string{true: "ticked", false: "unticked"}[tick]
			t.Run(name, func(t *testing.T) {
				setKeepSignedIn(t, record.KeepSignedInAsk)
				f := newDeviceFixture(t)
				browser := newDeviceBrowser(t)
				browser.observed = nil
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

				rewindSessionTimestamps(t, sessionIdentifier, browserHash, sc.shift)
				totalShift := sc.shift

				// 1. prompt=none
				silentResp, err := browser.Get(f.authorizeURL() + "&prompt=none")
				require.NoError(t, err)
				defer func() { _ = silentResp.Body.Close() }()
				if tick {
					issueLoc := assertRedirect(t, silentResp, "/auth/issue")
					issued := loadPage(t, browser.Client, issueLoc)
					defer func() { _ = issued.Body.Close() }()
					require.Equal(t, http.StatusFound, issued.StatusCode)
					loc, locErr := issued.Location()
					require.NoError(t, locErr)
					assert.True(t, strings.HasPrefix(loc.String(), f.redirectURI.URI), "back at the client")
					assert.Empty(t, loc.Query().Get("error"), "kept session must not answer login_required")
					assert.NotEmpty(t, loc.Query().Get("code"), "kept session issues a code on prompt=none")
				} else {
					require.Equal(t, http.StatusFound, silentResp.StatusCode)
					loc, locErr := silentResp.Location()
					require.NoError(t, locErr)
					assert.True(t, strings.HasPrefix(loc.String(), f.redirectURI.URI), "back at the client")
					assert.Equal(t, "login_required", loc.Query().Get("error"),
						"unticked session answers login_required on prompt=none")
				}

				if tick && sc.rewindPerCheck {
					rewindSessionTimestamps(t, sessionIdentifier, browserHash, sc.shift)
					totalShift += sc.shift
				}

				// 2. Ordinary single sign-on
				if tick {
					browser.sessions = nil
					f.signOnAgain(t, browser)
					require.NotEmpty(t, browser.sessions, "the single sign-on writes the session cookie")
					wantRemaining := keptMaxSeconds - int(totalShift.Seconds())
					for _, set := range browser.sessions {
						assert.InDelta(t, wantRemaining, set.cookie.MaxAge, 5,
							"kept cookie tracks time left until creation + kept max lifetime, on %v", set.path)
					}
				} else {
					ssoResp, ssoErr := browser.Get(f.authorizeURL())
					require.NoError(t, ssoErr)
					defer func() { _ = ssoResp.Body.Close() }()
					assertRedirect(t, ssoResp, "/auth/level1")
				}

				if tick && sc.rewindPerCheck {
					rewindSessionTimestamps(t, sessionIdentifier, browserHash, sc.shift)
				}

				// 3. Normal refresh token
				refreshed := postToTokenEndpoint(t, appClient, appConfig.AuthServer.BaseURL+"/auth/token/", url.Values{
					"grant_type":    {"refresh_token"},
					"client_id":     {f.client.ClientIdentifier},
					"client_secret": {f.clientSecret},
					"refresh_token": {refreshToken},
				})
				if tick {
					assert.NotEmpty(t, refreshed["access_token"], "kept session's refresh succeeds")
					assert.NotEmpty(t, refreshed["refresh_token"], "kept session's refresh rotates token")
					after := f.storedSessions(t)
					require.Len(t, after, 1, "the same kept user session stayed alive throughout")
					assert.Equal(t, sessionIdentifier, after[0].SessionIdentifier)
				} else {
					assert.Equal(t, "invalid_grant", refreshed["error"], "unticked session's refresh is refused")
					assert.Empty(t, refreshed["access_token"])
				}
			})
		}
	}
}

// Shortening a kept session by switching modes must not discard the next client authorization
// request (#1107 decision 3): a kept browser row older than the regular maximum (25h > 24h) that
// was touched within the 10-second touch threshold skips Get's touch, so AddAuthContext's save is
// the first write to recompute its deadline. That write treats the row as expired and saves the new
// authorization in a fresh sign-in-in-progress row, so /auth/level1 finds the ceremony and password
// entry completes the original client's authorization instead of redirecting to Account Profile.
func TestKeepMeSignedIn_ShorteningAKeptSessionPreservesTheNextAuthorization(t *testing.T) {
	setKeepSignedIn(t, record.KeepSignedInAsk)
	f := newDeviceFixture(t)
	browser := newDeviceBrowser(t)

	f.signInAnswering(t, browser, f.authorizeURL(), true)

	sessions := f.storedSessions(t)
	require.Len(t, sessions, 1)
	oldBrowserID := decodeSessionIdentifier(t, requireSessionCookie(t, browser.Client))
	oldBrowserHash := hashutil.HashString(oldBrowserID)

	// Move the user session and browser session creation back 25h (past the 24h regular max, within
	// the 30d kept max), while keeping the browser row recently touched (2s ago, inside the 10s
	// TouchThreshold) and its stored expires_at in the future.
	ctx := context.Background()
	now := time.Now().UTC()
	userSession, err := database.GetUserSessionBySessionIdentifier(ctx, nil, sessions[0].SessionIdentifier)
	require.NoError(t, err)
	require.NotNil(t, userSession)
	userSession.Started = now.Add(-25 * time.Hour)
	userSession.LastAccessed = now.Add(-2 * time.Second)
	require.NoError(t, database.UpdateUserSession(ctx, nil, userSession))

	oldRow := readBrowserSessionRow(t, oldBrowserHash)
	engine := commondbEngine(t)
	result, err := engine.ExecSQL(ctx, nil, rewindBrowserSessionSQL[engine.Dialect],
		sql.NullTime{Time: now.Add(-25 * time.Hour), Valid: true},
		now.Add(-2*time.Second),
		oldRow.ExpiresAt,
		sessionkeys.AuthServerSessionName,
		oldBrowserHash,
	)
	require.NoError(t, err)
	affected, err := result.RowsAffected()
	require.NoError(t, err)
	require.Equal(t, int64(1), affected)

	setKeepSignedIn(t, record.KeepSignedInNever)

	browser.sessions = nil
	_, code := f.signInAnsweringForCode(t, browser,
		f.authorizeURLFor("openid", oauth.GeneratePKCECodeChallenge(testCodeVerifier)), false)
	assert.NotEmpty(t, code, "the original client authorization completes and issues a code")

	newBrowserID := decodeSessionIdentifier(t, requireSessionCookie(t, browser.Client))
	assert.NotEqual(t, oldBrowserID, newBrowserID, "the expired row was replaced by a fresh browser session")

	goneRow, err := database.GetBrowserSessionByOwnerAndSessionIDHash(ctx, nil,
		sessionkeys.AuthServerSessionName, oldBrowserHash, time.Now().UTC())
	require.NoError(t, err)
	assert.Nil(t, goneRow, "the old expired browser row is gone")
}
