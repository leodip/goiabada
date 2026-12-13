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
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/otp/otptest"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/sessionkeys"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/hashutil"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The post-authentication "Stay signed in on this browser?" question, observed on the wire
// (#1167): under Let each user choose, the password page carries no checkbox and a non-administrator
// pauses at /auth/keep-signed-in after authentication (including OTP or recovery codes) and before
// session binding, legal acceptance or consent. Choosing Yes or No decides whether the sign-in
// cookie /auth/completed writes, and every write after it, outlives the browser within the kept
// lifetimes. Administrators, single sign-on, silent requests and the Always and Never modes skip
// the question.

// keepSignedInJourney records what a password sign-in observed on the wire.
type keepSignedInJourney struct {
	pwdHadCheckbox   bool
	questionAsked    bool
	questionCeremony string
}

// pageHasKeepSignedInCheckbox checks whether a password page carries the removed keepSignedIn
// checkbox, preserving the response body for the next reader.
func pageHasKeepSignedInCheckbox(t *testing.T, pwdPage *http.Response) bool {
	t.Helper()
	body, err := io.ReadAll(pwdPage.Body)
	require.NoError(t, err)
	pwdPage.Body = io.NopCloser(strings.NewReader(string(body)))
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(string(body)))
	require.NoError(t, err)
	return doc.Find(`form input[name="keepSignedIn"]`).Length() > 0
}

// signInAnswering signs the fixture's user in on browser through authorizeURL with the password.
// When /auth/completed redirects to /auth/keep-signed-in, it answers "yes" (keep=true) or "no"
// (keep=false) using the real form's ceremonyId and returns to /auth/completed.
func (f *deviceFixture) signInAnswering(t *testing.T, browser *deviceBrowser, authorizeURL string,
	keep bool) keepSignedInJourney {

	t.Helper()
	journey, _ := f.signInAnsweringForCode(t, browser, authorizeURL, keep)
	return journey
}

// signInAnsweringForCode is signInAnswering returning the authorization code the client received.
func (f *deviceFixture) signInAnsweringForCode(t *testing.T, browser *deviceBrowser, authorizeURL string,
	keep bool) (keepSignedInJourney, string) {

	t.Helper()
	return f.signInWithQuestionHook(t, browser, authorizeURL, keep, nil)
}

// signInWithQuestionHook runs a password sign-in and, if /auth/keep-signed-in is shown, calls
// whileOpen before submitting the answer so a test can assert no early bind or mutate permissions
// or settings while the question page is open.
func (f *deviceFixture) signInWithQuestionHook(t *testing.T, browser *deviceBrowser, authorizeURL string,
	keep bool, whileOpen func(keepPage *http.Response, keepLoc string)) (keepSignedInJourney, string) {

	t.Helper()
	browser.sessions = nil
	follow := func(target, next string) string {
		resp := loadPageRaw(t, browser.Client, target)
		defer func() { _ = resp.Body.Close() }()
		return assertRedirect(t, resp, next)
	}
	pwdLoc := follow(follow(authorizeURL, "/auth/level1"), "/auth/pwd")
	pwdPage := loadPageRaw(t, browser.Client, pwdLoc)
	defer func() { _ = pwdPage.Body.Close() }()
	require.Equal(t, http.StatusOK, pwdPage.StatusCode)
	journey := keepSignedInJourney{
		pwdHadCheckbox: pageHasKeepSignedInCheckbox(t, pwdPage),
	}
	pwdCeremonyID := getCeremonyIDFromPage(t, pwdPage)

	form := url.Values{
		"email":      {f.user.Email},
		"password":   {f.password},
		"ceremonyId": {pwdCeremonyID},
	}
	request, err := http.NewRequest(http.MethodPost, pwdLoc, strings.NewReader(form.Encode()))
	require.NoError(t, err)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Referer", pwdLoc)
	request.Header.Set("Origin", appConfig.AuthServer.BaseURL)
	submitted, err := browser.Do(request)
	require.NoError(t, err)
	_ = submitted.Body.Close()

	completedLoc := follow(assertRedirect(t, submitted, "/auth/level1completed"), "/auth/completed")
	completedResp := loadPageRaw(t, browser.Client, completedLoc)
	require.Equal(t, http.StatusFound, completedResp.StatusCode)
	nextURL, err := url.Parse(completedResp.Header.Get("Location"))
	require.NoError(t, err)

	if nextURL.Path == "/auth/keep-signed-in" {
		keepLoc := assertRedirect(t, completedResp, "/auth/keep-signed-in")
		_ = completedResp.Body.Close()
		journey.questionAsked = true
		journey.questionCeremony = nextURL.Query().Get(ceremony.QueryParameter)
		assert.Equal(t, pwdCeremonyID, journey.questionCeremony, "the question keeps the same ceremony ID")

		keepPage := loadPageRaw(t, browser.Client, keepLoc)
		require.Equal(t, http.StatusOK, keepPage.StatusCode)
		if whileOpen != nil {
			whileOpen(keepPage, keepLoc)
		}
		answer := "no"
		if keep {
			answer = "yes"
		}
		postResp := submitKeepSignedInAnswer(t, browser.Client, keepLoc, keepPage, answer)
		_ = keepPage.Body.Close()

		returnLoc := assertRedirect(t, postResp, "/auth/completed")
		_ = postResp.Body.Close()
		returnedURL, parseErr := url.Parse(returnLoc)
		require.NoError(t, parseErr)
		assert.Equal(t, pwdCeremonyID, returnedURL.Query().Get(ceremony.QueryParameter), "returning to /auth/completed keeps the same ceremony ID")

		completedResp = loadPageRaw(t, browser.Client, returnLoc)
	}

	issueLoc := assertRedirect(t, completedResp, "/auth/issue")
	_ = completedResp.Body.Close()
	issued := loadPageRaw(t, browser.Client, issueLoc)
	defer func() { _ = issued.Body.Close() }()
	code, _ := getCodeAndStateFromURL(t, issued)
	require.NotEmpty(t, code, "the sign-in reaches the client with a code")
	return journey, code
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

// The password page never shows a checkbox under any mode, and /auth/keep-signed-in is asked
// under Let each user choose alone, pausing before any session or device cookie is created (#1167).
func TestKeepMeSignedIn_AsksPostAuthQuestionUnderLetEachUserChooseAlone(t *testing.T) {
	for _, mode := range keepSignedInModes {
		t.Run(string(mode), func(t *testing.T) {
			setKeepSignedIn(t, mode)
			f := newDeviceFixture(t)
			browser := newDeviceBrowser(t)
			browser.observed = nil

			journey, _ := f.signInWithQuestionHook(t, browser, f.authorizeURL(), false, func(_ *http.Response, _ string) {
				assert.Empty(t, f.storedSessions(t), "no user session is created while paused on /auth/keep-signed-in")
				assert.Empty(t, browser.observed, "no device cookie is written while paused on /auth/keep-signed-in")
			})

			assert.False(t, journey.pwdHadCheckbox, "password page never renders a keepSignedIn checkbox")
			assert.Equal(t, mode == record.KeepSignedInAsk, journey.questionAsked)
		})
	}
}

// Yes keeps the sign-in cookie for the kept maximum lifetime and records keep_signed_in=true on
// the user session; No ends it with the browser and records keep_signed_in=false. The sign-in in
// progress keeps its 30 minutes and the device cookie takes the resulting maximum lifetime.
func TestKeepMeSignedIn_TheAnswerDecidesTheSignInCookie(t *testing.T) {
	for _, keep := range []bool{true, false} {
		t.Run(map[bool]string{true: "yes", false: "no"}[keep], func(t *testing.T) {
			setKeepSignedIn(t, record.KeepSignedInAsk)
			f := newDeviceFixture(t)
			browser := newDeviceBrowser(t)
			browser.observed = nil

			journey := f.signInAnswering(t, browser, f.authorizeURL(), keep)
			require.True(t, journey.questionAsked)

			inProgress, signedIn := splitAtCompleted(t, browser.sessions)
			assert.Equal(t, "/auth/completed", signedIn[0].path, "the sign-in cookie is written where the session is bound")
			assertSignedInCookies(t, signedIn, keep)
			for _, set := range inProgress {
				assert.InDelta(t, 1800, set.cookie.MaxAge, 3, "the sign-in in progress keeps its 30 minutes, on %v", set.path)
			}
			wantDeviceMaxAge := 86400
			if keep {
				wantDeviceMaxAge = 2592000
			}
			assert.Equal(t, wantDeviceMaxAge, theDeviceCookieSet(t, browser).cookie.MaxAge,
				"the device cookie takes the session's maximum lifetime")

			sessions := f.storedSessions(t)
			require.Len(t, sessions, 1)
			assert.Equal(t, keep, sessions[0].KeepSignedIn)
		})
	}
}

// The question appears after OTP (and recovery codes) and before legal acceptance and consent (#1167).
func TestKeepMeSignedIn_OrderingAfterOTPAndBeforeLegalAndConsent(t *testing.T) {
	setKeepSignedIn(t, record.KeepSignedInAsk)

	// 1. After OTP and before consent on a level2_mandatory client with consent required.
	f := newDeviceFixture(t)
	f.client.DefaultACRLevel = record.ACRLevel2Mandatory
	f.client.ConsentRequired = true
	require.NoError(t, database.UpdateClient(context.Background(), nil, f.client))

	secret := "JBSWY3DPEHPK3PXP"
	encSecret, err := dataCipher.Encrypt(secret)
	require.NoError(t, err)
	f.user.OTPEnabled = true
	f.user.OTPSecretEncrypted = encSecret
	f.user.OTPConfigGeneration = 1
	require.NoError(t, database.UpdateUser(context.Background(), nil, f.user))

	browser := newDeviceBrowser(t)
	follow := func(target, next string) string {
		resp := loadPageRaw(t, browser.Client, target)
		defer func() { _ = resp.Body.Close() }()
		return assertRedirect(t, resp, next)
	}

	pwdLoc := follow(follow(f.authorizeURL(), "/auth/level1"), "/auth/pwd")
	pwdPage := loadPageRaw(t, browser.Client, pwdLoc)
	resp := authenticateWithPassword(t, browser.Client, pwdLoc, pwdPage, f.user.Email, f.password)
	_ = pwdPage.Body.Close()

	otpLoc := follow(follow(assertRedirect(t, resp, "/auth/level1completed"), "/auth/level2"), "/auth/otp")
	_ = resp.Body.Close()
	otpPage := loadPageRaw(t, browser.Client, otpLoc)
	otpResp := authenticateWithOTP(t, browser.Client, otpLoc, otpPage, otptest.Code(t, secret, time.Now()))
	_ = otpPage.Body.Close()

	completedLoc := assertRedirect(t, otpResp, "/auth/completed")
	_ = otpResp.Body.Close()
	completedResp := loadPageRaw(t, browser.Client, completedLoc)
	keepLoc := assertRedirect(t, completedResp, "/auth/keep-signed-in")
	_ = completedResp.Body.Close()
	assert.Empty(t, f.storedSessions(t), "no session bound yet while on /auth/keep-signed-in after OTP")

	// Submit an invalid answer first: HTTP 400 with alert, no state advance, immediate valid retry.
	keepPage := loadPageRaw(t, browser.Client, keepLoc)
	require.Equal(t, http.StatusOK, keepPage.StatusCode)
	badResp := submitKeepSignedInAnswer(t, browser.Client, keepLoc, keepPage, "bogus")
	_ = keepPage.Body.Close()
	require.Equal(t, http.StatusBadRequest, badResp.StatusCode)
	assert.Empty(t, f.storedSessions(t), "invalid answer binds no session")

	retryResp := submitKeepSignedInAnswer(t, browser.Client, keepLoc, badResp, "yes")
	_ = badResp.Body.Close()
	completedLoc2 := assertRedirect(t, retryResp, "/auth/completed")
	_ = retryResp.Body.Close()

	completedResp2 := loadPageRaw(t, browser.Client, completedLoc2)
	consentLoc := assertRedirect(t, completedResp2, "/auth/consent")
	_ = completedResp2.Body.Close()
	assert.NotEmpty(t, consentLoc)
	sessions := f.storedSessions(t)
	require.Len(t, sessions, 1)
	assert.True(t, sessions[0].KeepSignedIn)
}

// A single sign-on that reuses the session enters no password, skips the question, and keeps the answer.
func TestKeepMeSignedIn_ASingleSignOnKeepsTheAnswer(t *testing.T) {
	for _, keep := range []bool{true, false} {
		t.Run(map[bool]string{true: "yes", false: "no"}[keep], func(t *testing.T) {
			setKeepSignedIn(t, record.KeepSignedInAsk)
			f := newDeviceFixture(t)
			browser := newDeviceBrowser(t)
			f.signInAnswering(t, browser, f.authorizeURL(), keep)

			browser.sessions = nil
			f.signOnAgain(t, browser)

			require.NotEmpty(t, browser.sessions, "the single sign-on writes the session cookie")
			assertSignedInCookies(t, browser.sessions, keep)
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
		{"yes, then no", true, false},
		{"no, then yes", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setKeepSignedIn(t, record.KeepSignedInAsk)
			f := newDeviceFixture(t)
			browser := newDeviceBrowser(t)
			f.signInAnswering(t, browser, f.authorizeURL(), tc.first)

			journey := f.signInAnswering(t, browser, f.promptLogin(), tc.second)

			assert.True(t, journey.questionAsked, "asked again on prompt=login")
			_, signedIn := splitAtCompleted(t, browser.sessions)
			assertSignedInCookies(t, signedIn, tc.second)
			assert.Len(t, f.storedSessions(t), 1, "the session is the same one, reused")

			browser.sessions = nil
			f.signOnAgain(t, browser)
			assertSignedInCookies(t, browser.sessions, tc.second)
		})
	}
}

// A password entered under Always or Never skips the question and leaves the session with no
// answer: back under Let each user choose, the session ends with the browser, whatever an earlier
// sign-in chose.
func TestKeepMeSignedIn_APasswordEnteredOutsideAskLeavesNoAnswer(t *testing.T) {
	for _, mode := range []record.KeepSignedIn{record.KeepSignedInAlways, record.KeepSignedInNever} {
		t.Run(string(mode), func(t *testing.T) {
			setKeepSignedIn(t, record.KeepSignedInAsk)
			f := newDeviceFixture(t)
			browser := newDeviceBrowser(t)
			f.signInAnswering(t, browser, f.authorizeURL(), true)

			setKeepSignedIn(t, mode)
			journey := f.signInAnswering(t, browser, f.promptLogin(), false)
			require.False(t, journey.questionAsked, "no question outside Ask")

			setKeepSignedIn(t, record.KeepSignedInAsk)
			browser.sessions = nil
			f.signOnAgain(t, browser)

			require.NotEmpty(t, browser.sessions, "the single sign-on writes the session cookie")
			assertSignedInCookies(t, browser.sessions, false)
		})
	}
}

// Changing Ask to Never or Always while /auth/keep-signed-in is open discards a submitted Yes at
// binding: switching back to Ask and forcing a later cookie write shows the discarded answer stays
// gone (#1167 decision 8).
func TestKeepMeSignedIn_ModeChangedWhileQuestionIsOpenDiscardsYes(t *testing.T) {
	for _, switchedTo := range []record.KeepSignedIn{record.KeepSignedInNever, record.KeepSignedInAlways} {
		t.Run(string(switchedTo), func(t *testing.T) {
			setKeepSignedIn(t, record.KeepSignedInAsk)
			f := newDeviceFixture(t)
			browser := newDeviceBrowser(t)

			journey, _ := f.signInWithQuestionHook(t, browser, f.authorizeURL(), true, func(_ *http.Response, _ string) {
				setKeepSignedIn(t, switchedTo)
			})
			require.True(t, journey.questionAsked)

			sessions := f.storedSessions(t)
			require.Len(t, sessions, 1)
			assert.False(t, sessions[0].KeepSignedIn, "discarded Yes records keep_signed_in=false")

			setKeepSignedIn(t, record.KeepSignedInAsk)
			browser.sessions = nil
			f.signOnAgain(t, browser)

			require.NotEmpty(t, browser.sessions, "the single sign-on writes the session cookie")
			assertSignedInCookies(t, browser.sessions, false)
		})
	}
}

// A user holding an administrative permission—directly, through a role, or through a group (its
// own permissions or its roles)—is never asked the question and never gets a persistent cookie
// (#778, #1107 decision 7, #1116 decision 10, #1167 decision 2).
func TestKeepMeSignedIn_AdministratorsNeverSeeQuestionOrGetPersistentCookie(t *testing.T) {
	for _, tc := range []struct {
		name      string
		mode      record.KeepSignedIn
		route     string // "direct", "group", "role", "group_role"
		permIdent string
	}{
		{
			name:      "direct manage permission under ask",
			mode:      record.KeepSignedInAsk,
			route:     "direct",
			permIdent: builtin.ManagePermissionIdentifier,
		},
		{
			name:      "group admin-read permission under always",
			mode:      record.KeepSignedInAlways,
			route:     "group",
			permIdent: builtin.AdminReadPermissionIdentifier,
		},
		{
			name:      "direct role manage permission under ask",
			mode:      record.KeepSignedInAsk,
			route:     "role",
			permIdent: builtin.ManagePermissionIdentifier,
		},
		{
			name:      "group role admin-read permission under always",
			mode:      record.KeepSignedInAlways,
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
			journey := f.signInAnswering(t, browser, f.authorizeURL(), true)
			assert.False(t, journey.pwdHadCheckbox)
			assert.False(t, journey.questionAsked, "administrators skip /auth/keep-signed-in")

			_, signedIn := splitAtCompleted(t, browser.sessions)
			assertSignedInCookies(t, signedIn, false)

			sessions := f.storedSessions(t)
			require.Len(t, sessions, 1)
			assert.False(t, sessions[0].KeepSignedIn, "administrator's session is recorded as false")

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

// Granting an administrative permission while /auth/keep-signed-in is open overrides even a
// submitted Yes at final session binding (#1167 decision 8).
func TestKeepMeSignedIn_AdminGrantWhileQuestionIsOpenOverridesYes(t *testing.T) {
	setKeepSignedIn(t, record.KeepSignedInAsk)
	f := newDeviceFixture(t)
	browser := newDeviceBrowser(t)

	journey, _ := f.signInWithQuestionHook(t, browser, f.authorizeURL(), true, func(_ *http.Response, _ string) {
		permID := authServerPermissionID(t, builtin.AdminReadPermissionIdentifier)
		require.NoError(t, database.CreateUserPermission(context.Background(), nil, &record.UserPermission{
			UserID:       f.user.ID,
			PermissionID: permID,
		}))
	})
	require.True(t, journey.questionAsked)

	_, signedIn := splitAtCompleted(t, browser.sessions)
	assertSignedInCookies(t, signedIn, false)

	sessions := f.storedSessions(t)
	require.Len(t, sessions, 1)
	assert.False(t, sessions[0].KeepSignedIn, "final admin override wins over submitted Yes")
}

// Under Let each user choose, a session whose user chose Yes keeps working past the regular idle
// timeout (2h) and past the regular maximum lifetime (24h) — for single sign-on, prompt=none, and
// a normal refresh token — while a No session stops working at both boundaries (#1107 decision 3).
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
		for _, keep := range []bool{true, false} {
			name := sc.name + "/" + map[bool]string{true: "yes", false: "no"}[keep]
			t.Run(name, func(t *testing.T) {
				setKeepSignedIn(t, record.KeepSignedInAsk)
				f := newDeviceFixture(t)
				browser := newDeviceBrowser(t)
				browser.observed = nil
				appClient := createHTTPClient(t)

				_, code := f.signInAnsweringForCode(t, browser,
					f.authorizeURLFor("openid", oauth.GeneratePKCECodeChallenge(testCodeVerifier)), keep)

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
				if keep {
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
						"No session answers login_required on prompt=none")
				}

				if keep && sc.rewindPerCheck {
					rewindSessionTimestamps(t, sessionIdentifier, browserHash, sc.shift)
					totalShift += sc.shift
				}

				// 2. Ordinary single sign-on
				if keep {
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

				if keep && sc.rewindPerCheck {
					rewindSessionTimestamps(t, sessionIdentifier, browserHash, sc.shift)
				}

				// 3. Normal refresh token
				refreshed := postToTokenEndpoint(t, appClient, appConfig.AuthServer.BaseURL+"/auth/token/", url.Values{
					"grant_type":    {"refresh_token"},
					"client_id":     {f.client.ClientIdentifier},
					"client_secret": {f.clientSecret},
					"refresh_token": {refreshToken},
				})
				if keep {
					assert.NotEmpty(t, refreshed["access_token"], "kept session's refresh succeeds")
					assert.NotEmpty(t, refreshed["refresh_token"], "kept session's refresh rotates token")
					after := f.storedSessions(t)
					require.Len(t, after, 1, "the same kept user session stayed alive throughout")
					assert.Equal(t, sessionIdentifier, after[0].SessionIdentifier)
				} else {
					assert.Equal(t, "invalid_grant", refreshed["error"], "No session's refresh is refused")
					assert.Empty(t, refreshed["access_token"])
				}
			})
		}
	}
}

// Shortening a kept session by switching modes must not discard the next client authorization
// request (#1107 decision 3).
func TestKeepMeSignedIn_ShorteningAKeptSessionPreservesTheNextAuthorization(t *testing.T) {
	setKeepSignedIn(t, record.KeepSignedInAsk)
	f := newDeviceFixture(t)
	browser := newDeviceBrowser(t)

	f.signInAnswering(t, browser, f.authorizeURL(), true)

	sessions := f.storedSessions(t)
	require.Len(t, sessions, 1)
	oldBrowserID := decodeSessionIdentifier(t, requireSessionCookie(t, browser.Client))
	oldBrowserHash := hashutil.HashString(oldBrowserID)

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

// Keep unused import check clean when fake is used by other helpers.
var _ = fake.LetterN
