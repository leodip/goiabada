package integration

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/PuerkitoBio/goquery"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/otp/otptest"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func parseRememberBrowserOfferFromHTML(t *testing.T, body string) (ceremonyID, offerID, labelText string, hasCheckbox bool) {
	t.Helper()
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(body))
	require.NoError(t, err)
	ceremonyID = doc.Find(`input[name="ceremonyId"]`).AttrOr("value", "")
	offerID = doc.Find(`input[name="rememberBrowserOffer"]`).AttrOr("value", "")
	cb := doc.Find(`input[type="checkbox"][name="rememberBrowser"]`)
	hasCheckbox = cb.Length() == 1
	if hasCheckbox {
		labelID := cb.AttrOr("aria-labelledby", "")
		if labelID != "" {
			labelText = strings.TrimSpace(doc.Find("#" + labelID).Text())
		}
	}
	return ceremonyID, offerID, labelText, hasCheckbox
}

func readBodyString(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return string(b)
}

func assertRememberedCookieWireAttributes(t *testing.T, resp *http.Response, minMaxAge, maxMaxAge int) *http.Cookie {
	t.Helper()
	var matched []*http.Cookie
	var rawHeaders []string
	for _, hdr := range resp.Header.Values("Set-Cookie") {
		if strings.HasPrefix(hdr, "__Host-authserver_remembered=") {
			rawHeaders = append(rawHeaders, hdr)
		}
	}
	for _, c := range resp.Cookies() {
		if c.Name == "__Host-authserver_remembered" {
			matched = append(matched, c)
		}
	}
	require.Len(t, matched, 1, "expected exactly one __Host-authserver_remembered Set-Cookie header")
	require.Len(t, rawHeaders, 1)
	c := matched[0]
	assert.Equal(t, "/", c.Path)
	assert.Empty(t, c.Domain)
	assert.NotContains(t, rawHeaders[0], "Domain=")
	assert.True(t, c.Secure)
	assert.True(t, c.HttpOnly)
	assert.Equal(t, http.SameSiteLaxMode, c.SameSite)
	assert.GreaterOrEqual(t, c.MaxAge, minMaxAge)
	assert.LessOrEqual(t, c.MaxAge, maxMaxAge)
	_, ok := rememberedbrowser.ParseSecret(c.Value)
	assert.True(t, ok, "cookie value must be a valid 64-hex secret")
	return c
}

// TestRememberBrowser_HTTPSOptInFlowAndPredecessorRotation verifies the end-to-end Slice 7
// opt-in journey over real HTTPS with real middleware, cookie jar, storage, audit capture, and
// RS256 token verification:
//   - closed gate omits the checkbox and ignores forged rememberBrowser POST fields;
//   - eligible HTTPS OTP form shows the unchecked checkbox and fresh hidden offer;
//   - wrong code refusal resets the checkbox and mints a new offer ID, rejecting the old offer;
//   - Stay signed in pause ("yes" and "no") preserves pending opt-in without publishing early;
//   - after completion's final save, __Host-authserver_remembered is published with strict host
//     cookie flags, stored entry matches the cookie digest, genuine grant claims pwd+otp, and
//     remembered_browser_created audit is written with actor_source=sign_in and no logged_in_user;
//   - cross-account opt-in over a recognized predecessor rotates it atomically and audits
//     remembered_browser_forgotten (reason=replaced, initiating_user_id) for the displaced owner
//     (#1172 decisions 1, 2, 3, 4, 5 and 9).
func TestRememberBrowser_HTTPSOptInFlowAndPredecessorRotation(t *testing.T) {
	requireDatabaseAuditLogs(t)

	changeSettings(t, func(settings *record.Settings) {
		settings.RememberBrowserEnabled = true
		settings.RememberBrowserLifetimeDays = 30
		settings.KeepSignedIn = record.KeepSignedInAsk
	})

	t.Run("closed gate omits checkbox and ignores forged opt-in", func(t *testing.T) {
		fx := newHTTPSAuthServerFixture(t, rememberbrowser.ClosedGate())
		client, _, redirectURI := createIsolatedOptionalClient(t, true)
		user, password, otpSecret := createIsolatedOTPEnrolledUser(t)

		browser := fx.newBrowser()
		authResp := fx.loadPageRaw(browser, fx.authorizeURL(
			client, redirectURI.URI, "openid", oauth.GeneratePKCECodeChallenge(testCodeVerifier+"-closed"), fake.LetterN(8), fake.LetterN(8)))
		level1Loc := assertRedirect(t, authResp, "/auth/level1")
		_ = authResp.Body.Close()

		resp := fx.loadPage(browser, level1Loc)
		pwdLoc := assertRedirect(t, resp, "/auth/pwd")
		_ = resp.Body.Close()

		pwdPage := fx.loadPage(browser, pwdLoc)
		resp = fx.submitPassword(browser, pwdLoc, pwdPage, user.Email, password)
		_ = pwdPage.Body.Close()

		level1DoneLoc := assertRedirect(t, resp, "/auth/level1completed")
		_ = resp.Body.Close()
		resp = fx.loadPage(browser, level1DoneLoc)
		level2Loc := assertRedirect(t, resp, "/auth/level2")
		_ = resp.Body.Close()
		resp = fx.loadPage(browser, level2Loc)
		otpLoc := assertRedirect(t, resp, "/auth/otp")
		_ = resp.Body.Close()

		otpPage := fx.loadPage(browser, otpLoc)
		otpHTML := readBodyString(t, otpPage)
		ceremonyID, offerID, _, hasCheckbox := parseRememberBrowserOfferFromHTML(t, otpHTML)
		assert.False(t, hasCheckbox, "closed gate must not render rememberBrowser checkbox")
		assert.Empty(t, offerID, "closed gate must not render rememberBrowserOffer")

		otpCode := otptest.Code(t, otpSecret, time.Now())
		resp = fx.postForm(browser, otpLoc, url.Values{
			"otp":                  {otpCode},
			"ceremonyId":           {ceremonyID},
			"rememberBrowser":      {"yes"},
			"rememberBrowserOffer": {"forged-offer"},
		})
		completedLoc := assertRedirect(t, resp, "/auth/completed")
		_ = resp.Body.Close()

		resp = fx.loadPage(browser, completedLoc)
		issueLoc := assertRedirect(t, resp, "/auth/issue")
		_ = resp.Body.Close()
		assert.Empty(t, cookiesByName(browser.Jar, fx.baseURL, "__Host-authserver_remembered"))

		resp = fx.loadPage(browser, issueLoc)
		_, _ = getCodeAndStateFromURL(t, resp)
		_ = resp.Body.Close()

		entries, err := database.GetRememberedBrowsersByUserID(context.Background(), nil, user.ID)
		require.NoError(t, err)
		assert.Empty(t, entries)
	})

	for _, stayAnswer := range []string{"yes", "no"} {
		t.Run("eligible HTTPS opt-in through Stay signed in "+stayAnswer+" and cross-account replacement", func(t *testing.T) {
			fx := newHTTPSAuthServerFixture(t, rememberbrowser.EnabledGate())
			client, clientSecret, redirectURI := createIsolatedOptionalClient(t, true)
			userA, passwordA, otpSecretA := createIsolatedOTPEnrolledUser(t)
			userB, passwordB, otpSecretB := createIsolatedOTPEnrolledUser(t)

			browser := fx.newBrowser()
			codeVerifier := testCodeVerifier + "-" + fake.LetterN(12)
			codeChallenge := oauth.GeneratePKCECodeChallenge(codeVerifier)
			state := fake.LetterN(10)
			nonce := fake.LetterN(10)

			// Step 1: Authorize -> password -> level2 -> GET /auth/otp
			authResp := fx.loadPageRaw(browser, fx.authorizeURL(
				client, redirectURI.URI, "openid profile", codeChallenge, state, nonce))
			level1Loc := assertRedirect(t, authResp, "/auth/level1")
			_ = authResp.Body.Close()

			resp := fx.loadPage(browser, level1Loc)
			pwdLoc := assertRedirect(t, resp, "/auth/pwd")
			_ = resp.Body.Close()

			pwdPage := fx.loadPage(browser, pwdLoc)
			resp = fx.submitPassword(browser, pwdLoc, pwdPage, userA.Email, passwordA)
			_ = pwdPage.Body.Close()

			level1DoneLoc := assertRedirect(t, resp, "/auth/level1completed")
			_ = resp.Body.Close()
			resp = fx.loadPage(browser, level1DoneLoc)
			level2Loc := assertRedirect(t, resp, "/auth/level2")
			_ = resp.Body.Close()
			resp = fx.loadPage(browser, level2Loc)
			otpLoc := assertRedirect(t, resp, "/auth/otp")
			_ = resp.Body.Close()

			otpPage1 := fx.loadPage(browser, otpLoc)
			require.Equal(t, http.StatusOK, otpPage1.StatusCode)
			ceremonyID, offer1, label1, hasCheckbox1 := parseRememberBrowserOfferFromHTML(t, readBodyString(t, otpPage1))
			require.True(t, hasCheckbox1, "eligible HTTPS OTP page must render rememberBrowser checkbox")
			require.NotEmpty(t, offer1, "eligible HTTPS OTP page must render hidden rememberBrowserOffer")
			assert.Equal(t, "Remember this browser for 30 days", label1)

			// Step 2: Submit a wrong code with the checkbox ticked -> refusal re-renders unchecked
			// with a fresh offer ID (invalidating offer1).
			wrongResp := fx.postForm(browser, otpLoc, url.Values{
				"otp":                  {"000000"},
				"ceremonyId":           {ceremonyID},
				"rememberBrowser":      {"yes"},
				"rememberBrowserOffer": {offer1},
			})
			require.Equal(t, http.StatusOK, wrongResp.StatusCode)
			wrongHTML := readBodyString(t, wrongResp)
			_, offer2, label2, hasCheckbox2 := parseRememberBrowserOfferFromHTML(t, wrongHTML)
			require.True(t, hasCheckbox2)
			require.NotEmpty(t, offer2)
			assert.NotEqual(t, offer1, offer2, "refusal must mint a fresh offer ID")
			assert.Equal(t, "Remember this browser for 30 days", label2)

			// Step 3: Submit valid enrolled TOTP with the fresh offer2 and rememberBrowser=yes.
			otpCodeA := otptest.Code(t, otpSecretA, time.Now())
			otpPostResp := fx.postForm(browser, otpLoc, url.Values{
				"otp":                  {otpCodeA},
				"ceremonyId":           {ceremonyID},
				"rememberBrowser":      {"yes"},
				"rememberBrowserOffer": {offer2},
			})
			completedLoc := assertRedirect(t, otpPostResp, "/auth/completed")
			assert.Empty(t, cookiesByName(browser.Jar, fx.baseURL, "__Host-authserver_remembered"),
				"cookie must not be emitted at POST /auth/otp")
			_ = otpPostResp.Body.Close()

			// Step 4: First GET /auth/completed pauses at /auth/keep-signed-in without binding or publishing.
			pauseResp := fx.loadPageRaw(browser, completedLoc)
			keepLoc := assertRedirect(t, pauseResp, "/auth/keep-signed-in")
			assert.Empty(t, cookiesByName(browser.Jar, fx.baseURL, "__Host-authserver_remembered"),
				"cookie must not be emitted at Stay signed in pause")
			_ = pauseResp.Body.Close()

			entriesBeforeStay, err := database.GetRememberedBrowsersByUserID(context.Background(), nil, userA.ID)
			require.NoError(t, err)
			assert.Empty(t, entriesBeforeStay, "no entry may be created before Stay signed in is answered")

			keepPage := fx.loadPageRaw(browser, keepLoc)
			require.Equal(t, http.StatusOK, keepPage.StatusCode)
			keepPostResp := fx.submitKeepSignedIn(browser, keepLoc, keepPage, stayAnswer)
			_ = keepPage.Body.Close()
			completedLoc2 := assertRedirect(t, keepPostResp, "/auth/completed")
			assert.Empty(t, cookiesByName(browser.Jar, fx.baseURL, "__Host-authserver_remembered"))
			_ = keepPostResp.Body.Close()

			// Step 5: Second GET /auth/completed consumes pending opt-in, binds session, saves final
			// transition, and publishes __Host-authserver_remembered.
			finalCompletedResp := fx.loadPageRaw(browser, completedLoc2)
			issueLoc := assertRedirect(t, finalCompletedResp, "/auth/issue")
			cookieA := assertRememberedCookieWireAttributes(t, finalCompletedResp, 30*24*3600-60, 30*24*3600)
			_ = finalCompletedResp.Body.Close()

			// Verify stored entry matches cookie digest and carries no raw secret.
			secretA, ok := rememberedbrowser.ParseSecret(cookieA.Value)
			require.True(t, ok)
			entriesA, err := database.GetRememberedBrowsersByUserID(context.Background(), nil, userA.ID)
			require.NoError(t, err)
			require.Len(t, entriesA, 1)
			byDigest, err := database.GetRememberedBrowserBySecretHash(context.Background(), nil, secretA.Digest())
			require.NoError(t, err)
			require.NotNil(t, byDigest)
			assert.Equal(t, entriesA[0].ManagementID, byDigest.ManagementID)
			assert.Equal(t, userA.ID, byDigest.UserID)

			// Verify genuine grant issues pwd+otp claims.
			issueResp := fx.loadPage(browser, issueLoc)
			codeVal, returnedState := getCodeAndStateFromURL(t, issueResp)
			_ = issueResp.Body.Close()
			assert.Equal(t, state, returnedState)

			tokens := fx.exchangeCode(browser, client.ClientIdentifier, clientSecret, codeVal, redirectURI.URI, codeVerifier)
			idToken := fx.verifyToken(tokens["id_token"].(string))
			accessToken := fx.verifyToken(tokens["access_token"].(string))
			assert.Equal(t, record.ACRLevel2Optional.String(), idToken.StringClaim("acr"))
			assert.Equal(t, []interface{}{"pwd", "otp"}, idToken.Claims["amr"])
			assert.Equal(t, record.ACRLevel2Optional.String(), accessToken.StringClaim("acr"))
			assert.Equal(t, []interface{}{"pwd", "otp"}, accessToken.Claims["amr"])

			// Verify remembered_browser_created audit record.
			createdRows, _, err := database.GetAuditLogsPaginated(context.Background(), nil, 1, 20, record.AuditLogFilter{
				AuditEvent: audit.EventRememberedBrowserCreated,
				UserID:     userA.ID,
			})
			require.NoError(t, err)
			require.Len(t, createdRows, 1)
			assert.False(t, createdRows[0].LoggedInUserID.Valid, "sign-in audit must keep logged_in_user_id NULL")
			var createdDetails map[string]interface{}
			require.NoError(t, json.Unmarshal([]byte(createdRows[0].Details), &createdDetails))
			assert.Equal(t, audit.RememberedBrowserActorSourceSignIn, createdDetails["actor_source"])
			assert.Equal(t, audit.RememberedBrowserReasonOptIn, createdDetails["reason"])
			assert.EqualValues(t, int64(1), createdDetails["affected_count"])
			assert.EqualValues(t, client.ID, createdDetails["client_id"])
			assert.NotContains(t, createdDetails, "logged_in_user")

			// Step 6: User B signs in on the SAME browser (carrying user A's cookie) and opts in,
			// rotating user A's entry atomically and auditing cross-account replacement.
			authRespB := fx.loadPageRaw(browser, fx.authorizeURL(
				client, redirectURI.URI, "openid", oauth.GeneratePKCECodeChallenge(testCodeVerifier+"-b"), fake.LetterN(8), fake.LetterN(8))+"&prompt=login")
			// Note: prompt=login denies remembering! Use a fresh sessionless browser carrying only
			// the remembered cookie (simulating after sign-out).
			_ = authRespB.Body.Close()

			browserB := fx.newBrowser()
			parsedBase, err := url.Parse(fx.baseURL)
			require.NoError(t, err)
			browserB.Jar.SetCookies(parsedBase, []*http.Cookie{cookieA})

			authRespB2 := fx.loadPageRaw(browserB, fx.authorizeURL(
				client, redirectURI.URI, "openid", oauth.GeneratePKCECodeChallenge(testCodeVerifier+"-b2"), fake.LetterN(8), fake.LetterN(8)))
			level1LocB := assertRedirect(t, authRespB2, "/auth/level1")
			_ = authRespB2.Body.Close()

			respB := fx.loadPage(browserB, level1LocB)
			pwdLocB := assertRedirect(t, respB, "/auth/pwd")
			_ = respB.Body.Close()

			pwdPageB := fx.loadPage(browserB, pwdLocB)
			respB = fx.submitPassword(browserB, pwdLocB, pwdPageB, userB.Email, passwordB)
			_ = pwdPageB.Body.Close()

			level1DoneLocB := assertRedirect(t, respB, "/auth/level1completed")
			_ = respB.Body.Close()
			respB = fx.loadPage(browserB, level1DoneLocB)
			level2LocB := assertRedirect(t, respB, "/auth/level2")
			_ = respB.Body.Close()
			respB = fx.loadPage(browserB, level2LocB)
			otpLocB := assertRedirect(t, respB, "/auth/otp")
			_ = respB.Body.Close()

			otpPageB := fx.loadPage(browserB, otpLocB)
			ceremonyIDB, offerB, _, hasCheckboxB := parseRememberBrowserOfferFromHTML(t, readBodyString(t, otpPageB))
			require.True(t, hasCheckboxB)
			require.NotEmpty(t, offerB)

			otpCodeB := otptest.Code(t, otpSecretB, time.Now())
			respB = fx.postForm(browserB, otpLocB, url.Values{
				"otp":                  {otpCodeB},
				"ceremonyId":           {ceremonyIDB},
				"rememberBrowser":      {"yes"},
				"rememberBrowserOffer": {offerB},
			})
			completedLocB := assertRedirect(t, respB, "/auth/completed")
			_ = respB.Body.Close()

			// Complete Stay signed in + final /auth/completed.
			respB = fx.loadPage(browserB, completedLocB)
			_ = assertRedirect(t, respB, "/auth/issue")
			cookieB := assertRememberedCookieWireAttributes(t, respB, 30*24*3600-60, 30*24*3600)
			_ = respB.Body.Close()
			assert.NotEqual(t, cookieA.Value, cookieB.Value, "cross-account rotation must mint a fresh independent secret")

			// User A's predecessor row must be deleted; User B must have 1 new row.
			entriesAAfter, err := database.GetRememberedBrowsersByUserID(context.Background(), nil, userA.ID)
			require.NoError(t, err)
			assert.Empty(t, entriesAAfter, "displaced predecessor entry must be deleted on cross-account opt-in")

			entriesBAfter, err := database.GetRememberedBrowsersByUserID(context.Background(), nil, userB.ID)
			require.NoError(t, err)
			require.Len(t, entriesBAfter, 1)

			// Verify remembered_browser_forgotten audit attributed to displaced owner userA with initiating_user_id=userB.
			forgottenRows, _, err := database.GetAuditLogsPaginated(context.Background(), nil, 1, 20, record.AuditLogFilter{
				AuditEvent: audit.EventRememberedBrowserForgotten,
				UserID:     userA.ID,
			})
			require.NoError(t, err)
			require.Len(t, forgottenRows, 1)
			assert.False(t, forgottenRows[0].LoggedInUserID.Valid)
			var forgottenDetails map[string]interface{}
			require.NoError(t, json.Unmarshal([]byte(forgottenRows[0].Details), &forgottenDetails))
			assert.Equal(t, audit.RememberedBrowserActorSourceSignIn, forgottenDetails["actor_source"])
			assert.Equal(t, audit.RememberedBrowserReasonReplaced, forgottenDetails["reason"])
			assert.EqualValues(t, int64(1), forgottenDetails["affected_count"])
			assert.EqualValues(t, client.ID, forgottenDetails["client_id"])
			assert.EqualValues(t, userB.ID, forgottenDetails["initiating_user_id"])
			assert.NotContains(t, forgottenDetails, "logged_in_user")

			// Verify user B's created audit carries no cross-owner link.
			createdBRows, _, err := database.GetAuditLogsPaginated(context.Background(), nil, 1, 20, record.AuditLogFilter{
				AuditEvent: audit.EventRememberedBrowserCreated,
				UserID:     userB.ID,
			})
			require.NoError(t, err)
			require.Len(t, createdBRows, 1)
			var createdBDetails map[string]interface{}
			require.NoError(t, json.Unmarshal([]byte(createdBRows[0].Details), &createdBDetails))
			assert.NotContains(t, createdBDetails, "initiating_user_id")
			assert.NotContains(t, createdBDetails, "logged_in_user")
		})
	}
}
