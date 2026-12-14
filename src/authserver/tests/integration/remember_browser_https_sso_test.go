package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/otp/otptest"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func createIsolatedClientAtACR(t *testing.T, acr record.ACRLevel, allowRemembered bool) (*record.Client, string, *record.RedirectURI) {
	t.Helper()
	client, secret, redirectURI := createIsolatedOptionalClient(t, allowRemembered)
	client.DefaultACRLevel = acr
	require.NoError(t, database.UpdateClient(context.Background(), nil, client))
	return client, secret, redirectURI
}

func (f *httpsAuthServerFixture) silentAuthorizeURL(client *record.Client, redirectURI, scope, codeChallenge, state, nonce, responseMode string) string {
	params := url.Values{
		"client_id":             {client.ClientIdentifier},
		"redirect_uri":          {redirectURI},
		"response_type":         {"code"},
		"code_challenge_method": {"S256"},
		"code_challenge":        {codeChallenge},
		"scope":                 {scope},
		"state":                 {state},
		"nonce":                 {nonce},
		"prompt":                {"none"},
	}
	if responseMode != "" {
		params.Set("response_mode", responseMode)
	}
	return f.baseURL + "/auth/authorize?" + params.Encode()
}

// signInAfterSignOutWithSkip completes a password return that skips OTP via the remembered-browser
// cookie and exchanges the issued code, returning the token response map and bound session.
func (f *httpsAuthServerFixture) signInAfterSignOutWithSkip(browser *http.Client, client *record.Client,
	clientSecret, redirectURI, scope string, user *record.User, password string) (map[string]interface{}, *record.UserSession) {
	f.t.Helper()

	codeVerifier := testCodeVerifier + "-skip-" + fake.LetterN(10)
	authResp := f.loadPageRaw(browser, f.authorizeURL(
		client, redirectURI, scope, oauth.GeneratePKCECodeChallenge(codeVerifier), fake.LetterN(8), fake.LetterN(8)))
	level1Loc := assertRedirect(f.t, authResp, "/auth/level1")
	_ = authResp.Body.Close()

	resp := f.loadPage(browser, level1Loc)
	pwdLoc := assertRedirect(f.t, resp, "/auth/pwd")
	_ = resp.Body.Close()

	pwdPage := f.loadPage(browser, pwdLoc)
	resp = f.submitPassword(browser, pwdLoc, pwdPage, user.Email, password)
	_ = pwdPage.Body.Close()

	level1DoneLoc := assertRedirect(f.t, resp, "/auth/level1completed")
	_ = resp.Body.Close()
	resp = f.loadPage(browser, level1DoneLoc)
	level2Loc := assertRedirect(f.t, resp, "/auth/level2")
	_ = resp.Body.Close()

	// Remembered-browser skip jumps directly from /auth/level2 to /auth/completed.
	resp = f.loadPageRaw(browser, level2Loc)
	completedLoc := assertRedirect(f.t, resp, "/auth/completed")
	_ = resp.Body.Close()

	resp = f.loadPage(browser, completedLoc)
	var issueLoc string
	if resp.StatusCode == http.StatusFound && urlPath(f.t, resp.Header.Get("Location")) == "/auth/consent" {
		consentLoc := assertRedirect(f.t, resp, "/auth/consent")
		_ = resp.Body.Close()
		consentPage := f.loadPageRaw(browser, consentLoc)
		require.Equal(f.t, http.StatusOK, consentPage.StatusCode)
		consentResp := f.submitConsentAll(browser, consentLoc, consentPage)
		_ = consentPage.Body.Close()
		issueLoc = assertRedirect(f.t, consentResp, "/auth/issue")
		_ = consentResp.Body.Close()
	} else {
		issueLoc = assertRedirect(f.t, resp, "/auth/issue")
		_ = resp.Body.Close()
	}

	issueResp := f.loadPageRaw(browser, issueLoc)
	codeVal, _ := getCodeAndStateFromURL(f.t, issueResp)
	_ = issueResp.Body.Close()

	tokens := f.exchangeCode(browser, client.ClientIdentifier, clientSecret, codeVal, redirectURI, codeVerifier)

	sessions, err := database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	require.NoError(f.t, err)
	require.Len(f.t, sessions, 1)
	return tokens, &sessions[0]
}

func urlPath(t *testing.T, rawURL string) string {
	t.Helper()
	parsed, err := url.Parse(rawURL)
	require.NoError(t, err)
	return parsed.Path
}

// signInWithPasswordAndOTP completes a genuine password+OTP authorization-code sign-in on browser
// without opting in to remember the browser, approving consent when required, and returns the
// redeemed token response map.
func (f *httpsAuthServerFixture) signInWithPasswordAndOTP(browser *http.Client, client *record.Client,
	clientSecret, redirectURI, scope string, user *record.User, password, otpCode string) map[string]interface{} {
	f.t.Helper()

	codeVerifier := testCodeVerifier + "-otp-" + fake.LetterN(10)
	authResp := f.loadPageRaw(browser, f.authorizeURL(
		client, redirectURI, scope, oauth.GeneratePKCECodeChallenge(codeVerifier), fake.LetterN(8), fake.LetterN(8)))
	level1Loc := assertRedirect(f.t, authResp, "/auth/level1")
	_ = authResp.Body.Close()

	resp := f.loadPage(browser, level1Loc)
	pwdLoc := assertRedirect(f.t, resp, "/auth/pwd")
	_ = resp.Body.Close()

	pwdPage := f.loadPage(browser, pwdLoc)
	resp = f.submitPassword(browser, pwdLoc, pwdPage, user.Email, password)
	_ = pwdPage.Body.Close()

	level1DoneLoc := assertRedirect(f.t, resp, "/auth/level1completed")
	_ = resp.Body.Close()
	resp = f.loadPage(browser, level1DoneLoc)
	level2Loc := assertRedirect(f.t, resp, "/auth/level2")
	_ = resp.Body.Close()
	resp = f.loadPage(browser, level2Loc)
	otpLoc := assertRedirect(f.t, resp, "/auth/otp")
	_ = resp.Body.Close()

	otpPage := f.loadPage(browser, otpLoc)
	require.Equal(f.t, http.StatusOK, otpPage.StatusCode)
	resp = f.submitOTP(browser, otpLoc, otpPage, otpCode, nil)
	_ = otpPage.Body.Close()

	completedLoc := assertRedirect(f.t, resp, "/auth/completed")
	_ = resp.Body.Close()
	resp = f.loadPage(browser, completedLoc)

	var issueLoc string
	if resp.StatusCode == http.StatusFound && urlPath(f.t, resp.Header.Get("Location")) == "/auth/consent" {
		consentLoc := assertRedirect(f.t, resp, "/auth/consent")
		_ = resp.Body.Close()
		consentPage := f.loadPageRaw(browser, consentLoc)
		require.Equal(f.t, http.StatusOK, consentPage.StatusCode)
		consentResp := f.submitConsentAll(browser, consentLoc, consentPage)
		_ = consentPage.Body.Close()
		issueLoc = assertRedirect(f.t, consentResp, "/auth/issue")
		_ = consentResp.Body.Close()
	} else {
		issueLoc = assertRedirect(f.t, resp, "/auth/issue")
		_ = resp.Body.Close()
	}

	issueResp := f.loadPageRaw(browser, issueLoc)
	codeVal, _ := getCodeAndStateFromURL(f.t, issueResp)
	_ = issueResp.Body.Close()

	return f.exchangeCode(browser, client.ClientIdentifier, clientSecret, codeVal, redirectURI, codeVerifier)
}

// TestRememberBrowser_HTTPSSSOAndDestinationPolicy verifies SSO, destination policy, remote
// forgetting, and permanent disable end to end over real HTTPS with real middleware, secure cookie
// jar, storage, audit capture, and RS256 token verification (#1172 decisions 6, 7, 8, 9 and 10;
// #1173 decision 1):
//   - Two-client optional SSO (permitted interactive & silent reuse at a participating optional
//     client without renewing trust or touching last_used_at), level 1 projection without requiring
//     an entry, strict optional silent refusal (query & form_post), interactive abandonment leaving
//     the marked session intact, completed genuine OTP step-up replacing the session proof and
//     clearing the association, and session-bound + offline refresh of the original marked grants
//     after step-up;
//   - Remote forgetting from a second browser without the original cookie through the real
//     owner-authorized Account API (GET /api/v1/account/remembered-browsers and DELETE
//     /api/v1/account/remembered-browsers/{managementId}) refusing both marked SSO (silent &
//     interactive) and a later fresh password return while retaining the cookie, keeping level 1
//     SSO and existing marked refreshes working;
//   - Disabling and re-enabling the deployment policy via the real Admin settings API (PUT
//     /api/v1/admin/settings/remember-browser off and on) with a real opted-in entry permanently
//     deleting it while preserving live sessions, refusing marked SSO (while disabled and after
//     re-enabling) and refusing the old retained cookie on fresh password return after re-enabling,
//     keeping level 1 SSO and existing marked refreshes working, while allowing fresh opt-in offers
//     once re-enabled;
//   - Recovery-code step-up while the TOTP authenticator is locked out without renewing trust, and
//     genuine stronger (level2_mandatory) session reuse at a strict optional client.
func TestRememberBrowser_HTTPSSSOAndDestinationPolicy(t *testing.T) {
	holdOffCleanupSweep(t)
	requireDatabaseAuditLogs(t)

	changeSettings(t, func(settings *record.Settings) {
		settings.RememberBrowserEnabled = true
		settings.RememberBrowserLifetimeDays = 30
		settings.KeepSignedIn = record.KeepSignedInNever
	})

	t.Run("two-client marked SSO, level 1 projection, strict silent refusal, abandonment, genuine step-up and post-step-up refreshes", func(t *testing.T) {
		fx := newHTTPSAuthServerFixture(t, rememberbrowser.EnabledGate())

		clientA, secretA, redirectA := createIsolatedOptionalClient(t, true)
		clientB, secretB, redirectB := createIsolatedOptionalClient(t, true)
		strictClient, strictSecret, strictRedirect := createIsolatedOptionalClient(t, false)
		level1Client, level1Secret, level1Redirect := createIsolatedClientAtACR(t, record.ACRLevel1, false)

		user, password, otpSecret := createIsolatedOTPEnrolledUser(t)
		browser := fx.newBrowser()

		// 1. Opt in on clientA with genuine TOTP, then sign out retaining __Host-authserver_remembered.
		idTokenOptIn, rememberedCookie := fx.optInRememberedBrowserOverHTTPS(
			browser, clientA, secretA, redirectA.URI, user, password, otpSecret, "no")

		logoutResp := fx.loadPageRaw(browser, fx.baseURL+"/auth/logout?id_token_hint="+url.QueryEscape(idTokenOptIn))
		_ = logoutResp.Body.Close()
		require.Equal(t, http.StatusOK, logoutResp.StatusCode)
		require.Len(t, cookiesByName(browser.Jar, fx.baseURL, "__Host-authserver_remembered"), 1)

		// 2. Password return on clientA with offline_access -> skips OTP -> marked grant A + offline refresh token.
		tokensA, markedSession := fx.signInAfterSignOutWithSkip(
			browser, clientA, secretA, redirectA.URI, "openid profile offline_access", user, password)
		offlineRefreshA := tokensA["refresh_token"].(string)
		require.NotEmpty(t, offlineRefreshA)

		pwdTimeUnix := markedSession.PasswordAuthTime.UTC().Unix()
		for _, raw := range []string{tokensA["id_token"].(string), tokensA["access_token"].(string)} {
			parsed := fx.verifyToken(raw)
			assert.Equal(t, record.ACRLevel2Optional.String(), parsed.StringClaim("acr"))
			assert.Equal(t, []interface{}{"pwd", oidc.AMRRememberedBrowser}, parsed.Claims["amr"])
			assert.EqualValues(t, pwdTimeUnix, parsed.Claims["auth_time"])
		}

		entriesAfterSkip, err := database.GetRememberedBrowsersByUserID(context.Background(), nil, user.ID)
		require.NoError(t, err)
		require.Len(t, entriesAfterSkip, 1)
		origEntry := entriesAfterSkip[0]
		require.True(t, origEntry.LastUsedAt.Valid)
		lastUsedAfterSkip := origEntry.LastUsedAt.Time

		// 3a. Permitted interactive SSO reuse on participating optional clientB -> no OTP, gets session-bound refresh token.
		verifierB := testCodeVerifier + "-sso-b-" + fake.LetterN(8)
		resp := fx.loadPageRaw(browser, fx.authorizeURL(
			clientB, redirectB.URI, "openid profile", oauth.GeneratePKCECodeChallenge(verifierB), fake.LetterN(8), fake.LetterN(8)))
		l1cLoc := assertRedirect(t, resp, "/auth/level1completed")
		_ = resp.Body.Close()
		resp = fx.loadPageRaw(browser, l1cLoc)
		compLoc := assertRedirect(t, resp, "/auth/completed")
		_ = resp.Body.Close()
		resp = fx.loadPageRaw(browser, compLoc)
		issueLoc := assertRedirect(t, resp, "/auth/issue")
		_ = resp.Body.Close()
		resp = fx.loadPageRaw(browser, issueLoc)
		codeB, _ := getCodeAndStateFromURL(t, resp)
		_ = resp.Body.Close()

		tokensB := fx.exchangeCode(browser, clientB.ClientIdentifier, secretB, codeB, redirectB.URI, verifierB)
		sessionRefreshB := tokensB["refresh_token"].(string)
		require.NotEmpty(t, sessionRefreshB)
		for _, raw := range []string{tokensB["id_token"].(string), tokensB["access_token"].(string)} {
			parsed := fx.verifyToken(raw)
			assert.Equal(t, record.ACRLevel2Optional.String(), parsed.StringClaim("acr"))
			assert.Equal(t, []interface{}{"pwd", oidc.AMRRememberedBrowser}, parsed.Claims["amr"])
			assert.EqualValues(t, pwdTimeUnix, parsed.Claims["auth_time"])
		}

		// 3b. Permitted silent prompt=none reuse on participating optional clientB -> straight to /auth/issue!
		verifierBSilent := testCodeVerifier + "-sso-bs-" + fake.LetterN(8)
		resp = fx.loadPageRaw(browser, fx.silentAuthorizeURL(
			clientB, redirectB.URI, "openid profile", oauth.GeneratePKCECodeChallenge(verifierBSilent), fake.LetterN(8), fake.LetterN(8), ""))
		silentIssueLoc := assertRedirect(t, resp, "/auth/issue")
		_ = resp.Body.Close()
		resp = fx.loadPageRaw(browser, silentIssueLoc)
		codeBSilent, _ := getCodeAndStateFromURL(t, resp)
		_ = resp.Body.Close()

		tokensBSilent := fx.exchangeCode(browser, clientB.ClientIdentifier, secretB, codeBSilent, redirectB.URI, verifierBSilent)
		parsedBSilentID := fx.verifyToken(tokensBSilent["id_token"].(string))
		assert.Equal(t, record.ACRLevel2Optional.String(), parsedBSilentID.StringClaim("acr"))
		assert.Equal(t, []interface{}{"pwd", oidc.AMRRememberedBrowser}, parsedBSilentID.Claims["amr"])
		assert.EqualValues(t, pwdTimeUnix, parsedBSilentID.Claims["auth_time"])

		// SSO reuse must never touch last_used_at, extend expires_at, or emit another remembered_browser_used audit.
		entriesAfterSSO, err := database.GetRememberedBrowsersByUserID(context.Background(), nil, user.ID)
		require.NoError(t, err)
		require.Len(t, entriesAfterSSO, 1)
		assert.True(t, lastUsedAfterSkip.Equal(entriesAfterSSO[0].LastUsedAt.Time), "SSO reuse must not advance last_used_at")
		assert.True(t, origEntry.ExpiresAt.Equal(entriesAfterSSO[0].ExpiresAt), "SSO reuse must not extend expires_at")

		usedLogs, _, err := database.GetAuditLogsPaginated(context.Background(), nil, 1, 10, record.AuditLogFilter{
			AuditEvent: audit.EventRememberedBrowserUsed,
			UserID:     user.ID,
		})
		require.NoError(t, err)
		assert.Len(t, usedLogs, 1, "only the initial fresh-password skip audits remembered_browser_used")

		// 4. Level 1 client SSO (silent) projects urn:goiabada:level1 + password instant + ["pwd","remembered_browser"]
		// without changing the marked session proof.
		verifierL1 := testCodeVerifier + "-l1-" + fake.LetterN(8)
		resp = fx.loadPageRaw(browser, fx.silentAuthorizeURL(
			level1Client, level1Redirect.URI, "openid", oauth.GeneratePKCECodeChallenge(verifierL1), fake.LetterN(8), fake.LetterN(8), ""))
		l1IssueLoc := assertRedirect(t, resp, "/auth/issue")
		_ = resp.Body.Close()
		resp = fx.loadPageRaw(browser, l1IssueLoc)
		codeL1, _ := getCodeAndStateFromURL(t, resp)
		_ = resp.Body.Close()

		tokensL1 := fx.exchangeCode(browser, level1Client.ClientIdentifier, level1Secret, codeL1, level1Redirect.URI, verifierL1)
		for _, raw := range []string{tokensL1["id_token"].(string), tokensL1["access_token"].(string)} {
			parsed := fx.verifyToken(raw)
			assert.Equal(t, record.ACRLevel1.String(), parsed.StringClaim("acr"))
			assert.Equal(t, []interface{}{"pwd", oidc.AMRRememberedBrowser}, parsed.Claims["amr"])
			assert.EqualValues(t, pwdTimeUnix, parsed.Claims["auth_time"])
		}

		// 5a. Strict optional client: prompt=none refused with interaction_required ("Higher authentication level required")
		// in both query and form_post response modes.
		verifierStrict := testCodeVerifier + "-strict-" + fake.LetterN(8)
		silentStrictResp := fx.loadPageRaw(browser, fx.silentAuthorizeURL(
			strictClient, strictRedirect.URI, "openid", oauth.GeneratePKCECodeChallenge(verifierStrict), "st-q", fake.LetterN(8), ""))
		require.Equal(t, http.StatusFound, silentStrictResp.StatusCode)
		strictErrLoc, err := url.Parse(silentStrictResp.Header.Get("Location"))
		require.NoError(t, err)
		_ = silentStrictResp.Body.Close()
		assert.Equal(t, oidc.ErrorInteractionRequired, strictErrLoc.Query().Get("error"))
		assert.Equal(t, "Higher authentication level required", strictErrLoc.Query().Get("error_description"))
		assert.Equal(t, "st-q", strictErrLoc.Query().Get("state"))

		silentStrictFormResp := fx.loadPageRaw(browser, fx.silentAuthorizeURL(
			strictClient, strictRedirect.URI, "openid", oauth.GeneratePKCECodeChallenge(verifierStrict), "st-fp", fake.LetterN(8), "form_post"))
		require.Equal(t, http.StatusOK, silentStrictFormResp.StatusCode)
		formBody := readBodyString(t, silentStrictFormResp)
		assert.Contains(t, formBody, `name="error" value="interaction_required"`)
		assert.Contains(t, formBody, `name="error_description" value="Higher authentication level required"`)
		assert.Contains(t, formBody, `name="state" value="st-fp"`)

		// 5b. Strict optional client: interactive SSO requires OTP (no rememberBrowser checkbox offered),
		// and abandoning it leaves the session proof marked and the obligation standing.
		resp = fx.loadPageRaw(browser, fx.authorizeURL(
			strictClient, strictRedirect.URI, "openid", oauth.GeneratePKCECodeChallenge(verifierStrict), fake.LetterN(8), fake.LetterN(8)))
		l1cStrictLoc := assertRedirect(t, resp, "/auth/level1completed")
		_ = resp.Body.Close()
		resp = fx.loadPageRaw(browser, l1cStrictLoc)
		l2StrictLoc := assertRedirect(t, resp, "/auth/level2")
		_ = resp.Body.Close()
		resp = fx.loadPageRaw(browser, l2StrictLoc)
		otpStrictLoc := assertRedirect(t, resp, "/auth/otp")
		_ = resp.Body.Close()

		otpStrictPage := fx.loadPageRaw(browser, otpStrictLoc)
		require.Equal(t, http.StatusOK, otpStrictPage.StatusCode)
		ceremonyIDStrict, _, _, hasCheckbox := parseRememberBrowserOfferFromHTML(t, readBodyString(t, otpStrictPage))
		assert.False(t, hasCheckbox, "session-only step-up must never offer rememberBrowser checkbox")

		// Abandon the OTP ceremony: stored session must remain marked and prompt=none still refused.
		sessAfterAbandon, err := database.GetUserSessionByID(context.Background(), nil, markedSession.ID)
		require.NoError(t, err)
		assert.Equal(t, "pwd "+oidc.AMRRememberedBrowser, sessAfterAbandon.AuthMethods)
		assert.True(t, sessAfterAbandon.RememberedBrowserManagementID.Valid)
		assert.Equal(t, origEntry.ManagementID, sessAfterAbandon.RememberedBrowserManagementID.String)

		stillRefused := fx.loadPageRaw(browser, fx.silentAuthorizeURL(
			strictClient, strictRedirect.URI, "openid", oauth.GeneratePKCECodeChallenge(verifierStrict), "st-still", fake.LetterN(8), ""))
		require.Equal(t, http.StatusFound, stillRefused.StatusCode)
		stillRefusedLoc, err := url.Parse(stillRefused.Header.Get("Location"))
		require.NoError(t, err)
		_ = stillRefused.Body.Close()
		assert.Equal(t, oidc.ErrorInteractionRequired, stillRefusedLoc.Query().Get("error"))

		// 5c. Complete genuine OTP step-up on strict client: replaces session proof atomically,
		// clears association, leaves remembered_browsers entry untouched, and issues a genuine grant.
		stepUpOTP := otptest.Code(t, otpSecret, time.Now())
		resp = fx.postForm(browser, otpStrictLoc, url.Values{
			"otp":        {stepUpOTP},
			"ceremonyId": {ceremonyIDStrict},
		})
		compStrictLoc := assertRedirect(t, resp, "/auth/completed")
		_ = resp.Body.Close()
		resp = fx.loadPageRaw(browser, compStrictLoc)
		issueStrictLoc := assertRedirect(t, resp, "/auth/issue")
		_ = resp.Body.Close()
		resp = fx.loadPageRaw(browser, issueStrictLoc)
		codeStrict, _ := getCodeAndStateFromURL(t, resp)
		_ = resp.Body.Close()

		tokensStrict := fx.exchangeCode(browser, strictClient.ClientIdentifier, strictSecret, codeStrict, strictRedirect.URI, verifierStrict)
		for _, raw := range []string{tokensStrict["id_token"].(string), tokensStrict["access_token"].(string)} {
			parsed := fx.verifyToken(raw)
			assert.Equal(t, record.ACRLevel2Optional.String(), parsed.StringClaim("acr"))
			assert.Equal(t, []interface{}{"pwd", "otp"}, parsed.Claims["amr"])
		}

		sessAfterStepUp, err := database.GetUserSessionByID(context.Background(), nil, markedSession.ID)
		require.NoError(t, err)
		assert.Equal(t, record.ACRLevel2Optional, sessAfterStepUp.ACRLevel)
		assert.Equal(t, "pwd otp", sessAfterStepUp.AuthMethods)
		assert.False(t, sessAfterStepUp.RememberedBrowserManagementID.Valid, "step-up must clear remembered_browser_management_id")
		assert.Equal(t, markedSession.PasswordAuthTime.UTC().Truncate(time.Microsecond), sessAfterStepUp.PasswordAuthTime.UTC().Truncate(time.Microsecond))

		// Remembered browser cookie and entry survive step-up without being deleted or renewed.
		retained := cookiesByName(browser.Jar, fx.baseURL, "__Host-authserver_remembered")
		require.Len(t, retained, 1)
		assert.Equal(t, rememberedCookie.Value, retained[0].Value)

		// Now prompt=none on strict client succeeds silently because the session holds genuine pwd otp!
		verifierStrictSilent := testCodeVerifier + "-strict-s2-" + fake.LetterN(8)
		resp = fx.loadPageRaw(browser, fx.silentAuthorizeURL(
			strictClient, strictRedirect.URI, "openid", oauth.GeneratePKCECodeChallenge(verifierStrictSilent), fake.LetterN(8), fake.LetterN(8), ""))
		strictSilentIssue := assertRedirect(t, resp, "/auth/issue")
		_ = resp.Body.Close()
		resp = fx.loadPageRaw(browser, strictSilentIssue)
		codeStrictSilent, _ := getCodeAndStateFromURL(t, resp)
		_ = resp.Body.Close()
		tokensStrictSilent := fx.exchangeCode(browser, strictClient.ClientIdentifier, strictSecret, codeStrictSilent, strictRedirect.URI, verifierStrictSilent)
		parsedStrictSilent := fx.verifyToken(tokensStrictSilent["id_token"].(string))
		assert.Equal(t, []interface{}{"pwd", "otp"}, parsedStrictSilent.Claims["amr"])

		// 6. Refresh BOTH original marked grants AFTER step-up: session-bound (clientB) and offline (clientA)
		// must both preserve their original marked claims and password auth_time!
		refreshedB := fx.refreshToken(browser, clientB.ClientIdentifier, secretB, sessionRefreshB)
		for _, raw := range []string{refreshedB["id_token"].(string), refreshedB["access_token"].(string)} {
			parsed := fx.verifyToken(raw)
			assert.Equal(t, record.ACRLevel2Optional.String(), parsed.StringClaim("acr"))
			assert.Equal(t, []interface{}{"pwd", oidc.AMRRememberedBrowser}, parsed.Claims["amr"])
			assert.EqualValues(t, pwdTimeUnix, parsed.Claims["auth_time"])
		}

		refreshedA := fx.refreshToken(browser, clientA.ClientIdentifier, secretA, offlineRefreshA)
		for _, raw := range []string{refreshedA["id_token"].(string), refreshedA["access_token"].(string)} {
			parsed := fx.verifyToken(raw)
			assert.Equal(t, record.ACRLevel2Optional.String(), parsed.StringClaim("acr"))
			assert.Equal(t, []interface{}{"pwd", oidc.AMRRememberedBrowser}, parsed.Claims["amr"])
			assert.EqualValues(t, pwdTimeUnix, parsed.Claims["auth_time"])
		}
	})

	t.Run("remote forget from second browser via real Account API refuses marked SSO and password return while preserving level 1 SSO and refreshes", func(t *testing.T) {
		fx := newHTTPSAuthServerFixture(t, rememberbrowser.EnabledGate())

		clientA, secretA, redirectA := createIsolatedOptionalClient(t, true)
		clientB, secretB, redirectB := createIsolatedOptionalClient(t, true)
		accountClient, accountSecret, accountRedirect := createIsolatedOptionalClient(t, false)
		level1Client, level1Secret, level1Redirect := createIsolatedClientAtACR(t, record.ACRLevel1, false)

		user, password, otpSecret := createIsolatedOTPEnrolledUser(t)
		assignPermissionToUser(t, user.ID, authServerPermissionID(t, builtin.ManageAccountPermissionIdentifier))
		browser := fx.newBrowser()

		idTokenOptIn, rememberedCookie := fx.optInRememberedBrowserOverHTTPS(
			browser, clientA, secretA, redirectA.URI, user, password, otpSecret, "no")

		logoutResp := fx.loadPageRaw(browser, fx.baseURL+"/auth/logout?id_token_hint="+url.QueryEscape(idTokenOptIn))
		_ = logoutResp.Body.Close()
		require.Equal(t, http.StatusOK, logoutResp.StatusCode)

		tokensA, markedSession := fx.signInAfterSignOutWithSkip(
			browser, clientA, secretA, redirectA.URI, "openid profile offline_access", user, password)
		offlineRefreshA := tokensA["refresh_token"].(string)
		pwdTimeUnix := markedSession.PasswordAuthTime.UTC().Unix()

		// Also obtain a session-bound marked grant on clientB before remote forget.
		verifierB := testCodeVerifier + "-rf-b-" + fake.LetterN(8)
		resp := fx.loadPageRaw(browser, fx.silentAuthorizeURL(
			clientB, redirectB.URI, "openid profile", oauth.GeneratePKCECodeChallenge(verifierB), fake.LetterN(8), fake.LetterN(8), ""))
		issueBLoc := assertRedirect(t, resp, "/auth/issue")
		_ = resp.Body.Close()
		resp = fx.loadPageRaw(browser, issueBLoc)
		codeB, _ := getCodeAndStateFromURL(t, resp)
		_ = resp.Body.Close()
		tokensB := fx.exchangeCode(browser, clientB.ClientIdentifier, secretB, codeB, redirectB.URI, verifierB)
		sessionRefreshB := tokensB["refresh_token"].(string)

		// Second browser without the original remembered-browser cookie signs in as the owner with
		// genuine OTP to obtain an Account API token, lists active remembered browsers, and
		// remotely forgets the entry via DELETE /api/v1/account/remembered-browsers/{managementId}.
		remoteBrowser := fx.newBrowser()
		accountScope := "openid " + builtin.AuthServerResourceIdentifier + ":" + builtin.ManageAccountPermissionIdentifier
		remoteTokens := fx.signInWithPasswordAndOTP(
			remoteBrowser, accountClient, accountSecret, accountRedirect.URI, accountScope,
			user, password, otptest.Code(t, otpSecret, time.Now()))
		require.Empty(t, cookiesByName(remoteBrowser.Jar, fx.baseURL, "__Host-authserver_remembered"),
			"second browser must not hold the original remembered-browser cookie")
		ownerToken, ok := remoteTokens["access_token"].(string)
		require.True(t, ok)
		require.NotEmpty(t, ownerToken)
		parsedOwnerAT := fx.verifyToken(ownerToken)
		assert.Equal(t, []interface{}{"pwd", "otp"}, parsedOwnerAT.Claims["amr"])

		listResp, _ := fx.apiRequest(remoteBrowser, http.MethodGet, "/api/v1/account/remembered-browsers", ownerToken, nil)
		require.Equal(t, http.StatusOK, listResp.StatusCode)
		assert.Contains(t, listResp.Header.Get("Cache-Control"), "no-store")
		listedItems := decodeRememberedBrowsersWire(t, listResp)
		_ = listResp.Body.Close()
		require.Len(t, listedItems, 1, "Account API list must return the owner's single active entry")
		assertExactRememberedBrowserKeys(t, listedItems[0])
		managementID, ok := listedItems[0]["managementId"].(string)
		require.True(t, ok)
		require.NotEmpty(t, managementID)

		delResp, delRequestID := fx.apiRequest(remoteBrowser, http.MethodDelete,
			"/api/v1/account/remembered-browsers/"+managementID, ownerToken, nil)
		assertSuccessWireResponse(t, delResp)
		_ = delResp.Body.Close()

		listAfterDel, _ := fx.apiRequest(remoteBrowser, http.MethodGet, "/api/v1/account/remembered-browsers", ownerToken, nil)
		require.Equal(t, http.StatusOK, listAfterDel.StatusCode)
		assert.Empty(t, decodeRememberedBrowsersWire(t, listAfterDel),
			"Account API list must be empty after remote DELETE")
		_ = listAfterDel.Body.Close()

		assert.Equal(t, []map[string]any{{
			"user_id":        float64(user.ID),
			"reason":         audit.RememberedBrowserReasonForgotten,
			"affected_count": float64(1),
			"actor_source":   audit.RememberedBrowserActorSourceSelf,
			"logged_in_user": user.Subject,
		}}, auditDetailsByRequestID(t, audit.EventRememberedBrowserForgotten, delRequestID))

		// Original browser still holds the retained cookie.
		retained := cookiesByName(browser.Jar, fx.baseURL, "__Host-authserver_remembered")
		require.Len(t, retained, 1)
		assert.Equal(t, rememberedCookie.Value, retained[0].Value)

		// 1. Silent marked SSO to participating clientB is now refused with interaction_required.
		verifierBSilent := testCodeVerifier + "-rf-bs-" + fake.LetterN(8)
		refusedSilent := fx.loadPageRaw(browser, fx.silentAuthorizeURL(
			clientB, redirectB.URI, "openid", oauth.GeneratePKCECodeChallenge(verifierBSilent), "st-rf", fake.LetterN(8), ""))
		require.Equal(t, http.StatusFound, refusedSilent.StatusCode)
		refusedLoc, err := url.Parse(refusedSilent.Header.Get("Location"))
		require.NoError(t, err)
		_ = refusedSilent.Body.Close()
		assert.Equal(t, oidc.ErrorInteractionRequired, refusedLoc.Query().Get("error"))
		assert.Equal(t, "Higher authentication level required", refusedLoc.Query().Get("error_description"))

		// 2. Interactive marked SSO to participating clientB now requires OTP.
		resp = fx.loadPageRaw(browser, fx.authorizeURL(
			clientB, redirectB.URI, "openid", oauth.GeneratePKCECodeChallenge(verifierBSilent), fake.LetterN(8), fake.LetterN(8)))
		l1cLoc := assertRedirect(t, resp, "/auth/level1completed")
		_ = resp.Body.Close()
		resp = fx.loadPageRaw(browser, l1cLoc)
		l2Loc := assertRedirect(t, resp, "/auth/level2")
		_ = resp.Body.Close()
		resp = fx.loadPageRaw(browser, l2Loc)
		_ = assertRedirect(t, resp, "/auth/otp")
		_ = resp.Body.Close()

		// 3. Level 1 silent SSO STILL succeeds even after remote forget!
		verifierL1 := testCodeVerifier + "-rf-l1-" + fake.LetterN(8)
		resp = fx.loadPageRaw(browser, fx.silentAuthorizeURL(
			level1Client, level1Redirect.URI, "openid", oauth.GeneratePKCECodeChallenge(verifierL1), fake.LetterN(8), fake.LetterN(8), ""))
		l1Issue := assertRedirect(t, resp, "/auth/issue")
		_ = resp.Body.Close()
		resp = fx.loadPageRaw(browser, l1Issue)
		codeL1, _ := getCodeAndStateFromURL(t, resp)
		_ = resp.Body.Close()
		tokensL1 := fx.exchangeCode(browser, level1Client.ClientIdentifier, level1Secret, codeL1, level1Redirect.URI, verifierL1)
		parsedL1 := fx.verifyToken(tokensL1["id_token"].(string))
		assert.Equal(t, record.ACRLevel1.String(), parsedL1.StringClaim("acr"))
		assert.Equal(t, []interface{}{"pwd", oidc.AMRRememberedBrowser}, parsedL1.Claims["amr"])
		assert.EqualValues(t, pwdTimeUnix, parsedL1.Claims["auth_time"])

		// 4. Existing session-bound and offline refreshes STILL succeed after remote forget!
		refreshedB := fx.refreshToken(browser, clientB.ClientIdentifier, secretB, sessionRefreshB)
		parsedRefB := fx.verifyToken(refreshedB["id_token"].(string))
		assert.Equal(t, []interface{}{"pwd", oidc.AMRRememberedBrowser}, parsedRefB.Claims["amr"])

		refreshedA := fx.refreshToken(browser, clientA.ClientIdentifier, secretA, offlineRefreshA)
		parsedRefA := fx.verifyToken(refreshedA["id_token"].(string))
		assert.Equal(t, []interface{}{"pwd", oidc.AMRRememberedBrowser}, parsedRefA.Claims["amr"])

		// 5. Sign out and fresh password return with retained cookie takes ordinary OTP without clearing cookie.
		logout2 := fx.loadPageRaw(browser, fx.baseURL+"/auth/logout?id_token_hint="+url.QueryEscape(tokensA["id_token"].(string)))
		_ = logout2.Body.Close()
		require.Equal(t, http.StatusOK, logout2.StatusCode)

		verifierRet := testCodeVerifier + "-rf-ret-" + fake.LetterN(8)
		resp = fx.loadPageRaw(browser, fx.authorizeURL(
			clientA, redirectA.URI, "openid", oauth.GeneratePKCECodeChallenge(verifierRet), fake.LetterN(8), fake.LetterN(8)))
		l1Loc := assertRedirect(t, resp, "/auth/level1")
		_ = resp.Body.Close()
		resp = fx.loadPage(browser, l1Loc)
		pwdLoc := assertRedirect(t, resp, "/auth/pwd")
		_ = resp.Body.Close()
		pwdPage := fx.loadPage(browser, pwdLoc)
		resp = fx.submitPassword(browser, pwdLoc, pwdPage, user.Email, password)
		_ = pwdPage.Body.Close()
		l1Done := assertRedirect(t, resp, "/auth/level1completed")
		_ = resp.Body.Close()
		resp = fx.loadPage(browser, l1Done)
		l2Loc2 := assertRedirect(t, resp, "/auth/level2")
		_ = resp.Body.Close()
		resp = fx.loadPageRaw(browser, l2Loc2)
		_ = assertRedirect(t, resp, "/auth/otp")
		_ = resp.Body.Close()

		stillRetained := cookiesByName(browser.Jar, fx.baseURL, "__Host-authserver_remembered")
		require.Len(t, stillRetained, 1, "refusal must never clear __Host-authserver_remembered")
		assert.Equal(t, rememberedCookie.Value, stillRetained[0].Value)
	})

	t.Run("Admin settings API disable and re-enable over HTTPS permanently deletes opted-in entry and refuses old cookie", func(t *testing.T) {
		changeSettings(t, func(settings *record.Settings) {
			settings.RememberBrowserEnabled = true
			settings.RememberBrowserLifetimeDays = 30
			settings.KeepSignedIn = record.KeepSignedInNever
		})

		fx := newHTTPSAuthServerFixture(t, rememberbrowser.EnabledGate())

		clientA, secretA, redirectA := createIsolatedOptionalClient(t, true)
		clientB, secretB, redirectB := createIsolatedOptionalClient(t, true)
		level1Client, level1Secret, level1Redirect := createIsolatedClientAtACR(t, record.ACRLevel1, false)

		user, password, otpSecret := createIsolatedOTPEnrolledUser(t)
		browser := fx.newBrowser()

		// 1. Opt in on clientA with genuine TOTP, sign out, and establish a live marked session
		//    plus offline and session-bound marked grants.
		idTokenOptIn, rememberedCookie := fx.optInRememberedBrowserOverHTTPS(
			browser, clientA, secretA, redirectA.URI, user, password, otpSecret, "no")

		logoutResp := fx.loadPageRaw(browser, fx.baseURL+"/auth/logout?id_token_hint="+url.QueryEscape(idTokenOptIn))
		_ = logoutResp.Body.Close()
		require.Equal(t, http.StatusOK, logoutResp.StatusCode)

		tokensA, markedSession := fx.signInAfterSignOutWithSkip(
			browser, clientA, secretA, redirectA.URI, "openid profile offline_access", user, password)
		offlineRefreshA := tokensA["refresh_token"].(string)
		require.NotEmpty(t, offlineRefreshA)
		pwdTimeUnix := markedSession.PasswordAuthTime.UTC().Unix()

		verifierB := testCodeVerifier + "-pol-b-" + fake.LetterN(8)
		resp := fx.loadPageRaw(browser, fx.silentAuthorizeURL(
			clientB, redirectB.URI, "openid profile", oauth.GeneratePKCECodeChallenge(verifierB), fake.LetterN(8), fake.LetterN(8), ""))
		issueBLoc := assertRedirect(t, resp, "/auth/issue")
		_ = resp.Body.Close()
		resp = fx.loadPageRaw(browser, issueBLoc)
		codeB, _ := getCodeAndStateFromURL(t, resp)
		_ = resp.Body.Close()
		tokensB := fx.exchangeCode(browser, clientB.ClientIdentifier, secretB, codeB, redirectB.URI, verifierB)
		sessionRefreshB := tokensB["refresh_token"].(string)
		require.NotEmpty(t, sessionRefreshB)

		// 2. Confirm initial policy via real Admin settings GET over HTTPS.
		adminToken, adminClient := fx.createAdminToken(builtin.ManageSettingsPermissionIdentifier)
		adminHTTP := fx.newBrowser()

		getInitial, _ := fx.apiRequest(adminHTTP, http.MethodGet, "/api/v1/admin/settings/remember-browser", adminToken, nil)
		require.Equal(t, http.StatusOK, getInitial.StatusCode)
		var initialSettings api.SettingsRememberBrowserResponse
		require.NoError(t, json.NewDecoder(getInitial.Body).Decode(&initialSettings))
		_ = getInitial.Body.Close()
		assert.True(t, initialSettings.Enabled)
		assert.Equal(t, 30, initialSettings.LifetimeDays)

		// 3. Disable policy via real Admin settings PUT over HTTPS: permanently deletes the entry
		//    while preserving the live session and auditing both policy change and deletion.
		putOff, offRequestID := fx.apiRequest(adminHTTP, http.MethodPut, "/api/v1/admin/settings/remember-browser", adminToken,
			api.UpdateSettingsRememberBrowserRequest{
				Enabled:      boolPtr(false),
				LifetimeDays: intPtr(30),
			})
		require.Equal(t, http.StatusOK, putOff.StatusCode)
		var afterOff api.SettingsRememberBrowserResponse
		require.NoError(t, json.NewDecoder(putOff.Body).Decode(&afterOff))
		_ = putOff.Body.Close()
		assert.False(t, afterOff.Enabled)
		assert.Equal(t, 30, afterOff.LifetimeDays)

		getAfterOff, _ := fx.apiRequest(adminHTTP, http.MethodGet, "/api/v1/admin/settings/remember-browser", adminToken, nil)
		require.Equal(t, http.StatusOK, getAfterOff.StatusCode)
		var readBackOff api.SettingsRememberBrowserResponse
		require.NoError(t, json.NewDecoder(getAfterOff.Body).Decode(&readBackOff))
		_ = getAfterOff.Body.Close()
		assert.False(t, readBackOff.Enabled)
		assert.Equal(t, 30, readBackOff.LifetimeDays)

		remainingAfterOff, err := database.GetRememberedBrowsersByUserID(context.Background(), nil, user.ID)
		require.NoError(t, err)
		assert.Empty(t, remainingAfterOff, "disabling via Admin settings PUT must delete the user's opted-in entry")

		sessionAfterOff, err := database.GetUserSessionByID(context.Background(), nil, markedSession.ID)
		require.NoError(t, err)
		require.NotNil(t, sessionAfterOff, "disabling via Admin settings PUT must preserve live user sessions")

		assert.Equal(t, []map[string]any{{
			"logged_in_user": adminClient.ClientIdentifier,
			"old":            map[string]any{"enabled": true, "lifetime_days": float64(30)},
			"new":            map[string]any{"enabled": false, "lifetime_days": float64(30)},
		}}, auditDetailsByRequestID(t, audit.EventUpdatedRememberBrowserSettings, offRequestID))

		forgottenOnOff := auditDetailsByRequestID(t, audit.EventRememberedBrowserForgotten, offRequestID)
		require.Len(t, forgottenOnOff, 1, "disabling with an active entry must emit remembered_browser_forgotten")
		assert.Equal(t, audit.RememberedBrowserReasonPolicyDisabled, forgottenOnOff[0]["reason"])
		assert.Equal(t, audit.RememberedBrowserActorSourceClient, forgottenOnOff[0]["actor_source"])
		assert.Equal(t, adminClient.ClientIdentifier, forgottenOnOff[0]["logged_in_user"])
		assert.NotContains(t, forgottenOnOff[0], "user_id")
		assert.GreaterOrEqual(t, forgottenOnOff[0]["affected_count"], float64(1))

		// 4. While disabled: silent and interactive marked SSO are refused (no checkbox offered),
		//    while level 1 SSO and existing marked refreshes still succeed.
		verifierOff := testCodeVerifier + "-pol-off-" + fake.LetterN(8)
		refusedOffSilent := fx.loadPageRaw(browser, fx.silentAuthorizeURL(
			clientB, redirectB.URI, "openid", oauth.GeneratePKCECodeChallenge(verifierOff), "st-off", fake.LetterN(8), ""))
		require.Equal(t, http.StatusFound, refusedOffSilent.StatusCode)
		refusedOffLoc, err := url.Parse(refusedOffSilent.Header.Get("Location"))
		require.NoError(t, err)
		_ = refusedOffSilent.Body.Close()
		assert.Equal(t, oidc.ErrorInteractionRequired, refusedOffLoc.Query().Get("error"))
		assert.Equal(t, "Higher authentication level required", refusedOffLoc.Query().Get("error_description"))

		resp = fx.loadPageRaw(browser, fx.authorizeURL(
			clientB, redirectB.URI, "openid", oauth.GeneratePKCECodeChallenge(verifierOff), fake.LetterN(8), fake.LetterN(8)))
		l1cOffLoc := assertRedirect(t, resp, "/auth/level1completed")
		_ = resp.Body.Close()
		resp = fx.loadPageRaw(browser, l1cOffLoc)
		l2OffLoc := assertRedirect(t, resp, "/auth/level2")
		_ = resp.Body.Close()
		resp = fx.loadPageRaw(browser, l2OffLoc)
		otpOffLoc := assertRedirect(t, resp, "/auth/otp")
		_ = resp.Body.Close()
		otpOffPage := fx.loadPageRaw(browser, otpOffLoc)
		require.Equal(t, http.StatusOK, otpOffPage.StatusCode)
		_, _, _, hasCheckboxWhileOff := parseRememberBrowserOfferFromHTML(t, readBodyString(t, otpOffPage))
		assert.False(t, hasCheckboxWhileOff, "disabled policy must not offer rememberBrowser on /auth/otp")

		verifierL1Off := testCodeVerifier + "-pol-l1-" + fake.LetterN(8)
		resp = fx.loadPageRaw(browser, fx.silentAuthorizeURL(
			level1Client, level1Redirect.URI, "openid", oauth.GeneratePKCECodeChallenge(verifierL1Off), fake.LetterN(8), fake.LetterN(8), ""))
		l1OffIssue := assertRedirect(t, resp, "/auth/issue")
		_ = resp.Body.Close()
		resp = fx.loadPageRaw(browser, l1OffIssue)
		codeL1Off, _ := getCodeAndStateFromURL(t, resp)
		_ = resp.Body.Close()
		tokensL1Off := fx.exchangeCode(browser, level1Client.ClientIdentifier, level1Secret, codeL1Off, level1Redirect.URI, verifierL1Off)
		parsedL1Off := fx.verifyToken(tokensL1Off["id_token"].(string))
		assert.Equal(t, record.ACRLevel1.String(), parsedL1Off.StringClaim("acr"))
		assert.Equal(t, []interface{}{"pwd", oidc.AMRRememberedBrowser}, parsedL1Off.Claims["amr"])
		assert.EqualValues(t, pwdTimeUnix, parsedL1Off.Claims["auth_time"])

		refreshedBOff := fx.refreshToken(browser, clientB.ClientIdentifier, secretB, sessionRefreshB)
		parsedRefBOff := fx.verifyToken(refreshedBOff["id_token"].(string))
		assert.Equal(t, []interface{}{"pwd", oidc.AMRRememberedBrowser}, parsedRefBOff.Claims["amr"])
		assert.EqualValues(t, pwdTimeUnix, parsedRefBOff.Claims["auth_time"])

		refreshedAOff := fx.refreshToken(browser, clientA.ClientIdentifier, secretA, offlineRefreshA)
		parsedRefAOff := fx.verifyToken(refreshedAOff["id_token"].(string))
		assert.Equal(t, []interface{}{"pwd", oidc.AMRRememberedBrowser}, parsedRefAOff.Claims["amr"])
		assert.EqualValues(t, pwdTimeUnix, parsedRefAOff.Claims["auth_time"])

		// 5. Re-enable policy via real Admin settings PUT over HTTPS: never revives the deleted entry.
		putOn, onRequestID := fx.apiRequest(adminHTTP, http.MethodPut, "/api/v1/admin/settings/remember-browser", adminToken,
			api.UpdateSettingsRememberBrowserRequest{
				Enabled:      boolPtr(true),
				LifetimeDays: intPtr(30),
			})
		require.Equal(t, http.StatusOK, putOn.StatusCode)
		var afterOn api.SettingsRememberBrowserResponse
		require.NoError(t, json.NewDecoder(putOn.Body).Decode(&afterOn))
		_ = putOn.Body.Close()
		assert.True(t, afterOn.Enabled)
		assert.Equal(t, 30, afterOn.LifetimeDays)

		getAfterOn, _ := fx.apiRequest(adminHTTP, http.MethodGet, "/api/v1/admin/settings/remember-browser", adminToken, nil)
		require.Equal(t, http.StatusOK, getAfterOn.StatusCode)
		var readBackOn api.SettingsRememberBrowserResponse
		require.NoError(t, json.NewDecoder(getAfterOn.Body).Decode(&readBackOn))
		_ = getAfterOn.Body.Close()
		assert.True(t, readBackOn.Enabled)
		assert.Equal(t, 30, readBackOn.LifetimeDays)

		remainingAfterOn, err := database.GetRememberedBrowsersByUserID(context.Background(), nil, user.ID)
		require.NoError(t, err)
		assert.Empty(t, remainingAfterOn, "re-enabling via Admin settings PUT must never revive deleted entries")

		assert.Equal(t, []map[string]any{{
			"logged_in_user": adminClient.ClientIdentifier,
			"old":            map[string]any{"enabled": false, "lifetime_days": float64(30)},
			"new":            map[string]any{"enabled": true, "lifetime_days": float64(30)},
		}}, auditDetailsByRequestID(t, audit.EventUpdatedRememberBrowserSettings, onRequestID))
		assert.Empty(t, auditDetailsByRequestID(t, audit.EventRememberedBrowserForgotten, onRequestID),
			"re-enabling must not emit remembered_browser_forgotten")

		// 6. After re-enabling, the old entry stays dead: marked SSO is still refused, existing
		//    refreshes still work, and a fresh password return with the old retained cookie is
		//    refused as a skip (takes OTP, retains the cookie, and now offers a fresh opt-in).
		verifierOn := testCodeVerifier + "-pol-on-" + fake.LetterN(8)
		refusedOnSilent := fx.loadPageRaw(browser, fx.silentAuthorizeURL(
			clientB, redirectB.URI, "openid", oauth.GeneratePKCECodeChallenge(verifierOn), "st-on", fake.LetterN(8), ""))
		require.Equal(t, http.StatusFound, refusedOnSilent.StatusCode)
		refusedOnLoc, err := url.Parse(refusedOnSilent.Header.Get("Location"))
		require.NoError(t, err)
		_ = refusedOnSilent.Body.Close()
		assert.Equal(t, oidc.ErrorInteractionRequired, refusedOnLoc.Query().Get("error"))
		assert.Equal(t, "Higher authentication level required", refusedOnLoc.Query().Get("error_description"))

		resp = fx.loadPageRaw(browser, fx.authorizeURL(
			clientB, redirectB.URI, "openid", oauth.GeneratePKCECodeChallenge(verifierOn), fake.LetterN(8), fake.LetterN(8)))
		l1cOnLoc := assertRedirect(t, resp, "/auth/level1completed")
		_ = resp.Body.Close()
		resp = fx.loadPageRaw(browser, l1cOnLoc)
		l2OnLoc := assertRedirect(t, resp, "/auth/level2")
		_ = resp.Body.Close()
		resp = fx.loadPageRaw(browser, l2OnLoc)
		_ = assertRedirect(t, resp, "/auth/otp")
		_ = resp.Body.Close()

		refreshedBOn := fx.refreshToken(browser, clientB.ClientIdentifier, secretB, refreshedBOff["refresh_token"].(string))
		parsedRefBOn := fx.verifyToken(refreshedBOn["id_token"].(string))
		assert.Equal(t, []interface{}{"pwd", oidc.AMRRememberedBrowser}, parsedRefBOn.Claims["amr"])

		refreshedAOn := fx.refreshToken(browser, clientA.ClientIdentifier, secretA, refreshedAOff["refresh_token"].(string))
		parsedRefAOn := fx.verifyToken(refreshedAOn["id_token"].(string))
		assert.Equal(t, []interface{}{"pwd", oidc.AMRRememberedBrowser}, parsedRefAOn.Claims["amr"])

		logout2 := fx.loadPageRaw(browser, fx.baseURL+"/auth/logout?id_token_hint="+url.QueryEscape(tokensA["id_token"].(string)))
		_ = logout2.Body.Close()
		require.Equal(t, http.StatusOK, logout2.StatusCode)

		verifierRetOn := testCodeVerifier + "-pol-ret-" + fake.LetterN(8)
		resp = fx.loadPageRaw(browser, fx.authorizeURL(
			clientA, redirectA.URI, "openid", oauth.GeneratePKCECodeChallenge(verifierRetOn), fake.LetterN(8), fake.LetterN(8)))
		l1Loc := assertRedirect(t, resp, "/auth/level1")
		_ = resp.Body.Close()
		resp = fx.loadPage(browser, l1Loc)
		pwdLoc := assertRedirect(t, resp, "/auth/pwd")
		_ = resp.Body.Close()
		pwdPage := fx.loadPage(browser, pwdLoc)
		resp = fx.submitPassword(browser, pwdLoc, pwdPage, user.Email, password)
		_ = pwdPage.Body.Close()
		l1Done := assertRedirect(t, resp, "/auth/level1completed")
		_ = resp.Body.Close()
		resp = fx.loadPage(browser, l1Done)
		l2Loc2 := assertRedirect(t, resp, "/auth/level2")
		_ = resp.Body.Close()
		resp = fx.loadPageRaw(browser, l2Loc2)
		otpAfterReenableLoc := assertRedirect(t, resp, "/auth/otp")
		_ = resp.Body.Close()

		stillRetained := cookiesByName(browser.Jar, fx.baseURL, "__Host-authserver_remembered")
		require.Len(t, stillRetained, 1, "refusal after permanent disable must never clear __Host-authserver_remembered")
		assert.Equal(t, rememberedCookie.Value, stillRetained[0].Value)

		otpAfterReenablePage := fx.loadPageRaw(browser, otpAfterReenableLoc)
		require.Equal(t, http.StatusOK, otpAfterReenablePage.StatusCode)
		_, freshOfferID, freshLabel, hasFreshCheckbox := parseRememberBrowserOfferFromHTML(t, readBodyString(t, otpAfterReenablePage))
		assert.True(t, hasFreshCheckbox, "re-enabled policy must offer a fresh rememberBrowser opt-in on /auth/otp")
		assert.NotEmpty(t, freshOfferID)
		assert.Equal(t, "Remember this browser for 30 days", freshLabel)
	})

	t.Run("recovery-code step-up while TOTP is locked out and genuine stronger session reuse at strict optional client", func(t *testing.T) {
		fx := newHTTPSAuthServerFixture(t, rememberbrowser.EnabledGate())

		clientA, secretA, redirectA := createIsolatedOptionalClient(t, true)
		strictClient, strictSecret, strictRedirect := createIsolatedOptionalClient(t, false)
		mandatoryClient, mandatorySecret, mandatoryRedirect := createIsolatedClientAtACR(t, record.ACRLevel2Mandatory, false)

		t.Run("recovery-code step-up succeeds while TOTP authenticator is locked without renewing trust", func(t *testing.T) {
			user, password, otpSecret := createIsolatedOTPEnrolledUser(t)
			recoveryCodes := giveRecoveryCodes(t, user.ID)
			browser := fx.newBrowser()

			idTokenOptIn, _ := fx.optInRememberedBrowserOverHTTPS(
				browser, clientA, secretA, redirectA.URI, user, password, otpSecret, "no")
			logoutResp := fx.loadPageRaw(browser, fx.baseURL+"/auth/logout?id_token_hint="+url.QueryEscape(idTokenOptIn))
			_ = logoutResp.Body.Close()

			_, markedSession := fx.signInAfterSignOutWithSkip(
				browser, clientA, secretA, redirectA.URI, "openid", user, password)

			entriesBefore, err := database.GetRememberedBrowsersByUserID(context.Background(), nil, user.ID)
			require.NoError(t, err)
			require.Len(t, entriesBefore, 1)

			// Lock out the user's TOTP authenticator.
			loadedUser, err := database.GetUserByID(context.Background(), nil, user.ID)
			require.NoError(t, err)
			loadedUser.OTPConsecutiveFailures = record.OTPConsecutiveFailureLimit
			require.NoError(t, database.UpdateUser(context.Background(), nil, loadedUser))

			// Interactive SSO to strictClient -> /auth/otp -> submit recovery code.
			verifier := testCodeVerifier + "-rec-" + fake.LetterN(8)
			resp := fx.loadPageRaw(browser, fx.authorizeURL(
				strictClient, strictRedirect.URI, "openid", oauth.GeneratePKCECodeChallenge(verifier), fake.LetterN(8), fake.LetterN(8)))
			l1cLoc := assertRedirect(t, resp, "/auth/level1completed")
			_ = resp.Body.Close()
			resp = fx.loadPageRaw(browser, l1cLoc)
			l2Loc := assertRedirect(t, resp, "/auth/level2")
			_ = resp.Body.Close()
			resp = fx.loadPageRaw(browser, l2Loc)
			otpLoc := assertRedirect(t, resp, "/auth/otp")
			_ = resp.Body.Close()

			recFormPage := fx.loadPageRaw(browser, otpLoc+"&form=recovery-code")
			require.Equal(t, http.StatusOK, recFormPage.StatusCode)
			cerID := getCeremonyIDFromPage(t, recFormPage)
			_ = recFormPage.Body.Close()

			resp = fx.postForm(browser, otpLoc, url.Values{
				"recoveryCode": {recoveryCodes[0]},
				"ceremonyId":   {cerID},
			})
			compLoc := assertRedirect(t, resp, "/auth/completed")
			_ = resp.Body.Close()
			resp = fx.loadPageRaw(browser, compLoc)
			issueLoc := assertRedirect(t, resp, "/auth/issue")
			_ = resp.Body.Close()
			resp = fx.loadPageRaw(browser, issueLoc)
			codeVal, _ := getCodeAndStateFromURL(t, resp)
			_ = resp.Body.Close()

			tokens := fx.exchangeCode(browser, strictClient.ClientIdentifier, strictSecret, codeVal, strictRedirect.URI, verifier)
			parsedID := fx.verifyToken(tokens["id_token"].(string))
			assert.Equal(t, record.ACRLevel2Optional.String(), parsedID.StringClaim("acr"))
			assert.Equal(t, []interface{}{"pwd", "recovery_code"}, parsedID.Claims["amr"])

			sessAfter, err := database.GetUserSessionByID(context.Background(), nil, markedSession.ID)
			require.NoError(t, err)
			assert.Equal(t, "pwd recovery_code", sessAfter.AuthMethods)
			assert.False(t, sessAfter.RememberedBrowserManagementID.Valid)

			// Trust was NOT renewed.
			entriesAfter, err := database.GetRememberedBrowsersByUserID(context.Background(), nil, user.ID)
			require.NoError(t, err)
			require.Len(t, entriesAfter, 1)
			assert.True(t, entriesBefore[0].ExpiresAt.Equal(entriesAfter[0].ExpiresAt))
			assert.True(t, entriesBefore[0].LastUsedAt.Time.Equal(entriesAfter[0].LastUsedAt.Time))
		})

		t.Run("genuine stronger level2_mandatory session reuses silently at strict optional client without remembered cookie", func(t *testing.T) {
			user, password, otpSecret := createIsolatedOTPEnrolledUser(t)
			browser := fx.newBrowser()

			// Authenticate on mandatoryClient (genuine pwd + otp at level2_mandatory).
			verifierM := testCodeVerifier + "-mand-" + fake.LetterN(8)
			resp := fx.loadPageRaw(browser, fx.authorizeURL(
				mandatoryClient, mandatoryRedirect.URI, "openid", oauth.GeneratePKCECodeChallenge(verifierM), fake.LetterN(8), fake.LetterN(8)))
			l1Loc := assertRedirect(t, resp, "/auth/level1")
			_ = resp.Body.Close()
			resp = fx.loadPage(browser, l1Loc)
			pwdLoc := assertRedirect(t, resp, "/auth/pwd")
			_ = resp.Body.Close()
			pwdPage := fx.loadPage(browser, pwdLoc)
			resp = fx.submitPassword(browser, pwdLoc, pwdPage, user.Email, password)
			_ = pwdPage.Body.Close()
			l1Done := assertRedirect(t, resp, "/auth/level1completed")
			_ = resp.Body.Close()
			resp = fx.loadPage(browser, l1Done)
			l2Loc := assertRedirect(t, resp, "/auth/level2")
			_ = resp.Body.Close()
			resp = fx.loadPage(browser, l2Loc)
			otpLoc := assertRedirect(t, resp, "/auth/otp")
			_ = resp.Body.Close()
			otpPage := fx.loadPage(browser, otpLoc)
			otpCode := otptest.Code(t, otpSecret, time.Now())
			resp = fx.submitOTP(browser, otpLoc, otpPage, otpCode, nil)
			_ = otpPage.Body.Close()
			compLoc := assertRedirect(t, resp, "/auth/completed")
			_ = resp.Body.Close()
			resp = fx.loadPage(browser, compLoc)
			issueLoc := assertRedirect(t, resp, "/auth/issue")
			_ = resp.Body.Close()
			resp = fx.loadPage(browser, issueLoc)
			codeM, _ := getCodeAndStateFromURL(t, resp)
			_ = resp.Body.Close()
			_ = fx.exchangeCode(browser, mandatoryClient.ClientIdentifier, mandatorySecret, codeM, mandatoryRedirect.URI, verifierM)

			// Silent prompt=none on strictClient succeeds with no remembered cookie!
			verifierS := testCodeVerifier + "-mand-s-" + fake.LetterN(8)
			resp = fx.loadPageRaw(browser, fx.silentAuthorizeURL(
				strictClient, strictRedirect.URI, "openid", oauth.GeneratePKCECodeChallenge(verifierS), fake.LetterN(8), fake.LetterN(8), ""))
			silentIssue := assertRedirect(t, resp, "/auth/issue")
			_ = resp.Body.Close()
			resp = fx.loadPageRaw(browser, silentIssue)
			codeS, _ := getCodeAndStateFromURL(t, resp)
			_ = resp.Body.Close()
			tokensS := fx.exchangeCode(browser, strictClient.ClientIdentifier, strictSecret, codeS, strictRedirect.URI, verifierS)
			parsedS := fx.verifyToken(tokensS["id_token"].(string))
			assert.Equal(t, record.ACRLevel2Mandatory.String(), parsedS.StringClaim("acr"))
			assert.Equal(t, []interface{}{"pwd", "otp"}, parsedS.Claims["amr"])
		})
	})
}
