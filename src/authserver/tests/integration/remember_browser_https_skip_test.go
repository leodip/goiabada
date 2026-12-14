package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/PuerkitoBio/goquery"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/otp/otptest"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func (f *httpsAuthServerFixture) crossSiteAuthorizePost(form url.Values) *http.Response {
	f.t.Helper()
	// Cross-site POST carries no cookies at all (emulating SameSite=Lax browser behavior on a
	// cross-site form POST) and a foreign Origin.
	client := f.newBrowser()
	req, err := http.NewRequest(http.MethodPost, f.baseURL+"/auth/authorize", strings.NewReader(form.Encode()))
	require.NoError(f.t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://rp.example.com")
	resp, err := client.Do(req)
	require.NoError(f.t, err)
	return resp
}

func (f *httpsAuthServerFixture) submitLegalAcceptance(browser *http.Client, stepURL string, page *http.Response) *http.Response {
	f.t.Helper()
	doc, documents := readStep(f.t, page)
	require.NotEmpty(f.t, documents, "expected at least one owed legal document")
	form := url.Values{}
	form.Set("ceremonyId", getCeremonyIDFromPage(f.t, page))
	doc.Find(`form input[type="hidden"][name="shownVersion"]`).Each(func(_ int, s *goquery.Selection) {
		if v, ok := s.Attr("value"); ok {
			form.Add("shownVersion", v)
		}
	})
	for _, d := range documents {
		form.Add("legalDocument", d.version)
	}
	form.Set("btnAccept", "accept")
	postURL := stepURL
	if i := strings.Index(postURL, "?"); i >= 0 {
		postURL = postURL[:i]
	}
	return f.postForm(browser, postURL, form)
}

func (f *httpsAuthServerFixture) submitConsentAll(browser *http.Client, consentURL string, page *http.Response) *http.Response {
	f.t.Helper()
	indices := consentIndices(f.t, page)
	form := url.Values{}
	form.Set("ceremonyId", getCeremonyIDFromPage(f.t, page))
	form.Set("btnSubmit", "submit")
	for _, idx := range indices {
		form.Set(fmt.Sprintf("consent%d", idx), "on")
	}
	postURL := consentURL
	if i := strings.Index(postURL, "?"); i >= 0 {
		postURL = postURL[:i]
	}
	return f.postForm(browser, postURL, form)
}

func createClientScopedLegalDocument(t *testing.T, clientID int64) *record.LegalDocument {
	t.Helper()
	ctx := context.Background()
	doc := &record.LegalDocument{
		ShortName:        "rb-terms-" + strings.ToLower(fake.LetterN(8)),
		Kind:             record.LegalDocumentKindMustAccept,
		AppliesToAllApps: false,
	}
	require.NoError(t, database.CreateLegalDocument(ctx, nil, doc))
	t.Cleanup(func() {
		_ = database.DeleteLegalDocument(context.Background(), nil, doc.ID)
	})
	ver := &record.LegalDocumentVersion{
		LegalDocumentID: doc.ID,
		VersionNumber:   1,
		Title:           "Remembered Browser Terms v1",
		Markdown:        "Please accept these terms.",
		PublishedAt:     time.Now().UTC().Add(-time.Hour),
	}
	require.NoError(t, database.CreateLegalDocumentVersion(ctx, nil, ver))
	require.NoError(t, database.CreateLegalDocumentClient(ctx, nil, &record.LegalDocumentClient{
		LegalDocumentID: doc.ID,
		ClientID:        clientID,
	}))
	return doc
}

func (f *httpsAuthServerFixture) optInRememberedBrowserOverHTTPS(browser *http.Client, client *record.Client,
	clientSecret, redirectURI string, user *record.User, password, otpSecret, stayAnswer string) (idToken string, cookie *http.Cookie) {
	f.t.Helper()
	return f.optInRememberedBrowserOverHTTPSWithScope(browser, client, clientSecret, redirectURI, "openid profile",
		user, password, otpSecret, stayAnswer)
}

func (f *httpsAuthServerFixture) optInRememberedBrowserOverHTTPSWithScope(browser *http.Client, client *record.Client,
	clientSecret, redirectURI, scope string, user *record.User, password, otpSecret, stayAnswer string) (idToken string, cookie *http.Cookie) {
	f.t.Helper()

	codeVerifier := testCodeVerifier + "-optin-" + fake.LetterN(10)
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
	ceremonyID, offerID, _, hasCheckbox := parseRememberBrowserOfferFromHTML(f.t, readBodyString(f.t, otpPage))
	require.True(f.t, hasCheckbox, "eligible HTTPS opt-in must offer rememberBrowser")
	require.NotEmpty(f.t, offerID)

	otpCode := otptest.Code(f.t, otpSecret, time.Now().Add(-30*time.Second))
	resp = f.postForm(browser, otpLoc, url.Values{
		"otp":                  {otpCode},
		"ceremonyId":           {ceremonyID},
		"rememberBrowser":      {"yes"},
		"rememberBrowserOffer": {offerID},
	})
	completedLoc := assertRedirect(f.t, resp, "/auth/completed")
	_ = resp.Body.Close()

	resp = f.loadPageRaw(browser, completedLoc)
	if resp.StatusCode == http.StatusFound && strings.HasPrefix(resp.Header.Get("Location"), f.baseURL+"/auth/keep-signed-in") {
		keepLoc := assertRedirect(f.t, resp, "/auth/keep-signed-in")
		_ = resp.Body.Close()
		keepPage := f.loadPageRaw(browser, keepLoc)
		require.Equal(f.t, http.StatusOK, keepPage.StatusCode)
		keepPostResp := f.submitKeepSignedIn(browser, keepLoc, keepPage, stayAnswer)
		_ = keepPage.Body.Close()
		completedLoc = assertRedirect(f.t, keepPostResp, "/auth/completed")
		_ = keepPostResp.Body.Close()
		resp = f.loadPageRaw(browser, completedLoc)
	}

	var issueLoc string
	if resp.StatusCode == http.StatusFound && strings.HasPrefix(resp.Header.Get("Location"), f.baseURL+"/auth/consent") {
		consentLoc := assertRedirect(f.t, resp, "/auth/consent")
		cookie = assertRememberedCookieWireAttributes(f.t, resp, 30*24*3600-60, 30*24*3600)
		_ = resp.Body.Close()
		consentPage := f.loadPageRaw(browser, consentLoc)
		require.Equal(f.t, http.StatusOK, consentPage.StatusCode)
		consentResp := f.submitConsentAll(browser, consentLoc, consentPage)
		_ = consentPage.Body.Close()
		issueLoc = assertRedirect(f.t, consentResp, "/auth/issue")
		_ = consentResp.Body.Close()
	} else {
		issueLoc = assertRedirect(f.t, resp, "/auth/issue")
		cookie = assertRememberedCookieWireAttributes(f.t, resp, 30*24*3600-60, 30*24*3600)
		_ = resp.Body.Close()
	}

	issueResp := f.loadPage(browser, issueLoc)
	codeVal, _ := getCodeAndStateFromURL(f.t, issueResp)
	_ = issueResp.Body.Close()

	tokens := f.exchangeCode(browser, client.ClientIdentifier, clientSecret, codeVal, redirectURI, codeVerifier)
	idTokenStr := tokens["id_token"].(string)
	parsedID := f.verifyToken(idTokenStr)
	assert.Equal(f.t, record.ACRLevel2Optional.String(), parsedID.StringClaim("acr"))
	assert.Equal(f.t, []interface{}{"pwd", "otp"}, parsedID.Claims["amr"])
	return idTokenStr, cookie
}

// TestRememberBrowser_HTTPSSkipAfterFreshPassword verifies Slice 10 end to end over real HTTPS
// with real middleware, secure cookie jar, storage, audit capture, and RS256 token verification:
//   - opt-in with genuine OTP -> sign out (retaining __Host-authserver_remembered) -> cross-site
//     parked POST /auth/authorize (no cookies on POST) -> password return -> /auth/level2 skips
//     OTP -> Stay signed in pause (no premature last_used_at or audit) -> Stay answer -> locked
//     bind with exact session association -> required legal acceptance & consent -> /auth/issue ->
//     stored code and both signed tokens match password proof with ["pwd","remembered_browser"] ->
//     monotonic last_used_at and remembered_browser_used audit;
//   - remote revocation (ForgetOne without cookie) while paused at Stay signed in causes locked
//     bind decline and clean fallback to /auth/level2 -> /auth/otp keeping password and Stay answer;
//   - retained cookie after remote forget causes subsequent password return to take ordinary OTP
//     without clearing the cookie;
//   - closed gate ignores an active remembered-browser cookie on password return (#1172 decisions
//     1, 3, 4, 5, 8 and 9).
func TestRememberBrowser_HTTPSSkipAfterFreshPassword(t *testing.T) {
	requireDatabaseAuditLogs(t)

	changeSettings(t, func(settings *record.Settings) {
		settings.RememberBrowserEnabled = true
		settings.RememberBrowserLifetimeDays = 30
		settings.KeepSignedIn = record.KeepSignedInAsk
	})

	t.Run("opt-in, sign-out, cross-site parked POST password return through Stay, legal and consent skips OTP", func(t *testing.T) {
		fx := newHTTPSAuthServerFixture(t, rememberbrowser.EnabledGate())
		client1, client1Secret, redirectURI1 := createIsolatedOptionalClient(t, true)
		client2, client2Secret, redirectURI2 := createIsolatedOptionalClient(t, true)
		client2.ConsentRequired = true
		require.NoError(t, database.UpdateClient(context.Background(), nil, client2))
		createClientScopedLegalDocument(t, client2.ID)

		user, password, otpSecret := createIsolatedOTPEnrolledUser(t)
		browser := fx.newBrowser()

		// Step 1: Opt in with a genuine enrolled TOTP code on client1.
		idToken1, rememberedCookie := fx.optInRememberedBrowserOverHTTPS(
			browser, client1, client1Secret, redirectURI1.URI, user, password, otpSecret, "no")

		entriesAfterOptIn, err := database.GetRememberedBrowsersByUserID(context.Background(), nil, user.ID)
		require.NoError(t, err)
		require.Len(t, entriesAfterOptIn, 1)
		origEntry := entriesAfterOptIn[0]
		assert.False(t, origEntry.LastUsedAt.Valid, "opt-in creation must not set last_used_at")

		userAfterOptIn, err := database.GetUserByID(context.Background(), nil, user.ID)
		require.NoError(t, err)
		otpLastStepAfterOptIn := userAfterOptIn.LastOTPStep

		// Step 2: Sign out via /auth/logout and verify the remembered-browser cookie and entry survive.
		logoutURL := fx.baseURL + "/auth/logout?id_token_hint=" + url.QueryEscape(idToken1)
		logoutResp := fx.loadPageRaw(browser, logoutURL)
		_ = logoutResp.Body.Close()
		assert.Equal(t, http.StatusOK, logoutResp.StatusCode)

		retained := cookiesByName(browser.Jar, fx.baseURL, "__Host-authserver_remembered")
		require.Len(t, retained, 1, "logout must never clear __Host-authserver_remembered")
		assert.Equal(t, rememberedCookie.Value, retained[0].Value)

		// Step 3: Start password return to client2 via cross-site parked POST /auth/authorize with
		// NO cookies sent on the POST request.
		codeVerifier2 := testCodeVerifier + "-skip-" + fake.LetterN(10)
		state2 := fake.LetterN(10)
		nonce2 := fake.LetterN(10)
		postForm := url.Values{
			"client_id":             {client2.ClientIdentifier},
			"redirect_uri":          {redirectURI2.URI},
			"response_type":         {"code"},
			"code_challenge_method": {"S256"},
			"code_challenge":        {oauth.GeneratePKCECodeChallenge(codeVerifier2)},
			"scope":                 {"openid profile"},
			"state":                 {state2},
			"nonce":                 {nonce2},
		}
		parkedResp := fx.crossSiteAuthorizePost(postForm)
		require.Equal(t, http.StatusSeeOther, parkedResp.StatusCode)
		assert.Empty(t, parkedResp.Header.Values("Set-Cookie"))
		parkedLoc := parkedResp.Header.Get("Location")
		_ = parkedResp.Body.Close()
		require.Contains(t, parkedLoc, "/auth/authorize?request_handle=")

		// Follow parked GET on the browser (which carries __Host-authserver_remembered).
		authResp := fx.loadPageRaw(browser, parkedLoc)
		level1Loc := assertRedirect(t, authResp, "/auth/level1")
		_ = authResp.Body.Close()

		resp := fx.loadPage(browser, level1Loc)
		pwdLoc := assertRedirect(t, resp, "/auth/pwd")
		_ = resp.Body.Close()

		pwdPage := fx.loadPage(browser, pwdLoc)
		beforePassword := time.Now().UTC().Truncate(time.Second)
		resp = fx.submitPassword(browser, pwdLoc, pwdPage, user.Email, password)
		_ = pwdPage.Body.Close()
		afterPassword := time.Now().UTC().Add(time.Second)

		level1DoneLoc := assertRedirect(t, resp, "/auth/level1completed")
		_ = resp.Body.Close()
		resp = fx.loadPage(browser, level1DoneLoc)
		level2Loc := assertRedirect(t, resp, "/auth/level2")
		_ = resp.Body.Close()

		// Step 4: GET /auth/level2 selects the provisional skip and redirects straight to /auth/completed!
		resp = fx.loadPageRaw(browser, level2Loc)
		completedLoc := assertRedirect(t, resp, "/auth/completed")
		_ = resp.Body.Close()

		// No last_used_at or audit written at selection.
		entryAfterSelection, err := database.GetRememberedBrowsersByUserID(context.Background(), nil, user.ID)
		require.NoError(t, err)
		require.Len(t, entryAfterSelection, 1)
		assert.False(t, entryAfterSelection[0].LastUsedAt.Valid, "selection must not touch last_used_at")

		// Step 5: First GET /auth/completed pauses at Stay signed in without binding, touching
		// last_used_at, or auditing remembered_browser_used.
		pauseResp := fx.loadPageRaw(browser, completedLoc)
		keepLoc := assertRedirect(t, pauseResp, "/auth/keep-signed-in")
		_ = pauseResp.Body.Close()

		entryAtStay, err := database.GetRememberedBrowsersByUserID(context.Background(), nil, user.ID)
		require.NoError(t, err)
		require.Len(t, entryAtStay, 1)
		assert.False(t, entryAtStay[0].LastUsedAt.Valid, "Stay pause must not touch last_used_at")

		usedBeforeStay, _, err := database.GetAuditLogsPaginated(context.Background(), nil, 1, 10, record.AuditLogFilter{
			AuditEvent: audit.EventRememberedBrowserUsed,
			UserID:     user.ID,
		})
		require.NoError(t, err)
		assert.Empty(t, usedBeforeStay, "Stay pause must not emit remembered_browser_used")

		// Answer Stay signed in = "yes".
		keepPage := fx.loadPageRaw(browser, keepLoc)
		require.Equal(t, http.StatusOK, keepPage.StatusCode)
		keepPostResp := fx.submitKeepSignedIn(browser, keepLoc, keepPage, "yes")
		_ = keepPage.Body.Close()
		completedLoc2 := assertRedirect(t, keepPostResp, "/auth/completed")
		_ = keepPostResp.Body.Close()

		// Step 6: Second GET /auth/completed consumes provisional skip, binds marked session with
		// exact association, saves RememberBrowserBoundSkip, advances last_used_at monotonically,
		// emits remembered_browser_used, and routes to /auth/legal-acceptance!
		finalCompletedResp := fx.loadPageRaw(browser, completedLoc2)
		legalLoc := assertRedirect(t, finalCompletedResp, "/auth/legal-acceptance")
		_ = finalCompletedResp.Body.Close()

		// Verify stored user session carries canonical proof and exact management ID association.
		userSessions, err := database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
		require.NoError(t, err)
		require.Len(t, userSessions, 1)
		boundSession := userSessions[0]
		assert.Equal(t, record.ACRLevel2Optional, boundSession.ACRLevel)
		assert.Equal(t, "pwd "+oidc.AMRRememberedBrowser, boundSession.AuthMethods)
		assert.True(t, boundSession.RememberedBrowserManagementID.Valid)
		assert.Equal(t, origEntry.ManagementID, boundSession.RememberedBrowserManagementID.String)
		assert.True(t, boundSession.KeepSignedIn)
		assert.Equal(t, boundSession.PasswordAuthTime.UTC().Truncate(time.Microsecond), boundSession.AuthTime.UTC().Truncate(time.Microsecond))

		// Verify monotonic last_used_at advanced without extending expires_at.
		entriesAfterSkip, err := database.GetRememberedBrowsersByUserID(context.Background(), nil, user.ID)
		require.NoError(t, err)
		require.Len(t, entriesAfterSkip, 1)
		require.True(t, entriesAfterSkip[0].LastUsedAt.Valid, "confirmed new skip must record last_used_at")
		assert.Equal(t, origEntry.ExpiresAt.UTC().Truncate(time.Microsecond), entriesAfterSkip[0].ExpiresAt.UTC().Truncate(time.Microsecond),
			"skip must never extend expires_at")

		// Verify OTP step counter was untouched.
		userAfterSkip, err := database.GetUserByID(context.Background(), nil, user.ID)
		require.NoError(t, err)
		assert.Equal(t, otpLastStepAfterOptIn, userAfterSkip.LastOTPStep, "skip must never touch OTP counters")
		assert.EqualValues(t, 0, userAfterSkip.OTPConsecutiveFailures)

		// Verify remembered_browser_used audit event.
		usedLogs, _, err := database.GetAuditLogsPaginated(context.Background(), nil, 1, 10, record.AuditLogFilter{
			AuditEvent: audit.EventRememberedBrowserUsed,
			UserID:     user.ID,
		})
		require.NoError(t, err)
		require.Len(t, usedLogs, 1)
		assert.False(t, usedLogs[0].LoggedInUserID.Valid, "sign-in audit must keep logged_in_user_id NULL")
		var usedDetails map[string]interface{}
		require.NoError(t, json.Unmarshal([]byte(usedLogs[0].Details), &usedDetails))
		assert.Equal(t, audit.RememberedBrowserActorSourceSignIn, usedDetails["actor_source"])
		assert.Equal(t, audit.RememberedBrowserReasonCodeSkipped, usedDetails["reason"])
		assert.EqualValues(t, int64(1), usedDetails["affected_count"])
		assert.EqualValues(t, client2.ID, usedDetails["client_id"])
		assert.NotContains(t, usedDetails, "logged_in_user")

		// Step 7: Complete required legal acceptance and consent routes, then /auth/issue.
		legalPage := fx.loadPageRaw(browser, legalLoc)
		require.Equal(t, http.StatusOK, legalPage.StatusCode)
		legalPostResp := fx.submitLegalAcceptance(browser, legalLoc, legalPage)
		_ = legalPage.Body.Close()
		consentLoc := assertRedirect(t, legalPostResp, "/auth/consent")
		_ = legalPostResp.Body.Close()

		consentPage := fx.loadPageRaw(browser, consentLoc)
		require.Equal(t, http.StatusOK, consentPage.StatusCode)
		consentPostResp := fx.submitConsentAll(browser, consentLoc, consentPage)
		_ = consentPage.Body.Close()
		issueLoc := assertRedirect(t, consentPostResp, "/auth/issue")
		_ = consentPostResp.Body.Close()

		issueResp := fx.loadPageRaw(browser, issueLoc)
		codeVal, returnedState := getCodeAndStateFromURL(t, issueResp)
		_ = issueResp.Body.Close()
		assert.Equal(t, state2, returnedState)

		// Verify stored code row matches password proof and canonical remembered-browser claims.
		storedCode := loadCodeFromDatabase(t, codeVal)
		assert.Equal(t, record.ACRLevel2Optional, storedCode.ACRLevel)
		assert.Equal(t, "pwd "+oidc.AMRRememberedBrowser, storedCode.AuthMethods)
		assert.Equal(t, boundSession.PasswordAuthTime.UTC().Truncate(time.Microsecond), storedCode.AuthenticatedAt.UTC().Truncate(time.Microsecond))

		// Verify both signed tokens match password proof.
		tokens2 := fx.exchangeCode(browser, client2.ClientIdentifier, client2Secret, codeVal, redirectURI2.URI, codeVerifier2)
		idToken2 := fx.verifyToken(tokens2["id_token"].(string))
		accessToken2 := fx.verifyToken(tokens2["access_token"].(string))
		expectedAuthTime := boundSession.PasswordAuthTime.UTC().Unix()
		assert.GreaterOrEqual(t, expectedAuthTime, beforePassword.Unix())
		assert.LessOrEqual(t, expectedAuthTime, afterPassword.Unix())

		for _, tok := range []*oauth.JWTToken{idToken2, accessToken2} {
			assert.Equal(t, record.ACRLevel2Optional.String(), tok.StringClaim("acr"))
			assert.Equal(t, []interface{}{"pwd", oidc.AMRRememberedBrowser}, tok.Claims["amr"])
			assert.EqualValues(t, expectedAuthTime, tok.Claims["auth_time"])
		}
	})

	t.Run("remote revocation before bind falls back to OTP keeping password and Stay answer, and retained cookie stays refused", func(t *testing.T) {
		fx := newHTTPSAuthServerFixture(t, rememberbrowser.EnabledGate())
		client, clientSecret, redirectURI := createIsolatedOptionalClient(t, true)
		user, password, otpSecret := createIsolatedOTPEnrolledUser(t)
		browser := fx.newBrowser()

		// Step 1: Opt in and sign out.
		idToken1, rememberedCookie := fx.optInRememberedBrowserOverHTTPS(
			browser, client, clientSecret, redirectURI.URI, user, password, otpSecret, "no")

		entries, err := database.GetRememberedBrowsersByUserID(context.Background(), nil, user.ID)
		require.NoError(t, err)
		require.Len(t, entries, 1)
		mgmtID := entries[0].ManagementID

		logoutResp := fx.loadPageRaw(browser, fx.baseURL+"/auth/logout?id_token_hint="+url.QueryEscape(idToken1))
		_ = logoutResp.Body.Close()

		// Step 2: Start fresh password return -> /auth/level2 selects provisional skip -> pauses at Stay.
		codeVerifier := testCodeVerifier + "-rev-" + fake.LetterN(10)
		authResp := fx.loadPageRaw(browser, fx.authorizeURL(
			client, redirectURI.URI, "openid profile", oauth.GeneratePKCECodeChallenge(codeVerifier), fake.LetterN(8), fake.LetterN(8)))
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
		resp = fx.loadPageRaw(browser, level2Loc)
		completedLoc := assertRedirect(t, resp, "/auth/completed")
		_ = resp.Body.Close()

		pauseResp := fx.loadPageRaw(browser, completedLoc)
		keepLoc := assertRedirect(t, pauseResp, "/auth/keep-signed-in")
		_ = pauseResp.Body.Close()

		// Step 3: While paused at Stay signed in, a second actor remotely forgets the entry without the cookie.
		forgetRes, err := rememberedbrowser.ForgetOne(context.Background(), database, user.ID, mgmtID)
		require.NoError(t, err)
		assert.True(t, forgetRes.Changed)

		// User answers Stay = "yes".
		keepPage := fx.loadPageRaw(browser, keepLoc)
		require.Equal(t, http.StatusOK, keepPage.StatusCode)
		keepPostResp := fx.submitKeepSignedIn(browser, keepLoc, keepPage, "yes")
		_ = keepPage.Body.Close()
		completedLoc2 := assertRedirect(t, keepPostResp, "/auth/completed")
		_ = keepPostResp.Body.Close()

		// Step 4: /auth/completed declines the revoked skip under lock and falls back to /auth/level2 -> /auth/otp
		// (keeping valid password proof and Stay answer, emitting no remembered_browser_used).
		fallbackResp := fx.loadPageRaw(browser, completedLoc2)
		level2FallbackLoc := assertRedirect(t, fallbackResp, "/auth/level2")
		_ = fallbackResp.Body.Close()

		usedLogs, _, err := database.GetAuditLogsPaginated(context.Background(), nil, 1, 10, record.AuditLogFilter{
			AuditEvent: audit.EventRememberedBrowserUsed,
			UserID:     user.ID,
		})
		require.NoError(t, err)
		assert.Empty(t, usedLogs, "revoked skip must not emit remembered_browser_used")

		// /auth/level2 sends directly to /auth/otp without attempting another skip.
		resp = fx.loadPageRaw(browser, level2FallbackLoc)
		otpFallbackLoc := assertRedirect(t, resp, "/auth/otp")
		_ = resp.Body.Close()

		// User enters a genuine OTP code (using next TOTP step or distinct code) -> /auth/completed skips Stay
		// because the Stay answer was preserved, and binds a genuine pwd+otp session!
		otpPage := fx.loadPageRaw(browser, otpFallbackLoc)
		require.Equal(t, http.StatusOK, otpPage.StatusCode)
		otpCode := otptest.Code(t, otpSecret, time.Now())
		otpPostResp := fx.submitOTP(browser, otpFallbackLoc, otpPage, otpCode, nil)
		_ = otpPage.Body.Close()
		completedAfterOTP := assertRedirect(t, otpPostResp, "/auth/completed")
		_ = otpPostResp.Body.Close()

		// Stay was already answered ("yes"), so /auth/completed proceeds straight to /auth/issue!
		finalResp := fx.loadPageRaw(browser, completedAfterOTP)
		issueLoc := assertRedirect(t, finalResp, "/auth/issue")
		_ = finalResp.Body.Close()

		issueResp := fx.loadPageRaw(browser, issueLoc)
		codeVal, _ := getCodeAndStateFromURL(t, issueResp)
		_ = issueResp.Body.Close()
		tokens := fx.exchangeCode(browser, client.ClientIdentifier, clientSecret, codeVal, redirectURI.URI, codeVerifier)
		idToken2 := fx.verifyToken(tokens["id_token"].(string))
		assert.Equal(t, []interface{}{"pwd", "otp"}, idToken2.Claims["amr"])

		sessionsAfterFallback, err := database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
		require.NoError(t, err)
		require.Len(t, sessionsAfterFallback, 1)
		assert.True(t, sessionsAfterFallback[0].KeepSignedIn, "preserved Stay answer must be applied on fallback OTP bind")
		assert.False(t, sessionsAfterFallback[0].RememberedBrowserManagementID.Valid)

		// Step 5: Sign out again; browser STILL retains the revoked cookie (never cleared on miss).
		// Next password return goes directly to /auth/otp.
		logoutResp2 := fx.loadPageRaw(browser, fx.baseURL+"/auth/logout?id_token_hint="+url.QueryEscape(tokens["id_token"].(string)))
		_ = logoutResp2.Body.Close()
		retained := cookiesByName(browser.Jar, fx.baseURL, "__Host-authserver_remembered")
		require.Len(t, retained, 1, "retained cookie must not be cleared on miss or logout")
		assert.Equal(t, rememberedCookie.Value, retained[0].Value)

		authResp3 := fx.loadPageRaw(browser, fx.authorizeURL(
			client, redirectURI.URI, "openid", oauth.GeneratePKCECodeChallenge(testCodeVerifier+"-after-forget"), fake.LetterN(8), fake.LetterN(8)))
		level1Loc3 := assertRedirect(t, authResp3, "/auth/level1")
		_ = authResp3.Body.Close()
		resp = fx.loadPage(browser, level1Loc3)
		pwdLoc3 := assertRedirect(t, resp, "/auth/pwd")
		_ = resp.Body.Close()
		pwdPage3 := fx.loadPage(browser, pwdLoc3)
		resp = fx.submitPassword(browser, pwdLoc3, pwdPage3, user.Email, password)
		_ = pwdPage3.Body.Close()
		level1DoneLoc3 := assertRedirect(t, resp, "/auth/level1completed")
		_ = resp.Body.Close()
		resp = fx.loadPage(browser, level1DoneLoc3)
		level2Loc3 := assertRedirect(t, resp, "/auth/level2")
		_ = resp.Body.Close()
		resp = fx.loadPageRaw(browser, level2Loc3)
		assertRedirect(t, resp, "/auth/otp")
		_ = resp.Body.Close()
	})

	t.Run("closed gate ignores an active remembered-browser cookie on password return", func(t *testing.T) {
		client, _, redirectURI := createIsolatedOptionalClient(t, true)
		user, password, _ := createIsolatedOTPEnrolledUser(t)

		// Seed an active remembered-browser entry and place its cookie on the closed-gate fixture.
		_, rawSecret := seedRememberedEntryForHTTPS(t, user, time.Now().UTC().Truncate(time.Microsecond))

		fxClosed := newHTTPSAuthServerFixture(t, rememberbrowser.ClosedGate())
		browser := fxClosed.newBrowser()
		parsedBase, err := url.Parse(fxClosed.baseURL)
		require.NoError(t, err)
		browser.Jar.SetCookies(parsedBase, []*http.Cookie{{
			Name:     "__Host-authserver_remembered",
			Value:    rawSecret,
			Path:     "/",
			Secure:   true,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
		}})

		authResp := fxClosed.loadPageRaw(browser, fxClosed.authorizeURL(
			client, redirectURI.URI, "openid", oauth.GeneratePKCECodeChallenge(testCodeVerifier+"-closed-skip"), fake.LetterN(8), fake.LetterN(8)))
		level1Loc := assertRedirect(t, authResp, "/auth/level1")
		_ = authResp.Body.Close()
		resp := fxClosed.loadPage(browser, level1Loc)
		pwdLoc := assertRedirect(t, resp, "/auth/pwd")
		_ = resp.Body.Close()
		pwdPage := fxClosed.loadPage(browser, pwdLoc)
		resp = fxClosed.submitPassword(browser, pwdLoc, pwdPage, user.Email, password)
		_ = pwdPage.Body.Close()
		level1DoneLoc := assertRedirect(t, resp, "/auth/level1completed")
		_ = resp.Body.Close()
		resp = fxClosed.loadPage(browser, level1DoneLoc)
		level2Loc := assertRedirect(t, resp, "/auth/level2")
		_ = resp.Body.Close()
		resp = fxClosed.loadPageRaw(browser, level2Loc)
		assertRedirect(t, resp, "/auth/otp")
		_ = resp.Body.Close()
	})
}
