package integration

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/sessionkeys"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/authserver/internal/usersession"
	"github.com/leodip/goiabada/core/hashutil"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func (f *httpsAuthServerFixture) refreshToken(browser *http.Client, clientID, clientSecret, refreshToken string) map[string]interface{} {
	f.t.Helper()
	return doPostToTokenEndpoint(f.t, browser, f.baseURL+"/auth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientID},
		"client_secret": {clientSecret},
		"refresh_token": {refreshToken},
	}, func(req *http.Request) {
		req.Header.Set("Origin", f.baseURL)
	})
}

func seedMarkedHTTPSBrowserState(t *testing.T, fx *httpsAuthServerFixture, user *record.User,
	userSession *record.UserSession, ac *ceremony.AuthContext, rememberedCookieRaw string) *http.Client {
	t.Helper()

	browser := fx.newBrowser()
	parsedBase, err := url.Parse(fx.baseURL)
	require.NoError(t, err)

	store := ceremony.NewStore(fx.sessionStore, sessionkeys.AuthServerSessionName)

	// 1. Add the prepared ceremony to a fresh server-side browser session.
	req1 := httptest.NewRequest(http.MethodGet, fx.baseURL+"/auth/authorize", nil)
	rr1 := httptest.NewRecorder()
	require.NoError(t, store.AddAuthContext(rr1, req1, ac))
	cookies := rr1.Result().Cookies()
	require.NotEmpty(t, cookies)

	// 2. Bind userSession.SessionIdentifier into that browser session.
	req2 := httptest.NewRequest(http.MethodGet, fx.baseURL+"/auth/completed", nil)
	for _, c := range cookies {
		req2.AddCookie(c)
	}
	rr2 := httptest.NewRecorder()
	require.NoError(t, store.RegenerateSessionAndBind(rr2, req2, ac.Request().CeremonyID, user.ID,
		userSession.SessionIdentifier, ceremony.KeepSignedIn{}))
	boundCookies := rr2.Result().Cookies()
	require.NotEmpty(t, boundCookies)

	if rememberedCookieRaw != "" {
		boundCookies = append(boundCookies, &http.Cookie{
			Name:     "__Host-authserver_remembered",
			Value:    rememberedCookieRaw,
			Path:     "/",
			Secure:   true,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
		})
	}
	browser.Jar.SetCookies(parsedBase, boundCookies)
	return browser
}

func seedRememberedEntryForHTTPS(t *testing.T, user *record.User, now time.Time) (*record.RememberedBrowser, string) {
	t.Helper()
	// Mint a canonical 64-hex secret whose raw value we can place into the test browser cookie jar.
	rawSecret := hashutil.HashString("rb-https-secret-" + fake.LetterN(24))
	secret, ok := rememberedbrowser.ParseSecret(rawSecret)
	require.True(t, ok)

	mgmtID := hashutil.HashString("rb-https-mgmt-" + fake.LetterN(24))[:32]
	entry := &record.RememberedBrowser{
		UserID:              user.ID,
		ManagementID:        mgmtID,
		BrowserName:         "Chrome 135",
		BrowserOS:           "Linux",
		CreatedAt:           now.Add(-24 * time.Hour),
		ExpiresAt:           now.Add(29 * 24 * time.Hour),
		AuthStateGeneration: user.AuthStateGeneration,
		Level2Generation:    user.Level2Generation,
	}
	require.NoError(t, database.CreateRememberedBrowser(context.Background(), nil, entry, secret.Digest()))
	return entry, rawSecret
}

func seedMarkedSessionForHTTPS(t *testing.T, user *record.User, pwdAt time.Time, lastAccessed time.Time, mgmtID string) *record.UserSession {
	t.Helper()
	sess := &record.UserSession{
		SessionIdentifier:             "https-marked-" + fake.LetterN(16),
		Started:                       pwdAt,
		LastAccessed:                  lastAccessed,
		AuthMethods:                   oidc.AuthMethodPassword.String() + " " + oidc.AMRRememberedBrowser,
		ACRLevel:                      record.ACRLevel2Optional,
		AuthTime:                      pwdAt,
		Level1AuthTime:                pwdAt,
		IPAddress:                     "127.0.0.1",
		DeviceName:                    "Chrome",
		DeviceType:                    "browser",
		DeviceOS:                      "Linux",
		UserAgent:                     "Mozilla/5.0",
		DeviceID:                      "dev-" + fake.LetterN(12),
		AuthStateGeneration:           user.AuthStateGeneration,
		Level2Generation:              user.Level2Generation,
		RememberedBrowserManagementID: sql.NullString{String: mgmtID, Valid: mgmtID != ""},
		UserID:                        user.ID,
	}
	require.NoError(t, database.CreateUserSession(context.Background(), nil, sess))
	return sess
}

func prepareMarkedCeremony(t *testing.T, freshBound bool, client *record.Client, redirectURI string,
	scope string, codeChallenge string, prompt string, user *record.User, sess *record.UserSession) *ceremony.AuthContext {
	t.Helper()
	req := ceremony.Request{
		CeremonyID:             ceremony.NewID(),
		ClientID:               client.ClientIdentifier,
		RedirectURI:            redirectURI,
		ResponseType:           "code",
		ResponseMode:           "query",
		CodeChallenge:          codeChallenge,
		CodeChallengeMethod:    "S256",
		State:                  "st-" + fake.LetterN(8),
		Nonce:                  "nc-" + fake.LetterN(8),
		Prompt:                 prompt,
		RequestedScope:         scope,
		RememberBrowserMaxDays: 30,
	}
	req.SetTargetACRLevel(record.ACRLevel2Optional)

	ac := ceremony.NewAuthContext(req)
	ac.Scope = scope
	pwdAt := sess.Level1AuthTime
	if freshBound {
		ac.RecordLevel1Verified(signinmethods.IDPassword, user, pwdAt)
		ac.ACRLevel = record.ACRLevel2Optional
		ac.AuthMethods = sess.AuthMethods
		ac.AuthenticatedAt = &pwdAt
		ac.RememberBrowserSpent = true
		bound, ok := ac.NewRememberBrowserBoundSkip(sess)
		require.True(t, ok)
		ac.RememberBrowserBoundSkip = bound
	} else {
		ac.AdoptSession(sess)
		ac.AuthenticatedAt = &pwdAt
	}
	ac.AuthState = ceremony.AuthStateReadyToIssueCode
	return ac
}

func assertAMRClaim(t *testing.T, claims map[string]interface{}, want []string) {
	t.Helper()
	raw, ok := claims["amr"].([]interface{})
	require.True(t, ok, "expected amr array claim, got %T (%v)", claims["amr"], claims["amr"])
	got := make([]string, len(raw))
	for i, item := range raw {
		s, ok := item.(string)
		require.True(t, ok)
		got[i] = s
	}
	assert.Equal(t, want, got)
}

func assertAuthTimeClaim(t *testing.T, claims map[string]interface{}, wantUnix int64) {
	t.Helper()
	raw, ok := claims["auth_time"].(float64)
	require.True(t, ok, "expected numeric auth_time claim, got %T (%v)", claims["auth_time"], claims["auth_time"])
	assert.Equal(t, wantUnix, int64(raw))
}

// TestRememberBrowser_HTTPSCodeIssuanceRedemptionAndRefresh exercises Slice 9 over real HTTPS with
// real middleware, cookie jar, database storage, and RS256 token verification (#1172 decisions 6 & 8):
//   - both prepared fresh-bound (PurposeIssueBoundSkip) and adopted SSO (PurposeReuse) ceremonies
//     succeed beyond the 30-minute pre-bind password cap without touching last_used_at;
//   - redeemed ID tokens (when openid is granted) and access tokens carry urn:goiabada:level2_optional,
//     ["pwd","remembered_browser"], and the password instant without requiring any browser entry;
//   - session-bound and offline refreshes both preserve the original claims even after session step-up
//     and entry forgetting (and after session termination for offline);
//   - late revocation refuses interactively (restarting at /auth/level1) and silently
//     (interaction_required for valid session owing a factor, login_required for invalid session);
//   - level 1 projection works with no cookie, no entry, and a nonparticipating client, projecting urn:goiabada:level1,
//     ["pwd","remembered_browser"], and the password instant without altering the session proof.
func TestRememberBrowser_HTTPSCodeIssuanceRedemptionAndRefresh(t *testing.T) {
	changeSettings(t, func(settings *record.Settings) {
		settings.RememberBrowserEnabled = true
		settings.RememberBrowserLifetimeDays = 30
		settings.UserSessionIdleTimeoutInSeconds = 7200
		settings.UserSessionMaxLifetimeInSeconds = 86400
	})

	t.Run("fresh-bound and adopted ceremonies beyond 30m cap, redemption, and both refresh paths after step-up and forget", func(t *testing.T) {
		fx := newHTTPSAuthServerFixture(t)

		for _, tc := range []struct {
			name       string
			freshBound bool
			prompt     string
		}{
			{"prepared fresh-bound skip beyond 30m cap", true, ""},
			{"prepared adopted marked SSO", false, ""},
		} {
			t.Run(tc.name, func(t *testing.T) {
				ctx := context.Background()
				client, clientSecret, redirectURI := createIsolatedOptionalClient(t, true)
				user, _, _ := createIsolatedOTPEnrolledUser(t)

				now := time.Now().UTC().Truncate(time.Microsecond)
				// Beyond the 30-minute pre-bind cap while session (2h idle, 24h max) and entry remain valid.
				pwdAt := now.Add(-45 * time.Minute)
				entry, rawSecret := seedRememberedEntryForHTTPS(t, user, now)
				sess := seedMarkedSessionForHTTPS(t, user, pwdAt, now.Add(-time.Minute), entry.ManagementID)

				// 1. Session-bound grant (openid profile)
				verifier := testCodeVerifier + "-" + fake.LetterN(8)
				ac := prepareMarkedCeremony(t, tc.freshBound, client, redirectURI.URI, "openid profile",
					oauth.GeneratePKCECodeChallenge(verifier), tc.prompt, user, sess)
				browser := seedMarkedHTTPSBrowserState(t, fx, user, sess, ac, rawSecret)

				issueResp := fx.loadPageRaw(browser, fx.baseURL+"/auth/issue?ceremony="+ac.Request().CeremonyID)
				require.Equal(t, http.StatusFound, issueResp.StatusCode)
				loc, err := url.Parse(issueResp.Header.Get("Location"))
				require.NoError(t, err)
				_ = issueResp.Body.Close()

				authCode := loc.Query().Get("code")
				require.NotEmpty(t, authCode)

				// Verify stored code and that issuance did NOT touch last_used_at.
				storedCode, err := database.GetCodeByCodeHash(ctx, nil, hashutil.HashString(authCode), false)
				require.NoError(t, err)
				require.NotNil(t, storedCode)
				assert.Equal(t, record.ACRLevel2Optional, storedCode.ACRLevel)
				assert.Equal(t, "pwd remembered_browser", storedCode.AuthMethods)
				assert.Equal(t, pwdAt.Unix(), storedCode.AuthenticatedAt.Unix())

				afterIssueEntry, err := database.GetRememberedBrowserByID(ctx, nil, entry.ID)
				require.NoError(t, err)
				require.NotNil(t, afterIssueEntry)
				assert.False(t, afterIssueEntry.LastUsedAt.Valid, "code issuance must never stamp last_used_at")

				// 2. Offline grant (openid offline_access) with stored consent before forgetting entry
				require.NoError(t, database.CreateUserConsent(ctx, nil, &record.UserConsent{
					UserID:    user.ID,
					ClientID:  client.ID,
					Scope:     "openid offline_access",
					GrantedAt: sql.NullTime{Time: now, Valid: true},
				}))
				offlineVerifier := testCodeVerifier + "-off-" + fake.LetterN(8)
				offlineAC := prepareMarkedCeremony(t, tc.freshBound, client, redirectURI.URI, "openid offline_access",
					oauth.GeneratePKCECodeChallenge(offlineVerifier), tc.prompt, user, sess)
				offlineBrowser := seedMarkedHTTPSBrowserState(t, fx, user, sess, offlineAC, rawSecret)

				offlineIssueResp := fx.loadPageRaw(offlineBrowser, fx.baseURL+"/auth/issue?ceremony="+offlineAC.Request().CeremonyID)
				require.Equal(t, http.StatusFound, offlineIssueResp.StatusCode)
				offlineLoc, err := url.Parse(offlineIssueResp.Header.Get("Location"))
				require.NoError(t, err)
				_ = offlineIssueResp.Body.Close()
				offlineCode := offlineLoc.Query().Get("code")
				require.NotEmpty(t, offlineCode)

				// 3. Redeem both codes WITHOUT any browser cookie (token endpoint client has empty jar).
				tokenClient := fx.newBrowser()
				tokResp := fx.exchangeCode(tokenClient, client.ClientIdentifier, clientSecret, authCode, redirectURI.URI, verifier)
				accessToken := fx.verifyToken(tokResp["access_token"].(string))
				idToken := fx.verifyToken(tokResp["id_token"].(string))
				sessionRefresh := tokResp["refresh_token"].(string)
				require.NotEmpty(t, sessionRefresh)

				for _, tok := range []*oauth.JWTToken{accessToken, idToken} {
					assert.Equal(t, record.ACRLevel2Optional.String(), tok.StringClaim("acr"))
					assertAMRClaim(t, tok.Claims, []string{"pwd", "remembered_browser"})
					assertAuthTimeClaim(t, tok.Claims, pwdAt.Unix())
				}
				assert.Equal(t, sess.SessionIdentifier, accessToken.StringClaim("sid"))

				offlineTokResp := fx.exchangeCode(tokenClient, client.ClientIdentifier, clientSecret, offlineCode, redirectURI.URI, offlineVerifier)
				offlineRefresh := offlineTokResp["refresh_token"].(string)
				require.NotEmpty(t, offlineRefresh)
				offlineAT := fx.verifyToken(offlineTokResp["access_token"].(string))
				assert.Equal(t, record.ACRLevel2Optional.String(), offlineAT.StringClaim("acr"))
				assertAMRClaim(t, offlineAT.Claims, []string{"pwd", "remembered_browser"})
				assertAuthTimeClaim(t, offlineAT.Claims, pwdAt.Unix())
				assert.Empty(t, offlineAT.StringClaim("sid"), "offline access token omits sid")

				// 4. Step up the user session to genuine pwd+otp (level2_mandatory) AND forget the
				//    remembered-browser entry completely.
				otpTime := now.Add(-30 * time.Second)
				otpGen := user.Level2Generation
				stepped, err := usersession.NewManager(database).BindUserSession(ctx, sess.SessionIdentifier, client.ID,
					usersession.Authentication{
						UserID:         user.ID,
						AuthMethods:    "pwd otp",
						ACRLevel:       record.ACRLevel2Mandatory,
						AuthTime:       &otpTime,
						Level2Evidence: signinmethods.Level2Evidence{Claimed: true, Generation: &otpGen},
					}, false, &otpGen, "127.0.0.1")
				require.NoError(t, err)
				assert.Equal(t, record.ACRLevel2Mandatory, stepped.ACRLevel)
				assert.Equal(t, "pwd otp", stepped.AuthMethods)
				assert.False(t, stepped.RememberedBrowserManagementID.Valid)

				fRes, err := forgetRememberedBrowserForIntegration(ctx, user.ID, entry.ManagementID)
				require.NoError(t, err)
				require.True(t, fRes.Changed)

				// 5. Session-bound refresh AFTER step-up + forget: preserves original marked claims
				//    without downgrading the stepped-up session.
				refreshed := fx.refreshToken(tokenClient, client.ClientIdentifier, clientSecret, sessionRefresh)
				refreshedAT := fx.verifyToken(refreshed["access_token"].(string))
				refreshedID := fx.verifyToken(refreshed["id_token"].(string))
				for _, tok := range []*oauth.JWTToken{refreshedAT, refreshedID} {
					assert.Equal(t, record.ACRLevel2Optional.String(), tok.StringClaim("acr"))
					assertAMRClaim(t, tok.Claims, []string{"pwd", "remembered_browser"})
					assertAuthTimeClaim(t, tok.Claims, pwdAt.Unix())
				}
				assert.Equal(t, sess.SessionIdentifier, refreshedAT.StringClaim("sid"))

				afterRefreshSess, err := database.GetUserSessionBySessionIdentifier(ctx, nil, sess.SessionIdentifier)
				require.NoError(t, err)
				require.NotNil(t, afterRefreshSess)
				assert.Equal(t, record.ACRLevel2Mandatory, afterRefreshSess.ACRLevel, "refresh must not alter stepped-up session ACR")
				assert.Equal(t, "pwd otp", afterRefreshSess.AuthMethods, "refresh must not alter stepped-up session AMR")

				// 6. Terminate the user session, then refresh the offline token: STILL succeeds and
				//    preserves the original marked claims with no browser entry and no live session.
				require.NoError(t, database.DeleteUserSession(ctx, nil, sess.ID))
				offRefreshed := fx.refreshToken(tokenClient, client.ClientIdentifier, clientSecret, offlineRefresh)
				offRefreshedAT := fx.verifyToken(offRefreshed["access_token"].(string))
				offRefreshedID := fx.verifyToken(offRefreshed["id_token"].(string))
				for _, tok := range []*oauth.JWTToken{offRefreshedAT, offRefreshedID} {
					assert.Equal(t, record.ACRLevel2Optional.String(), tok.StringClaim("acr"))
					assertAMRClaim(t, tok.Claims, []string{"pwd", "remembered_browser"})
					assertAuthTimeClaim(t, tok.Claims, pwdAt.Unix())
				}
				assert.Empty(t, offRefreshedAT.StringClaim("sid"))
			})
		}
	})

	t.Run("late refusal over HTTPS: interactive restarts at level 1, silent answers interaction_required or login_required", func(t *testing.T) {
		ctx := context.Background()
		fx := newHTTPSAuthServerFixture(t)

		t.Run("interactive fresh-bound late forget restarts at /auth/level1", func(t *testing.T) {
			client, _, redirectURI := createIsolatedOptionalClient(t, true)
			user, _, _ := createIsolatedOTPEnrolledUser(t)
			now := time.Now().UTC().Truncate(time.Microsecond)
			pwdAt := now.Add(-45 * time.Minute)
			entry, rawSecret := seedRememberedEntryForHTTPS(t, user, now)
			sess := seedMarkedSessionForHTTPS(t, user, pwdAt, now.Add(-time.Minute), entry.ManagementID)
			ac := prepareMarkedCeremony(t, true, client, redirectURI.URI, "openid",
				oauth.GeneratePKCECodeChallenge(testCodeVerifier+"-late-int"), "", user, sess)
			browser := seedMarkedHTTPSBrowserState(t, fx, user, sess, ac, rawSecret)

			// Forget entry before /auth/issue runs.
			fRes, err := forgetRememberedBrowserForIntegration(ctx, user.ID, entry.ManagementID)
			require.NoError(t, err)
			require.True(t, fRes.Changed)

			resp := fx.loadPageRaw(browser, fx.baseURL+"/auth/issue?ceremony="+ac.Request().CeremonyID)
			level1Loc := assertRedirect(t, resp, "/auth/level1")
			_ = resp.Body.Close()

			restarted := fx.loadStoredCeremony(browser, level1Loc)
			assert.Equal(t, ceremony.AuthStateRequiresLevel1, restarted.AuthState)
			assert.Nil(t, restarted.RememberBrowserBoundSkip)
		})

		t.Run("silent adopted late forget returns interaction_required", func(t *testing.T) {
			client, _, redirectURI := createIsolatedOptionalClient(t, true)
			user, _, _ := createIsolatedOTPEnrolledUser(t)
			now := time.Now().UTC().Truncate(time.Microsecond)
			pwdAt := now.Add(-45 * time.Minute)
			entry, rawSecret := seedRememberedEntryForHTTPS(t, user, now)
			sess := seedMarkedSessionForHTTPS(t, user, pwdAt, now.Add(-time.Minute), entry.ManagementID)
			ac := prepareMarkedCeremony(t, false, client, redirectURI.URI, "openid",
				oauth.GeneratePKCECodeChallenge(testCodeVerifier+"-late-sil"), "none", user, sess)
			browser := seedMarkedHTTPSBrowserState(t, fx, user, sess, ac, rawSecret)

			fRes, err := forgetRememberedBrowserForIntegration(ctx, user.ID, entry.ManagementID)
			require.NoError(t, err)
			require.True(t, fRes.Changed)

			resp := fx.loadPageRaw(browser, fx.baseURL+"/auth/issue?ceremony="+ac.Request().CeremonyID)
			require.Equal(t, http.StatusFound, resp.StatusCode)
			loc, err := url.Parse(resp.Header.Get("Location"))
			require.NoError(t, err)
			_ = resp.Body.Close()
			assert.Equal(t, oidc.ErrorInteractionRequired, loc.Query().Get("error"))
			assert.Equal(t, "Higher authentication level required", loc.Query().Get("error_description"))
		})

		t.Run("silent adopted deleted session returns login_required", func(t *testing.T) {
			client, _, redirectURI := createIsolatedOptionalClient(t, true)
			user, _, _ := createIsolatedOTPEnrolledUser(t)
			now := time.Now().UTC().Truncate(time.Microsecond)
			pwdAt := now.Add(-45 * time.Minute)
			entry, rawSecret := seedRememberedEntryForHTTPS(t, user, now)
			sess := seedMarkedSessionForHTTPS(t, user, pwdAt, now.Add(-time.Minute), entry.ManagementID)
			ac := prepareMarkedCeremony(t, false, client, redirectURI.URI, "openid",
				oauth.GeneratePKCECodeChallenge(testCodeVerifier+"-late-gone"), "none", user, sess)
			browser := seedMarkedHTTPSBrowserState(t, fx, user, sess, ac, rawSecret)

			require.NoError(t, database.DeleteUserSession(ctx, nil, sess.ID))

			resp := fx.loadPageRaw(browser, fx.baseURL+"/auth/issue?ceremony="+ac.Request().CeremonyID)
			require.Equal(t, http.StatusFound, resp.StatusCode)
			loc, err := url.Parse(resp.Header.Get("Location"))
			require.NoError(t, err)
			_ = resp.Body.Close()
			assert.Equal(t, oidc.ErrorLoginRequired, loc.Query().Get("error"))
		})
	})

	t.Run("level 1 projection over HTTPS requires no cookie or entry and works for a nonparticipating client without mutating session proof", func(t *testing.T) {
		ctx := context.Background()
		fx := newHTTPSAuthServerFixture(t)
		client, clientSecret, redirectURI := createIsolatedOptionalClient(t, false)
		client.DefaultACRLevel = record.ACRLevel1
		require.NoError(t, database.UpdateClient(ctx, nil, client))

		user, _, _ := createIsolatedOTPEnrolledUser(t)
		now := time.Now().UTC().Truncate(time.Microsecond)
		pwdAt := now.Add(-50 * time.Minute)
		// Session carries a dangling management ID (entry forgotten/absent) and NO cookie is sent.
		danglingMgmtID := "dddddddddddddddddddddddddddddddd"
		sess := seedMarkedSessionForHTTPS(t, user, pwdAt, now.Add(-time.Minute), danglingMgmtID)

		// Prepare ceremony via /auth/authorize with prompt=none so SilentAuthentication itself runs
		// SetACRLevel + ProjectedAuthTime and sends it to /auth/issue!
		verifier := testCodeVerifier + "-l1proj-" + fake.LetterN(8)
		browser := fx.newBrowser()
		parsedBase, err := url.Parse(fx.baseURL)
		require.NoError(t, err)

		// Seed only the browser session with SessionIdentifier (no remembered-browser cookie).
		store := ceremony.NewStore(fx.sessionStore, sessionkeys.AuthServerSessionName)
		seedAC := ceremony.NewAuthContext(ceremony.Request{CeremonyID: ceremony.NewID(), ClientID: client.ClientIdentifier})
		r1 := httptest.NewRequest(http.MethodGet, fx.baseURL+"/auth/authorize", nil)
		w1 := httptest.NewRecorder()
		require.NoError(t, store.AddAuthContext(w1, r1, seedAC))
		r2 := httptest.NewRequest(http.MethodGet, fx.baseURL+"/auth/completed", nil)
		for _, c := range w1.Result().Cookies() {
			r2.AddCookie(c)
		}
		w2 := httptest.NewRecorder()
		require.NoError(t, store.RegenerateSessionAndBind(w2, r2, seedAC.Request().CeremonyID, user.ID, sess.SessionIdentifier, ceremony.KeepSignedIn{}))
		browser.Jar.SetCookies(parsedBase, w2.Result().Cookies())

		authURL := fx.authorizeURL(client, redirectURI.URI, "openid profile",
			oauth.GeneratePKCECodeChallenge(verifier), "st-l1", "nc-l1") + "&prompt=none"
		authResp := fx.loadPageRaw(browser, authURL)
		issueLoc := assertRedirect(t, authResp, "/auth/issue")
		_ = authResp.Body.Close()

		issueResp := fx.loadPageRaw(browser, issueLoc)
		require.Equal(t, http.StatusFound, issueResp.StatusCode)
		loc, err := url.Parse(issueResp.Header.Get("Location"))
		require.NoError(t, err)
		_ = issueResp.Body.Close()

		authCode := loc.Query().Get("code")
		require.NotEmpty(t, authCode)

		tokenClient := fx.newBrowser()
		tokResp := fx.exchangeCode(tokenClient, client.ClientIdentifier, clientSecret, authCode, redirectURI.URI, verifier)
		at := fx.verifyToken(tokResp["access_token"].(string))
		idt := fx.verifyToken(tokResp["id_token"].(string))
		for _, tok := range []*oauth.JWTToken{at, idt} {
			assert.Equal(t, record.ACRLevel1.String(), tok.StringClaim("acr"), "level 1 target must project urn:goiabada:level1")
			assertAMRClaim(t, tok.Claims, []string{"pwd", "remembered_browser"})
			assertAuthTimeClaim(t, tok.Claims, pwdAt.Unix())
		}

		// Verify the session row kept its original level2_optional / pwd remembered_browser / management ID proof!
		afterSess, err := database.GetUserSessionBySessionIdentifier(ctx, nil, sess.SessionIdentifier)
		require.NoError(t, err)
		require.NotNil(t, afterSess)
		assert.Equal(t, record.ACRLevel2Optional, afterSess.ACRLevel)
		assert.Equal(t, "pwd remembered_browser", afterSess.AuthMethods)
		assert.True(t, afterSess.RememberedBrowserManagementID.Valid)
		assert.Equal(t, danglingMgmtID, afterSess.RememberedBrowserManagementID.String)
	})
}

func forgetRememberedBrowserForIntegration(ctx context.Context, userID int64, managementID string) (rememberedbrowser.ForgetResult, error) {
	var committed rememberedbrowser.ForgetResult
	err := database.RunInTransaction(ctx, func(tx *sql.Tx) error {
		committed = rememberedbrowser.ForgetResult{}
		locks, lockErr := rememberedbrowser.AcquireLocksTx(ctx, database, tx, rememberedbrowser.LockRequest{UserIDs: []int64{userID}})
		if lockErr != nil {
			return lockErr
		}
		res, forgetErr := rememberedbrowser.ForgetTx(ctx, database, tx, locks, rememberedbrowser.ForgetRequest{
			UserID:       userID,
			ManagementID: managementID,
		})
		if forgetErr != nil {
			return forgetErr
		}
		committed = res
		return nil
	})
	if err != nil {
		return rememberedbrowser.ForgetResult{}, err
	}
	return committed, nil
}
