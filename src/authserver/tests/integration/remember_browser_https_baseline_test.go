package integration

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/otp/otptest"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/authserver/internal/sessionbackend"
	"github.com/leodip/goiabada/authserver/internal/sessionkeys"
	"github.com/leodip/goiabada/authserver/internal/signingkeys"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/leodip/goiabada/core/sessionstore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRememberBrowser_BaselineSignInAndPolicySnapshots exercises baseline optional-level-2 OTP
// sign-in across both the normal plain-HTTP integration server and the isolated real-HTTPS
// integration fixture (with the composition gate closed and with it enabled), proving:
//   - real middleware, HSTS, Secure browser-session cookies, real storage, and RS256 token
//     verification work end to end on the isolated HTTPS fixture;
//   - the normal HTTP server freezes RememberBrowserMaxDays = 0;
//   - the HTTPS fixture freezes and retains RememberBrowserMaxDays = 30 and TargetACRLevel =
//     urn:goiabada:level2_optional across ceremony steps even when the composition gate is closed
//     and even if settings change mid-ceremony, while a client with AllowRememberedBrowser = false
//     freezes 0;
//   - baseline OTP sign-in emits real pwd+otp tokens, no __Host-authserver_remembered cookie, and
//     zero remembered_browsers rows (#1172 decisions 1 and 11).
func TestRememberBrowser_BaselineSignInAndPolicySnapshots(t *testing.T) {
	changeSettings(t, func(settings *record.Settings) {
		settings.RememberBrowserEnabled = true
		settings.RememberBrowserLifetimeDays = 30
	})

	t.Run("normal HTTP server baseline freezes zero ceiling and signs in cleanly", func(t *testing.T) {
		started := time.Now().UTC()
		client, clientSecret, redirectURI := createIsolatedOptionalClient(t, true)
		user, password, otpSecret := createIsolatedOTPEnrolledUser(t)

		codeVerifier := testCodeVerifier + "-" + fake.LetterN(12)
		codeChallenge := oauth.GeneratePKCECodeChallenge(codeVerifier)
		state := fake.LetterN(10)
		nonce := fake.LetterN(10)
		scope := "openid profile email"

		browser := createHTTPClient(t)
		destURL := appConfig.AuthServer.BaseURL + "/auth/authorize?client_id=" + client.ClientIdentifier +
			"&redirect_uri=" + redirectURI.URI +
			"&response_type=code&code_challenge_method=S256&code_challenge=" + codeChallenge +
			"&scope=openid+profile+email&state=" + state + "&nonce=" + nonce

		resp, err := browser.Get(destURL)
		require.NoError(t, err)
		level1Loc := assertRedirect(t, resp, "/auth/level1")
		_ = resp.Body.Close()

		// Inspect the real persisted ceremony from the shared database to verify plain HTTP
		// freezes RememberBrowserMaxDays == 0 while keeping TargetACRLevel intact.
		currentKeys, previousKeys, err := appConfig.AuthServer.SessionKeys()
		require.NoError(t, err)
		backend := sessionbackend.NewAuthServerBackend(database)
		baseStore, err := sessionstore.NewServerSideStore(backend, sessionkeys.SessionIdentifier, false,
			sessionstore.PersistentCookie(sessionbackend.NewKeepSignedIn(database)).
				WithMaxLifetime(sessionbackend.NewMaxLifetime(database)),
			currentKeys, previousKeys)
		require.NoError(t, err)
		httpStore, err := sessionstore.NewConditionalStore(baseStore, backend)
		require.NoError(t, err)

		savedAC := loadStoredCeremonyForStore(t, httpStore, appConfig.AuthServer.BaseURL, browser, level1Loc)
		assert.Equal(t, 0, savedAC.Request().RememberBrowserMaxDays, "plain HTTP must freeze RememberBrowserMaxDays to 0")
		assert.Equal(t, record.ACRLevel2Optional.String(), savedAC.Request().TargetACRLevel)

		resp = loadPage(t, browser, level1Loc)
		pwdLoc := assertRedirect(t, resp, "/auth/pwd")
		_ = resp.Body.Close()

		pwdPage := loadPage(t, browser, pwdLoc)
		resp = authenticateWithPassword(t, browser, pwdLoc, pwdPage, user.Email, password)
		_ = pwdPage.Body.Close()

		level1DoneLoc := assertRedirect(t, resp, "/auth/level1completed")
		_ = resp.Body.Close()
		resp = loadPage(t, browser, level1DoneLoc)

		level2Loc := assertRedirect(t, resp, "/auth/level2")
		_ = resp.Body.Close()
		resp = loadPage(t, browser, level2Loc)

		otpLoc := assertRedirect(t, resp, "/auth/otp")
		_ = resp.Body.Close()
		otpPage := loadPage(t, browser, otpLoc)
		otpCode := otptest.Code(t, otpSecret, time.Now())
		resp = authenticateWithOTP(t, browser, otpLoc, otpPage, otpCode)
		_ = otpPage.Body.Close()

		completedLoc := assertRedirect(t, resp, "/auth/completed")
		_ = resp.Body.Close()
		resp = loadPage(t, browser, completedLoc)

		issueLoc := assertRedirect(t, resp, "/auth/issue")
		_ = resp.Body.Close()
		resp = loadPage(t, browser, issueLoc)
		codeVal, returnedState := getCodeAndStateFromURL(t, resp)
		_ = resp.Body.Close()
		assert.Equal(t, state, returnedState)

		storedCode := loadCodeFromDatabase(t, codeVal)
		assert.Equal(t, record.ACRLevel2Optional, storedCode.ACRLevel)
		assert.Equal(t, oidc.AuthMethodPassword.String()+" "+oidc.AuthMethodOTP.String(), storedCode.AuthMethods)
		assertStampedSince(t, storedCode.AuthenticatedAt, started)

		tokens := postToTokenEndpoint(t, browser, appConfig.AuthServer.BaseURL+"/auth/token", map[string][]string{
			"grant_type":    {"authorization_code"},
			"client_id":     {client.ClientIdentifier},
			"client_secret": {clientSecret},
			"code":          {codeVal},
			"redirect_uri":  {redirectURI.URI},
			"code_verifier": {codeVerifier},
		})

		parser := signingkeys.NewTokenParser(database)
		idTokenRaw, ok := tokens["id_token"].(string)
		require.True(t, ok)
		accessTokenRaw, ok := tokens["access_token"].(string)
		require.True(t, ok)
		idToken, err := parser.DecodeAndValidateTokenString(context.Background(), idTokenRaw, true)
		require.NoError(t, err)
		accessToken, err := parser.DecodeAndValidateTokenString(context.Background(), accessTokenRaw, true)
		require.NoError(t, err)

		assert.Equal(t, scope, accessToken.StringClaim("scope"))
		assert.Equal(t, record.ACRLevel2Optional.String(), idToken.StringClaim("acr"))
		assert.Equal(t, []interface{}{"pwd", "otp"}, idToken.Claims["amr"])
		assert.Equal(t, nonce, idToken.StringClaim("nonce"))
		assert.Equal(t, user.Subject, idToken.StringClaim("sub"))
		assert.Equal(t, record.ACRLevel2Optional.String(), accessToken.StringClaim("acr"))
		assert.Equal(t, []interface{}{"pwd", "otp"}, accessToken.Claims["amr"])

		assert.Empty(t, cookiesByName(browser.Jar, appConfig.AuthServer.BaseURL, "__Host-authserver_remembered"))
		entries, err := database.GetRememberedBrowsersByUserID(context.Background(), nil, user.ID)
		require.NoError(t, err)
		assert.Empty(t, entries)
	})

	for _, tc := range []struct {
		name string
		gate rememberbrowser.Gate
	}{
		{"isolated HTTPS server with closed composition gate", rememberbrowser.ClosedGate()},
		{"isolated HTTPS server with enabled composition gate", rememberbrowser.EnabledGate()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Ensure settings start at 30 days and are restored even after the mid-ceremony edit below.
			changeSettings(t, func(settings *record.Settings) {
				settings.RememberBrowserEnabled = true
				settings.RememberBrowserLifetimeDays = 30
			})

			fx := newHTTPSAuthServerFixture(t, tc.gate)
			started := time.Now().UTC()

			allowedClient, allowedSecret, allowedRedirect := createIsolatedOptionalClient(t, true)
			disallowedClient, _, disallowedRedirect := createIsolatedOptionalClient(t, false)
			user, password, otpSecret := createIsolatedOTPEnrolledUser(t)

			// Verify a client with AllowRememberedBrowser=false freezes RememberBrowserMaxDays == 0
			// over HTTPS while keeping TargetACRLevel.
			disallowedBrowser := fx.newBrowser()
			disallowedResp := fx.loadPageRaw(disallowedBrowser, fx.authorizeURL(
				disallowedClient, disallowedRedirect.URI, "openid",
				oauth.GeneratePKCECodeChallenge(testCodeVerifier+"-disallowed"), fake.LetterN(8), fake.LetterN(8)))
			disallowedLevel1 := assertRedirect(t, disallowedResp, "/auth/level1")
			assert.Equal(t, "max-age=31536000; includeSubDomains", disallowedResp.Header.Get("Strict-Transport-Security"))
			_ = disallowedResp.Body.Close()

			disallowedAC := fx.loadStoredCeremony(disallowedBrowser, disallowedLevel1)
			assert.Equal(t, 0, disallowedAC.Request().RememberBrowserMaxDays,
				"client with AllowRememberedBrowser=false must freeze RememberBrowserMaxDays to 0 over HTTPS")
			assert.Equal(t, record.ACRLevel2Optional.String(), disallowedAC.Request().TargetACRLevel)

			// Now run a full baseline OTP sign-in for the eligible HTTPS client and verify the
			// frozen policy snapshot is retained across ceremony steps even if settings change
			// mid-ceremony.
			browser := fx.newBrowser()
			codeVerifier := testCodeVerifier + "-" + fake.LetterN(12)
			codeChallenge := oauth.GeneratePKCECodeChallenge(codeVerifier)
			state := fake.LetterN(10)
			nonce := fake.LetterN(10)
			scope := "openid profile email"

			authResp := fx.loadPageRaw(browser, fx.authorizeURL(
				allowedClient, allowedRedirect.URI, scope, codeChallenge, state, nonce))
			level1Loc := assertRedirect(t, authResp, "/auth/level1")
			assert.Equal(t, "max-age=31536000; includeSubDomains", authResp.Header.Get("Strict-Transport-Security"))
			var sessionCookie *http.Cookie
			for _, c := range authResp.Cookies() {
				if c.Name == "__Host-"+sessionkeys.AuthServerSessionName {
					sessionCookie = c
				}
			}
			require.NotNil(t, sessionCookie, "HTTPS fixture must set the __Host- prefixed authserver session cookie")
			assert.True(t, sessionCookie.Secure, "HTTPS fixture must set Secure on the authserver session cookie")
			assert.True(t, sessionCookie.HttpOnly)
			assert.Equal(t, "/", sessionCookie.Path)
			assert.Empty(t, sessionCookie.Domain)
			_ = authResp.Body.Close()

			afterAuthorize := fx.loadStoredCeremony(browser, level1Loc)
			assert.Equal(t, 30, afterAuthorize.Request().RememberBrowserMaxDays,
				"eligible HTTPS authorization must freeze RememberBrowserMaxDays to configured lifetime")
			assert.Equal(t, record.ACRLevel2Optional.String(), afterAuthorize.Request().TargetACRLevel)

			// Mutate settings mid-ceremony to prove the frozen request snapshot is retained across
			// subsequent steps rather than recomputed.
			liveSettings, err := database.GetSettingsByID(context.Background(), nil, 1)
			require.NoError(t, err)
			liveSettings.RememberBrowserLifetimeDays = 7
			require.NoError(t, database.UpdateSettings(context.Background(), nil, liveSettings))

			resp := fx.loadPage(browser, level1Loc)
			pwdLoc := assertRedirect(t, resp, "/auth/pwd")
			_ = resp.Body.Close()

			pwdPage := fx.loadPage(browser, pwdLoc)
			require.Equal(t, http.StatusOK, pwdPage.StatusCode)
			resp = fx.submitPassword(browser, pwdLoc, pwdPage, user.Email, password)
			_ = pwdPage.Body.Close()

			level1DoneLoc := assertRedirect(t, resp, "/auth/level1completed")
			_ = resp.Body.Close()

			afterPassword := fx.loadStoredCeremony(browser, level1DoneLoc)
			assert.Equal(t, 30, afterPassword.Request().RememberBrowserMaxDays,
				"RememberBrowserMaxDays snapshot must survive password verification unchanged")
			assert.Equal(t, record.ACRLevel2Optional.String(), afterPassword.Request().TargetACRLevel)

			resp = fx.loadPage(browser, level1DoneLoc)
			level2Loc := assertRedirect(t, resp, "/auth/level2")
			_ = resp.Body.Close()

			resp = fx.loadPage(browser, level2Loc)
			otpLoc := assertRedirect(t, resp, "/auth/otp")
			_ = resp.Body.Close()

			afterLevel2 := fx.loadStoredCeremony(browser, otpLoc)
			assert.Equal(t, 30, afterLevel2.Request().RememberBrowserMaxDays,
				"RememberBrowserMaxDays snapshot must survive level 2 selection unchanged")
			assert.Equal(t, record.ACRLevel2Optional.String(), afterLevel2.Request().TargetACRLevel)

			otpPage := fx.loadPage(browser, otpLoc)
			require.Equal(t, http.StatusOK, otpPage.StatusCode)
			otpCode := otptest.Code(t, otpSecret, time.Now())
			resp = fx.submitOTP(browser, otpLoc, otpPage, otpCode, nil)
			_ = otpPage.Body.Close()

			completedLoc := assertRedirect(t, resp, "/auth/completed")
			_ = resp.Body.Close()
			resp = fx.loadPage(browser, completedLoc)

			issueLoc := assertRedirect(t, resp, "/auth/issue")
			_ = resp.Body.Close()
			resp = fx.loadPage(browser, issueLoc)
			codeVal, returnedState := getCodeAndStateFromURL(t, resp)
			_ = resp.Body.Close()
			assert.Equal(t, state, returnedState)

			storedCode := loadCodeFromDatabase(t, codeVal)
			assert.Equal(t, allowedClient.ClientIdentifier, storedCode.Client.ClientIdentifier)
			assert.Equal(t, user.ID, storedCode.User.ID)
			assert.Equal(t, record.ACRLevel2Optional, storedCode.ACRLevel)
			assert.Equal(t, oidc.AuthMethodPassword.String()+" "+oidc.AuthMethodOTP.String(), storedCode.AuthMethods)
			assertStampedSince(t, storedCode.AuthenticatedAt, started)

			tokens := fx.exchangeCode(browser, allowedClient.ClientIdentifier, allowedSecret, codeVal,
				allowedRedirect.URI, codeVerifier)

			idTokenRaw, ok := tokens["id_token"].(string)
			require.True(t, ok)
			accessTokenRaw, ok := tokens["access_token"].(string)
			require.True(t, ok)
			idToken := fx.verifyToken(idTokenRaw)
			accessToken := fx.verifyToken(accessTokenRaw)

			assert.Equal(t, record.ACRLevel2Optional.String(), idToken.StringClaim("acr"))
			assert.Equal(t, []interface{}{"pwd", "otp"}, idToken.Claims["amr"])
			assert.Equal(t, user.Subject, idToken.StringClaim("sub"))
			assert.Equal(t, nonce, idToken.StringClaim("nonce"))
			authTimeClaim, ok := idToken.Claims["auth_time"].(float64)
			require.True(t, ok)
			assert.Equal(t, storedCode.AuthenticatedAt.UTC().Unix(), int64(authTimeClaim))

			assert.Equal(t, record.ACRLevel2Optional.String(), accessToken.StringClaim("acr"))
			assert.Equal(t, []interface{}{"pwd", "otp"}, accessToken.Claims["amr"])
			assert.Equal(t, user.Subject, accessToken.StringClaim("sub"))
			assert.Equal(t, scope, accessToken.StringClaim("scope"))

			assert.Empty(t, cookiesByName(browser.Jar, fx.baseURL, "__Host-authserver_remembered"))
			entries, err := database.GetRememberedBrowsersByUserID(context.Background(), nil, user.ID)
			require.NoError(t, err)
			assert.Empty(t, entries)
		})
	}
}
