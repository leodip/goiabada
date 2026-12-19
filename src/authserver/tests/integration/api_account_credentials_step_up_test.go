package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/otp/otptest"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/hashutil"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// issueRememberedBrowserGrant runs a real authorization-code flow for user through client using
// browser (and otpCode when user has an authenticator), seeds the unredeemed authorization code
// with "pwd remembered_browser" at urn:goiabada:level2_optional and a fresh auth_time, and
// exchanges it through the real token endpoint so the real signer produces the access and refresh
// tokens.
func issueRememberedBrowserGrant(
	t *testing.T,
	browser *http.Client,
	client signInClient,
	user *record.User,
	otpCode func() string,
) (accessToken, refreshToken string) {
	t.Helper()
	ctx := context.Background()

	rawCode, _, _ := authorizeCodeOn(t, browser, client, user, otpCode, nil)
	passwordTime := time.Now().UTC().Truncate(time.Second)

	storedCode, err := database.GetCodeByCodeHash(ctx, nil, hashutil.HashString(rawCode), false)
	require.NoError(t, err)
	require.NotNil(t, storedCode)
	storedCode.AuthMethods = oidc.AuthMethodPassword.String() + " " + oidc.AMRRememberedBrowser
	storedCode.ACRLevel = record.ACRLevel2Optional
	storedCode.AuthenticatedAt = passwordTime
	require.NoError(t, database.UpdateCode(ctx, nil, storedCode))

	tokens := postToTokenEndpoint(t, browser, appConfig.AuthServer.BaseURL+"/auth/token/", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {client.identifier},
		"client_secret": {client.secret},
		"code":          {rawCode},
		"redirect_uri":  {client.redirectURI},
		"code_verifier": {testCodeVerifier},
	})
	accessToken, ok := tokens["access_token"].(string)
	require.True(t, ok, "an access token is issued: %v", tokens)
	refreshToken, _ = tokens["refresh_token"].(string)

	claims := tokenClaims(t, accessToken)
	require.Equal(t, "urn:goiabada:level2_optional", claims["acr"])
	require.Equal(t, []any{"pwd", "remembered_browser"}, claims["amr"])
	return accessToken, refreshToken
}

// assertAPIStepUpRefusal verifies an Account API HTTP response matches RFC 9470's exact 401
// step-up refusal wire contract (#1171 decisions 2 and 3).
func assertAPIStepUpRefusal(t *testing.T, resp *http.Response) {
	t.Helper()
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, "body: %s", string(body))
	assert.Equal(t, stepUpChallenge, resp.Header.Get("WWW-Authenticate"))
	assert.JSONEq(t,
		`{"error_code":"INSUFFICIENT_USER_AUTHENTICATION","error_description":"`+stepUpErrorDescription+`"}`,
		string(body))
}

// createAccountScopedThirdPartyClient creates a confidential client with auth code enabled that can
// request authserver:manage-account after user consent, for checking client-guard precedence.
func createAccountScopedThirdPartyClient(t *testing.T) signInClient {
	t.Helper()
	ctx := context.Background()
	rawSecret := fake.Password(64)
	encSecret, err := dataCipher.Encrypt(rawSecret)
	require.NoError(t, err)

	client := &record.Client{
		ClientIdentifier:         "acct-third-party-" + strings.ToLower(fake.LetterN(8)),
		Enabled:                  true,
		IsPublic:                 false,
		ConsentRequired:          false,
		AuthorizationCodeEnabled: true,
		DefaultACRLevel:          record.ACRLevel2Optional,
		ClientSecretEncrypted:    encSecret,
	}
	require.NoError(t, database.CreateClient(ctx, nil, client))
	redirectURI := &record.RedirectURI{
		ClientID: client.ID,
		URI:      "https://third-party.example.com/callback",
	}
	require.NoError(t, database.CreateRedirectURI(ctx, nil, redirectURI))
	t.Cleanup(func() {
		_ = database.DeleteClient(context.Background(), nil, client.ID)
	})
	return signInClient{
		identifier:  client.ClientIdentifier,
		redirectURI: redirectURI.URI,
		secret:      rawSecret,
		scope:       "openid authserver:manage-account",
	}
}

// approveAccountScopeForClient grants stored consent for authserver:manage-account so a third-party
// client's authorization code flow completes without pausing at the consent page.
func approveAccountScopeForClient(t *testing.T, userID int64, clientIdentifier string) {
	t.Helper()
	ctx := context.Background()
	client, err := database.GetClientByClientIdentifier(ctx, nil, clientIdentifier)
	require.NoError(t, err)
	require.NotNil(t, client)
	require.NoError(t, database.CreateUserConsent(ctx, nil, &record.UserConsent{
		UserID:   userID,
		ClientID: client.ID,
		Scope:    "openid authserver:manage-account",
	}))
}

func auditEventsOfTypeForUser(t *testing.T, userID int64, eventType string) []record.AuditLog {
	t.Helper()
	rows, err := database.GetAuditLogsByUserID(context.Background(), nil, userID)
	require.NoError(t, err)
	var matched []record.AuditLog
	for _, row := range rows {
		if row.AuditEvent == eventType {
			matched = append(matched, row)
		}
	}
	return matched
}

// TestAPIAccountCredentials_RememberedBrowserChallengedBeforeEffects verifies that every Account
// API credential operation in slice 3 (password, OTP enrollment, OTP enable, OTP disable, and new
// recovery codes) challenges a fresh remembered_browser grant with RFC 9470's 401 before touching
// credentials, failure budgets, stored state, security notices or audit events, while keeping
// recovery-code counts open, ordinary fresh optional password-only sign-ins working, and existing
// client, body-parsing and 429 rate-limit precedence intact (#1171 decisions 2 and 3).
func TestAPIAccountCredentials_RememberedBrowserChallengedBeforeEffects(t *testing.T) {
	requireDatabaseAuditLogs(t)
	useMailpitSMTP(t)
	ctx := context.Background()
	console := consoleSignInClient(t)

	t.Run("PUT /api/v1/account/password", func(t *testing.T) {
		user := consoleSignInUser(t, "en")
		user.EmailVerified = true
		require.NoError(t, database.UpdateUser(ctx, nil, user))
		initialHash := user.PasswordHash

		browser := createHTTPClient(t)
		markedToken, _ := issueRememberedBrowserGrant(t, browser, console, user, nil)

		// Right password is still challenged before changing the hash, auditing or mailing.
		resp := makeAPIRequest(t, http.MethodPut, appConfig.AuthServer.BaseURL+"/api/v1/account/password", markedToken,
			api.UpdateAccountPasswordRequest{
				CurrentPassword: deletionUserPassword,
				NewPassword:     fake.Password(20),
			})
		assertAPIStepUpRefusal(t, resp)

		// Wrong password on a marked token is challenged before checking the password or spending
		// any of the 5-failure account_password budget.
		for i := 0; i < 6; i++ {
			wrongResp := makeAPIRequest(t, http.MethodPut, appConfig.AuthServer.BaseURL+"/api/v1/account/password", markedToken,
				api.UpdateAccountPasswordRequest{
					CurrentPassword: "WrongPassword123!",
					NewPassword:     fake.Password(20),
				})
			assertAPIStepUpRefusal(t, wrongResp)
		}

		stored, err := database.GetUserByID(ctx, nil, user.ID)
		require.NoError(t, err)
		assert.Equal(t, initialHash, stored.PasswordHash, "password hash unchanged")
		assert.True(t, passwordhash.Verify(stored.PasswordHash, deletionUserPassword))
		assert.Empty(t, auditEventsOfTypeForUser(t, user.ID, audit.EventChangedPassword))
		assert.Empty(t, auditEventsOfTypeForUser(t, user.ID, audit.EventAuthFailedPwd))
		assert.Empty(t, sentTo(t, user.Email))

		// An ordinary fresh optional password-only sign-in (no OTP enrolled) still works, and the
		// account_password failure budget was untouched by the marked requests above (though 7 of
		// the 10 account_credential_change all-request slots were spent).
		fresh := signInOn(t, createHTTPClient(t), console, user, nil, nil)
		newPwd := fake.Password(20)
		okResp := makeAPIRequest(t, http.MethodPut, appConfig.AuthServer.BaseURL+"/api/v1/account/password", fresh.accessToken(t),
			api.UpdateAccountPasswordRequest{
				CurrentPassword: deletionUserPassword,
				NewPassword:     newPwd,
			})
		defer func() { _ = okResp.Body.Close() }()
		require.Equal(t, http.StatusOK, okResp.StatusCode)
		assert.Len(t, awaitMailTo(t, user.Email), 1, "only the succeeded change sends a notice")
	})

	t.Run("GET /api/v1/account/otp/enrollment", func(t *testing.T) {
		user := consoleSignInUser(t, "en")
		browser := createHTTPClient(t)
		markedConsoleToken, _ := issueRememberedBrowserGrant(t, browser, console, user, nil)

		// Console client marked grant is challenged before minting or storing any pending seed.
		resp := makeAPIRequest(t, http.MethodGet, appConfig.AuthServer.BaseURL+"/api/v1/account/otp/enrollment", markedConsoleToken, nil)
		assertAPIStepUpRefusal(t, resp)

		stored, err := database.GetUserByID(ctx, nil, user.ID)
		require.NoError(t, err)
		assert.Empty(t, stored.OTPEnrollmentSecretEncrypted, "no pending enrollment secret stored")
		assert.False(t, stored.OTPEnrollmentIssuedAt.Valid)

		// Another client carrying remembered_browser still gets 403 CLIENT_NOT_ALLOWED first.
		thirdParty := createAccountScopedThirdPartyClient(t)
		approveAccountScopeForClient(t, user.ID, thirdParty.identifier)
		markedThirdPartyToken, _ := issueRememberedBrowserGrant(t, createHTTPClient(t), thirdParty, user, nil)
		thirdResp := makeAPIRequest(t, http.MethodGet, appConfig.AuthServer.BaseURL+"/api/v1/account/otp/enrollment", markedThirdPartyToken, nil)
		defer func() { _ = thirdResp.Body.Close() }()
		thirdBody, err := io.ReadAll(thirdResp.Body)
		require.NoError(t, err)
		assert.Equal(t, http.StatusForbidden, thirdResp.StatusCode, string(thirdBody))
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(thirdBody, &errResp))
		assert.Equal(t, "CLIENT_NOT_ALLOWED", errResp.ErrorCode)

		status, body := postRecoveryCodes(t, markedThirdPartyToken, "wrong")
		require.Equal(t, http.StatusForbidden, status, string(body))
		assert.Contains(t, string(body), "CLIENT_NOT_ALLOWED")

		// Fresh ordinary optional password-only console sign-in still receives the enrollment.
		fresh := signInOn(t, createHTTPClient(t), console, user, nil, nil)
		enrollment := getOTPEnrollment(t, fresh.accessToken(t))
		assert.NotEmpty(t, enrollment.SecretKey)
		assert.NotEmpty(t, enrollment.Base64Image)
	})

	t.Run("PUT /api/v1/account/otp enable", func(t *testing.T) {
		user := consoleSignInUser(t, "en")
		user.EmailVerified = true
		require.NoError(t, database.UpdateUser(ctx, nil, user))

		// Obtain a real pending enrollment first with a normal fresh console token so the enable
		// request would otherwise succeed end to end.
		fresh := signInOn(t, createHTTPClient(t), console, user, nil, nil)
		enrollment := getOTPEnrollment(t, fresh.accessToken(t))
		validCode := otptest.Code(t, enrollment.SecretKey, time.Now())

		markedConsoleToken, _ := issueRememberedBrowserGrant(t, createHTTPClient(t), console, user, nil)

		// Invalid JSON body stays 400 INVALID_REQUEST_BODY before step-up.
		badReq, err := http.NewRequest(http.MethodPut, appConfig.AuthServer.BaseURL+"/api/v1/account/otp",
			bytes.NewBufferString(`{"enabled": true,`))
		require.NoError(t, err)
		badReq.Header.Set("Authorization", "Bearer "+markedConsoleToken)
		badReq.Header.Set("Content-Type", "application/json")
		badResp, err := createHTTPClient(t).Do(badReq)
		require.NoError(t, err)
		badBody, _ := io.ReadAll(badResp.Body)
		_ = badResp.Body.Close()
		assert.Equal(t, http.StatusBadRequest, badResp.StatusCode, string(badBody))

		// Another client's enable carrying remembered_browser stays 403 CLIENT_NOT_ALLOWED first.
		thirdParty := createAccountScopedThirdPartyClient(t)
		approveAccountScopeForClient(t, user.ID, thirdParty.identifier)
		markedThirdPartyToken, _ := issueRememberedBrowserGrant(t, createHTTPClient(t), thirdParty, user, nil)
		thirdResp := makeAPIRequest(t, http.MethodPut, appConfig.AuthServer.BaseURL+"/api/v1/account/otp", markedThirdPartyToken,
			api.UpdateAccountOTPRequest{Enabled: true, Password: deletionUserPassword, OTPCode: validCode})
		thirdBody, _ := io.ReadAll(thirdResp.Body)
		_ = thirdResp.Body.Close()
		assert.Equal(t, http.StatusForbidden, thirdResp.StatusCode, string(thirdBody))
		var thirdErr api.ErrorResponse
		require.NoError(t, json.Unmarshal(thirdBody, &thirdErr))
		assert.Equal(t, "CLIENT_NOT_ALLOWED", thirdErr.ErrorCode)

		// Console client's marked enable is challenged before credential check or enrollment.
		resp := makeAPIRequest(t, http.MethodPut, appConfig.AuthServer.BaseURL+"/api/v1/account/otp", markedConsoleToken,
			api.UpdateAccountOTPRequest{Enabled: true, Password: deletionUserPassword, OTPCode: validCode})
		assertAPIStepUpRefusal(t, resp)

		stored, err := database.GetUserByID(ctx, nil, user.ID)
		require.NoError(t, err)
		assert.False(t, stored.OTPEnabled, "OTP stays disabled")
		assert.NotEmpty(t, stored.OTPEnrollmentSecretEncrypted, "pending enrollment untouched")
		assert.Equal(t, 0, unusedRecoveryCodesForTest(t, user.ID))
		assert.Empty(t, auditEventsOfTypeForUser(t, user.ID, audit.EventEnabledOTP))
		assert.Empty(t, sentTo(t, user.Email))

		// Ordinary fresh optional password-only console sign-in still enables OTP.
		okStatus, okBody := putAccountOTP(t, fresh.accessToken(t), api.UpdateAccountOTPRequest{
			Enabled:  true,
			Password: deletionUserPassword,
			OTPCode:  otptest.Code(t, enrollment.SecretKey, time.Now()),
		})
		require.Equal(t, http.StatusOK, okStatus, okBody)
	})

	t.Run("PUT /api/v1/account/otp disable with GET recovery-codes control", func(t *testing.T) {
		user := consoleSignInUser(t, "en")
		user.EmailVerified = true
		require.NoError(t, database.UpdateUser(ctx, nil, user))
		secret := giveAuthenticator(t, user)
		codes := giveRecoveryCodes(t, user.ID)
		storedBefore, err := database.GetUserByID(ctx, nil, user.ID)
		require.NoError(t, err)

		markedConsoleToken, _ := issueRememberedBrowserGrant(t, createHTTPClient(t), console, user,
			func() string { return otptest.PreviousStepCode(t, secret) })

		// Control: GET /api/v1/account/recovery-codes stays accessible under remembered_browser.
		assert.Equal(t, 10, getRecoveryCodesRemaining(t, markedConsoleToken))

		// Disable with console token is challenged before removing OTP or mailing.
		disableResp := makeAPIRequest(t, http.MethodPut, appConfig.AuthServer.BaseURL+"/api/v1/account/otp", markedConsoleToken,
			api.UpdateAccountOTPRequest{Enabled: false, Password: deletionUserPassword})
		assertAPIStepUpRefusal(t, disableResp)

		// Disable with third-party token carrying remembered_browser is also challenged.
		thirdParty := createAccountScopedThirdPartyClient(t)
		approveAccountScopeForClient(t, user.ID, thirdParty.identifier)
		markedThirdPartyToken, _ := issueRememberedBrowserGrant(t, createHTTPClient(t), thirdParty, user,
			func() string { return otptest.Code(t, secret, time.Now()) })
		thirdDisableResp := makeAPIRequest(t, http.MethodPut, appConfig.AuthServer.BaseURL+"/api/v1/account/otp", markedThirdPartyToken,
			api.UpdateAccountOTPRequest{Enabled: false, Password: deletionUserPassword})
		assertAPIStepUpRefusal(t, thirdDisableResp)

		storedAfter, err := database.GetUserByID(ctx, nil, user.ID)
		require.NoError(t, err)
		assert.True(t, storedAfter.OTPEnabled, "OTP still enabled")
		assert.Equal(t, storedBefore.Level2Generation, storedAfter.Level2Generation)
		assert.Equal(t, 10, unusedRecoveryCodesForTest(t, user.ID), "existing recovery codes untouched")
		assert.True(t, claimRecoveryCodeForTest(t, user.ID, codes[0]), "original code set still active")
		assert.Empty(t, auditEventsOfTypeForUser(t, user.ID, audit.EventDisabledOTP))
		assert.Empty(t, sentTo(t, user.Email))
	})

	t.Run("POST /api/v1/account/recovery-codes", func(t *testing.T) {
		user := consoleSignInUser(t, "en")
		user.EmailVerified = true
		require.NoError(t, database.UpdateUser(ctx, nil, user))
		secret := giveAuthenticator(t, user)
		codes := giveRecoveryCodes(t, user.ID)

		markedConsoleToken, _ := issueRememberedBrowserGrant(t, createHTTPClient(t), console, user,
			func() string { return otptest.PreviousStepCode(t, secret) })

		// POST /api/v1/account/recovery-codes is challenged before replacing codes or mailing.
		newCodesResp := makeAPIRequest(t, http.MethodPost, appConfig.AuthServer.BaseURL+recoveryCodesURL, markedConsoleToken,
			api.ChangeAccountRecoveryCodesRequest{Password: deletionUserPassword})
		assertAPIStepUpRefusal(t, newCodesResp)
		deleteResp := makeAPIRequest(t, http.MethodDelete, appConfig.AuthServer.BaseURL+recoveryCodesURL, markedConsoleToken,
			api.ChangeAccountRecoveryCodesRequest{Password: deletionUserPassword})
		assertAPIStepUpRefusal(t, deleteResp)

		// Wrong password on a marked token is challenged without spending account_password budget.
		for i := 0; i < 6; i++ {
			wrongResp := makeAPIRequest(t, http.MethodPost, appConfig.AuthServer.BaseURL+recoveryCodesURL, markedConsoleToken,
				api.ChangeAccountRecoveryCodesRequest{Password: "WrongPassword123!"})
			assertAPIStepUpRefusal(t, wrongResp)
		}

		assert.Equal(t, 10, unusedRecoveryCodesForTest(t, user.ID), "existing recovery codes untouched")
		assert.True(t, claimRecoveryCodeForTest(t, user.ID, codes[0]), "original code set still active")
		assert.Empty(t, auditEventsOfTypeForUser(t, user.ID, audit.EventRecoveryCodesCreated))
		assert.Empty(t, auditEventsOfTypeForUser(t, user.ID, audit.EventAuthFailedPwd))
		assert.Empty(t, sentTo(t, user.Email))
	})

	t.Run("rate limit 429 precedence over step-up on account credential routes", func(t *testing.T) {
		user := consoleSignInUser(t, "en")
		fresh := signInOn(t, createHTTPClient(t), console, user, nil, nil)
		markedToken, _ := issueRememberedBrowserGrant(t, createHTTPClient(t), console, user, nil)

		// Exhaust the 5-failure account_password bucket with wrong passwords on the normal token.
		for i := 0; i < 5; i++ {
			resp := makeAPIRequest(t, http.MethodPut, appConfig.AuthServer.BaseURL+"/api/v1/account/password", fresh.accessToken(t),
				api.UpdateAccountPasswordRequest{CurrentPassword: "WrongPassword123!", NewPassword: fake.Password(20)})
			_ = resp.Body.Close()
			require.Equal(t, http.StatusBadRequest, resp.StatusCode)
		}

		// Once exhausted, 429 takes precedence over 401 step-up on all these credential-limited routes.
		for _, tc := range []struct {
			name   string
			method string
			path   string
			body   any
		}{
			{"password", http.MethodPut, "/api/v1/account/password",
				api.UpdateAccountPasswordRequest{CurrentPassword: deletionUserPassword, NewPassword: fake.Password(20)}},
			{"otp", http.MethodPut, "/api/v1/account/otp",
				api.UpdateAccountOTPRequest{Enabled: false, Password: deletionUserPassword}},
			{"delete recovery codes", http.MethodDelete, recoveryCodesURL, api.ChangeAccountRecoveryCodesRequest{Password: deletionUserPassword}},
			{"recovery-codes", http.MethodPost, "/api/v1/account/recovery-codes",
				api.ChangeAccountRecoveryCodesRequest{Password: deletionUserPassword}},
		} {
			resp := makeAPIRequest(t, tc.method, appConfig.AuthServer.BaseURL+tc.path, markedToken, tc.body)
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode, "%s: %s", tc.name, string(body))
		}
	})
}

// startConsoleStepUpToOTP starts a prompt=login acr_values=urn:goiabada:level2_optional sign-in on
// browser for console, submits the password, and stops on /auth/otp returning the OTP form response
// and URL.
func startConsoleStepUpToOTP(
	t *testing.T,
	browser *http.Client,
	console signInClient,
	user *record.User,
	password string,
) (codePage *http.Response, otpURL string, state string) {
	t.Helper()
	state = fake.LetterN(16)
	params := url.Values{
		"client_id":             {console.identifier},
		"redirect_uri":          {console.redirectURI},
		"response_type":         {"code"},
		"code_challenge_method": {"S256"},
		"code_challenge":        {oauth.GeneratePKCECodeChallenge(testCodeVerifier)},
		"state":                 {state},
		"nonce":                 {fake.LetterN(16)},
		"scope":                 {console.scope},
		"prompt":                {"login"},
		"acr_values":            {"urn:goiabada:level2_optional"},
	}

	resp := loadPage(t, browser, appConfig.AuthServer.BaseURL+"/auth/authorize?"+params.Encode())
	for step := 0; ; step++ {
		require.Less(t, step, 10, "did not reach /auth/otp")
		require.Contains(t, []int{http.StatusFound, http.StatusSeeOther}, resp.StatusCode,
			"unexpected status at %s", resp.Request.URL.Path)
		location := resp.Header.Get("Location")
		_ = resp.Body.Close()

		parsed, err := url.Parse(location)
		require.NoError(t, err)
		switch parsed.Path {
		case "/auth/pwd":
			page := loadPage(t, browser, location)
			resp = authenticateWithPassword(t, browser, location, page, user.Email, password)
			_ = page.Body.Close()
		case "/auth/otp":
			return loadPage(t, browser, location), location, state
		default:
			resp = loadPage(t, browser, location)
		}
	}
}

// finishConsoleStepUpFromOTP follows an accepted /auth/otp redirect through /auth/completed and
// /auth/issue and exchanges the resulting authorization code for console tokens.
func finishConsoleStepUpFromOTP(
	t *testing.T,
	browser *http.Client,
	console signInClient,
	otpRedirect *http.Response,
	wantState string,
) map[string]interface{} {
	t.Helper()
	resp := otpRedirect
	for step := 0; ; step++ {
		require.Less(t, step, 10, "did not reach console callback")
		require.Contains(t, []int{http.StatusFound, http.StatusSeeOther}, resp.StatusCode)
		location := resp.Header.Get("Location")
		_ = resp.Body.Close()

		if strings.HasPrefix(location, console.redirectURI+"?") {
			redirected, err := url.Parse(location)
			require.NoError(t, err)
			require.Equal(t, wantState, redirected.Query().Get("state"))
			return postToTokenEndpoint(t, browser, appConfig.AuthServer.BaseURL+"/auth/token/", url.Values{
				"grant_type":    {"authorization_code"},
				"client_id":     {console.identifier},
				"client_secret": {console.secret},
				"code":          {redirected.Query().Get("code")},
				"redirect_uri":  {console.redirectURI},
				"code_verifier": {testCodeVerifier},
			})
		}
		resp = loadPage(t, browser, location)
	}
}

// TestAPIAccountOTP_LastRecoveryCodeReplacesLockedAuthenticator proves #1171 decision 7 across real
// HTTP requests: a user with a locked authenticator (100 consecutive failures) and exactly one
// remaining recovery code cannot remove OTP with a remembered_browser grant, changes nothing when
// abandoning before proof, uses that single last recovery code at step-up to obtain unmarked proof
// (amr ["pwd", "recovery_code", "mfa"]), still confirms changes with their password, can change their
// password first from the surviving session, removes the old authenticator (advancing
// otp_config_generation and clearing codes), and enrolls a replacement with fresh recovery codes
// without needing a second old code or another step-up.
func TestAPIAccountOTP_LastRecoveryCodeReplacesLockedAuthenticator(t *testing.T) {
	ctx := context.Background()
	console := consoleSignInClient(t)

	t.Run("locked authenticator replaced with last recovery code after password change", func(t *testing.T) {
		user := consoleSignInUser(t, "en")
		oldSecret := giveAuthenticator(t, user)
		codes := giveRecoveryCodes(t, user.ID)

		// Spend 9 codes so exactly 1 unused recovery code remains.
		for i := 0; i < 9; i++ {
			require.True(t, claimRecoveryCodeForTest(t, user.ID, codes[i]))
		}
		lastCode := codes[9]
		require.Equal(t, 1, unusedRecoveryCodesForTest(t, user.ID))

		before, err := database.GetUserByID(ctx, nil, user.ID)
		require.NoError(t, err)
		initialGen := before.Level2Generation

		// Obtain a fresh marked remembered_browser console grant on an active browser session, then
		// lock the authenticator with 100 consecutive wrong OTP failures.
		browser := createHTTPClient(t)
		markedToken, _ := issueRememberedBrowserGrant(t, browser, console, user,
			func() string { return otptest.PreviousStepCode(t, oldSecret) })
		for i := 0; i < record.OTPConsecutiveFailureLimit; i++ {
			_, incErr := database.IncrementUserOTPConsecutiveFailures(ctx, nil, user.ID, initialGen)
			require.NoError(t, incErr)
		}
		locked, err := database.GetUserByID(ctx, nil, user.ID)
		require.NoError(t, err)
		require.EqualValues(t, record.OTPConsecutiveFailureLimit, locked.OTPConsecutiveFailures)

		// Marked grant can read the remaining recovery code count (1), but cannot disable OTP or
		// change the password.
		assert.Equal(t, 1, getRecoveryCodesRemaining(t, markedToken))
		assertAPIStepUpRefusal(t, makeAPIRequest(t, http.MethodPut, appConfig.AuthServer.BaseURL+"/api/v1/account/otp",
			markedToken, api.UpdateAccountOTPRequest{Enabled: false, Password: deletionUserPassword}))
		assertAPIStepUpRefusal(t, makeAPIRequest(t, http.MethodPut, appConfig.AuthServer.BaseURL+"/api/v1/account/password",
			markedToken, api.UpdateAccountPasswordRequest{CurrentPassword: deletionUserPassword, NewPassword: fake.Password(20)}))

		// Abandoning step-up before submitting the recovery code changes no protected state.
		abandonedOTPPage, _, _ := startConsoleStepUpToOTP(t, browser, console, user, deletionUserPassword)
		abandonedRecoveryForm := openRecoveryCodeForm(t, browser, abandonedOTPPage)
		_ = abandonedRecoveryForm.Body.Close()

		afterAbandon, err := database.GetUserByID(ctx, nil, user.ID)
		require.NoError(t, err)
		assert.True(t, afterAbandon.OTPEnabled)
		assert.Equal(t, initialGen, afterAbandon.Level2Generation)
		assert.Equal(t, 1, unusedRecoveryCodesForTest(t, user.ID), "abandoning before proof spends no code")

		// Real step-up with the one remaining recovery code works even while the authenticator is locked.
		otpPage, _, state := startConsoleStepUpToOTP(t, browser, console, user, deletionUserPassword)
		recoveryForm := openRecoveryCodeForm(t, browser, otpPage)
		accepted := submitRecoveryCode(t, browser, recoveryForm, lastCode)
		_ = recoveryForm.Body.Close()
		assertRedirect(t, accepted, "/auth/completed")

		steppedUpTokens := finishConsoleStepUpFromOTP(t, browser, console, accepted, state)
		recoveryAccess, ok := steppedUpTokens["access_token"].(string)
		require.True(t, ok, "replacement access token issued: %v", steppedUpTokens)

		claims := tokenClaims(t, recoveryAccess)
		assert.Equal(t, "urn:goiabada:level2_optional", claims["acr"])
		assert.Equal(t, []any{"pwd", "recovery_code", "mfa"}, claims["amr"], "unmarked recovery proof")
		assert.Equal(t, 0, getRecoveryCodesRemaining(t, recoveryAccess), "the last recovery code was consumed")

		// Continued password confirmation is still enforced on the unmarked grant.
		wrongPwdStatus, wrongPwdBody := putAccountOTP(t, recoveryAccess, api.UpdateAccountOTPRequest{
			Enabled:  false,
			Password: "WrongPassword123!",
		})
		assert.Equal(t, http.StatusBadRequest, wrongPwdStatus, wrongPwdBody)
		assert.Contains(t, wrongPwdBody, "AUTHENTICATION_FAILED")

		// For suspected compromise after lockout, the user can change their password first from the
		// surviving session without another step-up.
		newPassword := fake.Password(20)
		pwdResp := makeAPIRequest(t, http.MethodPut, appConfig.AuthServer.BaseURL+"/api/v1/account/password",
			recoveryAccess, api.UpdateAccountPasswordRequest{
				CurrentPassword: deletionUserPassword,
				NewPassword:     newPassword,
			})
		pwdBody, _ := io.ReadAll(pwdResp.Body)
		_ = pwdResp.Body.Close()
		require.Equal(t, http.StatusOK, pwdResp.StatusCode, string(pwdBody))

		// Confirm removal of the locked authenticator with the new password on the same grant.
		disableStatus, disableBody := putAccountOTP(t, recoveryAccess, api.UpdateAccountOTPRequest{
			Enabled:  false,
			Password: newPassword,
		})
		require.Equal(t, http.StatusOK, disableStatus, disableBody)

		afterDisable, err := database.GetUserByID(ctx, nil, user.ID)
		require.NoError(t, err)
		assert.False(t, afterDisable.OTPEnabled, "old authenticator removed")
		assert.Equal(t, initialGen+1, afterDisable.Level2Generation, "prior OTP generation invalidated")
		assert.Equal(t, 0, unusedRecoveryCodesForTest(t, user.ID))

		// Enroll a replacement authenticator with the same unmarked grant (no second old code or
		// extra challenge), using the new password and the replacement app's own code (previous
		// 30-second step so the current step remains unused for the fresh sign-in below).
		enrollment := getOTPEnrollment(t, recoveryAccess)
		require.NotEmpty(t, enrollment.SecretKey)
		enableStatus, enableBody := putAccountOTP(t, recoveryAccess, api.UpdateAccountOTPRequest{
			Enabled:  true,
			Password: newPassword,
			OTPCode:  otptest.PreviousStepCode(t, enrollment.SecretKey),
		})
		require.Equal(t, http.StatusOK, enableStatus, enableBody)

		var enabled api.UpdateAccountOTPResponse
		require.NoError(t, json.Unmarshal([]byte(enableBody), &enabled))
		require.Len(t, enabled.RecoveryCodes, 10, "replacement comes with 10 fresh recovery codes")
		assert.NotContains(t, enabled.RecoveryCodes, lastCode)

		afterEnable, err := database.GetUserByID(ctx, nil, user.ID)
		require.NoError(t, err)
		assert.True(t, afterEnable.OTPEnabled)
		assert.Equal(t, initialGen+2, afterEnable.Level2Generation, "replacement advances generation again")
		assert.EqualValues(t, 0, afterEnable.OTPConsecutiveFailures, "replacement starts unlocked")
		assert.Equal(t, 10, getRecoveryCodesRemaining(t, recoveryAccess))

		// A fresh sign-in with the new password and the replacement authenticator succeeds.
		freshBrowser := createHTTPClient(t)
		freshOTPPage, freshOTPURL, freshState := startConsoleStepUpToOTP(t, freshBrowser, console, user, newPassword)
		freshAccepted := authenticateWithOTP(t, freshBrowser, freshOTPURL, freshOTPPage,
			otptest.Code(t, enrollment.SecretKey, time.Now()))
		_ = freshOTPPage.Body.Close()
		assertRedirect(t, freshAccepted, "/auth/completed")
		freshTokens := finishConsoleStepUpFromOTP(t, freshBrowser, console, freshAccepted, freshState)
		freshAccess, ok := freshTokens["access_token"].(string)
		require.True(t, ok)
		assert.Equal(t, []any{"pwd", "otp", "mfa"}, tokenClaims(t, freshAccess)["amr"])
	})

	t.Run("abandoning after consuming the last recovery code never restores it", func(t *testing.T) {
		user := consoleSignInUser(t, "en")
		_ = giveAuthenticator(t, user)
		codes := giveRecoveryCodes(t, user.ID)
		for i := 0; i < 9; i++ {
			require.True(t, claimRecoveryCodeForTest(t, user.ID, codes[i]))
		}
		lastCode := codes[9]
		before, err := database.GetUserByID(ctx, nil, user.ID)
		require.NoError(t, err)

		// Submit the last recovery code at step-up, then abandon before /auth/completed.
		browser := createHTTPClient(t)
		otpPage, _, _ := startConsoleStepUpToOTP(t, browser, console, user, deletionUserPassword)
		recoveryForm := openRecoveryCodeForm(t, browser, otpPage)
		accepted := submitRecoveryCode(t, browser, recoveryForm, lastCode)
		_ = recoveryForm.Body.Close()
		assertRedirect(t, accepted, "/auth/completed")
		_ = accepted.Body.Close()

		// The code stays spent and cannot be reused; OTP stays enabled and unchanged.
		assert.Equal(t, 0, unusedRecoveryCodesForTest(t, user.ID))
		after, err := database.GetUserByID(ctx, nil, user.ID)
		require.NoError(t, err)
		assert.True(t, after.OTPEnabled)
		assert.Equal(t, before.Level2Generation, after.Level2Generation)

		retryBrowser := createHTTPClient(t)
		retryOTPPage, _, _ := startConsoleStepUpToOTP(t, retryBrowser, console, user, deletionUserPassword)
		body := readBodyString(t, retryOTPPage)
		assert.NotContains(t, body, `value="recovery_code"`)
		retryOTPPage.Body = io.NopCloser(strings.NewReader(body))
		refused := selectLevel2(t, retryBrowser, getCeremonyIDFromPage(t, retryOTPPage), "recovery_code")
		defer func() { _ = refused.Body.Close() }()
		assert.Equal(t, http.StatusBadRequest, refused.StatusCode)
	})
}
