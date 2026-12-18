package integration

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Registration with email verification answers every well-formed address alike, and what it led
// to travels in the mail (#207 decisions 4, 5 and 8). This tier is the only one that sees the
// response arrive before the mail does, and the mail each address actually gets.

// checkYourEmailTitle is the title of the one page every well-formed registration with
// verification is answered with.
const checkYourEmailTitle = "Check your email"

// existingAccountNoticeSubject is the notice's subject in English (#207 decision 13).
const existingAccountNoticeSubject = "You already have an account"

// registerAddress returns a unique address with no '+', so the page can be compared across
// addresses with the address taken out of it, html/template writing it the same way each time.
func registerAddress() string {
	return "register." + strings.ToLower(fake.LetterN(10)) + "@example.com"
}

// registerPage submits an address to the register form with verification on and returns the
// page it was answered with, requiring the 200 every well-formed address gets.
func registerPage(t *testing.T, client *http.Client, email string) string {
	t.Helper()
	resp := postRegisterAddress(t, client, email)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	return bodyString(t, resp)
}

// disableAccount disables an account as an administrator would.
func disableAccount(t *testing.T, userID int64) {
	t.Helper()
	flipped, err := database.TrySetUserEnabled(context.Background(), nil, userID, true, false)
	require.NoError(t, err)
	require.True(t, flipped)
}

// unverifyAddress marks an account's address unverified.
func unverifyAddress(t *testing.T, user *record.User) {
	t.Helper()
	user.EmailVerified = false
	require.NoError(t, database.UpdateUser(context.Background(), nil, user))
}

// awaitRequestedRegistrationRecords returns the payload of every requested_registration record
// whose emailDigest is the SHA-256 hex of the address, digested here with crypto/sha256 rather than
// through the server's own helper, once at least count have arrived or afterResponseWait has run
// out. A well-formed request's record is written after its response (#207 decision 4).
// Create the admin client before registering. Its fixture writes through a second SQLite
// connection can invalidate the server's transaction while it saves the link after the response.
func awaitRequestedRegistrationRecords(t *testing.T, adminToken, address string, count int) []map[string]interface{} {
	t.Helper()

	sum := sha256.Sum256([]byte(address))
	digest := hex.EncodeToString(sum[:])

	deadline := time.Now().Add(afterResponseWait)
	for {
		logs := requireAuditLogs(t, adminToken, "auditEvent="+audit.EventRequestedRegistration+"&size=200")

		records := []map[string]interface{}{}
		for _, entry := range logs.AuditLogs {
			var details map[string]interface{}
			require.NoError(t, json.Unmarshal([]byte(entry.Details), &details))
			if details["email_digest"] == digest {
				assert.NotEmpty(t, entry.RequestID, "the record carries the request's id")
				records = append(records, details)
			}
		}
		if len(records) >= count || time.Now().After(deadline) {
			return records
		}
		time.Sleep(afterResponsePoll)
	}
}

// outcomesOf is the outcome of each record, sorted, so a test names what happened rather than the
// order the audit API lists it in.
func outcomesOf(records []map[string]interface{}) []string {
	outcomes := []string{}
	for _, details := range records {
		outcome, _ := details["outcome"].(string)
		outcomes = append(outcomes, outcome)
	}
	sort.Strings(outcomes)
	return outcomes
}

// Every well-formed address gets the same page, with only the address itself differing, and the
// mail each one's case calls for: a new address its link, a verified, enabled account the notice,
// and an unverified account, a disabled one and a pending address nothing (#207 decisions 4 and
// 5). The new address and the notice are the positive controls: without them, mail not arriving
// could mean SMTP was never on.
func TestSelfRegister_WithVerificationEveryAddressGetsTheSamePage(t *testing.T) {
	useMailpitSMTP(t)
	requireDatabaseAuditLogs(t)
	setRegSettings(t, true, true, true)
	adminToken, _ := createAdminClientWithToken(t)

	newAddress := registerAddress()

	verifiedEmail := registerAddress()
	createResetTestUser(t, verifiedEmail)

	unverifiedEmail := registerAddress()
	unverified, _ := createResetTestUser(t, unverifiedEmail)
	unverifyAddress(t, unverified)

	disabledEmail := registerAddress()
	disabled, _ := createResetTestUser(t, disabledEmail)
	disableAccount(t, disabled.ID)

	pendingEmail := registerAddress()
	client := createHTTPClient(t)
	loadRegisterPage(t, client)
	registerPage(t, client, pendingEmail)
	require.Len(t, awaitActivationLinks(t, pendingEmail, 1), 1, "the pending address's first registration is sent its link")

	pages := map[string]string{}
	for _, email := range []string{newAddress, verifiedEmail, unverifiedEmail, disabledEmail, pendingEmail} {
		page := registerPage(t, client, email)
		assert.Contains(t, page, checkYourEmailTitle)
		assert.Contains(t, page, "We&#39;ve sent a message to:")
		assert.Contains(t, page, `<code class="auth-address" dir="ltr">`+email+`</code>`)
		assert.Contains(t, page, "register again in 10 minutes to get a new link.")
		pages[email] = strings.ReplaceAll(page, email, "{email}")
	}
	for email, page := range pages {
		assert.Equal(t, pages[newAddress], page, "the page for %s differs from a new address's", email)
	}

	t.Run("a new address is sent its link", func(t *testing.T) {
		require.Len(t, awaitActivationLinks(t, newAddress, 1), 1)
		messages := awaitMailTo(t, newAddress)
		require.Len(t, messages, 1)
		assert.Equal(t, "Activate your account", messages[0].Subject)
	})

	t.Run("a verified, enabled account is sent the notice", func(t *testing.T) {
		messages := awaitMailTo(t, verifiedEmail)
		require.Len(t, messages, 1)
		message := messages[0]

		settings, err := database.GetSettingsByID(context.Background(), nil, 1)
		require.NoError(t, err)
		forgotPasswordURL := appConfig.AuthServer.BaseURL + "/forgot-password"

		assert.Equal(t, existingAccountNoticeSubject, message.Subject)
		assert.Contains(t, message.HTML, "Someone, possibly you, tried to create a new "+settings.AppName+
			" account with this email address. This address already has an account, so no new account was created.")
		assert.Contains(t, message.HTML, "If it was you, sign in with your existing account. If you don't remember your password, you can reset it here:")
		assert.Contains(t, message.HTML, `href="`+forgotPasswordURL+`"`)
		assert.Contains(t, message.HTML, "If it wasn't you, you can ignore this message. Your account has not been changed.")
		assert.NotContains(t, message.HTML, "code=", "the notice carries no code")
		assert.Empty(t, emailedLinksMatching(t, verifiedEmail, activationLinkPattern), "and no activation link")
	})

	for _, tc := range []struct {
		name    string
		email   string
		records int
	}{
		{name: "an unverified account is sent nothing", email: unverifiedEmail, records: 1},
		{name: "a disabled account is sent nothing", email: disabledEmail, records: 1},
		{name: "a pending address is sent nothing new", email: pendingEmail, records: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The record is the last thing the work after the response does for an address it
			// sends nothing to, so once it is there nothing more is coming.
			require.Len(t, awaitRequestedRegistrationRecords(t, adminToken, tc.email, tc.records), tc.records)
			wantMail := tc.records - 1
			assert.Len(t, sentTo(t, tc.email), wantMail)
		})
	}

	for _, email := range []string{newAddress, pendingEmail} {
		user, err := database.GetUserByEmail(context.Background(), nil, email)
		require.NoError(t, err)
		assert.Nil(t, user, "registering %s creates no account before the link is used", email)
	}
}

// The notice is rendered in the account's stored locale (#207 decision 5).
func TestSelfRegister_WithVerificationTheNoticeIsInTheAccountsLocale(t *testing.T) {
	useMailpitSMTP(t)
	setRegSettings(t, true, true, true)

	email := registerAddress()
	user, _ := createResetTestUser(t, email)
	user.Locale = "pt-BR"
	require.NoError(t, database.UpdateUser(context.Background(), nil, user))

	client := createHTTPClient(t)
	loadRegisterPage(t, client)
	registerPage(t, client, email)

	messages := awaitMailTo(t, email)
	require.Len(t, messages, 1)
	assert.Equal(t, "Você já tem uma conta", messages[0].Subject)
	assert.Contains(t, messages[0].HTML, "Este endereço já tem uma conta, então nenhuma conta nova foi criada.")
}

// Every registration with verification leaves exactly one requested_registration record saying
// what became of it, with the address digested rather than recorded (#207 decision 8).
func TestSelfRegister_WithVerificationEveryRequestIsAuditedOnce(t *testing.T) {
	useMailpitSMTP(t)
	requireDatabaseAuditLogs(t)
	setRegSettings(t, true, true, true)
	adminToken, _ := createAdminClientWithToken(t)

	newAddress := registerAddress()
	malformed := "not-an-address-" + strings.ToLower(fake.LetterN(10))

	verifiedEmail := registerAddress()
	verified, _ := createResetTestUser(t, verifiedEmail)

	unverifiedEmail := registerAddress()
	unverified, _ := createResetTestUser(t, unverifiedEmail)
	unverifyAddress(t, unverified)

	disabledEmail := registerAddress()
	disabled, _ := createResetTestUser(t, disabledEmail)
	disableAccount(t, disabled.ID)

	client := createHTTPClient(t)
	loadRegisterPage(t, client)
	for _, address := range []string{newAddress, verifiedEmail, unverifiedEmail, disabledEmail} {
		registerPage(t, client, address)
	}
	// Submitted in capitals: the digest is of the address as it was looked up, lowercased.
	malformedPage := registerPage(t, client, strings.ToUpper(malformed))
	assert.NotContains(t, malformedPage, checkYourEmailTitle, "a malformed address keeps its own redrawn form")

	newRecords := awaitRequestedRegistrationRecords(t, adminToken, newAddress, 1)
	require.Len(t, newRecords, 1)
	preRegistration, err := database.GetPreRegistrationByEmail(context.Background(), nil, newAddress)
	require.NoError(t, err)
	require.NotNil(t, preRegistration)

	for _, tc := range []struct {
		name              string
		address           string
		userID            int64
		preRegistrationID int64
		outcome           string
	}{
		{name: "a new address", address: newAddress, preRegistrationID: preRegistration.ID, outcome: "link_issued"},
		{name: "a verified, enabled account", address: verifiedEmail, userID: verified.ID, outcome: "notice_issued"},
		{name: "an unverified account", address: unverifiedEmail, userID: unverified.ID, outcome: "unverified_address"},
		{name: "a disabled account", address: disabledEmail, userID: disabled.ID, outcome: "account_disabled"},
		{name: "a malformed address", address: malformed, outcome: "invalid_address"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			records := awaitRequestedRegistrationRecords(t, adminToken, tc.address, 1)
			require.Len(t, records, 1, "exactly one record per request")
			details := records[0]

			assert.Equal(t, tc.outcome, details["outcome"])
			assert.NotEmpty(t, details["ip"])
			if tc.userID == 0 {
				assert.NotContains(t, details, "user_id", "no account matched, so none is named")
			} else {
				assert.InDelta(t, float64(tc.userID), details["user_id"], 0)
			}
			if tc.preRegistrationID == 0 {
				assert.NotContains(t, details, "pre_registration_id")
			} else {
				assert.InDelta(t, float64(tc.preRegistrationID), details["pre_registration_id"], 0)
			}
			for key, value := range details {
				assert.NotContains(t, strings.ToLower(fmt.Sprint(value)), tc.address,
					"the address must not appear in the record, found under %q", key)
			}
		})
	}
}

// A new address is answered before its mail is sent, and a mail server that never answers is not
// the registrant's problem: the page is the "check your email" one at 200, where a send inside the
// request held it until the sender gave up and then answered 500, which an address with an account
// never got (#207 decision 4). The send is seen to start after the page has arrived, and the
// pending registration and the record are there although no mail went out.
func TestSelfRegister_WithVerificationAnswersBeforeTheMailIsSent(t *testing.T) {
	useMailpitSMTP(t)
	requireDatabaseAuditLogs(t)
	setRegSettings(t, true, true, true)
	adminToken, _ := createAdminClientWithToken(t)
	port, accepted := silentSMTPServer(t)
	changeSettings(t, func(settings *record.Settings) {
		settings.SMTPHost = "127.0.0.1"
		settings.SMTPPort = port
	})

	email := registerAddress()
	client := createHTTPClient(t)
	loadRegisterPage(t, client)

	start := time.Now()
	page := registerPage(t, client, email)
	answeredIn := time.Since(start)

	assert.Contains(t, page, checkYourEmailTitle)
	assert.Less(t, answeredIn, 5*time.Second, "the response must not wait on the mail server")

	select {
	case <-accepted:
	case <-time.After(afterResponseWait):
		t.Fatal("the mail was never attempted")
	}

	records := awaitRequestedRegistrationRecords(t, adminToken, email, 1)
	require.Len(t, records, 1)
	assert.Equal(t, "link_issued", records[0]["outcome"])

	preRegistration, err := database.GetPreRegistrationByEmail(context.Background(), nil, email)
	require.NoError(t, err)
	assert.NotNil(t, preRegistration, "the pending registration is written before the send")
}

// TestSelfRegister_WithVerificationOwnerOfPendingAddressRegistersAndGetsIt is the end-to-end
// scenario of #947: another account asks for a self-service email change to the owner's address,
// leaving it pending. The real owner registers with verification required, receives their
// activation link (not unverified_address), activates and gets the account. Submitting the
// pending change's code afterwards is refused 409 EMAIL_ALREADY_EXISTS and drops the pending
// change.
func TestSelfRegister_WithVerificationOwnerOfPendingAddressRegistersAndGetsIt(t *testing.T) {
	useMailpitSMTP(t)
	requireDatabaseAuditLogs(t)
	setRegSettings(t, true, true, true)
	adminToken, _ := createAdminClientWithToken(t)

	// Another user asks to move their account to the owner's address.
	attackerToken, attacker := accountEmailUserWithPassword(t)
	attackerOriginalEmail := attacker.Email
	ownerEmail := registerAddress()

	askResp := makeAPIRequest(t, "PUT", appConfig.AuthServer.BaseURL+"/api/v1/account/email", attackerToken,
		api.UpdateAccountEmailRequest{Email: ownerEmail, CurrentPassword: accountEmailPassword})
	_ = askResp.Body.Close()
	require.Equal(t, http.StatusOK, askResp.StatusCode)

	pendingCode := latestEmailedVerificationCode(t, ownerEmail, 1)

	// The real owner registers, receives their activation link, and activates their account.
	ownerBrowser, cleanURL := registerAndFollowLink(t, ownerEmail)
	continuationID := loadActivationForm(t, ownerBrowser, cleanURL, ownerEmail)
	activateResp := postActivation(t, ownerBrowser, cleanURL, "0wner!Password12345", "0wner!Password12345", continuationID)
	activateBody := bodyString(t, activateResp)
	_ = activateResp.Body.Close()
	require.Equal(t, http.StatusOK, activateResp.StatusCode, activateBody)

	records := awaitRequestedRegistrationRecords(t, adminToken, ownerEmail, 1)
	require.Len(t, records, 1)
	assert.Equal(t, "link_issued", records[0]["outcome"], "a pending address on another account must not block registration")

	ownerUser, err := database.GetUserByEmail(context.Background(), nil, ownerEmail)
	require.NoError(t, err)
	require.NotNil(t, ownerUser)
	assert.True(t, ownerUser.EmailVerified)
	assert.NotEqual(t, attacker.ID, ownerUser.ID)

	// Confirming the pending change afterwards is refused 409 EMAIL_ALREADY_EXISTS and drops it.
	confirmResp := makeAPIRequest(t, "POST", appConfig.AuthServer.BaseURL+"/api/v1/account/email/verification", attackerToken,
		api.VerifyAccountEmailRequest{VerificationCode: pendingCode})
	defer func() { _ = confirmResp.Body.Close() }()
	require.Equal(t, http.StatusConflict, confirmResp.StatusCode)
	var errResp api.ErrorResponse
	require.NoError(t, json.NewDecoder(confirmResp.Body).Decode(&errResp))
	assert.Equal(t, "EMAIL_ALREADY_EXISTS", errResp.ErrorCode)

	attackerAfter, err := database.GetUserByID(context.Background(), nil, attacker.ID)
	require.NoError(t, err)
	assert.Equal(t, attackerOriginalEmail, attackerAfter.Email)
	assert.False(t, attackerAfter.PendingEmail.Valid, "the refused pending change must be dropped")
	assert.Nil(t, attackerAfter.EmailVerificationCodeEncrypted)
}

// TestPendingEmailChange_SignInClaimsUserinfoAndRecoveryUseCurrentAddress pins decisions 1, 5 and
// 14 end to end while a pending email change is live:
//   - fresh sign-in uses the current address (not the pending address);
//   - fresh email-scoped ID token, access token and /userinfo claims report the current address
//     and its verification flag, with no pendingEmail or pending_email claim;
//   - password recovery requested during the pending state sends the reset email only for an
//     account whose current verified address matches (even when another account holds that same
//     address pending), and redeeming it resets only that owner's account.
func TestPendingEmailChange_SignInClaimsUserinfoAndRecoveryUseCurrentAddress(t *testing.T) {
	useMailpitSMTP(t)
	requireDatabaseAuditLogs(t)
	ctx := context.Background()

	// Create a confidential OIDC client whose access tokens also carry OIDC claims, so we can
	// verify email claims in the ID token, the access token and /userinfo from a fresh sign-in.
	clientSecret := fake.LetterN(32)
	clientSecretEncrypted, err := dataCipher.Encrypt(clientSecret)
	require.NoError(t, err)
	client := &record.Client{
		ClientIdentifier:                        "pending-claims-" + strings.ToLower(fake.LetterN(8)),
		ClientSecretEncrypted:                   clientSecretEncrypted,
		Enabled:                                 true,
		IsPublic:                                false,
		AuthorizationCodeEnabled:                true,
		ConsentRequired:                         false,
		DefaultACRLevel:                         record.ACRLevel1,
		IncludeOpenIDConnectClaimsInAccessToken: "on",
		IncludeOpenIDConnectClaimsInIDToken:     "on",
	}
	require.NoError(t, database.CreateClient(ctx, nil, client))
	redirectURI := "https://pending-claims.example.com/callback"
	require.NoError(t, database.CreateRedirectURI(ctx, nil, &record.RedirectURI{
		ClientID: client.ID,
		URI:      redirectURI,
	}))

	signInForEmailTokens := func(t *testing.T, loginEmail string, password string) (map[string]interface{}, map[string]interface{}, map[string]interface{}) {
		t.Helper()
		state := fake.LetterN(16)
		browser := createHTTPClient(t)
		resp, getErr := browser.Get(appConfig.AuthServer.BaseURL + "/auth/authorize?" + url.Values{
			"client_id":             {client.ClientIdentifier},
			"redirect_uri":          {redirectURI},
			"response_type":         {"code"},
			"code_challenge_method": {"S256"},
			"code_challenge":        {oauth.GeneratePKCECodeChallenge(testCodeVerifier)},
			"state":                 {state},
			"nonce":                 {fake.LetterN(16)},
			"scope":                 {"openid email"},
		}.Encode())
		require.NoError(t, getErr)
		location := assertRedirect(t, resp, "/auth/level1")
		_ = resp.Body.Close()
		resp = loadPage(t, browser, location)
		location = assertRedirect(t, resp, "/auth/pwd")
		_ = resp.Body.Close()
		pwdPage := loadPage(t, browser, location)
		resp = authenticateWithPassword(t, browser, location, pwdPage, loginEmail, password)
		_ = pwdPage.Body.Close()
		location = assertRedirect(t, resp, "/auth/level1completed")
		_ = resp.Body.Close()
		resp = loadPage(t, browser, location)
		for strings.Contains(resp.Header.Get("Location"), "/auth/level2") {
			location = resp.Header.Get("Location")
			_ = resp.Body.Close()
			resp = loadPage(t, browser, location)
		}
		location = assertRedirect(t, resp, "/auth/completed")
		_ = resp.Body.Close()
		resp = loadPage(t, browser, location)
		location = assertRedirect(t, resp, "/auth/issue")
		_ = resp.Body.Close()
		resp = loadPage(t, browser, location)
		defer func() { _ = resp.Body.Close() }()
		code, returnedState := getCodeAndStateFromURL(t, resp)
		require.Equal(t, state, returnedState)

		tokens := postToTokenEndpoint(t, browser, appConfig.AuthServer.BaseURL+"/auth/token/", url.Values{
			"grant_type":    {"authorization_code"},
			"client_id":     {client.ClientIdentifier},
			"client_secret": {clientSecret},
			"code":          {code},
			"redirect_uri":  {redirectURI},
			"code_verifier": {testCodeVerifier},
		})
		idTokenStr, ok := tokens["id_token"].(string)
		require.True(t, ok, "id_token missing: %v", tokens)
		accessTokenStr, ok := tokens["access_token"].(string)
		require.True(t, ok, "access_token missing: %v", tokens)

		uiResp := userinfoGet(t, accessTokenStr)
		defer func() { _ = uiResp.Body.Close() }()
		require.Equal(t, http.StatusOK, uiResp.StatusCode)
		var uiClaims map[string]interface{}
		require.NoError(t, json.NewDecoder(uiResp.Body).Decode(&uiClaims))

		return decodeJWTPayload(t, idTokenStr), decodeJWTPayload(t, accessTokenStr), uiClaims
	}

	assertEmailClaims := func(t *testing.T, label string, claims map[string]interface{}, wantEmail string, wantVerified bool) {
		t.Helper()
		assert.Equal(t, wantEmail, claims["email"], "%s: email claim must be the current address", label)
		assert.Equal(t, wantVerified, claims["email_verified"], "%s: email_verified claim must match current state", label)
		_, hasCamel := claims["pendingEmail"]
		_, hasSnake := claims["pending_email"]
		assert.False(t, hasCamel, "%s: pendingEmail must never appear as a claim", label)
		assert.False(t, hasSnake, "%s: pending_email must never appear as a claim", label)
	}

	// Account 1: verified current address with a distinct pending change.
	ownerToken, ownerRaw := accountEmailUserWithPassword(t)
	owner, err := database.GetUserByID(ctx, nil, ownerRaw.ID)
	require.NoError(t, err)
	ownerCurrentEmail := plusAddress()
	owner.Email = ownerCurrentEmail
	owner.EmailVerified = true
	owner.Enabled = true
	require.NoError(t, database.UpdateUser(ctx, nil, owner))

	ownerPendingEmail := plusAddress()
	askOwnerResp := makeAPIRequest(t, "PUT", appConfig.AuthServer.BaseURL+"/api/v1/account/email", ownerToken,
		api.UpdateAccountEmailRequest{Email: ownerPendingEmail, CurrentPassword: accountEmailPassword})
	_ = askOwnerResp.Body.Close()
	require.Equal(t, http.StatusOK, askOwnerResp.StatusCode)
	_ = latestEmailedVerificationCode(t, ownerPendingEmail, 1)

	// Account 2: unverified current address holding Account 1's current address as pending!
	competitorToken, competitorRaw := accountEmailUserWithPassword(t)
	competitor, err := database.GetUserByID(ctx, nil, competitorRaw.ID)
	require.NoError(t, err)
	competitorCurrentEmail := plusAddress()
	competitor.Email = competitorCurrentEmail
	competitor.EmailVerified = false
	competitor.Enabled = true
	require.NoError(t, database.UpdateUser(ctx, nil, competitor))

	askCompetitorResp := makeAPIRequest(t, "PUT", appConfig.AuthServer.BaseURL+"/api/v1/account/email", competitorToken,
		api.UpdateAccountEmailRequest{Email: ownerCurrentEmail, CurrentPassword: accountEmailPassword})
	_ = askCompetitorResp.Body.Close()
	require.Equal(t, http.StatusOK, askCompetitorResp.StatusCode)
	_ = latestEmailedVerificationCode(t, ownerCurrentEmail, 1)

	// Sign-in with the pending address must not authenticate the account.
	{
		browser := createHTTPClient(t)
		resp, getErr := browser.Get(appConfig.AuthServer.BaseURL + "/auth/authorize?" + url.Values{
			"client_id":             {client.ClientIdentifier},
			"redirect_uri":          {redirectURI},
			"response_type":         {"code"},
			"code_challenge_method": {"S256"},
			"code_challenge":        {oauth.GeneratePKCECodeChallenge(testCodeVerifier)},
			"state":                 {fake.LetterN(16)},
			"nonce":                 {fake.LetterN(16)},
			"scope":                 {"openid email"},
		}.Encode())
		require.NoError(t, getErr)
		location := assertRedirect(t, resp, "/auth/level1")
		_ = resp.Body.Close()
		resp = loadPage(t, browser, location)
		location = assertRedirect(t, resp, "/auth/pwd")
		_ = resp.Body.Close()
		pwdPage := loadPage(t, browser, location)
		resp = authenticateWithPassword(t, browser, location, pwdPage, ownerPendingEmail, accountEmailPassword)
		_ = pwdPage.Body.Close()
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode, "signing in with a pending address must be refused on the password page")
	}

	// Fresh sign-in with Account 1's current address (verified=true) while pending change is live.
	idClaims, atClaims, uiClaims := signInForEmailTokens(t, ownerCurrentEmail, accountEmailPassword)
	assertEmailClaims(t, "verified account id_token", idClaims, ownerCurrentEmail, true)
	assertEmailClaims(t, "verified account access_token", atClaims, ownerCurrentEmail, true)
	assertEmailClaims(t, "verified account userinfo", uiClaims, ownerCurrentEmail, true)

	// Fresh sign-in with Account 2's current address (verified=false) while pending change is live.
	idClaims2, atClaims2, uiClaims2 := signInForEmailTokens(t, competitorCurrentEmail, accountEmailPassword)
	assertEmailClaims(t, "unverified account id_token", idClaims2, competitorCurrentEmail, false)
	assertEmailClaims(t, "unverified account access_token", atClaims2, competitorCurrentEmail, false)
	assertEmailClaims(t, "unverified account userinfo", uiClaims2, competitorCurrentEmail, false)

	// Request password recovery for ownerPendingEmail (only pending on Account 1, not any current
	// address): wait for the after-response handler work to record its terminal outcome, then check
	// that no password-reset email was sent (only the 1 verification email from the PUT exists).
	requestPasswordReset(t, createHTTPClient(t), ownerPendingEmail)
	pendingResetRecords := awaitRequestedPasswordResetRecords(t, ownerPendingEmail)
	require.Len(t, pendingResetRecords, 1, "the after-response lookup for the pending-only address must finish once")
	assert.Equal(t, "unknown_address", pendingResetRecords[0]["outcome"])
	assert.Empty(t, emailedResetLinks(t, ownerPendingEmail), "requesting recovery for a pending-only address must not send a reset link")
	pendingMsgs := sentTo(t, ownerPendingEmail)
	require.Len(t, pendingMsgs, 1, "requesting recovery for a pending-only address must not send a reset email")
	assert.Contains(t, pendingMsgs[0].Subject, "Email verification")

	// Request password recovery for ownerCurrentEmail (Account 1's current verified address AND
	// Account 2's pending address): Mailpit receives a reset link that belongs to Account 1.
	requestPasswordReset(t, createHTTPClient(t), ownerCurrentEmail)
	resetLink := latestResetLink(t, ownerCurrentEmail)

	resetBrowser := createHTTPClient(t)
	cleanResetURL := followResetLink(t, resetBrowser, resetLink)
	resetContinuation := loadResetForm(t, resetBrowser, cleanResetURL)
	newOwnerPassword := "R3covered!OwnerPass123"
	resetResp := postCleanReset(t, resetBrowser, cleanResetURL, newOwnerPassword, resetContinuation)
	resetBody := bodyString(t, resetResp)
	_ = resetResp.Body.Close()
	require.Equal(t, http.StatusOK, resetResp.StatusCode, resetBody)

	assert.True(t, passwordhash.Verify(passwordHashOf(t, owner.ID), newOwnerPassword),
		"the reset link must reset the account whose current verified address was requested")
	assert.True(t, passwordhash.Verify(passwordHashOf(t, competitor.ID), accountEmailPassword),
		"an account that merely held the address pending must not be reset")

	ownerAfter, err := database.GetUserByID(ctx, nil, owner.ID)
	require.NoError(t, err)
	assert.False(t, ownerAfter.PendingEmail.Valid, "completing recovery discards the owner's pending change")

	competitorAfter, err := database.GetUserByID(ctx, nil, competitor.ID)
	require.NoError(t, err)
	assert.True(t, competitorAfter.PendingEmail.Valid, "another account's pending change is unaffected")
	assert.Equal(t, ownerCurrentEmail, competitorAfter.PendingEmail.String)
}
