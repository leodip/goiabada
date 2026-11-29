package integration

import (
	"context"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/hashutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// setRegSettings sets the three registration switches until the test ends.
func setRegSettings(t *testing.T, selfRegEnabled, requiresVerify, smtpEnabled bool) {
	t.Helper()
	changeSettings(t, func(settings *record.Settings) {
		settings.SelfRegistrationEnabled = selfRegEnabled
		settings.SelfRegistrationRequiresEmailVerification = requiresVerify
		settings.SMTPEnabled = smtpEnabled
	})
}

// loadRegisterPage fetches the registration form and asserts it renders, which every test below
// did as a side effect of scraping the CSRF token out of it. The token left with gorilla/csrf
// (#155) and the page load stayed: a POST test whose form does not render is testing nothing, and
// this is the only assertion in this file that the GET binding works at all.
func loadRegisterPage(t *testing.T, client *http.Client) {
	destURL := appConfig.AuthServer.BaseURL + "/account/register"
	resp := loadPage(t, client, destURL)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from /account/register, got %d", resp.StatusCode)
	}
}

func postRegister(t *testing.T, client *http.Client, email, password, confirm string) *http.Response {
	destURL := appConfig.AuthServer.BaseURL + "/account/register"
	formData := url.Values{
		"email":                {email},
		"password":             {password},
		"passwordConfirmation": {confirm},
	}
	// require, not assert: returning a nil response here would surface as a
	// SIGSEGV in the caller instead of the real connectivity error.
	req, err := http.NewRequest("POST", destURL, strings.NewReader(formData.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Referer", destURL)
	req.Header.Set("Origin", appConfig.AuthServer.BaseURL)
	resp, err := client.Do(req)
	require.NoError(t, err)
	return resp
}

// postRegisterAddress submits the form registration with verification shows, which has the
// address alone: the password is chosen from the emailed link (#207 decision 1).
func postRegisterAddress(t *testing.T, client *http.Client, email string) *http.Response {
	t.Helper()
	destURL := appConfig.AuthServer.BaseURL + "/account/register"
	req, err := http.NewRequest("POST", destURL, strings.NewReader(url.Values{"email": {email}}.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Referer", destURL)
	req.Header.Set("Origin", appConfig.AuthServer.BaseURL)
	resp, err := client.Do(req)
	require.NoError(t, err)
	return resp
}

func bodyString(t *testing.T, resp *http.Response) string {
	b, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return string(b)
}

// Scenario 1: GET /account/register
// 1a. With self-registration disabled the page answers the not-found page (#425).
func TestSelfRegister_GetPage_Disabled(t *testing.T) {
	setRegSettings(t, false, false, true)

	httpClient := createHTTPClient(t)
	resp := loadPage(t, httpClient, appConfig.AuthServer.BaseURL+"/account/register")
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

// 1a'. With verification required and email off, the page and its submission answer the not-found
// page, as forgot-password does without email: no activation link can reach anyone. They used to
// fall back to creating an unverified account and to answering "already registered" for a taken
// address, the opposite of what the setting asks for (#526 decision 2). The modes beside it are
// served: verification off with email off by TestSelfRegister_GetPage_Enabled and
// TestSelfRegister_Post_SMTPDisabled_RendersSuccessPage, verification on with email on by
// TestSelfRegister_Post_SMTPEnabled_RequiresVerification_FullFlow.
func TestSelfRegister_RefusedWhileItRequiresVerificationAndEmailIsOff(t *testing.T) {
	setRegSettings(t, true, true, false)
	httpClient := createHTTPClient(t)

	page := loadPage(t, httpClient, appConfig.AuthServer.BaseURL+"/account/register")
	_ = page.Body.Close()
	assert.Equal(t, http.StatusNotFound, page.StatusCode, "the page")

	email := fake.Email()
	password := fake.Password(20)
	resp := postRegister(t, httpClient, email, password, password)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusNotFound, resp.StatusCode, "the submission")

	user, err := database.GetUserByEmail(context.Background(), nil, email)
	require.NoError(t, err)
	assert.Nil(t, user, "no unverified account is created")
	preReg, err := database.GetPreRegistrationByEmail(context.Background(), nil, email)
	require.NoError(t, err)
	assert.Nil(t, preReg, "no pending registration is written")

	taken := createAccountAt(t, fake.Email())
	password = fake.Password(20)
	resp = postRegister(t, httpClient, taken.Email, password, password)
	body := bodyString(t, resp)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusNotFound, resp.StatusCode, "a taken address")
	assert.NotContains(t, body, "already registered", "a taken address is not disclosed")
}

// 1b. With self-registration enabled the page renders.
//
// It used to also assert the form carried a CSRF token. There is no token any more: the POST below
// is protected by the origin check in httpmw.CSRF, which reads the browser's own Sec-Fetch-Site
// report and refuses anything it calls cross-site (#155). Nothing about that is visible in the
// rendered HTML, so the assertion has no successor here rather than a weaker one.
func TestSelfRegister_GetPage_Enabled(t *testing.T) {
	setRegSettings(t, true, false, false)

	httpClient := createHTTPClient(t)
	resp := loadPage(t, httpClient, appConfig.AuthServer.BaseURL+"/account/register")
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

// 1c. With verification required the form asks for the address alone, and says the password is
// chosen from the emailed link; without it the form still asks for the password (#207 decisions
// 1 and 13).
func TestSelfRegister_GetPage_WithVerification_AsksForTheAddressAlone(t *testing.T) {
	useMailpitSMTP(t)

	setRegSettings(t, true, true, true)
	httpClient := createHTTPClient(t)
	resp := loadPage(t, httpClient, appConfig.AuthServer.BaseURL+"/account/register")
	body := bodyString(t, resp)
	_ = resp.Body.Close()

	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Contains(t, body, `name="email"`)
	assert.NotContains(t, body, `name="password"`)
	assert.NotContains(t, body, `name="passwordConfirmation"`)
	assert.Contains(t, body, "We&#39;ll email you a link to choose your password.")

	setRegSettings(t, true, false, true)
	resp = loadPage(t, httpClient, appConfig.AuthServer.BaseURL+"/account/register")
	body = bodyString(t, resp)
	_ = resp.Body.Close()

	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Contains(t, body, `name="password"`)
	assert.Contains(t, body, `name="passwordConfirmation"`)
	assert.NotContains(t, body, "choose your password")
}

// Scenario 2: POST /account/register with SMTP off
// User is created (EmailVerified=false), the success template renders, and the
// admin-console profile link is present. Locks in the issue #69 fix at the HTTP
// layer (no /auth/pwd redirect).
func TestSelfRegister_Post_SMTPDisabled_RendersSuccessPage(t *testing.T) {
	setRegSettings(t, true, false, false)

	httpClient := createHTTPClient(t)
	loadRegisterPage(t, httpClient)

	email := fake.Email()
	password := fake.Password(20)
	resp := postRegister(t, httpClient, email, password, password)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	body := bodyString(t, resp)
	assert.Contains(t, body, "Your account is ready.")
	assert.Contains(t, body, appConfig.AdminConsole.BaseURL+"/account/profile")
	// Regression guard: the old broken behavior was a 302 to /auth/pwd.
	assert.NotEqual(t, http.StatusFound, resp.StatusCode)
	assert.NotContains(t, body, "/auth/pwd")

	user, err := database.GetUserByEmail(context.Background(), nil, email)
	require.NoError(t, err)
	if assert.NotNil(t, user) {
		assert.False(t, user.EmailVerified)
	}

	preReg, err := database.GetPreRegistrationByEmail(context.Background(), nil, email)
	require.NoError(t, err)
	assert.Nil(t, preReg)
}

// Scenario 4 (renumbered relative to plan; covered before scenario 3 in this
// file because it shares the SMTP-on path): POST with SMTP on but verification
// off. Welcome email is sent, success template renders, user is created
// directly (no pre-registration row).
func TestSelfRegister_Post_SMTPEnabled_NoVerification_RendersSuccess(t *testing.T) {
	setRegSettings(t, true, false, true)

	httpClient := createHTTPClient(t)
	loadRegisterPage(t, httpClient)

	email := fake.Email()
	password := fake.Password(20)
	resp := postRegister(t, httpClient, email, password, password)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	body := bodyString(t, resp)
	assert.Contains(t, body, "Your account is ready.")
	assert.Contains(t, body, appConfig.AdminConsole.BaseURL+"/account/profile")

	user, err := database.GetUserByEmail(context.Background(), nil, email)
	require.NoError(t, err)
	if assert.NotNil(t, user) {
		assert.False(t, user.EmailVerified)
	}

	preReg, err := database.GetPreRegistrationByEmail(context.Background(), nil, email)
	require.NoError(t, err)
	assert.Nil(t, preReg)
}

// TestSelfRegister_Post_AddressLengths holds self-registration to the limits every path that sets
// an address applies (#632): an address of 254 characters, or with 64 before the @, registers and
// is stored as typed; one of 255, or with 65 before the @, redraws the form with the reason and
// registers nothing.
func TestSelfRegister_Post_AddressLengths(t *testing.T) {
	setRegSettings(t, true, false, false)

	for _, tc := range []struct{ name, email string }{
		{"254 characters", uniqueAddressOfLength(254)},
		{"a local part of 64 characters", uniqueLocalPartOfLength(64) + "@example.com"},
	} {
		t.Run(tc.name+" registers", func(t *testing.T) {
			httpClient := createHTTPClient(t)
			loadRegisterPage(t, httpClient)

			password := fake.Password(20)
			resp := postRegister(t, httpClient, tc.email, password, password)
			defer func() { _ = resp.Body.Close() }()

			assert.Equal(t, http.StatusOK, resp.StatusCode)
			assert.Contains(t, bodyString(t, resp), "Your account is ready.")
			user, err := database.GetUserByEmail(context.Background(), nil, tc.email)
			require.NoError(t, err)
			require.NotNil(t, user)
			t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, user.ID) })
			assert.Equal(t, tc.email, user.Email)
		})
	}

	for _, tc := range []struct{ name, email, reason string }{
		{"255 characters", uniqueAddressOfLength(255), "The email address cannot exceed a maximum length of 254 characters."},
		{"a local part of 65 characters", uniqueLocalPartOfLength(65) + "@example.com", "Please enter a valid email address."},
	} {
		t.Run(tc.name+" is refused", func(t *testing.T) {
			httpClient := createHTTPClient(t)
			loadRegisterPage(t, httpClient)

			password := fake.Password(20)
			resp := postRegister(t, httpClient, tc.email, password, password)
			defer func() { _ = resp.Body.Close() }()

			assert.Equal(t, http.StatusOK, resp.StatusCode)
			assert.Contains(t, html.UnescapeString(bodyString(t, resp)), tc.reason)
			user, err := database.GetUserByEmail(context.Background(), nil, tc.email)
			require.NoError(t, err)
			assert.Nil(t, user, "a refused address registers nothing")
		})
	}
}

// registerPlusAddress returns a unique address containing a '+', which is the class #112
// reports as broken: the activation link used to carry the address, Go parses a query with
// form-urlencoded rules where '+' decodes to a space, so the pre-registration was never found
// and these users could not register at all.
func registerPlusAddress() string {
	return "register+tag." + strings.ToLower(fake.LetterN(10)) + "@example.com"
}

var activationLinkPattern = regexp.MustCompile(`https?://[^"'<>\s]+/account/activate[^"'<>\s]*`)

// latestActivationLink is the link a user would click, read back out of mailpit rather than
// rebuilt (decision 6). Rebuilding it is precisely why the old version of this test would have
// kept passing with every build site broken: it exercised a correct URL against a handler fed
// a correct URL.
//
// It waits for the first link to arrive, since registration with verification sends it after the
// response (#207 decision 4).
func latestActivationLink(t *testing.T, to string) string {
	t.Helper()

	links := awaitActivationLinks(t, to, 1)
	require.NotEmpty(t, links, "expected an activation link emailed to %s", to)

	link := links[0]
	assert.NotContains(t, link, "@", "the activation link must carry no email address")
	assert.NotContains(t, link, "email=", "the activation link must carry no email parameter")

	parsed, err := url.Parse(link)
	require.NoError(t, err)
	assert.Equal(t, []string{"code"}, queryKeys(parsed), "the link must carry the code and nothing else")

	return link
}

// awaitActivationLinks returns every activation link sent to an address, newest first, once at
// least count have arrived, or whatever has arrived when afterResponseWait runs out, for the
// caller to refuse.
func awaitActivationLinks(t *testing.T, to string, count int) []string {
	t.Helper()

	deadline := time.Now().Add(afterResponseWait)
	for {
		links := emailedLinksMatching(t, to, activationLinkPattern)
		if len(links) >= count || time.Now().After(deadline) {
			return links
		}
		time.Sleep(afterResponsePoll)
	}
}

// followActivationLink performs the first hop and asserts the credential leaves the URL there.
// It returns the clean URL the browser is sent to.
func followActivationLink(t *testing.T, client *http.Client, link string) string {
	t.Helper()

	resp := loadPage(t, client, link)
	defer func() { _ = resp.Body.Close() }()

	require.Equal(t, http.StatusSeeOther, resp.StatusCode,
		"following the emailed link must answer 303, not activate in place")

	location, err := url.Parse(resp.Header.Get("Location"))
	require.NoError(t, err)
	assert.Equal(t, "/account/activate", location.Path)
	assert.Empty(t, location.RawQuery,
		"the redirect target must carry no query, so the code cannot persist in history or a Referer")

	return appConfig.AuthServer.BaseURL + location.Path
}

const activationSucceededText = "Your account is ready."
const activationExpiredText = "An activation link works once and expires after 5 minutes, and a browser can have only one emailed link in progress at a time."
const activationFormTitle = "Choose your password"

// loadActivationForm fetches the clean URL the first hop redirected to, which renders the
// "choose your password" form and creates nothing, and returns the continuation id the form
// carries, read out of the page the way a browser gets it.
func loadActivationForm(t *testing.T, client *http.Client, cleanURL string, email string) string {
	t.Helper()

	resp := loadPage(t, client, cleanURL)
	body := bodyString(t, resp)
	_ = resp.Body.Close()

	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Contains(t, body, activationFormTitle)
	// Unescaped, because html/template writes the '+' of these addresses as &#43;.
	assert.Contains(t, html.UnescapeString(body), "Choose a password for your new account:")
	assert.Contains(t, html.UnescapeString(body), `<code class="auth-address" dir="ltr">`+email+`</code>`)
	assert.Contains(t, body, `name="password"`)
	assert.Contains(t, body, `name="passwordConfirmation"`)
	assert.Contains(t, body, "Create account")
	return continuationIDIn(t, body)
}

// postActivation submits the form to the clean URL, which is where the template's empty action
// sends it.
func postActivation(t *testing.T, client *http.Client, cleanURL, password, confirmation,
	continuationID string) *http.Response {
	t.Helper()

	form := url.Values{
		"password":             {password},
		"passwordConfirmation": {confirmation},
		"continuationId":       {continuationID},
	}
	req, err := http.NewRequest("POST", cleanURL, strings.NewReader(form.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Referer", cleanURL)
	req.Header.Set("Origin", appConfig.AuthServer.BaseURL)

	resp, err := client.Do(req)
	require.NoError(t, err)
	return resp
}

// registerAndFollowLink registers an address with verification, follows the link read out of the
// mail actually sent, and returns the clean URL with the browser that followed it.
func registerAndFollowLink(t *testing.T, email string) (*http.Client, string) {
	t.Helper()

	browser := createHTTPClient(t)
	loadRegisterPage(t, browser)

	resp := postRegisterAddress(t, browser, email)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	return browser, followActivationLink(t, browser, latestActivationLink(t, email))
}

// Scenario 3: POST with SMTP on and verification required.
//
// The form takes the address alone and the pending registration stores no password. The link the
// handler actually emailed leads to a form where the password is chosen, and only that form's POST
// creates the account, verified, with that password (#207 decision 1). The address contains a
// '+', so this is also the end-to-end guard for #112 itself.
func TestSelfRegister_Post_SMTPEnabled_RequiresVerification_FullFlow(t *testing.T) {
	useMailpitSMTP(t)
	setRegSettings(t, true, true, true)

	httpClient := createHTTPClient(t)
	loadRegisterPage(t, httpClient)

	email := registerPlusAddress()
	resp := postRegisterAddress(t, httpClient, email)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusOK, resp.StatusCode)

	// The pending registration is written after the response, before its link is sent, so the
	// link arriving is what says it is there (#207 decision 4).
	link := latestActivationLink(t, email)

	user, err := database.GetUserByEmail(context.Background(), nil, email)
	require.NoError(t, err)
	assert.Nil(t, user, "user should not exist before activation")

	preReg, err := database.GetPreRegistrationByEmail(context.Background(), nil, email)
	require.NoError(t, err)
	if !assert.NotNil(t, preReg, "pre-registration should exist once its link is sent") {
		return
	}

	// The hash is what the link resolves to, and it must be the hash of the code that was
	// issued or the registration is unactivatable.
	verificationCode, err := dataCipher.Decrypt(preReg.VerificationCodeEncrypted)
	require.NoError(t, err)
	assert.NotEmpty(t, verificationCode)
	expectedHash := hashutil.HashString(verificationCode)
	assert.Equal(t, expectedHash, preReg.VerificationCodeHash)

	cleanURL := followActivationLink(t, httpClient, link)
	continuationID := loadActivationForm(t, httpClient, cleanURL, email)

	user, err = database.GetUserByEmail(context.Background(), nil, email)
	require.NoError(t, err)
	assert.Nil(t, user, "rendering the password form must create nothing")

	const chosenPassword = "Chosen-At-Activation-1!"
	activateResp := postActivation(t, httpClient, cleanURL, chosenPassword, chosenPassword, continuationID)
	defer func() { _ = activateResp.Body.Close() }()

	assert.Equal(t, http.StatusOK, activateResp.StatusCode)
	activationBody := bodyString(t, activateResp)
	assert.Contains(t, activationBody, activationSucceededText)
	assert.Contains(t, activationBody, appConfig.AdminConsole.BaseURL+"/account/profile")

	user, err = database.GetUserByEmail(context.Background(), nil, email)
	require.NoError(t, err)
	if assert.NotNil(t, user, "the '+' address must complete registration end to end") {
		assert.True(t, user.EmailVerified)
		assert.True(t, passwordhash.Verify(user.PasswordHash, chosenPassword),
			"the account's password must be the one chosen at activation")
	}

	preReg, err = database.GetPreRegistrationByEmail(context.Background(), nil, email)
	require.NoError(t, err)
	assert.Nil(t, preReg, "pre-registration should be deleted after activation")
}

// The activation mail carries decision 13's text: the link leads to choosing a password, and no
// account exists unless it is used.
func TestSelfRegister_TheActivationMailSaysThePasswordIsChosenFromTheLink(t *testing.T) {
	useMailpitSMTP(t)
	setRegSettings(t, true, true, true)

	email := registerPlusAddress()
	browser := createHTTPClient(t)
	loadRegisterPage(t, browser)
	resp := postRegisterAddress(t, browser, email)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	messages := awaitMailTo(t, email)
	require.Len(t, messages, 1)
	message := messages[0]

	settings, err := database.GetSettingsByID(context.Background(), nil, 1)
	require.NoError(t, err)

	assert.Equal(t, "Activate your account", message.Subject)
	assert.Contains(t, message.HTML, "To finish creating your "+settings.AppName+" account, click the link below and choose a password:")
	assert.Contains(t, message.HTML, "The link expires in 5 minutes. If you have trouble clicking it, copy and paste it into your web browser.")
	assert.Contains(t, message.HTML, "If you didn't ask to create an account, ignore this message: no account is created unless the link is used.")
}

// What decision 1 exists for, at the only level that sees a real redirect: fetching the link and
// following its redirect, as a mail scanner or a link previewer does, creates no account. The
// pending registration survives, so the recipient's own click still works.
func TestSelfRegister_FetchingTheLinkCreatesNoAccount(t *testing.T) {
	useMailpitSMTP(t)
	setRegSettings(t, true, true, true)

	email := registerPlusAddress()
	scanner, cleanURL := registerAndFollowLink(t, email)
	_ = loadActivationForm(t, scanner, cleanURL, email)

	user, err := database.GetUserByEmail(context.Background(), nil, email)
	require.NoError(t, err)
	assert.Nil(t, user, "fetching the link must not create the account")

	preReg, err := database.GetPreRegistrationByEmail(context.Background(), nil, email)
	require.NoError(t, err)
	assert.NotNil(t, preReg, "the pending registration must survive a fetch")

	// The recipient, in a browser of their own, still completes it.
	recipient := createHTTPClient(t)
	recipientCleanURL := followActivationLink(t, recipient, latestActivationLink(t, email))
	continuationID := loadActivationForm(t, recipient, recipientCleanURL, email)
	activateResp := postActivation(t, recipient, recipientCleanURL, "Recipient-Chose-1!", "Recipient-Chose-1!", continuationID)
	body := bodyString(t, activateResp)
	_ = activateResp.Body.Close()
	require.Contains(t, body, activationSucceededText)

	user, err = database.GetUserByEmail(context.Background(), nil, email)
	require.NoError(t, err)
	require.NotNil(t, user)
	assert.True(t, passwordhash.Verify(user.PasswordHash, "Recipient-Chose-1!"))
}

// A refused password redraws the form with the reason and creates nothing; the continuation it
// carries back still completes the activation.
func TestSelfRegister_ActivationRedrawsTheFormForAMismatchedConfirmation(t *testing.T) {
	useMailpitSMTP(t)
	setRegSettings(t, true, true, true)

	email := registerPlusAddress()
	browser, cleanURL := registerAndFollowLink(t, email)
	continuationID := loadActivationForm(t, browser, cleanURL, email)

	resp := postActivation(t, browser, cleanURL, "Chosen-At-Activation-1!", "Something-Else-1!", continuationID)
	body := bodyString(t, resp)
	_ = resp.Body.Close()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Contains(t, body, activationFormTitle)
	assert.Contains(t, html.UnescapeString(body), "The passwords don't match.")
	assert.Equal(t, continuationID, continuationIDIn(t, body), "the redraw must carry the continuation back")

	user, err := database.GetUserByEmail(context.Background(), nil, email)
	require.NoError(t, err)
	assert.Nil(t, user, "a refused password must create nothing")

	resp = postActivation(t, browser, cleanURL, "Chosen-At-Activation-1!", "Chosen-At-Activation-1!", continuationID)
	body = bodyString(t, resp)
	_ = resp.Body.Close()
	assert.Contains(t, body, activationSucceededText)
}

// The replay case only a real cookie jar can see. A copy of the browser's cookies, taken while the
// marker is still live, replays the submission after the activation completed. What refuses it
// is the code hash the marker names no longer resolving, because activating deleted the
// pre-registration.
func TestSelfRegister_ReplayedMarkerAfterActivationIsRefused(t *testing.T) {
	useMailpitSMTP(t)
	setRegSettings(t, true, true, true)

	email := registerPlusAddress()
	httpClient, cleanURL := registerAndFollowLink(t, email)
	continuationID := loadActivationForm(t, httpClient, cleanURL, email)

	// Taken while the marker is still live and usable.
	captured := capturedSessionCookies(t, httpClient)

	password := fake.Password(20)
	activateResp := postActivation(t, httpClient, cleanURL, password, password, continuationID)
	activationBody := bodyString(t, activateResp)
	_ = activateResp.Body.Close()
	require.Contains(t, activationBody, activationSucceededText)

	activated, err := database.GetUserByEmail(context.Background(), nil, email)
	require.NoError(t, err)
	require.NotNil(t, activated)

	replayResp := postActivation(t, clientCarrying(t, captured), cleanURL, "Attacker123!", "Attacker123!", continuationID)
	replayBody := bodyString(t, replayResp)
	_ = replayResp.Body.Close()

	assert.Equal(t, http.StatusBadRequest, replayResp.StatusCode)
	assert.Contains(t, replayBody, activationExpiredText,
		"a replayed submission must land on the register-again page")
	assert.NotContains(t, replayBody, activationSucceededText)

	after, err := database.GetUserByEmail(context.Background(), nil, email)
	require.NoError(t, err)
	require.NotNil(t, after)
	assert.Equal(t, activated.ID, after.ID,
		"a replayed submission must not create a second account")
	assert.Equal(t, activated.PasswordHash, after.PasswordHash,
		"a replayed submission must not change the password")
}

// A link mailed while email was on still activates once email is turned off: following it needs
// no mail, and proves the mailbox, as a reset link does (#526 decision 2). Registration itself is
// refused by then, so the register-again page a spent link lands on leaves out its link to the form.
func TestSelfRegister_ALinkMailedBeforeEmailWasTurnedOffStillActivates(t *testing.T) {
	useMailpitSMTP(t)
	setRegSettings(t, true, true, true)

	email := registerPlusAddress()
	browser := createHTTPClient(t)
	loadRegisterPage(t, browser)
	resp := postRegisterAddress(t, browser, email)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	link := latestActivationLink(t, email)

	// While registration is available the register-again page links to the form.
	unknown := loadPage(t, createHTTPClient(t), appConfig.AuthServer.BaseURL+"/account/activate?code=unknown")
	defer func() { _ = unknown.Body.Close() }()
	require.Equal(t, http.StatusOK, unknown.StatusCode)
	assert.Equal(t, 1, parseHTMLResponse(t, unknown).Find(`a[href^="/account/register"]`).Length(),
		"the register-again page links to the form while registration is available")

	setRegSettings(t, true, true, false)

	refused := loadPage(t, browser, appConfig.AuthServer.BaseURL+"/account/register")
	_ = refused.Body.Close()
	require.Equal(t, http.StatusNotFound, refused.StatusCode, "registration is unavailable now")

	cleanURL := followActivationLink(t, browser, link)
	continuationID := loadActivationForm(t, browser, cleanURL, email)

	const chosenPassword = "Chosen-At-Activation-1!"
	activateResp := postActivation(t, browser, cleanURL, chosenPassword, chosenPassword, continuationID)
	activationBody := bodyString(t, activateResp)
	_ = activateResp.Body.Close()
	assert.Equal(t, http.StatusOK, activateResp.StatusCode)
	assert.Contains(t, activationBody, activationSucceededText)

	user, err := database.GetUserByEmail(context.Background(), nil, email)
	require.NoError(t, err)
	if assert.NotNil(t, user, "the link activates with email off") {
		assert.True(t, user.EmailVerified)
	}

	// Followed again, the spent link lands on the register-again page, which leaves out the link
	// to a form that answers not-found.
	spent := loadPage(t, createHTTPClient(t), link)
	defer func() { _ = spent.Body.Close() }()
	require.Equal(t, http.StatusOK, spent.StatusCode)
	doc := parseHTMLResponse(t, spent)
	assert.Contains(t, doc.Text(), activationExpiredText)
	assert.Zero(t, doc.Find(`a[href^="/account/register"]`).Length(), "no link to the refused form")
}

// The activation half of the same defect (#112 decision 13). Two pending registrations and
// one cookie jar: a second link followed while the first continuation is live must not take the
// session over, so the form already on its way activates the registration that produced it.
func TestSelfRegister_ASecondLinkDoesNotRetargetTheRedirectInFlight(t *testing.T) {
	useMailpitSMTP(t)
	setRegSettings(t, true, true, true)

	browser := createHTTPClient(t)
	loadRegisterPage(t, browser)

	firstEmail := registerPlusAddress()
	firstResp := postRegisterAddress(t, browser, firstEmail)
	_ = firstResp.Body.Close()
	require.Equal(t, http.StatusOK, firstResp.StatusCode)

	// A second registration, made from somewhere else entirely.
	elsewhere := createHTTPClient(t)
	loadRegisterPage(t, elsewhere)

	secondEmail := registerPlusAddress()
	secondResp := postRegisterAddress(t, elsewhere, secondEmail)
	_ = secondResp.Body.Close()
	require.Equal(t, http.StatusOK, secondResp.StatusCode)

	// The first link's redirect is in flight: followed, but its clean hop not yet made.
	cleanURL := followActivationLink(t, browser, latestActivationLink(t, firstEmail))

	// The steered navigation: the second link, followed in the first browser's jar.
	steeredResp := loadPage(t, browser, latestActivationLink(t, secondEmail))
	steeredBody := bodyString(t, steeredResp)
	_ = steeredResp.Body.Close()

	assert.NotEqual(t, http.StatusSeeOther, steeredResp.StatusCode,
		"a second link followed while one is live must not take over the session")
	assert.Contains(t, steeredBody, activationExpiredText)

	// The redirect in flight renders the form for, and activates, the registration that produced it.
	continuationID := loadActivationForm(t, browser, cleanURL, firstEmail)
	password := fake.Password(20)
	activateResp := postActivation(t, browser, cleanURL, password, password, continuationID)
	activationBody := bodyString(t, activateResp)
	_ = activateResp.Body.Close()
	require.Contains(t, activationBody, activationSucceededText)

	first, err := database.GetUserByEmail(context.Background(), nil, firstEmail)
	require.NoError(t, err)
	assert.NotNil(t, first, "the registration whose link produced the redirect is the one activated")

	second, err := database.GetUserByEmail(context.Background(), nil, secondEmail)
	require.NoError(t, err)
	assert.Nil(t, second, "the second registration must not have been activated")

	stillPending, err := database.GetPreRegistrationByEmail(context.Background(), nil, secondEmail)
	require.NoError(t, err)
	assert.NotNil(t, stillPending, "the second registration must still be pending, so its own link still works")
}

// createAccountAt gives an address an account behind the pending registration's back, as an
// administrator creating the user would.
func createAccountAt(t *testing.T, email string) *record.User {
	t.Helper()
	existing := &record.User{
		Subject:      fake.UUID(),
		Enabled:      true,
		Email:        email,
		PasswordHash: "irrelevant",
	}
	require.NoError(t, database.CreateUser(context.Background(), nil, existing))
	return existing
}

// An address that gained an account between registration and activation is refused with the
// flow's one page, at 200 on the clean GET and 400 on the POST, and its pending registration is
// deleted; no second account appears and the existing one is untouched. It used to answer the
// 500 page (#207 decision 10).
func TestSelfRegister_ActivationIsRefusedForAnAddressThatHasAnAccount(t *testing.T) {
	useMailpitSMTP(t)
	setRegSettings(t, true, true, true)

	t.Run("at the clean GET", func(t *testing.T) {
		email := registerPlusAddress()
		browser, cleanURL := registerAndFollowLink(t, email)
		existing := createAccountAt(t, email)

		resp := loadPage(t, browser, cleanURL)
		body := bodyString(t, resp)
		_ = resp.Body.Close()

		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Contains(t, body, activationExpiredText)
		assert.NotContains(t, body, activationFormTitle)

		preReg, err := database.GetPreRegistrationByEmail(context.Background(), nil, email)
		require.NoError(t, err)
		assert.Nil(t, preReg, "a pending registration that can never complete is deleted")

		after, err := database.GetUserByEmail(context.Background(), nil, email)
		require.NoError(t, err)
		require.NotNil(t, after)
		assert.Equal(t, existing.ID, after.ID)
		assert.Equal(t, "irrelevant", after.PasswordHash, "the existing account is untouched")
	})

	t.Run("at the POST", func(t *testing.T) {
		email := registerPlusAddress()
		browser, cleanURL := registerAndFollowLink(t, email)
		continuationID := loadActivationForm(t, browser, cleanURL, email)
		existing := createAccountAt(t, email)

		password := fake.Password(20)
		resp := postActivation(t, browser, cleanURL, password, password, continuationID)
		body := bodyString(t, resp)
		_ = resp.Body.Close()

		assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
		assert.Contains(t, body, activationExpiredText)
		assert.NotContains(t, body, activationSucceededText)

		preReg, err := database.GetPreRegistrationByEmail(context.Background(), nil, email)
		require.NoError(t, err)
		assert.Nil(t, preReg, "a pending registration that can never complete is deleted")

		after, err := database.GetUserByEmail(context.Background(), nil, email)
		require.NoError(t, err)
		require.NotNil(t, after)
		assert.Equal(t, existing.ID, after.ID)
		assert.Equal(t, "irrelevant", after.PasswordHash, "the existing account is untouched")
	})
}

// Scenario 5a: POST while self-registration is disabled returns the not-found
// page (#425). We load the form while it is enabled, then disable.
func TestSelfRegister_Post_Disabled_ReturnsError(t *testing.T) {
	setRegSettings(t, true, false, false)

	httpClient := createHTTPClient(t)
	loadRegisterPage(t, httpClient)

	setRegSettings(t, false, false, false)

	password := fake.Password(20)
	resp := postRegister(t, httpClient, fake.Email(), password, password)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

// Scenario 5b: duplicate user email is rejected with a friendly message.
func TestSelfRegister_Post_DuplicateEmail(t *testing.T) {
	setRegSettings(t, true, false, false)

	existing := &record.User{
		Subject:      fake.UUID(),
		Enabled:      true,
		Email:        fake.Email(),
		PasswordHash: "irrelevant",
	}
	err := database.CreateUser(context.Background(), nil, existing)
	require.NoError(t, err)

	httpClient := createHTTPClient(t)
	loadRegisterPage(t, httpClient)

	password := fake.Password(20)
	resp := postRegister(t, httpClient, existing.Email, password, password)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	body := bodyString(t, resp)
	assert.Contains(t, body, "this email address is already registered")
}

// Scenario 5c: with verification, a second registration for an address whose registration is
// still pending gets the same "check your email" page and is sent nothing new: the one link
// already sent is still the one that completes it (#207 decisions 4 and 6).
func TestSelfRegister_Post_DuplicatePreRegistration(t *testing.T) {
	useMailpitSMTP(t)
	requireDatabaseAuditLogs(t)
	setRegSettings(t, true, true, true)

	httpClient := createHTTPClient(t)
	loadRegisterPage(t, httpClient)

	email := registerPlusAddress()
	resp1 := postRegisterAddress(t, httpClient, email)
	_ = resp1.Body.Close()
	assert.Equal(t, http.StatusOK, resp1.StatusCode)
	firstLink := latestActivationLink(t, email)

	preReg, err := database.GetPreRegistrationByEmail(context.Background(), nil, email)
	require.NoError(t, err)
	require.NotNil(t, preReg, "pre-registration should exist after the first POST")

	resp2 := postRegisterAddress(t, httpClient, email)
	defer func() { _ = resp2.Body.Close() }()

	assert.Equal(t, http.StatusOK, resp2.StatusCode)
	body := bodyString(t, resp2)
	assert.Contains(t, body, checkYourEmailTitle)
	assert.NotContains(t, body, "this email address is already registered")

	// The second request's record is the last thing its work does, so once it is there nothing
	// more is coming.
	records := awaitRequestedRegistrationRecords(t, email, 2)
	require.Len(t, records, 2)
	assert.Equal(t, []string{"link_issued", "link_pending"}, outcomesOf(records))
	assert.Equal(t, []string{firstLink}, emailedLinksMatching(t, email, activationLinkPattern),
		"the pending registration's one link is all that is sent")

	after, err := database.GetPreRegistrationByEmail(context.Background(), nil, email)
	require.NoError(t, err)
	require.NotNil(t, after)
	assert.Equal(t, preReg.ID, after.ID, "the pending registration is untouched")
	assert.Equal(t, preReg.VerificationCodeHash, after.VerificationCodeHash)
}

// Scenario 5d: password confirmation mismatch is reported and no user is
// created.
func TestSelfRegister_Post_PasswordMismatch(t *testing.T) {
	setRegSettings(t, true, false, false)

	httpClient := createHTTPClient(t)
	loadRegisterPage(t, httpClient)

	email := fake.Email()
	resp := postRegister(t, httpClient, email, fake.Password(20), fake.Password(20))
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	body := bodyString(t, resp)
	assert.Contains(t, html.UnescapeString(body), "The passwords don't match.")

	user, err := database.GetUserByEmail(context.Background(), nil, email)
	require.NoError(t, err)
	assert.Nil(t, user, "no user should be created on validation failure")
}
