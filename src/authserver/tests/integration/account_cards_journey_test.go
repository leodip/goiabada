package integration

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/leodip/goiabada/authserver/internal/otp/otptest"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func createAccountCardTestClient(t *testing.T, returnURI string) *record.Client {
	t.Helper()
	ctx := context.Background()
	client := &record.Client{
		ClientIdentifier:         "acct-card-client-" + uuid.NewString()[:8],
		Description:              "Account card test app",
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		IsPublic:                 true,
		DefaultACRLevel:          record.ACRLevel1,
	}
	require.NoError(t, database.CreateClient(ctx, nil, client))
	retURI := &record.AccountReturnURI{
		ClientID: client.ID,
		URI:      returnURI,
	}
	require.NoError(t, database.CreateAccountReturnURI(ctx, nil, retURI))
	t.Cleanup(func() {
		_ = database.DeleteClient(context.Background(), nil, client.ID)
	})
	return client
}

func createAccountCardTestUser(t *testing.T, password string) *record.User {
	t.Helper()
	ctx := context.Background()
	hash := hashTestPassword(t, password)
	u := &record.User{
		Subject:       uuid.NewString(),
		Enabled:       true,
		Email:         "acct-card-" + uuid.NewString()[:8] + "@example.com",
		EmailVerified: true,
		PasswordHash:  hash,
		GivenName:     "Ada",
		FamilyName:    "Lovelace",
	}
	require.NoError(t, database.CreateUser(ctx, nil, u))
	t.Cleanup(func() {
		_ = database.DeleteUser(context.Background(), nil, u.ID)
	})
	return u
}

func restoreAccountCardSettings(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	orig, err := database.GetSettingsByID(ctx, nil, 1)
	require.NoError(t, err)
	origCopy := *orig
	t.Cleanup(func() {
		_ = database.UpdateSettings(context.Background(), nil, &origCopy)
	})
	orig.AccountHubEnabled = true
	orig.AccountDeletionEnabled = true
	require.NoError(t, database.UpdateSettings(ctx, nil, orig))
}

func postCardForm(t *testing.T, browser *http.Client, targetURL string, form url.Values, crossSiteOrigin string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, targetURL, strings.NewReader(form.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if crossSiteOrigin != "" {
		req.Header.Set("Origin", crossSiteOrigin)
		req.Header.Set("Sec-Fetch-Site", "cross-site")
	} else {
		req.Header.Set("Origin", appConfig.AuthServer.BaseURL)
		req.Header.Set("Referer", targetURL)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	resp, err := browser.Do(req)
	require.NoError(t, err)
	return resp
}

func absURL(loc string) string {
	if strings.HasPrefix(loc, "http://") || strings.HasPrefix(loc, "https://") {
		return loc
	}
	return appConfig.AuthServer.BaseURL + loc
}

func mintTestIDTokenHint(t *testing.T, client *record.Client, user *record.User) string {
	t.Helper()
	settings, err := database.GetSettingsByID(context.Background(), nil, 1)
	require.NoError(t, err)
	now := time.Now().UTC().Unix()
	return resignWithCurrentKey(t, jwt.MapClaims{
		"iss": settings.Issuer,
		"sub": user.Subject,
		"aud": client.ClientIdentifier,
		"iat": now,
		"exp": now + 300,
		"jti": uuid.NewString(),
	}, "JWT")
}

// walkAccountCeremonyToCompleted walks an internal account step-up ceremony from
// /auth/level1?ceremony=... through password submission to GET /auth/completed and returns the
// /auth/completed response (caller must close Body).
func walkAccountCeremonyToCompleted(t *testing.T, browser *http.Client, level1Loc, email, password string) *http.Response {
	t.Helper()
	resp := loadPage(t, browser, absURL(level1Loc))
	pwdLoc := assertRedirect(t, resp, "/auth/pwd")
	_ = resp.Body.Close()

	pwdURL := absURL(pwdLoc)
	pwdPage := loadPage(t, browser, pwdURL)
	require.Equal(t, http.StatusOK, pwdPage.StatusCode)

	postResp := authenticateWithPassword(t, browser, pwdURL, pwdPage, email, password)
	_ = pwdPage.Body.Close()
	l1DoneLoc := assertRedirect(t, postResp, "/auth/level1completed")
	_ = postResp.Body.Close()

	resp = loadPage(t, browser, absURL(l1DoneLoc))
	nextLoc := resp.Header.Get("Location")
	require.Equal(t, http.StatusFound, resp.StatusCode)
	_ = resp.Body.Close()

	if parsed, err := url.Parse(nextLoc); err == nil && parsed.Path == "/auth/level2" {
		resp = loadPage(t, browser, absURL(nextLoc))
		nextLoc = assertRedirect(t, resp, "/auth/completed")
		_ = resp.Body.Close()
	}

	return loadPage(t, browser, absURL(nextLoc))
}

// completeAccountCeremony walks an internal account step-up ceremony starting from a redirect
// pointing at /auth/level1?ceremony=... and returns the final redirect Location back to the card.
func completeAccountCeremony(t *testing.T, browser *http.Client, level1Loc, email, password string) string {
	t.Helper()
	resp := walkAccountCeremonyToCompleted(t, browser, level1Loc, email, password)
	require.Equal(t, http.StatusFound, resp.StatusCode)
	finalLoc := resp.Header.Get("Location")
	_ = resp.Body.Close()
	return finalLoc
}

func TestAccountCardsJourney_ClientLaunchedChangePassword(t *testing.T) {
	restoreAccountCardSettings(t)

	const returnURI = "https://portal.example/account-return"
	const initialPassword = "InitialPassword123!"
	const newPassword = "UpdatedPassword456!"
	const stateVal = "opaque-state-42"

	client := createAccountCardTestClient(t, returnURI)
	user := createAccountCardTestUser(t, initialPassword)
	browser := createHTTPClient(t)

	// 1. Cross-site POST /account/launch/password -> 303 with request_handle.
	idTokenHint := mintTestIDTokenHint(t, client, user)
	launchResp := postCardForm(t, browser, appConfig.AuthServer.BaseURL+"/account/launch/password", url.Values{
		"client_id":     {client.ClientIdentifier},
		"id_token_hint": {idTokenHint},
		"return_to":     {returnURI},
		"state":         {stateVal},
	}, "https://portal.example")
	require.Equal(t, http.StatusSeeOther, launchResp.StatusCode)
	handleLoc := launchResp.Header.Get("Location")
	_ = launchResp.Body.Close()
	require.Contains(t, handleLoc, "/account/launch/password?request_handle=")

	// 2. GET /account/launch/password?request_handle=... -> 302 /account/password?flow=...
	getLaunchResp := loadPage(t, browser, absURL(handleLoc))
	require.Equal(t, http.StatusFound, getLaunchResp.StatusCode)
	cardLoc := getLaunchResp.Header.Get("Location")
	_ = getLaunchResp.Body.Close()
	parsedCardLoc, err := url.Parse(cardLoc)
	require.NoError(t, err)
	require.Equal(t, "/account/password", parsedCardLoc.Path)
	flowID := parsedCardLoc.Query().Get("flow")
	require.NotEmpty(t, flowID)

	// 3. GET /account/password?flow=... -> triggers internal step-up ceremony.
	cardResp := loadPage(t, browser, absURL(cardLoc))
	level1Loc := assertRedirect(t, cardResp, "/auth/level1")
	_ = cardResp.Body.Close()

	// 4. Complete internal ceremony -> returns to /account/password?flow=...&signed_in_again=1.
	returnedLoc := completeAccountCeremony(t, browser, level1Loc, user.Email, initialPassword)
	parsedRet, err := url.Parse(returnedLoc)
	require.NoError(t, err)
	assert.Equal(t, "/account/password", parsedRet.Path)
	assert.Equal(t, flowID, parsedRet.Query().Get("flow"))
	assert.Equal(t, "1", parsedRet.Query().Get("signed_in_again"))

	// 5. Render the password card (no current password field).
	cardPage := loadPage(t, browser, absURL(returnedLoc))
	require.Equal(t, http.StatusOK, cardPage.StatusCode)
	bodyBytes, err := io.ReadAll(cardPage.Body)
	require.NoError(t, err)
	_ = cardPage.Body.Close()
	body := string(bodyBytes)
	assert.Contains(t, body, `data-page="account-password"`)
	assert.NotContains(t, body, `name="currentPassword"`)

	// 6. Submit new password -> 303 back to client with coarse status=done & state only.
	postPwd := postCardForm(t, browser, appConfig.AuthServer.BaseURL+"/account/password?flow="+url.QueryEscape(flowID), url.Values{
		"newPassword":     {newPassword},
		"confirmPassword": {newPassword},
	}, "")
	require.Equal(t, http.StatusSeeOther, postPwd.StatusCode)
	finalLoc, err := url.Parse(postPwd.Header.Get("Location"))
	_ = postPwd.Body.Close()
	require.NoError(t, err)
	assert.Equal(t, "https", finalLoc.Scheme)
	assert.Equal(t, "portal.example", finalLoc.Host)
	assert.Equal(t, "/account-return", finalLoc.Path)
	assert.Equal(t, "done", finalLoc.Query().Get("status"))
	assert.Equal(t, stateVal, finalLoc.Query().Get("state"))
	assert.Len(t, finalLoc.Query(), 2, "return_to must carry only coarse status and state")

	// 7. Verify password hash actually changed in DB.
	reloaded, err := database.GetUserByID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	require.NotNil(t, reloaded)
	assert.True(t, passwordhash.Verify(reloaded.PasswordHash, newPassword))
}

func TestAccountCardsJourney_ClientLaunchedDeleteAccount(t *testing.T) {
	restoreAccountCardSettings(t)

	const returnURI = "https://portal.example/goodbye"
	const password = "DeleteMePassword123!"
	const stateVal = "del-state-7"

	client := createAccountCardTestClient(t, returnURI)
	user := createAccountCardTestUser(t, password)
	browser := createHTTPClient(t)

	// Sign the user in first via Hub so the browser already holds a fresh (<10s) live session.
	hubStart := loadPage(t, browser, appConfig.AuthServer.BaseURL+"/account")
	hubLevel1 := assertRedirect(t, hubStart, "/auth/level1")
	_ = hubStart.Body.Close()
	hubBack := completeAccountCeremony(t, browser, hubLevel1, user.Email, password)
	hubPage := loadPage(t, browser, absURL(hubBack))
	require.Equal(t, http.StatusOK, hubPage.StatusCode)
	_ = hubPage.Body.Close()

	// Launch Delete Account from client.
	idTokenHint := mintTestIDTokenHint(t, client, user)
	launchResp := postCardForm(t, browser, appConfig.AuthServer.BaseURL+"/account/launch/delete", url.Values{
		"client_id":     {client.ClientIdentifier},
		"id_token_hint": {idTokenHint},
		"return_to":     {returnURI},
		"state":         {stateVal},
	}, "https://portal.example")
	require.Equal(t, http.StatusSeeOther, launchResp.StatusCode)
	handleLoc := launchResp.Header.Get("Location")
	_ = launchResp.Body.Close()

	getLaunchResp := loadPage(t, browser, absURL(handleLoc))
	require.Equal(t, http.StatusFound, getLaunchResp.StatusCode)
	deleteCardLoc := getLaunchResp.Header.Get("Location")
	_ = getLaunchResp.Body.Close()
	parsedDel, err := url.Parse(deleteCardLoc)
	require.NoError(t, err)
	flowID := parsedDel.Query().Get("flow")
	require.NotEmpty(t, flowID)

	// Even with a fresh <10s session, Delete Account MUST demand a fresh flow-scoped auth proof!
	delResp := loadPage(t, browser, absURL(deleteCardLoc))
	delLevel1 := assertRedirect(t, delResp, "/auth/level1")
	_ = delResp.Body.Close()

	// Complete the flow-scoped ceremony -> lands on /account/delete?flow=...&signed_in_again=1.
	returnedLoc := completeAccountCeremony(t, browser, delLevel1, user.Email, password)
	confirmPage := loadPage(t, browser, absURL(returnedLoc))
	require.Equal(t, http.StatusOK, confirmPage.StatusCode)
	confirmBytes, err := io.ReadAll(confirmPage.Body)
	require.NoError(t, err)
	_ = confirmPage.Body.Close()
	assert.Contains(t, string(confirmBytes), `data-page="account-delete"`)
	assert.Contains(t, string(confirmBytes), user.Email)

	// Empty POST is refused with 400 and keeps both the account and the deletion proof intact (#1290).
	emptyDel := postCardForm(t, browser, appConfig.AuthServer.BaseURL+"/account/delete?flow="+url.QueryEscape(flowID), url.Values{}, "")
	require.Equal(t, http.StatusBadRequest, emptyDel.StatusCode)
	_ = emptyDel.Body.Close()
	stillPresent, err := database.GetUserByID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	require.NotNil(t, stillPresent, "empty confirmation POST must not delete the user")

	// First confirming POST (mixed case + surrounding spaces) deletes the user and returns status=deleted.
	postDel := postCardForm(t, browser, appConfig.AuthServer.BaseURL+"/account/delete?flow="+url.QueryEscape(flowID), url.Values{
		"confirmIdentifier": {"  " + strings.ToUpper(user.Email) + " "},
	}, "")
	require.Equal(t, http.StatusSeeOther, postDel.StatusCode)
	finalLoc, err := url.Parse(postDel.Header.Get("Location"))
	_ = postDel.Body.Close()
	require.NoError(t, err)
	assert.Equal(t, "deleted", finalLoc.Query().Get("status"))
	assert.Equal(t, stateVal, finalLoc.Query().Get("state"))
	assert.Len(t, finalLoc.Query(), 2)

	// User is deleted in DB.
	deletedUser, err := database.GetUserByID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	assert.Nil(t, deletedUser)

	// Replaying the confirming POST is refused (flow/proof already consumed).
	replayResp := postCardForm(t, browser, appConfig.AuthServer.BaseURL+"/account/delete?flow="+url.QueryEscape(flowID), url.Values{
		"confirmIdentifier": {user.Email},
	}, "")
	assert.Equal(t, http.StatusBadRequest, replayResp.StatusCode)
	_ = replayResp.Body.Close()
}

func TestAccountCardsJourney_DirectHubDeleteAccountThroughMiddleware(t *testing.T) {
	restoreAccountCardSettings(t)

	const password = "HubDeletePassword123!"
	user := createAccountCardTestUser(t, password)
	browser := createHTTPClient(t)

	// 1. Sign into Hub first.
	hubStart := loadPage(t, browser, appConfig.AuthServer.BaseURL+"/account")
	hubLevel1 := assertRedirect(t, hubStart, "/auth/level1")
	_ = hubStart.Body.Close()
	hubBack := completeAccountCeremony(t, browser, hubLevel1, user.Email, password)
	hubPage := loadPage(t, browser, absURL(hubBack))
	require.Equal(t, http.StatusOK, hubPage.StatusCode)
	_ = hubPage.Body.Close()

	// 2. Direct GET /account/delete (no flow) mints a Hub marker and 302 redirects to ?flow=<id>.
	mintResp := loadPage(t, browser, appConfig.AuthServer.BaseURL+"/account/delete")
	require.Equal(t, http.StatusFound, mintResp.StatusCode)
	mintLoc := mintResp.Header.Get("Location")
	_ = mintResp.Body.Close()
	parsedMint, err := url.Parse(mintLoc)
	require.NoError(t, err)
	require.Equal(t, "/account/delete", parsedMint.Path)
	flowID := parsedMint.Query().Get("flow")
	require.NotEmpty(t, flowID)

	// 3. GET /account/delete?flow=<id> is accepted by middleware (NOT expired refusal!) and starts step-up.
	stepResp := loadPage(t, browser, absURL(mintLoc))
	level1Loc := assertRedirect(t, stepResp, "/auth/level1")
	_ = stepResp.Body.Close()

	// 4. Complete step-up -> returns to /account/delete?flow=<id>&signed_in_again=1 and renders confirmation.
	returnedLoc := completeAccountCeremony(t, browser, level1Loc, user.Email, password)
	parsedRet, err := url.Parse(returnedLoc)
	require.NoError(t, err)
	assert.Equal(t, "/account/delete", parsedRet.Path)
	assert.Equal(t, flowID, parsedRet.Query().Get("flow"))
	assert.Equal(t, "1", parsedRet.Query().Get("signed_in_again"))

	confirmPage := loadPage(t, browser, absURL(returnedLoc))
	require.Equal(t, http.StatusOK, confirmPage.StatusCode)
	confirmBytes, err := io.ReadAll(confirmPage.Body)
	require.NoError(t, err)
	_ = confirmPage.Body.Close()
	confirmHTML := string(confirmBytes)
	assert.Contains(t, confirmHTML, `data-page="account-delete"`)
	assert.Contains(t, confirmHTML, user.Email)
	assert.NotContains(t, confirmHTML, `/account/cancel`, "Hub delete confirmation must not render a client Cancel form")

	// 5. Confirming POST deletes account, clears session, and redirects to /account/deleted.
	postDel := postCardForm(t, browser, appConfig.AuthServer.BaseURL+"/account/delete?flow="+url.QueryEscape(flowID), url.Values{
		"confirmIdentifier": {user.Email},
	}, "")
	require.Equal(t, http.StatusSeeOther, postDel.StatusCode)
	assert.Equal(t, "/account/deleted", postDel.Header.Get("Location"))
	_ = postDel.Body.Close()

	// 6. Static /account/deleted renders 200 OK.
	deletedPage := loadPage(t, browser, appConfig.AuthServer.BaseURL+"/account/deleted")
	require.Equal(t, http.StatusOK, deletedPage.StatusCode)
	delBytes, err := io.ReadAll(deletedPage.Body)
	require.NoError(t, err)
	_ = deletedPage.Body.Close()
	assert.Contains(t, string(delBytes), `data-page="account-deleted"`)

	// 7. User is deleted in DB and Hub now requires sign-in (session cleared).
	deletedUser, err := database.GetUserByID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	assert.Nil(t, deletedUser)

	afterHub := loadPage(t, browser, appConfig.AuthServer.BaseURL+"/account")
	assertRedirect(t, afterHub, "/auth/level1")
	_ = afterHub.Body.Close()
}

func TestAccountCardsJourney_WrongAccountLaunchShowsErrorWithRetryAndCancel(t *testing.T) {
	restoreAccountCardSettings(t)

	const returnURI = "https://portal.example/settings"
	const password = "WrongAccountPassword123!"
	const stateVal = "wrong-acct-state-1"

	client := createAccountCardTestClient(t, returnURI)
	expectedUser := createAccountCardTestUser(t, password)
	wrongUser := createAccountCardTestUser(t, password)
	browser := createHTTPClient(t)

	// 1. Cross-site POST /account/launch/profile with expectedUser's id_token_hint.
	idTokenHint := mintTestIDTokenHint(t, client, expectedUser)
	launchResp := postCardForm(t, browser, appConfig.AuthServer.BaseURL+"/account/launch/profile", url.Values{
		"client_id":     {client.ClientIdentifier},
		"id_token_hint": {idTokenHint},
		"return_to":     {returnURI},
		"state":         {stateVal},
	}, "https://portal.example")
	require.Equal(t, http.StatusSeeOther, launchResp.StatusCode)
	handleLoc := launchResp.Header.Get("Location")
	_ = launchResp.Body.Close()

	// 2. GET /account/launch/profile?request_handle=... -> 302 /account/profile?flow=<id>.
	getLaunchResp := loadPage(t, browser, absURL(handleLoc))
	require.Equal(t, http.StatusFound, getLaunchResp.StatusCode)
	cardLoc := getLaunchResp.Header.Get("Location")
	_ = getLaunchResp.Body.Close()
	parsedCardLoc, err := url.Parse(cardLoc)
	require.NoError(t, err)
	require.Equal(t, "/account/profile", parsedCardLoc.Path)
	flowID := parsedCardLoc.Query().Get("flow")
	require.NotEmpty(t, flowID)

	// 3. GET /account/profile?flow=<id> in a fresh browser starts an internal step-up ceremony.
	cardResp := loadPage(t, browser, absURL(cardLoc))
	level1Loc := assertRedirect(t, cardResp, "/auth/level1")
	_ = cardResp.Body.Close()

	// 4. Sign in with the wrong account -> GET /auth/completed renders 403 /auth_error.html (not /auth_redirect_blocked.html).
	completedResp := walkAccountCeremonyToCompleted(t, browser, level1Loc, wrongUser.Email, password)
	bodyBytes, err := io.ReadAll(completedResp.Body)
	require.NoError(t, err)
	_ = completedResp.Body.Close()
	require.Equal(t, http.StatusForbidden, completedResp.StatusCode)
	assert.Empty(t, completedResp.Header.Get("Location"))

	body := string(bodyBytes)
	retryHref := "/account/profile?flow=" + url.QueryEscape(flowID)
	cancelAction := "/account/cancel?flow=" + url.QueryEscape(flowID)
	assert.Contains(t, body, `data-page="sign-in-error"`)
	assert.NotContains(t, body, `data-page="redirect-blocked"`)
	assert.Contains(t, body, "Different account")
	assert.Contains(t, body, "You signed in with a different account than the one the application asked to manage. Try again with the expected account.")
	assert.Contains(t, body, `href="`+retryHref+`"`)
	assert.NotContains(t, body, "signed_in_again")
	assert.Contains(t, body, `action="`+cancelAction+`"`)

	// 5. Clicking Retry starts a fresh step-up ceremony (launch survived refusal; no loop-stop).
	retryResp := loadPage(t, browser, absURL(retryHref))
	assertRedirect(t, retryResp, "/auth/level1")
	_ = retryResp.Body.Close()

	// 6. Submitting Cancel and return redirects 303 to return_to with coarse status=cancelled & state only.
	cancelResp := postCardForm(t, browser, absURL(cancelAction), url.Values{}, "")
	require.Equal(t, http.StatusSeeOther, cancelResp.StatusCode)
	finalLoc, err := url.Parse(cancelResp.Header.Get("Location"))
	_ = cancelResp.Body.Close()
	require.NoError(t, err)
	assert.Equal(t, "https", finalLoc.Scheme)
	assert.Equal(t, "portal.example", finalLoc.Host)
	assert.Equal(t, "/settings", finalLoc.Path)
	assert.Equal(t, "cancelled", finalLoc.Query().Get("status"))
	assert.Equal(t, stateVal, finalLoc.Query().Get("state"))
	assert.Len(t, finalLoc.Query(), 2, "cancel return must carry only coarse status and state")
}

var (
	accountOTPSecretPattern        = regexp.MustCompile(`id="account-otp-secret"[^>]*>([^<]+)</code>`)
	accountNewRecoveryCodesPattern = regexp.MustCompile(`id="new-recovery-codes"[^>]*>([^<]+)</pre>`)
)

func TestAccountCardsJourney_ClientLaunchedOTPRecoveryCodesSurviveReload(t *testing.T) {
	restoreAccountCardSettings(t)

	const returnURI = "https://portal.example/otp-return"
	const password = "OTPReloadPassword123!"
	const stateVal = "otp-state-88"

	client := createAccountCardTestClient(t, returnURI)
	user := createAccountCardTestUser(t, password)
	browser := createHTTPClient(t)

	// 1. Cross-site POST /account/launch/otp -> 303 -> GET -> 302 /account/otp?flow=...
	idTokenHint := mintTestIDTokenHint(t, client, user)
	launchResp := postCardForm(t, browser, appConfig.AuthServer.BaseURL+"/account/launch/otp", url.Values{
		"client_id":     {client.ClientIdentifier},
		"id_token_hint": {idTokenHint},
		"return_to":     {returnURI},
		"state":         {stateVal},
	}, "https://portal.example")
	require.Equal(t, http.StatusSeeOther, launchResp.StatusCode)
	handleLoc := launchResp.Header.Get("Location")
	_ = launchResp.Body.Close()

	getLaunchResp := loadPage(t, browser, absURL(handleLoc))
	require.Equal(t, http.StatusFound, getLaunchResp.StatusCode)
	cardLoc := getLaunchResp.Header.Get("Location")
	_ = getLaunchResp.Body.Close()
	parsedCardLoc, err := url.Parse(cardLoc)
	require.NoError(t, err)
	require.Equal(t, "/account/otp", parsedCardLoc.Path)
	flowID := parsedCardLoc.Query().Get("flow")
	require.NotEmpty(t, flowID)

	// 2. Step up and open GET /account/otp?flow=... to obtain the pending OTP secret.
	cardResp := loadPage(t, browser, absURL(cardLoc))
	level1Loc := assertRedirect(t, cardResp, "/auth/level1")
	_ = cardResp.Body.Close()
	returnedLoc := completeAccountCeremony(t, browser, level1Loc, user.Email, password)

	enrollPage := loadPage(t, browser, absURL(returnedLoc))
	require.Equal(t, http.StatusOK, enrollPage.StatusCode)
	enrollBytes, err := io.ReadAll(enrollPage.Body)
	require.NoError(t, err)
	_ = enrollPage.Body.Close()
	secretMatch := accountOTPSecretPattern.FindStringSubmatch(string(enrollBytes))
	require.Len(t, secretMatch, 2, "expected enrollment secret key on /account/otp")
	secret := strings.ReplaceAll(strings.TrimSpace(secretMatch[1]), " ", "")

	// 3. Submit valid TOTP code -> 303 PRG redirect back to /account/otp?flow=...
	otpCardURL := appConfig.AuthServer.BaseURL + "/account/otp?flow=" + url.QueryEscape(flowID)
	enableResp := postCardForm(t, browser, otpCardURL, url.Values{
		"action":  {"enable"},
		"otpCode": {otptest.Code(t, secret, time.Now())},
	}, "")
	require.Equal(t, http.StatusSeeOther, enableResp.StatusCode)
	prgLoc := enableResp.Header.Get("Location")
	_ = enableResp.Body.Close()
	require.Equal(t, "/account/otp?flow="+url.QueryEscape(flowID), prgLoc)

	// 4. First PRG GET renders the 10 recovery codes and the Done form (verifies post-commit Level2Generation binding).
	doneAction := `action="/account/done?flow=` + url.QueryEscape(flowID) + `"`
	firstGet := loadPage(t, browser, absURL(prgLoc))
	require.Equal(t, http.StatusOK, firstGet.StatusCode)
	firstBytes, err := io.ReadAll(firstGet.Body)
	require.NoError(t, err)
	_ = firstGet.Body.Close()
	firstHTML := string(firstBytes)
	firstCodesMatch := accountNewRecoveryCodesPattern.FindStringSubmatch(firstHTML)
	require.Len(t, firstCodesMatch, 2, "expected recovery codes on first PRG GET")
	firstCodes := strings.TrimSpace(firstCodesMatch[1])
	require.Len(t, strings.Split(firstCodes, "\n"), 10)
	assert.Contains(t, firstHTML, doneAction)

	// 5. Reloading GET /account/otp?flow=... before clicking Done preserves the exact same 10 codes and Done button (#1288).
	reloadGet := loadPage(t, browser, absURL(prgLoc))
	require.Equal(t, http.StatusOK, reloadGet.StatusCode)
	reloadBytes, err := io.ReadAll(reloadGet.Body)
	require.NoError(t, err)
	_ = reloadGet.Body.Close()
	reloadHTML := string(reloadBytes)
	reloadCodesMatch := accountNewRecoveryCodesPattern.FindStringSubmatch(reloadHTML)
	require.Len(t, reloadCodesMatch, 2, "expected recovery codes to survive reload before clicking Done")
	assert.Equal(t, firstCodes, strings.TrimSpace(reloadCodesMatch[1]))
	assert.Contains(t, reloadHTML, doneAction)

	// 6. Clicking Done (same-origin POST /account/done?flow=...) returns status=done and state to the app.
	doneResp := postCardForm(t, browser, appConfig.AuthServer.BaseURL+"/account/done?flow="+url.QueryEscape(flowID), url.Values{}, "")
	require.Equal(t, http.StatusSeeOther, doneResp.StatusCode)
	finalLoc, err := url.Parse(doneResp.Header.Get("Location"))
	_ = doneResp.Body.Close()
	require.NoError(t, err)
	assert.Equal(t, "https", finalLoc.Scheme)
	assert.Equal(t, "portal.example", finalLoc.Host)
	assert.Equal(t, "/otp-return", finalLoc.Path)
	assert.Equal(t, "done", finalLoc.Query().Get("status"))
	assert.Equal(t, stateVal, finalLoc.Query().Get("state"))
	assert.Len(t, finalLoc.Query(), 2)

	// 7. Replaying the completed flow returns 400 (launch deleted and flash cleared).
	replayGet := loadPage(t, browser, absURL(prgLoc))
	assert.Equal(t, http.StatusBadRequest, replayGet.StatusCode)
	_ = replayGet.Body.Close()
}
