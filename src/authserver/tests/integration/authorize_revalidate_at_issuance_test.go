package integration

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The cases in this file are one window seen several ways. /auth/completed establishes that
// the session is valid, that the user holds the permissions behind the requested scopes, and
// (back at /auth/authorize) that the redirect URI is registered; the consent screen then holds
// the ceremony for as long as a person takes to read it; and /auth/issue re-establishes all
// three immediately before it mints anything (#241).
//
// Each one mutates exactly the thing its check is about while the ceremony is held, and asserts
// what the client did not get. Three mutate between the consent submission and /auth/issue, which
// is the window the gate at /auth/issue closes; three mutate before the submission instead, because
// session expiry (#945), a Cancel, and the consent record are all decided by HandleConsentPost and
// never reach another hop. TestSessionEndedOnConsentScreen_NoCodeIsIssued and
// TestSessionEndedBeforeIssue_AfterConsentNoCodeIsIssued in session_deletion_test.go are the
// siblings these are written to match: they delete the session row, and these are what a row that
// survives can still be wrong about.

// parkedCeremony is a ceremony stopped on its consent screen, with everything a case needs to
// mutate the world and then let it finish.
type parkedCeremony struct {
	httpClient  *http.Client
	client      *record.Client
	redirectURI *record.RedirectURI
	user        *record.User
	consentURL  string
	consentPage *http.Response
	state       string
}

// parkOnConsentScreen runs a full ceremony as far as the consent screen and stops there, which is
// where the window these cases are about opens.
//
// It is not navigateToConsentScreen: that helper requests "openid profile email" with no resource
// scope, so a case about a REVOKED PERMISSION would have nothing to revoke, and it derives its
// code challenge from no verifier, so a case that has to redeem the code cannot prove possession.
// Both are needed here, so the scope and the verifier are the caller's.
//
// The caller closes consentPage.
func parkOnConsentScreen(t *testing.T, requestScope string, clientSecret string,
	codeVerifier string, grantScopes []string) *parkedCeremony {

	t.Helper()
	return parkCeremonyOnConsentScreen(t, "code", requestScope, clientSecret, codeVerifier, grantScopes)
}

// parkCeremonyOnConsentScreen is parkOnConsentScreen for any response type. An implicit one gets a
// client the implicit grant is switched on for, and no code challenge, which only a code carries
// (#197).
func parkCeremonyOnConsentScreen(t *testing.T, responseType string, requestScope string, clientSecret string,
	codeVerifier string, grantScopes []string) *parkedCeremony {

	t.Helper()

	clientSecretEncrypted, err := dataCipher.Encrypt(clientSecret)
	require.NoError(t, err)

	client := &record.Client{
		ClientIdentifier:         "revalidate-client-" + fake.LetterN(8),
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		// The consent screen is what holds the ceremony still between /auth/completed and
		// /auth/issue, which is the whole window these cases are about.
		ConsentRequired:       true,
		DefaultACRLevel:       record.ACRLevel1,
		ClientSecretEncrypted: clientSecretEncrypted,
	}
	if responseType != "code" {
		implicitOn := true
		client.ImplicitGrantEnabled = &implicitOn
	}
	err = database.CreateClient(context.Background(), nil, client)
	require.NoError(t, err)

	redirectURI := &record.RedirectURI{ClientID: client.ID, URI: fake.URL()}
	err = database.CreateRedirectURI(context.Background(), nil, redirectURI)
	require.NoError(t, err)

	password := fake.Password(10)
	passwordHashed, err := passwordhash.Hash(password)
	require.NoError(t, err)

	user := &record.User{
		Subject:      fake.UUID(),
		Enabled:      true,
		Email:        fake.Email(),
		PasswordHash: passwordHashed,
	}
	err = database.CreateUser(context.Background(), nil, user)
	require.NoError(t, err)

	for _, scope := range grantScopes {
		parts := strings.Split(scope, ":")
		assert.Len(t, parts, 2, "a grantable scope is resource:permission")
		resource, grantErr := database.GetResourceByResourceIdentifier(context.Background(), nil, parts[0])
		require.NoError(t, grantErr)
		assert.NotNil(t, resource)
		permissions, grantErr := database.GetPermissionsByResourceID(context.Background(), nil, resource.ID)
		require.NoError(t, grantErr)
		granted := false
		for i := range permissions {
			if permissions[i].PermissionIdentifier == parts[1] {
				grantErr = database.CreateUserPermission(context.Background(), nil,
					&record.UserPermission{UserID: user.ID, PermissionID: permissions[i].ID})
				require.NoError(t, grantErr)
				granted = true
				break
			}
		}
		assert.True(t, granted, "permission %s must exist to be granted", scope)
	}

	// One HTTP client throughout, so the cookie is shared and this is one browser's ceremony
	// rather than two.
	httpClient := createHTTPClient(t)

	state := fake.LetterN(8)
	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(redirectURI.URI) +
		"&response_type=" + url.QueryEscape(responseType) +
		"&scope=" + url.QueryEscape(requestScope) +
		"&state=" + state +
		"&nonce=" + fake.LetterN(8)
	if responseType == "code" {
		destURL += "&code_challenge_method=S256" +
			"&code_challenge=" + oauth.GeneratePKCECodeChallenge(codeVerifier)
	}

	resp, err := httpClient.Get(destURL)
	require.NoError(t, err)

	redirectLocation := assertRedirect(t, resp, "/auth/level1")
	_ = resp.Body.Close()
	resp = loadPage(t, httpClient, redirectLocation)

	redirectLocation = assertRedirect(t, resp, "/auth/pwd")
	_ = resp.Body.Close()
	resp = loadPage(t, httpClient, redirectLocation)

	pwdPage := resp
	resp = authenticateWithPassword(t, httpClient, redirectLocation, pwdPage, user.Email, password)
	_ = pwdPage.Body.Close()

	redirectLocation = assertRedirect(t, resp, "/auth/level1completed")
	_ = resp.Body.Close()
	resp = loadPage(t, httpClient, redirectLocation)

	redirectLocation = assertRedirect(t, resp, "/auth/completed")
	_ = resp.Body.Close()
	resp = loadPage(t, httpClient, redirectLocation)

	// Consent, not /auth/issue: the ceremony now waits for a person, and everything these cases
	// do happens while it waits.
	consentURL := assertRedirect(t, resp, "/auth/consent")
	_ = resp.Body.Close()

	return &parkedCeremony{
		httpClient:  httpClient,
		client:      client,
		redirectURI: redirectURI,
		user:        user,
		consentURL:  consentURL,
		consentPage: loadPage(t, httpClient, consentURL),
		state:       state,
	}
}

// TestSessionExpiredOnConsentScreen_NoCodeIsIssued covers a session that timed out while the user
// waited on the consent screen (#945 decision 1).
//
// Unlike TestSessionEndedOnConsentScreen_NoCodeIsIssued, the row survives and still belongs to
// this ceremony's user; only the clock invalidates it. POST /auth/consent checks the session first
// (without max_age), stores no consent, and restarts directly at /auth/level1 (303) instead of
// advancing to /auth/issue.
func TestSessionExpiredOnConsentScreen_NoCodeIsIssued(t *testing.T) {
	parked := parkOnConsentScreen(t, "openid profile email", fake.LetterN(32), testCodeVerifier, nil)
	defer func() { _ = parked.consentPage.Body.Close() }()

	sessions, err := database.GetUserSessionsByUserID(context.Background(), nil, parked.user.ID)
	require.NoError(t, err)
	assert.Len(t, sessions, 1, "the ceremony should have created one session before consent")
	session := &sessions[0]

	consentBefore, err := database.GetConsentByUserIDAndClientID(context.Background(), nil, parked.user.ID, parked.client.ID)
	require.NoError(t, err)
	assert.Nil(t, consentBefore)

	// Backdated rather than deleted, which is the whole point of this case against its sibling:
	// the row is still there, it still belongs to this user, and the only thing wrong with it is
	// the clock. A year covers any idle timeout and any maximum lifetime an installation might
	// have configured.
	longAgo := time.Now().UTC().AddDate(-1, 0, 0)
	session.Started = longAgo
	session.LastAccessed = longAgo
	err = database.UpdateUserSession(context.Background(), nil, session)
	require.NoError(t, err)

	resp := postConsent(t, parked.httpClient, parked.consentURL, parked.consentPage, []int{0, 1, 2, 3, 4})
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	// POST /auth/consent checks the session first, stores no consent, and restarts directly at
	// /auth/level1 with 303 rather than advancing to /auth/issue (#945 decision 1).
	assert.Equal(t, http.StatusSeeOther, resp.StatusCode)
	redirectLocation := assertRedirect(t, resp, "/auth/level1")
	assert.NotContains(t, redirectLocation, "code=",
		"no authorization code may reach the client on a session that has timed out")
	assert.NotContains(t, redirectLocation, parked.redirectURI.URI,
		"the refusal is a restart, not a response to the client")

	// And the restart is a real one: the user is asked for a password again.
	resp = loadPage(t, parked.httpClient, redirectLocation)
	defer func() { _ = resp.Body.Close() }()
	assertRedirect(t, resp, "/auth/pwd")

	consentAfter, err := database.GetConsentByUserIDAndClientID(context.Background(), nil, parked.user.ID, parked.client.ID)
	require.NoError(t, err)
	assert.Nil(t, consentAfter,
		"no consent may be recorded once the session backing the ceremony has timed out")
}

// TestSessionExpiredBeforeIssue_AfterConsentNoCodeIsIssued keeps /auth/issue's own session expiry
// check under test after a consent form that went through (#241, #945 decision 4).
//
// Here the session is valid when consent is submitted, so POST /auth/consent legitimately records
// the consent and redirects to /auth/issue. The session then expires before /auth/issue is loaded,
// and /auth/issue's own idle/lifetime check restarts the ceremony at /auth/level1.
func TestSessionExpiredBeforeIssue_AfterConsentNoCodeIsIssued(t *testing.T) {
	parked := parkOnConsentScreen(t, "openid profile email", fake.LetterN(32), testCodeVerifier, nil)
	defer func() { _ = parked.consentPage.Body.Close() }()

	sessions, err := database.GetUserSessionsByUserID(context.Background(), nil, parked.user.ID)
	require.NoError(t, err)
	require.Len(t, sessions, 1, "the ceremony should have created one session before consent")
	session := &sessions[0]

	// Submit consent while the session is still valid: the form goes through to /auth/issue.
	resp := postConsent(t, parked.httpClient, parked.consentURL, parked.consentPage, []int{0, 1, 2, 3, 4})
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)
	issueURL := assertRedirect(t, resp, "/auth/issue")

	// Now expire the session between the consent POST and GET /auth/issue.
	longAgo := time.Now().UTC().AddDate(-1, 0, 0)
	session.Started = longAgo
	session.LastAccessed = longAgo
	err = database.UpdateUserSession(context.Background(), nil, session)
	require.NoError(t, err)

	resp = loadPage(t, parked.httpClient, issueURL)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	assert.Equal(t, http.StatusFound, resp.StatusCode)
	redirectLocation := assertRedirect(t, resp, "/auth/level1")
	assert.NotContains(t, redirectLocation, "code=",
		"no authorization code may reach the client on a session that has timed out")
	assert.NotContains(t, redirectLocation, parked.redirectURI.URI,
		"the refusal is a restart, not a response to the client")

	resp = loadPage(t, parked.httpClient, redirectLocation)
	defer func() { _ = resp.Body.Close() }()
	assertRedirect(t, resp, "/auth/pwd")
}

// TestPermissionRevokedOnConsentScreen_TokenLosesTheScope is the second fact.
//
// The revocation happens AFTER the consent POST and before /auth/issue is loaded, and that is
// deliberate rather than incidental: a revocation before the POST is caught by the filter on the
// consent submission, so putting it there would leave this check a no-op and the case would pass
// with the gate at /auth/issue removed.
func TestPermissionRevokedOnConsentScreen_TokenLosesTheScope(t *testing.T) {
	resource := createResource(t)
	readPermission := createPermission(t, resource.ID)
	writePermission := createPermission(t, resource.ID)

	readScope := resource.ResourceIdentifier + ":" + readPermission.PermissionIdentifier
	writeScope := resource.ResourceIdentifier + ":" + writePermission.PermissionIdentifier

	clientSecret := fake.LetterN(32)
	parked := parkOnConsentScreen(t, "openid profile "+readScope+" "+writeScope,
		clientSecret, testCodeVerifier, []string{readScope, writeScope})
	defer func() { _ = parked.consentPage.Body.Close() }()

	resp := postConsent(t, parked.httpClient, parked.consentURL, parked.consentPage, []int{0, 1, 2, 3, 4})
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation := assertRedirect(t, resp, "/auth/issue")

	// The window: the consent is recorded, the ceremony is one hop from a code, and the
	// administrator takes the write permission away.
	permissions, err := database.GetUserPermissionsByUserID(context.Background(), nil, parked.user.ID)
	require.NoError(t, err)
	revoked := false
	for _, permission := range permissions {
		if permission.PermissionID == writePermission.ID {
			err = database.DeleteUserPermission(context.Background(), nil, permission.ID)
			require.NoError(t, err)
			revoked = true
		}
	}
	assert.True(t, revoked, "the write permission must have been granted before it can be revoked")

	resp = loadPage(t, parked.httpClient, redirectLocation)
	defer func() { _ = resp.Body.Close() }()

	// A narrowed grant is issued rather than refused, which is RFC 6749 section 3.3 and what
	// /auth/completed's own filter does with the same removal seconds earlier.
	codeVal, stateVal := getCodeAndStateFromURL(t, resp)
	assert.Equal(t, parked.state, stateVal)

	data := postToTokenEndpoint(t, parked.httpClient, appConfig.AuthServer.BaseURL+"/auth/token/",
		url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {codeVal},
			"redirect_uri":  {parked.redirectURI.URI},
			"code_verifier": {testCodeVerifier},
			"client_id":     {parked.client.ClientIdentifier},
			"client_secret": {clientSecret},
		})

	assert.NotNil(t, data["access_token"], "the narrowed grant is still a grant: %v", data)
	grantedScope, _ := data["scope"].(string)
	assert.Contains(t, grantedScope, readScope,
		"the permission the user still holds must survive the re-filter")
	assert.NotContains(t, grantedScope, writeScope,
		"a permission revoked while the consent screen was open must not reach the client")

	// The consent RECORD still names it, and that is not a defect. The user held the permission
	// when they ticked the box, so the record is a true account of what they agreed to; it grants
	// nothing on its own, because every reader pairs it with a live permission check. The filter
	// on the consent submission has a different window, which its own case covers.
	consent, err := database.GetConsentByUserIDAndClientID(context.Background(), nil, parked.user.ID, parked.client.ID)
	require.NoError(t, err)
	assert.NotNil(t, consent)
	assert.Contains(t, consent.Scope, writeScope,
		"a consent given while the user held the permission is recorded as given")
}

// TestRedirectURIDeletedOnConsentScreen_NothingIsDelivered is the third fact, and the one whose
// refusal reaches the client with nothing at all.
//
// The destination is exactly what this server may no longer navigate a browser to, so an error
// redirect would be as wrong as a code (RFC 9700 section 4.11.2). The refusal is therefore
// rendered locally, on the page the error emitter already withholds a redirect through.
func TestRedirectURIDeletedOnConsentScreen_NothingIsDelivered(t *testing.T) {
	parked := parkOnConsentScreen(t, "openid profile email", fake.LetterN(32), testCodeVerifier, nil)
	defer func() { _ = parked.consentPage.Body.Close() }()

	resp := postConsent(t, parked.httpClient, parked.consentURL, parked.consentPage, []int{0, 1, 2, 3, 4})
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation := assertRedirect(t, resp, "/auth/issue")

	// The window: the administrator removes the callback while the ceremony is one hop from a
	// code. Nothing else about the client changes, so it is still enabled, still administrator
	// registered, and its stored redirect URI is still an absolute URI naming a host, which is
	// what makes the registration check the only thing that can refuse this.
	err := database.DeleteRedirectURI(context.Background(), nil, parked.redirectURI.ID)
	require.NoError(t, err)

	resp = loadPage(t, parked.httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	assert.Equal(t, http.StatusOK, resp.StatusCode,
		"the refusal is rendered, not redirected")
	assert.Empty(t, resp.Header.Get("Location"),
		"a withheld redirect must never become a Location")

	document := parseHTMLResponse(t, resp)
	page := document.Text()
	assert.Contains(t, page, "You have not been sent anywhere")

	deletedHost, err := url.Parse(parked.redirectURI.URI)
	require.NoError(t, err)
	assert.Contains(t, page, deletedHost.Host,
		"the page names the destination the request was stopped from reaching")

	// The refusal also has to leave the browser with no ceremony to replay, and only a second
	// request can see that. Clearing the auth context persists through a Set-Cookie, so it
	// reaches this jar only if the handler cleared before committing the response; clearing
	// afterwards would render the page again here, from a context still reading
	// ready_to_issue_code. With the context gone the handler has nothing to resume and sends the
	// browser to the account profile instead.
	resp = loadPage(t, parked.httpClient, redirectLocation)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusFound, resp.StatusCode)
	replayLocation := resp.Header.Get("Location")
	assert.Contains(t, replayLocation, "/account/profile",
		"the refusal must clear the auth context in the browser, so a replayed /auth/issue has no ceremony left")
	assert.NotContains(t, replayLocation, parked.redirectURI.URI,
		"a cleared ceremony must not reach the deregistered callback on a replay either")
}

// TestRedirectURIDeletedOnConsentScreen_CancelIsNotDeliveredEither is the same deletion answered by
// a different door, and it is the one #241 decision 11 was raised about.
//
// The case above lets the ceremony reach /auth/issue, where the gate refuses. This one never gets
// there: the user clicks Cancel, and HandleConsentPost answers access_denied through
// redirToClientWithError, the emitter six ceremony refusals share. Its gates weighed where the
// redirect URI came from and whether the string names a host, both of which this client still
// passes, so before the registration gate it answered
// 302 Location: <deleted callback>?error=access_denied and navigated the browser to a host the
// operator had just disowned. That is RFC 9700 section 4.11.2's harm, and an error response
// carries it as surely as a code does.
//
// The two cases together are the property: whatever a ceremony in progress has to say to a client,
// it says nothing at all to a callback the client no longer has.
func TestRedirectURIDeletedOnConsentScreen_CancelIsNotDeliveredEither(t *testing.T) {
	parked := parkOnConsentScreen(t, "openid profile email", fake.LetterN(32), testCodeVerifier, nil)
	defer func() { _ = parked.consentPage.Body.Close() }()

	// The window opens before the submission here rather than after it, because this refusal is
	// answered by the consent handler itself and never reaches another hop.
	err := database.DeleteRedirectURI(context.Background(), nil, parked.redirectURI.ID)
	require.NoError(t, err)

	// No consent indices is a Cancel, per postConsent.
	resp := postConsent(t, parked.httpClient, parked.consentURL, parked.consentPage, []int{})
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusOK, resp.StatusCode,
		"the refusal is rendered, not redirected")
	assert.Empty(t, resp.Header.Get("Location"),
		"a withheld redirect must never become a Location")

	document := parseHTMLResponse(t, resp)
	page := document.Text()
	assert.Contains(t, page, "You have not been sent anywhere")
	assert.NotContains(t, page, "error=access_denied",
		"the refusal must not carry the error response it replaced")

	deletedHost, err := url.Parse(parked.redirectURI.URI)
	require.NoError(t, err)
	assert.Contains(t, page, deletedHost.Host,
		"the page names the destination the request was stopped from reaching")
}

// TestPermissionRevokedBeforeConsentSubmission_ConsentRecordNeverHasIt is the other side of the
// window TestPermissionRevokedOnConsentScreen_TokenLosesTheScope covers, and the two are
// deliberately not the same test twice.
//
// There the revocation lands AFTER the consent POST, so the user still held the permission when
// they ticked the box and the consent record is a true account of what they agreed to. Here it
// lands BEFORE, while the browser is parked on a screen that was rendered from the permissions
// they had a moment ago. The tick is still submitted, because the checkbox is on a page the
// revocation cannot reach, and the filter on the submission is the only thing between it and a
// stored grant.
//
// The record grants nothing on its own, since every reader pairs it with a live permission check.
// What it does is suppress the consent screen on later ceremonies, so a row naming a permission
// the user did not hold would let a permission granted back months later ride in on a tick made
// when it was gone (#241 decision 3).
func TestPermissionRevokedBeforeConsentSubmission_ConsentRecordNeverHasIt(t *testing.T) {
	resource := createResource(t)
	readPermission := createPermission(t, resource.ID)
	writePermission := createPermission(t, resource.ID)

	readScope := resource.ResourceIdentifier + ":" + readPermission.PermissionIdentifier
	writeScope := resource.ResourceIdentifier + ":" + writePermission.PermissionIdentifier

	clientSecret := fake.LetterN(32)
	parked := parkOnConsentScreen(t, "openid profile "+readScope+" "+writeScope,
		clientSecret, testCodeVerifier, []string{readScope, writeScope})
	defer func() { _ = parked.consentPage.Body.Close() }()

	// The window: the consent screen is rendered and on it, with both boxes offered, and the
	// administrator takes the write permission away before the user clicks Submit.
	permissions, err := database.GetUserPermissionsByUserID(context.Background(), nil, parked.user.ID)
	require.NoError(t, err)
	revoked := false
	for _, permission := range permissions {
		if permission.PermissionID == writePermission.ID {
			err = database.DeleteUserPermission(context.Background(), nil, permission.ID)
			require.NoError(t, err)
			revoked = true
		}
	}
	assert.True(t, revoked, "the write permission must have been granted before it can be revoked")

	// Every box, the revoked one included: the page was built before the revocation and the
	// browser has no way to know.
	resp := postConsent(t, parked.httpClient, parked.consentURL, parked.consentPage, []int{0, 1, 2, 3})
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation := assertRedirect(t, resp, "/auth/issue")
	resp = loadPage(t, parked.httpClient, redirectLocation)
	defer func() { _ = resp.Body.Close() }()

	codeVal, stateVal := getCodeAndStateFromURL(t, resp)
	assert.Equal(t, parked.state, stateVal)

	data := postToTokenEndpoint(t, parked.httpClient, appConfig.AuthServer.BaseURL+"/auth/token/",
		url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {codeVal},
			"redirect_uri":  {parked.redirectURI.URI},
			"code_verifier": {testCodeVerifier},
			"client_id":     {parked.client.ClientIdentifier},
			"client_secret": {clientSecret},
		})

	assert.NotNil(t, data["access_token"], "the narrowed grant is still a grant: %v", data)
	grantedScope, _ := data["scope"].(string)
	assert.Contains(t, grantedScope, readScope,
		"the permission the user still holds must survive the filter")
	assert.NotContains(t, grantedScope, writeScope,
		"a permission revoked before the consent submission must not reach the client")

	// The half this case exists for, and the half its sibling asserts the opposite of.
	consent, err := database.GetConsentByUserIDAndClientID(context.Background(), nil, parked.user.ID, parked.client.ID)
	require.NoError(t, err)
	assert.NotNil(t, consent)
	assert.Contains(t, consent.Scope, readScope)
	assert.NotContains(t, consent.Scope, writeScope,
		"a tick on a permission the user had already lost must not be recorded as a consent")
}
