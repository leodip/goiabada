package integration

import (
	"context"
	"database/sql"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/otp/otptest"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSessionDeletedDuringAuthFlow_LoginSucceeds tests that when a user's database session
// is deleted while they are in the middle of an auth flow (e.g., on the password page),
// submitting credentials still succeeds because the AuthContext is preserved in the
// session cookie.
//
// This is a regression test for GitHub issue #46:
// "Login fails silently when database session is deleted during auth flow"
//
// The bug scenario:
// 1. User has a session cookie with sessionkeys.SessionIdentifier pointing to a DB session
// 2. That DB session gets deleted (expired, deployment, manual cleanup)
// 3. User starts a new auth flow - browser still has the old session cookie
// 4. Middleware clears session identifier but previously also cleared AuthContext (bug)
// 5. User submits credentials on /auth/pwd
// 6. Before fix: Login failed silently (AuthContext was cleared)
// 7. After fix: Login succeeds (AuthContext preserved)
func TestSessionDeletedDuringAuthFlow_LoginSucceeds(t *testing.T) {
	// Step 1: Create a client and user for testing
	client := &record.Client{
		ClientIdentifier:         "test-client-" + fake.LetterN(8),
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		ConsentRequired:          false,
		DefaultACRLevel:          record.ACRLevel1,
	}
	err := database.CreateClient(context.Background(), nil, client)
	require.NoError(t, err)

	redirectURI := &record.RedirectURI{
		ClientID: client.ID,
		URI:      fake.URL(),
	}
	err = database.CreateRedirectURI(context.Background(), nil, redirectURI)
	require.NoError(t, err)

	password := fake.Password(8)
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

	// Step 2: Complete a full login to create a session in the database
	httpClient := createHTTPClient(t)

	requestCodeChallenge := randomCodeChallenge()
	requestState := fake.LetterN(8)
	requestNonce := fake.LetterN(8)
	requestScope := "openid profile email"

	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(redirectURI.URI) +
		"&response_type=code" +
		"&code_challenge_method=S256" +
		"&code_challenge=" + requestCodeChallenge +
		"&scope=" + url.QueryEscape(requestScope) +
		"&state=" + requestState +
		"&nonce=" + requestNonce

	resp, err := httpClient.Get(destURL)
	require.NoError(t, err)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation := assertRedirect(t, resp, "/auth/level1")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/pwd")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	resp = authenticateWithPassword(t, httpClient, redirectLocation, resp, user.Email, password)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/level1completed")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/completed")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/issue")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func() { _ = resp.Body.Close() }()

	// Verify login succeeded
	_, stateVal := getCodeAndStateFromURL(t, resp)
	assert.Equal(t, requestState, stateVal)

	// Step 3: Verify a session was created in the database
	userSessions, err := database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	assert.Len(t, userSessions, 1, "Should have exactly one session after login")

	userSession := userSessions[0]

	// Step 4: Delete the session from the database (simulating expiry/deployment)
	err = database.DeleteUserSession(context.Background(), nil, userSession.ID)
	require.NoError(t, err)

	// Verify session is deleted
	deletedSession, err := database.GetUserSessionBySessionIdentifier(context.Background(), nil, userSession.SessionIdentifier)
	require.NoError(t, err)
	assert.Nil(t, deletedSession, "Session should be deleted from database")

	// Step 5: Start a NEW auth flow with the same httpClient (which still has the old session cookie)
	// This simulates the user clicking "Login" again after their DB session was deleted
	requestCodeChallenge2 := randomCodeChallenge()
	requestState2 := fake.LetterN(8)
	requestNonce2 := fake.LetterN(8)

	destURL2 := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(redirectURI.URI) +
		"&response_type=code" +
		"&code_challenge_method=S256" +
		"&code_challenge=" + requestCodeChallenge2 +
		"&scope=" + url.QueryEscape(requestScope) +
		"&state=" + requestState2 +
		"&nonce=" + requestNonce2

	resp2, err := httpClient.Get(destURL2)
	require.NoError(t, err)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp2)

	// Should redirect to /auth/level1 (starting the auth flow)
	redirectLocation2 := assertRedirect(t, resp2, "/auth/level1")
	resp2 = loadPage(t, httpClient, redirectLocation2)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp2)

	// Should redirect to /auth/pwd (password page)
	redirectLocation2 = assertRedirect(t, resp2, "/auth/pwd")
	resp2 = loadPage(t, httpClient, redirectLocation2)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp2)

	// Step 6: Submit credentials

	resp2 = authenticateWithPassword(t, httpClient, redirectLocation2, resp2, user.Email, password)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp2)

	// Step 7: CRITICAL TEST - After the fix, login should succeed
	// Before the fix, this would redirect back to /auth/pwd (silent failure)
	// After the fix, this should redirect to /auth/level1completed
	redirectLocation2 = assertRedirect(t, resp2, "/auth/level1completed")
	resp2 = loadPage(t, httpClient, redirectLocation2)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp2)

	// Continue the flow to verify it completes successfully
	redirectLocation2 = assertRedirect(t, resp2, "/auth/completed")
	resp2 = loadPage(t, httpClient, redirectLocation2)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp2)

	redirectLocation2 = assertRedirect(t, resp2, "/auth/issue")
	resp2 = loadPage(t, httpClient, redirectLocation2)
	defer func() { _ = resp2.Body.Close() }()

	// Step 8: Verify the second login also succeeded and we got a code
	codeVal2, stateVal2 := getCodeAndStateFromURL(t, resp2)
	assert.Equal(t, requestState2, stateVal2)
	assert.NotEmpty(t, codeVal2)

	// Verify a new session was created
	userSessions2, err := database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	assert.Len(t, userSessions2, 1, "Should have a new session after second login")
}

// TestSessionEndedOnConsentScreen_NoCodeIsIssued covers a session ended while the user waits on
// the consent screen (#945 decision 1).
//
// Here the session is alive all the way through /auth/completed, which creates it, so that gate
// passes legitimately. The user is then parked on the consent screen, where the window widens from
// milliseconds to however long a person takes to click, and the session is ended while they sit
// there. POST /auth/consent checks first whether the sign-in's session still stands (without
// max_age), sees the session is gone, stores no consent, and restarts the sign-in directly at
// /auth/level1 (303) instead of advancing to /auth/issue.
func TestSessionEndedOnConsentScreen_NoCodeIsIssued(t *testing.T) {
	client := &record.Client{
		ClientIdentifier:         "test-client-" + fake.LetterN(8),
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		// The consent screen is what holds the ceremony still between /auth/completed and
		// /auth/issue, which is the whole window this case is about.
		ConsentRequired: true,
		DefaultACRLevel: record.ACRLevel1,
	}
	err := database.CreateClient(context.Background(), nil, client)
	require.NoError(t, err)

	redirectURI := &record.RedirectURI{
		ClientID: client.ID,
		URI:      fake.URL(),
	}
	err = database.CreateRedirectURI(context.Background(), nil, redirectURI)
	require.NoError(t, err)

	password := fake.Password(8)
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

	// One HTTP client throughout, so the cookie is shared and this is one browser's ceremony
	// rather than two.
	httpClient := createHTTPClient(t)

	requestState := fake.LetterN(8)
	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(redirectURI.URI) +
		"&response_type=code" +
		"&code_challenge_method=S256" +
		"&code_challenge=" + randomCodeChallenge() +
		"&scope=" + url.QueryEscape("openid profile email") +
		"&state=" + requestState +
		"&nonce=" + fake.LetterN(8)

	resp, err := httpClient.Get(destURL)
	require.NoError(t, err)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation := assertRedirect(t, resp, "/auth/level1")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/pwd")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	resp = authenticateWithPassword(t, httpClient, redirectLocation, resp, user.Email, password)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/level1completed")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/completed")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	// Consent, not /auth/issue: the ceremony now waits for a person.
	consentURL := assertRedirect(t, resp, "/auth/consent")
	consentPage := loadPage(t, httpClient, consentURL)
	defer func() { _ = consentPage.Body.Close() }()

	// The session exists at this point, created by /auth/completed while it was legitimately
	// reached, and no consent has been stored yet.
	userSessions, err := database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	assert.Len(t, userSessions, 1, "the ceremony should have created one session before consent")
	consentBefore, err := database.GetConsentByUserIDAndClientID(context.Background(), nil, user.ID, client.ID)
	require.NoError(t, err)
	assert.Nil(t, consentBefore)

	// Deleting the row directly, as this file's other tests do: that the two DELETE endpoints
	// also revoke the session's grants is covered by api_users_sessions_test.go and
	// api_account_sessions_test.go, and what this case needs is the session gone.
	err = database.DeleteUserSession(context.Background(), nil, userSessions[0].ID)
	require.NoError(t, err)

	// Through the shared helper rather than a hand-built body, so the ceremony id comes off the
	// consent page this ceremony rendered. Deleting the session row does not disturb it: the
	// binding is carried by the auth context, not by the session (#79).
	resp = postConsent(t, httpClient, consentURL, consentPage, []int{0, 1, 2})
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	// POST /auth/consent checks the session first, stores no consent, and restarts directly at
	// /auth/level1 with 303 rather than advancing to /auth/issue (#945 decision 1).
	assert.Equal(t, http.StatusSeeOther, resp.StatusCode)
	redirectLocation = assertRedirect(t, resp, "/auth/level1")
	assert.NotContains(t, redirectLocation, "code=",
		"no authorization code may reach the client once the session backing the ceremony is gone")

	resp = loadPage(t, httpClient, redirectLocation)
	defer func() { _ = resp.Body.Close() }()

	// And the restart is a real one: the user is asked for a password again.
	assertRedirect(t, resp, "/auth/pwd")

	userSessionsAfter, err := database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	assert.Empty(t, userSessionsAfter,
		"the ended session must not be recreated by a ceremony waiting on the consent screen")

	consentAfter, err := database.GetConsentByUserIDAndClientID(context.Background(), nil, user.ID, client.ID)
	require.NoError(t, err)
	assert.Nil(t, consentAfter,
		"no consent may be recorded once the session backing the ceremony is gone")
}

// TestSessionEndedOrExpiredOnConsentScreen_LeavesEarlierConsentUntouched pairs with the empty-state
// tests above: when the user already has a stored consent with a different scope and earlier grant
// time, ending or expiring the session before POST /auth/consent restarts with 303 and leaves the
// earlier consent row untouched rather than replacing or deleting it (#945 decision 1).
func TestSessionEndedOrExpiredOnConsentScreen_LeavesEarlierConsentUntouched(t *testing.T) {
	for _, tc := range []struct {
		name         string
		breakSession func(t *testing.T, session *record.UserSession)
	}{
		{
			name: "session ended",
			breakSession: func(t *testing.T, session *record.UserSession) {
				require.NoError(t, database.DeleteUserSession(context.Background(), nil, session.ID))
			},
		},
		{
			name: "session expired",
			breakSession: func(t *testing.T, session *record.UserSession) {
				longAgo := time.Now().UTC().AddDate(-1, 0, 0)
				session.Started = longAgo
				session.LastAccessed = longAgo
				require.NoError(t, database.UpdateUserSession(context.Background(), nil, session))
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parked := parkOnConsentScreen(t, "openid profile email", fake.LetterN(32), testCodeVerifier, nil)
			defer func() { _ = parked.consentPage.Body.Close() }()

			// Seed an earlier consent with a distinguishable narrower scope and earlier grant time,
			// so a rewrite with the submitted selection or a deletion would be caught.
			earlierGrantTime := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Second)
			require.NoError(t, database.CreateUserConsent(context.Background(), nil, &record.UserConsent{
				ClientID:  parked.client.ID,
				UserID:    parked.user.ID,
				Scope:     "email",
				GrantedAt: sql.NullTime{Time: earlierGrantTime, Valid: true},
			}))

			beforeConsent, err := database.GetConsentByUserIDAndClientID(context.Background(), nil, parked.user.ID, parked.client.ID)
			require.NoError(t, err)
			require.NotNil(t, beforeConsent)
			require.Equal(t, "email", beforeConsent.Scope)
			require.True(t, beforeConsent.GrantedAt.Valid)

			userSessions, err := database.GetUserSessionsByUserID(context.Background(), nil, parked.user.ID)
			require.NoError(t, err)
			require.Len(t, userSessions, 1, "the ceremony should have created one session before consent")
			tc.breakSession(t, &userSessions[0])

			resp := postConsent(t, parked.httpClient, parked.consentURL, parked.consentPage, []int{0, 1, 2, 3, 4})
			defer func(r *http.Response) { _ = r.Body.Close() }(resp)

			assert.Equal(t, http.StatusSeeOther, resp.StatusCode)
			redirectLocation := assertRedirect(t, resp, "/auth/level1")
			assert.NotContains(t, redirectLocation, "code=",
				"no authorization code may reach the client when the session no longer stands")

			resp = loadPage(t, parked.httpClient, redirectLocation)
			defer func() { _ = resp.Body.Close() }()
			assertRedirect(t, resp, "/auth/pwd")

			afterConsent, err := database.GetConsentByUserIDAndClientID(context.Background(), nil, parked.user.ID, parked.client.ID)
			require.NoError(t, err)
			require.NotNil(t, afterConsent, "the earlier consent row must stay stored")
			assert.Equal(t, beforeConsent.ID, afterConsent.ID, "the earlier consent row must not be replaced")
			assert.Equal(t, beforeConsent.Scope, afterConsent.Scope, "the earlier scope must not be overwritten")
			require.True(t, afterConsent.GrantedAt.Valid)
			assert.Truef(t, beforeConsent.GrantedAt.Time.Equal(afterConsent.GrantedAt.Time),
				"the earlier grant time must stay %v, got %v", beforeConsent.GrantedAt.Time, afterConsent.GrantedAt.Time)
		})
	}
}

// TestSessionEndedBeforeIssue_AfterConsentNoCodeIsIssued keeps /auth/issue's own session check
// under test after a consent form that went through (#129 gap 3, #945 decision 4).
//
// Here the session is still alive when the user submits consent, so POST /auth/consent legitimately
// records the consent and redirects to /auth/issue. The session is then ended before /auth/issue is
// loaded, so /auth/issue's own check is the only hop that stops a code bound to a gone session.
func TestSessionEndedBeforeIssue_AfterConsentNoCodeIsIssued(t *testing.T) {
	client := &record.Client{
		ClientIdentifier:         "test-client-" + fake.LetterN(8),
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		ConsentRequired:          true,
		DefaultACRLevel:          record.ACRLevel1,
	}
	err := database.CreateClient(context.Background(), nil, client)
	require.NoError(t, err)

	redirectURI := &record.RedirectURI{
		ClientID: client.ID,
		URI:      fake.URL(),
	}
	err = database.CreateRedirectURI(context.Background(), nil, redirectURI)
	require.NoError(t, err)

	password := fake.Password(8)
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

	httpClient := createHTTPClient(t)

	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(redirectURI.URI) +
		"&response_type=code" +
		"&code_challenge_method=S256" +
		"&code_challenge=" + randomCodeChallenge() +
		"&scope=" + url.QueryEscape("openid profile email") +
		"&state=" + fake.LetterN(8) +
		"&nonce=" + fake.LetterN(8)

	resp, err := httpClient.Get(destURL)
	require.NoError(t, err)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation := assertRedirect(t, resp, "/auth/level1")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/pwd")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	resp = authenticateWithPassword(t, httpClient, redirectLocation, resp, user.Email, password)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/level1completed")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/completed")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	consentURL := assertRedirect(t, resp, "/auth/consent")
	consentPage := loadPage(t, httpClient, consentURL)
	defer func() { _ = consentPage.Body.Close() }()

	userSessions, err := database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	require.Len(t, userSessions, 1, "the ceremony should have created one session before consent")

	// Submit consent while the session is still alive: the form goes through to /auth/issue.
	resp = postConsent(t, httpClient, consentURL, consentPage, []int{0, 1, 2})
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)
	issueURL := assertRedirect(t, resp, "/auth/issue")

	// Now end the session between the consent POST and GET /auth/issue.
	err = database.DeleteUserSession(context.Background(), nil, userSessions[0].ID)
	require.NoError(t, err)

	resp = loadPage(t, httpClient, issueURL)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	assert.Equal(t, http.StatusFound, resp.StatusCode)
	redirectLocation = assertRedirect(t, resp, "/auth/level1")
	assert.NotContains(t, redirectLocation, "code=",
		"no authorization code may reach the client once the session backing the ceremony is gone")

	resp = loadPage(t, httpClient, redirectLocation)
	defer func() { _ = resp.Body.Close() }()
	assertRedirect(t, resp, "/auth/pwd")

	userSessionsAfter, err := database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	assert.Empty(t, userSessionsAfter,
		"the ended session must not be recreated when /auth/issue restarts the ceremony")
}

// TestSessionEndedDuringStepUp_OTPAloneDoesNotRecreateTheSession is the pair of the test
// above, and the case that decided #129 decision 15 and #945 decision 1.
//
// The ceremony here never enters a password. It reuses an existing level 1 session, is sent
// to /auth/otp because the client asks for level2_mandatory, and the session is ended while
// it sits on the OTP form. Under #945 decision 1, POST /auth/otp checks first whether the
// sign-in's level 1 proof still stands, sees the session is gone, leaves the submitted code
// unused, and restarts the sign-in directly at /auth/level1 (303) instead of accepting the
// code and waiting for /auth/completed to stop it.
//
// This is the same shape as TestSessionDeletedDuringAuthFlow_LoginSucceeds above, varying
// exactly one thing: whether a password was entered in this ceremony.
func TestSessionEndedDuringStepUp_OTPAloneDoesNotRecreateTheSession(t *testing.T) {
	httpClient, client, redirectURI, user := createSessionWithACRLevel1(t)

	// Give the user OTP, so /auth/level2 sends the step-up to the OTP form rather than
	// to enrollment. Either arrives at the same gate; this is the shorter route.
	otpSecret := newOTPSecretForTest(t, user.Email)
	user.OTPEnabled = true
	user.OTPSecretEncrypted = encryptOTPSecretForTest(t, otpSecret)
	err := database.UpdateUser(context.Background(), nil, user)
	if err != nil {
		t.Fatal(err)
	}

	userSessions, err := database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	assert.Len(t, userSessions, 1, "the level 1 login should have left one session")
	userSession := userSessions[0]

	// A second authorization request on the same browser, asking for level 2. The session
	// is reused, so this ceremony never reaches the password handler.
	requestCodeChallenge := randomCodeChallenge()
	requestState := fake.LetterN(8)
	requestNonce := fake.LetterN(8)
	requestScope := "openid profile email"

	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(redirectURI.URI) +
		"&response_type=code" +
		"&code_challenge_method=S256" +
		"&code_challenge=" + requestCodeChallenge +
		"&scope=" + url.QueryEscape(requestScope) +
		"&state=" + requestState +
		"&nonce=" + requestNonce +
		"&acr_values=" + record.ACRLevel2Mandatory.String()

	resp, err := httpClient.Get(destURL)
	require.NoError(t, err)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	// Straight to level1completed: the session covers level 1, no password is asked for.
	redirectLocation := assertRedirect(t, resp, "/auth/level1completed")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/level2")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/otp")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	// The session is ended while the ceremony waits on the OTP form. Deleting the row is
	// what the gate keys on, and it is how this file's other test ends a session too; that
	// the two DELETE endpoints revoke the session's grants as well is covered by
	// api_users_sessions_test.go and api_account_sessions_test.go.
	err = database.DeleteUserSession(context.Background(), nil, userSession.ID)
	require.NoError(t, err)

	otpCode := otptest.Code(t, otpSecret, time.Now())
	resp = authenticateWithOTP(t, httpClient, redirectLocation, resp, otpCode)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	// POST /auth/otp checks the session first, leaves the code unused, and restarts directly
	// at /auth/level1 with 303 rather than advancing to /auth/completed (#945 decision 1).
	assert.Equal(t, http.StatusSeeOther, resp.StatusCode)
	redirectLocation = assertRedirect(t, resp, "/auth/level1")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func() { _ = resp.Body.Close() }()

	// And the restart is a real one: the user is asked for a password.
	assertRedirect(t, resp, "/auth/pwd")

	userSessionsAfter, err := database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	assert.Empty(t, userSessionsAfter,
		"the ended session must not be recreated by a ceremony that only verified OTP")
}

// TestSessionEndedBeforeIssue_PromptNoneGetsLoginRequired is the fourth of this file's
// ceremonies, and the case that decided #129 decision 16.
//
// It is the same /auth/issue window as TestSessionEndedBeforeIssue_AfterConsentNoCodeIsIssued,
// entered by the other door. authflow.SilentAuthentication runs its silent checks, bumps the
// session and redirects to /auth/issue; the session is ended in that one hop; and the liveness
// check at /auth/issue finds the identifier gone exactly as it does after a consent form that went
// through.
//
// What differs is the outcome, and that is the point of the pairing. The consent-screen
// ceremony is restarted at level 1 and arrives at a password form. This one must never see a
// page at all: prompt=none forbids UI, and nothing between /auth/issue and /auth/pwd reads
// the prompt, so a restart would hand a silent-renewal iframe a login screen and no error,
// which it cannot tell from a hang. It gets login_required instead, which is what
// authflow.SilentAuthentication itself returns when its own session lookup finds no row.
func TestSessionEndedBeforeIssue_PromptNoneGetsLoginRequired(t *testing.T) {
	httpClient, client, redirectURI, user := createSessionWithACRLevel1(t)

	userSessions, err := database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	assert.Len(t, userSessions, 1, "the level 1 login should have left one session")
	userSession := userSessions[0]

	// A second authorization on the same browser, silent this time. The client does not
	// require consent, so with a live session behind it this goes straight to /auth/issue.
	requestState := fake.LetterN(8)
	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(redirectURI.URI) +
		"&response_type=code" +
		"&code_challenge_method=S256" +
		"&code_challenge=" + randomCodeChallenge() +
		"&scope=" + url.QueryEscape("openid profile email") +
		"&state=" + requestState +
		"&nonce=" + fake.LetterN(8) +
		"&prompt=none"

	resp, err := httpClient.Get(destURL)
	require.NoError(t, err)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	// authflow.SilentAuthentication accepted the session and handed off. Asserting that rather than an
	// error here is deliberate: it is what puts the whole window in the next hop.
	redirectLocation := assertRedirect(t, resp, "/auth/issue")

	// The session is ended between the 302 and the browser following it. This is the narrowest
	// window in gap 3 and the only one prompt=none can sit in, since it never waits for a
	// person.
	err = database.DeleteUserSession(context.Background(), nil, userSession.ID)
	require.NoError(t, err)

	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	// Back to the client with an error, rather than on to a password form.
	assert.Equal(t, http.StatusFound, resp.StatusCode)
	location := resp.Header.Get("Location")
	assert.Contains(t, location, redirectURI.URI,
		"a silent ceremony must be answered at the client's redirect URI, not with a page")
	assert.NotContains(t, location, "/auth/level1",
		"prompt=none must not be restarted into the interactive flow")

	errorCode, _, state := getErrorFromURL(t, resp)
	assert.Equal(t, "login_required", errorCode)
	assert.Equal(t, requestState, state, "the client's state must survive the error response")

	parsedLocation, err := url.Parse(location)
	require.NoError(t, err)
	assert.Empty(t, parsedLocation.Query().Get("code"),
		"no authorization code may reach the client once the session backing the ceremony is gone")

	userSessionsAfter, err := database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	assert.Empty(t, userSessionsAfter,
		"a refused silent ceremony must not recreate the ended session")

	// The refusal also has to leave the browser with no ceremony to replay, and only a
	// second request can see that. Clearing the auth context persists through a Set-Cookie,
	// so it reaches this jar only if the handler cleared before committing the redirect;
	// clearing afterwards would answer login_required again here, from a context still
	// reading ready_to_issue_code. With the context gone the handler has nothing to resume
	// and sends the browser to the account profile instead.
	resp = loadPage(t, httpClient, redirectLocation)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusFound, resp.StatusCode)
	replayLocation := resp.Header.Get("Location")
	assert.Contains(t, replayLocation, "/account/profile",
		"the refusal must clear the auth context in the browser, so a replayed /auth/issue has no ceremony left")
	assert.NotContains(t, replayLocation, redirectURI.URI,
		"a cleared ceremony must not answer the client a second time")
}
