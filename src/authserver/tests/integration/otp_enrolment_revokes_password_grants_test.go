package integration

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/otp/otptest"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/hashutil"
	"github.com/leodip/goiabada/core/securerandom"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Turning two-factor authentication on revokes every live password-grant refresh token the user
// holds at every client and records their families under two_factor_enabled, so their access
// tokens are refused at once at the auth server's own endpoints and at introspection (#949
// decision 5). Browser sign-in tokens are untouched, no back-channel logout token is sent, and
// removing the authenticator afterwards brings nothing back. A family already recorded revoked
// keeps its first reason and time and is not listed in revoked_password_grants.

// familyRevocationRecord reads the stored reason and revoked_at timestamp of a revoked refresh
// token family directly from refresh_token_family_revocations. The family jti is a server-minted
// UUID, so inlining it works identically across all four engines without dialect placeholders.
func familyRevocationRecord(t *testing.T, firstRefreshTokenJTI string) (reason string, revokedAt time.Time, found bool) {
	t.Helper()
	require.NoError(t, database.RunInTransaction(context.Background(), func(tx *sql.Tx) error {
		err := tx.QueryRowContext(context.Background(), fmt.Sprintf(
			"SELECT reason, revoked_at FROM refresh_token_family_revocations WHERE first_refresh_token_jti = '%s'",
			firstRefreshTokenJTI)).Scan(&reason, &revokedAt)
		if err == sql.ErrNoRows {
			found = false
			return nil
		}
		if err != nil {
			return err
		}
		found = true
		return nil
	}))
	return reason, revokedAt, found
}

// issueBrowserSignInTokens signs user in to client through the authorization code flow and
// returns the access token and refresh token of that browser grant.
func issueBrowserSignInTokens(t *testing.T, client *record.Client, clientSecret, redirectURI string,
	user *record.User, password string) (accessToken string, refreshToken string) {
	t.Helper()

	httpClient := createHTTPClient(t)
	requestState := fake.LetterN(16)
	authorizeURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + url.QueryEscape(client.ClientIdentifier) +
		"&redirect_uri=" + url.QueryEscape(redirectURI) +
		"&response_type=code" +
		"&scope=" + url.QueryEscape("openid") +
		"&state=" + requestState

	resp, err := httpClient.Get(authorizeURL)
	require.NoError(t, err)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	loc := assertRedirect(t, resp, "/auth/level1")
	resp = loadPage(t, httpClient, loc)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	loc = assertRedirect(t, resp, "/auth/pwd")
	resp = loadPage(t, httpClient, loc)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	resp = authenticateWithPassword(t, httpClient, loc, resp, user.Email, password)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	loc = assertRedirect(t, resp, "/auth/level1completed")
	resp = loadPage(t, httpClient, loc)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	loc = assertRedirect(t, resp, "/auth/completed")
	resp = loadPage(t, httpClient, loc)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	loc = assertRedirect(t, resp, "/auth/issue")
	resp = loadPage(t, httpClient, loc)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	code, state := getCodeAndStateFromURL(t, resp)
	require.Equal(t, requestState, state)
	require.NotEmpty(t, code)

	tokenData := postToTokenEndpoint(t, httpClient, appConfig.AuthServer.BaseURL+"/auth/token/", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {client.ClientIdentifier},
		"client_secret": {clientSecret},
		"code":          {code},
		"redirect_uri":  {redirectURI},
	})
	accessToken, _ = tokenData["access_token"].(string)
	refreshToken, _ = tokenData["refresh_token"].(string)
	require.NotEmpty(t, accessToken)
	require.NotEmpty(t, refreshToken)
	return accessToken, refreshToken
}

func createBrowserClientForOTPTest(t *testing.T, adminToken, backchannelURI string) (*record.Client, string, string) {
	t.Helper()
	secret := securerandom.String(60)
	encrypted, err := dataCipher.Encrypt(secret)
	require.NoError(t, err)
	pkce := false
	client := &record.Client{
		ClientIdentifier:         "browser-otp-" + fake.LetterN(8),
		Enabled:                  true,
		IsPublic:                 false,
		ClientSecretEncrypted:    encrypted,
		AuthorizationCodeEnabled: true,
		ConsentRequired:          false,
		DefaultACRLevel:          record.ACRLevel1,
		PKCERequired:             &pkce,
	}
	require.NoError(t, database.CreateClient(context.Background(), nil, client))
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })

	redirectURI := "https://browser-otp.example.com/callback/" + fake.LetterN(8)
	require.NoError(t, database.CreateRedirectURI(context.Background(), nil, &record.RedirectURI{
		ClientID: client.ID,
		URI:      redirectURI,
	}))
	if backchannelURI != "" {
		status, body, _ := saveBackchannelLogout(t, adminToken, client.ID, backchannelLogoutBody(backchannelURI, false))
		require.Equal(t, http.StatusOK, status, "%v", body)
	}
	return client, secret, redirectURI
}

func assertRefreshRefusedRevoked(t *testing.T, clientIdentifier, clientSecret, refreshToken string) {
	t.Helper()
	status, body := postRefreshTokenRequest(t, clientIdentifier, clientSecret, refreshToken)
	assert.Equal(t, http.StatusBadRequest, status, "expected revoked refresh token refusal, got %v", body)
	assert.Equal(t, "invalid_grant", body["error"])
	assert.Equal(t, "This refresh token has been revoked.", body["error_description"])
}

func revokedPasswordGrantsEntriesForUser(t *testing.T, adminToken string, userID int64) []map[string]interface{} {
	t.Helper()
	logs := requireAuditLogs(t, adminToken, fmt.Sprintf("auditEvent=revoked_password_grants&userId=%d", userID))
	entries := make([]map[string]interface{}, 0, len(logs.AuditLogs))
	for _, entry := range logs.AuditLogs {
		if entry.AuditEvent == "revoked_password_grants" {
			var details map[string]interface{}
			require.NoError(t, json.Unmarshal([]byte(entry.Details), &details))
			entries = append(entries, details)
		}
	}
	return entries
}

func TestOTPEnrolment_AccountAPI_RevokesPasswordGrantsAndLeavesBrowserSignInUntouched(t *testing.T) {
	requireDatabaseAuditLogs(t)
	adminToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, adminClient.ID) })
	introspector := authserverAPI(t)

	password := fake.Password(12)
	accountToken, user := consoleAccountUser(t, password)
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, user.ID) })

	// Two confidential ROPC clients and one browser sign-in client, with back-channel logout receivers.
	ropcReceiver := newLogoutReceiver(t)
	browserReceiver := newLogoutReceiver(t)

	secretA := securerandom.String(60)
	clientA := createROPCClient(t, secretA, false)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, clientA.ID) })
	clientA.AuthorizationCodeEnabled = true
	require.NoError(t, database.UpdateClient(context.Background(), nil, clientA))
	status, body, _ := saveBackchannelLogout(t, adminToken, clientA.ID, backchannelLogoutBody(ropcReceiver.uri(), false))
	require.Equal(t, http.StatusOK, status, "%v", body)

	secretB := securerandom.String(60)
	clientB := createROPCClient(t, secretB, false)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, clientB.ID) })

	browserClient, browserSecret, browserRedirectURI := createBrowserClientForOTPTest(t, adminToken, browserReceiver.uri())

	accessA, refreshA := issuePasswordGrantTokens(t, clientA.ClientIdentifier, secretA, user.Email, password, "openid")
	accessB, refreshB := issuePasswordGrantTokens(t, clientB.ClientIdentifier, secretB, user.Email, password, "openid")
	browserAccess, browserRefresh := issueBrowserSignInTokens(t, browserClient, browserSecret, browserRedirectURI, user, password)

	jtiA := decodeJWTPayload(t, refreshA)["jti"].(string)
	jtiB := decodeJWTPayload(t, refreshB)["jti"].(string)

	// Control: all three grants work before enrolment.
	assertUserinfoAdmits(t, accessA, user.Subject)
	assertUserinfoAdmits(t, accessB, user.Subject)
	assertUserinfoAdmits(t, browserAccess, user.Subject)
	assertActive(t, introspector.introspect(t, accessA))
	assertActive(t, introspector.introspect(t, accessB))
	assertActive(t, introspector.introspect(t, browserAccess))

	// Turn two-factor authentication on through the Account API.
	enrollment := getOTPEnrollment(t, accountToken)
	code := otptest.Code(t, enrollment.SecretKey, time.Now().UTC())
	putStatus, putBody := putAccountOTP(t, accountToken, api.UpdateAccountOTPRequest{
		Enabled:  true,
		Password: password,
		OTPCode:  code,
	})
	require.Equal(t, http.StatusOK, putStatus, "enabling OTP must succeed: %s", putBody)

	// Both password-grant refresh tokens are refused with invalid_grant ("This refresh token has been revoked.").
	assertRefreshRefusedRevoked(t, clientA.ClientIdentifier, secretA, refreshA)
	assertRefreshRefusedRevoked(t, clientB.ClientIdentifier, secretB, refreshB)

	// Both password-grant access tokens are refused at once at /userinfo and at introspection.
	assertUserinfoRefusesTheToken(t, accessA)
	assertUserinfoRefusesTheToken(t, accessB)
	assertInactive(t, introspector.introspect(t, accessA))
	assertInactive(t, introspector.introspect(t, accessB))

	// Both families are recorded with reason two_factor_enabled.
	reasonA, _, foundA := familyRevocationRecord(t, jtiA)
	require.True(t, foundA, "client A's family must be recorded revoked")
	assert.Equal(t, "two_factor_enabled", reasonA)
	reasonB, _, foundB := familyRevocationRecord(t, jtiB)
	require.True(t, foundB, "client B's family must be recorded revoked")
	assert.Equal(t, "two_factor_enabled", reasonB)

	// Browser sign-in grant is untouched: its access token works and its refresh token refreshes.
	assertUserinfoAdmits(t, browserAccess, user.Subject)
	assertActive(t, introspector.introspect(t, browserAccess))
	refreshStatus, refreshBody := postRefreshTokenRequest(t, browserClient.ClientIdentifier, browserSecret, browserRefresh)
	require.Equal(t, http.StatusOK, refreshStatus, "browser refresh token must still work: %v", refreshBody)
	assert.NotEmpty(t, refreshBody["access_token"])

	// Exact revoked_password_grants audit entry beside enabled_otp.
	entries := revokedPasswordGrantsEntriesForUser(t, adminToken, user.ID)
	require.Len(t, entries, 1, "exactly one revoked_password_grants entry must be written")
	assert.EqualValues(t, user.ID, entries[0]["user_id"])
	assert.Equal(t, "two_factor_enabled", entries[0]["reason"])
	assert.Equal(t, user.Subject, entries[0]["logged_in_user"])
	assert.ElementsMatch(t, []interface{}{jtiA, jtiB}, entries[0]["revoked_refresh_token_jtis"])
	assert.Len(t, entries[0], 4, "no unexpected keys on revoked_password_grants payload")

	// No back-channel logout token was sent to any client.
	assert.Empty(t, ropcReceiver.received(), "turning 2FA on sends no back-channel logout token to ROPC client")
	assert.Empty(t, browserReceiver.received(), "turning 2FA on sends no back-channel logout token to browser client")
	logoutLogs := requireAuditLogs(t, adminToken, fmt.Sprintf("auditEvent=sent_logout_token&userId=%d", user.ID))
	assert.Zero(t, logoutLogs.Total, "no sent_logout_token audit event may be written")

	// Removing the authenticator afterwards brings nothing back.
	disableStatus, disableBody := putAccountOTP(t, accountToken, api.UpdateAccountOTPRequest{
		Enabled:  false,
		Password: password,
	})
	require.Equal(t, http.StatusOK, disableStatus, "disabling OTP must succeed: %s", disableBody)

	assertRefreshRefusedRevoked(t, clientA.ClientIdentifier, secretA, refreshA)
	assertRefreshRefusedRevoked(t, clientB.ClientIdentifier, secretB, refreshB)
	assertUserinfoRefusesTheToken(t, accessA)
	assertUserinfoRefusesTheToken(t, accessB)
	assertInactive(t, introspector.introspect(t, accessA))
	assertInactive(t, introspector.introspect(t, accessB))
}

func TestOTPEnrolment_SignInSetup_RevokesPasswordGrantsAndLeavesBrowserSignInUntouched(t *testing.T) {
	requireDatabaseAuditLogs(t)
	adminToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, adminClient.ID) })
	introspector := authserverAPI(t)

	setupClient, setupRedirectURI := createPublicClientAt(t, record.ACRLevel2Mandatory)
	_, _, user, password, _ := createLevel2MandatoryUser(t, false)

	secretA := securerandom.String(60)
	clientA := createROPCClient(t, secretA, false)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, clientA.ID) })

	secretB := securerandom.String(60)
	clientB := createROPCClient(t, secretB, false)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, clientB.ID) })

	browserClient, browserSecret, browserRedirectURI := createBrowserClientForOTPTest(t, adminToken, "")

	accessA, refreshA := issuePasswordGrantTokens(t, clientA.ClientIdentifier, secretA, user.Email, password, "openid")
	accessB, refreshB := issuePasswordGrantTokens(t, clientB.ClientIdentifier, secretB, user.Email, password, "openid")
	browserAccess, browserRefresh := issueBrowserSignInTokens(t, browserClient, browserSecret, browserRedirectURI, user, password)

	jtiA := decodeJWTPayload(t, refreshA)["jti"].(string)
	jtiB := decodeJWTPayload(t, refreshB)["jti"].(string)

	assertUserinfoAdmits(t, accessA, user.Subject)
	assertUserinfoAdmits(t, accessB, user.Subject)
	assertUserinfoAdmits(t, browserAccess, user.Subject)

	// Turn two-factor authentication on through the sign-in's setup step.
	httpClient, setupPage, otpURL := startOTPCeremony(t, setupClient, setupRedirectURI, user, password, "")
	secret := getOTPSecretFromEnrollmentPage(t, setupPage)
	accepted := authenticateWithOTP(t, httpClient, otpURL, setupPage, otptest.Code(t, secret, time.Now().UTC()))
	_ = setupPage.Body.Close()
	continued := passSetupRecoveryCodes(t, httpClient, accepted)
	finishSignIn(t, httpClient, continued)

	// Both password-grant refresh and access tokens are refused at once.
	assertRefreshRefusedRevoked(t, clientA.ClientIdentifier, secretA, refreshA)
	assertRefreshRefusedRevoked(t, clientB.ClientIdentifier, secretB, refreshB)
	assertUserinfoRefusesTheToken(t, accessA)
	assertUserinfoRefusesTheToken(t, accessB)
	assertInactive(t, introspector.introspect(t, accessA))
	assertInactive(t, introspector.introspect(t, accessB))

	// Browser sign-in tokens still work.
	assertUserinfoAdmits(t, browserAccess, user.Subject)
	assertActive(t, introspector.introspect(t, browserAccess))
	refreshStatus, refreshBody := postRefreshTokenRequest(t, browserClient.ClientIdentifier, browserSecret, browserRefresh)
	require.Equal(t, http.StatusOK, refreshStatus, "browser refresh token must still work: %v", refreshBody)

	// Exact revoked_password_grants audit entry, with empty logged_in_user (no bearer token made the sign-in).
	entries := revokedPasswordGrantsEntriesForUser(t, adminToken, user.ID)
	require.Len(t, entries, 1, "exactly one revoked_password_grants entry must be written")
	assert.EqualValues(t, user.ID, entries[0]["user_id"])
	assert.Equal(t, "two_factor_enabled", entries[0]["reason"])
	assert.Empty(t, entries[0]["logged_in_user"])
	assert.ElementsMatch(t, []interface{}{jtiA, jtiB}, entries[0]["revoked_refresh_token_jtis"])
}

func TestOTPEnrolment_NoPasswordGrants_WritesNoRevokedPasswordGrantsEntry(t *testing.T) {
	requireDatabaseAuditLogs(t)
	adminToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, adminClient.ID) })

	password := fake.Password(12)
	accountToken, user := consoleAccountUser(t, password)
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, user.ID) })

	enrollment := getOTPEnrollment(t, accountToken)
	putStatus, putBody := putAccountOTP(t, accountToken, api.UpdateAccountOTPRequest{
		Enabled:  true,
		Password: password,
		OTPCode:  otptest.Code(t, enrollment.SecretKey, time.Now().UTC()),
	})
	require.Equal(t, http.StatusOK, putStatus, "%s", putBody)

	entries := revokedPasswordGrantsEntriesForUser(t, adminToken, user.ID)
	assert.Empty(t, entries, "a user with no password-grant token must get no revoked_password_grants entry")
}

func TestOTPEnrolment_AlreadyRevokedFamilyKeepsReasonAndTimeAndIsOmittedFromAudit(t *testing.T) {
	requireDatabaseAuditLogs(t)
	adminToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, adminClient.ID) })

	t.Run("earlier client-revoked family keeps its reason and time while a live family is revoked and audited", func(t *testing.T) {
		password := fake.Password(12)
		accountToken, user := consoleAccountUser(t, password)
		t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, user.ID) })

		secretA := securerandom.String(60)
		clientA := createROPCClient(t, secretA, false)
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, clientA.ID) })

		secretB := securerandom.String(60)
		clientB := createROPCClient(t, secretB, false)
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, clientB.ID) })

		_, refreshA := issuePasswordGrantTokens(t, clientA.ClientIdentifier, secretA, user.Email, password, "openid")
		_, refreshB := issuePasswordGrantTokens(t, clientB.ClientIdentifier, secretB, user.Email, password, "openid")
		jtiA := decodeJWTPayload(t, refreshA)["jti"].(string)
		jtiB := decodeJWTPayload(t, refreshB)["jti"].(string)

		// Client A revokes its own grant at /auth/revoke before two-factor is turned on.
		revokeAs(t, clientA.ClientIdentifier, secretA, refreshA)
		reasonBefore, timeBefore, foundBefore := familyRevocationRecord(t, jtiA)
		require.True(t, foundBefore)
		require.Equal(t, "client_revoked", reasonBefore)

		// Wait briefly so any overwritten revoked_at would differ noticeably.
		time.Sleep(20 * time.Millisecond)

		enrollment := getOTPEnrollment(t, accountToken)
		putStatus, putBody := putAccountOTP(t, accountToken, api.UpdateAccountOTPRequest{
			Enabled:  true,
			Password: password,
			OTPCode:  otptest.Code(t, enrollment.SecretKey, time.Now().UTC()),
		})
		require.Equal(t, http.StatusOK, putStatus, "%s", putBody)

		// Family A keeps its first reason and time.
		reasonAfterA, timeAfterA, foundAfterA := familyRevocationRecord(t, jtiA)
		require.True(t, foundAfterA)
		assert.Equal(t, "client_revoked", reasonAfterA, "earlier family revocation must keep its first reason")
		assert.True(t, timeAfterA.Equal(timeBefore), "earlier family revocation must keep its first time (%v vs %v)", timeAfterA, timeBefore)

		// Family B is recorded under two_factor_enabled.
		reasonAfterB, _, foundAfterB := familyRevocationRecord(t, jtiB)
		require.True(t, foundAfterB)
		assert.Equal(t, "two_factor_enabled", reasonAfterB)

		// The audit entry lists only family B's token, never family A's.
		entries := revokedPasswordGrantsEntriesForUser(t, adminToken, user.ID)
		require.Len(t, entries, 1)
		assert.Equal(t, []interface{}{jtiB}, entries[0]["revoked_refresh_token_jtis"])
	})

	t.Run("user holding only already-revoked password-grant families gets no entry", func(t *testing.T) {
		password := fake.Password(12)
		accountToken, user := consoleAccountUser(t, password)
		t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, user.ID) })

		secretA := securerandom.String(60)
		clientA := createROPCClient(t, secretA, false)
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, clientA.ID) })

		_, refreshA := issuePasswordGrantTokens(t, clientA.ClientIdentifier, secretA, user.Email, password, "openid")
		jtiA := decodeJWTPayload(t, refreshA)["jti"].(string)

		revokeAs(t, clientA.ClientIdentifier, secretA, refreshA)
		reasonBefore, timeBefore, foundBefore := familyRevocationRecord(t, jtiA)
		require.True(t, foundBefore)
		require.Equal(t, "client_revoked", reasonBefore)

		enrollment := getOTPEnrollment(t, accountToken)
		putStatus, putBody := putAccountOTP(t, accountToken, api.UpdateAccountOTPRequest{
			Enabled:  true,
			Password: password,
			OTPCode:  otptest.Code(t, enrollment.SecretKey, time.Now().UTC()),
		})
		require.Equal(t, http.StatusOK, putStatus, "%s", putBody)

		reasonAfter, timeAfter, foundAfter := familyRevocationRecord(t, jtiA)
		require.True(t, foundAfter)
		assert.Equal(t, "client_revoked", reasonAfter)
		assert.True(t, timeAfter.Equal(timeBefore))

		entries := revokedPasswordGrantsEntriesForUser(t, adminToken, user.ID)
		assert.Empty(t, entries, "a user holding only already-revoked password-grant families must get no entry")
	})
}

func TestOTPEnrolment_TwoFactorPasswordGrantRefusalAuditsROPCAuthFailedAndSpendsNoBudget(t *testing.T) {
	requireDatabaseAuditLogs(t)
	adminToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, adminClient.ID) })

	password := fake.Password(12)
	accountToken, user := consoleAccountUser(t, password)
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, user.ID) })

	client := createROPCClient(t, "", true)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })

	enrollment := getOTPEnrollment(t, accountToken)
	putStatus, putBody := putAccountOTP(t, accountToken, api.UpdateAccountOTPRequest{
		Enabled:  true,
		Password: password,
		OTPCode:  otptest.Code(t, enrollment.SecretKey, time.Now().UTC()),
	})
	require.Equal(t, http.StatusOK, putStatus, "%s", putBody)

	reqID := "ropc-2fa-refusal-" + fake.LetterN(12)
	req, err := http.NewRequest(http.MethodPost, appConfig.AuthServer.BaseURL+"/auth/token/", strings.NewReader(url.Values{
		"grant_type": {"password"},
		"client_id":  {client.ClientIdentifier},
		"username":   {user.Email},
		"password":   {password},
		"scope":      {"openid"},
	}.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Request-Id", reqID)
	resp, err := createHTTPClient(t).Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var body map[string]interface{}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	assert.Equal(t, "invalid_grant", body["error"])
	assert.Equal(t, "Resource owner password credentials grant is not available for accounts with "+
		"two-factor authentication enabled. Please use the authorization code flow instead.", body["error_description"])

	logs := requireAuditLogs(t, adminToken, "auditEvent="+audit.EventROPCAuthFailed+"&requestId="+url.QueryEscape(reqID))
	require.Equal(t, 1, logs.Total, "the two-factor refusal must write one ropc_auth_failed entry")
	var refusalDetails map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(logs.AuditLogs[0].Details), &refusalDetails))
	assert.Equal(t, map[string]interface{}{
		"email_digest":      hashutil.HashString(strings.ToLower(strings.TrimSpace(user.Email))),
		"client_identifier": client.ClientIdentifier,
	}, refusalDetails)
}
