package integration

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// This file covers the token endpoint's side of #903 (decisions 4 to 8 and 12):
//   - the password grant refuses scope=offline_access alone with invalid_scope after password
//     verification, keeping the earlier syntax check in place and writing token_scope_denied;
//   - a live refresh narrowed to offline_access alone is refused with invalid_scope, writes
//     token_scope_denied, leaves the token unspent, and succeeds when retried with an allowed scope;
//   - a live refresh of a grant holding only offline_access is refused with invalid_grant (for both
//     authorization-code and password grants, with or without scope), writes no token_scope_denied,
//     leaves the token row unrevoked, and issues no successor;
//   - both refresh refusals apply to a live token only: a retired (rotated) token keeps replay
//     containment, revoking the family's live successor and recording refresh_token_replay_detected.

const (
	offlineOnlyScopeDescription = "The 'scope' parameter holds only 'offline_access', which grants nothing by itself. Include at least one other scope, such as 'openid' or a resource:permission scope."
	offlineOnlyGrantDescription = "The grant holds only 'offline_access', which grants nothing by itself. The user must sign in again."
)

// postTokenWithRequestID posts form to /auth/token/ with a unique X-Request-Id so the test can
// assert the exact audit rows written by this single request.
func postTokenWithRequestID(t *testing.T, httpClient *http.Client, form url.Values) (int, map[string]any, string) {
	t.Helper()

	requestID := "offline-token-" + fake.LetterN(16)
	req, err := http.NewRequest(http.MethodPost, appConfig.AuthServer.BaseURL+"/auth/token/", strings.NewReader(form.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Request-Id", requestID)

	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	var body map[string]any
	require.NoError(t, json.Unmarshal(raw, &body), "expected JSON body, got: %s", string(raw))
	return resp.StatusCode, body, requestID
}

func assertNoAuditEvent(t *testing.T, event, requestID string) {
	t.Helper()
	_, total, err := database.GetAuditLogsPaginated(context.Background(), nil, 1, 10,
		record.AuditLogFilter{AuditEvent: event, RequestID: requestID})
	require.NoError(t, err)
	assert.Equal(t, 0, total, "expected no %s audit row for request %s", event, requestID)
}

type tokenRefusalAudit struct {
	ClientIdentifier string `json:"client_identifier"`
	ClientID         int64  `json:"client_id"`
	UserID           int64  `json:"user_id"`
	GrantType        string `json:"grant_type"`
	Scope            string `json:"scope"`
}

func assertTokenRefusalIDs(t *testing.T, row record.AuditLog, clientIdentifier string, clientID, userID int64) tokenRefusalAudit {
	t.Helper()
	var details tokenRefusalAudit
	require.NoError(t, json.Unmarshal([]byte(row.Details), &details))
	assert.Equal(t, clientIdentifier, details.ClientIdentifier)
	assert.Equal(t, clientID, details.ClientID)
	assert.Equal(t, userID, details.UserID)
	require.True(t, row.UserID.Valid)
	assert.Equal(t, userID, row.UserID.Int64)
	return details
}

func assertTokenScopeDeniedAudit(t *testing.T, requestID, clientIdentifier, wantGrantType, wantScope string, clientID, userID int64) {
	t.Helper()
	row := storedRow(t, audit.EventTokenScopeDenied, requestID)
	details := assertTokenRefusalIDs(t, row, clientIdentifier, clientID, userID)
	assert.Equal(t, wantGrantType, details.GrantType)
	assert.Equal(t, wantScope, details.Scope)
}

// issueOfflineAuthCodeGrant runs a full sign-in with consent for "openid offline_access" and
// redeems the resulting authorization code, returning the client credentials, HTTP client,
// persisted code row, and initial offline refresh token.
func issueOfflineAuthCodeGrant(t *testing.T) (string, *http.Client, *record.Code, string) {
	t.Helper()

	clientSecret := fake.Password(32)
	parked := parkOnConsentScreen(t, "openid offline_access", clientSecret, testCodeVerifier, nil)
	defer func() { _ = parked.consentPage.Body.Close() }()

	consentResp := postConsent(t, parked.httpClient, parked.consentURL, parked.consentPage, []int{0, 1})
	defer func() { _ = consentResp.Body.Close() }()

	issueURL := assertRedirect(t, consentResp, "/auth/issue")
	issueResp := loadPage(t, parked.httpClient, issueURL)
	defer func() { _ = issueResp.Body.Close() }()

	codeVal, stateVal := getCodeAndStateFromURL(t, issueResp)
	assert.Equal(t, parked.state, stateVal)
	code := loadCodeFromDatabase(t, codeVal)
	code.Code = codeVal

	rt := exchangeAuthCode(t, parked.httpClient, parked.client.ClientIdentifier, clientSecret,
		codeVal, parked.redirectURI.URI, testCodeVerifier)
	require.Equal(t, "Offline", refreshTokenRowByJTI(t, rt).RefreshTokenType,
		"the fixture must produce an offline refresh token")
	return clientSecret, parked.httpClient, code, rt
}

// issueROPCGrantWithOfflineAccess runs a password grant for "openid offline_access" and returns the
// client, its secret, HTTP client, and initial offline refresh token.
func issueROPCGrantWithOfflineAccess(t *testing.T) (*record.Client, string, *http.Client, string) {
	t.Helper()
	enableROPCGlobally(t)

	clientSecret := fake.Password(32)
	password := fake.Password(12)
	client := createROPCClient(t, clientSecret, false)
	user := createROPCUser(t, password)
	httpClient := createHTTPClient(t)

	data := postToTokenEndpoint(t, httpClient, appConfig.AuthServer.BaseURL+"/auth/token/", url.Values{
		"grant_type":    {"password"},
		"client_id":     {client.ClientIdentifier},
		"client_secret": {clientSecret},
		"username":      {user.Email},
		"password":      {password},
		"scope":         {"openid offline_access"},
	})
	rt, ok := data["refresh_token"].(string)
	require.True(t, ok, "password grant must return a refresh token: %v", data)
	require.Equal(t, "Offline", refreshTokenRowByJTI(t, rt).RefreshTokenType)
	return client, clientSecret, httpClient, rt
}

// TestROPC_OfflineAccessAlone_RefusedWithInvalidScope covers decisions 4 and 7 end to end:
//   - valid password + scope=offline_access is refused with 400 invalid_scope, the authorization
//     endpoint's sentence, no tokens, and a token_scope_denied audit row;
//   - wrong password + scope=offline_access is still refused with invalid_grant (password checked
//     first) and writes no token_scope_denied audit row;
//   - wrong password + malformed scope syntax is still refused with invalid_scope before password
//     verification and writes no token_scope_denied audit row;
//   - omitted scope still defaults to openid, and openid offline_access still succeeds.
func TestROPC_OfflineAccessAlone_RefusedWithInvalidScope(t *testing.T) {
	requireDatabaseAuditLogs(t)
	enableROPCGlobally(t)

	password := fake.Password(12)
	client := createROPCClient(t, "", true)
	user := createROPCUser(t, password)
	httpClient := createHTTPClient(t)

	t.Run("offline_access alone after valid password returns invalid_scope and audits token_scope_denied", func(t *testing.T) {
		status, body, reqID := postTokenWithRequestID(t, httpClient, url.Values{
			"grant_type": {"password"},
			"client_id":  {client.ClientIdentifier},
			"username":   {user.Email},
			"password":   {password},
			"scope":      {"offline_access"},
		})

		assert.Equal(t, http.StatusBadRequest, status)
		assert.Equal(t, "invalid_scope", body["error"])
		assert.Equal(t, offlineOnlyScopeDescription, body["error_description"])
		assert.Nil(t, body["access_token"])
		assert.Nil(t, body["refresh_token"])
		assert.Nil(t, body["id_token"])

		assertTokenScopeDeniedAudit(t, reqID, client.ClientIdentifier, "password", "offline_access", client.ID, user.ID)
	})

	t.Run("wrong password with offline_access alone stays invalid_grant", func(t *testing.T) {
		status, body, reqID := postTokenWithRequestID(t, httpClient, url.Values{
			"grant_type": {"password"},
			"client_id":  {client.ClientIdentifier},
			"username":   {user.Email},
			"password":   {"not-the-right-password"},
			"scope":      {"offline_access"},
		})

		assert.Equal(t, http.StatusBadRequest, status)
		assert.Equal(t, "invalid_grant", body["error"])
		assert.Equal(t, "Invalid resource owner credentials.", body["error_description"])
		assert.Nil(t, body["access_token"])
		assertNoAuditEvent(t, audit.EventTokenScopeDenied, reqID)
	})

	t.Run("malformed scope syntax keeps its place before password verification and is not audited", func(t *testing.T) {
		status, body, reqID := postTokenWithRequestID(t, httpClient, url.Values{
			"grant_type": {"password"},
			"client_id":  {client.ClientIdentifier},
			"username":   {user.Email},
			"password":   {"not-the-right-password"},
			"scope":      {" offline_access"},
		})

		assert.Equal(t, http.StatusBadRequest, status)
		assert.Equal(t, "invalid_scope", body["error"])
		assert.Nil(t, body["access_token"])
		assertNoAuditEvent(t, audit.EventTokenScopeDenied, reqID)
	})

	t.Run("omitted scope still defaults to openid", func(t *testing.T) {
		status, body, _ := postTokenWithRequestID(t, httpClient, url.Values{
			"grant_type": {"password"},
			"client_id":  {client.ClientIdentifier},
			"username":   {user.Email},
			"password":   {password},
		})

		require.Equal(t, http.StatusOK, status, "body: %v", body)
		assert.Equal(t, "openid", body["scope"])
		assert.NotEmpty(t, body["access_token"])
		assert.NotEmpty(t, body["id_token"])
		assert.NotEmpty(t, body["refresh_token"])
	})

	t.Run("offline_access beside openid still succeeds", func(t *testing.T) {
		status, body, _ := postTokenWithRequestID(t, httpClient, url.Values{
			"grant_type": {"password"},
			"client_id":  {client.ClientIdentifier},
			"username":   {user.Email},
			"password":   {password},
			"scope":      {"openid offline_access"},
		})

		require.Equal(t, http.StatusOK, status, "body: %v", body)
		assert.NotEmpty(t, body["access_token"])
		assert.NotEmpty(t, body["refresh_token"])
		scope, _ := body["scope"].(string)
		assert.Contains(t, strings.Split(scope, " "), "openid")
		assert.Contains(t, strings.Split(scope, " "), "offline_access")
	})
}

// TestToken_Refresh_NarrowedToOfflineAccessAlone_RefusedAndRetried covers decisions 5 and 7:
// narrowing a live refresh to scope=offline_access alone returns 400 invalid_scope, writes
// token_scope_denied, leaves the refresh token unspent, and retrying with a scope the grant holds
// succeeds and rotates the token.
func TestToken_Refresh_NarrowedToOfflineAccessAlone_RefusedAndRetried(t *testing.T) {
	requireDatabaseAuditLogs(t)

	verify := func(t *testing.T, httpClient *http.Client, clientIdentifier, clientSecret, rt string, code *record.Code) {
		t.Helper()

		status, body, reqID := postTokenWithRequestID(t, httpClient, url.Values{
			"grant_type":    {"refresh_token"},
			"client_id":     {clientIdentifier},
			"client_secret": {clientSecret},
			"refresh_token": {rt},
			"scope":         {"offline_access"},
		})

		assert.Equal(t, http.StatusBadRequest, status)
		assert.Equal(t, "invalid_scope", body["error"])
		assert.Equal(t, offlineOnlyScopeDescription, body["error_description"])
		assert.Nil(t, body["access_token"])
		assert.Nil(t, body["refresh_token"])

		row := refreshTokenRowByJTI(t, rt)
		clientID, userID := row.ClientID.Int64, row.UserID.Int64
		if code != nil {
			clientID, userID = code.ClientID, code.UserID
		}
		assertTokenScopeDeniedAudit(t, reqID, clientIdentifier, "refresh_token", "offline_access", clientID, userID)
		assert.False(t, row.Revoked, "a narrowed-scope refusal must not spend the refresh token")

		// Retry the same refresh token with a scope the grant holds: it must succeed.
		retryStatus, retryBody, _ := postTokenWithRequestID(t, httpClient, url.Values{
			"grant_type":    {"refresh_token"},
			"client_id":     {clientIdentifier},
			"client_secret": {clientSecret},
			"refresh_token": {rt},
			"scope":         {"openid"},
		})

		require.Equal(t, http.StatusOK, retryStatus, "retry body: %v", retryBody)
		assert.Equal(t, "openid", retryBody["scope"])
		assert.NotEmpty(t, retryBody["access_token"])
		assert.NotEmpty(t, retryBody["refresh_token"])
		assert.True(t, refreshTokenRowByJTI(t, rt).Revoked, "the successful retry rotates the presented token")
	}

	t.Run("authorization code grant", func(t *testing.T) {
		clientSecret, httpClient, code, rt := issueOfflineAuthCodeGrant(t)
		verify(t, httpClient, code.Client.ClientIdentifier, clientSecret, rt, code)
	})

	t.Run("password grant", func(t *testing.T) {
		client, clientSecret, httpClient, rt := issueROPCGrantWithOfflineAccess(t)
		verify(t, httpClient, client.ClientIdentifier, clientSecret, rt, nil)
	})
}

// TestToken_Refresh_StoredGrantOfflineAccessAlone_RefusedWithInvalidGrant covers decisions 6, 7
// and 8:
//   - an authorization code already issued with offline_access alone (reproduced by rewriting an
//     unused code and its consent before redemption) can still be exchanged once, producing an
//     offline refresh token whose first refresh is then refused (decision 8);
//   - a stored grant holding only offline_access (authorization-code or password grant) is refused
//     on refresh with 400 invalid_grant whether or not the request sends a scope, writes no
//     token_scope_denied audit entry, leaves its token row unrevoked, and issues no successor.
func TestToken_Refresh_StoredGrantOfflineAccessAlone_RefusedWithInvalidGrant(t *testing.T) {
	requireDatabaseAuditLogs(t)
	ctx := context.Background()

	assertRefusedUnspentNoSuccessor := func(t *testing.T, httpClient *http.Client,
		clientIdentifier, clientSecret, rt, firstJTI, requestedScope string) {
		t.Helper()

		form := url.Values{
			"grant_type":    {"refresh_token"},
			"client_id":     {clientIdentifier},
			"client_secret": {clientSecret},
			"refresh_token": {rt},
		}
		if requestedScope != "" {
			form.Set("scope", requestedScope)
		}

		status, body, reqID := postTokenWithRequestID(t, httpClient, form)

		assertRefusedAsInvalidGrant(t, status, body, "a grant holding only offline_access")
		assert.Equal(t, offlineOnlyGrantDescription, body["error_description"])
		assertNoAuditEvent(t, audit.EventTokenScopeDenied, reqID)

		assert.False(t, refreshTokenRowByJTI(t, rt).Revoked, "the token row must remain unrevoked")
		family, err := database.GetRefreshTokensByFirstRefreshTokenJTI(ctx, nil, firstJTI)
		require.NoError(t, err)
		assert.Len(t, family, 1, "no successor refresh token may be issued")
	}

	t.Run("authorization code grant", func(t *testing.T) {
		clientSecret := fake.Password(32)
		parked := parkOnConsentScreen(t, "openid offline_access", clientSecret, testCodeVerifier, nil)
		defer func() { _ = parked.consentPage.Body.Close() }()

		consentResp := postConsent(t, parked.httpClient, parked.consentURL, parked.consentPage, []int{0, 1})
		defer func() { _ = consentResp.Body.Close() }()

		issueURL := assertRedirect(t, consentResp, "/auth/issue")
		issueResp := loadPage(t, parked.httpClient, issueURL)
		defer func() { _ = issueResp.Body.Close() }()

		codeVal, stateVal := getCodeAndStateFromURL(t, issueResp)
		assert.Equal(t, parked.state, stateVal)
		code := loadCodeFromDatabase(t, codeVal)

		// Rewrite the unused code and consent to hold only offline_access before redemption,
		// reproducing a code issued in the moments before #903 landed (decision 8).
		storedCode, err := database.GetCodeByID(ctx, nil, code.ID)
		require.NoError(t, err)
		require.NotNil(t, storedCode)
		storedCode.Scope = "offline_access"
		require.NoError(t, database.UpdateCode(ctx, nil, storedCode))

		consent, err := database.GetConsentByUserIDAndClientID(ctx, nil, code.UserID, code.ClientID)
		require.NoError(t, err)
		require.NotNil(t, consent)
		consent.Scope = "offline_access"
		require.NoError(t, database.UpdateUserConsent(ctx, nil, consent))

		// Decision 8: an already-issued code holding only offline_access can still be exchanged
		// once; its first refresh then meets decision 6.
		exchangeStatus, exchangeBody, _ := postTokenWithRequestID(t, parked.httpClient, url.Values{
			"grant_type":    {"authorization_code"},
			"client_id":     {parked.client.ClientIdentifier},
			"client_secret": {clientSecret},
			"code":          {codeVal},
			"redirect_uri":  {parked.redirectURI.URI},
			"code_verifier": {testCodeVerifier},
		})
		require.Equal(t, http.StatusOK, exchangeStatus, "pre-upgrade code exchange must succeed: %v", exchangeBody)
		assert.Equal(t, "offline_access", exchangeBody["scope"])
		assert.NotEmpty(t, exchangeBody["access_token"])
		assert.Nil(t, exchangeBody["id_token"])
		rt, ok := exchangeBody["refresh_token"].(string)
		require.True(t, ok && rt != "", "pre-upgrade code exchange must return an offline refresh token: %v", exchangeBody)

		row := refreshTokenRowByJTI(t, rt)
		require.Equal(t, "Offline", row.RefreshTokenType)
		assert.Equal(t, "offline_access", row.Scope)

		assertRefusedUnspentNoSuccessor(t, parked.httpClient, parked.client.ClientIdentifier, clientSecret, rt, row.FirstRefreshTokenJTI, "")
		assertRefusedUnspentNoSuccessor(t, parked.httpClient, parked.client.ClientIdentifier, clientSecret, rt, row.FirstRefreshTokenJTI, "offline_access")
		assertRefusedUnspentNoSuccessor(t, parked.httpClient, parked.client.ClientIdentifier, clientSecret, rt, row.FirstRefreshTokenJTI, "openid")
	})

	t.Run("password grant", func(t *testing.T) {
		client, clientSecret, httpClient, rt := issueROPCGrantWithOfflineAccess(t)

		row := refreshTokenRowByJTI(t, rt)
		row.Scope = "offline_access"
		require.NoError(t, database.UpdateRefreshToken(ctx, nil, row))

		assertRefusedUnspentNoSuccessor(t, httpClient, client.ClientIdentifier, clientSecret, rt, row.FirstRefreshTokenJTI, "")
		assertRefusedUnspentNoSuccessor(t, httpClient, client.ClientIdentifier, clientSecret, rt, row.FirstRefreshTokenJTI, "offline_access")
		assertRefusedUnspentNoSuccessor(t, httpClient, client.ClientIdentifier, clientSecret, rt, row.FirstRefreshTokenJTI, "openid")
	})
}

// TestToken_Refresh_Replay_OfflineAccessAlone_StillContainsFamily covers decision 12:
// an already-rotated refresh token presented with scope=offline_access, or belonging to a stored
// grant holding only offline_access, still reaches replay containment rather than either new
// refusal: it answers "This refresh token has been revoked.", revokes the family's live successor,
// and records refresh_token_replay_detected.
func TestToken_Refresh_Replay_OfflineAccessAlone_StillContainsFamily(t *testing.T) {
	requireDatabaseAuditLogs(t)
	ctx := context.Background()

	assertReplayContained := func(t *testing.T, httpClient *http.Client,
		clientIdentifier, clientSecret, retiredRT, liveRT, requestedScope string) {
		t.Helper()

		form := url.Values{
			"grant_type":    {"refresh_token"},
			"client_id":     {clientIdentifier},
			"client_secret": {clientSecret},
			"refresh_token": {retiredRT},
		}
		if requestedScope != "" {
			form.Set("scope", requestedScope)
		}

		status, body, reqID := postTokenWithRequestID(t, httpClient, form)

		assertRefusedAsInvalidGrant(t, status, body, "a replayed retired refresh token")
		assert.Equal(t, "This refresh token has been revoked.", body["error_description"])
		assert.True(t, refreshTokenRowByJTI(t, liveRT).Revoked,
			"replay containment must revoke the family's live successor")
		storedRow(t, audit.EventRefreshTokenReplayDetected, reqID)
		assertNoAuditEvent(t, audit.EventTokenScopeDenied, reqID)
	}

	t.Run("auth code retired token replayed with scope=offline_access", func(t *testing.T) {
		clientSecret, httpClient, code, rt1 := issueOfflineAuthCodeGrant(t)
		rt2 := rotateRefreshToken(t, httpClient, code.Client.ClientIdentifier, clientSecret, rt1)
		require.True(t, refreshTokenRowByJTI(t, rt1).Revoked)
		require.False(t, refreshTokenRowByJTI(t, rt2).Revoked)

		assertReplayContained(t, httpClient, code.Client.ClientIdentifier, clientSecret, rt1, rt2, "offline_access")
	})

	t.Run("ROPC retired token replayed with scope=offline_access", func(t *testing.T) {
		client, clientSecret, httpClient, rt1 := issueROPCGrantWithOfflineAccess(t)
		rt2 := rotateRefreshToken(t, httpClient, client.ClientIdentifier, clientSecret, rt1)
		require.True(t, refreshTokenRowByJTI(t, rt1).Revoked)
		require.False(t, refreshTokenRowByJTI(t, rt2).Revoked)

		assertReplayContained(t, httpClient, client.ClientIdentifier, clientSecret, rt1, rt2, "offline_access")
	})

	t.Run("auth code retired token of a grant holding only offline_access", func(t *testing.T) {
		clientSecret, httpClient, code, rt1 := issueOfflineAuthCodeGrant(t)
		rt2 := rotateRefreshToken(t, httpClient, code.Client.ClientIdentifier, clientSecret, rt1)
		require.True(t, refreshTokenRowByJTI(t, rt1).Revoked)
		require.False(t, refreshTokenRowByJTI(t, rt2).Revoked)

		storedCode, err := database.GetCodeByID(ctx, nil, code.ID)
		require.NoError(t, err)
		storedCode.Scope = "offline_access"
		require.NoError(t, database.UpdateCode(ctx, nil, storedCode))

		for _, tok := range []string{rt1, rt2} {
			row := refreshTokenRowByJTI(t, tok)
			row.Scope = "offline_access"
			require.NoError(t, database.UpdateRefreshToken(ctx, nil, row))
		}

		consent, err := database.GetConsentByUserIDAndClientID(ctx, nil, code.UserID, code.ClientID)
		require.NoError(t, err)
		require.NotNil(t, consent)
		consent.Scope = "offline_access"
		require.NoError(t, database.UpdateUserConsent(ctx, nil, consent))

		assertReplayContained(t, httpClient, code.Client.ClientIdentifier, clientSecret, rt1, rt2, "")
	})

	t.Run("ROPC retired token of a grant holding only offline_access", func(t *testing.T) {
		client, clientSecret, httpClient, rt1 := issueROPCGrantWithOfflineAccess(t)
		rt2 := rotateRefreshToken(t, httpClient, client.ClientIdentifier, clientSecret, rt1)
		require.True(t, refreshTokenRowByJTI(t, rt1).Revoked)
		require.False(t, refreshTokenRowByJTI(t, rt2).Revoked)

		for _, tok := range []string{rt1, rt2} {
			row := refreshTokenRowByJTI(t, tok)
			row.Scope = "offline_access"
			require.NoError(t, database.UpdateRefreshToken(ctx, nil, row))
		}

		assertReplayContained(t, httpClient, client.ClientIdentifier, clientSecret, rt1, rt2, "offline_access")
	})
}
