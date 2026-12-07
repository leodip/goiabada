package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// exchangeAuthCode redeems a code and returns the refresh token from the response.
func exchangeAuthCode(t *testing.T, httpClient *http.Client, clientIdentifier, clientSecret,
	code, redirectURI, codeVerifier string) string {
	t.Helper()

	data := postToTokenEndpoint(t, httpClient, appConfig.AuthServer.BaseURL+"/auth/token/", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientIdentifier},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {codeVerifier},
		"client_secret": {clientSecret},
	})
	require.NotNil(t, data["refresh_token"], "the authorization code exchange must return a refresh token")
	return data["refresh_token"].(string)
}

// rotateRefreshToken presents a refresh token and returns the successor from the response.
func rotateRefreshToken(t *testing.T, httpClient *http.Client, clientIdentifier, clientSecret,
	refreshToken string) string {
	t.Helper()

	data := postToTokenEndpoint(t, httpClient, appConfig.AuthServer.BaseURL+"/auth/token/", url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientIdentifier},
		"refresh_token": {refreshToken},
		"client_secret": {clientSecret},
	})
	require.NotNil(t, data["refresh_token"], "a legitimate rotation must return a successor refresh token")
	return data["refresh_token"].(string)
}

// replayRefreshToken presents a refresh token expecting refusal, and returns the status and
// body so the caller can assert both. It uses concurrentTokenPost rather than
// postToTokenEndpoint because that helper hides the status code, and 400-versus-500 is
// exactly what these cases are about.
func replayRefreshToken(t *testing.T, httpClient *http.Client, clientIdentifier, clientSecret,
	refreshToken string) (int, map[string]interface{}) {
	t.Helper()

	status, body, err := concurrentTokenPost(httpClient, appConfig.AuthServer.BaseURL+"/auth/token/", url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientIdentifier},
		"refresh_token": {refreshToken},
		"client_secret": {clientSecret},
	})
	require.NoError(t, err, "replay request failed at the transport level")
	return status, body
}

// assertRefusedAsInvalidGrant is the refusal every replay must produce: a 400 carrying
// invalid_grant, never a 500 and never token material.
func assertRefusedAsInvalidGrant(t *testing.T, status int, body map[string]interface{}, what string) {
	t.Helper()

	assert.Equalf(t, http.StatusBadRequest, status, "%s must be refused with 400", what)
	require.NotNilf(t, body, "%s must return a JSON error body, not an HTML error page", what)
	assert.Equalf(t, "invalid_grant", body["error"], "%s must be refused as invalid_grant", what)
	assert.Nilf(t, body["access_token"], "%s must not yield an access_token", what)
	assert.Nilf(t, body["refresh_token"], "%s must not yield a refresh_token", what)
}

// refreshTokenRowByJTI loads the persisted row behind a serialized refresh token.
func refreshTokenRowByJTI(t *testing.T, refreshToken string) *record.RefreshToken {
	t.Helper()

	row, err := database.GetRefreshTokenByJTI(context.Background(), nil, refreshTokenJTI(t, refreshToken))
	require.NoError(t, err)
	require.NotNil(t, row, "the refresh token row must exist")
	return row
}

// codeOnSameSessionForNewClient creates a SECOND confidential client and runs an
// authorization on the browser session httpClient already holds, returning an unredeemed
// code for it.
//
// prompt=none is deliberate: with a live session and no consent required it goes straight
// to /auth/issue, so the test does not depend on the exact interactive redirect chain.
// This is what produces two independent rotation families on one browser session, which is
// the fixture the family-scope boundary case needs.
func codeOnSameSessionForNewClient(t *testing.T, httpClient *http.Client, clientSecret string,
	scope string) (*record.Client, string, string) {
	t.Helper()

	clientSecretEncrypted, err := dataCipher.Encrypt(clientSecret)
	require.NoError(t, err)

	client := &record.Client{
		ClientIdentifier:         "second-client-" + fake.LetterN(8),
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		IsPublic:                 false,
		ConsentRequired:          false,
		DefaultACRLevel:          record.ACRLevel2Optional,
		ClientSecretEncrypted:    clientSecretEncrypted,
	}
	require.NoError(t, database.CreateClient(context.Background(), nil, client))

	redirectURI := &record.RedirectURI{ClientID: client.ID, URI: fake.URL()}
	require.NoError(t, database.CreateRedirectURI(context.Background(), nil, redirectURI))

	const codeVerifier = testCodeVerifier + "-second-client"
	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(redirectURI.URI) +
		"&response_type=code&code_challenge_method=S256" +
		"&code_challenge=" + oauth.GeneratePKCECodeChallenge(codeVerifier) +
		"&scope=" + url.QueryEscape(scope) +
		"&state=" + fake.LetterN(8) + "&nonce=" + fake.LetterN(8) +
		"&prompt=none"

	resp, err := httpClient.Get(destURL)
	require.NoError(t, err)
	_ = resp.Body.Close()

	location := assertRedirect(t, resp, "/auth/issue")
	resp = loadPage(t, httpClient, location)
	code, _ := getCodeAndStateFromURL(t, resp)
	_ = resp.Body.Close()
	require.NotEmpty(t, code, "expected a code from the SSO path on the existing session")

	return client, redirectURI.URI, code
}

// TestToken_Refresh_Replay_ContainsFamily is the core of defect 2 (#128): replaying a
// retired refresh token must revoke the live member that superseded it.
//
// Before this landed, replay was refused and nothing else happened, so a thief who stole a
// token and lost the rotation race simply waited and kept using the family, while the
// legitimate holder was the one locked out. That is the inversion the issue exists to fix.
func TestToken_Refresh_Replay_ContainsFamily(t *testing.T) {
	clientSecret := fake.Password(32)
	httpClient, code := createAuthCode(t, clientSecret, "openid profile email")

	rt1 := exchangeAuthCode(t, httpClient, code.Client.ClientIdentifier, clientSecret,
		code.Code, code.RedirectURI, testCodeVerifier)

	// A legitimate rotation: rt1 retires, rt2 is live.
	rt2 := rotateRefreshToken(t, httpClient, code.Client.ClientIdentifier, clientSecret, rt1)
	require.NotEqual(t, rt1, rt2, "rotation must return a different token")
	require.False(t, refreshTokenRowByJTI(t, rt2).Revoked, "the successor must start out live")

	// Now replay the retired parent.
	status, body := replayRefreshToken(t, httpClient, code.Client.ClientIdentifier, clientSecret, rt1)
	assertRefusedAsInvalidGrant(t, status, body, "a replayed refresh token")

	// The containment that did not happen before: the live successor is revoked too.
	assert.True(t, refreshTokenRowByJTI(t, rt2).Revoked,
		"replaying the retired parent must revoke the live successor")

	// And the successor is genuinely dead at the endpoint, not merely flagged.
	status, body = replayRefreshToken(t, httpClient, code.Client.ClientIdentifier, clientSecret, rt2)
	assertRefusedAsInvalidGrant(t, status, body, "the contained successor")
}

// RFC 9700 section 4.14.2 MUST: a public client's refresh token rotates on every use, and
// replaying the retired token revokes the replacement that superseded it, with client_id alone
// and no client_secret.
func TestToken_Refresh_Replay_PublicClientRotatesAndContainsFamily(t *testing.T) {
	httpClient, code := createAuthCode(t, fake.LetterN(32), "openid profile email",
		authCodeOptions{isPublic: true})
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, code.Client.ID) })
	require.True(t, code.Client.IsPublic)

	destURL := appConfig.AuthServer.BaseURL + "/auth/token/"
	exchanged := postToTokenEndpoint(t, httpClient, destURL, url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {code.Client.ClientIdentifier},
		"code":          {code.Code},
		"redirect_uri":  {code.RedirectURI},
		"code_verifier": {testCodeVerifier},
	})
	rt1, ok := exchanged["refresh_token"].(string)
	require.True(t, ok, "public client code exchange must return a refresh token: %v", exchanged)

	rotated := postToTokenEndpoint(t, httpClient, destURL, url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {code.Client.ClientIdentifier},
		"refresh_token": {rt1},
	})
	rt2, ok := rotated["refresh_token"].(string)
	require.True(t, ok, "public client refresh must rotate and return a replacement: %v", rotated)
	require.NotEqual(t, rt1, rt2)
	require.False(t, refreshTokenRowByJTI(t, rt2).Revoked, "the successor must start out live")

	// Replay the retired token as the public client (client_id only).
	status, body, err := concurrentTokenPost(httpClient, destURL, url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {code.Client.ClientIdentifier},
		"refresh_token": {rt1},
	})
	require.NoError(t, err)
	assertRefusedAsInvalidGrant(t, status, body, "a public client's replayed refresh token")
	assert.Equal(t, "This refresh token has been revoked.", body["error_description"])

	assert.True(t, refreshTokenRowByJTI(t, rt2).Revoked,
		"replaying the retired public-client token must revoke its replacement")

	status, body, err = concurrentTokenPost(httpClient, destURL, url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {code.Client.ClientIdentifier},
		"refresh_token": {rt2},
	})
	require.NoError(t, err)
	assertRefusedAsInvalidGrant(t, status, body, "the contained public-client successor")
	assert.Equal(t, "This refresh token has been revoked.", body["error_description"])
}

// TestToken_Refresh_Replay_DoesNotContainOtherFamilies pins decision 3: containment is
// scoped to the rotation family, NOT to the browser session.
//
// Widening containment to session scope would punish the legitimate user for the thief's access,
// ending other clients' grants and the session when only one grant's client-side storage is
// implicated.
func TestToken_Refresh_Replay_DoesNotContainOtherFamilies(t *testing.T) {
	secretA := fake.Password(32)
	httpClient, codeA := createAuthCode(t, secretA, "openid profile email")

	// A second client, federated onto the SAME browser session, with its own family.
	secretB := fake.Password(32)
	clientB, redirectB, rawCodeB := codeOnSameSessionForNewClient(t, httpClient, secretB, "openid profile")

	storedCodeA, err := database.GetCodeByID(context.Background(), nil, codeA.ID)
	require.NoError(t, err)
	storedCodeB := loadCodeFromDatabase(t, rawCodeB)
	require.Equal(t, storedCodeA.SessionIdentifier, storedCodeB.SessionIdentifier,
		"the fixture is only meaningful if both codes share one browser session")

	rtA1 := exchangeAuthCode(t, httpClient, codeA.Client.ClientIdentifier, secretA,
		codeA.Code, codeA.RedirectURI, testCodeVerifier)
	rtB1 := exchangeAuthCode(t, httpClient, clientB.ClientIdentifier, secretB,
		rawCodeB, redirectB, testCodeVerifier+"-second-client")

	rtA2 := rotateRefreshToken(t, httpClient, codeA.Client.ClientIdentifier, secretA, rtA1)

	// Replay family A.
	status, body := replayRefreshToken(t, httpClient, codeA.Client.ClientIdentifier, secretA, rtA1)
	assertRefusedAsInvalidGrant(t, status, body, "a replayed refresh token")
	assert.True(t, refreshTokenRowByJTI(t, rtA2).Revoked, "family A's live member must be revoked")

	// Family B must be untouched. The ORDER matters: B is exercised AFTER the replay, not
	// before, or it would prove nothing about what containment did.
	assert.False(t, refreshTokenRowByJTI(t, rtB1).Revoked,
		"family B shares the browser session but not the family: it must stay live")
	rtB2 := rotateRefreshToken(t, httpClient, clientB.ClientIdentifier, secretB, rtB1)
	require.NotEqual(t, rtB1, rtB2, "family B must still rotate after family A was contained")

	// The browser session itself must survive. A third authorization riding the same
	// session is what proves it: containment must not have deleted or invalidated it.
	_, _, rawCodeC := codeOnSameSessionForNewClient(t, httpClient, fake.Password(32), "openid")
	storedCodeC := loadCodeFromDatabase(t, rawCodeC)
	assert.Equal(t, storedCodeA.SessionIdentifier, storedCodeC.SessionIdentifier,
		"the browser session must survive containment and still serve new authorizations")
}

// TestToken_Refresh_Replay_ContainsROPCFamily is decision 3 from the other side. A ROPC
// family has no authorization code at all, so a containment query scoped to code_id would
// find nothing here and this is the case that would expose it. The authorization-code test
// above cannot stand in for it.
func TestToken_Refresh_Replay_ContainsROPCFamily(t *testing.T) {
	changeSettings(t, func(settings *record.Settings) { settings.ResourceOwnerPasswordCredentialsEnabled = true })

	clientSecret := fake.Password(32)
	password := fake.Password(12)
	client := createROPCClient(t, clientSecret, false)
	user := createROPCUser(t, password)

	httpClient := createHTTPClient(t)
	destURL := appConfig.AuthServer.BaseURL + "/auth/token/"

	data := postToTokenEndpoint(t, httpClient, destURL, url.Values{
		"grant_type":    {"password"},
		"client_id":     {client.ClientIdentifier},
		"client_secret": {clientSecret},
		"username":      {user.Email},
		"password":      {password},
		"scope":         {"openid"},
	})
	require.NotNil(t, data["refresh_token"], "the ROPC grant must return a refresh token")
	rt1 := data["refresh_token"].(string)

	// The shape that makes this case distinct: no code row behind the family.
	row1 := refreshTokenRowByJTI(t, rt1)
	require.False(t, row1.CodeID.Valid, "a ROPC refresh token must have no code_id")
	require.NotEmpty(t, row1.FirstRefreshTokenJTI, "the family identifier must still be stamped")

	rt2 := rotateRefreshToken(t, httpClient, client.ClientIdentifier, clientSecret, rt1)
	require.False(t, refreshTokenRowByJTI(t, rt2).Revoked, "the ROPC successor must start out live")

	status, body := replayRefreshToken(t, httpClient, client.ClientIdentifier, clientSecret, rt1)
	assertRefusedAsInvalidGrant(t, status, body, "a replayed ROPC refresh token")

	assert.True(t, refreshTokenRowByJTI(t, rt2).Revoked,
		"replaying a retired ROPC token must revoke the live successor")
}

// TestToken_Refresh_Replay_RepeatIsANoOp pins that containment is idempotent: a family with
// nothing left to revoke changes nothing on a further replay.
//
// updated_at is the assertion that carries weight. Both rows are already revoked, so the
// `revoked = false` predicate matches nothing and no row is touched; if the statement had
// matched, it would have bumped the timestamp. That is also what makes the zero count
// meaningful, since the count is what gates the audit event and stops a client from
// amplifying the log by replaying repeatedly.
//
// The ABSENCE of a second audit event is asserted at the unit tier
// (TestHandleTokenPost_Refresh_Replay_AuditsContainment and the already-revoked subtest),
// not here: this tier cannot see the audit logger.
func TestToken_Refresh_Replay_RepeatIsANoOp(t *testing.T) {
	clientSecret := fake.Password(32)
	httpClient, code := createAuthCode(t, clientSecret, "openid profile email")

	rt1 := exchangeAuthCode(t, httpClient, code.Client.ClientIdentifier, clientSecret,
		code.Code, code.RedirectURI, testCodeVerifier)
	rt2 := rotateRefreshToken(t, httpClient, code.Client.ClientIdentifier, clientSecret, rt1)

	// First replay: this is the one that contains the family.
	status, body := replayRefreshToken(t, httpClient, code.Client.ClientIdentifier, clientSecret, rt1)
	assertRefusedAsInvalidGrant(t, status, body, "the first replay")

	before, err := database.GetRefreshTokensByCodeID(context.Background(), nil, code.ID)
	require.NoError(t, err)
	require.NotEmpty(t, before)
	snapshot := make(map[int64]record.RefreshToken, len(before))
	for _, rt := range before {
		require.Truef(t, rt.Revoked, "every family member must be revoked after the first replay (id %d)", rt.ID)
		snapshot[rt.ID] = *rt
	}

	// Second replay of the same token, and a replay of the already-contained successor.
	status, body = replayRefreshToken(t, httpClient, code.Client.ClientIdentifier, clientSecret, rt1)
	assertRefusedAsInvalidGrant(t, status, body, "a repeated replay")
	status, body = replayRefreshToken(t, httpClient, code.Client.ClientIdentifier, clientSecret, rt2)
	assertRefusedAsInvalidGrant(t, status, body, "a replay of the contained successor")

	after, err := database.GetRefreshTokensByCodeID(context.Background(), nil, code.ID)
	require.NoError(t, err)
	require.Len(t, after, len(before), "no row may be added or removed by a repeated replay")

	for _, rt := range after {
		was, ok := snapshot[rt.ID]
		require.Truef(t, ok, "unexpected new refresh token row %d", rt.ID)
		assert.Equalf(t, was.Revoked, rt.Revoked, "row %d changed its revoked state", rt.ID)
		assert.Truef(t, was.UpdatedAt.Time.Equal(rt.UpdatedAt.Time),
			"row %d was written again by a no-op containment (updated_at %v -> %v)",
			rt.ID, was.UpdatedAt.Time, rt.UpdatedAt.Time)
	}
}

// TestToken_Refresh_Replay_ContainsFamilyAfterPermissionRemoved pins #910 end to end for a
// permission removed after rotation: replaying the retired token must be answered as a replay
// rather than with the missing-permission refusal, must revoke the live successor (proven both by
// its row and by presenting it with scope=openid, which would otherwise still succeed), must leave
// a second family on the same browser session untouched, and must record
// refresh_token_replay_detected.
func TestToken_Refresh_Replay_ContainsFamilyAfterPermissionRemoved(t *testing.T) {
	requireDatabaseAuditLogs(t)
	ctx := context.Background()

	res := &record.Resource{
		ResourceIdentifier: "replay-perm-res-" + fake.LetterN(8),
		Description:        "Replay permission test resource",
	}
	require.NoError(t, database.CreateResource(ctx, nil, res))
	t.Cleanup(func() { _ = database.DeleteResource(ctx, nil, res.ID) })

	perm := &record.Permission{
		PermissionIdentifier: "read",
		Description:          "Read permission",
		ResourceID:           res.ID,
	}
	require.NoError(t, database.CreatePermission(ctx, nil, perm))

	password := fake.Password(12)
	passwordHashed := hashTestPassword(t, password)
	user := &record.User{
		Subject:      fake.UUID(),
		Enabled:      true,
		Email:        fake.Email(),
		PasswordHash: passwordHashed,
	}
	require.NoError(t, database.CreateUser(ctx, nil, user))
	t.Cleanup(func() { _ = database.DeleteUser(ctx, nil, user.ID) })

	userPerm := &record.UserPermission{UserID: user.ID, PermissionID: perm.ID}
	require.NoError(t, database.CreateUserPermission(ctx, nil, userPerm))

	permScope := res.ResourceIdentifier + ":" + perm.PermissionIdentifier
	secretA := fake.Password(32)
	httpClient, codeA := createAuthCode(t, secretA, "openid "+permScope,
		authCodeOptions{user: user, userPassword: password})
	t.Cleanup(func() { _ = database.DeleteClient(ctx, nil, codeA.Client.ID) })

	secretB := fake.Password(32)
	clientB, redirectB, rawCodeB := codeOnSameSessionForNewClient(t, httpClient, secretB, "openid profile")
	t.Cleanup(func() { _ = database.DeleteClient(ctx, nil, clientB.ID) })

	storedCodeA, err := database.GetCodeByID(ctx, nil, codeA.ID)
	require.NoError(t, err)
	storedCodeB := loadCodeFromDatabase(t, rawCodeB)
	require.Equal(t, storedCodeA.SessionIdentifier, storedCodeB.SessionIdentifier,
		"both grants must share one browser session")

	rtA1 := exchangeAuthCode(t, httpClient, codeA.Client.ClientIdentifier, secretA,
		codeA.Code, codeA.RedirectURI, testCodeVerifier)
	rtB1 := exchangeAuthCode(t, httpClient, clientB.ClientIdentifier, secretB,
		rawCodeB, redirectB, testCodeVerifier+"-second-client")

	rtA2 := rotateRefreshToken(t, httpClient, codeA.Client.ClientIdentifier, secretA, rtA1)
	require.True(t, refreshTokenRowByJTI(t, rtA1).Revoked, "rtA1 must be retired after rotation")
	require.False(t, refreshTokenRowByJTI(t, rtA2).Revoked, "rtA2 must start out live")
	require.Contains(t, refreshTokenRowByJTI(t, rtA2).Scope, permScope)

	// Remove the user's permission after rotation.
	require.NoError(t, database.DeleteUserPermission(ctx, nil, userPerm.ID))

	// Replay the retired token without narrowing scope (so the grant still carries permScope).
	status, body, reqID := postTokenWithRequestID(t, httpClient, url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {codeA.Client.ClientIdentifier},
		"client_secret": {secretA},
		"refresh_token": {rtA1},
	})
	assertRefusedAsInvalidGrant(t, status, body, "a replayed retired token after permission removal")
	assert.Equal(t, "This refresh token has been revoked.", body["error_description"])

	// The successor must be revoked, shown both by its row and by presenting it with scope=openid,
	// a scope the user still holds so the old behavior would have let it refresh.
	assert.True(t, refreshTokenRowByJTI(t, rtA2).Revoked,
		"replaying the retired token must revoke the live successor")
	succStatus, succBody, _ := postTokenWithRequestID(t, httpClient, url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {codeA.Client.ClientIdentifier},
		"client_secret": {secretA},
		"refresh_token": {rtA2},
		"scope":         {"openid"},
	})
	assertRefusedAsInvalidGrant(t, succStatus, succBody, "the contained successor presented with scope=openid")
	assert.Equal(t, "This refresh token has been revoked.", succBody["error_description"])

	// Replay audit entry recorded for the replay request.
	row := storedRow(t, audit.EventRefreshTokenReplayDetected, reqID)
	var details map[string]any
	require.NoError(t, json.Unmarshal([]byte(row.Details), &details))
	assert.Equal(t, refreshTokenJTI(t, rtA1), details["presented_refresh_token_jti"])
	assert.Equal(t, refreshTokenRowByJTI(t, rtA1).FirstRefreshTokenJTI, details["first_refresh_token_jti"])
	assert.InDelta(t, float64(1), details["revoked_count"], 0)
	assert.Equal(t, codeA.Client.ID, int64(details["client_id"].(float64)))
	assert.Equal(t, user.ID, int64(details["user_id"].(float64)))
	assert.Equal(t, "auth_code", details["flow"])

	// Second family on the same browser session stays untouched and keeps rotating.
	assert.False(t, refreshTokenRowByJTI(t, rtB1).Revoked,
		"the second family on the same browser session must stay live")
	rtB2 := rotateRefreshToken(t, httpClient, clientB.ClientIdentifier, secretB, rtB1)
	require.NotEqual(t, rtB1, rtB2, "the second family must still rotate")
}

// TestToken_Refresh_Replay_ContainsFamilyWithScopeBeyondGrant pins #910 end to end for a replay
// carrying a scope beyond the grant: the request must be answered as a replay rather than
// invalid_scope, must revoke the live successor (proven both by its row and by presenting it with
// scope=openid), must leave a second family on the same browser session untouched, and must record
// refresh_token_replay_detected and no token_scope_denied.
func TestToken_Refresh_Replay_ContainsFamilyWithScopeBeyondGrant(t *testing.T) {
	requireDatabaseAuditLogs(t)
	ctx := context.Background()

	secretA := fake.Password(32)
	httpClient, codeA := createAuthCode(t, secretA, "openid profile")
	t.Cleanup(func() { _ = database.DeleteClient(ctx, nil, codeA.Client.ID) })

	secretB := fake.Password(32)
	clientB, redirectB, rawCodeB := codeOnSameSessionForNewClient(t, httpClient, secretB, "openid")
	t.Cleanup(func() { _ = database.DeleteClient(ctx, nil, clientB.ID) })

	storedCodeA, err := database.GetCodeByID(ctx, nil, codeA.ID)
	require.NoError(t, err)
	storedCodeB := loadCodeFromDatabase(t, rawCodeB)
	require.Equal(t, storedCodeA.SessionIdentifier, storedCodeB.SessionIdentifier,
		"both grants must share one browser session")

	rtA1 := exchangeAuthCode(t, httpClient, codeA.Client.ClientIdentifier, secretA,
		codeA.Code, codeA.RedirectURI, testCodeVerifier)
	rtB1 := exchangeAuthCode(t, httpClient, clientB.ClientIdentifier, secretB,
		rawCodeB, redirectB, testCodeVerifier+"-second-client")

	rtA2 := rotateRefreshToken(t, httpClient, codeA.Client.ClientIdentifier, secretA, rtA1)
	require.True(t, refreshTokenRowByJTI(t, rtA1).Revoked, "rtA1 must be retired after rotation")
	require.False(t, refreshTokenRowByJTI(t, rtA2).Revoked, "rtA2 must start out live")

	// Replay the retired token with a scope ('email') beyond the grant ("openid profile").
	status, body, reqID := postTokenWithRequestID(t, httpClient, url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {codeA.Client.ClientIdentifier},
		"client_secret": {secretA},
		"refresh_token": {rtA1},
		"scope":         {"openid email"},
	})
	assertRefusedAsInvalidGrant(t, status, body, "a replayed retired token with scope beyond the grant")
	assert.Equal(t, "This refresh token has been revoked.", body["error_description"])

	// The successor must be revoked, proven both by its row and by presenting it with scope=openid.
	assert.True(t, refreshTokenRowByJTI(t, rtA2).Revoked,
		"replaying the retired token must revoke the live successor")
	succStatus, succBody, _ := postTokenWithRequestID(t, httpClient, url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {codeA.Client.ClientIdentifier},
		"client_secret": {secretA},
		"refresh_token": {rtA2},
		"scope":         {"openid"},
	})
	assertRefusedAsInvalidGrant(t, succStatus, succBody, "the contained successor presented with scope=openid")
	assert.Equal(t, "This refresh token has been revoked.", succBody["error_description"])

	// Replay audit entry recorded, and no token_scope_denied for the replay request.
	row := storedRow(t, audit.EventRefreshTokenReplayDetected, reqID)
	var details map[string]any
	require.NoError(t, json.Unmarshal([]byte(row.Details), &details))
	assert.Equal(t, refreshTokenJTI(t, rtA1), details["presented_refresh_token_jti"])
	assert.Equal(t, refreshTokenRowByJTI(t, rtA1).FirstRefreshTokenJTI, details["first_refresh_token_jti"])
	assert.InDelta(t, float64(1), details["revoked_count"], 0)
	assert.Equal(t, codeA.Client.ID, int64(details["client_id"].(float64)))
	assert.Equal(t, codeA.User.ID, int64(details["user_id"].(float64)))
	assert.Equal(t, "auth_code", details["flow"])
	assertNoAuditEvent(t, audit.EventTokenScopeDenied, reqID)

	// Second family on the same browser session stays untouched and keeps rotating.
	assert.False(t, refreshTokenRowByJTI(t, rtB1).Revoked,
		"the second family on the same browser session must stay live")
	rtB2 := rotateRefreshToken(t, httpClient, clientB.ClientIdentifier, secretB, rtB1)
	require.NotEqual(t, rtB1, rtB2, "the second family must still rotate")
}
