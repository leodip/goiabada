package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/securerandom"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Decision 5 at refresh (#949): a live password-grant refresh token whose user already has an
// authenticator (the state an upgrade leaves behind) is refused 400 invalid_grant, "The refresh
// token is invalid.", without revoking or spending the token, so removing the authenticator lets
// it refresh again. The refusal applies to a live token only, after the replay hand-over, so a
// retired token of such a family presented again still revokes its live successor and is audited
// as a replay. A browser sign-in's refresh token of the same user is never refused for it.

// seedPreUpgradeTwoFactorUser turns otp_enabled on directly on the user's row without going
// through otpcredential.Establish, leaving any live password-grant family intact, the exact state
// an upgrade from an earlier release leaves behind.
func seedPreUpgradeTwoFactorUser(t *testing.T, userID int64) {
	t.Helper()
	ctx := context.Background()
	u, err := database.GetUserByID(ctx, nil, userID)
	require.NoError(t, err)
	require.NotNil(t, u)

	encryptedSecret, err := dataCipher.Encrypt("JBSWY3DPEHPK3PXP")
	require.NoError(t, err)
	u.OTPEnabled = true
	u.OTPSecretEncrypted = encryptedSecret
	require.NoError(t, database.UpdateUser(ctx, nil, u))
}

func TestToken_Refresh_PasswordGrant_RefusedWhileUserHasAuthenticator(t *testing.T) {
	requireDatabaseAuditLogs(t)
	ctx := context.Background()
	adminToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(ctx, nil, adminClient.ID) })

	password := fake.Password(12)
	accountToken, user := consoleAccountUser(t, password)
	t.Cleanup(func() { _ = database.DeleteUser(ctx, nil, user.ID) })

	ropcSecret := securerandom.String(60)
	ropcClient := createROPCClient(t, ropcSecret, false)
	t.Cleanup(func() { _ = database.DeleteClient(ctx, nil, ropcClient.ID) })

	browserClient, browserSecret, browserRedirectURI := createBrowserClientForOTPTest(t, adminToken, "")

	// Mint a password-grant refresh token and rotate it once, leaving rt1 retired and rt2 live,
	// and mint a browser sign-in refresh token for the same user.
	_, rt1 := issuePasswordGrantTokens(t, ropcClient.ClientIdentifier, ropcSecret, user.Email, password, "openid")
	httpClient := createHTTPClient(t)
	rt2 := rotateRefreshToken(t, httpClient, ropcClient.ClientIdentifier, ropcSecret, rt1)
	require.False(t, refreshTokenRowByJTI(t, rt2).Revoked, "rt2 must start out live")

	_, browserRefresh := issueBrowserSignInTokens(t, browserClient, browserSecret, browserRedirectURI, user, password)

	// Simulate the pre-upgrade state: user has an authenticator while holding a live password-grant family.
	seedPreUpgradeTwoFactorUser(t, user.ID)
	require.False(t, refreshTokenRowByJTI(t, rt2).Revoked, "pre-upgrade fixture must leave rt2 live")

	// Live password-grant refresh is refused with the generic invalid_grant description.
	status, body, reqID := postTokenWithRequestID(t, httpClient, url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {ropcClient.ClientIdentifier},
		"client_secret": {ropcSecret},
		"refresh_token": {rt2},
	})
	assertRefusedAsInvalidGrant(t, status, body, "a live password-grant refresh token while user has an authenticator")
	assert.Equal(t, "The refresh token is invalid.", body["error_description"])

	// The refusal revokes nothing and spends nothing: rt2 stays unrevoked and its family unrecorded.
	row2 := refreshTokenRowByJTI(t, rt2)
	assert.False(t, row2.Revoked, "refusing a live password-grant token for 2FA must not revoke it")
	_, _, familyRecorded := familyRevocationRecord(t, row2.FirstRefreshTokenJTI)
	assert.False(t, familyRecorded, "refusing a live password-grant token for 2FA must not record its family revoked")
	assertNoAuditEvent(t, audit.EventRefreshTokenReplayDetected, reqID)
	assertNoAuditEvent(t, audit.EventTokenIssuedRefreshTokenResponse, reqID)

	// A browser sign-in's refresh token of the same user still refreshes while the authenticator is on.
	browserStatus, browserBody := postRefreshTokenRequest(t, browserClient.ClientIdentifier, browserSecret, browserRefresh)
	require.Equal(t, http.StatusOK, browserStatus, "browser refresh token must still work while user has an authenticator: %v", browserBody)
	assert.NotEmpty(t, browserBody["access_token"])
	assert.NotEmpty(t, browserBody["refresh_token"])

	// Once the authenticator is removed, the unrevoked password-grant token refreshes again.
	disableStatus, disableBody := putAccountOTP(t, accountToken, api.UpdateAccountOTPRequest{
		Enabled:  false,
		Password: password,
	})
	require.Equal(t, http.StatusOK, disableStatus, "removing the authenticator must succeed: %s", disableBody)

	afterStatus, afterBody := postRefreshTokenRequest(t, ropcClient.ClientIdentifier, ropcSecret, rt2)
	require.Equal(t, http.StatusOK, afterStatus, "password-grant refresh token must refresh once authenticator is removed: %v", afterBody)
	assert.NotEmpty(t, afterBody["access_token"])
	assert.NotEmpty(t, afterBody["refresh_token"])
	assert.NotEqual(t, rt2, afterBody["refresh_token"])
	assert.True(t, refreshTokenRowByJTI(t, rt2).Revoked, "rt2 must be rotated once it succeeds")
}

func TestToken_Refresh_PasswordGrant_ReplayStillContainsFamilyWhileUserHasAuthenticator(t *testing.T) {
	requireDatabaseAuditLogs(t)
	ctx := context.Background()
	adminToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(ctx, nil, adminClient.ID) })

	password := fake.Password(12)
	accountToken, user := consoleAccountUser(t, password)
	t.Cleanup(func() { _ = database.DeleteUser(ctx, nil, user.ID) })

	ropcSecret := securerandom.String(60)
	ropcClient := createROPCClient(t, ropcSecret, false)
	t.Cleanup(func() { _ = database.DeleteClient(ctx, nil, ropcClient.ID) })

	browserClient, browserSecret, browserRedirectURI := createBrowserClientForOTPTest(t, adminToken, "")

	// Build a password-grant family with a retired parent (rt1) and a live successor (rt2),
	// plus a browser sign-in grant for the same user.
	_, rt1 := issuePasswordGrantTokens(t, ropcClient.ClientIdentifier, ropcSecret, user.Email, password, "openid")
	httpClient := createHTTPClient(t)
	rt2 := rotateRefreshToken(t, httpClient, ropcClient.ClientIdentifier, ropcSecret, rt1)
	require.True(t, refreshTokenRowByJTI(t, rt1).Revoked, "rt1 must be retired after rotation")
	require.False(t, refreshTokenRowByJTI(t, rt2).Revoked, "rt2 must start out live")

	_, browserRefresh := issueBrowserSignInTokens(t, browserClient, browserSecret, browserRedirectURI, user, password)

	// Simulate the pre-upgrade state: user has an authenticator while holding that live password-grant family.
	seedPreUpgradeTwoFactorUser(t, user.ID)

	// Replaying the retired token rt1 must reach replay containment rather than the live-token 2FA refusal.
	status, body, reqID := postTokenWithRequestID(t, httpClient, url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {ropcClient.ClientIdentifier},
		"client_secret": {ropcSecret},
		"refresh_token": {rt1},
	})
	assertRefusedAsInvalidGrant(t, status, body, "a replayed retired password-grant token while user has an authenticator")
	assert.Equal(t, "This refresh token has been revoked.", body["error_description"])

	// Containment must have revoked the live successor and recorded the family revoked as a replay.
	row1 := refreshTokenRowByJTI(t, rt1)
	row2 := refreshTokenRowByJTI(t, rt2)
	assert.True(t, row2.Revoked, "replaying the retired password-grant token must revoke its live successor")
	reason, _, found := familyRevocationRecord(t, row1.FirstRefreshTokenJTI)
	require.True(t, found, "replay containment must record the family as revoked")
	assert.Equal(t, "refresh_token_replay", reason)

	// And the replay must be audited as refresh_token_replay_detected.
	auditRow := storedRow(t, audit.EventRefreshTokenReplayDetected, reqID)
	var details map[string]any
	require.NoError(t, json.Unmarshal([]byte(auditRow.Details), &details))
	assert.Equal(t, refreshTokenJTI(t, rt1), details["presented_refresh_token_jti"])
	assert.Equal(t, row1.FirstRefreshTokenJTI, details["first_refresh_token_jti"])
	assert.InDelta(t, float64(1), details["revoked_count"], 0)
	assert.Equal(t, ropcClient.ID, int64(details["client_id"].(float64)))
	assert.Equal(t, user.ID, int64(details["user_id"].(float64)))
	assert.Equal(t, "ropc", details["flow"])

	// Even after removing the authenticator, the contained successor stays permanently revoked.
	disableStatus, disableBody := putAccountOTP(t, accountToken, api.UpdateAccountOTPRequest{
		Enabled:  false,
		Password: password,
	})
	require.Equal(t, http.StatusOK, disableStatus, "removing the authenticator must succeed: %s", disableBody)

	succStatus, succBody := postRefreshTokenRequest(t, ropcClient.ClientIdentifier, ropcSecret, rt2)
	assertRefusedAsInvalidGrant(t, succStatus, succBody, "the contained password-grant successor after removing 2FA")
	assert.Equal(t, "This refresh token has been revoked.", succBody["error_description"])

	// The user's browser sign-in grant was untouched and still refreshes.
	browserStatus, browserBody := postRefreshTokenRequest(t, browserClient.ClientIdentifier, browserSecret, browserRefresh)
	require.Equal(t, http.StatusOK, browserStatus, "browser refresh token must stay live: %v", browserBody)
	assert.NotEmpty(t, browserBody["access_token"])
}
