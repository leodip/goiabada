package integration

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/otp/otptest"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/hashutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// GET /api/v1/account/recovery-codes is Tier 1; POST and DELETE are Tier 2b (Trusted First-Party
// only, fresh RFC 9470 confirmation, no password body, #1278).
const recoveryCodesURL = "/api/v1/account/recovery-codes"

// enableOTPForRecoveryCodesTest turns two-factor authentication on for the account user through the
// account API and answers the set the enable created.
func enableOTPForRecoveryCodesTest(t *testing.T, accessToken string, userID int64) []string {
	t.Helper()
	setUserPasswordForOTP(t, userID, "Correct1!")
	resetOTPStateForTest(t, userID)
	secret := getOTPEnrollment(t, accessToken).SecretKey
	status, body := putAccountOTP(t, accessToken, api.UpdateAccountOTPRequest{
		Enabled: true, OTPCode: otptest.Code(t, secret, time.Now()),
	})
	require.Equal(t, http.StatusOK, status, body)
	var enabled api.UpdateAccountOTPResponse
	require.NoError(t, json.Unmarshal([]byte(body), &enabled))
	require.Len(t, enabled.RecoveryCodes, 10)
	t.Cleanup(func() {
		resetOTPStateForTest(t, userID)
		_, deleteErr := database.DeleteUserRecoveryCodes(context.Background(), nil, userID)
		require.NoError(t, deleteErr)
	})
	return enabled.RecoveryCodes
}

func getRecoveryCodesRemaining(t *testing.T, accessToken string) int {
	t.Helper()
	return recoveryStatus(t, accessToken).Remaining
}

func recoveryStatus(t *testing.T, accessToken string) api.AccountRecoveryCodesResponse {
	t.Helper()
	resp := makeAPIRequest(t, "GET", appConfig.AuthServer.BaseURL+recoveryCodesURL, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(body))
	var got api.AccountRecoveryCodesResponse
	require.NoError(t, json.Unmarshal(body, &got))
	return got
}

func postRecoveryCodes(t *testing.T, accessToken string) (int, []byte) {
	t.Helper()
	resp := makeAPIRequest(t, "POST", appConfig.AuthServer.BaseURL+recoveryCodesURL, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, body
}

// claimRecoveryCodeForTest spends one code the way a sign-in does, by its hash, and says whether
// the set held it unused.
func claimRecoveryCodeForTest(t *testing.T, userID int64, code string) bool {
	t.Helper()
	used, err := database.TryUseUserRecoveryCode(context.Background(), nil, userID,
		hashutil.HashString(strings.ReplaceAll(code, "-", "")))
	require.NoError(t, err)
	return used
}

func TestAPIAccountRecoveryCodesGet_CountsTheUnusedCodes(t *testing.T) {
	accessToken, _ := consoleAccountUser(t, "Correct1!")
	userID := getAccountUserID(t, accessToken)
	codes := enableOTPForRecoveryCodesTest(t, accessToken, userID)

	assert.Equal(t, 10, getRecoveryCodesRemaining(t, accessToken), "a new set has ten unused codes")

	require.True(t, claimRecoveryCodeForTest(t, userID, codes[0]))
	require.True(t, claimRecoveryCodeForTest(t, userID, codes[1]))
	assert.Equal(t, 8, getRecoveryCodesRemaining(t, accessToken), "a used code is not counted")

	resp := makeAPIRequest(t, "GET", appConfig.AuthServer.BaseURL+recoveryCodesURL, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
}

// A new set replaces the old one at once: every old code stops working, used or not, and the ten
// new ones are the user's set. It ends no session and moves no generation, since the authenticator
// did not change (#257 decision 8).
func TestAPIAccountRecoveryCodesPost_ReplacesTheSet(t *testing.T) {
	accessToken, _ := consoleAccountUser(t, "Correct1!")
	userID := getAccountUserID(t, accessToken)
	oldCodes := enableOTPForRecoveryCodesTest(t, accessToken, userID)
	require.True(t, claimRecoveryCodeForTest(t, userID, oldCodes[0]))

	before, err := database.GetUserByID(context.Background(), nil, userID)
	require.NoError(t, err)
	extra := seedExtraSessionForOTPTest(t, userID)

	status, body := postRecoveryCodes(t, accessToken)
	require.Equal(t, http.StatusOK, status, string(body))
	var created api.CreateAccountRecoveryCodesResponse
	require.NoError(t, json.Unmarshal(body, &created))
	require.Len(t, created.RecoveryCodes, 10)
	for _, code := range created.RecoveryCodes {
		assert.Regexp(t, `^[0-9a-hjkmnp-tv-z]{4}(-[0-9a-hjkmnp-tv-z]{4}){5}$`, code)
		assert.NotContains(t, oldCodes, code)
	}

	assert.Equal(t, 10, getRecoveryCodesRemaining(t, accessToken), "the new set is ten unused codes")
	assert.False(t, claimRecoveryCodeForTest(t, userID, oldCodes[1]), "an unused code of the old set stops working")
	assert.True(t, claimRecoveryCodeForTest(t, userID, created.RecoveryCodes[3]), "a code of the new set works")

	after, err := database.GetUserByID(context.Background(), nil, userID)
	require.NoError(t, err)
	assert.Equal(t, before.Level2Generation, after.Level2Generation, "a new set moves no generation")
	assert.True(t, after.OTPEnabled, "the authenticator is left as it is")
	reloaded, err := database.GetUserSessionByID(context.Background(), nil, extra.ID)
	require.NoError(t, err)
	require.NotNil(t, reloaded, "a new set ends no session")
	assert.Equal(t, after.Level2Generation, reloaded.Level2Generation, "the session owes no re-prompt")
	assert.Equal(t, "pwd otp", reloaded.AuthMethods, "the session keeps its second factor")
	assert.Equal(t, 9, getRecoveryCodesRemaining(t, accessToken), "the caller's own token still works")
}

func TestAPIAccountRecoveryCodesPost_PasswordFieldIsRefused(t *testing.T) {
	accessToken, _ := consoleAccountUser(t, "Correct1!")
	userID := getAccountUserID(t, accessToken)
	codes := enableOTPForRecoveryCodesTest(t, accessToken, userID)

	resp := makeAPIRequest(t, "POST", appConfig.AuthServer.BaseURL+recoveryCodesURL, accessToken, map[string]any{"password": "Correct1!"})
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var errResp api.ErrorResponse
	require.NoError(t, json.Unmarshal(body, &errResp))
	assert.Equal(t, "PASSWORD_FIELD_NOT_ACCEPTED", errResp.ErrorCode)
	assert.NotContains(t, string(body), "recoveryCodes")
	assert.True(t, claimRecoveryCodeForTest(t, userID, codes[0]), "the set is left as it was")
}

func TestAPIAccountRecoveryCodesPost_NoAuthenticatorIsRefused(t *testing.T) {
	accessToken, _ := consoleAccountUser(t, "Correct1!")
	userID := getAccountUserID(t, accessToken)
	resetOTPStateForTest(t, userID)

	status, body := postRecoveryCodes(t, accessToken)
	assert.Equal(t, http.StatusBadRequest, status)
	var errResp api.ErrorResponse
	require.NoError(t, json.Unmarshal(body, &errResp))
	assert.Equal(t, "TWO_FACTOR_NOT_ENABLED", errResp.ErrorCode)
	assert.Equal(t, 0, unusedRecoveryCodesForTest(t, userID), "no set is created without an authenticator")
}

func TestAPIAccountRecoveryCodes_ClientAccessAndDeletion(t *testing.T) {
	requireDatabaseAuditLogsEnabled(t)
	useMailpitSMTP(t)
	other, user := getUserAccessTokenWithAccountScope(t)
	givePassword(t, user, "Correct1!")
	tfp := trustedFirstPartyAccountToken(t, user, "Correct1!")
	stored, err := database.GetUserByID(t.Context(), nil, user.ID)
	require.NoError(t, err)
	stored.EmailVerified = true
	giveAuthenticator(t, stored)
	giveRecoveryCodes(t, user.ID)
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		resp := makeAPIRequest(t, method, appConfig.AuthServer.BaseURL+"/api/v1/account/otp/recovery-codes", tfp, nil)
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	}
	status, body := postRecoveryCodes(t, other)
	require.Equal(t, http.StatusForbidden, status, string(body))
	assert.Contains(t, string(body), "CLIENT_NOT_ALLOWED")
	assert.Empty(t, auditEventsOfTypeForUser(t, user.ID, audit.EventRecoveryCodesCreated))

	// GET is Tier 1 so a non-TFP client can read status.
	assert.Equal(t, api.AccountRecoveryCodesResponse{Eligible: true, Total: 10, Remaining: 10}, recoveryStatus(t, other))

	// DELETE is Tier 2b so a non-TFP client is refused.
	delOther := makeAPIRequest(t, http.MethodDelete, appConfig.AuthServer.BaseURL+recoveryCodesURL, other, nil)
	rawOther, readErr := io.ReadAll(delOther.Body)
	_ = delOther.Body.Close()
	require.NoError(t, readErr)
	require.Equal(t, http.StatusForbidden, delOther.StatusCode, string(rawOther))
	assert.Contains(t, string(rawOther), "CLIENT_NOT_ALLOWED")

	// DELETE with a password field is refused loudly.
	delWithPwd := makeAPIRequest(t, http.MethodDelete, appConfig.AuthServer.BaseURL+recoveryCodesURL, tfp, map[string]any{"password": "Correct1!"})
	rawPwd, readErr := io.ReadAll(delWithPwd.Body)
	_ = delWithPwd.Body.Close()
	require.NoError(t, readErr)
	require.Equal(t, http.StatusBadRequest, delWithPwd.StatusCode, string(rawPwd))
	assert.Contains(t, string(rawPwd), "PASSWORD_FIELD_NOT_ACCEPTED")

	// DELETE with empty body succeeds for the Trusted First-Party client.
	delResp := makeAPIRequest(t, http.MethodDelete, appConfig.AuthServer.BaseURL+recoveryCodesURL, tfp, nil)
	rawDel, readErr := io.ReadAll(delResp.Body)
	_ = delResp.Body.Close()
	require.NoError(t, readErr)
	require.Equal(t, http.StatusOK, delResp.StatusCode, string(rawDel))
	assert.JSONEq(t, `{"success":true}`, string(rawDel))

	assert.Equal(t, api.AccountRecoveryCodesResponse{Eligible: true}, recoveryStatus(t, other))
	assert.Len(t, auditEventsOfTypeForUser(t, user.ID, audit.EventRecoveryCodesDeleted), 1)
	require.Len(t, awaitMailWithSubject(t, user.Email, "Your recovery codes were removed", 1), 1)

	status, body = postRecoveryCodes(t, tfp)
	require.Equal(t, http.StatusOK, status, string(body))
	assert.Len(t, auditEventsOfTypeForUser(t, user.ID, audit.EventRecoveryCodesCreated), 1)
	require.Len(t, awaitMailWithSubject(t, user.Email, recoveryCodesCreatedSubjectEn, 1), 1)
	assert.Len(t, sentTo(t, user.Email), 2)
	assert.Equal(t, 10, getRecoveryCodesRemaining(t, other))
	after, err := database.GetUserByID(t.Context(), nil, user.ID)
	require.NoError(t, err)
	assert.Equal(t, stored.Level2Generation, after.Level2Generation)
}
