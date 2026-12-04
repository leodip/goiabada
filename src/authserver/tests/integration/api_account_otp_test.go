package integration

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/otp"
	"github.com/leodip/goiabada/authserver/internal/otp/otptest"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/hashutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// setUserPasswordForOTP gives a user a known password, so the OTP endpoint's password check can be
// satisfied. It writes the hash directly.
//
// DO NOT change this back to the admin API (PUT /api/v1/admin/users/{id}/password). It used to do
// that, and #106 made it a credential change: setting a password now advances the user's
// authentication generation, terminates their sessions and revokes their refresh tokens. Since
// every caller below already holds an access token for THIS user, going through that endpoint
// invalidates the very token the test is about to use, and all eight OTP cases fail with "Session
// has been terminated". That was the change working correctly, not a regression.
//
// The subject of these tests is the OTP endpoint, so the password is fixture setup and must not
// have side effects of its own.
func setUserPasswordForOTP(t *testing.T, userID int64, newPassword string) {
	t.Helper()

	user, err := database.GetUserByID(context.Background(), nil, userID)
	require.NoError(t, err)
	if user == nil {
		t.Fatalf("user %d not found", userID)
	}

	hash, err := passwordhash.Hash(newPassword)
	require.NoError(t, err)
	user.PasswordHash = hash
	err = database.UpdateUser(context.Background(), nil, user)
	require.NoError(t, err)

	// Verify password persisted and matches
	u2, err := database.GetUserByID(context.Background(), nil, userID)
	require.NoError(t, err)
	assert.True(t, passwordhash.Verify(u2.PasswordHash, newPassword), "password hash should match new password")
}

// helper: get current account user id via profile for a given access token
func getAccountUserID(t *testing.T, accessToken string) int64 {
	url := appConfig.AuthServer.BaseURL + "/api/v1/account/profile"
	resp := makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("failed to get account profile, status=%d body=%s", resp.StatusCode, string(body))
	}
	var getResp api.GetUserResponse
	err := json.NewDecoder(resp.Body).Decode(&getResp)
	assert.NoError(t, err)
	return getResp.User.ID
}

// putAccountOTP submits one PUT /api/v1/account/otp and returns its status together with the
// response body, so the #111 reset cases can drive several enables and disables in a row without
// repeating the request shape or asserting an outcome the caller has not chosen.
func putAccountOTP(t *testing.T, accessToken string, reqBody api.UpdateAccountOTPRequest) (int, string) {
	t.Helper()

	url := appConfig.AuthServer.BaseURL + "/api/v1/account/otp"
	resp := makeAPIRequest(t, "PUT", url, accessToken, reqBody)
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, string(body)
}

// skipIfOTPCodeOutsideWindow skips when code no longer matches secret at this instant. The reset
// cases below submit one code across several endpoint calls, and a period boundary crossed
// mid-test takes that code out of the acceptance window: the enable then fails because the matcher
// refused the code, not because the marker was never reset. Without this guard such a run reads as
// a reset regression, which is a case failing for the wrong reason (#111).
func skipIfOTPCodeOutsideWindow(t *testing.T, secret string, code string) {
	t.Helper()

	if _, match := otp.MatchStep(code, secret, time.Now().UTC()); match != otp.Matched {
		t.Skip("the code fell outside the acceptance window before the re-enable, so the matcher " +
			"would refuse it for a reason unrelated to the reset")
	}
}

// wrongOTPCodeFor is six digits that pass the handler's shape checks and that the matcher refuses for
// this secret at this instant, so a case asserting "That code isn't right" fails only when the handler
// stops refusing a code it should refuse.
//
// A fixed literal cannot do this job. TOTP emits every six-digit value eventually, so a hardcoded
// "wrong" code is not wrong, it is one that has not come up yet: for JBSWY3DPEHPK3PXP the matcher
// accepts 222222 from 2026-12-04T22:43:00Z, 111111 from 2027-10-31T16:26:00Z and 000000 from
// 2028-04-13T15:03:00Z, and MatchStep accepts the previous step and tells the next one apart, so
// each answers as something other than a wrong code for about 90 seconds and again at every later
// step that produces it. Walking the candidates and asking the
// matcher is what makes the choice hold at any date. Same approach as wrongButWellFormedCode in
// handler_api_account_otp_test.go.
func wrongOTPCodeFor(t *testing.T, secret string) string {
	t.Helper()

	for _, candidate := range []string{"000000", "111111", "222222"} {
		if _, match := otp.MatchStep(candidate, secret, time.Now().UTC()); match == otp.NoMatch {
			return candidate
		}
	}

	t.Fatal("could not find a six-digit code that the secret refuses")
	return ""
}

// -----------------------------------------------------------------------------
// The enrollment contract (#247)
//
// The server issues the enrollment and enrolls that seed and no other. Every enable case below
// therefore starts by asking for one, which is what a caller now has to do, and the cases that
// exercise the boundaries of the pending window install one directly.

// getOTPEnrollment calls the issuing endpoint and returns what it answered. This is the only way a
// caller can obtain a seed the PUT will accept.
func getOTPEnrollment(t *testing.T, accessToken string) api.AccountOTPEnrollmentResponse {
	t.Helper()

	url := appConfig.AuthServer.BaseURL + "/api/v1/account/otp/enrollment"
	resp := makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected the enrollment to be issued, got %d. body: %s", resp.StatusCode, string(body))
	}

	var enrollment api.AccountOTPEnrollmentResponse
	assert.NoError(t, json.NewDecoder(resp.Body).Decode(&enrollment))
	return enrollment
}

// consoleAccountUser is a new user, given password, holding an Account API token issued to the
// admin console's own client: the only client handed a setup key and allowed to turn two-factor
// authentication on (#943 decisions 1 and 2). Every case that enrols through the API signs in this
// way, as the user of the Account page does.
func consoleAccountUser(t *testing.T, password string) (string, *record.User) {
	t.Helper()
	_, user := getUserAccessTokenWithAccountScope(t)
	givePassword(t, user, password)
	return consoleAccessToken(t, user, password), user
}

// resetOTPStateForTest returns the account user to "not enrolled, nothing pending". The cases share
// one user, so a pending enrollment left behind by an earlier case would decide a later one.
func resetOTPStateForTest(t *testing.T, userID int64) {
	t.Helper()

	user, err := database.GetUserByID(context.Background(), nil, userID)
	assert.NoError(t, err)
	user.OTPEnabled = false
	user.OTPSecretEncrypted = nil
	assert.NoError(t, database.UpdateUser(context.Background(), nil, user))
	assert.NoError(t, database.ClearPendingOTPEnrollment(context.Background(), nil, userID))
}

// installPendingEnrollmentForTest stages an enrollment as though the server had issued it at
// issuedAt, which is fixture setup no caller can perform: the issuing endpoint always stamps now,
// so an expired pending value cannot be reached through HTTP without waiting a quarter of an hour.
//
// It is the only place in this file that writes the pending columns. Every assertion below still
// observes the endpoints, never the row.
func installPendingEnrollmentForTest(t *testing.T, userID int64, keyURL string, issuedAt time.Time) {
	t.Helper()

	require.NoError(t, database.ClearPendingOTPEnrollment(context.Background(), nil, userID))

	ciphertext, err := dataCipher.Encrypt(keyURL)
	require.NoError(t, err)

	installed, err := database.TryInstallPendingOTPEnrollment(context.Background(), nil, userID, ciphertext, issuedAt,
		time.Now().UTC().Add(time.Hour))
	require.NoError(t, err)
	assert.True(t, installed, "the fixture must have installed the pending enrollment")
}

// newOTPKeyURLForTest mints a key with the server's own generator, for the cases that need to know
// the seed before the endpoint issues one. The secret is read back off the URL as an enrolment reads
// it, and the codes a case sends for it come from otptest, a second implementation, so the verifier
// is checked against an answer it did not compute (#646 decision 2).
func newOTPKeyURLForTest(t *testing.T, account string) (keyURL string, secret string) {
	t.Helper()

	keyURL, err := otp.NewKeyGenerator().GenerateKeyURL(account, "Goiabada")
	require.NoError(t, err)
	secret, err = otp.SecretFromKeyURL(keyURL)
	require.NoError(t, err)
	return keyURL, secret
}

// newOTPSecretForTest is newOTPKeyURLForTest's secret alone, for the cases that store the
// authenticator directly rather than stage an enrolment.
func newOTPSecretForTest(t *testing.T, account string) string {
	t.Helper()

	_, secret := newOTPKeyURLForTest(t, account)
	return secret
}

func TestAPIAccountOTPEnrollmentGet_Success(t *testing.T) {
	accessToken, _ := consoleAccountUser(t, "Correct1!")
	userID := getAccountUserID(t, accessToken)
	// Ensure OTP disabled on the account user
	u, _ := database.GetUserByID(context.Background(), nil, userID)
	u.OTPEnabled = false
	_ = database.UpdateUser(context.Background(), nil, u)

	url := appConfig.AuthServer.BaseURL + "/api/v1/account/otp/enrollment"
	resp := makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 200, got %d. body: %s", resp.StatusCode, string(body))
	}
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))

	var enr api.AccountOTPEnrollmentResponse
	err := json.NewDecoder(resp.Body).Decode(&enr)
	require.NoError(t, err)
	assert.NotEmpty(t, enr.Base64Image)
	assert.NotEmpty(t, enr.SecretKey)
}

func TestAPIAccountOTPEnrollmentGet_AlreadyEnabled(t *testing.T) {
	accessToken, _ := consoleAccountUser(t, "Correct1!")
	userID := getAccountUserID(t, accessToken)
	// Enable OTP on the account user directly
	u, _ := database.GetUserByID(context.Background(), nil, userID)
	u.OTPEnabled = true
	u.OTPSecretEncrypted = encryptOTPSecretForTest(t, "JBSWY3DPEHPK3PXP")
	_ = database.UpdateUser(context.Background(), nil, u)

	url := appConfig.AuthServer.BaseURL + "/api/v1/account/otp/enrollment"
	resp := makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var errResp api.ErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errResp)
	assert.Equal(t, "OTP is already enabled", errResp.ErrorDescription)
}

func TestAPIAccountOTPEnrollmentGet_UnauthorizedAndScope(t *testing.T) {
	url := appConfig.AuthServer.BaseURL + "/api/v1/account/otp/enrollment"

	// No token
	req, _ := http.NewRequest("GET", url, nil)
	httpClient := createHTTPClient(t)
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	body1, _ := io.ReadAll(resp.Body)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
	assert.Contains(t, string(body1), "Access token required.")

	// Invalid token
	resp2 := makeAPIRequest(t, "GET", url, "invalid-token", nil)
	defer func() { _ = resp2.Body.Close() }()
	assert.Equal(t, http.StatusUnauthorized, resp2.StatusCode)
	body2, _ := io.ReadAll(resp2.Body)
	assert.Contains(t, string(body2), "The access token is invalid.")

	// Insufficient scope
	tok := createClientCredentialsTokenWithoutRouteScope(t)
	resp3 := makeAPIRequest(t, "GET", url, tok, nil)
	defer func() { _ = resp3.Body.Close() }()
	assert.Equal(t, http.StatusForbidden, resp3.StatusCode)
	body3, _ := io.ReadAll(resp3.Body)
	assert.Contains(t, string(body3), "Insufficient scope.")
}

// -----------------------------------------------------------------------------
// The setup key answers only the admin console's own client (#943 decision 1)
//
// An application the user approved for authserver:manage-account holds a token the Account API
// answers, but the setup key is the secret the user's authenticator runs on, so only the console's
// Account page is handed it. Another client's token is refused as deletion and the data download
// refuse it, before the account is read or a key is issued.

// requireSetupKeyRefused asks for the setup key with accessToken and requires the console-client
// refusal: 403, CLIENT_NOT_ALLOWED and the insufficient_scope challenge, with no key in the answer.
// It answers the body, for the caller to look for a key it knows.
func requireSetupKeyRefused(t *testing.T, accessToken string) string {
	t.Helper()

	resp := makeAPIRequest(t, "GET", appConfig.AuthServer.BaseURL+"/api/v1/account/otp/enrollment", accessToken, nil)
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	require.Equal(t, http.StatusForbidden, resp.StatusCode, "body: %s", raw)
	assert.Equal(t, `Bearer realm="goiabada", error="insufficient_scope", error_description="This endpoint accepts only access tokens issued to the admin console's own client."`,
		resp.Header.Get("WWW-Authenticate"))
	var refusal api.ErrorResponse
	require.NoError(t, json.Unmarshal(raw, &refusal), "body: %s", raw)
	assert.Equal(t, "CLIENT_NOT_ALLOWED", refusal.ErrorCode)
	assert.Equal(t, "This endpoint accepts only access tokens issued to the admin console's own client.", refusal.ErrorDescription)
	assert.NotContains(t, string(raw), "secretKey")
	assert.NotContains(t, string(raw), "base64Image")
	return string(raw)
}

// Another client's token is refused the setup key the user's Account page holds, and the user's own
// enrolment is untouched: the console is handed the same key before and after, and enrols it.
func TestAPIAccountOTPEnrollmentGet_RefusesAnotherClientsToken(t *testing.T) {
	otherToken, user := getUserAccessTokenWithAccountScope(t)
	givePassword(t, user, "Correct1!")
	resetOTPStateForTest(t, user.ID)
	consoleToken := consoleAccessToken(t, user, "Correct1!")

	// Asked before the console has an enrolment pending, and again while one is.
	requireSetupKeyRefused(t, otherToken)
	before := getOTPEnrollment(t, consoleToken)
	require.NotEmpty(t, before.SecretKey)
	body := requireSetupKeyRefused(t, otherToken)
	assert.NotContains(t, body, before.SecretKey, "the refusal carries no part of the pending key")

	after := getOTPEnrollment(t, consoleToken)
	assert.Equal(t, before.SecretKey, after.SecretKey, "the QR code the user scanned is still the one pending")
	assert.Equal(t, before.Base64Image, after.Base64Image)

	status, answer := putAccountOTP(t, consoleToken, api.UpdateAccountOTPRequest{
		Enabled: true, Password: "Correct1!", OTPCode: otptest.Code(t, before.SecretKey, time.Now()),
	})
	require.Equal(t, http.StatusOK, status, answer)
	enrolled, err := database.GetUserByID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	assert.True(t, enrolled.OTPEnabled)
	decrypted, err := dataCipher.Decrypt(enrolled.OTPSecretEncrypted)
	require.NoError(t, err)
	assert.Equal(t, strings.ToUpper(before.SecretKey), decrypted, "the console enrols the key it was handed")
}

// The refusal comes before the account is read: a user with two-factor authentication on is
// answered CLIENT_NOT_ALLOWED, not the "already enabled" the console's token is answered.
func TestAPIAccountOTPEnrollmentGet_RefusesAnotherClientBeforeReadingTheAccount(t *testing.T) {
	otherToken, user := getUserAccessTokenWithAccountScope(t)
	givePassword(t, user, "Correct1!")
	consoleToken := consoleAccessToken(t, user, "Correct1!")
	stored, err := database.GetUserByID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	stored.OTPEnabled = true
	stored.OTPSecretEncrypted = encryptOTPSecretForTest(t, newOTPSecretForTest(t, user.Email))
	require.NoError(t, database.UpdateUser(context.Background(), nil, stored))

	requireSetupKeyRefused(t, otherToken)

	resp := makeAPIRequest(t, "GET", appConfig.AuthServer.BaseURL+"/api/v1/account/otp/enrollment", consoleToken, nil)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode, "the console's token reaches the account and is told it is enrolled")
}

// Turning two-factor authentication on is the console's alone too (#943 decision 2): another
// client's enable is answered as the setup key is, so no other application can finish an enrolment
// the user began on the Account page and be answered its recovery codes. Its disable is not.

// requireEnableRefused sends an enable with accessToken and requires the console-client refusal:
// 403, CLIENT_NOT_ALLOWED and the insufficient_scope challenge, with no recovery codes in the answer.
func requireEnableRefused(t *testing.T, accessToken string, reqBody interface{}) {
	t.Helper()

	resp := makeAPIRequest(t, "PUT", appConfig.AuthServer.BaseURL+"/api/v1/account/otp", accessToken, reqBody)
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	require.Equal(t, http.StatusForbidden, resp.StatusCode, "body: %s", raw)
	assert.Equal(t, `Bearer realm="goiabada", error="insufficient_scope", error_description="This endpoint accepts only access tokens issued to the admin console's own client."`,
		resp.Header.Get("WWW-Authenticate"))
	var refusal api.ErrorResponse
	require.NoError(t, json.Unmarshal(raw, &refusal), "body: %s", raw)
	assert.Equal(t, "CLIENT_NOT_ALLOWED", refusal.ErrorCode)
	assert.Equal(t, "This endpoint accepts only access tokens issued to the admin console's own client.", refusal.ErrorDescription)
	assert.NotContains(t, string(raw), "recoveryCodes")
}

// Another client's enable, sent while the console has an enrolment pending, with the right password
// and a right code, is refused and leaves two-factor authentication off. It looked at no code: the
// console then enables with that same code. Another client's disable still goes through with the
// password.
func TestAPIAccountOTPPut_RefusesAnotherClientsEnable(t *testing.T) {
	otherToken, user := getUserAccessTokenWithAccountScope(t)
	givePassword(t, user, "Correct1!")
	resetOTPStateForTest(t, user.ID)
	consoleToken := consoleAccessToken(t, user, "Correct1!")

	secret := getOTPEnrollment(t, consoleToken).SecretKey
	code := otptest.Code(t, secret, time.Now())

	requireEnableRefused(t, otherToken, api.UpdateAccountOTPRequest{Enabled: true, Password: "Correct1!", OTPCode: code})
	// Ahead of the secretKey refusal too: the call is not the application's to make.
	requireEnableRefused(t, otherToken, map[string]interface{}{
		"enabled": true, "password": "Correct1!", "otpCode": code, "secretKey": secret,
	})
	stored, err := database.GetUserByID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	assert.False(t, stored.OTPEnabled, "a refused enable turns nothing on")
	assert.Equal(t, 0, unusedRecoveryCodesForTest(t, user.ID))

	skipIfOTPCodeOutsideWindow(t, secret, code)
	status, answer := putAccountOTP(t, consoleToken, api.UpdateAccountOTPRequest{Enabled: true, Password: "Correct1!", OTPCode: code})
	require.Equal(t, http.StatusOK, status, "the console enables with the code the refused request carried: %s", answer)
	enrolled, err := database.GetUserByID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	decrypted, err := dataCipher.Decrypt(enrolled.OTPSecretEncrypted)
	require.NoError(t, err)
	assert.Equal(t, strings.ToUpper(secret), decrypted, "the console enrols the key it was handed")

	status, answer = putAccountOTP(t, otherToken, api.UpdateAccountOTPRequest{Enabled: false, Password: "Correct1!"})
	require.Equal(t, http.StatusOK, status, "another client turns two-factor authentication off with the password: %s", answer)
	disabled, err := database.GetUserByID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	assert.False(t, disabled.OTPEnabled)
}

// The refusal comes before the account is read: a user with two-factor authentication on is
// answered CLIENT_NOT_ALLOWED, not the "already enabled" the console's token is answered, and a
// wrong password is not checked.
func TestAPIAccountOTPPut_RefusesAnotherClientsEnableBeforeReadingTheAccount(t *testing.T) {
	otherToken, user := getUserAccessTokenWithAccountScope(t)
	givePassword(t, user, "Correct1!")
	consoleToken := consoleAccessToken(t, user, "Correct1!")
	stored, err := database.GetUserByID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	stored.OTPEnabled = true
	stored.OTPSecretEncrypted = encryptOTPSecretForTest(t, newOTPSecretForTest(t, user.Email))
	require.NoError(t, database.UpdateUser(context.Background(), nil, stored))

	requireEnableRefused(t, otherToken, api.UpdateAccountOTPRequest{Enabled: true, Password: "Correct1!", OTPCode: "123456"})
	requireEnableRefused(t, otherToken, api.UpdateAccountOTPRequest{Enabled: true, Password: "wrong", OTPCode: "123456"})

	status, answer := putAccountOTP(t, consoleToken, api.UpdateAccountOTPRequest{Enabled: true, Password: "Correct1!", OTPCode: "123456"})
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Contains(t, answer, "OTP_ALREADY_ENABLED", "the console's token reaches the account and is told it is enrolled")
}

func TestAPIAccountOTPPut_Enable_Success(t *testing.T) {
	accessToken, _ := consoleAccountUser(t, "Correct1!")
	userID := getAccountUserID(t, accessToken)
	// Set known password and ensure OTP disabled
	setUserPasswordForOTP(t, userID, "Correct1!")
	u, _ := database.GetUserByID(context.Background(), nil, userID)
	u.OTPEnabled = false
	_ = database.UpdateUser(context.Background(), nil, u)

	// The seed comes from the issuing endpoint, which is the only one the PUT will accept.
	require.NoError(t, database.ClearPendingOTPEnrollment(context.Background(), nil, userID))
	secret := getOTPEnrollment(t, accessToken).SecretKey
	code := otptest.Code(t, secret, time.Now())

	reqBody := api.UpdateAccountOTPRequest{
		Enabled:  true,
		Password: "Correct1!",
		OTPCode:  code,
	}

	url := appConfig.AuthServer.BaseURL + "/api/v1/account/otp"
	resp := makeAPIRequest(t, "PUT", url, accessToken, reqBody)
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 200, got %d. body: %s", resp.StatusCode, string(body))
	}
	var enabled api.UpdateAccountOTPResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&enabled))
	assert.True(t, enabled.User.OTPEnabled)

	// Verify DB updated
	updated, err := database.GetUserByID(context.Background(), nil, userID)
	require.NoError(t, err)
	assert.True(t, updated.OTPEnabled)
	decrypted, err := dataCipher.Decrypt(updated.OTPSecretEncrypted)
	require.NoError(t, err)
	assert.Equal(t, strings.ToUpper(secret), decrypted)

	// The new authenticator came with a set of ten recovery codes, answered once and stored as
	// their hashes (#257 decisions 1 and 2).
	require.Len(t, enabled.RecoveryCodes, 10)
	for _, code := range enabled.RecoveryCodes {
		assert.Regexp(t, `^[0-9a-hjkmnp-tv-z]{4}(-[0-9a-hjkmnp-tv-z]{4}){5}$`, code)
	}
	assert.Equal(t, 10, unusedRecoveryCodesForTest(t, userID))
	used, err := database.TryUseUserRecoveryCode(context.Background(), nil, userID,
		hashutil.HashString(strings.ReplaceAll(enabled.RecoveryCodes[4], "-", "")))
	require.NoError(t, err)
	assert.True(t, used, "a code answered is a code stored, by its SHA-256")
	assert.Equal(t, 9, unusedRecoveryCodesForTest(t, userID))
}

// unusedRecoveryCodesForTest is how many codes of the user's set are unused.
func unusedRecoveryCodesForTest(t *testing.T, userID int64) int {
	t.Helper()
	n, err := database.CountUnusedUserRecoveryCodes(context.Background(), nil, userID)
	require.NoError(t, err)
	return n
}

// seedRecoveryCodesForTest gives the user a set of ten codes, as an enable would have.
func seedRecoveryCodesForTest(t *testing.T, userID int64) {
	t.Helper()
	hashes := make([]string, 10)
	for i := range hashes {
		hashes[i] = hashutil.HashString(fake.UUID())
	}
	ctx := context.Background()
	require.NoError(t, database.RunInTransaction(ctx, func(tx *sql.Tx) error {
		return database.ReplaceUserRecoveryCodes(ctx, tx, userID, hashes)
	}))
	require.Equal(t, 10, unusedRecoveryCodesForTest(t, userID))
}

func TestAPIAccountOTPPut_Enable_AuthFailed(t *testing.T) {
	accessToken, _ := consoleAccountUser(t, "Correct1!")
	userID := getAccountUserID(t, accessToken)
	setUserPasswordForOTP(t, userID, "Correct1!")

	reqBody := api.UpdateAccountOTPRequest{
		Enabled:  true,
		Password: "WrongPwd!",
		OTPCode:  "000000",
	}
	url := appConfig.AuthServer.BaseURL + "/api/v1/account/otp"
	resp := makeAPIRequest(t, "PUT", url, accessToken, reqBody)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var errResp api.ErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errResp)
	assert.Equal(t, "That password isn't right. Try again.", errResp.ErrorDescription)
}

func TestAPIAccountOTPPut_Enable_InvalidFormats(t *testing.T) {
	accessToken, _ := consoleAccountUser(t, "Correct1!")
	userID := getAccountUserID(t, accessToken)
	setUserPasswordForOTP(t, userID, "Correct1!")

	url := appConfig.AuthServer.BaseURL + "/api/v1/account/otp"

	// Invalid code format (non-digits)
	resp1 := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateAccountOTPRequest{Enabled: true, Password: "Correct1!", OTPCode: "aaaaa"})
	defer func() { _ = resp1.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp1.StatusCode)
	var err1 api.ErrorResponse
	_ = json.NewDecoder(resp1.Body).Decode(&err1)
	assert.Equal(t, "The code is 6 digits. Enter the one your authenticator app shows.", err1.ErrorDescription)

	// There is no secret-format row any more. The caller no longer supplies a secret, so
	// INVALID_OTP_SECRET became unreachable and was retired with the field (#247 decision 13).
	// The shape check above still runs before the pending enrollment is looked up, which is why
	// this case needs no enrollment of its own.
}

func TestAPIAccountOTPPut_Enable_WrongCode(t *testing.T) {
	accessToken, _ := consoleAccountUser(t, "Correct1!")
	userID := getAccountUserID(t, accessToken)
	setUserPasswordForOTP(t, userID, "Correct1!")

	// A well-formed code that the matcher refuses for the seed the server just issued.
	resetOTPStateForTest(t, userID)
	secret := getOTPEnrollment(t, accessToken).SecretKey
	reqBody := api.UpdateAccountOTPRequest{Enabled: true, Password: "Correct1!", OTPCode: wrongOTPCodeFor(t, secret)}
	url := appConfig.AuthServer.BaseURL + "/api/v1/account/otp"
	resp := makeAPIRequest(t, "PUT", url, accessToken, reqBody)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var errResp api.ErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errResp)
	assert.Equal(t,
		"That code isn't right. Codes change every 30 seconds, so enter the one your app shows now. "+
			"If your codes keep being refused, check that your device sets its date and time automatically.",
		errResp.ErrorDescription)
}

func TestAPIAccountOTPPut_Disable_Success(t *testing.T) {
	accessToken, _ := getUserAccessTokenWithAccountScope(t)
	userID := getAccountUserID(t, accessToken)
	setUserPasswordForOTP(t, userID, "Correct1!")

	// Pre-enable OTP directly on the account user
	u, _ := database.GetUserByID(context.Background(), nil, userID)
	u.OTPEnabled = true
	u.OTPSecretEncrypted = encryptOTPSecretForTest(t, "JBSWY3DPEHPK3PXP")
	_ = database.UpdateUser(context.Background(), nil, u)
	seedRecoveryCodesForTest(t, userID)

	reqBody := api.UpdateAccountOTPRequest{Enabled: false, Password: "Correct1!"}
	url := appConfig.AuthServer.BaseURL + "/api/v1/account/otp"
	resp := makeAPIRequest(t, "PUT", url, accessToken, reqBody)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 200, got %d. body: %s", resp.StatusCode, string(body))
	}

	updated, err := database.GetUserByID(context.Background(), nil, userID)
	require.NoError(t, err)
	assert.False(t, updated.OTPEnabled)
	// The seed itself is gone, not merely unreachable. Read through the column that carries it
	// since migration 000048 dropped users.otp_secret (#98).
	assert.Empty(t, updated.OTPSecretEncrypted)
	assert.Equal(t, 0, unusedRecoveryCodesForTest(t, userID), "the recovery codes go with the authenticator")
}

// TestAPIAccountOTPPut_Disable_ResetsConsumedStep is seam 4's pin for #111 decision 4: disabling
// OTP returns the consumed-step marker to 0, so the same code can enroll an authenticator again.
//
// **Keep this case.** It asserts that one code is accepted twice, which reads like exactly the
// replay #111 exists to refuse, and it is the only test that fails if ResetUserOTPStep is dropped
// from the disable path. The marker belongs to the enrolled authenticator, so removing the
// authenticator clears it, and nothing is bypassed: disabling requires the password and enrolling
// requires possession of a secret. It is also the only in-product remedy if a clock jump strands a
// user's marker in the future, which without the reset would lock them out of OTP permanently.
//
// Endpoint-observable throughout. Nothing here reads users.last_otp_step, which would pass with
// the endpoints broken.
func TestAPIAccountOTPPut_Disable_ResetsConsumedStep(t *testing.T) {
	accessToken, _ := consoleAccountUser(t, "Correct1!")
	userID := getAccountUserID(t, accessToken)
	setUserPasswordForOTP(t, userID, "Correct1!")

	// The two enables must use the same secret, or the same code could not match twice and the
	// case would prove nothing about the marker. A second call to the issuing endpoint would mint
	// a different one, so the pending enrollment is staged directly here instead (#247).
	keyURL, secret := newOTPKeyURLForTest(t, "reset@otp.test")

	code := otptest.Code(t, secret, time.Now())

	enable := api.UpdateAccountOTPRequest{
		Enabled:  true,
		Password: "Correct1!",
		OTPCode:  code,
	}

	installPendingEnrollmentForTest(t, userID, keyURL, time.Now().UTC())
	status, body := putAccountOTP(t, accessToken, enable)
	if status != http.StatusOK {
		t.Fatalf("expected the first enable to succeed, got %d. body: %s", status, body)
	}

	status, body = putAccountOTP(t, accessToken, api.UpdateAccountOTPRequest{Password: "Correct1!"})
	if status != http.StatusOK {
		t.Fatalf("expected the disable to succeed, got %d. body: %s", status, body)
	}

	// The same code again. It was consumed by the first enable, so this succeeds only because the
	// disable reset the marker. The pending enrollment is restaged with the same key, since the
	// first enable cleared it inside the transaction that established the authenticator.
	skipIfOTPCodeOutsideWindow(t, secret, code)
	installPendingEnrollmentForTest(t, userID, keyURL, time.Now().UTC())
	status, body = putAccountOTP(t, accessToken, enable)
	if status != http.StatusOK {
		t.Fatalf("expected the re-enable with the same code to succeed after the disable reset the "+
			"consumed-step marker, got %d. body: %s", status, body)
	}
}

// seedExtraSessionForOTPTest adds a second session for the user, standing in for another device
// they are logged in on. Written straight to the database rather than driven through a ceremony,
// because what these cases are about is the REACH of the counter advance rather than how a session
// came to exist.
//
// Its snapshot is set to the user's current counter, so before the endpoint is called it owes no
// re-prompt. That is what makes the assertion below meaningful: the row starts out satisfied.
func seedExtraSessionForOTPTest(t *testing.T, userID int64) *record.UserSession {
	t.Helper()

	current, err := database.GetUserByID(context.Background(), nil, userID)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	session := &record.UserSession{
		SessionIdentifier:   fake.UUID(),
		Started:             now,
		LastAccessed:        now,
		AuthMethods:         "pwd otp",
		ACRLevel:            record.ACRLevel2Optional,
		AuthTime:            now,
		PasswordAuthTime:    now,
		IPAddress:           "10.0.0.1",
		DeviceName:          "another device",
		DeviceType:          "mobile",
		DeviceOS:            "Android",
		OTPConfigGeneration: current.OTPConfigGeneration,
		UserID:              userID,
	}
	if err := database.CreateUserSession(context.Background(), nil, session); err != nil {
		t.Fatal(err)
	}
	return session
}

// assertEverySessionOwesAReprompt is the assertion parts 1.2 and 1.3 come down to: after an
// authenticator change, EVERY session of that user is behind the user's counter, not just the one
// the caller happened to be holding.
//
// The old mechanism could not satisfy this. It set a boolean on the single session named by the
// caller's own sid claim, so the tests that stood here asked only for "at least one session with
// the flag set", which is true of a mechanism that reaches exactly one and false of nothing.
func assertEverySessionOwesAReprompt(t *testing.T, userID int64, atLeast int) {
	t.Helper()

	user, err := database.GetUserByID(context.Background(), nil, userID)
	require.NoError(t, err)

	sessions, err := database.GetUserSessionsByUserID(context.Background(), nil, userID)
	require.NoError(t, err)
	assert.GreaterOrEqual(t, len(sessions), atLeast,
		"the fixture must leave at least %d sessions for this to be about reach at all", atLeast)

	for i := range sessions {
		assert.NotEqual(t, user.OTPConfigGeneration, sessions[i].OTPConfigGeneration,
			"session %s must owe a level 2 re-prompt: the user's counter is %d and its snapshot is %d",
			sessions[i].SessionIdentifier, user.OTPConfigGeneration, sessions[i].OTPConfigGeneration)
	}
}

// TestAPIAccountOTPPut_Enable_AdvancesOTPConfigGeneration covers part 1.2 and part 1.3 of #242 at
// the account API's enable branch.
//
// Part 1.2: the advance is one statement against one users row, so every session of that user owes
// a re-prompt afterwards. The second session seeded below is the one the old per-sid writer could
// never have reached.
//
// Part 1.3: the access token this suite mints carries no sid claim, so the old writer reached NO
// session at all here. The counter does not consult the claim, and the fact that this case passes
// with such a token is the whole of that half.
func TestAPIAccountOTPPut_Enable_AdvancesOTPConfigGeneration(t *testing.T) {
	accessToken, _ := consoleAccountUser(t, "Correct1!")
	userID := getAccountUserID(t, accessToken)
	setUserPasswordForOTP(t, userID, "Correct1!")

	// Ensure OTP disabled for this account user
	u, _ := database.GetUserByID(context.Background(), nil, userID)
	u.OTPEnabled = false
	_ = database.UpdateUser(context.Background(), nil, u)

	before, err := database.GetUserByID(context.Background(), nil, userID)
	require.NoError(t, err)
	extra := seedExtraSessionForOTPTest(t, userID)

	// Prepare valid enable request, against the seed the server issues for it
	require.NoError(t, database.ClearPendingOTPEnrollment(context.Background(), nil, userID))
	secret := getOTPEnrollment(t, accessToken).SecretKey
	code := otptest.Code(t, secret, time.Now())
	reqBody := api.UpdateAccountOTPRequest{Enabled: true, Password: "Correct1!", OTPCode: code}
	url := appConfig.AuthServer.BaseURL + "/api/v1/account/otp"
	resp := makeAPIRequest(t, "PUT", url, accessToken, reqBody)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 200, got %d. body: %s", resp.StatusCode, string(body))
	}

	after, err := database.GetUserByID(context.Background(), nil, userID)
	require.NoError(t, err)
	assert.Equal(t, before.OTPConfigGeneration+1, after.OTPConfigGeneration,
		"enabling an authenticator advances the counter by exactly one")

	assertEverySessionOwesAReprompt(t, userID, 2)

	// Named explicitly as well as covered by the sweep above, because this is the row the
	// mechanism this replaces could not reach: it was created before the call, its snapshot
	// was current at that moment, and nothing about the request mentions it.
	reloaded, err := database.GetUserSessionByID(context.Background(), nil, extra.ID)
	require.NoError(t, err)
	assert.NotEqual(t, after.OTPConfigGeneration, reloaded.OTPConfigGeneration,
		"the user's other device must owe a re-prompt too")
}

// TestAPIAccountOTPPut_Disable_AdvancesOTPConfigGeneration is the same property in the disable
// direction, where the stale assertion is the more dangerous one: a session whose amr still reads
// ["pwd","otp"] is naming an authenticator the user has removed.
func TestAPIAccountOTPPut_Disable_AdvancesOTPConfigGeneration(t *testing.T) {
	accessToken, _ := getUserAccessTokenWithAccountScope(t)
	userID := getAccountUserID(t, accessToken)
	setUserPasswordForOTP(t, userID, "Correct1!")

	// Pre-enable OTP directly on this account user
	u, _ := database.GetUserByID(context.Background(), nil, userID)
	u.OTPEnabled = true
	u.OTPSecretEncrypted = encryptOTPSecretForTest(t, "JBSWY3DPEHPK3PXP")
	_ = database.UpdateUser(context.Background(), nil, u)

	before, err := database.GetUserByID(context.Background(), nil, userID)
	require.NoError(t, err)
	extra := seedExtraSessionForOTPTest(t, userID)

	reqBody := api.UpdateAccountOTPRequest{Enabled: false, Password: "Correct1!"}
	url := appConfig.AuthServer.BaseURL + "/api/v1/account/otp"
	resp := makeAPIRequest(t, "PUT", url, accessToken, reqBody)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 200, got %d. body: %s", resp.StatusCode, string(body))
	}

	after, err := database.GetUserByID(context.Background(), nil, userID)
	require.NoError(t, err)
	assert.Equal(t, before.OTPConfigGeneration+1, after.OTPConfigGeneration,
		"disabling an authenticator advances the counter by exactly one")

	assertEverySessionOwesAReprompt(t, userID, 2)

	reloaded, err := database.GetUserSessionByID(context.Background(), nil, extra.ID)
	require.NoError(t, err)
	assert.NotEqual(t, after.OTPConfigGeneration, reloaded.OTPConfigGeneration,
		"the user's other device must owe a re-prompt too")
}

func TestAPIAccountOTPPut_Disable_NotEnabled(t *testing.T) {
	accessToken, _ := getUserAccessTokenWithAccountScope(t)
	userID := getAccountUserID(t, accessToken)
	setUserPasswordForOTP(t, userID, "Correct1!")

	// Ensure disabled on the account user
	u, _ := database.GetUserByID(context.Background(), nil, userID)
	u.OTPEnabled = false
	_ = database.UpdateUser(context.Background(), nil, u)

	reqBody := api.UpdateAccountOTPRequest{Enabled: false, Password: "Correct1!"}
	url := appConfig.AuthServer.BaseURL + "/api/v1/account/otp"
	resp := makeAPIRequest(t, "PUT", url, accessToken, reqBody)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var errResp api.ErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errResp)
	assert.Equal(t, "User does not have OTP enabled", errResp.ErrorDescription)
}

func TestAPIAccountOTPPut_UnauthorizedAndScope(t *testing.T) {
	url := appConfig.AuthServer.BaseURL + "/api/v1/account/otp"

	// No token
	req, _ := http.NewRequest("PUT", url, nil)
	httpClient := createHTTPClient(t)
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	// Insufficient scope
	tok := createClientCredentialsTokenWithoutRouteScope(t)
	resp2 := makeAPIRequest(t, "PUT", url, tok, api.UpdateAccountOTPRequest{Enabled: false, Password: "x"})
	defer func() { _ = resp2.Body.Close() }()
	assert.Equal(t, http.StatusForbidden, resp2.StatusCode)
	body2, _ := io.ReadAll(resp2.Body)
	assert.Contains(t, string(body2), "Insufficient scope.")
}

// -----------------------------------------------------------------------------
// Seam G: the enrollment contract as a caller sees it (#247)

// The issuing endpoint is idempotent while an enrollment is pending. This is the reload bug, and it
// is the one a user actually hits: every call used to mint a fresh secret, so refreshing the
// enrollment page silently replaced the seed behind a QR code they had already scanned, and every
// code they then read off it was checked against a secret they were never shown.
//
// The image is asserted as well as the seed. They are two views of one stored otpauth:// URL, and a
// second call that answered with the same seed but a newly rendered image would still be handing
// the user a different QR code to scan.
func TestAPIAccountOTPEnrollmentGet_IsIdempotentWhileOnePending(t *testing.T) {
	accessToken, _ := consoleAccountUser(t, "Correct1!")
	userID := getAccountUserID(t, accessToken)
	resetOTPStateForTest(t, userID)

	first := getOTPEnrollment(t, accessToken)
	second := getOTPEnrollment(t, accessToken)

	assert.Equal(t, first.SecretKey, second.SecretKey,
		"a reload must not replace the seed behind a QR code the user has already scanned")
	assert.Equal(t, first.Base64Image, second.Base64Image,
		"nor the QR code itself")
	assert.NotEmpty(t, first.SecretKey)
}

// A pending enrollment older than the lifetime is replaced rather than honoured, so an abandoned
// one does not sit on the account forever.
func TestAPIAccountOTPEnrollmentGet_ReplacesAnExpiredEnrollment(t *testing.T) {
	accessToken, _ := consoleAccountUser(t, "Correct1!")
	userID := getAccountUserID(t, accessToken)
	resetOTPStateForTest(t, userID)

	keyURL, staleSecret := newOTPKeyURLForTest(t, "expired@otp.test")
	installPendingEnrollmentForTest(t, userID, keyURL, time.Now().UTC().Add(-20*time.Minute))

	issued := getOTPEnrollment(t, accessToken)
	assert.NotEqual(t, staleSecret, issued.SecretKey,
		"an expired enrollment must not be handed out again")

	// And the replacement is itself pending, so the caller can still complete it.
	assert.Equal(t, issued.SecretKey, getOTPEnrollment(t, accessToken).SecretKey)
}

// A request still carrying secretKey is refused, loudly and by name. Decision 13 chose the break so
// an integrator learns at once rather than wondering which secret was enrolled.
//
// The body is built as a raw map because api.UpdateAccountOTPRequest no longer has the field, which
// is exactly the change this asserts the server enforces.
func TestAPIAccountOTPPut_Enable_RefusesACallerSuppliedSecret(t *testing.T) {
	accessToken, _ := consoleAccountUser(t, "Correct1!")
	userID := getAccountUserID(t, accessToken)
	setUserPasswordForOTP(t, userID, "Correct1!")
	resetOTPStateForTest(t, userID)

	issued := getOTPEnrollment(t, accessToken)
	code := otptest.Code(t, issued.SecretKey, time.Now())

	url := appConfig.AuthServer.BaseURL + "/api/v1/account/otp"
	resp := makeAPIRequest(t, "PUT", url, accessToken, map[string]interface{}{
		"enabled":   true,
		"password":  "Correct1!",
		"otpCode":   code,
		"secretKey": issued.SecretKey,
	})
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var errResp api.ErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errResp)
	assert.Equal(t, "SECRET_KEY_NOT_ACCEPTED", errResp.ErrorCode)
	assert.Contains(t, errResp.ErrorDescription, "/api/v1/account/otp/enrollment")

	// Refused, not partially applied, observed the way a caller can observe it: the issuing
	// endpoint still answers, and still with the same seed. That says two things at once. It
	// says the authenticator was not established, because the GET refuses outright once OTP is
	// on, which is what TestAPIAccountOTPPut_Enable_EnrolsTheIssuedSeedAndClearsThePending
	// asserts in its tail. And it says the pending enrollment was not consumed either, which
	// reading users.otp_enabled could never have told us.
	assert.Equal(t, issued.SecretKey, getOTPEnrollment(t, accessToken).SecretKey,
		"a refused request must leave the pending enrollment exactly as it was")
}

// With no pending enrollment there is nothing to enroll, and the request is refused rather than
// falling back to anything. A partially migrated or rolled back deployment therefore fails closed.
func TestAPIAccountOTPPut_Enable_RefusedWithNoPendingEnrollment(t *testing.T) {
	accessToken, _ := consoleAccountUser(t, "Correct1!")
	userID := getAccountUserID(t, accessToken)
	setUserPasswordForOTP(t, userID, "Correct1!")
	resetOTPStateForTest(t, userID)

	// A well-formed code for a secret the server never issued, which is precisely what must not
	// be enrollable.
	_, strangerSecret := newOTPKeyURLForTest(t, "stranger@otp.test")
	code := otptest.Code(t, strangerSecret, time.Now())

	status, body := putAccountOTP(t, accessToken, api.UpdateAccountOTPRequest{
		Enabled: true, Password: "Correct1!", OTPCode: code,
	})
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Contains(t, body, "OTP_ENROLLMENT_NOT_PENDING")

	// Nothing was partially applied, said the way a caller can hear it: the issuing endpoint
	// still issues. It refuses with 400 once OTP is on, so a 200 here is the observable form of
	// "the stranger's seed did not become this account's authenticator".
	assert.NotEmpty(t, getOTPEnrollment(t, accessToken).SecretKey,
		"a refused enable must leave the account still able to start an enrollment")
}

// An expired enrollment is no enrollment: the same refusal, and the seed cannot be redeemed late.
func TestAPIAccountOTPPut_Enable_RefusedWithAnExpiredEnrollment(t *testing.T) {
	accessToken, _ := consoleAccountUser(t, "Correct1!")
	userID := getAccountUserID(t, accessToken)
	setUserPasswordForOTP(t, userID, "Correct1!")
	resetOTPStateForTest(t, userID)

	keyURL, secret := newOTPKeyURLForTest(t, "expired-put@otp.test")
	installPendingEnrollmentForTest(t, userID, keyURL, time.Now().UTC().Add(-20*time.Minute))

	code := otptest.Code(t, secret, time.Now())

	status, body := putAccountOTP(t, accessToken, api.UpdateAccountOTPRequest{
		Enabled: true, Password: "Correct1!", OTPCode: code,
	})
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Contains(t, body, "OTP_ENROLLMENT_NOT_PENDING")
}

// The whole contract in one pass: the GET issues, the PUT enrolls that seed and no other, and the
// pending pair is gone afterwards.
//
// EVERY ASSERTION IS ENDPOINT-OBSERVABLE, which is what seam G is for. "The authenticator installed
// is the one the server issued" is proved by using it: a fresh level 2 authorization ceremony is
// driven to the OTP form and a code from the issued seed is accepted. Decrypting
// users.otp_secret_encrypted and comparing would assert the same equality one layer below the
// behaviour anyone actually depends on, and it would keep passing if the browser ceremony could not
// verify against what was stored. The direct column reads belong to seam F, which owns them on all
// four engines in tests/data/otp_enrollment_test.go: TestTryInstallPendingOTPEnrollment_RoundTrip
// for the write and read back, TestOTPCredentialEstablish_ClearsThePendingEnrollment for the clear.
//
// Loading the user is fixture setup rather than an assertion: the ceremony driver takes a
// *record.User for its email, and no caller of this API has one.
func TestAPIAccountOTPPut_Enable_EnrolsTheIssuedSeedAndClearsThePending(t *testing.T) {
	accessToken, _ := consoleAccountUser(t, "Correct1!")
	userID := getAccountUserID(t, accessToken)
	setUserPasswordForOTP(t, userID, "Correct1!")
	resetOTPStateForTest(t, userID)

	issued := getOTPEnrollment(t, accessToken)
	// The previous step's code, so the current step's is left unspent above it for the sign-in below.
	code := otptest.PreviousStepCode(t, issued.SecretKey)

	status, body := putAccountOTP(t, accessToken, api.UpdateAccountOTPRequest{
		Enabled: true, Password: "Correct1!", OTPCode: code,
	})
	if status != http.StatusOK {
		t.Fatalf("expected the enrollment to succeed, got %d. body: %s", status, body)
	}

	// The authenticator works, and it is the issued seed that drives it. A fresh cookie jar and a
	// level2_mandatory client put the browser at the OTP form, where the code is verified against
	// what the enable branch stored; nothing but the right secret gets past it.
	//
	// currentStepCode rather than the code above: the enable branch claims its time step through
	// TryConsumeUserOTPStep (#111), so resubmitting the spent code would be refused correctly and
	// would read here as a broken enrollment. The helper also skips, rather than failing, when the
	// two codes cannot be ordered.
	user, err := database.GetUserByID(context.Background(), nil, userID)
	require.NoError(t, err)
	ceremonyClient, ceremonyRedirectURI := createLevel2MandatoryClient(t)

	httpClient, otpPage, otpURL := startOTPCeremony(t, ceremonyClient, ceremonyRedirectURI,
		user, "Correct1!", "")
	accepted := authenticateWithOTP(t, httpClient, otpURL, otpPage,
		currentStepCode(t, issued.SecretKey, code))
	_ = otpPage.Body.Close()
	assertRedirect(t, accepted, "/auth/completed")
	_ = accepted.Body.Close()

	// And the issuing endpoint now refuses, because enrollment is over for this user. That is the
	// pending pair's clear as a caller can see it: a live pending enrollment would have been
	// answered with, and this account has none.
	url := appConfig.AuthServer.BaseURL + "/api/v1/account/otp/enrollment"
	resp := makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

// TestAPIOTPPut_EachChangeMatchesTheAuthenticatorItRead drives the authenticator through both APIs in
// a row, enable, disable, enable, then the administrator's disable, and holds each to landing (#471
// decision 2). Every establish and removal is now a compare-and-set expecting the
// otp_config_generation its own request read, so a change only lands when each loader, the account
// API's by subject and the administrator's by id, reads the generation the previous change left.
// A loader that dropped the column, or a request comparing against a generation of its own making,
// answers the second change with 409 and this case fails there. Each change also advances the
// generation by exactly one and leaves the account's enabled flag and password where they were.
func TestAPIOTPPut_EachChangeMatchesTheAuthenticatorItRead(t *testing.T) {
	accessToken, user := consoleAccountUser(t, "Correct1!")
	setUserPasswordForOTP(t, user.ID, "Correct1!")
	resetOTPStateForTest(t, user.ID)

	before, err := database.GetUserByID(context.Background(), nil, user.ID)
	require.NoError(t, err)

	enable := func(step string) {
		t.Helper()
		require.NoError(t, database.ClearPendingOTPEnrollment(context.Background(), nil, user.ID))
		secret := getOTPEnrollment(t, accessToken).SecretKey
		code := otptest.Code(t, secret, time.Now())
		status, body := putAccountOTP(t, accessToken,
			api.UpdateAccountOTPRequest{Enabled: true, Password: "Correct1!", OTPCode: code})
		if status != http.StatusOK {
			t.Fatalf("%s: expected 200, got %d. body: %s", step, status, body)
		}
	}
	disable := func(step string) {
		t.Helper()
		status, body := putAccountOTP(t, accessToken, api.UpdateAccountOTPRequest{Enabled: false, Password: "Correct1!"})
		if status != http.StatusOK {
			t.Fatalf("%s: expected 200, got %d. body: %s", step, status, body)
		}
	}

	enable("the first enable")
	disable("the account's disable")
	enable("the second enable")

	adminToken, _ := createAdminClientWithToken(t)
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/" + strconv.FormatInt(user.ID, 10) + "/otp"
	resp := makeAPIRequest(t, "PUT", url, adminToken, api.UpdateUserOTPRequest{Enabled: false})
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("the administrator's disable: expected 200, got %d. body: %s", resp.StatusCode, string(body))
	}

	after, err := database.GetUserByID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	assert.False(t, after.OTPEnabled)
	assert.Empty(t, after.OTPSecretEncrypted)
	assert.Equal(t, before.OTPConfigGeneration+4, after.OTPConfigGeneration,
		"four changes, each advancing the generation by exactly one")
	assert.Equal(t, before.Enabled, after.Enabled)
	assert.Equal(t, before.PasswordHash, after.PasswordHash)
}
