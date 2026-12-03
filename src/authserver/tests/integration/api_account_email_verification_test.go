package integration

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func getUserAccessTokenWithAccountScopeEmailVerification(t *testing.T) (string, *record.User) {
	return getUserAccessTokenWithAccountScopeEmail(t)
}

// POST /api/v1/account/email/verification/send
func TestAPIAccountEmailVerificationSend_Success(t *testing.T) {
	accessToken, u := getUserAccessTokenWithAccountScopeEmailVerification(t)

	// Ensure SMTP enabled
	changeSettings(t, func(settings *record.Settings) { settings.SMTPEnabled = true })

	url := appConfig.AuthServer.BaseURL + "/api/v1/account/email/verification/send"
	before := time.Now().UTC()
	resp := makeAPIRequest(t, "POST", url, accessToken, map[string]string{})
	after := time.Now().UTC()
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		bodyBytes, _ := io.ReadAll(resp.Body)
		t.Logf("Request failed with status %d, body: %s", resp.StatusCode, string(bodyBytes))
	}
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))

	var body api.AccountEmailVerificationSendResponse
	err := json.NewDecoder(resp.Body).Decode(&body)
	require.NoError(t, err)
	assert.True(t, body.EmailVerificationSent)
	assert.False(t, body.TooManyRequests)
	assert.False(t, body.EmailVerified)
	assert.Equal(t, u.Email, body.EmailDestination)

	// DB should have code and issuedAt
	updated, err := database.GetUserByID(context.Background(), nil, u.ID)
	require.NoError(t, err)
	assert.NotNil(t, updated.EmailVerificationCodeEncrypted)
	assert.True(t, updated.EmailVerificationCodeIssuedAt.Valid)
	// Stamped during the request; the column may round it to the microsecond.
	assert.WithinRange(t, updated.EmailVerificationCodeIssuedAt.Time,
		before.Add(-time.Microsecond), after.Add(time.Microsecond))
}

func TestAPIAccountEmailVerificationSend_TooManyRequests(t *testing.T) {
	accessToken, _ := getUserAccessTokenWithAccountScopeEmailVerification(t)

	// Ensure SMTP enabled
	changeSettings(t, func(settings *record.Settings) { settings.SMTPEnabled = true })

	url := appConfig.AuthServer.BaseURL + "/api/v1/account/email/verification/send"
	// First send
	resp1 := makeAPIRequest(t, "POST", url, accessToken, map[string]string{})
	defer func() { _ = resp1.Body.Close() }()
	if resp1.StatusCode != http.StatusOK {
		bodyBytes, _ := io.ReadAll(resp1.Body)
		t.Logf("First request failed with status %d, body: %s", resp1.StatusCode, string(bodyBytes))
	}
	assert.Equal(t, http.StatusOK, resp1.StatusCode)

	// Immediate resend should be rate-limited
	resp2 := makeAPIRequest(t, "POST", url, accessToken, map[string]string{})
	defer func() { _ = resp2.Body.Close() }()
	assert.Equal(t, http.StatusOK, resp2.StatusCode)
	var body api.AccountEmailVerificationSendResponse
	err := json.NewDecoder(resp2.Body).Decode(&body)
	require.NoError(t, err)
	assert.True(t, body.TooManyRequests)
	assert.Positive(t, body.WaitInSeconds)
}

func TestAPIAccountEmailVerificationSend_AlreadyVerified(t *testing.T) {
	accessToken, u := getUserAccessTokenWithAccountScopeEmailVerification(t)

	// Enable SMTP
	changeSettings(t, func(settings *record.Settings) { settings.SMTPEnabled = true })

	// Mark user as verified
	user, err := database.GetUserByID(context.Background(), nil, u.ID)
	require.NoError(t, err)
	user.EmailVerified = true
	user.EmailVerificationCodeEncrypted = nil
	user.EmailVerificationCodeIssuedAt = sqlNullTimeFalse()
	err = database.UpdateUser(context.Background(), nil, user)
	require.NoError(t, err)

	url := appConfig.AuthServer.BaseURL + "/api/v1/account/email/verification/send"
	resp := makeAPIRequest(t, "POST", url, accessToken, map[string]string{})
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	var body api.AccountEmailVerificationSendResponse
	_ = json.NewDecoder(resp.Body).Decode(&body)
	assert.True(t, body.EmailVerified)
	assert.False(t, body.EmailVerificationSent)
}

func TestAPIAccountEmailVerificationSend_SMTPDisabled(t *testing.T) {
	accessToken, _ := getUserAccessTokenWithAccountScopeEmailVerification(t)

	changeSettings(t, func(settings *record.Settings) { settings.SMTPEnabled = false })

	url := appConfig.AuthServer.BaseURL + "/api/v1/account/email/verification/send"
	resp := makeAPIRequest(t, "POST", url, accessToken, map[string]string{})
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var errResp api.ErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errResp)
	assert.Equal(t, "SMTP is not enabled", errResp.ErrorDescription)
	assert.Equal(t, "SMTP_NOT_ENABLED", errResp.ErrorCode)
}

func TestAPIAccountEmailVerificationSend_Unauthorized(t *testing.T) {
	url := appConfig.AuthServer.BaseURL + "/api/v1/account/email/verification/send"
	req, err := http.NewRequest("POST", url, nil)
	require.NoError(t, err)
	httpClient := createHTTPClient(t)
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	b, _ := io.ReadAll(resp.Body)
	assert.Contains(t, string(b), "Access token required.")
}

// POST /api/v1/account/email/verification
func TestAPIAccountEmailVerification_VerifySuccess(t *testing.T) {
	accessToken, u := getUserAccessTokenWithAccountScopeEmailVerification(t)

	// Ensure SMTP enabled
	changeSettings(t, func(settings *record.Settings) { settings.SMTPEnabled = true })

	// Trigger send to generate code
	sendURL := appConfig.AuthServer.BaseURL + "/api/v1/account/email/verification/send"
	_ = makeAPIRequest(t, "POST", sendURL, accessToken, map[string]string{})

	// Load user and decrypt code
	user, err := database.GetUserByID(context.Background(), nil, u.ID)
	require.NoError(t, err)
	code, err := dataCipher.Decrypt(user.EmailVerificationCodeEncrypted)
	require.NoError(t, err)

	url := appConfig.AuthServer.BaseURL + "/api/v1/account/email/verification"
	resp := makeAPIRequest(t, "POST", url, accessToken, api.VerifyAccountEmailRequest{VerificationCode: code})
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	var body api.UpdateUserResponse
	err = json.NewDecoder(resp.Body).Decode(&body)
	require.NoError(t, err)
	assert.True(t, body.User.EmailVerified)

	updated, err := database.GetUserByID(context.Background(), nil, u.ID)
	require.NoError(t, err)
	assert.True(t, updated.EmailVerified)
	assert.Nil(t, updated.EmailVerificationCodeEncrypted)
	assert.True(t, updated.EmailVerificationCodeIssuedAt.Valid, "the issued-at stays for the resend cooldown")
}

func TestAPIAccountEmailVerification_VerifyInvalidCode(t *testing.T) {
	accessToken, _ := getUserAccessTokenWithAccountScopeEmailVerification(t)

	// Ensure SMTP enabled
	changeSettings(t, func(settings *record.Settings) { settings.SMTPEnabled = true })

	url := appConfig.AuthServer.BaseURL + "/api/v1/account/email/verification"
	resp := makeAPIRequest(t, "POST", url, accessToken, api.VerifyAccountEmailRequest{VerificationCode: "WRONG"})
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var errResp api.ErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errResp)
	assert.Equal(t, "That code isn't right, or it has expired. Send a new one if you need to.", errResp.ErrorDescription)
	assert.Equal(t, "INVALID_OR_EXPIRED_VERIFICATION_CODE", errResp.ErrorCode)
}

func TestAPIAccountEmailVerification_VerifyExpiredCode(t *testing.T) {
	accessToken, u := getUserAccessTokenWithAccountScopeEmailVerification(t)

	// Ensure SMTP enabled
	changeSettings(t, func(settings *record.Settings) { settings.SMTPEnabled = true })

	// Manually set a code that is already expired
	user, err := database.GetUserByID(context.Background(), nil, u.ID)
	require.NoError(t, err)
	codePlain := "ABC123"
	encrypted, err := dataCipher.Encrypt(codePlain)
	require.NoError(t, err)
	user.EmailVerificationCodeEncrypted = encrypted
	user.EmailVerificationCodeIssuedAt = sql.NullTime{Time: time.Now().UTC().Add(-6 * time.Minute), Valid: true}
	err = database.UpdateUser(context.Background(), nil, user)
	require.NoError(t, err)

	url := appConfig.AuthServer.BaseURL + "/api/v1/account/email/verification"
	resp := makeAPIRequest(t, "POST", url, accessToken, api.VerifyAccountEmailRequest{VerificationCode: codePlain})
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var errResp api.ErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errResp)
	assert.Equal(t, "That code isn't right, or it has expired. Send a new one if you need to.", errResp.ErrorDescription)
}

func TestAPIAccountEmailVerification_VerifyAlreadyVerified(t *testing.T) {
	accessToken, u := getUserAccessTokenWithAccountScopeEmailVerification(t)

	// Enable SMTP
	changeSettings(t, func(settings *record.Settings) { settings.SMTPEnabled = true })

	user, err := database.GetUserByID(context.Background(), nil, u.ID)
	require.NoError(t, err)
	user.EmailVerified = true
	user.EmailVerificationCodeEncrypted = nil
	user.EmailVerificationCodeIssuedAt = sqlNullTimeFalse()
	err = database.UpdateUser(context.Background(), nil, user)
	require.NoError(t, err)

	url := appConfig.AuthServer.BaseURL + "/api/v1/account/email/verification"
	resp := makeAPIRequest(t, "POST", url, accessToken, api.VerifyAccountEmailRequest{VerificationCode: "ANY"})
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	var body api.UpdateUserResponse
	_ = json.NewDecoder(resp.Body).Decode(&body)
	assert.True(t, body.User.EmailVerified)
}

func TestAPIAccountEmailVerification_VerifySMTPDisabled(t *testing.T) {
	accessToken, _ := getUserAccessTokenWithAccountScopeEmailVerification(t)
	changeSettings(t, func(settings *record.Settings) { settings.SMTPEnabled = false })

	url := appConfig.AuthServer.BaseURL + "/api/v1/account/email/verification"
	resp := makeAPIRequest(t, "POST", url, accessToken, api.VerifyAccountEmailRequest{VerificationCode: "ABC123"})
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var errResp api.ErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errResp)
	assert.Equal(t, "SMTP is not enabled", errResp.ErrorDescription)
	assert.Equal(t, "SMTP_NOT_ENABLED", errResp.ErrorCode)
}

func TestAPIAccountEmailVerification_VerifyInvalidRequestBody(t *testing.T) {
	accessToken, _ := getUserAccessTokenWithAccountScopeEmailVerification(t)

	// Enable SMTP
	changeSettings(t, func(settings *record.Settings) { settings.SMTPEnabled = true })

	url := appConfig.AuthServer.BaseURL + "/api/v1/account/email/verification"
	req, err := http.NewRequest("POST", url, nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Content-Type", "application/json")
	httpClient := createHTTPClient(t)
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var errResp api.ErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errResp)
	assert.Equal(t, "Invalid request body", errResp.ErrorDescription)
}

func TestAPIAccountEmailVerification_VerifyUnauthorized(t *testing.T) {
	url := appConfig.AuthServer.BaseURL + "/api/v1/account/email/verification"
	req, err := http.NewRequest("POST", url, nil)
	require.NoError(t, err)
	httpClient := createHTTPClient(t)
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	b, _ := io.ReadAll(resp.Body)
	assert.Contains(t, string(b), "Access token required.")
}

// helpers for sql.NullTime construction
func sqlNullTimeFalse() sql.NullTime { return sql.NullTime{Valid: false} }

var emailedVerificationCodePattern = regexp.MustCompile(`\b([A-Z]{4}[0-9]{4})\b`)

// latestEmailedVerificationCode waits for at least count verification messages sent to to in
// Mailpit and extracts the 8-character verification code from the latest one's subject.
func latestEmailedVerificationCode(t *testing.T, to string, count int) string {
	t.Helper()
	deadline := time.Now().Add(afterResponseWait)
	for {
		messages := awaitMailTo(t, to)
		if len(messages) >= count {
			// Mailpit lists newest first; messages[0] is the latest message sent to this address.
			match := emailedVerificationCodePattern.FindStringSubmatch(messages[0].Subject)
			require.Len(t, match, 2, "expected 8-character code in subject %q", messages[0].Subject)
			return match[1]
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %d verification messages to %s (got %d)", count, to, len(messages))
		}
		time.Sleep(afterResponsePoll)
	}
}

// TestAPIAccountEmailVerification_ConfirmPendingEmailChange exercises the full self-service email
// change over real HTTP and Mailpit: ask -> read code from mailed verification message -> submit
// code -> account moves to the new address, verified, pendingEmail cleared, notice mailed to the
// previous verified address without naming the new one, and updated_own_email (with digest) plus
// verified_email recorded (#947 decisions 1, 5, 8, 9, 13, 15).
func TestAPIAccountEmailVerification_ConfirmPendingEmailChange(t *testing.T) {
	useMailpitSMTP(t)
	requireDatabaseAuditLogs(t)

	accessToken, u := accountEmailUserWithPassword(t)
	stored, err := database.GetUserByID(context.Background(), nil, u.ID)
	require.NoError(t, err)
	previousEmail := "prev." + strings.ToLower(fake.LetterN(10)) + "@example.com"
	stored.Email = previousEmail
	stored.EmailVerified = true
	stored.GivenName = "Ana"
	stored.FamilyName = "Silva"
	require.NoError(t, database.UpdateUser(context.Background(), nil, stored))

	newEmail := "next." + strings.ToLower(fake.LetterN(10)) + "@example.com"
	askResp := makeAPIRequest(t, "PUT", appConfig.AuthServer.BaseURL+"/api/v1/account/email", accessToken,
		api.UpdateAccountEmailRequest{Email: newEmail, CurrentPassword: accountEmailPassword})
	_ = askResp.Body.Close()
	require.Equal(t, http.StatusOK, askResp.StatusCode)

	code := latestEmailedVerificationCode(t, newEmail, 1)

	verifyResp := makeAPIRequest(t, "POST", appConfig.AuthServer.BaseURL+"/api/v1/account/email/verification", accessToken,
		api.VerifyAccountEmailRequest{VerificationCode: strings.ToLower(code)})
	defer func() { _ = verifyResp.Body.Close() }()
	bodyBytes, err := io.ReadAll(verifyResp.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, verifyResp.StatusCode, string(bodyBytes))

	var updated api.UpdateUserResponse
	require.NoError(t, json.Unmarshal(bodyBytes, &updated))
	assert.Equal(t, newEmail, updated.User.Email)
	assert.True(t, updated.User.EmailVerified)
	assert.Empty(t, updated.User.PendingEmail)

	persisted, err := database.GetUserByID(context.Background(), nil, u.ID)
	require.NoError(t, err)
	assert.Equal(t, newEmail, persisted.Email)
	assert.True(t, persisted.EmailVerified)
	assert.False(t, persisted.PendingEmail.Valid)
	assert.Nil(t, persisted.EmailVerificationCodeEncrypted)
	assert.True(t, persisted.EmailVerificationCodeIssuedAt.Valid, "issued-at stays for the resend cooldown")

	// The previous verified address receives the "Your email address was changed" notice, never
	// naming the new address.
	notices := awaitMailTo(t, previousEmail)
	require.Len(t, notices, 1)
	assert.Equal(t, "Your email address was changed", notices[0].Subject)
	assert.Contains(t, notices[0].HTML, "Hello Ana Silva,")
	assert.NotContains(t, strings.ToLower(notices[0].HTML+notices[0].Text+notices[0].Subject), newEmail)

	// Both updated_own_email (carrying the new address's digest) and verified_email are audited.
	adminToken, _ := createAdminClientWithToken(t)
	sum := sha256.Sum256([]byte(newEmail))
	wantDigest := hex.EncodeToString(sum[:])

	updatedLogs := requireAuditLogs(t, adminToken, "auditEvent="+audit.EventUpdatedOwnEmail+"&userId="+strconv.FormatInt(u.ID, 10))
	require.Len(t, updatedLogs.AuditLogs, 1)
	var updatedDetails map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(updatedLogs.AuditLogs[0].Details), &updatedDetails))
	assert.Equal(t, wantDigest, updatedDetails["email_digest"])
	assert.Equal(t, u.Subject, updatedDetails["logged_in_user"])

	verifiedLogs := requireAuditLogs(t, adminToken, "auditEvent="+audit.EventVerifiedEmail+"&userId="+strconv.FormatInt(u.ID, 10))
	require.Len(t, verifiedLogs.AuditLogs, 1)
}

// TestAPIAccountEmailVerification_ResendToPendingAddress pins sending a fresh code to a pending
// address after the 5-minute cooldown: emailDestination names the pending address, the mail greets
// the pending address (not the user's name or current address), the old code stops working, and
// the new code confirms the change (#947 decisions 5, 13, 15).
func TestAPIAccountEmailVerification_ResendToPendingAddress(t *testing.T) {
	useMailpitSMTP(t)
	accessToken, u := accountEmailUserWithPassword(t)

	stored, err := database.GetUserByID(context.Background(), nil, u.ID)
	require.NoError(t, err)
	stored.Email = "resend.prev." + strings.ToLower(fake.LetterN(10)) + "@example.com"
	stored.EmailVerified = true
	stored.GivenName = "Ana"
	stored.FamilyName = "Silva"
	require.NoError(t, database.UpdateUser(context.Background(), nil, stored))

	pendingEmail := "resend.next." + strings.ToLower(fake.LetterN(10)) + "@example.com"
	askResp := makeAPIRequest(t, "PUT", appConfig.AuthServer.BaseURL+"/api/v1/account/email", accessToken,
		api.UpdateAccountEmailRequest{Email: pendingEmail, CurrentPassword: accountEmailPassword})
	_ = askResp.Body.Close()
	require.Equal(t, http.StatusOK, askResp.StatusCode)

	firstCode := latestEmailedVerificationCode(t, pendingEmail, 1)

	// Immediate resend is held by the 5-minute cooldown, not answered emailVerified=true.
	sendURL := appConfig.AuthServer.BaseURL + "/api/v1/account/email/verification/send"
	cooldownResp := makeAPIRequest(t, "POST", sendURL, accessToken, map[string]string{})
	defer func() { _ = cooldownResp.Body.Close() }()
	require.Equal(t, http.StatusOK, cooldownResp.StatusCode)
	var cooldownBody api.AccountEmailVerificationSendResponse
	require.NoError(t, json.NewDecoder(cooldownResp.Body).Decode(&cooldownBody))
	assert.True(t, cooldownBody.TooManyRequests)
	assert.False(t, cooldownBody.EmailVerified)
	assert.False(t, cooldownBody.EmailVerificationSent)

	// Backdate issued-at past the 5-minute cooldown (but well inside the 24-hour pending window).
	reloaded, err := database.GetUserByID(context.Background(), nil, u.ID)
	require.NoError(t, err)
	reloaded.EmailVerificationCodeIssuedAt = sql.NullTime{Time: time.Now().UTC().Add(-6 * time.Minute), Valid: true}
	require.NoError(t, database.UpdateUser(context.Background(), nil, reloaded))

	resendResp := makeAPIRequest(t, "POST", sendURL, accessToken, map[string]string{})
	defer func() { _ = resendResp.Body.Close() }()
	require.Equal(t, http.StatusOK, resendResp.StatusCode)
	var resendBody api.AccountEmailVerificationSendResponse
	require.NoError(t, json.NewDecoder(resendResp.Body).Decode(&resendBody))
	assert.True(t, resendBody.EmailVerificationSent)
	assert.Equal(t, pendingEmail, resendBody.EmailDestination)

	secondCode := latestEmailedVerificationCode(t, pendingEmail, 2)
	messages := awaitMailTo(t, pendingEmail)
	require.Len(t, messages, 2)
	assert.Contains(t, messages[0].HTML, "Hello "+pendingEmail+",")
	assert.NotContains(t, messages[0].HTML+messages[0].Text+messages[0].Subject, "Ana")
	assert.NotContains(t, strings.ToLower(messages[0].HTML+messages[0].Text+messages[0].Subject), stored.Email)

	// The superseded code is refused; the fresh one confirms the change.
	if firstCode != secondCode {
		oldResp := makeAPIRequest(t, "POST", appConfig.AuthServer.BaseURL+"/api/v1/account/email/verification", accessToken,
			api.VerifyAccountEmailRequest{VerificationCode: firstCode})
		_ = oldResp.Body.Close()
		assert.Equal(t, http.StatusBadRequest, oldResp.StatusCode)
	}

	confirmResp := makeAPIRequest(t, "POST", appConfig.AuthServer.BaseURL+"/api/v1/account/email/verification", accessToken,
		api.VerifyAccountEmailRequest{VerificationCode: secondCode})
	defer func() { _ = confirmResp.Body.Close() }()
	require.Equal(t, http.StatusOK, confirmResp.StatusCode)
	var updated api.UpdateUserResponse
	require.NoError(t, json.NewDecoder(confirmResp.Body).Decode(&updated))
	assert.Equal(t, pendingEmail, updated.User.Email)
	assert.True(t, updated.User.EmailVerified)
	assert.Empty(t, updated.User.PendingEmail)
}

// TestAPIAccountEmailVerification_ConfirmTakenAddressReturns409AndDropsPendingChange pins decision 6:
// when another account holds the pending address by the time the code is submitted, confirmation
// answers 409 EMAIL_ALREADY_EXISTS, keeps the account on its current address, drops the pending
// change and its code, and sends no email-changed notice.
func TestAPIAccountEmailVerification_ConfirmTakenAddressReturns409AndDropsPendingChange(t *testing.T) {
	useMailpitSMTP(t)
	accessToken, u := accountEmailUserWithPassword(t)

	stored, err := database.GetUserByID(context.Background(), nil, u.ID)
	require.NoError(t, err)
	originalEmail := "orig." + strings.ToLower(fake.LetterN(10)) + "@example.com"
	stored.Email = originalEmail
	stored.EmailVerified = true
	require.NoError(t, database.UpdateUser(context.Background(), nil, stored))

	takenEmail := "taken." + strings.ToLower(fake.LetterN(10)) + "@example.com"
	askResp := makeAPIRequest(t, "PUT", appConfig.AuthServer.BaseURL+"/api/v1/account/email", accessToken,
		api.UpdateAccountEmailRequest{Email: takenEmail, CurrentPassword: accountEmailPassword})
	_ = askResp.Body.Close()
	require.Equal(t, http.StatusOK, askResp.StatusCode)

	code := latestEmailedVerificationCode(t, takenEmail, 1)

	// Another user takes the address before confirmation.
	other := &record.User{Email: takenEmail, Enabled: true, Subject: fake.UUID()}
	require.NoError(t, database.CreateUser(context.Background(), nil, other))
	defer func() { _ = database.DeleteUser(context.Background(), nil, other.ID) }()

	verifyResp := makeAPIRequest(t, "POST", appConfig.AuthServer.BaseURL+"/api/v1/account/email/verification", accessToken,
		api.VerifyAccountEmailRequest{VerificationCode: code})
	defer func() { _ = verifyResp.Body.Close() }()
	require.Equal(t, http.StatusConflict, verifyResp.StatusCode)
	var errResp api.ErrorResponse
	require.NoError(t, json.NewDecoder(verifyResp.Body).Decode(&errResp))
	assert.Equal(t, "EMAIL_ALREADY_EXISTS", errResp.ErrorCode)

	after, err := database.GetUserByID(context.Background(), nil, u.ID)
	require.NoError(t, err)
	assert.Equal(t, originalEmail, after.Email)
	assert.True(t, after.EmailVerified)
	assert.False(t, after.PendingEmail.Valid, "the lost pending change must be dropped")
	assert.Nil(t, after.EmailVerificationCodeEncrypted, "its code must be dropped with it")
	assert.Empty(t, sentTo(t, originalEmail), "no notice when the address did not change")
}

// TestAPIAccountEmailVerification_SendAfterLapseClearsPendingAndMailsCurrentAddress pins decision 4:
// once a pending change has lapsed past 24 hours, sending a code on an unverified account mails the
// current address and removes the lapsed pending_email in the same write.
func TestAPIAccountEmailVerification_SendAfterLapseClearsPendingAndMailsCurrentAddress(t *testing.T) {
	useMailpitSMTP(t)
	accessToken, u := accountEmailUserWithPassword(t)

	stored, err := database.GetUserByID(context.Background(), nil, u.ID)
	require.NoError(t, err)
	currentEmail := "lapse.curr." + strings.ToLower(fake.LetterN(10)) + "@example.com"
	stored.Email = currentEmail
	stored.EmailVerified = false
	stored.GivenName = "Ana"
	stored.FamilyName = "Silva"
	require.NoError(t, database.UpdateUser(context.Background(), nil, stored))

	lapsedPending := "lapse.pend." + strings.ToLower(fake.LetterN(10)) + "@example.com"
	askResp := makeAPIRequest(t, "PUT", appConfig.AuthServer.BaseURL+"/api/v1/account/email", accessToken,
		api.UpdateAccountEmailRequest{Email: lapsedPending, CurrentPassword: accountEmailPassword})
	_ = askResp.Body.Close()
	require.Equal(t, http.StatusOK, askResp.StatusCode)

	// Age the pending change past 24 hours.
	reloaded, err := database.GetUserByID(context.Background(), nil, u.ID)
	require.NoError(t, err)
	reloaded.EmailVerificationCodeIssuedAt = sql.NullTime{
		Time:  time.Now().UTC().Add(-record.PendingEmailChangeLifetime - time.Minute),
		Valid: true,
	}
	require.NoError(t, database.UpdateUser(context.Background(), nil, reloaded))

	sendResp := makeAPIRequest(t, "POST", appConfig.AuthServer.BaseURL+"/api/v1/account/email/verification/send", accessToken, map[string]string{})
	defer func() { _ = sendResp.Body.Close() }()
	require.Equal(t, http.StatusOK, sendResp.StatusCode)
	var sendBody api.AccountEmailVerificationSendResponse
	require.NoError(t, json.NewDecoder(sendResp.Body).Decode(&sendBody))
	assert.True(t, sendBody.EmailVerificationSent)
	assert.Equal(t, currentEmail, sendBody.EmailDestination)

	after, err := database.GetUserByID(context.Background(), nil, u.ID)
	require.NoError(t, err)
	assert.False(t, after.PendingEmail.Valid, "lapsed pending_email must be removed in the same write")

	messages := awaitMailTo(t, currentEmail)
	require.Len(t, messages, 1)
	assert.Contains(t, messages[0].HTML, "Hello Ana Silva,")
}

// TestAPIAccountEmailVerification_RollingUpgradeEqualAddressVerifiesAsCurrent pins the
// mixed-version rolling-upgrade case (#947 decision 13): a new pod stores pending_email, then an
// older pod handling a retry moves email to that same address (unverified, clearing the code while
// leaving pending_email and issued-at in place). On the new pod, the equal-address state is
// handled as current-address verification: the resend cooldown is preserved, a fresh send after the
// cooldown retires the redundant pending_email and mails a current-address code, and submitting
// that code returns 200, verifies the address and sends no address-change notice.
func TestAPIAccountEmailVerification_RollingUpgradeEqualAddressVerifiesAsCurrent(t *testing.T) {
	useMailpitSMTP(t)
	accessToken, u := accountEmailUserWithPassword(t)

	stored, err := database.GetUserByID(context.Background(), nil, u.ID)
	require.NoError(t, err)
	originalEmail := "roll.orig." + strings.ToLower(fake.LetterN(10)) + "@example.com"
	stored.Email = originalEmail
	stored.EmailVerified = true
	stored.GivenName = "Ana"
	stored.FamilyName = "Silva"
	require.NoError(t, database.UpdateUser(context.Background(), nil, stored))

	targetEmail := "roll.next." + strings.ToLower(fake.LetterN(10)) + "@example.com"
	askResp := makeAPIRequest(t, "PUT", appConfig.AuthServer.BaseURL+"/api/v1/account/email", accessToken,
		api.UpdateAccountEmailRequest{Email: targetEmail, CurrentPassword: accountEmailPassword})
	_ = askResp.Body.Close()
	require.Equal(t, http.StatusOK, askResp.StatusCode)
	_ = latestEmailedVerificationCode(t, targetEmail, 1)

	// Simulate an older pod handling a retry of PUT /api/v1/account/email to targetEmail: it
	// updates email and clears email_verified and the code while leaving pending_email and
	// email_verification_code_issued_at untouched (pending_email is tagged dont-update, so
	// UpdateUser reproduces the older pod's write cleanly).
	afterAsk, err := database.GetUserByID(context.Background(), nil, u.ID)
	require.NoError(t, err)
	afterAsk.Email = targetEmail
	afterAsk.EmailVerified = false
	afterAsk.EmailVerificationCodeEncrypted = nil
	require.NoError(t, database.UpdateUser(context.Background(), nil, afterAsk))

	// Profile hides the redundant pending_email.
	profResp := makeAPIRequest(t, "GET", appConfig.AuthServer.BaseURL+"/api/v1/account/profile", accessToken, nil)
	defer func() { _ = profResp.Body.Close() }()
	require.Equal(t, http.StatusOK, profResp.StatusCode)
	var prof api.GetUserResponse
	require.NoError(t, json.NewDecoder(profResp.Body).Decode(&prof))
	assert.Equal(t, targetEmail, prof.User.Email)
	assert.False(t, prof.User.EmailVerified)
	assert.Empty(t, prof.User.PendingEmail)

	// Cooldown from the initial code is still preserved.
	sendURL := appConfig.AuthServer.BaseURL + "/api/v1/account/email/verification/send"
	cooldownResp := makeAPIRequest(t, "POST", sendURL, accessToken, map[string]string{})
	defer func() { _ = cooldownResp.Body.Close() }()
	require.Equal(t, http.StatusOK, cooldownResp.StatusCode)
	var cooldownBody api.AccountEmailVerificationSendResponse
	require.NoError(t, json.NewDecoder(cooldownResp.Body).Decode(&cooldownBody))
	assert.True(t, cooldownBody.TooManyRequests)
	assert.Positive(t, cooldownBody.WaitInSeconds)

	// Advance past the 5-minute cooldown and request a fresh code.
	reloaded, err := database.GetUserByID(context.Background(), nil, u.ID)
	require.NoError(t, err)
	reloaded.EmailVerificationCodeIssuedAt = sql.NullTime{Time: time.Now().UTC().Add(-6 * time.Minute), Valid: true}
	require.NoError(t, database.UpdateUser(context.Background(), nil, reloaded))

	sendResp := makeAPIRequest(t, "POST", sendURL, accessToken, map[string]string{})
	defer func() { _ = sendResp.Body.Close() }()
	require.Equal(t, http.StatusOK, sendResp.StatusCode)
	var sendBody api.AccountEmailVerificationSendResponse
	require.NoError(t, json.NewDecoder(sendResp.Body).Decode(&sendBody))
	assert.True(t, sendBody.EmailVerificationSent)
	assert.Equal(t, targetEmail, sendBody.EmailDestination)

	afterSend, err := database.GetUserByID(context.Background(), nil, u.ID)
	require.NoError(t, err)
	assert.False(t, afterSend.PendingEmail.Valid, "redundant pending_email must be retired on send")

	freshCode := latestEmailedVerificationCode(t, targetEmail, 2)
	verifyResp := makeAPIRequest(t, "POST", appConfig.AuthServer.BaseURL+"/api/v1/account/email/verification", accessToken,
		api.VerifyAccountEmailRequest{VerificationCode: freshCode})
	defer func() { _ = verifyResp.Body.Close() }()
	require.Equal(t, http.StatusOK, verifyResp.StatusCode)
	var verified api.UpdateUserResponse
	require.NoError(t, json.NewDecoder(verifyResp.Body).Decode(&verified))
	assert.Equal(t, targetEmail, verified.User.Email)
	assert.True(t, verified.User.EmailVerified)
	assert.Empty(t, verified.User.PendingEmail)

	// No address-change notice was sent to the previous address.
	time.Sleep(150 * time.Millisecond)
	assert.Empty(t, sentTo(t, originalEmail), "current-address verification must not send an address-change notice")
}

// TestAPIAccountEmail_ResponseUpdatedAtMatchesImmediateProfileRead pins decision 5 across all
// user-returning account email mutations: requesting a pending change, cancelling it, confirming
// it, and verifying the current address each return the exact persisted updatedAt that an
// immediate GET /api/v1/account/profile reads back.
func TestAPIAccountEmail_ResponseUpdatedAtMatchesImmediateProfileRead(t *testing.T) {
	useMailpitSMTP(t)
	accessToken, u := accountEmailUserWithPassword(t)

	readProfile := func(t *testing.T) api.UserResponse {
		t.Helper()
		resp := makeAPIRequest(t, "GET", appConfig.AuthServer.BaseURL+"/api/v1/account/profile", accessToken, nil)
		defer func() { _ = resp.Body.Close() }()
		require.Equal(t, http.StatusOK, resp.StatusCode)
		var out api.GetUserResponse
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))
		return out.User
	}

	assertMatchesProfile := func(t *testing.T, op string, got api.UserResponse) {
		t.Helper()
		profile := readProfile(t)
		require.NotNil(t, got.UpdatedAt, "%s: response UpdatedAt must be set", op)
		require.NotNil(t, profile.UpdatedAt, "%s: profile UpdatedAt must be set", op)
		assert.Truef(t, got.UpdatedAt.Equal(*profile.UpdatedAt),
			"%s: response updatedAt %v != stored profile updatedAt %v", op, *got.UpdatedAt, *profile.UpdatedAt)
		assert.Equal(t, profile, got, "%s: returned user must match the stored profile", op)
	}

	// 1. Plain verification of the unverified current address.
	sendResp := makeAPIRequest(t, "POST", appConfig.AuthServer.BaseURL+"/api/v1/account/email/verification/send", accessToken, map[string]string{})
	_ = sendResp.Body.Close()
	require.Equal(t, http.StatusOK, sendResp.StatusCode)
	currentCode := latestEmailedVerificationCode(t, u.Email, 1)

	verifyCurrentResp := makeAPIRequest(t, "POST", appConfig.AuthServer.BaseURL+"/api/v1/account/email/verification", accessToken,
		api.VerifyAccountEmailRequest{VerificationCode: currentCode})
	defer func() { _ = verifyCurrentResp.Body.Close() }()
	require.Equal(t, http.StatusOK, verifyCurrentResp.StatusCode)
	var verifiedCurrent api.UpdateUserResponse
	require.NoError(t, json.NewDecoder(verifyCurrentResp.Body).Decode(&verifiedCurrent))
	assertMatchesProfile(t, "verify current email", verifiedCurrent.User)

	// 2. Request a pending email change.
	pending1 := "ts1." + strings.ToLower(fake.LetterN(8)) + "@example.com"
	ask1Resp := makeAPIRequest(t, "PUT", appConfig.AuthServer.BaseURL+"/api/v1/account/email", accessToken,
		api.UpdateAccountEmailRequest{Email: pending1, CurrentPassword: accountEmailPassword})
	defer func() { _ = ask1Resp.Body.Close() }()
	require.Equal(t, http.StatusOK, ask1Resp.StatusCode)
	var asked1 api.UpdateUserResponse
	require.NoError(t, json.NewDecoder(ask1Resp.Body).Decode(&asked1))
	assertMatchesProfile(t, "request pending email change", asked1.User)

	// 3. Cancel the pending email change.
	cancelResp := makeAPIRequest(t, "DELETE", appConfig.AuthServer.BaseURL+"/api/v1/account/email/pending", accessToken, nil)
	defer func() { _ = cancelResp.Body.Close() }()
	require.Equal(t, http.StatusOK, cancelResp.StatusCode)
	var cancelled api.UpdateUserResponse
	require.NoError(t, json.NewDecoder(cancelResp.Body).Decode(&cancelled))
	assertMatchesProfile(t, "cancel pending email change", cancelled.User)

	// 4. Request another pending email change and confirm it.
	pending2 := "ts2." + strings.ToLower(fake.LetterN(8)) + "@example.com"
	ask2Resp := makeAPIRequest(t, "PUT", appConfig.AuthServer.BaseURL+"/api/v1/account/email", accessToken,
		api.UpdateAccountEmailRequest{Email: pending2, CurrentPassword: accountEmailPassword})
	defer func() { _ = ask2Resp.Body.Close() }()
	require.Equal(t, http.StatusOK, ask2Resp.StatusCode)
	var asked2 api.UpdateUserResponse
	require.NoError(t, json.NewDecoder(ask2Resp.Body).Decode(&asked2))
	assertMatchesProfile(t, "second pending email change", asked2.User)

	confirmCode := latestEmailedVerificationCode(t, pending2, 1)
	confirmResp := makeAPIRequest(t, "POST", appConfig.AuthServer.BaseURL+"/api/v1/account/email/verification", accessToken,
		api.VerifyAccountEmailRequest{VerificationCode: confirmCode})
	defer func() { _ = confirmResp.Body.Close() }()
	require.Equal(t, http.StatusOK, confirmResp.StatusCode)
	var confirmed api.UpdateUserResponse
	require.NoError(t, json.NewDecoder(confirmResp.Body).Decode(&confirmed))
	assertMatchesProfile(t, "confirm pending email change", confirmed.User)
}
