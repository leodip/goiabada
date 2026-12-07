package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/PuerkitoBio/goquery"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/otp/otptest"
	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An authenticator code is accepted for the previous and the current 30-second step (#142). A code
// from the next step is handled differently depending on whether the user already has a stored
// authenticator (#950 decision 1):
//   - Against a stored authenticator at sign-in: answered as a wrong code, charged to the otp rate
//     tier (5 per user per 15 minutes, always on), and counted toward the authenticator's
//     consecutive-failure limit, while still audited as auth_failed_otp with reason clock_ahead.
//   - While setting up an authenticator (the setup form during sign-in, and PUT /api/v1/account/otp
//     when enabling): refused with the clock message (and OTP_CLOCK_AHEAD on the API), spending no
//     failed-code or failed-password budget and counting nothing against the authenticator, and
//     audited as auth_failed_otp with reason clock_ahead.

// wrongOTPCodeMessage is what the user is told about a wrong authenticator code.
const wrongOTPCodeMessage = "That code isn't right. Codes change every 30 seconds, so enter the one your app shows now. " +
	"If your codes keep being refused, check that your device sets its date and time automatically."

// clockAheadMessage is what the user is told about a code from the next step during setup.
const clockAheadMessage = "Your device's clock seems to be ahead. Check that its date and time are set " +
	"automatically, then enter the code your app shows."

// otpRateBudget is the otp tier's refusals per user per 15 minutes.
const otpRateBudget = 5

// assertOTPRefusedWith asserts the OTP form was drawn again with wantMessage, and leaves the page
// readable for the next submission.
func assertOTPRefusedWith(t *testing.T, resp *http.Response, wantMessage string) {
	t.Helper()

	require.Equal(t, http.StatusOK, resp.StatusCode,
		"expected the OTP form drawn again, got a redirect to %q", resp.Header.Get("Location"))

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	resp.Body = io.NopCloser(bytes.NewReader(body))

	doc, err := goquery.NewDocumentFromReader(bytes.NewReader(body))
	require.NoError(t, err)
	assert.Equal(t, wantMessage, strings.TrimSpace(doc.Find(`[role="alert"]`).Text()))
}

// assertClockAheadRefused asserts the OTP form was drawn again with the clock-ahead message, and
// leaves the page readable for the next submission.
func assertClockAheadRefused(t *testing.T, resp *http.Response) {
	t.Helper()
	assertOTPRefusedWith(t, resp, clockAheadMessage)
}

// clockAheadRefusalsFor counts the auth_failed_otp records naming userID with reason clock_ahead.
func clockAheadRefusalsFor(t *testing.T, adminToken string, userID int64) int {
	t.Helper()

	logs := requireAuditLogs(t, adminToken, "auditEvent="+audit.EventAuthFailedOTP+"&size=200")

	count := 0
	for _, entry := range logs.AuditLogs {
		var details map[string]any
		require.NoError(t, json.Unmarshal([]byte(entry.Details), &details))
		if id, ok := details["user_id"].(float64); ok && int64(id) == userID && details["reason"] == "clock_ahead" {
			count++
		}
	}
	return count
}

// Can exceed 1 s when a run crosses the last two seconds of a 30-second TOTP step, which
// otptest.NextStepCode waits out so the step cannot turn before the server checks the code (#1056).
func TestAuthOTP_ANextStepCodeAtSignInIsRefusedAsAWrongCode(t *testing.T) {
	requireDatabaseAuditLogs(t)
	adminToken, _ := createAdminClientWithToken(t)
	client, redirectURI, user, password, otpSecret := createLevel2MandatoryUser(t, true)

	httpClient, page, otpURL := startOTPCeremony(t, client, redirectURI, user, password, "")
	for i := 0; i < otpRateBudget; i++ {
		refused := authenticateWithOTP(t, httpClient, otpURL, page, otptest.NextStepCode(t, otpSecret))
		_ = page.Body.Close()
		assertOTPRefusedWith(t, refused, wrongOTPCodeMessage)
		page = refused
	}

	stored, err := database.GetUserByID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	assert.Equal(t, int64(otpRateBudget), stored.OTPConsecutiveFailures,
		"a next-step code against a stored authenticator counts toward consecutive failures")
	assert.Zero(t, stored.LastOTPStep, "and claims no step")
	assert.Equal(t, otpRateBudget, clockAheadRefusalsFor(t, adminToken, user.ID))

	// The 5 refusals spent the otp tier's budget, so the next submission is refused with 429 even
	// with a valid current code.
	limited := authenticateWithOTP(t, httpClient, otpURL, page, otptest.Code(t, otpSecret, time.Now()))
	_ = page.Body.Close()
	assert.Equal(t, http.StatusTooManyRequests, limited.StatusCode)
	_ = limited.Body.Close()
}

// Can exceed 1 s when a run crosses the last two seconds of a 30-second TOTP step, which
// otptest.NextStepCode waits out so the step cannot turn before the server checks the code (#1056).
func TestAuthOTP_ANextStepCodeOnTheSetupFormIsRefusedAsAClockRunningAhead(t *testing.T) {
	requireDatabaseAuditLogs(t)
	adminToken, _ := createAdminClientWithToken(t)
	client, redirectURI, user, password, _ := createLevel2MandatoryUser(t, false)

	httpClient, page, otpURL := startOTPCeremony(t, client, redirectURI, user, password, "")
	secret := getOTPSecretFromEnrollmentPage(t, page)
	for i := 0; i < otpRateBudget+1; i++ {
		refused := authenticateWithOTP(t, httpClient, otpURL, page, otptest.NextStepCode(t, secret))
		_ = page.Body.Close()
		assertClockAheadRefused(t, refused)
		// Still the setup form, with the key the user has already scanned.
		assert.Equal(t, secret, getOTPSecretFromEnrollmentPage(t, refused))
		page = refused
	}

	stored, err := database.GetUserByID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	assert.False(t, stored.OTPEnabled, "nothing was set up")
	assert.Zero(t, stored.LastOTPStep, "and no step was claimed")
	assert.Equal(t, otpRateBudget+1, clockAheadRefusalsFor(t, adminToken, user.ID))

	resp := passSetupRecoveryCodes(t, httpClient, authenticateWithOTP(t, httpClient, otpURL, page, otptest.Code(t, secret, time.Now())))
	_ = page.Body.Close()
	assertRedirect(t, resp, "/auth/completed")
	_ = resp.Body.Close()
}

func TestAPIAccountOTPPut_Enable_ANextStepCodeIsRefusedAsAClockRunningAhead(t *testing.T) {
	requireDatabaseAuditLogs(t)
	adminToken, _ := createAdminClientWithToken(t)
	accessToken, _ := consoleAccountUser(t, "Correct1!")
	userID := getAccountUserID(t, accessToken)
	setUserPasswordForOTP(t, userID, "Correct1!")
	resetOTPStateForTest(t, userID)

	issued := getOTPEnrollment(t, accessToken)

	status, body := putAccountOTP(t, accessToken, api.UpdateAccountOTPRequest{
		Enabled: true, Password: "Correct1!", OTPCode: otptest.NextStepCode(t, issued.SecretKey),
	})
	require.Equal(t, http.StatusBadRequest, status, body)
	var refusal api.ErrorResponse
	require.NoError(t, json.Unmarshal([]byte(body), &refusal))
	assert.Equal(t, "OTP_CLOCK_AHEAD", refusal.ErrorCode)
	assert.Equal(t, clockAheadMessage, refusal.ErrorDescription)
	assert.Equal(t, 1, clockAheadRefusalsFor(t, adminToken, userID))

	stored, err := database.GetUserByID(context.Background(), nil, userID)
	require.NoError(t, err)
	assert.False(t, stored.OTPEnabled)
	assert.Zero(t, stored.LastOTPStep, "no step was claimed")

	// The current code, from the same issued key, enables.
	status, body = putAccountOTP(t, accessToken, api.UpdateAccountOTPRequest{
		Enabled: true, Password: "Correct1!", OTPCode: otptest.Code(t, issued.SecretKey, time.Now()),
	})
	assert.Equal(t, http.StatusOK, status, body)
}
