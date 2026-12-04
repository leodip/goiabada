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

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAPIAccountEmailPendingDelete_CancelsAndAuditsOnce pins decisions 3, 5 and 9 over real HTTP:
// cancelling an active pending change clears pendingEmail and its verification code, writes
// cancelled_own_email_change with no email address in details, rejects the old code afterwards,
// and a second cancel with nothing pending answers 200 without writing another audit entry.
func TestAPIAccountEmailPendingDelete_CancelsAndAuditsOnce(t *testing.T) {
	useMailpitSMTP(t)
	accessToken, u := accountEmailUserWithPassword(t)

	pending := strings.ToLower(fake.LetterN(8)) + "@example.com"
	askResp := makeAPIRequest(t, "PUT", appConfig.AuthServer.BaseURL+"/api/v1/account/email", accessToken,
		api.UpdateAccountEmailRequest{Email: pending, CurrentPassword: accountEmailPassword})
	_ = askResp.Body.Close()
	require.Equal(t, http.StatusOK, askResp.StatusCode)
	oldCode := latestEmailedVerificationCode(t, pending, 1)

	cancelURL := appConfig.AuthServer.BaseURL + "/api/v1/account/email/pending"
	resp := makeAPIRequest(t, "DELETE", cancelURL, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	var body api.UpdateUserResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	assert.Equal(t, u.Email, body.User.Email)
	assert.Equal(t, u.EmailVerified, body.User.EmailVerified)
	assert.Empty(t, body.User.PendingEmail)

	afterCancel, err := database.GetUserByID(context.Background(), nil, u.ID)
	require.NoError(t, err)
	assert.Equal(t, u.Email, afterCancel.Email)
	assert.False(t, afterCancel.PendingEmail.Valid)
	assert.Empty(t, afterCancel.EmailVerificationCodeEncrypted)

	// The code mailed to the cancelled pending address is now refused.
	verifyResp := makeAPIRequest(t, "POST", appConfig.AuthServer.BaseURL+"/api/v1/account/email/verification", accessToken,
		api.VerifyAccountEmailRequest{VerificationCode: oldCode})
	_ = verifyResp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, verifyResp.StatusCode)

	// Exactly one cancelled_own_email_change entry, with no email address in details.
	rows, total, err := database.GetAuditLogsPaginated(context.Background(), nil, 1, 10, record.AuditLogFilter{
		AuditEvent: audit.EventCancelledOwnEmailChange,
		UserID:     u.ID,
	})
	require.NoError(t, err)
	require.Equal(t, 1, total)
	assert.NotContains(t, rows[0].Details, pending)
	assert.NotContains(t, rows[0].Details, u.Email)

	// Cancelling again with nothing pending answers 200 and writes no second audit entry.
	resp2 := makeAPIRequest(t, "DELETE", cancelURL, accessToken, nil)
	defer func() { _ = resp2.Body.Close() }()
	require.Equal(t, http.StatusOK, resp2.StatusCode)

	_, totalAfterSecond, err := database.GetAuditLogsPaginated(context.Background(), nil, 1, 10, record.AuditLogFilter{
		AuditEvent: audit.EventCancelledOwnEmailChange,
		UserID:     u.ID,
	})
	require.NoError(t, err)
	assert.Equal(t, 1, totalAfterSecond)
}

// TestAPIAccountEmailPendingDelete_WorksWithSMTPOff pins decision 16 over real HTTP: an account
// can still cancel an existing pending email change after an administrator turns SMTP off.
func TestAPIAccountEmailPendingDelete_WorksWithSMTPOff(t *testing.T) {
	useMailpitSMTP(t)
	accessToken, u := accountEmailUserWithPassword(t)

	pending := strings.ToLower(fake.LetterN(8)) + "@example.com"
	askResp := makeAPIRequest(t, "PUT", appConfig.AuthServer.BaseURL+"/api/v1/account/email", accessToken,
		api.UpdateAccountEmailRequest{Email: pending, CurrentPassword: accountEmailPassword})
	_ = askResp.Body.Close()
	require.Equal(t, http.StatusOK, askResp.StatusCode)

	changeSettings(t, func(settings *record.Settings) {
		settings.SMTPEnabled = false
	})

	resp := makeAPIRequest(t, "DELETE", appConfig.AuthServer.BaseURL+"/api/v1/account/email/pending", accessToken, nil)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	var body api.UpdateUserResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	assert.Empty(t, body.User.PendingEmail)

	after, err := database.GetUserByID(context.Background(), nil, u.ID)
	require.NoError(t, err)
	assert.False(t, after.PendingEmail.Valid)
	assert.Empty(t, after.EmailVerificationCodeEncrypted)
}

// TestAPIAccountEmailPendingDelete_LeavesCurrentAddressCodeIntact pins decision 5 over real HTTP:
// when an unverified account has a verification code waiting for its current address and no
// pending change, DELETE /api/v1/account/email/pending answers 200, writes no audit entry, and
// leaves the current address's verification code usable.
func TestAPIAccountEmailPendingDelete_LeavesCurrentAddressCodeIntact(t *testing.T) {
	useMailpitSMTP(t)
	accessToken, u := accountEmailUserWithPassword(t)

	stored, err := database.GetUserByID(context.Background(), nil, u.ID)
	require.NoError(t, err)
	stored.EmailVerified = false
	require.NoError(t, database.UpdateUser(context.Background(), nil, stored))

	sendResp := makeAPIRequest(t, "POST", appConfig.AuthServer.BaseURL+"/api/v1/account/email/verification/send", accessToken, nil)
	_ = sendResp.Body.Close()
	require.Equal(t, http.StatusOK, sendResp.StatusCode)
	currentCode := latestEmailedVerificationCode(t, stored.Email, 1)

	cancelResp := makeAPIRequest(t, "DELETE", appConfig.AuthServer.BaseURL+"/api/v1/account/email/pending", accessToken, nil)
	_ = cancelResp.Body.Close()
	require.Equal(t, http.StatusOK, cancelResp.StatusCode)

	// No cancel event was recorded.
	_, total, err := database.GetAuditLogsPaginated(context.Background(), nil, 1, 10, record.AuditLogFilter{
		AuditEvent: audit.EventCancelledOwnEmailChange,
		UserID:     u.ID,
	})
	require.NoError(t, err)
	assert.Equal(t, 0, total)

	// The code waiting for the current address still verifies it.
	verifyResp := makeAPIRequest(t, "POST", appConfig.AuthServer.BaseURL+"/api/v1/account/email/verification", accessToken,
		api.VerifyAccountEmailRequest{VerificationCode: currentCode})
	defer func() { _ = verifyResp.Body.Close() }()
	require.Equal(t, http.StatusOK, verifyResp.StatusCode)
	var verified api.UpdateUserResponse
	require.NoError(t, json.NewDecoder(verifyResp.Body).Decode(&verified))
	assert.True(t, verified.User.EmailVerified)
}

func TestAPIAccountEmailPendingDelete_UnauthorizedAndScope(t *testing.T) {
	url := appConfig.AuthServer.BaseURL + "/api/v1/account/email/pending"

	req, err := http.NewRequest("DELETE", url, nil)
	require.NoError(t, err)
	resp, err := createHTTPClient(t).Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	tok := createClientCredentialsTokenWithoutRouteScope(t)
	resp2 := makeAPIRequest(t, "DELETE", url, tok, nil)
	defer func() { _ = resp2.Body.Close() }()
	assert.Equal(t, http.StatusForbidden, resp2.StatusCode)
	body2, _ := io.ReadAll(resp2.Body)
	assert.Contains(t, string(body2), "Insufficient scope.")
}

// TestAPIAdminEmailOperations_DiscardPendingEmailChange pins decision 3 over real HTTP: an
// administrator saving a user's email or verified flag clears the pending change and its code,
// and an administrator generating an email verification code removes the pending change and
// produces a code that verifies the user's current address.
func TestAPIAdminEmailOperations_DiscardPendingEmailChange(t *testing.T) {
	useMailpitSMTP(t)
	adminToken, _ := createAdminClientWithToken(t)

	t.Run("admin email save clears pending change and code", func(t *testing.T) {
		accessToken, u := accountEmailUserWithPassword(t)
		pending := strings.ToLower(fake.LetterN(8)) + "@example.com"
		askResp := makeAPIRequest(t, "PUT", appConfig.AuthServer.BaseURL+"/api/v1/account/email", accessToken,
			api.UpdateAccountEmailRequest{Email: pending, CurrentPassword: accountEmailPassword})
		_ = askResp.Body.Close()
		require.Equal(t, http.StatusOK, askResp.StatusCode)

		// Admin saves the same address with EmailVerified toggled: must still discard pending change.
		adminURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/" + strconv.FormatInt(u.ID, 10) + "/email"
		resp := makeAPIRequest(t, "PUT", adminURL, adminToken,
			api.UpdateUserEmailRequest{Email: u.Email, EmailVerified: !u.EmailVerified})
		defer func() { _ = resp.Body.Close() }()
		require.Equal(t, http.StatusOK, resp.StatusCode)

		var updated api.UpdateUserResponse
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&updated))
		assert.Empty(t, updated.User.PendingEmail)

		persisted, err := database.GetUserByID(context.Background(), nil, u.ID)
		require.NoError(t, err)
		assert.False(t, persisted.PendingEmail.Valid)
		assert.Empty(t, persisted.EmailVerificationCodeEncrypted)
		assert.False(t, persisted.EmailVerificationCodeIssuedAt.Valid)
	})

	t.Run("admin generated verification code discards pending change and verifies current address", func(t *testing.T) {
		accessToken, u := accountEmailUserWithPassword(t)
		pending := strings.ToLower(fake.LetterN(8)) + "@example.com"
		askResp := makeAPIRequest(t, "PUT", appConfig.AuthServer.BaseURL+"/api/v1/account/email", accessToken,
			api.UpdateAccountEmailRequest{Email: pending, CurrentPassword: accountEmailPassword})
		_ = askResp.Body.Close()
		require.Equal(t, http.StatusOK, askResp.StatusCode)

		codeURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/" + strconv.FormatInt(u.ID, 10) + "/email/verification-code"
		genResp := makeAPIRequest(t, "POST", codeURL, adminToken, nil)
		defer func() { _ = genResp.Body.Close() }()
		require.Equal(t, http.StatusOK, genResp.StatusCode)

		var genBody api.GenerateUserEmailVerificationCodeResponse
		require.NoError(t, json.NewDecoder(genResp.Body).Decode(&genBody))
		assert.Equal(t, u.Email, genBody.Email)
		assert.NotEmpty(t, genBody.VerificationCode)

		persisted, err := database.GetUserByID(context.Background(), nil, u.ID)
		require.NoError(t, err)
		assert.False(t, persisted.PendingEmail.Valid)
		assert.False(t, persisted.EmailVerified)

		// The administrator-generated code verifies the current address, not the discarded pending one.
		verifyResp := makeAPIRequest(t, "POST", appConfig.AuthServer.BaseURL+"/api/v1/account/email/verification", accessToken,
			api.VerifyAccountEmailRequest{VerificationCode: genBody.VerificationCode})
		defer func() { _ = verifyResp.Body.Close() }()
		require.Equal(t, http.StatusOK, verifyResp.StatusCode)

		var verified api.UpdateUserResponse
		require.NoError(t, json.NewDecoder(verifyResp.Body).Decode(&verified))
		assert.Equal(t, u.Email, verified.User.Email)
		assert.True(t, verified.User.EmailVerified)
		assert.Empty(t, verified.User.PendingEmail)
	})

	t.Run("lapsed pending change cancel answers 200 without auditing", func(t *testing.T) {
		accessToken, u := accountEmailUserWithPassword(t)
		pending := strings.ToLower(fake.LetterN(8)) + "@example.com"
		askResp := makeAPIRequest(t, "PUT", appConfig.AuthServer.BaseURL+"/api/v1/account/email", accessToken,
			api.UpdateAccountEmailRequest{Email: pending, CurrentPassword: accountEmailPassword})
		_ = askResp.Body.Close()
		require.Equal(t, http.StatusOK, askResp.StatusCode)

		// Age the pending change past 24 hours.
		persisted, err := database.GetUserByID(context.Background(), nil, u.ID)
		require.NoError(t, err)
		persisted.EmailVerificationCodeIssuedAt = sql.NullTime{Time: time.Now().UTC().Add(-25 * time.Hour), Valid: true}
		require.NoError(t, database.UpdateUser(context.Background(), nil, persisted))

		resp := makeAPIRequest(t, "DELETE", appConfig.AuthServer.BaseURL+"/api/v1/account/email/pending", accessToken, nil)
		defer func() { _ = resp.Body.Close() }()
		require.Equal(t, http.StatusOK, resp.StatusCode)

		var body api.UpdateUserResponse
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
		assert.Empty(t, body.User.PendingEmail)

		_, total, err := database.GetAuditLogsPaginated(context.Background(), nil, 1, 10, record.AuditLogFilter{
			AuditEvent: audit.EventCancelledOwnEmailChange,
			UserID:     u.ID,
		})
		require.NoError(t, err)
		assert.Equal(t, 0, total)
	})
}
