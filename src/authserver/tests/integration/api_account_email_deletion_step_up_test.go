package integration

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAPIAccountEmailAndDeletion_RememberedBrowserChallengedBeforeEffects verifies that every
// Account API email lifecycle operation—PUT /email (Tier 2b: guard before limiter),
// DELETE /email/pending, POST /email/verification/send (Tier 2a: limiter before guard), and
// POST /email/verification—challenges a fresh remembered_browser grant with RFC 9470's 401 before
// touching stored email/pending state, outgoing mail or audit events, while allowing ordinary
// fresh optional password-only sign-ins (#1171, #1278).
func TestAPIAccountEmailAndDeletion_RememberedBrowserChallengedBeforeEffects(t *testing.T) {
	requireDatabaseAuditLogs(t)
	useMailpitSMTP(t)
	ctx := context.Background()
	tfp := trustedFirstPartySignInClient(t)

	t.Run("PUT /api/v1/account/email", func(t *testing.T) {
		user := consoleSignInUser(t, "en")
		browser := createHTTPClient(t)
		markedToken, _ := issueRememberedBrowserGrant(t, browser, tfp, user, nil)

		pending := strings.ToLower(fake.LetterN(8)) + "@example.com"

		username := fake.Username()
		assertAPIStepUpRefusal(t, makeAPIRequest(t, http.MethodPut, appConfig.AuthServer.BaseURL+"/api/v1/account/username", markedToken, api.ChangeUsernameRequest{Username: &username}))
		assertAPIStepUpRefusal(t, makeAPIRequest(t, http.MethodDelete, appConfig.AuthServer.BaseURL+"/api/v1/account/email", markedToken, nil))

		// On Tier 2b, RequireRecentAuthentication runs before the account_email_change rate limiter,
		// so repeated marked calls are all challenged 401 and spend zero quota (#1278).
		for i := 0; i < 6; i++ {
			resp := makeAPIRequest(t, http.MethodPut, appConfig.AuthServer.BaseURL+"/api/v1/account/email", markedToken,
				api.UpdateAccountEmailRequest{Email: pending})
			assertAPIStepUpRefusal(t, resp)
		}

		stored, err := database.GetUserByID(ctx, nil, user.ID)
		require.NoError(t, err)
		assert.Equal(t, user.Email, stored.Email)
		assert.False(t, stored.PendingEmail.Valid, "pendingEmail stays unset")
		assert.Empty(t, stored.EmailVerificationCodeEncrypted, "no verification code issued")
		assert.Empty(t, auditEventsOfTypeForUser(t, user.ID, audit.EventUpdatedUserEmail))
		assert.Empty(t, sentTo(t, pending))
		assert.Empty(t, sentTo(t, user.Email))

		// Because the 6 refused marked calls spent no account_email_change quota, a fresh sign-in
		// for the SAME user succeeds immediately.
		fresh := signInOn(t, createHTTPClient(t), tfp, user, nil, nil)
		freshPending := strings.ToLower(fake.LetterN(8)) + "@example.com"
		okResp := makeAPIRequest(t, http.MethodPut, appConfig.AuthServer.BaseURL+"/api/v1/account/email", fresh.accessToken(t),
			api.UpdateAccountEmailRequest{Email: freshPending})
		defer func() { _ = okResp.Body.Close() }()
		require.Equal(t, http.StatusOK, okResp.StatusCode)
		assert.Len(t, awaitMailTo(t, freshPending), 1)
	})

	t.Run("DELETE /api/v1/account/email/pending", func(t *testing.T) {
		user := consoleSignInUser(t, "en")
		fresh := signInOn(t, createHTTPClient(t), tfp, user, nil, nil)
		pending := strings.ToLower(fake.LetterN(8)) + "@example.com"
		askResp := makeAPIRequest(t, http.MethodPut, appConfig.AuthServer.BaseURL+"/api/v1/account/email", fresh.accessToken(t),
			api.UpdateAccountEmailRequest{Email: pending})
		_ = askResp.Body.Close()
		require.Equal(t, http.StatusOK, askResp.StatusCode)

		markedToken, _ := issueRememberedBrowserGrant(t, createHTTPClient(t), tfp, user, nil)
		resp := makeAPIRequest(t, http.MethodDelete, appConfig.AuthServer.BaseURL+"/api/v1/account/email/pending", markedToken, nil)
		assertAPIStepUpRefusal(t, resp)

		stored, err := database.GetUserByID(ctx, nil, user.ID)
		require.NoError(t, err)
		assert.True(t, stored.PendingEmail.Valid)
		assert.Equal(t, pending, stored.PendingEmail.String, "pending email unchanged after marked refusal")
		assert.NotEmpty(t, stored.EmailVerificationCodeEncrypted)
		assert.Empty(t, auditEventsOfTypeForUser(t, user.ID, audit.EventCancelledOwnEmailChange))

		// Ordinary fresh grant still cancels the pending change.
		okResp := makeAPIRequest(t, http.MethodDelete, appConfig.AuthServer.BaseURL+"/api/v1/account/email/pending", fresh.accessToken(t), nil)
		defer func() { _ = okResp.Body.Close() }()
		require.Equal(t, http.StatusOK, okResp.StatusCode)
		afterCancel, err := database.GetUserByID(ctx, nil, user.ID)
		require.NoError(t, err)
		assert.False(t, afterCancel.PendingEmail.Valid)
	})

	t.Run("POST /api/v1/account/email/verification/send", func(t *testing.T) {
		user := consoleSignInUser(t, "en")
		user.EmailVerified = false
		require.NoError(t, database.UpdateUser(ctx, nil, user))

		markedToken, _ := issueRememberedBrowserGrant(t, createHTTPClient(t), tfp, user, nil)

		// Tier-2a send keeps the all-request limit (5/hr) ahead of RequireNoRememberedBrowser:
		// 5 marked calls are challenged 401 and the 6th answers 429 (#1171, #1278).
		for i := 0; i < 5; i++ {
			resp := makeAPIRequest(t, http.MethodPost, appConfig.AuthServer.BaseURL+"/api/v1/account/email/verification/send", markedToken, nil)
			assertAPIStepUpRefusal(t, resp)
		}
		limitResp := makeAPIRequest(t, http.MethodPost, appConfig.AuthServer.BaseURL+"/api/v1/account/email/verification/send", markedToken, nil)
		defer func() { _ = limitResp.Body.Close() }()
		assert.Equal(t, http.StatusTooManyRequests, limitResp.StatusCode, "Tier-2a all-request 429 precedence stays intact")

		stored, err := database.GetUserByID(ctx, nil, user.ID)
		require.NoError(t, err)
		assert.Empty(t, stored.EmailVerificationCodeEncrypted, "no verification code minted")
		assert.False(t, stored.EmailVerificationCodeIssuedAt.Valid, "cooldown not started")
		assert.Empty(t, sentTo(t, user.Email))

		// Ordinary fresh optional password-only sign-in still sends a verification code.
		freshUser := consoleSignInUser(t, "en")
		freshUser.EmailVerified = false
		require.NoError(t, database.UpdateUser(ctx, nil, freshUser))
		fresh := signInOn(t, createHTTPClient(t), tfp, freshUser, nil, nil)
		okResp := makeAPIRequest(t, http.MethodPost, appConfig.AuthServer.BaseURL+"/api/v1/account/email/verification/send", fresh.accessToken(t), nil)
		defer func() { _ = okResp.Body.Close() }()
		require.Equal(t, http.StatusOK, okResp.StatusCode)
		assert.Len(t, awaitMailTo(t, freshUser.Email), 1)
	})

	t.Run("POST /api/v1/account/email/verification", func(t *testing.T) {
		user := consoleSignInUser(t, "en")
		fresh := signInOn(t, createHTTPClient(t), tfp, user, nil, nil)
		pending := strings.ToLower(fake.LetterN(8)) + "@example.com"
		askResp := makeAPIRequest(t, http.MethodPut, appConfig.AuthServer.BaseURL+"/api/v1/account/email", fresh.accessToken(t),
			api.UpdateAccountEmailRequest{Email: pending})
		_ = askResp.Body.Close()
		require.Equal(t, http.StatusOK, askResp.StatusCode)
		validCode := latestEmailedVerificationCode(t, pending, 1)

		markedToken, _ := issueRememberedBrowserGrant(t, createHTTPClient(t), tfp, user, nil)

		// Valid code on a marked token is challenged before confirming the pending change or
		// notifying the old address.
		resp := makeAPIRequest(t, http.MethodPost, appConfig.AuthServer.BaseURL+"/api/v1/account/email/verification", markedToken,
			api.VerifyAccountEmailRequest{VerificationCode: validCode})
		assertAPIStepUpRefusal(t, resp)

		// Wrong codes on a marked token are challenged before spending any of the 5-failure
		// email_verification bucket.
		for i := 0; i < 6; i++ {
			wrongResp := makeAPIRequest(t, http.MethodPost, appConfig.AuthServer.BaseURL+"/api/v1/account/email/verification", markedToken,
				api.VerifyAccountEmailRequest{VerificationCode: "WRNG0000"})
			assertAPIStepUpRefusal(t, wrongResp)
		}

		stored, err := database.GetUserByID(ctx, nil, user.ID)
		require.NoError(t, err)
		assert.Equal(t, user.Email, stored.Email, "current email unchanged")
		assert.Equal(t, pending, stored.PendingEmail.String, "pending email still waiting")
		assert.Empty(t, sentTo(t, user.Email), "previous address not notified")

		// Ordinary fresh grant still verifies with the valid code (failure budget untouched).
		okResp := makeAPIRequest(t, http.MethodPost, appConfig.AuthServer.BaseURL+"/api/v1/account/email/verification", fresh.accessToken(t),
			api.VerifyAccountEmailRequest{VerificationCode: validCode})
		defer func() { _ = okResp.Body.Close() }()
		require.Equal(t, http.StatusOK, okResp.StatusCode)
		afterVerify, err := database.GetUserByID(ctx, nil, user.ID)
		require.NoError(t, err)
		assert.Equal(t, pending, afterVerify.Email)
		assert.True(t, afterVerify.EmailVerified)
		assert.False(t, afterVerify.PendingEmail.Valid)
	})
}
