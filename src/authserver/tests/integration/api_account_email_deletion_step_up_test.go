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
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/otp/otptest"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAPIAccountEmailAndDeletion_RememberedBrowserChallengedBeforeEffects verifies that every
// Account API email lifecycle operation and account deletion in slice 4—PUT /email,
// DELETE /email/pending, POST /email/verification/send, POST /email/verification, and
// POST /deletion—challenges a fresh remembered_browser grant with RFC 9470's 401 before touching
// credentials, failure budgets, stored email/pending state, recovery codes, outgoing mail or audit
// events, while preserving existing console-client and 429 rate-limit precedence and allowing
// ordinary fresh optional password-only sign-ins (#1171 decisions 2 and 3).
func TestAPIAccountEmailAndDeletion_RememberedBrowserChallengedBeforeEffects(t *testing.T) {
	requireDatabaseAuditLogs(t)
	useMailpitSMTP(t)
	ctx := context.Background()
	console := consoleSignInClient(t)

	t.Run("PUT /api/v1/account/email", func(t *testing.T) {
		user := consoleSignInUser(t, "en")
		browser := createHTTPClient(t)
		markedToken, _ := issueRememberedBrowserGrant(t, browser, console, user, nil)

		pending := strings.ToLower(fake.LetterN(8)) + "@example.com"

		username := fake.Username()
		assertAPIStepUpRefusal(t, makeAPIRequest(t, http.MethodPut, appConfig.AuthServer.BaseURL+"/api/v1/account/username", markedToken, api.ChangeUsernameRequest{Username: &username, CurrentPassword: deletionUserPassword}))
		assertAPIStepUpRefusal(t, makeAPIRequest(t, http.MethodDelete, appConfig.AuthServer.BaseURL+"/api/v1/account/email", markedToken, api.RemoveEmailRequest{CurrentPassword: deletionUserPassword}))

		// Right password is still challenged before storing pendingEmail, sending mail or auditing.
		resp := makeAPIRequest(t, http.MethodPut, appConfig.AuthServer.BaseURL+"/api/v1/account/email", markedToken,
			api.UpdateAccountEmailRequest{
				Email:           pending,
				CurrentPassword: deletionUserPassword,
			})
		assertAPIStepUpRefusal(t, resp)

		// Wrong password on a marked token is challenged before verifying the password or charging
		// the account_password failure bucket; the all-request account_email_change limit (5/hr)
		// still counts each request and answers 429 on the 6th call (#1171 decision 3).
		for i := 0; i < 4; i++ {
			wrongResp := makeAPIRequest(t, http.MethodPut, appConfig.AuthServer.BaseURL+"/api/v1/account/email", markedToken,
				api.UpdateAccountEmailRequest{
					Email:           pending,
					CurrentPassword: "WrongPassword123!",
				})
			assertAPIStepUpRefusal(t, wrongResp)
		}
		limitResp := makeAPIRequest(t, http.MethodPut, appConfig.AuthServer.BaseURL+"/api/v1/account/email", markedToken,
			api.UpdateAccountEmailRequest{
				Email:           pending,
				CurrentPassword: deletionUserPassword,
			})
		defer func() { _ = limitResp.Body.Close() }()
		assert.Equal(t, http.StatusTooManyRequests, limitResp.StatusCode, "all-request 429 precedence stays intact")

		stored, err := database.GetUserByID(ctx, nil, user.ID)
		require.NoError(t, err)
		assert.Equal(t, user.Email, stored.Email)
		assert.False(t, stored.PendingEmail.Valid, "pendingEmail stays unset")
		assert.Empty(t, stored.EmailVerificationCodeEncrypted, "no verification code issued")
		assert.Empty(t, auditEventsOfTypeForUser(t, user.ID, audit.EventAuthFailedPwd))
		assert.Empty(t, auditEventsOfTypeForUser(t, user.ID, audit.EventUpdatedUserEmail))
		assert.Empty(t, sentTo(t, pending))
		assert.Empty(t, sentTo(t, user.Email))

		// An ordinary fresh optional password-only sign-in (for a fresh user with unused budget)
		// still succeeds.
		freshUser := consoleSignInUser(t, "en")
		fresh := signInOn(t, createHTTPClient(t), console, freshUser, nil, nil)
		freshPending := strings.ToLower(fake.LetterN(8)) + "@example.com"
		okResp := makeAPIRequest(t, http.MethodPut, appConfig.AuthServer.BaseURL+"/api/v1/account/email", fresh.accessToken(t),
			api.UpdateAccountEmailRequest{
				Email:           freshPending,
				CurrentPassword: deletionUserPassword,
			})
		defer func() { _ = okResp.Body.Close() }()
		require.Equal(t, http.StatusOK, okResp.StatusCode)
		assert.Len(t, awaitMailTo(t, freshPending), 1)
	})

	t.Run("DELETE /api/v1/account/email/pending", func(t *testing.T) {
		user := consoleSignInUser(t, "en")
		fresh := signInOn(t, createHTTPClient(t), console, user, nil, nil)
		pending := strings.ToLower(fake.LetterN(8)) + "@example.com"
		askResp := makeAPIRequest(t, http.MethodPut, appConfig.AuthServer.BaseURL+"/api/v1/account/email", fresh.accessToken(t),
			api.UpdateAccountEmailRequest{
				Email:           pending,
				CurrentPassword: deletionUserPassword,
			})
		_ = askResp.Body.Close()
		require.Equal(t, http.StatusOK, askResp.StatusCode)

		markedToken, _ := issueRememberedBrowserGrant(t, createHTTPClient(t), console, user, nil)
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

		markedToken, _ := issueRememberedBrowserGrant(t, createHTTPClient(t), console, user, nil)

		// Marked requests are challenged before issuing a code, sending mail, or starting the
		// 5-minute resend cooldown; the all-request limit (5/hr) still takes precedence on #6.
		for i := 0; i < 5; i++ {
			resp := makeAPIRequest(t, http.MethodPost, appConfig.AuthServer.BaseURL+"/api/v1/account/email/verification/send", markedToken, nil)
			assertAPIStepUpRefusal(t, resp)
		}
		limitResp := makeAPIRequest(t, http.MethodPost, appConfig.AuthServer.BaseURL+"/api/v1/account/email/verification/send", markedToken, nil)
		defer func() { _ = limitResp.Body.Close() }()
		assert.Equal(t, http.StatusTooManyRequests, limitResp.StatusCode, "all-request 429 precedence stays intact")

		stored, err := database.GetUserByID(ctx, nil, user.ID)
		require.NoError(t, err)
		assert.Empty(t, stored.EmailVerificationCodeEncrypted, "no verification code minted")
		assert.False(t, stored.EmailVerificationCodeIssuedAt.Valid, "cooldown not started")
		assert.Empty(t, sentTo(t, user.Email))

		// Ordinary fresh optional password-only sign-in still sends a verification code.
		freshUser := consoleSignInUser(t, "en")
		freshUser.EmailVerified = false
		require.NoError(t, database.UpdateUser(ctx, nil, freshUser))
		fresh := signInOn(t, createHTTPClient(t), console, freshUser, nil, nil)
		okResp := makeAPIRequest(t, http.MethodPost, appConfig.AuthServer.BaseURL+"/api/v1/account/email/verification/send", fresh.accessToken(t), nil)
		defer func() { _ = okResp.Body.Close() }()
		require.Equal(t, http.StatusOK, okResp.StatusCode)
		assert.Len(t, awaitMailTo(t, freshUser.Email), 1)
	})

	t.Run("POST /api/v1/account/email/verification", func(t *testing.T) {
		user := consoleSignInUser(t, "en")
		fresh := signInOn(t, createHTTPClient(t), console, user, nil, nil)
		pending := strings.ToLower(fake.LetterN(8)) + "@example.com"
		askResp := makeAPIRequest(t, http.MethodPut, appConfig.AuthServer.BaseURL+"/api/v1/account/email", fresh.accessToken(t),
			api.UpdateAccountEmailRequest{
				Email:           pending,
				CurrentPassword: deletionUserPassword,
			})
		_ = askResp.Body.Close()
		require.Equal(t, http.StatusOK, askResp.StatusCode)
		validCode := latestEmailedVerificationCode(t, pending, 1)

		markedToken, _ := issueRememberedBrowserGrant(t, createHTTPClient(t), console, user, nil)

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

	t.Run("POST /api/v1/account/deletion", func(t *testing.T) {
		changeSettings(t, func(settings *record.Settings) {
			settings.AccountDeletionEnabled = true
		})

		user := consoleSignInUser(t, "en")
		fresh := signInOn(t, createHTTPClient(t), console, user, nil, nil)
		secret, recoveryCodes := enableAuthenticatorOverAPI(t, fresh.accessToken(t))

		markedConsoleToken, _ := issueRememberedBrowserGrant(t, createHTTPClient(t), console, user,
			func() string { return otptest.Code(t, secret, time.Now()) })

		// Marked console grant with valid password + recovery code is challenged before deleting
		// the account, claiming the recovery code, sending a deletion notice, or auditing.
		resp := makeAPIRequest(t, http.MethodPost, appConfig.AuthServer.BaseURL+"/api/v1/account/deletion", markedConsoleToken,
			api.DeleteAccountRequest{
				Password:     deletionUserPassword,
				RecoveryCode: recoveryCodes[0],
			})
		assertAPIStepUpRefusal(t, resp)

		// Wrong passwords on a marked console grant are challenged before spending any of the
		// 5-failure account_password bucket.
		for i := 0; i < 6; i++ {
			wrongResp := makeAPIRequest(t, http.MethodPost, appConfig.AuthServer.BaseURL+"/api/v1/account/deletion", markedConsoleToken,
				api.DeleteAccountRequest{
					Password:     "WrongPassword123!",
					RecoveryCode: recoveryCodes[0],
				})
			assertAPIStepUpRefusal(t, wrongResp)
		}

		assert.True(t, userExists(t, user.ID), "account was not deleted")
		assert.Empty(t, auditEventsOfTypeForUser(t, user.ID, audit.EventDeletedOwnAccount))
		assert.Empty(t, auditEventsOfTypeForUser(t, user.ID, audit.EventAuthFailedPwd))
		checkNoticeMail(t, user.Email, recoveryCodes, otpEnabledSubjectEn, recoveryCodesCreatedSubjectEn)
		assert.Len(t, sentTo(t, user.Email), 2, "only setup notices, no deletion notice")

		// Another client carrying remembered_browser still gets 403 CLIENT_NOT_ALLOWED first.
		thirdPartyUser := consoleSignInUser(t, "en")
		thirdParty := createAccountScopedThirdPartyClient(t)
		approveAccountScopeForClient(t, thirdPartyUser.ID, thirdParty.identifier)
		markedThirdPartyToken, _ := issueRememberedBrowserGrant(t, createHTTPClient(t), thirdParty, thirdPartyUser, nil)
		thirdResp := makeAPIRequest(t, http.MethodPost, appConfig.AuthServer.BaseURL+"/api/v1/account/deletion", markedThirdPartyToken,
			api.DeleteAccountRequest{
				Password: deletionUserPassword,
			})
		defer func() { _ = thirdResp.Body.Close() }()
		thirdBody, err := io.ReadAll(thirdResp.Body)
		require.NoError(t, err)
		assert.Equal(t, http.StatusForbidden, thirdResp.StatusCode, string(thirdBody))
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(thirdBody, &errResp))
		assert.Equal(t, "CLIENT_NOT_ALLOWED", errResp.ErrorCode)

		// Ordinary fresh console grant still deletes the account using the unspent recovery code,
		// proving both that the marked refusal didn't spend the recovery code or password budget.
		okResp := makeAPIRequest(t, http.MethodPost, appConfig.AuthServer.BaseURL+"/api/v1/account/deletion", fresh.accessToken(t),
			api.DeleteAccountRequest{
				Password:     deletionUserPassword,
				RecoveryCode: recoveryCodes[0],
			})
		defer func() { _ = okResp.Body.Close() }()
		require.Equal(t, http.StatusOK, okResp.StatusCode)
		assert.False(t, userExists(t, user.ID), "account deleted with unmarked grant")
	})
}
