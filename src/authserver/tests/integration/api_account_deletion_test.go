package integration

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/otp/otptest"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// POST /api/v1/account/deletion end to end (#783): the real server, its client guard, its rate
// limiter and its database. A user deletes their own account with their password and, while
// two-factor authentication is on, an authenticator code or a recovery code; their rows are gone,
// deleted_own_account is recorded, "Your account was deleted" arrives in Mailpit, and the token they
// called with is refused from then on. The route answers only tokens issued to the admin console's
// own client, so every deletion here signs in through that client.

const accountDeletionPath = "/api/v1/account/deletion"

// deletionUserPassword is the password every user here signs in with.
const deletionUserPassword = "Del3te!My-Account"

// consoleSignInUser creates an enabled user with a verified address, deletionUserPassword and the
// manage-account permission, as every user created through the server holds it. The user is deleted
// when the test ends, unless the test deleted them first.
func consoleSignInUser(t *testing.T, locale string) *record.User {
	t.Helper()
	hash := hashTestPassword(t, deletionUserPassword)
	user := &record.User{
		Subject: fake.UUID(), Enabled: true, Email: uniqueEmail("deleting@account.test"), EmailVerified: true,
		GivenName: "Dana", FamilyName: "Deleting", PasswordHash: hash, Locale: locale,
	}
	require.NoError(t, database.CreateUser(context.Background(), nil, user))
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, user.ID) })
	assignPermissionToUser(t, user.ID, authServerPermissionID(t, builtin.ManageAccountPermissionIdentifier))
	return user
}

// deleteAccount sends the deletion with accessToken and answers the status and the decoded body,
// with the request id it was sent under.
func deleteAccount(t *testing.T, accessToken string, body api.DeleteAccountRequest) (int, map[string]any, string) {
	t.Helper()
	resp, requestID := sendAdmin(t, accessToken, http.MethodPost, accountDeletionPath, body)
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	var decoded map[string]any
	require.NoError(t, json.Unmarshal(raw, &decoded), "body: %s", raw)
	return resp.StatusCode, decoded, requestID
}

// userExists reports whether the user's row is still there.
func userExists(t *testing.T, userID int64) bool {
	t.Helper()
	user, err := database.GetUserByID(context.Background(), nil, userID)
	require.NoError(t, err)
	return user != nil
}

// assertTokenRefused checks that accessToken no longer reaches the Account API.
func assertTokenRefused(t *testing.T, accessToken string) {
	t.Helper()
	resp := makeAPIRequest(t, "GET", appConfig.AuthServer.BaseURL+"/api/v1/account/profile", accessToken, nil)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode, "the deleted user's token is refused right after")
	var refusal api.ErrorResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&refusal))
	assert.Equal(t, "INVALID_TOKEN", refusal.ErrorCode)
}

// enableAuthenticatorOverAPI turns two-factor authentication on for the user through the Account
// API, with the console's token, and answers the seed and the recovery codes the enable created.
// The enable spends the previous step's code, so the current step's is left for the deletion.
func enableAuthenticatorOverAPI(t *testing.T, accessToken string) (string, []string) {
	t.Helper()
	secret := getOTPEnrollment(t, accessToken).SecretKey
	status, body := putAccountOTP(t, accessToken, api.UpdateAccountOTPRequest{
		Enabled: true, Password: deletionUserPassword, OTPCode: otptest.PreviousStepCode(t, secret),
	})
	require.Equal(t, http.StatusOK, status, body)
	var enabled api.UpdateAccountOTPResponse
	require.NoError(t, json.Unmarshal([]byte(body), &enabled))
	require.Len(t, enabled.RecoveryCodes, 10)
	return secret, enabled.RecoveryCodes
}

func TestAPIAccountDeletion_DeletesTheAccountWithThePassword(t *testing.T) {
	requireDatabaseAuditLogs(t)
	useMailpitSMTP(t)
	readerToken, _ := createAdminClientWithToken(t)
	user := consoleSignInUser(t, "en")
	bystander := consoleSignInUser(t, "en")
	accessToken := consoleAccessToken(t, user, deletionUserPassword)

	// Seed active, expired, and stale-generation remembered browsers for user plus one for bystander.
	now := time.Now().UTC()
	seedRememberedBrowserEntry(t, user, "Chrome 131", "Linux",
		now.Add(-2*time.Hour), now.Add(14*24*time.Hour), sql.NullTime{},
		user.AuthStateGeneration, user.Level2Generation)
	seedRememberedBrowserEntry(t, user, "Firefox 132", "macOS",
		now.Add(-48*time.Hour), now.Add(-time.Hour), sql.NullTime{},
		user.AuthStateGeneration, user.Level2Generation)
	seedRememberedBrowserEntry(t, user, "Safari 18", "iOS",
		now.Add(-3*time.Hour), now.Add(14*24*time.Hour), sql.NullTime{},
		user.AuthStateGeneration-1, user.Level2Generation)
	bystanderBrowser := seedRememberedBrowserEntry(t, bystander, "Edge 130", "Windows",
		now.Add(-time.Hour), now.Add(14*24*time.Hour), sql.NullTime{},
		bystander.AuthStateGeneration, bystander.Level2Generation)

	status, body, requestID := deleteAccount(t, accessToken, api.DeleteAccountRequest{Password: deletionUserPassword})

	require.Equal(t, http.StatusOK, status, "body: %v", body)
	assert.Equal(t, map[string]any{"success": true}, body)
	assert.False(t, userExists(t, user.ID), "the account's row is gone")
	sessions, err := database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	assert.Empty(t, sessions, "the user is signed out everywhere")
	browsers, err := database.GetRememberedBrowsersByUserID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	assert.Empty(t, browsers, "all remembered browsers for the deleted user are removed")
	bystanderBrowsers, err := database.GetRememberedBrowsersByUserID(context.Background(), nil, bystander.ID)
	require.NoError(t, err)
	require.Len(t, bystanderBrowsers, 1, "bystander's remembered browser must survive")
	assert.Equal(t, bystanderBrowser.ManagementID, bystanderBrowsers[0].ManagementID)

	assertTokenRefused(t, accessToken)
	assert.Equal(t, []map[string]any{{"user_id": float64(user.ID), "logged_in_user": user.Subject}},
		auditRows(t, readerToken, "deleted_own_account", requestID))
	assert.Equal(t, []map[string]any{{
		"user_id":        float64(user.ID),
		"reason":         audit.RememberedBrowserReasonAccountDeleted,
		"affected_count": float64(3),
		"actor_source":   audit.RememberedBrowserActorSourceSelf,
		"logged_in_user": user.Subject,
	}}, auditRows(t, readerToken, audit.EventRememberedBrowserForgotten, requestID))

	messages := awaitMailTo(t, user.Email)
	require.Len(t, messages, 1, "the account's address is told exactly once")
	assert.Equal(t, "Your account was deleted", messages[0].Subject)
	assert.Contains(t, messages[0].HTML, "someone else knew your password")
	assertCarriesNoLink(t, messages[0].HTML)
}

func TestAPIAccountDeletion_TellsTheUserInTheirLanguage(t *testing.T) {
	useMailpitSMTP(t)
	user := consoleSignInUser(t, "pt-BR")
	accessToken := consoleAccessToken(t, user, deletionUserPassword)

	status, body, _ := deleteAccount(t, accessToken, api.DeleteAccountRequest{Password: deletionUserPassword})

	require.Equal(t, http.StatusOK, status, "body: %v", body)
	messages := awaitMailTo(t, user.Email)
	require.Len(t, messages, 1)
	assert.Equal(t, "Sua conta foi excluída", messages[0].Subject)
}

func TestAPIAccountDeletion_DeletesWithAnAuthenticatorCode(t *testing.T) {
	requireDatabaseAuditLogs(t)
	readerToken, _ := createAdminClientWithToken(t)
	user := consoleSignInUser(t, "en")
	accessToken := consoleAccessToken(t, user, deletionUserPassword)
	secret, _ := enableAuthenticatorOverAPI(t, accessToken)

	// A password alone is refused while two-factor authentication is on, and spends nothing.
	status, body, _ := deleteAccount(t, accessToken, api.DeleteAccountRequest{Password: deletionUserPassword})
	require.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "OTP_CODE_REQUIRED", body["error_code"])
	require.True(t, userExists(t, user.ID))

	code := otptest.Code(t, secret, time.Now())
	status, body, requestID := deleteAccount(t, accessToken, api.DeleteAccountRequest{Password: deletionUserPassword, OTPCode: code})

	require.Equal(t, http.StatusOK, status, "body: %v", body)
	assert.False(t, userExists(t, user.ID))
	assertTokenRefused(t, accessToken)
	assert.Empty(t, auditRows(t, readerToken, audit.EventRememberedBrowserForgotten, requestID),
		"deleting an account with no remembered browsers must not emit remembered_browser_forgotten")
}

// A recovery code stands in for the authenticator code, and the user is sent one email, the deletion's, and no recovery-code notice beside it.
// Waits one second after the deletion email arrives to assert no recovery-code notice was sent
// beside it. Stays serial because useMailpitSMTP turns SMTPEnabled on in the shared settings row
// (off in the seed), and no other waiting test requires SMTP on.
func TestAPIAccountDeletion_DeletesWithARecoveryCode(t *testing.T) {
	useMailpitSMTP(t)
	user := consoleSignInUser(t, "en")
	accessToken := consoleAccessToken(t, user, deletionUserPassword)
	_, codes := enableAuthenticatorOverAPI(t, accessToken)
	checkNoticeMail(t, user.Email, codes, otpEnabledSubjectEn, recoveryCodesCreatedSubjectEn)

	status, body, _ := deleteAccount(t, accessToken, api.DeleteAccountRequest{
		Password: deletionUserPassword, RecoveryCode: codes[3]})

	require.Equal(t, http.StatusOK, status, "body: %v", body)
	assert.False(t, userExists(t, user.ID))
	assertTokenRefused(t, accessToken)
	require.Eventually(t, func() bool { return len(sentTo(t, user.Email)) == 3 }, afterResponseWait, 100*time.Millisecond,
		"the deletion's notice arrives beside the enable's")
	time.Sleep(time.Second)
	subjects := []string{}
	for _, summary := range sentTo(t, user.Email) {
		subjects = append(subjects, summary.Subject)
	}
	assert.ElementsMatch(t, []string{otpEnabledSubjectEn, recoveryCodesCreatedSubjectEn, "Your account was deleted"}, subjects,
		"one email for the deletion, and no recovery-code notice beside it")
}

// A wrong or used recovery code is refused with one answer and deletes nothing; a refused deletion
// spends no recovery code, so the same code still deletes afterwards.
func TestAPIAccountDeletion_RefusesAWrongOrUsedRecoveryCodeAndSpendsNone(t *testing.T) {
	requireDatabaseAuditLogsEnabled(t)
	user := consoleSignInUser(t, "en")
	accessToken := consoleAccessToken(t, user, deletionUserPassword)
	_, codes := enableAuthenticatorOverAPI(t, accessToken)
	require.True(t, claimRecoveryCodeForTest(t, user.ID, codes[0]), "a code spent at a sign-in")

	for _, code := range []string{codes[0], "zzzz-zzzz-zzzz-zzzz-zzzz-zzzz"} {
		status, body, _ := deleteAccount(t, accessToken, api.DeleteAccountRequest{
			Password: deletionUserPassword, RecoveryCode: code})
		require.Equal(t, http.StatusBadRequest, status)
		assert.Equal(t, "INVALID_RECOVERY_CODE", body["error_code"])
		assert.Equal(t, "That recovery code isn't right, or it was already used.", body["error_description"])
	}
	assert.True(t, userExists(t, user.ID))

	assert.Len(t, auditEventsOfTypeForUser(t, user.ID, audit.EventRecoveryCodeReplayDetected), 1)
	stored, err := database.GetUserByID(t.Context(), nil, user.ID)
	require.NoError(t, err)
	assert.EqualValues(t, 2, stored.RecoveryCodeConsecutiveFailures)
	// Both codes at once is refused before anything is checked.
	status, body, _ := deleteAccount(t, accessToken, api.DeleteAccountRequest{
		Password: deletionUserPassword, OTPCode: "123456", RecoveryCode: codes[1]})
	require.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "VALIDATION_ERROR", body["error_code"])
	assert.Equal(t, 9, getRecoveryCodesRemaining(t, accessToken), "no refused deletion spent a code")

	status, body, _ = deleteAccount(t, accessToken, api.DeleteAccountRequest{
		Password: deletionUserPassword, RecoveryCode: codes[1]})
	require.Equal(t, http.StatusOK, status, "body: %v", body)
	assert.False(t, userExists(t, user.ID))
}

// A wrong password is refused and deletes nothing; the five failures the account_password budget
// allows leave the user's password change refused too, since the two share the bucket.
func TestAPIAccountDeletion_AWrongPasswordSpendsTheSharedBudget(t *testing.T) {
	user := consoleSignInUser(t, "en")
	accessToken := consoleAccessToken(t, user, deletionUserPassword)

	// An empty password compares nothing and spends nothing.
	status, body, _ := deleteAccount(t, accessToken, api.DeleteAccountRequest{Password: ""})
	require.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "AUTHENTICATION_FAILED", body["error_code"])

	for i := 0; i < 5; i++ {
		status, body, _ = deleteAccount(t, accessToken, api.DeleteAccountRequest{Password: "Wr0ng!pass"})
		require.Equal(t, http.StatusBadRequest, status, "guess %d", i+1)
		assert.Equal(t, "AUTHENTICATION_FAILED", body["error_code"])
		assert.Equal(t, "That password isn't right. Try again.", body["error_description"])
	}
	assert.True(t, userExists(t, user.ID))

	resp := makeAPIRequest(t, "PUT", appConfig.AuthServer.BaseURL+"/api/v1/account/password", accessToken,
		api.UpdateAccountPasswordRequest{CurrentPassword: deletionUserPassword, NewPassword: fake.Password(20)})
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode, "the deletion's failures spent the password change's budget")
}

// A token issued to any other client is refused by the route guard, whatever its scope, with the
// insufficient_scope challenge, and deletes nothing.
func TestAPIAccountDeletion_RefusesAnotherClientsToken(t *testing.T) {
	accessToken, user := getUserAccessTokenWithAccountScope(t)
	givePassword(t, user, deletionUserPassword)

	resp, _ := sendAdmin(t, accessToken, http.MethodPost, accountDeletionPath,
		api.DeleteAccountRequest{Password: deletionUserPassword})
	defer func() { _ = resp.Body.Close() }()

	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	assert.Equal(t, `Bearer realm="goiabada", error="insufficient_scope", error_description="This endpoint accepts only access tokens issued to the admin console's own client."`,
		resp.Header.Get("WWW-Authenticate"))
	var refusal api.ErrorResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&refusal))
	assert.Equal(t, "CLIENT_NOT_ALLOWED", refusal.ErrorCode)
	assert.True(t, userExists(t, user.ID))
}

// With the setting off, the deletion is refused before the password is read.
func TestAPIAccountDeletion_RefusedWhileTheSettingIsOff(t *testing.T) {
	user := consoleSignInUser(t, "en")
	accessToken := consoleAccessToken(t, user, deletionUserPassword)
	changeSettings(t, func(settings *record.Settings) { settings.AccountDeletionEnabled = false })

	status, body, _ := deleteAccount(t, accessToken, api.DeleteAccountRequest{Password: deletionUserPassword})

	require.Equal(t, http.StatusForbidden, status)
	assert.Equal(t, "ACCOUNT_DELETION_DISABLED", body["error_code"])
	assert.Equal(t, "Account deletion is turned off. Ask your administrator to delete your account.", body["error_description"])
	assert.True(t, userExists(t, user.ID))
}

// The last enabled user holding authserver:manage — directly, through a role, or through a group's
// role — is refused, with nothing deleted and, since the check comes before the password, nothing
// spent; once another administrator exists by another route, they delete.
func TestAPIAccountDeletion_TheLastAdministratorIsRefused(t *testing.T) {
	manage := authServerPermissionID(t, builtin.ManagePermissionIdentifier)

	routes := []struct {
		name  string
		grant func(t *testing.T, userID int64)
		other func(t *testing.T)
	}{
		{
			name: "directly",
			grant: func(t *testing.T, userID int64) {
				assignPermissionToUser(t, userID, manage)
			},
			other: func(t *testing.T) {
				newAdministratorThroughRole(t, manage)
			},
		},
		{
			name: "through a role",
			grant: func(t *testing.T, userID int64) {
				role := createTestRoleWithPermissions(t, manage)
				require.NoError(t, database.CreateUserRole(context.Background(), nil, &record.UserRole{UserID: userID, RoleID: role.ID}))
			},
			other: func(t *testing.T) {
				newAdministrator(t, manage)
			},
		},
		{
			name: "through a group's role",
			grant: func(t *testing.T, userID int64) {
				group := createTestGroup(t)
				t.Cleanup(func() { _ = database.DeleteGroup(context.Background(), nil, group.ID) })
				role := createTestRoleWithPermissions(t, manage)
				require.NoError(t, database.CreateGroupRole(context.Background(), nil, &record.GroupRole{GroupID: group.ID, RoleID: role.ID}))
				require.NoError(t, database.CreateUserGroup(context.Background(), nil, &record.UserGroup{UserID: userID, GroupID: group.ID}))
			},
			other: func(t *testing.T) {
				newAdministrator(t, manage)
			},
		},
	}

	for _, route := range routes {
		t.Run(route.name, func(t *testing.T) {
			requireDatabaseAuditLogs(t)
			readerToken, _ := createAdminClientWithToken(t)
			disableOtherAdministrators(t)
			user := consoleSignInUser(t, "en")
			route.grant(t, user.ID)
			accessToken := consoleAccessToken(t, user, deletionUserPassword)
			now := time.Now().UTC()
			adminBrowser := seedRememberedBrowserEntry(t, user, "Chrome 131", "Linux",
				now.Add(-time.Hour), now.Add(14*24*time.Hour), sql.NullTime{},
				user.AuthStateGeneration, user.Level2Generation)

			for i := 0; i < 6; i++ {
				status, body, refusedReqID := deleteAccount(t, accessToken, api.DeleteAccountRequest{Password: "Wr0ng!pass"})
				require.Equal(t, http.StatusConflict, status, "attempt %d: %v", i+1, body)
				assert.Equal(t, "LAST_ADMINISTRATOR", body["error_code"])
				assert.Equal(t, "You're the last administrator, so you can't delete your account. Give another user authserver:manage first.",
					body["error_description"])
				assert.Empty(t, auditRows(t, readerToken, audit.EventRememberedBrowserForgotten, refusedReqID))
			}
			assert.True(t, userExists(t, user.ID))
			survivingBrowsers, err := database.GetRememberedBrowsersByUserID(context.Background(), nil, user.ID)
			require.NoError(t, err)
			require.Len(t, survivingBrowsers, 1, "last-administrator refusal must preserve remembered browsers")
			assert.Equal(t, adminBrowser.ManagementID, survivingBrowsers[0].ManagementID)

			route.other(t)
			status, body, deletedReqID := deleteAccount(t, accessToken, api.DeleteAccountRequest{Password: deletionUserPassword})
			require.Equal(t, http.StatusOK, status, "no password attempt was spent on the refusals: %v", body)
			assert.False(t, userExists(t, user.ID))
			assert.Equal(t, []map[string]any{{
				"user_id":        float64(user.ID),
				"reason":         audit.RememberedBrowserReasonAccountDeleted,
				"affected_count": float64(1),
				"actor_source":   audit.RememberedBrowserActorSourceSelf,
				"logged_in_user": user.Subject,
			}}, auditRows(t, readerToken, audit.EventRememberedBrowserForgotten, deletedReqID))
		})
	}
}

func TestAPIAccountDeletion_OnlyTheThresholdDisablesRecoveryCodes(t *testing.T) {
	requireDatabaseAuditLogsEnabled(t)
	useMailpitSMTP(t)
	user := consoleSignInUser(t, "en")
	token := consoleAccessToken(t, user, deletionUserPassword)
	giveAuthenticator(t, user)
	codes := giveRecoveryCodes(t, user.ID)
	// Seed in one transaction instead of sending 99 requests through the password limiter.
	ctx := t.Context()
	require.NoError(t, database.RunInTransaction(ctx, func(tx *sql.Tx) error {
		for range 99 {
			if _, err := database.IncrementUserRecoveryCodeConsecutiveFailures(ctx, tx, user.ID); err != nil {
				return err
			}
		}
		return nil
	}))
	for _, code := range []string{"wrong", codes[0]} {
		status, body, _ := deleteAccount(t, token, api.DeleteAccountRequest{Password: deletionUserPassword, RecoveryCode: code})
		require.Equal(t, http.StatusBadRequest, status)
		assert.Equal(t, "INVALID_RECOVERY_CODE", body["error_code"])
		assert.Equal(t, api.AccountRecoveryCodesResponse{Eligible: true, Total: 10, Remaining: 10, LockedOut: true}, recoveryStatus(t, token))
	}
	// The same set is locked at sign-in. Even a valid unused code must be
	// refused there without triggering another lockout audit or notice.
	client, redirect := createPublicClientAt(t, record.ACRLevel2Mandatory)
	_, refused, _ := recoveryCodeSignInTo(t, client, redirect, user, deletionUserPassword, codes[1])
	assertRecoveryCodeRefused(t, refused)
	assert.Equal(t, 10, unusedRecoveryCodesForTest(t, user.ID))
	assert.Len(t, auditEventsOfTypeForUser(t, user.ID, audit.EventRecoveryCodesDisabled), 1)
	require.Len(t, awaitMailWithSubject(t, user.Email, "Your recovery codes were disabled", 1), 1)
	status, body := postRecoveryCodes(t, token, deletionUserPassword)
	require.Equal(t, http.StatusOK, status, string(body))
	assert.Equal(t, api.AccountRecoveryCodesResponse{Eligible: true, Total: 10, Remaining: 10}, recoveryStatus(t, token))
	stored, err := database.GetUserByID(ctx, nil, user.ID)
	require.NoError(t, err)
	assert.Zero(t, stored.RecoveryCodeConsecutiveFailures)
	require.Len(t, awaitMailWithSubject(t, user.Email, recoveryCodesReplacedSubjectEn, 1), 1)
	assert.Len(t, sentTo(t, user.Email), 2, "one lockout notice and one replacement")
}
