package recovery

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/audit"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/urlmatch"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/logging/logtest"
)

// The behaviour a real database shows, every action on every engine and the reads made under the
// user's row, is the data tier's tests/data/recovery_test.go. What is here is what no real database
// reaches: under the user's row a compare-and-set cannot lose, so the refusal written for one that
// does is driven through the double.

var recoveryTx = &sql.Tx{}

// auditRecorder records the events Run writes.
type auditRecorder struct {
	events  []string
	details []map[string]interface{}
}

func (r *auditRecorder) Log(_ context.Context, auditEvent string, details map[string]interface{}) {
	r.events = append(r.events, auditEvent)
	r.details = append(r.details, details)
}

// expectTheUserUnderItsRow stubs Run up to the read under the user's row: the read before the
// transaction answers before, and the read under the row answers under.
func expectTheUserUnderItsRow(database *datamocks.Database, before, under *record.User) *datamocks.RunInTransactionStub {
	database.On("GetUserByEmail", mock.Anything, (*sql.Tx)(nil), "admin@example.com").Return(before, nil)
	// No settings row tells nobody, which keeps the double to the recovery's own statements.
	database.On("GetSettingsByID", mock.Anything, (*sql.Tx)(nil), int64(1)).Return((*record.Settings)(nil), nil)
	stub := datamocks.ExpectRunInTransaction(database, recoveryTx)
	database.On("AcquireUserRow", mock.Anything, recoveryTx, before.ID).Return(nil)
	database.On("GetUserByIDForUpdate", mock.Anything, recoveryTx, before.ID).Return(under, nil)
	return stub
}

// TestRun_ARemovalThatLosesItsCompareAndSetCommitsNothing: RemoveTx answers false both when nothing
// was enrolled and when its compare-and-set lost to a change of the authenticator. With one still
// enrolled the recovery is refused, so nothing commits, no audit event is written, and the operator
// is not told that no authenticator was enrolled (#498 review F5).
func TestRun_ARemovalThatLosesItsCompareAndSetCommitsNothing(t *testing.T) {
	database := datamocks.NewDatabase(t)
	user := &record.User{ID: 7, Email: "admin@example.com", Enabled: true, OTPEnabled: true, Level2Generation: 3}
	stub := expectTheUserUnderItsRow(database, user, user)
	database.On("TryRemoveUserOTP", mock.Anything, recoveryTx, int64(7), int64(3)).Return(false, nil)
	recorder := &auditRecorder{}

	_, err := Run(context.Background(), database, recorder, Request{Email: "admin@example.com", RemoveOTP: true})

	var refusal *RefusedError
	require.ErrorAs(t, err, &refusal)
	assert.Contains(t, refusal.Reason, "changed while the command ran, so nothing was written")
	require.Error(t, stub.BodyErr, "the body asked the helper to roll back")
	assert.Empty(t, recorder.events, "a refusal writes no audit event")
	database.AssertNotCalled(t, "DeleteRememberedBrowsersByUserID", mock.Anything, mock.Anything, mock.Anything)
}

// TestRun_ARemovalWithNothingEnrolledIsNoRefusal: the other false, from a user with no
// authenticator, is a removal with nothing to remove, and the recovery carries on.
func TestRun_ARemovalWithNothingEnrolledIsNoRefusal(t *testing.T) {
	database := datamocks.NewDatabase(t)
	user := &record.User{ID: 7, Email: "admin@example.com", Enabled: true, OTPEnabled: false, Level2Generation: 3}
	stub := expectTheUserUnderItsRow(database, user, user)
	database.On("TryRemoveUserOTP", mock.Anything, recoveryTx, int64(7), int64(3)).Return(false, nil)
	// The sweep follows the write; failing its first statement ends the run there, which is as far
	// as this test needs to see.
	sweepErr := errors.New("the sweep's read")
	database.On("IncrementUserAuthStateGeneration", mock.Anything, recoveryTx, int64(7)).Return(int64(0), sweepErr)

	_, err := Run(context.Background(), database, &auditRecorder{}, Request{Email: "admin@example.com", RemoveOTP: true})

	require.ErrorIs(t, err, sweepErr, "the removal with nothing to remove went on to the sweep")
	var refusal *RefusedError
	assert.NotErrorAs(t, err, &refusal)
	require.Error(t, stub.BodyErr)
}

// TestRun_TheUserIsDecidedOnUnderItsRow: what the transaction finds under the user's row is what
// the recovery acts on, so a user deleted or disabled after the read before it is refused there,
// with nothing written.
func TestRun_TheUserIsDecidedOnUnderItsRow(t *testing.T) {
	user := &record.User{ID: 7, Email: "admin@example.com", Enabled: true}

	for _, tc := range []struct {
		name  string
		under *record.User
		want  string
	}{
		{"deleted", nil, "was deleted while the command ran"},
		{"disabled", &record.User{ID: 7, Email: "admin@example.com", Enabled: false}, "was disabled while the command ran"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			stub := expectTheUserUnderItsRow(database, user, tc.under)
			recorder := &auditRecorder{}

			_, err := Run(context.Background(), database, recorder, Request{Email: "admin@example.com", RemoveOTP: true})

			var refusal *RefusedError
			require.ErrorAs(t, err, &refusal)
			assert.Contains(t, refusal.Reason, tc.want)
			require.Error(t, stub.BodyErr)
			assert.Empty(t, recorder.events)
		})
	}
}

// TestRun_ADeadlockRerunReportsOnlyTheCommittingAttempt: the first attempt finds no manage held and
// grants it, then the engine aborts it as a deadlock victim, which undoes the grant; the rerun finds
// manage held, granted meanwhile by someone else, and grants nothing. The outcome and the audit
// records are the committing attempt's, so the recovery neither says nor records a grant it did not
// make (#301, #498 round 2 F3).
func TestRun_ADeadlockRerunReportsOnlyTheCommittingAttempt(t *testing.T) {
	database := datamocks.NewDatabase(t)
	user := &record.User{ID: 7, Email: "admin@example.com", Enabled: true}
	const manageID = int64(11)
	database.On("GetUserByEmail", mock.Anything, (*sql.Tx)(nil), "admin@example.com").Return(user, nil)
	database.On("GetSettingsByID", mock.Anything, (*sql.Tx)(nil), int64(1)).Return((*record.Settings)(nil), nil)
	database.On("GetResourceByResourceIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AuthServerResourceIdentifier).
		Return(&record.Resource{ID: 3, ResourceIdentifier: builtin.AuthServerResourceIdentifier}, nil)
	database.On("GetPermissionsByResourceID", mock.Anything, (*sql.Tx)(nil), int64(3)).
		Return([]record.Permission{{ID: manageID, PermissionIdentifier: builtin.ManagePermissionIdentifier, ResourceID: 3}}, nil)
	stub := datamocks.ExpectRunInTransactionRerun(database, recoveryTx)
	database.On("AcquireManagePermissionRow", mock.Anything, recoveryTx).Return(manageID, nil).Twice()
	database.On("AcquireUserRow", mock.Anything, recoveryTx, int64(7)).Return(nil).Twice()
	database.On("GetUserByIDForUpdate", mock.Anything, recoveryTx, int64(7)).Return(user, nil).Twice()
	database.On("GetUserPermissionsByUserID", mock.Anything, recoveryTx, int64(7)).
		Return([]record.UserPermission{}, nil).Once()
	database.On("GetUserPermissionsByUserID", mock.Anything, recoveryTx, int64(7)).
		Return([]record.UserPermission{{ID: 21, UserID: 7, PermissionID: manageID}}, nil).Once()
	database.On("CreateUserPermission", mock.Anything, recoveryTx, mock.Anything).Return(nil).Once()
	database.On("IncrementUserAuthStateGeneration", mock.Anything, recoveryTx, int64(7)).Return(int64(4), nil).Twice()
	database.On("DeleteRememberedBrowsersByUserID", mock.Anything, recoveryTx, int64(7)).Return(int64(0), nil).Twice()
	database.On("GetUserSessionsByUserID", mock.Anything, recoveryTx, int64(7)).Return([]record.UserSession{}, nil).Twice()
	database.On("GetRefreshTokensByUserID", mock.Anything, recoveryTx, int64(7)).Return([]*record.RefreshToken{}, nil).Twice()
	database.On("PromoteRefreshTokenGenerations", mock.Anything, recoveryTx, []int64{}, int64(4)).Return(nil).Twice()
	recorder := &auditRecorder{}

	outcome, err := Run(context.Background(), database, recorder, Request{Email: "admin@example.com", GrantManage: true})

	require.NoError(t, err)
	require.NoError(t, stub.BodyErr)
	assert.False(t, outcome.ManageGranted, "the grant the aborted attempt made was undone with it")
	assert.Equal(t, []string{audit.EventRevokedUserAuthState}, recorder.events,
		"no grant is recorded: the committing attempt made none")

	// Each attempt takes the user's row before the manage permission's: on MySQL the manage
	// permission's read fixes the snapshot the sweep reads from, so taken first it hid what the
	// wait for the user's row let commit (#498 round 8 F1). The data tier shows the sweep itself.
	var acquired []string
	for _, call := range database.Calls {
		if strings.HasPrefix(call.Method, "Acquire") {
			acquired = append(acquired, call.Method)
		}
	}
	assert.Equal(t, []string{"AcquireUserRow", "AcquireManagePermissionRow",
		"AcquireUserRow", "AcquireManagePermissionRow"}, acquired)
}

// TestRun_CombinedRemovalPurgesBrowsersBeforeSessionChangesAndEmitsOneSummary pins the lock order,
// rollback, deadlock-retry reset, and single post-commit summary when operator recovery combines
// OTP removal (which lowers sessions) with other user-wide changes (#1170 decisions 4, 5 and 12).
func TestRun_CombinedRemovalPurgesBrowsersBeforeSessionChangesAndEmitsOneSummary(t *testing.T) {
	t.Run("combined recovery purges remembered browsers before session changes and emits one summary", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		user := &record.User{ID: 7, Email: "admin@example.com", Enabled: true, OTPEnabled: true, Level2Generation: 3}
		stub := expectTheUserUnderItsRow(database, user, user)

		database.On("DeleteRememberedBrowsersByUserID", mock.Anything, recoveryTx, int64(7)).Return(int64(2), nil).Once()
		database.On("TryRemoveUserOTP", mock.Anything, recoveryTx, int64(7), int64(3)).Return(true, nil).Once()
		database.On("ResetUserOTPStep", mock.Anything, recoveryTx, int64(7)).Return(nil).Once()
		database.On("ClearUserRecoveryCodeConsecutiveFailures", mock.Anything, recoveryTx, int64(7)).Return(nil).Once()
		database.On("DeleteUserRecoveryCodes", mock.Anything, recoveryTx, int64(7)).Return(false, nil).Once()
		database.On("IncrementUserLevel2Generation", mock.Anything, recoveryTx, int64(7)).Return(int64(4), nil).Once()
		database.On("LowerUserSessions", mock.Anything, recoveryTx, int64(7), "pwd", record.ACRLevel2Optional).Return(nil).Once()
		database.On("IncrementUserAuthStateGeneration", mock.Anything, recoveryTx, int64(7)).Return(int64(5), nil).Once()
		database.On("DeleteRememberedBrowsersByUserID", mock.Anything, recoveryTx, int64(7)).Return(int64(0), nil).Once()
		database.On("GetUserSessionsByUserID", mock.Anything, recoveryTx, int64(7)).Return([]record.UserSession{}, nil).Once()
		database.On("GetRefreshTokensByUserID", mock.Anything, recoveryTx, int64(7)).Return([]*record.RefreshToken{}, nil).Once()
		database.On("PromoteRefreshTokenGenerations", mock.Anything, recoveryTx, []int64{}, int64(5)).Return(nil).Once()
		recorder := &auditRecorder{}

		outcome, err := Run(context.Background(), database, recorder, Request{Email: "admin@example.com", RemoveOTP: true})

		require.NoError(t, err)
		require.NoError(t, stub.BodyErr)
		assert.True(t, outcome.OTPRemoved)
		database.AssertExpectations(t)

		var firstPurgeIdx, lowerIdx, sessionsIdx = -1, -1, -1
		for i, call := range database.Calls {
			switch call.Method {
			case "DeleteRememberedBrowsersByUserID":
				if firstPurgeIdx == -1 {
					firstPurgeIdx = i
				}
			case "LowerUserSessions":
				lowerIdx = i
			case "GetUserSessionsByUserID":
				sessionsIdx = i
			}
		}
		require.NotEqual(t, -1, firstPurgeIdx, "DeleteRememberedBrowsersByUserID must run")
		require.NotEqual(t, -1, lowerIdx, "LowerUserSessionsToPassword must run")
		require.NotEqual(t, -1, sessionsIdx, "GetUserSessionsByUserID must run")
		assert.Less(t, firstPurgeIdx, lowerIdx, "remembered browsers must be purged before LowerUserSessionsToPassword")
		assert.Less(t, firstPurgeIdx, sessionsIdx, "remembered browsers must be purged before GetUserSessionsByUserID")

		var forgotten []map[string]interface{}
		for i, ev := range recorder.events {
			if ev == audit.EventRememberedBrowserForgotten {
				forgotten = append(forgotten, recorder.details[i])
			}
		}
		require.Len(t, forgotten, 1, "combined recovery must emit exactly one remembered_browser_forgotten summary")
		assert.Equal(t, map[string]interface{}{
			"user_id":        int64(7),
			"reason":         audit.RememberedBrowserReasonRecoveryCommand,
			"affected_count": int64(2),
			"actor_source":   audit.RememberedBrowserActorSourceRecoveryCommand,
			"command":        Actor,
		}, forgotten[0])
	})

	t.Run("purge failure during OTP removal rolls back with no session work and no audit", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		user := &record.User{ID: 7, Email: "admin@example.com", Enabled: true, OTPEnabled: true, Level2Generation: 3}
		stub := expectTheUserUnderItsRow(database, user, user)
		purgeErr := errors.New("purge failed")
		database.On("TryRemoveUserOTP", mock.Anything, recoveryTx, int64(7), int64(3)).Return(true, nil).Once()
		database.On("ResetUserOTPStep", mock.Anything, recoveryTx, int64(7)).Return(nil).Once()
		database.On("ClearUserRecoveryCodeConsecutiveFailures", mock.Anything, recoveryTx, int64(7)).Return(nil).Once()
		database.On("DeleteUserRecoveryCodes", mock.Anything, recoveryTx, int64(7)).Return(false, nil).Once()
		database.On("IncrementUserLevel2Generation", mock.Anything, recoveryTx, int64(7)).Return(int64(4), nil).Once()
		database.On("DeleteRememberedBrowsersByUserID", mock.Anything, recoveryTx, int64(7)).Return(int64(0), purgeErr).Once()
		recorder := &auditRecorder{}

		outcome, err := Run(context.Background(), database, recorder, Request{Email: "admin@example.com", RemoveOTP: true})

		require.ErrorIs(t, err, purgeErr)
		require.ErrorIs(t, stub.BodyErr, purgeErr)
		assert.Equal(t, Outcome{}, outcome)
		assert.Empty(t, recorder.events)
		database.AssertNotCalled(t, "LowerUserSessions", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "IncrementUserAuthStateGeneration", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("deadlock rerun resets remembered-browser count when OTP was removed before rerun", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		withOTP := &record.User{ID: 7, Email: "admin@example.com", Enabled: true, OTPEnabled: true, Level2Generation: 3}
		withoutOTP := &record.User{ID: 7, Email: "admin@example.com", Enabled: true, OTPEnabled: false, Level2Generation: 4}
		database.On("GetUserByEmail", mock.Anything, (*sql.Tx)(nil), "admin@example.com").Return(withOTP, nil)
		database.On("GetSettingsByID", mock.Anything, (*sql.Tx)(nil), int64(1)).Return((*record.Settings)(nil), nil)
		stub := datamocks.ExpectRunInTransactionRerun(database, recoveryTx)
		database.On("AcquireUserRow", mock.Anything, recoveryTx, int64(7)).Return(nil).Twice()
		// Attempt 1 sees OTP enrolled, pre-purges 3 browsers, and aborts as deadlock victim.
		database.On("GetUserByIDForUpdate", mock.Anything, recoveryTx, int64(7)).Return(withOTP, nil).Once()
		database.On("DeleteRememberedBrowsersByUserID", mock.Anything, recoveryTx, int64(7)).Return(int64(3), nil).Once()
		database.On("TryRemoveUserOTP", mock.Anything, recoveryTx, int64(7), int64(3)).Return(true, nil).Once()
		database.On("ResetUserOTPStep", mock.Anything, recoveryTx, int64(7)).Return(nil).Once()
		database.On("ClearUserRecoveryCodeConsecutiveFailures", mock.Anything, recoveryTx, int64(7)).Return(nil).Once()
		database.On("DeleteUserRecoveryCodes", mock.Anything, recoveryTx, int64(7)).Return(false, nil).Once()
		database.On("IncrementUserLevel2Generation", mock.Anything, recoveryTx, int64(7)).Return(int64(4), nil).Once()
		database.On("LowerUserSessions", mock.Anything, recoveryTx, int64(7), "pwd", record.ACRLevel2Optional).Return(nil).Once()
		database.On("IncrementUserAuthStateGeneration", mock.Anything, recoveryTx, int64(7)).Return(int64(5), nil).Twice()
		// Attempt 1's sweep purge (0) + Attempt 2's sweep purge (0); Attempt 2 sees OTP already removed
		// so it skips pre-purge and must not carry over Attempt 1's prePurgedBrowsers == 3.
		database.On("DeleteRememberedBrowsersByUserID", mock.Anything, recoveryTx, int64(7)).Return(int64(0), nil).Twice()
		database.On("GetUserByIDForUpdate", mock.Anything, recoveryTx, int64(7)).Return(withoutOTP, nil).Once()
		database.On("TryRemoveUserOTP", mock.Anything, recoveryTx, int64(7), int64(4)).Return(false, nil).Once()
		database.On("GetUserSessionsByUserID", mock.Anything, recoveryTx, int64(7)).Return([]record.UserSession{}, nil).Twice()
		database.On("GetRefreshTokensByUserID", mock.Anything, recoveryTx, int64(7)).Return([]*record.RefreshToken{}, nil).Twice()
		database.On("PromoteRefreshTokenGenerations", mock.Anything, recoveryTx, []int64{}, int64(5)).Return(nil).Twice()
		recorder := &auditRecorder{}

		outcome, err := Run(context.Background(), database, recorder, Request{Email: "admin@example.com", RemoveOTP: true})

		require.NoError(t, err)
		require.NoError(t, stub.BodyErr)
		assert.False(t, outcome.OTPRemoved)
		assert.Zero(t, outcome.Revocation.ForgottenRememberedBrowserCount)
		assert.NotContains(t, recorder.events, audit.EventRememberedBrowserForgotten,
			"an aborted attempt's pre-purged count must not leak when the committing rerun skips pre-purge")
	})
}

// TestRun_ResetSignInMethods_DeadlockRetryAndEdgeCases pins retry reset, missing settings refusal,
// rollback silence and single locked settings update when combined with DisableTurnstile (#1110 decision 7).
func TestRun_ResetSignInMethods_DeadlockRetryAndEdgeCases(t *testing.T) {
	t.Run("deadlock rerun emits nothing when another writer already restored defaults", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetClientByClientIdentifier", mock.Anything, recoveryTx, "admin-console-client").Return(&record.Client{}, nil).Maybe()
		stub := datamocks.ExpectRunInTransactionRerun(database, recoveryTx)
		database.On("AcquireSettingsRow", mock.Anything, recoveryTx, int64(1)).Return(nil).Twice()
		database.On("GetSettingsByID", mock.Anything, recoveryTx, int64(1)).
			Return(&record.Settings{ID: 1, SignInMethodsLevel1: "bad-json", SignInMethodsLevel2: `["otp"]`}, nil).Once()
		database.On("UpdateSettings", mock.Anything, recoveryTx, mock.Anything).Return(nil).Once()
		database.On("GetSettingsByID", mock.Anything, recoveryTx, int64(1)).
			Return(&record.Settings{ID: 1, SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`}, nil).Once()
		recorder := &auditRecorder{}

		outcome, err := Run(context.Background(), database, recorder, Request{ResetSignInMethods: true})

		require.NoError(t, err)
		require.NoError(t, stub.BodyErr)
		assert.False(t, outcome.SignInMethodsReset)
		assert.Empty(t, recorder.events, "abandoned attempt's repair must not emit an audit event")
		database.AssertExpectations(t)
	})

	t.Run("deadlock rerun audits only the committing attempt's locked old values", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetClientByClientIdentifier", mock.Anything, recoveryTx, "admin-console-client").Return(&record.Client{}, nil).Maybe()
		stub := datamocks.ExpectRunInTransactionRerun(database, recoveryTx)
		database.On("AcquireSettingsRow", mock.Anything, recoveryTx, int64(1)).Return(nil).Twice()
		// Attempt 1 sees malformed level 1 only; attempt 2 sees level 1 with valid pwd + bogus item.
		database.On("GetSettingsByID", mock.Anything, recoveryTx, int64(1)).
			Return(&record.Settings{ID: 1, SignInMethodsLevel1: "broken", SignInMethodsLevel2: `["otp"]`}, nil).Once()
		database.On("GetSettingsByID", mock.Anything, recoveryTx, int64(1)).
			Return(&record.Settings{ID: 1, SignInMethodsLevel1: `["pwd","bogus"]`, SignInMethodsLevel2: `["otp"]`}, nil).Once()
		database.On("UpdateSettings", mock.Anything, recoveryTx, mock.Anything).Return(nil).Twice()
		recorder := &auditRecorder{}

		outcome, err := Run(context.Background(), database, recorder, Request{ResetSignInMethods: true})

		require.NoError(t, err)
		require.NoError(t, stub.BodyErr)
		assert.True(t, outcome.SignInMethodsReset)
		require.Equal(t, []string{audit.EventUpdatedSignInMethodsSettings}, recorder.events)
		assert.Equal(t, map[string]interface{}{
			"actor_source": audit.SignInMethodsActorSourceRecoveryCommand,
			"command":      Actor,
			"old": map[string]interface{}{
				"level1":         []string{"pwd"},
				"level2":         []string{"otp"},
				"invalid_levels": []int{1},
			},
			"new": map[string]interface{}{
				"level1": []string{"pwd"},
				"level2": []string{"otp"},
			},
		}, recorder.details[0])
		database.AssertExpectations(t)
	})

	t.Run("missing settings row is refused with no audit event", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetClientByClientIdentifier", mock.Anything, recoveryTx, "admin-console-client").Return(&record.Client{}, nil).Maybe()
		stub := datamocks.ExpectRunInTransaction(database, recoveryTx)
		database.On("AcquireSettingsRow", mock.Anything, recoveryTx, int64(1)).Return(nil).Once()
		database.On("GetSettingsByID", mock.Anything, recoveryTx, int64(1)).Return((*record.Settings)(nil), nil).Once()
		recorder := &auditRecorder{}

		outcome, err := Run(context.Background(), database, recorder, Request{ResetSignInMethods: true})

		var refusal *RefusedError
		require.ErrorAs(t, err, &refusal)
		assert.Contains(t, refusal.Reason, "no settings row")
		require.Error(t, stub.BodyErr)
		assert.Equal(t, Outcome{}, outcome)
		assert.Empty(t, recorder.events)
	})

	t.Run("UpdateSettings failure rolls back with no audit event", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetClientByClientIdentifier", mock.Anything, recoveryTx, "admin-console-client").Return(&record.Client{}, nil).Maybe()
		stub := datamocks.ExpectRunInTransaction(database, recoveryTx)
		saveErr := errors.New("write failed")
		database.On("AcquireSettingsRow", mock.Anything, recoveryTx, int64(1)).Return(nil).Once()
		database.On("GetSettingsByID", mock.Anything, recoveryTx, int64(1)).
			Return(&record.Settings{ID: 1, SignInMethodsLevel1: `[]`, SignInMethodsLevel2: `["otp"]`}, nil).Once()
		database.On("UpdateSettings", mock.Anything, recoveryTx, mock.Anything).Return(saveErr).Once()
		recorder := &auditRecorder{}

		outcome, err := Run(context.Background(), database, recorder, Request{ResetSignInMethods: true})

		require.ErrorIs(t, err, saveErr)
		require.ErrorIs(t, stub.BodyErr, saveErr)
		assert.Equal(t, Outcome{}, outcome)
		assert.Empty(t, recorder.events)
	})

	t.Run("combined DisableTurnstile and ResetSignInMethods updates settings once under one row lock", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetClientByClientIdentifier", mock.Anything, recoveryTx, "admin-console-client").Return(&record.Client{}, nil).Maybe()
		stub := datamocks.ExpectRunInTransaction(database, recoveryTx)
		database.On("AcquireSettingsRow", mock.Anything, recoveryTx, int64(1)).Return(nil).Once()
		database.On("GetSettingsByID", mock.Anything, recoveryTx, int64(1)).
			Return(&record.Settings{
				ID:                          1,
				AppName:                     "Acme",
				TurnstileEnabled:            true,
				TurnstileSiteKey:            "site-key",
				TurnstileSecretKeyEncrypted: []byte("secret"),
				SignInMethodsLevel1:         `[]`,
				SignInMethodsLevel2:         `["otp"]`,
			}, nil).Once()
		var saved *record.Settings
		database.On("UpdateSettings", mock.Anything, recoveryTx, mock.Anything).
			Run(func(args mock.Arguments) {
				s := *args.Get(2).(*record.Settings)
				saved = &s
			}).Return(nil).Once()
		recorder := &auditRecorder{}

		outcome, err := Run(context.Background(), database, recorder, Request{
			DisableTurnstile:   true,
			ResetSignInMethods: true,
		})

		require.NoError(t, err)
		require.NoError(t, stub.BodyErr)
		assert.True(t, outcome.TurnstileDisabled)
		assert.True(t, outcome.SignInMethodsReset)
		require.NotNil(t, saved)
		assert.Equal(t, "Acme", saved.AppName)
		assert.False(t, saved.TurnstileEnabled)
		assert.Equal(t, `["pwd"]`, saved.SignInMethodsLevel1)
		assert.Equal(t, `["otp"]`, saved.SignInMethodsLevel2)
		assert.Equal(t, []string{audit.EventUpdatedTurnstileSettings, audit.EventUpdatedSignInMethodsSettings}, recorder.events)
		database.AssertExpectations(t)
	})
}

func TestResetClearsConsoleExclusionsWithDefaultDeployment(t *testing.T) {
	db := datamocks.NewDatabase(t)
	datamocks.ExpectRunInTransaction(db, recoveryTx)
	db.EXPECT().AcquireSettingsRow(mock.Anything, recoveryTx, int64(1)).Return(nil).Once()
	db.EXPECT().GetSettingsByID(mock.Anything, recoveryTx, int64(1)).Return(&record.Settings{ID: 1, SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`}, nil).Once()
	console := &record.Client{ID: 3, ClientIdentifier: "admin-console-client", DisabledSignInMethods: `["pwd"]`, Description: "preserve"}
	db.EXPECT().GetClientByClientIdentifier(mock.Anything, recoveryTx, console.ClientIdentifier).Return(console, nil).Once()
	db.EXPECT().GetClientByIDForUpdate(mock.Anything, recoveryTx, console.ID).Return(console, nil).Once()
	db.EXPECT().UpdateClient(mock.Anything, recoveryTx, mock.MatchedBy(func(c *record.Client) bool {
		return c.ID == 3 && c.DisabledSignInMethods == "[]" && c.Description == "preserve"
	})).Return(nil).Once()
	recorder := &auditRecorder{}
	outcome, err := Run(context.Background(), db, recorder, Request{ResetSignInMethods: true})
	require.NoError(t, err)
	assert.True(t, outcome.SignInMethodsReset)
	require.Len(t, recorder.details, 1)
	assert.Equal(t, true, recorder.details[0]["admin_console_exclusions_cleared"])
}

func TestRun_UsernameValidationAndConcurrentIdentifierChange(t *testing.T) {
	t.Run("refuses when both email and username are set", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		recorder := &auditRecorder{}

		_, err := Run(context.Background(), database, recorder, Request{
			Email:     "admin@example.com",
			Username:  "AdminUser",
			RemoveOTP: true,
		})

		var refusal *RefusedError
		require.ErrorAs(t, err, &refusal)
		assert.Contains(t, refusal.Reason, "specify one valid email address or username")
		assert.Empty(t, recorder.events)
		database.AssertNotCalled(t, "GetUserByEmail", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "GetUserByUsername", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
	})

	t.Run("refuses invalid username shape", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		recorder := &auditRecorder{}

		_, err := Run(context.Background(), database, recorder, Request{
			Username:  "bad name!",
			RemoveOTP: true,
		})

		var refusal *RefusedError
		require.ErrorAs(t, err, &refusal)
		assert.Contains(t, refusal.Reason, "specify one valid email address or username")
		assert.Empty(t, recorder.events)
		database.AssertNotCalled(t, "GetUserByUsername", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
	})

	t.Run("refuses unknown username", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		recorder := &auditRecorder{}
		database.On("GetUserByUsername", mock.Anything, (*sql.Tx)(nil), "ghostuser").Return((*record.User)(nil), nil).Once()

		_, err := Run(context.Background(), database, recorder, Request{
			Username:  "GhostUser",
			RemoveOTP: true,
		})

		var refusal *RefusedError
		require.ErrorAs(t, err, &refusal)
		assert.Contains(t, refusal.Reason, "no user holds the username GhostUser")
		assert.Empty(t, recorder.events)
		database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
	})

	t.Run("refuses when locked row email changed before commit", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		recorder := &auditRecorder{}
		before := &record.User{ID: 7, Email: "admin@example.com", Enabled: true}
		changed := &record.User{ID: 7, Email: "moved@example.com", Enabled: true}
		stub := expectTheUserUnderItsRow(database, before, changed)

		_, err := Run(context.Background(), database, recorder, Request{
			Email:     "admin@example.com",
			RemoveOTP: true,
		})

		var refusal *RefusedError
		require.ErrorAs(t, err, &refusal)
		assert.Contains(t, refusal.Reason, "account identifier changed")
		require.Error(t, stub.BodyErr)
		assert.Empty(t, recorder.events)
		database.AssertNotCalled(t, "TryRemoveUserOTP", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "IncrementUserAuthStateGeneration", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("refuses when locked row username changed before commit", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		recorder := &auditRecorder{}
		before := &record.User{ID: 7, Username: "AdminUser", Enabled: true}
		changed := &record.User{ID: 7, Username: "RenamedUser", Enabled: true}
		database.On("GetUserByUsername", mock.Anything, (*sql.Tx)(nil), "adminuser").Return(before, nil).Once()
		database.On("GetSettingsByID", mock.Anything, (*sql.Tx)(nil), int64(1)).Return((*record.Settings)(nil), nil).Once()
		stub := datamocks.ExpectRunInTransaction(database, recoveryTx)
		database.On("AcquireUserRow", mock.Anything, recoveryTx, int64(7)).Return(nil).Once()
		database.On("GetUserByIDForUpdate", mock.Anything, recoveryTx, int64(7)).Return(changed, nil).Once()

		_, err := Run(context.Background(), database, recorder, Request{
			Username:  "AdminUser",
			RemoveOTP: true,
		})

		var refusal *RefusedError
		require.ErrorAs(t, err, &refusal)
		assert.Contains(t, refusal.Reason, "account identifier changed")
		require.Error(t, stub.BodyErr)
		assert.Empty(t, recorder.events)
		database.AssertNotCalled(t, "TryRemoveUserOTP", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "IncrementUserAuthStateGeneration", mock.Anything, mock.Anything, mock.Anything)
	})
}

func TestCheckAdminConsoleURI_AccountReturnListLengthMessage(t *testing.T) {
	tooLong := "https://admin.example.com/" + strings.Repeat("a", record.RedirectURIMaxBytes)
	err := CheckAdminConsoleURI(tooLong, urlmatch.RedirectURIListAccountReturn)
	var refusal *RefusedError
	require.ErrorAs(t, err, &refusal)
	assert.Contains(t, refusal.Reason, "account return URI")
}

func TestRun_RegisterAdminConsoleURIs_LockOrderBeforeSettings(t *testing.T) {
	database := datamocks.NewDatabase(t)
	datamocks.ExpectRunInTransaction(database, recoveryTx)
	database.On("AcquireManagePermissionRow", mock.Anything, recoveryTx).Return(int64(11), nil).Once()
	database.On("AcquireSettingsRow", mock.Anything, recoveryTx, int64(1)).Return(nil).Once()
	database.On("GetSettingsByID", mock.Anything, recoveryTx, int64(1)).
		Return(&record.Settings{ID: 1, TurnstileEnabled: false}, nil).Once()
	client := &record.Client{ID: 4, ClientIdentifier: builtin.AdminConsoleClientIdentifier}
	database.On("GetClientByClientIdentifier", mock.Anything, recoveryTx, builtin.AdminConsoleClientIdentifier).
		Return(client, nil).Once()
	database.On("ClientLoadRedirectURIs", mock.Anything, recoveryTx, client).Return(nil).Once()
	database.On("ClientLoadPostLogoutRedirectURIs", mock.Anything, recoveryTx, client).Return(nil).Once()
	database.On("ClientLoadAccountReturnURIs", mock.Anything, recoveryTx, client).Return(nil).Once()
	database.On("CreateRedirectURI", mock.Anything, recoveryTx, mock.Anything).Return(nil).Once()
	database.On("CreatePostLogoutRedirectURI", mock.Anything, recoveryTx, mock.Anything).Return(nil).Once()
	database.On("CreateAccountReturnURI", mock.Anything, recoveryTx, mock.Anything).Return(nil).Once()
	recorder := &auditRecorder{}

	outcome, err := Run(context.Background(), database, recorder, Request{
		DisableTurnstile:         true,
		RegisterAdminConsoleURIs: true,
		AdminConsoleBaseURL:      "https://admin.example.com",
	})

	require.NoError(t, err)
	assert.True(t, outcome.AdminConsoleURIs.AccountReturnURIAdded)
	var acquired []string
	for _, call := range database.Calls {
		if strings.HasPrefix(call.Method, "Acquire") {
			acquired = append(acquired, call.Method)
		}
	}
	assert.Equal(t, []string{"AcquireManagePermissionRow", "AcquireSettingsRow"}, acquired)
}

func TestEnsureAdminConsoleAccountReturnURI(t *testing.T) {
	t.Run("invalid URL logs warning with @ redacted and writes nothing", func(t *testing.T) {
		logs := logtest.CaptureSlog(t)
		database := datamocks.NewDatabase(t)
		recorder := &auditRecorder{}

		const secret = "startup-secret-pw"
		seeded, err := EnsureAdminConsoleAccountReturnURI(context.Background(), database, recorder,
			"https://admin:"+secret+"@admin.example.com")

		require.NoError(t, err)
		assert.False(t, seeded)
		assert.Empty(t, recorder.events)
		database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
		assert.NotContains(t, logs.Text(), secret)
		require.Len(t, logs.Records(), 1)
		assert.Equal(t, "[redacted]", logs.Records()[0].Attrs["admin_console_base_url"])
	})

	t.Run("deadlock rerun resets seeded when another replica already seeded", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		recorder := &auditRecorder{}
		stub := datamocks.ExpectRunInTransactionRerun(database, recoveryTx)
		database.On("AcquireManagePermissionRow", mock.Anything, recoveryTx).Return(int64(11), nil).Twice()
		emptyClient := &record.Client{ID: 4, ClientIdentifier: builtin.AdminConsoleClientIdentifier}
		populatedClient := &record.Client{ID: 4, ClientIdentifier: builtin.AdminConsoleClientIdentifier}
		database.On("GetClientByClientIdentifier", mock.Anything, recoveryTx, builtin.AdminConsoleClientIdentifier).
			Return(emptyClient, nil).Once()
		database.On("ClientLoadAccountReturnURIs", mock.Anything, recoveryTx, emptyClient).Return(nil).Once()
		database.On("CreateAccountReturnURI", mock.Anything, recoveryTx, mock.Anything).Return(nil).Once()
		database.On("GetClientByClientIdentifier", mock.Anything, recoveryTx, builtin.AdminConsoleClientIdentifier).
			Return(populatedClient, nil).Once()
		database.On("ClientLoadAccountReturnURIs", mock.Anything, recoveryTx, populatedClient).
			Run(func(args mock.Arguments) {
				c := args.Get(2).(*record.Client)
				c.AccountReturnURIs = []record.AccountReturnURI{{ID: 9, ClientID: 4, URI: "https://admin.example.com"}}
			}).Return(nil).Once()

		seeded, err := EnsureAdminConsoleAccountReturnURI(context.Background(), database, recorder, "https://admin.example.com")

		require.NoError(t, err)
		require.NoError(t, stub.BodyErr)
		assert.False(t, seeded)
		assert.Empty(t, recorder.events)
	})
}
