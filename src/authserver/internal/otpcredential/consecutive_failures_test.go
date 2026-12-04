package otpcredential

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/otp"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// The consecutive-failure count NIST SP 800-63B section 3.2.2 bases its disable on
// (#489): VerifyStored advances it on every attempt it refuses, an authenticator at the
// limit answers as a wrong code with no write at all, and Establish clears it in the
// transaction that rebinds. The count's own statements -- the claim clearing it beside
// the step, the increment stopping at the limit -- are the data tier's, and
// tests/data/user_otp_consecutive_failures_test.go holds them against the real schema.
func TestVerifyStoredCountsConsecutiveFailures(t *testing.T) {
	now := time.Now().UTC()

	t.Run("a wrong code advances the count", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		datamocks.ExpectRunInTransaction(database, otpTx)
		database.EXPECT().
			IncrementUserOTPConsecutiveFailures(mock.Anything, otpTx, otpUserID, otpReadGeneration).
			Return(false, nil).Once()

		result, err := VerifyStored(context.Background(), database, testDataCipher, enrolledUser(t), "000000", now)

		require.NoError(t, err)
		assert.Equal(t, OutcomeWrong, result.Outcome)
		assert.False(t, result.Disabled, "a refusal short of the limit disables nothing")
		database.AssertNotCalled(t, "TryConsumeEnrolledUserOTPStep",
			mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})

	// The statement is bound to the authenticator the code was checked against, the generation
	// read with the seed, so the expectation names otpReadGeneration rather than anything: a
	// refusal in flight across a replacement charges nothing to the replacement (#489).
	for _, arm := range []struct {
		name    string
		code    func() string
		at      time.Time
		replay  bool
		outcome VerifyOutcome
	}{
		{name: "a wrong code", code: func() string { return "000000" }, at: now, outcome: OutcomeWrong},
		{name: "a replayed code", code: func() string { return codeFor(t, otpSeed, now) }, at: now, replay: true,
			outcome: OutcomeReplayed},
		{name: "a code from the next step",
			code:    func() string { return codeFor(t, otpSeed, clockAheadNow.Add(otp.StepSeconds*time.Second)) },
			at:      clockAheadNow,
			outcome: OutcomeClockAhead},
	} {
		t.Run(arm.name+" that reaches the limit reports the disable", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			if arm.replay {
				database.EXPECT().
					TryConsumeEnrolledUserOTPStep(mock.Anything, (*sql.Tx)(nil), otpUserID, mock.Anything, otpReadGeneration).
					Return(false, nil).Once()
			}
			var calls []string
			datamocks.ExpectRunInTransaction(database, otpTx, func(edge string) { calls = append(calls, edge) })
			database.EXPECT().
				IncrementUserOTPConsecutiveFailures(mock.Anything, otpTx, otpUserID, otpReadGeneration).
				RunAndReturn(func(context.Context, *sql.Tx, int64, int64) (bool, error) {
					calls = append(calls, "increment")
					return true, nil
				}).Once()
			expectHeldRead(database, &calls)

			result, err := VerifyStored(context.Background(), database, testDataCipher, enrolledUser(t), arm.code(), arm.at)

			require.NoError(t, err)
			assert.Equal(t, arm.outcome, result.Outcome, "the submitter is answered as for any refused code")
			assert.True(t, result.Disabled, "the call that reached the limit reports it, so its caller audits it")
			assert.Equal(t, heldRow(), result.Current,
				"the lockout notice goes to the row the disabling write holds, not the user read before it (#724)")
			assert.Equal(t, []string{"begin", "increment", "read", "commit"}, calls,
				"the row is read in the disabling write's own transaction, under its lock")
		})

		t.Run(arm.name+" whose count cannot be written is an error, not a refusal", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			writeErr := errors.New("increment failed")
			if arm.replay {
				database.EXPECT().
					TryConsumeEnrolledUserOTPStep(mock.Anything, (*sql.Tx)(nil), otpUserID, mock.Anything, otpReadGeneration).
					Return(false, nil).Once()
			}
			datamocks.ExpectRunInTransaction(database, otpTx)
			database.EXPECT().
				IncrementUserOTPConsecutiveFailures(mock.Anything, otpTx, otpUserID, otpReadGeneration).
				Return(false, writeErr).Once()

			result, err := VerifyStored(context.Background(), database, testDataCipher, enrolledUser(t), arm.code(), arm.at)

			require.ErrorIs(t, err, writeErr,
				"a refusal the count missed must not be answered as counted: the caller fails the request")
			assert.Equal(t, VerifyResult{}, result)
		})
	}

	t.Run("a replayed code advances the count: a failed attempt is a failed attempt", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.EXPECT().
			TryConsumeEnrolledUserOTPStep(mock.Anything, (*sql.Tx)(nil), otpUserID, mock.Anything, otpReadGeneration).
			Return(false, nil).Once()
		datamocks.ExpectRunInTransaction(database, otpTx)
		database.EXPECT().
			IncrementUserOTPConsecutiveFailures(mock.Anything, otpTx, otpUserID, otpReadGeneration).
			Return(false, nil).Once()

		result, err := VerifyStored(context.Background(), database, testDataCipher, enrolledUser(t), codeFor(t, otpSeed, now), now)

		require.NoError(t, err)
		assert.Equal(t, OutcomeReplayed, result.Outcome)
		assert.False(t, result.Disabled)
		assert.Nil(t, result.Current, "a refusal short of the limit reads no row")
		database.AssertNotCalled(t, "GetUserByIDForUpdate", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("a matched code advances nothing: the claim's own statement clears", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.EXPECT().
			TryConsumeEnrolledUserOTPStep(mock.Anything, (*sql.Tx)(nil), otpUserID, mock.Anything, otpReadGeneration).
			Return(true, nil).Once()

		result, err := VerifyStored(context.Background(), database, testDataCipher, enrolledUser(t), codeFor(t, otpSeed, now), now)

		require.NoError(t, err)
		assert.Equal(t, OutcomeMatched, result.Outcome)
		database.AssertNotCalled(t, "IncrementUserOTPConsecutiveFailures",
			mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("an authenticator at the limit is disabled and writes nothing", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		user := enrolledUser(t)
		user.OTPConsecutiveFailures = record.OTPConsecutiveFailureLimit

		result, err := VerifyStored(context.Background(), database, testDataCipher, user, codeFor(t, otpSeed, now), now)

		require.NoError(t, err)
		assert.Equal(t, OutcomeWrong, result.Outcome,
			"the refusal is indistinguishable from a wrong code, for the replay's reason (#111)")
		assert.Zero(t, result.Step)
		database.AssertNotCalled(t, "TryConsumeEnrolledUserOTPStep",
			mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "IncrementUserOTPConsecutiveFailures",
			mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})
}

// The rebind clears the count, inside the establish's transaction: at
// record.OTPConsecutiveFailureLimit the authenticator is disabled until it is rebound,
// and rebinding is a fresh enrolment (NIST SP 800-63B section 3.2.2, #489).
func TestEstablish_ClearsTheConsecutiveFailuresCountInTheRebind(t *testing.T) {
	database := datamocks.NewDatabase(t)
	user := enrollableUser()

	var calls []string
	datamocks.ExpectRunInTransaction(database, otpTx, func(edge string) { calls = append(calls, edge) })

	database.EXPECT().TryEstablishUserOTP(mock.Anything, otpTx, otpUserID, otpReadGeneration, mock.Anything).
		Return(true, nil).Once()
	database.EXPECT().IncrementUserOTPConfigGeneration(mock.Anything, otpTx, otpUserID).
		RunAndReturn(func(context.Context, *sql.Tx, int64) (int64, error) {
			calls = append(calls, "increment")
			return 9, nil
		}).Once()
	database.EXPECT().ClearPendingOTPEnrollment(mock.Anything, otpTx, otpUserID).
		RunAndReturn(func(context.Context, *sql.Tx, int64) error {
			calls = append(calls, "clear")
			return nil
		}).Once()
	database.EXPECT().ClearUserOTPConsecutiveFailures(mock.Anything, otpTx, otpUserID).
		RunAndReturn(func(context.Context, *sql.Tx, int64) error {
			calls = append(calls, "clear-count")
			return nil
		}).Once()
	database.EXPECT().ReplaceUserRecoveryCodes(mock.Anything, otpTx, otpUserID, mock.Anything).Return(nil).Once()
	database.EXPECT().GetPasswordGrantRefreshTokensByUserID(mock.Anything, otpTx, otpUserID).Return(nil, nil).Once()
	expectHeldRead(database, nil)

	established, err := Establish(context.Background(), database, testDataCipher, user, otpSeed)

	require.NoError(t, err)
	assert.True(t, established.Established)
	assert.Equal(t, []string{"begin", "increment", "clear", "clear-count", "commit"}, calls,
		"the rebind's clear belongs to the establish's transaction: a count left standing would "+
			"disable the enrolment that exists to clear it (#489)")
}

// A clear the engine refuses fails the establish: the transaction rolls back, nothing is reported
// as established, and the caller gets the error. Committed without it, the fresh authenticator would
// carry the count that disabled the one it replaces (#489).
func TestEstablish_AFailedCountClearEstablishesNothing(t *testing.T) {
	database := datamocks.NewDatabase(t)
	user := enrollableUser()
	clearErr := errors.New("clear failed")

	stub := datamocks.ExpectRunInTransaction(database, otpTx)
	database.EXPECT().TryEstablishUserOTP(mock.Anything, otpTx, otpUserID, otpReadGeneration, mock.Anything).
		Return(true, nil).Once()
	database.EXPECT().IncrementUserOTPConfigGeneration(mock.Anything, otpTx, otpUserID).Return(9, nil).Once()
	database.EXPECT().ClearPendingOTPEnrollment(mock.Anything, otpTx, otpUserID).Return(nil).Once()
	database.EXPECT().ClearUserOTPConsecutiveFailures(mock.Anything, otpTx, otpUserID).Return(clearErr).Once()

	established, err := Establish(context.Background(), database, testDataCipher, user, otpSeed)

	require.ErrorIs(t, err, clearErr)
	require.ErrorIs(t, stub.BodyErr, clearErr, "the body hands the error to the helper, which rolls back")
	assert.False(t, established.Established)
	assert.Zero(t, established.Generation)
	assert.False(t, user.OTPEnabled, "the user carries nothing that did not commit")
}
