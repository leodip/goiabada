package otpcredential

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/revocation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestEstablish_RevokesPasswordGrantsInSameTransaction(t *testing.T) {
	database := datamocks.NewDatabase(t)
	user := enrollableUser()

	datamocks.ExpectRunInTransaction(database, otpTx)
	database.EXPECT().TryEstablishUserOTP(mock.Anything, otpTx, otpUserID, otpReadGeneration, mock.Anything).
		Return(true, nil).Once()
	database.EXPECT().IncrementUserLevel2Generation(mock.Anything, otpTx, otpUserID).Return(9, nil).Once()
	database.EXPECT().ClearPendingOTPEnrollment(mock.Anything, otpTx, otpUserID).Return(nil).Once()
	database.EXPECT().ClearUserOTPConsecutiveFailures(mock.Anything, otpTx, otpUserID).Return(nil).Once()
	database.On("ClearUserRecoveryCodeConsecutiveFailures", mock.Anything, otpTx, otpUserID).Return(nil).Once()
	database.EXPECT().ReplaceUserRecoveryCodes(mock.Anything, otpTx, otpUserID, mock.Anything).Return(nil).Once()
	database.EXPECT().GetPasswordGrantRefreshTokensByUserID(mock.Anything, otpTx, otpUserID).Return([]*record.RefreshToken{
		{ID: 1, RefreshTokenJTI: "jti-live", FirstRefreshTokenJTI: "fam-live", Revoked: false},
		{ID: 2, RefreshTokenJTI: "jti-dead", FirstRefreshTokenJTI: "fam-dead", Revoked: true},
	}, nil).Once()
	database.EXPECT().RecordRefreshTokenFamilyRevoked(mock.Anything, otpTx, "fam-live", revocation.ReasonTwoFactorEnabled).
		Return(true, nil).Once()
	database.EXPECT().RecordRefreshTokenFamilyRevoked(mock.Anything, otpTx, "fam-dead", revocation.ReasonTwoFactorEnabled).
		Return(false, nil).Once()
	database.EXPECT().MarkRefreshTokenAsRevoked(mock.Anything, otpTx, int64(1)).Return(true, nil).Once()
	expectHeldRead(database, nil)

	result, err := Establish(context.Background(), database, testDataCipher, user, otpSeed)

	require.NoError(t, err)
	assert.True(t, result.Established)
	assert.Equal(t, []string{"jti-live"}, result.RevokedPasswordGrants.RevokedRefreshTokenJTIs)
}

// An overlapping revocation of the same family can win the family record's key between our read
// and insert, answering ErrUniqueViolation. Establish reruns the whole transaction once, keeping
// the same recovery codes, and the second attempt reads the committed family record and finishes.
func TestEstablish_RetriesOnOverlappingFamilyRevocationConflict(t *testing.T) {
	database := datamocks.NewDatabase(t)
	user := enrollableUser()

	attempt1Tx := &sql.Tx{}
	attempt2Tx := &sql.Tx{}
	datamocks.ExpectRunInTransaction(database, attempt1Tx)
	datamocks.ExpectRunInTransaction(database, attempt2Tx)

	var hashesAttempt1, hashesAttempt2 []string

	// Attempt 1 collides on the family record key.
	database.EXPECT().TryEstablishUserOTP(mock.Anything, attempt1Tx, otpUserID, otpReadGeneration, mock.Anything).
		Return(true, nil).Once()
	database.EXPECT().IncrementUserLevel2Generation(mock.Anything, attempt1Tx, otpUserID).Return(9, nil).Once()
	database.EXPECT().ClearPendingOTPEnrollment(mock.Anything, attempt1Tx, otpUserID).Return(nil).Once()
	database.EXPECT().ClearUserOTPConsecutiveFailures(mock.Anything, attempt1Tx, otpUserID).Return(nil).Once()
	database.On("ClearUserRecoveryCodeConsecutiveFailures", mock.Anything, attempt1Tx, otpUserID).Return(nil).Once()
	database.EXPECT().ReplaceUserRecoveryCodes(mock.Anything, attempt1Tx, otpUserID, mock.Anything).
		RunAndReturn(func(_ context.Context, _ *sql.Tx, _ int64, hashes []string) error {
			hashesAttempt1 = hashes
			return nil
		}).Once()
	database.EXPECT().GetPasswordGrantRefreshTokensByUserID(mock.Anything, attempt1Tx, otpUserID).Return([]*record.RefreshToken{
		{ID: 1, RefreshTokenJTI: "jti-raced", FirstRefreshTokenJTI: "fam-raced", Revoked: false},
	}, nil).Once()
	database.EXPECT().RecordRefreshTokenFamilyRevoked(mock.Anything, attempt1Tx, "fam-raced", revocation.ReasonTwoFactorEnabled).
		Return(false, data.ErrUniqueViolation).Once()

	// Attempt 2 sees the family already recorded and the token already revoked by the winner.
	database.EXPECT().TryEstablishUserOTP(mock.Anything, attempt2Tx, otpUserID, otpReadGeneration, mock.Anything).
		Return(true, nil).Once()
	database.EXPECT().IncrementUserLevel2Generation(mock.Anything, attempt2Tx, otpUserID).Return(9, nil).Once()
	database.EXPECT().ClearPendingOTPEnrollment(mock.Anything, attempt2Tx, otpUserID).Return(nil).Once()
	database.EXPECT().ClearUserOTPConsecutiveFailures(mock.Anything, attempt2Tx, otpUserID).Return(nil).Once()
	database.On("ClearUserRecoveryCodeConsecutiveFailures", mock.Anything, attempt2Tx, otpUserID).Return(nil).Once()
	database.EXPECT().ReplaceUserRecoveryCodes(mock.Anything, attempt2Tx, otpUserID, mock.Anything).
		RunAndReturn(func(_ context.Context, _ *sql.Tx, _ int64, hashes []string) error {
			hashesAttempt2 = hashes
			return nil
		}).Once()
	database.EXPECT().GetPasswordGrantRefreshTokensByUserID(mock.Anything, attempt2Tx, otpUserID).Return([]*record.RefreshToken{
		{ID: 1, RefreshTokenJTI: "jti-raced", FirstRefreshTokenJTI: "fam-raced", Revoked: true},
	}, nil).Once()
	database.EXPECT().RecordRefreshTokenFamilyRevoked(mock.Anything, attempt2Tx, "fam-raced", revocation.ReasonTwoFactorEnabled).
		Return(false, nil).Once()
	database.EXPECT().GetUserByIDForUpdate(mock.Anything, attempt2Tx, otpUserID).Return(heldRow(), nil).Once()

	result, err := Establish(context.Background(), database, testDataCipher, user, otpSeed)

	require.NoError(t, err)
	assert.True(t, result.Established)
	assert.Empty(t, result.RevokedPasswordGrants.RevokedRefreshTokenJTIs,
		"the overlapping revocation already revoked the token, so Establish reports none")
	assert.Equal(t, hashesAttempt1, hashesAttempt2, "the rerun stores the same recovery code set it returns")
}

func TestEstablish_AFailedPasswordGrantRevocationRollsTheTransactionBack(t *testing.T) {
	database := datamocks.NewDatabase(t)
	user := enrollableUser()
	sweepErr := errors.New("sweep failed")

	stub := datamocks.ExpectRunInTransaction(database, otpTx)
	database.EXPECT().TryEstablishUserOTP(mock.Anything, otpTx, otpUserID, otpReadGeneration, mock.Anything).
		Return(true, nil).Once()
	database.EXPECT().IncrementUserLevel2Generation(mock.Anything, otpTx, otpUserID).Return(9, nil).Once()
	database.EXPECT().ClearPendingOTPEnrollment(mock.Anything, otpTx, otpUserID).Return(nil).Once()
	database.EXPECT().ClearUserOTPConsecutiveFailures(mock.Anything, otpTx, otpUserID).Return(nil).Once()
	database.On("ClearUserRecoveryCodeConsecutiveFailures", mock.Anything, otpTx, otpUserID).Return(nil).Once()
	database.EXPECT().ReplaceUserRecoveryCodes(mock.Anything, otpTx, otpUserID, mock.Anything).Return(nil).Once()
	database.EXPECT().GetPasswordGrantRefreshTokensByUserID(mock.Anything, otpTx, otpUserID).Return(nil, sweepErr).Once()

	result, err := Establish(context.Background(), database, testDataCipher, user, otpSeed)

	require.ErrorIs(t, err, sweepErr)
	require.ErrorIs(t, stub.BodyErr, sweepErr)
	assert.False(t, result.Established)
	assert.Empty(t, result.RevokedPasswordGrants.RevokedRefreshTokenJTIs)
	assert.False(t, user.OTPEnabled)
}
