package revocation

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestRevokePasswordGrants_RequiresATransaction(t *testing.T) {
	db := datamocks.NewDatabase(t)
	result, err := RevokePasswordGrants(context.Background(), db, nil, 7, ReasonTwoFactorEnabled)
	require.Error(t, err)
	assert.Empty(t, result.RevokedRefreshTokenJTIs)
	db.AssertNotCalled(t, "GetPasswordGrantRefreshTokensByUserID", mock.Anything, mock.Anything, mock.Anything)
}

func TestRevokePasswordGrants_RecordsFamiliesBeforeMarkingLiveTokensAndSkipsAlreadyRevoked(t *testing.T) {
	db := datamocks.NewDatabase(t)
	tx := &sql.Tx{}

	tokens := []*record.RefreshToken{
		// Family 1: one retired parent and one live child.
		{ID: 10, RefreshTokenJTI: "jti-1-retired", FirstRefreshTokenJTI: "fam-1", Revoked: true},
		{ID: 11, RefreshTokenJTI: "jti-1-live", FirstRefreshTokenJTI: "fam-1", Revoked: false},
		// Family 2: already revoked at /auth/revoke, keeps its first reason.
		{ID: 12, RefreshTokenJTI: "jti-2-revoked", FirstRefreshTokenJTI: "fam-2", Revoked: true},
		// Family 3: live token at another client.
		{ID: 13, RefreshTokenJTI: "jti-3-live", FirstRefreshTokenJTI: "fam-3", Revoked: false},
		// Family 4: read live, but another transaction flipped it before MarkRefreshTokenAsRevoked ran.
		{ID: 14, RefreshTokenJTI: "jti-4-raced", FirstRefreshTokenJTI: "fam-4", Revoked: false},
	}

	var calls []string
	db.On("GetPasswordGrantRefreshTokensByUserID", mock.Anything, tx, int64(42)).
		Return(tokens, nil).Once()
	db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, tx, "fam-1", ReasonTwoFactorEnabled).
		Run(func(mock.Arguments) { calls = append(calls, "record:fam-1") }).
		Return(true, nil).Once()
	db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, tx, "fam-2", ReasonTwoFactorEnabled).
		Run(func(mock.Arguments) { calls = append(calls, "record:fam-2") }).
		Return(false, nil).Once()
	db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, tx, "fam-3", ReasonTwoFactorEnabled).
		Run(func(mock.Arguments) { calls = append(calls, "record:fam-3") }).
		Return(true, nil).Once()
	db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, tx, "fam-4", ReasonTwoFactorEnabled).
		Run(func(mock.Arguments) { calls = append(calls, "record:fam-4") }).
		Return(false, nil).Once()

	db.On("MarkRefreshTokenAsRevoked", mock.Anything, tx, int64(11)).
		Run(func(mock.Arguments) { calls = append(calls, "mark:11") }).
		Return(true, nil).Once()
	db.On("MarkRefreshTokenAsRevoked", mock.Anything, tx, int64(13)).
		Run(func(mock.Arguments) { calls = append(calls, "mark:13") }).
		Return(true, nil).Once()
	db.On("MarkRefreshTokenAsRevoked", mock.Anything, tx, int64(14)).
		Run(func(mock.Arguments) { calls = append(calls, "mark:14") }).
		Return(false, nil).Once()

	result, err := RevokePasswordGrants(context.Background(), db, tx, 42, ReasonTwoFactorEnabled)
	require.NoError(t, err)
	assert.Equal(t, []string{"jti-1-live", "jti-3-live"}, result.RevokedRefreshTokenJTIs,
		"only tokens this call moved from live to revoked are reported")
	assert.Equal(t, []string{
		"record:fam-1", "record:fam-2", "record:fam-3", "record:fam-4",
		"mark:11", "mark:13", "mark:14",
	}, calls, "every family is recorded once before any token is marked revoked")
}

// An unmarked child row in a family already recorded revoked, and an expired unswept row, are
// still marked revoked in storage (with the family-first write preserved) but excluded from the
// audit result because neither was live immediately before this enrolment (#949 decision 5).
func TestRevokePasswordGrants_ExcludesAlreadyRecordedFamiliesAndExpiredTokensFromAuditResult(t *testing.T) {
	now := time.Now().UTC()
	future := sql.NullTime{Time: now.Add(time.Hour), Valid: true}
	past := sql.NullTime{Time: now.Add(-time.Minute), Valid: true}

	t.Run("unmarked child in an already-recorded family alone produces empty audit list", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		tx := &sql.Tx{}

		db.On("GetPasswordGrantRefreshTokensByUserID", mock.Anything, tx, int64(42)).
			Return([]*record.RefreshToken{
				{ID: 20, RefreshTokenJTI: "jti-orphan-child", FirstRefreshTokenJTI: "fam-earlier",
					ExpiresAt: future, MaxLifetime: future, Revoked: false},
			}, nil).Once()
		db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, tx, "fam-earlier", ReasonTwoFactorEnabled).
			Return(false, nil).Once()
		db.On("MarkRefreshTokenAsRevoked", mock.Anything, tx, int64(20)).
			Return(true, nil).Once()

		result, err := RevokePasswordGrants(context.Background(), db, tx, 42, ReasonTwoFactorEnabled)
		require.NoError(t, err)
		require.NotNil(t, result.RevokedRefreshTokenJTIs)
		assert.Empty(t, result.RevokedRefreshTokenJTIs)
	})

	t.Run("expired unswept rows alone produce empty audit list", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		tx := &sql.Tx{}

		db.On("GetPasswordGrantRefreshTokensByUserID", mock.Anything, tx, int64(42)).
			Return([]*record.RefreshToken{
				{ID: 21, RefreshTokenJTI: "jti-idle-expired", FirstRefreshTokenJTI: "fam-idle",
					ExpiresAt: past, MaxLifetime: future, Revoked: false},
				{ID: 22, RefreshTokenJTI: "jti-max-expired", FirstRefreshTokenJTI: "fam-max",
					ExpiresAt: future, MaxLifetime: past, Revoked: false},
			}, nil).Once()
		db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, tx, "fam-idle", ReasonTwoFactorEnabled).
			Return(true, nil).Once()
		db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, tx, "fam-max", ReasonTwoFactorEnabled).
			Return(true, nil).Once()
		db.On("MarkRefreshTokenAsRevoked", mock.Anything, tx, int64(21)).
			Return(true, nil).Once()
		db.On("MarkRefreshTokenAsRevoked", mock.Anything, tx, int64(22)).
			Return(true, nil).Once()

		result, err := RevokePasswordGrants(context.Background(), db, tx, 42, ReasonTwoFactorEnabled)
		require.NoError(t, err)
		require.NotNil(t, result.RevokedRefreshTokenJTIs)
		assert.Empty(t, result.RevokedRefreshTokenJTIs)
	})

	t.Run("alongside a live grant, only the live token is audited while all unmarked rows are marked", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		tx := &sql.Tx{}

		db.On("GetPasswordGrantRefreshTokensByUserID", mock.Anything, tx, int64(42)).
			Return([]*record.RefreshToken{
				{ID: 30, RefreshTokenJTI: "jti-orphan-child", FirstRefreshTokenJTI: "fam-earlier",
					ExpiresAt: future, MaxLifetime: future, Revoked: false},
				{ID: 31, RefreshTokenJTI: "jti-expired", FirstRefreshTokenJTI: "fam-expired",
					ExpiresAt: past, MaxLifetime: future, Revoked: false},
				{ID: 32, RefreshTokenJTI: "jti-live", FirstRefreshTokenJTI: "fam-live",
					ExpiresAt: future, MaxLifetime: future, Revoked: false},
			}, nil).Once()
		db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, tx, "fam-earlier", ReasonTwoFactorEnabled).
			Return(false, nil).Once()
		db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, tx, "fam-expired", ReasonTwoFactorEnabled).
			Return(true, nil).Once()
		db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, tx, "fam-live", ReasonTwoFactorEnabled).
			Return(true, nil).Once()
		db.On("MarkRefreshTokenAsRevoked", mock.Anything, tx, int64(30)).
			Return(true, nil).Once()
		db.On("MarkRefreshTokenAsRevoked", mock.Anything, tx, int64(31)).
			Return(true, nil).Once()
		db.On("MarkRefreshTokenAsRevoked", mock.Anything, tx, int64(32)).
			Return(true, nil).Once()

		result, err := RevokePasswordGrants(context.Background(), db, tx, 42, ReasonTwoFactorEnabled)
		require.NoError(t, err)
		assert.Equal(t, []string{"jti-live"}, result.RevokedRefreshTokenJTIs)
	})
}

func TestRevokePasswordGrants_PropagatesUniqueViolationForCallerRetry(t *testing.T) {
	db := datamocks.NewDatabase(t)
	tx := &sql.Tx{}

	db.On("GetPasswordGrantRefreshTokensByUserID", mock.Anything, tx, int64(42)).
		Return([]*record.RefreshToken{
			{ID: 10, RefreshTokenJTI: "jti-1", FirstRefreshTokenJTI: "fam-1", Revoked: false},
		}, nil).Once()
	db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, tx, "fam-1", ReasonTwoFactorEnabled).
		Return(false, data.ErrUniqueViolation).Once()

	result, err := RevokePasswordGrants(context.Background(), db, tx, 42, ReasonTwoFactorEnabled)
	require.ErrorIs(t, err, data.ErrUniqueViolation)
	assert.Empty(t, result.RevokedRefreshTokenJTIs)
	db.AssertNotCalled(t, "MarkRefreshTokenAsRevoked", mock.Anything, mock.Anything, mock.Anything)
}

func TestRevokePasswordGrants_PropagatesReadAndMarkErrors(t *testing.T) {
	boom := errors.New("db fault")

	t.Run("read failure", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		tx := &sql.Tx{}
		db.On("GetPasswordGrantRefreshTokensByUserID", mock.Anything, tx, int64(42)).
			Return(nil, boom).Once()

		result, err := RevokePasswordGrants(context.Background(), db, tx, 42, ReasonTwoFactorEnabled)
		require.ErrorIs(t, err, boom)
		assert.Empty(t, result.RevokedRefreshTokenJTIs)
	})

	t.Run("mark failure", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		tx := &sql.Tx{}
		db.On("GetPasswordGrantRefreshTokensByUserID", mock.Anything, tx, int64(42)).
			Return([]*record.RefreshToken{
				{ID: 10, RefreshTokenJTI: "jti-1", FirstRefreshTokenJTI: "fam-1", Revoked: false},
			}, nil).Once()
		db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, tx, "fam-1", ReasonTwoFactorEnabled).
			Return(true, nil).Once()
		db.On("MarkRefreshTokenAsRevoked", mock.Anything, tx, int64(10)).
			Return(false, boom).Once()

		result, err := RevokePasswordGrants(context.Background(), db, tx, 42, ReasonTwoFactorEnabled)
		require.ErrorIs(t, err, boom)
		assert.Empty(t, result.RevokedRefreshTokenJTIs)
	})
}

type passwordGrantAuditRecorder struct {
	event   string
	details map[string]interface{}
}

func (r *passwordGrantAuditRecorder) Log(_ context.Context, auditEvent string, details map[string]interface{}) {
	r.event = auditEvent
	r.details = details
}

func TestLogRevokedPasswordGrants_Payload(t *testing.T) {
	recorder := &passwordGrantAuditRecorder{}
	LogRevokedPasswordGrants(context.Background(), recorder, 42, ReasonTwoFactorEnabled, "sub-42",
		PasswordGrantResult{RevokedRefreshTokenJTIs: []string{"jti-a", "jti-b"}})

	assert.Equal(t, audit.EventRevokedPasswordGrants, recorder.event)
	assert.Equal(t, "revoked_password_grants", recorder.event)
	assert.Equal(t, map[string]interface{}{
		"user_id":                    int64(42),
		"reason":                     "two_factor_enabled",
		"logged_in_user":             "sub-42",
		"revoked_refresh_token_jtis": []string{"jti-a", "jti-b"},
	}, recorder.details)
}

func TestRevokePasswordGrantsTx_RunsWriteSweepAndAfterRevokeInOneTransaction(t *testing.T) {
	db := datamocks.NewDatabase(t)
	tx := &sql.Tx{}
	stub := datamocks.ExpectRunInTransaction(db, tx)

	var order []string
	db.On("GetPasswordGrantRefreshTokensByUserID", mock.Anything, tx, int64(42)).
		Run(func(mock.Arguments) { order = append(order, "sweep-read") }).
		Return([]*record.RefreshToken{
			{ID: 10, RefreshTokenJTI: "jti-1", FirstRefreshTokenJTI: "fam-1", Revoked: false},
			{ID: 11, RefreshTokenJTI: "jti-2", FirstRefreshTokenJTI: "fam-2", Revoked: true},
		}, nil).Once()
	db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, tx, "fam-1", ReasonTwoFactorEnabled).
		Run(func(mock.Arguments) { order = append(order, "record:fam-1") }).
		Return(true, nil).Once()
	db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, tx, "fam-2", ReasonTwoFactorEnabled).
		Run(func(mock.Arguments) { order = append(order, "record:fam-2") }).
		Return(false, nil).Once()
	db.On("MarkRefreshTokenAsRevoked", mock.Anything, tx, int64(10)).
		Run(func(mock.Arguments) { order = append(order, "mark:10") }).
		Return(true, nil).Once()

	result, err := RevokePasswordGrantsTx(context.Background(), db, 42, ReasonTwoFactorEnabled,
		func(callTx *sql.Tx) (bool, error) {
			assert.Same(t, tx, callTx)
			order = append(order, "write")
			return true, nil
		},
		func(callTx *sql.Tx) error {
			assert.Same(t, tx, callTx)
			order = append(order, "after")
			return nil
		},
	)

	require.NoError(t, err)
	require.NoError(t, stub.BodyErr)
	assert.Equal(t, []string{"jti-1"}, result.RevokedRefreshTokenJTIs)
	assert.Equal(t, []string{"write", "sweep-read", "record:fam-1", "record:fam-2", "mark:10", "after"}, order)
}

func TestRevokePasswordGrantsTx_SkipsSweepWhenWriteReportsNotEnrolled(t *testing.T) {
	db := datamocks.NewDatabase(t)
	tx := &sql.Tx{}
	stub := datamocks.ExpectRunInTransaction(db, tx)

	afterCalled := false
	result, err := RevokePasswordGrantsTx(context.Background(), db, 42, ReasonTwoFactorEnabled,
		func(callTx *sql.Tx) (bool, error) {
			assert.Same(t, tx, callTx)
			return false, nil
		},
		func(*sql.Tx) error {
			afterCalled = true
			return nil
		},
	)

	require.NoError(t, err)
	require.NoError(t, stub.BodyErr)
	assert.False(t, afterCalled)
	assert.Empty(t, result.RevokedRefreshTokenJTIs)
	db.AssertNotCalled(t, "GetPasswordGrantRefreshTokensByUserID", mock.Anything, mock.Anything, mock.Anything)
}

func TestRevokePasswordGrantsTx_RetriesConflictAndResetsAttemptResult(t *testing.T) {
	db := datamocks.NewDatabase(t)
	tx1 := &sql.Tx{}
	tx2 := &sql.Tx{}
	datamocks.ExpectRunInTransaction(db, tx1)
	datamocks.ExpectRunInTransaction(db, tx2)

	db.On("GetPasswordGrantRefreshTokensByUserID", mock.Anything, tx1, int64(42)).
		Return([]*record.RefreshToken{
			{ID: 10, RefreshTokenJTI: "jti-raced", FirstRefreshTokenJTI: "fam-raced", Revoked: false},
		}, nil).Once()
	db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, tx1, "fam-raced", ReasonTwoFactorEnabled).
		Return(false, data.ErrUniqueViolation).Once()

	db.On("GetPasswordGrantRefreshTokensByUserID", mock.Anything, tx2, int64(42)).
		Return([]*record.RefreshToken{
			{ID: 10, RefreshTokenJTI: "jti-raced", FirstRefreshTokenJTI: "fam-raced", Revoked: true},
		}, nil).Once()
	db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, tx2, "fam-raced", ReasonTwoFactorEnabled).
		Return(false, nil).Once()

	writeAttempts := 0
	afterAttempts := 0
	result, err := RevokePasswordGrantsTx(context.Background(), db, 42, ReasonTwoFactorEnabled,
		func(*sql.Tx) (bool, error) {
			writeAttempts++
			return true, nil
		},
		func(callTx *sql.Tx) error {
			assert.Same(t, tx2, callTx, "afterRevoke runs only after the winning sweep")
			afterAttempts++
			return nil
		},
	)

	require.NoError(t, err)
	assert.Equal(t, 2, writeAttempts)
	assert.Equal(t, 1, afterAttempts)
	require.NotNil(t, result.RevokedRefreshTokenJTIs)
	assert.Empty(t, result.RevokedRefreshTokenJTIs)
}

func TestRevokePasswordGrantsTx_ReturnsZeroResultOnRollbackOrNilWrite(t *testing.T) {
	boom := errors.New("boom")

	t.Run("nil write fails closed without opening a transaction", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		result, err := RevokePasswordGrantsTx(context.Background(), db, 42, ReasonTwoFactorEnabled, nil, nil)
		require.Error(t, err)
		assert.Empty(t, result.RevokedRefreshTokenJTIs)
		db.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
	})

	t.Run("write error rolls back without sweeping", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		tx := &sql.Tx{}
		stub := datamocks.ExpectRunInTransaction(db, tx)

		result, err := RevokePasswordGrantsTx(context.Background(), db, 42, ReasonTwoFactorEnabled,
			func(*sql.Tx) (bool, error) { return false, boom }, nil)

		require.ErrorIs(t, err, boom)
		require.ErrorIs(t, stub.BodyErr, boom)
		assert.Empty(t, result.RevokedRefreshTokenJTIs)
		db.AssertNotCalled(t, "GetPasswordGrantRefreshTokensByUserID", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("afterRevoke error rolls back and returns zero result", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		tx := &sql.Tx{}
		stub := datamocks.ExpectRunInTransaction(db, tx)

		db.On("GetPasswordGrantRefreshTokensByUserID", mock.Anything, tx, int64(42)).
			Return([]*record.RefreshToken{
				{ID: 10, RefreshTokenJTI: "jti-1", FirstRefreshTokenJTI: "fam-1", Revoked: false},
			}, nil).Once()
		db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, tx, "fam-1", ReasonTwoFactorEnabled).
			Return(true, nil).Once()
		db.On("MarkRefreshTokenAsRevoked", mock.Anything, tx, int64(10)).
			Return(true, nil).Once()

		result, err := RevokePasswordGrantsTx(context.Background(), db, 42, ReasonTwoFactorEnabled,
			func(*sql.Tx) (bool, error) { return true, nil },
			func(*sql.Tx) error { return boom },
		)

		require.ErrorIs(t, err, boom)
		require.ErrorIs(t, stub.BodyErr, boom)
		assert.Empty(t, result.RevokedRefreshTokenJTIs,
			"a rolled-back transaction must return zero JTIs so nothing is audited")
	})
}
