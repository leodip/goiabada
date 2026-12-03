package revocation

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestReasonTwoFactorEnabled_IsStoredWireValue(t *testing.T) {
	assert.Equal(t, "two_factor_enabled", ReasonTwoFactorEnabled)
}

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
