package clientsecretrotation_test

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/clientsecretrotation"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/encryption"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func testCipher(t *testing.T, fill byte) *encryption.DataCipher {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = fill + byte(i)
	}
	c, err := encryption.NewDataCipher(key)
	require.NoError(t, err)
	return c
}

func TestPrepare_StagesResumesAndRejectsConflicts(t *testing.T) {
	cipher := testCipher(t, 1)
	tx := new(sql.Tx)
	currentSecret := strings.Repeat("a", 64)
	stagedSecret := strings.Repeat("b", 64)
	otherSecret := strings.Repeat("c", 64)

	sealedCurrent, err := cipher.Encrypt(currentSecret)
	require.NoError(t, err)
	sealedStaged, err := cipher.Encrypt(stagedSecret)
	require.NoError(t, err)

	adminClient := func() *record.Client {
		return &record.Client{
			ID:                    1,
			ClientIdentifier:      builtin.AdminConsoleClientIdentifier,
			Enabled:               true,
			IsPublic:              false,
			ClientSecretEncrypted: sealedCurrent,
		}
	}

	t.Run("stages new secret and audits without leaking secret", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		aud := handlersmocks.NewAuditLogger(t)
		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AdminConsoleClientIdentifier).Return(adminClient(), nil).Once()
		datamocks.ExpectRunInTransaction(db, tx)
		db.On("GetClientByIDForUpdate", mock.Anything, tx, int64(1)).Return(adminClient(), nil).Once()
		db.On("GetAdminConsoleSecretRotationByClientIDForUpdate", mock.Anything, tx, int64(1)).Return(nil, nil).Once()
		var created *record.AdminConsoleSecretRotation
		db.On("CreateAdminConsoleSecretRotation", mock.Anything, tx, mock.AnythingOfType("*record.AdminConsoleSecretRotation")).
			Run(func(args mock.Arguments) { created = args.Get(2).(*record.AdminConsoleSecretRotation) }).
			Return(nil).Once()
		var auditDetails map[string]interface{}
		aud.On("Log", mock.Anything, audit.EventPreparedAdminConsoleClientSecretRotation, mock.Anything).
			Run(func(args mock.Arguments) { auditDetails = args.Get(2).(map[string]interface{}) }).Return().Once()

		out, err := clientsecretrotation.Prepare(context.Background(), db, aud, cipher, stagedSecret)
		require.NoError(t, err)
		assert.False(t, out.AlreadyPending)
		require.NotNil(t, created)
		opened, err := cipher.Decrypt(created.StagedSecretEncrypted)
		require.NoError(t, err)
		assert.Equal(t, stagedSecret, opened)
		assert.Equal(t, clientsecretrotation.ActorCommand, auditDetails["command"])
		assert.Equal(t, int64(1), auditDetails["client_id"])
		assert.Len(t, auditDetails, 2, "audit payload carries no secret fields")
		db.AssertExpectations(t)
		aud.AssertExpectations(t)
	})

	t.Run("retrying prepare with the same secret resumes without overwriting or re-auditing", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		aud := handlersmocks.NewAuditLogger(t)
		existing := &record.AdminConsoleSecretRotation{
			ID:                     7,
			ClientID:               1,
			StagedSecretEncrypted:  sealedStaged,
			StartedAt:              time.Date(2026, 12, 8, 21, 0, 0, 0, time.UTC),
			StagedLastUsedAt:       sql.NullTime{Time: time.Date(2026, 12, 8, 21, 5, 0, 0, time.UTC), Valid: true},
			StagedSignInVerifiedAt: sql.NullTime{Time: time.Date(2026, 12, 8, 21, 6, 0, 0, time.UTC), Valid: true},
		}
		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AdminConsoleClientIdentifier).Return(adminClient(), nil).Once()
		datamocks.ExpectRunInTransaction(db, tx)
		db.On("GetClientByIDForUpdate", mock.Anything, tx, int64(1)).Return(adminClient(), nil).Once()
		db.On("GetAdminConsoleSecretRotationByClientIDForUpdate", mock.Anything, tx, int64(1)).Return(existing, nil).Once()

		out, err := clientsecretrotation.Prepare(context.Background(), db, aud, cipher, stagedSecret)
		require.NoError(t, err)
		assert.True(t, out.AlreadyPending)
		assert.Equal(t, existing.StartedAt, out.Rotation.StartedAt)
		assert.True(t, out.Rotation.StagedSignInVerifiedAt.Valid)
		db.AssertNotCalled(t, "CreateAdminConsoleSecretRotation", mock.Anything, mock.Anything, mock.Anything)
		aud.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		db.AssertExpectations(t)
	})

	t.Run("rejects a second simultaneous rotation with a different secret", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		aud := handlersmocks.NewAuditLogger(t)
		existing := &record.AdminConsoleSecretRotation{
			ID:                    7,
			ClientID:              1,
			StagedSecretEncrypted: sealedStaged,
			StartedAt:             time.Date(2026, 12, 8, 21, 0, 0, 0, time.UTC),
		}
		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AdminConsoleClientIdentifier).Return(adminClient(), nil).Once()
		datamocks.ExpectRunInTransaction(db, tx)
		db.On("GetClientByIDForUpdate", mock.Anything, tx, int64(1)).Return(adminClient(), nil).Once()
		db.On("GetAdminConsoleSecretRotationByClientIDForUpdate", mock.Anything, tx, int64(1)).Return(existing, nil).Once()

		_, err := clientsecretrotation.Prepare(context.Background(), db, aud, cipher, otherSecret)
		var refusal *clientsecretrotation.RefusedError
		require.ErrorAs(t, err, &refusal)
		assert.Contains(t, refusal.Message, "already pending for a different replacement secret")
		assert.NotContains(t, refusal.Message, stagedSecret)
		assert.NotContains(t, refusal.Message, otherSecret)
		db.AssertNotCalled(t, "CreateAdminConsoleSecretRotation", mock.Anything, mock.Anything, mock.Anything)
		aud.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("rejects replacement secret matching current secret", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		aud := handlersmocks.NewAuditLogger(t)
		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AdminConsoleClientIdentifier).Return(adminClient(), nil).Once()
		datamocks.ExpectRunInTransaction(db, tx)
		db.On("GetClientByIDForUpdate", mock.Anything, tx, int64(1)).Return(adminClient(), nil).Once()
		db.On("GetAdminConsoleSecretRotationByClientIDForUpdate", mock.Anything, tx, int64(1)).Return(nil, nil).Once()

		_, err := clientsecretrotation.Prepare(context.Background(), db, aud, cipher, currentSecret)
		var refusal *clientsecretrotation.RefusedError
		require.ErrorAs(t, err, &refusal)
		assert.Contains(t, refusal.Message, "matches admin-console-client's current secret")
		assert.NotContains(t, refusal.Message, currentSecret)
	})

	t.Run("rejects invalid secret without echoing it", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		aud := handlersmocks.NewAuditLogger(t)
		bad := "too-short-secret-value"
		_, err := clientsecretrotation.Prepare(context.Background(), db, aud, cipher, bad)
		var refusal *clientsecretrotation.RefusedError
		require.ErrorAs(t, err, &refusal)
		assert.NotContains(t, refusal.Message, bad)
	})
}

func TestComplete_EnforcesFreshSignInAndNoSubsequentOldSecretUse(t *testing.T) {
	cipher := testCipher(t, 1)
	tx := new(sql.Tx)
	currentSecret := strings.Repeat("a", 64)
	stagedSecret := strings.Repeat("b", 64)
	sealedCurrent, err := cipher.Encrypt(currentSecret)
	require.NoError(t, err)
	sealedStaged, err := cipher.Encrypt(stagedSecret)
	require.NoError(t, err)

	adminClient := func() *record.Client {
		return &record.Client{
			ID:                    1,
			ClientIdentifier:      builtin.AdminConsoleClientIdentifier,
			Enabled:               true,
			IsPublic:              false,
			ClientSecretEncrypted: sealedCurrent,
		}
	}

	t.Run("refuses when no rotation is pending", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		aud := handlersmocks.NewAuditLogger(t)
		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AdminConsoleClientIdentifier).Return(adminClient(), nil).Once()
		datamocks.ExpectRunInTransaction(db, tx)
		db.On("GetClientByIDForUpdate", mock.Anything, tx, int64(1)).Return(adminClient(), nil).Once()
		db.On("GetAdminConsoleSecretRotationByClientIDForUpdate", mock.Anything, tx, int64(1)).Return(nil, nil).Once()

		_, err := clientsecretrotation.Complete(context.Background(), db, aud, cipher)
		var refusal *clientsecretrotation.RefusedError
		require.ErrorAs(t, err, &refusal)
		assert.Contains(t, refusal.Message, "no admin console client secret rotation is pending")
	})

	t.Run("refuses when staged secret was only used for non-sign-in tokens", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		aud := handlersmocks.NewAuditLogger(t)
		rot := &record.AdminConsoleSecretRotation{
			ID:                    10,
			ClientID:              1,
			StagedSecretEncrypted: sealedStaged,
			StartedAt:             time.Now().UTC(),
			StagedLastUsedAt:      sql.NullTime{Time: time.Now().UTC(), Valid: true},
		}
		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AdminConsoleClientIdentifier).Return(adminClient(), nil).Once()
		datamocks.ExpectRunInTransaction(db, tx)
		db.On("GetClientByIDForUpdate", mock.Anything, tx, int64(1)).Return(adminClient(), nil).Once()
		db.On("GetAdminConsoleSecretRotationByClientIDForUpdate", mock.Anything, tx, int64(1)).Return(rot, nil).Once()

		_, err := clientsecretrotation.Complete(context.Background(), db, aud, cipher)
		var refusal *clientsecretrotation.RefusedError
		require.ErrorAs(t, err, &refusal)
		assert.Contains(t, refusal.Message, "no fresh admin sign-in has succeeded with the staged secret")
		db.AssertNotCalled(t, "UpdateClient", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("refuses when old secret was used after the last fresh admin sign-in", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		aud := handlersmocks.NewAuditLogger(t)
		now := time.Now().UTC()
		rot := &record.AdminConsoleSecretRotation{
			ID:                           10,
			ClientID:                     1,
			StagedSecretEncrypted:        sealedStaged,
			StartedAt:                    now.Add(-time.Minute),
			StagedSignInVerifiedAt:       sql.NullTime{Time: now.Add(-10 * time.Second), Valid: true},
			CurrentLastUsedAt:            sql.NullTime{Time: now, Valid: true},
			CurrentUsedSinceStagedSignIn: true,
		}
		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AdminConsoleClientIdentifier).Return(adminClient(), nil).Once()
		datamocks.ExpectRunInTransaction(db, tx)
		db.On("GetClientByIDForUpdate", mock.Anything, tx, int64(1)).Return(adminClient(), nil).Once()
		db.On("GetAdminConsoleSecretRotationByClientIDForUpdate", mock.Anything, tx, int64(1)).Return(rot, nil).Once()

		_, err := clientsecretrotation.Complete(context.Background(), db, aud, cipher)
		var refusal *clientsecretrotation.RefusedError
		require.ErrorAs(t, err, &refusal)
		assert.Contains(t, refusal.Message, "authenticated with the current (old) secret")
		db.AssertNotCalled(t, "UpdateClient", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("succeeds once fresh sign-in is verified and no old secret use followed", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		aud := handlersmocks.NewAuditLogger(t)
		now := time.Now().UTC()
		rot := &record.AdminConsoleSecretRotation{
			ID:                           10,
			ClientID:                     1,
			StagedSecretEncrypted:        sealedStaged,
			StartedAt:                    now.Add(-time.Minute),
			StagedLastUsedAt:             sql.NullTime{Time: now, Valid: true},
			StagedSignInVerifiedAt:       sql.NullTime{Time: now, Valid: true},
			CurrentLastUsedAt:            sql.NullTime{Time: now.Add(-30 * time.Second), Valid: true},
			CurrentUsedSinceStagedSignIn: false,
		}
		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AdminConsoleClientIdentifier).Return(adminClient(), nil).Once()
		datamocks.ExpectRunInTransaction(db, tx)
		db.On("GetClientByIDForUpdate", mock.Anything, tx, int64(1)).Return(adminClient(), nil).Once()
		db.On("GetAdminConsoleSecretRotationByClientIDForUpdate", mock.Anything, tx, int64(1)).Return(rot, nil).Once()
		var updated *record.Client
		db.On("UpdateClient", mock.Anything, tx, mock.AnythingOfType("*record.Client")).
			Run(func(args mock.Arguments) { updated = args.Get(2).(*record.Client) }).Return(nil).Once()
		db.On("DeleteAdminConsoleSecretRotationByClientID", mock.Anything, tx, int64(1)).Return(nil).Once()
		aud.On("Log", mock.Anything, audit.EventCompletedAdminConsoleClientSecretRotation, map[string]interface{}{
			"command":   clientsecretrotation.ActorCommand,
			"client_id": int64(1),
		}).Return().Once()

		out, err := clientsecretrotation.Complete(context.Background(), db, aud, cipher)
		require.NoError(t, err)
		assert.Equal(t, int64(1), out.ClientID)
		require.NotNil(t, updated)
		opened, err := cipher.Decrypt(updated.ClientSecretEncrypted)
		require.NoError(t, err)
		assert.Equal(t, stagedSecret, opened)
		db.AssertExpectations(t)
		aud.AssertExpectations(t)
	})
}

func TestCancel_ProtectsSwitchedInstances(t *testing.T) {
	tx := new(sql.Tx)
	adminClient := func() *record.Client {
		return &record.Client{ID: 1, ClientIdentifier: builtin.AdminConsoleClientIdentifier, Enabled: true}
	}

	t.Run("cancels immediately when no instance has used the staged secret", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		aud := handlersmocks.NewAuditLogger(t)
		rot := &record.AdminConsoleSecretRotation{ID: 10, ClientID: 1, StartedAt: time.Now().UTC()}
		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AdminConsoleClientIdentifier).Return(adminClient(), nil).Once()
		datamocks.ExpectRunInTransaction(db, tx)
		db.On("GetClientByIDForUpdate", mock.Anything, tx, int64(1)).Return(adminClient(), nil).Once()
		db.On("GetAdminConsoleSecretRotationByClientIDForUpdate", mock.Anything, tx, int64(1)).Return(rot, nil).Once()
		db.On("DeleteAdminConsoleSecretRotationByClientID", mock.Anything, tx, int64(1)).Return(nil).Once()
		aud.On("Log", mock.Anything, audit.EventCancelledAdminConsoleClientSecretRotation, map[string]interface{}{
			"command":   clientsecretrotation.ActorCommand,
			"client_id": int64(1),
		}).Return().Once()

		_, err := clientsecretrotation.Cancel(context.Background(), db, aud)
		require.NoError(t, err)
		db.AssertExpectations(t)
		aud.AssertExpectations(t)
	})

	t.Run("refuses cancel after staged secret was used until fresh sign-in with old secret succeeds", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		aud := handlersmocks.NewAuditLogger(t)
		rot := &record.AdminConsoleSecretRotation{
			ID:                           10,
			ClientID:                     1,
			StartedAt:                    time.Now().UTC(),
			StagedLastUsedAt:             sql.NullTime{Time: time.Now().UTC(), Valid: true},
			StagedUsedSinceCurrentSignIn: true,
		}
		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AdminConsoleClientIdentifier).Return(adminClient(), nil).Once()
		datamocks.ExpectRunInTransaction(db, tx)
		db.On("GetClientByIDForUpdate", mock.Anything, tx, int64(1)).Return(adminClient(), nil).Once()
		db.On("GetAdminConsoleSecretRotationByClientIDForUpdate", mock.Anything, tx, int64(1)).Return(rot, nil).Once()

		_, err := clientsecretrotation.Cancel(context.Background(), db, aud)
		var refusal *clientsecretrotation.RefusedError
		require.ErrorAs(t, err, &refusal)
		assert.Contains(t, refusal.Message, "move every switched admin console instance back to the old secret")
		db.AssertNotCalled(t, "DeleteAdminConsoleSecretRotationByClientID", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("refuses cancel if staged secret was used again after fresh old-secret sign-in", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		aud := handlersmocks.NewAuditLogger(t)
		now := time.Now().UTC()
		rot := &record.AdminConsoleSecretRotation{
			ID:                           10,
			ClientID:                     1,
			StartedAt:                    now.Add(-time.Minute),
			StagedLastUsedAt:             sql.NullTime{Time: now, Valid: true},
			CurrentSignInVerifiedAt:      sql.NullTime{Time: now.Add(-5 * time.Second), Valid: true},
			StagedUsedSinceCurrentSignIn: true,
		}
		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AdminConsoleClientIdentifier).Return(adminClient(), nil).Once()
		datamocks.ExpectRunInTransaction(db, tx)
		db.On("GetClientByIDForUpdate", mock.Anything, tx, int64(1)).Return(adminClient(), nil).Once()
		db.On("GetAdminConsoleSecretRotationByClientIDForUpdate", mock.Anything, tx, int64(1)).Return(rot, nil).Once()

		_, err := clientsecretrotation.Cancel(context.Background(), db, aud)
		var refusal *clientsecretrotation.RefusedError
		require.ErrorAs(t, err, &refusal)
		assert.Contains(t, refusal.Message, "authenticated with the staged secret")
		db.AssertNotCalled(t, "DeleteAdminConsoleSecretRotationByClientID", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("cancels after instances move back and fresh old-secret sign-in succeeds", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		aud := handlersmocks.NewAuditLogger(t)
		now := time.Now().UTC()
		rot := &record.AdminConsoleSecretRotation{
			ID:                           10,
			ClientID:                     1,
			StartedAt:                    now.Add(-time.Minute),
			StagedLastUsedAt:             sql.NullTime{Time: now.Add(-20 * time.Second), Valid: true},
			CurrentSignInVerifiedAt:      sql.NullTime{Time: now, Valid: true},
			StagedUsedSinceCurrentSignIn: false,
		}
		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AdminConsoleClientIdentifier).Return(adminClient(), nil).Once()
		datamocks.ExpectRunInTransaction(db, tx)
		db.On("GetClientByIDForUpdate", mock.Anything, tx, int64(1)).Return(adminClient(), nil).Once()
		db.On("GetAdminConsoleSecretRotationByClientIDForUpdate", mock.Anything, tx, int64(1)).Return(rot, nil).Once()
		db.On("DeleteAdminConsoleSecretRotationByClientID", mock.Anything, tx, int64(1)).Return(nil).Once()
		aud.On("Log", mock.Anything, audit.EventCancelledAdminConsoleClientSecretRotation, map[string]interface{}{
			"command":   clientsecretrotation.ActorCommand,
			"client_id": int64(1),
		}).Return().Once()

		_, err := clientsecretrotation.Cancel(context.Background(), db, aud)
		require.NoError(t, err)
		db.AssertExpectations(t)
		aud.AssertExpectations(t)
	})
}
