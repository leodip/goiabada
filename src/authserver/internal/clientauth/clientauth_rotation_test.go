package clientauth_test

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/clientauth"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestAuthenticateWithResult_AdminConsoleStagedSecretOverlap(t *testing.T) {
	currentSecret := strings.Repeat("a", 64)
	stagedSecret := strings.Repeat("b", 64)
	wrongSecret := strings.Repeat("c", 64)

	sealedCurrent, err := testDataCipher.Encrypt(currentSecret)
	require.NoError(t, err)
	sealedStaged, err := testDataCipher.Encrypt(stagedSecret)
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

	adminClientPromoted := func() *record.Client {
		return &record.Client{
			ID:                    1,
			ClientIdentifier:      builtin.AdminConsoleClientIdentifier,
			Enabled:               true,
			IsPublic:              false,
			ClientSecretEncrypted: sealedStaged,
		}
	}

	pendingRotation := func() *record.AdminConsoleSecretRotation {
		return &record.AdminConsoleSecretRotation{
			ID:                    10,
			ClientID:              1,
			StagedSecretEncrypted: sealedStaged,
			StartedAt:             time.Now().UTC(),
		}
	}

	t.Run("accepts current secret during pending rotation and records current usage bound to rotation ID without logging secrets", func(t *testing.T) {
		logs := logtest.CaptureSlog(t)
		db := datamocks.NewDatabase(t)
		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AdminConsoleClientIdentifier).
			Return(adminClient(), nil).Once()
		db.On("GetAdminConsoleSecretRotationByClientID", mock.Anything, (*sql.Tx)(nil), int64(1)).
			Return(pendingRotation(), nil).Once()
		db.On("RecordAdminConsoleSecretRotationUsage", mock.Anything, (*sql.Tx)(nil), int64(10), false, false, mock.AnythingOfType("time.Time")).
			Return(true, nil).Once()

		res, err := clientauth.NewAuthenticator(db, testDataCipher).
			AuthenticateWithResult(context.Background(), builtin.AdminConsoleClientIdentifier, currentSecret, clientauth.ClientSecretPost)
		require.NoError(t, err)
		assert.Equal(t, int64(1), res.Client.ID)
		assert.Equal(t, int64(10), res.RotationID)
		assert.True(t, res.RotationPending)
		assert.Equal(t, clientauth.SecretSlotCurrent, res.Slot)

		records := logs.Records()
		require.Len(t, records, 1)
		assert.Equal(t, slog.LevelInfo, records[0].Level)
		assert.Equal(t, "current", records[0].Attrs["secret_slot"])
		for _, v := range records[0].Attrs {
			s, _ := v.(string)
			assert.NotContains(t, s, currentSecret)
			assert.NotContains(t, s, stagedSecret)
		}
		db.AssertExpectations(t)
	})

	t.Run("accepts staged secret during pending rotation and records staged usage bound to rotation ID without logging secrets", func(t *testing.T) {
		logs := logtest.CaptureSlog(t)
		db := datamocks.NewDatabase(t)
		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AdminConsoleClientIdentifier).
			Return(adminClient(), nil).Once()
		db.On("GetAdminConsoleSecretRotationByClientID", mock.Anything, (*sql.Tx)(nil), int64(1)).
			Return(pendingRotation(), nil).Once()
		db.On("RecordAdminConsoleSecretRotationUsage", mock.Anything, (*sql.Tx)(nil), int64(10), true, false, mock.AnythingOfType("time.Time")).
			Return(true, nil).Once()

		res, err := clientauth.NewAuthenticator(db, testDataCipher).
			AuthenticateWithResult(context.Background(), builtin.AdminConsoleClientIdentifier, stagedSecret, clientauth.ClientSecretBasic)
		require.NoError(t, err)
		assert.True(t, res.RotationPending)
		assert.Equal(t, int64(10), res.RotationID)
		assert.Equal(t, clientauth.SecretSlotStaged, res.Slot)

		records := logs.Records()
		require.Len(t, records, 1)
		assert.Equal(t, "staged", records[0].Attrs["secret_slot"])
		db.AssertExpectations(t)
	})

	t.Run("rejects wrong secret during pending rotation without recording usage", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AdminConsoleClientIdentifier).
			Return(adminClient(), nil).Once()
		db.On("GetAdminConsoleSecretRotationByClientID", mock.Anything, (*sql.Tx)(nil), int64(1)).
			Return(pendingRotation(), nil).Once()

		_, err := clientauth.NewAuthenticator(db, testDataCipher).
			AuthenticateWithResult(context.Background(), builtin.AdminConsoleClientIdentifier, wrongSecret, clientauth.ClientSecretPost)
		var detail *oauth.ErrorDetail
		require.ErrorAs(t, err, &detail)
		assert.Equal(t, http.StatusUnauthorized, detail.HTTPStatus())
		assert.Equal(t, "invalid_client", detail.Code())
		db.AssertNotCalled(t, "RecordAdminConsoleSecretRotationUsage", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		db.AssertExpectations(t)
	})

	t.Run("fails closed when usage recording returns an error", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AdminConsoleClientIdentifier).
			Return(adminClient(), nil).Once()
		db.On("GetAdminConsoleSecretRotationByClientID", mock.Anything, (*sql.Tx)(nil), int64(1)).
			Return(pendingRotation(), nil).Once()
		db.On("RecordAdminConsoleSecretRotationUsage", mock.Anything, (*sql.Tx)(nil), int64(10), true, false, mock.AnythingOfType("time.Time")).
			Return(false, errors.New("database write failed")).Once()

		_, err := clientauth.NewAuthenticator(db, testDataCipher).
			AuthenticateWithResult(context.Background(), builtin.AdminConsoleClientIdentifier, stagedSecret, clientauth.ClientSecretPost)
		require.Error(t, err)
		var detail *oauth.ErrorDetail
		assert.NotErrorAs(t, err, &detail, "usage write fault must return a server error, not invalid_client")
		db.AssertExpectations(t)
	})

	t.Run("concurrent Cancel between match and usage write rejects staged secret", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AdminConsoleClientIdentifier).
			Return(adminClient(), nil).Once()
		db.On("GetAdminConsoleSecretRotationByClientID", mock.Anything, (*sql.Tx)(nil), int64(1)).
			Return(pendingRotation(), nil).Once()
		db.On("RecordAdminConsoleSecretRotationUsage", mock.Anything, (*sql.Tx)(nil), int64(10), true, false, mock.AnythingOfType("time.Time")).
			Return(false, nil).Once()
		// Cancel deleted rotation 10 while leaving current secret unchanged on the client row.
		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AdminConsoleClientIdentifier).
			Return(adminClient(), nil).Once()

		_, err := clientauth.NewAuthenticator(db, testDataCipher).
			AuthenticateWithResult(context.Background(), builtin.AdminConsoleClientIdentifier, stagedSecret, clientauth.ClientSecretPost)
		var detail *oauth.ErrorDetail
		require.ErrorAs(t, err, &detail)
		assert.Equal(t, "invalid_client", detail.Code())
		db.AssertExpectations(t)
	})

	t.Run("concurrent Complete between match and usage write accepts staged secret and rejects old secret", func(t *testing.T) {
		t.Run("staged secret succeeds as newly active secret", func(t *testing.T) {
			db := datamocks.NewDatabase(t)
			db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AdminConsoleClientIdentifier).
				Return(adminClient(), nil).Once()
			db.On("GetAdminConsoleSecretRotationByClientID", mock.Anything, (*sql.Tx)(nil), int64(1)).
				Return(pendingRotation(), nil).Once()
			db.On("RecordAdminConsoleSecretRotationUsage", mock.Anything, (*sql.Tx)(nil), int64(10), true, false, mock.AnythingOfType("time.Time")).
				Return(false, nil).Once()
			db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AdminConsoleClientIdentifier).
				Return(adminClientPromoted(), nil).Once()

			res, err := clientauth.NewAuthenticator(db, testDataCipher).
				AuthenticateWithResult(context.Background(), builtin.AdminConsoleClientIdentifier, stagedSecret, clientauth.ClientSecretPost)
			require.NoError(t, err)
			assert.False(t, res.RotationPending)
			assert.Equal(t, clientauth.SecretSlotNone, res.Slot)
			db.AssertExpectations(t)
		})

		t.Run("old secret is rejected once Complete commits", func(t *testing.T) {
			db := datamocks.NewDatabase(t)
			db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AdminConsoleClientIdentifier).
				Return(adminClient(), nil).Once()
			db.On("GetAdminConsoleSecretRotationByClientID", mock.Anything, (*sql.Tx)(nil), int64(1)).
				Return(pendingRotation(), nil).Once()
			db.On("RecordAdminConsoleSecretRotationUsage", mock.Anything, (*sql.Tx)(nil), int64(10), false, false, mock.AnythingOfType("time.Time")).
				Return(false, nil).Once()
			db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AdminConsoleClientIdentifier).
				Return(adminClientPromoted(), nil).Once()

			_, err := clientauth.NewAuthenticator(db, testDataCipher).
				AuthenticateWithResult(context.Background(), builtin.AdminConsoleClientIdentifier, currentSecret, clientauth.ClientSecretPost)
			var detail *oauth.ErrorDetail
			require.ErrorAs(t, err, &detail)
			assert.Equal(t, "invalid_client", detail.Code())
			db.AssertExpectations(t)
		})
	})

	t.Run("concurrent Complete between FindClient and rotation lookup accepts newly promoted secret", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AdminConsoleClientIdentifier).
			Return(adminClient(), nil).Once()
		db.On("GetAdminConsoleSecretRotationByClientID", mock.Anything, (*sql.Tx)(nil), int64(1)).
			Return(nil, nil).Once()
		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AdminConsoleClientIdentifier).
			Return(adminClientPromoted(), nil).Once()

		res, err := clientauth.NewAuthenticator(db, testDataCipher).
			AuthenticateWithResult(context.Background(), builtin.AdminConsoleClientIdentifier, stagedSecret, clientauth.ClientSecretPost)
		require.NoError(t, err)
		assert.False(t, res.RotationPending)
		db.AssertExpectations(t)
	})

	t.Run("corrupted staged ciphertext does not block valid current secret, and preserves decrypt fault on mismatch", func(t *testing.T) {
		badRotation := func() *record.AdminConsoleSecretRotation {
			return &record.AdminConsoleSecretRotation{
				ID:                    10,
				ClientID:              1,
				StagedSecretEncrypted: []byte("corrupted-ciphertext"),
				StartedAt:             time.Now().UTC(),
			}
		}

		t.Run("valid current secret still authenticates", func(t *testing.T) {
			db := datamocks.NewDatabase(t)
			db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AdminConsoleClientIdentifier).
				Return(adminClient(), nil).Once()
			db.On("GetAdminConsoleSecretRotationByClientID", mock.Anything, (*sql.Tx)(nil), int64(1)).
				Return(badRotation(), nil).Once()
			db.On("RecordAdminConsoleSecretRotationUsage", mock.Anything, (*sql.Tx)(nil), int64(10), false, false, mock.AnythingOfType("time.Time")).
				Return(true, nil).Once()

			res, err := clientauth.NewAuthenticator(db, testDataCipher).
				AuthenticateWithResult(context.Background(), builtin.AdminConsoleClientIdentifier, currentSecret, clientauth.ClientSecretPost)
			require.NoError(t, err)
			assert.Equal(t, clientauth.SecretSlotCurrent, res.Slot)
			db.AssertExpectations(t)
		})

		t.Run("non-matching secret returns decrypt error instead of invalid_client", func(t *testing.T) {
			db := datamocks.NewDatabase(t)
			db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AdminConsoleClientIdentifier).
				Return(adminClient(), nil).Once()
			db.On("GetAdminConsoleSecretRotationByClientID", mock.Anything, (*sql.Tx)(nil), int64(1)).
				Return(badRotation(), nil).Once()

			_, err := clientauth.NewAuthenticator(db, testDataCipher).
				AuthenticateWithResult(context.Background(), builtin.AdminConsoleClientIdentifier, wrongSecret, clientauth.ClientSecretPost)
			require.Error(t, err)
			var detail *oauth.ErrorDetail
			assert.NotErrorAs(t, err, &detail, "decrypt fault should be preserved instead of reporting invalid_client")
			db.AssertExpectations(t)
		})
	})

	t.Run("ordinary client never reads rotation state", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		ordinary := &record.Client{
			ID:                    2,
			ClientIdentifier:      "ordinary-client",
			Enabled:               true,
			IsPublic:              false,
			ClientSecretEncrypted: sealedCurrent,
		}
		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), "ordinary-client").
			Return(ordinary, nil).Once()

		res, err := clientauth.NewAuthenticator(db, testDataCipher).
			AuthenticateWithResult(context.Background(), "ordinary-client", currentSecret, clientauth.ClientSecretPost)
		require.NoError(t, err)
		assert.False(t, res.RotationPending)
		assert.Equal(t, clientauth.SecretSlotNone, res.Slot)
		db.AssertNotCalled(t, "GetAdminConsoleSecretRotationByClientID", mock.Anything, mock.Anything, mock.Anything)
		db.AssertExpectations(t)
	})

	t.Run("when no rotation is pending admin-console-client only accepts current secret", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AdminConsoleClientIdentifier).
			Return(adminClient(), nil).Twice()
		db.On("GetAdminConsoleSecretRotationByClientID", mock.Anything, (*sql.Tx)(nil), int64(1)).
			Return(nil, nil).Once()

		_, err := clientauth.NewAuthenticator(db, testDataCipher).
			AuthenticateWithResult(context.Background(), builtin.AdminConsoleClientIdentifier, stagedSecret, clientauth.ClientSecretPost)
		var detail *oauth.ErrorDetail
		require.ErrorAs(t, err, &detail)
		assert.Equal(t, "invalid_client", detail.Code())
		db.AssertNotCalled(t, "RecordAdminConsoleSecretRotationUsage", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})
}
