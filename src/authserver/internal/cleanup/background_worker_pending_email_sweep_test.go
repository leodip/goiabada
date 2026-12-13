package cleanup

import (
	"context"
	"errors"
	"testing"
	"time"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/metrics"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
)

// Pending self-service email changes whose latest code is older than 24 hours, or that have no
// issued-at date, are swept by the claimed task (#947 decision 4). The cutoff is 24 hours before
// the run, the exact comparison every reader uses, so a live pending change is never cleared. The
// data tier holds what the update does with the cutoff.

// The sweep is handed a cutoff 24 hours in the past, after the brand asset sweep and before the
// settings row is read, since it needs nothing from settings.
func TestWorker_PerformTask_SweepsLapsedPendingEmailChangesTwentyFourHoursBack(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	worker := New(mockDB, metrics.NewRegistry())
	saoPaulo := time.FixedZone("BRT", -3*60*60)
	worker.now = func() time.Time { return time.Date(2026, 6, 15, 9, 30, 0, 0, saoPaulo) }

	var order []string
	var lapsedBefore time.Time
	mockDB.On("DeleteExpiredRefreshTokens", mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteOrphanedRefreshTokenFamilyRevocations", mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteExpiredRevokedAccessTokens", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteCodesWithoutRefreshTokens", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteDeadPreRegistrations", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteUnattachedBrandAssets", mock.Anything, mock.Anything, mock.Anything).
		Run(func(mock.Arguments) { order = append(order, "brand assets") }).Return(0, nil).Once()
	mockDB.On("ClearLapsedPendingEmailChanges", mock.Anything, mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) {
			order = append(order, "pending emails")
			lapsedBefore = args.Get(2).(time.Time)
		}).Return(nil).Once()
	mockDB.On("DeleteExpiredOrInvalidatedRememberedBrowsers", mock.Anything, mock.Anything, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("GetSettingsByID", mock.Anything, mock.Anything, int64(1)).
		Run(func(mock.Arguments) { order = append(order, "settings") }).Return(nil, nil).Once()

	worker.performTask(context.Background())

	mockDB.AssertExpectations(t)
	assert.Equal(t, []string{"brand assets", "pending emails", "settings"}, order)
	assert.Equal(t, time.UTC, lapsedBefore.Location())
	assert.Equal(t, time.Date(2026, 6, 14, 12, 30, 0, 0, time.UTC), lapsedBefore)
}

// A failing sweep is logged and every step after it still runs, and the run is counted failed.
func TestWorker_PerformTask_ContinuesAfterThePendingEmailSweepFails(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	worker := New(mockDB, metrics.NewRegistry())

	mockDB.On("DeleteExpiredRefreshTokens", mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteOrphanedRefreshTokenFamilyRevocations", mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteExpiredRevokedAccessTokens", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteCodesWithoutRefreshTokens", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteDeadPreRegistrations", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteUnattachedBrandAssets", mock.Anything, mock.Anything, mock.Anything).Return(0, nil).Once()
	mockDB.On("ClearLapsedPendingEmailChanges", mock.Anything, mock.Anything, mock.Anything).
		Return(errors.New("clear failed")).Once()
	mockDB.On("DeleteExpiredOrInvalidatedRememberedBrowsers", mock.Anything, mock.Anything, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("GetSettingsByID", mock.Anything, mock.Anything, int64(1)).Return(&record.Settings{
		UserSessionIdleTimeoutInSeconds: 3600,
		UserSessionMaxLifetimeInSeconds: 86400,
		AuditLogRetentionDays:           30,
	}, nil).Once()
	mockDB.On("DeleteIdleSessions", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteExpiredSessions", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteOldAuditLogs", mock.Anything, mock.Anything, mock.Anything, auditLogDeleteBatchSize).
		Return(0, nil).Once()

	ranEveryStep, stepFailed := worker.sweep(context.Background())

	mockDB.AssertExpectations(t)
	assert.True(t, ranEveryStep)
	assert.True(t, stepFailed)
}

// A shutdown during the brand asset sweep stops the run before this one, and a shutdown during
// this one stops it before the settings read.
func TestWorker_PerformTask_StopsAroundThePendingEmailSweepWhenCancelled(t *testing.T) {
	expectUpToPreRegistrations := func(mockDB *datamocks.Database) {
		mockDB.On("DeleteExpiredRefreshTokens", mock.Anything, mock.Anything).Return(nil).Once()
		mockDB.On("DeleteOrphanedRefreshTokenFamilyRevocations", mock.Anything, mock.Anything).Return(nil).Once()
		mockDB.On("DeleteExpiredRevokedAccessTokens", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
		mockDB.On("DeleteCodesWithoutRefreshTokens", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
		mockDB.On("DeleteDeadPreRegistrations", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	}

	t.Run("cancelled during the brand asset sweep", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		worker := New(mockDB, metrics.NewRegistry())
		ctx, cancel := context.WithCancel(context.Background())
		expectUpToPreRegistrations(mockDB)
		mockDB.On("DeleteUnattachedBrandAssets", mock.Anything, mock.Anything, mock.Anything).
			Run(func(mock.Arguments) { cancel() }).Return(0, nil).Once()

		worker.performTask(ctx)

		mockDB.AssertNotCalled(t, "ClearLapsedPendingEmailChanges", mock.Anything, mock.Anything, mock.Anything)
		mockDB.AssertExpectations(t)
	})

	t.Run("cancelled during this sweep", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		worker := New(mockDB, metrics.NewRegistry())
		ctx, cancel := context.WithCancel(context.Background())
		expectUpToPreRegistrations(mockDB)
		mockDB.On("DeleteUnattachedBrandAssets", mock.Anything, mock.Anything, mock.Anything).Return(0, nil).Once()
		mockDB.On("ClearLapsedPendingEmailChanges", mock.Anything, mock.Anything, mock.Anything).
			Run(func(mock.Arguments) { cancel() }).Return(nil).Once()

		worker.performTask(ctx)

		mockDB.AssertNotCalled(t, "GetSettingsByID", mock.Anything, mock.Anything, mock.Anything)
		mockDB.AssertExpectations(t)
	})
}
