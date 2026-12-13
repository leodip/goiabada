package cleanup

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/leodip/goiabada/core/metrics"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
)

// Expired and invalidated remembered-browser entries are swept by the claimed 12-hour task
// (#1169 decision 8): expiry, generation mismatch, disabled or deleted accounts, and removed or
// locked authenticators are cleaned deployment-wide once per interval rather than on every
// instance every five minutes. This step relies on each row's stored expires_at and user state
// without reading settings (and runs before the settings read); the combined settings save with
// #1168 must apply global disable and shortening transitions via ApplyPolicyTransitionTx in the
// settings transaction (#1169 decisions 1 and 4). The data tier holds what the SQL removes.

// The sweep is handed the run's current instant in UTC, after the pending email change sweep and
// before the settings row is read.
func TestWorker_PerformTask_SweepsExpiredOrInvalidatedRememberedBrowsersAtCurrentUTC(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	worker := New(mockDB, metrics.NewRegistry())
	saoPaulo := time.FixedZone("BRT", -3*60*60)
	worker.now = func() time.Time { return time.Date(2026, 6, 15, 9, 30, 0, 123_456_000, saoPaulo) }

	var order []string
	var gotNow time.Time
	mockDB.On("DeleteExpiredRefreshTokens", mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteOrphanedRefreshTokenFamilyRevocations", mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteExpiredRevokedAccessTokens", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteCodesWithoutRefreshTokens", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteDeadPreRegistrations", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteUnattachedBrandAssets", mock.Anything, mock.Anything, mock.Anything).Return(0, nil).Once()
	mockDB.On("ClearLapsedPendingEmailChanges", mock.Anything, mock.Anything, mock.Anything).
		Run(func(mock.Arguments) { order = append(order, "pending emails") }).Return(nil).Once()
	mockDB.On("DeleteExpiredOrInvalidatedRememberedBrowsers", mock.Anything, mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) {
			order = append(order, "remembered browsers")
			gotNow = args.Get(2).(time.Time)
		}).Return(int64(4), nil).Once()
	mockDB.On("GetSettingsByID", mock.Anything, mock.Anything, int64(1)).
		Run(func(mock.Arguments) { order = append(order, "settings") }).Return(nil, nil).Once()

	worker.performTask(context.Background())

	mockDB.AssertExpectations(t)
	assert.Equal(t, []string{"pending emails", "remembered browsers", "settings"}, order)
	assert.Equal(t, time.UTC, gotNow.Location())
	assert.Equal(t, time.Date(2026, 6, 15, 12, 30, 0, 123_456_000, time.UTC), gotNow)
}

// A failing sweep is logged and every step after it still runs, and the run is counted failed.
func TestWorker_PerformTask_ContinuesAfterTheRememberedBrowserSweepFails(t *testing.T) {
	capture := logtest.CaptureSlog(t)
	mockDB := datamocks.NewDatabase(t)
	reg := metrics.NewRegistry()
	worker := New(mockDB, reg)

	mockDB.On("DeleteExpiredRefreshTokens", mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteOrphanedRefreshTokenFamilyRevocations", mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteExpiredRevokedAccessTokens", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteCodesWithoutRefreshTokens", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteDeadPreRegistrations", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteUnattachedBrandAssets", mock.Anything, mock.Anything, mock.Anything).Return(0, nil).Once()
	mockDB.On("ClearLapsedPendingEmailChanges", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	sweepErr := errors.New("sweep failed")
	mockDB.On("DeleteExpiredOrInvalidatedRememberedBrowsers", mock.Anything, mock.Anything, mock.Anything).
		Return(int64(0), sweepErr).Once()
	mockDB.On("GetSettingsByID", mock.Anything, mock.Anything, int64(1)).Return(&record.Settings{
		UserSessionIdleTimeoutInSeconds: 3600,
		UserSessionMaxLifetimeInSeconds: 86400,
		AuditLogRetentionDays:           30,
	}, nil).Once()
	mockDB.On("DeleteIdleSessions", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteExpiredSessions", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteOldAuditLogs", mock.Anything, mock.Anything, mock.Anything, auditLogDeleteBatchSize).
		Return(0, nil).Once()

	worker.performTask(context.Background())

	mockDB.AssertExpectations(t)
	samples := cleanupSamples(t, reg)
	assert.Equal(t, "1", samples[`goiabada_cleanup_runs_total{outcome="failed"}`])
	assert.NotContains(t, samples, `goiabada_cleanup_runs_total{outcome="completed"}`)
	assert.Equal(t, "0", samples["goiabada_cleanup_last_success_timestamp_seconds"])
	assert.Len(t, completionRecords(capture), 1)

	var errorRecords []logtest.CapturedRecord
	for _, r := range capture.Records() {
		if r.Level == slog.LevelError {
			errorRecords = append(errorRecords, r)
		}
	}
	assert.Len(t, errorRecords, 1)
	if len(errorRecords) == 1 {
		loggedErr, ok := errorRecords[0].Attrs["error"].(error)
		assert.True(t, ok, "error log must carry the sweep error attribute")
		assert.ErrorIs(t, loggedErr, sweepErr)
	}
}

// A shutdown during the pending email sweep stops the run before this one, and a shutdown during
// this one stops it before the settings read.
func TestWorker_PerformTask_StopsAroundTheRememberedBrowserSweepWhenCancelled(t *testing.T) {
	expectUpToBrandAssets := func(mockDB *datamocks.Database) {
		mockDB.On("DeleteExpiredRefreshTokens", mock.Anything, mock.Anything).Return(nil).Once()
		mockDB.On("DeleteOrphanedRefreshTokenFamilyRevocations", mock.Anything, mock.Anything).Return(nil).Once()
		mockDB.On("DeleteExpiredRevokedAccessTokens", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
		mockDB.On("DeleteCodesWithoutRefreshTokens", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
		mockDB.On("DeleteDeadPreRegistrations", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
		mockDB.On("DeleteUnattachedBrandAssets", mock.Anything, mock.Anything, mock.Anything).Return(0, nil).Once()
	}

	t.Run("cancelled during the pending email sweep", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		reg := metrics.NewRegistry()
		worker := New(mockDB, reg)
		ctx, cancel := context.WithCancel(context.Background())
		expectUpToBrandAssets(mockDB)
		mockDB.On("ClearLapsedPendingEmailChanges", mock.Anything, mock.Anything, mock.Anything).
			Run(func(mock.Arguments) { cancel() }).Return(nil).Once()

		worker.performTask(ctx)

		mockDB.AssertNotCalled(t, "DeleteExpiredOrInvalidatedRememberedBrowsers", mock.Anything, mock.Anything, mock.Anything)
		mockDB.AssertExpectations(t)
		assert.Equal(t, "1", cleanupSamples(t, reg)[`goiabada_cleanup_runs_total{outcome="interrupted"}`])
	})

	t.Run("cancelled during this sweep", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		reg := metrics.NewRegistry()
		worker := New(mockDB, reg)
		ctx, cancel := context.WithCancel(context.Background())
		expectUpToBrandAssets(mockDB)
		mockDB.On("ClearLapsedPendingEmailChanges", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
		mockDB.On("DeleteExpiredOrInvalidatedRememberedBrowsers", mock.Anything, mock.Anything, mock.Anything).
			Run(func(mock.Arguments) { cancel() }).Return(int64(0), nil).Once()

		worker.performTask(ctx)

		mockDB.AssertNotCalled(t, "GetSettingsByID", mock.Anything, mock.Anything, mock.Anything)
		mockDB.AssertExpectations(t)
		assert.Equal(t, "1", cleanupSamples(t, reg)[`goiabada_cleanup_runs_total{outcome="interrupted"}`])
	})
}

// The remembered-browser sweep lives behind the 12-hour claim: winning the claim runs it once,
// while losing the claim or failing to claim runs it zero times even during a full poll.
func TestWorker_Poll_RememberedBrowserSweepOnlyRunsWhenClaimIsWon(t *testing.T) {
	t.Run("claim won runs the sweep once", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		worker := New(mockDB, metrics.NewRegistry())

		mockDB.On("DeleteExpiredBrowserSessions", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
		mockDB.On("DeleteExpiredParkedRequests", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
		mockDB.On("DeleteExpiredRateLimitCounters", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
		mockDB.On("DeleteExpiredDPoPProofs", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
		mockDB.On("TryClaimCleanupRun", mock.Anything, mock.Anything, mock.Anything, mock.Anything).
			Return(true, nil).Once()
		mockDB.On("DeleteExpiredOrInvalidatedRememberedBrowsers", mock.Anything, mock.Anything, mock.Anything).
			Return(int64(2), nil).Once()
		expectFullCleanup(mockDB)

		worker.poll(context.Background())

		mockDB.AssertExpectations(t)
		mockDB.AssertNumberOfCalls(t, "DeleteExpiredOrInvalidatedRememberedBrowsers", 1)
	})

	t.Run("claim lost does not run the sweep", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		worker := New(mockDB, metrics.NewRegistry())

		mockDB.On("DeleteExpiredBrowserSessions", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
		mockDB.On("DeleteExpiredParkedRequests", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
		mockDB.On("DeleteExpiredRateLimitCounters", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
		mockDB.On("DeleteExpiredDPoPProofs", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
		mockDB.On("TryClaimCleanupRun", mock.Anything, mock.Anything, mock.Anything, mock.Anything).
			Return(false, nil).Once()

		worker.poll(context.Background())

		mockDB.AssertExpectations(t)
		mockDB.AssertNumberOfCalls(t, "DeleteExpiredOrInvalidatedRememberedBrowsers", 0)
	})

	t.Run("claim error does not run the sweep", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		worker := New(mockDB, metrics.NewRegistry())

		mockDB.On("DeleteExpiredBrowserSessions", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
		mockDB.On("DeleteExpiredParkedRequests", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
		mockDB.On("DeleteExpiredRateLimitCounters", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
		mockDB.On("DeleteExpiredDPoPProofs", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
		mockDB.On("TryClaimCleanupRun", mock.Anything, mock.Anything, mock.Anything, mock.Anything).
			Return(false, errors.New("database is down")).Once()

		worker.poll(context.Background())

		mockDB.AssertExpectations(t)
		mockDB.AssertNumberOfCalls(t, "DeleteExpiredOrInvalidatedRememberedBrowsers", 0)
	})
}
