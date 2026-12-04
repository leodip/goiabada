package cleanup

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/leodip/goiabada/core/metrics"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
)

func TestWorker_AuditLogRetention_Enabled(t *testing.T) {
	// Setup
	mockDB := datamocks.NewDatabase(t)

	// Worker reads retention from settings (30 days)
	worker := New(mockDB, metrics.NewRegistry())

	// Mock GetSettingsByID with retention enabled
	settings := &record.Settings{
		UserSessionIdleTimeoutInSeconds: 3600,
		UserSessionMaxLifetimeInSeconds: 86400,
		AuditLogRetentionDays:           30,
	}
	mockDB.On("GetSettingsByID", mock.Anything, mock.Anything, int64(1)).Return(settings, nil).Maybe()

	// Mock other worker cleanup operations (they should still run)
	mockDB.On("DeleteExpiredRefreshTokens", mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteOrphanedRefreshTokenFamilyRevocations", mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteExpiredRevokedAccessTokens", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteCodesWithoutRefreshTokens", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteDeadPreRegistrations", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteUnattachedBrandAssets", mock.Anything, mock.Anything, mock.Anything).Return(0, nil).Maybe()
	mockDB.On("ClearLapsedPendingEmailChanges", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteIdleSessions", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteExpiredSessions", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()

	// Expect DeleteOldAuditLogs to be called with correct cutoff
	expectedCutoff := time.Now().UTC().Add(-30 * 24 * time.Hour)
	mockDB.On("DeleteOldAuditLogs", mock.Anything, mock.Anything, mock.MatchedBy(func(cutoff time.Time) bool {
		// Allow 5 second tolerance for test execution time
		return cutoff.Sub(expectedCutoff) < 5*time.Second && cutoff.Sub(expectedCutoff) > -5*time.Second
	}), 1000).Return(100, nil).Once()

	// Execute worker task
	worker.performTask(context.Background())

	// Verify DeleteOldAuditLogs was called
	mockDB.AssertExpectations(t)
}

func TestWorker_AuditLogRetention_Disabled(t *testing.T) {
	// Setup
	mockDB := datamocks.NewDatabase(t)

	// Worker reads retention from settings (0 = infinite retention = disabled)
	worker := New(mockDB, metrics.NewRegistry())

	// Mock GetSettingsByID with retention disabled
	settings := &record.Settings{
		UserSessionIdleTimeoutInSeconds: 3600,
		UserSessionMaxLifetimeInSeconds: 86400,
		AuditLogRetentionDays:           0,
	}
	mockDB.On("GetSettingsByID", mock.Anything, mock.Anything, int64(1)).Return(settings, nil).Maybe()

	// Mock other worker cleanup operations
	mockDB.On("DeleteExpiredRefreshTokens", mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteOrphanedRefreshTokenFamilyRevocations", mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteExpiredRevokedAccessTokens", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteCodesWithoutRefreshTokens", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteDeadPreRegistrations", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteUnattachedBrandAssets", mock.Anything, mock.Anything, mock.Anything).Return(0, nil).Maybe()
	mockDB.On("ClearLapsedPendingEmailChanges", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteIdleSessions", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteExpiredSessions", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()

	// DeleteOldAuditLogs should NOT be called when retention is 0

	// Execute worker task
	worker.performTask(context.Background())

	// Verify DeleteOldAuditLogs was not called
	mockDB.AssertNotCalled(t, "DeleteOldAuditLogs", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
}

func TestWorker_AuditLogRetention_BatchDeletion(t *testing.T) {
	// Setup
	mockDB := datamocks.NewDatabase(t)

	// Worker reads retention from settings (90 days)
	worker := New(mockDB, metrics.NewRegistry())

	// Mock GetSettingsByID with retention enabled
	settings := &record.Settings{
		UserSessionIdleTimeoutInSeconds: 3600,
		UserSessionMaxLifetimeInSeconds: 86400,
		AuditLogRetentionDays:           90,
	}
	mockDB.On("GetSettingsByID", mock.Anything, mock.Anything, int64(1)).Return(settings, nil).Maybe()

	// Mock other worker cleanup operations
	mockDB.On("DeleteExpiredRefreshTokens", mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteOrphanedRefreshTokenFamilyRevocations", mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteExpiredRevokedAccessTokens", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteCodesWithoutRefreshTokens", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteDeadPreRegistrations", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteUnattachedBrandAssets", mock.Anything, mock.Anything, mock.Anything).Return(0, nil).Maybe()
	mockDB.On("ClearLapsedPendingEmailChanges", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteIdleSessions", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteExpiredSessions", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()

	// Simulate batched deletion: first batch deletes 1000, second batch deletes 500 (done)
	mockDB.On("DeleteOldAuditLogs", mock.Anything, mock.Anything, mock.Anything, 1000).Return(1000, nil).Once()
	mockDB.On("DeleteOldAuditLogs", mock.Anything, mock.Anything, mock.Anything, 1000).Return(500, nil).Once()

	// Execute worker task
	worker.performTask(context.Background())

	// Verify DeleteOldAuditLogs was called twice (batched)
	mockDB.AssertNumberOfCalls(t, "DeleteOldAuditLogs", 2)
}

func TestWorker_AuditLogRetention_MaxBatches(t *testing.T) {
	// Setup
	mockDB := datamocks.NewDatabase(t)

	// Worker reads retention from settings (60 days)
	worker := New(mockDB, metrics.NewRegistry())

	// Mock GetSettingsByID with retention enabled
	settings := &record.Settings{
		UserSessionIdleTimeoutInSeconds: 3600,
		UserSessionMaxLifetimeInSeconds: 86400,
		AuditLogRetentionDays:           60,
	}
	mockDB.On("GetSettingsByID", mock.Anything, mock.Anything, int64(1)).Return(settings, nil).Maybe()

	// Mock other worker cleanup operations
	mockDB.On("DeleteExpiredRefreshTokens", mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteOrphanedRefreshTokenFamilyRevocations", mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteExpiredRevokedAccessTokens", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteCodesWithoutRefreshTokens", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteDeadPreRegistrations", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteUnattachedBrandAssets", mock.Anything, mock.Anything, mock.Anything).Return(0, nil).Maybe()
	mockDB.On("ClearLapsedPendingEmailChanges", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteIdleSessions", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteExpiredSessions", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()

	// Simulate scenario where each batch deletes 1000 rows (would continue forever)
	// But we have max 100 batches, so it should stop at 100
	mockDB.On("DeleteOldAuditLogs", mock.Anything, mock.Anything, mock.Anything, 1000).Return(1000, nil).Times(100)

	// Execute worker task
	worker.performTask(context.Background())

	// Verify DeleteOldAuditLogs was called exactly 100 times (max batches limit)
	mockDB.AssertNumberOfCalls(t, "DeleteOldAuditLogs", 100)
}

func TestWorker_AuditLogRetention_Error(t *testing.T) {
	// Setup
	mockDB := datamocks.NewDatabase(t)

	// Worker reads retention from settings (45 days)
	worker := New(mockDB, metrics.NewRegistry())

	// Mock GetSettingsByID with retention enabled
	settings := &record.Settings{
		UserSessionIdleTimeoutInSeconds: 3600,
		UserSessionMaxLifetimeInSeconds: 86400,
		AuditLogRetentionDays:           45,
	}
	mockDB.On("GetSettingsByID", mock.Anything, mock.Anything, int64(1)).Return(settings, nil).Maybe()

	// Mock other worker cleanup operations
	mockDB.On("DeleteExpiredRefreshTokens", mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteOrphanedRefreshTokenFamilyRevocations", mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteExpiredRevokedAccessTokens", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteCodesWithoutRefreshTokens", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteDeadPreRegistrations", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteUnattachedBrandAssets", mock.Anything, mock.Anything, mock.Anything).Return(0, nil).Maybe()
	mockDB.On("ClearLapsedPendingEmailChanges", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteIdleSessions", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteExpiredSessions", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()

	// Simulate error on first batch
	mockDB.On("DeleteOldAuditLogs", mock.Anything, mock.Anything, mock.Anything, 1000).Return(0, assert.AnError).Once()

	// Execute worker task (should not panic despite error)
	assert.NotPanics(t, func() {
		worker.performTask(context.Background())
	})

	// Verify DeleteOldAuditLogs was called once (stopped after error)
	mockDB.AssertNumberOfCalls(t, "DeleteOldAuditLogs", 1)
}

func TestWorker_AuditLogRetention_NoDeletion(t *testing.T) {
	// Setup
	mockDB := datamocks.NewDatabase(t)

	// Worker reads retention from settings (180 days)
	worker := New(mockDB, metrics.NewRegistry())

	// Mock GetSettingsByID with retention enabled
	settings := &record.Settings{
		UserSessionIdleTimeoutInSeconds: 3600,
		UserSessionMaxLifetimeInSeconds: 86400,
		AuditLogRetentionDays:           180,
	}
	mockDB.On("GetSettingsByID", mock.Anything, mock.Anything, int64(1)).Return(settings, nil).Maybe()

	// Mock other worker cleanup operations
	mockDB.On("DeleteExpiredRefreshTokens", mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteOrphanedRefreshTokenFamilyRevocations", mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteExpiredRevokedAccessTokens", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteCodesWithoutRefreshTokens", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteDeadPreRegistrations", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteUnattachedBrandAssets", mock.Anything, mock.Anything, mock.Anything).Return(0, nil).Maybe()
	mockDB.On("ClearLapsedPendingEmailChanges", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteIdleSessions", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteExpiredSessions", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()

	// Simulate scenario where no logs are old enough (0 deleted)
	mockDB.On("DeleteOldAuditLogs", mock.Anything, mock.Anything, mock.Anything, 1000).Return(0, nil).Once()

	// Execute worker task
	worker.performTask(context.Background())

	// Verify DeleteOldAuditLogs was called once (and stopped because nothing to delete)
	mockDB.AssertNumberOfCalls(t, "DeleteOldAuditLogs", 1)
}

func TestNew(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)

	t.Run("Create worker", func(t *testing.T) {
		worker := New(mockDB, metrics.NewRegistry())
		assert.NotNil(t, worker)
		assert.Equal(t, mockDB, worker.database)
		// cancel and done are created by Start, so a fresh worker has neither.
		assert.Nil(t, worker.cancel)
		assert.Nil(t, worker.done)
	})
}

// Stop cancels the worker's context and waits for run to finish, bounded by a
// timeout. On a worker that was never started there is nothing to cancel, so it
// returns immediately instead of blocking or panicking on a nil cancel func.
func TestWorker_StopBeforeStartIsANoOp(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	worker := New(mockDB, metrics.NewRegistry())

	// A Stop that waited would take the full minute, so the 20s limit fails it, and a correct
	// Stop only after a 20s stall.
	done := make(chan bool, 1)
	go func() {
		done <- worker.Stop(time.Minute)
	}()

	select {
	case stopped := <-done:
		assert.True(t, stopped, "a worker that never started has nothing left running")
	case <-time.After(20 * time.Second):
		t.Fatal("Stop must return immediately when the worker was never started")
	}
}

// Stop must be safe to call more than once. The previous implementation closed a
// channel directly, so a second call panicked with "close of closed channel".
func TestWorker_StopIsIdempotent(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	worker := New(mockDB, metrics.NewRegistry())

	worker.cancel = func() {}
	worker.done = make(chan struct{})
	close(worker.done)

	assert.NotPanics(t, func() {
		worker.Stop(time.Second)
		worker.Stop(time.Second)
	})
}

// Stop returns once run has finished, which run signals by closing done.
func TestWorker_StopWaitsForTheRunLoop(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	worker := New(mockDB, metrics.NewRegistry())

	ctx, cancel := context.WithCancel(context.Background())
	worker.cancel = cancel
	worker.done = make(chan struct{})

	// Stand in for run: returns only once the context is cancelled.
	go func() {
		defer close(worker.done)
		<-ctx.Done()
	}()

	finished := make(chan struct{})
	go func() {
		assert.True(t, worker.Stop(time.Minute), "a run loop that finished is reported stopped")
		close(finished)
	}()

	select {
	case <-finished:
	case <-time.After(20 * time.Second):
		t.Fatal("Stop did not return after the run loop finished")
	}
}

// The wait is bounded: a run loop that never finishes must not hold shutdown open
// indefinitely. Cancelling reaches the statement since #386, so the ordinary case ends at the
// cancellation rather than at the timeout; this is the case where it does not.
func TestWorker_StopGivesUpAfterTheTimeout(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	worker := New(mockDB, metrics.NewRegistry())

	worker.cancel = func() {}
	worker.done = make(chan struct{}) // never closed

	start := time.Now()
	stopped := worker.Stop(200 * time.Millisecond)
	elapsed := time.Since(start)

	assert.False(t, stopped, "a run loop still running after the timeout is reported, so the database stays open")
	assert.GreaterOrEqual(t, elapsed, 200*time.Millisecond, "Stop must wait for the timeout")
	// 25 times the timeout, so only a stall of 4.8s or more could fail a Stop that kept to it.
	assert.Less(t, elapsed, 5*time.Second, "Stop must not wait past the timeout")
}

// waitOrDone is what makes the startup delay interruptible; the previous
// implementation used a plain time.Sleep that a shutdown could not cut short.
func TestWaitOrDone(t *testing.T) {
	t.Run("returns true when the wait completes", func(t *testing.T) {
		assert.True(t, waitOrDone(context.Background(), time.Millisecond))
	})

	t.Run("returns false as soon as the context is cancelled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		const duration = 30 * time.Second
		start := time.Now()
		completed := waitOrDone(ctx, duration)

		assert.False(t, completed)
		assert.Less(t, time.Since(start), duration, "an already-cancelled context must not wait out the duration")
	})
}

func TestJitter(t *testing.T) {
	t.Run("stays within the bound", func(t *testing.T) {
		for i := 0; i < 100; i++ {
			d := jitter(time.Second)
			assert.GreaterOrEqual(t, d, time.Duration(0))
			assert.Less(t, d, time.Second)
		}
	})

	t.Run("zero and negative bounds yield no delay", func(t *testing.T) {
		assert.Equal(t, time.Duration(0), jitter(0))
		assert.Equal(t, time.Duration(0), jitter(-time.Second))
	})
}

// =============================================================================
// runIfClaimed
//
// Every instance polls, but the cleanup must run on at most one of them per
// interval. That is decided by the conditional update on settings.last_cleanup_at
// behind TryClaimCleanupRun, so these tests pin that the work is gated on the
// claim rather than on a local timer.
// =============================================================================

// expectFullCleanup allows every call performTask makes, so a test can assert on
// whether the task ran at all rather than on its internals.
func expectFullCleanup(mockDB *datamocks.Database) {
	mockDB.On("DeleteExpiredRefreshTokens", mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteOrphanedRefreshTokenFamilyRevocations", mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteExpiredRevokedAccessTokens", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteCodesWithoutRefreshTokens", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteDeadPreRegistrations", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteUnattachedBrandAssets", mock.Anything, mock.Anything, mock.Anything).Return(0, nil).Maybe()
	mockDB.On("ClearLapsedPendingEmailChanges", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("GetSettingsByID", mock.Anything, mock.Anything, int64(1)).Return(&record.Settings{
		UserSessionIdleTimeoutInSeconds: 3600,
		UserSessionMaxLifetimeInSeconds: 86400,
	}, nil).Maybe()
	mockDB.On("DeleteIdleSessions", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	mockDB.On("DeleteExpiredSessions", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
}

func TestWorker_RunIfClaimed_RunsWhenTheClaimIsWon(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	worker := New(mockDB, metrics.NewRegistry())

	mockDB.On("TryClaimCleanupRun", mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		Return(true, nil).Once()
	// The task ran if it reached its first step.
	mockDB.On("DeleteExpiredRefreshTokens", mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteOrphanedRefreshTokenFamilyRevocations", mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteExpiredRevokedAccessTokens", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	expectFullCleanup(mockDB)

	worker.runIfClaimed(context.Background())

	mockDB.AssertExpectations(t)
	mockDB.AssertNumberOfCalls(t, "DeleteExpiredRefreshTokens", 1)
}

// Losing the claim means another instance is handling this interval, or it is not
// due yet. Either way nothing else may happen: NewDatabase(t) fails on any
// unexpected call, so the lack of further expectations is the assertion.
func TestWorker_RunIfClaimed_DoesNothingWhenTheClaimIsLost(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	worker := New(mockDB, metrics.NewRegistry())

	mockDB.On("TryClaimCleanupRun", mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		Return(false, nil).Once()

	worker.runIfClaimed(context.Background())

	mockDB.AssertExpectations(t)
	mockDB.AssertNumberOfCalls(t, "DeleteExpiredRefreshTokens", 0)
}

// A failure to claim must not fall through into running the cleanup: that would
// defeat the single-flight guarantee exactly when the database is unhappy.
func TestWorker_RunIfClaimed_DoesNothingWhenTheClaimErrors(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	worker := New(mockDB, metrics.NewRegistry())

	mockDB.On("TryClaimCleanupRun", mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		Return(false, errors.New("database is down")).Once()

	worker.runIfClaimed(context.Background())

	mockDB.AssertExpectations(t)
	mockDB.AssertNumberOfCalls(t, "DeleteExpiredRefreshTokens", 0)
}

// The claim cutoff is "now minus the interval", which is what makes the schedule
// wall-clock based rather than tied to this process's uptime.
func TestWorker_RunIfClaimed_PassesTheIntervalCutoff(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	worker := New(mockDB, metrics.NewRegistry())

	var gotNow, gotClaimableBefore time.Time
	mockDB.On("TryClaimCleanupRun", mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) {
			gotNow = args.Get(2).(time.Time)
			gotClaimableBefore = args.Get(3).(time.Time)
		}).Return(false, nil).Once()

	before := time.Now().UTC()
	worker.runIfClaimed(context.Background())
	after := time.Now().UTC()

	assert.False(t, gotNow.Before(before))
	assert.False(t, gotNow.After(after))
	assert.Equal(t, gotNow.Add(-cleanupInterval), gotClaimableBefore,
		"the cutoff must be exactly one interval before now")
}

// =============================================================================
// performTask guards
// =============================================================================

// GetSettingsByID returns (nil, nil) when the row is absent. The steps after it
// all read a value from settings, so there is nothing to salvage, but it must not
// be dereferenced. The steps before it read nothing from settings, the pending
// registration sweep among them, and still run.
func TestWorker_PerformTask_MissingSettingsRowDoesNotPanic(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	worker := New(mockDB, metrics.NewRegistry())

	mockDB.On("DeleteExpiredRefreshTokens", mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteOrphanedRefreshTokenFamilyRevocations", mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteExpiredRevokedAccessTokens", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteCodesWithoutRefreshTokens", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteDeadPreRegistrations", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteUnattachedBrandAssets", mock.Anything, mock.Anything, mock.Anything).Return(0, nil).Once()
	mockDB.On("ClearLapsedPendingEmailChanges", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("GetSettingsByID", mock.Anything, mock.Anything, int64(1)).Return(nil, nil).Once()

	assert.NotPanics(t, func() {
		worker.performTask(context.Background())
	})

	// The steps that need settings must not have been attempted.
	mockDB.AssertNumberOfCalls(t, "DeleteIdleSessions", 0)
	mockDB.AssertNumberOfCalls(t, "DeleteExpiredSessions", 0)
}

// The code sweep is handed a cutoff codeCleanupGrace in the past. A cutoff at or after now
// would reap a code mid-redemption and fail the token endpoint's refresh-token insert on
// fk_refresh_tokens_code; the sweep's own data tests hold what it does with the cutoff.
func TestWorker_PerformTask_SweepsCodesPastTheGrace(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	worker := New(mockDB, metrics.NewRegistry())

	var createdBefore time.Time
	mockDB.On("DeleteExpiredRefreshTokens", mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteOrphanedRefreshTokenFamilyRevocations", mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteExpiredRevokedAccessTokens", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteCodesWithoutRefreshTokens", mock.Anything, mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) { createdBefore = args.Get(2).(time.Time) }).
		Return(nil).Once()
	mockDB.On("DeleteDeadPreRegistrations", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteUnattachedBrandAssets", mock.Anything, mock.Anything, mock.Anything).Return(0, nil).Once()
	mockDB.On("ClearLapsedPendingEmailChanges", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("GetSettingsByID", mock.Anything, mock.Anything, int64(1)).Return(nil, nil).Once()

	before := time.Now().UTC()
	worker.performTask(context.Background())
	after := time.Now().UTC()

	mockDB.AssertExpectations(t)
	assert.Greater(t, codeCleanupGrace, 60*time.Second, "the grace must exceed the 60 second code lifetime")
	assert.False(t, createdBefore.Before(before.Add(-codeCleanupGrace)),
		"cutoff %v is further back than the grace from the start of the run", createdBefore)
	assert.False(t, createdBefore.After(after.Add(-codeCleanupGrace)),
		"cutoff %v is less than the grace behind the end of the run", createdBefore)
}

// One failing step must not stop the others: this is housekeeping, so the run
// should get through as much as it can.
func TestWorker_PerformTask_ContinuesAfterAStepFails(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	worker := New(mockDB, metrics.NewRegistry())

	mockDB.On("DeleteExpiredRefreshTokens", mock.Anything, mock.Anything).
		Return(errors.New("delete failed")).Once()
	mockDB.On("DeleteOrphanedRefreshTokenFamilyRevocations", mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteExpiredRevokedAccessTokens", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteCodesWithoutRefreshTokens", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteDeadPreRegistrations", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteUnattachedBrandAssets", mock.Anything, mock.Anything, mock.Anything).Return(0, nil).Once()
	mockDB.On("ClearLapsedPendingEmailChanges", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("GetSettingsByID", mock.Anything, mock.Anything, int64(1)).Return(&record.Settings{
		UserSessionIdleTimeoutInSeconds: 3600,
		UserSessionMaxLifetimeInSeconds: 86400,
	}, nil).Once()
	mockDB.On("DeleteIdleSessions", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteExpiredSessions", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()

	worker.performTask(context.Background())

	mockDB.AssertExpectations(t)
}

// Cancellation is observed between steps, so a shutdown truncates the run instead
// of having to wait it out.
func TestWorker_PerformTask_StopsEarlyWhenCancelled(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	worker := New(mockDB, metrics.NewRegistry())

	ctx, cancel := context.WithCancel(context.Background())

	// Cancel during the very first step.
	mockDB.On("DeleteExpiredRefreshTokens", mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) { cancel() }).Return(nil).Once()

	worker.performTask(ctx)

	// Nothing after the first step may have run.
	mockDB.AssertNumberOfCalls(t, "DeleteCodesWithoutRefreshTokens", 0)
	mockDB.AssertNumberOfCalls(t, "GetSettingsByID", 0)
	mockDB.AssertExpectations(t)
}

// The audit-log loop is the longest running part, so it checks cancellation per
// batch rather than only once per task.
func TestWorker_DeleteOldAuditLogs_StopsBetweenBatchesWhenCancelled(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	worker := New(mockDB, metrics.NewRegistry())

	ctx, cancel := context.WithCancel(context.Background())

	// A full batch would normally cause another iteration; cancelling during the
	// first one must end the loop instead.
	mockDB.On("DeleteOldAuditLogs", mock.Anything, mock.Anything, mock.Anything, auditLogDeleteBatchSize).
		Run(func(args mock.Arguments) { cancel() }).
		Return(auditLogDeleteBatchSize, nil).Once()

	worker.deleteOldAuditLogs(ctx, 30)

	mockDB.AssertNumberOfCalls(t, "DeleteOldAuditLogs", 1)
	mockDB.AssertExpectations(t)
}

func TestWorker_DeleteOldAuditLogs_SkippedWhenRetentionIsUnlimited(t *testing.T) {
	for _, days := range []int{0, -1} {
		mockDB := datamocks.NewDatabase(t)
		worker := New(mockDB, metrics.NewRegistry())

		// No expectations: nothing may be deleted when retention is unlimited.
		worker.deleteOldAuditLogs(context.Background(), days)

		mockDB.AssertNumberOfCalls(t, "DeleteOldAuditLogs", 0)
	}
}

// TestWorker_Poll_ReapsBrowserSessionsEvenWhenTheClaimIsLost is decision 19 of #266, and
// it is the only observable difference between reaping browser sessions on the poll and
// reaping them inside performTask beside the other sweeps.
//
// Losing the claim is the ordinary case: every instance polls every five minutes and at
// most one wins a claim every twelve hours, so on all but one poll in thousands the claim
// is lost. If the reap moved behind it, expired browser sessions would be deleted on the
// twelve hour schedule instead of the five minute one, which puts the physical bound on
// the table 24 times above the thirty minute lifetime that bound was argued from. Nothing
// else would look different: the rows still read as absent once they expire, so no
// behaviour test anywhere would notice.
//
// datamocks.NewDatabase(t) fails the test on any call nobody expected, so the absence of a
// DeleteExpiredRefreshTokens expectation is the assertion that the claim really was lost.
func TestWorker_Poll_ReapsBrowserSessionsEvenWhenTheClaimIsLost(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	worker := New(mockDB, metrics.NewRegistry())

	mockDB.On("TryClaimCleanupRun", mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		Return(false, nil).Once()
	mockDB.On("DeleteExpiredDPoPProofs", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteExpiredRateLimitCounters", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteExpiredBrowserSessions", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteExpiredParkedRequests", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()

	worker.poll(context.Background())

	mockDB.AssertExpectations(t)
	mockDB.AssertNumberOfCalls(t, "DeleteExpiredBrowserSessions", 1)
	mockDB.AssertNumberOfCalls(t, "DeleteExpiredRefreshTokens", 0)
}

// TestWorker_Poll_ReapsParkedRequestsEvenWhenTheClaimIsLost is the same pin for parked
// requests (#437, #948). A POST to /auth/authorize or /auth/logout writes a row per request, and
// the admission tiers bound how many per address only while the rate limiter switch is on
// (#504, #948), so the physical bound has to sit within one poll of the five minute lifetime. Behind
// the twelve hour claim the sweep would delete them 144 times later and no behaviour test would
// notice, since an expired request already reads as absent.
func TestWorker_Poll_ReapsParkedRequestsEvenWhenTheClaimIsLost(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	worker := New(mockDB, metrics.NewRegistry())

	mockDB.On("DeleteExpiredBrowserSessions", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteExpiredParkedRequests", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("TryClaimCleanupRun", mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		Return(false, nil).Once()
	mockDB.On("DeleteExpiredDPoPProofs", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteExpiredRateLimitCounters", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()

	worker.poll(context.Background())

	mockDB.AssertExpectations(t)
	mockDB.AssertNumberOfCalls(t, "DeleteExpiredParkedRequests", 1)
}

// TestWorker_Poll_ParkedRequestReapFailureStopsNothingElse: the two reaps and the claim are
// independent housekeeping, so a failing one is logged and the others still run.
func TestWorker_Poll_ParkedRequestReapFailureStopsNothingElse(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	worker := New(mockDB, metrics.NewRegistry())

	mockDB.On("DeleteExpiredBrowserSessions", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteExpiredParkedRequests", mock.Anything, mock.Anything, mock.Anything).
		Return(errors.New("database is down")).Once()
	mockDB.On("TryClaimCleanupRun", mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		Return(false, nil).Once()
	mockDB.On("DeleteExpiredDPoPProofs", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteExpiredRateLimitCounters", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()

	worker.poll(context.Background())

	mockDB.AssertExpectations(t)
}

// TestWorker_Poll_BrowserSessionReapFailureStillReapsParkedRequests is the other direction.
func TestWorker_Poll_BrowserSessionReapFailureStillReapsParkedRequests(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	worker := New(mockDB, metrics.NewRegistry())

	mockDB.On("DeleteExpiredBrowserSessions", mock.Anything, mock.Anything, mock.Anything).
		Return(errors.New("database is down")).Once()
	mockDB.On("DeleteExpiredParkedRequests", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("TryClaimCleanupRun", mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		Return(false, nil).Once()
	mockDB.On("DeleteExpiredDPoPProofs", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteExpiredRateLimitCounters", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()

	worker.poll(context.Background())

	mockDB.AssertExpectations(t)
}

// TestWorker_Poll_ReapsParkedRequestsWithACurrentTimestamp: the cutoff is the instant of the
// poll, so a request expires against wall-clock time.
func TestWorker_Poll_ReapsParkedRequestsWithACurrentTimestamp(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	worker := New(mockDB, metrics.NewRegistry())

	var gotNow time.Time
	mockDB.On("DeleteExpiredBrowserSessions", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteExpiredParkedRequests", mock.Anything, mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) { gotNow = args.Get(2).(time.Time) }).Return(nil).Once()
	mockDB.On("TryClaimCleanupRun", mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		Return(false, nil).Once()
	mockDB.On("DeleteExpiredDPoPProofs", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteExpiredRateLimitCounters", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()

	before := time.Now().UTC()
	worker.poll(context.Background())
	after := time.Now().UTC()

	assert.False(t, gotNow.Before(before))
	assert.False(t, gotNow.After(after))
}

// TestWorker_Poll_ReapsBrowserSessionsBeforeClaiming: a failing reap is logged and the poll
// carries on, the same way every step inside performTask does. Housekeeping that cannot run
// must not stop the housekeeping that can.
func TestWorker_Poll_ReapFailureDoesNotStopTheClaim(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	worker := New(mockDB, metrics.NewRegistry())

	mockDB.On("DeleteExpiredBrowserSessions", mock.Anything, mock.Anything, mock.Anything).
		Return(errors.New("database is down")).Once()
	mockDB.On("DeleteExpiredParkedRequests", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("TryClaimCleanupRun", mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		Return(false, nil).Once()
	mockDB.On("DeleteExpiredDPoPProofs", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteExpiredRateLimitCounters", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()

	worker.poll(context.Background())

	mockDB.AssertExpectations(t)
}

// TestWorker_Poll_ReapsWithACurrentTimestamp: the cutoff is the instant of the poll, so a
// row expires against wall-clock time rather than against anything this process remembers.
func TestWorker_Poll_ReapsWithACurrentTimestamp(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	worker := New(mockDB, metrics.NewRegistry())

	var gotNow time.Time
	mockDB.On("DeleteExpiredBrowserSessions", mock.Anything, mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) { gotNow = args.Get(2).(time.Time) }).Return(nil).Once()
	mockDB.On("DeleteExpiredParkedRequests", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("TryClaimCleanupRun", mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		Return(false, nil).Once()
	mockDB.On("DeleteExpiredDPoPProofs", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteExpiredRateLimitCounters", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()

	before := time.Now().UTC()
	worker.poll(context.Background())
	after := time.Now().UTC()

	assert.False(t, gotNow.Before(before))
	assert.False(t, gotNow.After(after))
}

// TestWorker_Poll_ReapsRateLimitCountersEvenWhenTheClaimIsLost is the same pin for the shared
// credential counters (#394 decision 3). A wrong password for any address writes a row, and an
// unauthenticated caller can send as many as the per-IP tier lets through, so the sweep runs on every
// instance at every poll, as the browser session and parked request sweeps do, rather than on the
// twelve hour claim.
func TestWorker_Poll_ReapsRateLimitCountersEvenWhenTheClaimIsLost(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	worker := New(mockDB, metrics.NewRegistry())

	mockDB.On("DeleteExpiredBrowserSessions", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteExpiredParkedRequests", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteExpiredDPoPProofs", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteExpiredRateLimitCounters", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("TryClaimCleanupRun", mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		Return(false, nil).Once()

	worker.poll(context.Background())

	mockDB.AssertExpectations(t)
	mockDB.AssertNumberOfCalls(t, "DeleteExpiredRateLimitCounters", 1)
}

// TestWorker_Poll_RateLimitCounterReapFailureStopsNothingElse: the counter sweep is housekeeping
// like the others, so its failure is logged and the other sweeps and the claim still run.
func TestWorker_Poll_RateLimitCounterReapFailureStopsNothingElse(t *testing.T) {
	logs := logtest.CaptureSlog(t)
	mockDB := datamocks.NewDatabase(t)
	worker := New(mockDB, metrics.NewRegistry())

	mockDB.On("DeleteExpiredBrowserSessions", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteExpiredParkedRequests", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteExpiredDPoPProofs", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteExpiredRateLimitCounters", mock.Anything, mock.Anything, mock.Anything).
		Return(errors.New("database is down")).Once()
	mockDB.On("TryClaimCleanupRun", mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		Return(false, nil).Once()

	worker.poll(context.Background())

	mockDB.AssertExpectations(t)
	errorRecords := 0
	for _, record := range logs.Records() {
		if record.Level == slog.LevelError {
			errorRecords++
			assert.Equal(t, "unable to delete expired rate limit counters", record.Message)
		}
	}
	assert.Equal(t, 1, errorRecords)
}

// TestWorker_Poll_ReapsRateLimitCountersWithACurrentTimestamp: a counter row expires against the
// instant of the poll.
func TestWorker_Poll_ReapsRateLimitCountersWithACurrentTimestamp(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	worker := New(mockDB, metrics.NewRegistry())

	var gotNow time.Time
	mockDB.On("DeleteExpiredBrowserSessions", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteExpiredParkedRequests", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteExpiredDPoPProofs", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteExpiredRateLimitCounters", mock.Anything, mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) { gotNow = args.Get(2).(time.Time) }).Return(nil).Once()
	mockDB.On("TryClaimCleanupRun", mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		Return(false, nil).Once()

	before := time.Now().UTC()
	worker.poll(context.Background())
	after := time.Now().UTC()

	assert.False(t, gotNow.Before(before))
	assert.False(t, gotNow.After(after))
}
