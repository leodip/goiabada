package cleanup

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/metrics"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
)

// The jtis of revoked access tokens without a grant are swept by the claimed task once their tokens
// expired more than five minutes ago (#676 decision 1, #949 decision 6). Stored expires_at stays
// the token's own exp, and the five-minute allowance keeps the row while another instance whose
// clock runs behind the sweeper's could still accept the token — the same single definition the
// DPoP replay store keeps for its records.

// The sweep runs after the family sweep and before the code sweep, five minutes behind the run's
// own clock so a token expired by this instance's clock is kept for instances running behind.
func TestWorker_PerformTask_SweepsRevokedAccessTokensFiveMinutesPastExpiry(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	worker := New(mockDB, metrics.NewRegistry())
	saoPaulo := time.FixedZone("BRT", -3*60*60)
	worker.now = func() time.Time { return time.Date(2026, 6, 15, 9, 30, 0, 0, saoPaulo) }

	var order []string
	recordStep := func(step string) func(mock.Arguments) {
		return func(mock.Arguments) { order = append(order, step) }
	}
	var sweptAt time.Time
	mockDB.On("DeleteExpiredRefreshTokens", mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteOrphanedRefreshTokenFamilyRevocations", mock.Anything, mock.Anything).
		Run(recordStep("families")).Return(nil).Once()
	mockDB.On("DeleteExpiredRevokedAccessTokens", mock.Anything, mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) {
			order = append(order, "access tokens")
			sweptAt = args.Get(2).(time.Time)
		}).Return(nil).Once()
	mockDB.On("DeleteCodesWithoutRefreshTokens", mock.Anything, mock.Anything, mock.Anything).
		Run(recordStep("codes")).Return(nil).Once()
	mockDB.On("DeleteDeadPreRegistrations", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteUnattachedBrandAssets", mock.Anything, mock.Anything, mock.Anything).Return(0, nil).Once()
	mockDB.On("ClearLapsedPendingEmailChanges", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteExpiredOrInvalidatedRememberedBrowsers", mock.Anything, mock.Anything, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("GetSettingsByID", mock.Anything, mock.Anything, int64(1)).Return(nil, nil).Once()

	worker.performTask(context.Background())

	assert.Equal(t, []string{"families", "access tokens", "codes"}, order)
	assert.Equal(t, time.UTC, sweptAt.Location(), "the cutoff is read in UTC, as expires_at is written")
	assert.Equal(t, time.Date(2026, 6, 15, 12, 25, 0, 0, time.UTC), sweptAt)
	mockDB.AssertExpectations(t)
}

// One failing sweep must not stop the next: the access-token step failing still leaves the code
// sweep and the session sweeps to run, and the run is failed.
func TestWorker_PerformTask_ContinuesAfterTheRevokedAccessTokenSweepFails(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	worker := New(mockDB, metrics.NewRegistry())

	mockDB.On("DeleteExpiredRefreshTokens", mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteOrphanedRefreshTokenFamilyRevocations", mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteExpiredRevokedAccessTokens", mock.Anything, mock.Anything, mock.Anything).
		Return(errors.New("delete failed")).Once()
	mockDB.On("DeleteCodesWithoutRefreshTokens", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteDeadPreRegistrations", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteUnattachedBrandAssets", mock.Anything, mock.Anything, mock.Anything).Return(0, nil).Once()
	mockDB.On("ClearLapsedPendingEmailChanges", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteExpiredOrInvalidatedRememberedBrowsers", mock.Anything, mock.Anything, mock.Anything).Return(int64(0), nil).Once()
	mockDB.On("GetSettingsByID", mock.Anything, mock.Anything, int64(1)).Return(&record.Settings{
		UserSessionIdleTimeoutInSeconds: 3600,
		UserSessionMaxLifetimeInSeconds: 86400,
	}, nil).Once()
	mockDB.On("DeleteIdleSessions", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteExpiredSessions", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()

	ranEveryStep, stepFailed := worker.sweep(context.Background())

	assert.True(t, ranEveryStep, "every later step still ran")
	assert.True(t, stepFailed, "and the run is reported failed")
	mockDB.AssertExpectations(t)
}

// A shutdown during the access-token sweep stops the run before the code sweep: the cancellation
// check sits between the two steps, as between every other pair.
func TestWorker_PerformTask_StopsAfterTheRevokedAccessTokenSweepWhenCancelled(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	worker := New(mockDB, metrics.NewRegistry())

	ctx, cancel := context.WithCancel(context.Background())

	mockDB.On("DeleteExpiredRefreshTokens", mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteOrphanedRefreshTokenFamilyRevocations", mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteExpiredRevokedAccessTokens", mock.Anything, mock.Anything, mock.Anything).
		Run(func(mock.Arguments) { cancel() }).Return(nil).Once()

	worker.performTask(ctx)

	mockDB.AssertNumberOfCalls(t, "DeleteCodesWithoutRefreshTokens", 0)
	mockDB.AssertNumberOfCalls(t, "GetSettingsByID", 0)
	mockDB.AssertExpectations(t)
}
