package rememberedbrowser

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestApplyPolicyTransitionTx_Validation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	tx := new(sql.Tx)
	valid30 := Policy{Enabled: true, LifetimeDays: 30}
	validOff := Policy{Enabled: false, LifetimeDays: 30}

	t.Run("nil tx refused before database calls", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		res, err := ApplyPolicyTransitionTx(ctx, db, nil, valid30, validOff)
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)
		assert.Equal(t, PolicyTransitionResult{}, res)
	})

	for _, tc := range []struct {
		name      string
		oldPolicy Policy
		newPolicy Policy
	}{
		{"old policy zero days", Policy{Enabled: true, LifetimeDays: 0}, valid30},
		{"old policy negative days", Policy{Enabled: true, LifetimeDays: -1}, valid30},
		{"old policy above 90 days", Policy{Enabled: true, LifetimeDays: 91}, valid30},
		{"old policy disabled zero days", Policy{Enabled: false, LifetimeDays: 0}, valid30},
		{"new policy zero days", valid30, Policy{Enabled: true, LifetimeDays: 0}},
		{"new policy negative days", valid30, Policy{Enabled: true, LifetimeDays: -5}},
		{"new policy above 90 days", valid30, Policy{Enabled: true, LifetimeDays: 91}},
		{"new policy disabled zero days", valid30, Policy{Enabled: false, LifetimeDays: 0}},
		{"new policy disabled above 90 days", valid30, Policy{Enabled: false, LifetimeDays: 91}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			db := datamocks.NewDatabase(t)
			res, err := ApplyPolicyTransitionTx(ctx, db, tx, tc.oldPolicy, tc.newPolicy)
			require.ErrorIs(t, err, ErrInvalidPolicy)
			assert.Equal(t, PolicyTransitionResult{}, res)
		})
	}
}

func TestApplyPolicyTransitionTx_DisableAndShortenTransitions(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	t.Run("switching off deletes all rows and reports effective change", func(t *testing.T) {
		t.Parallel()
		tx := new(sql.Tx)
		db := datamocks.NewDatabase(t)
		db.EXPECT().DeleteAllRememberedBrowsers(ctx, tx).Return(int64(4), nil).Once()

		res, err := ApplyPolicyTransitionTx(ctx, db, tx,
			Policy{Enabled: true, LifetimeDays: 30},
			Policy{Enabled: false, LifetimeDays: 30},
		)
		require.NoError(t, err)
		assert.Equal(t, PolicyTransitionResult{
			Changed:       true,
			Reason:        ChangeReasonPolicyDisabled,
			AffectedCount: 4,
		}, res)
	})

	t.Run("switching off while also shortening lifetime only deletes all rows", func(t *testing.T) {
		t.Parallel()
		tx := new(sql.Tx)
		db := datamocks.NewDatabase(t)
		db.EXPECT().DeleteAllRememberedBrowsers(ctx, tx).Return(int64(2), nil).Once()

		res, err := ApplyPolicyTransitionTx(ctx, db, tx,
			Policy{Enabled: true, LifetimeDays: 30},
			Policy{Enabled: false, LifetimeDays: 7},
		)
		require.NoError(t, err)
		assert.Equal(t, PolicyTransitionResult{
			Changed:       true,
			Reason:        ChangeReasonPolicyDisabled,
			AffectedCount: 2,
		}, res)
	})

	t.Run("switching off with zero rows returns zero result without phantom change reason", func(t *testing.T) {
		t.Parallel()
		tx := new(sql.Tx)
		db := datamocks.NewDatabase(t)
		db.EXPECT().DeleteAllRememberedBrowsers(ctx, tx).Return(int64(0), nil).Once()

		res, err := ApplyPolicyTransitionTx(ctx, db, tx,
			Policy{Enabled: true, LifetimeDays: 30},
			Policy{Enabled: false, LifetimeDays: 30},
		)
		require.NoError(t, err)
		assert.Equal(t, PolicyTransitionResult{}, res)
	})

	t.Run("switching off propagates delete failure with zero result", func(t *testing.T) {
		t.Parallel()
		tx := new(sql.Tx)
		db := datamocks.NewDatabase(t)
		wantErr := errors.New("delete failed")
		db.EXPECT().DeleteAllRememberedBrowsers(ctx, tx).Return(int64(0), wantErr).Once()

		res, err := ApplyPolicyTransitionTx(ctx, db, tx,
			Policy{Enabled: true, LifetimeDays: 30},
			Policy{Enabled: false, LifetimeDays: 30},
		)
		require.ErrorIs(t, err, wantErr)
		assert.Equal(t, PolicyTransitionResult{}, res)
	})

	t.Run("shortening while enabled caps expiries to new days and reports effective change", func(t *testing.T) {
		t.Parallel()
		tx := new(sql.Tx)
		db := datamocks.NewDatabase(t)
		db.EXPECT().CapRememberedBrowserExpiries(ctx, tx, 1).Return(int64(3), nil).Once()

		res, err := ApplyPolicyTransitionTx(ctx, db, tx,
			Policy{Enabled: true, LifetimeDays: 90},
			Policy{Enabled: true, LifetimeDays: 1},
		)
		require.NoError(t, err)
		assert.Equal(t, PolicyTransitionResult{
			Changed:       true,
			Reason:        ChangeReasonPolicyShortened,
			AffectedCount: 3,
		}, res)
	})

	t.Run("shortening with zero rows capped returns zero result without phantom change reason", func(t *testing.T) {
		t.Parallel()
		tx := new(sql.Tx)
		db := datamocks.NewDatabase(t)
		db.EXPECT().CapRememberedBrowserExpiries(ctx, tx, 14).Return(int64(0), nil).Once()

		res, err := ApplyPolicyTransitionTx(ctx, db, tx,
			Policy{Enabled: true, LifetimeDays: 30},
			Policy{Enabled: true, LifetimeDays: 14},
		)
		require.NoError(t, err)
		assert.Equal(t, PolicyTransitionResult{}, res)
	})

	t.Run("shortening propagates cap failure with zero result", func(t *testing.T) {
		t.Parallel()
		tx := new(sql.Tx)
		db := datamocks.NewDatabase(t)
		wantErr := errors.New("cap failed")
		db.EXPECT().CapRememberedBrowserExpiries(ctx, tx, 7).Return(int64(0), wantErr).Once()

		res, err := ApplyPolicyTransitionTx(ctx, db, tx,
			Policy{Enabled: true, LifetimeDays: 30},
			Policy{Enabled: true, LifetimeDays: 7},
		)
		require.ErrorIs(t, err, wantErr)
		assert.Equal(t, PolicyTransitionResult{}, res)
	})
}

func TestApplyPolicyTransitionTx_NoOpTransitionsIssueNoWrites(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	tx := new(sql.Tx)

	for _, tc := range []struct {
		name      string
		oldPolicy Policy
		newPolicy Policy
	}{
		{"unchanged enabled policy (unrelated save)", Policy{Enabled: true, LifetimeDays: 30}, Policy{Enabled: true, LifetimeDays: 30}},
		{"increase enabled lifetime 7 to 30", Policy{Enabled: true, LifetimeDays: 7}, Policy{Enabled: true, LifetimeDays: 30}},
		{"increase enabled lifetime 1 to 90", Policy{Enabled: true, LifetimeDays: 1}, Policy{Enabled: true, LifetimeDays: 90}},
		{"unchanged disabled policy", Policy{Enabled: false, LifetimeDays: 30}, Policy{Enabled: false, LifetimeDays: 30}},
		{"shorten lifetime while disabled", Policy{Enabled: false, LifetimeDays: 30}, Policy{Enabled: false, LifetimeDays: 7}},
		{"increase lifetime while disabled", Policy{Enabled: false, LifetimeDays: 7}, Policy{Enabled: false, LifetimeDays: 90}},
		{"re-enable at same lifetime", Policy{Enabled: false, LifetimeDays: 30}, Policy{Enabled: true, LifetimeDays: 30}},
		{"re-enable at shorter lifetime", Policy{Enabled: false, LifetimeDays: 30}, Policy{Enabled: true, LifetimeDays: 7}},
		{"re-enable at longer lifetime", Policy{Enabled: false, LifetimeDays: 7}, Policy{Enabled: true, LifetimeDays: 90}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// Strict mock with zero expectations proves no database call runs.
			db := datamocks.NewDatabase(t)
			res, err := ApplyPolicyTransitionTx(ctx, db, tx, tc.oldPolicy, tc.newPolicy)
			require.NoError(t, err)
			assert.Equal(t, PolicyTransitionResult{}, res)
		})
	}
}

func TestApplyPolicyTransitionTx_CallerRetryIsolation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	tx1 := new(sql.Tx)
	tx2 := new(sql.Tx)
	db := datamocks.NewDatabase(t)

	// Simulate RunInTransaction retrying after attempt 1 hit a deadlock with a different row count
	// than attempt 2: the caller resets its captured outcome per attempt and publishes only tx2.
	db.EXPECT().CapRememberedBrowserExpiries(ctx, tx1, 7).Return(int64(5), nil).Once()
	db.EXPECT().CapRememberedBrowserExpiries(ctx, tx2, 7).Return(int64(0), nil).Once()

	var committed PolicyTransitionResult
	for i, tx := range []*sql.Tx{tx1, tx2} {
		committed = PolicyTransitionResult{}
		attempt, err := ApplyPolicyTransitionTx(ctx, db, tx,
			Policy{Enabled: true, LifetimeDays: 30},
			Policy{Enabled: true, LifetimeDays: 7},
		)
		require.NoError(t, err)
		if i == 0 {
			// Attempt 1 saw 5 rows before deadlock abort; must not leak into committed result.
			assert.Equal(t, int64(5), attempt.AffectedCount)
			continue
		}
		committed = attempt
	}

	assert.Equal(t, PolicyTransitionResult{}, committed, "only the committing attempt's result is published")
}
