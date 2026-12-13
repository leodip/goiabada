package rememberedbrowser

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestListActiveEntries_ValidationAndDisabledPolicy(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	tx := new(sql.Tx)
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		name    string
		req     ListRequest
		wantErr error
	}{
		{"zero user id", ListRequest{UserID: 0, Policy: Policy{Enabled: true, LifetimeDays: 30}, Now: now}, ErrMissingEligibilityFacts},
		{"negative user id", ListRequest{UserID: -1, Policy: Policy{Enabled: true, LifetimeDays: 30}, Now: now}, ErrMissingEligibilityFacts},
		{"negative settings id", ListRequest{UserID: 1, SettingsID: -1, Policy: Policy{Enabled: true, LifetimeDays: 30}, Now: now}, ErrMissingEligibilityFacts},
		{"zero now", ListRequest{UserID: 1, Policy: Policy{Enabled: true, LifetimeDays: 30}}, ErrMissingEligibilityFacts},
		{"invalid lifetime 0", ListRequest{UserID: 1, Policy: Policy{Enabled: true, LifetimeDays: 0}, Now: now}, ErrInvalidPolicy},
		{"invalid lifetime 91", ListRequest{UserID: 1, Policy: Policy{Enabled: true, LifetimeDays: 91}, Now: now}, ErrInvalidPolicy},
		{"invalid lifetime when disabled", ListRequest{UserID: 1, Policy: Policy{Enabled: false, LifetimeDays: 0}, Now: now}, ErrInvalidPolicy},
	} {
		t.Run("tx/"+tc.name, func(t *testing.T) {
			t.Parallel()
			db := datamocks.NewDatabase(t)
			_, err := ListActiveEntriesTx(ctx, db, tx, tc.req)
			require.ErrorIs(t, err, tc.wantErr)
		})
		t.Run("owned/"+tc.name, func(t *testing.T) {
			t.Parallel()
			db := datamocks.NewDatabase(t)
			_, err := ListActiveEntries(ctx, db, tc.req)
			require.ErrorIs(t, err, tc.wantErr)
		})
	}

	t.Run("nil tx refused", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		_, err := ListActiveEntriesTx(ctx, db, nil, ListRequest{
			UserID: 1,
			Policy: Policy{Enabled: true, LifetimeDays: 30},
			Now:    now,
		})
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)
	})

	t.Run("disabled valid policy returns empty without database calls", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		req := ListRequest{UserID: 1, Policy: Policy{Enabled: false, LifetimeDays: 30}, Now: now}

		entries, err := ListActiveEntriesTx(ctx, db, tx, req)
		require.NoError(t, err)
		assert.NotNil(t, entries)
		assert.Empty(t, entries)

		entriesOwned, err := ListActiveEntries(ctx, db, req)
		require.NoError(t, err)
		assert.NotNil(t, entriesOwned)
		assert.Empty(t, entriesOwned)
	})
}

func TestListActiveEntriesTx_LockOrderIneligibleUserAndRetryIsolation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 6, 10, 12, 0, 0, 0, time.UTC)
	policy := Policy{Enabled: true, LifetimeDays: 30}

	t.Run("locks user then settings then owner rows in order", func(t *testing.T) {
		t.Parallel()
		tx := new(sql.Tx)
		db := datamocks.NewDatabase(t)
		user := testEligibleUser(7)
		row := record.RememberedBrowser{
			ID:                  10,
			UserID:              7,
			ManagementID:        testCanonicalManagementID('b'),
			BrowserName:         "Chrome 131",
			BrowserOS:           "macOS",
			CreatedAt:           now.Add(-time.Hour),
			ExpiresAt:           now.Add(24 * time.Hour),
			AuthStateGeneration: user.AuthStateGeneration,
			OTPConfigGeneration: user.OTPConfigGeneration,
		}

		var order []string
		db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(7)).
			Run(func(context.Context, *sql.Tx, int64) { order = append(order, "user") }).
			Return(user, nil).Once()
		db.EXPECT().GetSettingsByIDForShare(ctx, tx, int64(1)).
			Run(func(context.Context, *sql.Tx, int64) { order = append(order, "settings") }).
			Return(&record.Settings{ID: 1}, nil).Once()
		db.EXPECT().GetRememberedBrowsersByUserIDForUpdate(ctx, tx, int64(7)).
			Run(func(context.Context, *sql.Tx, int64) { order = append(order, "entries") }).
			Return([]record.RememberedBrowser{row}, nil).Once()

		entries, err := ListActiveEntriesTx(ctx, db, tx, ListRequest{
			UserID:     7,
			SettingsID: 1,
			Policy:     policy,
			Now:        now,
		})
		require.NoError(t, err)
		assert.Equal(t, []string{"user", "settings", "entries"}, order)
		require.Len(t, entries, 1)
		assert.Equal(t, row.ManagementID, entries[0].ManagementID)
	})

	t.Run("ineligible user returns empty without reading remembered browsers", func(t *testing.T) {
		t.Parallel()
		tx := new(sql.Tx)
		db := datamocks.NewDatabase(t)
		lockedOut := testEligibleUser(7)
		lockedOut.OTPConsecutiveFailures = record.OTPConsecutiveFailureLimit

		db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(7)).Return(lockedOut, nil).Once()

		entries, err := ListActiveEntriesTx(ctx, db, tx, ListRequest{
			UserID: 7,
			Policy: policy,
			Now:    now,
		})
		require.NoError(t, err)
		assert.NotNil(t, entries)
		assert.Empty(t, entries)
	})

	t.Run("owned transaction retry isolation returns only committing attempt result", func(t *testing.T) {
		t.Parallel()
		tx1 := new(sql.Tx)
		tx2 := new(sql.Tx)
		db := datamocks.NewDatabase(t)
		user := testEligibleUser(7)
		row := record.RememberedBrowser{
			ID:                  10,
			UserID:              7,
			ManagementID:        testCanonicalManagementID('c'),
			BrowserName:         "Safari",
			BrowserOS:           "iOS",
			CreatedAt:           now.Add(-time.Hour),
			ExpiresAt:           now.Add(24 * time.Hour),
			AuthStateGeneration: user.AuthStateGeneration,
			OTPConfigGeneration: user.OTPConfigGeneration,
		}

		db.EXPECT().RunInTransaction(ctx, mock.Anything).RunAndReturn(func(_ context.Context, fn func(*sql.Tx) error) error {
			// Attempt 1 finds 1 row, simulates commit deadlock retry, attempt 2 finds 0 rows.
			require.NoError(t, fn(tx1))
			return fn(tx2)
		}).Once()
		db.EXPECT().GetUserByIDForUpdate(ctx, tx1, int64(7)).Return(user, nil).Once()
		db.EXPECT().GetRememberedBrowsersByUserIDForUpdate(ctx, tx1, int64(7)).Return([]record.RememberedBrowser{row}, nil).Once()
		db.EXPECT().GetUserByIDForUpdate(ctx, tx2, int64(7)).Return(user, nil).Once()
		db.EXPECT().GetRememberedBrowsersByUserIDForUpdate(ctx, tx2, int64(7)).Return(nil, nil).Once()

		entries, err := ListActiveEntries(ctx, db, ListRequest{UserID: 7, Policy: policy, Now: now})
		require.NoError(t, err)
		assert.NotNil(t, entries)
		assert.Empty(t, entries, "must return attempt 2's committed result, not attempt 1's")
	})
}

func TestForgetOne_MalformedIDsValidationAndRetryIsolation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	tx := new(sql.Tx)
	validID := testCanonicalManagementID('d')

	t.Run("missing facts refused before touching database", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		_, err := ForgetOneTx(ctx, db, nil, 7, validID)
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)
		_, err = ForgetOneTx(ctx, db, tx, 0, validID)
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)
		_, err = ForgetOneTx(ctx, db, tx, -2, validID)
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)
		_, err = ForgetOne(ctx, db, 0, validID)
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)
		// Even with malformed ID, non-positive userID is still a caller contract error.
		_, err = ForgetOne(ctx, db, 0, "BAD")
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)
	})

	malformedIDs := map[string]string{
		"empty":          "",
		"uppercase":      strings.ToUpper(validID),
		"leading space":  " " + validID,
		"trailing space": validID + " ",
		"short":          validID[:31],
		"long":           validID + "0",
		"non-hex":        "g" + validID[1:],
	}
	for name, badID := range malformedIDs {
		t.Run("malformed/"+name, func(t *testing.T) {
			t.Parallel()
			db := datamocks.NewDatabase(t)
			// Zero DB calls expected: malformed IDs are rejected before DB comparisons.
			resTx, err := ForgetOneTx(ctx, db, tx, 7, badID)
			require.NoError(t, err)
			assert.Equal(t, ForgetOneResult{}, resTx)

			resOwned, err := ForgetOne(ctx, db, 7, badID)
			require.NoError(t, err)
			assert.Equal(t, ForgetOneResult{}, resOwned)
		})
	}

	t.Run("missing user produces identical no-change outcome without delete", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(7)).Return(nil, nil).Once()

		res, err := ForgetOneTx(ctx, db, tx, 7, validID)
		require.NoError(t, err)
		assert.Equal(t, ForgetOneResult{}, res)
	})

	t.Run("unknown or foreign id produces identical no-change outcome to malformed", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(7)).Return(testEligibleUser(7), nil).Once()
		db.EXPECT().DeleteRememberedBrowserByUserIDAndManagementID(ctx, tx, int64(7), validID).Return(false, nil).Once()

		res, err := ForgetOneTx(ctx, db, tx, 7, validID)
		require.NoError(t, err)
		assert.Equal(t, ForgetOneResult{}, res)
	})

	t.Run("effective delete returns safe committed outcome", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(7)).Return(testEligibleUser(7), nil).Once()
		db.EXPECT().DeleteRememberedBrowserByUserIDAndManagementID(ctx, tx, int64(7), validID).Return(true, nil).Once()

		res, err := ForgetOneTx(ctx, db, tx, 7, validID)
		require.NoError(t, err)
		assert.Equal(t, ForgetOneResult{
			Changed:      true,
			Reason:       ChangeReasonForgotten,
			ManagementID: validID,
		}, res)
	})

	t.Run("retry isolation drops aborted attempt outcome on rerun and on failure", func(t *testing.T) {
		t.Parallel()
		tx1 := new(sql.Tx)
		tx2 := new(sql.Tx)
		db := datamocks.NewDatabase(t)

		db.EXPECT().RunInTransaction(ctx, mock.Anything).RunAndReturn(func(_ context.Context, fn func(*sql.Tx) error) error {
			require.NoError(t, fn(tx1))
			return fn(tx2)
		}).Once()
		db.EXPECT().GetUserByIDForUpdate(ctx, tx1, int64(7)).Return(testEligibleUser(7), nil).Once()
		db.EXPECT().DeleteRememberedBrowserByUserIDAndManagementID(ctx, tx1, int64(7), validID).Return(true, nil).Once()
		db.EXPECT().GetUserByIDForUpdate(ctx, tx2, int64(7)).Return(testEligibleUser(7), nil).Once()
		db.EXPECT().DeleteRememberedBrowserByUserIDAndManagementID(ctx, tx2, int64(7), validID).Return(false, nil).Once()

		res, err := ForgetOne(ctx, db, 7, validID)
		require.NoError(t, err)
		assert.Equal(t, ForgetOneResult{}, res, "rerun that deleted nothing must not inherit aborted attempt's Changed=true")

		// Failure after attempt 1 succeeded must return zero result and the error.
		dbFail := datamocks.NewDatabase(t)
		commitErr := errors.New("commit failed")
		dbFail.EXPECT().RunInTransaction(ctx, mock.Anything).RunAndReturn(func(_ context.Context, fn func(*sql.Tx) error) error {
			require.NoError(t, fn(tx1))
			return commitErr
		}).Once()
		dbFail.EXPECT().GetUserByIDForUpdate(ctx, tx1, int64(7)).Return(testEligibleUser(7), nil).Once()
		dbFail.EXPECT().DeleteRememberedBrowserByUserIDAndManagementID(ctx, tx1, int64(7), validID).Return(true, nil).Once()

		resFail, err := ForgetOne(ctx, dbFail, 7, validID)
		require.ErrorIs(t, err, commitErr)
		assert.Equal(t, ForgetOneResult{}, resFail)
	})
}

func TestForgetAll_ValidationOutcomesAndRetryIsolation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	tx := new(sql.Tx)

	t.Run("missing facts refused", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		_, err := ForgetAllTx(ctx, db, nil, 7)
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)
		_, err = ForgetAllTx(ctx, db, tx, 0)
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)
		_, err = ForgetAll(ctx, db, -1)
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)
	})

	t.Run("missing user or zero deleted rows produces zero outcome", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(7)).Return(nil, nil).Once()
		res, err := ForgetAllTx(ctx, db, tx, 7)
		require.NoError(t, err)
		assert.Equal(t, ForgetAllResult{}, res)

		db2 := datamocks.NewDatabase(t)
		db2.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(7)).Return(testEligibleUser(7), nil).Once()
		db2.EXPECT().DeleteRememberedBrowsersByUserID(ctx, tx, int64(7)).Return(int64(0), nil).Once()
		res2, err := ForgetAllTx(ctx, db2, tx, 7)
		require.NoError(t, err)
		assert.Equal(t, ForgetAllResult{}, res2)
	})

	t.Run("effective delete returns safe bulk count and reason", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(7)).Return(testEligibleUser(7), nil).Once()
		db.EXPECT().DeleteRememberedBrowsersByUserID(ctx, tx, int64(7)).Return(int64(3), nil).Once()

		res, err := ForgetAllTx(ctx, db, tx, 7)
		require.NoError(t, err)
		assert.Equal(t, ForgetAllResult{
			Changed:        true,
			Reason:         ChangeReasonForgottenAll,
			ForgottenCount: 3,
		}, res)
	})

	t.Run("retry isolation drops aborted attempt count on rerun and failure", func(t *testing.T) {
		t.Parallel()
		tx1 := new(sql.Tx)
		tx2 := new(sql.Tx)
		db := datamocks.NewDatabase(t)

		db.EXPECT().RunInTransaction(ctx, mock.Anything).RunAndReturn(func(_ context.Context, fn func(*sql.Tx) error) error {
			require.NoError(t, fn(tx1))
			return fn(tx2)
		}).Once()
		db.EXPECT().GetUserByIDForUpdate(ctx, tx1, int64(7)).Return(testEligibleUser(7), nil).Once()
		db.EXPECT().DeleteRememberedBrowsersByUserID(ctx, tx1, int64(7)).Return(int64(4), nil).Once()
		db.EXPECT().GetUserByIDForUpdate(ctx, tx2, int64(7)).Return(testEligibleUser(7), nil).Once()
		db.EXPECT().DeleteRememberedBrowsersByUserID(ctx, tx2, int64(7)).Return(int64(0), nil).Once()

		res, err := ForgetAll(ctx, db, 7)
		require.NoError(t, err)
		assert.Equal(t, ForgetAllResult{}, res)

		dbFail := datamocks.NewDatabase(t)
		commitErr := errors.New("commit failed")
		dbFail.EXPECT().RunInTransaction(ctx, mock.Anything).RunAndReturn(func(_ context.Context, fn func(*sql.Tx) error) error {
			require.NoError(t, fn(tx1))
			return commitErr
		}).Once()
		dbFail.EXPECT().GetUserByIDForUpdate(ctx, tx1, int64(7)).Return(testEligibleUser(7), nil).Once()
		dbFail.EXPECT().DeleteRememberedBrowsersByUserID(ctx, tx1, int64(7)).Return(int64(2), nil).Once()

		resFail, err := ForgetAll(ctx, dbFail, 7)
		require.ErrorIs(t, err, commitErr)
		assert.Equal(t, ForgetAllResult{}, resFail)
	})
}
