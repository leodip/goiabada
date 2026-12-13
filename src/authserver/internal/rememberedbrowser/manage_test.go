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
	"github.com/stretchr/testify/require"
)

func fixedClock(t time.Time) func() time.Time {
	return func() time.Time { return t }
}

func TestListActiveEntries_ValidationAndDisabledPolicy(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	tx := new(sql.Tx)
	now := fixedClock(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))

	for _, tc := range []struct {
		name    string
		req     ListRequest
		wantErr error
	}{
		{"zero user id", ListRequest{UserID: 0, Policy: Policy{Enabled: true, LifetimeDays: 30}, Now: now}, ErrMissingEligibilityFacts},
		{"negative user id", ListRequest{UserID: -1, Policy: Policy{Enabled: true, LifetimeDays: 30}, Now: now}, ErrMissingEligibilityFacts},
		{"negative settings id", ListRequest{UserID: 1, SettingsID: -1, Policy: Policy{Enabled: true, LifetimeDays: 30}, Now: now}, ErrMissingEligibilityFacts},
		{"invalid list order", ListRequest{UserID: 1, Order: ListOrder(99), Policy: Policy{Enabled: true, LifetimeDays: 30}, Now: now}, ErrMissingEligibilityFacts},
		{"nil clock", ListRequest{UserID: 1, Policy: Policy{Enabled: true, LifetimeDays: 30}}, ErrMissingEligibilityFacts},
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

	t.Run("zero instant from clock refused after entry lock read", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		user := testEligibleUser(7)
		db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(7)).Return(user, nil).Once()
		db.EXPECT().GetRememberedBrowsersByUserIDForUpdate(ctx, tx, int64(7)).Return(nil, nil).Once()
		_, err := ListActiveEntriesTx(ctx, db, tx, ListRequest{
			UserID: 7,
			Policy: Policy{Enabled: true, LifetimeDays: 30},
			Now:    fixedClock(time.Time{}),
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

	t.Run("RequireOwner returns ErrOwnerNotFound for missing user even when policy is disabled", func(t *testing.T) {
		t.Parallel()
		dbDisabled := datamocks.NewDatabase(t)
		dbDisabled.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(404)).Return(nil, nil).Once()
		_, err := ListActiveEntriesTx(ctx, dbDisabled, tx, ListRequest{
			UserID:       404,
			Policy:       Policy{Enabled: false, LifetimeDays: 30},
			RequireOwner: true,
			Now:          now,
		})
		require.ErrorIs(t, err, ErrOwnerNotFound)

		dbLockedSettings := datamocks.NewDatabase(t)
		txOwned := new(sql.Tx)
		datamocks.ExpectRunInTransaction(dbLockedSettings, txOwned)
		dbLockedSettings.EXPECT().GetUserByIDForUpdate(ctx, txOwned, int64(404)).Return(nil, nil).Once()
		_, err = ListActiveEntries(ctx, dbLockedSettings, ListRequest{
			UserID:       404,
			SettingsID:   1,
			RequireOwner: true,
			Now:          now,
		})
		require.ErrorIs(t, err, ErrOwnerNotFound)

		// Existing user under disabled policy with RequireOwner still returns empty slice.
		dbExisting := datamocks.NewDatabase(t)
		dbExisting.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(7)).Return(testEligibleUser(7), nil).Once()
		entries, err := ListActiveEntriesTx(ctx, dbExisting, tx, ListRequest{
			UserID:       7,
			Policy:       Policy{Enabled: false, LifetimeDays: 30},
			RequireOwner: true,
			Now:          now,
		})
		require.NoError(t, err)
		assert.NotNil(t, entries)
		assert.Empty(t, entries)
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
			Return(&record.Settings{ID: 1, RememberBrowserEnabled: true, RememberBrowserLifetimeDays: 30}, nil).Once()
		db.EXPECT().GetRememberedBrowsersByUserIDForUpdate(ctx, tx, int64(7)).
			Run(func(context.Context, *sql.Tx, int64) { order = append(order, "entries") }).
			Return([]record.RememberedBrowser{row}, nil).Once()

		entries, err := ListActiveEntriesTx(ctx, db, tx, ListRequest{
			UserID:     7,
			SettingsID: 1,
			Policy:     policy,
			Now: func() time.Time {
				order = append(order, "clock")
				return now
			},
		})
		require.NoError(t, err)
		assert.Equal(t, []string{"user", "settings", "entries", "clock"}, order, "clock must be sampled once after all locking reads")
		require.Len(t, entries, 1)
		assert.Equal(t, row.ManagementID, entries[0].ManagementID)
	})

	t.Run("SettingsID > 0 uses locked settings policy instead of stale request policy in both entry points", func(t *testing.T) {
		t.Parallel()
		user := testEligibleUser(7)
		createdAt := now.Add(-time.Hour)
		expiresAt := createdAt.Add(30 * 24 * time.Hour)
		row := record.RememberedBrowser{
			ID:                  11,
			UserID:              7,
			ManagementID:        testCanonicalManagementID('d'),
			BrowserName:         "Firefox 132",
			BrowserOS:           "Linux",
			CreatedAt:           createdAt,
			ExpiresAt:           expiresAt,
			AuthStateGeneration: user.AuthStateGeneration,
			OTPConfigGeneration: user.OTPConfigGeneration,
		}
		lockedSettings := &record.Settings{
			ID:                          1,
			RememberBrowserEnabled:      true,
			RememberBrowserLifetimeDays: 30,
		}

		// Stale request had Enabled=false and LifetimeDays=7; locked settings have Enabled=true and LifetimeDays=30.
		staleReq := ListRequest{
			UserID:     7,
			SettingsID: 1,
			Policy:     Policy{Enabled: false, LifetimeDays: 7},
			Now:        fixedClock(now),
		}

		tx := new(sql.Tx)
		dbTx := datamocks.NewDatabase(t)
		dbTx.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(7)).Return(user, nil).Once()
		dbTx.EXPECT().GetSettingsByIDForShare(ctx, tx, int64(1)).Return(lockedSettings, nil).Once()
		dbTx.EXPECT().GetRememberedBrowsersByUserIDForUpdate(ctx, tx, int64(7)).Return([]record.RememberedBrowser{row}, nil).Once()

		entriesTx, err := ListActiveEntriesTx(ctx, dbTx, tx, staleReq)
		require.NoError(t, err)
		require.Len(t, entriesTx, 1)
		assert.True(t, expiresAt.Equal(entriesTx[0].ExpiresAt), "locked 30-day policy must govern rather than stale 7-day request")

		txOwned := new(sql.Tx)
		dbOwned := datamocks.NewDatabase(t)
		datamocks.ExpectRunInTransaction(dbOwned, txOwned)
		dbOwned.EXPECT().GetUserByIDForUpdate(ctx, txOwned, int64(7)).Return(user, nil).Once()
		dbOwned.EXPECT().GetSettingsByIDForShare(ctx, txOwned, int64(1)).Return(lockedSettings, nil).Once()
		dbOwned.EXPECT().GetRememberedBrowsersByUserIDForUpdate(ctx, txOwned, int64(7)).Return([]record.RememberedBrowser{row}, nil).Once()

		entriesOwned, err := ListActiveEntries(ctx, dbOwned, staleReq)
		require.NoError(t, err)
		require.Len(t, entriesOwned, 1)
		assert.True(t, expiresAt.Equal(entriesOwned[0].ExpiresAt))
	})

	t.Run("SettingsID > 0 returns empty when locked settings disable feature while request says enabled", func(t *testing.T) {
		t.Parallel()
		tx := new(sql.Tx)
		db := datamocks.NewDatabase(t)
		user := testEligibleUser(7)
		db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(7)).Return(user, nil).Once()
		db.EXPECT().GetSettingsByIDForShare(ctx, tx, int64(1)).Return(&record.Settings{
			ID:                          1,
			RememberBrowserEnabled:      false,
			RememberBrowserLifetimeDays: 30,
		}, nil).Once()

		entries, err := ListActiveEntriesTx(ctx, db, tx, ListRequest{
			UserID:     7,
			SettingsID: 1,
			Policy:     Policy{Enabled: true, LifetimeDays: 30},
			Now:        fixedClock(now),
		})
		require.NoError(t, err)
		assert.NotNil(t, entries)
		assert.Empty(t, entries)
	})

	t.Run("SettingsID > 0 rejects missing or invalid locked settings row", func(t *testing.T) {
		t.Parallel()
		tx := new(sql.Tx)
		user := testEligibleUser(7)

		dbMissing := datamocks.NewDatabase(t)
		dbMissing.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(7)).Return(user, nil).Once()
		dbMissing.EXPECT().GetSettingsByIDForShare(ctx, tx, int64(1)).Return(nil, nil).Once()
		_, err := ListActiveEntriesTx(ctx, dbMissing, tx, ListRequest{
			UserID: 7, SettingsID: 1, Policy: policy, Now: fixedClock(now),
		})
		require.ErrorIs(t, err, ErrMissingEligibilityFacts)

		dbInvalid := datamocks.NewDatabase(t)
		dbInvalid.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(7)).Return(user, nil).Once()
		dbInvalid.EXPECT().GetSettingsByIDForShare(ctx, tx, int64(1)).Return(&record.Settings{
			ID:                          1,
			RememberBrowserEnabled:      true,
			RememberBrowserLifetimeDays: 0,
		}, nil).Once()
		_, err = ListActiveEntriesTx(ctx, dbInvalid, tx, ListRequest{
			UserID: 7, SettingsID: 1, Policy: policy, Now: fixedClock(now),
		})
		require.ErrorIs(t, err, ErrInvalidPolicy)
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
			Now:    fixedClock(now),
		})
		require.NoError(t, err)
		assert.NotNil(t, entries)
		assert.Empty(t, entries)
	})

	t.Run("owned transaction retry isolation resamples clock per attempt and crosses exact expiry", func(t *testing.T) {
		t.Parallel()
		tx := new(sql.Tx)
		db := datamocks.NewDatabase(t)
		user := testEligibleUser(7)
		deadline := now.Add(time.Microsecond)
		row := record.RememberedBrowser{
			ID:                  10,
			UserID:              7,
			ManagementID:        testCanonicalManagementID('c'),
			BrowserName:         "Safari",
			BrowserOS:           "iOS",
			CreatedAt:           now.Add(-time.Hour),
			ExpiresAt:           deadline,
			AuthStateGeneration: user.AuthStateGeneration,
			OTPConfigGeneration: user.OTPConfigGeneration,
		}

		datamocks.ExpectRunInTransactionRerun(db, tx)
		db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(7)).Return(user, nil).Once()
		db.EXPECT().GetRememberedBrowsersByUserIDForUpdate(ctx, tx, int64(7)).Return([]record.RememberedBrowser{row}, nil).Once()
		db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(7)).Return(user, nil).Once()
		db.EXPECT().GetRememberedBrowsersByUserIDForUpdate(ctx, tx, int64(7)).Return([]record.RememberedBrowser{row}, nil).Once()

		// Attempt 1 samples 1 microsecond before expiry (active); attempt 2 samples at exact expiry (expired).
		samples := []time.Time{now, deadline}
		sampleIdx := 0
		entries, err := ListActiveEntries(ctx, db, ListRequest{
			UserID: 7,
			Policy: policy,
			Now: func() time.Time {
				ts := samples[sampleIdx]
				sampleIdx++
				return ts
			},
		})
		require.NoError(t, err)
		assert.Equal(t, 2, sampleIdx, "clock must be sampled once per attempt")
		assert.NotNil(t, entries)
		assert.Empty(t, entries, "attempt 2 reaching exact expiry must return empty rather than attempt 1's active row")
	})

	t.Run("ListOrderByIDAsc sorts active entries by ascending internal numeric ID independently of creation order", func(t *testing.T) {
		t.Parallel()
		tx := new(sql.Tx)
		db := datamocks.NewDatabase(t)
		user := testEligibleUser(7)
		base := now.Add(-6 * time.Hour)
		// Rows returned in newest-first SQL order (created_at DESC, id DESC):
		// ID 10 (newest), ID 30 (tied, higher ID), ID 20 (tied, lower ID), ID 25 (oldest).
		// Neither newest-first (10, 30, 20, 25) nor its reverse (25, 20, 30, 10) matches
		// ascending numeric ID order (10, 20, 25, 30).
		rows := []record.RememberedBrowser{
			{
				ID: 10, UserID: 7, ManagementID: testCanonicalManagementID('1'),
				BrowserName: "ID10-Newest", BrowserOS: "Linux",
				CreatedAt: base.Add(3 * time.Hour), ExpiresAt: now.Add(10 * 24 * time.Hour),
				AuthStateGeneration: user.AuthStateGeneration, OTPConfigGeneration: user.OTPConfigGeneration,
			},
			{
				ID: 30, UserID: 7, ManagementID: testCanonicalManagementID('3'),
				BrowserName: "ID30-TieHigh", BrowserOS: "iOS",
				CreatedAt: base.Add(2 * time.Hour), ExpiresAt: now.Add(10 * 24 * time.Hour),
				AuthStateGeneration: user.AuthStateGeneration, OTPConfigGeneration: user.OTPConfigGeneration,
			},
			{
				ID: 20, UserID: 7, ManagementID: testCanonicalManagementID('2'),
				BrowserName: "ID20-TieLow", BrowserOS: "macOS",
				CreatedAt: base.Add(2 * time.Hour), ExpiresAt: now.Add(10 * 24 * time.Hour),
				AuthStateGeneration: user.AuthStateGeneration, OTPConfigGeneration: user.OTPConfigGeneration,
			},
			{
				ID: 25, UserID: 7, ManagementID: testCanonicalManagementID('4'),
				BrowserName: "ID25-Oldest", BrowserOS: "Windows",
				CreatedAt: base.Add(1 * time.Hour), ExpiresAt: now.Add(10 * 24 * time.Hour),
				AuthStateGeneration: user.AuthStateGeneration, OTPConfigGeneration: user.OTPConfigGeneration,
			},
			{
				ID: 5, UserID: 7, ManagementID: testCanonicalManagementID('5'),
				BrowserName: "ID5-Expired", BrowserOS: "Linux",
				CreatedAt: base, ExpiresAt: now.Add(-time.Second),
				AuthStateGeneration: user.AuthStateGeneration, OTPConfigGeneration: user.OTPConfigGeneration,
			},
		}

		db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(7)).Return(user, nil).Once()
		db.EXPECT().GetRememberedBrowsersByUserIDForUpdate(ctx, tx, int64(7)).Return(rows, nil).Once()

		entries, err := ListActiveEntriesTx(ctx, db, tx, ListRequest{
			UserID: 7,
			Policy: policy,
			Order:  ListOrderByIDAsc,
			Now:    fixedClock(now),
		})
		require.NoError(t, err)
		require.Len(t, entries, 4)
		assert.Equal(t,
			[]string{"ID10-Newest", "ID20-TieLow", "ID25-Oldest", "ID30-TieHigh"},
			[]string{entries[0].BrowserName, entries[1].BrowserName, entries[2].BrowserName, entries[3].BrowserName},
		)

		// Default ListOrderNewestFirst preserves the newest-first input order.
		dbDefault := datamocks.NewDatabase(t)
		dbDefault.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(7)).Return(user, nil).Once()
		dbDefault.EXPECT().GetRememberedBrowsersByUserIDForUpdate(ctx, tx, int64(7)).Return(rows, nil).Once()
		defaultEntries, err := ListActiveEntriesTx(ctx, dbDefault, tx, ListRequest{
			UserID: 7,
			Policy: policy,
			Now:    fixedClock(now),
		})
		require.NoError(t, err)
		require.Len(t, defaultEntries, 4)
		assert.Equal(t,
			[]string{"ID10-Newest", "ID30-TieHigh", "ID20-TieLow", "ID25-Oldest"},
			[]string{defaultEntries[0].BrowserName, defaultEntries[1].BrowserName, defaultEntries[2].BrowserName, defaultEntries[3].BrowserName},
		)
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
		tx := new(sql.Tx)
		db := datamocks.NewDatabase(t)

		datamocks.ExpectRunInTransactionRerun(db, tx)
		db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(7)).Return(testEligibleUser(7), nil).Once()
		db.EXPECT().DeleteRememberedBrowserByUserIDAndManagementID(ctx, tx, int64(7), validID).Return(true, nil).Once()
		db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(7)).Return(testEligibleUser(7), nil).Once()
		db.EXPECT().DeleteRememberedBrowserByUserIDAndManagementID(ctx, tx, int64(7), validID).Return(false, nil).Once()

		res, err := ForgetOne(ctx, db, 7, validID)
		require.NoError(t, err)
		assert.Equal(t, ForgetOneResult{}, res, "rerun that deleted nothing must not inherit aborted attempt's Changed=true")

		// Failure after attempt 1 succeeded must return zero result and the error.
		dbFail := datamocks.NewDatabase(t)
		txFail := new(sql.Tx)
		commitErr := errors.New("commit failed")
		datamocks.ExpectRunInTransactionThenFail(dbFail, txFail, commitErr)
		dbFail.EXPECT().GetUserByIDForUpdate(ctx, txFail, int64(7)).Return(testEligibleUser(7), nil).Once()
		dbFail.EXPECT().DeleteRememberedBrowserByUserIDAndManagementID(ctx, txFail, int64(7), validID).Return(true, nil).Once()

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
		tx := new(sql.Tx)
		db := datamocks.NewDatabase(t)

		datamocks.ExpectRunInTransactionRerun(db, tx)
		db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(7)).Return(testEligibleUser(7), nil).Once()
		db.EXPECT().DeleteRememberedBrowsersByUserID(ctx, tx, int64(7)).Return(int64(4), nil).Once()
		db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(7)).Return(testEligibleUser(7), nil).Once()
		db.EXPECT().DeleteRememberedBrowsersByUserID(ctx, tx, int64(7)).Return(int64(0), nil).Once()

		res, err := ForgetAll(ctx, db, 7)
		require.NoError(t, err)
		assert.Equal(t, ForgetAllResult{}, res)

		dbFail := datamocks.NewDatabase(t)
		txFail := new(sql.Tx)
		commitErr := errors.New("commit failed")
		datamocks.ExpectRunInTransactionThenFail(dbFail, txFail, commitErr)
		dbFail.EXPECT().GetUserByIDForUpdate(ctx, txFail, int64(7)).Return(testEligibleUser(7), nil).Once()
		dbFail.EXPECT().DeleteRememberedBrowsersByUserID(ctx, txFail, int64(7)).Return(int64(2), nil).Once()

		resFail, err := ForgetAll(ctx, dbFail, 7)
		require.ErrorIs(t, err, commitErr)
		assert.Equal(t, ForgetAllResult{}, resFail)
	})
}
