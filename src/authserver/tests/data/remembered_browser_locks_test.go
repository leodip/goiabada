package datatests

import (
	"context"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetSettingsByIDForShare(t *testing.T) {
	ctx := context.Background()
	settings := createTestSettings(t)

	plain, err := database.GetSettingsByID(ctx, nil, settings.ID)
	require.NoError(t, err)
	require.NotNil(t, plain)

	tx := beginTx(t)
	held, err := database.GetSettingsByIDForShare(ctx, tx, settings.ID)
	require.NoError(t, err)
	assert.Equal(t, plain, held, "shared read returns the same row as GetSettingsByID")

	missing, err := database.GetSettingsByIDForShare(ctx, tx, settings.ID+1_000_000)
	require.NoError(t, err)
	assert.Nil(t, missing)
	require.NoError(t, database.CommitTransaction(ctx, tx))

	_, err = database.GetSettingsByIDForShare(ctx, nil, settings.ID)
	require.Error(t, err, "nil transaction must be refused")

	after, err := database.GetSettingsByID(ctx, nil, settings.ID)
	require.NoError(t, err)
	require.NotNil(t, after)
	assert.True(t, plain.UpdatedAt.Time.Equal(after.UpdatedAt.Time),
		"shared policy read must not modify settings.updated_at: before=%v after=%v", plain.UpdatedAt.Time, after.UpdatedAt.Time)
}

func TestGetSettingsByIDForShare_MultiConnection(t *testing.T) {
	skipWhereTransactionsCannotOverlap(t)
	runSharedSettingsLockChecks(t, database, secondDatabase(t))
}

func TestGetSettingsByIDForShare_MultiConnection_RCSI(t *testing.T) {
	f := rcsiDatabase(t)
	runSharedSettingsLockChecks(t, f.primary, f.secondary)
}

func runSharedSettingsLockChecks(t *testing.T, db data.Database, other data.Database) {
	t.Run("two shared readers do not wait for each other", func(t *testing.T) {
		ctx := context.Background()
		settings := createTestSettingsOn(t, db)

		first, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), first) })

		got1, err := db.GetSettingsByIDForShare(ctx, first, settings.ID)
		require.NoError(t, err)
		require.NotNil(t, got1)

		second, err := other.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = other.RollbackTransaction(context.Background(), second) })

		bounded, cancel := context.WithTimeout(ctx, blockedCeiling)
		defer cancel()
		got2, err := other.GetSettingsByIDForShare(bounded, second, settings.ID)
		require.NoError(t, err, "second shared policy read must proceed while first holds shared lock")
		require.NotNil(t, got2)
		assert.Equal(t, settings.ID, got2.ID)
	})

	t.Run("shared reader blocks exclusive AcquireSettingsRow writer until commit", func(t *testing.T) {
		ctx := context.Background()
		settings := createTestSettingsOn(t, db)

		user := &record.User{Enabled: true, Subject: fake.UUID(), Email: fake.Email()}
		t.Cleanup(func() {
			if user.ID != 0 {
				_ = db.DeleteUser(context.Background(), nil, user.ID)
			}
		})
		holder, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), holder) })

		_, err = db.GetSettingsByIDForShare(ctx, holder, settings.ID)
		require.NoError(t, err)
		// An email-only signup still in progress must count against a switch to
		// username sign-in, including on MySQL under repeatable read.
		before, err := db.CountIdentifiers(ctx, holder)
		require.NoError(t, err)
		require.NoError(t, db.CreateUser(ctx, holder, user))

		var after *record.IdentifierCounts
		writer := goBlocked(t, "AcquireSettingsRow waiting behind shared reader", holder, func(reached func()) error {
			tx, txErr := other.BeginTransaction(ctx)
			if txErr != nil {
				reached()
				return txErr
			}
			defer func() { _ = other.RollbackTransaction(context.Background(), tx) }()
			reached()
			if acqErr := other.AcquireSettingsRow(ctx, tx, settings.ID); acqErr != nil {
				return acqErr
			}
			var countErr error
			after, countErr = other.CountIdentifiers(ctx, tx)
			if countErr != nil {
				return countErr
			}
			return other.CommitTransaction(ctx, tx)
		})
		writer.requireBlocked(t)
		writer.requireStillWaiting(t)

		require.NoError(t, db.CommitTransaction(ctx, holder))
		require.NoError(t, writer.await(t))
		require.Equal(t, before.MissingUsername+1, after.MissingUsername)
	})

	t.Run("exclusive settings writer blocks shared reader until commit and reader sees committed change", func(t *testing.T) {
		ctx := context.Background()
		settings := createTestSettingsOn(t, db)

		holder, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), holder) })

		require.NoError(t, db.AcquireSettingsRow(ctx, holder, settings.ID))
		stored, err := db.GetSettingsByID(ctx, holder, settings.ID)
		require.NoError(t, err)
		stored.AppName = "CommittedPolicyUpdate"
		require.NoError(t, db.UpdateSettings(ctx, holder, stored))

		type readResult struct {
			appName string
			err     error
		}
		reader := goBlocked(t, "GetSettingsByIDForShare waiting behind exclusive writer", holder, func(reached func()) readResult {
			tx, txErr := other.BeginTransaction(ctx)
			if txErr != nil {
				reached()
				return readResult{err: txErr}
			}
			defer func() { _ = other.RollbackTransaction(context.Background(), tx) }()
			reached()
			got, readErr := other.GetSettingsByIDForShare(ctx, tx, settings.ID)
			if readErr != nil {
				return readResult{err: readErr}
			}
			return readResult{appName: got.AppName}
		})
		reader.requireBlocked(t)
		reader.requireStillWaiting(t)

		require.NoError(t, db.CommitTransaction(ctx, holder))
		res := reader.await(t)
		require.NoError(t, res.err)
		assert.Equal(t, "CommittedPolicyUpdate", res.appName, "shared read after wait must see committed settings update")
	})
}

func TestGetClientByIDForPolicyShare(t *testing.T) {
	ctx := context.Background()
	client := createTestClient(t)

	plain, err := database.GetClientByID(ctx, nil, client.ID)
	require.NoError(t, err)
	require.NotNil(t, plain)

	tx := beginTx(t)
	held, err := database.GetClientByIDForPolicyShare(ctx, tx, client.ID)
	require.NoError(t, err)
	assert.Equal(t, plain, held, "shared policy read returns the same row as GetClientByID")

	missing, err := database.GetClientByIDForPolicyShare(ctx, tx, client.ID+1_000_000)
	require.NoError(t, err)
	assert.Nil(t, missing)
	require.NoError(t, database.CommitTransaction(ctx, tx))

	_, err = database.GetClientByIDForPolicyShare(ctx, nil, client.ID)
	require.Error(t, err, "nil transaction must be refused")

	after, err := database.GetClientByID(ctx, nil, client.ID)
	require.NoError(t, err)
	require.NotNil(t, after)
	assert.True(t, plain.UpdatedAt.Time.Equal(after.UpdatedAt.Time),
		"shared policy read must not modify clients.updated_at: before=%v after=%v", plain.UpdatedAt.Time, after.UpdatedAt.Time)
}

func TestGetClientByIDForPolicyShare_BlocksNonKeyWriterAndAllowsReaders(t *testing.T) {
	skipWhereTransactionsCannotOverlap(t)
	runSharedClientPolicyLockChecks(t, database, secondDatabase(t))
}

func TestGetClientByIDForPolicyShare_BlocksNonKeyWriterAndAllowsReaders_RCSI(t *testing.T) {
	f := rcsiDatabase(t)
	runSharedClientPolicyLockChecks(t, f.primary, f.secondary)
}

func runSharedClientPolicyLockChecks(t *testing.T, db data.Database, other data.Database) {
	t.Run("two shared client policy readers do not wait for each other", func(t *testing.T) {
		ctx := context.Background()
		client := createTestClientOn(t, db)

		first, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), first) })

		got1, err := db.GetClientByIDForPolicyShare(ctx, first, client.ID)
		require.NoError(t, err)
		require.NotNil(t, got1)

		second, err := other.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = other.RollbackTransaction(context.Background(), second) })

		bounded, cancel := context.WithTimeout(ctx, blockedCeiling)
		defer cancel()
		got2, err := other.GetClientByIDForPolicyShare(bounded, second, client.ID)
		require.NoError(t, err, "second shared client policy read must proceed while first holds shared lock")
		require.NotNil(t, got2)
		assert.Equal(t, client.ID, got2.ID)
	})

	t.Run("shared client policy reader blocks AcquireClientRow writer until commit", func(t *testing.T) {
		ctx := context.Background()
		client := createTestClientOn(t, db)

		holder, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), holder) })

		_, err = db.GetClientByIDForPolicyShare(ctx, holder, client.ID)
		require.NoError(t, err)

		writer := goBlocked(t, "AcquireClientRow waiting behind GetClientByIDForPolicyShare", holder, func(reached func()) error {
			tx, txErr := other.BeginTransaction(ctx)
			if txErr != nil {
				reached()
				return txErr
			}
			defer func() { _ = other.RollbackTransaction(context.Background(), tx) }()
			reached()
			if acqErr := other.AcquireClientRow(ctx, tx, client.ID); acqErr != nil {
				return acqErr
			}
			return other.CommitTransaction(ctx, tx)
		})
		writer.requireBlocked(t)
		writer.requireStillWaiting(t)

		require.NoError(t, db.CommitTransaction(ctx, holder))
		require.NoError(t, writer.await(t))
	})

	t.Run("exclusive client writer blocks shared client policy reader until commit and reader sees committed change", func(t *testing.T) {
		ctx := context.Background()
		client := createTestClientOn(t, db)

		holder, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), holder) })

		require.NoError(t, db.AcquireClientRow(ctx, holder, client.ID))
		stored, err := db.GetClientByID(ctx, holder, client.ID)
		require.NoError(t, err)
		stored.Description = "UpdatedClientPolicy"
		require.NoError(t, db.UpdateClient(ctx, holder, stored))

		type readResult struct {
			desc string
			err  error
		}
		reader := goBlocked(t, "GetClientByIDForPolicyShare waiting behind AcquireClientRow", holder, func(reached func()) readResult {
			tx, txErr := other.BeginTransaction(ctx)
			if txErr != nil {
				reached()
				return readResult{err: txErr}
			}
			defer func() { _ = other.RollbackTransaction(context.Background(), tx) }()
			reached()
			got, readErr := other.GetClientByIDForPolicyShare(ctx, tx, client.ID)
			if readErr != nil {
				return readResult{err: readErr}
			}
			return readResult{desc: got.Description}
		})
		reader.requireBlocked(t)
		reader.requireStillWaiting(t)

		require.NoError(t, db.CommitTransaction(ctx, holder))
		res := reader.await(t)
		require.NoError(t, res.err)
		assert.Equal(t, "UpdatedClientPolicy", res.desc)
	})
}

func TestRememberedBrowser_AcquireLocksTx_InCallersTransaction(t *testing.T) {
	ctx := context.Background()
	userA := createTestUser(t)
	userB := createEligibleOTPUserOn(t, database)
	settings := createTestSettings(t)
	client := createTestClient(t)

	reloadedB := userB

	settingsBefore, err := database.GetSettingsByID(ctx, nil, settings.ID)
	require.NoError(t, err)
	clientBefore, err := database.GetClientByID(ctx, nil, client.ID)
	require.NoError(t, err)

	t.Run("sorted users, unclaimed OTP, and unchanged settings and client timestamps", func(t *testing.T) {
		tx := beginTx(t)
		acquired, acqErr := rememberedbrowser.AcquireLocksTx(ctx, database, tx, rememberedbrowser.LockRequest{
			UserIDs:        []int64{userB.ID, userA.ID},
			SettingsID:     settings.ID,
			ClientID:       client.ID,
			Level2Evidence: signinmethods.Level2Evidence{Claimed: false},
		})
		require.NoError(t, acqErr)
		require.NoError(t, database.CommitTransaction(ctx, tx))

		wantOrder := []int64{userA.ID, userB.ID}
		if userB.ID < userA.ID {
			wantOrder = []int64{userB.ID, userA.ID}
		}
		assert.Equal(t, wantOrder, acquired.UserOrder)
		require.NotNil(t, acquired.User(userA.ID))
		require.NotNil(t, acquired.User(userB.ID))
		require.NotNil(t, acquired.Settings)
		require.NotNil(t, acquired.Client)

		settingsAfter, reloadErr := database.GetSettingsByID(ctx, nil, settings.ID)
		require.NoError(t, reloadErr)
		assert.True(t, settingsBefore.UpdatedAt.Time.Equal(settingsAfter.UpdatedAt.Time),
			"AcquireLocksTx must not modify settings.updated_at")

		clientAfter, reloadErr := database.GetClientByID(ctx, nil, client.ID)
		require.NoError(t, reloadErr)
		assert.True(t, clientBefore.UpdatedAt.Time.Equal(clientAfter.UpdatedAt.Time),
			"AcquireLocksTx must not modify clients.updated_at")
	})

	t.Run("claimed OTP recheck accepts current generation and refuses stale generation", func(t *testing.T) {
		currentGen := reloadedB.Level2Generation
		tx := beginTx(t)
		acquired, acqErr := rememberedbrowser.AcquireLocksTx(ctx, database, tx, rememberedbrowser.LockRequest{
			UserIDs:              []int64{userB.ID},
			SettingsID:           settings.ID,
			ClientID:             client.ID,
			Level2EvidenceUserID: userB.ID,
			Level2Evidence:       signinmethods.Level2Evidence{Claimed: true, Generation: &currentGen},
		})
		require.NoError(t, acqErr)
		require.NotNil(t, acquired.Settings)
		require.NotNil(t, acquired.Client)
		require.NoError(t, database.RollbackTransaction(ctx, tx))

		staleGen := currentGen - 1
		tx2 := beginTx(t)
		_, acqErr = rememberedbrowser.AcquireLocksTx(ctx, database, tx2, rememberedbrowser.LockRequest{
			UserIDs:              []int64{userB.ID},
			SettingsID:           settings.ID,
			ClientID:             client.ID,
			Level2EvidenceUserID: userB.ID,
			Level2Evidence:       signinmethods.Level2Evidence{Claimed: true, Generation: &staleGen},
		})
		require.ErrorIs(t, acqErr, signinmethods.ErrLevel2EvidenceStale)
		require.NoError(t, database.RollbackTransaction(ctx, tx2))
	})
}

func TestRememberedBrowser_AcquireLocksTx_CurrentReadsAfterWaits(t *testing.T) {
	skipWhereTransactionsCannotOverlap(t)
	runAcquireLocksWaitChecks(t, database, secondDatabase(t))
}

func TestRememberedBrowser_AcquireLocksTx_CurrentReadsAfterWaits_RCSI(t *testing.T) {
	f := rcsiDatabase(t)
	runAcquireLocksWaitChecks(t, f.primary, f.secondary)
}

func runAcquireLocksWaitChecks(t *testing.T, db data.Database, other data.Database) {
	t.Run("waits on ascending lower user lock first, sees committed user/settings/client updates and committed forget on MySQL", func(t *testing.T) {
		ctx := context.Background()
		u1 := createTestUserOn(t, db)
		u2 := createTestUserOn(t, db)
		lowUser, highUser := u1, u2
		if u2.ID < u1.ID {
			lowUser, highUser = u2, u1
		}
		settings := createTestSettingsOn(t, db)
		client := createTestClientOn(t, db)

		now := time.Date(2026, 9, 1, 10, 0, 0, 0, time.UTC)
		entry, secret := newTestRememberedBrowser(highUser.ID, now)
		entry.AuthStateGeneration = highUser.AuthStateGeneration
		entry.Level2Generation = highUser.Level2Generation
		require.NoError(t, db.CreateRememberedBrowser(ctx, nil, entry, secret.Digest()))

		// Holder locks lowUser, updates lowUser's auth_state_generation, updates settings and client,
		// and forgets highUser's remembered browser — all before committing.
		holder, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), holder) })

		newLowGen, err := db.IncrementUserAuthStateGeneration(ctx, holder, lowUser.ID)
		require.NoError(t, err)
		require.NoError(t, db.AcquireSettingsRow(ctx, holder, settings.ID))
		storedSettings, err := db.GetSettingsByID(ctx, holder, settings.ID)
		require.NoError(t, err)
		storedSettings.AppName = "PostWaitSettings"
		require.NoError(t, db.UpdateSettings(ctx, holder, storedSettings))

		require.NoError(t, db.AcquireClientRow(ctx, holder, client.ID))
		storedClient, err := db.GetClientByID(ctx, holder, client.ID)
		require.NoError(t, err)
		storedClient.Description = "PostWaitClient"
		require.NoError(t, db.UpdateClient(ctx, holder, storedClient))

		deleted, err := db.DeleteRememberedBrowserByUserIDAndManagementID(ctx, holder, highUser.ID, entry.ManagementID)
		require.NoError(t, err)
		require.True(t, deleted)

		type outcome struct {
			acquired   rememberedbrowser.AcquiredLocks
			rowsAfter  []record.RememberedBrowser
			plainAfter []record.RememberedBrowser
			err        error
		}
		// Pass user IDs in DESCENDING order (highUser, lowUser) with NO OTP claim: AcquireLocksTx
		// must sort them and block on lowUser first, then read current user/settings/client and
		// leave MySQL's snapshot unfixed so later reads of remembered_browsers see the forget.
		waiter := goBlocked(t, "AcquireLocksTx waiting on lower user id", holder, func(reached func()) outcome {
			tx, txErr := other.BeginTransaction(ctx)
			if txErr != nil {
				reached()
				return outcome{err: txErr}
			}
			defer func() { _ = other.RollbackTransaction(context.Background(), tx) }()
			reached()
			acq, acqErr := rememberedbrowser.AcquireLocksTx(ctx, other, tx, rememberedbrowser.LockRequest{
				UserIDs:        []int64{highUser.ID, lowUser.ID},
				SettingsID:     settings.ID,
				ClientID:       client.ID,
				Level2Evidence: signinmethods.Level2Evidence{Claimed: false},
			})
			if acqErr != nil {
				return outcome{err: acqErr}
			}
			rowsLocked, listErr := other.GetRememberedBrowsersByUserIDForUpdate(ctx, tx, highUser.ID)
			if listErr != nil {
				return outcome{err: listErr}
			}
			rowsPlain, plainErr := other.GetRememberedBrowsersByUserID(ctx, tx, highUser.ID)
			if plainErr != nil {
				return outcome{err: plainErr}
			}
			return outcome{acquired: acq, rowsAfter: rowsLocked, plainAfter: rowsPlain}
		})
		waiter.requireBlocked(t)
		waiter.requireStillWaiting(t)

		require.NoError(t, db.CommitTransaction(ctx, holder))
		res := waiter.await(t)
		require.NoError(t, res.err)

		assert.Equal(t, []int64{lowUser.ID, highUser.ID}, res.acquired.UserOrder)
		require.NotNil(t, res.acquired.User(lowUser.ID))
		assert.Equal(t, newLowGen, res.acquired.User(lowUser.ID).AuthStateGeneration, "must see generation committed during wait")
		require.NotNil(t, res.acquired.Settings)
		assert.Equal(t, "PostWaitSettings", res.acquired.Settings.AppName, "must see settings committed during wait")
		require.NotNil(t, res.acquired.Client)
		assert.Equal(t, "PostWaitClient", res.acquired.Client.Description, "must see client committed during wait")
		assert.Empty(t, res.rowsAfter, "locked entry read after wait must see committed forget")
		assert.Empty(t, res.plainAfter, "ordinary entry read after locking waits must see committed forget even on MySQL")
	})

	t.Run("user without OTP claim still holds user lock blocking concurrent credential writer until commit", func(t *testing.T) {
		ctx := context.Background()
		user := createTestUserOn(t, db)

		holder, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), holder) })

		_, err = rememberedbrowser.AcquireLocksTx(ctx, db, holder, rememberedbrowser.LockRequest{
			UserIDs:        []int64{user.ID},
			Level2Evidence: signinmethods.Level2Evidence{Claimed: false},
		})
		require.NoError(t, err)

		writer := goBlocked(t, "IncrementUserAuthStateGeneration blocked by unclaimed AcquireLocksTx", holder, func(reached func()) error {
			tx, txErr := other.BeginTransaction(ctx)
			if txErr != nil {
				reached()
				return txErr
			}
			defer func() { _ = other.RollbackTransaction(context.Background(), tx) }()
			reached()
			if _, incErr := other.IncrementUserAuthStateGeneration(ctx, tx, user.ID); incErr != nil {
				return incErr
			}
			return other.CommitTransaction(ctx, tx)
		})
		writer.requireBlocked(t)
		writer.requireStillWaiting(t)

		require.NoError(t, db.CommitTransaction(ctx, holder))
		require.NoError(t, writer.await(t))
	})
}
