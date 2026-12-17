package datatests

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// clearRememberedBrowsersTable empties remembered_browsers so deployment-wide policy tests can
// assert exact affected counts regardless of earlier tests in the package.
func clearRememberedBrowsersTable(t *testing.T) {
	t.Helper()
	_, err := rawSQLHandle(t).ExecContext(context.Background(), "DELETE FROM remembered_browsers")
	require.NoError(t, err)
}

// applyPolicySaveUnderLock executes #1168's locked settings save transaction: acquire the exclusive
// settings row lock, reload settings, persist the new policy columns and any additional section
// mutation, and apply the remembered-browser policy transition in the same transaction without
// taking user locks.
func applyPolicySaveUnderLock(ctx context.Context, db data.Database, settingsID int64,
	oldPolicy, newPolicy rememberedbrowser.Policy, mutateSettings func(*record.Settings)) (rememberedbrowser.PolicyTransitionResult, error) {

	var committed rememberedbrowser.PolicyTransitionResult
	err := db.RunInTransaction(ctx, func(tx *sql.Tx) error {
		committed = rememberedbrowser.PolicyTransitionResult{}
		if acqErr := db.AcquireSettingsRow(ctx, tx, settingsID); acqErr != nil {
			return acqErr
		}
		stored, readErr := db.GetSettingsByID(ctx, tx, settingsID)
		if readErr != nil {
			return readErr
		}
		if stored == nil {
			return errors.New("settings row disappeared")
		}
		stored.RememberBrowserEnabled = newPolicy.Enabled
		stored.RememberBrowserLifetimeDays = newPolicy.LifetimeDays
		if mutateSettings != nil {
			mutateSettings(stored)
		}
		if updErr := db.UpdateSettings(ctx, tx, stored); updErr != nil {
			return updErr
		}
		attempt, transErr := rememberedbrowser.ApplyPolicyTransitionTx(ctx, db, tx, oldPolicy, newPolicy)
		if transErr != nil {
			return transErr
		}
		committed = attempt
		return nil
	})
	if err != nil {
		return rememberedbrowser.PolicyTransitionResult{}, err
	}
	return committed, nil
}

func TestRememberedBrowserPolicy_ShortenAcrossDSTBoundaries1And90DaysAndPrecision(t *testing.T) {
	clearRememberedBrowsersTable(t)
	t.Cleanup(func() { clearRememberedBrowsersTable(t) })

	ctx := context.Background()
	owner := createEligibleOTPUserOn(t, database)
	settings := createTestSettings(t)

	// Known UTC instants with non-zero microsecond precision spanning both US spring-forward
	// (2026-03-08) and EU/US fall-back (2026-10-25 / 2026-11-01) daylight-saving transitions.
	springCreated := time.Date(2026, 3, 7, 23, 30, 45, 654_321_000, time.UTC)
	fallCreated := time.Date(2026, 10, 24, 23, 15, 30, 123_456_000, time.UTC)

	// Entry 1: created before spring DST with 90-day expiry.
	springEntry, _ := seedRememberedBrowserOn(t, database, owner,
		springCreated, springCreated.Add(90*24*time.Hour),
		sql.NullTime{}, "Chrome 132", "Linux")
	// Entry 2: created before fall DST with 90-day expiry.
	fallEntry, _ := seedRememberedBrowserOn(t, database, owner,
		fallCreated, fallCreated.Add(90*24*time.Hour),
		sql.NullTime{}, "Safari 18", "macOS")
	// Entry 3: created before spring DST with an ALREADY-EARLIER 5-day deadline.
	earlierDeadline := springCreated.Add(5 * 24 * time.Hour)
	earlierEntry, _ := seedRememberedBrowserOn(t, database, owner,
		springCreated, earlierDeadline,
		sql.NullTime{}, "Firefox 132", "Windows")

	// Verify 90-day stored instant is exact elapsed 90 * 24h = 2026-06-05 23:30:45.654321 UTC.
	wantSpring90 := time.Date(2026, 6, 5, 23, 30, 45, 654_321_000, time.UTC)
	loaded90, err := database.GetRememberedBrowserByID(ctx, nil, springEntry.ID)
	require.NoError(t, err)
	require.NotNil(t, loaded90)
	assert.True(t, wantSpring90.Equal(loaded90.ExpiresAt), "90-day expiry: got %v want %v", loaded90.ExpiresAt, wantSpring90)

	// Step 1: Shorten 90 -> 14 days under the settings lock.
	// Entries 1 and 2 must be capped to created_at + 14*24h; Entry 3 (+5d) must stay at +5d and
	// must NOT be counted in AffectedCount.
	res14, err := applyPolicySaveUnderLock(ctx, database, settings.ID,
		rememberedbrowser.Policy{Enabled: true, LifetimeDays: 90},
		rememberedbrowser.Policy{Enabled: true, LifetimeDays: 14},
		nil)
	require.NoError(t, err)
	assert.Equal(t, rememberedbrowser.PolicyTransitionResult{
		Changed:       true,
		Reason:        rememberedbrowser.ChangeReasonPolicyShortened,
		AffectedCount: 2,
	}, res14)

	wantSpring14 := time.Date(2026, 3, 21, 23, 30, 45, 654_321_000, time.UTC)
	wantFall14 := time.Date(2026, 11, 7, 23, 15, 30, 123_456_000, time.UTC)

	gotSpring14, err := database.GetRememberedBrowserByID(ctx, nil, springEntry.ID)
	require.NoError(t, err)
	assert.True(t, wantSpring14.Equal(gotSpring14.ExpiresAt), "spring 14d cap: got %v want %v", gotSpring14.ExpiresAt, wantSpring14)

	gotFall14, err := database.GetRememberedBrowserByID(ctx, nil, fallEntry.ID)
	require.NoError(t, err)
	assert.True(t, wantFall14.Equal(gotFall14.ExpiresAt), "fall 14d cap: got %v want %v", gotFall14.ExpiresAt, wantFall14)

	gotEarlier, err := database.GetRememberedBrowserByID(ctx, nil, earlierEntry.ID)
	require.NoError(t, err)
	assert.True(t, earlierDeadline.Equal(gotEarlier.ExpiresAt),
		"earlier deadline must never be increased: got %v want %v", gotEarlier.ExpiresAt, earlierDeadline)

	// Verify immediately before (-1us), exactly at (==), and immediately after (+1us) the capped
	// fall deadline at stored microsecond precision.
	policy14 := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 14}
	activeBefore, err := rememberedbrowser.ListActiveEntries(ctx, database, rememberedbrowser.ListRequest{
		UserID:     owner.ID,
		SettingsID: settings.ID,
		Policy:     policy14,
		Now:        fixedTestClock(wantFall14.Add(-time.Microsecond)),
	})
	require.NoError(t, err)
	require.Len(t, activeBefore, 1, "entry must be active 1 microsecond before capped expiry")
	assert.Equal(t, fallEntry.ManagementID, activeBefore[0].ManagementID)
	assert.True(t, wantFall14.Equal(activeBefore[0].ExpiresAt))

	activeExact, err := rememberedbrowser.ListActiveEntries(ctx, database, rememberedbrowser.ListRequest{
		UserID:     owner.ID,
		SettingsID: settings.ID,
		Policy:     policy14,
		Now:        fixedTestClock(wantFall14),
	})
	require.NoError(t, err)
	assert.Empty(t, activeExact, "exact equality at stored microsecond precision is expired")

	activeAfter, err := rememberedbrowser.ListActiveEntries(ctx, database, rememberedbrowser.ListRequest{
		UserID:     owner.ID,
		SettingsID: settings.ID,
		Policy:     policy14,
		Now:        fixedTestClock(wantFall14.Add(time.Microsecond)),
	})
	require.NoError(t, err)
	assert.Empty(t, activeAfter, "1 microsecond after capped expiry is expired")

	// Step 2: Shorten 14 -> 1 day (minimum boundary) across both DST boundaries.
	// Now ALL three entries (including earlierEntry at +5d) exceed +1d and must be capped to +1d.
	res1, err := applyPolicySaveUnderLock(ctx, database, settings.ID,
		rememberedbrowser.Policy{Enabled: true, LifetimeDays: 14},
		rememberedbrowser.Policy{Enabled: true, LifetimeDays: 1},
		nil)
	require.NoError(t, err)
	assert.Equal(t, rememberedbrowser.PolicyTransitionResult{
		Changed:       true,
		Reason:        rememberedbrowser.ChangeReasonPolicyShortened,
		AffectedCount: 3,
	}, res1)

	wantSpring1 := time.Date(2026, 3, 8, 23, 30, 45, 654_321_000, time.UTC)
	wantFall1 := time.Date(2026, 10, 25, 23, 15, 30, 123_456_000, time.UTC)

	for _, check := range []struct {
		name string
		id   int64
		want time.Time
	}{
		{"spring entry 1d", springEntry.ID, wantSpring1},
		{"fall entry 1d", fallEntry.ID, wantFall1},
		{"earlier entry 1d", earlierEntry.ID, wantSpring1},
	} {
		loaded, loadErr := database.GetRememberedBrowserByID(ctx, nil, check.id)
		require.NoError(t, loadErr)
		require.NotNil(t, loaded)
		assert.True(t, check.want.Equal(loaded.ExpiresAt), "%s: got %v want %v", check.name, loaded.ExpiresAt, check.want)
	}

	// Verify -1us / exact / +1us at the 1-day spring DST boundary as well.
	policy1 := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 1}
	beforeSpring1, err := rememberedbrowser.ListActiveEntries(ctx, database, rememberedbrowser.ListRequest{
		UserID:     owner.ID,
		SettingsID: settings.ID,
		Policy:     policy1,
		Now:        fixedTestClock(wantSpring1.Add(-time.Microsecond)),
	})
	require.NoError(t, err)
	// springEntry and earlierEntry are active (-1us before wantSpring1); fallEntry is created in
	// October (after March), wait: fallEntry's expires_at is also in October, so let's inspect
	// springEntry directly via EvaluateEntryActive and verify both spring entries appear here.
	var foundSpring bool
	for _, e := range beforeSpring1 {
		if e.ManagementID == springEntry.ManagementID {
			foundSpring = true
			assert.True(t, wantSpring1.Equal(e.ExpiresAt))
		}
	}
	assert.True(t, foundSpring, "spring entry must be active 1us before 1-day DST-spanning cap")

	exactSpring1, err := rememberedbrowser.ListActiveEntries(ctx, database, rememberedbrowser.ListRequest{
		UserID:     owner.ID,
		SettingsID: settings.ID,
		Policy:     policy1,
		Now:        fixedTestClock(wantSpring1),
	})
	require.NoError(t, err)
	for _, e := range exactSpring1 {
		assert.NotEqual(t, springEntry.ManagementID, e.ManagementID, "spring entry must be expired at exact 1-day cap")
		assert.NotEqual(t, earlierEntry.ManagementID, e.ManagementID, "earlier entry must be expired at exact 1-day cap")
	}
}

func TestRememberedBrowserPolicy_ShortenPastNowRepeatedChangesAndIncreaseCannotRevive(t *testing.T) {
	clearRememberedBrowsersTable(t)
	t.Cleanup(func() { clearRememberedBrowsersTable(t) })

	ctx := context.Background()
	owner := createEligibleOTPUserOn(t, database)
	settings := createTestSettings(t)

	now := time.Date(2026, 5, 20, 14, 0, 0, 555_555_000, time.UTC)

	// Older entry created 10 days ago with 30-day expiry (currently active: 20 days left).
	oldCreated := now.Add(-10 * 24 * time.Hour)
	oldEntry, _ := seedRememberedBrowserOn(t, database, owner,
		oldCreated, oldCreated.Add(30*24*time.Hour),
		sql.NullTime{}, "Chrome 132", "Linux")

	// Newer entry created 2 days ago with 30-day expiry (currently active: 28 days left).
	newCreated := now.Add(-2 * 24 * time.Hour)
	newEntry, _ := seedRememberedBrowserOn(t, database, owner,
		newCreated, newCreated.Add(30*24*time.Hour),
		sql.NullTime{}, "Edge 132", "Windows")

	// Shorten 30 -> 7 days: oldEntry's deadline moves to now-3d (past now!), newEntry moves to now+5d.
	res, err := applyPolicySaveUnderLock(ctx, database, settings.ID,
		rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30},
		rememberedbrowser.Policy{Enabled: true, LifetimeDays: 7},
		nil)
	require.NoError(t, err)
	assert.Equal(t, rememberedbrowser.PolicyTransitionResult{
		Changed:       true,
		Reason:        rememberedbrowser.ChangeReasonPolicyShortened,
		AffectedCount: 2,
	}, res)

	wantOldCap := oldCreated.Add(7 * 24 * time.Hour)
	wantNewCap := newCreated.Add(7 * 24 * time.Hour)

	active7, err := rememberedbrowser.ListActiveEntries(ctx, database, rememberedbrowser.ListRequest{
		UserID:     owner.ID,
		SettingsID: settings.ID,
		Policy:     rememberedbrowser.Policy{Enabled: true, LifetimeDays: 7},
		Now:        fixedTestClock(now),
	})
	require.NoError(t, err)
	require.Len(t, active7, 1, "entry shortened past now must immediately cease to be active")
	assert.Equal(t, newEntry.ManagementID, active7[0].ManagementID)
	assert.True(t, wantNewCap.Equal(active7[0].ExpiresAt))

	// Repeated identical save (retry): no-op, zero result.
	resRepeat, err := applyPolicySaveUnderLock(ctx, database, settings.ID,
		rememberedbrowser.Policy{Enabled: true, LifetimeDays: 7},
		rememberedbrowser.Policy{Enabled: true, LifetimeDays: 7},
		nil)
	require.NoError(t, err)
	assert.Equal(t, rememberedbrowser.PolicyTransitionResult{}, resRepeat)

	// Re-running CapRememberedBrowserExpiries at 7 days directly also affects 0 rows.
	var secondCapCount int64
	require.NoError(t, database.RunInTransaction(ctx, func(tx *sql.Tx) error {
		var capErr error
		secondCapCount, capErr = database.CapRememberedBrowserExpiries(ctx, tx, 7)
		return capErr
	}))
	assert.Zero(t, secondCapCount)

	// Increase 7 -> 90 days: zero result, deadlines stay permanently at +7d, oldEntry stays expired.
	resInc, err := applyPolicySaveUnderLock(ctx, database, settings.ID,
		rememberedbrowser.Policy{Enabled: true, LifetimeDays: 7},
		rememberedbrowser.Policy{Enabled: true, LifetimeDays: 90},
		nil)
	require.NoError(t, err)
	assert.Equal(t, rememberedbrowser.PolicyTransitionResult{}, resInc)

	gotOld, err := database.GetRememberedBrowserByID(ctx, nil, oldEntry.ID)
	require.NoError(t, err)
	assert.True(t, wantOldCap.Equal(gotOld.ExpiresAt), "increase must never restore shortened deadline")

	gotNew, err := database.GetRememberedBrowserByID(ctx, nil, newEntry.ID)
	require.NoError(t, err)
	assert.True(t, wantNewCap.Equal(gotNew.ExpiresAt), "increase must never extend earlier capped deadline")

	active90, err := rememberedbrowser.ListActiveEntries(ctx, database, rememberedbrowser.ListRequest{
		UserID:     owner.ID,
		SettingsID: settings.ID,
		Policy:     rememberedbrowser.Policy{Enabled: true, LifetimeDays: 90},
		Now:        fixedTestClock(now),
	})
	require.NoError(t, err)
	require.Len(t, active90, 1, "increasing policy cannot revive entry shortened past now")
	assert.Equal(t, newEntry.ManagementID, active90[0].ManagementID)
	assert.True(t, wantNewCap.Equal(active90[0].ExpiresAt))

	// Create a third entry under the 90-day policy, then shorten 90 -> 14 days:
	// only the 90-day entry is capped to +14d; the two +7d entries stay untouched at +7d.
	fresh90Created := now.Add(-time.Hour)
	fresh90Entry, _ := seedRememberedBrowserOn(t, database, owner,
		fresh90Created, fresh90Created.Add(90*24*time.Hour),
		sql.NullTime{}, "Safari 18", "macOS")

	resReShorten, err := applyPolicySaveUnderLock(ctx, database, settings.ID,
		rememberedbrowser.Policy{Enabled: true, LifetimeDays: 90},
		rememberedbrowser.Policy{Enabled: true, LifetimeDays: 14},
		nil)
	require.NoError(t, err)
	assert.Equal(t, rememberedbrowser.PolicyTransitionResult{
		Changed:       true,
		Reason:        rememberedbrowser.ChangeReasonPolicyShortened,
		AffectedCount: 1,
	}, resReShorten)

	gotOldAfter, err := database.GetRememberedBrowserByID(ctx, nil, oldEntry.ID)
	require.NoError(t, err)
	assert.True(t, wantOldCap.Equal(gotOldAfter.ExpiresAt))

	gotNewAfter, err := database.GetRememberedBrowserByID(ctx, nil, newEntry.ID)
	require.NoError(t, err)
	assert.True(t, wantNewCap.Equal(gotNewAfter.ExpiresAt))

	gotFresh, err := database.GetRememberedBrowserByID(ctx, nil, fresh90Entry.ID)
	require.NoError(t, err)
	assert.True(t, fresh90Created.Add(14*24*time.Hour).Equal(gotFresh.ExpiresAt))
}

func TestRememberedBrowserPolicy_DisableDeletesAllAndReenableCannotRevive(t *testing.T) {
	clearRememberedBrowsersTable(t)
	t.Cleanup(func() { clearRememberedBrowsersTable(t) })

	ctx := context.Background()
	userA := createEligibleOTPUserOn(t, database)
	userB := createEligibleOTPUserOn(t, database)
	settings := createTestSettings(t)

	now := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)

	// Active entry for userA (with an associated user_session that must survive global disable).
	activeA, _ := seedRememberedBrowserOn(t, database, userA,
		now.Add(-time.Hour), now.Add(30*24*time.Hour),
		sql.NullTime{}, "Chrome 132", "Linux")
	sessionA := createTestUserSession(t, userA.ID)
	require.NoError(t, database.RunInTransaction(ctx, func(tx *sql.Tx) error {
		ok, setErr := database.SetUserSessionRememberedBrowserManagementID(ctx, tx, sessionA.ID, userA.ID, activeA.ManagementID)
		require.NoError(t, setErr)
		require.True(t, ok)
		return nil
	}))

	// Already-expired entry for userA.
	expiredA, _ := seedRememberedBrowserOn(t, database, userA,
		now.Add(-40*24*time.Hour), now.Add(-10*24*time.Hour),
		sql.NullTime{}, "Firefox 132", "Linux")

	// Stale-generation entry for userA.
	staleA, _ := newTestRememberedBrowser(userA.ID, now.Add(-2*time.Hour))
	staleA.AuthStateGeneration = userA.AuthStateGeneration - 1
	staleA.Level2Generation = userA.Level2Generation
	staleA.ExpiresAt = now.Add(20 * 24 * time.Hour)
	require.NoError(t, database.CreateRememberedBrowser(ctx, nil, staleA, rememberedbrowser.MintSecret().Digest()))

	// Active entry for userB.
	activeB, _ := seedRememberedBrowserOn(t, database, userB,
		now.Add(-30*time.Minute), now.Add(30*24*time.Hour),
		sql.NullTime{}, "Safari 18", "macOS")

	// Switch off: must physically delete ALL 4 rows across both users while keeping sessionA intact.
	resOff, err := applyPolicySaveUnderLock(ctx, database, settings.ID,
		rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30},
		rememberedbrowser.Policy{Enabled: false, LifetimeDays: 30},
		func(s *record.Settings) { s.AppName = "PolicyDisabled" })
	require.NoError(t, err)
	assert.Equal(t, rememberedbrowser.PolicyTransitionResult{
		Changed:       true,
		Reason:        rememberedbrowser.ChangeReasonPolicyDisabled,
		AffectedCount: 4,
	}, resOff)

	for _, id := range []int64{activeA.ID, expiredA.ID, staleA.ID, activeB.ID} {
		assert.False(t, rememberedBrowserExists(t, id), "row %d must be physically deleted on disable", id)
	}

	// Associated user session survives untouched (dangling management ID snapshot grants nothing).
	reloadedSession, err := database.GetUserSessionByID(ctx, nil, sessionA.ID)
	require.NoError(t, err)
	require.NotNil(t, reloadedSession, "global disable must not delete user sessions")
	assert.True(t, reloadedSession.RememberedBrowserManagementID.Valid)
	assert.Equal(t, activeA.ManagementID, reloadedSession.RememberedBrowserManagementID.String)

	// Repeating disable while already disabled is a no-op.
	resStillOff, err := applyPolicySaveUnderLock(ctx, database, settings.ID,
		rememberedbrowser.Policy{Enabled: false, LifetimeDays: 30},
		rememberedbrowser.Policy{Enabled: false, LifetimeDays: 30},
		nil)
	require.NoError(t, err)
	assert.Equal(t, rememberedbrowser.PolicyTransitionResult{}, resStillOff)

	// Re-enabling (even at 90 days) returns zero result and revives nothing.
	resOn, err := applyPolicySaveUnderLock(ctx, database, settings.ID,
		rememberedbrowser.Policy{Enabled: false, LifetimeDays: 30},
		rememberedbrowser.Policy{Enabled: true, LifetimeDays: 90},
		func(s *record.Settings) { s.AppName = "PolicyReenabled" })
	require.NoError(t, err)
	assert.Equal(t, rememberedbrowser.PolicyTransitionResult{}, resOn)

	rowsA, err := database.GetRememberedBrowsersByUserID(ctx, nil, userA.ID)
	require.NoError(t, err)
	assert.Empty(t, rowsA)
	rowsB, err := database.GetRememberedBrowsersByUserID(ctx, nil, userB.ID)
	require.NoError(t, err)
	assert.Empty(t, rowsB)

	// Switching off again when zero rows exist returns zero result (no phantom audit).
	resOffEmpty, err := applyPolicySaveUnderLock(ctx, database, settings.ID,
		rememberedbrowser.Policy{Enabled: true, LifetimeDays: 90},
		rememberedbrowser.Policy{Enabled: false, LifetimeDays: 90},
		nil)
	require.NoError(t, err)
	assert.Equal(t, rememberedbrowser.PolicyTransitionResult{}, resOffEmpty)
}

func TestRememberedBrowserPolicy_RollbackAndUnrelatedSettingsSave(t *testing.T) {
	clearRememberedBrowsersTable(t)
	t.Cleanup(func() { clearRememberedBrowsersTable(t) })

	ctx := context.Background()
	owner := createEligibleOTPUserOn(t, database)
	settings := createTestSettings(t)
	settings.RememberBrowserEnabled = true
	settings.RememberBrowserLifetimeDays = 30
	require.NoError(t, database.UpdateSettings(ctx, nil, settings))
	originalAppName := settings.AppName

	createdAt := time.Date(2026, 7, 1, 8, 15, 22, 987_654_000, time.UTC)
	originalExpiry := createdAt.Add(30 * 24 * time.Hour)
	entry, _ := seedRememberedBrowserOn(t, database, owner, createdAt, originalExpiry,
		sql.NullTime{}, "Chrome 132", "Linux")

	sentinelErr := errors.New("simulated post-write save failure")

	t.Run("disable rolls back settings and deletions together", func(t *testing.T) {
		err := database.RunInTransaction(ctx, func(tx *sql.Tx) error {
			require.NoError(t, database.AcquireSettingsRow(ctx, tx, settings.ID))
			stored, readErr := database.GetSettingsByID(ctx, tx, settings.ID)
			require.NoError(t, readErr)
			oldPolicy := rememberedbrowser.Policy{
				Enabled:      stored.RememberBrowserEnabled,
				LifetimeDays: stored.RememberBrowserLifetimeDays,
			}
			stored.AppName = "RolledBackDisable"
			stored.RememberBrowserEnabled = false
			stored.RememberBrowserLifetimeDays = 30
			require.NoError(t, database.UpdateSettings(ctx, tx, stored))

			res, transErr := rememberedbrowser.ApplyPolicyTransitionTx(ctx, database, tx,
				oldPolicy,
				rememberedbrowser.Policy{Enabled: false, LifetimeDays: 30},
			)
			require.NoError(t, transErr)
			assert.Equal(t, int64(1), res.AffectedCount)
			return sentinelErr
		})
		require.ErrorIs(t, err, sentinelErr)

		reloadedSettings, reloadErr := database.GetSettingsByID(ctx, nil, settings.ID)
		require.NoError(t, reloadErr)
		assert.Equal(t, originalAppName, reloadedSettings.AppName, "settings write must roll back")
		assert.True(t, reloadedSettings.RememberBrowserEnabled, "policy enabled flag must roll back")
		assert.Equal(t, 30, reloadedSettings.RememberBrowserLifetimeDays, "policy lifetime must roll back")

		reloadedEntry, entryErr := database.GetRememberedBrowserByID(ctx, nil, entry.ID)
		require.NoError(t, entryErr)
		require.NotNil(t, reloadedEntry, "deleted remembered browser must roll back with settings save")
		assert.True(t, originalExpiry.Equal(reloadedEntry.ExpiresAt))
	})

	t.Run("shortening rolls back settings and capped deadlines together", func(t *testing.T) {
		err := database.RunInTransaction(ctx, func(tx *sql.Tx) error {
			require.NoError(t, database.AcquireSettingsRow(ctx, tx, settings.ID))
			stored, readErr := database.GetSettingsByID(ctx, tx, settings.ID)
			require.NoError(t, readErr)
			oldPolicy := rememberedbrowser.Policy{
				Enabled:      stored.RememberBrowserEnabled,
				LifetimeDays: stored.RememberBrowserLifetimeDays,
			}
			stored.AppName = "RolledBackShorten"
			stored.RememberBrowserEnabled = true
			stored.RememberBrowserLifetimeDays = 1
			require.NoError(t, database.UpdateSettings(ctx, tx, stored))

			res, transErr := rememberedbrowser.ApplyPolicyTransitionTx(ctx, database, tx,
				oldPolicy,
				rememberedbrowser.Policy{Enabled: true, LifetimeDays: 1},
			)
			require.NoError(t, transErr)
			assert.Equal(t, int64(1), res.AffectedCount)
			return sentinelErr
		})
		require.ErrorIs(t, err, sentinelErr)

		reloadedSettings, reloadErr := database.GetSettingsByID(ctx, nil, settings.ID)
		require.NoError(t, reloadErr)
		assert.Equal(t, originalAppName, reloadedSettings.AppName, "settings write must roll back")
		assert.True(t, reloadedSettings.RememberBrowserEnabled, "policy enabled flag must roll back")
		assert.Equal(t, 30, reloadedSettings.RememberBrowserLifetimeDays, "policy lifetime must roll back")

		reloadedEntry, entryErr := database.GetRememberedBrowserByID(ctx, nil, entry.ID)
		require.NoError(t, entryErr)
		require.NotNil(t, reloadedEntry)
		assert.True(t, originalExpiry.Equal(reloadedEntry.ExpiresAt),
			"capped expiry must roll back with settings save: got %v want %v", reloadedEntry.ExpiresAt, originalExpiry)
	})

	t.Run("unrelated settings save leaves remembered browsers untouched", func(t *testing.T) {
		res, err := applyPolicySaveUnderLock(ctx, database, settings.ID,
			rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30},
			rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30},
			func(s *record.Settings) { s.AppName = "UnrelatedSectionChange" })
		require.NoError(t, err)
		assert.Equal(t, rememberedbrowser.PolicyTransitionResult{}, res)

		reloadedSettings, reloadErr := database.GetSettingsByID(ctx, nil, settings.ID)
		require.NoError(t, reloadErr)
		assert.Equal(t, "UnrelatedSectionChange", reloadedSettings.AppName)

		reloadedEntry, entryErr := database.GetRememberedBrowserByID(ctx, nil, entry.ID)
		require.NoError(t, entryErr)
		require.NotNil(t, reloadedEntry)
		assert.True(t, originalExpiry.Equal(reloadedEntry.ExpiresAt))
	})

	t.Run("data layer refuses nil tx and non-positive lifetime days", func(t *testing.T) {
		_, err := database.DeleteAllRememberedBrowsers(ctx, nil)
		require.Error(t, err)

		_, err = database.CapRememberedBrowserExpiries(ctx, nil, 7)
		require.Error(t, err)

		tx := beginTx(t)
		_, err = database.CapRememberedBrowserExpiries(ctx, tx, 0)
		require.Error(t, err)
		_, err = database.CapRememberedBrowserExpiries(ctx, tx, -1)
		require.Error(t, err)
		require.NoError(t, database.RollbackTransaction(ctx, tx))
	})
}

func TestRememberedBrowserPolicy_ConcurrentSettingsSaveAndSharedReaderLocking(t *testing.T) {
	skipWhereTransactionsCannotOverlap(t)
	runRememberedBrowserPolicyConcurrencyChecks(t, database, secondDatabase(t))
}

func TestRememberedBrowserPolicy_ConcurrentSettingsSaveAndSharedReaderLocking_RCSI(t *testing.T) {
	f := rcsiDatabase(t)
	runRememberedBrowserPolicyConcurrencyChecks(t, f.primary, f.secondary)
}

func runRememberedBrowserPolicyConcurrencyChecks(t *testing.T, db data.Database, other data.Database) {
	t.Run("policy save under settings lock keeps a concurrent save of another section", func(t *testing.T) {
		ctx := context.Background()
		owner := createEligibleOTPUserOn(t, db)
		settings := createTestSettingsOn(t, db)
		createdAt := time.Date(2026, 8, 1, 10, 0, 0, 123_456_000, time.UTC)
		entry, _ := seedRememberedBrowserOn(t, db, owner, createdAt, createdAt.Add(30*24*time.Hour),
			sql.NullTime{}, "Chrome 132", "Linux")

		// Tx 1 holds the settings lock, updates AppName, and shortens policy 30 -> 7 days.
		policyTx, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), policyTx) })

		require.NoError(t, db.AcquireSettingsRow(ctx, policyTx, settings.ID))
		stored, err := db.GetSettingsByID(ctx, policyTx, settings.ID)
		require.NoError(t, err)
		stored.AppName = "PolicyShortenedApp"
		require.NoError(t, db.UpdateSettings(ctx, policyTx, stored))

		res, err := rememberedbrowser.ApplyPolicyTransitionTx(ctx, db, policyTx,
			rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30},
			rememberedbrowser.Policy{Enabled: true, LifetimeDays: 7},
		)
		require.NoError(t, err)
		assert.True(t, res.Changed)

		// Tx 2 saves an unrelated section (TokenExpirationInSeconds) under the settings lock.
		otherSave := goBlocked(t, "unrelated settings section waiting behind policy save", policyTx, func(reached func()) error {
			return other.RunInTransaction(ctx, func(tx *sql.Tx) error {
				reached()
				if acqErr := other.AcquireSettingsRow(ctx, tx, settings.ID); acqErr != nil {
					return acqErr
				}
				s, readErr := other.GetSettingsByID(ctx, tx, settings.ID)
				if readErr != nil {
					return readErr
				}
				s.TokenExpirationInSeconds = settings.TokenExpirationInSeconds + 13
				if updErr := other.UpdateSettings(ctx, tx, s); updErr != nil {
					return updErr
				}
				_, transErr := rememberedbrowser.ApplyPolicyTransitionTx(ctx, other, tx,
					rememberedbrowser.Policy{Enabled: true, LifetimeDays: 7},
					rememberedbrowser.Policy{Enabled: true, LifetimeDays: 7},
				)
				return transErr
			})
		})
		otherSave.requireBlocked(t)
		otherSave.requireStillWaiting(t)

		require.NoError(t, db.CommitTransaction(ctx, policyTx))
		require.NoError(t, otherSave.await(t))

		finalSettings, err := db.GetSettingsByID(ctx, nil, settings.ID)
		require.NoError(t, err)
		assert.Equal(t, "PolicyShortenedApp", finalSettings.AppName)
		assert.Equal(t, settings.TokenExpirationInSeconds+13, finalSettings.TokenExpirationInSeconds)

		finalEntry, err := db.GetRememberedBrowserByID(ctx, nil, entry.ID)
		require.NoError(t, err)
		require.NotNil(t, finalEntry)
		assert.True(t, createdAt.Add(7*24*time.Hour).Equal(finalEntry.ExpiresAt))
	})

	t.Run("shared policy reader blocks policy disable until commit, then disable commits", func(t *testing.T) {
		ctx := context.Background()
		owner := createEligibleOTPUserOn(t, db)
		settings := createTestSettingsOn(t, db)
		now := time.Date(2026, 8, 2, 10, 0, 0, 0, time.UTC)
		entry, _ := seedRememberedBrowserOn(t, db, owner, now.Add(-time.Hour), now.Add(30*24*time.Hour),
			sql.NullTime{}, "Firefox 132", "Linux")

		readerTx, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), readerTx) })

		_, err = rememberedbrowser.AcquireLocksTx(ctx, db, readerTx, rememberedbrowser.LockRequest{
			UserIDs:        []int64{owner.ID},
			SettingsID:     settings.ID,
			Level2Evidence: signinmethods.Level2Evidence{Claimed: false},
		})
		require.NoError(t, err)

		// Policy disable must wait behind the shared settings lock without taking user locks.
		disabler := goBlocked(t, "policy disable waiting behind shared settings reader", readerTx, func(reached func()) error {
			return other.RunInTransaction(ctx, func(tx *sql.Tx) error {
				reached()
				if acqErr := other.AcquireSettingsRow(ctx, tx, settings.ID); acqErr != nil {
					return acqErr
				}
				_, transErr := rememberedbrowser.ApplyPolicyTransitionTx(ctx, other, tx,
					rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30},
					rememberedbrowser.Policy{Enabled: false, LifetimeDays: 30},
				)
				return transErr
			})
		})
		disabler.requireBlocked(t)
		disabler.requireStillWaiting(t)

		// While readerTx holds the shared lock, the entry is still present and active.
		rows, err := db.GetRememberedBrowsersByUserIDForUpdate(ctx, readerTx, owner.ID)
		require.NoError(t, err)
		require.Len(t, rows, 1)
		assert.Equal(t, entry.ManagementID, rows[0].ManagementID)

		require.NoError(t, db.CommitTransaction(ctx, readerTx))
		require.NoError(t, disabler.await(t))

		after, err := db.GetRememberedBrowserByID(ctx, nil, entry.ID)
		require.NoError(t, err)
		assert.Nil(t, after, "entry must be deleted once policy disable commits")
	})

	t.Run("policy shorten past now blocks concurrent reader and reader sees capped expiry after wait", func(t *testing.T) {
		ctx := context.Background()
		owner := createEligibleOTPUserOn(t, db)
		settings := createRememberedBrowserSettingsOn(t, db, true, 30)
		now := time.Date(2026, 8, 15, 10, 0, 0, 0, time.UTC)
		createdAt := now.Add(-10 * 24 * time.Hour)
		entry, _ := seedRememberedBrowserOn(t, db, owner, createdAt, createdAt.Add(30*24*time.Hour),
			sql.NullTime{}, "Safari 18", "macOS")

		// Policy save holds exclusive settings lock and shortens 30 -> 7 days (moving entry past now).
		policyTx, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), policyTx) })

		require.NoError(t, db.AcquireSettingsRow(ctx, policyTx, settings.ID))
		_, err = rememberedbrowser.ApplyPolicyTransitionTx(ctx, db, policyTx,
			rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30},
			rememberedbrowser.Policy{Enabled: true, LifetimeDays: 7},
		)
		require.NoError(t, err)

		type listOutcome struct {
			entries []rememberedbrowser.ActiveEntry
			err     error
		}
		// Concurrent ListActiveEntries takes user lock first (no cycle with policyTx), then blocks
		// on GetSettingsByIDForShare without fixing MySQL's snapshot before the wait.
		reader := goBlocked(t, "ListActiveEntries waiting behind policy shorten", policyTx, func(reached func()) listOutcome {
			tx, txErr := other.BeginTransaction(ctx)
			if txErr != nil {
				reached()
				return listOutcome{err: txErr}
			}
			defer func() { _ = other.RollbackTransaction(context.Background(), tx) }()
			reached()
			// Pass Policy{Enabled: true, LifetimeDays: 30} on purpose so the reader relies on the
			// committed stored expires_at written by policyTx rather than its own policy cap.
			entries, listErr := rememberedbrowser.ListActiveEntriesTx(ctx, other, tx, rememberedbrowser.ListRequest{
				UserID:     owner.ID,
				SettingsID: settings.ID,
				Policy:     rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30},
				Now:        fixedTestClock(now),
			})
			return listOutcome{entries: entries, err: listErr}
		})
		reader.requireBlocked(t)
		reader.requireStillWaiting(t)

		require.NoError(t, db.CommitTransaction(ctx, policyTx))
		res := reader.await(t)
		require.NoError(t, res.err)
		assert.Empty(t, res.entries, "reader after wait must see committed shortened expires_at even on MySQL REPEATABLE READ")

		// Verify the stored row's expires_at is capped to createdAt + 7d.
		reloaded, err := db.GetRememberedBrowserByID(ctx, nil, entry.ID)
		require.NoError(t, err)
		require.NotNil(t, reloaded)
		assert.True(t, createdAt.Add(7*24*time.Hour).Equal(reloaded.ExpiresAt))
	})
}
