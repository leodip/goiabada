package datatests

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/otp/otptest"
	"github.com/leodip/goiabada/authserver/internal/otpcredential"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/revocation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func fixedTestClock(t time.Time) func() time.Time {
	return func() time.Time { return t }
}

func createEligibleOTPUserOn(t *testing.T, db data.Database) *record.User {
	t.Helper()
	ctx := context.Background()
	user := createTestUserOn(t, db)
	user.Enabled = true
	user.OTPEnabled = false
	user.OTPSecretEncrypted = nil
	require.NoError(t, db.UpdateUser(ctx, nil, user))

	tx, err := db.BeginTransaction(ctx)
	require.NoError(t, err)
	defer func() { _ = db.RollbackTransaction(ctx, tx) }()
	established, err := db.TryEstablishUserOTP(ctx, tx, user.ID, user.Level2Generation, []byte("encrypted-otp-secret"))
	require.NoError(t, err)
	require.True(t, established)
	_, err = db.IncrementUserLevel2Generation(ctx, tx, user.ID)
	require.NoError(t, err)
	require.NoError(t, db.CommitTransaction(ctx, tx))

	reloaded, err := db.GetUserByID(ctx, nil, user.ID)
	require.NoError(t, err)
	require.NotNil(t, reloaded)
	return reloaded
}

func seedRememberedBrowserOn(t *testing.T, db data.Database, user *record.User, createdAt, expiresAt time.Time,
	lastUsedAt sql.NullTime, browserName, browserOS string) (*record.RememberedBrowser, rememberedbrowser.Secret) {
	t.Helper()
	secret := rememberedbrowser.MintSecret()
	entry := &record.RememberedBrowser{
		UserID:              user.ID,
		ManagementID:        newTestManagementID(),
		BrowserName:         browserName,
		BrowserOS:           browserOS,
		CreatedAt:           createdAt,
		LastUsedAt:          lastUsedAt,
		ExpiresAt:           expiresAt,
		AuthStateGeneration: user.AuthStateGeneration,
		Level2Generation:    user.Level2Generation,
	}
	require.NoError(t, db.CreateRememberedBrowser(context.Background(), nil, entry, secret.Digest()))
	return entry, secret
}

func TestRememberedBrowser_ListActiveEntries_OrderingMetadataAndFiltering(t *testing.T) {
	ctx := context.Background()
	owner := createEligibleOTPUserOn(t, database)
	other := createEligibleOTPUserOn(t, database)
	settings := createRememberedBrowserSettings(t, true, 30)

	now := time.Date(2026, 10, 1, 12, 0, 0, 500_000_000, time.UTC)
	policy30 := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30}

	// Older active entry (used once).
	tOlder := now.Add(-5 * time.Hour)
	lastUsed := now.Add(-2 * time.Hour)
	older, olderSecret := seedRememberedBrowserOn(t, database, owner, tOlder, now.Add(20*24*time.Hour),
		sql.NullTime{Time: lastUsed, Valid: true}, "Safari 18", "macOS")

	// Two active entries created at the EXACT same microsecond to verify tie-breaking by highest numeric id.
	tTie := now.Add(-1 * time.Hour)
	tieLowID, tieLowSecret := seedRememberedBrowserOn(t, database, owner, tTie, now.Add(25*24*time.Hour),
		sql.NullTime{}, "Firefox 131", "Linux")
	tieHighID, tieHighSecret := seedRememberedBrowserOn(t, database, owner, tTie, now.Add(25*24*time.Hour),
		sql.NullTime{}, "Chrome 131", "Windows")
	require.Greater(t, tieHighID.ID, tieLowID.ID)

	// One entry expiring 1 microsecond AFTER now (still active) and one expiring AT exact equality (expired).
	activeEdge, _ := seedRememberedBrowserOn(t, database, owner, now.Add(-10*time.Minute), now.Add(time.Microsecond),
		sql.NullTime{}, "Edge 131", "Windows")
	_, _ = seedRememberedBrowserOn(t, database, owner, now.Add(-9*time.Minute), now,
		sql.NullTime{}, "ExpiredExact", "Linux")
	_, _ = seedRememberedBrowserOn(t, database, owner, now.Add(-8*time.Minute), now.Add(-time.Microsecond),
		sql.NullTime{}, "ExpiredPast", "Linux")

	// Stale generation rows (wrong auth_state_generation and wrong otp_config_generation).
	staleAuth, _ := newTestRememberedBrowser(owner.ID, now.Add(-5*time.Minute))
	staleAuth.AuthStateGeneration = owner.AuthStateGeneration - 1
	staleAuth.Level2Generation = owner.Level2Generation
	staleAuth.ExpiresAt = now.Add(10 * 24 * time.Hour)
	require.NoError(t, database.CreateRememberedBrowser(ctx, nil, staleAuth, rememberedbrowser.MintSecret().Digest()))

	staleOTP, _ := newTestRememberedBrowser(owner.ID, now.Add(-4*time.Minute))
	staleOTP.AuthStateGeneration = owner.AuthStateGeneration
	staleOTP.Level2Generation = owner.Level2Generation - 1
	staleOTP.ExpiresAt = now.Add(10 * 24 * time.Hour)
	require.NoError(t, database.CreateRememberedBrowser(ctx, nil, staleOTP, rememberedbrowser.MintSecret().Digest()))

	// Another user's active entry must never appear in owner's listing.
	otherEntry, _ := seedRememberedBrowserOn(t, database, other, now.Add(-1*time.Minute), now.Add(25*24*time.Hour),
		sql.NullTime{}, "OtherBrowser", "Linux")

	settingsBefore, err := database.GetSettingsByID(ctx, nil, settings.ID)
	require.NoError(t, err)

	active, err := rememberedbrowser.ListActiveEntries(ctx, database, rememberedbrowser.ListRequest{
		UserID:     owner.ID,
		SettingsID: settings.ID,
		Policy:     policy30,
		Now:        fixedTestClock(now),
	})
	require.NoError(t, err)
	require.Len(t, active, 4, "must include only active owner rows")

	// Order: newest created_at first, then highest numeric id first on ties.
	assert.Equal(t, []string{
		activeEdge.ManagementID,
		tieHighID.ManagementID,
		tieLowID.ManagementID,
		older.ManagementID,
	}, []string{
		active[0].ManagementID,
		active[1].ManagementID,
		active[2].ManagementID,
		active[3].ManagementID,
	})

	// Check returned metadata fields, including never-used nil and populated LastUsedAt.
	assert.Equal(t, "Chrome 131", active[1].BrowserName)
	assert.Equal(t, "Windows", active[1].BrowserOS)
	assert.Nil(t, active[1].LastUsedAt)
	assert.True(t, tTie.Equal(active[1].CreatedAt))
	assert.True(t, tieHighID.ExpiresAt.Equal(active[1].ExpiresAt))

	assert.Equal(t, "Safari 18", active[3].BrowserName)
	assert.Equal(t, "macOS", active[3].BrowserOS)
	require.NotNil(t, active[3].LastUsedAt)
	assert.True(t, lastUsed.Equal(*active[3].LastUsedAt))

	// Settings timestamp remains untouched by shared lock in ListActiveEntries.
	settingsAfter, err := database.GetSettingsByID(ctx, nil, settings.ID)
	require.NoError(t, err)
	assert.True(t, settingsBefore.UpdatedAt.Time.Equal(settingsAfter.UpdatedAt.Time))

	// Privacy: rendered active list never leaks digests or other user's management ID.
	rendered := fmt.Sprintf("%#v", active)
	if strings.Contains(rendered, otherEntry.ManagementID) {
		t.Error("rendered list must not contain another user's management_id")
	}
	for _, s := range []rememberedbrowser.Secret{olderSecret, tieLowSecret, tieHighSecret} {
		val, valErr := s.Digest().Value()
		require.NoError(t, valErr)
		if strings.Contains(rendered, val.(string)) {
			t.Error("rendered list must not contain secret digest")
		}
	}

	// Shorter current policy caps active entries' effective expiry and excludes rows past the cap.
	shortened, err := rememberedbrowser.ListActiveEntries(ctx, database, rememberedbrowser.ListRequest{
		UserID: owner.ID,
		Policy: rememberedbrowser.Policy{Enabled: true, LifetimeDays: 1},
		Now:    fixedTestClock(now),
	})
	require.NoError(t, err)
	require.Len(t, shortened, 4)
	assert.True(t, tOlder.Add(24*time.Hour).Equal(shortened[3].ExpiresAt),
		"effective expiry must respect current policy cap when shorter than stored expires_at")

	// Disabled policy returns empty list.
	disabled, err := rememberedbrowser.ListActiveEntries(ctx, database, rememberedbrowser.ListRequest{
		UserID: owner.ID,
		Policy: rememberedbrowser.Policy{Enabled: false, LifetimeDays: 30},
		Now:    fixedTestClock(now),
	})
	require.NoError(t, err)
	assert.Empty(t, disabled)
}

func TestRememberedBrowser_ListActiveEntries_GenerationAndAccountInvalidation(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	policy := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30}

	t.Run("IncrementUserAuthStateGeneration invalidates prior entries", func(t *testing.T) {
		user := createEligibleOTPUserOn(t, database)
		entry, _ := seedRememberedBrowserOn(t, database, user, now.Add(-time.Hour), now.Add(10*24*time.Hour),
			sql.NullTime{}, "Chrome", "Linux")

		before, err := rememberedbrowser.ListActiveEntries(ctx, database, rememberedbrowser.ListRequest{
			UserID: user.ID, Policy: policy, Now: fixedTestClock(now),
		})
		require.NoError(t, err)
		require.Len(t, before, 1)
		assert.Equal(t, entry.ManagementID, before[0].ManagementID)

		tx := beginTx(t)
		_, err = database.IncrementUserAuthStateGeneration(ctx, tx, user.ID)
		require.NoError(t, err)
		require.NoError(t, database.CommitTransaction(ctx, tx))

		after, err := rememberedbrowser.ListActiveEntries(ctx, database, rememberedbrowser.ListRequest{
			UserID: user.ID, Policy: policy, Now: fixedTestClock(now),
		})
		require.NoError(t, err)
		assert.Empty(t, after, "advancing auth_state_generation must invalidate existing remembered browsers")

		// A fresh entry stamped with the new generation is active.
		updatedUser, err := database.GetUserByID(ctx, nil, user.ID)
		require.NoError(t, err)
		fresh, _ := seedRememberedBrowserOn(t, database, updatedUser, now.Add(-time.Minute), now.Add(10*24*time.Hour),
			sql.NullTime{}, "Chrome", "Linux")
		listed, err := rememberedbrowser.ListActiveEntries(ctx, database, rememberedbrowser.ListRequest{
			UserID: user.ID, Policy: policy, Now: fixedTestClock(now),
		})
		require.NoError(t, err)
		require.Len(t, listed, 1)
		assert.Equal(t, fresh.ManagementID, listed[0].ManagementID)
	})

	t.Run("IncrementUserLevel2Generation invalidates prior entries", func(t *testing.T) {
		user := createEligibleOTPUserOn(t, database)
		_, _ = seedRememberedBrowserOn(t, database, user, now.Add(-time.Hour), now.Add(10*24*time.Hour),
			sql.NullTime{}, "Firefox", "macOS")

		tx := beginTx(t)
		_, err := database.IncrementUserLevel2Generation(ctx, tx, user.ID)
		require.NoError(t, err)
		require.NoError(t, database.CommitTransaction(ctx, tx))

		after, err := rememberedbrowser.ListActiveEntries(ctx, database, rememberedbrowser.ListRequest{
			UserID: user.ID, Policy: policy, Now: fixedTestClock(now),
		})
		require.NoError(t, err)
		assert.Empty(t, after, "advancing otp_config_generation must invalidate existing remembered browsers")
	})

	t.Run("disabled account invalidates entries", func(t *testing.T) {
		user := createEligibleOTPUserOn(t, database)
		_, _ = seedRememberedBrowserOn(t, database, user, now.Add(-time.Hour), now.Add(10*24*time.Hour),
			sql.NullTime{}, "Chrome", "Linux")

		changed, err := database.TrySetUserEnabled(ctx, nil, user.ID, true, false)
		require.NoError(t, err)
		require.True(t, changed)

		after, err := rememberedbrowser.ListActiveEntries(ctx, database, rememberedbrowser.ListRequest{
			UserID: user.ID, Policy: policy, Now: fixedTestClock(now),
		})
		require.NoError(t, err)
		assert.Empty(t, after, "disabled user must have no active remembered browsers")
	})

	t.Run("missing OTP enrollment invalidates entries", func(t *testing.T) {
		user := createTestUser(t)
		user.Enabled = true
		user.OTPEnabled = false
		user.OTPSecretEncrypted = nil
		require.NoError(t, database.UpdateUser(ctx, nil, user))
		_, _ = seedRememberedBrowserOn(t, database, user, now.Add(-time.Hour), now.Add(10*24*time.Hour),
			sql.NullTime{}, "Chrome", "Linux")

		after, err := rememberedbrowser.ListActiveEntries(ctx, database, rememberedbrowser.ListRequest{
			UserID: user.ID, Policy: policy, Now: fixedTestClock(now),
		})
		require.NoError(t, err)
		assert.Empty(t, after)
	})

	t.Run("OTPEnabled with missing secret invalidates entries", func(t *testing.T) {
		user := createEligibleOTPUserOn(t, database)
		_, _ = seedRememberedBrowserOn(t, database, user, now.Add(-time.Hour), now.Add(10*24*time.Hour),
			sql.NullTime{}, "Chrome", "Linux")

		// Simulate missing secret while OTPEnabled stays true.
		user.OTPSecretEncrypted = nil
		require.NoError(t, database.UpdateUser(ctx, nil, user))

		after, err := rememberedbrowser.ListActiveEntries(ctx, database, rememberedbrowser.ListRequest{
			UserID: user.ID, Policy: policy, Now: fixedTestClock(now),
		})
		require.NoError(t, err)
		assert.Empty(t, after, "OTPEnabled without an encrypted secret must not treat entries as active")
	})

	t.Run("authenticator lockout invalidates entries while OTPEnabled remains true", func(t *testing.T) {
		user := createEligibleOTPUserOn(t, database)
		_, _ = seedRememberedBrowserOn(t, database, user, now.Add(-time.Hour), now.Add(10*24*time.Hour),
			sql.NullTime{}, "Chrome", "Linux")

		// Reach lockout through the real counter writer.
		for i := range record.OTPConsecutiveFailureLimit {
			disabled, err := database.IncrementUserOTPConsecutiveFailures(ctx, nil, user.ID, user.Level2Generation)
			require.NoError(t, err)
			if i == record.OTPConsecutiveFailureLimit-1 {
				require.True(t, disabled, "final failure must disable authenticator")
			}
		}

		reloaded, err := database.GetUserByID(ctx, nil, user.ID)
		require.NoError(t, err)
		require.True(t, reloaded.OTPEnabled, "OTPEnabled remains true during consecutive-failure lockout")
		require.True(t, reloaded.OTPAuthenticatorDisabled())

		after, err := rememberedbrowser.ListActiveEntries(ctx, database, rememberedbrowser.ListRequest{
			UserID: user.ID, Policy: policy, Now: fixedTestClock(now),
		})
		require.NoError(t, err)
		assert.Empty(t, after, "locked-out authenticator must invalidate entries even while OTPEnabled is true")
	})
}

func forgetRememberedBrowserTxOn(ctx context.Context, db data.Database, tx *sql.Tx, req rememberedbrowser.ForgetRequest) (rememberedbrowser.ForgetResult, error) {
	locks, err := rememberedbrowser.AcquireLocksTx(ctx, db, tx, rememberedbrowser.LockRequest{UserIDs: []int64{req.UserID}})
	if err != nil {
		return rememberedbrowser.ForgetResult{}, err
	}
	return rememberedbrowser.ForgetTx(ctx, db, tx, locks, req)
}

func forgetRememberedBrowserOn(ctx context.Context, db data.Database, req rememberedbrowser.ForgetRequest) (rememberedbrowser.ForgetResult, error) {
	var committed rememberedbrowser.ForgetResult
	err := db.RunInTransaction(ctx, func(tx *sql.Tx) error {
		committed = rememberedbrowser.ForgetResult{}
		res, forgetErr := forgetRememberedBrowserTxOn(ctx, db, tx, req)
		if forgetErr != nil {
			return forgetErr
		}
		committed = res
		return nil
	})
	if err != nil {
		return rememberedbrowser.ForgetResult{}, err
	}
	return committed, nil
}

func TestRememberedBrowser_ForgetOneAndForgetAll_PrivacyIdempotencySessionsAndRollback(t *testing.T) {
	ctx := context.Background()
	owner := createEligibleOTPUserOn(t, database)
	other := createEligibleOTPUserOn(t, database)
	now := time.Date(2026, 10, 3, 12, 0, 0, 0, time.UTC)

	active1, _ := seedRememberedBrowserOn(t, database, owner, now.Add(-3*time.Hour), now.Add(20*24*time.Hour),
		sql.NullTime{}, "Chrome", "Linux")
	active2, _ := seedRememberedBrowserOn(t, database, owner, now.Add(-2*time.Hour), now.Add(20*24*time.Hour),
		sql.NullTime{}, "Firefox", "Linux")
	// Stale (expired) entry belonging to owner.
	stale1, _ := seedRememberedBrowserOn(t, database, owner, now.Add(-48*time.Hour), now.Add(-time.Hour),
		sql.NullTime{}, "OldSafari", "macOS")
	stale2, _ := seedRememberedBrowserOn(t, database, owner, now.Add(-49*time.Hour), now.Add(-2*time.Hour),
		sql.NullTime{}, "OldEdge", "Windows")

	otherEntry, _ := seedRememberedBrowserOn(t, database, other, now.Add(-time.Hour), now.Add(20*24*time.Hour),
		sql.NullTime{}, "OtherChrome", "macOS")

	// Associate a live session of owner with active1; forgetting must NOT terminate or delete it.
	session := createTestUserSession(t, owner.ID)
	require.NoError(t, database.RunInTransaction(ctx, func(tx *sql.Tx) error {
		ok, setErr := database.SetUserSessionRememberedBrowserManagementID(ctx, tx, session.ID, owner.ID, active1.ManagementID)
		require.NoError(t, setErr)
		require.True(t, ok)
		return nil
	}))

	// 1. Foreign, unknown, and malformed IDs produce the exact same no-change outcome and leave rows intact.
	resForeign, err := forgetRememberedBrowserOn(ctx, database, rememberedbrowser.ForgetRequest{UserID: owner.ID, ManagementID: otherEntry.ManagementID})
	require.NoError(t, err)
	assert.Equal(t, rememberedbrowser.ForgetResult{}, resForeign)
	assert.True(t, rememberedBrowserExists(t, otherEntry.ID), "foreign entry must remain intact")

	resUnknown, err := forgetRememberedBrowserOn(ctx, database, rememberedbrowser.ForgetRequest{UserID: owner.ID, ManagementID: newTestManagementID()})
	require.NoError(t, err)
	assert.Equal(t, resForeign, resUnknown)

	resMalformed, err := forgetRememberedBrowserOn(ctx, database, rememberedbrowser.ForgetRequest{UserID: owner.ID, ManagementID: strings.ToUpper(active1.ManagementID)})
	require.NoError(t, err)
	assert.Equal(t, resForeign, resMalformed)

	// 2. Forget active1 -> effective change, physically deleted, session preserved.
	resActive, err := forgetRememberedBrowserOn(ctx, database, rememberedbrowser.ForgetRequest{UserID: owner.ID, ManagementID: active1.ManagementID})
	require.NoError(t, err)
	assert.Equal(t, rememberedbrowser.ForgetResult{
		Changed:       true,
		Reason:        rememberedbrowser.ChangeReasonForgotten,
		AffectedCount: 1,
	}, resActive)
	assert.False(t, rememberedBrowserExists(t, active1.ID))

	// Repeated forget returns identical no-change outcome.
	resRepeat, err := forgetRememberedBrowserOn(ctx, database, rememberedbrowser.ForgetRequest{UserID: owner.ID, ManagementID: active1.ManagementID})
	require.NoError(t, err)
	assert.Equal(t, resForeign, resRepeat)

	// Session was NOT terminated by ForgetTx.
	sessAfterOne, err := database.GetUserSessionByID(ctx, nil, session.ID)
	require.NoError(t, err)
	require.NotNil(t, sessAfterOne, "ForgetTx must not terminate existing sessions")

	// 3. Forget stale1 -> physically deleted even though expired/stale!
	resStale, err := forgetRememberedBrowserOn(ctx, database, rememberedbrowser.ForgetRequest{UserID: owner.ID, ManagementID: stale1.ManagementID})
	require.NoError(t, err)
	assert.Equal(t, rememberedbrowser.ForgetResult{
		Changed:       true,
		Reason:        rememberedbrowser.ChangeReasonForgotten,
		AffectedCount: 1,
	}, resStale)
	assert.False(t, rememberedBrowserExists(t, stale1.ID))

	// 4. Caller transaction rollback preserves rows for both single and bulk forgets.
	rbTx := beginTx(t)
	resRbOne, err := forgetRememberedBrowserTxOn(ctx, database, rbTx, rememberedbrowser.ForgetRequest{UserID: owner.ID, ManagementID: active2.ManagementID})
	require.NoError(t, err)
	require.True(t, resRbOne.Changed)
	require.NoError(t, database.RollbackTransaction(ctx, rbTx))
	assert.True(t, rememberedBrowserExists(t, active2.ID), "rolled-back single ForgetTx must leave row intact")

	rbTx2 := beginTx(t)
	resRbAll, err := forgetRememberedBrowserTxOn(ctx, database, rbTx2, rememberedbrowser.ForgetRequest{UserID: owner.ID, All: true})
	require.NoError(t, err)
	require.Equal(t, int64(2), resRbAll.AffectedCount)
	require.NoError(t, database.RollbackTransaction(ctx, rbTx2))
	assert.True(t, rememberedBrowserExists(t, active2.ID), "rolled-back bulk ForgetTx must leave active row intact")
	assert.True(t, rememberedBrowserExists(t, stale2.ID), "rolled-back bulk ForgetTx must leave stale row intact")

	// 5. Committed bulk ForgetTx physically deletes remaining active2 and stale2, leaves other user's row and owner's session intact.
	resAll, err := forgetRememberedBrowserOn(ctx, database, rememberedbrowser.ForgetRequest{UserID: owner.ID, All: true})
	require.NoError(t, err)
	assert.Equal(t, rememberedbrowser.ForgetResult{
		Changed:       true,
		Reason:        rememberedbrowser.ChangeReasonForgottenAll,
		AffectedCount: 2,
	}, resAll)
	assert.False(t, rememberedBrowserExists(t, active2.ID))
	assert.False(t, rememberedBrowserExists(t, stale2.ID))
	assert.True(t, rememberedBrowserExists(t, otherEntry.ID), "bulk ForgetTx must not affect another user's entries")

	// Repeated bulk ForgetTx returns zero no-change outcome.
	resAllRepeat, err := forgetRememberedBrowserOn(ctx, database, rememberedbrowser.ForgetRequest{UserID: owner.ID, All: true})
	require.NoError(t, err)
	assert.Equal(t, rememberedbrowser.ForgetResult{}, resAllRepeat)

	// Session STILL survives bulk ForgetTx.
	sessAfterAll, err := database.GetUserSessionByID(ctx, nil, session.ID)
	require.NoError(t, err)
	require.NotNil(t, sessAfterAll, "bulk ForgetTx must not terminate existing sessions")
}

func TestRememberedBrowser_ForgetAndList_ConcurrentSerialization(t *testing.T) {
	skipWhereTransactionsCannotOverlap(t)
	runForgetAndListConcurrencyChecks(t, database, secondDatabase(t))
}

func TestRememberedBrowser_ForgetAndList_ConcurrentSerialization_RCSI(t *testing.T) {
	f := rcsiDatabase(t)
	runForgetAndListConcurrencyChecks(t, f.primary, f.secondary)
}

func runForgetAndListConcurrencyChecks(t *testing.T, db data.Database, other data.Database) {
	t.Run("two overlapping ForgetTx calls serialize and report exactly one effective change", func(t *testing.T) {
		ctx := context.Background()
		owner := createEligibleOTPUserOn(t, db)
		now := time.Date(2026, 10, 4, 12, 0, 0, 0, time.UTC)
		entry, _ := seedRememberedBrowserOn(t, db, owner, now.Add(-time.Hour), now.Add(20*24*time.Hour),
			sql.NullTime{}, "Chrome", "Linux")

		holder, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), holder) })

		firstRes, err := forgetRememberedBrowserTxOn(ctx, db, holder, rememberedbrowser.ForgetRequest{UserID: owner.ID, ManagementID: entry.ManagementID})
		require.NoError(t, err)
		require.True(t, firstRes.Changed)

		type forgetOut struct {
			res rememberedbrowser.ForgetResult
			err error
		}
		second := goBlocked(t, "second ForgetTx waiting behind first", holder, func(reached func()) forgetOut {
			reached()
			res, fErr := forgetRememberedBrowserOn(ctx, other, rememberedbrowser.ForgetRequest{UserID: owner.ID, ManagementID: entry.ManagementID})
			return forgetOut{res: res, err: fErr}
		})
		second.requireBlocked(t)
		second.requireStillWaiting(t)

		require.NoError(t, db.CommitTransaction(ctx, holder))
		out := second.await(t)
		require.NoError(t, out.err)
		assert.Equal(t, rememberedbrowser.ForgetResult{}, out.res, "second concurrent ForgetTx must report no change")
	})

	t.Run("ListActiveEntries waiting behind ForgetTx sees committed removal", func(t *testing.T) {
		ctx := context.Background()
		owner := createEligibleOTPUserOn(t, db)
		now := time.Date(2026, 10, 4, 13, 0, 0, 0, time.UTC)
		policy := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30}
		entry, _ := seedRememberedBrowserOn(t, db, owner, now.Add(-time.Hour), now.Add(20*24*time.Hour),
			sql.NullTime{}, "Firefox", "Linux")

		holder, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), holder) })

		res, err := forgetRememberedBrowserTxOn(ctx, db, holder, rememberedbrowser.ForgetRequest{UserID: owner.ID, ManagementID: entry.ManagementID})
		require.NoError(t, err)
		require.True(t, res.Changed)

		type listOut struct {
			entries []rememberedbrowser.ActiveEntry
			err     error
		}
		lister := goBlocked(t, "ListActiveEntries waiting behind ForgetOne", holder, func(reached func()) listOut {
			reached()
			entries, lErr := rememberedbrowser.ListActiveEntries(ctx, other, rememberedbrowser.ListRequest{
				UserID: owner.ID,
				Policy: policy,
				Now:    fixedTestClock(now),
			})
			return listOut{entries: entries, err: lErr}
		})
		lister.requireBlocked(t)
		lister.requireStillWaiting(t)

		require.NoError(t, db.CommitTransaction(ctx, holder))
		out := lister.await(t)
		require.NoError(t, out.err)
		assert.Empty(t, out.entries, "listing after waiting behind ForgetOne must see the entry gone")
	})

	t.Run("ListActiveEntries waiting behind last-use bookkeeping samples clock after wait and excludes expired entry", func(t *testing.T) {
		ctx := context.Background()
		owner := createEligibleOTPUserOn(t, db)
		deadline := time.Date(2026, 10, 4, 14, 0, 0, 500_000_000, time.UTC)
		policy := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30}
		entry, _ := seedRememberedBrowserOn(t, db, owner, deadline.Add(-time.Hour), deadline,
			sql.NullTime{}, "Safari 18", "macOS")

		// Hold the entry row lock via an uncommitted last-use bookkeeping write.
		holder, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), holder) })

		updated, err := db.RecordRememberedBrowserLastUsedAt(ctx, holder, owner.ID, entry.ManagementID, deadline.Add(-time.Minute))
		require.NoError(t, err)
		require.True(t, updated)

		var clockMu sync.Mutex
		current := deadline.Add(-time.Microsecond)
		clock := func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return current
		}

		type listOut struct {
			entries []rememberedbrowser.ActiveEntry
			err     error
		}
		lister := goBlocked(t, "ListActiveEntries waiting behind last-use row lock", holder, func(reached func()) listOut {
			reached()
			entries, lErr := rememberedbrowser.ListActiveEntries(ctx, other, rememberedbrowser.ListRequest{
				UserID: owner.ID,
				Policy: policy,
				Now:    clock,
			})
			return listOut{entries: entries, err: lErr}
		})
		lister.requireBlocked(t)
		lister.requireStillWaiting(t)

		// Advance the clock to exact expiry while GetRememberedBrowsersByUserIDForUpdate is waiting.
		clockMu.Lock()
		current = deadline
		clockMu.Unlock()

		require.NoError(t, db.CommitTransaction(ctx, holder))
		out := lister.await(t)
		require.NoError(t, out.err)
		assert.Empty(t, out.entries, "listing must sample time after entry lock wait and exclude an entry at exact expiry")
	})
}

type failingRememberedBrowserPurgeDB struct {
	data.Database
	failErr error
}

func (d *failingRememberedBrowserPurgeDB) DeleteRememberedBrowsersByUserID(_ context.Context, _ *sql.Tx, _ int64) (int64, error) {
	return 0, d.failErr
}

func TestRevokeUserAuthStateTx_PurgesRememberedBrowsersAtomicallyWithGenerationAndRollback(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 10, 5, 12, 0, 0, 0, time.UTC)

	t.Run("purges active and stale owner rows while preserving exceptSid session and bystander rows", func(t *testing.T) {
		owner := createEligibleOTPUserOn(t, database)
		bystander := createEligibleOTPUserOn(t, database)
		client := createTestClient(t)

		keptSession := createTestUserSession(t, owner.ID)
		otherSession := createTestUserSession(t, owner.ID)
		keptCode := createTestCodeInSession(t, client.ID, owner.ID, keptSession.SessionIdentifier)
		keptToken := createRecoveryTokenOfCode(t, client.ID, keptCode.ID, keptSession.SessionIdentifier)

		// One active row, one expired row, and one stale-generation row for owner.
		_, _ = seedRememberedBrowserOn(t, database, owner, now.Add(-time.Hour), now.Add(24*time.Hour), sql.NullTime{}, "Chrome", "Linux")
		_, _ = seedRememberedBrowserOn(t, database, owner, now.Add(-48*time.Hour), now.Add(-time.Hour), sql.NullTime{}, "Firefox", "macOS")
		staleEntry, _ := newTestRememberedBrowser(owner.ID, now.Add(-2*time.Hour))
		staleEntry.AuthStateGeneration = owner.AuthStateGeneration - 1
		staleEntry.Level2Generation = owner.Level2Generation
		staleEntry.ExpiresAt = now.Add(24 * time.Hour)
		require.NoError(t, database.CreateRememberedBrowser(ctx, nil, staleEntry, rememberedbrowser.MintSecret().Digest()))

		// One active row for bystander that must survive.
		bystanderEntry, _ := seedRememberedBrowserOn(t, database, bystander, now.Add(-time.Hour), now.Add(24*time.Hour), sql.NullTime{}, "Safari", "macOS")

		result, err := revocation.RevokeUserAuthStateTx(ctx, database, owner.ID, keptSession.SessionIdentifier, revocation.LogoutNotice{}, func(tx *sql.Tx) error {
			return database.AcquireUserRow(ctx, tx, owner.ID)
		})
		require.NoError(t, err)
		assert.Equal(t, owner.AuthStateGeneration+1, result.NewGeneration)
		assert.Equal(t, []string{otherSession.SessionIdentifier}, result.TerminatedSessionIdentifiers)

		ownerRows, err := database.GetRememberedBrowsersByUserID(ctx, nil, owner.ID)
		require.NoError(t, err)
		assert.Empty(t, ownerRows, "all active and stale remembered browsers for owner must be deleted immediately")

		bystanderRows, err := database.GetRememberedBrowsersByUserID(ctx, nil, bystander.ID)
		require.NoError(t, err)
		require.Len(t, bystanderRows, 1)
		assert.Equal(t, bystanderEntry.ManagementID, bystanderRows[0].ManagementID)

		keptAfter, err := database.GetUserSessionByID(ctx, nil, keptSession.ID)
		require.NoError(t, err)
		require.NotNil(t, keptAfter, "preserved session must survive")
		assert.Equal(t, result.NewGeneration, keptAfter.AuthStateGeneration)
		assertTokenRevoked(t, keptToken.ID, false, "preserved session refresh token")
	})

	t.Run("purge failure rolls back generation advance and credential write", func(t *testing.T) {
		owner := createEligibleOTPUserOn(t, database)
		session := createTestUserSession(t, owner.ID)
		entry, _ := seedRememberedBrowserOn(t, database, owner, now.Add(-time.Hour), now.Add(24*time.Hour), sql.NullTime{}, "Chrome", "Linux")
		purgeErr := assert.AnError
		failingDB := &failingRememberedBrowserPurgeDB{Database: database, failErr: purgeErr}

		_, err := revocation.RevokeUserAuthStateTx(ctx, failingDB, owner.ID, "", revocation.LogoutNotice{}, func(tx *sql.Tx) error {
			return failingDB.SetUserPasswordHash(ctx, tx, owner.ID, "new-hash-must-rollback")
		})
		require.ErrorIs(t, err, purgeErr)

		reloaded, err := database.GetUserByID(ctx, nil, owner.ID)
		require.NoError(t, err)
		assert.Equal(t, owner.PasswordHash, reloaded.PasswordHash, "password write must roll back")
		assert.Equal(t, owner.AuthStateGeneration, reloaded.AuthStateGeneration, "generation advance must roll back")

		rows, err := database.GetRememberedBrowsersByUserID(ctx, nil, owner.ID)
		require.NoError(t, err)
		require.Len(t, rows, 1)
		assert.Equal(t, entry.ManagementID, rows[0].ManagementID)

		sessionAfter, err := database.GetUserSessionByID(ctx, nil, session.ID)
		require.NoError(t, err)
		assert.NotNil(t, sessionAfter, "session must survive rollback")
	})
}

func TestOTPCredentialRemove_PurgesRememberedBrowsersAtomicallyWithGenerationAndRollback(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)

	t.Run("removal purges active and stale rows, lowers sessions without ending them, preserves bystander, and re-enrollment leaves browsers independent", func(t *testing.T) {
		owner := createEligibleOTPUserOn(t, database)
		bystander := createEligibleOTPUserOn(t, database)

		// Create an OTP-authenticated session for owner that removal must lower (not delete).
		session := createTestUserSession(t, owner.ID)
		session.AuthMethods = oidc.AuthMethodPassword.String() + " " + oidc.AuthMethodOTP.String()
		session.ACRLevel = record.ACRLevel2Mandatory
		require.NoError(t, database.UpdateUserSession(ctx, nil, session))

		// Seed active, expired, and stale-generation remembered browsers for owner plus one for bystander.
		_, _ = seedRememberedBrowserOn(t, database, owner, now.Add(-time.Hour), now.Add(24*time.Hour), sql.NullTime{}, "Chrome", "Linux")
		_, _ = seedRememberedBrowserOn(t, database, owner, now.Add(-48*time.Hour), now.Add(-time.Hour), sql.NullTime{}, "Firefox", "macOS")
		staleEntry, _ := newTestRememberedBrowser(owner.ID, now.Add(-2*time.Hour))
		staleEntry.AuthStateGeneration = owner.AuthStateGeneration
		staleEntry.Level2Generation = owner.Level2Generation - 1
		staleEntry.ExpiresAt = now.Add(24 * time.Hour)
		require.NoError(t, database.CreateRememberedBrowser(ctx, nil, staleEntry, rememberedbrowser.MintSecret().Digest()))
		bystanderEntry, _ := seedRememberedBrowserOn(t, database, bystander, now.Add(-time.Hour), now.Add(24*time.Hour), sql.NullTime{}, "Safari", "macOS")

		removed, err := otpcredential.Remove(ctx, database, owner)
		require.NoError(t, err)
		require.True(t, removed.Removed)
		assert.Equal(t, int64(3), removed.ForgottenRememberedBrowserCount)

		reloaded, err := database.GetUserByID(ctx, nil, owner.ID)
		require.NoError(t, err)
		assert.False(t, reloaded.OTPEnabled)
		assert.Equal(t, owner.Level2Generation+1, reloaded.Level2Generation)

		ownerRows, err := database.GetRememberedBrowsersByUserID(ctx, nil, owner.ID)
		require.NoError(t, err)
		assert.Empty(t, ownerRows, "all active and stale remembered browsers must be deleted immediately on OTP removal")

		bystanderRows, err := database.GetRememberedBrowsersByUserID(ctx, nil, bystander.ID)
		require.NoError(t, err)
		require.Len(t, bystanderRows, 1)
		assert.Equal(t, bystanderEntry.ManagementID, bystanderRows[0].ManagementID)

		// Session survives removal and is lowered to password-only.
		sessionAfter, err := database.GetUserSessionByID(ctx, nil, session.ID)
		require.NoError(t, err)
		require.NotNil(t, sessionAfter, "OTP removal must not end live sessions")
		assert.Equal(t, oidc.AuthMethodPassword.String(), sessionAfter.AuthMethods)
		assert.Equal(t, record.ACRLevel2Optional, sessionAfter.ACRLevel)

		// Replacement enrollment (Establish) succeeds even when remembered-browser deletion is unavailable.
		failingDB := &failingRememberedBrowserPurgeDB{Database: database, failErr: assert.AnError}
		established, err := otpcredential.Establish(ctx, failingDB, dataCipher, reloaded, otptest.NewSecret(t))
		require.NoError(t, err)
		assert.True(t, established.Established)
	})

	t.Run("purge failure rolls back authenticator removal, generation advance, recovery codes, and session lowering", func(t *testing.T) {
		owner := createEligibleOTPUserOn(t, database)
		replaceRecoveryCodes(t, owner.ID, recoveryCodeHashes(10))

		session := createTestUserSession(t, owner.ID)
		session.AuthMethods = oidc.AuthMethodPassword.String() + " " + oidc.AuthMethodOTP.String()
		session.ACRLevel = record.ACRLevel2Mandatory
		require.NoError(t, database.UpdateUserSession(ctx, nil, session))

		entry, _ := seedRememberedBrowserOn(t, database, owner, now.Add(-time.Hour), now.Add(24*time.Hour), sql.NullTime{}, "Chrome", "Linux")

		purgeErr := assert.AnError
		failingDB := &failingRememberedBrowserPurgeDB{Database: database, failErr: purgeErr}

		removed, err := otpcredential.Remove(ctx, failingDB, owner)
		require.ErrorIs(t, err, purgeErr)
		assert.Equal(t, otpcredential.RemoveResult{}, removed)

		reloaded, err := database.GetUserByID(ctx, nil, owner.ID)
		require.NoError(t, err)
		assert.True(t, reloaded.OTPEnabled, "otp_enabled must roll back")
		assert.Equal(t, owner.Level2Generation, reloaded.Level2Generation, "otp_config_generation must roll back")

		remainingCodes, err := database.CountUnusedUserRecoveryCodes(ctx, nil, owner.ID)
		require.NoError(t, err)
		assert.Equal(t, 10, remainingCodes, "recovery codes must roll back")

		rows, err := database.GetRememberedBrowsersByUserID(ctx, nil, owner.ID)
		require.NoError(t, err)
		require.Len(t, rows, 1)
		assert.Equal(t, entry.ManagementID, rows[0].ManagementID)

		sessionAfter, err := database.GetUserSessionByID(ctx, nil, session.ID)
		require.NoError(t, err)
		require.NotNil(t, sessionAfter)
		assert.Equal(t, oidc.AuthMethodPassword.String()+" "+oidc.AuthMethodOTP.String(), sessionAfter.AuthMethods, "session lowering must roll back")
		assert.Equal(t, record.ACRLevel2Mandatory, sessionAfter.ACRLevel)
	})

	t.Run("automatic authenticator lockout via VerifyStored does not purge remembered browsers", func(t *testing.T) {
		user := createTestUser(t)
		user.Enabled = true
		user.OTPEnabled = false
		user.OTPSecretEncrypted = nil
		require.NoError(t, database.UpdateUser(ctx, nil, user))

		seed := otptest.NewSecret(t)
		established, err := otpcredential.Establish(ctx, database, dataCipher, user, seed)
		require.NoError(t, err)
		require.True(t, established.Established)

		owner, err := database.GetUserByID(ctx, nil, user.ID)
		require.NoError(t, err)
		entry, _ := seedRememberedBrowserOn(t, database, owner, now.Add(-time.Hour), now.Add(24*time.Hour), sql.NullTime{}, "Chrome", "Linux")

		// Advance to one failure short of lockout.
		for range record.OTPConsecutiveFailureLimit - 1 {
			disabled, incErr := database.IncrementUserOTPConsecutiveFailures(ctx, nil, owner.ID, owner.Level2Generation)
			require.NoError(t, incErr)
			require.False(t, disabled)
		}
		owner, err = database.GetUserByID(ctx, nil, owner.ID)
		require.NoError(t, err)

		// Final wrong attempt triggers lockout even when browser purge would fail, leaving row intact for cleanup.
		failingDB := &failingRememberedBrowserPurgeDB{Database: database, failErr: assert.AnError}
		verified, err := otpcredential.VerifyStored(ctx, failingDB, dataCipher, owner, "000000", now)
		require.NoError(t, err)
		assert.Equal(t, otpcredential.OutcomeWrong, verified.Outcome)
		assert.True(t, verified.Disabled)

		rows, err := database.GetRememberedBrowsersByUserID(ctx, nil, owner.ID)
		require.NoError(t, err)
		require.Len(t, rows, 1, "automatic lockout must not purge remembered browsers")
		assert.Equal(t, entry.ManagementID, rows[0].ManagementID)
	})
}

func TestAccountDeletion_PreCascadeRememberedBrowserPurgeAndRollback(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 10, 7, 12, 0, 0, 0, time.UTC)

	t.Run("counts active, expired, and stale rows before DeleteUser while preserving bystander rows", func(t *testing.T) {
		owner := createEligibleOTPUserOn(t, database)
		bystander := createEligibleOTPUserOn(t, database)

		_, _ = seedRememberedBrowserOn(t, database, owner, now.Add(-time.Hour), now.Add(24*time.Hour), sql.NullTime{}, "Chrome", "Linux")
		_, _ = seedRememberedBrowserOn(t, database, owner, now.Add(-48*time.Hour), now.Add(-time.Hour), sql.NullTime{}, "Firefox", "macOS")
		staleEntry, _ := newTestRememberedBrowser(owner.ID, now.Add(-2*time.Hour))
		staleEntry.AuthStateGeneration = owner.AuthStateGeneration - 1
		staleEntry.Level2Generation = owner.Level2Generation
		staleEntry.ExpiresAt = now.Add(24 * time.Hour)
		require.NoError(t, database.CreateRememberedBrowser(ctx, nil, staleEntry, rememberedbrowser.MintSecret().Digest()))
		bystanderEntry, _ := seedRememberedBrowserOn(t, database, bystander, now.Add(-time.Hour), now.Add(24*time.Hour), sql.NullTime{}, "Safari", "macOS")

		var counted int64
		err := database.RunInTransaction(ctx, func(tx *sql.Tx) error {
			counted = 0
			locked, err := database.GetUserByIDForUpdate(ctx, tx, owner.ID)
			if err != nil {
				return err
			}
			require.NotNil(t, locked)
			n, err := database.DeleteRememberedBrowsersByUserID(ctx, tx, owner.ID)
			if err != nil {
				return err
			}
			if err := database.DeleteUser(ctx, tx, owner.ID); err != nil {
				return err
			}
			counted = n
			return nil
		})
		require.NoError(t, err)
		assert.Equal(t, int64(3), counted, "pre-cascade purge must count active, expired, and stale rows")

		deletedOwner, err := database.GetUserByID(ctx, nil, owner.ID)
		require.NoError(t, err)
		assert.Nil(t, deletedOwner)

		ownerRows, err := database.GetRememberedBrowsersByUserID(ctx, nil, owner.ID)
		require.NoError(t, err)
		assert.Empty(t, ownerRows)

		bystanderRows, err := database.GetRememberedBrowsersByUserID(ctx, nil, bystander.ID)
		require.NoError(t, err)
		require.Len(t, bystanderRows, 1)
		assert.Equal(t, bystanderEntry.ManagementID, bystanderRows[0].ManagementID)
	})

	t.Run("rollback after pre-cascade purge and DeleteUser restores user and remembered browsers", func(t *testing.T) {
		owner := createEligibleOTPUserOn(t, database)
		entry, _ := seedRememberedBrowserOn(t, database, owner, now.Add(-time.Hour), now.Add(24*time.Hour), sql.NullTime{}, "Edge", "Windows")

		rollbackErr := assert.AnError
		err := database.RunInTransaction(ctx, func(tx *sql.Tx) error {
			locked, err := database.GetUserByIDForUpdate(ctx, tx, owner.ID)
			if err != nil {
				return err
			}
			require.NotNil(t, locked)
			n, err := database.DeleteRememberedBrowsersByUserID(ctx, tx, owner.ID)
			if err != nil {
				return err
			}
			assert.Equal(t, int64(1), n)
			if err := database.DeleteUser(ctx, tx, owner.ID); err != nil {
				return err
			}
			return rollbackErr
		})
		require.ErrorIs(t, err, rollbackErr)

		stillThere, err := database.GetUserByID(ctx, nil, owner.ID)
		require.NoError(t, err)
		require.NotNil(t, stillThere, "user must survive rollback")

		rows, err := database.GetRememberedBrowsersByUserID(ctx, nil, owner.ID)
		require.NoError(t, err)
		require.Len(t, rows, 1, "remembered browsers must survive rollback")
		assert.Equal(t, entry.ManagementID, rows[0].ManagementID)
	})
}
