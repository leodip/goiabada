package datatests

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDeleteExpiredOrInvalidatedRememberedBrowsers_MixedRowsExactCutoffClientRefusalRepeatedAndPreservedSessions(t *testing.T) {
	clearRememberedBrowsersTable(t)
	t.Cleanup(func() { clearRememberedBrowsersTable(t) })

	ctx := context.Background()
	saoPaulo := time.FixedZone("BRT", -3*60*60)
	nowLocal := time.Date(2026, 6, 15, 9, 30, 0, 500_000_000, saoPaulo)
	nowUTC := time.Date(2026, 6, 15, 12, 30, 0, 500_000_000, time.UTC)
	created := nowUTC.Add(-48 * time.Hour)

	// --- Surviving rows ---
	// 1. Ordinary valid active entry.
	validOwner := createEligibleOTPUserOn(t, database)
	validEntry, _ := seedRememberedBrowserOn(t, database, validOwner,
		created, nowUTC.Add(7*24*time.Hour), sql.NullTime{}, "Chrome 132", "Linux")

	// 2. Entry expiring 1 microsecond strictly after nowUTC (must survive).
	validEdgeOwner := createEligibleOTPUserOn(t, database)
	validEdgeEntry, _ := seedRememberedBrowserOn(t, database, validEdgeOwner,
		created, nowUTC.Add(time.Microsecond), sql.NullTime{}, "Firefox 132", "macOS")

	// 3. Entry whose owner is 1 failure below OTPConsecutiveFailureLimit (99 < 100, still eligible).
	almostLockedOwner := createEligibleOTPUserOn(t, database)
	almostLockedEntry, _ := seedRememberedBrowserOn(t, database, almostLockedOwner,
		created, nowUTC.Add(7*24*time.Hour), sql.NullTime{}, "Safari 18", "macOS")
	for i := range record.OTPConsecutiveFailureLimit - 1 {
		disabled, err := database.IncrementUserOTPConsecutiveFailures(ctx, nil, almostLockedOwner.ID, almostLockedOwner.OTPConfigGeneration)
		require.NoError(t, err)
		require.Falsef(t, disabled, "failure %d must not disable authenticator", i+1)
	}

	// 4. Entry whose owner's session is bound only to a client that refuses remembered browsers /
	// is disabled: client-level refusals must never delete remembered_browsers rows (#1169 decision 8).
	clientRefusalOwner := createEligibleOTPUserOn(t, database)
	clientRefusalEntry, _ := seedRememberedBrowserOn(t, database, clientRefusalOwner,
		created, nowUTC.Add(7*24*time.Hour), sql.NullTime{}, "Edge 132", "Windows")
	refusingClient := createTestClient(t)
	refusingClient.Enabled = false
	require.NoError(t, database.UpdateClient(ctx, nil, refusingClient))
	clientRefusalSession := createTestUserSessionWithClient(t, clientRefusalOwner.ID, refusingClient.ID)
	require.NoError(t, database.RunInTransaction(ctx, func(tx *sql.Tx) error {
		bound, bindErr := database.SetUserSessionRememberedBrowserManagementID(
			ctx, tx, clientRefusalSession.ID, clientRefusalOwner.ID, clientRefusalEntry.ManagementID)
		require.NoError(t, bindErr)
		require.True(t, bound)
		return nil
	}))

	// --- Rows that MUST be deleted ---
	// 1. Expired 1 microsecond before nowUTC.
	expiredPastOwner := createEligibleOTPUserOn(t, database)
	expiredPast, _ := seedRememberedBrowserOn(t, database, expiredPastOwner,
		created, nowUTC.Add(-time.Microsecond), sql.NullTime{}, "Past", "Linux")

	// 2. Expired at exact cutoff equality (expires_at == nowUTC; equality is expired).
	expiredExactOwner := createEligibleOTPUserOn(t, database)
	expiredExact, _ := seedRememberedBrowserOn(t, database, expiredExactOwner,
		created, nowUTC, sql.NullTime{}, "Exact", "Linux")

	// 3. Stale AuthStateGeneration (password change / reset / user-wide revocation).
	staleAuthOwner := createEligibleOTPUserOn(t, database)
	staleAuth, _ := seedRememberedBrowserOn(t, database, staleAuthOwner,
		created, nowUTC.Add(7*24*time.Hour), sql.NullTime{}, "StaleAuth", "Linux")
	require.NoError(t, database.RunInTransaction(ctx, func(tx *sql.Tx) error {
		_, err := database.IncrementUserAuthStateGeneration(ctx, tx, staleAuthOwner.ID)
		return err
	}))

	// 4. Stale OTPConfigGeneration (authenticator replaced).
	staleOTPOwner := createEligibleOTPUserOn(t, database)
	staleOTP, _ := seedRememberedBrowserOn(t, database, staleOTPOwner,
		created, nowUTC.Add(7*24*time.Hour), sql.NullTime{}, "StaleOTP", "Linux")
	require.NoError(t, database.RunInTransaction(ctx, func(tx *sql.Tx) error {
		_, err := database.IncrementUserOTPConfigGeneration(ctx, tx, staleOTPOwner.ID)
		return err
	}))

	// 5. Disabled account (generations still match).
	disabledOwner := createEligibleOTPUserOn(t, database)
	disabledEntry, _ := seedRememberedBrowserOn(t, database, disabledOwner,
		created, nowUTC.Add(7*24*time.Hour), sql.NullTime{}, "DisabledUser", "Linux")
	changed, err := database.TrySetUserEnabled(ctx, nil, disabledOwner.ID, true, false)
	require.NoError(t, err)
	require.True(t, changed)

	// 6. Authenticator removed through the real writer (TryRemoveUserOTP clears both otp_enabled
	// and otp_secret_encrypted without incrementing otp_config_generation, so both predicates catch
	// it; fixtures 7 and 8 cover the missing-secret predicates).
	removedOTPOwner := createEligibleOTPUserOn(t, database)
	removedOTPEntry, _ := seedRememberedBrowserOn(t, database, removedOTPOwner,
		created, nowUTC.Add(7*24*time.Hour), sql.NullTime{}, "RemovedOTP", "Linux")
	removed, err := database.TryRemoveUserOTP(ctx, nil, removedOTPOwner.ID, removedOTPOwner.OTPConfigGeneration)
	require.NoError(t, err)
	require.True(t, removed)

	// 7. OTPEnabled true with NULL otp_secret_encrypted.
	nullSecretOwner := createEligibleOTPUserOn(t, database)
	nullSecretEntry, _ := seedRememberedBrowserOn(t, database, nullSecretOwner,
		created, nowUTC.Add(7*24*time.Hour), sql.NullTime{}, "NullSecret", "Linux")
	nullSecretOwner.OTPSecretEncrypted = nil
	require.NoError(t, database.UpdateUser(ctx, nil, nullSecretOwner))

	// 8. OTPEnabled true with zero-length (non-NULL) otp_secret_encrypted.
	emptySecretOwner := createEligibleOTPUserOn(t, database)
	emptySecretEntry, _ := seedRememberedBrowserOn(t, database, emptySecretOwner,
		created, nowUTC.Add(7*24*time.Hour), sql.NullTime{}, "EmptySecret", "Linux")
	emptySecretOwner.OTPSecretEncrypted = []byte{}
	require.NoError(t, database.UpdateUser(ctx, nil, emptySecretOwner))

	// 9. Authenticator locked out via consecutive failures (OTPEnabled stays true, generations match).
	lockedOwner := createEligibleOTPUserOn(t, database)
	lockedEntry, _ := seedRememberedBrowserOn(t, database, lockedOwner,
		created, nowUTC.Add(7*24*time.Hour), sql.NullTime{}, "LockedOTP", "Linux")
	for i := range record.OTPConsecutiveFailureLimit {
		disabled, incErr := database.IncrementUserOTPConsecutiveFailures(ctx, nil, lockedOwner.ID, lockedOwner.OTPConfigGeneration)
		require.NoError(t, incErr)
		if i == record.OTPConsecutiveFailureLimit-1 {
			require.True(t, disabled)
		}
	}

	// Attach sessions to both a surviving entry and a swept entry so we prove the sweep leaves
	// user_sessions and their management ID snapshots untouched.
	validSession := createTestUserSession(t, validOwner.ID)
	sweptSession := createTestUserSession(t, expiredExactOwner.ID)
	unmarkedSession := createTestUserSession(t, staleAuthOwner.ID)
	require.NoError(t, database.RunInTransaction(ctx, func(tx *sql.Tx) error {
		ok1, err1 := database.SetUserSessionRememberedBrowserManagementID(ctx, tx, validSession.ID, validOwner.ID, validEntry.ManagementID)
		require.NoError(t, err1)
		require.True(t, ok1)
		ok2, err2 := database.SetUserSessionRememberedBrowserManagementID(ctx, tx, sweptSession.ID, expiredExactOwner.ID, expiredExact.ManagementID)
		require.NoError(t, err2)
		require.True(t, ok2)
		return nil
	}))

	// Run the sweep with a non-UTC timestamp carrying sub-microsecond nanoseconds (truncated to
	// UTC microseconds like every other remembered-browser comparison).
	deleted, err := database.DeleteExpiredOrInvalidatedRememberedBrowsers(ctx, nil, nowLocal.Add(789*time.Nanosecond))
	require.NoError(t, err)
	assert.Equal(t, int64(9), deleted, "must delete all 9 expired or invalidated entries on %s", dbType())

	// Verify all 4 valid entries survived and agree with EvaluateEntryActive.
	policy := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30}
	for _, tc := range []struct {
		name  string
		entry *record.RememberedBrowser
		owner int64
	}{
		{"valid active", validEntry, validOwner.ID},
		{"valid 1us after cutoff", validEdgeEntry, validEdgeOwner.ID},
		{"valid 99 otp failures", almostLockedEntry, almostLockedOwner.ID},
		{"valid despite client refusal", clientRefusalEntry, clientRefusalOwner.ID},
	} {
		stored, getErr := database.GetRememberedBrowserByID(ctx, nil, tc.entry.ID)
		require.NoError(t, getErr)
		require.NotNilf(t, stored, "%s must survive sweep on %s", tc.name, dbType())

		user, userErr := database.GetUserByID(ctx, nil, tc.owner)
		require.NoError(t, userErr)
		_, active := rememberedbrowser.EvaluateEntryActive(stored, user, policy, nowUTC)
		assert.Truef(t, active, "%s must remain active under EvaluateEntryActive", tc.name)
	}

	// Verify all 9 expired or invalidated entries were physically deleted.
	for _, tc := range []struct {
		name  string
		entry *record.RememberedBrowser
	}{
		{"expired 1us past", expiredPast},
		{"expired exact cutoff", expiredExact},
		{"stale auth_state_generation", staleAuth},
		{"stale otp_config_generation", staleOTP},
		{"disabled user", disabledEntry},
		{"removed OTP", removedOTPEntry},
		{"null OTP secret", nullSecretEntry},
		{"empty OTP secret", emptySecretEntry},
		{"locked OTP authenticator", lockedEntry},
	} {
		stored, getErr := database.GetRememberedBrowserByID(ctx, nil, tc.entry.ID)
		require.NoError(t, getErr)
		assert.Nilf(t, stored, "%s must be deleted by sweep on %s", tc.name, dbType())
	}

	// Verify all user_sessions rows and their snapshots are preserved.
	for _, tc := range []struct {
		name       string
		sessionID  int64
		wantMgmtID sql.NullString
	}{
		{"valid owner session", validSession.ID, sql.NullString{String: validEntry.ManagementID, Valid: true}},
		{"swept entry session keeps dangling snapshot", sweptSession.ID, sql.NullString{String: expiredExact.ManagementID, Valid: true}},
		{"unmarked session of stale owner", unmarkedSession.ID, sql.NullString{}},
		{"client refusal session", clientRefusalSession.ID, sql.NullString{String: clientRefusalEntry.ManagementID, Valid: true}},
	} {
		gotSession, sessErr := database.GetUserSessionByID(ctx, nil, tc.sessionID)
		require.NoError(t, sessErr)
		require.NotNilf(t, gotSession, "%s must be preserved on %s", tc.name, dbType())
		assert.Equal(t, tc.wantMgmtID, gotSession.RememberedBrowserManagementID, tc.name)
	}

	// Repeated cleanup is idempotent: deletes 0 rows and keeps the 4 valid rows intact.
	deletedAgain, err := database.DeleteExpiredOrInvalidatedRememberedBrowsers(ctx, nil, nowUTC)
	require.NoError(t, err)
	assert.Equal(t, int64(0), deletedAgain, "repeated sweep must delete nothing on %s", dbType())

	for _, id := range []int64{validEntry.ID, validEdgeEntry.ID, almostLockedEntry.ID, clientRefusalEntry.ID} {
		stored, getErr := database.GetRememberedBrowserByID(ctx, nil, id)
		require.NoError(t, getErr)
		assert.NotNil(t, stored)
	}
}

// TestDeleteExpiredOrInvalidatedRememberedBrowsers_ZeroSubsecondAndMicrosecondCutoffs verifies
// exact UTC microsecond ordering across whole-second and fractional-second instants (guarding
// SQLite's variable-width fractional timestamp text formatting).
func TestDeleteExpiredOrInvalidatedRememberedBrowsers_ZeroSubsecondAndMicrosecondCutoffs(t *testing.T) {
	clearRememberedBrowsersTable(t)
	t.Cleanup(func() { clearRememberedBrowsersTable(t) })

	ctx := context.Background()
	owner := createEligibleOTPUserOn(t, database)
	wholeSec := time.Date(2026, 6, 15, 12, 30, 0, 0, time.UTC)
	created := wholeSec.Add(-24 * time.Hour)

	beforeWhole, _ := seedRememberedBrowserOn(t, database, owner, created, wholeSec.Add(-time.Microsecond), sql.NullTime{}, "B1", "Linux")
	atWhole, _ := seedRememberedBrowserOn(t, database, owner, created, wholeSec, sql.NullTime{}, "B2", "Linux")
	afterWhole1us, _ := seedRememberedBrowserOn(t, database, owner, created, wholeSec.Add(time.Microsecond), sql.NullTime{}, "B3", "Linux")
	atHalfSec, _ := seedRememberedBrowserOn(t, database, owner, created, wholeSec.Add(500*time.Millisecond), sql.NullTime{}, "B4", "Linux")
	afterHalfSec1us, _ := seedRememberedBrowserOn(t, database, owner, created, wholeSec.Add(500*time.Millisecond+time.Microsecond), sql.NullTime{}, "B5", "Linux")

	// Sweep at exact whole second: beforeWhole and atWhole expire; +1us, +500ms, +500.001ms survive.
	deleted1, err := database.DeleteExpiredOrInvalidatedRememberedBrowsers(ctx, nil, wholeSec)
	require.NoError(t, err)
	assert.Equal(t, int64(2), deleted1)

	for _, goneID := range []int64{beforeWhole.ID, atWhole.ID} {
		got, getErr := database.GetRememberedBrowserByID(ctx, nil, goneID)
		require.NoError(t, getErr)
		assert.Nil(t, got)
	}
	for _, keptID := range []int64{afterWhole1us.ID, atHalfSec.ID, afterHalfSec1us.ID} {
		got, getErr := database.GetRememberedBrowserByID(ctx, nil, keptID)
		require.NoError(t, getErr)
		assert.NotNil(t, got)
	}

	// Sweep at +500ms: +1us and +500ms expire; +500ms+1us survives.
	deleted2, err := database.DeleteExpiredOrInvalidatedRememberedBrowsers(ctx, nil, wholeSec.Add(500*time.Millisecond))
	require.NoError(t, err)
	assert.Equal(t, int64(2), deleted2)

	for _, goneID := range []int64{afterWhole1us.ID, atHalfSec.ID} {
		got, getErr := database.GetRememberedBrowserByID(ctx, nil, goneID)
		require.NoError(t, getErr)
		assert.Nil(t, got)
	}
	kept, err := database.GetRememberedBrowserByID(ctx, nil, afterHalfSec1us.ID)
	require.NoError(t, err)
	assert.NotNil(t, kept)
}

func TestDeleteExpiredOrInvalidatedRememberedBrowsers_TransactionRollback(t *testing.T) {
	clearRememberedBrowsersTable(t)
	t.Cleanup(func() { clearRememberedBrowsersTable(t) })

	ctx := context.Background()
	owner := createEligibleOTPUserOn(t, database)
	now := time.Date(2026, 6, 15, 12, 30, 0, 0, time.UTC)

	expired, _ := seedRememberedBrowserOn(t, database, owner,
		now.Add(-48*time.Hour), now.Add(-time.Second), sql.NullTime{}, "Rollback", "Linux")

	tx := beginTx(t)
	deleted, err := database.DeleteExpiredOrInvalidatedRememberedBrowsers(ctx, tx, now)
	require.NoError(t, err)
	assert.Equal(t, int64(1), deleted)
	require.NoError(t, database.RollbackTransaction(ctx, tx))

	stored, err := database.GetRememberedBrowserByID(ctx, nil, expired.ID)
	require.NoError(t, err)
	assert.NotNil(t, stored, "rolled-back sweep must leave expired row intact on %s", dbType())
}
