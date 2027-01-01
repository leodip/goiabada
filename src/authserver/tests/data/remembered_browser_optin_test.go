package datatests

import (
	"context"
	"database/sql"
	"errors"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/handlers"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func int64Ptr(v int64) *int64 { return &v }

func validCreationProofFor(user *record.User, now time.Time) rememberedbrowser.CreationProof {
	return rememberedbrowser.CreationProof{
		ExplicitOptIn:       true,
		Kind:                rememberedbrowser.ProofKindPasswordAndExistingTOTP,
		Ceremony:            rememberedbrowser.CeremonyActive,
		PasswordVerifiedAt:  now.Add(-2 * time.Minute),
		OTPVerifiedAt:       now.Add(-1 * time.Minute),
		OTPSetupRequired:    false,
		AuthStateGeneration: int64Ptr(user.AuthStateGeneration),
		Level2Generation:    int64Ptr(user.Level2Generation),
	}
}

func runComposedOptInOn(
	ctx context.Context,
	db data.Database,
	signingInUser *record.User,
	settingsID int64,
	clientID int64,
	policy rememberedbrowser.Policy,
	frozenDays int,
	acceptedDays int,
	clientAllowed bool,
	proof rememberedbrowser.CreationProof,
	hint rememberedbrowser.PredecessorHint,
	now time.Time,
) (rememberedbrowser.OptInResult, rememberedbrowser.AcquiredLocks, error) {
	var committed rememberedbrowser.OptInResult
	var committedLocks rememberedbrowser.AcquiredLocks

	err := db.RunInTransaction(ctx, func(tx *sql.Tx) error {
		committed.Discard()
		committed = rememberedbrowser.OptInResult{}
		committedLocks = rememberedbrowser.AcquiredLocks{}

		locks, lockErr := rememberedbrowser.AcquireLocksTx(ctx, db, tx, rememberedbrowser.LockRequest{
			UserIDs:              hint.LockUserIDs(signingInUser.ID),
			SettingsID:           settingsID,
			ClientID:             clientID,
			Level2EvidenceUserID: signingInUser.ID,
			Level2Evidence: signinmethods.Level2Evidence{
				Claimed:    true,
				Generation: int64Ptr(signingInUser.Level2Generation),
			},
		})
		if lockErr != nil {
			return lockErr
		}

		lockedEntries, entryLockErr := rememberedbrowser.AcquireOptInEntriesTx(ctx, db, tx, locks, signingInUser.ID, hint)
		if entryLockErr != nil {
			return entryLockErr
		}

		res, optErr := rememberedbrowser.ConfirmOptInTx(ctx, db, tx, locks, lockedEntries, rememberedbrowser.OptInRequest{
			UserID:               signingInUser.ID,
			Policy:               policy,
			ClientAllowed:        clientAllowed,
			FrozenLifetimeDays:   frozenDays,
			AcceptedLifetimeDays: acceptedDays,
			Proof:                proof,
			Predecessor:          hint,
			BrowserName:          "Chrome 132",
			BrowserOS:            "Linux",
			Now:                  now,
		})
		if optErr != nil {
			return optErr
		}
		committed = res
		committedLocks = locks
		return nil
	})
	if err != nil {
		committed.Discard()
		return rememberedbrowser.OptInResult{}, rememberedbrowser.AcquiredLocks{}, err
	}
	return committed, committedLocks, nil
}

func TestRememberedBrowser_OptIn_CeilingsIndependentMintAndReplacement(t *testing.T) {
	ctx := context.Background()

	t.Run("enforces minimum of frozen, accepted, and current lifetime across DST at UTC microsecond precision", func(t *testing.T) {
		owner := createEligibleOTPUserOn(t, database)
		settings := createRememberedBrowserSettings(t, true, 30)
		client := createRememberedBrowserClient(t, true)

		// Crosses US spring-forward DST (2026-03-08) using elapsed 24-hour UTC days.
		now := time.Date(2026, 3, 7, 12, 34, 56, 654_321_999, time.UTC)
		wantCreated := now.Truncate(time.Microsecond)

		for _, tc := range []struct {
			name     string
			frozen   int
			accepted int
			current  int
			wantDays int
		}{
			{"frozen ceiling wins", 1, 30, 90, 1},
			{"accepted ceiling wins", 90, 7, 30, 7},
			{"current policy ceiling wins", 90, 60, 14, 14},
			{"maximum 90 days", 90, 90, 90, 90},
		} {
			t.Run(tc.name, func(t *testing.T) {
				settings.RememberBrowserEnabled = true
				settings.RememberBrowserLifetimeDays = tc.current
				require.NoError(t, database.UpdateSettings(ctx, nil, settings))

				res, _, err := runComposedOptInOn(ctx, database, owner, settings.ID, client.ID,
					rememberedbrowser.Policy{Enabled: true, LifetimeDays: tc.current},
					tc.frozen, tc.accepted, true,
					validCreationProofFor(owner, now), rememberedbrowser.PredecessorHint{}, now)
				require.NoError(t, err)
				require.True(t, res.Created)
				require.NotNil(t, res.Entry)
				defer res.Discard()

				wantExpires := wantCreated.Add(time.Duration(tc.wantDays) * 24 * time.Hour)
				assert.True(t, wantCreated.Equal(res.Entry.CreatedAt))
				assert.True(t, wantExpires.Equal(res.Entry.ExpiresAt))
				assert.Nil(t, res.Entry.LastUsedAt)

				stored, err := database.GetRememberedBrowserByManagementID(ctx, nil, res.Entry.ManagementID)
				require.NoError(t, err)
				require.NotNil(t, stored)
				assert.True(t, wantCreated.Equal(stored.CreatedAt))
				assert.True(t, wantExpires.Equal(stored.ExpiresAt))
				assert.False(t, stored.LastUsedAt.Valid)
			})
		}
	})

	t.Run("independent minting on absent, unknown, expired, and stale inputs never adopts supplied value", func(t *testing.T) {
		owner := createEligibleOTPUserOn(t, database)
		other := createEligibleOTPUserOn(t, database)
		settings := createRememberedBrowserSettings(t, true, 30)
		client := createRememberedBrowserClient(t, true)
		now := time.Date(2026, 7, 15, 10, 0, 0, 250_000_000, time.UTC)
		policy := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30}

		// Seed an expired entry for other and a stale-generation entry for other.
		otherExpired, expiredSecret := seedRememberedBrowserOn(t, database, other,
			now.Add(-48*time.Hour), now, sql.NullTime{}, "Safari 18", "macOS")
		otherStale, staleSecret := seedRememberedBrowserOn(t, database, other,
			now.Add(-2*time.Hour), now.Add(20*24*time.Hour), sql.NullTime{}, "Firefox 132", "Linux")
		// Advance other's auth state generation so otherStale becomes stale.
		tx := beginTx(t)
		_, err := database.IncrementUserAuthStateGeneration(ctx, tx, other.ID)
		require.NoError(t, err)
		require.NoError(t, database.CommitTransaction(ctx, tx))

		unknownSecret := rememberedbrowser.MintSecret()
		inputs := []struct {
			name   string
			secret rememberedbrowser.Secret
		}{
			{"absent", rememberedbrowser.Secret{}},
			{"unknown", unknownSecret},
			{"expired", expiredSecret},
			{"stale", staleSecret},
		}

		for _, tc := range inputs {
			t.Run(tc.name, func(t *testing.T) {
				hint, hintErr := rememberedbrowser.DiscoverPredecessorHint(ctx, database, tc.secret, policy, now)
				require.NoError(t, hintErr)
				assert.False(t, hint.IsRecognized())

				res, _, optErr := runComposedOptInOn(ctx, database, owner, settings.ID, client.ID,
					policy, 30, 30, true, validCreationProofFor(owner, now), hint, now)
				require.NoError(t, optErr)
				require.True(t, res.Created)
				assert.Empty(t, res.AuditRemovals, "miss must not report replacement")

				wireVal, _, ok := res.Issued.TakeForHeader()
				require.True(t, ok)
				minted, valid := rememberedbrowser.ParseSecret(wireVal)
				require.True(t, valid)
				if !tc.secret.IsZero() {
					assert.False(t, minted.Equal(tc.secret), "must never adopt supplied secret")
				}

				stored, getErr := database.GetRememberedBrowserBySecretHash(ctx, nil, minted.Digest())
				require.NoError(t, getErr)
				require.NotNil(t, stored)
				assert.Equal(t, res.Entry.ManagementID, stored.ManagementID)
				assert.Equal(t, owner.ID, stored.UserID)
			})
		}

		// Neither of other's non-active rows was touched by owner's independent opt-ins.
		stillExpired, err := database.GetRememberedBrowserByID(ctx, nil, otherExpired.ID)
		require.NoError(t, err)
		assert.NotNil(t, stillExpired)
		stillStale, err := database.GetRememberedBrowserByID(ctx, nil, otherStale.ID)
		require.NoError(t, err)
		assert.NotNil(t, stillStale)
	})

	t.Run("same-owner and cross-owner replacement rotate predecessor and record safe audit reason", func(t *testing.T) {
		userLow := createEligibleOTPUserOn(t, database)
		userHigh := createEligibleOTPUserOn(t, database)
		if userLow.ID > userHigh.ID {
			userLow, userHigh = userHigh, userLow
		}
		settings := createRememberedBrowserSettings(t, true, 30)
		client := createRememberedBrowserClient(t, true)
		now := time.Date(2026, 7, 16, 10, 0, 0, 0, time.UTC)
		policy := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30}

		// 1. Same-owner replacement.
		samePred, samePredSecret := seedRememberedBrowserOn(t, database, userLow,
			now.Add(-2*time.Hour), now.Add(20*24*time.Hour), sql.NullTime{}, "Old Chrome", "Linux")
		sameHint, err := rememberedbrowser.DiscoverPredecessorHint(ctx, database, samePredSecret, policy, now)
		require.NoError(t, err)
		require.True(t, sameHint.IsRecognized())

		sameRes, sameLocks, err := runComposedOptInOn(ctx, database, userLow, settings.ID, client.ID,
			policy, 30, 30, true, validCreationProofFor(userLow, now), sameHint, now)
		require.NoError(t, err)
		require.True(t, sameRes.Created)
		defer sameRes.Discard()
		assert.Equal(t, []int64{userLow.ID}, sameLocks.UserOrder)
		assert.Equal(t, []rememberedbrowser.Removal{{
			UserID:       userLow.ID,
			ManagementID: samePred.ManagementID,
			Reason:       rememberedbrowser.ChangeReasonReplaced,
		}}, sameRes.AuditRemovals)
		assert.NotEqual(t, samePred.ManagementID, sameRes.Entry.ManagementID)

		gone, err := database.GetRememberedBrowserByID(ctx, nil, samePred.ID)
		require.NoError(t, err)
		assert.Nil(t, gone, "same-owner predecessor must be rotated out")

		// 2. Cross-owner replacement: high signs in replacing low's predecessor (locks [low, high]).
		crossPred1, crossSecret1 := seedRememberedBrowserOn(t, database, userLow,
			now.Add(-time.Hour), now.Add(20*24*time.Hour), sql.NullTime{}, "Low Browser", "macOS")
		hint1, err := rememberedbrowser.DiscoverPredecessorHint(ctx, database, crossSecret1, policy, now)
		require.NoError(t, err)
		require.True(t, hint1.IsRecognized())

		res1, locks1, err := runComposedOptInOn(ctx, database, userHigh, settings.ID, client.ID,
			policy, 30, 30, true, validCreationProofFor(userHigh, now), hint1, now)
		require.NoError(t, err)
		require.True(t, res1.Created)
		defer res1.Discard()
		assert.Equal(t, []int64{userLow.ID, userHigh.ID}, locks1.UserOrder, "must lock both owners in ascending ID order")
		assert.Equal(t, []rememberedbrowser.Removal{{
			UserID:       userLow.ID,
			ManagementID: crossPred1.ManagementID,
			Reason:       rememberedbrowser.ChangeReasonReplaced,
		}}, res1.AuditRemovals)

		gone1, err := database.GetRememberedBrowserByID(ctx, nil, crossPred1.ID)
		require.NoError(t, err)
		assert.Nil(t, gone1)

		// 3. Cross-owner replacement in reverse order: low signs in replacing high's predecessor (still locks [low, high]).
		crossPred2, crossSecret2 := seedRememberedBrowserOn(t, database, userHigh,
			now.Add(-time.Hour), now.Add(20*24*time.Hour), sql.NullTime{}, "High Browser", "Windows")
		hint2, err := rememberedbrowser.DiscoverPredecessorHint(ctx, database, crossSecret2, policy, now)
		require.NoError(t, err)
		require.True(t, hint2.IsRecognized())

		res2, locks2, err := runComposedOptInOn(ctx, database, userLow, settings.ID, client.ID,
			policy, 30, 30, true, validCreationProofFor(userLow, now), hint2, now)
		require.NoError(t, err)
		require.True(t, res2.Created)
		defer res2.Discard()
		assert.Equal(t, []int64{userLow.ID, userHigh.ID}, locks2.UserOrder, "must lock both owners in ascending ID order")
		assert.Equal(t, []rememberedbrowser.Removal{{
			UserID:       userHigh.ID,
			ManagementID: crossPred2.ManagementID,
			Reason:       rememberedbrowser.ChangeReasonReplaced,
		}}, res2.AuditRemovals)

		gone2, err := database.GetRememberedBrowserByID(ctx, nil, crossPred2.ID)
		require.NoError(t, err)
		assert.Nil(t, gone2)
	})

	t.Run("ordinary foreign sign-in without explicit opt-in never consumes, renews, clears, or removes owner entry", func(t *testing.T) {
		ownerA := createEligibleOTPUserOn(t, database)
		userB := createEligibleOTPUserOn(t, database)
		settings := createRememberedBrowserSettings(t, true, 30)
		client := createRememberedBrowserClient(t, true)
		now := time.Date(2026, 7, 17, 10, 0, 0, 0, time.UTC)
		policy := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30}

		entryA, secretA := seedRememberedBrowserOn(t, database, ownerA,
			now.Add(-2*time.Hour), now.Add(20*24*time.Hour), sql.NullTime{}, "Owner A Safari", "macOS")
		hintA, err := rememberedbrowser.DiscoverPredecessorHint(ctx, database, secretA, policy, now)
		require.NoError(t, err)
		require.True(t, hintA.IsRecognized())

		ordinaryProof := validCreationProofFor(userB, now)
		ordinaryProof.ExplicitOptIn = false

		res, _, err := runComposedOptInOn(ctx, database, userB, settings.ID, client.ID,
			policy, 30, 30, true, ordinaryProof, hintA, now)
		require.NoError(t, err)
		assert.False(t, res.Created)
		assert.True(t, res.Issued.IsZero())
		assert.Empty(t, res.AuditRemovals)

		reloadedA, err := database.GetRememberedBrowserByID(ctx, nil, entryA.ID)
		require.NoError(t, err)
		require.NotNil(t, reloadedA, "ordinary B sign-in must leave A's entry intact")
		assert.True(t, entryA.ExpiresAt.Equal(reloadedA.ExpiresAt), "A's deadline must not be renewed")
		assert.False(t, reloadedA.LastUsedAt.Valid, "A's last_used_at must not be touched")
	})
}

func TestRememberedBrowser_OptIn_StalePruningCapEvictionTiesAndRollback(t *testing.T) {
	ctx := context.Background()

	t.Run("prunes stale rows before counting cap, evicts oldest created_at then lowest id ignoring last_used_at", func(t *testing.T) {
		owner := createEligibleOTPUserOn(t, database)
		settings := createRememberedBrowserSettings(t, true, 30)
		client := createRememberedBrowserClient(t, true)
		now := time.Date(2026, 7, 20, 12, 0, 0, 0, time.UTC)
		policy := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30}

		// Seed 3 stale rows for owner: expired-at-equality, wrong auth_state_generation, wrong otp_config_generation.
		staleExpired, _ := seedRememberedBrowserOn(t, database, owner, now.Add(-5*time.Hour), now, sql.NullTime{}, "StaleExp", "Linux")
		staleAuth := &record.RememberedBrowser{
			UserID:              owner.ID,
			ManagementID:        newTestManagementID(),
			BrowserName:         "StaleAuth",
			BrowserOS:           "Linux",
			CreatedAt:           now.Add(-4 * time.Hour),
			ExpiresAt:           now.Add(15 * 24 * time.Hour),
			AuthStateGeneration: owner.AuthStateGeneration - 1,
			Level2Generation:    owner.Level2Generation,
		}
		require.NoError(t, database.CreateRememberedBrowser(ctx, nil, staleAuth, rememberedbrowser.MintSecret().Digest()))
		staleOTP := &record.RememberedBrowser{
			UserID:              owner.ID,
			ManagementID:        newTestManagementID(),
			BrowserName:         "StaleOTP",
			BrowserOS:           "Linux",
			CreatedAt:           now.Add(-3 * time.Hour),
			ExpiresAt:           now.Add(15 * 24 * time.Hour),
			AuthStateGeneration: owner.AuthStateGeneration,
			Level2Generation:    owner.Level2Generation - 1,
		}
		require.NoError(t, database.CreateRememberedBrowser(ctx, nil, staleOTP, rememberedbrowser.MintSecret().Digest()))

		// Seed 10 active rows. The two oldest share the EXACT same created_at timestamp, and the
		// lower-ID one has a VERY RECENT last_used_at to prove last_used_at NEVER protects it from
		// eviction.
		tOldest := now.Add(-10 * time.Hour)
		tieLowID, _ := seedRememberedBrowserOn(t, database, owner, tOldest, now.Add(20*24*time.Hour),
			sql.NullTime{Time: now.Add(-1 * time.Second), Valid: true}, "OldestTieLowID", "Linux")
		tieHighID, _ := seedRememberedBrowserOn(t, database, owner, tOldest, now.Add(20*24*time.Hour),
			sql.NullTime{}, "OldestTieHighID", "Linux")
		require.Less(t, tieLowID.ID, tieHighID.ID)

		for i := range 8 {
			_, _ = seedRememberedBrowserOn(t, database, owner,
				now.Add(-time.Duration(8-i)*time.Hour), now.Add(20*24*time.Hour),
				sql.NullTime{}, "ActiveBrowser", "Linux")
		}

		// Opt in without a predecessor: prunes 3 stale rows, evicts tieLowID (oldest created_at,
		// lowest numeric id, ignoring its recent last_used_at), inserts new -> 10 active rows total.
		res, _, err := runComposedOptInOn(ctx, database, owner, settings.ID, client.ID,
			policy, 30, 30, true, validCreationProofFor(owner, now), rememberedbrowser.PredecessorHint{}, now)
		require.NoError(t, err)
		require.True(t, res.Created)
		defer res.Discard()

		assert.Equal(t, []rememberedbrowser.Removal{{
			UserID:       owner.ID,
			ManagementID: tieLowID.ManagementID,
			Reason:       rememberedbrowser.ChangeReasonEvicted,
		}}, res.AuditRemovals, "only the 1 evicted active row is reported; stale pruning is not reported as eviction")

		// Stale rows are physically gone.
		for _, staleID := range []int64{staleExpired.ID, staleAuth.ID, staleOTP.ID} {
			gone, getErr := database.GetRememberedBrowserByID(ctx, nil, staleID)
			require.NoError(t, getErr)
			assert.Nil(t, gone)
		}

		// tieLowID evicted; tieHighID survives.
		evictedRow, err := database.GetRememberedBrowserByID(ctx, nil, tieLowID.ID)
		require.NoError(t, err)
		assert.Nil(t, evictedRow)
		keptTie, err := database.GetRememberedBrowserByID(ctx, nil, tieHighID.ID)
		require.NoError(t, err)
		assert.NotNil(t, keptTie)

		allRows, err := database.GetRememberedBrowsersByUserID(ctx, nil, owner.ID)
		require.NoError(t, err)
		assert.Len(t, allRows, rememberedbrowser.MaxActiveEntriesPerUser)
	})

	t.Run("eleven pre-existing active rows evict two oldest before inserting to leave ten", func(t *testing.T) {
		owner := createEligibleOTPUserOn(t, database)
		settings := createRememberedBrowserSettings(t, true, 30)
		client := createRememberedBrowserClient(t, true)
		now := time.Date(2026, 7, 21, 12, 0, 0, 0, time.UTC)
		policy := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30}

		seeded := make([]*record.RememberedBrowser, 11)
		for i := range 11 {
			seeded[i], _ = seedRememberedBrowserOn(t, database, owner,
				now.Add(-time.Duration(20-i)*time.Hour), now.Add(20*24*time.Hour),
				sql.NullTime{}, "Browser", "Linux")
		}

		res, _, err := runComposedOptInOn(ctx, database, owner, settings.ID, client.ID,
			policy, 30, 30, true, validCreationProofFor(owner, now), rememberedbrowser.PredecessorHint{}, now)
		require.NoError(t, err)
		require.True(t, res.Created)
		defer res.Discard()

		assert.Equal(t, []rememberedbrowser.Removal{
			{UserID: owner.ID, ManagementID: seeded[0].ManagementID, Reason: rememberedbrowser.ChangeReasonEvicted},
			{UserID: owner.ID, ManagementID: seeded[1].ManagementID, Reason: rememberedbrowser.ChangeReasonEvicted},
		}, res.AuditRemovals)

		active, err := rememberedbrowser.ListActiveEntries(ctx, database, rememberedbrowser.ListRequest{
			UserID: owner.ID, Policy: policy, Now: fixedTestClock(now),
		})
		require.NoError(t, err)
		assert.Len(t, active, rememberedbrowser.MaxActiveEntriesPerUser)
	})

	t.Run("same-owner replacement at capacity evicts zero rows; foreign replacement at capacity evicts one", func(t *testing.T) {
		owner := createEligibleOTPUserOn(t, database)
		foreign := createEligibleOTPUserOn(t, database)
		settings := createRememberedBrowserSettings(t, true, 30)
		client := createRememberedBrowserClient(t, true)
		now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
		policy := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30}

		// Seed 10 active rows for owner; row 5 is the presented predecessor.
		seeded := make([]*record.RememberedBrowser, 10)
		var predSecret rememberedbrowser.Secret
		for i := range 10 {
			entry, sec := seedRememberedBrowserOn(t, database, owner,
				now.Add(-time.Duration(15-i)*time.Hour), now.Add(20*24*time.Hour),
				sql.NullTime{}, "OwnerBrowser", "Linux")
			seeded[i] = entry
			if i == 5 {
				predSecret = sec
			}
		}

		hintSame, err := rememberedbrowser.DiscoverPredecessorHint(ctx, database, predSecret, policy, now)
		require.NoError(t, err)
		require.True(t, hintSame.IsRecognized())

		resSame, _, err := runComposedOptInOn(ctx, database, owner, settings.ID, client.ID,
			policy, 30, 30, true, validCreationProofFor(owner, now), hintSame, now)
		require.NoError(t, err)
		require.True(t, resSame.Created)
		defer resSame.Discard()

		// Rotating one of owner's own 10 entries leaves 9 before insert -> 0 evictions!
		assert.Equal(t, []rememberedbrowser.Removal{{
			UserID:       owner.ID,
			ManagementID: seeded[5].ManagementID,
			Reason:       rememberedbrowser.ChangeReasonReplaced,
		}}, resSame.AuditRemovals)
		keptOldest, err := database.GetRememberedBrowserByID(ctx, nil, seeded[0].ID)
		require.NoError(t, err)
		assert.NotNil(t, keptOldest, "oldest row must not be evicted when rotating own entry at cap")

		// Now owner still has 10 active entries (seeded[0] is oldest). Present a foreign predecessor.
		foreignPred, foreignSecret := seedRememberedBrowserOn(t, database, foreign,
			now.Add(-time.Hour), now.Add(20*24*time.Hour), sql.NullTime{}, "ForeignBrowser", "macOS")
		hintForeign, err := rememberedbrowser.DiscoverPredecessorHint(ctx, database, foreignSecret, policy, now)
		require.NoError(t, err)
		require.True(t, hintForeign.IsRecognized())

		resForeign, _, err := runComposedOptInOn(ctx, database, owner, settings.ID, client.ID,
			policy, 30, 30, true, validCreationProofFor(owner, now), hintForeign, now.Add(time.Minute))
		require.NoError(t, err)
		require.True(t, resForeign.Created)
		defer resForeign.Discard()

		// Foreign predecessor rotated AND owner's oldest entry evicted -> 10 active for owner.
		assert.Equal(t, []rememberedbrowser.Removal{
			{UserID: foreign.ID, ManagementID: foreignPred.ManagementID, Reason: rememberedbrowser.ChangeReasonReplaced},
			{UserID: owner.ID, ManagementID: seeded[0].ManagementID, Reason: rememberedbrowser.ChangeReasonEvicted},
		}, resForeign.AuditRemovals)

		activeOwner, err := rememberedbrowser.ListActiveEntries(ctx, database, rememberedbrowser.ListRequest{
			UserID: owner.ID, Policy: policy, Now: fixedTestClock(now.Add(time.Minute)),
		})
		require.NoError(t, err)
		assert.Len(t, activeOwner, rememberedbrowser.MaxActiveEntriesPerUser)
	})

	t.Run("rollback after replacement, pruning, eviction, and insert restores every row intact", func(t *testing.T) {
		owner := createEligibleOTPUserOn(t, database)
		prevOwner := createEligibleOTPUserOn(t, database)
		settings := createRememberedBrowserSettings(t, true, 30)
		client := createRememberedBrowserClient(t, true)
		now := time.Date(2026, 7, 23, 12, 0, 0, 0, time.UTC)
		policy := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30}

		pred, predSecret := seedRememberedBrowserOn(t, database, prevOwner,
			now.Add(-time.Hour), now.Add(20*24*time.Hour), sql.NullTime{}, "Prev", "macOS")
		staleRow, _ := seedRememberedBrowserOn(t, database, owner,
			now.Add(-5*time.Hour), now, sql.NullTime{}, "Stale", "Linux")
		activeSeeded := make([]*record.RememberedBrowser, 10)
		for i := range 10 {
			activeSeeded[i], _ = seedRememberedBrowserOn(t, database, owner,
				now.Add(-time.Duration(15-i)*time.Hour), now.Add(20*24*time.Hour),
				sql.NullTime{}, "Active", "Linux")
		}

		hint, err := rememberedbrowser.DiscoverPredecessorHint(ctx, database, predSecret, policy, now)
		require.NoError(t, err)
		require.True(t, hint.IsRecognized())

		tx := beginTx(t)
		locks, err := rememberedbrowser.AcquireLocksTx(ctx, database, tx, rememberedbrowser.LockRequest{
			UserIDs:              hint.LockUserIDs(owner.ID),
			SettingsID:           settings.ID,
			ClientID:             client.ID,
			Level2EvidenceUserID: owner.ID,
			Level2Evidence:       signinmethods.Level2Evidence{Claimed: true, Generation: int64Ptr(owner.Level2Generation)},
		})
		require.NoError(t, err)

		lockedEntries, err := rememberedbrowser.AcquireOptInEntriesTx(ctx, database, tx, locks, owner.ID, hint)
		require.NoError(t, err)

		res, err := rememberedbrowser.ConfirmOptInTx(ctx, database, tx, locks, lockedEntries, rememberedbrowser.OptInRequest{
			UserID:               owner.ID,
			Policy:               policy,
			ClientAllowed:        true,
			FrozenLifetimeDays:   30,
			AcceptedLifetimeDays: 30,
			Proof:                validCreationProofFor(owner, now),
			Predecessor:          hint,
			BrowserName:          "Chrome 132",
			BrowserOS:            "Linux",
			Now:                  now,
		})
		require.NoError(t, err)
		require.True(t, res.Created)
		newMgmtID := res.Entry.ManagementID
		res.Discard()

		// Roll back after ConfirmOptInTx deleted predecessor, stale row, and oldest active row, and inserted new row.
		require.NoError(t, database.RollbackTransaction(ctx, tx))

		gotPred, err := database.GetRememberedBrowserByID(ctx, nil, pred.ID)
		require.NoError(t, err)
		assert.NotNil(t, gotPred, "rollback must preserve predecessor")

		gotStale, err := database.GetRememberedBrowserByID(ctx, nil, staleRow.ID)
		require.NoError(t, err)
		assert.NotNil(t, gotStale, "rollback must preserve pruned stale row")

		gotEvicted, err := database.GetRememberedBrowserByID(ctx, nil, activeSeeded[0].ID)
		require.NoError(t, err)
		assert.NotNil(t, gotEvicted, "rollback must preserve evicted oldest row")

		gotNew, err := database.GetRememberedBrowserByManagementID(ctx, nil, newMgmtID)
		require.NoError(t, err)
		assert.Nil(t, gotNew, "rollback must leave no new entry")
	})
}

func TestRememberedBrowser_OptIn_ComposedSessionWriteAtomicityAndOTPClaim(t *testing.T) {
	ctx := context.Background()

	newSessionRecord := func(user *record.User, now time.Time) *record.UserSession {
		return &record.UserSession{
			SessionIdentifier:   "optin_sess_" + fake.UUID(),
			Started:             now,
			LastAccessed:        now,
			AuthMethods:         "pwd otp",
			ACRLevel:            "urn:goiabada:level2_optional",
			AuthTime:            now,
			Level1AuthTime:      now.Add(-2 * time.Minute),
			IPAddress:           "127.0.0.1",
			DeviceName:          "Chrome 132",
			DeviceType:          "Desktop",
			DeviceOS:            "Linux",
			UserAgent:           "test-agent",
			DeviceID:            testDeviceID,
			UserID:              user.ID,
			AuthStateGeneration: user.AuthStateGeneration,
			Level2Generation:    user.Level2Generation,
		}
	}

	t.Run("commits session write, predecessor rotation, and new entry atomically in both user ID orders and publishes one cookie", func(t *testing.T) {
		userLow := createEligibleOTPUserOn(t, database)
		userHigh := createEligibleOTPUserOn(t, database)
		if userLow.ID > userHigh.ID {
			userLow, userHigh = userHigh, userLow
		}
		settings := createRememberedBrowserSettings(t, true, 30)
		client := createRememberedBrowserClient(t, true)
		now := time.Date(2026, 7, 24, 12, 0, 0, 0, time.UTC)
		policy := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30}

		for _, tc := range []struct {
			name      string
			signingIn *record.User
			prevOwner *record.User
		}{
			{"signingIn < prevOwner", userLow, userHigh},
			{"signingIn > prevOwner", userHigh, userLow},
		} {
			t.Run(tc.name, func(t *testing.T) {
				pred, predSecret := seedRememberedBrowserOn(t, database, tc.prevOwner,
					now.Add(-time.Hour), now.Add(20*24*time.Hour), sql.NullTime{}, "PrevBrowser", "macOS")
				hint, err := rememberedbrowser.DiscoverPredecessorHint(ctx, database, predSecret, policy, now)
				require.NoError(t, err)
				require.True(t, hint.IsRecognized())

				session := newSessionRecord(tc.signingIn, now)
				var committed rememberedbrowser.OptInResult
				var lockOrder []int64

				err = database.RunInTransaction(ctx, func(tx *sql.Tx) error {
					committed.Discard()
					committed = rememberedbrowser.OptInResult{}

					locks, lockErr := rememberedbrowser.AcquireLocksTx(ctx, database, tx, rememberedbrowser.LockRequest{
						UserIDs:              hint.LockUserIDs(tc.signingIn.ID),
						SettingsID:           settings.ID,
						ClientID:             client.ID,
						Level2EvidenceUserID: tc.signingIn.ID,
						Level2Evidence: signinmethods.Level2Evidence{
							Claimed:    true,
							Generation: int64Ptr(tc.signingIn.Level2Generation),
						},
					})
					if lockErr != nil {
						return lockErr
					}
					lockOrder = locks.UserOrder

					lockedEntries, entryLockErr := rememberedbrowser.AcquireOptInEntriesTx(ctx, database, tx, locks, tc.signingIn.ID, hint)
					if entryLockErr != nil {
						return entryLockErr
					}

					optIn, optErr := rememberedbrowser.ConfirmOptInTx(ctx, database, tx, locks, lockedEntries, rememberedbrowser.OptInRequest{
						UserID:               tc.signingIn.ID,
						Policy:               policy,
						ClientAllowed:        true,
						FrozenLifetimeDays:   30,
						AcceptedLifetimeDays: 30,
						Proof:                validCreationProofFor(tc.signingIn, now),
						Predecessor:          hint,
						BrowserName:          "Chrome 132",
						BrowserOS:            "Linux",
						Now:                  now,
					})
					if optErr != nil {
						return optErr
					}

					if sessErr := database.CreateUserSession(ctx, tx, session); sessErr != nil {
						optIn.Discard()
						return sessErr
					}
					if uscErr := database.CreateUserSessionClient(ctx, tx, &record.UserSessionClient{
						Started:       now,
						LastAccessed:  now,
						UserSessionID: session.ID,
						ClientID:      client.ID,
					}); uscErr != nil {
						optIn.Discard()
						return uscErr
					}
					committed = optIn
					return nil
				})
				require.NoError(t, err)
				assert.Equal(t, []int64{userLow.ID, userHigh.ID}, lockOrder)
				require.True(t, committed.Created)

				// Publish cookie after successful browser save and verify its wire value matches DB digest.
				adapter := handlers.NewRememberedBrowserCookie(true).WithClock(func() time.Time { return now })
				rr := httptest.NewRecorder()
				published, cleanupErr := adapter.PublishOptIn(ctx, rr, database, tc.signingIn.ID, committed, true, nil)
				require.NoError(t, cleanupErr)
				require.True(t, published)

				cookies := rr.Result().Cookies()
				if len(cookies) != 1 {
					t.Fatalf("expected exactly one published Set-Cookie, got %d", len(cookies))
				}
				parsedSecret, valid := rememberedbrowser.ParseSecret(cookies[0].Value)
				require.True(t, valid)

				byHash, err := database.GetRememberedBrowserBySecretHash(ctx, nil, parsedSecret.Digest())
				require.NoError(t, err)
				require.NotNil(t, byHash)
				assert.Equal(t, committed.Entry.ManagementID, byHash.ManagementID)
				assert.Equal(t, tc.signingIn.ID, byHash.UserID)

				gotPred, err := database.GetRememberedBrowserByID(ctx, nil, pred.ID)
				require.NoError(t, err)
				assert.Nil(t, gotPred)

				gotSession, err := database.GetUserSessionBySessionIdentifier(ctx, nil, session.SessionIdentifier)
				require.NoError(t, err)
				require.NotNil(t, gotSession)
			})
		}
	})

	t.Run("stale OTP claim fails in AcquireLocksTx before any mutation, preserving predecessor and leaving no session or entry", func(t *testing.T) {
		signingIn := createEligibleOTPUserOn(t, database)
		prevOwner := createEligibleOTPUserOn(t, database)
		settings := createRememberedBrowserSettings(t, true, 30)
		client := createRememberedBrowserClient(t, true)
		now := time.Date(2026, 7, 25, 12, 0, 0, 0, time.UTC)
		policy := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30}

		staleClaimGen := signingIn.Level2Generation
		// Advance signingIn's Level2Generation (simulating authenticator removal/replacement).
		advTx := beginTx(t)
		_, err := database.IncrementUserLevel2Generation(ctx, advTx, signingIn.ID)
		require.NoError(t, err)
		require.NoError(t, database.CommitTransaction(ctx, advTx))

		pred, predSecret := seedRememberedBrowserOn(t, database, prevOwner,
			now.Add(-time.Hour), now.Add(20*24*time.Hour), sql.NullTime{}, "PrevBrowser", "macOS")
		hint, err := rememberedbrowser.DiscoverPredecessorHint(ctx, database, predSecret, policy, now)
		require.NoError(t, err)
		require.True(t, hint.IsRecognized())

		session := newSessionRecord(signingIn, now)
		confirmCalled := false
		err = database.RunInTransaction(ctx, func(tx *sql.Tx) error {
			locks, lockErr := rememberedbrowser.AcquireLocksTx(ctx, database, tx, rememberedbrowser.LockRequest{
				UserIDs:              hint.LockUserIDs(signingIn.ID),
				SettingsID:           settings.ID,
				ClientID:             client.ID,
				Level2EvidenceUserID: signingIn.ID,
				Level2Evidence:       signinmethods.Level2Evidence{Claimed: true, Generation: int64Ptr(staleClaimGen)},
			})
			if lockErr != nil {
				return lockErr
			}
			confirmCalled = true
			lockedEntries, entryLockErr := rememberedbrowser.AcquireOptInEntriesTx(ctx, database, tx, locks, signingIn.ID, hint)
			if entryLockErr != nil {
				return entryLockErr
			}
			_, optErr := rememberedbrowser.ConfirmOptInTx(ctx, database, tx, locks, lockedEntries, rememberedbrowser.OptInRequest{
				UserID:               signingIn.ID,
				Policy:               policy,
				ClientAllowed:        true,
				FrozenLifetimeDays:   30,
				AcceptedLifetimeDays: 30,
				Proof:                validCreationProofFor(signingIn, now),
				Predecessor:          hint,
				BrowserName:          "Chrome 132",
				BrowserOS:            "Linux",
				Now:                  now,
			})
			if optErr != nil {
				return optErr
			}
			return database.CreateUserSession(ctx, tx, session)
		})
		require.ErrorIs(t, err, signinmethods.ErrLevel2EvidenceStale)
		assert.False(t, confirmCalled, "stale OTP claim must stop before ConfirmOptInTx or session write")

		gotPred, err := database.GetRememberedBrowserByID(ctx, nil, pred.ID)
		require.NoError(t, err)
		assert.NotNil(t, gotPred, "predecessor must remain intact when OTP claim is stale")

		gotSess, err := database.GetUserSessionBySessionIdentifier(ctx, nil, session.SessionIdentifier)
		require.NoError(t, err)
		assert.Nil(t, gotSess)

		entries, err := database.GetRememberedBrowsersByUserID(ctx, nil, signingIn.ID)
		require.NoError(t, err)
		assert.Empty(t, entries)
	})

	t.Run("caller rollback after ConfirmOptInTx and session write preserves predecessor and leaves no new session or entry", func(t *testing.T) {
		signingIn := createEligibleOTPUserOn(t, database)
		prevOwner := createEligibleOTPUserOn(t, database)
		settings := createRememberedBrowserSettings(t, true, 30)
		client := createRememberedBrowserClient(t, true)
		now := time.Date(2026, 7, 26, 12, 0, 0, 0, time.UTC)
		policy := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30}

		pred, predSecret := seedRememberedBrowserOn(t, database, prevOwner,
			now.Add(-time.Hour), now.Add(20*24*time.Hour), sql.NullTime{}, "PrevBrowser", "macOS")
		hint, err := rememberedbrowser.DiscoverPredecessorHint(ctx, database, predSecret, policy, now)
		require.NoError(t, err)
		require.True(t, hint.IsRecognized())

		session := newSessionRecord(signingIn, now)
		rollbackSentinel := errors.New("caller session step failed")
		var createdMgmtID string
		var discardedCandidate rememberedbrowser.IssuedCookie

		err = database.RunInTransaction(ctx, func(tx *sql.Tx) error {
			locks, lockErr := rememberedbrowser.AcquireLocksTx(ctx, database, tx, rememberedbrowser.LockRequest{
				UserIDs:              hint.LockUserIDs(signingIn.ID),
				SettingsID:           settings.ID,
				ClientID:             client.ID,
				Level2EvidenceUserID: signingIn.ID,
				Level2Evidence:       signinmethods.Level2Evidence{Claimed: true, Generation: int64Ptr(signingIn.Level2Generation)},
			})
			if lockErr != nil {
				return lockErr
			}

			lockedEntries, entryLockErr := rememberedbrowser.AcquireOptInEntriesTx(ctx, database, tx, locks, signingIn.ID, hint)
			if entryLockErr != nil {
				return entryLockErr
			}

			optIn, optErr := rememberedbrowser.ConfirmOptInTx(ctx, database, tx, locks, lockedEntries, rememberedbrowser.OptInRequest{
				UserID:               signingIn.ID,
				Policy:               policy,
				ClientAllowed:        true,
				FrozenLifetimeDays:   30,
				AcceptedLifetimeDays: 30,
				Proof:                validCreationProofFor(signingIn, now),
				Predecessor:          hint,
				BrowserName:          "Chrome 132",
				BrowserOS:            "Linux",
				Now:                  now,
			})
			if optErr != nil {
				return optErr
			}
			createdMgmtID = optIn.Entry.ManagementID
			discardedCandidate = optIn.Issued

			if sessErr := database.CreateUserSession(ctx, tx, session); sessErr != nil {
				optIn.Discard()
				return sessErr
			}

			optIn.Discard()
			return rollbackSentinel
		})
		require.ErrorIs(t, err, rollbackSentinel)
		assert.True(t, discardedCandidate.IsZero())

		rr := httptest.NewRecorder()
		adapter := handlers.NewRememberedBrowserCookie(true).WithClock(func() time.Time { return now })
		assert.False(t, adapter.Issue(rr, discardedCandidate))
		if n := len(rr.Header().Values("Set-Cookie")); n != 0 {
			t.Errorf("rolled-back opt-in must emit no Set-Cookie header, got %d", n)
		}

		gotPred, err := database.GetRememberedBrowserByID(ctx, nil, pred.ID)
		require.NoError(t, err)
		assert.NotNil(t, gotPred, "caller rollback must preserve predecessor")

		gotNew, err := database.GetRememberedBrowserByManagementID(ctx, nil, createdMgmtID)
		require.NoError(t, err)
		assert.Nil(t, gotNew, "caller rollback must leave no new remembered-browser entry")

		gotSess, err := database.GetUserSessionBySessionIdentifier(ctx, nil, session.SessionIdentifier)
		require.NoError(t, err)
		assert.Nil(t, gotSess, "caller rollback must leave no new user session")
	})

	t.Run("post-commit browser save failure compensates only the unissued row while leaving prior removals effective", func(t *testing.T) {
		owner := createEligibleOTPUserOn(t, database)
		prevOwner := createEligibleOTPUserOn(t, database)
		settings := createRememberedBrowserSettings(t, true, 30)
		client := createRememberedBrowserClient(t, true)
		now := time.Date(2026, 7, 27, 12, 0, 0, 0, time.UTC)
		policy := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30}

		pred, predSecret := seedRememberedBrowserOn(t, database, prevOwner,
			now.Add(-time.Hour), now.Add(20*24*time.Hour), sql.NullTime{}, "PrevBrowser", "macOS")
		keptExisting, _ := seedRememberedBrowserOn(t, database, owner,
			now.Add(-2*time.Hour), now.Add(20*24*time.Hour), sql.NullTime{}, "ExistingBrowser", "Linux")
		hint, err := rememberedbrowser.DiscoverPredecessorHint(ctx, database, predSecret, policy, now)
		require.NoError(t, err)
		require.True(t, hint.IsRecognized())

		committed, _, err := runComposedOptInOn(ctx, database, owner, settings.ID, client.ID,
			policy, 30, 30, true, validCreationProofFor(owner, now), hint, now)
		require.NoError(t, err)
		require.True(t, committed.Created)
		newMgmtID := committed.Entry.ManagementID

		// Browser save fails AFTER commit: PublishOptIn emits no cookie and cleans up ONLY newMgmtID.
		adapter := handlers.NewRememberedBrowserCookie(true).WithClock(func() time.Time { return now })
		rr := httptest.NewRecorder()
		published, cleanupErr := adapter.PublishOptIn(ctx, rr, database, owner.ID, committed, true, errors.New("browser session save failed"))
		require.NoError(t, cleanupErr)
		assert.False(t, published)
		if n := len(rr.Header().Values("Set-Cookie")); n != 0 {
			t.Errorf("failed browser save must emit no Set-Cookie header, got %d", n)
		}
		assert.True(t, committed.Issued.IsZero())

		gotNew, err := database.GetRememberedBrowserByManagementID(ctx, nil, newMgmtID)
		require.NoError(t, err)
		assert.Nil(t, gotNew, "best-effort cleanup must remove the exact unissued row")

		gotExisting, err := database.GetRememberedBrowserByID(ctx, nil, keptExisting.ID)
		require.NoError(t, err)
		assert.NotNil(t, gotExisting, "cleanup must not touch owner's other entries")

		gotPred, err := database.GetRememberedBrowserByID(ctx, nil, pred.ID)
		require.NoError(t, err)
		assert.Nil(t, gotPred, "previously committed predecessor replacement must remain effective")
	})
}

func TestRememberedBrowser_OptIn_SerialRaces(t *testing.T) {
	ctx := context.Background()

	t.Run("forget before replacement causes replacement to decline; replacement before forget leaves successor intact", func(t *testing.T) {
		owner := createEligibleOTPUserOn(t, database)
		settings := createRememberedBrowserSettings(t, true, 30)
		client := createRememberedBrowserClient(t, true)
		now := time.Date(2026, 7, 28, 12, 0, 0, 0, time.UTC)
		policy := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30}

		// Order 1: forget commits between discovery and confirmation.
		pred1, secret1 := seedRememberedBrowserOn(t, database, owner,
			now.Add(-time.Hour), now.Add(20*24*time.Hour), sql.NullTime{}, "Safari 18", "macOS")
		hint1, err := rememberedbrowser.DiscoverPredecessorHint(ctx, database, secret1, policy, now)
		require.NoError(t, err)
		require.True(t, hint1.IsRecognized())

		forgetRes1, err := forgetRememberedBrowserOn(ctx, database, rememberedbrowser.ForgetRequest{UserID: owner.ID, ManagementID: pred1.ManagementID})
		require.NoError(t, err)
		require.True(t, forgetRes1.Changed)

		optInRes1, _, err := runComposedOptInOn(ctx, database, owner, settings.ID, client.ID,
			policy, 30, 30, true, validCreationProofFor(owner, now), hint1, now)
		require.NoError(t, err)
		assert.False(t, optInRes1.Created, "disappeared predecessor must decline remembering")
		assert.True(t, optInRes1.Issued.IsZero())

		// Order 2: replacement commits first, then forget of predecessor returns no-change and keeps successor.
		pred2, secret2 := seedRememberedBrowserOn(t, database, owner,
			now.Add(-time.Hour), now.Add(20*24*time.Hour), sql.NullTime{}, "Safari 18", "macOS")
		hint2, err := rememberedbrowser.DiscoverPredecessorHint(ctx, database, secret2, policy, now)
		require.NoError(t, err)
		require.True(t, hint2.IsRecognized())

		optInRes2, _, err := runComposedOptInOn(ctx, database, owner, settings.ID, client.ID,
			policy, 30, 30, true, validCreationProofFor(owner, now), hint2, now)
		require.NoError(t, err)
		require.True(t, optInRes2.Created)
		defer optInRes2.Discard()

		forgetRes2, err := forgetRememberedBrowserOn(ctx, database, rememberedbrowser.ForgetRequest{UserID: owner.ID, ManagementID: pred2.ManagementID})
		require.NoError(t, err)
		assert.False(t, forgetRes2.Changed)

		successor, err := database.GetRememberedBrowserByManagementID(ctx, nil, optInRes2.Entry.ManagementID)
		require.NoError(t, err)
		assert.NotNil(t, successor, "forgetting old predecessor must not remove rotated successor")
	})

	t.Run("competing opt-ins sharing a discovered predecessor yield at most one successor", func(t *testing.T) {
		owner := createEligibleOTPUserOn(t, database)
		settings := createRememberedBrowserSettings(t, true, 30)
		client := createRememberedBrowserClient(t, true)
		now := time.Date(2026, 7, 29, 12, 0, 0, 0, time.UTC)
		policy := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30}

		_, secret := seedRememberedBrowserOn(t, database, owner,
			now.Add(-time.Hour), now.Add(20*24*time.Hour), sql.NullTime{}, "Chrome 132", "Linux")
		hint1, err := rememberedbrowser.DiscoverPredecessorHint(ctx, database, secret, policy, now)
		require.NoError(t, err)
		hint2, err := rememberedbrowser.DiscoverPredecessorHint(ctx, database, secret, policy, now)
		require.NoError(t, err)

		res1, _, err := runComposedOptInOn(ctx, database, owner, settings.ID, client.ID,
			policy, 30, 30, true, validCreationProofFor(owner, now), hint1, now)
		require.NoError(t, err)
		require.True(t, res1.Created)
		defer res1.Discard()

		res2, _, err := runComposedOptInOn(ctx, database, owner, settings.ID, client.ID,
			policy, 30, 30, true, validCreationProofFor(owner, now), hint2, now)
		require.NoError(t, err)
		assert.False(t, res2.Created, "second competing opt-in must decline rather than mint a second successor")
		assert.True(t, res2.Issued.IsZero())

		rows, err := database.GetRememberedBrowsersByUserID(ctx, nil, owner.ID)
		require.NoError(t, err)
		require.Len(t, rows, 1)
		assert.Equal(t, res1.Entry.ManagementID, rows[0].ManagementID)
	})
}

func TestRememberedBrowser_OptIn_MultiConnectionRaces(t *testing.T) {
	skipWhereTransactionsCannotOverlap(t)
	runOptInMultiConnectionRaces(t, database, secondDatabase(t))
}

func TestRememberedBrowser_OptIn_MultiConnectionRaces_RCSI(t *testing.T) {
	f := rcsiDatabase(t)
	runOptInMultiConnectionRaces(t, f.primary, f.secondary)
}

func runOptInMultiConnectionRaces(t *testing.T, db data.Database, other data.Database) {
	t.Run("forget commits first while replacement waits on owner lock -> replacement sees gone row and declines", func(t *testing.T) {
		ctx := context.Background()
		owner := createEligibleOTPUserOn(t, db)
		settings := createRememberedBrowserSettingsOn(t, db, true, 30)
		client := createRememberedBrowserClientOn(t, db, true)
		now := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
		policy := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30}

		pred, predSecret := seedRememberedBrowserOn(t, db, owner,
			now.Add(-time.Hour), now.Add(20*24*time.Hour), sql.NullTime{}, "Firefox 132", "Linux")
		hint, err := rememberedbrowser.DiscoverPredecessorHint(ctx, other, predSecret, policy, now)
		require.NoError(t, err)
		require.True(t, hint.IsRecognized())

		// Tx 1 locks owner and deletes predecessor, holding lock before commit.
		forgetTx, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), forgetTx) })

		forgetRes, err := forgetRememberedBrowserTxOn(ctx, db, forgetTx, rememberedbrowser.ForgetRequest{UserID: owner.ID, ManagementID: pred.ManagementID})
		require.NoError(t, err)
		require.True(t, forgetRes.Changed)

		type optInOutcome struct {
			res rememberedbrowser.OptInResult
			err error
		}
		// Tx 2 begins BEFORE Tx 1 commits, waits on owner's lock in AcquireLocksTx, and then runs
		// ConfirmOptInTx (using GetRememberedBrowserBySecretHashForUpdate so MySQL REPEATABLE READ
		// sees the committed forget).
		waiter := goBlocked(t, "ConfirmOptInTx waiting behind ForgetOneTx", forgetTx, func(reached func()) optInOutcome {
			tx, txErr := other.BeginTransaction(ctx)
			if txErr != nil {
				reached()
				return optInOutcome{err: txErr}
			}
			defer func() { _ = other.RollbackTransaction(context.Background(), tx) }()
			reached()

			locks, lockErr := rememberedbrowser.AcquireLocksTx(ctx, other, tx, rememberedbrowser.LockRequest{
				UserIDs:              hint.LockUserIDs(owner.ID),
				SettingsID:           settings.ID,
				ClientID:             client.ID,
				Level2EvidenceUserID: owner.ID,
				Level2Evidence:       signinmethods.Level2Evidence{Claimed: true, Generation: int64Ptr(owner.Level2Generation)},
			})
			if lockErr != nil {
				return optInOutcome{err: lockErr}
			}
			lockedEntries, entryLockErr := rememberedbrowser.AcquireOptInEntriesTx(ctx, other, tx, locks, owner.ID, hint)
			if entryLockErr != nil {
				return optInOutcome{err: entryLockErr}
			}
			res, optErr := rememberedbrowser.ConfirmOptInTx(ctx, other, tx, locks, lockedEntries, rememberedbrowser.OptInRequest{
				UserID:               owner.ID,
				Policy:               policy,
				ClientAllowed:        true,
				FrozenLifetimeDays:   30,
				AcceptedLifetimeDays: 30,
				Proof:                validCreationProofFor(owner, now),
				Predecessor:          hint,
				BrowserName:          "Chrome 132",
				BrowserOS:            "Linux",
				Now:                  now,
			})
			if optErr != nil {
				return optInOutcome{err: optErr}
			}
			if commitErr := other.CommitTransaction(ctx, tx); commitErr != nil {
				res.Discard()
				return optInOutcome{err: commitErr}
			}
			return optInOutcome{res: res}
		})
		waiter.requireBlocked(t)
		waiter.requireStillWaiting(t)

		require.NoError(t, db.CommitTransaction(ctx, forgetTx))
		out := waiter.await(t)
		require.NoError(t, out.err)
		defer out.res.Discard()
		assert.False(t, out.res.Created, "opt-in after committed forget must decline even on MySQL REPEATABLE READ")
		assert.True(t, out.res.Issued.IsZero())

		rows, err := db.GetRememberedBrowsersByUserID(ctx, nil, owner.ID)
		require.NoError(t, err)
		assert.Empty(t, rows)
	})

	t.Run("replacement commits first while forget of predecessor waits -> forget sees no-change and successor survives", func(t *testing.T) {
		ctx := context.Background()
		owner := createEligibleOTPUserOn(t, db)
		settings := createRememberedBrowserSettingsOn(t, db, true, 30)
		client := createRememberedBrowserClientOn(t, db, true)
		now := time.Date(2026, 8, 2, 12, 0, 0, 0, time.UTC)
		policy := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30}

		pred, predSecret := seedRememberedBrowserOn(t, db, owner,
			now.Add(-time.Hour), now.Add(20*24*time.Hour), sql.NullTime{}, "Firefox 132", "Linux")
		hint, err := rememberedbrowser.DiscoverPredecessorHint(ctx, db, predSecret, policy, now)
		require.NoError(t, err)

		optTx, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), optTx) })

		locks, err := rememberedbrowser.AcquireLocksTx(ctx, db, optTx, rememberedbrowser.LockRequest{
			UserIDs:              hint.LockUserIDs(owner.ID),
			SettingsID:           settings.ID,
			ClientID:             client.ID,
			Level2EvidenceUserID: owner.ID,
			Level2Evidence:       signinmethods.Level2Evidence{Claimed: true, Generation: int64Ptr(owner.Level2Generation)},
		})
		require.NoError(t, err)

		lockedEntries, err := rememberedbrowser.AcquireOptInEntriesTx(ctx, db, optTx, locks, owner.ID, hint)
		require.NoError(t, err)

		optRes, err := rememberedbrowser.ConfirmOptInTx(ctx, db, optTx, locks, lockedEntries, rememberedbrowser.OptInRequest{
			UserID:               owner.ID,
			Policy:               policy,
			ClientAllowed:        true,
			FrozenLifetimeDays:   30,
			AcceptedLifetimeDays: 30,
			Proof:                validCreationProofFor(owner, now),
			Predecessor:          hint,
			BrowserName:          "Chrome 132",
			BrowserOS:            "Linux",
			Now:                  now,
		})
		require.NoError(t, err)
		require.True(t, optRes.Created)
		defer optRes.Discard()

		type forgetOutcome struct {
			res rememberedbrowser.ForgetResult
			err error
		}
		forgetter := goBlocked(t, "ForgetTx waiting behind ConfirmOptInTx", optTx, func(reached func()) forgetOutcome {
			tx, txErr := other.BeginTransaction(ctx)
			if txErr != nil {
				reached()
				return forgetOutcome{err: txErr}
			}
			defer func() { _ = other.RollbackTransaction(context.Background(), tx) }()
			reached()
			res, fErr := forgetRememberedBrowserTxOn(ctx, other, tx, rememberedbrowser.ForgetRequest{UserID: owner.ID, ManagementID: pred.ManagementID})
			if fErr != nil {
				return forgetOutcome{err: fErr}
			}
			if commitErr := other.CommitTransaction(ctx, tx); commitErr != nil {
				return forgetOutcome{err: commitErr}
			}
			return forgetOutcome{res: res}
		})
		forgetter.requireBlocked(t)
		forgetter.requireStillWaiting(t)

		require.NoError(t, db.CommitTransaction(ctx, optTx))
		fOut := forgetter.await(t)
		require.NoError(t, fOut.err)
		assert.False(t, fOut.res.Changed, "predecessor was already rotated before forget unblocked")

		successor, err := db.GetRememberedBrowserByManagementID(ctx, nil, optRes.Entry.ManagementID)
		require.NoError(t, err)
		assert.NotNil(t, successor)
	})

	t.Run("policy shorten past now commits first while opt-in waits on settings lock -> opt-in sees expired predecessor and declines", func(t *testing.T) {
		ctx := context.Background()
		owner := createEligibleOTPUserOn(t, db)
		settings := createRememberedBrowserSettingsOn(t, db, true, 30)
		client := createRememberedBrowserClientOn(t, db, true)
		now := time.Date(2026, 8, 15, 12, 0, 0, 0, time.UTC)
		createdAt := now.Add(-10 * 24 * time.Hour)
		policy30 := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30}

		pred, predSecret := seedRememberedBrowserOn(t, db, owner,
			createdAt, createdAt.Add(30*24*time.Hour), sql.NullTime{}, "Safari 18", "macOS")
		hint, err := rememberedbrowser.DiscoverPredecessorHint(ctx, other, predSecret, policy30, now)
		require.NoError(t, err)
		require.True(t, hint.IsRecognized())

		// Policy save locks settings exclusively and shortens 30 -> 7 days (moving pred past now).
		policyTx, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), policyTx) })

		require.NoError(t, db.AcquireSettingsRow(ctx, policyTx, settings.ID))
		_, err = rememberedbrowser.ApplyPolicyTransitionTx(ctx, db, policyTx,
			policy30, rememberedbrowser.Policy{Enabled: true, LifetimeDays: 7})
		require.NoError(t, err)

		type optInOutcome struct {
			res rememberedbrowser.OptInResult
			err error
		}
		// Opt-in takes user lock (no cycle with policyTx), then waits on GetSettingsByIDForShare.
		// Pass policy30 on purpose so ConfirmOptInTx relies on the committed shortened expires_at
		// read by GetRememberedBrowserBySecretHashForUpdate after the wait!
		waiter := goBlocked(t, "opt-in waiting behind policy shorten", policyTx, func(reached func()) optInOutcome {
			tx, txErr := other.BeginTransaction(ctx)
			if txErr != nil {
				reached()
				return optInOutcome{err: txErr}
			}
			defer func() { _ = other.RollbackTransaction(context.Background(), tx) }()
			reached()

			locks, lockErr := rememberedbrowser.AcquireLocksTx(ctx, other, tx, rememberedbrowser.LockRequest{
				UserIDs:              hint.LockUserIDs(owner.ID),
				SettingsID:           settings.ID,
				ClientID:             client.ID,
				Level2EvidenceUserID: owner.ID,
				Level2Evidence:       signinmethods.Level2Evidence{Claimed: true, Generation: int64Ptr(owner.Level2Generation)},
			})
			if lockErr != nil {
				return optInOutcome{err: lockErr}
			}
			lockedEntries, entryLockErr := rememberedbrowser.AcquireOptInEntriesTx(ctx, other, tx, locks, owner.ID, hint)
			if entryLockErr != nil {
				return optInOutcome{err: entryLockErr}
			}
			res, optErr := rememberedbrowser.ConfirmOptInTx(ctx, other, tx, locks, lockedEntries, rememberedbrowser.OptInRequest{
				UserID:               owner.ID,
				Policy:               policy30,
				ClientAllowed:        true,
				FrozenLifetimeDays:   30,
				AcceptedLifetimeDays: 30,
				Proof:                validCreationProofFor(owner, now),
				Predecessor:          hint,
				BrowserName:          "Chrome 132",
				BrowserOS:            "Linux",
				Now:                  now,
			})
			if optErr != nil {
				return optInOutcome{err: optErr}
			}
			if commitErr := other.CommitTransaction(ctx, tx); commitErr != nil {
				res.Discard()
				return optInOutcome{err: commitErr}
			}
			return optInOutcome{res: res}
		})
		waiter.requireBlocked(t)
		waiter.requireStillWaiting(t)

		require.NoError(t, db.CommitTransaction(ctx, policyTx))
		out := waiter.await(t)
		require.NoError(t, out.err)
		defer out.res.Discard()
		assert.False(t, out.res.Created, "predecessor shortened past now during settings wait must decline remembering")

		reloadedPred, err := db.GetRememberedBrowserByID(ctx, nil, pred.ID)
		require.NoError(t, err)
		require.NotNil(t, reloadedPred)
		assert.True(t, createdAt.Add(7*24*time.Hour).Equal(reloadedPred.ExpiresAt))
	})

	t.Run("opt-in commits first while policy disable waits on settings lock -> policy disable deletes newly created entry", func(t *testing.T) {
		ctx := context.Background()
		owner := createEligibleOTPUserOn(t, db)
		settings := createRememberedBrowserSettingsOn(t, db, true, 30)
		client := createRememberedBrowserClientOn(t, db, true)
		now := time.Date(2026, 8, 16, 12, 0, 0, 0, time.UTC)
		policy30 := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30}

		optTx, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), optTx) })

		locks, err := rememberedbrowser.AcquireLocksTx(ctx, db, optTx, rememberedbrowser.LockRequest{
			UserIDs:              []int64{owner.ID},
			SettingsID:           settings.ID,
			ClientID:             client.ID,
			Level2EvidenceUserID: owner.ID,
			Level2Evidence:       signinmethods.Level2Evidence{Claimed: true, Generation: int64Ptr(owner.Level2Generation)},
		})
		require.NoError(t, err)

		lockedEntries, err := rememberedbrowser.AcquireOptInEntriesTx(ctx, db, optTx, locks, owner.ID, rememberedbrowser.PredecessorHint{})
		require.NoError(t, err)

		optRes, err := rememberedbrowser.ConfirmOptInTx(ctx, db, optTx, locks, lockedEntries, rememberedbrowser.OptInRequest{
			UserID:               owner.ID,
			Policy:               policy30,
			ClientAllowed:        true,
			FrozenLifetimeDays:   30,
			AcceptedLifetimeDays: 30,
			Proof:                validCreationProofFor(owner, now),
			BrowserName:          "Chrome 132",
			BrowserOS:            "Linux",
			Now:                  now,
		})
		require.NoError(t, err)
		require.True(t, optRes.Created)
		defer optRes.Discard()

		disabler := goBlocked(t, "policy disable waiting behind opt-in shared settings lock", optTx, func(reached func()) error {
			return other.RunInTransaction(ctx, func(tx *sql.Tx) error {
				reached()
				if acqErr := other.AcquireSettingsRow(ctx, tx, settings.ID); acqErr != nil {
					return acqErr
				}
				_, transErr := rememberedbrowser.ApplyPolicyTransitionTx(ctx, other, tx,
					policy30, rememberedbrowser.Policy{Enabled: false, LifetimeDays: 30})
				return transErr
			})
		})
		disabler.requireBlocked(t)
		disabler.requireStillWaiting(t)

		require.NoError(t, db.CommitTransaction(ctx, optTx))
		require.NoError(t, disabler.await(t))

		gone, err := db.GetRememberedBrowserByManagementID(ctx, nil, optRes.Entry.ManagementID)
		require.NoError(t, err)
		assert.Nil(t, gone, "policy disable waiting on settings lock must delete the newly committed entry")
	})

	t.Run("password/OTP change commits first while opt-in waits -> opt-in sees bumped generation and refuses", func(t *testing.T) {
		ctx := context.Background()
		owner := createEligibleOTPUserOn(t, db)
		settings := createRememberedBrowserSettingsOn(t, db, true, 30)
		client := createRememberedBrowserClientOn(t, db, true)

		// Tx 1 locks owner and increments Level2Generation.
		otpTx, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), otpTx) })

		_, err = db.GetUserByIDForUpdate(ctx, otpTx, owner.ID)
		require.NoError(t, err)
		_, err = db.IncrementUserLevel2Generation(ctx, otpTx, owner.ID)
		require.NoError(t, err)

		waiter := goBlocked(t, "AcquireLocksTx waiting behind OTP generation increment", otpTx, func(reached func()) error {
			tx, txErr := other.BeginTransaction(ctx)
			if txErr != nil {
				reached()
				return txErr
			}
			defer func() { _ = other.RollbackTransaction(context.Background(), tx) }()
			reached()
			_, lockErr := rememberedbrowser.AcquireLocksTx(ctx, other, tx, rememberedbrowser.LockRequest{
				UserIDs:              []int64{owner.ID},
				SettingsID:           settings.ID,
				ClientID:             client.ID,
				Level2EvidenceUserID: owner.ID,
				Level2Evidence:       signinmethods.Level2Evidence{Claimed: true, Generation: int64Ptr(owner.Level2Generation)},
			})
			return lockErr
		})
		waiter.requireBlocked(t)
		waiter.requireStillWaiting(t)

		require.NoError(t, db.CommitTransaction(ctx, otpTx))
		require.ErrorIs(t, waiter.await(t), signinmethods.ErrLevel2EvidenceStale)

		rows, err := db.GetRememberedBrowsersByUserID(ctx, nil, owner.ID)
		require.NoError(t, err)
		assert.Empty(t, rows)
	})

	t.Run("opt-in commits first while password/OTP change waits -> generation bump immediately invalidates new entry", func(t *testing.T) {
		ctx := context.Background()
		owner := createEligibleOTPUserOn(t, db)
		settings := createRememberedBrowserSettingsOn(t, db, true, 30)
		client := createRememberedBrowserClientOn(t, db, true)
		now := time.Date(2026, 8, 17, 13, 0, 0, 0, time.UTC)
		policy := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30}

		optTx, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), optTx) })

		locks, err := rememberedbrowser.AcquireLocksTx(ctx, db, optTx, rememberedbrowser.LockRequest{
			UserIDs:              []int64{owner.ID},
			SettingsID:           settings.ID,
			ClientID:             client.ID,
			Level2EvidenceUserID: owner.ID,
			Level2Evidence:       signinmethods.Level2Evidence{Claimed: true, Generation: int64Ptr(owner.Level2Generation)},
		})
		require.NoError(t, err)

		lockedEntries, err := rememberedbrowser.AcquireOptInEntriesTx(ctx, db, optTx, locks, owner.ID, rememberedbrowser.PredecessorHint{})
		require.NoError(t, err)

		optRes, err := rememberedbrowser.ConfirmOptInTx(ctx, db, optTx, locks, lockedEntries, rememberedbrowser.OptInRequest{
			UserID:               owner.ID,
			Policy:               policy,
			ClientAllowed:        true,
			FrozenLifetimeDays:   30,
			AcceptedLifetimeDays: 30,
			Proof:                validCreationProofFor(owner, now),
			BrowserName:          "Chrome 132",
			BrowserOS:            "Linux",
			Now:                  now,
		})
		require.NoError(t, err)
		require.True(t, optRes.Created)
		defer optRes.Discard()

		bumper := goBlocked(t, "password change waiting behind opt-in user lock", optTx, func(reached func()) error {
			return other.RunInTransaction(ctx, func(tx *sql.Tx) error {
				reached()
				if _, uErr := other.GetUserByIDForUpdate(ctx, tx, owner.ID); uErr != nil {
					return uErr
				}
				_, incErr := other.IncrementUserAuthStateGeneration(ctx, tx, owner.ID)
				return incErr
			})
		})
		bumper.requireBlocked(t)
		bumper.requireStillWaiting(t)

		require.NoError(t, db.CommitTransaction(ctx, optTx))
		require.NoError(t, bumper.await(t))

		active, err := rememberedbrowser.ListActiveEntries(ctx, db, rememberedbrowser.ListRequest{
			UserID:     owner.ID,
			SettingsID: settings.ID,
			Policy:     policy,
			Now:        fixedTestClock(now),
		})
		require.NoError(t, err)
		assert.Empty(t, active, "generation bump committing after opt-in must immediately invalidate the newly created entry")
	})

	t.Run("competing opt-ins racing on the same recognized predecessor yield exactly one successor", func(t *testing.T) {
		ctx := context.Background()
		ownerA := createEligibleOTPUserOn(t, db)
		ownerB := createEligibleOTPUserOn(t, db)
		settings := createRememberedBrowserSettingsOn(t, db, true, 30)
		client := createRememberedBrowserClientOn(t, db, true)
		now := time.Date(2026, 8, 18, 12, 0, 0, 0, time.UTC)
		policy := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30}

		pred, predSecret := seedRememberedBrowserOn(t, db, ownerA,
			now.Add(-time.Hour), now.Add(20*24*time.Hour), sql.NullTime{}, "SharedBrowser", "macOS")
		hint1, err := rememberedbrowser.DiscoverPredecessorHint(ctx, db, predSecret, policy, now)
		require.NoError(t, err)
		hint2, err := rememberedbrowser.DiscoverPredecessorHint(ctx, other, predSecret, policy, now)
		require.NoError(t, err)

		// Winner (ownerB cross-account replacing ownerA's pred) acquires locks first and rotates pred.
		winTx, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), winTx) })

		winLocks, err := rememberedbrowser.AcquireLocksTx(ctx, db, winTx, rememberedbrowser.LockRequest{
			UserIDs:              hint1.LockUserIDs(ownerB.ID),
			SettingsID:           settings.ID,
			ClientID:             client.ID,
			Level2EvidenceUserID: ownerB.ID,
			Level2Evidence:       signinmethods.Level2Evidence{Claimed: true, Generation: int64Ptr(ownerB.Level2Generation)},
		})
		require.NoError(t, err)

		winLockedEntries, err := rememberedbrowser.AcquireOptInEntriesTx(ctx, db, winTx, winLocks, ownerB.ID, hint1)
		require.NoError(t, err)

		winRes, err := rememberedbrowser.ConfirmOptInTx(ctx, db, winTx, winLocks, winLockedEntries, rememberedbrowser.OptInRequest{
			UserID:               ownerB.ID,
			Policy:               policy,
			ClientAllowed:        true,
			FrozenLifetimeDays:   30,
			AcceptedLifetimeDays: 30,
			Proof:                validCreationProofFor(ownerB, now),
			Predecessor:          hint1,
			BrowserName:          "Chrome 132",
			BrowserOS:            "Linux",
			Now:                  now,
		})
		require.NoError(t, err)
		require.True(t, winRes.Created)
		defer winRes.Discard()

		type optInOutcome struct {
			res rememberedbrowser.OptInResult
			err error
		}
		// Loser (ownerA same-account trying to rotate the same pred) waits on owner locks.
		loser := goBlocked(t, "competing opt-in waiting behind predecessor rotation", winTx, func(reached func()) optInOutcome {
			tx, txErr := other.BeginTransaction(ctx)
			if txErr != nil {
				reached()
				return optInOutcome{err: txErr}
			}
			defer func() { _ = other.RollbackTransaction(context.Background(), tx) }()
			reached()

			locks, lockErr := rememberedbrowser.AcquireLocksTx(ctx, other, tx, rememberedbrowser.LockRequest{
				UserIDs:              hint2.LockUserIDs(ownerA.ID),
				SettingsID:           settings.ID,
				ClientID:             client.ID,
				Level2EvidenceUserID: ownerA.ID,
				Level2Evidence:       signinmethods.Level2Evidence{Claimed: true, Generation: int64Ptr(ownerA.Level2Generation)},
			})
			if lockErr != nil {
				return optInOutcome{err: lockErr}
			}
			lockedEntries, entryLockErr := rememberedbrowser.AcquireOptInEntriesTx(ctx, other, tx, locks, ownerA.ID, hint2)
			if entryLockErr != nil {
				return optInOutcome{err: entryLockErr}
			}
			res, optErr := rememberedbrowser.ConfirmOptInTx(ctx, other, tx, locks, lockedEntries, rememberedbrowser.OptInRequest{
				UserID:               ownerA.ID,
				Policy:               policy,
				ClientAllowed:        true,
				FrozenLifetimeDays:   30,
				AcceptedLifetimeDays: 30,
				Proof:                validCreationProofFor(ownerA, now),
				Predecessor:          hint2,
				BrowserName:          "Safari 18",
				BrowserOS:            "macOS",
				Now:                  now,
			})
			if optErr != nil {
				return optInOutcome{err: optErr}
			}
			if commitErr := other.CommitTransaction(ctx, tx); commitErr != nil {
				res.Discard()
				return optInOutcome{err: commitErr}
			}
			return optInOutcome{res: res}
		})
		loser.requireBlocked(t)
		loser.requireStillWaiting(t)

		require.NoError(t, db.CommitTransaction(ctx, winTx))
		lOut := loser.await(t)
		require.NoError(t, lOut.err)
		defer lOut.res.Discard()
		assert.False(t, lOut.res.Created, "losing competing opt-in must decline and never mint a second successor")

		gonePred, err := db.GetRememberedBrowserByID(ctx, nil, pred.ID)
		require.NoError(t, err)
		assert.Nil(t, gonePred)

		rowsA, err := db.GetRememberedBrowsersByUserID(ctx, nil, ownerA.ID)
		require.NoError(t, err)
		assert.Empty(t, rowsA)
		rowsB, err := db.GetRememberedBrowsersByUserID(ctx, nil, ownerB.ID)
		require.NoError(t, err)
		require.Len(t, rowsB, 1)
		assert.Equal(t, winRes.Entry.ManagementID, rowsB[0].ManagementID)
	})

	t.Run("concurrent independent opt-ins at the ten-entry cap serialize and never exceed ten active rows", func(t *testing.T) {
		ctx := context.Background()
		owner := createEligibleOTPUserOn(t, db)
		settings := createRememberedBrowserSettingsOn(t, db, true, 30)
		client := createRememberedBrowserClientOn(t, db, true)
		now := time.Date(2026, 8, 19, 12, 0, 0, 0, time.UTC)
		policy := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30}

		for i := range rememberedbrowser.MaxActiveEntriesPerUser {
			_, _ = seedRememberedBrowserOn(t, db, owner,
				now.Add(-time.Duration(20-i)*time.Hour), now.Add(20*24*time.Hour),
				sql.NullTime{}, "Seeded", "Linux")
		}

		// Tx 1 acquires owner lock, evicts 1 oldest, inserts entry #11 (leaving 10 active).
		tx1, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), tx1) })

		locks1, err := rememberedbrowser.AcquireLocksTx(ctx, db, tx1, rememberedbrowser.LockRequest{
			UserIDs:              []int64{owner.ID},
			SettingsID:           settings.ID,
			ClientID:             client.ID,
			Level2EvidenceUserID: owner.ID,
			Level2Evidence:       signinmethods.Level2Evidence{Claimed: true, Generation: int64Ptr(owner.Level2Generation)},
		})
		require.NoError(t, err)

		lockedEntries1, err := rememberedbrowser.AcquireOptInEntriesTx(ctx, db, tx1, locks1, owner.ID, rememberedbrowser.PredecessorHint{})
		require.NoError(t, err)

		res1, err := rememberedbrowser.ConfirmOptInTx(ctx, db, tx1, locks1, lockedEntries1, rememberedbrowser.OptInRequest{
			UserID:               owner.ID,
			Policy:               policy,
			ClientAllowed:        true,
			FrozenLifetimeDays:   30,
			AcceptedLifetimeDays: 30,
			Proof:                validCreationProofFor(owner, now),
			BrowserName:          "Concurrent1",
			BrowserOS:            "Linux",
			Now:                  now,
		})
		require.NoError(t, err)
		require.True(t, res1.Created)
		defer res1.Discard()

		type optInOutcome struct {
			res rememberedbrowser.OptInResult
			err error
		}
		// Tx 2 waits on owner lock, then reads the committed 10-row set (including res1!) via
		// GetRememberedBrowsersByUserIDForUpdate, evicts the next oldest, and inserts entry #12.
		waiter := goBlocked(t, "second opt-in at cap waiting behind first", tx1, func(reached func()) optInOutcome {
			tx2, txErr := other.BeginTransaction(ctx)
			if txErr != nil {
				reached()
				return optInOutcome{err: txErr}
			}
			defer func() { _ = other.RollbackTransaction(context.Background(), tx2) }()
			reached()

			locks2, lockErr := rememberedbrowser.AcquireLocksTx(ctx, other, tx2, rememberedbrowser.LockRequest{
				UserIDs:              []int64{owner.ID},
				SettingsID:           settings.ID,
				ClientID:             client.ID,
				Level2EvidenceUserID: owner.ID,
				Level2Evidence:       signinmethods.Level2Evidence{Claimed: true, Generation: int64Ptr(owner.Level2Generation)},
			})
			if lockErr != nil {
				return optInOutcome{err: lockErr}
			}
			lockedEntries2, entryLockErr := rememberedbrowser.AcquireOptInEntriesTx(ctx, other, tx2, locks2, owner.ID, rememberedbrowser.PredecessorHint{})
			if entryLockErr != nil {
				return optInOutcome{err: entryLockErr}
			}
			res2, optErr := rememberedbrowser.ConfirmOptInTx(ctx, other, tx2, locks2, lockedEntries2, rememberedbrowser.OptInRequest{
				UserID:               owner.ID,
				Policy:               policy,
				ClientAllowed:        true,
				FrozenLifetimeDays:   30,
				AcceptedLifetimeDays: 30,
				Proof:                validCreationProofFor(owner, now.Add(time.Second)),
				BrowserName:          "Concurrent2",
				BrowserOS:            "Linux",
				Now:                  now.Add(time.Second),
			})
			if optErr != nil {
				return optInOutcome{err: optErr}
			}
			if commitErr := other.CommitTransaction(ctx, tx2); commitErr != nil {
				res2.Discard()
				return optInOutcome{err: commitErr}
			}
			return optInOutcome{res: res2}
		})
		waiter.requireBlocked(t)
		waiter.requireStillWaiting(t)

		require.NoError(t, db.CommitTransaction(ctx, tx1))
		out2 := waiter.await(t)
		require.NoError(t, out2.err)
		defer out2.res.Discard()
		require.True(t, out2.res.Created)
		require.Len(t, out2.res.AuditRemovals, 1)
		assert.Equal(t, rememberedbrowser.ChangeReasonEvicted, out2.res.AuditRemovals[0].Reason)

		rows, err := db.GetRememberedBrowsersByUserID(ctx, nil, owner.ID)
		require.NoError(t, err)
		assert.Len(t, rows, rememberedbrowser.MaxActiveEntriesPerUser, "concurrent cap race must never leave more than 10 active entries")
	})

	t.Run("predecessor expiring during entry lock wait behind last-use bookkeeping declines opt-in with no new entry, cookie, or removal", func(t *testing.T) {
		ctx := context.Background()
		owner := createEligibleOTPUserOn(t, db)
		settings := createRememberedBrowserSettingsOn(t, db, true, 30)
		client := createRememberedBrowserClientOn(t, db, true)
		deadline := time.Date(2026, 8, 20, 12, 0, 0, 500_000_000, time.UTC)
		beforeDeadline := deadline.Add(-time.Microsecond)
		policy := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30}

		pred, predSecret := seedRememberedBrowserOn(t, db, owner,
			deadline.Add(-time.Hour), deadline, sql.NullTime{}, "Safari 18", "macOS")
		hint, err := rememberedbrowser.DiscoverPredecessorHint(ctx, other, predSecret, policy, beforeDeadline)
		require.NoError(t, err)
		require.True(t, hint.IsRecognized())

		// Hold the predecessor row lock via an uncommitted last-use bookkeeping write.
		holder, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), holder) })

		updated, err := db.RecordRememberedBrowserLastUsedAt(ctx, holder, owner.ID, pred.ManagementID, deadline.Add(-time.Minute))
		require.NoError(t, err)
		require.True(t, updated)

		var clockMu sync.Mutex
		current := beforeDeadline
		clock := func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return current
		}

		type optInOutcome struct {
			res rememberedbrowser.OptInResult
			err error
		}
		waiter := goBlocked(t, "AcquireOptInEntriesTx waiting behind last-use row lock", holder, func(reached func()) optInOutcome {
			tx, txErr := other.BeginTransaction(ctx)
			if txErr != nil {
				reached()
				return optInOutcome{err: txErr}
			}
			defer func() { _ = other.RollbackTransaction(context.Background(), tx) }()

			locks, lockErr := rememberedbrowser.AcquireLocksTx(ctx, other, tx, rememberedbrowser.LockRequest{
				UserIDs:              hint.LockUserIDs(owner.ID),
				SettingsID:           settings.ID,
				ClientID:             client.ID,
				Level2EvidenceUserID: owner.ID,
				Level2Evidence:       signinmethods.Level2Evidence{Claimed: true, Generation: int64Ptr(owner.Level2Generation)},
			})
			if lockErr != nil {
				reached()
				return optInOutcome{err: lockErr}
			}
			reached()
			lockedEntries, entryLockErr := rememberedbrowser.AcquireOptInEntriesTx(ctx, other, tx, locks, owner.ID, hint)
			if entryLockErr != nil {
				return optInOutcome{err: entryLockErr}
			}

			// Sample time ONCE after all waits have passed.
			sampledNow := clock()
			res, optErr := rememberedbrowser.ConfirmOptInTx(ctx, other, tx, locks, lockedEntries, rememberedbrowser.OptInRequest{
				UserID:               owner.ID,
				Policy:               policy,
				ClientAllowed:        true,
				FrozenLifetimeDays:   30,
				AcceptedLifetimeDays: 30,
				Proof:                validCreationProofFor(owner, sampledNow),
				Predecessor:          hint,
				BrowserName:          "Chrome 132",
				BrowserOS:            "Linux",
				Now:                  sampledNow,
			})
			if optErr != nil {
				return optInOutcome{err: optErr}
			}
			if commitErr := other.CommitTransaction(ctx, tx); commitErr != nil {
				res.Discard()
				return optInOutcome{err: commitErr}
			}
			return optInOutcome{res: res}
		})
		waiter.requireBlocked(t)
		waiter.requireStillWaiting(t)

		// Advance clock to exact expiry while AcquireOptInEntriesTx is waiting behind the predecessor lock.
		clockMu.Lock()
		current = deadline
		clockMu.Unlock()

		require.NoError(t, db.CommitTransaction(ctx, holder))
		out := waiter.await(t)
		require.NoError(t, out.err)
		defer out.res.Discard()
		assert.False(t, out.res.Created, "predecessor expiring during entry lock wait must decline opt-in")
		assert.Nil(t, out.res.Entry)
		assert.True(t, out.res.Issued.IsZero(), "declined opt-in must emit no cookie candidate")
		assert.Empty(t, out.res.AuditRemovals, "declined opt-in must report no removal")

		// Predecessor must still exist untouched and no new entry may have been inserted.
		rows, err := db.GetRememberedBrowsersByUserID(ctx, nil, owner.ID)
		require.NoError(t, err)
		require.Len(t, rows, 1, "expired predecessor must not be deleted and no new entry may be inserted")
		assert.Equal(t, pred.ManagementID, rows[0].ManagementID)
	})

	t.Run("predecessor expiring during replaced session lock wait after AcquireOptInEntriesTx declines opt-in", func(t *testing.T) {
		ctx := context.Background()
		owner := createEligibleOTPUserOn(t, db)
		settings := createRememberedBrowserSettingsOn(t, db, true, 30)
		client := createRememberedBrowserClientOn(t, db, true)
		replacedSession := createTestUserSessionOn(t, db, owner.ID)
		deadline := time.Date(2026, 8, 21, 12, 0, 0, 500_000_000, time.UTC)
		beforeDeadline := deadline.Add(-time.Microsecond)
		policy := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30}

		pred, predSecret := seedRememberedBrowserOn(t, db, owner,
			deadline.Add(-time.Hour), deadline, sql.NullTime{}, "Firefox 132", "Linux")
		hint, err := rememberedbrowser.DiscoverPredecessorHint(ctx, other, predSecret, policy, beforeDeadline)
		require.NoError(t, err)
		require.True(t, hint.IsRecognized())

		// Hold the replaced session row lock in transaction 1.
		holder, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), holder) })
		acquired, err := db.AcquireUserSessionRow(ctx, holder, replacedSession.SessionIdentifier)
		require.NoError(t, err)
		require.True(t, acquired)

		var clockMu sync.Mutex
		current := beforeDeadline
		clock := func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return current
		}

		type optInOutcome struct {
			res rememberedbrowser.OptInResult
			err error
		}
		// Transaction 2 follows decision 7/10 order: AcquireLocksTx -> AcquireOptInEntriesTx ->
		// AcquireUserSessionRow -> sample clock once -> ConfirmOptInTx.
		waiter := goBlocked(t, "AcquireUserSessionRow waiting after AcquireOptInEntriesTx", holder, func(reached func()) optInOutcome {
			tx, txErr := other.BeginTransaction(ctx)
			if txErr != nil {
				reached()
				return optInOutcome{err: txErr}
			}
			defer func() { _ = other.RollbackTransaction(context.Background(), tx) }()

			locks, lockErr := rememberedbrowser.AcquireLocksTx(ctx, other, tx, rememberedbrowser.LockRequest{
				UserIDs:              hint.LockUserIDs(owner.ID),
				SettingsID:           settings.ID,
				ClientID:             client.ID,
				Level2EvidenceUserID: owner.ID,
				Level2Evidence:       signinmethods.Level2Evidence{Claimed: true, Generation: int64Ptr(owner.Level2Generation)},
			})
			if lockErr != nil {
				reached()
				return optInOutcome{err: lockErr}
			}
			lockedEntries, entryLockErr := rememberedbrowser.AcquireOptInEntriesTx(ctx, other, tx, locks, owner.ID, hint)
			if entryLockErr != nil {
				reached()
				return optInOutcome{err: entryLockErr}
			}
			reached()
			if _, sessLockErr := other.AcquireUserSessionRow(ctx, tx, replacedSession.SessionIdentifier); sessLockErr != nil {
				return optInOutcome{err: sessLockErr}
			}

			sampledNow := clock()
			res, optErr := rememberedbrowser.ConfirmOptInTx(ctx, other, tx, locks, lockedEntries, rememberedbrowser.OptInRequest{
				UserID:               owner.ID,
				Policy:               policy,
				ClientAllowed:        true,
				FrozenLifetimeDays:   30,
				AcceptedLifetimeDays: 30,
				Proof:                validCreationProofFor(owner, sampledNow),
				Predecessor:          hint,
				BrowserName:          "Chrome 132",
				BrowserOS:            "Linux",
				Now:                  sampledNow,
			})
			if optErr != nil {
				return optInOutcome{err: optErr}
			}
			if commitErr := other.CommitTransaction(ctx, tx); commitErr != nil {
				res.Discard()
				return optInOutcome{err: commitErr}
			}
			return optInOutcome{res: res}
		})
		waiter.requireBlocked(t)
		waiter.requireStillWaiting(t)

		// Advance clock to exact expiry while waiting on the replaced session lock.
		clockMu.Lock()
		current = deadline
		clockMu.Unlock()

		require.NoError(t, db.CommitTransaction(ctx, holder))
		out := waiter.await(t)
		require.NoError(t, out.err)
		defer out.res.Discard()
		assert.False(t, out.res.Created, "predecessor expiring during session lock wait must decline opt-in")
		assert.Nil(t, out.res.Entry)
		assert.True(t, out.res.Issued.IsZero())
		assert.Empty(t, out.res.AuditRemovals)

		rows, err := db.GetRememberedBrowsersByUserID(ctx, nil, owner.ID)
		require.NoError(t, err)
		require.Len(t, rows, 1, "expired predecessor must remain untouched and no new entry may be inserted")
		assert.Equal(t, pred.ManagementID, rows[0].ManagementID)
	})
}
