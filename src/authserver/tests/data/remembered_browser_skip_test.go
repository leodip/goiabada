package datatests

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func validSkipProofFor(user *record.User, now time.Time) rememberedbrowser.SkipProof {
	return rememberedbrowser.SkipProof{
		Purpose:             rememberedbrowser.SkipPurposeOptionalTOTPSignIn,
		Ceremony:            rememberedbrowser.CeremonyActive,
		PasswordVerifiedAt:  now.Add(-time.Minute),
		OTPSetupRequired:    false,
		AuthStateGeneration: int64Ptr(user.AuthStateGeneration),
		Level2Generation:    int64Ptr(user.Level2Generation),
	}
}

func seedLiveUserSessionOn(t *testing.T, db data.Database, user *record.User, now time.Time, mgmtID sql.NullString) *record.UserSession {
	t.Helper()
	sess := &record.UserSession{
		SessionIdentifier:             "sess-" + randomSessionSuffix(),
		Started:                       now.Add(-10 * time.Minute),
		LastAccessed:                  now.Add(-1 * time.Minute),
		AuthMethods:                   "pwd",
		ACRLevel:                      record.ACRLevel2Optional,
		AuthTime:                      now.Add(-10 * time.Minute),
		Level1AuthTime:                now.Add(-10 * time.Minute),
		KeepSignedIn:                  false,
		IPAddress:                     "127.0.0.1",
		DeviceName:                    "Chrome",
		DeviceType:                    "browser",
		DeviceOS:                      "Linux",
		UserAgent:                     "Mozilla/5.0",
		DeviceID:                      "device-1",
		AuthStateGeneration:           user.AuthStateGeneration,
		Level2Generation:              user.Level2Generation,
		RememberedBrowserManagementID: mgmtID,
		UserID:                        user.ID,
	}
	require.NoError(t, db.CreateUserSession(context.Background(), nil, sess))
	return sess
}

var sessionSuffixSeq atomic.Int64

func randomSessionSuffix() string {
	return fmt.Sprintf("%d-%d", time.Now().UTC().UnixNano(), sessionSuffixSeq.Add(1))
}

func TestRememberedBrowser_Skip_SelectionConfirmationBindingAndReuse(t *testing.T) {
	ctx := context.Background()

	t.Run("full new-skip lifecycle: read-only selection, locked confirmation without OTP claim, owned binding, and monotonic post-save last use", func(t *testing.T) {
		owner := createEligibleOTPUserOn(t, database)
		settings := createRememberedBrowserSettings(t, true, 30)
		client := createRememberedBrowserClient(t, true)
		policy := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30}

		tCreated := time.Date(2026, 8, 1, 10, 0, 0, 123_456_000, time.UTC)
		tExpires := tCreated.Add(30 * 24 * time.Hour)
		tSelect := tCreated.Add(2 * time.Hour)
		tSkip1 := tCreated.Add(2*time.Hour + 5*time.Second + 789_012*time.Nanosecond)
		tSkip2 := tSkip1.Add(3 * time.Minute)
		tSkipOlder := tSkip1.Add(-10 * time.Second)

		entry, secret := seedRememberedBrowserOn(t, database, owner, tCreated, tExpires, sql.NullTime{}, "Chrome 132", "Linux")
		assert.False(t, entry.LastUsedAt.Valid, "last_used_at must start empty")

		// 1. Read-only selection returns opaque reference and never writes last_used_at.
		ref, err := rememberedbrowser.SelectSkipCandidate(ctx, database, rememberedbrowser.SkipSelectionRequest{
			UserID:          owner.ID,
			PresentedSecret: secret,
			Policy:          policy,
			ClientAllowed:   true,
			Proof:           validSkipProofFor(owner, tSelect),
			Now:             tSelect,
		})
		require.NoError(t, err)
		require.True(t, ref.IsSelected())

		afterSelect, err := database.GetRememberedBrowserByID(ctx, nil, entry.ID)
		require.NoError(t, err)
		assert.False(t, afterSelect.LastUsedAt.Valid, "selection must be strictly read-only")

		// 2. Locked confirmation in caller's transaction with NO OTP claim + new session creation.
		var committedSkip rememberedbrowser.NewSkipResult
		var createdSess *record.UserSession
		err = database.RunInTransaction(ctx, func(tx *sql.Tx) error {
			committedSkip.Discard()
			locks, lockErr := rememberedbrowser.AcquireLocksTx(ctx, database, tx, rememberedbrowser.LockRequest{
				UserIDs:    []int64{owner.ID},
				SettingsID: settings.ID,
				ClientID:   client.ID,
			})
			if lockErr != nil {
				return lockErr
			}
			lockedEntry, entryErr := rememberedbrowser.AcquireEntryLockTx(ctx, database, tx, locks, owner.ID, secret)
			if entryErr != nil {
				return entryErr
			}
			res, confErr := rememberedbrowser.ConfirmNewSkipTx(tx, locks, lockedEntry, rememberedbrowser.NewSkipRequest{
				UserID:          owner.ID,
				Policy:          policy,
				ClientAllowed:   true,
				Proof:           validSkipProofFor(owner, tSkip1),
				Reference:       ref,
				PresentedSecret: secret,
				Now:             tSkip1,
			})
			if confErr != nil {
				return confErr
			}
			if !res.Confirmed {
				return errors.New("expected confirmed skip")
			}
			sess := &record.UserSession{
				SessionIdentifier:             "new-skip-" + randomSessionSuffix(),
				Started:                       tSkip1,
				LastAccessed:                  tSkip1,
				AuthMethods:                   "pwd",
				ACRLevel:                      record.ACRLevel2Optional,
				AuthTime:                      tSkip1,
				Level1AuthTime:                tSkip1,
				IPAddress:                     "127.0.0.1",
				DeviceName:                    "Chrome",
				DeviceType:                    "browser",
				DeviceOS:                      "Linux",
				UserAgent:                     "Mozilla/5.0",
				DeviceID:                      "dev-1",
				AuthStateGeneration:           owner.AuthStateGeneration,
				Level2Generation:              owner.Level2Generation,
				RememberedBrowserManagementID: res.SessionManagementID(),
				UserID:                        owner.ID,
			}
			if createErr := database.CreateUserSession(ctx, tx, sess); createErr != nil {
				return createErr
			}
			committedSkip = res
			createdSess = sess
			return nil
		})
		require.NoError(t, err)
		require.True(t, committedSkip.Confirmed)
		require.NotNil(t, createdSess)

		storedSess, err := database.GetUserSessionByID(ctx, nil, createdSess.ID)
		require.NoError(t, err)
		require.NotNil(t, storedSess)
		assert.True(t, storedSess.RememberedBrowserManagementID.Valid)
		assert.Equal(t, entry.ManagementID, storedSess.RememberedBrowserManagementID.String)

		// At bind commit, last_used_at is STILL empty because browser save has not succeeded yet.
		afterBind, err := database.GetRememberedBrowserByID(ctx, nil, entry.ID)
		require.NoError(t, err)
		assert.False(t, afterBind.LastUsedAt.Valid, "bind commit must not stamp last_used_at before browser save")

		// Failed browser save does not advance last_used_at.
		saveFailOut, err := rememberedbrowser.PublishSkipLastUse(ctx, database, committedSkip, true, errors.New("browser store error"))
		require.NoError(t, err)
		assert.False(t, saveFailOut.Updated)
		afterFailedSave, err := database.GetRememberedBrowserByID(ctx, nil, entry.ID)
		require.NoError(t, err)
		assert.False(t, afterFailedSave.LastUsedAt.Valid)

		// Successful browser save records skip1 at exact UTC microsecond precision without moving expires_at.
		pub1, err := rememberedbrowser.PublishSkipLastUse(ctx, database, committedSkip, true, nil)
		require.NoError(t, err)
		assert.True(t, pub1.Updated)

		afterPub1, err := database.GetRememberedBrowserByID(ctx, nil, entry.ID)
		require.NoError(t, err)
		require.True(t, afterPub1.LastUsedAt.Valid)
		wantSkip1 := tSkip1.UTC().Truncate(time.Microsecond)
		assert.True(t, wantSkip1.Equal(afterPub1.LastUsedAt.Time), "want %v got %v", wantSkip1, afterPub1.LastUsedAt.Time)
		assert.True(t, tExpires.Equal(afterPub1.ExpiresAt), "last use must never extend expires_at")

		// Advance to tSkip2, then send out-of-order tSkipOlder and equal tSkip2 reports: must never regress!
		confirmAt := func(at time.Time) rememberedbrowser.NewSkipResult {
			var res rememberedbrowser.NewSkipResult
			require.NoError(t, database.RunInTransaction(ctx, func(tx *sql.Tx) error {
				locks, lErr := rememberedbrowser.AcquireLocksTx(ctx, database, tx, rememberedbrowser.LockRequest{
					UserIDs:    []int64{owner.ID},
					SettingsID: settings.ID,
					ClientID:   client.ID,
				})
				if lErr != nil {
					return lErr
				}
				le, eErr := rememberedbrowser.AcquireEntryLockTx(ctx, database, tx, locks, owner.ID, secret)
				if eErr != nil {
					return eErr
				}
				r, cErr := rememberedbrowser.ConfirmNewSkipTx(tx, locks, le, rememberedbrowser.NewSkipRequest{
					UserID: owner.ID, Policy: policy, ClientAllowed: true,
					Proof: validSkipProofFor(owner, at), Reference: ref, PresentedSecret: secret, Now: at,
				})
				if cErr != nil {
					return cErr
				}
				res = r
				return nil
			}))
			require.True(t, res.Confirmed)
			return res
		}

		res2 := confirmAt(tSkip2)
		resOlder := confirmAt(tSkipOlder)

		pub2, err := rememberedbrowser.PublishSkipLastUse(ctx, database, res2, true, nil)
		require.NoError(t, err)
		assert.True(t, pub2.Updated)

		pubOlder, err := rememberedbrowser.PublishSkipLastUse(ctx, database, resOlder, true, nil)
		require.NoError(t, err)
		assert.False(t, pubOlder.Updated, "out-of-order older instant must not update")

		pubEqual, err := rememberedbrowser.PublishSkipLastUse(ctx, database, res2, true, nil)
		require.NoError(t, err)
		assert.False(t, pubEqual.Updated, "equal instant must not report update")

		afterOutOfOrder, err := database.GetRememberedBrowserByID(ctx, nil, entry.ID)
		require.NoError(t, err)
		require.True(t, afterOutOfOrder.LastUsedAt.Valid)
		wantSkip2 := tSkip2.UTC().Truncate(time.Microsecond)
		assert.True(t, wantSkip2.Equal(afterOutOfOrder.LastUsedAt.Time), "last_used_at must remain at newer instant")
		assert.True(t, tExpires.Equal(afterOutOfOrder.ExpiresAt), "expires_at must remain unchanged")

		// Forget entry, then attempt a later bookkeeping report: must never resurrect the forgotten row.
		resAfterForget := confirmAt(tSkip2.Add(time.Minute))
		fRes, err := forgetRememberedBrowserOn(ctx, database, rememberedbrowser.ForgetRequest{UserID: owner.ID, ManagementID: entry.ManagementID})
		require.NoError(t, err)
		require.True(t, fRes.Changed)

		pubGhost, err := rememberedbrowser.PublishSkipLastUse(ctx, database, resAfterForget, true, nil)
		require.NoError(t, err)
		assert.False(t, pubGhost.Updated)

		gone, err := database.GetRememberedBrowserByID(ctx, nil, entry.ID)
		require.NoError(t, err)
		assert.Nil(t, gone, "bookkeeping must never resurrect a forgotten row")
	})

	t.Run("wrong user, wrong cookie, substituted, stale or missing reference, changed account/authenticator/client, and retained cookie after forget", func(t *testing.T) {
		userA := createEligibleOTPUserOn(t, database)
		userB := createEligibleOTPUserOn(t, database)
		settings := createRememberedBrowserSettings(t, true, 30)
		client := createRememberedBrowserClient(t, true)
		policy := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30}
		now := time.Date(2026, 8, 5, 14, 0, 0, 0, time.UTC)

		entryA1, secretA1 := seedRememberedBrowserOn(t, database, userA, now.Add(-2*time.Hour), now.Add(20*24*time.Hour), sql.NullTime{}, "Chrome", "Linux")
		_, secretA2 := seedRememberedBrowserOn(t, database, userA, now.Add(-1*time.Hour), now.Add(20*24*time.Hour), sql.NullTime{}, "Firefox", "Linux")
		_, secretB := seedRememberedBrowserOn(t, database, userB, now.Add(-1*time.Hour), now.Add(20*24*time.Hour), sql.NullTime{}, "Safari", "macOS")

		refA1, err := rememberedbrowser.SelectSkipCandidate(ctx, database, rememberedbrowser.SkipSelectionRequest{
			UserID: userA.ID, PresentedSecret: secretA1, Policy: policy, ClientAllowed: true,
			Proof: validSkipProofFor(userA, now), Now: now,
		})
		require.NoError(t, err)
		require.True(t, refA1.IsSelected())

		refA2, err := rememberedbrowser.SelectSkipCandidate(ctx, database, rememberedbrowser.SkipSelectionRequest{
			UserID: userA.ID, PresentedSecret: secretA2, Policy: policy, ClientAllowed: true,
			Proof: validSkipProofFor(userA, now), Now: now,
		})
		require.NoError(t, err)
		require.True(t, refA2.IsSelected())

		refB, err := rememberedbrowser.SelectSkipCandidate(ctx, database, rememberedbrowser.SkipSelectionRequest{
			UserID: userB.ID, PresentedSecret: secretB, Policy: policy, ClientAllowed: true,
			Proof: validSkipProofFor(userB, now), Now: now,
		})
		require.NoError(t, err)
		require.True(t, refB.IsSelected())

		runConfirm := func(u *record.User, ref rememberedbrowser.SkipReference, presented rememberedbrowser.Secret, clientAllowed bool) rememberedbrowser.NewSkipResult {
			var res rememberedbrowser.NewSkipResult
			require.NoError(t, database.RunInTransaction(ctx, func(tx *sql.Tx) error {
				locks, lErr := rememberedbrowser.AcquireLocksTx(ctx, database, tx, rememberedbrowser.LockRequest{
					UserIDs: []int64{u.ID}, SettingsID: settings.ID, ClientID: client.ID,
				})
				if lErr != nil {
					return lErr
				}
				le, eErr := rememberedbrowser.AcquireEntryLockTx(ctx, database, tx, locks, u.ID, presented)
				if eErr != nil {
					return eErr
				}
				r, cErr := rememberedbrowser.ConfirmNewSkipTx(tx, locks, le, rememberedbrowser.NewSkipRequest{
					UserID: u.ID, Policy: policy, ClientAllowed: clientAllowed,
					Proof: validSkipProofFor(u, now), Reference: ref, PresentedSecret: presented, Now: now,
				})
				if cErr != nil {
					return cErr
				}
				res = r
				return nil
			}))
			return res
		}

		// Wrong user presenting A1's cookie on selection and confirmation.
		wrongUserRef, err := rememberedbrowser.SelectSkipCandidate(ctx, database, rememberedbrowser.SkipSelectionRequest{
			UserID: userB.ID, PresentedSecret: secretA1, Policy: policy, ClientAllowed: true,
			Proof: validSkipProofFor(userB, now), Now: now,
		})
		require.NoError(t, err)
		assert.False(t, wrongUserRef.IsSelected())
		assert.False(t, runConfirm(userB, refA1, secretA1, true).Confirmed)
		assert.False(t, runConfirm(userA, refB, secretA1, true).Confirmed)

		// Wrong cookie / substituted reference / missing reference / client disallowed.
		assert.False(t, runConfirm(userA, refA1, rememberedbrowser.MintSecret(), true).Confirmed, "wrong unknown cookie")
		assert.False(t, runConfirm(userA, refA1, secretA2, true).Confirmed, "substituted cookie for another entry")
		assert.False(t, runConfirm(userA, refA2, secretA1, true).Confirmed, "substituted reference for another entry")
		assert.False(t, runConfirm(userA, rememberedbrowser.SkipReference{}, secretA1, true).Confirmed, "missing reference")
		assert.False(t, runConfirm(userA, refA1, secretA1, false).Confirmed, "client disallowed")

		// Real-row client opt-out and settings disable must refuse confirmation even when the request says allowed/enabled.
		client.AllowRememberedBrowser = false
		require.NoError(t, database.UpdateClient(ctx, nil, client))
		assert.False(t, runConfirm(userA, refA1, secretA1, true).Confirmed, "locked client opt-out must refuse")
		client.AllowRememberedBrowser = true
		require.NoError(t, database.UpdateClient(ctx, nil, client))

		settings.RememberBrowserEnabled = false
		require.NoError(t, database.UpdateSettings(ctx, nil, settings))
		assert.False(t, runConfirm(userA, refA1, secretA1, true).Confirmed, "locked disabled settings must refuse")
		settings.RememberBrowserEnabled = true
		require.NoError(t, database.UpdateSettings(ctx, nil, settings))

		// Retained cookie after forget grants nothing.
		_, err = forgetRememberedBrowserOn(ctx, database, rememberedbrowser.ForgetRequest{UserID: userA.ID, ManagementID: entryA1.ManagementID})
		require.NoError(t, err)
		assert.False(t, runConfirm(userA, refA1, secretA1, true).Confirmed, "retained cookie after forget")

		// Stale reference / changed account / changed authenticator on fresh users.
		t.Run("changed account generation, disabled account, changed OTP generation, and OTP lockout refuse confirmation", func(t *testing.T) {
			cases := []struct {
				name   string
				mutate func(t *testing.T, u *record.User)
			}{
				{"auth state generation moved", func(t *testing.T, u *record.User) {
					tx := beginTx(t)
					_, err := database.IncrementUserAuthStateGeneration(ctx, tx, u.ID)
					require.NoError(t, err)
					require.NoError(t, database.CommitTransaction(ctx, tx))
				}},
				{"account disabled", func(t *testing.T, u *record.User) {
					tx := beginTx(t)
					ok, err := database.TrySetUserEnabled(ctx, tx, u.ID, true, false)
					require.NoError(t, err)
					require.True(t, ok)
					require.NoError(t, database.CommitTransaction(ctx, tx))
				}},
				{"OTP config generation moved", func(t *testing.T, u *record.User) {
					tx := beginTx(t)
					_, err := database.IncrementUserLevel2Generation(ctx, tx, u.ID)
					require.NoError(t, err)
					require.NoError(t, database.CommitTransaction(ctx, tx))
				}},
				{"OTP authenticator locked out while OTPEnabled remains true", func(t *testing.T, u *record.User) {
					for range record.OTPConsecutiveFailureLimit {
						tx := beginTx(t)
						_, err := database.IncrementUserOTPConsecutiveFailures(ctx, tx, u.ID, u.Level2Generation)
						require.NoError(t, err)
						require.NoError(t, database.CommitTransaction(ctx, tx))
					}
				}},
			}

			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					u := createEligibleOTPUserOn(t, database)
					_, sec := seedRememberedBrowserOn(t, database, u, now.Add(-time.Hour), now.Add(20*24*time.Hour), sql.NullTime{}, "Edge", "Windows")
					ref, selErr := rememberedbrowser.SelectSkipCandidate(ctx, database, rememberedbrowser.SkipSelectionRequest{
						UserID: u.ID, PresentedSecret: sec, Policy: policy, ClientAllowed: true,
						Proof: validSkipProofFor(u, now), Now: now,
					})
					require.NoError(t, selErr)
					require.True(t, ref.IsSelected())

					tc.mutate(t, u)
					assert.False(t, runConfirm(u, ref, sec, true).Confirmed)
				})
			}
		})
	})

	t.Run("owned session binding, stale or foreign refusal, rollback undoes binding, reuse matching, and separate session deletion preserves entry", func(t *testing.T) {
		userA := createEligibleOTPUserOn(t, database)
		userB := createEligibleOTPUserOn(t, database)
		settings := createRememberedBrowserSettings(t, true, 30)
		client := createRememberedBrowserClient(t, true)
		policy := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30}
		now := time.Date(2026, 8, 6, 15, 0, 0, 0, time.UTC)

		entry1, secret1 := seedRememberedBrowserOn(t, database, userA, now.Add(-2*time.Hour), now.Add(20*24*time.Hour), sql.NullTime{}, "Chrome", "Linux")
		_, secret2 := seedRememberedBrowserOn(t, database, userA, now.Add(-1*time.Hour), now.Add(20*24*time.Hour), sql.NullTime{}, "Firefox", "Linux")

		ref1, err := rememberedbrowser.SelectSkipCandidate(ctx, database, rememberedbrowser.SkipSelectionRequest{
			UserID: userA.ID, PresentedSecret: secret1, Policy: policy, ClientAllowed: true,
			Proof: validSkipProofFor(userA, now), Now: now,
		})
		require.NoError(t, err)
		require.True(t, ref1.IsSelected())

		sessA1 := seedLiveUserSessionOn(t, database, userA, now, sql.NullString{})
		sessA2 := seedLiveUserSessionOn(t, database, userA, now, sql.NullString{})
		sessB := seedLiveUserSessionOn(t, database, userB, now, sql.NullString{})
		sessStaleGen := seedLiveUserSessionOn(t, database, userA, now, sql.NullString{})
		sessStaleGen.AuthStateGeneration = userA.AuthStateGeneration - 1
		// Seed a stale-generation session directly via CreateUserSession.
		sessOldGen := &record.UserSession{
			SessionIdentifier:   "old-gen-" + randomSessionSuffix(),
			Started:             now.Add(-5 * time.Minute),
			LastAccessed:        now.Add(-1 * time.Minute),
			AuthMethods:         "pwd",
			ACRLevel:            record.ACRLevel2Optional,
			AuthTime:            now.Add(-5 * time.Minute),
			Level1AuthTime:      now.Add(-5 * time.Minute),
			IPAddress:           "127.0.0.1",
			DeviceName:          "Chrome",
			DeviceType:          "browser",
			DeviceOS:            "Linux",
			UserAgent:           "Mozilla/5.0",
			DeviceID:            "dev-old",
			AuthStateGeneration: userA.AuthStateGeneration - 1,
			Level2Generation:    userA.Level2Generation,
			UserID:              userA.ID,
		}
		require.NoError(t, database.CreateUserSession(ctx, nil, sessOldGen))

		// Foreign and stale sessions cannot acquire an association.
		require.NoError(t, database.RunInTransaction(ctx, func(tx *sql.Tx) error {
			locks, lErr := rememberedbrowser.AcquireLocksTx(ctx, database, tx, rememberedbrowser.LockRequest{
				UserIDs: []int64{userA.ID}, SettingsID: settings.ID, ClientID: client.ID,
			})
			if lErr != nil {
				return lErr
			}
			boundForeign, bErr := rememberedbrowser.BindSessionAssociationTx(ctx, database, tx, locks, rememberedbrowser.SessionBindingRequest{
				UserID: userA.ID, Session: sessB, ManagementID: entry1.ManagementID, Now: now,
			})
			require.NoError(t, bErr)
			assert.False(t, boundForeign)

			boundStaleFlag, bErr := rememberedbrowser.BindSessionAssociationTx(ctx, database, tx, locks, rememberedbrowser.SessionBindingRequest{
				UserID: userA.ID, Session: sessA1, SessionStale: true, ManagementID: entry1.ManagementID, Now: now,
			})
			require.NoError(t, bErr)
			assert.False(t, boundStaleFlag)

			boundStaleGen, bErr := rememberedbrowser.BindSessionAssociationTx(ctx, database, tx, locks, rememberedbrowser.SessionBindingRequest{
				UserID: userA.ID, Session: sessOldGen, ManagementID: entry1.ManagementID, Now: now,
			})
			require.NoError(t, bErr)
			assert.False(t, boundStaleGen)
			return nil
		}))
		for _, id := range []int64{sessB.ID, sessA1.ID, sessOldGen.ID} {
			got, gErr := database.GetUserSessionByID(ctx, nil, id)
			require.NoError(t, gErr)
			assert.False(t, got.RememberedBrowserManagementID.Valid)
		}

		// Caller rollback undoes the binding.
		sentinelErr := errors.New("caller aborted")
		err = database.RunInTransaction(ctx, func(tx *sql.Tx) error {
			locks, lErr := rememberedbrowser.AcquireLocksTx(ctx, database, tx, rememberedbrowser.LockRequest{
				UserIDs: []int64{userA.ID}, SettingsID: settings.ID, ClientID: client.ID,
			})
			if lErr != nil {
				return lErr
			}
			le, eErr := rememberedbrowser.AcquireEntryLockTx(ctx, database, tx, locks, userA.ID, secret1)
			if eErr != nil {
				return eErr
			}
			held, acqErr := database.AcquireUserSessionRow(ctx, tx, sessA1.SessionIdentifier)
			if acqErr != nil || !held {
				return errors.New("expected live session")
			}
			res, cErr := rememberedbrowser.ConfirmNewSkipTx(tx, locks, le, rememberedbrowser.NewSkipRequest{
				UserID: userA.ID, Policy: policy, ClientAllowed: true,
				Proof: validSkipProofFor(userA, now), Reference: ref1, PresentedSecret: secret1, Now: now,
			})
			if cErr != nil || !res.Confirmed {
				return errors.New("expected confirmed skip")
			}
			bound, bErr := rememberedbrowser.BindSessionAssociationTx(ctx, database, tx, locks, rememberedbrowser.SessionBindingRequest{
				UserID: userA.ID, Session: sessA1, ManagementID: res.Entry.ManagementID, Now: now,
			})
			if bErr != nil || !bound {
				return errors.New("expected binding")
			}
			return sentinelErr
		})
		require.ErrorIs(t, err, sentinelErr)
		afterRollback, err := database.GetUserSessionByID(ctx, nil, sessA1.ID)
		require.NoError(t, err)
		assert.False(t, afterRollback.RememberedBrowserManagementID.Valid, "rollback must undo session association binding")

		// Bind both sessA1 and sessA2 to entry1 and commit.
		for _, s := range []*record.UserSession{sessA1, sessA2} {
			require.NoError(t, database.RunInTransaction(ctx, func(tx *sql.Tx) error {
				locks, lErr := rememberedbrowser.AcquireLocksTx(ctx, database, tx, rememberedbrowser.LockRequest{
					UserIDs: []int64{userA.ID}, SettingsID: settings.ID, ClientID: client.ID,
				})
				if lErr != nil {
					return lErr
				}
				le, eErr := rememberedbrowser.AcquireEntryLockTx(ctx, database, tx, locks, userA.ID, secret1)
				if eErr != nil {
					return eErr
				}
				held, acqErr := database.AcquireUserSessionRow(ctx, tx, s.SessionIdentifier)
				if acqErr != nil || !held {
					return errors.New("expected live session")
				}
				loaded, getErr := database.GetUserSessionBySessionIdentifier(ctx, tx, s.SessionIdentifier)
				if getErr != nil {
					return getErr
				}
				res, cErr := rememberedbrowser.ConfirmNewSkipTx(tx, locks, le, rememberedbrowser.NewSkipRequest{
					UserID: userA.ID, Policy: policy, ClientAllowed: true,
					Proof: validSkipProofFor(userA, now), Reference: ref1, PresentedSecret: secret1, Now: now,
				})
				if cErr != nil || !res.Confirmed {
					return errors.New("expected confirmed skip")
				}
				bound, bErr := rememberedbrowser.BindSessionAssociationTx(ctx, database, tx, locks, rememberedbrowser.SessionBindingRequest{
					UserID: userA.ID, Session: loaded, ManagementID: res.Entry.ManagementID, Now: now,
				})
				require.NoError(t, bErr)
				require.True(t, bound)
				return nil
			}))
		}

		checkReuse := func(sessIdent string, sec rememberedbrowser.Secret, reuseAllowed bool) rememberedbrowser.SkipReuseResult {
			var out rememberedbrowser.SkipReuseResult
			require.NoError(t, database.RunInTransaction(ctx, func(tx *sql.Tx) error {
				locks, lErr := rememberedbrowser.AcquireLocksTx(ctx, database, tx, rememberedbrowser.LockRequest{
					UserIDs: []int64{userA.ID}, SettingsID: settings.ID, ClientID: client.ID,
				})
				if lErr != nil {
					return lErr
				}
				le, eErr := rememberedbrowser.AcquireEntryLockTx(ctx, database, tx, locks, userA.ID, sec)
				if eErr != nil {
					return eErr
				}
				held, acqErr := database.AcquireUserSessionRow(ctx, tx, sessIdent)
				if acqErr != nil {
					return acqErr
				}
				var loaded *record.UserSession
				if held {
					loaded, acqErr = database.GetUserSessionBySessionIdentifier(ctx, tx, sessIdent)
					if acqErr != nil {
						return acqErr
					}
				}
				r, rErr := rememberedbrowser.ConfirmSkipReuseTx(tx, locks, le, rememberedbrowser.SkipReuseRequest{
					UserID:          userA.ID,
					Policy:          policy,
					ClientAllowed:   true,
					ReuseAllowed:    reuseAllowed,
					Purpose:         rememberedbrowser.SkipPurposeOptionalTOTPSignIn,
					Ceremony:        rememberedbrowser.CeremonyActive,
					Session:         loaded,
					PresentedSecret: sec,
					Now:             now.Add(2 * time.Minute),
				})
				if rErr != nil {
					return rErr
				}
				out = r
				return nil
			}))
			return out
		}

		// Valid marked reuse confirms and does NOT advance last_used_at.
		reuseOK := checkReuse(sessA1.SessionIdentifier, secret1, true)
		require.True(t, reuseOK.Confirmed)
		assert.Equal(t, entry1.ManagementID, reuseOK.Entry.ManagementID)
		afterReuse, err := database.GetRememberedBrowserByID(ctx, nil, entry1.ID)
		require.NoError(t, err)
		assert.False(t, afterReuse.LastUsedAt.Valid, "SSO reuse must never update last_used_at")

		// Reuse disallowed fails closed.
		assert.False(t, checkReuse(sessA1.SessionIdentifier, secret1, false).Confirmed)

		// Mismatched association (session marked with entry1, cookie for entry2) fails closed.
		assert.False(t, checkReuse(sessA1.SessionIdentifier, secret2, true).Confirmed)

		// Deleting one session (sessA1) preserves entry1 and leaves sessA2 able to reuse it.
		require.NoError(t, database.DeleteUserSession(ctx, nil, sessA1.ID))
		stillThere, err := database.GetRememberedBrowserByID(ctx, nil, entry1.ID)
		require.NoError(t, err)
		require.NotNil(t, stillThere, "deleting one session must preserve the remembered-browser entry")
		assert.True(t, checkReuse(sessA2.SessionIdentifier, secret1, true).Confirmed)

		// Forgetting entry1 leaves sessA2 alive with a dangling reference that grants nothing.
		_, err = forgetRememberedBrowserOn(ctx, database, rememberedbrowser.ForgetRequest{UserID: userA.ID, ManagementID: entry1.ManagementID})
		require.NoError(t, err)
		danglingSess, err := database.GetUserSessionByID(ctx, nil, sessA2.ID)
		require.NoError(t, err)
		require.NotNil(t, danglingSess, "forgetting entry must not terminate sessions")
		assert.Equal(t, entry1.ManagementID, danglingSess.RememberedBrowserManagementID.String)
		assert.False(t, checkReuse(sessA2.SessionIdentifier, secret1, true).Confirmed, "dangling association must grant nothing")
	})
}

func TestRememberedBrowser_Skip_MultiConnection(t *testing.T) {
	skipWhereTransactionsCannotOverlap(t)
	runSkipRaceChecks(t, database, secondDatabase(t))
}

func TestRememberedBrowser_Skip_MultiConnection_RCSI(t *testing.T) {
	f := rcsiDatabase(t)
	runSkipRaceChecks(t, f.primary, f.secondary)
}

func runSkipRaceChecks(t *testing.T, db data.Database, other data.Database) {
	t.Run("forget commits first while skip confirmation waits -> confirmation declines", func(t *testing.T) {
		ctx := context.Background()
		owner := createEligibleOTPUserOn(t, db)
		settings := createRememberedBrowserSettingsOn(t, db, true, 30)
		client := createRememberedBrowserClientOn(t, db, true)
		policy := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30}
		now := time.Date(2026, 8, 12, 10, 0, 0, 0, time.UTC)

		entry, secret := seedRememberedBrowserOn(t, db, owner, now.Add(-time.Hour), now.Add(20*24*time.Hour), sql.NullTime{}, "Chrome", "Linux")
		ref, err := rememberedbrowser.SelectSkipCandidate(ctx, db, rememberedbrowser.SkipSelectionRequest{
			UserID: owner.ID, PresentedSecret: secret, Policy: policy, ClientAllowed: true,
			Proof: validSkipProofFor(owner, now), Now: now,
		})
		require.NoError(t, err)
		require.True(t, ref.IsSelected())

		forgetTx, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), forgetTx) })

		fRes, err := forgetRememberedBrowserTxOn(ctx, db, forgetTx, rememberedbrowser.ForgetRequest{UserID: owner.ID, ManagementID: entry.ManagementID})
		require.NoError(t, err)
		require.True(t, fRes.Changed)

		type skipOut struct {
			res rememberedbrowser.NewSkipResult
			err error
		}
		useWaiter := goBlocked(t, "skip confirmation waiting behind forget", forgetTx, func(reached func()) skipOut {
			tx, txErr := other.BeginTransaction(ctx)
			if txErr != nil {
				reached()
				return skipOut{err: txErr}
			}
			defer func() { _ = other.RollbackTransaction(context.Background(), tx) }()
			reached()

			locks, lockErr := rememberedbrowser.AcquireLocksTx(ctx, other, tx, rememberedbrowser.LockRequest{
				UserIDs: []int64{owner.ID}, SettingsID: settings.ID, ClientID: client.ID,
			})
			if lockErr != nil {
				return skipOut{err: lockErr}
			}
			le, eErr := rememberedbrowser.AcquireEntryLockTx(ctx, other, tx, locks, owner.ID, secret)
			if eErr != nil {
				return skipOut{err: eErr}
			}
			res, cErr := rememberedbrowser.ConfirmNewSkipTx(tx, locks, le, rememberedbrowser.NewSkipRequest{
				UserID: owner.ID, Policy: policy, ClientAllowed: true,
				Proof: validSkipProofFor(owner, now), Reference: ref, PresentedSecret: secret, Now: now,
			})
			if cErr != nil {
				return skipOut{err: cErr}
			}
			if commitErr := other.CommitTransaction(ctx, tx); commitErr != nil {
				return skipOut{err: commitErr}
			}
			return skipOut{res: res}
		})
		useWaiter.requireBlocked(t)
		useWaiter.requireStillWaiting(t)

		require.NoError(t, db.CommitTransaction(ctx, forgetTx))
		out := useWaiter.await(t)
		require.NoError(t, out.err)
		assert.False(t, out.res.Confirmed, "skip confirmation must decline when forget commits first")
	})

	t.Run("skip confirmation commits first while forget waits -> confirmation succeeds and later forget defeats future reuse without ending session", func(t *testing.T) {
		ctx := context.Background()
		owner := createEligibleOTPUserOn(t, db)
		settings := createRememberedBrowserSettingsOn(t, db, true, 30)
		client := createRememberedBrowserClientOn(t, db, true)
		policy := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30}
		now := time.Date(2026, 8, 12, 11, 0, 0, 0, time.UTC)

		entry, secret := seedRememberedBrowserOn(t, db, owner, now.Add(-time.Hour), now.Add(20*24*time.Hour), sql.NullTime{}, "Chrome", "Linux")
		sess := seedLiveUserSessionOn(t, db, owner, now, sql.NullString{})
		ref, err := rememberedbrowser.SelectSkipCandidate(ctx, db, rememberedbrowser.SkipSelectionRequest{
			UserID: owner.ID, PresentedSecret: secret, Policy: policy, ClientAllowed: true,
			Proof: validSkipProofFor(owner, now), Now: now,
		})
		require.NoError(t, err)
		require.True(t, ref.IsSelected())

		useTx, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), useTx) })

		locks, err := rememberedbrowser.AcquireLocksTx(ctx, db, useTx, rememberedbrowser.LockRequest{
			UserIDs: []int64{owner.ID}, SettingsID: settings.ID, ClientID: client.ID,
		})
		require.NoError(t, err)
		le, err := rememberedbrowser.AcquireEntryLockTx(ctx, db, useTx, locks, owner.ID, secret)
		require.NoError(t, err)
		held, err := db.AcquireUserSessionRow(ctx, useTx, sess.SessionIdentifier)
		require.NoError(t, err)
		require.True(t, held)
		res, err := rememberedbrowser.ConfirmNewSkipTx(useTx, locks, le, rememberedbrowser.NewSkipRequest{
			UserID: owner.ID, Policy: policy, ClientAllowed: true,
			Proof: validSkipProofFor(owner, now), Reference: ref, PresentedSecret: secret, Now: now,
		})
		require.NoError(t, err)
		require.True(t, res.Confirmed)
		bound, err := rememberedbrowser.BindSessionAssociationTx(ctx, db, useTx, locks, rememberedbrowser.SessionBindingRequest{
			UserID: owner.ID, Session: sess, ManagementID: res.Entry.ManagementID, Now: now,
		})
		require.NoError(t, err)
		require.True(t, bound)

		type forgetOut struct {
			res rememberedbrowser.ForgetResult
			err error
		}
		forgetWaiter := goBlocked(t, "forget waiting behind skip confirmation", useTx, func(reached func()) forgetOut {
			tx, txErr := other.BeginTransaction(ctx)
			if txErr != nil {
				reached()
				return forgetOut{err: txErr}
			}
			defer func() { _ = other.RollbackTransaction(context.Background(), tx) }()
			reached()
			fRes, fErr := forgetRememberedBrowserTxOn(ctx, other, tx, rememberedbrowser.ForgetRequest{UserID: owner.ID, ManagementID: entry.ManagementID})
			if fErr != nil {
				return forgetOut{err: fErr}
			}
			if commitErr := other.CommitTransaction(ctx, tx); commitErr != nil {
				return forgetOut{err: commitErr}
			}
			return forgetOut{res: fRes}
		})
		forgetWaiter.requireBlocked(t)
		forgetWaiter.requireStillWaiting(t)

		require.NoError(t, db.CommitTransaction(ctx, useTx))
		fOut := forgetWaiter.await(t)
		require.NoError(t, fOut.err)
		assert.True(t, fOut.res.Changed)

		// Session survived with its bound association, entry is deleted, and future reuse fails.
		aliveSess, err := db.GetUserSessionByID(ctx, nil, sess.ID)
		require.NoError(t, err)
		require.NotNil(t, aliveSess)
		assert.Equal(t, entry.ManagementID, aliveSess.RememberedBrowserManagementID.String)

		var reuseOut rememberedbrowser.SkipReuseResult
		require.NoError(t, db.RunInTransaction(ctx, func(tx *sql.Tx) error {
			l, lErr := rememberedbrowser.AcquireLocksTx(ctx, db, tx, rememberedbrowser.LockRequest{
				UserIDs: []int64{owner.ID}, SettingsID: settings.ID, ClientID: client.ID,
			})
			if lErr != nil {
				return lErr
			}
			e, eErr := rememberedbrowser.AcquireEntryLockTx(ctx, db, tx, l, owner.ID, secret)
			if eErr != nil {
				return eErr
			}
			r, rErr := rememberedbrowser.ConfirmSkipReuseTx(tx, l, e, rememberedbrowser.SkipReuseRequest{
				UserID: owner.ID, Policy: policy, ClientAllowed: true, ReuseAllowed: true,
				Purpose: rememberedbrowser.SkipPurposeOptionalTOTPSignIn, Ceremony: rememberedbrowser.CeremonyActive,
				Session: aliveSess, PresentedSecret: secret, Now: now.Add(time.Minute),
			})
			reuseOut = r
			return rErr
		}))
		assert.False(t, reuseOut.Confirmed)
	})

	t.Run("policy shorten past now commits first while use waits -> use sees capped expiry under lock and declines", func(t *testing.T) {
		ctx := context.Background()
		owner := createEligibleOTPUserOn(t, db)
		settings := createRememberedBrowserSettingsOn(t, db, true, 30)
		client := createRememberedBrowserClientOn(t, db, true)
		oldPolicy := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30}
		newPolicy := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 1}
		createdAt := time.Date(2026, 8, 10, 12, 0, 0, 0, time.UTC)
		now := createdAt.Add(36 * time.Hour) // active under 30d, expired under 1d cap!

		_, secret := seedRememberedBrowserOn(t, db, owner, createdAt, createdAt.Add(30*24*time.Hour), sql.NullTime{}, "Chrome", "Linux")
		ref, err := rememberedbrowser.SelectSkipCandidate(ctx, db, rememberedbrowser.SkipSelectionRequest{
			UserID: owner.ID, PresentedSecret: secret, Policy: oldPolicy, ClientAllowed: true,
			Proof: validSkipProofFor(owner, now), Now: now,
		})
		require.NoError(t, err)
		require.True(t, ref.IsSelected())

		polTx, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), polTx) })

		require.NoError(t, db.AcquireSettingsRow(ctx, polTx, settings.ID))
		tr, err := rememberedbrowser.ApplyPolicyTransitionTx(ctx, db, polTx, oldPolicy, newPolicy)
		require.NoError(t, err)
		require.True(t, tr.Changed)

		type skipOut struct {
			res rememberedbrowser.NewSkipResult
			err error
		}
		// Waiter takes user lock, then blocks on GetSettingsByIDForShare behind polTx's AcquireSettingsRow.
		useWaiter := goBlocked(t, "skip confirmation waiting behind policy shortening", polTx, func(reached func()) skipOut {
			tx, txErr := other.BeginTransaction(ctx)
			if txErr != nil {
				reached()
				return skipOut{err: txErr}
			}
			defer func() { _ = other.RollbackTransaction(context.Background(), tx) }()
			reached()

			locks, lockErr := rememberedbrowser.AcquireLocksTx(ctx, other, tx, rememberedbrowser.LockRequest{
				UserIDs: []int64{owner.ID}, SettingsID: settings.ID, ClientID: client.ID,
			})
			if lockErr != nil {
				return skipOut{err: lockErr}
			}
			le, eErr := rememberedbrowser.AcquireEntryLockTx(ctx, other, tx, locks, owner.ID, secret)
			if eErr != nil {
				return skipOut{err: eErr}
			}
			// Even evaluated with oldPolicy, the stored expires_at read via FOR UPDATE is now capped past now!
			res, cErr := rememberedbrowser.ConfirmNewSkipTx(tx, locks, le, rememberedbrowser.NewSkipRequest{
				UserID: owner.ID, Policy: oldPolicy, ClientAllowed: true,
				Proof: validSkipProofFor(owner, now), Reference: ref, PresentedSecret: secret, Now: now,
			})
			if cErr != nil {
				return skipOut{err: cErr}
			}
			if commitErr := other.CommitTransaction(ctx, tx); commitErr != nil {
				return skipOut{err: commitErr}
			}
			return skipOut{res: res}
		})
		useWaiter.requireBlocked(t)
		useWaiter.requireStillWaiting(t)

		require.NoError(t, db.CommitTransaction(ctx, polTx))
		out := useWaiter.await(t)
		require.NoError(t, out.err)
		assert.False(t, out.res.Confirmed, "waiting skip must see committed shortened expires_at and decline")
	})

	t.Run("use commits first while policy disable waits -> use confirms and policy disable deletes row afterwards", func(t *testing.T) {
		ctx := context.Background()
		owner := createEligibleOTPUserOn(t, db)
		settings := createRememberedBrowserSettingsOn(t, db, true, 30)
		client := createRememberedBrowserClientOn(t, db, true)
		oldPolicy := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30}
		offPolicy := rememberedbrowser.Policy{Enabled: false, LifetimeDays: 30}
		now := time.Date(2026, 8, 12, 12, 0, 0, 0, time.UTC)

		entry, secret := seedRememberedBrowserOn(t, db, owner, now.Add(-time.Hour), now.Add(20*24*time.Hour), sql.NullTime{}, "Chrome", "Linux")
		ref, err := rememberedbrowser.SelectSkipCandidate(ctx, db, rememberedbrowser.SkipSelectionRequest{
			UserID: owner.ID, PresentedSecret: secret, Policy: oldPolicy, ClientAllowed: true,
			Proof: validSkipProofFor(owner, now), Now: now,
		})
		require.NoError(t, err)
		require.True(t, ref.IsSelected())

		useTx, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), useTx) })

		locks, err := rememberedbrowser.AcquireLocksTx(ctx, db, useTx, rememberedbrowser.LockRequest{
			UserIDs: []int64{owner.ID}, SettingsID: settings.ID, ClientID: client.ID,
		})
		require.NoError(t, err)
		le, err := rememberedbrowser.AcquireEntryLockTx(ctx, db, useTx, locks, owner.ID, secret)
		require.NoError(t, err)
		res, err := rememberedbrowser.ConfirmNewSkipTx(useTx, locks, le, rememberedbrowser.NewSkipRequest{
			UserID: owner.ID, Policy: oldPolicy, ClientAllowed: true,
			Proof: validSkipProofFor(owner, now), Reference: ref, PresentedSecret: secret, Now: now,
		})
		require.NoError(t, err)
		require.True(t, res.Confirmed)

		polWaiter := goBlocked(t, "policy disable waiting behind shared settings read of use", useTx, func(reached func()) error {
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
			if _, trErr := rememberedbrowser.ApplyPolicyTransitionTx(ctx, other, tx, oldPolicy, offPolicy); trErr != nil {
				return trErr
			}
			return other.CommitTransaction(ctx, tx)
		})
		polWaiter.requireBlocked(t)
		polWaiter.requireStillWaiting(t)

		require.NoError(t, db.CommitTransaction(ctx, useTx))
		require.NoError(t, polWaiter.await(t))

		gone, err := db.GetRememberedBrowserByID(ctx, nil, entry.ID)
		require.NoError(t, err)
		assert.Nil(t, gone)
	})

	t.Run("user OTP generation change commits first while skip confirmation waits -> confirmation declines", func(t *testing.T) {
		ctx := context.Background()
		owner := createEligibleOTPUserOn(t, db)
		settings := createRememberedBrowserSettingsOn(t, db, true, 30)
		client := createRememberedBrowserClientOn(t, db, true)
		policy := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30}
		now := time.Date(2026, 8, 12, 13, 0, 0, 0, time.UTC)

		_, secret := seedRememberedBrowserOn(t, db, owner, now.Add(-time.Hour), now.Add(20*24*time.Hour), sql.NullTime{}, "Chrome", "Linux")
		ref, err := rememberedbrowser.SelectSkipCandidate(ctx, db, rememberedbrowser.SkipSelectionRequest{
			UserID: owner.ID, PresentedSecret: secret, Policy: policy, ClientAllowed: true,
			Proof: validSkipProofFor(owner, now), Now: now,
		})
		require.NoError(t, err)
		require.True(t, ref.IsSelected())

		otpTx, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), otpTx) })

		_, err = db.IncrementUserLevel2Generation(ctx, otpTx, owner.ID)
		require.NoError(t, err)

		type skipOut struct {
			res rememberedbrowser.NewSkipResult
			err error
		}
		useWaiter := goBlocked(t, "skip confirmation waiting behind OTP change", otpTx, func(reached func()) skipOut {
			tx, txErr := other.BeginTransaction(ctx)
			if txErr != nil {
				reached()
				return skipOut{err: txErr}
			}
			defer func() { _ = other.RollbackTransaction(context.Background(), tx) }()
			reached()

			locks, lockErr := rememberedbrowser.AcquireLocksTx(ctx, other, tx, rememberedbrowser.LockRequest{
				UserIDs: []int64{owner.ID}, SettingsID: settings.ID, ClientID: client.ID,
			})
			if lockErr != nil {
				return skipOut{err: lockErr}
			}
			le, eErr := rememberedbrowser.AcquireEntryLockTx(ctx, other, tx, locks, owner.ID, secret)
			if eErr != nil {
				return skipOut{err: eErr}
			}
			res, cErr := rememberedbrowser.ConfirmNewSkipTx(tx, locks, le, rememberedbrowser.NewSkipRequest{
				UserID: owner.ID, Policy: policy, ClientAllowed: true,
				Proof: validSkipProofFor(owner, now), Reference: ref, PresentedSecret: secret, Now: now,
			})
			if cErr != nil {
				return skipOut{err: cErr}
			}
			if commitErr := other.CommitTransaction(ctx, tx); commitErr != nil {
				return skipOut{err: commitErr}
			}
			return skipOut{res: res}
		})
		useWaiter.requireBlocked(t)
		useWaiter.requireStillWaiting(t)

		require.NoError(t, db.CommitTransaction(ctx, otpTx))
		out := useWaiter.await(t)
		require.NoError(t, out.err)
		assert.False(t, out.res.Confirmed, "waiting skip must see committed OTP config generation change and decline")
	})

	t.Run("later forget versus bookkeeping in both commit orders", func(t *testing.T) {
		ctx := context.Background()
		policy := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30}
		now := time.Date(2026, 8, 12, 14, 0, 0, 0, time.UTC)

		makeConfirmedSkip := func(owner *record.User, settings *record.Settings, client *record.Client, secret rememberedbrowser.Secret, at time.Time) rememberedbrowser.NewSkipResult {
			ref, err := rememberedbrowser.SelectSkipCandidate(ctx, db, rememberedbrowser.SkipSelectionRequest{
				UserID: owner.ID, PresentedSecret: secret, Policy: policy, ClientAllowed: true,
				Proof: validSkipProofFor(owner, at), Now: at,
			})
			require.NoError(t, err)
			require.True(t, ref.IsSelected())
			var res rememberedbrowser.NewSkipResult
			require.NoError(t, db.RunInTransaction(ctx, func(tx *sql.Tx) error {
				l, lErr := rememberedbrowser.AcquireLocksTx(ctx, db, tx, rememberedbrowser.LockRequest{
					UserIDs: []int64{owner.ID}, SettingsID: settings.ID, ClientID: client.ID,
				})
				if lErr != nil {
					return lErr
				}
				le, eErr := rememberedbrowser.AcquireEntryLockTx(ctx, db, tx, l, owner.ID, secret)
				if eErr != nil {
					return eErr
				}
				r, cErr := rememberedbrowser.ConfirmNewSkipTx(tx, l, le, rememberedbrowser.NewSkipRequest{
					UserID: owner.ID, Policy: policy, ClientAllowed: true,
					Proof: validSkipProofFor(owner, at), Reference: ref, PresentedSecret: secret, Now: at,
				})
				res = r
				return cErr
			}))
			require.True(t, res.Confirmed)
			return res
		}

		t.Run("forget deletes first while bookkeeping waits -> bookkeeping reports no update and never resurrects row", func(t *testing.T) {
			owner := createEligibleOTPUserOn(t, db)
			settings := createRememberedBrowserSettingsOn(t, db, true, 30)
			client := createRememberedBrowserClientOn(t, db, true)
			entry, secret := seedRememberedBrowserOn(t, db, owner, now.Add(-time.Hour), now.Add(20*24*time.Hour), sql.NullTime{}, "Chrome", "Linux")
			skipRes := makeConfirmedSkip(owner, settings, client, secret, now)

			forgetTx, err := db.BeginTransaction(ctx)
			require.NoError(t, err)
			t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), forgetTx) })

			fRes, err := forgetRememberedBrowserTxOn(ctx, db, forgetTx, rememberedbrowser.ForgetRequest{UserID: owner.ID, ManagementID: entry.ManagementID})
			require.NoError(t, err)
			require.True(t, fRes.Changed)

			type bookOut struct {
				res rememberedbrowser.LastUseResult
				err error
			}
			bookWaiter := goBlocked(t, "bookkeeping waiting behind forget delete", forgetTx, func(reached func()) bookOut {
				reached()
				r, bErr := rememberedbrowser.PublishSkipLastUse(ctx, other, skipRes, true, nil)
				return bookOut{res: r, err: bErr}
			})
			bookWaiter.requireBlocked(t)
			bookWaiter.requireStillWaiting(t)

			require.NoError(t, db.CommitTransaction(ctx, forgetTx))
			bOut := bookWaiter.await(t)
			require.NoError(t, bOut.err)
			assert.False(t, bOut.res.Updated)

			gone, err := db.GetRememberedBrowserByID(ctx, nil, entry.ID)
			require.NoError(t, err)
			assert.Nil(t, gone)
		})

		t.Run("bookkeeping updates first while forget waits -> bookkeeping commits and forget deletes row cleanly", func(t *testing.T) {
			owner := createEligibleOTPUserOn(t, db)
			settings := createRememberedBrowserSettingsOn(t, db, true, 30)
			client := createRememberedBrowserClientOn(t, db, true)
			entry, secret := seedRememberedBrowserOn(t, db, owner, now.Add(-time.Hour), now.Add(20*24*time.Hour), sql.NullTime{}, "Chrome", "Linux")
			skipRes := makeConfirmedSkip(owner, settings, client, secret, now)

			bookTx, err := db.BeginTransaction(ctx)
			require.NoError(t, err)
			t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), bookTx) })

			bRes, err := rememberedbrowser.RecordLastUsedTx(ctx, db, bookTx, skipRes.LastUse)
			require.NoError(t, err)
			require.True(t, bRes.Updated)

			type forgetOut struct {
				res rememberedbrowser.ForgetResult
				err error
			}
			forgetWaiter := goBlocked(t, "forget delete waiting behind bookkeeping update", bookTx, func(reached func()) forgetOut {
				tx, txErr := other.BeginTransaction(ctx)
				if txErr != nil {
					reached()
					return forgetOut{err: txErr}
				}
				defer func() { _ = other.RollbackTransaction(context.Background(), tx) }()
				reached()
				fRes, fErr := forgetRememberedBrowserTxOn(ctx, other, tx, rememberedbrowser.ForgetRequest{UserID: owner.ID, ManagementID: entry.ManagementID})
				if fErr != nil {
					return forgetOut{err: fErr}
				}
				if commitErr := other.CommitTransaction(ctx, tx); commitErr != nil {
					return forgetOut{err: commitErr}
				}
				return forgetOut{res: fRes}
			})
			forgetWaiter.requireBlocked(t)
			forgetWaiter.requireStillWaiting(t)

			require.NoError(t, db.CommitTransaction(ctx, bookTx))
			fOut := forgetWaiter.await(t)
			require.NoError(t, fOut.err)
			assert.True(t, fOut.res.Changed)

			gone, err := db.GetRememberedBrowserByID(ctx, nil, entry.ID)
			require.NoError(t, err)
			assert.Nil(t, gone)
		})
	})

	t.Run("confirmation after replaced or reused session lock wait with controlled clock crossing expiry", func(t *testing.T) {
		ctx := context.Background()
		policy := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30}

		t.Run("replaced session lock wait crosses expiry -> new skip declines", func(t *testing.T) {
			owner := createEligibleOTPUserOn(t, db)
			settings := createRememberedBrowserSettingsOn(t, db, true, 30)
			client := createRememberedBrowserClientOn(t, db, true)

			createdAt := time.Date(2026, 8, 1, 10, 0, 0, 0, time.UTC)
			expiresAt := createdAt.Add(24 * time.Hour)
			beforeExpiry := expiresAt.Add(-time.Second)

			_, secret := seedRememberedBrowserOn(t, db, owner, createdAt, expiresAt, sql.NullTime{}, "Chrome", "Linux")
			replacing := seedLiveUserSessionOn(t, db, owner, beforeExpiry, sql.NullString{})
			ref, err := rememberedbrowser.SelectSkipCandidate(ctx, db, rememberedbrowser.SkipSelectionRequest{
				UserID: owner.ID, PresentedSecret: secret, Policy: policy, ClientAllowed: true,
				Proof: validSkipProofFor(owner, beforeExpiry), Now: beforeExpiry,
			})
			require.NoError(t, err)
			require.True(t, ref.IsSelected())

			// Controlled clock: initially before expiry, advances to exact expiry while waiter blocks on session lock.
			var clockUnixNano atomic.Int64
			clockUnixNano.Store(beforeExpiry.UnixNano())
			sampleClock := func() time.Time { return time.Unix(0, clockUnixNano.Load()).UTC() }

			holderTx, err := db.BeginTransaction(ctx)
			require.NoError(t, err)
			t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), holderTx) })
			held, err := db.AcquireUserSessionRow(ctx, holderTx, replacing.SessionIdentifier)
			require.NoError(t, err)
			require.True(t, held)

			type skipOut struct {
				res rememberedbrowser.NewSkipResult
				err error
			}
			waiter := goBlocked(t, "new skip waiting on replaced session lock", holderTx, func(reached func()) skipOut {
				tx, txErr := other.BeginTransaction(ctx)
				if txErr != nil {
					reached()
					return skipOut{err: txErr}
				}
				defer func() { _ = other.RollbackTransaction(context.Background(), tx) }()

				locks, lockErr := rememberedbrowser.AcquireLocksTx(ctx, other, tx, rememberedbrowser.LockRequest{
					UserIDs: []int64{owner.ID}, SettingsID: settings.ID, ClientID: client.ID,
				})
				if lockErr != nil {
					reached()
					return skipOut{err: lockErr}
				}
				le, eErr := rememberedbrowser.AcquireEntryLockTx(ctx, other, tx, locks, owner.ID, secret)
				if eErr != nil {
					reached()
					return skipOut{err: eErr}
				}
				reached()
				if _, acqErr := other.AcquireUserSessionRow(ctx, tx, replacing.SessionIdentifier); acqErr != nil {
					return skipOut{err: acqErr}
				}
				// Sample clock AFTER all waits (including session lock wait).
				nowAfterWait := sampleClock()
				res, cErr := rememberedbrowser.ConfirmNewSkipTx(tx, locks, le, rememberedbrowser.NewSkipRequest{
					UserID: owner.ID, Policy: policy, ClientAllowed: true,
					Proof: validSkipProofFor(owner, beforeExpiry), Reference: ref, PresentedSecret: secret, Now: nowAfterWait,
				})
				if cErr != nil {
					return skipOut{err: cErr}
				}
				if commitErr := other.CommitTransaction(ctx, tx); commitErr != nil {
					return skipOut{err: commitErr}
				}
				return skipOut{res: res}
			})
			waiter.requireBlocked(t)
			waiter.requireStillWaiting(t)

			// Clock crosses expiry before holder releases the replaced session lock.
			clockUnixNano.Store(expiresAt.UnixNano())
			require.NoError(t, db.CommitTransaction(ctx, holderTx))

			out := waiter.await(t)
			require.NoError(t, out.err)
			assert.False(t, out.res.Confirmed, "skip sampled after replaced-session wait crossing expiry must decline")
		})

		t.Run("reused session lock wait crosses expiry -> reuse declines", func(t *testing.T) {
			owner := createEligibleOTPUserOn(t, db)
			settings := createRememberedBrowserSettingsOn(t, db, true, 30)
			client := createRememberedBrowserClientOn(t, db, true)

			createdAt := time.Date(2026, 8, 2, 10, 0, 0, 0, time.UTC)
			expiresAt := createdAt.Add(24 * time.Hour)
			beforeExpiry := expiresAt.Add(-time.Second)

			entry, secret := seedRememberedBrowserOn(t, db, owner, createdAt, expiresAt, sql.NullTime{}, "Chrome", "Linux")
			reused := seedLiveUserSessionOn(t, db, owner, beforeExpiry, sql.NullString{String: entry.ManagementID, Valid: true})

			var clockUnixNano atomic.Int64
			clockUnixNano.Store(beforeExpiry.UnixNano())
			sampleClock := func() time.Time { return time.Unix(0, clockUnixNano.Load()).UTC() }

			holderTx, err := db.BeginTransaction(ctx)
			require.NoError(t, err)
			t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), holderTx) })
			held, err := db.AcquireUserSessionRow(ctx, holderTx, reused.SessionIdentifier)
			require.NoError(t, err)
			require.True(t, held)

			type reuseOut struct {
				res rememberedbrowser.SkipReuseResult
				err error
			}
			waiter := goBlocked(t, "skip reuse waiting on reused session lock", holderTx, func(reached func()) reuseOut {
				tx, txErr := other.BeginTransaction(ctx)
				if txErr != nil {
					reached()
					return reuseOut{err: txErr}
				}
				defer func() { _ = other.RollbackTransaction(context.Background(), tx) }()

				locks, lockErr := rememberedbrowser.AcquireLocksTx(ctx, other, tx, rememberedbrowser.LockRequest{
					UserIDs: []int64{owner.ID}, SettingsID: settings.ID, ClientID: client.ID,
				})
				if lockErr != nil {
					reached()
					return reuseOut{err: lockErr}
				}
				le, eErr := rememberedbrowser.AcquireEntryLockTx(ctx, other, tx, locks, owner.ID, secret)
				if eErr != nil {
					reached()
					return reuseOut{err: eErr}
				}
				reached()
				sHeld, acqErr := other.AcquireUserSessionRow(ctx, tx, reused.SessionIdentifier)
				if acqErr != nil {
					return reuseOut{err: acqErr}
				}
				var loaded *record.UserSession
				if sHeld {
					loaded, acqErr = other.GetUserSessionBySessionIdentifier(ctx, tx, reused.SessionIdentifier)
					if acqErr != nil {
						return reuseOut{err: acqErr}
					}
				}
				nowAfterWait := sampleClock()
				res, rErr := rememberedbrowser.ConfirmSkipReuseTx(tx, locks, le, rememberedbrowser.SkipReuseRequest{
					UserID: owner.ID, Policy: policy, ClientAllowed: true, ReuseAllowed: true,
					Purpose: rememberedbrowser.SkipPurposeOptionalTOTPSignIn, Ceremony: rememberedbrowser.CeremonyActive,
					Session: loaded, PresentedSecret: secret, Now: nowAfterWait,
				})
				if rErr != nil {
					return reuseOut{err: rErr}
				}
				if commitErr := other.CommitTransaction(ctx, tx); commitErr != nil {
					return reuseOut{err: commitErr}
				}
				return reuseOut{res: res}
			})
			waiter.requireBlocked(t)
			waiter.requireStillWaiting(t)

			clockUnixNano.Store(expiresAt.UnixNano())
			require.NoError(t, db.CommitTransaction(ctx, holderTx))

			out := waiter.await(t)
			require.NoError(t, out.err)
			assert.False(t, out.res.Confirmed, "reuse sampled after reused-session wait crossing expiry must decline")
		})
	})
}
