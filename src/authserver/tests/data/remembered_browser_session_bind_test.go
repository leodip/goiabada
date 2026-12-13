package datatests

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/otpcredential"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/usersession"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func timePtr(t time.Time) *time.Time { return &t }

func enabledSignInPolicyForDataTest() rememberbrowser.SignInPolicy {
	return rememberbrowser.NewSignInPolicy(rememberbrowser.EnabledGate(), rememberbrowser.DefaultTrustedInputs(true))
}

func createEligibleAuthCodeRememberedBrowserClient(t *testing.T, allowed bool) *record.Client {
	t.Helper()
	client := createRememberedBrowserClient(t, allowed)
	client.Enabled = true
	client.AuthorizationCodeEnabled = true
	client.DefaultACRLevel = record.ACRLevel2Optional
	require.NoError(t, database.UpdateClient(context.Background(), nil, client))
	return client
}

func makeOptInPayload(user *record.User, client *record.Client, settings *record.Settings, frozenDays, displayedDays, acceptedDays int,
	hint rememberedbrowser.PredecessorHint, now time.Time) *usersession.RememberedBrowserOptIn {

	authGen := user.AuthStateGeneration
	otpGen := user.OTPConfigGeneration
	return &usersession.RememberedBrowserOptIn{
		SettingsID: settings.ID,
		Policy:     enabledSignInPolicyForDataTest(),
		Request: ceremony.Request{
			CeremonyID:             "cer-data-bind",
			ClientID:               client.ClientIdentifier,
			ResponseType:           "code",
			TargetACRLevel:         record.ACRLevel2Optional.String(),
			RememberBrowserMaxDays: frozenDays,
		},
		OptIn: &ceremony.RememberBrowserOptIn{
			OfferID:             "offer-data-bind",
			DisplayedDays:       displayedDays,
			AcceptedDays:        acceptedDays,
			ProofKind:           ceremony.RememberBrowserProofKindPasswordAndExistingTOTP,
			PasswordVerifiedAt:  now.Add(-2 * time.Minute),
			OTPVerifiedAt:       now.Add(-30 * time.Second),
			AuthStateGeneration: &authGen,
			OTPConfigGeneration: &otpGen,
		},
		Predecessor: hint,
		BrowserName: "Firefox 135",
		BrowserOS:   "Linux",
	}
}

func TestRememberedBrowser_SessionBind_StartNewUserSessionWithOptIn(t *testing.T) {
	ctx := context.Background()
	mgr := usersession.NewManager(database)

	t.Run("single commit creates session, rotates cross-account predecessor, and evicts oldest entry beyond 10", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Microsecond)
		prevOwner := createEligibleOTPUserOn(t, database)
		owner := createEligibleOTPUserOn(t, database)
		settings := createRememberedBrowserSettings(t, true, 30)
		client := createEligibleAuthCodeRememberedBrowserClient(t, true)

		// Predecessor owned by a different user on this browser.
		predSecret := rememberedbrowser.MintSecret()
		predMgmtID := "aaaa0000111122223333444455556666"
		err := database.CreateRememberedBrowser(ctx, nil, &record.RememberedBrowser{
			UserID:              prevOwner.ID,
			ManagementID:        predMgmtID,
			BrowserName:         "Chrome",
			BrowserOS:           "Linux",
			CreatedAt:           now.Add(-2 * time.Hour),
			ExpiresAt:           now.Add(20 * 24 * time.Hour),
			AuthStateGeneration: prevOwner.AuthStateGeneration,
			OTPConfigGeneration: prevOwner.OTPConfigGeneration,
		}, predSecret.Digest())
		require.NoError(t, err)

		// Fill owner to the 10-entry cap so the oldest row is evicted in the same transaction.
		oldestMgmtID := fmt.Sprintf("100000000000000000000000000000%02d", 0)
		for i := range 10 {
			sec := rememberedbrowser.MintSecret()
			createdAt := now.Add(time.Duration(i-15) * time.Hour)
			err = database.CreateRememberedBrowser(ctx, nil, &record.RememberedBrowser{
				UserID:              owner.ID,
				ManagementID:        fmt.Sprintf("100000000000000000000000000000%02d", i),
				BrowserName:         "Safari",
				BrowserOS:           "macOS",
				CreatedAt:           createdAt,
				ExpiresAt:           createdAt.Add(30 * 24 * time.Hour),
				AuthStateGeneration: owner.AuthStateGeneration,
				OTPConfigGeneration: owner.OTPConfigGeneration,
			}, sec.Digest())
			require.NoError(t, err)
		}

		hint, err := rememberedbrowser.DiscoverPredecessorHint(ctx, database, predSecret, rememberedbrowser.Policy{
			Enabled:      true,
			LifetimeDays: 30,
		}, now)
		require.NoError(t, err)
		require.True(t, hint.IsRecognized())

		otpGen := owner.OTPConfigGeneration
		auth := usersession.Authentication{
			UserID:           owner.ID,
			AuthMethods:      oidc.AuthMethodPassword.String() + " " + oidc.AuthMethodOTP.String(),
			ACRLevel:         record.ACRLevel2Optional,
			AuthTime:         timePtr(now.Add(-2 * time.Minute)),
			PasswordAuthTime: timePtr(now.Add(-2 * time.Minute)),
			OTPClaim: otpcredential.OTPClaim{
				Claimed:    true,
				Generation: &otpGen,
			},
		}

		sess, _, optRes, err := mgr.StartNewUserSessionWithOptIn(
			ctx, client.ID, auth, owner.AuthStateGeneration, &otpGen,
			usersession.Device{Identifier: "dev-1", Name: "Firefox", Type: "Desktop", OS: "Linux"},
			"198.51.100.10", nil, settings,
			makeOptInPayload(owner, client, settings, 30, 30, 30, hint, now),
		)
		require.NoError(t, err)
		defer optRes.Discard()
		require.NotNil(t, sess)
		require.True(t, optRes.Created)
		require.NotNil(t, optRes.Entry)

		// Verify committed session.
		storedSess, err := database.GetUserSessionBySessionIdentifier(ctx, nil, sess.SessionIdentifier)
		require.NoError(t, err)
		require.NotNil(t, storedSess)
		assert.Equal(t, owner.ID, storedSess.UserID)
		assert.Equal(t, otpGen, storedSess.OTPConfigGeneration)
		assert.Equal(t, oidc.AuthMethodPassword.String()+" "+oidc.AuthMethodOTP.String(), storedSess.AuthMethods)
		assert.False(t, storedSess.RememberedBrowserManagementID.Valid)

		// Verify predecessor removed from previous owner.
		prevRows, err := database.GetRememberedBrowsersByUserID(ctx, nil, prevOwner.ID)
		require.NoError(t, err)
		assert.Empty(t, prevRows)

		// Verify owner still has 10 rows: oldest evicted, new entry present.
		ownerRows, err := database.GetRememberedBrowsersByUserID(ctx, nil, owner.ID)
		require.NoError(t, err)
		assert.Len(t, ownerRows, 10)
		var sawOldest, sawNew bool
		for _, r := range ownerRows {
			if r.ManagementID == oldestMgmtID {
				sawOldest = true
			}
			if r.ManagementID == optRes.Entry.ManagementID {
				sawNew = true
			}
		}
		assert.False(t, sawOldest, "oldest entry must be evicted")
		assert.True(t, sawNew, "new entry must be persisted")

		// Verify audit removals cover both cross-account replacement and oldest eviction.
		var sawReplaced, sawEvicted bool
		for _, rm := range optRes.AuditRemovals {
			if rm.UserID == prevOwner.ID && rm.ManagementID == predMgmtID && rm.Reason == rememberedbrowser.ChangeReasonReplaced {
				sawReplaced = true
			}
			if rm.UserID == owner.ID && rm.ManagementID == oldestMgmtID && rm.Reason == rememberedbrowser.ChangeReasonEvicted {
				sawEvicted = true
			}
		}
		assert.True(t, sawReplaced)
		assert.True(t, sawEvicted)
	})

	t.Run("policy disabled or losing predecessor declines opt-in while still committing genuine OTP session", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Microsecond)

		t.Run("policy disabled before bind", func(t *testing.T) {
			owner := createEligibleOTPUserOn(t, database)
			settings := createRememberedBrowserSettings(t, false, 30)
			client := createEligibleAuthCodeRememberedBrowserClient(t, true)
			otpGen := owner.OTPConfigGeneration

			sess, _, optRes, err := mgr.StartNewUserSessionWithOptIn(
				ctx, client.ID,
				usersession.Authentication{
					UserID:           owner.ID,
					AuthMethods:      oidc.AuthMethodPassword.String() + " " + oidc.AuthMethodOTP.String(),
					ACRLevel:         record.ACRLevel2Optional,
					AuthTime:         timePtr(now.Add(-2 * time.Minute)),
					PasswordAuthTime: timePtr(now.Add(-2 * time.Minute)),
					OTPClaim:         otpcredential.OTPClaim{Claimed: true, Generation: &otpGen},
				},
				owner.AuthStateGeneration, &otpGen,
				usersession.Device{Identifier: "dev-1"}, "198.51.100.11", nil, settings,
				makeOptInPayload(owner, client, settings, 30, 30, 30, rememberedbrowser.PredecessorHint{}, now),
			)
			require.NoError(t, err)
			defer optRes.Discard()
			require.NotNil(t, sess)
			assert.False(t, optRes.Created)
			assert.True(t, optRes.Issued.IsZero())

			rows, err := database.GetRememberedBrowsersByUserID(ctx, nil, owner.ID)
			require.NoError(t, err)
			assert.Empty(t, rows)
		})

		t.Run("recognized predecessor revoked before bind declines cleanly", func(t *testing.T) {
			owner := createEligibleOTPUserOn(t, database)
			settings := createRememberedBrowserSettings(t, true, 30)
			client := createEligibleAuthCodeRememberedBrowserClient(t, true)

			predSecret := rememberedbrowser.MintSecret()
			predMgmtID := "bbbb0000111122223333444455556666"
			err := database.CreateRememberedBrowser(ctx, nil, &record.RememberedBrowser{
				UserID:              owner.ID,
				ManagementID:        predMgmtID,
				BrowserName:         "Chrome",
				BrowserOS:           "Linux",
				CreatedAt:           now.Add(-time.Hour),
				ExpiresAt:           now.Add(10 * 24 * time.Hour),
				AuthStateGeneration: owner.AuthStateGeneration,
				OTPConfigGeneration: owner.OTPConfigGeneration,
			}, predSecret.Digest())
			require.NoError(t, err)

			hint, err := rememberedbrowser.DiscoverPredecessorHint(ctx, database, predSecret, rememberedbrowser.Policy{
				Enabled:      true,
				LifetimeDays: 30,
			}, now)
			require.NoError(t, err)
			require.True(t, hint.IsRecognized())

			// Revoke predecessor before the binding transaction runs.
			deleted, err := database.DeleteRememberedBrowserByUserIDAndManagementID(ctx, nil, owner.ID, predMgmtID)
			require.NoError(t, err)
			require.True(t, deleted)

			otpGen := owner.OTPConfigGeneration
			sess, _, optRes, err := mgr.StartNewUserSessionWithOptIn(
				ctx, client.ID,
				usersession.Authentication{
					UserID:           owner.ID,
					AuthMethods:      oidc.AuthMethodPassword.String() + " " + oidc.AuthMethodOTP.String(),
					ACRLevel:         record.ACRLevel2Optional,
					AuthTime:         timePtr(now.Add(-2 * time.Minute)),
					PasswordAuthTime: timePtr(now.Add(-2 * time.Minute)),
					OTPClaim:         otpcredential.OTPClaim{Claimed: true, Generation: &otpGen},
				},
				owner.AuthStateGeneration, &otpGen,
				usersession.Device{Identifier: "dev-1"}, "198.51.100.12", nil, settings,
				makeOptInPayload(owner, client, settings, 30, 30, 30, hint, now),
			)
			require.NoError(t, err)
			defer optRes.Discard()
			require.NotNil(t, sess)
			assert.False(t, optRes.Created)
			assert.True(t, optRes.Issued.IsZero())

			rows, err := database.GetRememberedBrowsersByUserID(ctx, nil, owner.ID)
			require.NoError(t, err)
			assert.Empty(t, rows)
		})
	})
}

func TestRememberedBrowser_SessionBind_BindUserSessionWithOptIn(t *testing.T) {
	ctx := context.Background()
	mgr := usersession.NewManager(database)

	t.Run("reused session promotes OTPConfigGeneration and creates remembered-browser entry in one commit", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Microsecond)
		owner := createEligibleOTPUserOn(t, database)
		settings := createRememberedBrowserSettings(t, true, 14)
		client := createEligibleAuthCodeRememberedBrowserClient(t, true)

		// Start a level-1 session with an older OTPConfigGeneration.
		initialSess, _, err := mgr.StartNewUserSession(
			ctx, client.ID,
			usersession.Authentication{
				UserID:           owner.ID,
				AuthMethods:      oidc.AuthMethodPassword.String(),
				ACRLevel:         record.ACRLevel1,
				AuthTime:         timePtr(now.Add(-10 * time.Minute)),
				PasswordAuthTime: timePtr(now.Add(-10 * time.Minute)),
			},
			owner.AuthStateGeneration, nil,
			usersession.Device{Identifier: "dev-1"}, "198.51.100.20", nil, settings,
		)
		require.NoError(t, err)
		require.Equal(t, int64(0), initialSess.OTPConfigGeneration)

		otpGen := owner.OTPConfigGeneration
		updatedSess, optRes, err := mgr.BindUserSessionWithOptIn(
			ctx, initialSess.SessionIdentifier, client.ID,
			usersession.Authentication{
				UserID:           owner.ID,
				AuthMethods:      oidc.AuthMethodPassword.String() + " " + oidc.AuthMethodOTP.String(),
				ACRLevel:         record.ACRLevel2Optional,
				AuthTime:         timePtr(now.Add(-2 * time.Minute)),
				PasswordAuthTime: timePtr(now.Add(-2 * time.Minute)),
				OTPClaim:         otpcredential.OTPClaim{Claimed: true, Generation: &otpGen},
			},
			true, &otpGen, "198.51.100.21",
			makeOptInPayload(owner, client, settings, 30, 30, 30, rememberedbrowser.PredecessorHint{}, now),
		)
		require.NoError(t, err)
		defer optRes.Discard()
		require.NotNil(t, updatedSess)
		require.True(t, optRes.Created)

		// Verify promoted OTPConfigGeneration and bounded 14-day lifetime from locked settings.
		storedSess, err := database.GetUserSessionBySessionIdentifier(ctx, nil, initialSess.SessionIdentifier)
		require.NoError(t, err)
		require.NotNil(t, storedSess)
		assert.Equal(t, otpGen, storedSess.OTPConfigGeneration)
		assert.Equal(t, record.ACRLevel2Optional, storedSess.ACRLevel)

		rows, err := database.GetRememberedBrowsersByUserID(ctx, nil, owner.ID)
		require.NoError(t, err)
		require.Len(t, rows, 1)
		assert.Equal(t, optRes.Entry.ManagementID, rows[0].ManagementID)
		assert.Equal(t, 14*24*time.Hour, rows[0].ExpiresAt.Sub(rows[0].CreatedAt))
	})

	t.Run("stale authentication refusal rolls back and writes neither session update nor remembered-browser row", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Microsecond)
		owner := createEligibleOTPUserOn(t, database)
		settings := createRememberedBrowserSettings(t, true, 30)
		client := createEligibleAuthCodeRememberedBrowserClient(t, true)

		// Existing session has a NEWER AuthTime than the completing ceremony's AuthTime.
		initialSess, _, err := mgr.StartNewUserSession(
			ctx, client.ID,
			usersession.Authentication{
				UserID:           owner.ID,
				AuthMethods:      oidc.AuthMethodPassword.String(),
				ACRLevel:         record.ACRLevel1,
				AuthTime:         timePtr(now.Add(-30 * time.Second)),
				PasswordAuthTime: timePtr(now.Add(-30 * time.Second)),
			},
			owner.AuthStateGeneration, nil,
			usersession.Device{Identifier: "dev-1"}, "198.51.100.30", nil, settings,
		)
		require.NoError(t, err)

		otpGen := owner.OTPConfigGeneration
		_, optRes, err := mgr.BindUserSessionWithOptIn(
			ctx, initialSess.SessionIdentifier, client.ID,
			usersession.Authentication{
				UserID:           owner.ID,
				AuthMethods:      oidc.AuthMethodPassword.String() + " " + oidc.AuthMethodOTP.String(),
				ACRLevel:         record.ACRLevel2Optional,
				AuthTime:         timePtr(now.Add(-5 * time.Minute)),
				PasswordAuthTime: timePtr(now.Add(-5 * time.Minute)),
				OTPClaim:         otpcredential.OTPClaim{Claimed: true, Generation: &otpGen},
			},
			true, &otpGen, "198.51.100.31",
			makeOptInPayload(owner, client, settings, 30, 30, 30, rememberedbrowser.PredecessorHint{}, now),
		)
		require.ErrorIs(t, err, usersession.ErrStaleAuthentication)
		assert.False(t, optRes.Created)
		assert.True(t, optRes.Issued.IsZero())

		// Neither the session nor remembered_browsers was mutated.
		storedSess, err := database.GetUserSessionBySessionIdentifier(ctx, nil, initialSess.SessionIdentifier)
		require.NoError(t, err)
		assert.Equal(t, record.ACRLevel1, storedSess.ACRLevel)
		assert.Equal(t, int64(0), storedSess.OTPConfigGeneration)

		rows, err := database.GetRememberedBrowsersByUserID(ctx, nil, owner.ID)
		require.NoError(t, err)
		assert.Empty(t, rows)
	})

	t.Run("missing session refusal writes zero remembered-browser rows", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Microsecond)
		owner := createEligibleOTPUserOn(t, database)
		settings := createRememberedBrowserSettings(t, true, 30)
		client := createEligibleAuthCodeRememberedBrowserClient(t, true)
		otpGen := owner.OTPConfigGeneration

		_, optRes, err := mgr.BindUserSessionWithOptIn(
			ctx, "nonexistent-session-identifier", client.ID,
			usersession.Authentication{
				UserID:           owner.ID,
				AuthMethods:      oidc.AuthMethodPassword.String() + " " + oidc.AuthMethodOTP.String(),
				ACRLevel:         record.ACRLevel2Optional,
				AuthTime:         timePtr(now.Add(-2 * time.Minute)),
				PasswordAuthTime: timePtr(now.Add(-2 * time.Minute)),
				OTPClaim:         otpcredential.OTPClaim{Claimed: true, Generation: &otpGen},
			},
			true, &otpGen, "198.51.100.32",
			makeOptInPayload(owner, client, settings, 30, 30, 30, rememberedbrowser.PredecessorHint{}, now),
		)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "user session is nil")
		assert.False(t, optRes.Created)
		assert.True(t, optRes.Issued.IsZero())

		rows, err := database.GetRememberedBrowsersByUserID(ctx, nil, owner.ID)
		require.NoError(t, err)
		assert.Empty(t, rows)

		// Also verify SQL tx cleanliness by reading settings row.
		gotSettings, err := database.GetSettingsByID(ctx, (*sql.Tx)(nil), settings.ID)
		require.NoError(t, err)
		require.NotNil(t, gotSettings)
	})
}

// TestRememberedBrowser_SessionBind_MarkedSessionReplacement verifies on all four engines that
// genuine OTP/recovery step-up and fresh password replacement over a marked session commit proof,
// generation promotion, and association clearing atomically (and roll back together on failure),
// while stale binds, ordinary SSO reuse, and BumpUserSession preserve the marked session and its
// association (#1172 decision 7).
func TestRememberedBrowser_SessionBind_MarkedSessionReplacement(t *testing.T) {
	ctx := context.Background()
	mgr := usersession.NewManager(database)

	seedMarkedSession := func(t *testing.T, owner *record.User, client *record.Client, settings *record.Settings,
		pwdAt time.Time, mgmtID string) *record.UserSession {
		t.Helper()
		initialGen := owner.OTPConfigGeneration
		sess, _, err := mgr.StartNewUserSession(
			ctx, client.ID,
			usersession.Authentication{
				UserID:           owner.ID,
				AuthMethods:      oidc.AuthMethodPassword.String() + " " + oidc.AMRRememberedBrowser,
				ACRLevel:         record.ACRLevel2Optional,
				AuthTime:         timePtr(pwdAt),
				PasswordAuthTime: timePtr(pwdAt),
				KeepSignedIn:     true,
			},
			owner.AuthStateGeneration, &initialGen,
			usersession.Device{Identifier: "dev-marked"}, "198.51.100.40", nil, settings,
		)
		require.NoError(t, err)
		err = database.RunInTransaction(ctx, func(tx *sql.Tx) error {
			ok, setErr := database.SetUserSessionRememberedBrowserManagementID(ctx, tx, sess.ID, owner.ID, mgmtID)
			if setErr != nil {
				return setErr
			}
			require.True(t, ok)
			return nil
		})
		require.NoError(t, err)
		stored, err := database.GetUserSessionBySessionIdentifier(ctx, nil, sess.SessionIdentifier)
		require.NoError(t, err)
		require.NotNil(t, stored)
		require.True(t, stored.RememberedBrowserManagementID.Valid)
		require.Equal(t, mgmtID, stored.RememberedBrowserManagementID.String)
		return stored
	}

	t.Run("OTP step-up at mandatory and equal optional ACR replaces marker, retains password instant, promotes generation and clears association", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			targetACR record.ACRLevel
			wantACR   record.ACRLevel
			mgmtID    string
		}{
			{"mandatory level 2", record.ACRLevel2Mandatory, record.ACRLevel2Mandatory, "aa00112233445566778899aabbccddee"},
			{"equal optional level 2", record.ACRLevel2Optional, record.ACRLevel2Optional, "aa00112233445566778899aabbccddff"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				now := time.Now().UTC().Truncate(time.Microsecond)
				pwdAt := now.Add(-10 * time.Minute)
				otpAt := now.Add(-1 * time.Minute)
				owner := createEligibleOTPUserOn(t, database)
				settings := createRememberedBrowserSettings(t, true, 30)
				clientA := createEligibleAuthCodeRememberedBrowserClient(t, true)
				clientB := createEligibleAuthCodeRememberedBrowserClient(t, false)

				entrySecret := rememberedbrowser.MintSecret()
				require.NoError(t, database.CreateRememberedBrowser(ctx, nil, &record.RememberedBrowser{
					UserID:              owner.ID,
					ManagementID:        tc.mgmtID,
					BrowserName:         "Firefox",
					BrowserOS:           "Linux",
					CreatedAt:           now.Add(-24 * time.Hour),
					ExpiresAt:           now.Add(29 * 24 * time.Hour),
					AuthStateGeneration: owner.AuthStateGeneration,
					OTPConfigGeneration: owner.OTPConfigGeneration,
				}, entrySecret.Digest()))

				marked := seedMarkedSession(t, owner, clientA, settings, pwdAt, tc.mgmtID)
				gen := owner.OTPConfigGeneration

				bound, err := mgr.BindUserSession(ctx, marked.SessionIdentifier, clientB.ID, usersession.Authentication{
					UserID:          owner.ID,
					AuthMethods:     oidc.AuthMethodPassword.String() + " " + oidc.AuthMethodOTP.String(),
					ACRLevel:        tc.targetACR,
					AuthTime:        &otpAt,
					AdoptedAuthTime: &pwdAt,
					OTPClaim:        otpcredential.OTPClaim{Claimed: true, Generation: &gen},
				}, false, &gen, "198.51.100.41")
				require.NoError(t, err)
				require.NotNil(t, bound)
				assert.False(t, bound.RememberedBrowserManagementID.Valid)

				stored, err := database.GetUserSessionBySessionIdentifier(ctx, nil, marked.SessionIdentifier)
				require.NoError(t, err)
				require.NotNil(t, stored)
				assert.Equal(t, tc.wantACR, stored.ACRLevel)
				assert.Equal(t, "pwd otp", stored.AuthMethods)
				assert.Truef(t, stored.AuthTime.Equal(otpAt), "auth_time=%v want %v", stored.AuthTime, otpAt)
				assert.Truef(t, stored.PasswordAuthTime.Equal(pwdAt), "password_auth_time=%v want %v", stored.PasswordAuthTime, pwdAt)
				assert.True(t, stored.KeepSignedIn, "step-up leaves KeepSignedIn untouched")
				assert.Equal(t, gen, stored.OTPConfigGeneration)
				assert.False(t, stored.RememberedBrowserManagementID.Valid, "obsolete association must be cleared")

				// Clearing session association never deletes the remembered_browsers row itself.
				rows, err := database.GetRememberedBrowsersByUserID(ctx, nil, owner.ID)
				require.NoError(t, err)
				require.Len(t, rows, 1)
				assert.Equal(t, tc.mgmtID, rows[0].ManagementID)
			})
		}
	})

	t.Run("recovery-code step-up works while authenticator is locked out and clears association", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Microsecond)
		pwdAt := now.Add(-10 * time.Minute)
		recAt := now.Add(-1 * time.Minute)
		owner := createEligibleOTPUserOn(t, database)
		owner.OTPConsecutiveFailures = record.OTPConsecutiveFailureLimit
		require.NoError(t, database.UpdateUser(ctx, nil, owner))
		settings := createRememberedBrowserSettings(t, true, 30)
		client := createEligibleAuthCodeRememberedBrowserClient(t, true)

		const mgmtID = "bb00112233445566778899aabbccddee"
		marked := seedMarkedSession(t, owner, client, settings, pwdAt, mgmtID)
		gen := owner.OTPConfigGeneration

		bound, err := mgr.BindUserSession(ctx, marked.SessionIdentifier, client.ID, usersession.Authentication{
			UserID:          owner.ID,
			AuthMethods:     oidc.AuthMethodPassword.String() + " " + oidc.AuthMethodRecoveryCode.String(),
			ACRLevel:        record.ACRLevel2Mandatory,
			AuthTime:        &recAt,
			AdoptedAuthTime: &pwdAt,
			OTPClaim:        otpcredential.OTPClaim{Claimed: true, Generation: &gen},
		}, false, &gen, "198.51.100.42")
		require.NoError(t, err)
		require.NotNil(t, bound)

		stored, err := database.GetUserSessionBySessionIdentifier(ctx, nil, marked.SessionIdentifier)
		require.NoError(t, err)
		assert.Equal(t, record.ACRLevel2Mandatory, stored.ACRLevel)
		assert.Equal(t, "pwd recovery_code", stored.AuthMethods)
		assert.True(t, stored.AuthTime.Equal(recAt))
		assert.True(t, stored.PasswordAuthTime.Equal(pwdAt))
		assert.False(t, stored.RememberedBrowserManagementID.Valid)
	})

	t.Run("fresh password replacement downward to level 1 and BindUserSessionWithOptIn both clear old association", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Microsecond)
		pwdAt := now.Add(-10 * time.Minute)
		newPwdAt := now.Add(-2 * time.Minute)
		otpAt := now.Add(-1 * time.Minute)
		owner := createEligibleOTPUserOn(t, database)
		settings := createRememberedBrowserSettings(t, true, 30)
		client := createEligibleAuthCodeRememberedBrowserClient(t, true)

		const mgmtA = "cc00112233445566778899aabbccddee"
		markedDown := seedMarkedSession(t, owner, client, settings, pwdAt, mgmtA)

		_, err := mgr.BindUserSession(ctx, markedDown.SessionIdentifier, client.ID, usersession.Authentication{
			UserID:           owner.ID,
			AuthMethods:      oidc.AuthMethodPassword.String(),
			ACRLevel:         record.ACRLevel1,
			AuthTime:         &newPwdAt,
			PasswordAuthTime: &newPwdAt,
			KeepSignedIn:     false,
		}, true, nil, "198.51.100.43")
		require.NoError(t, err)

		storedDown, err := database.GetUserSessionBySessionIdentifier(ctx, nil, markedDown.SessionIdentifier)
		require.NoError(t, err)
		assert.Equal(t, record.ACRLevel1, storedDown.ACRLevel)
		assert.Equal(t, "pwd", storedDown.AuthMethods)
		assert.True(t, storedDown.AuthTime.Equal(newPwdAt))
		assert.True(t, storedDown.PasswordAuthTime.Equal(newPwdAt))
		assert.False(t, storedDown.KeepSignedIn)
		assert.False(t, storedDown.RememberedBrowserManagementID.Valid)

		// Also verify BindUserSessionWithOptIn (replace=true over a marked session) creates a new
		// remembered_browsers row and clears the old session association atomically.
		const mgmtB = "dd00112233445566778899aabbccddee"
		markedOptIn := seedMarkedSession(t, owner, client, settings, pwdAt, mgmtB)
		gen := owner.OTPConfigGeneration
		updatedSess, optRes, err := mgr.BindUserSessionWithOptIn(ctx, markedOptIn.SessionIdentifier, client.ID, usersession.Authentication{
			UserID:           owner.ID,
			AuthMethods:      oidc.AuthMethodPassword.String() + " " + oidc.AuthMethodOTP.String(),
			ACRLevel:         record.ACRLevel2Optional,
			AuthTime:         &otpAt,
			PasswordAuthTime: &newPwdAt,
			KeepSignedIn:     false,
			OTPClaim:         otpcredential.OTPClaim{Claimed: true, Generation: &gen},
		}, true, &gen, "198.51.100.44", makeOptInPayload(owner, client, settings, 30, 30, 30, rememberedbrowser.PredecessorHint{}, now))
		require.NoError(t, err)
		defer optRes.Discard()
		require.NotNil(t, updatedSess)
		require.True(t, optRes.Created)
		assert.False(t, updatedSess.RememberedBrowserManagementID.Valid)

		storedOptIn, err := database.GetUserSessionBySessionIdentifier(ctx, nil, markedOptIn.SessionIdentifier)
		require.NoError(t, err)
		assert.Equal(t, "pwd otp", storedOptIn.AuthMethods)
		assert.Equal(t, record.ACRLevel2Optional, storedOptIn.ACRLevel)
		assert.True(t, storedOptIn.AuthTime.Equal(otpAt))
		assert.True(t, storedOptIn.PasswordAuthTime.Equal(newPwdAt))
		assert.False(t, storedOptIn.RememberedBrowserManagementID.Valid)
	})

	t.Run("failed client write rolls back proof, promotion and association clear together", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Microsecond)
		pwdAt := now.Add(-10 * time.Minute)
		otpAt := now.Add(-1 * time.Minute)
		owner := createEligibleOTPUserOn(t, database)
		settings := createRememberedBrowserSettings(t, true, 30)
		client := createEligibleAuthCodeRememberedBrowserClient(t, true)

		const mgmtID = "ee00112233445566778899aabbccddee"
		marked := seedMarkedSession(t, owner, client, settings, pwdAt, mgmtID)

		clientErr := fmt.Errorf("injected client write failure")
		failingDB := &failingCreateClientDatabase{Database: database, err: clientErr}
		failingMgr := usersession.NewManager(failingDB)
		gen := owner.OTPConfigGeneration

		bound, err := failingMgr.BindUserSession(ctx, marked.SessionIdentifier, 999_999_999, usersession.Authentication{
			UserID:          owner.ID,
			AuthMethods:     oidc.AuthMethodPassword.String() + " " + oidc.AuthMethodOTP.String(),
			ACRLevel:        record.ACRLevel2Mandatory,
			AuthTime:        &otpAt,
			AdoptedAuthTime: &pwdAt,
			OTPClaim:        otpcredential.OTPClaim{Claimed: true, Generation: &gen},
		}, false, &gen, "198.51.100.45")
		require.ErrorIs(t, err, clientErr)
		assert.Nil(t, bound)
		assert.True(t, failingDB.promotedInTx, "promotion must have executed on the binding tx before rollback")
		assert.True(t, failingDB.clearedInTx, "association clear must have executed on the binding tx before rollback")

		stored, err := database.GetUserSessionBySessionIdentifier(ctx, nil, marked.SessionIdentifier)
		require.NoError(t, err)
		assert.Equal(t, record.ACRLevel2Optional, stored.ACRLevel)
		assert.Equal(t, "pwd remembered_browser", stored.AuthMethods)
		assert.True(t, stored.AuthTime.Equal(pwdAt))
		assert.True(t, stored.PasswordAuthTime.Equal(pwdAt))
		assert.True(t, stored.RememberedBrowserManagementID.Valid, "rollback must restore association")
		assert.Equal(t, mgmtID, stored.RememberedBrowserManagementID.String)
	})

	t.Run("stale bind, ordinary level 1 SSO reuse, and BumpUserSession preserve marked session and association", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Microsecond)
		pwdAt := now.Add(-2 * time.Minute)
		staleAt := now.Add(-10 * time.Minute)
		owner := createEligibleOTPUserOn(t, database)
		settings := createRememberedBrowserSettings(t, true, 30)
		clientA := createEligibleAuthCodeRememberedBrowserClient(t, true)
		clientB := createEligibleAuthCodeRememberedBrowserClient(t, true)

		const mgmtID = "ff00112233445566778899aabbccddee"
		marked := seedMarkedSession(t, owner, clientA, settings, pwdAt, mgmtID)

		// Stale replace must refuse and keep association intact.
		_, err := mgr.BindUserSession(ctx, marked.SessionIdentifier, clientB.ID, usersession.Authentication{
			UserID:           owner.ID,
			AuthMethods:      oidc.AuthMethodPassword.String(),
			ACRLevel:         record.ACRLevel1,
			AuthTime:         &staleAt,
			PasswordAuthTime: &staleAt,
		}, true, nil, "198.51.100.46")
		require.ErrorIs(t, err, usersession.ErrStaleAuthentication)

		// Ordinary level 1 SSO reuse preserves marked proof and association.
		_, err = mgr.BindUserSession(ctx, marked.SessionIdentifier, clientB.ID, usersession.Authentication{
			UserID:          owner.ID,
			AuthMethods:     oidc.AuthMethodPassword.String() + " " + oidc.AMRRememberedBrowser,
			ACRLevel:        record.ACRLevel1,
			AdoptedAuthTime: &pwdAt,
		}, false, nil, "198.51.100.47")
		require.NoError(t, err)

		// Refresh BumpUserSession preserves marked proof and association.
		_, err = mgr.BumpUserSession(ctx, marked.SessionIdentifier, clientA.ID, "", "", "")
		require.NoError(t, err)

		stored, err := database.GetUserSessionBySessionIdentifier(ctx, nil, marked.SessionIdentifier)
		require.NoError(t, err)
		assert.Equal(t, record.ACRLevel2Optional, stored.ACRLevel)
		assert.Equal(t, "pwd remembered_browser", stored.AuthMethods)
		assert.True(t, stored.AuthTime.Equal(pwdAt))
		assert.True(t, stored.PasswordAuthTime.Equal(pwdAt))
		assert.True(t, stored.RememberedBrowserManagementID.Valid)
		assert.Equal(t, mgmtID, stored.RememberedBrowserManagementID.String)
	})
}

func makeDataSkipBundle(t *testing.T, user *record.User, client *record.Client, secret rememberedbrowser.Secret,
	settings *record.Settings, ref rememberedbrowser.SkipReference, pwdAt time.Time) *usersession.RememberedBrowserSkip {
	t.Helper()
	req := ceremony.Request{
		CeremonyID:             "cer-data-skip",
		ClientID:               client.ClientIdentifier,
		ResponseType:           "code",
		TargetACRLevel:         record.ACRLevel2Optional.String(),
		RememberBrowserMaxDays: settings.RememberBrowserLifetimeDays,
	}
	ac := ceremony.NewAuthContext(req)
	ac.RecordPasswordVerified(user, pwdAt, nil)
	ac.AuthState = ceremony.AuthStateAuthenticationCompleted
	ac.RememberBrowserSpent = true
	return &usersession.RememberedBrowserSkip{
		SettingsID:      settings.ID,
		Policy:          enabledSignInPolicyForDataTest(),
		AuthContext:     *ac,
		Reference:       ref,
		PresentedSecret: secret,
	}
}

func TestRememberedBrowser_SessionBind_NewSkip(t *testing.T) {
	ctx := context.Background()
	mgr := usersession.NewManager(database)

	seedEntryAndSelect := func(t *testing.T, owner *record.User, client *record.Client, settings *record.Settings,
		now, pwdAt time.Time, mgmtID string) (rememberedbrowser.Secret, rememberedbrowser.SkipReference, time.Time) {
		t.Helper()
		sec := rememberedbrowser.MintSecret()
		expiresAt := now.Add(20 * 24 * time.Hour)
		require.NoError(t, database.CreateRememberedBrowser(ctx, nil, &record.RememberedBrowser{
			UserID:              owner.ID,
			ManagementID:        mgmtID,
			BrowserName:         "Firefox",
			BrowserOS:           "Linux",
			CreatedAt:           now.Add(-2 * time.Hour),
			ExpiresAt:           expiresAt,
			AuthStateGeneration: owner.AuthStateGeneration,
			OTPConfigGeneration: owner.OTPConfigGeneration,
		}, sec.Digest()))
		authGen := owner.AuthStateGeneration
		otpGen := owner.OTPConfigGeneration
		ref, err := rememberedbrowser.SelectSkipCandidate(ctx, database, rememberedbrowser.SkipSelectionRequest{
			UserID:          owner.ID,
			PresentedSecret: sec,
			Policy: rememberedbrowser.Policy{
				Enabled:      settings.RememberBrowserEnabled,
				LifetimeDays: settings.RememberBrowserLifetimeDays,
			},
			ClientAllowed: client.AllowRememberedBrowser,
			Proof: rememberedbrowser.SkipProof{
				Purpose:             rememberedbrowser.SkipPurposeOptionalTOTPSignIn,
				Ceremony:            rememberedbrowser.CeremonyActive,
				PasswordVerifiedAt:  pwdAt,
				AuthStateGeneration: &authGen,
				OTPConfigGeneration: &otpGen,
			},
			Now: now,
		})
		require.NoError(t, err)
		require.True(t, ref.IsSelected())
		return sec, ref, expiresAt
	}

	t.Run("StartNewUserSessionWithSkip commits proof and exact association, and PublishSkipLastUse advances monotonically", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Microsecond)
		pwdAt := now.Add(-2 * time.Minute)
		owner := createEligibleOTPUserOn(t, database)
		settings := createRememberedBrowserSettings(t, true, 30)
		client := createEligibleAuthCodeRememberedBrowserClient(t, true)
		const mgmtID = "aa112233445566778899aabbccddeeff"

		sec, ref, origExpiresAt := seedEntryAndSelect(t, owner, client, settings, now, pwdAt, mgmtID)
		otpGen := owner.OTPConfigGeneration
		sess, _, skipRes, err := mgr.StartNewUserSessionWithSkip(
			ctx, client.ID,
			usersession.Authentication{
				UserID:           owner.ID,
				AuthMethods:      oidc.AuthMethodPassword.String(),
				ACRLevel:         record.ACRLevel2Optional,
				AuthTime:         &pwdAt,
				PasswordAuthTime: &pwdAt,
				KeepSignedIn:     true,
			},
			owner.AuthStateGeneration, &otpGen,
			usersession.Device{Identifier: "dev-skip-1", Name: "Firefox", Type: "Desktop", OS: "Linux"},
			"198.51.100.51", nil, settings,
			makeDataSkipBundle(t, owner, client, sec, settings, ref, pwdAt),
		)
		require.NoError(t, err)
		require.NotNil(t, sess)
		require.True(t, skipRes.Confirmed)

		storedSess, err := database.GetUserSessionBySessionIdentifier(ctx, nil, sess.SessionIdentifier)
		require.NoError(t, err)
		require.NotNil(t, storedSess)
		assert.Equal(t, record.ACRLevel2Optional, storedSess.ACRLevel)
		assert.Equal(t, "pwd "+oidc.AMRRememberedBrowser, storedSess.AuthMethods)
		assert.True(t, storedSess.AuthTime.Equal(pwdAt))
		assert.True(t, storedSess.PasswordAuthTime.Equal(pwdAt))
		assert.True(t, storedSess.KeepSignedIn)
		assert.True(t, storedSess.RememberedBrowserManagementID.Valid)
		assert.Equal(t, mgmtID, storedSess.RememberedBrowserManagementID.String)

		// Binding itself does not mutate remembered_browsers.
		entryBeforePublish, err := database.GetRememberedBrowserBySecretHash(ctx, nil, sec.Digest())
		require.NoError(t, err)
		require.NotNil(t, entryBeforePublish)
		assert.False(t, entryBeforePublish.LastUsedAt.Valid)
		assert.True(t, entryBeforePublish.ExpiresAt.Equal(origExpiresAt))

		// Post-save PublishSkipLastUse advances last_used_at in a separate tx without extending expires_at.
		luRes, err := rememberedbrowser.PublishSkipLastUse(ctx, database, skipRes, true, nil)
		require.NoError(t, err)
		assert.True(t, luRes.Updated)

		entryAfterPublish, err := database.GetRememberedBrowserBySecretHash(ctx, nil, sec.Digest())
		require.NoError(t, err)
		require.NotNil(t, entryAfterPublish)
		require.True(t, entryAfterPublish.LastUsedAt.Valid)
		firstUsedAt := entryAfterPublish.LastUsedAt.Time.UTC()
		assert.True(t, entryAfterPublish.ExpiresAt.Equal(origExpiresAt), "PublishSkipLastUse must never extend expires_at")

		// An older report must not regress last_used_at.
		var olderUpdated bool
		err = database.RunInTransaction(ctx, func(tx *sql.Tx) error {
			var recErr error
			olderUpdated, recErr = database.RecordRememberedBrowserLastUsedAt(ctx, tx, owner.ID, mgmtID, firstUsedAt.Add(-time.Minute))
			return recErr
		})
		require.NoError(t, err)
		assert.False(t, olderUpdated)

		entryAfterOlder, err := database.GetRememberedBrowserBySecretHash(ctx, nil, sec.Digest())
		require.NoError(t, err)
		assert.True(t, entryAfterOlder.LastUsedAt.Time.Equal(firstUsedAt))

		// After remote forget, a late PublishSkipLastUse does not resurrect the row.
		forgetRes, err := rememberedbrowser.ForgetOne(ctx, database, owner.ID, mgmtID)
		require.NoError(t, err)
		assert.True(t, forgetRes.Changed)

		lateRes, err := rememberedbrowser.PublishSkipLastUse(ctx, database, skipRes, true, nil)
		require.NoError(t, err)
		assert.False(t, lateRes.Updated)

		gone, err := database.GetRememberedBrowserBySecretHash(ctx, nil, sec.Digest())
		require.NoError(t, err)
		assert.Nil(t, gone)
	})

	t.Run("BindUserSessionWithSkip atomically binds proof, promotion, and association, and rolls back together on failure", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Microsecond)
		oldAt := now.Add(-15 * time.Minute)
		pwdAt := now.Add(-2 * time.Minute)
		owner := createEligibleOTPUserOn(t, database)
		settings := createRememberedBrowserSettings(t, true, 30)
		client := createEligibleAuthCodeRememberedBrowserClient(t, true)
		const mgmtID = "bb112233445566778899aabbccddeeff"

		sec, ref, _ := seedEntryAndSelect(t, owner, client, settings, now, pwdAt, mgmtID)

		existing, _, err := mgr.StartNewUserSession(ctx, client.ID, usersession.Authentication{
			UserID:           owner.ID,
			AuthMethods:      oidc.AuthMethodPassword.String(),
			ACRLevel:         record.ACRLevel1,
			AuthTime:         &oldAt,
			PasswordAuthTime: &oldAt,
			KeepSignedIn:     false,
		}, owner.AuthStateGeneration, nil, usersession.Device{Identifier: "dev-skip-reuse-1"}, "198.51.100.52", nil, settings)
		require.NoError(t, err)
		require.Equal(t, int64(0), existing.OTPConfigGeneration)

		otpGen := owner.OTPConfigGeneration
		updated, skipRes, err := mgr.BindUserSessionWithSkip(ctx, existing.SessionIdentifier, client.ID, usersession.Authentication{
			UserID:           owner.ID,
			AuthMethods:      oidc.AuthMethodPassword.String(),
			ACRLevel:         record.ACRLevel2Optional,
			AuthTime:         &pwdAt,
			PasswordAuthTime: &pwdAt,
			KeepSignedIn:     true,
		}, true, &otpGen, "198.51.100.53", makeDataSkipBundle(t, owner, client, sec, settings, ref, pwdAt))
		require.NoError(t, err)
		require.NotNil(t, updated)
		require.True(t, skipRes.Confirmed)

		stored, err := database.GetUserSessionBySessionIdentifier(ctx, nil, existing.SessionIdentifier)
		require.NoError(t, err)
		assert.Equal(t, record.ACRLevel2Optional, stored.ACRLevel)
		assert.Equal(t, "pwd "+oidc.AMRRememberedBrowser, stored.AuthMethods)
		assert.True(t, stored.AuthTime.Equal(pwdAt))
		assert.True(t, stored.PasswordAuthTime.Equal(pwdAt))
		assert.True(t, stored.KeepSignedIn)
		assert.Equal(t, otpGen, stored.OTPConfigGeneration)
		assert.True(t, stored.RememberedBrowserManagementID.Valid)
		assert.Equal(t, mgmtID, stored.RememberedBrowserManagementID.String)

		// Rollback check: failing client write rolls back proof, promotion, and association together.
		client2 := createEligibleAuthCodeRememberedBrowserClient(t, true)
		existing2, _, err := mgr.StartNewUserSession(ctx, client.ID, usersession.Authentication{
			UserID:           owner.ID,
			AuthMethods:      oidc.AuthMethodPassword.String(),
			ACRLevel:         record.ACRLevel1,
			AuthTime:         &oldAt,
			PasswordAuthTime: &oldAt,
		}, owner.AuthStateGeneration, nil, usersession.Device{Identifier: "dev-skip-reuse-2"}, "198.51.100.54", nil, settings)
		require.NoError(t, err)

		injectedErr := fmt.Errorf("injected client write error")
		failingMgr := usersession.NewManager(&failingCreateClientDatabase{Database: database, err: injectedErr})
		_, failRes, err := failingMgr.BindUserSessionWithSkip(ctx, existing2.SessionIdentifier, client2.ID, usersession.Authentication{
			UserID:           owner.ID,
			AuthMethods:      oidc.AuthMethodPassword.String(),
			ACRLevel:         record.ACRLevel2Optional,
			AuthTime:         &pwdAt,
			PasswordAuthTime: &pwdAt,
			KeepSignedIn:     true,
		}, true, &otpGen, "198.51.100.55", makeDataSkipBundle(t, owner, client2, sec, settings, ref, pwdAt))
		require.ErrorIs(t, err, injectedErr)
		assert.False(t, failRes.Confirmed)

		afterRollback, err := database.GetUserSessionBySessionIdentifier(ctx, nil, existing2.SessionIdentifier)
		require.NoError(t, err)
		assert.Equal(t, record.ACRLevel1, afterRollback.ACRLevel)
		assert.Equal(t, "pwd", afterRollback.AuthMethods)
		assert.Equal(t, int64(0), afterRollback.OTPConfigGeneration)
		assert.False(t, afterRollback.RememberedBrowserManagementID.Valid)
	})

	t.Run("revocation or policy disable between selection and bind declines without creating or mutating sessions", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Microsecond)
		pwdAt := now.Add(-2 * time.Minute)
		owner := createEligibleOTPUserOn(t, database)
		settings := createRememberedBrowserSettings(t, true, 30)
		client := createEligibleAuthCodeRememberedBrowserClient(t, true)
		const mgmtID = "cc112233445566778899aabbccddeeff"

		sec, ref, _ := seedEntryAndSelect(t, owner, client, settings, now, pwdAt, mgmtID)

		// Revoke between selection and bind.
		forgetRes, err := rememberedbrowser.ForgetOne(ctx, database, owner.ID, mgmtID)
		require.NoError(t, err)
		assert.True(t, forgetRes.Changed)

		otpGen := owner.OTPConfigGeneration
		sess, _, skipRes, err := mgr.StartNewUserSessionWithSkip(
			ctx, client.ID,
			usersession.Authentication{
				UserID:           owner.ID,
				AuthMethods:      oidc.AuthMethodPassword.String(),
				ACRLevel:         record.ACRLevel2Optional,
				AuthTime:         &pwdAt,
				PasswordAuthTime: &pwdAt,
			},
			owner.AuthStateGeneration, &otpGen,
			usersession.Device{Identifier: "dev-revoked-skip"}, "198.51.100.56", nil, settings,
			makeDataSkipBundle(t, owner, client, sec, settings, ref, pwdAt),
		)
		require.ErrorIs(t, err, usersession.ErrRememberedBrowserSkipDeclined)
		assert.Nil(t, sess)
		assert.False(t, skipRes.Confirmed)

		sessions, err := database.GetUserSessionsByUserID(ctx, nil, owner.ID)
		require.NoError(t, err)
		assert.Empty(t, sessions, "declined skip must create no session row")
	})
}
