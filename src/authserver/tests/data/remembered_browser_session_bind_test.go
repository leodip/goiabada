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
