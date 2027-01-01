package datatests

import (
	"context"
	"database/sql"
	"sync/atomic"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/usersession"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func buildMarkedReuseInputs(t *testing.T, client *record.Client, session *record.UserSession,
	settings *record.Settings, secret rememberedbrowser.Secret, silent bool) (usersession.Authentication, *usersession.RememberedBrowserReuse) {
	t.Helper()

	prompt := ""
	if silent {
		prompt = "none"
	}
	req := ceremony.Request{
		CeremonyID:             "cer-reuse-" + randomSessionSuffix(),
		ClientID:               client.ClientIdentifier,
		RedirectURI:            "https://rp.example/cb",
		ResponseType:           "code",
		ResponseMode:           "query",
		Prompt:                 prompt,
		RequestedScope:         "openid profile",
		RememberBrowserMaxDays: 30,
	}
	req.SetTargetACRLevel(record.ACRLevel2Optional)

	ac := ceremony.NewAuthContext(req)
	ac.Scope = "openid profile"
	ac.AdoptSession(session)
	if silent {
		authAt := session.AuthTime
		ac.AuthenticatedAt = &authAt
		ac.AuthState = ceremony.AuthStateReadyToIssueCode
	} else {
		ac.AuthState = ceremony.AuthStateAuthenticationCompleted
	}

	adoptedAt := session.AuthTime
	auth := usersession.Authentication{
		UserID:          session.UserID,
		AdoptedAuthTime: &adoptedAt,
	}
	reuse := &usersession.RememberedBrowserReuse{
		SettingsID:      settings.ID,
		Policy:          enabledSignInPolicyForDataTest(),
		AuthContext:     *ac,
		PresentedSecret: secret,
	}
	return auth, reuse
}

func TestRememberedBrowser_SessionReuse_Serial(t *testing.T) {
	ctx := context.Background()

	t.Run("confirmed interactive and silent reuse bumps activity and client without altering proof or last_used_at", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			silent bool
		}{
			{"interactive SSO reuse", false},
			{"silent prompt=none reuse", true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				owner := createEligibleOTPUserOn(t, database)
				settings := createRememberedBrowserSettingsOn(t, database, true, 30)
				client := createOptionalCodeClientOn(t, database, true)

				now := time.Date(2026, 8, 22, 15, 0, 0, 0, time.UTC)
				pwdAt := now.Add(-15 * time.Minute)
				createdAt := now.Add(-24 * time.Hour)
				expiresAt := createdAt.Add(30 * 24 * time.Hour)
				origLastUsed := sql.NullTime{Time: now.Add(-15 * time.Minute), Valid: true}

				entry, secret := seedRememberedBrowserOn(t, database, owner, createdAt, expiresAt, origLastUsed, "Chrome", "Linux")
				sess := seedMarkedOptionalSessionOn(t, database, owner, pwdAt, now.Add(-2*time.Minute), entry.ManagementID)
				auth, reuse := buildMarkedReuseInputs(t, client, sess, settings, secret, tc.silent)

				mgr := usersession.NewManager(database).WithNow(func() time.Time { return now })
				bumped, err := mgr.BindUserSessionWithReuse(ctx, sess.SessionIdentifier, client.ID, auth, "198.51.100.77", reuse)
				require.NoError(t, err)
				require.NotNil(t, bumped)

				storedSess, err := database.GetUserSessionByID(ctx, nil, sess.ID)
				require.NoError(t, err)
				require.NotNil(t, storedSess)
				require.NoError(t, database.UserSessionLoadClients(ctx, nil, storedSess))
				assert.Equal(t, record.ACRLevel2Optional, storedSess.ACRLevel)
				assert.Equal(t, "pwd "+oidc.AMRRememberedBrowser, storedSess.AuthMethods)
				assert.True(t, pwdAt.Equal(storedSess.AuthTime))
				assert.True(t, pwdAt.Equal(storedSess.Level1AuthTime))
				assert.True(t, now.Equal(storedSess.LastAccessed))
				assert.Equal(t, "198.51.100.77", storedSess.IPAddress)
				assert.True(t, storedSess.RememberedBrowserManagementID.Valid)
				assert.Equal(t, entry.ManagementID, storedSess.RememberedBrowserManagementID.String)
				require.Len(t, storedSess.Clients, 1)
				assert.Equal(t, client.ID, storedSess.Clients[0].ClientID)

				afterEntry, err := database.GetRememberedBrowserByID(ctx, nil, entry.ID)
				require.NoError(t, err)
				require.NotNil(t, afterEntry)
				require.True(t, afterEntry.LastUsedAt.Valid)
				assert.True(t, origLastUsed.Time.Equal(afterEntry.LastUsedAt.Time), "SSO reuse must never update last_used_at")
				assert.True(t, expiresAt.Equal(afterEntry.ExpiresAt), "SSO reuse must never extend expires_at")
			})
		}
	})

	t.Run("revocation, policy disable, shortening expiry, client disallow, and stale adoption refuse with zero session writes", func(t *testing.T) {
		now := time.Date(2026, 8, 22, 15, 0, 0, 0, time.UTC)
		pwdAt := now.Add(-15 * time.Minute)
		origLastAccessed := now.Add(-3 * time.Minute)

		setup := func(t *testing.T) (*record.User, *record.Settings, *record.Client, *record.RememberedBrowser, rememberedbrowser.Secret, *record.UserSession) {
			owner := createEligibleOTPUserOn(t, database)
			settings := createRememberedBrowserSettingsOn(t, database, true, 30)
			client := createOptionalCodeClientOn(t, database, true)
			createdAt := now.Add(-10 * 24 * time.Hour)
			expiresAt := createdAt.Add(30 * 24 * time.Hour)
			entry, secret := seedRememberedBrowserOn(t, database, owner, createdAt, expiresAt, sql.NullTime{}, "Chrome", "Linux")
			sess := seedMarkedOptionalSessionOn(t, database, owner, pwdAt, origLastAccessed, entry.ManagementID)
			return owner, settings, client, entry, secret, sess
		}

		assertUnchanged := func(t *testing.T, sessID int64) {
			stored, err := database.GetUserSessionByID(ctx, nil, sessID)
			require.NoError(t, err)
			require.NotNil(t, stored)
			require.NoError(t, database.UserSessionLoadClients(ctx, nil, stored))
			assert.True(t, origLastAccessed.Equal(stored.LastAccessed), "declined reuse must not advance LastAccessed")
			assert.Empty(t, stored.Clients, "declined reuse must not attach client")
		}

		t.Run("forgotten entry", func(t *testing.T) {
			owner, settings, client, entry, secret, sess := setup(t)
			auth, reuse := buildMarkedReuseInputs(t, client, sess, settings, secret, true)
			res, err := forgetRememberedBrowserOn(ctx, database, rememberedbrowser.ForgetRequest{UserID: owner.ID, ManagementID: entry.ManagementID})
			require.NoError(t, err)
			require.True(t, res.Changed)

			bumped, err := usersession.NewManager(database).WithNow(func() time.Time { return now }).
				BindUserSessionWithReuse(ctx, sess.SessionIdentifier, client.ID, auth, "198.51.100.77", reuse)
			require.ErrorIs(t, err, usersession.ErrRememberedBrowserReuseDeclined)
			assert.Nil(t, bumped)
			assertUnchanged(t, sess.ID)
		})

		t.Run("policy disabled via ApplyPolicyTransitionTx", func(t *testing.T) {
			_, settings, client, _, secret, sess := setup(t)
			auth, reuse := buildMarkedReuseInputs(t, client, sess, settings, secret, false)
			require.NoError(t, database.RunInTransaction(ctx, func(tx *sql.Tx) error {
				if err := database.AcquireSettingsRow(ctx, tx, settings.ID); err != nil {
					return err
				}
				if _, err := rememberedbrowser.ApplyPolicyTransitionTx(ctx, database, tx,
					rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30},
					rememberedbrowser.Policy{Enabled: false, LifetimeDays: 30}); err != nil {
					return err
				}
				settings.RememberBrowserEnabled = false
				return database.UpdateSettings(ctx, tx, settings)
			}))

			bumped, err := usersession.NewManager(database).WithNow(func() time.Time { return now }).
				BindUserSessionWithReuse(ctx, sess.SessionIdentifier, client.ID, auth, "198.51.100.77", reuse)
			require.ErrorIs(t, err, usersession.ErrRememberedBrowserReuseDeclined)
			assert.Nil(t, bumped)
			assertUnchanged(t, sess.ID)
		})

		t.Run("policy shortened past entry age", func(t *testing.T) {
			_, settings, client, _, secret, sess := setup(t)
			auth, reuse := buildMarkedReuseInputs(t, client, sess, settings, secret, true)
			require.NoError(t, database.RunInTransaction(ctx, func(tx *sql.Tx) error {
				if err := database.AcquireSettingsRow(ctx, tx, settings.ID); err != nil {
					return err
				}
				if _, err := rememberedbrowser.ApplyPolicyTransitionTx(ctx, database, tx,
					rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30},
					rememberedbrowser.Policy{Enabled: true, LifetimeDays: 5}); err != nil {
					return err
				}
				settings.RememberBrowserLifetimeDays = 5
				return database.UpdateSettings(ctx, tx, settings)
			}))

			bumped, err := usersession.NewManager(database).WithNow(func() time.Time { return now }).
				BindUserSessionWithReuse(ctx, sess.SessionIdentifier, client.ID, auth, "198.51.100.77", reuse)
			require.ErrorIs(t, err, usersession.ErrRememberedBrowserReuseDeclined)
			assert.Nil(t, bumped)
			assertUnchanged(t, sess.ID)
		})

		t.Run("client disallowed", func(t *testing.T) {
			_, settings, client, _, secret, sess := setup(t)
			auth, reuse := buildMarkedReuseInputs(t, client, sess, settings, secret, true)
			client.AllowRememberedBrowser = false
			require.NoError(t, database.UpdateClient(ctx, nil, client))

			bumped, err := usersession.NewManager(database).WithNow(func() time.Time { return now }).
				BindUserSessionWithReuse(ctx, sess.SessionIdentifier, client.ID, auth, "198.51.100.77", reuse)
			require.ErrorIs(t, err, usersession.ErrRememberedBrowserReuseDeclined)
			assert.Nil(t, bumped)
			assertUnchanged(t, sess.ID)
		})

		t.Run("newer sign-in moved session auth_time -> ErrStaleAuthentication", func(t *testing.T) {
			_, settings, client, _, secret, sess := setup(t)
			auth, reuse := buildMarkedReuseInputs(t, client, sess, settings, secret, false)
			sess.AuthTime = pwdAt.Add(2 * time.Minute)
			require.NoError(t, database.UpdateUserSession(ctx, nil, sess))

			bumped, err := usersession.NewManager(database).WithNow(func() time.Time { return now }).
				BindUserSessionWithReuse(ctx, sess.SessionIdentifier, client.ID, auth, "198.51.100.77", reuse)
			require.ErrorIs(t, err, usersession.ErrStaleAuthentication)
			assert.Nil(t, bumped)
			assertUnchanged(t, sess.ID)
		})

		t.Run("plain HTTP policy declines without writing", func(t *testing.T) {
			_, settings, client, _, secret, sess := setup(t)
			auth, reuse := buildMarkedReuseInputs(t, client, sess, settings, secret, true)
			reuse.Policy = rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))

			bumped, err := usersession.NewManager(database).WithNow(func() time.Time { return now }).
				BindUserSessionWithReuse(ctx, sess.SessionIdentifier, client.ID, auth, "198.51.100.77", reuse)
			require.ErrorIs(t, err, usersession.ErrRememberedBrowserReuseDeclined)
			assert.Nil(t, bumped)
			assertUnchanged(t, sess.ID)
		})
	})
}

func TestRememberedBrowser_SessionReuse_MultiConnection(t *testing.T) {
	skipWhereTransactionsCannotOverlap(t)
	runMarkedSessionReuseRaceChecks(t, database, secondDatabase(t))
}

func TestRememberedBrowser_SessionReuse_MultiConnection_RCSI(t *testing.T) {
	f := rcsiDatabase(t)
	runMarkedSessionReuseRaceChecks(t, f.primary, f.secondary)
}

func runMarkedSessionReuseRaceChecks(t *testing.T, db data.Database, other data.Database) {
	ctx := context.Background()

	t.Run("winning ForgetOne commits before reuse bump -> BindUserSessionWithReuse declines with zero writes", func(t *testing.T) {
		owner := createEligibleOTPUserOn(t, db)
		settings := createRememberedBrowserSettingsOn(t, db, true, 30)
		client := createOptionalCodeClientOn(t, db, true)
		now := time.Date(2026, 8, 22, 16, 0, 0, 0, time.UTC)
		pwdAt := now.Add(-10 * time.Minute)
		origLastAccessed := now.Add(-2 * time.Minute)
		entry, secret := seedRememberedBrowserOn(t, db, owner, now.Add(-24*time.Hour), now.Add(29*24*time.Hour), sql.NullTime{}, "Chrome", "Linux")
		sess := seedMarkedOptionalSessionOn(t, db, owner, pwdAt, origLastAccessed, entry.ManagementID)
		auth, reuse := buildMarkedReuseInputs(t, client, sess, settings, secret, true)

		forgetTx, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), forgetTx) })
		fRes, err := forgetRememberedBrowserTxOn(ctx, db, forgetTx, rememberedbrowser.ForgetRequest{UserID: owner.ID, ManagementID: entry.ManagementID})
		require.NoError(t, err)
		require.True(t, fRes.Changed)

		type reuseOut struct {
			sess *record.UserSession
			err  error
		}
		waiter := goBlocked(t, "BindUserSessionWithReuse waiting behind ForgetOneTx", forgetTx, func(reached func()) reuseOut {
			reached()
			s, rErr := usersession.NewManager(other).WithNow(func() time.Time { return now }).
				BindUserSessionWithReuse(ctx, sess.SessionIdentifier, client.ID, auth, "198.51.100.77", reuse)
			return reuseOut{sess: s, err: rErr}
		})
		waiter.requireBlocked(t)
		waiter.requireStillWaiting(t)

		require.NoError(t, db.CommitTransaction(ctx, forgetTx))

		out := waiter.await(t)
		require.ErrorIs(t, out.err, usersession.ErrRememberedBrowserReuseDeclined)
		assert.Nil(t, out.sess)

		stored, err := db.GetUserSessionByID(ctx, nil, sess.ID)
		require.NoError(t, err)
		require.NoError(t, db.UserSessionLoadClients(ctx, nil, stored))
		assert.True(t, origLastAccessed.Equal(stored.LastAccessed))
		assert.Empty(t, stored.Clients)
	})

	t.Run("winning client disallow commits before reuse bump -> BindUserSessionWithReuse declines", func(t *testing.T) {
		owner := createEligibleOTPUserOn(t, db)
		settings := createRememberedBrowserSettingsOn(t, db, true, 30)
		client := createOptionalCodeClientOn(t, db, true)
		now := time.Date(2026, 8, 22, 16, 0, 0, 0, time.UTC)
		pwdAt := now.Add(-10 * time.Minute)
		origLastAccessed := now.Add(-2 * time.Minute)
		entry, secret := seedRememberedBrowserOn(t, db, owner, now.Add(-24*time.Hour), now.Add(29*24*time.Hour), sql.NullTime{}, "Chrome", "Linux")
		sess := seedMarkedOptionalSessionOn(t, db, owner, pwdAt, origLastAccessed, entry.ManagementID)
		auth, reuse := buildMarkedReuseInputs(t, client, sess, settings, secret, false)

		clientTx, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), clientTx) })
		client.AllowRememberedBrowser = false
		require.NoError(t, db.UpdateClient(ctx, clientTx, client))

		type reuseOut struct {
			sess *record.UserSession
			err  error
		}
		waiter := goBlocked(t, "BindUserSessionWithReuse waiting behind client disallow", clientTx, func(reached func()) reuseOut {
			reached()
			s, rErr := usersession.NewManager(other).WithNow(func() time.Time { return now }).
				BindUserSessionWithReuse(ctx, sess.SessionIdentifier, client.ID, auth, "198.51.100.77", reuse)
			return reuseOut{sess: s, err: rErr}
		})
		waiter.requireBlocked(t)
		waiter.requireStillWaiting(t)

		require.NoError(t, db.CommitTransaction(ctx, clientTx))

		out := waiter.await(t)
		require.ErrorIs(t, out.err, usersession.ErrRememberedBrowserReuseDeclined)
		assert.Nil(t, out.sess)
	})

	t.Run("session lock wait crosses entry expiry -> BindUserSessionWithReuse samples clock after waits and declines", func(t *testing.T) {
		owner := createEligibleOTPUserOn(t, db)
		settings := createRememberedBrowserSettingsOn(t, db, true, 30)
		client := createOptionalCodeClientOn(t, db, true)
		createdAt := time.Date(2026, 8, 21, 12, 0, 0, 0, time.UTC)
		expiresAt := createdAt.Add(24 * time.Hour)
		beforeExpiry := expiresAt.Add(-time.Second)
		pwdAt := beforeExpiry.Add(-10 * time.Minute)

		entry, secret := seedRememberedBrowserOn(t, db, owner, createdAt, expiresAt, sql.NullTime{}, "Chrome", "Linux")
		sess := seedMarkedOptionalSessionOn(t, db, owner, pwdAt, beforeExpiry.Add(-time.Minute), entry.ManagementID)
		auth, reuse := buildMarkedReuseInputs(t, client, sess, settings, secret, true)

		var clockNano atomic.Int64
		clockNano.Store(beforeExpiry.UnixNano())
		sampleClock := func() time.Time { return time.Unix(0, clockNano.Load()).UTC() }

		holderTx, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), holderTx) })
		held, err := db.AcquireUserSessionRow(ctx, holderTx, sess.SessionIdentifier)
		require.NoError(t, err)
		require.True(t, held)

		type reuseOut struct {
			sess *record.UserSession
			err  error
		}
		waiter := goBlocked(t, "BindUserSessionWithReuse waiting on session row lock", holderTx, func(reached func()) reuseOut {
			reached()
			s, rErr := usersession.NewManager(other).WithNow(sampleClock).
				BindUserSessionWithReuse(ctx, sess.SessionIdentifier, client.ID, auth, "198.51.100.77", reuse)
			return reuseOut{sess: s, err: rErr}
		})
		waiter.requireBlocked(t)
		waiter.requireStillWaiting(t)

		// Advance clock to exact expiry before releasing the session row lock.
		clockNano.Store(expiresAt.UnixNano())
		require.NoError(t, db.CommitTransaction(ctx, holderTx))

		out := waiter.await(t)
		require.ErrorIs(t, out.err, usersession.ErrRememberedBrowserReuseDeclined)
		assert.Nil(t, out.sess)
	})
}
