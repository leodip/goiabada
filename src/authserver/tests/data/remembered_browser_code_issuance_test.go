package datatests

import (
	"context"
	"database/sql"
	"sync/atomic"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/issuance"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func createOptionalCodeClientOn(t *testing.T, db data.Database, allowRemembered bool) *record.Client {
	t.Helper()
	client := createRememberedBrowserClientOn(t, db, allowRemembered)
	client.Enabled = true
	client.AuthorizationCodeEnabled = true
	client.DefaultACRLevel = record.ACRLevel2Optional
	require.NoError(t, db.UpdateClient(context.Background(), nil, client))
	return client
}

func seedMarkedOptionalSessionOn(t *testing.T, db data.Database, user *record.User, pwdAt time.Time, lastAccessed time.Time, mgmtID string) *record.UserSession {
	t.Helper()
	sess := &record.UserSession{
		SessionIdentifier:             "sess-marked-" + randomSessionSuffix(),
		Started:                       pwdAt,
		LastAccessed:                  lastAccessed,
		AuthMethods:                   oidc.AuthMethodPassword.String() + " " + oidc.AMRRememberedBrowser,
		ACRLevel:                      record.ACRLevel2Optional,
		AuthTime:                      pwdAt,
		Level1AuthTime:                pwdAt,
		KeepSignedIn:                  false,
		IPAddress:                     "127.0.0.1",
		DeviceName:                    "Chrome",
		DeviceType:                    "browser",
		DeviceOS:                      "Linux",
		UserAgent:                     "Mozilla/5.0",
		DeviceID:                      "device-marked",
		AuthStateGeneration:           user.AuthStateGeneration,
		Level2Generation:              user.Level2Generation,
		RememberedBrowserManagementID: sql.NullString{String: mgmtID, Valid: true},
		UserID:                        user.ID,
	}
	require.NoError(t, db.CreateUserSession(context.Background(), nil, sess))
	return sess
}

func buildMarkedCodeInput(t *testing.T, freshBound bool, user *record.User, settings *record.Settings,
	client *record.Client, session *record.UserSession, secret rememberedbrowser.Secret) *issuance.CreateCodeInput {
	t.Helper()

	req := ceremony.Request{
		CeremonyID:             "cer-issue-" + randomSessionSuffix(),
		ClientID:               client.ClientIdentifier,
		RedirectURI:            "https://rp.example/cb",
		ResponseType:           "code",
		ResponseMode:           "query",
		RequestedScope:         "openid profile",
		RememberBrowserMaxDays: 30,
	}
	req.SetTargetACRLevel(record.ACRLevel2Optional)

	ac := ceremony.NewAuthContext(req)
	ac.Scope = "openid profile"
	pwdAt := session.Level1AuthTime
	if freshBound {
		ac.RecordLevel1Verified(signinmethods.IDPassword, user, pwdAt)
		ac.ACRLevel = record.ACRLevel2Optional
		ac.AuthMethods = session.AuthMethods
		ac.AuthenticatedAt = &pwdAt
		ac.RememberBrowserSpent = true
		bound, ok := ac.NewRememberBrowserBoundSkip(session)
		require.True(t, ok)
		ac.RememberBrowserBoundSkip = bound
	} else {
		ac.AdoptSession(session)
		ac.AuthenticatedAt = &pwdAt
	}
	ac.AuthState = ceremony.AuthStateReadyToIssueCode

	policy := enabledSignInPolicyForDataTest()
	purpose := rememberbrowser.PurposeReuse
	if freshBound {
		purpose = rememberbrowser.PurposeIssueBoundSkip
	}
	acSnapshot := *ac

	return &issuance.CreateCodeInput{
		ClientID:            client.ClientIdentifier,
		RedirectURI:         req.RedirectURI,
		ResponseMode:        req.ResponseMode,
		Scope:               ac.Scope,
		UserID:              user.ID,
		ACRLevel:            record.ACRLevel2Optional,
		AuthMethods:         session.AuthMethods,
		AuthenticatedAt:     &pwdAt,
		AuthStateGeneration: user.AuthStateGeneration,
		SessionIdentifier:   session.SessionIdentifier,
		RememberedBrowser: &issuance.RememberedBrowserIssuanceCheck{
			SettingsID:      settings.ID,
			ClientRowID:     client.ID,
			PresentedSecret: secret,
			EvaluatePolicy: func(now time.Time, lockedSettings *record.Settings, lockedClient *record.Client,
				lockedUser *record.User, lockedSession *record.UserSession, entryConfirmed bool) bool {
				entry := rememberbrowser.EntryEvidence{Present: !secret.IsZero()}
				if entryConfirmed && lockedUser != nil {
					entry.Valid = true
					entry.UserID = lockedUser.ID
					entry.MatchesSessionBinding = true
				}
				return policy.Evaluate(rememberbrowser.EvaluationInput{
					Purpose:     purpose,
					Now:         now,
					Settings:    lockedSettings,
					Client:      lockedClient,
					AuthContext: &acSnapshot,
					User:        lockedUser,
					Session:     lockedSession,
					Entry:       entry,
				}).Allowed
			},
		},
	}
}

func TestRememberedBrowser_CodeIssuance_Serial(t *testing.T) {
	ctx := context.Background()

	t.Run("fresh-bound and adopted marked ceremonies issue beyond 30-minute cap without touching last_used_at", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			freshBound bool
		}{
			{"fresh-bound PurposeIssueBoundSkip", true},
			{"adopted SSO PurposeReuse", false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				owner := createEligibleOTPUserOn(t, database)
				settings := createRememberedBrowserSettingsOn(t, database, true, 30)
				client := createOptionalCodeClientOn(t, database, true)

				now := time.Date(2026, 8, 20, 14, 0, 0, 0, time.UTC)
				pwdAt := now.Add(-45 * time.Minute) // beyond 30-minute pre-bind cap
				createdAt := now.Add(-24 * time.Hour)
				expiresAt := createdAt.Add(30 * 24 * time.Hour)

				entry, secret := seedRememberedBrowserOn(t, database, owner, createdAt, expiresAt, sql.NullTime{}, "Chrome", "Linux")
				sess := seedMarkedOptionalSessionOn(t, database, owner, pwdAt, now.Add(-2*time.Minute), entry.ManagementID)
				input := buildMarkedCodeInput(t, tc.freshBound, owner, settings, client, sess, secret)

				code, err := issuance.NewCodeIssuer(database).WithNow(func() time.Time { return now }).IssueAuthCodeTx(ctx, input)
				require.NoError(t, err)
				require.NotNil(t, code)
				assert.Equal(t, record.ACRLevel2Optional, code.ACRLevel)
				assert.Equal(t, "pwd remembered_browser", code.AuthMethods)
				assert.True(t, pwdAt.Equal(code.AuthenticatedAt), "want %v got %v", pwdAt, code.AuthenticatedAt)

				storedCode, err := database.GetCodeByCodeHash(ctx, nil, code.CodeHash, false)
				require.NoError(t, err)
				require.NotNil(t, storedCode)
				assert.Equal(t, record.ACRLevel2Optional, storedCode.ACRLevel)
				assert.Equal(t, "pwd remembered_browser", storedCode.AuthMethods)

				afterEntry, err := database.GetRememberedBrowserByID(ctx, nil, entry.ID)
				require.NoError(t, err)
				require.NotNil(t, afterEntry)
				assert.False(t, afterEntry.LastUsedAt.Valid, "code issuance must never stamp last_used_at")
				assert.True(t, expiresAt.Equal(afterEntry.ExpiresAt), "code issuance must never extend expires_at")
			})
		}
	})

	t.Run("revocation, policy disable, shortening expiry, client disallow, and rename refuse without inserting a code", func(t *testing.T) {
		now := time.Date(2026, 8, 20, 14, 0, 0, 0, time.UTC)
		pwdAt := now.Add(-45 * time.Minute)

		setup := func(t *testing.T) (*record.User, *record.Settings, *record.Client, *record.RememberedBrowser, rememberedbrowser.Secret, *record.UserSession) {
			owner := createEligibleOTPUserOn(t, database)
			settings := createRememberedBrowserSettingsOn(t, database, true, 30)
			client := createOptionalCodeClientOn(t, database, true)
			createdAt := now.Add(-10 * 24 * time.Hour)
			expiresAt := createdAt.Add(30 * 24 * time.Hour)
			entry, secret := seedRememberedBrowserOn(t, database, owner, createdAt, expiresAt, sql.NullTime{}, "Chrome", "Linux")
			sess := seedMarkedOptionalSessionOn(t, database, owner, pwdAt, now.Add(-time.Minute), entry.ManagementID)
			return owner, settings, client, entry, secret, sess
		}

		t.Run("forgotten entry", func(t *testing.T) {
			owner, settings, client, entry, secret, sess := setup(t)
			input := buildMarkedCodeInput(t, true, owner, settings, client, sess, secret)
			res, err := forgetRememberedBrowserOn(ctx, database, rememberedbrowser.ForgetRequest{UserID: owner.ID, ManagementID: entry.ManagementID})
			require.NoError(t, err)
			require.True(t, res.Changed)

			code, err := issuance.NewCodeIssuer(database).WithNow(func() time.Time { return now }).IssueAuthCodeTx(ctx, input)
			require.ErrorIs(t, err, issuance.ErrIssuingRememberedBrowserDenied)
			assert.Nil(t, code)
		})

		t.Run("policy disabled via ApplyPolicyTransitionTx", func(t *testing.T) {
			owner, settings, client, _, secret, sess := setup(t)
			input := buildMarkedCodeInput(t, false, owner, settings, client, sess, secret)
			require.NoError(t, database.RunInTransaction(ctx, func(tx *sql.Tx) error {
				if err := database.AcquireSettingsRow(ctx, tx, settings.ID); err != nil {
					return err
				}
				oldP := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30}
				newP := rememberedbrowser.Policy{Enabled: false, LifetimeDays: 30}
				if _, err := rememberedbrowser.ApplyPolicyTransitionTx(ctx, database, tx, oldP, newP); err != nil {
					return err
				}
				settings.RememberBrowserEnabled = false
				return database.UpdateSettings(ctx, tx, settings)
			}))

			code, err := issuance.NewCodeIssuer(database).WithNow(func() time.Time { return now }).IssueAuthCodeTx(ctx, input)
			require.ErrorIs(t, err, issuance.ErrIssuingRememberedBrowserDenied)
			assert.Nil(t, code)
		})

		t.Run("policy shortened past entry age", func(t *testing.T) {
			owner, settings, client, _, secret, sess := setup(t)
			input := buildMarkedCodeInput(t, true, owner, settings, client, sess, secret)
			require.NoError(t, database.RunInTransaction(ctx, func(tx *sql.Tx) error {
				if err := database.AcquireSettingsRow(ctx, tx, settings.ID); err != nil {
					return err
				}
				oldP := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30}
				newP := rememberedbrowser.Policy{Enabled: true, LifetimeDays: 5}
				if _, err := rememberedbrowser.ApplyPolicyTransitionTx(ctx, database, tx, oldP, newP); err != nil {
					return err
				}
				settings.RememberBrowserLifetimeDays = 5
				return database.UpdateSettings(ctx, tx, settings)
			}))

			code, err := issuance.NewCodeIssuer(database).WithNow(func() time.Time { return now }).IssueAuthCodeTx(ctx, input)
			require.ErrorIs(t, err, issuance.ErrIssuingRememberedBrowserDenied)
			assert.Nil(t, code)
		})

		t.Run("client renamed returns ErrIssuingClientGone", func(t *testing.T) {
			owner, settings, client, _, secret, sess := setup(t)
			input := buildMarkedCodeInput(t, true, owner, settings, client, sess, secret)
			require.NoError(t, database.RunInTransaction(ctx, func(tx *sql.Tx) error {
				_, renameErr := database.SetClientIdentifier(ctx, tx, client.ID, client.ClientIdentifier+"-renamed")
				return renameErr
			}))

			code, err := issuance.NewCodeIssuer(database).WithNow(func() time.Time { return now }).IssueAuthCodeTx(ctx, input)
			require.ErrorIs(t, err, issuance.ErrIssuingClientGone)
			assert.Nil(t, code)
		})
	})
}

func TestRememberedBrowser_CodeIssuance_MultiConnection(t *testing.T) {
	skipWhereTransactionsCannotOverlap(t)
	runMarkedCodeIssuanceRaceChecks(t, database, secondDatabase(t))
}

func TestRememberedBrowser_CodeIssuance_MultiConnection_RCSI(t *testing.T) {
	f := rcsiDatabase(t)
	runMarkedCodeIssuanceRaceChecks(t, f.primary, f.secondary)
}

func runMarkedCodeIssuanceRaceChecks(t *testing.T, db data.Database, other data.Database) {
	ctx := context.Background()

	t.Run("winning ForgetOne commits before code insertion -> IssueAuthCodeTx declines with no code written", func(t *testing.T) {
		owner := createEligibleOTPUserOn(t, db)
		settings := createRememberedBrowserSettingsOn(t, db, true, 30)
		client := createOptionalCodeClientOn(t, db, true)
		now := time.Date(2026, 8, 21, 12, 0, 0, 0, time.UTC)
		pwdAt := now.Add(-45 * time.Minute)
		entry, secret := seedRememberedBrowserOn(t, db, owner, now.Add(-24*time.Hour), now.Add(29*24*time.Hour), sql.NullTime{}, "Chrome", "Linux")
		sess := seedMarkedOptionalSessionOn(t, db, owner, pwdAt, now.Add(-time.Minute), entry.ManagementID)
		input := buildMarkedCodeInput(t, true, owner, settings, client, sess, secret)

		forgetTx, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), forgetTx) })
		fRes, err := forgetRememberedBrowserTxOn(ctx, db, forgetTx, rememberedbrowser.ForgetRequest{UserID: owner.ID, ManagementID: entry.ManagementID})
		require.NoError(t, err)
		require.True(t, fRes.Changed)

		type issueOut struct {
			code *record.Code
			err  error
		}
		waiter := goBlocked(t, "IssueAuthCodeTx waiting behind ForgetOneTx", forgetTx, func(reached func()) issueOut {
			reached()
			c, cErr := issuance.NewCodeIssuer(other).WithNow(func() time.Time { return now }).IssueAuthCodeTx(ctx, input)
			return issueOut{code: c, err: cErr}
		})
		waiter.requireBlocked(t)
		waiter.requireStillWaiting(t)

		require.NoError(t, db.CommitTransaction(ctx, forgetTx))

		out := waiter.await(t)
		require.ErrorIs(t, out.err, issuance.ErrIssuingRememberedBrowserDenied)
		assert.Nil(t, out.code)
	})

	t.Run("winning global disable commits before code insertion -> IssueAuthCodeTx declines", func(t *testing.T) {
		owner := createEligibleOTPUserOn(t, db)
		settings := createRememberedBrowserSettingsOn(t, db, true, 30)
		client := createOptionalCodeClientOn(t, db, true)
		now := time.Date(2026, 8, 21, 12, 0, 0, 0, time.UTC)
		pwdAt := now.Add(-45 * time.Minute)
		entry, secret := seedRememberedBrowserOn(t, db, owner, now.Add(-24*time.Hour), now.Add(29*24*time.Hour), sql.NullTime{}, "Chrome", "Linux")
		sess := seedMarkedOptionalSessionOn(t, db, owner, pwdAt, now.Add(-time.Minute), entry.ManagementID)
		input := buildMarkedCodeInput(t, false, owner, settings, client, sess, secret)

		policyTx, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), policyTx) })
		require.NoError(t, db.AcquireSettingsRow(ctx, policyTx, settings.ID))
		_, err = rememberedbrowser.ApplyPolicyTransitionTx(ctx, db, policyTx,
			rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30},
			rememberedbrowser.Policy{Enabled: false, LifetimeDays: 30})
		require.NoError(t, err)
		settings.RememberBrowserEnabled = false
		require.NoError(t, db.UpdateSettings(ctx, policyTx, settings))

		type issueOut struct {
			code *record.Code
			err  error
		}
		waiter := goBlocked(t, "IssueAuthCodeTx waiting behind policy disable", policyTx, func(reached func()) issueOut {
			reached()
			c, cErr := issuance.NewCodeIssuer(other).WithNow(func() time.Time { return now }).IssueAuthCodeTx(ctx, input)
			return issueOut{code: c, err: cErr}
		})
		waiter.requireBlocked(t)
		waiter.requireStillWaiting(t)

		require.NoError(t, db.CommitTransaction(ctx, policyTx))

		out := waiter.await(t)
		require.ErrorIs(t, out.err, issuance.ErrIssuingRememberedBrowserDenied)
		assert.Nil(t, out.code)
	})

	t.Run("winning client disallow commits before code insertion -> IssueAuthCodeTx declines", func(t *testing.T) {
		owner := createEligibleOTPUserOn(t, db)
		settings := createRememberedBrowserSettingsOn(t, db, true, 30)
		client := createOptionalCodeClientOn(t, db, true)
		now := time.Date(2026, 8, 21, 12, 0, 0, 0, time.UTC)
		pwdAt := now.Add(-45 * time.Minute)
		entry, secret := seedRememberedBrowserOn(t, db, owner, now.Add(-24*time.Hour), now.Add(29*24*time.Hour), sql.NullTime{}, "Chrome", "Linux")
		sess := seedMarkedOptionalSessionOn(t, db, owner, pwdAt, now.Add(-time.Minute), entry.ManagementID)
		input := buildMarkedCodeInput(t, true, owner, settings, client, sess, secret)

		clientTx, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), clientTx) })
		client.AllowRememberedBrowser = false
		require.NoError(t, db.UpdateClient(ctx, clientTx, client))

		type issueOut struct {
			code *record.Code
			err  error
		}
		waiter := goBlocked(t, "IssueAuthCodeTx waiting behind client disallow", clientTx, func(reached func()) issueOut {
			reached()
			c, cErr := issuance.NewCodeIssuer(other).WithNow(func() time.Time { return now }).IssueAuthCodeTx(ctx, input)
			return issueOut{code: c, err: cErr}
		})
		waiter.requireBlocked(t)
		waiter.requireStillWaiting(t)

		require.NoError(t, db.CommitTransaction(ctx, clientTx))

		out := waiter.await(t)
		require.ErrorIs(t, out.err, issuance.ErrIssuingRememberedBrowserDenied)
		assert.Nil(t, out.code)
	})

	t.Run("winning client rename commits before code insertion -> IssueAuthCodeTx returns ErrIssuingClientGone", func(t *testing.T) {
		owner := createEligibleOTPUserOn(t, db)
		settings := createRememberedBrowserSettingsOn(t, db, true, 30)
		client := createOptionalCodeClientOn(t, db, true)
		now := time.Date(2026, 8, 21, 12, 0, 0, 0, time.UTC)
		pwdAt := now.Add(-45 * time.Minute)
		entry, secret := seedRememberedBrowserOn(t, db, owner, now.Add(-24*time.Hour), now.Add(29*24*time.Hour), sql.NullTime{}, "Chrome", "Linux")
		sess := seedMarkedOptionalSessionOn(t, db, owner, pwdAt, now.Add(-time.Minute), entry.ManagementID)
		input := buildMarkedCodeInput(t, true, owner, settings, client, sess, secret)

		renameTx, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), renameTx) })
		_, err = db.SetClientIdentifier(ctx, renameTx, client.ID, client.ClientIdentifier+"-renamed")
		require.NoError(t, err)

		type issueOut struct {
			code *record.Code
			err  error
		}
		waiter := goBlocked(t, "IssueAuthCodeTx waiting behind client rename", renameTx, func(reached func()) issueOut {
			reached()
			c, cErr := issuance.NewCodeIssuer(other).WithNow(func() time.Time { return now }).IssueAuthCodeTx(ctx, input)
			return issueOut{code: c, err: cErr}
		})
		waiter.requireBlocked(t)
		waiter.requireStillWaiting(t)

		require.NoError(t, db.CommitTransaction(ctx, renameTx))

		out := waiter.await(t)
		require.ErrorIs(t, out.err, issuance.ErrIssuingClientGone)
		assert.Nil(t, out.code)
	})

	t.Run("session lock wait crosses entry expiry -> IssueAuthCodeTx samples clock after waits and declines", func(t *testing.T) {
		owner := createEligibleOTPUserOn(t, db)
		settings := createRememberedBrowserSettingsOn(t, db, true, 30)
		client := createOptionalCodeClientOn(t, db, true)
		createdAt := time.Date(2026, 8, 20, 12, 0, 0, 0, time.UTC)
		expiresAt := createdAt.Add(24 * time.Hour)
		beforeExpiry := expiresAt.Add(-time.Second)
		pwdAt := beforeExpiry.Add(-45 * time.Minute)

		entry, secret := seedRememberedBrowserOn(t, db, owner, createdAt, expiresAt, sql.NullTime{}, "Chrome", "Linux")
		sess := seedMarkedOptionalSessionOn(t, db, owner, pwdAt, beforeExpiry.Add(-time.Minute), entry.ManagementID)
		input := buildMarkedCodeInput(t, false, owner, settings, client, sess, secret)

		var clockNano atomic.Int64
		clockNano.Store(beforeExpiry.UnixNano())
		sampleClock := func() time.Time { return time.Unix(0, clockNano.Load()).UTC() }

		holderTx, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), holderTx) })
		held, err := db.AcquireUserSessionRow(ctx, holderTx, sess.SessionIdentifier)
		require.NoError(t, err)
		require.True(t, held)

		type issueOut struct {
			code *record.Code
			err  error
		}
		waiter := goBlocked(t, "IssueAuthCodeTx waiting on session row lock", holderTx, func(reached func()) issueOut {
			reached()
			c, cErr := issuance.NewCodeIssuer(other).WithNow(sampleClock).IssueAuthCodeTx(ctx, input)
			return issueOut{code: c, err: cErr}
		})
		waiter.requireBlocked(t)
		waiter.requireStillWaiting(t)

		// Advance clock to exact expiry before releasing the session row lock.
		clockNano.Store(expiresAt.UnixNano())
		require.NoError(t, db.CommitTransaction(ctx, holderTx))

		out := waiter.await(t)
		require.ErrorIs(t, out.err, issuance.ErrIssuingRememberedBrowserDenied)
		assert.Nil(t, out.code)
	})
}
