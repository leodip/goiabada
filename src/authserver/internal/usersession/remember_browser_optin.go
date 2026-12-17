package usersession

import (
	"context"
	"database/sql"
	"time"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/core/errs"
)

// RememberedBrowserOptIn carries the consumed single-use opt-in evidence, immutable authorization
// request, trusted sign-in policy, and optional pre-transaction predecessor hint to compose into a
// session binding transaction (#1169 decisions 5, 7 and 10, #1172 decisions 3, 4 and 5).
//
// When SuppressCreation is true (for example, after a pre-transaction predecessor lookup error),
// the bind still enforces the post-wait 30-minute password cap and unmodified session lifetime
// checks under lock, but skips remembered_browsers entry locking, rotation, and creation so
// genuine OTP finishes normally without remembering when proof remains valid.
type RememberedBrowserOptIn struct {
	SettingsID       int64
	Policy           rememberbrowser.SignInPolicy
	Request          ceremony.Request
	OptIn            *ceremony.RememberBrowserOptIn
	Predecessor      rememberedbrowser.PredecessorHint
	SuppressCreation bool
	BrowserName      string
	BrowserOS        string
}

func (o *RememberedBrowserOptIn) active() bool {
	return o != nil && o.OptIn != nil && o.SettingsID > 0
}

// confirmRememberedBrowserOptInTx evaluates FreezeMaxDays against the locked settings and client
// rows, bounds the duration by min(frozen, displayed, accepted, lockedCurrent), reconstructs
// CreationProof from the accepted opt-in evidence and active ceremony, and delegates to
// rememberedbrowser.ConfirmOptInTx inside the caller's locked binding transaction (#1172 decisions
// 3 and 5).
//
// Declined opt-ins (suppressed creation, disallowed client/settings, insecure transport, expired
// password proof, moved generations, or a predecessor that disappeared/changed/expired before now)
// return (OptInResult{Created: false}, nil) with zero remembered-browser writes so genuine OTP
// sign-in completes normally.
func confirmRememberedBrowserOptInTx(ctx context.Context, db userSessionManagerDatabase, tx *sql.Tx,
	locks rememberedbrowser.AcquiredLocks, lockedEntries rememberedbrowser.LockedOptInEntries,
	userID int64, optIn *RememberedBrowserOptIn, registry *signinmethods.Registry, now time.Time) (rememberedbrowser.OptInResult, error) {

	if !optIn.active() || optIn.SuppressCreation {
		return rememberedbrowser.OptInResult{}, nil
	}
	if optIn.Request.HasPromptValue("none") {
		return rememberedbrowser.OptInResult{}, nil
	}
	signingInUser := locks.User(userID)
	if signingInUser == nil {
		return rememberedbrowser.OptInResult{}, nil
	}
	if optIn.Request.IDTokenHintSub != "" && signingInUser.Subject != optIn.Request.IDTokenHintSub {
		return rememberedbrowser.OptInResult{}, nil
	}

	freeze := optIn.Policy.WithDefaultRegistry(registry).FreezeMaxDays(locks.Settings, locks.Client, optIn.Request)
	if !freeze.Allowed {
		return rememberedbrowser.OptInResult{}, nil
	}

	boundedDays, ok := optIn.OptIn.BoundedLifetimeDays(optIn.Request.RememberBrowserMaxDays, freeze.LifetimeDays)
	if !ok {
		return rememberedbrowser.OptInResult{}, nil
	}

	proof := rememberedbrowser.CreationProof{
		ExplicitOptIn:       true,
		Kind:                rememberedbrowser.ProofKind(optIn.OptIn.ProofKind),
		Ceremony:            rememberedbrowser.CeremonyActive,
		PasswordVerifiedAt:  optIn.OptIn.PasswordVerifiedAt,
		OTPVerifiedAt:       optIn.OptIn.OTPVerifiedAt,
		OTPSetupRequired:    false,
		AuthStateGeneration: optIn.OptIn.AuthStateGeneration,
		Level2Generation:    optIn.OptIn.Level2Generation,
	}

	return rememberedbrowser.ConfirmOptInTx(ctx, db, tx, locks, lockedEntries, rememberedbrowser.OptInRequest{
		UserID: userID,
		Policy: rememberedbrowser.Policy{
			Enabled:      locks.Settings.RememberBrowserEnabled,
			LifetimeDays: locks.Settings.RememberBrowserLifetimeDays,
		},
		ClientAllowed:        locks.Client.AllowRememberedBrowser,
		FrozenLifetimeDays:   optIn.Request.RememberBrowserMaxDays,
		AcceptedLifetimeDays: boundedDays,
		Proof:                proof,
		Predecessor:          optIn.Predecessor,
		BrowserName:          optIn.BrowserName,
		BrowserOS:            optIn.BrowserOS,
		Now:                  now,
	})
}

// StartNewUserSessionWithOptIn composes StartNewUserSession with a locked remembered-browser
// opt-in inside the same database transaction (#1169 decisions 5, 7 and 10, #1172 decisions 3, 4
// and 5).
//
// On every participating attempt it acquires locks in order before any ordinary read or session
// lock: involved users in ascending ID order with Level2Evidence recheck (AcquireLocksTx) -> settings
// (shared) -> client (shared) -> predecessor and owner entries (AcquireOptInEntriesTx) -> any
// replaced session lock (AcquireUserSessionRow), then samples the clock once after all waits,
// enforces the 30-minute level-1 proof cap (ErrLevel1ProofExpired), and runs FreezeMaxDays and
// ConfirmOptInTx alongside session creation and sweeps in one transaction. When
// optIn.SuppressCreation is true, it locks only the signing-in user (with Level2Evidence recheck) and
// any replaced session, still enforces the post-wait password cap, and skips remembered_browsers
// locking and ConfirmOptInTx. Any transient OptInResult is discarded on retry, rollback, failed
// commit, or uncertain commit.
func (u *Manager) StartNewUserSessionWithOptIn(ctx context.Context, clientID int64, authentication Authentication,
	authStateGeneration int64, level2Generation *int64, device Device, ipAddress string,
	replacing *record.UserSession, settings *record.Settings,
	optIn *RememberedBrowserOptIn) (*record.UserSession, []Removal, rememberedbrowser.OptInResult, error) {

	sess, removed, optInRes, _, err := u.startNewUserSession(ctx, clientID, authentication, authStateGeneration, level2Generation,
		device, ipAddress, replacing, settings, optIn, nil)
	return sess, removed, optInRes, err
}

// BindUserSessionWithOptIn composes BindUserSession with a locked remembered-browser opt-in inside
// the same database transaction (#1169 decisions 5, 7 and 10, #1172 decisions 3, 4 and 5).
//
// On every participating attempt it acquires locks in order before any ordinary read or session
// lock: involved users in ascending ID order with Level2Evidence recheck (AcquireLocksTx) -> settings
// (shared) -> client (shared) -> predecessor and owner entries (AcquireOptInEntriesTx) -> reused
// session lock (AcquireUserSessionRow), verifies ownership and staleAuthentication, samples the
// clock once after all waits, enforces the 30-minute level-1 proof cap (ErrLevel1ProofExpired) and
// unmodified session lifetimes (ErrRememberedBrowserSessionInvalid), and runs FreezeMaxDays and
// ConfirmOptInTx alongside the session update, optional Level2Generation promotion, obsolete
// association clearing, and client write in one transaction. When optIn.SuppressCreation is true,
// it locks only the signing-in user (with Level2Evidence recheck), settings (shared), and the reused
// session, still enforces the post-wait password cap and unmodified session lifetimes, and skips
// client/remembered_browsers locking and ConfirmOptInTx. Any transient OptInResult is discarded on
// retry, rollback, failed commit, or uncertain commit.
func (u *Manager) BindUserSessionWithOptIn(ctx context.Context, sessionIdentifier string, clientID int64,
	authentication Authentication, replace bool, level2Generation *int64, ipAddress string,
	optIn *RememberedBrowserOptIn) (*record.UserSession, rememberedbrowser.OptInResult, error) {

	if replace && (authentication.Level1AuthTime == nil || authentication.Level1AuthTime.IsZero()) {
		return nil, rememberedbrowser.OptInResult{}, errs.New("no level 1 proof instant captured; refusing to replace a session's authentication with a password_auth_time that would be invented")
	}
	sess, optInRes, _, err := u.bindUserSession(ctx, sessionIdentifier, clientID, authentication, replace, level2Generation, ipAddress, optIn, nil)
	return sess, optInRes, err
}
