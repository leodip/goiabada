package usersession

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/core/errs"
)

// ErrRememberedBrowserSkipDeclined is returned by StartNewUserSessionWithSkip and
// BindUserSessionWithSkip when the locked remembered-browser skip confirmation fails (for example,
// the entry was revoked or expired before bind, the presented cookie no longer matches, the
// session cannot be associated, or deployment/client/user policy changed under lock). The binding
// transaction rolls back with no session or remembered-browser writes so the caller can fall back
// to ordinary factor selection (#1172 decision 5).
var ErrRememberedBrowserSkipDeclined = errors.New("remembered-browser skip declined under lock")

// RememberedBrowserSkip carries the consumed single-use provisional skip reference, freshly
// presented cookie secret, ceremony attempt snapshot, and trusted sign-in policy to confirm under
// lock inside a session binding transaction (#1169 decisions 6, 7 and 10, #1172 decisions 4 and 5).
type RememberedBrowserSkip struct {
	SettingsID      int64
	Policy          rememberbrowser.SignInPolicy
	AuthContext     ceremony.AuthContext
	Reference       rememberedbrowser.SkipReference
	PresentedSecret rememberedbrowser.Secret
}

func (s *RememberedBrowserSkip) active() bool {
	return s != nil && s.SettingsID > 0
}

// confirmRememberedBrowserSkipTx evaluates #1168's PurposeNewSkip policy and #1169's
// ConfirmNewSkipTx against the locked user, settings, client, and remembered-browser row inside
// the caller's transaction after all lock waits have passed and now has been sampled (#1169
// decisions 6, 7 and 10, #1172 decision 5).
//
// Any refusal (policy or client change, insecure transport, moved generations, disabled or locked
// authenticator, expired 30-minute password cap, revoked/expired/mismatched entry, or cookie
// mismatch) returns (NewSkipResult{Confirmed: false}, nil) with zero writes so the caller rolls
// back the binding transaction and falls back to ordinary factor selection.
func confirmRememberedBrowserSkipTx(tx *sql.Tx, locks rememberedbrowser.AcquiredLocks,
	lockedEntry rememberedbrowser.LockedEntry, userID int64, skip *RememberedBrowserSkip,
	registry *signinmethods.Registry, now time.Time) (rememberedbrowser.NewSkipResult, error) {

	if !skip.active() {
		return rememberedbrowser.NewSkipResult{}, nil
	}
	signingInUser := locks.User(userID)
	if signingInUser == nil || locks.Settings == nil || locks.Client == nil {
		return rememberedbrowser.NewSkipResult{}, nil
	}

	policyDecision := skip.Policy.WithDefaultRegistry(registry).Evaluate(rememberbrowser.EvaluationInput{
		Purpose:          rememberbrowser.PurposeNewSkip,
		Now:              now,
		Settings:         locks.Settings,
		Client:           locks.Client,
		AuthContext:      &skip.AuthContext,
		User:             signingInUser,
		OTPSetupRequired: false,
		Entry: rememberbrowser.EntryEvidence{
			Present: true,
			Valid:   true,
			UserID:  signingInUser.ID,
		},
	})
	if !policyDecision.Allowed {
		return rememberedbrowser.NewSkipResult{}, nil
	}

	if skip.AuthContext.Level1VerifiedAt == nil || skip.AuthContext.Level1VerifiedAt.IsZero() {
		return rememberedbrowser.NewSkipResult{}, nil
	}

	lockedPolicy := rememberedbrowser.Policy{
		Enabled:      locks.Settings.RememberBrowserEnabled,
		LifetimeDays: locks.Settings.RememberBrowserLifetimeDays,
	}
	if err := lockedPolicy.Validate(); err != nil {
		return rememberedbrowser.NewSkipResult{}, nil
	}

	return rememberedbrowser.ConfirmNewSkipTx(tx, locks, lockedEntry, rememberedbrowser.NewSkipRequest{
		UserID:        userID,
		Policy:        lockedPolicy,
		ClientAllowed: locks.Client.AllowRememberedBrowser,
		Proof: rememberedbrowser.SkipProof{
			Purpose:             rememberedbrowser.SkipPurposeOptionalTOTPSignIn,
			Ceremony:            rememberedbrowser.CeremonyActive,
			PasswordVerifiedAt:  *skip.AuthContext.Level1VerifiedAt,
			OTPSetupRequired:    false,
			AuthStateGeneration: skip.AuthContext.Level1AuthStateGeneration,
			Level2Generation:    skip.AuthContext.Level1Level2Generation,
		},
		Reference:       skip.Reference,
		PresentedSecret: skip.PresentedSecret,
		Now:             now,
	})
}

// StartNewUserSessionWithSkip composes StartNewUserSession with a locked remembered-browser new
// skip inside the same database transaction (#1169 decisions 6, 7 and 10, #1172 decisions 4 and 5).
//
// On every participating attempt it acquires locks in order before any ordinary read or session
// lock: signing-in user (with Level2Evidence recheck via AcquireLocksTx) -> settings (shared) -> client
// (shared) -> exact remembered-browser entry (AcquireEntryLockTx) -> any replaced session lock
// (AcquireUserSessionRow), verifies staleAuthentication, samples the clock once after all waits,
// and confirms PurposeNewSkip and ConfirmNewSkipTx. On confirmation it stamps level2_optional,
// canonical "pwd remembered_browser", password auth_time, and RememberedBrowserManagementID onto
// the new session in one transaction. On decline it returns ErrRememberedBrowserSkipDeclined and
// rolls back with zero writes. Any transient NewSkipResult is discarded on retry, rollback, failed
// commit, or uncertain commit.
func (u *Manager) StartNewUserSessionWithSkip(ctx context.Context, clientID int64, authentication Authentication,
	authStateGeneration int64, level2Generation *int64, device Device, ipAddress string,
	replacing *record.UserSession, settings *record.Settings,
	skip *RememberedBrowserSkip) (*record.UserSession, []Removal, rememberedbrowser.NewSkipResult, error) {

	sess, removed, _, skipRes, err := u.startNewUserSession(ctx, clientID, authentication, authStateGeneration,
		level2Generation, device, ipAddress, replacing, settings, nil, skip)
	return sess, removed, skipRes, err
}

// BindUserSessionWithSkip composes BindUserSession with a locked remembered-browser new skip inside
// the same database transaction (#1169 decisions 6, 7 and 10, #1172 decisions 4 and 5).
//
// It requires replace == true (a fresh password reauthentication) and acquires locks in order
// before any ordinary read or session lock: signing-in user (with Level2Evidence recheck via
// AcquireLocksTx) -> settings (shared) -> client (shared) -> exact remembered-browser entry
// (AcquireEntryLockTx) -> reused session lock (AcquireUserSessionRow), verifies ownership and
// staleAuthentication, samples the clock once after all waits, and confirms PurposeNewSkip and
// ConfirmNewSkipTx. On confirmation it writes level2_optional, canonical "pwd remembered_browser",
// password auth_time, KeepSignedIn, optional Level2Generation promotion, and the exact session
// association via BindSessionAssociationTx in one transaction. On decline it returns
// ErrRememberedBrowserSkipDeclined and rolls back with zero writes. Any transient NewSkipResult is
// discarded on retry, rollback, failed commit, or uncertain commit.
func (u *Manager) BindUserSessionWithSkip(ctx context.Context, sessionIdentifier string, clientID int64,
	authentication Authentication, replace bool, level2Generation *int64, ipAddress string,
	skip *RememberedBrowserSkip) (*record.UserSession, rememberedbrowser.NewSkipResult, error) {

	if !replace {
		return nil, rememberedbrowser.NewSkipResult{}, errs.WithStack(ErrRememberedBrowserSkipDeclined)
	}
	if authentication.Level1AuthTime == nil || authentication.Level1AuthTime.IsZero() {
		return nil, rememberedbrowser.NewSkipResult{}, errs.New("no level 1 proof instant captured; refusing to replace a session's authentication with a password_auth_time that would be invented")
	}
	sess, _, skipRes, err := u.bindUserSession(ctx, sessionIdentifier, clientID, authentication, replace,
		level2Generation, ipAddress, nil, skip)
	return sess, skipRes, err
}
