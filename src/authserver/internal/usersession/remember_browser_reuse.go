package usersession

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/core/errs"
)

var (
	// ErrRememberedBrowserReuseDeclined is returned by BindUserSessionWithReuse when the user and
	// session remain valid and current, but locked remembered-browser optional reuse is denied
	// (strict client, policy disabled or shortened, insecure transport, entry
	// forgotten/expired/mismatched, missing cookie, moved OTP configuration generation, locked
	// authenticator, or invalid adopted snapshot). No session or remembered-browser writes commit
	// (#1172 decision 6).
	ErrRememberedBrowserReuseDeclined = errors.New("remembered-browser optional reuse declined under lock")

	// ErrRememberedBrowserUserDisabled is returned by BindUserSessionWithReuse when the locked
	// user row is disabled while the session is otherwise live. Callers audit user_disabled and
	// return access_denied without writing to the session (#1172 decision 6).
	ErrRememberedBrowserUserDisabled = errors.New("user disabled under lock during remembered-browser reuse")

	// ErrRememberedBrowserSessionInvalid is returned by BindUserSessionWithReuse when the locked
	// session row is gone, foreign, expired (including max_age), missing auth_time, or behind the
	// user's auth_state_generation. Interactive callers restart at level 1 and silent callers
	// answer login_required (#1172 decision 6).
	ErrRememberedBrowserSessionInvalid = errors.New("user session invalid under lock during remembered-browser reuse")
)

// RememberedBrowserReuse carries the presented cookie secret, adopted ceremony snapshot, optional
// max_age, and trusted sign-in policy verified under lock inside BindUserSessionWithReuse (#1169
// decisions 3, 6, 7 and 10, #1172 decision 6).
type RememberedBrowserReuse struct {
	SettingsID      int64
	Policy          rememberbrowser.SignInPolicy
	AuthContext     ceremony.AuthContext
	PresentedSecret rememberedbrowser.Secret
	RequestedMaxAge *int64
}

func (r *RememberedBrowserReuse) active() bool {
	return r != nil && r.SettingsID > 0
}

// confirmRememberedBrowserReuseTx evaluates #1169's ConfirmSkipReuseTx and #1168's PurposeReuse
// against the locked user, settings, client, remembered-browser entry, and user session inside the
// caller's transaction after all lock waits have passed and now has been sampled (#1169 decisions
// 3, 6, 7 and 10, #1172 decision 6). Reuse writes nothing to remembered_browsers and produces no
// last-use update.
func confirmRememberedBrowserReuseTx(tx *sql.Tx, locks rememberedbrowser.AcquiredLocks,
	lockedEntry rememberedbrowser.LockedEntry, userID int64, userSession *record.UserSession,
	reuse *RememberedBrowserReuse, registry *signinmethods.Registry, now time.Time) (bool, error) {

	if !reuse.active() {
		return false, nil
	}
	user := locks.User(userID)
	if user == nil || locks.Settings == nil || locks.Client == nil || userSession == nil {
		return false, nil
	}
	lockedPolicy := rememberedbrowser.Policy{
		Enabled:      locks.Settings.RememberBrowserEnabled,
		LifetimeDays: locks.Settings.RememberBrowserLifetimeDays,
	}
	if err := lockedPolicy.Validate(); err != nil {
		return false, nil
	}

	reuseRes, err := rememberedbrowser.ConfirmSkipReuseTx(tx, locks, lockedEntry, rememberedbrowser.SkipReuseRequest{
		UserID:           userID,
		Policy:           lockedPolicy,
		ClientAllowed:    locks.Client.AllowRememberedBrowser,
		ReuseAllowed:     true,
		Purpose:          rememberedbrowser.SkipPurposeOptionalTOTPSignIn,
		Ceremony:         rememberedbrowser.CeremonyActive,
		OTPSetupRequired: reuse.AuthContext.OTPKeyURL != "",
		Session:          userSession,
		SessionStale:     false,
		RequestedMaxAge:  reuse.RequestedMaxAge,
		PresentedSecret:  reuse.PresentedSecret,
		Now:              now,
	})
	if err != nil {
		return false, err
	}
	if !reuseRes.Confirmed {
		return false, nil
	}

	acCopy := reuse.AuthContext
	policyDecision := reuse.Policy.WithDefaultRegistry(registry).Evaluate(rememberbrowser.EvaluationInput{
		Purpose:          rememberbrowser.PurposeReuse,
		Now:              now,
		Settings:         locks.Settings,
		Client:           locks.Client,
		AuthContext:      &acCopy,
		User:             user,
		Session:          userSession,
		OTPSetupRequired: acCopy.OTPKeyURL != "",
		Entry: rememberbrowser.EntryEvidence{
			Present:               !reuse.PresentedSecret.IsZero(),
			Valid:                 true,
			UserID:                user.ID,
			MatchesSessionBinding: true,
		},
	})
	return policyDecision.Allowed, nil
}

// BindUserSessionWithReuse bumps an existing remembered-browser marked optional session for an
// interactive (/auth/completed) or silent (prompt=none) SSO reuse only after verifying PurposeReuse
// and ConfirmSkipReuseTx under decision 5's lock order (#1169 decisions 3, 6, 7 and 10, #1172
// decision 6):
//
//  1. AcquireLocksTx: owning user (FOR UPDATE) -> settings (shared) -> client (policy shared).
//  2. AcquireEntryLockTx: exact presented remembered-browser entry (FOR UPDATE) before the session.
//  3. AcquireUserSessionRow + GetUserSessionBySessionIdentifier: exclusive session lock followed by
//     first ordinary read so MySQL REPEATABLE READ observes every committed change after waits.
//  4. Sample the clock once after all waits have passed.
//  5. Check session existence/ownership/validity (ErrRememberedBrowserSessionInvalid), user enabled
//     (ErrRememberedBrowserUserDisabled), auth_state_generation (ErrRememberedBrowserSessionInvalid),
//     staleAuthentication against AdoptedAuthTime (ErrStaleAuthentication), and ConfirmSkipReuseTx +
//     PurposeReuse (ErrRememberedBrowserReuseDeclined).
//  6. Update only LastAccessed, IPAddress (when non-empty), and client association rows, preserving
//     the session's proof, association, and generations untouched and never updating
//     remembered_browsers.last_used_at or expires_at.
func (u *Manager) BindUserSessionWithReuse(ctx context.Context, sessionIdentifier string, clientID int64,
	authentication Authentication, ipAddress string, reuse *RememberedBrowserReuse) (*record.UserSession, error) {

	if authentication.UserID <= 0 || !reuse.active() {
		return nil, errs.WithStack(ErrRememberedBrowserReuseDeclined)
	}

	var bumped *record.UserSession
	err := data.RunInTransactionRetryingConflict(ctx, u.database, func(tx *sql.Tx) error {
		locks, lockErr := rememberedbrowser.AcquireLocksTx(ctx, u.database, tx, rememberedbrowser.LockRequest{
			UserIDs:    []int64{authentication.UserID},
			SettingsID: reuse.SettingsID,
			ClientID:   clientID,
			Registry:   u.registryOrDefault(),
		})
		if lockErr != nil {
			return lockErr
		}
		if locks.Settings != nil {
			if _, policyErr := u.registryOrDefault().ResolveClientPolicy(ctx, locks.Settings, locks.Client); policyErr != nil {
				return policyErr
			}
		}
		lockedEntry, lockErr := rememberedbrowser.AcquireEntryLockTx(ctx, u.database, tx, locks, authentication.UserID, reuse.PresentedSecret)
		if lockErr != nil {
			return lockErr
		}

		live, err := u.database.AcquireUserSessionRow(ctx, tx, sessionIdentifier)
		if err != nil {
			return err
		}
		if !live {
			return errs.WithStack(ErrRememberedBrowserSessionInvalid)
		}
		userSession, err := u.database.GetUserSessionBySessionIdentifier(ctx, tx, sessionIdentifier)
		if err != nil {
			return err
		}
		if userSession == nil || userSession.UserID != authentication.UserID {
			return errs.WithStack(ErrRememberedBrowserSessionInvalid)
		}

		// Sample once after all lock waits (including AcquireUserSessionRow) have passed (#1169
		// decision 10, #1172 decision 6).
		utcNow := u.currentTime()

		if locks.Settings == nil {
			return errs.WithStack(ErrRememberedBrowserReuseDeclined)
		}
		idleTimeout, maxLifetime := locks.Settings.UserSessionLifetimes(userSession)
		if userSession.AuthTime.IsZero() || !userSession.IsValid(utcNow, idleTimeout, maxLifetime, reuse.RequestedMaxAge) {
			return errs.WithStack(ErrRememberedBrowserSessionInvalid)
		}

		user := locks.User(authentication.UserID)
		if user == nil {
			return errs.Errorf("user %v not found", authentication.UserID)
		}
		if !user.Enabled {
			return errs.WithStack(ErrRememberedBrowserUserDisabled)
		}
		if userSession.AuthStateGeneration != user.AuthStateGeneration {
			return errs.WithStack(ErrRememberedBrowserSessionInvalid)
		}
		if staleAuthentication(userSession, authentication) {
			return errs.WithStack(ErrStaleAuthentication)
		}
		if locks.Client == nil {
			return errs.WithStack(ErrRememberedBrowserReuseDeclined)
		}

		confirmed, reuseErr := confirmRememberedBrowserReuseTx(tx, locks, lockedEntry, authentication.UserID, userSession, reuse, u.registryOrDefault(), utcNow)
		if reuseErr != nil {
			return reuseErr
		}
		if !confirmed {
			return errs.WithStack(ErrRememberedBrowserReuseDeclined)
		}

		if err = u.database.UserSessionLoadClients(ctx, tx, userSession); err != nil {
			return err
		}

		userSession.LastAccessed = utcNow
		if ipAddress != "" {
			userSession.IPAddress = ipAddress
		}

		clientFound := false
		for i, c := range userSession.Clients {
			if c.ClientID == clientID {
				userSession.Clients[i].LastAccessed = utcNow
				clientFound = true
				break
			}
		}
		if !clientFound {
			userSession.Clients = append(userSession.Clients, record.UserSessionClient{
				Started:      utcNow,
				LastAccessed: utcNow,
				ClientID:     clientID,
			})
		}

		if err = u.database.UpdateUserSession(ctx, tx, userSession); err != nil {
			return err
		}

		for _, client := range userSession.Clients {
			if client.ID > 0 {
				if err = u.database.UpdateUserSessionClient(ctx, tx, &client); err != nil {
					return err
				}
			} else {
				client.UserSessionID = userSession.ID
				if err = u.database.CreateUserSessionClient(ctx, tx, &client); err != nil {
					return err
				}
			}
		}

		bumped = userSession
		return nil
	})
	if err != nil {
		return nil, err
	}
	return bumped, nil
}
