package usersession

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/backchannel"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/authserver/internal/useragent"
	"github.com/leodip/goiabada/authserver/internal/uuid"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/hashutil"
)

// userSessionManagerDatabase is what the session manager needs: the session row and the clients
// it authorized, and the transaction that changes them together. The apps a removed session served
// are read for the logout tokens its removal sends (#784).
type userSessionManagerDatabase interface {
	backchannel.SessionDatabase

	AcquireUserRow(ctx context.Context, tx *sql.Tx, userID int64) error
	AcquireUserSessionRow(ctx context.Context, tx *sql.Tx, sessionIdentifier string) (bool, error)
	ClearUserSessionRememberedBrowserManagementID(ctx context.Context, tx *sql.Tx, userSessionID int64, userID int64) (bool, error)
	CreateRememberedBrowser(ctx context.Context, tx *sql.Tx, entry *record.RememberedBrowser, secretHash record.RememberedBrowserSecretHash) error
	CreateUserSession(ctx context.Context, tx *sql.Tx, userSession *record.UserSession) error
	CreateUserSessionClient(ctx context.Context, tx *sql.Tx, userSessionClient *record.UserSessionClient) error
	DeleteRememberedBrowserByUserIDAndManagementID(ctx context.Context, tx *sql.Tx, userID int64, managementID string) (bool, error)
	DeleteUserSession(ctx context.Context, tx *sql.Tx, userSessionID int64) error
	GetClientByIDForPolicyShare(ctx context.Context, tx *sql.Tx, clientID int64) (*record.Client, error)
	GetRememberedBrowserBySecretHashForUpdate(ctx context.Context, tx *sql.Tx, secretHash record.RememberedBrowserSecretHash) (*record.RememberedBrowser, error)
	GetRememberedBrowsersByUserIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) ([]record.RememberedBrowser, error)
	GetSettingsByIDForShare(ctx context.Context, tx *sql.Tx, settingsID int64) (*record.Settings, error)
	GetUserByID(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	GetUserByIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	GetUserSessionBySessionIdentifier(ctx context.Context, tx *sql.Tx, sessionIdentifier string) (*record.UserSession, error)
	GetUserSessionsByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]record.UserSession, error)
	PromoteUserSessionLevel2Generation(ctx context.Context, tx *sql.Tx, userSessionID int64, generation int64) error
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
	SetUserSessionRememberedBrowserManagementID(ctx context.Context, tx *sql.Tx, userSessionID int64, userID int64, managementID string) (bool, error)
	UpdateUserSession(ctx context.Context, tx *sql.Tx, userSession *record.UserSession) error
	UpdateUserSessionClient(ctx context.Context, tx *sql.Tx, userSessionClient *record.UserSessionClient) error
	UserSessionLoadClients(ctx context.Context, tx *sql.Tx, userSession *record.UserSession) error
}

// sessionCleanupTimeout bounds AbandonUserSession's delete once it is detached from the caller's
// cancellation. Ten seconds, this repository's one value for a bounded wait on a dependency in the
// request path.
const sessionCleanupTimeout = 10 * time.Second

// Manager creates, bumps and judges the user sessions a browser signs in to. It touches no HTTP:
// the browser session the new session is bound to, and the device cookie, are written by the
// caller (authflow.Completion, through the handler's per-request adapter).
type Manager struct {
	database userSessionManagerDatabase
	// now is the clock the manager stamps sessions with and judges validity against, a field so
	// a test can fix it, as sessionbackend's is (#872).
	now func() time.Time
	// registry recognizes level-2 proof methods during session merges; nil uses signinmethods.Default().
	registry *signinmethods.Registry
}

// currentTime reads the manager's clock in UTC, falling back to time.Now().UTC() when a struct
// literal in tests did not go through NewManager.
func (u *Manager) currentTime() time.Time {
	if u.now != nil {
		return u.now().UTC()
	}
	return time.Now().UTC()
}

// NewManager builds the manager over the database.
func NewManager(database userSessionManagerDatabase) *Manager {
	return &Manager{
		database: database,
		now:      func() time.Time { return time.Now().UTC() },
		registry: signinmethods.Default(),
	}
}

// WithRegistry configures the sign-in method registry used for session merge factor recognition;
// nil uses signinmethods.Default().
func (u *Manager) WithRegistry(registry *signinmethods.Registry) *Manager {
	if registry == nil {
		registry = signinmethods.Default()
	}
	u.registry = registry
	return u
}

func (u *Manager) registryOrDefault() *signinmethods.Registry {
	if u != nil && u.registry != nil {
		return u.registry
	}
	return signinmethods.Default()
}

// WithNow configures the clock the manager stamps sessions with and samples after lock waits;
// nil restores time.Now().UTC().
func (u *Manager) WithNow(now func() time.Time) *Manager {
	if now == nil {
		u.now = func() time.Time { return time.Now().UTC() }
	} else {
		u.now = now
	}
	return u
}

// HasValidUserSession reports whether userSession exists and may still be used: the two
// session lifetimes are the caller's settings, and requestedMaxAgeInSeconds is the client's
// max_age, nil when it sent none. It reads nothing from a context, so a caller that holds the
// settings passes the two values it means (#433).
func (u *Manager) HasValidUserSession(userSession *record.UserSession, idleTimeoutInSeconds int,
	maxLifetimeInSeconds int, requestedMaxAgeInSeconds *int64) bool {

	if userSession == nil {
		return false
	}
	return userSession.IsValid(u.currentTime(), idleTimeoutInSeconds, maxLifetimeInSeconds, requestedMaxAgeInSeconds)
}

// Authentication is what a sign-in writes onto the session it creates or binds to.
type Authentication struct {
	// UserID is the user who signed in, and the row Level2Evidence is checked on.
	UserID int64
	// AuthMethods and ACRLevel are the methods the sign-in claims and the level it reached.
	AuthMethods string
	ACRLevel    record.ACRLevel
	// AuthTime, when set, becomes the session's auth_time: the instant of the credential the sign-in
	// last entered, a code's when it entered one after the password.
	AuthTime *time.Time
	// Level1AuthTime, when set, becomes the session's password_auth_time: the instant the sign-in
	// verified its first-level proof. A new session requires it, and so does a replacing bind
	// (#542, #1109).
	Level1AuthTime *time.Time
	// KeepSignedIn is whether the user chose Yes to stay signed in at this password entry (#1107
	// decision 3, #1167). A password entered under Always or Never, or by an administrator, passes
	// false. Written on a new session and on a replacing bind; a non-replacing bind (single sign-on,
	// step-up, refresh) leaves the session's stored value alone.
	KeepSignedIn bool
	// Level2Evidence is the sign-in's claimed level-2 proof, checked on the user under the user's
	// row lock before anything is written (signinmethods.Level2Evidence.Recheck).
	Level2Evidence signinmethods.Level2Evidence
	// AdoptedAuthTime is the auth_time the session the ceremony adopted held when
	// /auth/authorize adopted it, copied from the ceremony's AuthContext by the reuse arm.
	// The bind compares it with the session's current auth_time under the row lock and
	// refuses the ceremony when the two no longer match: a session a newer sign-in has
	// reached since the adoption is not one this ceremony may still write, however many of
	// its methods it merges back (#538). Nil on every bind that adopted no session.
	AdoptedAuthTime *time.Time
	// FreshLevel1Method, when non-empty, names the level-1 method proved freshly in this ceremony
	// so existing locked settings reads can reject a method removed from level 1 concurrently
	// (#1110 decision 1).
	FreshLevel1Method string
}

// ErrSessionGone is returned by a bind or a bump that found no session under its row lock: a
// sign-out, a newer sign-in or the sweep removed it after the caller read it. /auth/completed starts
// the sign-in again, or a session of its own when the user has just authenticated, and prompt=none
// answers login_required.
var ErrSessionGone = errors.New("the user session is gone")

// ErrStaleAuthentication is returned by a bind or same-user replacement that refused to write onto
// or replace a session a newer authentication had already reached, the ordering rule applied under
// the session's row lock (#538, #1107). A transaction alone serialises two writes, but it does not
// decide which of two concurrent sign-ins the session should describe. staleAuthentication does: a
// ceremony refused there writes nothing -- not its level, not its methods, not its auth_time, not
// its password_auth_time, Stay signed in answer or OTP configuration generation -- and
// /auth/completed answers it with the "no longer active" page.
var ErrStaleAuthentication = errors.New("a newer authentication has already reached this session")

// ErrLevel1ProofExpired is returned by a participating remembered-browser session bind when the
// ceremony's trusted first-level proof timestamp has passed ceremony.Level1ProofMaxAge (30 minutes)
// at the single post-wait clock sample (#945 decision 5, #1172 decision 3, #1109 decision 5). The
// transaction rolls back with no session, predecessor rotation, or remembered-browser writes so
// completion restarts conditionally at level 1.
var ErrLevel1ProofExpired = errors.New("level 1 proof has exceeded the 30-minute cap")

// Removal is a session StartNewUserSession deleted, and why. Reason is the reason the caller's
// deleted_user_session event carries for it, one of audit's DeletedUserSessionReason values.
type Removal struct {
	Session record.UserSession
	Reason  string
	// LogoutDeliveries is a logout token for each app on the session with a back-channel logout URI,
	// read under the session's row before its deletion, when the session was still within its idle
	// timeout and maximum lifetime; nil otherwise. The caller hands it to the back-channel sender
	// after the commit, beside the audit event (#784 decision 1).
	LogoutDeliveries []backchannel.Delivery
}

// Device is the browser a sign-in starts a session on, as the HTTP side read it: the device cookie
// and the request's headers (#564 decision 4).
type Device struct {
	// Identifier is the device cookie's value, or a new one the caller minted. The session stores its
	// digest, never the value, and the same-device sweep compares digests.
	Identifier string
	// New is whether Identifier was minted for this sign-in, the browser presenting no device cookie
	// or one that does not parse. No earlier session can carry a new identifier, so the same-device
	// sweep matches nothing for it.
	New bool
	// Name, Type and OS are the display labels (useragent.Labels), shown to the user and never
	// compared (#281).
	Name string
	Type string
	OS   string
	// UserAgent is the raw User-Agent header, stored for display and bounded to the column's width
	// here (useragent.BoundRaw).
	UserAgent string
}

// StartNewUserSession creates a session for a completed authentication ceremony, in one
// transaction, and answers it. It writes nothing outside the database: binding the new session to
// the browser session (a conditional rotation of its identifier) and the device cookie are the
// caller's, after this returns, and a caller whose binding fails deletes the new row through
// AbandonUserSession.
//
// authStateGeneration comes from the AuthContext, so it is the generation the ceremony
// authenticated under rather than the user's current value. A ceremony that began before
// a credential change therefore produces a session on the superseded generation, which
// is rejected rather than silently carried forward (#106 decision 11).
//
// level2Generation is the same shape: the user's level-2 configuration generation as this
// ceremony observed it when it answered the level 2 question. Nil means the ceremony
// observed nothing, which writes 0, and for a brand new session that means it owes a
// level 2 re-prompt whenever the user's counter is already above 0. That is the
// fail-closed direction and the only one a nil can safely take (#242, #1109 decision 6).
//
// authentication.AuthTime is the instant this ceremony's last credential was accepted, captured by
// authflow.PasswordSubmission and overwritten by authflow.OTPSubmission. It becomes the session's
// AuthTime and so the auth_time claim, which OIDC Core 1.0 section 3.1.2.1 makes max_age's reference
// point: "the last time the End-User was actively authenticated by the OP". The browser owns the
// hops between the credential and this call, so the clock read here would be no such instant
// (#252 decision 8). Started and LastAccessed stay on now: they measure the session's own life.
// Nil or zero is refused before anything is written, never replaced by now. So is a nil or zero
// authentication.Level1AuthTime, what a removal of the level-2 method lowers auth_time to (#542).
// The transaction takes the user's row first, whatever the sign-in proved, so one user's concurrent
// sign-ins take turns: without it they deadlock on SQL Server, each waiting to read the session the
// other just wrote. authentication.Level2Evidence is checked on the user under that lock, so a
// session is never created claiming a level-2 proof from a credential a removal took away meanwhile
// (signinmethods.Level2Evidence.Recheck).
//
// device is the browser, recorded on the session by its identifier's digest and its labels, and
// refused when it has no identifier, whose digest every such browser would share. ipAddress is the
// browser's address as the caller read it, the session's one recorded address.
//
// The transaction deletes, besides creating the row:
//   - replacing, the session this sign-in replaces for the same user (the one the browser's cookie
//     named), or nil. A session of another user is refused: the cross-user handover terminates it
//     with revocation first and passes nil. Before creating or deleting anything, replacing is
//     locked and read to apply the authentication ordering rule (#538): when the committed row
//     already holds a newer authentication, nothing is written and ErrStaleAuthentication is
//     returned. A re-login replaces a session and revokes nothing: the replaced session's bound
//     refresh tokens stop, its offline grants survive (#133, #243).
//   - the user's other sessions recorded with the same device identifier.
//   - when the user would hold more than settings.MaxUserSessionsPerUser sessions with the new one, as
//     many of their other sessions as it takes (sessionsOverCap), reported as session_cap (#564
//     decision 5).
//
// Every row removed comes back with its reason, so the caller can audit each, and only when the
// transaction committed: every failure rolled them back. A removed session still within its idle
// timeout and maximum lifetime under settings, whatever its reason, comes back with the logout tokens for the apps it
// served, read under its row before its deletion; an expired one tells nobody (#784 decision 1). The
// user's subject, which the tokens name, is read before the transaction, so the transaction reads no
// users row while it holds a session's.
func (u *Manager) StartNewUserSession(ctx context.Context, clientID int64, authentication Authentication,
	authStateGeneration int64, level2Generation *int64, device Device, ipAddress string,
	replacing *record.UserSession, settings *record.Settings) (*record.UserSession, []Removal, error) {

	sess, removed, _, _, err := u.startNewUserSession(ctx, clientID, authentication, authStateGeneration,
		level2Generation, device, ipAddress, replacing, settings, nil, nil)
	return sess, removed, err
}

func (u *Manager) startNewUserSession(ctx context.Context, clientID int64, authentication Authentication,
	authStateGeneration int64, level2Generation *int64, device Device, ipAddress string,
	replacing *record.UserSession, settings *record.Settings,
	optIn *RememberedBrowserOptIn, skip *RememberedBrowserSkip) (*record.UserSession, []Removal, rememberedbrowser.OptInResult, rememberedbrowser.NewSkipResult, error) {

	userID := authentication.UserID
	if authentication.AuthTime == nil || authentication.AuthTime.IsZero() {
		return nil, nil, rememberedbrowser.OptInResult{}, rememberedbrowser.NewSkipResult{}, errs.New("no credential instant captured; refusing to mint a session whose auth_time would be invented")
	}
	if authentication.Level1AuthTime == nil || authentication.Level1AuthTime.IsZero() {
		return nil, nil, rememberedbrowser.OptInResult{}, rememberedbrowser.NewSkipResult{}, errs.New("no level 1 proof instant captured; refusing to mint a session whose password_auth_time would be invented")
	}
	if device.Identifier == "" {
		return nil, nil, rememberedbrowser.OptInResult{}, rememberedbrowser.NewSkipResult{}, errs.New("no device identifier given; refusing to record a device every such browser would share")
	}
	if replacing != nil && replacing.UserID != userID {
		return nil, nil, rememberedbrowser.OptInResult{}, rememberedbrowser.NewSkipResult{}, errs.Errorf("refusing to replace user session %v: it belongs to user %v, not %v",
			replacing.ID, replacing.UserID, userID)
	}

	optInActive := optIn.active()
	skipActive := skip.active()
	if optInActive && skipActive {
		return nil, nil, rememberedbrowser.OptInResult{}, rememberedbrowser.NewSkipResult{}, errs.New("remembered-browser opt-in and skip are mutually exclusive")
	}

	user, err := u.database.GetUserByID(ctx, nil, userID)
	if err != nil {
		return nil, nil, rememberedbrowser.OptInResult{}, rememberedbrowser.NewSkipResult{}, err
	}
	// No user is one deleted meanwhile, whose sessions went with the user: nothing to tell.
	subject := ""
	if user != nil {
		subject = user.Subject
	}

	var initialNow time.Time
	if !optInActive && !skipActive {
		initialNow = u.currentTime()
	}

	observedLevel2Generation := int64(0)
	if level2Generation != nil {
		observedLevel2Generation = *level2Generation
	}

	// The identifier is minted here, outside the transaction, so a rerun excludes the same row from
	// the sweep.
	userSession := &record.UserSession{
		SessionIdentifier: uuid.New(),
		Started:           initialNow,
		LastAccessed:      initialNow,
		IPAddress:         ipAddress,
		AuthMethods:       authentication.AuthMethods,
		ACRLevel:          authentication.ACRLevel,
		AuthTime:          authentication.AuthTime.UTC(),
		Level1AuthTime:    authentication.Level1AuthTime.UTC(),
		KeepSignedIn:      authentication.KeepSignedIn,
		UserID:            userID,
		DeviceName:        device.Name,
		DeviceType:        device.Type,
		DeviceOS:          device.OS,
		UserAgent:         useragent.BoundRaw(device.UserAgent),
		DeviceID:          deviceDigest(device.Identifier),

		AuthStateGeneration: authStateGeneration,
		Level2Generation:    observedLevel2Generation,
	}

	if clientID > 0 {
		userSession.Clients = append(userSession.Clients, record.UserSessionClient{
			Started:      initialNow,
			LastAccessed: initialNow,
			ClientID:     clientID,
		})
	}

	// One transaction, opened through RunInTransaction, which reruns the body after a deadlock
	// abort (#301). Each attempt collects its removals and opt-in outcome afresh and copies them
	// out only once the transaction answered nil, discarding any transient opt-in secret on every
	// retry, rollback, failed commit, or uncertain commit (#198, #1169 decision 6, #1172 decision 4).
	var removed []Removal
	var committedOptIn rememberedbrowser.OptInResult
	var committedSkip rememberedbrowser.NewSkipResult
	err = u.database.RunInTransaction(ctx, func(tx *sql.Tx) error {
		committedOptIn.Discard()
		committedOptIn = rememberedbrowser.OptInResult{}
		committedSkip.Discard()
		committedSkip = rememberedbrowser.NewSkipResult{}

		var removedThisAttempt []Removal
		var replacingLocked bool
		var attemptOptIn rememberedbrowser.OptInResult
		var attemptSkip rememberedbrowser.NewSkipResult
		attemptSucceeded := false
		defer func() {
			if !attemptSucceeded {
				attemptOptIn.Discard()
				attemptSkip.Discard()
			}
		}()

		if skipActive {
			userSession.RememberedBrowserManagementID = sql.NullString{}
		}

		var (
			locks         rememberedbrowser.AcquiredLocks
			lockedEntries rememberedbrowser.LockedOptInEntries
			lockedEntry   rememberedbrowser.LockedEntry
		)
		registry := u.registryOrDefault()
		switch {
		case optInActive:
			if optIn.SuppressCreation {
				// Predecessor discovery failed before opening the transaction, so entry locking,
				// rotation, and creation are suppressed. Keep the owning user lock (with
				// Level2Evidence recheck) before any replaced session lock so the post-wait level-1
				// proof cap check still runs while genuine OTP finishes normally if proof remains
				// valid (#1172 decisions 3 and 5).
				var lockErr error
				locks, lockErr = rememberedbrowser.AcquireLocksTx(ctx, u.database, tx, rememberedbrowser.LockRequest{
					UserIDs:              []int64{userID},
					Level2EvidenceUserID: userID,
					Level2Evidence:       authentication.Level2Evidence,
					Registry:             registry,
				})
				if lockErr != nil {
					return lockErr
				}
			} else {
				// Participating opt-in lock order (#1169 decisions 7 and 10, #1172 decision 5):
				// involved users ascending (with Level2Evidence recheck) -> settings -> client ->
				// predecessor and owner entries -> any replaced session lock.
				var lockErr error
				locks, lockErr = rememberedbrowser.AcquireLocksTx(ctx, u.database, tx, rememberedbrowser.LockRequest{
					UserIDs:              optIn.Predecessor.LockUserIDs(userID),
					SettingsID:           optIn.SettingsID,
					ClientID:             clientID,
					Level2EvidenceUserID: userID,
					Level2Evidence:       authentication.Level2Evidence,
					Registry:             registry,
				})
				if lockErr != nil {
					return lockErr
				}
				if locks.Settings != nil {
					lockedPolicy, policyErr := registry.ResolveClientPolicy(ctx, locks.Settings, locks.Client)
					if policyErr != nil {
						return policyErr
					}
					if authentication.FreshLevel1Method != "" &&
						!registry.FreshLevel1ProofAllowed(lockedPolicy.Usable, authentication.FreshLevel1Method, authentication.AuthMethods, locks.User(userID)) {
						return errs.WithStack(signinmethods.ErrFreshProofDisallowed)
					}
				}
				lockedEntries, lockErr = rememberedbrowser.AcquireOptInEntriesTx(ctx, u.database, tx, locks, userID, optIn.Predecessor)
				if lockErr != nil {
					return lockErr
				}
			}
		case skipActive:
			// Participating new-skip lock order (#1169 decisions 7 and 10, #1172 decision 5):
			// signing-in user (with Level2Evidence recheck) -> settings -> client ->
			// exact remembered-browser entry -> any replaced session lock.
			var lockErr error
			locks, lockErr = rememberedbrowser.AcquireLocksTx(ctx, u.database, tx, rememberedbrowser.LockRequest{
				UserIDs:              []int64{userID},
				SettingsID:           skip.SettingsID,
				ClientID:             clientID,
				Level2EvidenceUserID: userID,
				Level2Evidence:       authentication.Level2Evidence,
				Registry:             registry,
			})
			if lockErr != nil {
				return lockErr
			}
			if locks.Settings != nil {
				lockedPolicy, policyErr := registry.ResolveClientPolicy(ctx, locks.Settings, locks.Client)
				if policyErr != nil {
					return policyErr
				}
				if authentication.FreshLevel1Method != "" &&
					!registry.FreshLevel1ProofAllowed(lockedPolicy.Usable, authentication.FreshLevel1Method, authentication.AuthMethods, locks.User(userID)) {
					return errs.WithStack(signinmethods.ErrFreshProofDisallowed)
				}
			}
			lockedEntry, lockErr = rememberedbrowser.AcquireEntryLockTx(ctx, u.database, tx, locks, userID, skip.PresentedSecret)
			if lockErr != nil {
				return lockErr
			}
		case !authentication.Level2Evidence.Claimed:
			// The other arms take the user's row with what they check under it. Nothing is checked
			// here, and the row is still taken first, so the user's concurrent sign-ins take turns:
			// each one writes its session and then reads all of the user's, and on SQL Server those
			// reads wait on each other's uncommitted rows until the reruns run out.
			if acquireErr := u.database.AcquireUserRow(ctx, tx, userID); acquireErr != nil {
				return acquireErr
			}
		default:
			if authentication.Level2Evidence.Policy == nil && settings != nil {
				resolvedPolicy, policyErr := registry.ResolveUsablePolicy(ctx, settings)
				if policyErr != nil {
					return policyErr
				}
				if claimErr := authentication.Level2Evidence.RecheckWithPolicy(ctx, u.database, tx, userID, registry, resolvedPolicy.Usable); claimErr != nil {
					return claimErr
				}
			} else if claimErr := authentication.Level2Evidence.RecheckWithRegistry(ctx, u.database, tx, userID, registry); claimErr != nil {
				return claimErr
			}
		}

		// When replacing the browser's own session, apply the authentication ordering rule (#538)
		// against the committed row under its lock before creating or deleting anything: a newer
		// password entry may have reused and updated that session while this older entry was held
		// in the browser (for example, a kept session past the regular maximum reused by a newer
		// Yes entry, then reached by an older No entry).
		if replacing != nil {
			held, acquireErr := u.database.AcquireUserSessionRow(ctx, tx, replacing.SessionIdentifier)
			if acquireErr != nil {
				return acquireErr
			}
			if held {
				replacingLocked = true
				committed, getErr := u.database.GetUserSessionBySessionIdentifier(ctx, tx, replacing.SessionIdentifier)
				if getErr != nil {
					return getErr
				}
				if committed != nil && staleAuthentication(committed, authentication) {
					return errs.WithStack(ErrStaleAuthentication)
				}
			}
		}

		utcNow := initialNow
		if optInActive || skipActive {
			// Sample time once after all lock waits (including any replaced session wait) have
			// passed (#1169 decision 10, #1172 decision 5). Preserve the 30-minute password cap
			// through binding independently of whether opt-in or skip confirmation succeeds
			// (#945 decision 5, #1172 decision 3).
			utcNow = u.currentTime()
			if level1ProofExpired(authentication.Level1AuthTime, utcNow) {
				return errs.WithStack(ErrLevel1ProofExpired)
			}
			userSession.Started = utcNow
			userSession.LastAccessed = utcNow
			userSession.Clients[0].Started = utcNow
			userSession.Clients[0].LastAccessed = utcNow
		}
		if optInActive && !optIn.SuppressCreation {
			var optInErr error
			attemptOptIn, optInErr = confirmRememberedBrowserOptInTx(ctx, u.database, tx, locks, lockedEntries, userID, optIn, registry, utcNow)
			if optInErr != nil {
				return optInErr
			}
		}
		if skipActive {
			var skipErr error
			attemptSkip, skipErr = confirmRememberedBrowserSkipTx(tx, locks, lockedEntry, userID, skip, registry, utcNow)
			if skipErr != nil {
				return skipErr
			}
			if !attemptSkip.Confirmed {
				return errs.WithStack(ErrRememberedBrowserSkipDeclined)
			}
			userSession.ACRLevel = record.ACRLevel2Optional
			userSession.AuthMethods = ceremony.CanonicalRememberedBrowserMethods
			userSession.AuthTime = authentication.Level1AuthTime.UTC()
			userSession.Level1AuthTime = authentication.Level1AuthTime.UTC()
			userSession.RememberedBrowserManagementID = attemptSkip.SessionManagementID()
		}

		// remove deletes us, reading first the apps to tell when it is still valid: under its row, so
		// an app a ceremony adds to it at the same moment is either read or finds the session gone.
		remove := func(us record.UserSession, reason string) error {
			removal := Removal{Session: us, Reason: reason}
			idleTimeout, maxLifetime := settings.UserSessionLifetimes(&us)
			if subject != "" && us.IsValid(utcNow, idleTimeout, maxLifetime, nil) {
				held := replacing != nil && us.ID == replacing.ID && replacingLocked
				if !held {
					var acquireErr error
					held, acquireErr = u.database.AcquireUserSessionRow(ctx, tx, us.SessionIdentifier)
					if acquireErr != nil {
						return acquireErr
					}
				}
				if held {
					deliveries, deliveriesErr := backchannel.SessionDeliveries(ctx, u.database, tx, &us, subject)
					if deliveriesErr != nil {
						return deliveriesErr
					}
					removal.LogoutDeliveries = deliveries
				}
			}
			if deleteUserSessionErr := u.database.DeleteUserSession(ctx, tx, us.ID); deleteUserSessionErr != nil {
				return deleteUserSessionErr
			}
			removedThisAttempt = append(removedThisAttempt, removal)
			return nil
		}

		if createUserSessionErr := u.database.CreateUserSession(ctx, tx, userSession); createUserSessionErr != nil {
			return createUserSessionErr
		}

		// The association belongs to the row created just above, whose id no other caller holds, so
		// it cannot lose the (session, client) key to a concurrent insert (#249).
		for _, client := range userSession.Clients {
			client.UserSessionID = userSession.ID
			if createUserSessionClientErr := u.database.CreateUserSessionClient(ctx, tx, &client); createUserSessionClientErr != nil {
				return createUserSessionClientErr
			}
		}

		allUserSessions, getUserSessionsErr := u.database.GetUserSessionsByUserID(ctx, tx, userID)
		if getUserSessionsErr != nil {
			return getUserSessionsErr
		}

		// The same device is the same device identifier, compared by its digest; the User-Agent and
		// the address are recorded and never compared, since two browsers can send the same pair
		// (#564 decision 4). An empty stored identifier matches nothing. replacing is matched in this
		// read rather than deleted blindly, so a row already gone is not reported, and a row both
		// replaced and on this device is removed and reported once, as replaced (#564 decision 7).
		var kept []record.UserSession
		for _, us := range allUserSessions {
			if us.SessionIdentifier == userSession.SessionIdentifier {
				continue
			}
			var reason string
			switch {
			case replacing != nil && us.ID == replacing.ID:
				reason = audit.DeletedUserSessionReplacedBySignIn
			case !device.New && us.DeviceID != "" && us.DeviceID == userSession.DeviceID:
				reason = audit.DeletedUserSessionSameDevice
			default:
				kept = append(kept, us)
				continue
			}
			if removeErr := remove(us, reason); removeErr != nil {
				return removeErr
			}
		}

		// The cap counts what the two rules above left, and the new session, which is not among kept
		// and so is never chosen (#564 decision 5).
		for _, us := range sessionsOverCap(kept, utcNow, settings) {
			if removeErr := remove(us, audit.DeletedUserSessionSessionCap); removeErr != nil {
				return removeErr
			}
		}
		removed = removedThisAttempt
		committedOptIn = attemptOptIn
		committedSkip = attemptSkip
		attemptSucceeded = true
		return nil
	})
	if err != nil {
		committedOptIn.Discard()
		committedSkip.Discard()
		// ceiling: RunInTransaction cannot always tell whether a failed commit landed. When it did,
		// the row exists with no cookie naming it until the background worker's idle sweep removes
		// it, and the rows it swept are gone without their audit events; reporting them here would
		// audit deletions that may have rolled back. Revisit if the row ever becomes reachable by
		// something other than the cookie (#198).
		return nil, nil, rememberedbrowser.OptInResult{}, rememberedbrowser.NewSkipResult{}, err
	}

	return userSession, removed, committedOptIn, committedSkip, nil
}

// sessionsOverCap is which of others, the user's sessions besides the one a sign-in just created,
// go so that the user holds no more than settings.MaxUserSessionsPerUser sessions with the new one
// counted, and none when settings is nil or the cap is 0, no limit (#564 decision 5). Every stored session counts,
// expired ones the background job has not removed yet included.
//
// Expired sessions go first, those whose idle timeout or max lifetime has passed at now, and then
// the least recently accessed, the lower id breaking a tie, in that order within each group. Least
// recently accessed alone could end a session in use and keep a dead one, since a session past its
// max lifetime can have been used more recently than a valid one.
//
// others is complete: a sign-in holds the user's row from its start (startNewUserSession), so it
// counts the session of every sign-in of that user that committed before it.
func sessionsOverCap(others []record.UserSession, now time.Time, settings *record.Settings) []record.UserSession {
	if settings == nil || settings.MaxUserSessionsPerUser <= 0 {
		return nil
	}
	excess := len(others) + 1 - settings.MaxUserSessionsPerUser
	if excess <= 0 {
		return nil
	}

	expired := func(us *record.UserSession) bool {
		idleTimeout, maxLifetime := settings.UserSessionLifetimes(us)
		return !us.IsValid(now, idleTimeout, maxLifetime, nil)
	}
	candidates := slices.Clone(others)
	slices.SortStableFunc(candidates, func(a, b record.UserSession) int {
		if aExpired, bExpired := expired(&a), expired(&b); aExpired != bExpired {
			if aExpired {
				return -1
			}
			return 1
		}
		if c := a.LastAccessed.Compare(b.LastAccessed); c != 0 {
			return c
		}
		return cmp.Compare(a.ID, b.ID)
	})
	return candidates[:excess]
}

// AbandonUserSession deletes userSession, which StartNewUserSession committed, when binding it to
// the browser session failed, and returns cause unchanged: the ceremony failed for that reason and
// the caller must be told that one, not what this cleanup did. A cleanup that fails in turn is
// joined onto cause, so errors.Is still finds the original and the record says the row survived.
//
// The binding cannot join StartNewUserSession's transaction: RunInTransaction reruns its body after
// a deadlock abort, and a rerun of the rotation would write Set-Cookie twice. So it runs after the
// commit and is compensated here. Without this the row stayed, named by no cookie, in the admin
// console's session list until its idle timeout (#198).
//
// The delete runs on ctx's values but not its cancellation, because a disconnected client is both
// what cancels the request's context and why a browser-session write fails; it keeps the request id
// on its records, and is bounded by sessionCleanupTimeout since nothing else stops it (#386).
//
// ceiling: the rows StartNewUserSession swept committed with the new one, so a user whose binding
// fails is left with neither the session this ceremony created nor the ones it replaced, and signs
// in again. Revisit if the browser session store gains a two-phase write (#198).
func (u *Manager) AbandonUserSession(ctx context.Context, userSession *record.UserSession, cause error) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sessionCleanupTimeout)
	defer cancel()

	if err := u.database.DeleteUserSession(ctx, nil, userSession.ID); err != nil {
		return errs.Join(cause, errs.Wrap(err,
			"unable to delete the user session left behind by a failed browser session write"))
	}
	return cause
}

// deviceDigest is what a session stores of a device identifier: its SHA-256, so a database read
// does not hand out a value a browser could present.
func deviceDigest(identifier string) string {
	return hashutil.HashString(identifier)
}

// BumpUserSession updates an existing session's last accessed time and client list.
// It also handles ACR/AMR step-up authentication scenarios.
//
// Step-up authentication occurs when a user with an existing session (e.g., password-only)
// accesses a client that requires a higher authentication level (e.g., password + OTP).
// In this case, the session's AuthMethods and ACRLevel must be upgraded to reflect
// the stronger authentication that was actually performed.
//
// A bump preserves the session's level or raises it and keeps all authentication factors.
// A second factor replaces the remembered_browser marker. SSO reuse, a step-up and a refresh all extend the
// authentication the session already holds. A ceremony that authenticated afresh over the session
// (prompt=login, an id_token_hint naming someone else, a restart: Level1AuthCompleted) is a
// different thing, a new authentication that replaces the session's, and /auth/completed's reuse arm
// binds it with BindUserSession's replace, from what the ceremony performed (#537). Until #537
// this function replaced the methods on any difference, so such a ceremony left a session at level
// 3 with amr "pwd", every later token from it contradicting itself (#239 F4).
//
// The token endpoint and prompt=none pass no methods and no level: a refresh steps nothing up, and
// prompt=none reuses the session only when it already holds the level asked for, so the session's
// own values were all either could pass, and writing them back could only undo a change committed
// since they were read (#542).
//
// Parameters:
//   - authMethods: The authentication methods used in the current auth flow (e.g., "pwd otp").
//     New factors are added. A second factor replaces the remembered_browser marker.
//   - acrLevel: The target ACR level for the current auth flow.
//     The session's ACR is only upgraded (never downgraded) to maintain security guarantees.
//   - ipAddress: The browser's address as the caller read it, which replaces the one recorded.
//     Empty leaves the recorded address as it is, which is what the token endpoint passes: a
//     refresh request comes from the client's server as often as from the user's browser.
//
// The session, its associations, the decision between inserting an association and updating it, and
// every write are one transaction, and the transaction is rerun once when an insert lost the
// (session, client) key to a concurrent bump (migration 000055, #249). Two bumps of one session for
// one client that overlap both read the client as absent and both insert; the engine refuses the
// second, and on PostgreSQL that refusal aborts the transaction, so the loser runs again and its
// second attempt reads the association the winner committed and updates it. That only works if
// nothing the attempt decided from was read before the transaction opened, which is why the session
// and its associations are read in the body: a rerun that reused the first attempt's copy would
// decide "absent" again and insert the same pair a second time. The body is otherwise safe to run
// twice, since it builds every value it writes from what it has just read.
//
// **The session's row is taken before it is read** (AcquireUserSessionRow), and that is what makes
// writing the whole row back safe. Read without it, a removal of the user's authenticator lowering
// the session between the read and the write was undone: the write put back the otp and the level
// the removal had just taken away (#542). With it, a removal that got there first has committed by
// the time the read runs, and one that arrives later waits for this write and then lowers it.
func (u *Manager) BumpUserSession(ctx context.Context, sessionIdentifier string, clientID int64,
	authMethods string, acrLevel record.ACRLevel, ipAddress string) (*record.UserSession, error) {
	sess, _, _, err := u.bindUserSession(ctx, sessionIdentifier, clientID,
		Authentication{AuthMethods: authMethods, ACRLevel: acrLevel}, false, nil, ipAddress, nil, nil)
	return sess, err
}

// BindUserSession binds a completed sign-in to the session the browser arrived with, which is
// /auth/completed's reuse arm. It is BumpUserSession with what only a sign-in brings:
//
//   - replace writes the sign-in's level, methods, password instant and Stay signed in answer
//     over the session's, rather than raising them, for a ceremony that authenticated afresh
//     (#537, #1107), requires authentication.Level1AuthTime, and clears any obsolete
//     remembered_browser_management_id via rememberedbrowser.ClearSessionAssociationTx in the same
//     transaction (#1172 decision 7);
//   - a non-replacing step-up carrying a genuine second factor (otp or recovery_code) replaces any
//     remembered_browser skip marker on the session with the real factor, keeps password_auth_time
//     and KeepSignedIn intact, and clears any obsolete remembered_browser_management_id via
//     rememberedbrowser.ClearSessionAssociationTx in the same transaction (#1172 decision 7);
//   - authentication.AuthTime, when set, becomes the session's auth_time;
//   - authentication.Level2Evidence is checked on the user under the user's row lock, first in the
//     transaction, and the session must be authentication.UserID's;
//   - level2Generation, when non-nil, promotes user_sessions.otp_config_generation on the same
//     transaction (PromoteUserSessionLevel2Generation) after UpdateUserSession, because the
//     column is tagged dont-update, and updates the returned session's Level2Generation (#242,
//     #1172 decision 7, #1109 decision 6). Nil leaves the column untouched.
//
// All of it is one transaction under the owning user lock (when clearing an association is
// possible, taken before the session row to preserve the users -> user_sessions lock order) and
// the session's row lock, where the replacement, auth_time, association clear, and level-2
// configuration generation promotion commit or roll back atomically (#542, #1172 decision 7).
//
// A bind that staleAuthentication refuses under the session's row lock writes nothing -- including
// no level-2 generation promotion and no association clear -- and returns
// ErrStaleAuthentication (#538, #1107, #1172 decision 7).
func (u *Manager) BindUserSession(ctx context.Context, sessionIdentifier string, clientID int64,
	authentication Authentication, replace bool, level2Generation *int64, ipAddress string) (*record.UserSession, error) {
	if replace && (authentication.Level1AuthTime == nil || authentication.Level1AuthTime.IsZero()) {
		return nil, errs.New("no level 1 proof instant captured; refusing to replace a session's authentication with a password_auth_time that would be invented")
	}
	sess, _, _, err := u.bindUserSession(ctx, sessionIdentifier, clientID, authentication, replace, level2Generation, ipAddress, nil, nil)
	return sess, err
}

// AuthenticationIsStale answers, from the session row as it is now, whether the ordering rule would
// refuse a bind of authentication (#538). It locks nothing and writes nothing, and a session that is
// gone is ErrSessionGone, as the bind answers it.
//
// /auth/completed's reuse arm asks it before it rotates the browser session's identifier, so a
// ceremony the bind would refuse rotates nothing. The bind asks again under the row lock, for a
// sign-in that lands between the two.
func (u *Manager) AuthenticationIsStale(ctx context.Context, sessionIdentifier string,
	authentication Authentication) (bool, error) {
	userSession, err := u.database.GetUserSessionBySessionIdentifier(ctx, nil, sessionIdentifier)
	if err != nil {
		return false, err
	}
	if userSession == nil {
		return false, errs.WithStack(ErrSessionGone)
	}
	return staleAuthentication(userSession, authentication), nil
}

func (u *Manager) bindUserSession(ctx context.Context, sessionIdentifier string, clientID int64,
	authentication Authentication, replace bool, level2Generation *int64, ipAddress string,
	optIn *RememberedBrowserOptIn, skip *RememberedBrowserSkip) (*record.UserSession, rememberedbrowser.OptInResult, rememberedbrowser.NewSkipResult, error) {

	authMethods := authentication.AuthMethods
	acrLevel := authentication.ACRLevel
	optInActive := optIn.active()
	skipActive := skip.active()
	if optInActive && skipActive {
		return nil, rememberedbrowser.OptInResult{}, rememberedbrowser.NewSkipResult{}, errs.New("remembered-browser opt-in and skip are mutually exclusive")
	}
	if skipActive && !replace {
		return nil, rememberedbrowser.OptInResult{}, rememberedbrowser.NewSkipResult{}, errs.WithStack(ErrRememberedBrowserSkipDeclined)
	}
	refreshedLevel1 := !replace && !skipActive && authentication.Level1AuthTime != nil && !authentication.Level1AuthTime.IsZero()
	replacesSkippedProof := !replace && u.registryOrDefault().ProofCompletesLevel2(authMethods)
	mayClearAssociation := authentication.UserID > 0 && (replace || replacesSkippedProof || refreshedLevel1)

	var bumped *record.UserSession
	var committedOptIn rememberedbrowser.OptInResult
	var committedSkip rememberedbrowser.NewSkipResult
	err := data.RunInTransactionRetryingConflict(ctx, u.database, func(tx *sql.Tx) error {
		committedOptIn.Discard()
		committedOptIn = rememberedbrowser.OptInResult{}
		committedSkip.Discard()
		committedSkip = rememberedbrowser.NewSkipResult{}

		var attemptOptIn rememberedbrowser.OptInResult
		var attemptSkip rememberedbrowser.NewSkipResult
		attemptSucceeded := false
		defer func() {
			if !attemptSucceeded {
				attemptOptIn.Discard()
				attemptSkip.Discard()
			}
		}()

		var (
			locks         rememberedbrowser.AcquiredLocks
			lockedEntries rememberedbrowser.LockedOptInEntries
			lockedEntry   rememberedbrowser.LockedEntry
		)
		registry := u.registryOrDefault()
		switch {
		case optInActive:
			if optIn.SuppressCreation {
				// Predecessor discovery failed before opening the transaction, so entry locking,
				// rotation, and creation are suppressed. Keep user (with Level2Evidence recheck) and
				// settings locks before the reused session lock so the post-wait password cap,
				// unmodified session lifetime check, and any association clearing still run while
				// genuine OTP finishes normally if proof remains valid (#1172 decisions 3 and 5).
				var lockErr error
				locks, lockErr = rememberedbrowser.AcquireLocksTx(ctx, u.database, tx, rememberedbrowser.LockRequest{
					UserIDs:              []int64{authentication.UserID},
					SettingsID:           optIn.SettingsID,
					Level2EvidenceUserID: authentication.UserID,
					Level2Evidence:       authentication.Level2Evidence,
					Registry:             registry,
				})
				if lockErr != nil {
					return lockErr
				}
				if locks.Settings != nil {
					lockedPolicy, policyErr := registry.ResolveClientPolicy(ctx, locks.Settings, locks.Client)
					if policyErr != nil {
						return policyErr
					}
					if authentication.FreshLevel1Method != "" &&
						!registry.FreshLevel1ProofAllowed(lockedPolicy.Usable, authentication.FreshLevel1Method, authentication.AuthMethods, locks.User(authentication.UserID)) {
						return errs.WithStack(signinmethods.ErrFreshProofDisallowed)
					}
				}
			} else {
				// Participating opt-in lock order (#1169 decisions 7 and 10, #1172 decision 5):
				// involved users ascending (with Level2Evidence recheck) -> settings -> client ->
				// predecessor and owner entries -> reused session lock.
				var lockErr error
				locks, lockErr = rememberedbrowser.AcquireLocksTx(ctx, u.database, tx, rememberedbrowser.LockRequest{
					UserIDs:              optIn.Predecessor.LockUserIDs(authentication.UserID),
					SettingsID:           optIn.SettingsID,
					ClientID:             clientID,
					Level2EvidenceUserID: authentication.UserID,
					Level2Evidence:       authentication.Level2Evidence,
					Registry:             registry,
				})
				if lockErr != nil {
					return lockErr
				}
				if locks.Settings != nil {
					lockedPolicy, policyErr := registry.ResolveClientPolicy(ctx, locks.Settings, locks.Client)
					if policyErr != nil {
						return policyErr
					}
					if authentication.FreshLevel1Method != "" &&
						!registry.FreshLevel1ProofAllowed(lockedPolicy.Usable, authentication.FreshLevel1Method, authentication.AuthMethods, locks.User(authentication.UserID)) {
						return errs.WithStack(signinmethods.ErrFreshProofDisallowed)
					}
				}
				lockedEntries, lockErr = rememberedbrowser.AcquireOptInEntriesTx(ctx, u.database, tx, locks, authentication.UserID, optIn.Predecessor)
				if lockErr != nil {
					return lockErr
				}
			}
		case skipActive:
			// Participating new-skip lock order (#1169 decisions 7 and 10, #1172 decision 5):
			// signing-in user (with Level2Evidence recheck) -> settings -> client ->
			// exact remembered-browser entry -> reused session lock.
			var lockErr error
			locks, lockErr = rememberedbrowser.AcquireLocksTx(ctx, u.database, tx, rememberedbrowser.LockRequest{
				UserIDs:              []int64{authentication.UserID},
				SettingsID:           skip.SettingsID,
				ClientID:             clientID,
				Level2EvidenceUserID: authentication.UserID,
				Level2Evidence:       authentication.Level2Evidence,
				Registry:             registry,
			})
			if lockErr != nil {
				return lockErr
			}
			if locks.Settings != nil {
				lockedPolicy, policyErr := registry.ResolveClientPolicy(ctx, locks.Settings, locks.Client)
				if policyErr != nil {
					return policyErr
				}
				if authentication.FreshLevel1Method != "" &&
					!registry.FreshLevel1ProofAllowed(lockedPolicy.Usable, authentication.FreshLevel1Method, authentication.AuthMethods, locks.User(authentication.UserID)) {
					return errs.WithStack(signinmethods.ErrFreshProofDisallowed)
				}
			}
			lockedEntry, lockErr = rememberedbrowser.AcquireEntryLockTx(ctx, u.database, tx, locks, authentication.UserID, skip.PresentedSecret)
			if lockErr != nil {
				return lockErr
			}
		case mayClearAssociation:
			// Owned binds that replace authentication or step up with a genuine second factor may
			// clear an obsolete remembered-browser association via ClearSessionAssociationTx. Lock
			// the owning user first (and recheck any claimed level-2 evidence on that same locked
			// row) so lock order stays users -> user_sessions (#1169 decision 7, #1172 decision 7).
			var lockErr error
			locks, lockErr = rememberedbrowser.AcquireLocksTx(ctx, u.database, tx, rememberedbrowser.LockRequest{
				UserIDs:              []int64{authentication.UserID},
				Level2EvidenceUserID: authentication.UserID,
				Level2Evidence:       authentication.Level2Evidence,
				Registry:             registry,
			})
			if lockErr != nil {
				return lockErr
			}
		default:
			if claimErr := authentication.Level2Evidence.RecheckWithRegistry(ctx, u.database, tx, authentication.UserID, registry); claimErr != nil {
				return claimErr
			}
		}

		live, err := u.database.AcquireUserSessionRow(ctx, tx, sessionIdentifier)
		if err != nil {
			return err
		}
		if !live {
			return errs.WithStack(ErrSessionGone)
		}

		userSession, err := u.database.GetUserSessionBySessionIdentifier(ctx, tx, sessionIdentifier)
		if err != nil {
			return err
		}
		if userSession == nil {
			return errs.WithStack(ErrSessionGone)
		}
		if authentication.UserID != 0 && userSession.UserID != authentication.UserID {
			return errs.Errorf("refusing to bind user session %v of user %v to a sign-in of user %v",
				userSession.ID, userSession.UserID, authentication.UserID)
		}

		// The ordering rule (#538, #1107). Two ceremonies can complete on the same session: one
		// whose /auth/completed request stalled after loading its context, and a second that runs a
		// whole prompt=login or step-up while the first waits. The transaction above already makes
		// the two writes serial, one whole bind at a time; what it cannot decide is which sign-in
		// the session should describe when both wrote. The comparisons in staleAuthentication
		// decide, reading the row this transaction locked: a concurrent bind waits on
		// AcquireUserSessionRow and then reads the instants the winner committed, so the older
		// ceremony loses and the newer one wins, whichever arrives second, writing nothing -- not
		// a raised level or method, not a replaced level, method, password instant or Keep me
		// signed in answer, and not an auth_time that moves backwards.
		if staleAuthentication(userSession, authentication) {
			return errs.WithStack(ErrStaleAuthentication)
		}

		// Sample once after all lock waits (including AcquireUserSessionRow) have passed.
		utcNow := u.currentTime()
		if optInActive || skipActive {
			// Preserve the 30-minute password cap through binding independently of whether opt-in
			// or skip confirmation succeeds (#945 decision 5, #1172 decision 3).
			if level1ProofExpired(authentication.Level1AuthTime, utcNow) {
				return errs.WithStack(ErrLevel1ProofExpired)
			}
			// Check the unmodified locked session against its pre-entry lifetimes and, on a
			// replacing bind, against the proposed KeepSignedIn lifetimes before refreshing
			// LastAccessed or applying the new KeepSignedIn choice (#1107 decision 5, #1172
			// decisions 3 and 5).
			if !sessionValidForBind(userSession, locks.Settings, utcNow, replace, authentication.KeepSignedIn) {
				return errs.WithStack(ErrRememberedBrowserSessionInvalid)
			}
		}
		if optInActive && !optIn.SuppressCreation {
			var optInErr error
			attemptOptIn, optInErr = confirmRememberedBrowserOptInTx(ctx, u.database, tx, locks, lockedEntries, authentication.UserID, optIn, registry, utcNow)
			if optInErr != nil {
				return optInErr
			}
		}
		if skipActive {
			var skipErr error
			attemptSkip, skipErr = confirmRememberedBrowserSkipTx(tx, locks, lockedEntry, authentication.UserID, skip, registry, utcNow)
			if skipErr != nil {
				return skipErr
			}
			if !attemptSkip.Confirmed {
				return errs.WithStack(ErrRememberedBrowserSkipDeclined)
			}
		}

		err = u.database.UserSessionLoadClients(ctx, tx, userSession)
		if err != nil {
			return err
		}

		userSession.LastAccessed = utcNow

		// The latest address the browser was seen from, not a history. Appending every new one
		// made the column grow without bound until the update failed past its 512 bytes on
		// MySQL, PostgreSQL and SQL Server, and every later bump of the session with it; and the
		// substring test deciding what was new read 10.0.0.1 as already present in 10.0.0.12
		// (#243).
		if ipAddress != "" {
			userSession.IPAddress = ipAddress
		}

		switch {
		case skipActive:
			// A confirmed new skip writes optional level 2, canonical "pwd remembered_browser",
			// password verification time, and the password entry's Stay signed in answer over
			// the reused session, associating the exact management ID atomically below (#1172
			// decisions 5 and 7).
			userSession.ACRLevel = record.ACRLevel2Optional
			userSession.AuthMethods = ceremony.CanonicalRememberedBrowserMethods
			userSession.Level1AuthTime = authentication.Level1AuthTime.UTC()
			userSession.AuthTime = authentication.Level1AuthTime.UTC()
			userSession.KeepSignedIn = authentication.KeepSignedIn
		case replace:
			// A new authentication replaces the session's, as /auth/completed's decideCompletion
			// explains: the level it was asked for, the methods it performed, when it verified
			// level 1 and its Stay signed in answer, never merged with what the session held
			// before (#537, #542, #1107).
			userSession.ACRLevel = acrLevel
			userSession.AuthMethods = authMethods
			userSession.Level1AuthTime = authentication.Level1AuthTime.UTC()
			userSession.KeepSignedIn = authentication.KeepSignedIn
		default:
			// Handle step-up and internal in-place refresh authentication: when a registry-recognized
			// level-2 proof or fresh internal level-1 proof binds over a remembered-browser marked
			// session, replace the skip marker rather than retaining false history; otherwise merge
			// new methods without dropping real factors or injecting remembered_browser onto an
			// unmarked or lowered session (#537, #1172 decision 7, #1109, #1275).
			if (replacesSkippedProof || refreshedLevel1) && ceremony.HasRememberedBrowserMethod(userSession.AuthMethods) {
				userSession.AuthMethods = mergeAuthMethods(ceremony.StripRememberedBrowserMethod(userSession.AuthMethods), authMethods)
			} else if raisesAuthMethods(userSession.AuthMethods, authMethods) {
				userSession.AuthMethods = mergeAuthMethods(userSession.AuthMethods, authMethods)
			}

			// Internal account step-up ceremonies that completed a fresh level-1 proof refresh
			// Level1AuthTime in place without replacing KeepSignedIn (#1275).
			if refreshedLevel1 {
				userSession.Level1AuthTime = authentication.Level1AuthTime.UTC()
			}

			// Handle step-up authentication: upgrade ACR level if a higher level was achieved.
			// We only upgrade, never downgrade, because once a user has proven a higher level
			// of authentication in this session, that security guarantee should be preserved.
			// Example: User logged in with pwd+otp (level2), then visits a level1 client.
			// The session should remain at level2 because that's what was actually achieved.
			if acrLevel != "" && shouldUpgradeACRLevel(userSession.ACRLevel, acrLevel) {
				userSession.ACRLevel = acrLevel
			}
		}

		if !skipActive && authentication.AuthTime != nil {
			userSession.AuthTime = authentication.AuthTime.UTC()
		}

		// Record the client on the session only for OAuth ceremonies (clientID > 0). Internal
		// account ceremonies bind with clientID == 0 so no referring client is added to
		// user_session_clients or subscribed to back-channel logout tokens for an unissued sid (#1275).
		if clientID > 0 {
			// append client if not already present
			clientFound := false
			for _, c := range userSession.Clients {
				if c.ClientID == clientID {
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
			} else {
				// update last accessed
				for i, c := range userSession.Clients {
					if c.ClientID == clientID {
						userSession.Clients[i].LastAccessed = utcNow
						break
					}
				}
			}
		}

		// The insert-versus-update decision comes from client.ID on a copy, so an attempt that
		// inserted leaves the slice as it found it.
		if updateUserSessionErr := u.database.UpdateUserSession(ctx, tx, userSession); updateUserSessionErr != nil {
			return updateUserSessionErr
		}

		// otp_config_generation is tagged dont-update, so UpdateUserSession leaves it alone and
		// this narrow write promotes it inside the same transaction (#242, #1172 decision 7, #1109
		// decision 6).
		if level2Generation != nil {
			if promoteErr := u.database.PromoteUserSessionLevel2Generation(ctx, tx, userSession.ID, *level2Generation); promoteErr != nil {
				return promoteErr
			}
			userSession.Level2Generation = *level2Generation
		}

		// remembered_browser_management_id is tagged dont-update, so a confirmed new skip binds
		// its exact management ID via BindSessionAssociationTx in the same transaction (#1169
		// decisions 3 and 6, #1172 decision 5), while non-skip replacing or genuine-step-up binds
		// clear any obsolete association via ClearSessionAssociationTx (#1172 decision 7).
		if skipActive {
			bound, bindErr := rememberedbrowser.BindSessionAssociationTx(ctx, u.database, tx, locks, rememberedbrowser.SessionBindingRequest{
				UserID:       authentication.UserID,
				Session:      userSession,
				SessionStale: false,
				ManagementID: attemptSkip.SessionManagementID().String,
				Now:          utcNow,
			})
			if bindErr != nil {
				return bindErr
			}
			if !bound {
				return errs.WithStack(ErrRememberedBrowserSkipDeclined)
			}
			userSession.RememberedBrowserManagementID = attemptSkip.SessionManagementID()
		} else if (replace || replacesSkippedProof || refreshedLevel1) && userSession.RememberedBrowserManagementID.Valid {
			if authentication.UserID <= 0 {
				return errs.New("clearing a session remembered-browser association requires an owning user id")
			}
			cleared, clearErr := rememberedbrowser.ClearSessionAssociationTx(ctx, u.database, tx, locks,
				authentication.UserID, userSession, false)
			if clearErr != nil {
				return clearErr
			}
			if !cleared {
				return errs.Errorf("unable to clear remembered-browser association on user session %v", userSession.ID)
			}
			userSession.RememberedBrowserManagementID = sql.NullString{}
		}

		if clientID > 0 {
			for _, client := range userSession.Clients {
				if client.ID > 0 {
					// update
					if updateUserSessionClientErr := u.database.UpdateUserSessionClient(ctx, tx, &client); updateUserSessionClientErr != nil {
						return updateUserSessionClientErr
					}
				} else {
					// insert new
					client.UserSessionID = userSession.ID
					if createUserSessionClientErr := u.database.CreateUserSessionClient(ctx, tx, &client); createUserSessionClientErr != nil {
						return createUserSessionClientErr
					}
				}
			}
		}

		// Set by the attempt that wrote, so a rerun's session replaces a first attempt's and a
		// failed commit returns nothing at all.
		bumped = userSession
		committedOptIn = attemptOptIn
		committedSkip = attemptSkip
		attemptSucceeded = true
		return nil
	})
	if err != nil {
		committedOptIn.Discard()
		committedSkip.Discard()
		return nil, rememberedbrowser.OptInResult{}, rememberedbrowser.NewSkipResult{}, err
	}

	return bumped, committedOptIn, committedSkip, nil
}

// level1ProofExpired reports whether level1AuthTime has passed ceremony.Level1ProofMaxAge
// at now: exact equality stands, strictly older is expired (#945 decision 5, #1172 decision 3,
// #1109 decision 5).
func level1ProofExpired(level1AuthTime *time.Time, now time.Time) bool {
	if level1AuthTime == nil || level1AuthTime.IsZero() {
		return true
	}
	return now.UTC().After(level1AuthTime.UTC().Add(ceremony.Level1ProofMaxAge))
}

// sessionValidForBind reports whether the unmodified locked session is still within its pre-entry
// lifetimes under settings at now and, for a replacing bind, also within the lifetimes produced by
// the proposed KeepSignedIn choice (#1107 decision 5, #1172 decisions 3 and 5).
func sessionValidForBind(userSession *record.UserSession, settings *record.Settings,
	now time.Time, replace bool, nextKeepSignedIn bool) bool {

	if userSession == nil || settings == nil {
		return false
	}
	existingIdle, existingMax := settings.UserSessionLifetimes(userSession)
	if !userSession.IsValid(now, existingIdle, existingMax, nil) {
		return false
	}
	if replace {
		nextSession := *userSession
		nextSession.KeepSignedIn = nextKeepSignedIn
		nextIdle, nextMax := settings.UserSessionLifetimes(&nextSession)
		if (nextIdle != existingIdle || nextMax != existingMax) &&
			!userSession.IsValid(now, nextIdle, nextMax, nil) {
			return false
		}
	}
	return true
}

// staleAuthentication answers whether authentication is an older authentication than the one
// userSession's row already records, under the lock the caller's transaction holds on it, and so
// must not be written onto the session (#538, #1107). Three comparisons run, and any refusing is
// enough.
//
// The first is the instant the ceremony adopted the session at: AdoptedAuthTime, copied from the
// adopted session's auth_time when /auth/authorize adopted it. When the session's current auth_time
// is neither that nor the ceremony's own credential instant, a newer sign-in has reached the session
// since the adoption, and the methods such a bind merges back and the level it raises the session to
// would describe the older sign-in rather than the one the session holds now, which is what #538
// refuses. The ceremony's own instant counts because a ceremony that adopted the session and then
// entered a code moved auth_time to that code with its own first bind: a second bind of the same
// ceremony, a reload of /auth/completed after a step that failed once the bind had committed, finds
// its own authentication there and is current.
//
// The second is the first-level instant, Level1AuthTime, when this sign-in verified level 1
// (a replacing bind or same-user replacement). A second factor (OTP or recovery code) advances
// AuthTime without moving Level1AuthTime, so an older first-level proof whose second factor was
// entered after a newer first-level proof must not overwrite or replace the newer proof's
// session or its Stay signed in answer (#1107 decision 7). A session whose password_auth_time
// is zero has no newer first-level proof to lose to.
//
// The third is the instant the sign-in claims: AuthTime, the credential the ceremony last accepted.
// A bind that carries none claims no authentication of its own, so by this comparison alone it is
// never stale. A session whose auth_time is zero -- a legacy row, or one no bind has stamped yet --
// has no newer authentication for an arriving one to be older than, so every sign-in takes it.
//
// Equal instants are current, not stale, in both time comparisons, for the same second bind: a
// bind carrying the session's own auth_time and password_auth_time is the sign-in the session
// already describes.
//
// Equal means equal at the auth_time and password_auth_time columns' precision, a microsecond on
// every engine (sameInstant). The instants a ceremony carries are the clock's, to the nanosecond,
// while the row holds what the engine kept of the same instant, so a ceremony's own instant and the
// row it wrote differ below a microsecond, in either direction when an engine rounds rather than
// truncates.
//
// The instants authflow.PasswordSubmission and authflow.OTPSubmission stamp come from the auth server instance's clock, so
// the clock comparisons assume the instances of one deployment share a synchronized clock, as NTP
// keeps them. A host minutes adrift can refuse a genuinely later sign-in, and the user's next
// sign-in that enters a credential is stamped by the same slow clock, so it can be refused again
// until the gap has passed. The adopted comparison reads no clock at all.
func staleAuthentication(session *record.UserSession, authentication Authentication) bool {
	// The instant this sign-in claims, AuthTime, the credential the ceremony last accepted.
	claimed := time.Time{}
	if authentication.AuthTime != nil {
		claimed = authentication.AuthTime.UTC()
	}

	// The authentication this ceremony was built on, when it adopted a session at
	// /auth/authorize: if the session's auth_time has moved since, to anything but this
	// ceremony's own credential, a newer sign-in owns it now, and a ceremony built on an
	// authentication the session no longer holds must start again, even though it entered no
	// credential of its own. It applies whenever the field is set, including an SSO ceremony
	// that then stepped up.
	if authentication.AdoptedAuthTime != nil {
		holdsAdopted := sameInstant(session.AuthTime, *authentication.AdoptedAuthTime)
		holdsOwn := !claimed.IsZero() && sameInstant(session.AuthTime, claimed)
		if !holdsAdopted && !holdsOwn {
			return true
		}
	}

	// The first-level proof instant, when this sign-in verified level 1: a later second factor
	// moves AuthTime forward without moving Level1AuthTime, so comparing Level1AuthTime keeps an
	// older first-level proof from overwriting or replacing a newer proof's session (#1107).
	if authentication.Level1AuthTime != nil && !authentication.Level1AuthTime.IsZero() &&
		!session.Level1AuthTime.IsZero() {
		claimedLevel1 := authentication.Level1AuthTime.UTC()
		if claimedLevel1.Before(session.Level1AuthTime) && !sameInstant(claimedLevel1, session.Level1AuthTime) {
			return true
		}
	}

	if claimed.IsZero() {
		return false
	}

	if session.AuthTime.IsZero() {
		return false
	}
	return claimed.Before(session.AuthTime) && !sameInstant(claimed, session.AuthTime)
}

// authTimePrecision is the precision of the user_sessions.auth_time column on every engine:
// datetime(6) on MySQL, timestamp(6) on PostgreSQL, datetime2(6) on SQL Server, and SQLite holds
// at least as much.
const authTimePrecision = time.Microsecond

// sameInstant reports whether a and b are the same instant at the auth_time column's precision,
// within a microsecond of each other whichever way an engine reduced the one it stored.
func sameInstant(a, b time.Time) bool {
	return a.Sub(b).Abs() < authTimePrecision
}

// WillRaisePrivilege reports whether bumping a session with these values would raise its
// authentication methods or its ACR level, which is the privilege change decision 6 of
// #266 rotates the browser session identifier at.
//
// It exists so the decision can be taken BEFORE BumpUserSession runs. BumpUserSession
// opens its own transaction and commits before it returns, so a rotation attempted
// afterwards has a window in which the pre-step-up identifier names a session that is
// already at the higher level, which is exactly the carryover rotation exists to stop.
// Deciding first and rotating first means a failure between the two leaves a fresh
// identifier on a session that has not been raised yet, which is the safe direction.
//
// It is built from the same two predicates BumpUserSession applies, so the decider and
// the writer cannot drift apart.
func WillRaisePrivilege(userSession *record.UserSession, authMethods string, acrLevel record.ACRLevel) bool {
	return WillRaisePrivilegeWithRegistry(signinmethods.Default(), userSession, authMethods, acrLevel)
}

// WillRaisePrivilegeWithRegistry evaluates WillRaisePrivilege using registry to recognize level-2
// proof methods that replace a remembered-browser skip marker (#1109). A nil registry uses
// signinmethods.Default().
func WillRaisePrivilegeWithRegistry(registry *signinmethods.Registry, userSession *record.UserSession,
	authMethods string, acrLevel record.ACRLevel) bool {
	if userSession == nil {
		return false
	}
	if registry == nil {
		registry = signinmethods.Default()
	}
	replacesSkip := ceremony.HasRememberedBrowserMethod(userSession.AuthMethods) &&
		registry.ProofCompletesLevel2(authMethods)
	return replacesSkip ||
		raisesAuthMethods(userSession.AuthMethods, authMethods) ||
		(acrLevel != "" && shouldUpgradeACRLevel(userSession.ACRLevel, acrLevel))
}

// raisesAuthMethods reports whether incoming lists a real authentication method current lacks,
// which is the only change a bump makes to a session's methods. An empty incoming value means the
// ceremony recorded none, which changes nothing, and so does one listing fewer methods than the
// session: "pwd" over a "pwd otp" session is not a raise. oidc.AMRRememberedBrowser is ignored in
// incoming because a non-replacing bind never promotes an unmarked or lowered session to a
// remembered-browser skip (#1172 decisions 5 and 7).
//
// It answered true on any difference until #537, so a bump with "pwd" replaced a session's
// "pwd otp" and WillRaisePrivilege counted that drop as a privilege raise.
func raisesAuthMethods(current, incoming string) bool {
	have := strings.Fields(current)
	for _, method := range strings.Fields(incoming) {
		if method == oidc.AMRRememberedBrowser {
			continue
		}
		if !slices.Contains(have, method) {
			return true
		}
	}
	return false
}

// mergeAuthMethods is current with every real method of incoming it lacks appended, in incoming's
// order, space-separated as AuthContext.AuthMethods and the session column store them. Appending
// keeps amr in the order the methods were used: a session's methods came first.
// oidc.AMRRememberedBrowser in incoming is never appended by a non-replacing merge (#1172
// decisions 5 and 7).
func mergeAuthMethods(current, incoming string) string {
	merged := strings.Fields(current)
	for _, method := range strings.Fields(incoming) {
		if method == oidc.AMRRememberedBrowser {
			continue
		}
		if !slices.Contains(merged, method) {
			merged = append(merged, method)
		}
	}
	return strings.Join(merged, " ")
}

// shouldUpgradeACRLevel determines if the session's ACR level should be upgraded.
// Returns true if newACR represents a stronger authentication level than currentACR.
//
// This is used during step-up authentication: when a user with a level1 session
// authenticates with OTP for a level2 client, the session's ACR should be upgraded.
//
// Uses record.ACRLevel.IsHigherThan() as the single source of truth for ACR comparison.
// A level outside the three answers false on either side, which IsHigherThan alone does not:
// an unrecognized current level has priority 0, so any known level would be higher than it,
// and a session row carrying a value this server never wrote would be raised rather than
// left as found. Priority 0 is what marks the value unrecognized (#433).
func shouldUpgradeACRLevel(currentACR, newACR record.ACRLevel) bool {
	if currentACR.Priority() == 0 || newACR.Priority() == 0 {
		return false // Unknown ACR, fail safe
	}

	return newACR.IsHigherThan(currentACR)
}
