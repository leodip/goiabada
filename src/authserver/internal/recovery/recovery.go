// Package recovery is the operation behind the `recover` subcommand, the one way back into an
// instance whose last administrator cannot sign in: the OTP device is lost, or the password is
// forgotten and SMTP is not configured, or every holder of authserver:manage has left. Bootstrap
// seeds only an empty database, and editing the users rows by hand bypasses the authentication
// generation and writes no audit record (#498). It also turns the Turnstile challenge off, the way
// back from a challenge that refuses every sign-in, the administrators' included (#642 decision
// 11), restores both deployment sign-in method levels to the registry defaults when stored
// choices become unusable (#1110 decision 7), and registers the configured admin console's
// redirect URI, sign-out redirect URI and account return URI on admin-console-client when missing,
// the way back from a changed console URL (#738).
//
// The command's authority is the database credentials it is run with, which is what makes it
// trustworthy: whoever holds them already controls the instance. Run refuses an unknown or
// disabled user rather than creating or enabling one, and writes through the same writes the Admin
// API uses, in one transaction, so the authentication generation advances, the sessions end and
// the audit trail names the command as the actor. It lives here rather than in the command's main
// package so the data tier can run it on every engine (#498).
package recovery

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/otpcredential"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/recoverycode"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/revocation"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/identity"
)

// Actor is what a recovery's audit events name as the actor, under the `command` key, where the
// API sites name the signed-in user under logged_in_user (#498: "recording an audit event that
// names the command as the actor"). There is no signed-in administrator here, and the database
// credentials the command is gated on are the authority it acts with, so the record says who
// acted by naming the command itself.
const Actor = "goiabada-authserver recover"

// StartupActor is what startup maintenance writes under the `command` key in audit events
// (such as seeding admin-console-client's Account return URI on upgrade, #1277).
const StartupActor = "goiabada-authserver startup"

// Database is what Run reads and writes: the revocation sweep's and the OTP removal's ports, and
// the reads and writes of the user, the manage permission, the settings and the admin console
// client beside them.
type Database interface {
	revocation.Database
	otpcredential.Database
	AcquireManagePermissionRow(ctx context.Context, tx *sql.Tx) (int64, error)
	AcquireSettingsRow(ctx context.Context, tx *sql.Tx, settingsID int64) error
	AcquireUserRow(ctx context.Context, tx *sql.Tx, userID int64) error
	ClientLoadAccountReturnURIs(ctx context.Context, tx *sql.Tx, client *record.Client) error
	ClientLoadPostLogoutRedirectURIs(ctx context.Context, tx *sql.Tx, client *record.Client) error
	ClientLoadRedirectURIs(ctx context.Context, tx *sql.Tx, client *record.Client) error
	CreateAccountReturnURI(ctx context.Context, tx *sql.Tx, accountReturnURI *record.AccountReturnURI) error
	CreatePostLogoutRedirectURI(ctx context.Context, tx *sql.Tx, postLogoutRedirectURI *record.PostLogoutRedirectURI) error
	CreateRedirectURI(ctx context.Context, tx *sql.Tx, redirectURI *record.RedirectURI) error
	CreateUserPermission(ctx context.Context, tx *sql.Tx, userPermission *record.UserPermission) error
	GetClientByIDForUpdate(context.Context, *sql.Tx, int64) (*record.Client, error)
	UpdateClient(context.Context, *sql.Tx, *record.Client) error
	GetClientByClientIdentifier(ctx context.Context, tx *sql.Tx, clientIdentifier string) (*record.Client, error)
	GetPermissionsByResourceID(ctx context.Context, tx *sql.Tx, resourceID int64) ([]record.Permission, error)
	GetResourceByResourceIdentifier(ctx context.Context, tx *sql.Tx, resourceIdentifier string) (*record.Resource, error)
	GetSettingsByID(ctx context.Context, tx *sql.Tx, settingsID int64) (*record.Settings, error)
	GetUserByUsername(context.Context, *sql.Tx, string) (*record.User, error)
	GetUserByEmail(ctx context.Context, tx *sql.Tx, email string) (*record.User, error)
	GetUserByIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	GetUserPermissionsByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]record.UserPermission, error)
	SetUserPasswordHash(ctx context.Context, tx *sql.Tx, userID int64, passwordHash string) error
	UpdateSettings(ctx context.Context, tx *sql.Tx, settings *record.Settings) error
}

// AuditLogger records what a recovery did, after it committed.
type AuditLogger interface {
	Log(ctx context.Context, auditEvent string, details map[string]interface{})
}

// Request is what the command was asked to do. Each action is applied only as asked.
type Request struct {
	Username            string
	Email               string // the stored address of the user to recover, empty when no user is
	Password            string // a new password for the user, empty when none is asked
	GrantManage         bool   // grant authserver:manage
	RemoveRecoveryCodes bool
	RemoveOTP           bool // remove the user's OTP authenticator
	// DisableTurnstile turns the Turnstile challenge off, keeping its keys. It is one of the
	// actions that name no user: asked alone, with no Email, no user is read or written and
	// nobody's sessions end.
	DisableTurnstile bool
	// ResetSignInMethods restores both deployment sign-in method levels to the registry defaults,
	// repairing malformed storage if needed. It names no user, ends no sessions, and preserves
	// unrelated settings.
	ResetSignInMethods bool
	// RegisterAdminConsoleURIs adds the configured console's callback and bare URL to
	// admin-console-client when missing. It names no user, ends no sessions, and removes nothing.
	RegisterAdminConsoleURIs bool
	// AdminConsoleBaseURL is the configured console URL (GOIABADA_ADMINCONSOLE_BASEURL or
	// --adminconsole-baseurl), checked and registered when RegisterAdminConsoleURIs is true.
	AdminConsoleBaseURL string
}

// AdminConsoleURIsOutcome is what RegisterAdminConsoleURIs did on admin-console-client.
// Zero when RegisterAdminConsoleURIs was not asked.
type AdminConsoleURIsOutcome struct {
	ClientID                   int64
	BaseURL                    string
	RedirectURI                string
	PostLogoutRedirectURI      string
	AccountReturnURI           string
	RedirectURIAdded           bool
	PostLogoutRedirectURIAdded bool
	AccountReturnURIAdded      bool
	OtherRedirectURICount      int
	OtherPostLogoutURICount    int
	OtherAccountReturnURICount int
	TotalRedirectURICount      int
	TotalPostLogoutURICount    int
	TotalAccountReturnURICount int
}

// Outcome is what a committed recovery did: each action's result as the committing attempt
// produced it, and the revocation sweep's. UserID and Email are zero, and Revocation empty, when no
// user was named.
type Outcome struct {
	Username             string
	UserID               int64
	Email                string // the address as Run looked it up, trimmed and lowercased
	PasswordSet          bool
	RecoveryCodesRemoved bool // includes automatic removal with the last Level-2 method
	OTPRemoved           bool // false when no authenticator was enrolled
	ManageGranted        bool // false when the user already held it
	TurnstileDisabled    bool // false when the challenge was already off
	SignInMethodsReset   bool // false when both levels were already at valid defaults
	AdminConsoleURIs     AdminConsoleURIsOutcome
	// Revocation is the sweep's result. Its LogoutDeliveries are the logout tokens a user-wide end
	// sends (#784 decisions 3 and 11), which the caller delivers now that the recovery committed.
	Revocation revocation.UserAuthStateResult
	// Issuer is the logout tokens' iss, the issuer setting as Run read it.
	Issuer string
}

// RefusedError is a recovery Run would not make, for a reason the operator can act on: an
// unknown or disabled user, a password the policy refuses, a seed missing the manage permission,
// or a user changed while the command ran. Nothing was written.
type RefusedError struct {
	Reason string
}

func (e *RefusedError) Error() string { return e.Reason }

func refused(format string, a ...any) error {
	return errs.WithStack(&RefusedError{Reason: fmt.Sprintf(format, a...)})
}

// Run applies req to the user it names. On any error nothing is written and no audit event is
// recorded; a *RefusedError among them is a refusal rather than a failure.
func Run(ctx context.Context, database Database, auditLogger AuditLogger, req Request) (Outcome, error) {
	// Whenever --register-admin-console-uris is given, hold both derived addresses to the Admin
	// API's new-address rules up front, also when both are already stored and before any other
	// action writes anything (#738 decision 12).
	if req.RegisterAdminConsoleURIs {
		if err := checkAdminConsoleBaseURL(req.AdminConsoleBaseURL); err != nil {
			return Outcome{}, err
		}
	}

	email := strings.ToLower(strings.TrimSpace(req.Email))
	username := strings.TrimSpace(req.Username)
	if email == "" && username == "" {
		return runWithoutUser(ctx, database, auditLogger, req)
	}
	if username != "" && (email != "" || !identity.ValidUsername(username)) {
		return Outcome{}, refused("specify one valid email address or username")
	}
	var user *record.User
	var err error
	label := email
	if username != "" {
		label = username
		user, err = database.GetUserByUsername(ctx, nil, strings.ToLower(username))
	} else {
		user, err = database.GetUserByEmail(ctx, nil, email)
	}
	if err != nil {
		return Outcome{}, errs.Wrap(err, "unable to read the user")
	}
	if user == nil {
		if username != "" {
			return Outcome{}, refused("no user holds the username %s", username)
		}
		return Outcome{}, refused("no user holds the address %s", email)
	}
	if !user.Enabled {
		return Outcome{}, refused("the user holding %s is disabled; enable the user first, in the "+
			"admin console or through the Admin API", label)
	}

	// The manage permission's id is read before the transaction: the permission row it names is
	// seeded with the instance and changes with a migration, not with a concurrent request.
	// Whether the user already holds it is read inside the transaction, under the permission's row.
	var managePermissionID int64
	if req.GrantManage {
		managePermissionID, err = managePermission(ctx, database)
		if err != nil {
			return Outcome{}, err
		}
	}

	// The settings give the password policy, the issuer the logout tokens name and the session
	// lifetimes that say which of the user's sessions were still valid when the recovery ended them.
	settings, err := database.GetSettingsByID(ctx, nil, 1)
	if err != nil {
		return Outcome{}, errs.Wrap(err, "unable to read the settings")
	}

	// A password is held to the stored policy, as the Admin API holds one: the database
	// credentials are the command's authority over WHO signs in, not a licence to weaken what
	// a password must look like, and the deployment's rule is the one every form applies
	// (#550 names the rule this follows).
	var passwordHash string
	if req.Password != "" {
		if settings == nil {
			return Outcome{}, refused("the database holds no settings row, so there is no " +
				"password policy to hold the new password to")
		}
		validationErr := accountvalidation.NewPasswordValidator().ValidatePassword(settings.PasswordPolicy, req.Password,
			accountvalidation.AccountWords{Email: user.Email, Username: user.Username, AppName: settings.AppName})
		if validationErr != nil {
			return Outcome{}, refused("the password is refused by the stored password policy: %v", validationErr)
		}
		passwordHash, err = passwordhash.Hash(req.Password)
		if err != nil {
			return Outcome{}, errs.Wrap(err, "unable to hash the password")
		}
	}

	// One transaction holds every write the request asked for and the revocation sweep, which is
	// what the Admin API's password change does through the same helper: the sweep's
	// generation advance is what ends the user's sessions, refresh tokens included, so a
	// recovered user signs in with nothing issued before the recovery still standing (#106,
	// #498).
	//
	// The body takes the user's row and decides from what it reads under it: whether the user is
	// still there and enabled, and which authenticator the removal compares against. Read before
	// the transaction, a removal and re-enrolment landing in between left an authenticator in
	// place while the command said none had been enrolled. Every credential change takes the same
	// row first, so under it the user is what this attempt decides on (#131, #542).
	//
	// The user's row is the transaction's first statement, before anything that reads. On MySQL
	// the first plain read fixes the snapshot every later plain read answers from, the sweep's
	// reads of the sessions and refresh tokens among them, so a read before the wait for the
	// user's row hid what the wait let commit: a session a sign-in started, or the child a refresh
	// rotation wrote, both under that row, stayed out of the sweep and out of its audit record
	// while the generation advanced past them (#498 round 8 F1). Taken first, the row is held
	// before any snapshot is, and the sweep reads whatever committed before it. The read of the
	// user under it is a locking one, which answers the row as committed whatever an engine's
	// snapshot holds.
	//
	// A grant is not a credential change: the Admin API's saves of who holds manage take the
	// manage permission's row first (lockAdministrators, #402 decision 11) and never the user's,
	// and on PostgreSQL the user's row lock does not wait for their insert. So a grant asked for
	// takes that row too, after the user's, and whether manage is already held is read under it: a
	// grant landing in between is waited for and found rather than written a second time. A save
	// holding that row can still deadlock with this transaction where its insert's foreign-key
	// check waits for the user's row; the engine rolls one back whole and RunInTransaction reruns
	// it, as below, rather than an order imposed against it (#301).
	//
	// The body is safe to rerun on a deadlock, for the reason RevokeUserAuthStateTx gives: it
	// reads afresh, each write is a compare-and-set, an idempotent column write or an insert
	// whose absence was just read, and the outcome is reset first, so it is whatever the
	// committing attempt produced (#301).
	//
	// A recovery ends every session of the user and keeps none, a user-wide end, so the sweep
	// collects a logout token for every app that knew the user (#784 decisions 3 and 11). A
	// database with no settings row has no issuer to sign them as, and tells nobody.
	outcome := Outcome{Email: email, Username: username, UserID: user.ID}
	var notice revocation.LogoutNotice
	if settings != nil {
		outcome.Issuer = settings.Issuer
		notice = revocation.LogoutNotice{Subject: user.Subject, UserWide: true,
			Live: revocation.LiveUnder(settings)}
	}
	var turnstile turnstileChange
	var signInMethods signinmethods.PolicyChange
	var consoleURIs adminConsoleURIsChange
	var prePurgedBrowsers int64
	result, err := revocation.RevokeUserAuthStateTx(ctx, database, user.ID, "", notice, func(tx *sql.Tx) error {
		outcome.PasswordSet, outcome.OTPRemoved, outcome.ManageGranted = false, false, false
		outcome.TurnstileDisabled, turnstile = false, turnstileChange{}
		outcome.SignInMethodsReset, signInMethods = false, signinmethods.PolicyChange{}
		outcome.AdminConsoleURIs, consoleURIs = AdminConsoleURIsOutcome{}, adminConsoleURIsChange{}
		outcome.RecoveryCodesRemoved = false
		prePurgedBrowsers = 0

		if acquireErr := database.AcquireUserRow(ctx, tx, user.ID); acquireErr != nil {
			return acquireErr
		}
		if req.GrantManage || req.RegisterAdminConsoleURIs {
			if _, acquireErr := database.AcquireManagePermissionRow(ctx, tx); acquireErr != nil {
				return acquireErr
			}
		}
		current, readErr := database.GetUserByIDForUpdate(ctx, tx, user.ID)
		if readErr != nil {
			return readErr
		}
		if current == nil {
			return refused("the user holding %s was deleted while the command ran", label)
		}
		if (email != "" && current.Email != email) || (username != "" && !strings.EqualFold(current.Username, username)) {
			return refused("the account identifier changed while the command ran")
		}
		if !current.Enabled {
			return refused("the user holding %s was disabled while the command ran", label)
		}

		// The settings row is taken after the user's and the manage permission's: the user's row
		// stays the transaction's first statement, for the reason above, matching the lock order
		// of a user-bound sign-in methods save (acting user, settings, then console client) while
		// other settings saves hold the settings row alone, so neither waits in reverse order.
		if req.DisableTurnstile || req.ResetSignInMethods {
			var settingsErr error
			turnstile, signInMethods, settingsErr = applySettingsRecovery(ctx, database, tx, req.DisableTurnstile, req.ResetSignInMethods)
			if settingsErr != nil {
				return settingsErr
			}
			outcome.TurnstileDisabled = turnstile.done
			outcome.SignInMethodsReset = signInMethods.Changed || signInMethods.ConsoleReset
		}

		if passwordHash != "" {
			if writeErr := database.SetUserPasswordHash(ctx, tx, current.ID, passwordHash); writeErr != nil {
				return writeErr
			}
			outcome.PasswordSet = true
		}
		if req.RemoveOTP {
			// RemoveTx purges remembered browsers under the held user row lock before lowering
			// user_sessions (#1170 decision 4). Carry its deleted count into the single
			// recovery_command summary emitted after commit; RevokeUserAuthState's own purge below
			// then sees zero remaining rows and never double-counts or emits a second event.
			removed, removeErr := otpcredential.RemoveTx(ctx, database, tx, current)
			if removeErr != nil {
				return removeErr
			}
			// RemoveTx answers Removed == false both when nothing was enrolled and when its
			// compare-and-set lost to a concurrent change of the authenticator. Only the first is a
			// removal with nothing to remove; the second would leave an authenticator the operator
			// asked to remove, so the whole recovery is refused and nothing commits.
			if !removed.Removed && current.OTPEnabled {
				return refused("the OTP authenticator of the user holding %s changed while the "+
					"command ran, so nothing was written; run the command again", label)
			}
			outcome.OTPRemoved = removed.Removed
			outcome.RecoveryCodesRemoved = removed.RecoveryCodesDeleted
			prePurgedBrowsers = removed.ForgottenRememberedBrowserCount
		}
		if req.RemoveRecoveryCodes && !outcome.RecoveryCodesRemoved {
			deleted, deleteErr := recoverycode.DeleteTx(ctx, database, tx, current.ID)
			if deleteErr != nil {
				return deleteErr
			}
			outcome.RecoveryCodesRemoved = deleted
		}
		if req.GrantManage {
			grants, grantsErr := database.GetUserPermissionsByUserID(ctx, tx, current.ID)
			if grantsErr != nil {
				return grantsErr
			}
			alreadyHeld := false
			for _, grant := range grants {
				if grant.PermissionID == managePermissionID {
					alreadyHeld = true
					break
				}
			}
			if !alreadyHeld {
				if writeErr := database.CreateUserPermission(ctx, tx, &record.UserPermission{
					UserID:       current.ID,
					PermissionID: managePermissionID,
				}); writeErr != nil {
					return writeErr
				}
				outcome.ManageGranted = true
			}
		}
		if req.RegisterAdminConsoleURIs {
			var consoleErr error
			if consoleURIs, consoleErr = registerAdminConsoleURIs(ctx, database, tx, req.AdminConsoleBaseURL); consoleErr != nil {
				return consoleErr
			}
			outcome.AdminConsoleURIs = consoleURIs.outcome
		}
		return nil
	})
	if err != nil {
		return Outcome{}, err
	}
	result.ForgottenRememberedBrowserCount += prePurgedBrowsers
	outcome.Revocation = result

	// The audit events, after the commit, as every revocation site writes them: a record of a
	// rollback is a false record (#106 decision 5). Each is written only for what the committing
	// attempt did, and each names the command as the actor.
	if outcome.PasswordSet {
		auditLogger.Log(ctx, audit.EventUpdatedUserAuthentication, map[string]interface{}{
			"user_id": user.ID,
			"command": Actor,
		})
	}
	if outcome.OTPRemoved {
		auditLogger.Log(ctx, audit.EventDisabledOTP, map[string]interface{}{
			"user_id": user.ID,
			"command": Actor,
		})
	}
	if outcome.RecoveryCodesRemoved {
		auditLogger.Log(ctx, audit.EventRecoveryCodesDeleted, map[string]interface{}{
			"user_id": user.ID,
			"command": Actor,
		})
	}
	if outcome.ManageGranted {
		auditLogger.Log(ctx, audit.EventAddedUserPermission, map[string]interface{}{
			"user_id":       user.ID,
			"permission_id": managePermissionID,
			"command":       Actor,
		})
		// The record every change to who is an administrator writes, after the change's own, so
		// one filter or one alert rule sees every such change, a recovery's grant included
		// (#402 decision 6).
		auditLogger.Log(ctx, audit.EventAdministrativePermissionChanged, map[string]interface{}{
			"change":      "granted",
			"target_kind": "user",
			"target_id":   user.ID,
			"user_id":     user.ID,
			"permission_identifiers": []string{
				builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier,
			},
			"command": Actor,
		})
	}
	logTurnstileChange(ctx, auditLogger, turnstile)
	logSignInMethodsChange(ctx, auditLogger, signInMethods)
	logAdminConsoleURIsChange(ctx, auditLogger, consoleURIs)
	revocation.LogRevokedUserAuthStateByCommand(ctx, auditLogger, user.ID, revocation.ReasonRecoveryCommand,
		Actor, result)
	rememberedbrowser.LogOwnerForgotten(ctx, auditLogger, rememberedbrowser.OwnerForgottenAudit{
		UserID:        user.ID,
		Reason:        audit.RememberedBrowserReasonRecoveryCommand,
		AffectedCount: outcome.Revocation.ForgottenRememberedBrowserCount,
		ActorSource:   audit.RememberedBrowserActorSourceRecoveryCommand,
		Command:       Actor,
	})

	return outcome, nil
}

// managePermission answers the id of the auth server resource's manage permission, or the
// refusal of a database that holds none.
func managePermission(ctx context.Context, database Database) (int64, error) {
	resource, err := database.GetResourceByResourceIdentifier(ctx, nil, builtin.AuthServerResourceIdentifier)
	if err != nil {
		return 0, errs.Wrap(err, "unable to read the auth server resource")
	}
	if resource == nil {
		return 0, refused("the database holds no %s resource, so there is no %s permission to grant",
			builtin.AuthServerResourceIdentifier, builtin.ManagePermissionIdentifier)
	}
	permissions, err := database.GetPermissionsByResourceID(ctx, nil, resource.ID)
	if err != nil {
		return 0, errs.Wrap(err, "unable to read the resource's permissions")
	}
	for _, permission := range permissions {
		if permission.PermissionIdentifier == builtin.ManagePermissionIdentifier {
			return permission.ID, nil
		}
	}
	return 0, refused("the %s resource holds no %s permission",
		builtin.AuthServerResourceIdentifier, builtin.ManagePermissionIdentifier)
}

// runWithoutUser is a recovery that names no user: turning the Turnstile challenge off (#642
// decision 11), restoring both deployment sign-in method levels to defaults (#1110 decision 7),
// registering the admin console's addresses on admin-console-client (#738), or any combination
// together. No user is read and nobody's sessions end; everything asked runs in one transaction.
func runWithoutUser(ctx context.Context, database Database, auditLogger AuditLogger, req Request) (Outcome, error) {
	if !req.DisableTurnstile && !req.ResetSignInMethods && !req.RegisterAdminConsoleURIs {
		return Outcome{}, refused("nothing to do: no user is named and none of --disable-turnstile, " +
			"--reset-sign-in-methods or --register-admin-console-uris was asked")
	}
	var turnstile turnstileChange
	var signInMethods signinmethods.PolicyChange
	var consoleURIs adminConsoleURIsChange
	err := database.RunInTransaction(ctx, func(tx *sql.Tx) error {
		turnstile = turnstileChange{}
		signInMethods = signinmethods.PolicyChange{}
		consoleURIs = adminConsoleURIsChange{}
		// Take the administrators' lock first whenever --register-admin-console-uris is asked,
		// before applySettingsRecovery locks settings row 1 or reads anything, matching the
		// Admin API's lock order (AcquireManagePermissionRow before AcquireSettingsRow) and
		// leaving MySQL's snapshot unfixed across the wait (#1277).
		if req.RegisterAdminConsoleURIs {
			if _, acquireErr := database.AcquireManagePermissionRow(ctx, tx); acquireErr != nil {
				return acquireErr
			}
		}
		if req.DisableTurnstile || req.ResetSignInMethods {
			var settingsErr error
			turnstile, signInMethods, settingsErr = applySettingsRecovery(ctx, database, tx, req.DisableTurnstile, req.ResetSignInMethods)
			if settingsErr != nil {
				return settingsErr
			}
		}
		if req.RegisterAdminConsoleURIs {
			var consoleErr error
			if consoleURIs, consoleErr = registerAdminConsoleURIs(ctx, database, tx, req.AdminConsoleBaseURL); consoleErr != nil {
				return consoleErr
			}
		}
		return nil
	})
	if err != nil {
		return Outcome{}, err
	}
	logTurnstileChange(ctx, auditLogger, turnstile)
	logSignInMethodsChange(ctx, auditLogger, signInMethods)
	logAdminConsoleURIsChange(ctx, auditLogger, consoleURIs)
	return Outcome{
		TurnstileDisabled:  turnstile.done,
		SignInMethodsReset: signInMethods.Changed || signInMethods.ConsoleReset,
		AdminConsoleURIs:   consoleURIs.outcome,
	}, nil
}

// turnstileChange is what applySettingsRecovery did for Turnstile: whether it turned the challenge
// off, and the settings row before and after, which updated_turnstile_settings records the
// Turnstile values of.
type turnstileChange struct {
	done          bool
	before, after record.Settings
}

// applySettingsRecovery locks settings row 1 once inside tx, reads it afresh under the lock, and
// applies the requested Turnstile and/or sign-in-methods recovery writes in a single UpdateSettings
// call so unrelated sections are preserved (#407, #642 decision 11, #1110 decision 7). When
// neither requested action needs a write, the row is left unwritten. Safe to rerun on a deadlock:
// it reads afresh and writes only from constants.
func applySettingsRecovery(ctx context.Context, database Database, tx *sql.Tx, disableTurnstileFlag, resetSignInMethodsFlag bool) (
	turnstileChange, signinmethods.PolicyChange, error) {

	if err := database.AcquireSettingsRow(ctx, tx, 1); err != nil {
		return turnstileChange{}, signinmethods.PolicyChange{}, errs.Wrap(err, "unable to acquire the settings row")
	}
	settings, err := database.GetSettingsByID(ctx, tx, 1)
	if err != nil {
		return turnstileChange{}, signinmethods.PolicyChange{}, errs.Wrap(err, "unable to read the settings")
	}
	if settings == nil {
		switch {
		case disableTurnstileFlag && !resetSignInMethodsFlag:
			return turnstileChange{}, signinmethods.PolicyChange{}, refused("the database holds no settings row, so there is no " +
				"Turnstile challenge to turn off")
		case resetSignInMethodsFlag && !disableTurnstileFlag:
			return turnstileChange{}, signinmethods.PolicyChange{}, refused("the database holds no settings row, so there are no " +
				"sign-in methods to restore")
		default:
			return turnstileChange{}, signinmethods.PolicyChange{}, refused("the database holds no settings row, so there are no " +
				"settings to recover")
		}
	}

	var turnstile turnstileChange
	if disableTurnstileFlag && settings.TurnstileEnabled {
		turnstile = turnstileChange{done: true, before: *settings}
		settings.TurnstileEnabled = false
		turnstile.after = *settings
	}

	var signInMethods signinmethods.PolicyChange
	if resetSignInMethodsFlag {
		reg := signinmethods.Default()
		defaults := reg.DefaultPolicy()
		signInMethods = reg.DetectPolicyChange(settings, defaults)
		if signInMethods.Changed {
			l1, l2, encodeErr := signinmethods.EncodePolicy(defaults)
			if encodeErr != nil {
				return turnstileChange{}, signinmethods.PolicyChange{}, encodeErr
			}
			settings.SignInMethodsLevel1 = l1
			settings.SignInMethodsLevel2 = l2
		}

		client, err := database.GetClientByClientIdentifier(ctx, tx, builtin.AdminConsoleClientIdentifier)
		if err != nil {
			return turnstileChange{}, signinmethods.PolicyChange{}, err
		}
		ids, ok := signinmethods.DisabledMethods(client)
		if !ok || len(ids) > 0 {
			locked, lockErr := database.GetClientByIDForUpdate(ctx, tx, client.ID)
			if lockErr != nil {
				return turnstileChange{}, signinmethods.PolicyChange{}, lockErr
			}
			if locked == nil || !locked.IsSystemLevelClient() {
				return turnstileChange{}, signinmethods.PolicyChange{}, errs.New("admin console client changed during recovery")
			}
			locked.DisabledSignInMethods = "[]"
			if err := database.UpdateClient(ctx, tx, locked); err != nil {
				return turnstileChange{}, signinmethods.PolicyChange{}, err
			}
			signInMethods.ConsoleReset = true
		}
	}

	if !turnstile.done && !signInMethods.Changed {
		return turnstileChange{}, signInMethods, nil
	}
	if err := database.UpdateSettings(ctx, tx, settings); err != nil {
		return turnstileChange{}, signinmethods.PolicyChange{}, errs.Wrap(err, "unable to save the settings")
	}
	return turnstile, signInMethods, nil
}

// logSignInMethodsChange records a committed sign-in methods restore or repair through the shared
// audit helper with actor_source recovery_command and command equal to Actor (#1110 decisions 7
// and 14). Nothing is recorded when the stored policy was already at valid defaults and
// admin-console-client had no sign-in method exclusions to clear.
func logSignInMethodsChange(ctx context.Context, auditLogger AuditLogger, change signinmethods.PolicyChange) {
	signinmethods.LogPolicyChange(ctx, auditLogger, signinmethods.PolicyChangeAudit{
		Change:      change,
		ActorSource: audit.SignInMethodsActorSourceRecoveryCommand,
		Command:     Actor,
	})
}

// logTurnstileChange records a challenge turned off as updated_turnstile_settings, the event a save
// on the console's Turnstile page writes, with the command as the actor. Nothing is recorded when
// the challenge was already off.
func logTurnstileChange(ctx context.Context, auditLogger AuditLogger, change turnstileChange) {
	if !change.done {
		return
	}
	auditLogger.Log(ctx, audit.EventUpdatedTurnstileSettings, map[string]interface{}{
		"old":     turnstileAuditValues(&change.before),
		"new":     turnstileAuditValues(&change.after),
		"command": Actor,
	})
}

// turnstileAuditValues is what updated_turnstile_settings records of one side of a change, under
// the keys the Admin API's save records: the switch, the site key, which is public, and whether a
// secret key is stored, never the secret key.
func turnstileAuditValues(settings *record.Settings) map[string]interface{} {
	return map[string]interface{}{
		"turnstile_enabled":        settings.TurnstileEnabled,
		"turnstile_site_key":       settings.TurnstileSiteKey,
		"has_turnstile_secret_key": len(settings.TurnstileSecretKeyEncrypted) > 0,
	}
}
