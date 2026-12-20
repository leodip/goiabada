package accountops

import (
	"context"
	"database/sql"

	"github.com/leodip/goiabada/authserver/internal/accountnotice"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/backchannel"
	"github.com/leodip/goiabada/authserver/internal/permissions"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/revocation"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/core/errs"
)

// DeletionDatabase is the narrow database port for self-service account
// deletion, including the last-administrator guard, remembered-browser purge,
// logout collection, and user deletion.
type DeletionDatabase interface {
	permissions.UserRemovalDatabase
	revocation.Database

	GetUserBySubject(ctx context.Context, tx *sql.Tx, subject string) (*record.User, error)
	GetUserByIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	DeleteUser(ctx context.Context, tx *sql.Tx, userID int64) error
}

// CheckAccountDeletionEnabled checks whether self-service account deletion is
// enabled by settings (#783 decision 6).
func CheckAccountDeletionEnabled(settings *record.Settings) error {
	if !settings.AccountDeletionEnabled {
		return ErrAccountDeletionDisabled
	}
	return nil
}

// CheckSoleAdministrator reports whether deleting user would leave no enabled
// user holding authserver:manage, checked under the administrators' lock before
// credentials or proofs are consumed (#783 decision 3).
func CheckSoleAdministrator(ctx context.Context, database DeletionDatabase, user *record.User) (bool, error) {
	var sole bool
	err := database.RunInTransaction(ctx, func(tx *sql.Tx) error {
		sole = false
		administrators, err := permissions.LockAdministrators(ctx, database, tx)
		if err != nil {
			return err
		}
		holdsManage, err := administrators.UserHoldsManage(ctx, database, user.ID)
		if err != nil || !holdsManage || !user.Enabled {
			return err
		}
		holders, err := database.CountEnabledUsersHoldingPermission(ctx, tx, administrators.ManageID())
		if err != nil {
			return errs.Wrap(err, "unable to count the administrators")
		}
		sole = holders == 1
		return nil
	})
	return sole, err
}

// DeleteAccountInput holds the plain values for committing a self-service
// account deletion from the authserver Delete Account card (after verifying
// its flow-scoped post-launch fresh authentication proof, #1276, #1278).
type DeleteAccountInput struct {
	Subject  string
	Settings *record.Settings
	// User is the edge-read user snapshot compared unconditionally under lock.
	User *record.User
}

// DeleteAccount deletes the caller's own account inside a single transaction
// guarded by the administrators' lock, enforcing snapshot checks (PasswordHash,
// AuthStateGeneration, Level2Generation, newly enabled second factor),
// remembered-browser purge, back-channel logout collection, and
// last-administrator protection, then emits post-commit notices, audits, and
// logout deliveries (#783, #1170, #1276, #1278).
func DeleteAccount(
	ctx context.Context,
	database DeletionDatabase,
	auditLogger AuditLogger,
	notifier AccountNotifier,
	logoutTokens LogoutTokenSender,
	in DeleteAccountInput,
) error {
	if err := CheckAccountDeletionEnabled(in.Settings); err != nil {
		return err
	}

	user := in.User
	if err := requireUserSnapshot(in.Subject, user); err != nil {
		return err
	}

	hasSecondFactor := signinmethods.Default().HoldsAnyRegisteredAtLevel(signinmethods.Level2, user)

	var current *record.User
	var deliveries []backchannel.Delivery
	var forgottenRememberedBrowsers int64

	err := database.RunInTransaction(ctx, func(tx *sql.Tx) error {
		current = nil
		deliveries = nil
		forgottenRememberedBrowsers = 0

		administrators, lockErr := permissions.LockAdministrators(ctx, database, tx)
		if lockErr != nil {
			return lockErr
		}
		locked, readErr := database.GetUserByIDForUpdate(ctx, tx, user.ID)
		if readErr != nil {
			return errs.Wrap(readErr, "unable to read the account under its lock")
		}
		if locked == nil {
			return ErrAccountGone
		}
		if locked.PasswordHash != user.PasswordHash {
			return ErrPasswordReplaced
		}
		if locked.AuthStateGeneration != user.AuthStateGeneration {
			return ErrConcurrentUpdate
		}
		stillRequired := signinmethods.Default().HoldsAnyRegisteredAtLevel(signinmethods.Level2, locked)
		if stillRequired && !hasSecondFactor {
			return ErrSecondFactorRequired
		}
		if stillRequired && locked.Level2Generation != user.Level2Generation {
			return ErrAuthenticatorReplaced
		}
		holdsManage, guardErr := administrators.UserHoldsManage(ctx, database, user.ID)
		if guardErr != nil {
			return guardErr
		}
		if decideErr := administrators.Decide(ctx, holdsManage); decideErr != nil {
			return decideErr
		}
		forgotten, purgeErr := database.DeleteRememberedBrowsersByUserID(ctx, tx, user.ID)
		if purgeErr != nil {
			return errs.Wrap(purgeErr, "unable to purge remembered browsers before account deletion")
		}
		told, collectErr := revocation.UserWideDeliveries(ctx, database, tx, user.ID, locked.Subject,
			revocation.LiveUnder(in.Settings))
		if collectErr != nil {
			return collectErr
		}
		if deleteErr := database.DeleteUser(ctx, tx, user.ID); deleteErr != nil {
			return errs.Wrap(deleteErr, "unable to delete the account")
		}
		if leaveErr := administrators.LeavesAnAdministrator(ctx); leaveErr != nil {
			return leaveErr
		}
		current = locked
		deliveries = told
		forgottenRememberedBrowsers = forgotten
		return nil
	})
	if err != nil {
		return err
	}

	notifier.Send(accountnotice.AccountDeleted, accountnotice.To(current))
	auditLogger.Log(ctx, audit.EventDeletedOwnAccount, map[string]interface{}{
		"user_id":        user.ID,
		"logged_in_user": in.Subject,
	})
	rememberedbrowser.LogOwnerForgotten(ctx, auditLogger, rememberedbrowser.OwnerForgottenAudit{
		UserID:        user.ID,
		Reason:        audit.RememberedBrowserReasonAccountDeleted,
		AffectedCount: forgottenRememberedBrowsers,
		ActorSource:   audit.RememberedBrowserActorSourceSelf,
		LoggedInUser:  in.Subject,
	})
	logoutTokens.Send(ctx, in.Settings.Issuer, deliveries)
	return nil
}
