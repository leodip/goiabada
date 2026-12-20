package accountops

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/leodip/goiabada/authserver/internal/accountnotice"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/backchannel"
	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/otpcredential"
	"github.com/leodip/goiabada/authserver/internal/permissions"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/recoverycode"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/revocation"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/core/errs"
)

// DeletionDatabase is the narrow database port for self-service account
// deletion, including the last-administrator guard, OTP verification, recovery
// code claim, remembered-browser purge, logout collection, and user deletion.
type DeletionDatabase interface {
	permissions.UserRemovalDatabase
	otpcredential.Database
	revocation.Database
	recoverycode.RecoveryCodeDatabase

	GetUserBySubject(ctx context.Context, tx *sql.Tx, subject string) (*record.User, error)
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
// credentials are evaluated (#783 decision 3).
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

// VerifyDeletionOTPCode checks code against user's stored authenticator,
// charges the credential-failure bucket, audits replay/clock-ahead/lockout
// events, and schedules the OTPLockout notice when the failure disables the
// authenticator (#489, #724 decision 7, #950).
func VerifyDeletionOTPCode(
	ctx context.Context,
	database DeletionDatabase,
	auditLogger AuditLogger,
	credentialFailures CredentialFailureRecorder,
	dataCipher *encryption.DataCipher,
	notifier AccountNotifier,
	user *record.User,
	subject string,
	code string,
) error {
	verified, err := otpcredential.VerifyStored(ctx, database, dataCipher, user, code, time.Now().UTC())
	if err != nil {
		return err
	}

	switch verified.Outcome {
	case otpcredential.OutcomeMatched:
		return nil
	case otpcredential.OutcomeReplayed:
		if !verified.Disabled {
			current, readErr := database.GetUserByID(ctx, nil, user.ID)
			if readErr != nil {
				return readErr
			}
			if current == nil {
				return ErrUserNotFound
			}
		}
		recordCredentialFailure(credentialFailures)
		auditLogger.Log(ctx, audit.EventOTPCodeReplayDetected, map[string]interface{}{
			"user_id":        user.ID,
			"step":           verified.Step,
			"logged_in_user": subject,
		})
	case otpcredential.OutcomeClockAhead:
		recordCredentialFailure(credentialFailures)
		auditLogger.Log(ctx, audit.EventAuthFailedOTP, map[string]interface{}{
			"user_id":        user.ID,
			"logged_in_user": subject,
			"reason":         audit.AuthFailedOTPClockAhead,
		})
	default:
		recordCredentialFailure(credentialFailures)
	}

	if verified.Disabled {
		auditLogger.Log(ctx, audit.EventOTPAuthenticatorDisabled, map[string]interface{}{
			"user_id":        user.ID,
			"logged_in_user": subject,
		})
		notifier.Send(accountnotice.OTPLockout, accountnotice.To(verified.Current))
	}
	return ErrOTPIncorrectCode
}

// DeleteAccountInput holds the plain values for committing a self-service
// account deletion.
type DeleteAccountInput struct {
	Subject  string
	Settings *record.Settings
	// User is the edge-read user snapshot compared unconditionally under lock.
	User            *record.User
	OTPCodeVerified bool
	RecoveryCode    string
	// CeremonyVerified is true when the auth server's Delete Account card already
	// verified a flow-scoped post-launch fresh authentication ceremony proof (#1276).
	// When true, inline OTP/recovery-code parameters are not required, while all
	// in-lock snapshot checks (PasswordHash, AuthStateGeneration, Level2Generation,
	// newly enabled second factor, and last-administrator lock) remain enforced.
	CeremonyVerified bool
}

// DeleteAccount deletes the caller's own account inside a single transaction
// guarded by the administrators' lock, enforcing snapshot checks, recovery-code
// verification when used, remembered-browser purge, back-channel logout
// collection, and last-administrator protection, then emits post-commit
// notices, audits, and logout deliveries (#783, #1170).
func DeleteAccount(
	ctx context.Context,
	database DeletionDatabase,
	auditLogger AuditLogger,
	credentialFailures CredentialFailureRecorder,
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
	recoveryCodeSent := !recoverycode.IsBlankRecoveryCode(in.RecoveryCode)
	useRecoveryCode := false
	if hasSecondFactor && !in.CeremonyVerified {
		switch {
		case user.OTPEnabled && in.OTPCodeVerified:
			// OTP code was verified by VerifyDeletionOTPCode ahead of the transaction.
		case recoveryCodeSent:
			useRecoveryCode = true
		default:
			return ErrOTPCodeRequired
		}
	}

	var recovery recoverycode.RecoveryCodeResult
	usedOTPCode := !in.CeremonyVerified && user.OTPEnabled && !useRecoveryCode
	var current *record.User
	var deliveries []backchannel.Delivery
	var forgottenRememberedBrowsers int64

	err := database.RunInTransaction(ctx, func(tx *sql.Tx) error {
		current = nil
		recovery = recoverycode.RecoveryCodeResult{}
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
		if in.CeremonyVerified && locked.AuthStateGeneration != user.AuthStateGeneration {
			return ErrConcurrentUpdate
		}
		stillRequired := signinmethods.Default().HoldsAnyRegisteredAtLevel(signinmethods.Level2, locked)
		if stillRequired && !hasSecondFactor {
			return ErrSecondFactorRequired
		}
		if stillRequired && in.CeremonyVerified && locked.Level2Generation != user.Level2Generation {
			return ErrAuthenticatorReplaced
		}
		if stillRequired && usedOTPCode && (!locked.OTPEnabled || locked.Level2Generation != user.Level2Generation) {
			return ErrAuthenticatorReplaced
		}
		if useRecoveryCode {
			var claimErr error
			recovery, claimErr = recoverycode.UseRecoveryCodeTx(ctx, database, tx, locked, in.RecoveryCode)
			if claimErr != nil {
				return errs.Wrap(claimErr, "unable to verify the recovery code")
			}
			if recovery.Outcome != recoverycode.RecoveryCodeAccepted {
				// Commit only the failure counter. No deletion or other effects.
				return nil
			}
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

	if err == nil && useRecoveryCode && recovery.Outcome != recoverycode.RecoveryCodeAccepted {
		if recovery.Disabled {
			auditLogger.Log(ctx, audit.EventRecoveryCodesDisabled, map[string]interface{}{
				"user_id":        user.ID,
				"logged_in_user": in.Subject,
			})
			notifier.Send(accountnotice.RecoveryCodesLockout, accountnotice.To(recovery.Current))
		}
		recordCredentialFailure(credentialFailures)
		if recovery.Outcome == recoverycode.RecoveryCodeReplayed {
			auditLogger.Log(ctx, audit.EventRecoveryCodeReplayDetected, map[string]interface{}{
				"user_id":        user.ID,
				"logged_in_user": in.Subject,
			})
		}
		return ErrInvalidRecoveryCode
	}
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

func isErrorIs(err, target error) bool {
	return errors.Is(err, target)
}
