package apihandlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/leodip/goiabada/authserver/internal/errcode"
	"github.com/leodip/goiabada/authserver/internal/recoverycode"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"

	"github.com/leodip/goiabada/authserver/internal/accountnotice"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/backchannel"
	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/otpcredential"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/revocation"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
)

// accountDeletionDatabase is what POST /api/v1/account/deletion needs: the caller's row, what the
// last-administrator guard reads, the stored authenticator's verification, the recovery code's
// claim, the apps the deletion tells, and the deletion.
type accountDeletionDatabase interface {
	userRemovalDatabase
	otpcredential.Database
	revocation.Database

	GetUserBySubject(ctx context.Context, tx *sql.Tx, subject string) (*record.User, error)
	recoverycode.RecoveryCodeDatabase
	DeleteUser(ctx context.Context, tx *sql.Tx, userID int64) error
}

// The deletion's transaction returns these to say why it rolled back, so the response is written
// after it rather than inside a body a deadlock can run again.
var (
	// errSecondFactorNowRequired is two-factor authentication turned on after the request read the
	// account without it, so the request carried no second factor that was checked.
	errSecondFactorNowRequired = errors.New("two-factor authentication was turned on after the account was read")
	// errAccountGone is the account deleted by another request after this one read it.
	errAccountGone = errors.New("the account was deleted after it was read")
	// errPasswordReplaced is the password changed after the request checked the one it carried, so
	// the password the deletion was asked with is no longer the account's.
	errPasswordReplaced = errors.New("the password was replaced after it was checked")
	// errAuthenticatorReplaced is the authenticator removed and enrolled again after the request
	// accepted its code, so the code belongs to an authenticator the account no longer has.
	errAuthenticatorReplaced = errors.New("the authenticator was replaced after its code was checked")
)

// HandleAccountDeletionPost - POST /api/v1/account/deletion
//
// Deletes the caller's own account, at once, given their password and, while two-factor
// authentication is on, an authenticator code or a recovery code (#783). Mounted behind
// RequireAdminConsoleClient, so only the admin console's own pages reach it, and behind the
// account_password limiter: a wrong password, a wrong authenticator code and a wrong recovery code
// each spend it, as the password guessed here is guessed on every route that checks it (decision 4).
//
// The refusals come in decision 3's order. The setting off is 403 ACCOUNT_DELETION_DISABLED, before
// the body is read. The last enabled user holding authserver:manage is 409 LAST_ADMINISTRATOR,
// checked before any credential, so that user spends no password attempt and no code, and again
// under the administrators' lock. Then the password, AUTHENTICATION_FAILED, and with two-factor on
// the second factor: none is OTP_CODE_REQUIRED, a wrong, replayed or next-step authenticator code
// INVALID_OTP_CODE (the next step still writes auth_failed_otp with reason clock_ahead, #950), and
// a wrong or used recovery code INVALID_RECOVERY_CODE, the sign-in page's sentence for both
// (decision 2).
//
// The deletion is DeleteUser in a transaction whose first statement takes the administrators' lock,
// rolled back when it would leave no enabled user holding manage. A recovery code is claimed on that
// same transaction, so a deletion refused or rolled back spends none, and one that commits deletes it
// with the rest of the set. A refused code commits only its failure count.
// The row read under its lock must still hold the password and the
// authenticator the request was checked against: one replaced in between is refused as a wrong
// password or code, spending nothing. Before reading sessions and deleting the user, the transaction
// purges the owner's remembered browsers (active and stale alike) under the held owner row lock so
// the actual removed count is captured before DeleteUser's cascade and rolls back atomically on any
// refusal or fault (#1170 decisions 4 and 12). The deletion ends every session the user has, so every
// app that knew the user is told, read on the same transaction before the delete (#784 decision 3).
// After the commit, deleted_own_account is written, a positive forgotten browser count publishes one
// remembered_browser_forgotten summary (reason: account_deleted, actor_source: self), those apps are
// sent their logout tokens, and the user is sent "Your account was deleted", addressed to their row
// as the deletion read it under the row's lock.
func HandleAccountDeletionPost(
	database accountDeletionDatabase,
	auditLogger AuditLogger,
	credentialFailures CredentialFailureRecorder,
	dataCipher *encryption.DataCipher,
	notifier AccountNotifier,
	logoutTokens logoutTokenSender,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, subject, ok := accountCaller(w, r)
		if !ok {
			return
		}

		// The endpoint checks the setting itself on every request: the console reads it from its
		// cached public settings, which decide only what it shows (decision 6).
		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}
		if !settings.AccountDeletionEnabled {
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountDeletionDisabled, nil),
				"ACCOUNT_DELETION_DISABLED", http.StatusForbidden)
			return
		}

		var req api.DeleteAccountRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}
		otpCode := strings.TrimSpace(req.OTPCode)
		recoveryCodeSent := !recoverycode.IsBlankRecoveryCode(req.RecoveryCode)
		// The shape of the request rather than a credential, so it is refused before anything is
		// read or checked, and spends nothing.
		if otpCode != "" && recoveryCodeSent {
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountDeletionOneSecondFactor, nil),
				"VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		user, err := database.GetUserBySubject(r.Context(), nil, subject)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}
		if user == nil {
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// Before any credential: only a holder of manage can meet this, so the early answer tells
		// them nothing they don't know, and it spares them a password attempt and a code (decision
		// 3). The deletion's transaction asks again under the lock, which is what decides.
		sole, err := soleAdministrator(r.Context(), database, user)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}
		// 409 LAST_ADMINISTRATOR, as every guarded write is answered, with a sentence of its own:
		// the one the other writes use is worded for an administrator acting on another user
		// (decision 9). The deletion's transaction answers its own refusal the same way.
		lastAdministrator := i18n.NewLocalizedError(errcode.AccountDeletionLastAdministrator, nil)
		if sole {
			writeLocalizedError(w, r, lastAdministrator, "LAST_ADMINISTRATOR", http.StatusConflict)
			return
		}

		// An empty password compares nothing, so it is refused without spending the budget (#219, #719).
		if req.Password == "" {
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountPasswordIncorrect, nil),
				"AUTHENTICATION_FAILED", http.StatusBadRequest)
			return
		}
		if !passwordhash.Verify(user.PasswordHash, req.Password) {
			credentialFailures.RecordCredentialFailure(r)
			auditLogger.Log(r.Context(), audit.EventAuthFailedPwd, map[string]interface{}{
				"user_id":        user.ID,
				"logged_in_user": subject,
			})
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountPasswordIncorrect, nil),
				"AUTHENTICATION_FAILED", http.StatusBadRequest)
			return
		}

		// The second factor while two-factor authentication is on. A recovery code is checked inside
		// the deletion's transaction below; an authenticator code is checked here, against the
		// stored authenticator, as at sign-in.
		useRecoveryCode := false
		hasSecondFactor := signinmethods.Default().HoldsAnyRegisteredAtLevel(signinmethods.Level2, user)
		if hasSecondFactor {
			switch {
			case user.OTPEnabled && otpCode != "":
				if !verifyDeletionOTPCode(w, r, database, auditLogger, credentialFailures, dataCipher, notifier,
					user, subject, otpCode) {
					return
				}
			case recoveryCodeSent:
				useRecoveryCode = true
			default:
				writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountOTPCodeRequired, nil),
					"OTP_CODE_REQUIRED", http.StatusBadRequest)
				return
			}
		}

		var recovery recoverycode.RecoveryCodeResult
		usedOTPCode := user.OTPEnabled && !useRecoveryCode
		// The owner's remembered browsers are purged and counted under the held user row lock
		// before session reads and DeleteUser's cascade (#1170 decision 4), and the apps the
		// deletion tells are read on the same transaction before the delete (#784 decision 3).
		// Safe to rerun: current, deliveries, and forgottenRememberedBrowsers are the committing
		// attempt's.
		var current *record.User
		var deliveries []backchannel.Delivery
		var forgottenRememberedBrowsers int64
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			current = nil
			recovery = recoverycode.RecoveryCodeResult{}
			deliveries = nil
			forgottenRememberedBrowsers = 0
			administrators, lockErr := lockAdministrators(r.Context(), database, tx)
			if lockErr != nil {
				return lockErr
			}
			locked, readErr := database.GetUserByIDForUpdate(r.Context(), tx, user.ID)
			if readErr != nil {
				return errs.Wrap(readErr, "unable to read the account under its lock")
			}
			if locked == nil {
				return errAccountGone
			}
			// The credentials were checked against the first read, so the row under the lock must still
			// hold them: a password change, or an authenticator removed and enrolled again, committed in
			// between leaves this request asking with credentials the account no longer has.
			if locked.PasswordHash != user.PasswordHash {
				return errPasswordReplaced
			}
			stillRequired := signinmethods.Default().HoldsAnyRegisteredAtLevel(signinmethods.Level2, locked)
			if stillRequired && !hasSecondFactor {
				return errSecondFactorNowRequired
			}
			// Two-factor removed meanwhile leaves the password alone enough, as decision 1 allows.
			if stillRequired && usedOTPCode && (!locked.OTPEnabled || locked.Level2Generation != user.Level2Generation) {
				return errAuthenticatorReplaced
			}
			if useRecoveryCode {
				var claimErr error
				recovery, claimErr = recoverycode.UseRecoveryCodeTx(r.Context(), database, tx, locked, req.RecoveryCode)
				if claimErr != nil {
					return errs.Wrap(claimErr, "unable to verify the recovery code")
				}
				if recovery.Outcome != recoverycode.RecoveryCodeAccepted {
					// Commit only the failure counter. No deletion or other effects.
					return nil
				}
			}
			holdsManage, guardErr := administrators.userHoldsManage(r.Context(), database, user.ID)
			if guardErr != nil {
				return guardErr
			}
			if decideErr := administrators.decide(r.Context(), holdsManage); decideErr != nil {
				return decideErr
			}
			forgotten, purgeErr := database.DeleteRememberedBrowsersByUserID(r.Context(), tx, user.ID)
			if purgeErr != nil {
				return errs.Wrap(purgeErr, "unable to purge remembered browsers before account deletion")
			}
			told, collectErr := revocation.UserWideDeliveries(r.Context(), database, tx, user.ID, locked.Subject,
				sessionLive(settings))
			if collectErr != nil {
				return collectErr
			}
			if deleteErr := database.DeleteUser(r.Context(), tx, user.ID); deleteErr != nil {
				return errs.Wrap(deleteErr, "unable to delete the account")
			}
			if leaveErr := administrators.leavesAnAdministrator(r.Context()); leaveErr != nil {
				return leaveErr
			}
			current = locked
			deliveries = told
			forgottenRememberedBrowsers = forgotten
			return nil
		})
		switch {
		case errors.Is(err, errLastAdministrator):
			writeLocalizedError(w, r, lastAdministrator, "LAST_ADMINISTRATOR", http.StatusConflict)
			return
		case err == nil && useRecoveryCode && recovery.Outcome != recoverycode.RecoveryCodeAccepted:
			refuseDeletionRecoveryCode(w, r, auditLogger, credentialFailures, notifier, user.ID, subject, recovery)
			return
		case errors.Is(err, errPasswordReplaced):
			// Not a guess: the password was right when it was checked, so it spends nothing.
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountPasswordIncorrect, nil),
				"AUTHENTICATION_FAILED", http.StatusBadRequest)
			return
		case errors.Is(err, errAuthenticatorReplaced):
			// Answered as a wrong code, which it now is, and spends nothing for the same reason.
			writeLocalizedError(w, r, i18n.NewLocalizedError(i18n.ErrCodeOTPIncorrectCode, nil),
				"INVALID_OTP_CODE", http.StatusBadRequest)
			return
		case errors.Is(err, errSecondFactorNowRequired):
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountOTPCodeRequired, nil),
				"OTP_CODE_REQUIRED", http.StatusBadRequest)
			return
		case errors.Is(err, errAccountGone):
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		case err != nil:
			writeInternalServerError(w, r, err)
			return
		}

		// The account is gone: from here every session it had has ended and its access tokens are
		// refused at the next call, since the user no longer resolves (decision 8). The notice is
		// captured now, from the row the deletion read, so the job needs nothing of the account.
		defer notifier.Send(r, accountnotice.AccountDeleted, accountnotice.To(current))

		auditLogger.Log(r.Context(), audit.EventDeletedOwnAccount, map[string]interface{}{
			"user_id":        user.ID,
			"logged_in_user": subject,
		})
		rememberedbrowser.LogOwnerForgotten(r.Context(), auditLogger, rememberedbrowser.OwnerForgottenAudit{
			UserID:        user.ID,
			Reason:        audit.RememberedBrowserReasonAccountDeleted,
			AffectedCount: forgottenRememberedBrowsers,
			ActorSource:   audit.RememberedBrowserActorSourceSelf,
			LoggedInUser:  subject,
		})
		logoutTokens.Send(r.Context(), settings.Issuer, deliveries)

		writeJSON(w, r, http.StatusOK, api.SuccessResponse{Success: true})
	}
}

// soleAdministrator reports whether deleting user would leave no enabled user holding
// authserver:manage: user holds it (directly, through a role, or through a group's own permissions
// or roles), is enabled, and is the only enabled holder. It reads in a transaction of its own that
// writes nothing, under the administrators' lock the guard's reads are made under, and only the
// deletion's own transaction decides.
func soleAdministrator(ctx context.Context, database accountDeletionDatabase, user *record.User) (bool, error) {
	// Safe to rerun: sole is the committing attempt's.
	var sole bool
	err := database.RunInTransaction(ctx, func(tx *sql.Tx) error {
		sole = false
		administrators, err := lockAdministrators(ctx, database, tx)
		if err != nil {
			return err
		}
		holdsManage, err := administrators.userHoldsManage(ctx, database, user.ID)
		if err != nil || !holdsManage || !user.Enabled {
			return err
		}
		holders, err := database.CountEnabledUsersHoldingPermission(ctx, tx, administrators.manageID)
		if err != nil {
			return errs.Wrap(err, "unable to count the administrators")
		}
		sole = holders == 1
		return nil
	})
	return sole, err
}

// verifyDeletionOTPCode checks code against the user's stored authenticator, claiming its step, and
// answers the refusal when it is not accepted, reporting whether the deletion may go on. Every
// refused code — wrong, replayed, or from the next step — spends the budget and advances the
// authenticator's consecutive-failure count, as everywhere a stored authenticator's code is checked
// (NIST SP 800-63B section 3.2.2, #489, #950); the refusal that disables the authenticator is
// audited and told, as at sign-in (#724 decision 7). A code from the next step still writes
// auth_failed_otp with reason clock_ahead and is answered INVALID_OTP_CODE like any other wrong
// code.
func verifyDeletionOTPCode(w http.ResponseWriter, r *http.Request, database accountDeletionDatabase,
	auditLogger AuditLogger, credentialFailures CredentialFailureRecorder, dataCipher *encryption.DataCipher,
	notifier AccountNotifier, user *record.User, subject string, code string) bool {

	verified, err := otpcredential.VerifyStored(r.Context(), database, dataCipher, user, code, time.Now().UTC())
	if err != nil {
		writeInternalServerError(w, r, err)
		return false
	}

	// A replayed code is answered as a wrong one, so the caller cannot tell them apart (#111).
	incorrectOTPCode := i18n.NewLocalizedError(i18n.ErrCodeOTPIncorrectCode, nil)
	switch verified.Outcome {
	case otpcredential.OutcomeMatched:
		return true
	case otpcredential.OutcomeReplayed:
		// The claim matches no row for an account deleted after this request read it, too. That is
		// no replay: the account gone is the 404 a request arriving a moment later would get, with
		// nothing spent or audited (#796 decision 3). A replay on an account still there is
		// answered as a wrong code, as below. A refusal that disabled the authenticator counted
		// against the account's row, so the account was there when the code was claimed: it is a
		// replay, and its committed lockout is audited and told whatever a read now would say.
		if !verified.Disabled {
			current, readErr := database.GetUserByID(r.Context(), nil, user.ID)
			if readErr != nil {
				writeInternalServerError(w, r, readErr)
				return false
			}
			if current == nil {
				writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
				return false
			}
		}
		credentialFailures.RecordCredentialFailure(r)
		auditLogger.Log(r.Context(), audit.EventOTPCodeReplayDetected, map[string]interface{}{
			"user_id":        user.ID,
			"step":           verified.Step,
			"logged_in_user": subject,
		})
	case otpcredential.OutcomeClockAhead:
		credentialFailures.RecordCredentialFailure(r)
		auditLogger.Log(r.Context(), audit.EventAuthFailedOTP, map[string]interface{}{
			"user_id":        user.ID,
			"logged_in_user": subject,
			"reason":         audit.AuthFailedOTPClockAhead,
		})
	default:
		credentialFailures.RecordCredentialFailure(r)
	}

	if verified.Disabled {
		auditLogger.Log(r.Context(), audit.EventOTPAuthenticatorDisabled, map[string]interface{}{
			"user_id":        user.ID,
			"logged_in_user": subject,
		})
		defer notifier.Send(r, accountnotice.OTPLockout, accountnotice.To(verified.Current))
	}
	writeLocalizedError(w, r, incorrectOTPCode, "INVALID_OTP_CODE", http.StatusBadRequest)
	return false
}

// A wrong, replayed or disabled code has the same public refusal.
func refuseDeletionRecoveryCode(w http.ResponseWriter, r *http.Request, auditLogger AuditLogger,
	credentialFailures CredentialFailureRecorder, notifier AccountNotifier, userID int64, subject string, result recoverycode.RecoveryCodeResult) {
	if result.Disabled {
		auditLogger.Log(r.Context(), audit.EventRecoveryCodesDisabled, map[string]interface{}{"user_id": userID, "logged_in_user": subject})
		defer notifier.Send(r, accountnotice.RecoveryCodesLockout, accountnotice.To(result.Current))
	}
	credentialFailures.RecordCredentialFailure(r)
	if result.Outcome == recoverycode.RecoveryCodeReplayed {
		auditLogger.Log(r.Context(), audit.EventRecoveryCodeReplayDetected, map[string]interface{}{
			"user_id":        userID,
			"logged_in_user": subject,
		})
	}
	writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.OTPIncorrectRecoveryCode, nil),
		"INVALID_RECOVERY_CODE", http.StatusBadRequest)
}
