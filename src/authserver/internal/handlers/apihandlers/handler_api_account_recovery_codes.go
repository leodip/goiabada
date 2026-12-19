package apihandlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/leodip/goiabada/authserver/internal/accountnotice"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/errcode"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/recoverycode"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
)

type accountRecoveryCodesDatabase interface {
	recoverycode.CreateDatabase
	recoverycode.DeleteDatabase

	GetUserBySubject(ctx context.Context, tx *sql.Tx, subject string) (*record.User, error)
	CountUnusedUserRecoveryCodes(ctx context.Context, tx *sql.Tx, userID int64) (int, error)
}

// HandleAccountRecoveryCodesGet reads the status under the same user lock as set changes,
// so a concurrent replacement cannot mix the old count with the new lockout state.
func HandleAccountRecoveryCodesGet(database accountRecoveryCodesDatabase) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, _, ok := accountCaller(w, r); !ok {
			return
		}
		id, ok := reqctx.ActingUserIDFrom(r.Context())
		if !ok || id <= 0 {
			writeInternalServerError(w, r, errs.New("missing acting user for recovery code status"))
			return
		}
		var status api.AccountRecoveryCodesResponse
		var found bool
		err := database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			user, err := database.GetUserByIDForUpdate(r.Context(), tx, id)
			found = user != nil
			if err != nil || !found {
				return err
			}
			status = api.AccountRecoveryCodesResponse{
				Eligible:  signinmethods.Default().HoldsAnyRegisteredAtLevel(signinmethods.Level2, user),
				LockedOut: user.RecoveryCodeConsecutiveFailures >= record.RecoveryCodeConsecutiveFailureLimit,
			}
			status.Total, err = database.CountUserRecoveryCodes(r.Context(), tx, id)
			if err != nil || status.Total == 0 {
				return err
			}
			status.Remaining, err = database.CountUnusedUserRecoveryCodes(r.Context(), tx, id)
			return err
		})
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}
		if !found {
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		writeJSON(w, r, http.StatusOK, status)
	}
}

// Check the password before revealing whether a primary or a set exists.
func recoveryCodesOwner(w http.ResponseWriter, r *http.Request, database accountRecoveryCodesDatabase,
	auditLogger AuditLogger, credentialFailures CredentialFailureRecorder) (*record.User, string) {
	_, subject, ok := accountCaller(w, r)
	if !ok {
		return nil, ""
	}

	var req api.ChangeAccountRecoveryCodesRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
		return nil, ""
	}

	user, err := database.GetUserBySubject(r.Context(), nil, subject)
	if err != nil {
		writeInternalServerError(w, r, err)
		return nil, ""
	}
	if user == nil {
		writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
		return nil, ""
	}

	// An empty password compares nothing, so it is refused without spending the budget (#219, #719).
	if req.Password == "" {
		writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountPasswordIncorrect, nil), "AUTHENTICATION_FAILED", http.StatusBadRequest)
		return nil, ""
	}
	if !passwordhash.Verify(user.PasswordHash, req.Password) {
		credentialFailures.RecordCredentialFailure(r)
		auditLogger.Log(r.Context(), audit.EventAuthFailedPwd, map[string]interface{}{
			"user_id":        user.ID,
			"logged_in_user": subject,
		})
		writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountPasswordIncorrect, nil), "AUTHENTICATION_FAILED", http.StatusBadRequest)
		return nil, ""
	}

	return user, subject
}

func writeRecoveryCodesChangeError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, recoverycode.ErrPasswordChanged) {
		// As on account deletion, a previously correct password was not a failed guess.
		writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountPasswordIncorrect, nil), "AUTHENTICATION_FAILED", http.StatusBadRequest)
		return
	}
	writeInternalServerError(w, r, err)
}

// HandleAccountRecoveryCodesPost creates or replaces a set and returns it once.
func HandleAccountRecoveryCodesPost(
	database accountRecoveryCodesDatabase,
	auditLogger AuditLogger,
	credentialFailures CredentialFailureRecorder,
	notifier AccountNotifier,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, subject := recoveryCodesOwner(w, r, database, auditLogger, credentialFailures)
		if user == nil {
			return
		}
		notEnabled := i18n.NewLocalizedError(errcode.TwoFactorNotEnabled, nil)
		if !signinmethods.Default().HoldsAnyRegisteredAtLevel(signinmethods.Level2, user) {
			writeLocalizedError(w, r, notEnabled, "TWO_FACTOR_NOT_ENABLED", http.StatusBadRequest)
			return
		}

		codes, current, replaced, err := recoverycode.CreateOrReplace(r.Context(), database, user)
		if err != nil {
			writeRecoveryCodesChangeError(w, r, err)
			return
		}
		if len(codes) == 0 {
			// The last second factor was removed after the read above, from another tab or client:
			// the answer a request arriving a moment later would have got, and nothing stored.
			writeLocalizedError(w, r, notEnabled, "TWO_FACTOR_NOT_ENABLED", http.StatusBadRequest)
			return
		}

		// After the commit, naming nothing of the codes (#257 decision 10).
		auditLogger.Log(r.Context(), audit.EventRecoveryCodesCreated, map[string]interface{}{
			"user_id":        user.ID,
			"logged_in_user": subject,
		})

		writeJSON(w, r, http.StatusOK, api.CreateAccountRecoveryCodesResponse{RecoveryCodes: codes})
		// To the account as the transaction read it under the row's lock, not as
		// read before the password was checked: an address changed or (un)verified meanwhile is
		// the one the new set committed beside (#737).
		notice := accountnotice.RecoveryCodesCreated
		if replaced {
			notice = accountnotice.RecoveryCodesReplaced
		}
		notifier.Send(r, notice, accountnotice.To(current))
	}
}

// HandleAccountRecoveryCodesDelete reports only the removal of an existing set.
func HandleAccountRecoveryCodesDelete(database accountRecoveryCodesDatabase, auditLogger AuditLogger,
	credentialFailures CredentialFailureRecorder, notifier AccountNotifier) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, subject := recoveryCodesOwner(w, r, database, auditLogger, credentialFailures)
		if user == nil {
			return
		}
		current, deleted, err := recoverycode.Delete(r.Context(), database, user)
		if err != nil {
			writeRecoveryCodesChangeError(w, r, err)
			return
		}
		if current == nil {
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if !deleted {
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.RecoveryCodesNotFound, nil), "RECOVERY_CODES_NOT_FOUND", http.StatusBadRequest)
			return
		}
		auditLogger.Log(r.Context(), audit.EventRecoveryCodesDeleted, map[string]interface{}{"user_id": user.ID, "logged_in_user": subject})
		writeJSON(w, r, http.StatusOK, api.SuccessResponse{Success: true})
		notifier.Send(r, accountnotice.RecoveryCodesRemoved, accountnotice.To(current))
	}
}
