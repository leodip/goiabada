package apihandlers

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"time"

	"github.com/leodip/goiabada/authserver/internal/accountnotice"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/errcode"
	"github.com/leodip/goiabada/authserver/internal/middleware"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/recoverycode"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
)

type userRecoveryCodesReader interface {
	RunInTransaction(ctx context.Context, fn func(*sql.Tx) error) error
	GetUserByIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	CountUserRecoveryCodes(ctx context.Context, tx *sql.Tx, userID int64) (int, error)
	CountUnusedUserRecoveryCodes(ctx context.Context, tx *sql.Tx, userID int64) (int, error)
}

func HandleUserRecoveryCodesGet(database userRecoveryCodesReader) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseAdminUserID(w, r)
		if !ok {
			return
		}
		ctx := r.Context()
		var status *api.UserRecoveryCodesResponse
		// Claims and set changes take the same lock. Both counts must describe the same set.
		err := database.RunInTransaction(ctx, func(tx *sql.Tx) error {
			status = nil
			user, err := database.GetUserByIDForUpdate(ctx, tx, id)
			if err != nil || user == nil {
				return err
			}
			total, err := database.CountUserRecoveryCodes(ctx, tx, id)
			if err != nil {
				return err
			}
			status = &api.UserRecoveryCodesResponse{Total: total, LockedOut: user.RecoveryCodesLockedOut()}
			if total > 0 {
				status.Remaining, err = database.CountUnusedUserRecoveryCodes(ctx, tx, id)
			}
			return err
		})
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}
		if status == nil {
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		writeJSON(w, r, http.StatusOK, status)
	}
}

type userRecoveryCodesDeleter interface {
	recoverycode.DeleteDatabase
	userTargetPolicyDatabase
	AcquireManagePermissionRow(ctx context.Context, tx *sql.Tx) (int64, error)
}

var errNoRecoveryCodes = errors.New("no recovery codes to remove")

func HandleUserRecoveryCodesDelete(database userRecoveryCodesDeleter, auditLogger AuditLogger, notifier AccountNotifier) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseAdminUserID(w, r)
		if !ok || refuseSelfCredentialChange(w, r, id) || !userTargetCeilingAllows(w, r, database, auditLogger, id) {
			return
		}
		ctx := r.Context()
		holdsManage := callerHoldsManage(r)
		verifyTarget := holdsManage && middleware.AdminVerificationDue(r, time.Now())
		checkTarget := !holdsManage || verifyTarget
		var current *record.User
		err := database.RunInTransaction(ctx, func(tx *sql.Tx) error {
			// As with OTP removal, prevent promotion between the ceiling check and the write.
			if checkTarget {
				if _, lockErr := database.AcquireManagePermissionRow(ctx, tx); lockErr != nil {
					return errs.Wrap(lockErr, "unable to take the administrators' lock")
				}
			}
			user, err := database.GetUserByIDForUpdate(ctx, tx, id)
			current = user
			if err != nil || user == nil {
				return err
			}
			if checkTarget {
				if ceilingErr := checkUserTargetCeilingTx(ctx, database, tx, id); ceilingErr != nil {
					return ceilingErr
				}
			}
			deleted, err := recoverycode.DeleteTx(ctx, database, tx, id)
			if err != nil {
				return err
			}
			if !deleted {
				// Roll back DeleteTx's counter reset too on a stale request.
				return errNoRecoveryCodes
			}
			return nil
		})
		if handleCredentialChangeRefused(w, r, auditLogger, verifyTarget, err) {
			return
		}
		if errors.Is(err, errNoRecoveryCodes) {
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.RecoveryCodesNotFound, nil), "RECOVERY_CODES_NOT_FOUND", http.StatusBadRequest)
			return
		}
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}
		if current == nil {
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		defer notifier.Send(r, accountnotice.RecoveryCodesRemovedByAdministrator, accountnotice.To(current))
		auditLogger.Log(ctx, audit.EventRecoveryCodesDeleted, map[string]any{"user_id": id, "logged_in_user": callerSubject(r)})
		writeJSON(w, r, http.StatusOK, api.SuccessResponse{Success: true})
	}
}
