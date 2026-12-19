package apihandlers

import (
	"encoding/json"
	"net/http"

	"github.com/leodip/goiabada/authserver/internal/accountops"
	"github.com/leodip/goiabada/authserver/internal/errcode"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
)

type accountRecoveryCodesDatabase = accountops.RecoveryCodesDatabase

// HandleAccountRecoveryCodesGet - GET /api/v1/account/recovery-codes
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

		status, err := accountops.GetRecoveryCodesStatus(r.Context(), database, id)
		if err != nil {
			writeAccountOpsError(w, r, err)
			return
		}

		writeJSON(w, r, http.StatusOK, api.AccountRecoveryCodesResponse{
			Eligible:  status.Eligible,
			LockedOut: status.LockedOut,
			Total:     status.Total,
			Remaining: status.Remaining,
		})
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

	user, err := accountops.GetProfile(r.Context(), database, subject)
	if err != nil {
		writeAccountOpsError(w, r, err)
		return nil, ""
	}

	if !verifyAccountPassword(w, r, user, subject, req.Password, auditLogger, credentialFailures, errcode.AccountPasswordIncorrect) {
		return nil, ""
	}

	return user, subject
}

// HandleAccountRecoveryCodesPost - POST /api/v1/account/recovery-codes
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

		notices := deferNotices(r, notifier)
		defer notices.Flush()

		codes, err := accountops.CreateOrReplaceRecoveryCodes(r.Context(), database, auditLogger, notices, accountops.CreateOrReplaceRecoveryCodesInput{
			Subject: subject,
			User:    user,
		})
		if err != nil {
			writeAccountOpsError(w, r, err)
			return
		}

		writeJSON(w, r, http.StatusOK, api.CreateAccountRecoveryCodesResponse{RecoveryCodes: codes})
	}
}

// HandleAccountRecoveryCodesDelete - DELETE /api/v1/account/recovery-codes
func HandleAccountRecoveryCodesDelete(database accountRecoveryCodesDatabase, auditLogger AuditLogger,
	credentialFailures CredentialFailureRecorder, notifier AccountNotifier) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, subject := recoveryCodesOwner(w, r, database, auditLogger, credentialFailures)
		if user == nil {
			return
		}

		notices := deferNotices(r, notifier)
		defer notices.Flush()

		if err := accountops.DeleteRecoveryCodes(r.Context(), database, auditLogger, notices, accountops.DeleteRecoveryCodesInput{
			Subject: subject,
			User:    user,
		}); err != nil {
			writeAccountOpsError(w, r, err)
			return
		}

		writeJSON(w, r, http.StatusOK, api.SuccessResponse{Success: true})
	}
}
