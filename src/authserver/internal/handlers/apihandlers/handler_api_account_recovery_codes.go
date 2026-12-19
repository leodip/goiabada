package apihandlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"

	"github.com/leodip/goiabada/authserver/internal/errcode"

	"github.com/leodip/goiabada/authserver/internal/accountnotice"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/recoverycode"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
)

// accountRecoveryCodesDatabase is what the account API's two recovery-code endpoints need: the
// caller's user row, the count of their unused codes, and the replacement of their set.
type accountRecoveryCodesDatabase interface {
	recoverycode.CreateDatabase

	GetUserBySubject(ctx context.Context, tx *sql.Tx, subject string) (*record.User, error)
	CountUnusedUserRecoveryCodes(ctx context.Context, tx *sql.Tx, userID int64) (int, error)
}

// HandleAccountRecoveryCodesGet - GET /api/v1/account/otp/recovery-codes
//
// Answers how many of the caller's recovery codes are unused, never the codes, which no page shows
// again after their set was first shown (#257 decision 9). A user without an authenticator has no
// codes, since removing one deletes them, so the answer for them is 0.
func HandleAccountRecoveryCodesGet(database accountRecoveryCodesDatabase) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, subject, ok := accountCaller(w, r)
		if !ok {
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

		remaining, err := database.CountUnusedUserRecoveryCodes(r.Context(), nil, user.ID)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}

		writeJSON(w, r, http.StatusOK, api.AccountRecoveryCodesResponse{Remaining: remaining})
	}
}

// HandleAccountRecoveryCodesPost - POST /api/v1/account/otp/recovery-codes
//
// Creates or replaces the caller's recovery codes after verifying their password.
// The response shows the new set once (#257 decision 8). Any previous codes stop working
// at once. No session ends and no generation moves, since the authenticator did not change.
//
// Mounted behind the account_password limiter, and a wrong password is the one refusal that spends
// it, as at the password, two-factor and email changes: the same password is guessed at all four,
// so separate budgets would hand an attacker more guesses by alternating.
//
// A new set stored is told to the user through notifier, after the response, naming none of the
// codes (#737). A refusal, and a set not stored because the authenticator was removed meanwhile,
// send nothing.
func HandleAccountRecoveryCodesPost(
	database accountRecoveryCodesDatabase,
	auditLogger AuditLogger,
	credentialFailures CredentialFailureRecorder,
	notifier AccountNotifier,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, subject, ok := accountCaller(w, r)
		if !ok {
			return
		}

		var req api.CreateAccountRecoveryCodesRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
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

		// An empty password compares nothing, so it is refused without spending the budget (#219, #719).
		if req.Password == "" {
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountPasswordIncorrect, nil), "AUTHENTICATION_FAILED", http.StatusBadRequest)
			return
		}
		if !passwordhash.Verify(user.PasswordHash, req.Password) {
			credentialFailures.RecordCredentialFailure(r)
			auditLogger.Log(r.Context(), audit.EventAuthFailedPwd, map[string]interface{}{
				"user_id":        user.ID,
				"logged_in_user": subject,
			})
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountPasswordIncorrect, nil), "AUTHENTICATION_FAILED", http.StatusBadRequest)
			return
		}

		notEnabled := i18n.NewLocalizedError(errcode.UserOTPNotEnabled, nil)
		if !user.OTPEnabled {
			writeLocalizedError(w, r, notEnabled, "OTP_NOT_ENABLED", http.StatusBadRequest)
			return
		}

		codes, current, replaced, err := recoverycode.CreateOrReplace(r.Context(), database, user)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}
		if len(codes) == 0 {
			// The authenticator was removed after the read above, from another tab or client:
			// the answer a request arriving a moment later would have got, and nothing stored.
			writeLocalizedError(w, r, notEnabled, "OTP_NOT_ENABLED", http.StatusBadRequest)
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
