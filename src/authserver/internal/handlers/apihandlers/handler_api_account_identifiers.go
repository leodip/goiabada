package apihandlers

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/leodip/goiabada/authserver/internal/accountops"
	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/errcode"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
)

// errSelfUsername is returned by admin profile saves when an administrator tries
// to edit their own sign-in username through the Admin API.
var errSelfUsername = errors.New("sign-in username change requires account API")

type identifierWriter = accountops.IdentifierWriter

// HandleAccountIdentifierChange serves DELETE /api/v1/account/email and
// PUT /api/v1/account/username.
func HandleAccountIdentifierChange(db identifierWriter, logger AuditLogger, failures CredentialFailureRecorder, notifier AccountNotifier) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, subject, ok := accountCaller(w, r)
		if !ok {
			return
		}
		removeEmail := r.Method == http.MethodDelete
		var password, username string
		if removeEmail {
			var req api.RemoveEmailRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
				return
			}
			password = req.CurrentPassword
		} else {
			var req api.ChangeUsernameRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Username == nil {
				writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
				return
			}
			password = req.CurrentPassword
			username = *req.Username
		}
		if password == "" {
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountCurrentPasswordRequired, nil), "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		user, err := accountops.GetProfile(r.Context(), db, subject)
		if err != nil {
			writeAccountOpsError(w, r, err)
			return
		}

		if !verifyAccountPassword(w, r, user, subject, password, logger, failures, errcode.AccountCurrentPasswordIncorrect) {
			return
		}

		notices := deferNotices(r, notifier)
		defer notices.Flush()

		var saved *record.User
		if removeEmail {
			saved, err = accountops.RemoveEmail(r.Context(), db, logger, notices, accountops.RemoveEmailInput{
				Subject: subject,
				User:    user,
			})
		} else {
			saved, err = accountops.ChangeUsername(r.Context(), db, logger, notices, accountops.ChangeUsernameInput{
				Subject:  subject,
				Username: username,
				User:     user,
			})
		}
		if err != nil {
			writeAccountOpsError(w, r, err)
			return
		}

		writeJSON(w, r, http.StatusOK, api.UpdateUserResponse{User: *apimapping.ToUserResponse(saved)})
	}
}
