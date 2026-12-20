package apihandlers

import (
	"errors"
	"net/http"

	"github.com/leodip/goiabada/authserver/internal/accountops"
	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
)

// errSelfUsername is returned by admin profile saves when an administrator tries
// to edit their own sign-in username through the Admin API.
var errSelfUsername = errors.New("sign-in username change requires account API")

type identifierWriter = accountops.IdentifierWriter

// HandleAccountIdentifierChange serves DELETE /api/v1/account/email and
// PUT /api/v1/account/username.
func HandleAccountIdentifierChange(db identifierWriter, logger AuditLogger, notifier AccountNotifier) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, subject, ok := accountCaller(w, r)
		if !ok {
			return
		}
		removeEmail := r.Method == http.MethodDelete
		var username string
		if removeEmail {
			if !decodeAccountMutationBody(w, r, nil, true, false) {
				return
			}
		} else {
			var req api.ChangeUsernameRequest
			if !decodeAccountMutationBody(w, r, &req, false, false) {
				return
			}
			if req.Username == nil {
				writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
				return
			}
			username = *req.Username
		}

		user, err := accountops.GetProfile(r.Context(), db, subject)
		if err != nil {
			writeAccountOpsError(w, r, err)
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
