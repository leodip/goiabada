package apihandlers

import (
	"net/http"

	"github.com/leodip/goiabada/authserver/internal/accountops"
	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
)

type (
	accountEmailDatabase        = accountops.EmailDatabase
	accountEmailValidator       = accountops.EmailValidator
	accountEmailPendingDatabase = accountops.EmailPendingDatabase
)

// HandleAccountEmailPut - PUT /api/v1/account/email
func HandleAccountEmailPut(
	pageRenderer PageRenderer,
	database accountEmailDatabase,
	emailValidator accountEmailValidator,
	emailSender EmailSender,
	auditLogger AuditLogger,
	dataCipher *encryption.DataCipher,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, subject, ok := accountCaller(w, r)
		if !ok {
			return
		}

		// With email off no verification code can be sent, so the self-service email change is
		// refused before reading the account (#947 decision 2).
		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}
		if err := accountops.CheckAccountEmailAvailable(settings); err != nil {
			writeAccountOpsError(w, r, err)
			return
		}

		var req api.UpdateAccountEmailRequest
		if _, ok := decodeAccountPutBody(w, r, &req, false, map[string]putFieldRefusal{
			"email": localizedRequiredField(i18n.ErrCodeEmailRequired, "email"),
		}); !ok {
			return
		}

		user, err := accountops.GetProfile(r.Context(), database, subject)
		if err != nil {
			writeAccountOpsError(w, r, err)
			return
		}

		updated, err := accountops.RequestEmailChange(
			r.Context(),
			database,
			emailValidator,
			requestEmailRenderer{r: r, renderer: pageRenderer},
			emailSender,
			auditLogger,
			dataCipher,
			accountops.RequestEmailChangeInput{
				Subject:  subject,
				Email:    req.Email,
				Settings: settings,
				User:     user,
			},
		)
		if err != nil {
			writeAccountOpsError(w, r, err, "user_id", user.ID)
			return
		}

		writeJSON(w, r, http.StatusOK, api.UpdateUserResponse{User: *apimapping.ToUserResponse(updated)})
	}
}

// HandleAccountEmailPendingDelete - DELETE /api/v1/account/email/pending
func HandleAccountEmailPendingDelete(
	database accountEmailPendingDatabase,
	auditLogger AuditLogger,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, subject, ok := accountCaller(w, r)
		if !ok {
			return
		}

		updated, err := accountops.CancelPendingEmailChange(r.Context(), database, auditLogger, subject)
		if err != nil {
			writeAccountOpsError(w, r, err)
			return
		}

		writeJSON(w, r, http.StatusOK, api.UpdateUserResponse{User: *apimapping.ToUserResponse(updated)})
	}
}
