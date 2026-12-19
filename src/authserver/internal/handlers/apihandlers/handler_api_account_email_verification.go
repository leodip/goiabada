package apihandlers

import (
	"encoding/json"
	"net/http"

	"github.com/leodip/goiabada/authserver/internal/accountops"
	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
)

type accountEmailVerificationDatabase = accountops.EmailVerificationDatabase

// HandleAccountEmailVerificationSendPost - POST /api/v1/account/email/verification/send
func HandleAccountEmailVerificationSendPost(
	pageRenderer PageRenderer,
	database accountEmailVerificationDatabase,
	emailSender EmailSender,
	auditLogger AuditLogger,
	dataCipher *encryption.DataCipher,
	adminConsoleBaseURL string,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, subject, ok := accountCaller(w, r)
		if !ok {
			return
		}

		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}

		result, err := accountops.SendEmailVerification(
			r.Context(),
			database,
			requestEmailRenderer{r: r, renderer: pageRenderer},
			emailSender,
			auditLogger,
			dataCipher,
			accountops.SendEmailVerificationInput{
				Subject:             subject,
				Settings:            settings,
				AdminConsoleBaseURL: adminConsoleBaseURL,
			},
		)
		if err != nil {
			if result.UserID > 0 {
				writeAccountOpsError(w, r, err, "user_id", result.UserID)
			} else {
				writeAccountOpsError(w, r, err, "subject", subject)
			}
			return
		}

		resp := api.AccountEmailVerificationSendResponse{
			EmailVerified:         result.EmailVerified,
			TooManyRequests:       result.TooManyRequests,
			WaitInSeconds:         result.WaitInSeconds,
			EmailVerificationSent: result.EmailVerificationSent,
			EmailDestination:      result.EmailDestination,
		}
		writeJSON(w, r, http.StatusOK, resp)
	}
}

// HandleAccountEmailVerificationPost - POST /api/v1/account/email/verification
func HandleAccountEmailVerificationPost(
	database accountEmailVerificationDatabase,
	auditLogger AuditLogger,
	credentialFailures CredentialFailureRecorder,
	dataCipher *encryption.DataCipher,
	notifier AccountNotifier,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, subject, ok := accountCaller(w, r)
		if !ok {
			return
		}

		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}
		if err := accountops.CheckAccountEmailAvailable(settings); err != nil {
			writeAccountOpsError(w, r, err)
			return
		}

		var req api.VerifyAccountEmailRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}

		notices := deferNotices(r, notifier)
		defer notices.Flush()

		updated, err := accountops.VerifyEmail(
			r.Context(),
			database,
			auditLogger,
			requestCredentialFailureRecorder{r: r, recorder: credentialFailures},
			dataCipher,
			notices,
			accountops.VerifyEmailInput{
				Subject:          subject,
				VerificationCode: req.VerificationCode,
				Settings:         settings,
			},
		)
		if err != nil {
			writeAccountOpsError(w, r, err)
			return
		}

		writeJSON(w, r, http.StatusOK, api.UpdateUserResponse{User: *apimapping.ToUserResponse(updated)})
	}
}
