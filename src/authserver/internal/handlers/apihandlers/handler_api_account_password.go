package apihandlers

import (
	"encoding/json"
	"net/http"

	"github.com/leodip/goiabada/authserver/internal/accountops"
	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/errcode"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
)

type accountPasswordDatabase = accountops.PasswordDatabase

// HandleAccountPasswordPut - PUT /api/v1/account/password
func HandleAccountPasswordPut(
	database accountPasswordDatabase,
	passwordValidator PasswordValidator,
	auditLogger AuditLogger,
	credentialFailures CredentialFailureRecorder,
	notifier AccountNotifier,
	logoutTokens logoutTokenSender,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		jwtToken, subject, ok := accountCaller(w, r)
		if !ok {
			return
		}

		var req api.UpdateAccountPasswordRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}

		if req.CurrentPassword == "" {
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountCurrentPasswordRequired, nil), "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}
		if req.NewPassword == "" {
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountNewPasswordRequired, nil), "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		user, err := accountops.GetProfile(r.Context(), database, subject)
		if err != nil {
			writeAccountOpsError(w, r, err)
			return
		}

		if !verifyAccountPassword(w, r, user, subject, req.CurrentPassword, auditLogger, credentialFailures, errcode.AccountCurrentPasswordIncorrect) {
			return
		}

		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}

		notices := deferNotices(r, notifier)
		defer notices.Flush()

		updated, err := accountops.ChangePassword(r.Context(), database, passwordValidator, auditLogger, notices, logoutTokens, accountops.ChangePasswordInput{
			Subject:         subject,
			NewPassword:     req.NewPassword,
			ExceptSessionID: jwtToken.StringClaim("sid"),
			Settings:        settings,
			User:            user,
		})
		if err != nil {
			writeAccountOpsError(w, r, err)
			return
		}

		writeJSON(w, r, http.StatusOK, api.UpdateUserResponse{User: *apimapping.ToUserResponse(updated)})
	}
}
