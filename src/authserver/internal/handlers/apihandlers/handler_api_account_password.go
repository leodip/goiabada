package apihandlers

import (
	"net/http"

	"github.com/leodip/goiabada/authserver/internal/accountops"
	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/apiresponse"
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
	notifier AccountNotifier,
	logoutTokens logoutTokenSender,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		jwtToken, subject, ok := accountCaller(w, r)
		if !ok {
			return
		}

		var req api.UpdateAccountPasswordRequest
		if _, ok = decodeAccountPutBody(w, r, &req, false, map[string]putFieldRefusal{
			"newPassword": codedRequiredField(errcode.AccountNewPasswordRequired, "VALIDATION_ERROR", "newPassword"),
		}); !ok {
			return
		}

		if req.NewPassword == "" {
			apiresponse.WriteErrorAt(w, i18n.NewLocalizedError(errcode.AccountNewPasswordRequired, nil).Localize(r.Context()), "VALIDATION_ERROR", jsonPointer("newPassword"), http.StatusBadRequest)
			return
		}

		user, err := accountops.GetProfile(r.Context(), database, subject)
		if err != nil {
			writeAccountOpsError(w, r, err)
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
