package accountcardhandlers

import (
	"net/http"

	"github.com/leodip/goiabada/authserver/internal/accountops"
	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/passwordrules"
)

func (d *Deps) handlePasswordGet() cardHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, cc *cardContext) {
		flash, err := d.popCardFlash(w, r, CardPassword, cc.flowID)
		if err != nil {
			d.Renderer.InternalServerError(w, r, err)
			return
		}
		d.renderPasswordCard(w, r, cc, "", "", flash)
	}
}

func (d *Deps) handlePasswordPost() cardHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, cc *cardContext) {
		ctx := r.Context()
		newPassword := r.PostFormValue("newPassword")
		confirmPassword := r.PostFormValue("confirmPassword")

		if newPassword == "" {
			d.renderPasswordCard(w, r, cc, i18n.T(ctx, "account.password.error_new_required"), "newPassword", "")
			return
		}
		if newPassword != confirmPassword {
			d.renderPasswordCard(w, r, cc, i18n.T(ctx, "account.password.error_mismatch"), "confirmPassword", "")
			return
		}

		notices := deferNotices(r, d.AccountNotifier)
		defer notices.Flush()

		_, err := accountops.ChangePassword(
			ctx,
			d.Database,
			d.PasswordValidator,
			d.AuditLogger,
			notices,
			d.LogoutTokens,
			accountops.ChangePasswordInput{
				Subject:         cc.user.Subject,
				NewPassword:     newPassword,
				ExceptSessionID: cc.currentSessionID(),
				Settings:        cc.settings,
				User:            cc.user,
			},
		)
		if err != nil {
			if msg, ok := localizeDomainError(ctx, err); ok {
				d.renderPasswordCard(w, r, cc, msg, "newPassword", "")
				return
			}
			d.Renderer.InternalServerError(w, r, err)
			return
		}

		d.finishMutation(w, r, cc, CardPassword, "/account/password", i18n.T(ctx, "account.password.saved"))
	}
}

func (d *Deps) renderPasswordCard(w http.ResponseWriter, r *http.Request, cc *cardContext, errMsg, errorField, successMsg string) {
	bind := d.baseBind(r, cc, CardPassword)
	bind["formAction"] = cardURL("/account/password", cc.flowID)
	bind["passwordRules"] = passwordrules.Describe(r.Context(), apimapping.ToPasswordRulesResponse(cc.settings.PasswordPolicy))
	if errMsg != "" {
		bind["error"] = errMsg
		bind["errorField"] = errorField
		bind["_httpStatus"] = http.StatusBadRequest
	}
	if successMsg != "" {
		bind["flashSuccess"] = successMsg
	}
	if err := d.Renderer.RenderTemplate(w, r, "/layouts/auth_layout.html", "/account_password.html", bind); err != nil {
		d.Renderer.InternalServerError(w, r, err)
	}
}
