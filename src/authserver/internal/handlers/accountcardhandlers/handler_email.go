package accountcardhandlers

import (
	"net/http"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/accountops"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/identity"
)

func (d *Deps) handleEmailGet() cardHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, cc *cardContext) {
		flash, err := d.popCardFlash(w, r, CardEmail, cc.flowID)
		if err != nil {
			d.Renderer.InternalServerError(w, r, err)
			return
		}
		d.renderEmailCard(w, r, cc, cc.user.Email, cc.user.Username, "", "", flash)
	}
}

func (d *Deps) handleEmailPost() cardHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, cc *cardContext) {
		ctx := r.Context()
		newEmail := strings.TrimSpace(r.PostFormValue("email"))
		confirmEmail := strings.TrimSpace(r.PostFormValue("confirmEmail"))
		if newEmail == "" {
			d.renderEmailCard(w, r, cc, newEmail, cc.user.Username, i18n.T(ctx, "account.email.error_email_required"), "email", "")
			return
		}
		// C7: require confirmEmail unconditionally whenever submitting an email change.
		if !strings.EqualFold(newEmail, confirmEmail) {
			d.renderEmailCard(w, r, cc, newEmail, cc.user.Username, i18n.T(ctx, "account.email.error_email_mismatch"), "confirmEmail", "")
			return
		}

		// C7: submitting the current email is always a no-op (even while a different change is
		// pending), so never flash "verification sent" when no email was dispatched.
		if strings.EqualFold(newEmail, cc.user.Email) {
			d.finishMutation(w, r, cc, CardEmail, "/account/email", i18n.T(ctx, "account.email.unchanged"))
			return
		}

		_, err := accountops.RequestEmailChange(
			ctx,
			d.Database,
			d.EmailValidator,
			requestEmailRenderer{r: r, renderer: d.EmailRenderer},
			d.EmailSender,
			d.AuditLogger,
			d.DataCipher,
			accountops.RequestEmailChangeInput{
				Subject:  cc.user.Subject,
				Email:    newEmail,
				Settings: cc.settings,
				User:     cc.user,
			},
		)
		if err != nil {
			if msg, ok := localizeDomainError(ctx, err); ok {
				d.renderEmailCard(w, r, cc, newEmail, cc.user.Username, msg, "email", "")
				return
			}
			d.Renderer.InternalServerError(w, r, err)
			return
		}

		if err := d.setCardFlash(w, r, CardEmail, cc.flowID, i18n.T(ctx, "account.email.verification_sent")); err != nil {
			d.Renderer.InternalServerError(w, r, err)
			return
		}
		http.Redirect(w, r, cardURL("/account/email/verify", cc.flowID), http.StatusSeeOther)
	}
}

func (d *Deps) handleEmailUsernamePost() cardHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, cc *cardContext) {
		ctx := r.Context()
		username := strings.TrimSpace(r.PostFormValue("username"))

		notices := deferNotices(r, d.AccountNotifier)
		defer notices.Flush()

		_, err := accountops.ChangeUsername(
			ctx,
			d.Database,
			d.AuditLogger,
			notices,
			accountops.ChangeUsernameInput{
				Subject:  cc.user.Subject,
				Username: username,
				User:     cc.user,
			},
		)
		if err != nil {
			if msg, ok := localizeDomainError(ctx, err); ok {
				d.renderEmailCard(w, r, cc, cc.user.Email, username, msg, "username", "")
				return
			}
			d.Renderer.InternalServerError(w, r, err)
			return
		}

		d.finishMutation(w, r, cc, CardEmail, "/account/email", i18n.T(ctx, "account.email.username_saved"))
	}
}

func (d *Deps) handleEmailRemovePost() cardHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, cc *cardContext) {
		ctx := r.Context()
		notices := deferNotices(r, d.AccountNotifier)
		defer notices.Flush()

		_, err := accountops.RemoveEmail(
			ctx,
			d.Database,
			d.AuditLogger,
			notices,
			accountops.RemoveEmailInput{
				Subject: cc.user.Subject,
				User:    cc.user,
			},
		)
		if err != nil {
			if msg, ok := localizeDomainError(ctx, err); ok {
				d.renderEmailCard(w, r, cc, cc.user.Email, cc.user.Username, msg, "", "")
				return
			}
			d.Renderer.InternalServerError(w, r, err)
			return
		}

		d.finishMutation(w, r, cc, CardEmail, "/account/email", i18n.T(ctx, "account.email.removed"))
	}
}

func (d *Deps) handleEmailPendingCancelPost() cardHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, cc *cardContext) {
		ctx := r.Context()
		if _, err := accountops.CancelPendingEmailChange(ctx, d.Database, d.AuditLogger, cc.user.Subject); err != nil {
			if msg, ok := localizeDomainError(ctx, err); ok {
				d.renderEmailVerifyCard(w, r, cc, msg, "", "", 0)
				return
			}
			d.Renderer.InternalServerError(w, r, err)
			return
		}

		// C6: pending/cancel is AccessNoRememberedBrowser; redirect to /account/email/verify
		// (also AccessNoRememberedBrowser) so sessions >5m old never hit an unexpected step-up.
		// When SMTP is off, /account/email/verify returns 404, so return to /account/email instead.
		if err := d.setCardFlash(w, r, CardEmail, cc.flowID, i18n.T(ctx, "account.email.pending_cancelled")); err != nil {
			d.Renderer.InternalServerError(w, r, err)
			return
		}
		target := "/account/email/verify"
		if !cc.settings.SMTPEnabled {
			target = "/account/email"
		}
		http.Redirect(w, r, cardURL(target, cc.flowID), http.StatusSeeOther)
	}
}

func (d *Deps) handleEmailVerifyGet() cardHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, cc *cardContext) {
		if err := accountops.CheckAccountEmailAvailable(cc.settings); err != nil {
			d.Renderer.NotFound(w, r)
			return
		}
		flash, err := d.popCardFlash(w, r, CardEmail, cc.flowID)
		if err != nil {
			d.Renderer.InternalServerError(w, r, err)
			return
		}
		d.renderEmailVerifyCard(w, r, cc, "", "", flash, 0)
	}
}

func (d *Deps) handleEmailVerifySendPost() cardHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, cc *cardContext) {
		ctx := r.Context()
		res, err := accountops.SendEmailVerification(
			ctx,
			d.Database,
			requestEmailRenderer{r: r, renderer: d.EmailRenderer},
			d.EmailSender,
			d.AuditLogger,
			d.DataCipher,
			accountops.SendEmailVerificationInput{
				Subject:  cc.user.Subject,
				Settings: cc.settings,
			},
		)
		if err != nil {
			if msg, ok := localizeDomainError(ctx, err); ok {
				d.renderEmailVerifyCard(w, r, cc, msg, "", "", 0)
				return
			}
			d.Renderer.InternalServerError(w, r, err)
			return
		}
		if res.TooManyRequests {
			d.renderEmailVerifyCard(w, r, cc, i18n.T(ctx, "account.email_verification.cooldown", map[string]any{"seconds": res.WaitInSeconds}), "", "", res.WaitInSeconds)
			return
		}
		if res.EmailVerified {
			// C6: stay on AccessNoRememberedBrowser /account/email/verify for Hub flows.
			d.finishMutation(w, r, cc, CardEmail, "/account/email/verify", i18n.T(ctx, "account.email_verification.already_verified"))
			return
		}
		if err := d.setCardFlash(w, r, CardEmail, cc.flowID, i18n.T(ctx, "account.email.verification_sent")); err != nil {
			d.Renderer.InternalServerError(w, r, err)
			return
		}
		http.Redirect(w, r, cardURL("/account/email/verify", cc.flowID), http.StatusSeeOther)
	}
}

func (d *Deps) handleEmailVerifyPost() cardHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, cc *cardContext) {
		ctx := r.Context()
		code := strings.TrimSpace(r.PostFormValue("verificationCode"))
		if code == "" {
			d.renderEmailVerifyCard(w, r, cc, i18n.T(ctx, "account.email_verification.error_code_required"), "verificationCode", "", 0)
			return
		}

		notices := deferNotices(r, d.AccountNotifier)
		defer notices.Flush()

		_, err := accountops.VerifyEmail(
			ctx,
			d.Database,
			d.AuditLogger,
			requestFailureRecorder{limiters: d.RateLimiters, r: r},
			d.DataCipher,
			notices,
			accountops.VerifyEmailInput{
				Subject:          cc.user.Subject,
				VerificationCode: code,
				Settings:         cc.settings,
			},
		)
		if err != nil {
			if msg, ok := localizeDomainError(ctx, err); ok {
				d.renderEmailVerifyCard(w, r, cc, msg, "verificationCode", "", 0)
				return
			}
			d.Renderer.InternalServerError(w, r, err)
			return
		}

		// C6: stay on AccessNoRememberedBrowser /account/email/verify for Hub flows so
		// sessions >5m old see the verified confirmation without a surprise step-up.
		d.finishMutation(w, r, cc, CardEmail, "/account/email/verify", i18n.T(ctx, "account.email_verification.verified"))
	}
}

func (d *Deps) renderEmailCard(w http.ResponseWriter, r *http.Request, cc *cardContext, emailVal, usernameVal, errMsg, errorField, successMsg string) {
	idPolicy := cc.settings.Identity()
	pendingEmail := cc.user.ActivePendingEmail(d.now())

	showEmail := idPolicy.Collection != identity.None
	showUsername := idPolicy.Mode != identity.Email
	canChangeEmail := showEmail && cc.settings.SMTPEnabled
	canRemoveEmail := idPolicy.Collection == identity.Optional && cc.user.Username != "" && (cc.user.Email != "" || pendingEmail != "")

	bind := d.baseBind(r, cc, CardEmail)
	bind["showEmail"] = showEmail
	bind["showUsername"] = showUsername
	bind["canChangeEmail"] = canChangeEmail
	bind["canRemoveEmail"] = canRemoveEmail
	bind["smtpEnabled"] = cc.settings.SMTPEnabled
	bind["currentEmail"] = cc.user.Email
	bind["emailVerified"] = cc.user.EmailVerified
	bind["pendingEmail"] = pendingEmail
	bind["emailValue"] = emailVal
	bind["usernameValue"] = usernameVal
	bind["currentUsername"] = cc.user.Username
	bind["emailAction"] = cardURL("/account/email", cc.flowID)
	bind["usernameAction"] = cardURL("/account/email/username", cc.flowID)
	bind["removeEmailAction"] = cardURL("/account/email/remove", cc.flowID)
	bind["cancelPendingAction"] = cardURL("/account/email/pending/cancel", cc.flowID)
	bind["verifyURL"] = cardURL("/account/email/verify", cc.flowID)
	if errMsg != "" {
		bind["error"] = errMsg
		bind["errorField"] = errorField
		bind["_httpStatus"] = http.StatusBadRequest
	}
	if successMsg != "" {
		bind["flashSuccess"] = successMsg
	}
	if err := d.Renderer.RenderTemplate(w, r, "/layouts/auth_layout.html", "/account_email.html", bind); err != nil {
		d.Renderer.InternalServerError(w, r, err)
	}
}

func (d *Deps) renderEmailVerifyCard(w http.ResponseWriter, r *http.Request, cc *cardContext, errMsg, errorField, successMsg string, waitSeconds int) {
	pendingEmail := cc.user.ActivePendingEmail(d.now())
	targetEmail := ""
	if pendingEmail != "" {
		targetEmail = pendingEmail
	} else if cc.user.Email != "" && !cc.user.EmailVerified {
		targetEmail = cc.user.Email
	}
	bind := d.baseBind(r, cc, CardEmail)
	bind["currentEmail"] = cc.user.Email
	bind["emailVerified"] = cc.user.EmailVerified
	bind["pendingEmail"] = pendingEmail
	bind["targetEmail"] = targetEmail
	bind["verifyAction"] = cardURL("/account/email/verify", cc.flowID)
	bind["sendAction"] = cardURL("/account/email/verify/send", cc.flowID)
	bind["cancelPendingAction"] = cardURL("/account/email/pending/cancel", cc.flowID)
	bind["emailCardURL"] = cardURL("/account/email", cc.flowID)
	bind["waitSeconds"] = waitSeconds
	if errMsg != "" {
		bind["error"] = errMsg
		bind["errorField"] = errorField
		bind["_httpStatus"] = http.StatusBadRequest
	}
	if successMsg != "" {
		bind["flashSuccess"] = successMsg
	}
	if err := d.Renderer.RenderTemplate(w, r, "/layouts/auth_layout.html", "/account_email_verification.html", bind); err != nil {
		d.Renderer.InternalServerError(w, r, err)
	}
}
