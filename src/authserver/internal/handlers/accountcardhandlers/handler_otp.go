package accountcardhandlers

import (
	"log/slog"
	"net/http"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/accountops"
	"github.com/leodip/goiabada/core/i18n"
)

func (d *Deps) handleOTPGet() cardHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, cc *cardContext) {
		// P11: if one-time recovery codes were just minted by POST /account/otp, render them
		// across reloads until the user clicks Done/Cancel or the flash expires (#1288).
		if len(cc.recoveryCodes) > 0 {
			d.renderOTPCard(w, r, cc, accountops.OTPEnrollmentResult{}, cc.recoveryCodes, "", "")
			return
		}

		flash, err := d.popCardFlash(w, r, CardOTP, cc.flowID)
		if err != nil {
			d.Renderer.InternalServerError(w, r, err)
			return
		}

		var enrollment accountops.OTPEnrollmentResult
		if !cc.user.OTPEnabled {
			enrollment, err = accountops.GetOTPEnrollment(
				r.Context(),
				d.Database,
				d.OTPSecretGenerator,
				d.DataCipher,
				accountops.GetOTPEnrollmentInput{
					Subject:  cc.user.Subject,
					Settings: cc.settings,
				},
			)
			if err != nil {
				if msg, ok := localizeDomainError(r.Context(), err); ok {
					d.renderOTPCard(w, r, cc, enrollment, nil, msg, "")
					return
				}
				d.Renderer.InternalServerError(w, r, err)
				return
			}
		}

		d.renderOTPCard(w, r, cc, enrollment, nil, "", flash)
	}
}

func (d *Deps) handleOTPPost() cardHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, cc *cardContext) {
		ctx := r.Context()
		action := strings.TrimSpace(r.PostFormValue("action"))

		switch action {
		case "enable":
			notices := deferNotices(r, d.AccountNotifier)
			defer notices.Flush()

			code := strings.TrimSpace(r.PostFormValue("otpCode"))
			res, err := accountops.EnableOTP(
				ctx,
				d.Database,
				d.AuditLogger,
				d.DataCipher,
				notices,
				accountops.EnableOTPInput{
					Subject: cc.user.Subject,
					OTPCode: code,
					User:    cc.user,
				},
			)
			if err != nil {
				if msg, ok := localizeDomainError(ctx, err); ok {
					enrollment, enrollErr := accountops.GetOTPEnrollment(ctx, d.Database, d.OTPSecretGenerator, d.DataCipher, accountops.GetOTPEnrollmentInput{
						Subject:  cc.user.Subject,
						Settings: cc.settings,
					})
					if enrollErr != nil {
						enrollment = accountops.OTPEnrollmentResult{}
					}
					d.renderOTPCard(w, r, cc, enrollment, nil, msg, "")
					return
				}
				d.Renderer.InternalServerError(w, r, err)
				return
			}

			// When first-time OTP enable mints 10 recovery codes, flash them across PRG and wait
			// for the user to save them and click Done before returning.
			if len(res.RecoveryCodes) > 0 {
				flashUser := cc.user
				if res.User != nil {
					flashUser = res.User
				}
				if err := d.setRecoveryCodesFlash(w, r, flashUser, cc.currentSessionID(), cc.flowID, CardOTP, res.RecoveryCodes); err != nil {
					d.Renderer.InternalServerError(w, r, err)
					return
				}
				http.Redirect(w, r, cardURL("/account/otp", cc.flowID), http.StatusSeeOther)
				return
			}

			d.finishMutation(w, r, cc, CardOTP, "/account/otp", i18n.T(ctx, "account.otp.enabled_success"))

		case "disable":
			notices := deferNotices(r, d.AccountNotifier)
			defer notices.Flush()

			_, err := accountops.DisableOTP(
				ctx,
				d.Database,
				d.AuditLogger,
				notices,
				accountops.DisableOTPInput{
					Subject: cc.user.Subject,
					User:    cc.user,
				},
			)
			if err != nil {
				if msg, ok := localizeDomainError(ctx, err); ok {
					d.renderOTPCard(w, r, cc, accountops.OTPEnrollmentResult{}, nil, msg, "")
					return
				}
				d.Renderer.InternalServerError(w, r, err)
				return
			}

			if clearErr := d.clearRecoveryCodesFlash(w, r); clearErr != nil {
				slog.ErrorContext(ctx, "unable to clear recovery codes flash after disabling otp", "error", clearErr)
			}

			d.finishMutation(w, r, cc, CardOTP, "/account/otp", i18n.T(ctx, "account.otp.disabled_success"))

		default:
			d.renderOTPCard(w, r, cc, accountops.OTPEnrollmentResult{}, nil, i18n.T(ctx, "account.error.invalid_action"), "")
		}
	}
}

func (d *Deps) renderOTPCard(w http.ResponseWriter, r *http.Request, cc *cardContext, enrollment accountops.OTPEnrollmentResult, newCodes []string, errMsg, successMsg string) {
	bind := d.baseBind(r, cc, CardOTP)
	bind["formAction"] = cardURL("/account/otp", cc.flowID)
	bind["otpEnabled"] = cc.user.OTPEnabled
	bind["base64Image"] = enrollment.Base64Image
	bind["secretKey"] = enrollment.SecretKey
	bind["newRecoveryCodes"] = newCodes
	if len(newCodes) > 0 {
		bind["newRecoveryCodesText"] = strings.Join(newCodes, "\n")
		if !cc.isClientLaunched() && cc.settings.AccountHubEnabled {
			bind["doneAction"] = "/account/done"
		}
	}
	if errMsg != "" {
		bind["error"] = errMsg
		bind["errorField"] = "otpCode"
		bind["_httpStatus"] = http.StatusBadRequest
	}
	if successMsg != "" {
		bind["flashSuccess"] = successMsg
	}
	if err := d.Renderer.RenderTemplate(w, r, "/layouts/auth_layout.html", "/account_otp.html", bind); err != nil {
		d.Renderer.InternalServerError(w, r, err)
	}
}
