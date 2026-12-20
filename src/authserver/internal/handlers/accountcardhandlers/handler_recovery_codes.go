package accountcardhandlers

import (
	"log/slog"
	"net/http"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/accountops"
	"github.com/leodip/goiabada/core/i18n"
)

func (d *Deps) handleRecoveryCodesGet() cardHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, cc *cardContext) {
		if len(cc.recoveryCodes) > 0 {
			d.renderRecoveryCodesCard(w, r, cc, accountops.RecoveryCodesStatus{Eligible: true, Total: len(cc.recoveryCodes), Remaining: len(cc.recoveryCodes)}, cc.recoveryCodes, "", "")
			return
		}

		flash, err := d.popCardFlash(w, r, CardRecoveryCodes, cc.flowID)
		if err != nil {
			d.Renderer.InternalServerError(w, r, err)
			return
		}
		status, err := accountops.GetRecoveryCodesStatus(r.Context(), d.Database, cc.user.ID)
		if err != nil {
			d.Renderer.InternalServerError(w, r, err)
			return
		}
		d.renderRecoveryCodesCard(w, r, cc, status, nil, "", flash)
	}
}

func (d *Deps) handleRecoveryCodesPost() cardHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, cc *cardContext) {
		ctx := r.Context()
		action := strings.TrimSpace(r.PostFormValue("action"))

		switch action {
		case "generate":
			notices := deferNotices(r, d.AccountNotifier)
			defer notices.Flush()

			codes, err := accountops.CreateOrReplaceRecoveryCodes(
				ctx,
				d.Database,
				d.AuditLogger,
				notices,
				accountops.CreateOrReplaceRecoveryCodesInput{
					Subject: cc.user.Subject,
					User:    cc.user,
				},
			)
			if err != nil {
				if msg, ok := localizeDomainError(ctx, err); ok {
					status, _ := accountops.GetRecoveryCodesStatus(ctx, d.Database, cc.user.ID)
					d.renderRecoveryCodesCard(w, r, cc, status, nil, msg, "")
					return
				}
				d.Renderer.InternalServerError(w, r, err)
				return
			}
			if err := d.setRecoveryCodesFlash(w, r, cc.user, cc.currentSessionID(), cc.flowID, CardRecoveryCodes, codes); err != nil {
				d.Renderer.InternalServerError(w, r, err)
				return
			}
			http.Redirect(w, r, cardURL("/account/recovery-codes", cc.flowID), http.StatusSeeOther)

		case "delete":
			notices := deferNotices(r, d.AccountNotifier)
			defer notices.Flush()

			err := accountops.DeleteRecoveryCodes(
				ctx,
				d.Database,
				d.AuditLogger,
				notices,
				accountops.DeleteRecoveryCodesInput{
					Subject: cc.user.Subject,
					User:    cc.user,
				},
			)
			if err != nil {
				if msg, ok := localizeDomainError(ctx, err); ok {
					status, _ := accountops.GetRecoveryCodesStatus(ctx, d.Database, cc.user.ID)
					d.renderRecoveryCodesCard(w, r, cc, status, nil, msg, "")
					return
				}
				d.Renderer.InternalServerError(w, r, err)
				return
			}
			if clearErr := d.clearRecoveryCodesFlash(w, r); clearErr != nil {
				slog.ErrorContext(ctx, "unable to clear recovery codes flash after deleting recovery codes", "error", clearErr)
			}
			d.finishMutation(w, r, cc, CardRecoveryCodes, "/account/recovery-codes", i18n.T(ctx, "account.recovery_codes.deleted_success"))

		default:
			status, _ := accountops.GetRecoveryCodesStatus(ctx, d.Database, cc.user.ID)
			d.renderRecoveryCodesCard(w, r, cc, status, nil, i18n.T(ctx, "account.error.invalid_action"), "")
		}
	}
}

func (d *Deps) renderRecoveryCodesCard(w http.ResponseWriter, r *http.Request, cc *cardContext, status accountops.RecoveryCodesStatus, newCodes []string, errMsg, successMsg string) {
	bind := d.baseBind(r, cc, CardRecoveryCodes)
	bind["formAction"] = cardURL("/account/recovery-codes", cc.flowID)
	bind["eligible"] = status.Eligible
	bind["lockedOut"] = status.LockedOut
	bind["total"] = status.Total
	bind["remaining"] = status.Remaining
	bind["newRecoveryCodes"] = newCodes
	if len(newCodes) > 0 {
		bind["newRecoveryCodesText"] = strings.Join(newCodes, "\n")
		if !cc.isClientLaunched() && cc.settings.AccountHubEnabled {
			bind["doneAction"] = "/account/done"
		}
	}
	if errMsg != "" {
		bind["error"] = errMsg
		bind["_httpStatus"] = http.StatusBadRequest
	}
	if successMsg != "" {
		bind["flashSuccess"] = successMsg
	}
	if err := d.Renderer.RenderTemplate(w, r, "/layouts/auth_layout.html", "/account_recovery_codes.html", bind); err != nil {
		d.Renderer.InternalServerError(w, r, err)
	}
}
