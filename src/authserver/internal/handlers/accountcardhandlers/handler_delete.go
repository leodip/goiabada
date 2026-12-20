package accountcardhandlers

import (
	"context"
	"log/slog"
	"net/http"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/accountlaunch"
	"github.com/leodip/goiabada/authserver/internal/accountops"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/sessionkeys"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/core/i18n"
)

func deleteConfirmTarget(settings *record.Settings, user *record.User) (string, bool) {
	identifier := signinmethods.AccountLabel(settings, user)
	isEmail := user != nil && user.Email != "" && identifier == user.Email
	return identifier, isEmail
}

func deleteConfirmRequiredMessage(ctx context.Context, isEmail bool) string {
	if isEmail {
		return i18n.T(ctx, "account.delete.error_confirm_email_required")
	}
	return i18n.T(ctx, "account.delete.error_confirm_username_required")
}

func deleteConfirmMismatchMessage(ctx context.Context, isEmail bool) string {
	if isEmail {
		return i18n.T(ctx, "account.delete.error_confirm_email_mismatch")
	}
	return i18n.T(ctx, "account.delete.error_confirm_username_mismatch")
}

func (d *Deps) handleDeleteGet() cardHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, cc *cardContext) {
		d.renderDeleteCard(w, r, cc, "", "", "")
	}
}

func (d *Deps) handleDeletePost() cardHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, cc *cardContext) {
		ctx := r.Context()

		// P6: refuse sole administrator BEFORE checking typed confirmation or consuming the deletion proof.
		if cc.soleAdmin {
			d.renderDeleteCard(w, r, cc, "", i18n.T(ctx, "handler.account_deletion.last_administrator"), "")
			return
		}

		// Require the user to type their sign-in identifier before consuming the single-use deletion proof.
		typed := strings.TrimSpace(r.PostFormValue("confirmIdentifier"))
		expected, isEmail := deleteConfirmTarget(cc.settings, cc.user)
		if typed == "" {
			d.renderDeleteCard(w, r, cc, "", deleteConfirmRequiredMessage(ctx, isEmail), "confirmIdentifier")
			return
		}
		if !strings.EqualFold(typed, expected) {
			d.renderDeleteCard(w, r, cc, typed, deleteConfirmMismatchMessage(ctx, isEmail), "confirmIdentifier")
			return
		}

		// Atomically consume the single-use 5-minute flow-scoped deletion proof.
		consumed, err := d.LaunchStore.ConsumeDeletionProof(
			w, r,
			cc.flowID,
			cc.user.ID,
			cc.session.SessionIdentifier,
			cc.user.AuthStateGeneration,
			d.now(),
		)
		if err != nil {
			d.Renderer.InternalServerError(w, r, err)
			return
		}
		if !consumed {
			d.renderDeleteCard(w, r, cc, "", i18n.T(ctx, "account.delete.error_proof_expired"), "")
			return
		}

		notices := deferNotices(r, d.AccountNotifier)
		defer notices.Flush()

		err = accountops.DeleteAccount(
			ctx,
			d.Database,
			d.AuditLogger,
			notices,
			d.LogoutTokens,
			accountops.DeleteAccountInput{
				Subject:  cc.user.Subject,
				Settings: cc.settings,
				User:     cc.user,
			},
		)
		if err != nil {
			if msg, ok := localizeDomainError(ctx, err); ok {
				d.renderDeleteCard(w, r, cc, "", msg, "")
				return
			}
			d.Renderer.InternalServerError(w, r, err)
			return
		}

		// Clear the authserver browser session's SessionIdentifier after deletion.
		sess, sessErr := d.SessionStore.Get(r, sessionkeys.AuthServerSessionName)
		if sessErr != nil {
			slog.ErrorContext(ctx, "unable to load session after account deletion", "error", sessErr)
		} else if saveErr := d.SessionStore.ChangeAndSave(r, w, sess, func(values map[string]any) error {
			delete(values, sessionkeys.SessionIdentifier)
			delete(values, sessionkeys.AccountRecoveryCodesFlash)
			return nil
		}); saveErr != nil {
			slog.ErrorContext(ctx, "unable to clear session identifier after account deletion", "error", saveErr)
		}

		if cc.isClientLaunched() {
			d.redirectClientReturn(w, r, cc, accountlaunch.StatusDeleted)
			return
		}
		if delErr := d.LaunchStore.DeleteLaunch(w, r, cc.flowID); delErr != nil {
			slog.ErrorContext(ctx, "unable to delete hub delete marker after account deletion", "error", delErr)
		}
		http.Redirect(w, r, "/account/deleted", http.StatusSeeOther)
	}
}

func (d *Deps) renderDeleteCard(w http.ResponseWriter, r *http.Request, cc *cardContext, typedConfirm, errMsg, errorField string) {
	expected, isEmail := deleteConfirmTarget(cc.settings, cc.user)
	bind := d.baseBind(r, cc, CardDelete)
	bind["formAction"] = cardURL("/account/delete", cc.flowID)
	bind["soleAdmin"] = cc.soleAdmin
	bind["confirmIdentifier"] = expected
	bind["confirmIsEmail"] = isEmail
	bind["confirmValue"] = typedConfirm
	if errMsg != "" {
		bind["error"] = errMsg
		bind["errorField"] = errorField
		bind["_httpStatus"] = http.StatusBadRequest
	}
	if err := d.Renderer.RenderTemplate(w, r, "/layouts/auth_layout.html", "/account_delete.html", bind); err != nil {
		d.Renderer.InternalServerError(w, r, err)
	}
}
