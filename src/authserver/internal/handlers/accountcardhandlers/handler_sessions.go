package accountcardhandlers

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/accountlaunch"
	"github.com/leodip/goiabada/authserver/internal/accountops"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/sessionkeys"
	"github.com/leodip/goiabada/core/i18n"
)

func (d *Deps) handleSessionsGet() cardHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, cc *cardContext) {
		flash, err := d.popCardFlash(w, r, CardSessions, cc.flowID)
		if err != nil {
			d.Renderer.InternalServerError(w, r, err)
			return
		}
		d.renderSessionsCard(w, r, cc, "", flash)
	}
}

func (d *Deps) handleSessionsEndPost() cardHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, cc *cardContext) {
		ctx := r.Context()
		rawID := strings.TrimSpace(r.PostFormValue("sessionId"))
		sessionID, parseErr := strconv.ParseInt(rawID, 10, 64)
		if parseErr != nil || sessionID <= 0 {
			d.renderSessionsCard(w, r, cc, i18n.T(ctx, "account.sessions.error_invalid_session"), "")
			return
		}

		endingCurrent := cc.session != nil && cc.session.ID == sessionID
		err := accountops.EndSession(
			ctx,
			d.Database,
			d.AuditLogger,
			d.LogoutTokens,
			accountops.EndSessionInput{
				Subject:   cc.user.Subject,
				SessionID: sessionID,
				Settings:  cc.settings,
			},
		)
		if err != nil {
			if errors.Is(err, accountops.ErrSessionNotFound) || errors.Is(err, accountops.ErrForbidden) {
				d.renderSessionsCard(w, r, cc, i18n.T(ctx, "account.sessions.error_session_not_found"), "")
				return
			}
			d.Renderer.InternalServerError(w, r, err)
			return
		}

		if endingCurrent {
			if sess, sessErr := d.SessionStore.Get(r, sessionkeys.AuthServerSessionName); sessErr == nil {
				_ = d.SessionStore.ChangeAndSave(r, w, sess, func(values map[string]any) error {
					delete(values, sessionkeys.SessionIdentifier)
					delete(values, sessionkeys.AccountRecoveryCodesFlash)
					return nil
				})
			}
			if cc.isClientLaunched() {
				d.redirectClientReturn(w, r, cc, accountlaunch.StatusDone)
				return
			}
			http.Redirect(w, r, "/account/sessions", http.StatusSeeOther)
			return
		}

		if err := d.setCardFlash(w, r, CardSessions, cc.flowID, i18n.T(ctx, "account.sessions.ended_success")); err != nil {
			d.Renderer.InternalServerError(w, r, err)
			return
		}
		http.Redirect(w, r, cardURL("/account/sessions", cc.flowID), http.StatusSeeOther)
	}
}

func (d *Deps) handleRememberedBrowserForgetPost() cardHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, cc *cardContext) {
		ctx := r.Context()
		// P8: managementId is read strictly from POST form body, never URL paths.
		managementID := strings.TrimSpace(r.PostFormValue("managementId"))
		if !record.IsCanonicalRememberedBrowserManagementID(managementID) {
			d.renderSessionsCard(w, r, cc, i18n.T(ctx, "account.sessions.error_invalid_browser"), "")
			return
		}

		err := accountops.ForgetRememberedBrowser(
			ctx,
			d.Database,
			d.AuditLogger,
			accountops.ForgetRememberedBrowserInput{
				Subject:      cc.user.Subject,
				OwnerID:      cc.user.ID,
				SettingsID:   cc.settings.ID,
				ManagementID: managementID,
				Now:          d.Now,
			},
		)
		if err != nil {
			if msg, ok := localizeDomainError(ctx, err); ok {
				d.renderSessionsCard(w, r, cc, msg, "")
				return
			}
			d.Renderer.InternalServerError(w, r, err)
			return
		}

		if err := d.setCardFlash(w, r, CardSessions, cc.flowID, i18n.T(ctx, "account.sessions.browser_forgotten")); err != nil {
			d.Renderer.InternalServerError(w, r, err)
			return
		}
		http.Redirect(w, r, cardURL("/account/sessions", cc.flowID), http.StatusSeeOther)
	}
}

func (d *Deps) handleRememberedBrowserForgetAllPost() cardHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, cc *cardContext) {
		ctx := r.Context()
		err := accountops.ForgetAllRememberedBrowsers(
			ctx,
			d.Database,
			d.AuditLogger,
			accountops.ForgetAllRememberedBrowsersInput{
				Subject:    cc.user.Subject,
				OwnerID:    cc.user.ID,
				SettingsID: cc.settings.ID,
				Now:        d.Now,
			},
		)
		if err != nil {
			if msg, ok := localizeDomainError(ctx, err); ok {
				d.renderSessionsCard(w, r, cc, msg, "")
				return
			}
			d.Renderer.InternalServerError(w, r, err)
			return
		}

		if err := d.setCardFlash(w, r, CardSessions, cc.flowID, i18n.T(ctx, "account.sessions.all_browsers_forgotten")); err != nil {
			d.Renderer.InternalServerError(w, r, err)
			return
		}
		http.Redirect(w, r, cardURL("/account/sessions", cc.flowID), http.StatusSeeOther)
	}
}

func (d *Deps) renderSessionsCard(w http.ResponseWriter, r *http.Request, cc *cardContext, errMsg, successMsg string) {
	ctx := r.Context()
	sessions, err := accountops.ListSessions(ctx, d.Database, accountops.ListSessionsInput{
		Subject:          cc.user.Subject,
		CurrentSessionID: cc.currentSessionID(),
		Settings:         cc.settings,
	})
	if err != nil {
		d.Renderer.InternalServerError(w, r, err)
		return
	}

	var browsers []rememberedbrowser.ActiveEntry
	if cc.settings.RememberBrowserEnabled {
		browsers, err = accountops.ListRememberedBrowsers(ctx, d.Database, accountops.ListRememberedBrowsersInput{
			Subject:    cc.user.Subject,
			SettingsID: cc.settings.ID,
			Now:        d.Now,
		})
		if err != nil {
			d.Renderer.InternalServerError(w, r, err)
			return
		}
	}

	bind := d.baseBind(r, cc, CardSessions)
	bind["layoutWide"] = true
	bind["sessions"] = sessions
	bind["rememberBrowserEnabled"] = cc.settings.RememberBrowserEnabled
	bind["rememberedBrowsers"] = browsers
	bind["endSessionAction"] = cardURL("/account/sessions/end", cc.flowID)
	bind["forgetBrowserAction"] = cardURL("/account/sessions/remembered-browsers/forget", cc.flowID)
	bind["forgetAllBrowsersAction"] = cardURL("/account/sessions/remembered-browsers/forget-all", cc.flowID)
	if errMsg != "" {
		bind["error"] = errMsg
		bind["_httpStatus"] = http.StatusBadRequest
	}
	if successMsg != "" {
		bind["flashSuccess"] = successMsg
	}
	if err := d.Renderer.RenderTemplate(w, r, "/layouts/auth_layout.html", "/account_sessions.html", bind); err != nil {
		d.Renderer.InternalServerError(w, r, err)
	}
}
