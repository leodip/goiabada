package accountcardhandlers

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/accountops"
	"github.com/leodip/goiabada/core/i18n"
)

func (d *Deps) handleApplicationsGet() cardHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, cc *cardContext) {
		flash, err := d.popCardFlash(w, r, CardApplications, cc.flowID)
		if err != nil {
			d.Renderer.InternalServerError(w, r, err)
			return
		}
		d.renderApplicationsCard(w, r, cc, "", flash)
	}
}

func (d *Deps) handleApplicationsDisconnectPost() cardHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, cc *cardContext) {
		ctx := r.Context()
		rawID := strings.TrimSpace(r.PostFormValue("clientId"))
		clientID, parseErr := strconv.ParseInt(rawID, 10, 64)
		if parseErr != nil || clientID <= 0 {
			d.renderApplicationsCard(w, r, cc, i18n.T(ctx, "account.applications.error_invalid_client"), "")
			return
		}

		err := accountops.DisconnectConnectedClient(
			ctx,
			d.Database,
			d.AuditLogger,
			d.LogoutTokens,
			accountops.DisconnectConnectedClientInput{
				Subject:  cc.user.Subject,
				ClientID: clientID,
				Settings: cc.settings,
			},
		)
		if err != nil {
			if errors.Is(err, accountops.ErrClientNotFound) || errors.Is(err, accountops.ErrNothingHeldWithClient) {
				d.renderApplicationsCard(w, r, cc, i18n.T(ctx, "account.applications.error_not_connected"), "")
				return
			}
			d.Renderer.InternalServerError(w, r, err)
			return
		}

		if err := d.setCardFlash(w, r, CardApplications, cc.flowID, i18n.T(ctx, "account.applications.disconnected_success")); err != nil {
			d.Renderer.InternalServerError(w, r, err)
			return
		}
		http.Redirect(w, r, cardURL("/account/applications", cc.flowID), http.StatusSeeOther)
	}
}

func (d *Deps) renderApplicationsCard(w http.ResponseWriter, r *http.Request, cc *cardContext, errMsg, successMsg string) {
	callerClientID := ""
	if cc.isClientLaunched() {
		callerClientID = cc.launch.ClientID
	}
	clients, err := accountops.ListConnectedClients(r.Context(), d.Database, accountops.ListConnectedClientsInput{
		Subject:        cc.user.Subject,
		CallerClientID: callerClientID,
		Now:            d.now(),
	})
	if err != nil {
		d.Renderer.InternalServerError(w, r, err)
		return
	}

	bind := d.baseBind(r, cc, CardApplications)
	bind["layoutWide"] = true
	bind["clients"] = clients
	bind["disconnectAction"] = cardURL("/account/applications/disconnect", cc.flowID)
	if errMsg != "" {
		bind["error"] = errMsg
		bind["_httpStatus"] = http.StatusBadRequest
	}
	if successMsg != "" {
		bind["flashSuccess"] = successMsg
	}
	if err := d.Renderer.RenderTemplate(w, r, "/layouts/auth_layout.html", "/account_applications.html", bind); err != nil {
		d.Renderer.InternalServerError(w, r, err)
	}
}
