package accountcardhandlers

import (
	"log/slog"
	"net/http"

	"github.com/leodip/goiabada/authserver/internal/accountlaunch"
)

func (d *Deps) handleCancelPost() cardHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, cc *cardContext) {
		d.handleFlowReturn(w, r, cc, accountlaunch.StatusCancelled)
	}
}

func (d *Deps) handleDonePost() cardHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, cc *cardContext) {
		d.handleFlowReturn(w, r, cc, accountlaunch.StatusDone)
	}
}

func (d *Deps) handleFlowReturn(w http.ResponseWriter, r *http.Request, cc *cardContext, status accountlaunch.ReturnStatus) {
	if cc.launch == nil {
		d.renderExpiredLaunch(w, r, cc.settings)
		return
	}
	if cc.isClientLaunched() {
		d.redirectClientReturn(w, r, cc, status)
		return
	}
	if err := d.LaunchStore.DeleteLaunch(w, r, cc.flowID); err != nil {
		d.Renderer.InternalServerError(w, r, err)
		return
	}
	if clearErr := d.clearRecoveryCodesFlash(w, r); clearErr != nil {
		slog.ErrorContext(r.Context(), "unable to clear recovery codes flash on hub flow return", "error", clearErr)
	}
	if !cc.settings.AccountHubEnabled {
		d.Renderer.NotFound(w, r)
		return
	}
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}
