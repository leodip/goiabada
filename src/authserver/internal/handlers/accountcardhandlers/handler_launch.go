package accountcardhandlers

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/accountlaunch"
	"github.com/leodip/goiabada/authserver/internal/parkedrequest"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/i18n"
)

// handleLaunchPost handles POST /account/launch/{card}. It is CSRF-exempt by exact path, never
// reads or writes the browser session, never mutates account state, validates and parks only the
// allowlisted launch parameters, and responds 303 See Other to GET /account/launch/{card}?request_handle=...
func (d *Deps) handleLaunchPost(card string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !IsValidCard(card) {
			d.Renderer.NotFound(w, r)
			return
		}
		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			d.Renderer.InternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}
		if err := r.ParseForm(); err != nil {
			d.renderLaunchError(w, r, settings, "account.error.invalid_launch_title", "account.error.invalid_launch_body")
			return
		}
		if uiLocales := strings.TrimSpace(r.PostFormValue("ui_locales")); uiLocales != "" {
			r = r.WithContext(i18n.WithLocale(r.Context(), false, strings.Fields(uiLocales)...))
		}

		handle, err := accountlaunch.ParkLaunch(r.Context(), d.Database, settings, r.PostForm)
		if err != nil {
			if isClientLaunchError(err) {
				d.renderLaunchError(w, r, settings, "account.error.invalid_launch_title", "account.error.invalid_launch_body")
				return
			}
			d.Renderer.InternalServerError(w, r, err)
			return
		}

		target := d.BaseURL + "/account/launch/" + card + "?" + parkedrequest.HandleParameter + "=" + url.QueryEscape(handle)
		http.Redirect(w, r, target, http.StatusSeeOther)
	}
}

// handleLaunchGet handles GET /account/launch/{card} (either consuming ?request_handle=... from
// POST launch or validating direct GET parameters), saves a StoredLaunch under a fresh flow ID in
// the browser session, and redirects 302 to /account/{card}?flow=<id> so id_token_hint never
// reaches card URLs.
func (d *Deps) handleLaunchGet(card string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !IsValidCard(card) {
			d.Renderer.NotFound(w, r)
			return
		}
		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			d.Renderer.InternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}

		if uiLocales := strings.TrimSpace(r.URL.Query().Get("ui_locales")); uiLocales != "" {
			r = r.WithContext(i18n.WithLocale(r.Context(), false, strings.Fields(uiLocales)...))
		}
		resolved, err := accountlaunch.ResolveLaunch(r.Context(), d.Database, settings, r.URL.Query(), d.TokenParser, d.DataCipher, d.now())
		if err != nil {
			if isClientLaunchError(err) {
				d.renderLaunchError(w, r, settings, "account.error.invalid_launch_title", "account.error.invalid_launch_body")
				return
			}
			d.Renderer.InternalServerError(w, r, err)
			return
		}

		flowID, err := accountlaunch.NewFlowID()
		if err != nil {
			d.Renderer.InternalServerError(w, r, err)
			return
		}
		stored := accountlaunch.StoredLaunch{
			FlowID:          flowID,
			Card:            card,
			ClientID:        resolved.ClientID,
			ExpectedSubject: resolved.ExpectedSubject,
			ReturnTo:        resolved.ReturnTo,
			State:           resolved.State,
			StatePresent:    resolved.StatePresent,
			UILocales:       resolved.UILocales,
			SafeMode:        reqctx.BrandSafeMode(r.Context()),
			CreatedAt:       d.now(),
		}
		if err := d.LaunchStore.SaveLaunch(w, r, stored); err != nil {
			d.Renderer.InternalServerError(w, r, err)
			return
		}

		http.Redirect(w, r, d.BaseURL+cardURL("/account/"+card, flowID), http.StatusFound)
	}
}

func isClientLaunchError(err error) bool {
	return errors.Is(err, accountlaunch.ErrInvalidLaunch) ||
		errors.Is(err, accountlaunch.ErrRepeatedParameter) ||
		errors.Is(err, accountlaunch.ErrParkedRequestUnavailable) ||
		errors.Is(err, accountlaunch.ErrInvalidReturnURI)
}
