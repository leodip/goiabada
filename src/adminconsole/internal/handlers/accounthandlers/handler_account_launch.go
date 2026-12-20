package accounthandlers

import (
	"net/http"
	"strings"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/adminconsole/internal/sessionkeys"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/securerandom"
	"github.com/leodip/goiabada/core/sessionstore"
)

// canonicalAccountCards is the closed set of 13 canonical account-card slugs hosted by the auth
// server under /account/launch/{card} (#1276, #1277).
var canonicalAccountCards = map[string]bool{
	"password":        true,
	"email":           true,
	"otp":             true,
	"recovery-codes":  true,
	"data":            true,
	"delete":          true,
	"sessions":        true,
	"applications":    true,
	"profile":         true,
	"picture":         true,
	"phone":           true,
	"address":         true,
	"legal-documents": true,
}

// accountLaunchSessionStore is the narrow session store port HandleAccountLaunchPost needs to save
// the pending launch state and return path before form-posting to the auth server.
type accountLaunchSessionStore interface {
	Get(r *http.Request, name string) (*sessionstore.Session, error)
	Save(r *http.Request, w http.ResponseWriter, s *sessionstore.Session) error
}

// HandleAccountLaunchPost starts an auth-server single-card account screen for a signed-in
// administrator (#1277). Mounted under adminGroupAuth and the console's origin check (POST only),
// it validates the card slug, stores an unguessable return state alongside the card slug and
// validated local console return path in the console session, and renders a self-submitting form
// that POSTs client_id, id_token_hint, return_to, state, and ui_locales to
// <authServerBaseURL>/account/launch/{card} so id_token_hint never enters a URL or access log.
func HandleAccountLaunchPost(
	httpHelper HTTPHelper,
	httpSession accountLaunchSessionStore,
	baseURL string,
	authServerBaseURL string,
) http.HandlerFunc {
	authBase := strings.TrimRight(authServerBaseURL, "/")
	consoleBase := strings.TrimRight(baseURL, "/")

	return func(w http.ResponseWriter, r *http.Request) {
		card := r.PathValue("card")
		if !canonicalAccountCards[card] {
			httpHelper.NotFound(w, r)
			return
		}

		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok || jwtInfo.IDToken == nil || jwtInfo.IDToken.TokenBase64 == "" {
			httpHelper.InternalServerError(w, r, errs.New("account card launch requires a verified ID token"))
			return
		}

		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.InternalServerError(w, r, errs.Wrap(err, "unable to read session for account card launch"))
			return
		}

		returnPath := render.SafeReturnPath(r.PostFormValue(render.ReturnToParam))
		if returnPath == "" {
			returnPath = "/admin"
		}
		state := securerandom.String(32)
		sess.Values[sessionkeys.AccountLaunchState] = state
		sess.Values[sessionkeys.AccountLaunchCard] = card
		sess.Values[sessionkeys.AccountLaunchReturnTo] = returnPath

		if err = httpSession.Save(r, w, sess); err != nil {
			httpHelper.InternalServerError(w, r, errs.Wrap(err, "unable to save session for account card launch"))
			return
		}

		params := map[string]string{
			"client_id":     builtin.AdminConsoleClientIdentifier,
			"id_token_hint": jwtInfo.IDToken.TokenBase64,
			"return_to":     consoleBase,
			"state":         state,
			"ui_locales":    i18n.CatalogTag(r.Context()),
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/no_menu_layout.html", "/account_launch_form_post.html",
			map[string]interface{}{
				"endpoint": authBase + "/account/launch/" + card,
				"params":   params,
			})
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
		}
	}
}
