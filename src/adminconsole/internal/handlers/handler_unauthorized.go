package handlers

import (
	"errors"
	"net/http"

	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/sessionstore"
)

// signInAgainAuthHelper is what HandleSignInAgainPost calls to start a fresh sign-in.
type signInAgainAuthHelper interface {
	RedirToAuthorize(w http.ResponseWriter, r *http.Request, clientIdentifier string, scope string, redirectBack string) error
}

// signInAgainSessionStore is what HandleSignInAgainPost calls to drop the console's own session.
type signInAgainSessionStore interface {
	Get(r *http.Request, name string) (*sessionstore.Session, error)
	Save(r *http.Request, w http.ResponseWriter, s *sessionstore.Session) error
}

// HandleUnauthorizedGet is the page access checks send a signed-in user to when their grant lacks
// the abilities or scope a page requires. It carries a bounded console-only return_to path for the
// Sign in again action (#1127 decision 19).
//
// 403, not 401 (#427 decision 18). RFC 9110 section 15.5.2: a 401 means the request "lacks valid
// authentication credentials", and "The server generating a 401 response MUST send a
// WWW-Authenticate header field"; the console signs in with a cookie and has no challenge to send.
// Section 15.5.4: with 403, "If authentication credentials were provided in the request, the server
// considers them insufficient to grant access", which is this page's whole case.
func HandleUnauthorizedGet(
	httpHelper HTTPHelper,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		bind := map[string]interface{}{
			"_httpStatus": http.StatusForbidden,
			"returnTo":    render.SafeReturnPath(r.URL.Query().Get(render.ReturnToParam)),
		}

		err := httpHelper.RenderTemplate(w, r, "/layouts/no_menu_layout.html", "/unauthorized.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

// HandleSignInAgainPost answers the Sign in again form on the unauthorized page (#1127 decision
// 19). It is a POST under the origin check: it drops the console's own browser session (leaving
// the auth server's SSO session intact) and starts a new authorization request returning to the
// validated console path (or the home page when absent or invalid).
func HandleSignInAgainPost(
	httpHelper HTTPHelper,
	authHelper signInAgainAuthHelper,
	httpSession signInAgainSessionStore,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		returnTo := render.SafeReturnPath(r.PostFormValue(render.ReturnToParam))

		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.InternalServerError(w, r, errs.Wrap(err, "unable to read the session"))
			return
		}
		sess.Options.MaxAge = -1
		if err = httpSession.Save(r, w, sess); err != nil {
			httpHelper.InternalServerError(w, r, errs.Wrap(err, "unable to clear the session"))
			return
		}

		home := baseURL + "/"
		redirectBack := home
		if returnTo != "" {
			redirectBack = baseURL + returnTo
		}
		settings, _ := reqctx.SettingsFrom(r.Context())
		scope := oauthclient.SignInScope(settings)
		err = authHelper.RedirToAuthorize(w, r, builtin.AdminConsoleClientIdentifier, scope, redirectBack)
		if errors.Is(err, sessionstore.ErrCookieValuesTooLong) && redirectBack != home {
			err = authHelper.RedirToAuthorize(w, r, builtin.AdminConsoleClientIdentifier, scope, home)
		}
		if err != nil {
			httpHelper.InternalServerError(w, r, errs.Wrap(err, "unable to redirect to authorize for sign in again"))
		}
	}
}
