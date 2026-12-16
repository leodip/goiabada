package handlers

import (
	"net/http"
	"net/url"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/sessionkeys"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/sessionstore"
)

// flashSessionEnded is the one-time notice HandleSessionEndedGet leaves for HandleIndexGet.
const flashSessionEnded = "sessionEnded"

// sessionEndedQuery is the query parameter that carries that notice to the home page instead, when
// the session it was for has no row left to hold it (see HandleSessionEndedGet).
const sessionEndedQuery = "session-ended"

// sessionEndedStore is what HandleSessionEndedGet needs of the session store: the session, and the
// name its cookie carries, by which a request whose row is gone is told from one with no cookie.
type sessionEndedStore interface {
	GetFresh(r *http.Request, name string) (*sessionstore.Session, error)
	Save(r *http.Request, w http.ResponseWriter, s *sessionstore.Session) error
	CookieName(logicalName string) string
}

// HandleSessionEndedGet carries the notice and safe return path home after a refused
// token or a script's request with no session. A navigation alone says nothing about
// the validity of the browser's current tokens, even on the same origin. The browser
// may already have signed in again since the refusal (#1208).
func HandleSessionEndedGet(
	httpHelper HTTPHelper,
	httpSession sessionEndedStore,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		sess, err := httpSession.GetFresh(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.InternalServerError(w, r, errs.Wrap(err, "unable to read the session"))
			return
		}

		if sess.Values[sessionkeys.JWT] != nil {
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}

		returnTo := render.SafeReturnPath(r.URL.Query().Get(render.ReturnToParam))

		if sess.ID == "" {
			// No row stands behind the request, so the store returned a fresh session. Saving
			// it would insert a row no browser can read back, one per request at no limit
			// (#620), so the notice, when the session's cookie says there was a sign-in to
			// end, rides in the home page's query instead.
			home := "/"
			if _, cookieErr := r.Cookie(httpSession.CookieName(builtin.AdminConsoleSessionName)); cookieErr == nil {
				home = "/?" + sessionEndedQuery
				if returnTo != "" {
					home += "&" + url.Values{render.ReturnToParam: {returnTo}}.Encode()
				}
			}
			http.Redirect(w, r, home, http.StatusFound)
			return
		}

		// For the home page this redirects to. The notice displays once; the bounded return path
		// stays on the session across home-page reloads until a sign-in completes (#1127 decision 20).
		sess.SetFlash("/", flashSessionEnded, "true")
		if returnTo != "" {
			sess.Values[sessionkeys.SessionEndedReturnTo] = returnTo
		} else {
			delete(sess.Values, sessionkeys.SessionEndedReturnTo)
		}
		if err = httpSession.Save(r, w, sess); err != nil {
			httpHelper.InternalServerError(w, r, errs.Wrap(err, "unable to save the session"))
			return
		}

		http.Redirect(w, r, "/", http.StatusFound)
	}
}
