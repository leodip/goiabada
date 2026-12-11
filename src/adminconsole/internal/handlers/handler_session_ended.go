package handlers

import (
	"log/slog"
	"net/http"
	"net/url"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/sessionkeys"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/logging"
	"github.com/leodip/goiabada/core/sessionstore"
)

// flashSessionEnded is the one-time notice HandleSessionEndedGet leaves for HandleIndexGet.
const flashSessionEnded = "sessionEnded"

// flashSessionEndedReturnTo is the one-time console return path HandleSessionEndedGet leaves for
// HandleIndexGet so the next sign-in started from the home page returns to the page the person was
// on (#1127 decision 20).
const flashSessionEndedReturnTo = "sessionEndedReturnTo"

// sessionEndedQuery is the query parameter that carries that notice to the home page instead, when
// the session it was for has no row left to hold it (see HandleSessionEndedGet).
const sessionEndedQuery = "session-ended"

// sessionEndedStore is what HandleSessionEndedGet needs of the session store: the session, and the
// name its cookie carries, by which a request whose row is gone is told from one with no cookie.
type sessionEndedStore interface {
	Get(r *http.Request, name string) (*sessionstore.Session, error)
	Save(r *http.Request, w http.ResponseWriter, s *sessionstore.Session) error
	CookieName(logicalName string) string
}

// HandleSessionEndedGet signs the administrator out once their sign-in has ended, the admin API
// having refused the console's access token or the session holding none any more, and sends the
// browser home, where the notice says why (#427 decision 17).
//
// Only the token values go, the same two middleware.SessionHandler clears when it signs a session out, so
// the session survives to carry the notice. The home page is the destination because it does not
// require a sign-in: sending the browser to a page that does would start a sign-in the auth server
// may refuse again, and nothing here could then stop the loop.
//
// The route stays a GET because both of its callers navigate rather than submit: the API-error
// helpers answer an admin API 401 that ends the session with a 302 here, and the page scripts
// follow with window.location, and neither can arrive as a POST. A GET that changes state is the
// exposure #411 closed on /auth/logout, so the state change here is guarded instead: a navigation
// the browser itself reports as beginning on another site clears nothing, which is the same
// evidence the origin check reads first on the unsafe methods beside it (httpmw.CSRF). A browser
// predating fetch metadata sends no Sec-Fetch-Site at all and is allowed through, the posture those
// POSTs keep; and a top-level navigation is the only cross-site shape that carries this console's
// Lax session cookie to a GET anyway (#408).
//
// Such a navigation is sent home with the session untouched rather than refused, because the
// 302 here does not always begin on this console: fetch metadata reports every hop of a
// navigation with its initiator, so an administrator whose auth server session ended and who
// follows a link to a console page from another site, or from the auth server's own pages, which
// are usually the same site, arrives here reported cross-site or same-site. A 403 would dead-end
// that administrator on every try. The home page calls no admin API, so nothing loops, and the
// next console page they open meets the same 401 from this origin and is signed out then, with
// the notice.
//
// A request whose session has no row is sent home the same way without a write: no row exists to
// end, and the row its save would create is the one an anonymous client could otherwise mint per
// request, at no limit (#620). One that brought the session's cookie had a session whose row has
// gone since, as when it expired while a page stayed open, and a page script whose request met
// the ended sign-in sent it here; the notice goes home with it in the home page's query, which
// writes nothing. A request with no cookie at all had no sign-in to end and is told nothing.
func HandleSessionEndedGet(
	httpHelper HTTPHelper,
	httpSession sessionEndedStore,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		if crossSiteNavigation(r) {
			// Warn: a refused request. The session is left exactly as the navigation found it:
			// alive, tokens and all, and nothing is written to it.
			slog.WarnContext(r.Context(), "a navigation from another site reached the session-ended route, sending it home without signing out",
				"sec_fetch_site", logging.FieldForLog(r.Header.Get("Sec-Fetch-Site")))
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}

		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.InternalServerError(w, r, errs.Wrap(err, "unable to read the session"))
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

		_, hadTokens := sess.Values[sessionkeys.JWT]
		delete(sess.Values, sessionkeys.JWT)
		delete(sess.Values, sessionkeys.JWTExpiresAt)
		// For the home page this redirects to.
		sess.SetFlash("/", flashSessionEnded, "true")
		sess.TakeFlash("/", flashSessionEndedReturnTo)
		if returnTo != "" {
			sess.SetFlash("/", flashSessionEndedReturnTo, returnTo)
		}
		if err = httpSession.Save(r, w, sess); err != nil {
			httpHelper.InternalServerError(w, r, errs.Wrap(err, "unable to save the session"))
			return
		}

		// Warn: a refusal met and handled. The admin API's own record says which of its checks
		// refused the token; this one says the console signed the administrator out for it. A
		// session that held no tokens was signed out already, by the middleware that logged why,
		// and a page script sent it here only for the notice.
		if hadTokens {
			slog.WarnContext(r.Context(), "the admin api refused the access token, signing the session out")
		}
		http.Redirect(w, r, "/", http.StatusFound)
	}
}

// crossSiteNavigation reports whether the browser itself says this request began on another
// site, which is the first thing net/http.CrossOriginProtection reads on the unsafe methods it
// guards. A GET has no such guard, so the one GET here that changes state asks the same
// question.
//
// "same-site" is refused beside "cross-site", mirroring the origin check's decision for a
// sibling subdomain; "none" is the address bar, and an absent header is a browser predating
// fetch metadata (2023), which sends nothing a legitimate navigation would not also send (#411).
func crossSiteNavigation(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "cross-site", "same-site":
		return true
	}
	return false
}
