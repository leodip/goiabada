package handlers

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/adminconsole/internal/sessionkeys"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/sessionstore"
)

func HandleIndexGet(
	authHelper AuthHelper,
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	authServerBaseURL string,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		bind := map[string]interface{}{}

		// The notice HandleSessionEndedGet left. TakeFlash edits only the session in memory, and
		// the store reads the saved record again on the next request, so the session is saved here
		// or the notice would show on every visit. The bounded return path stays on the session
		// across reloads until a sign-in consumes it (#1127 decision 20).
		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
		_, sessionEnded := sess.TakeFlash(r.URL.Path, flashSessionEnded)
		rawReturnTo, _ := sess.Values[sessionkeys.SessionEndedReturnTo].(string)

		bind["AuthServerBaseURL"] = authServerBaseURL

		isAuthenticated := false
		loggedInUser := ""
		logoutLink := ""

		// The index is the one page mounted outside RequiresScope, so an absent token set is the
		// anonymous visitor rather than a fault.
		jwtInfo, signedIn := reqctx.JWTInfoFrom(r.Context())
		if signedIn {
			isAuthenticated = authHelper.IsAuthenticated(jwtInfo)
			if isAuthenticated {
				loggedInUser = render.SignedInName(r.Context(), jwtInfo.IDToken)
				logoutLink = "/auth/logout"
			}
		}

		needsSave := sessionEnded
		if isAuthenticated && rawReturnTo != "" {
			delete(sess.Values, sessionkeys.SessionEndedReturnTo)
			needsSave = true
		}
		if needsSave {
			if err = httpSession.Save(r, w, sess); err != nil {
				httpHelper.InternalServerError(w, r, err)
				return
			}
		}

		// The notice HandleSessionEndedGet sends in the query when the session's row was gone.
		// Anyone can link to it, so a signed-in visitor, whom it would tell their sign-in had
		// ended, is not shown it.
		returnTo := ""
		if !isAuthenticated {
			returnTo = render.SafeReturnPath(rawReturnTo)
			if r.URL.Query().Has(sessionEndedQuery) {
				// utils.js marks the query notice seen without losing the link on reload.
				sessionEnded = sessionEnded || r.URL.Query().Get(sessionEndedQuery) == ""
				if returnTo == "" {
					returnTo = render.SafeReturnPath(r.URL.Query().Get(render.ReturnToParam))
				}
			}
		}

		// Your account and Administration start a sign-in for a browser not signed in. After a
		// refused token, the matching card links back to the page the person was on so the next
		// sign-in returns there (#1127 decision 20). Safe mode lasts only this request, since
		// nothing is stored before a sign-in (#620), so the links carry it on (#816 decision 2).
		accountLink, adminLink := "/account/profile", "/admin"
		if !isAuthenticated && returnTo != "" {
			switch {
			case isPathUnder(returnTo, "/admin"):
				adminLink = returnTo
			case isPathUnder(returnTo, "/account"):
				accountLink = returnTo
			}
		}
		if !signedIn && reqctx.SafeModeFrom(r.Context()) {
			accountLink = withQueryParam(accountLink, oauthclient.SafeModeParameter, "true")
			adminLink = withQueryParam(adminLink, oauthclient.SafeModeParameter, "true")
		}
		bind["AccountLink"] = accountLink
		bind["AdminLink"] = adminLink

		bind["IsAuthenticated"] = isAuthenticated
		bind["LoggedInUser"] = loggedInUser
		bind["LogoutLink"] = logoutLink
		bind["SessionEnded"] = sessionEnded && !isAuthenticated

		err = httpHelper.RenderTemplate(w, r, "/layouts/no_menu_layout.html", "/index.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func isPathUnder(target, prefix string) bool {
	return target == prefix || strings.HasPrefix(target, prefix+"/") || strings.HasPrefix(target, prefix+"?")
}

func withQueryParam(target, key, value string) string {
	u, err := url.Parse(target)
	if err != nil {
		return target
	}
	q := u.Query()
	q.Set(key, value)
	u.RawQuery = q.Encode()
	return u.String()
}
