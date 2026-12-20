package handlers

import (
	"crypto/subtle"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/adminconsole/internal/sessionkeys"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/sessionstore"
)

// indexPageAccess decides whether a signed-in visitor holds any admin console ability.
type indexPageAccess interface {
	CanOpenAdmin(held abilities.Set) bool
}

func HandleIndexGet(
	authHelper AuthHelper,
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	pageAccess indexPageAccess,
	accountProfiles accountProfileReader,
	authServerBaseURL string,
) http.HandlerFunc {
	authBase := strings.TrimRight(authServerBaseURL, "/")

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

		isAuthenticated := false
		loggedInUser := ""
		logoutLink := ""
		canOpenAdmin := false

		// The index is mounted outside RequiresAbilities, so an absent token set is the anonymous
		// visitor rather than a fault.
		jwtInfo, signedIn := reqctx.JWTInfoFrom(r.Context())
		if signedIn {
			isAuthenticated = authHelper.IsAuthenticated(jwtInfo)
			if isAuthenticated {
				loggedInUser = render.SignedInName(r.Context(), jwtInfo.IDToken)
				logoutLink = "/auth/logout"
				canOpenAdmin = pageAccess != nil && pageAccess.CanOpenAdmin(jwtInfo.Abilities())
			}
		}

		// Handle a returning auth-server account-card launch before canOpenAdmin routing (#1277).
		// When the administrator deleted their own account, authserver returns ?status=deleted&state=...
		// and a failed token refresh may already have cleared the console's tokens while leaving the
		// session's launch state intact. Matching state first ensures status=deleted always clears the
		// console session and sends the browser to authserver's public /account/deleted page.
		if r.URL.Query().Has("status") {
			launchState, _ := sess.Values[sessionkeys.AccountLaunchState].(string)
			queryState := r.URL.Query().Get("state")
			if launchState != "" && subtle.ConstantTimeCompare([]byte(queryState), []byte(launchState)) == 1 {
				launchCard, _ := sess.Values[sessionkeys.AccountLaunchCard].(string)
				launchReturnTo, _ := sess.Values[sessionkeys.AccountLaunchReturnTo].(string)
				delete(sess.Values, sessionkeys.AccountLaunchState)
				delete(sess.Values, sessionkeys.AccountLaunchCard)
				delete(sess.Values, sessionkeys.AccountLaunchReturnTo)

				status := r.URL.Query().Get("status")
				if status == "deleted" {
					sess.Options.MaxAge = -1
					if err = httpSession.Save(r, w, sess); err != nil {
						httpHelper.InternalServerError(w, r, err)
						return
					}
					http.Redirect(w, r, authBase+"/account/deleted", http.StatusFound)
					return
				}

				if isAuthenticated && canOpenAdmin {
					if status == "done" && launchCard == "profile" && accountProfiles != nil && jwtInfo.TokenResponse.AccessToken != "" {
						profile, profileErr := accountProfiles.GetAccountProfile(r.Context(), jwtInfo.TokenResponse.AccessToken)
						if profileErr != nil {
							slog.WarnContext(r.Context(), "unable to refresh page language after profile update", "error", profileErr)
						} else {
							sess.Values[sessionkeys.PageLanguage] = profile.PageLanguage
						}
					}
					if err = httpSession.Save(r, w, sess); err != nil {
						httpHelper.InternalServerError(w, r, err)
						return
					}
					dest := render.SafeReturnPath(launchReturnTo)
					if dest == "" {
						dest = "/admin"
					}
					//nolint:gosec // G710: dest is validated by render.SafeReturnPath (bounded local relative path) or defaults to "/admin"
					http.Redirect(w, r, dest, http.StatusFound)
					return
				}

				// Non-admin or signed-out non-deleted return: consume stale launch keys and fall through.
				if err = httpSession.Save(r, w, sess); err != nil {
					httpHelper.InternalServerError(w, r, err)
					return
				}
			}
		}

		_, sessionEnded := sess.TakeFlash(r.URL.Path, flashSessionEnded)
		rawReturnTo, _ := sess.Values[sessionkeys.SessionEndedReturnTo].(string)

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

		// Signed-in visitors without admin access do not stay on the console's landing page:
		// when the auth server's Account Hub is enabled send them there, otherwise /unauthorized.
		if isAuthenticated && !canOpenAdmin {
			settings, _ := reqctx.SettingsFrom(r.Context())
			if settings != nil && settings.AccountHubEnabled {
				http.Redirect(w, r, authBase+"/account", http.StatusFound)
				return
			}
			http.Redirect(w, r, render.UnauthorizedPath, http.StatusFound)
			return
		}

		bind["AuthServerBaseURL"] = authServerBaseURL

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

		// Administration starts a sign-in for a browser not signed in. After a refused token, the
		// card links back to the admin page the person was on so the next sign-in returns there
		// (#1127 decision 20). Safe mode lasts only this request, since nothing is stored before a
		// sign-in (#620), so the link carries it on (#816 decision 2).
		adminLink := "/admin"
		if !isAuthenticated && returnTo != "" && isPathUnder(returnTo, "/admin") {
			adminLink = returnTo
		}
		if !signedIn && reqctx.SafeModeFrom(r.Context()) {
			adminLink = withQueryParam(adminLink, oauthclient.SafeModeParameter, "true")
		}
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
