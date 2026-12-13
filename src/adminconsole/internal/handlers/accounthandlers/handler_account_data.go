package accounthandlers

import (
	"context"
	"net/http"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
)

// accountDataAPI is what the Your data page needs: the user's own export.
type accountDataAPI interface {
	GetAccountExport(ctx context.Context, accessToken string) (*apiclient.UserExport, error)
}

// stepUpSignIn prepares the console's step-up sign-in handshake and authorization URL.
type stepUpSignIn interface {
	PrepareSignIn(ctx context.Context, clientIdentifier string, scope string, redirectBack string,
		options oauthclient.SignInOptions) (oauthclient.PreparedSignIn, error)
}

// HandleDataGet draws the Your data page: what the file holds, that an older or remembered-browser
// sign-in is asked to sign in again first, and Download my data (#782 decision 6, #1171 decision
// 5). Back from that sign-in, the page says to press the button again.
func HandleDataGet(httpHelper HTTPHelper) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		renderDataPage(httpHelper, w, r, map[string]interface{}{
			"signedInAgain": render.IsSignedInAgain(r),
		})
	}
}

// HandleDataPost answers Download my data with the user's own export, through GET
// /api/v1/account/export, passed through as the administrator's download passes it, by render's
// export pass-through. It is a form's POST rather than a link for the reason that download's is:
// the origin check covers unsafe methods only.
//
// The step-up refusal, render.IsStepUpRequired, is answered here through
// render.HandleStepUpRedirect, before the classifier, which would leave the user signed in but
// answer it with the 500 page (#782 decision 1, #1171 decision 5). The browser goes through the
// console's own sign-in bound to the current verified subject, asking for the same scopes as an
// ordinary sign-in worked out from the request's own public settings (#1127 decision 3), with
// prompt=login and acr_values=urn:goiabada:level2_optional, and never max_age: prompt=login keeps
// the user's session and gives it a fresh sign-in time, where a max_age sign-in past the window
// would replace it and sign the user out of their other apps. The sign-in brings them back to the
// page, which says to press the button again; the download is not repeated for them, since that
// would make a POST of a redirect. A 429 is drawn on the page with the console's rate-limit
// sentence. Any other failure goes to the API error classifier, so any other 401 still ends the
// session.
func HandleDataPost(
	httpHelper HTTPHelper,
	apiClient accountDataAPI,
	signIn stepUpSignIn,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		render.LiftExportWriteDeadline(w, r)

		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		export, err := apiClient.GetAccountExport(r.Context(), jwtInfo.TokenResponse.AccessToken)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, "/account/data")
				return
			}
			if render.IsRateLimited(err) {
				renderDataPage(httpHelper, w, r, map[string]interface{}{
					"signedInAgain": false,
					"error":         render.RateLimitedMessage(r.Context()),
				})
				return
			}
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		render.ServeExport(w, r, export)
	}
}

func renderDataPage(httpHelper HTTPHelper, w http.ResponseWriter, r *http.Request, bind map[string]interface{}) {
	if err := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/account_data.html", bind); err != nil {
		httpHelper.InternalServerError(w, r, err)
	}
}
