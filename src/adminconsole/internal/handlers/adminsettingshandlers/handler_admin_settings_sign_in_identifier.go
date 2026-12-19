package adminsettingshandlers

import (
	"context"
	"net/http"
	"strings"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/sessionstore"
)

type identifierSettingsAPI interface {
	UpdateSettingsSignInIdentifier(context.Context, string, *api.UpdateSettingsSignInIdentifierRequest) (*api.SettingsSignInIdentifierResponse, error)
}

func HandleSignInIdentifierPost(helper HTTPHelper, store sessionstore.Store, client identifierSettingsAPI, cache SettingsInvalidator, signIn render.StepUpPreparer, baseURL string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		info, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			helper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}
		sess, err := store.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			helper.InternalServerError(w, r, err)
			return
		}
		redirect := func(fragment string) {
			if saveErr := store.Save(r, w, sess); saveErr != nil {
				helper.InternalServerError(w, r, saveErr)
				return
			}
			http.Redirect(w, r, baseURL+rememberBrowserPathWithUILocales(r, signInMethodsSettingsPath)+fragment, http.StatusFound)
		}
		mode, collection, _ := strings.Cut(r.PostFormValue("identifier"), ":")
		_, err = client.UpdateSettingsSignInIdentifier(r.Context(), info.TokenResponse.AccessToken, &api.UpdateSettingsSignInIdentifierRequest{SignInIdentifier: mode, EmailCollection: collection})
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(helper, w, r, signIn, baseURL, signInMethodsSettingsPath)
				return
			}
			render.HandleAPIErrorWithCallback(helper, w, r, err, func(message string) {
				sess.TakeFlash(signInMethodsSettingsPath, "identifierSaved")
				sess.SetFlash(signInMethodsSettingsPath, "identifierError", message)
				redirect("")
			})
			return
		}
		if cache != nil {
			cache.Invalidate()
		}
		sess.TakeFlash(signInMethodsSettingsPath, "identifierError")
		sess.SetFlash(signInMethodsSettingsPath, "identifierSaved", "true")
		redirect("#formSignInIdentifier")
	}
}
