package accounthandlers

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

type accountUsernameAPI interface {
	ChangeAccountUsername(context.Context, string, *api.ChangeUsernameRequest) error
}
type accountEmailRemovalAPI interface {
	RemoveAccountEmail(context.Context, string, *api.RemoveEmailRequest) error
}

func HandleUsernamePost(helper HTTPHelper, store sessionstore.Store, client accountUsernameAPI, signIn render.StepUpPreparer, baseURL string) http.HandlerFunc {
	return identifierPost(helper, store, signIn, baseURL, "/account/profile", "usernameSaved", "#formAccountUsername", func(r *http.Request, token string) error {
		var username *string
		value := strings.TrimSpace(r.PostFormValue("username"))
		if r.PostForm.Has("username") {
			username = &value
		}
		return client.ChangeAccountUsername(r.Context(), token, &api.ChangeUsernameRequest{Username: username, CurrentPassword: r.PostFormValue("currentPassword")})
	})
}

func HandleEmailRemovePost(helper HTTPHelper, store sessionstore.Store, client accountEmailRemovalAPI, signIn render.StepUpPreparer, baseURL string) http.HandlerFunc {
	return identifierPost(helper, store, signIn, baseURL, "/account/email", "savedSuccessfully", "", func(r *http.Request, token string) error {
		return client.RemoveAccountEmail(r.Context(), token, &api.RemoveEmailRequest{CurrentPassword: r.PostFormValue("currentPassword")})
	})
}

// Always re-read the profile after a credential change. Only the refusal text
// crosses the redirect, never the password or a pending credential write.
func identifierPost(helper HTTPHelper, store sessionstore.Store, signIn render.StepUpPreparer, baseURL, path, savedFlashKey, savedFragment string, update func(*http.Request, string) error) http.HandlerFunc {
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
			if err := store.Save(r, w, sess); err != nil {
				helper.InternalServerError(w, r, err)
				return
			}
			http.Redirect(w, r, baseURL+path+fragment, http.StatusFound)
		}
		if err := update(r, info.TokenResponse.AccessToken); err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(helper, w, r, signIn, baseURL, path)
				return
			}
			render.HandleAPIErrorWithCallback(helper, w, r, err, func(message string) {
				sess.TakeFlash(path, savedFlashKey)
				sess.SetFlash(path, "identifierError", message)
				redirect("")
			})
			return
		}
		sess.TakeFlash(path, "identifierError")
		sess.SetFlash(path, savedFlashKey, "true")
		redirect(savedFragment)
	}
}
