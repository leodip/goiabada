package accounthandlers

import (
	"context"
	"net/http"
	"strings"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/sessionstore"
)

// accountEmailAPI is what the account email page needs: the profile it renders from, and the
// email change write.
type accountEmailAPI interface {
	GetAccountProfile(ctx context.Context, accessToken string) (*api.UserResponse, error)
	UpdateAccountEmail(ctx context.Context, accessToken string, request *api.UpdateAccountEmailRequest) (*api.UserResponse, error)
}

// accountEmailPendingCancelAPI is what cancelling a pending email change needs: the cancel write,
// and the profile to redraw the page when the write is refused.
type accountEmailPendingCancelAPI interface {
	GetAccountProfile(ctx context.Context, accessToken string) (*api.UserResponse, error)
	CancelAccountPendingEmail(ctx context.Context, accessToken string) (*api.UserResponse, error)
}

func HandleEmailGet(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient accountEmailAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		if render.IdentifierPolicy(r.Context()).Collection == "none" {
			httpHelper.NotFound(w, r)
			return
		}

		// Get JWT info to extract access token
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		user, err := apiClient.GetAccountProfile(r.Context(), jwtInfo.TokenResponse.AccessToken)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}

		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		_, emailChangeCancelled := sess.TakeFlash(r.URL.Path, "emailChangeCancelled")
		identifierError, hasIdentifierError := sess.TakeFlash(r.URL.Path, "identifierError")
		_, savedSuccessfully := sess.TakeFlash(r.URL.Path, "savedSuccessfully")
		if hasIdentifierError || emailChangeCancelled || savedSuccessfully {
			err = httpSession.Save(r, w, sess)
			if err != nil {
				httpHelper.InternalServerError(w, r, err)
				return
			}
		}

		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}

		bind := map[string]interface{}{
			"identifierError":      identifierError,
			"savedSuccessfully":    savedSuccessfully,
			"emailChangeCancelled": emailChangeCancelled,
			"accountUsername":      user.Username,
			"accountEmail":         user.Email,
			"email":                user.Email,
			"emailVerified":        user.EmailVerified,
			"pendingEmail":         user.PendingEmail,
			"emailConfirmation":    "",
			"smtpEnabled":          settings.SMTPEnabled,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/account_email.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

// accountEmailErrorFields maps the refusals the email change can meet to the field each is about:
// the address the validator refused (presence, format or max length), and the current password the
// auth server found wrong. Whether another account holds the address is decided only on
// confirmation (#947 decision 6). A missing password answers VALIDATION_ERROR, which names no
// field, so the field is the one sent empty.
var accountEmailErrorFields = map[string]string{
	i18n.ErrCodeEmailRequired:      "email",
	i18n.ErrCodeEmailInvalidFormat: "email",
	i18n.ErrCodeEmailTooLong:       "email",
	"AUTHENTICATION_FAILED":        "currentPassword",
}

func HandleEmailPost(
	httpHelper HTTPHelper,
	apiClient accountEmailAPI,
	signIn stepUpSignIn,
	baseURL string,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if render.IdentifierPolicy(r.Context()).Collection == "none" {
			httpHelper.NotFound(w, r)
			return
		}

		// Get JWT info and current user for re-render on error
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		user, err := apiClient.GetAccountProfile(r.Context(), jwtInfo.TokenResponse.AccessToken)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}

		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}

		email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
		emailConfirmation := strings.ToLower(strings.TrimSpace(r.FormValue("emailConfirmation")))
		// The auth server refuses the change without the current password (#404). Read from the
		// request body only, as the change-password page reads it: a password in the request
		// target reaches the browser's history, Referers and proxy logs (#202). Never bound back
		// into the page, so a re-render asks for it again.
		currentPassword := r.PostFormValue("currentPassword")

		renderRefused := func(errorMessage, errorField string) {
			// If SMTP was turned off since the page was drawn, the form is no longer drawn, so
			// treat any field refusal as form-level so the top notice shows the sentence (#845, #947).
			if !settings.SMTPEnabled {
				errorField = ""
			}
			bind := map[string]interface{}{
				"user":              user,
				"accountUsername":   user.Username,
				"accountEmail":      user.Email,
				"email":             email,
				"emailVerified":     user.EmailVerified,
				"pendingEmail":      user.PendingEmail,
				"emailConfirmation": emailConfirmation,
				"smtpEnabled":       settings.SMTPEnabled,
				"error":             errorMessage,
				"errorField":        errorField,
			}
			if renderErr := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/account_email.html", bind); renderErr != nil {
				httpHelper.InternalServerError(w, r, renderErr)
			}
		}

		// UI-level confirmation check
		if email != emailConfirmation {
			renderRefused(i18n.T(r.Context(), "adminconsole.refusal.account_email.confirmation_mismatch"), "emailConfirmation")
			return
		}

		// Sent as typed: surrounding whitespace is part of a password, and the auth server
		// compares the one it was given, so trimming would refuse the right password and charge
		// the account's failure budget for it.
		req := &api.UpdateAccountEmailRequest{
			Email:           email,
			CurrentPassword: currentPassword,
		}
		_, err = apiClient.UpdateAccountEmail(r.Context(), jwtInfo.TokenResponse.AccessToken, req)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, "/account/email")
				return
			}
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(errorMessage string) {
				errorField := render.ErrorFieldOrBlank(err, accountEmailErrorFields,
					render.RequiredField{Name: "currentPassword", Value: currentPassword})
				renderRefused(errorMessage, errorField)
			})
			return
		}

		// Submitting the address the account already has changes nothing and mails no code; a new
		// address is stored as pending and mailed a code, so send the user on to Email
		// verification to enter it (#947 decision 10).
		if email != user.Email {
			http.Redirect(w, r, baseURL+"/account/email-verification", http.StatusFound)
			return
		}

		http.Redirect(w, r, baseURL+"/account/email", http.StatusFound)
	}
}

// HandleEmailPendingCancelPost cancels any pending self-service email change and returns the user
// to the page they acted from: Email verification while email is on and the button came from there,
// or Email otherwise (including whenever email is off, since Email verification is 404 then)
// (#947 decisions 10 and 16).
func HandleEmailPendingCancelPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient accountEmailPendingCancelAPI,
	signIn stepUpSignIn,
	baseURL string,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if render.IdentifierPolicy(r.Context()).Collection == "none" {
			httpHelper.NotFound(w, r)
			return
		}
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}

		pagePath := "/account/email"
		if settings.SMTPEnabled && r.PostFormValue("returnTo") == "/account/email-verification" {
			pagePath = "/account/email-verification"
		}

		_, err := apiClient.CancelAccountPendingEmail(r.Context(), jwtInfo.TokenResponse.AccessToken)
		if err != nil {
			if render.IsStepUpRequired(err) {
				stepUpPath := "/account/email"
				if settings.SMTPEnabled {
					stepUpPath = "/account/email-verification"
				}
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, stepUpPath)
				return
			}
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(errorMessage string) {
				user, profileErr := apiClient.GetAccountProfile(r.Context(), jwtInfo.TokenResponse.AccessToken)
				if profileErr != nil {
					render.HandleAPIError(httpHelper, w, r, profileErr)
					return
				}
				if pagePath == "/account/email-verification" {
					bind := map[string]interface{}{
						"savedSuccessfully": false,
						"email":             user.Email,
						"emailVerified":     user.EmailVerified,
						"pendingEmail":      user.PendingEmail,
						"smtpEnabled":       settings.SMTPEnabled,
						"error":             errorMessage,
					}
					if renderErr := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/account_email_verification.html", bind); renderErr != nil {
						httpHelper.InternalServerError(w, r, renderErr)
					}
					return
				}
				bind := map[string]interface{}{
					"accountUsername":   user.Username,
					"accountEmail":      user.Email,
					"email":             user.Email,
					"emailVerified":     user.EmailVerified,
					"pendingEmail":      user.PendingEmail,
					"emailConfirmation": "",
					"smtpEnabled":       settings.SMTPEnabled,
					"error":             errorMessage,
				}
				if renderErr := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/account_email.html", bind); renderErr != nil {
					httpHelper.InternalServerError(w, r, renderErr)
				}
			})
			return
		}

		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		sess.SetFlash(pagePath, "emailChangeCancelled", "true")
		if err := httpSession.Save(r, w, sess); err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		http.Redirect(w, r, baseURL+pagePath, http.StatusFound)
	}
}
