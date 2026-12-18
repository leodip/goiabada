package adminuserhandlers

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/identity"
	"github.com/leodip/goiabada/core/sessionstore"
)

func HandleNewGet(
	httpHelper HTTPHelper,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}

		bind := map[string]interface{}{
			"smtpEnabled":     settings.SMTPEnabled,
			"passwordRules":   render.PasswordRulesHint(r),
			"setPasswordType": api.SetPasswordTypeNow,
			"page":            r.URL.Query().Get("page"),
			"query":           r.URL.Query().Get("query"),
		}

		err := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_users_new.html", bind)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
	}
}

// userNewAPI is what the new user page needs: the one write it makes.
type userNewAPI interface {
	CreateUserAdmin(ctx context.Context, accessToken string, request *api.CreateUserAdminRequest) (*api.CreateUserResponse, error)
}

func HandleNewPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient userNewAPI,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}

		renderError := func(message, errorField string) {
			setPasswordType := r.FormValue("setPasswordType")
			// When the refusal is about the password (for example, SMTP was turned off at the
			// auth server while the console still held a cached enabled setting), switch to the
			// set-password-now state so #passwordField stays visible and focusable (#845).
			if errorField == "password" {
				setPasswordType = api.SetPasswordTypeNow
			}
			// If the sign-in identifier policy changed since the form was opened and the mapped
			// input is no longer rendered, fall back to the top #user-error alert so the refusal
			// is never hidden.
			policy := render.IdentifierPolicy(r.Context())
			if (errorField == "email" && policy.Collection == identity.None) ||
				(errorField == "username" && policy.Mode == identity.Email) {
				errorField = ""
			}
			bind := map[string]interface{}{
				"error":           message,
				"errorField":      errorField,
				"smtpEnabled":     settings.SMTPEnabled,
				"passwordRules":   render.PasswordRulesHint(r),
				"setPasswordType": setPasswordType,
				"page":            r.URL.Query().Get("page"),
				"query":           r.URL.Query().Get("query"),
				"username":        r.PostFormValue("username"), "email": r.PostFormValue("email"),
				"emailVerified": r.FormValue("emailVerified") == "on",
				"givenName":     r.FormValue("givenName"),
				"middleName":    r.FormValue("middleName"),
				"familyName":    r.FormValue("familyName"),
			}

			err := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_users_new.html", bind)
			if err != nil {
				httpHelper.InternalServerError(w, r, err)
			}
		}

		// Get JWT info from context to extract access token
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		// Basic validation
		email := strings.ToLower(strings.TrimSpace(r.PostFormValue("email")))
		if len(email) == 0 && render.IdentifierPolicy(r.Context()).Collection == "required" {
			renderError(i18n.T(r.Context(), "adminconsole.refusal.user_new.email_required"), "email")
			return
		}

		// Prepare request for new API
		setPasswordType := r.FormValue("setPasswordType")
		password := ""
		// The same rule the API applies, so the form asks for exactly what the endpoint will
		// require: a password unless a setup email will be sent. Derived from the email arm rather
		// than written as a test for "now", so an absent or unexpected value asks for a password
		// here exactly as it does there (#350).
		if !settings.SMTPEnabled || setPasswordType != api.SetPasswordTypeEmail {
			// r.PostFormValue rather than r.FormValue: r.Form merges the URL query behind the
			// request body, so /admin/users/new?password=... would have set the new account's
			// password, leaving it in the browser's history, in the Referer of anything the page
			// loads, and in the access log of every proxy in front of the deployment. This route is
			// POST-only with a separate GET handler rendering the form, so the query was never a
			// submission (#202).
			password = r.PostFormValue("password")
		}

		created, err := apiClient.CreateUserAdmin(r.Context(), jwtInfo.TokenResponse.AccessToken, &api.CreateUserAdminRequest{
			Username: strings.TrimSpace(r.PostFormValue("username")), Email: email,
			EmailVerified:   r.FormValue("emailVerified") == "on",
			GivenName:       r.FormValue("givenName"),
			MiddleName:      r.FormValue("middleName"),
			FamilyName:      r.FormValue("familyName"),
			SetPasswordType: setPasswordType,
			Password:        password,
		})
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, "/admin/users/new")
				return
			}
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
				renderError(message, render.ErrorField(err, userNewErrorFields))
			})
			return
		}

		// Handle success flow
		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
		pagePath := fmt.Sprintf("/admin/users/%v/details", created.User.ID)
		sess.SetFlash(pagePath, "userCreated", "true")
		// A setup email the auth server could not send is told on the new user's page, with what
		// to do instead (#725). The member is there only when a setup email was attempted.
		if created.SetupEmailSent != nil && !*created.SetupEmailSent {
			sess.SetFlash(pagePath, "setupEmailNotSent", "true")
		}
		err = httpSession.Save(r, w, sess)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		http.Redirect(w, r, withListPosition(baseURL, pagePath, r), http.StatusFound)
	}
}
