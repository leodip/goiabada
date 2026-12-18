package accounthandlers

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/sessionstore"
)

// accountEmailVerificationAPI is what email verification needs: the profile, the send, and the
// verify.
type accountEmailVerificationAPI interface {
	GetAccountProfile(ctx context.Context, accessToken string) (*api.UserResponse, error)
	SendAccountEmailVerification(ctx context.Context, accessToken string) (*api.AccountEmailVerificationSendResponse, error)
	VerifyAccountEmail(ctx context.Context, accessToken string, request *api.VerifyAccountEmailRequest) (*api.UserResponse, error)
}

func HandleEmailVerificationGet(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient accountEmailVerificationAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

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

		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}
		// Without email no code can be sent, so the page isn't there, as the Account menu, which
		// hides it, already says. It answered 500 for a reader who reached it by its URL (#542).
		if !settings.SMTPEnabled || render.IdentifierPolicy(r.Context()).Collection == "none" {
			httpHelper.NotFound(w, r)
			return
		}

		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		_, savedSuccessfully := sess.TakeFlash(r.URL.Path, "savedSuccessfully")
		_, emailChanged := sess.TakeFlash(r.URL.Path, "emailChanged")
		_, emailChangeCancelled := sess.TakeFlash(r.URL.Path, "emailChangeCancelled")
		if savedSuccessfully || emailChanged || emailChangeCancelled {
			err = httpSession.Save(r, w, sess)
			if err != nil {
				httpHelper.InternalServerError(w, r, err)
				return
			}
		}

		bind := map[string]interface{}{
			"savedSuccessfully":    savedSuccessfully,
			"emailChanged":         emailChanged,
			"emailChangeCancelled": emailChangeCancelled,
			"email":                user.Email,
			"emailVerified":        user.EmailVerified,
			"pendingEmail":         user.PendingEmail,
			"smtpEnabled":          settings.SMTPEnabled,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/account_email_verification.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func HandleEmailSendVerificationPost(
	httpHelper HTTPHelper,
	apiClient accountEmailVerificationAPI,
	signIn stepUpSignIn,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		result := EmailSendVerificationResult{}

		// Get JWT info to extract access token
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.JSONError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		resp, err := apiClient.SendAccountEmailVerification(r.Context(), jwtInfo.TokenResponse.AccessToken)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpJSON(httpHelper, w, r, signIn, baseURL, "/account/email-verification")
				return
			}
			render.HandleAPIErrorJSON(httpHelper, w, r, err)
			return
		}

		result.EmailVerified = resp.EmailVerified
		result.EmailVerificationSent = resp.EmailVerificationSent
		result.EmailDestination = resp.EmailDestination
		result.TooManyRequests = resp.TooManyRequests
		result.WaitInSeconds = resp.WaitInSeconds
		httpHelper.EncodeJSON(w, r, result)
	}
}

func HandleEmailVerificationPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient accountEmailVerificationAPI,
	signIn stepUpSignIn,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		// Get JWT info for API calls and current profile rendering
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

		// r.PostFormValue rather than r.FormValue: this code is the whole gate on an email change, so
		// r.Form merging the URL query behind the request body meant
		// /account/email-verification?verificationCode=... verified the address, leaving the code in
		// the browser's history, in the Referer of anything the page loads, and in the access log of
		// every proxy in front of the deployment. This route is POST-only with a separate GET handler
		// rendering the form, so the query was never a submission (#202).
		verificationCode := strings.TrimSpace(r.PostFormValue("verificationCode"))
		req := &api.VerifyAccountEmailRequest{VerificationCode: verificationCode}

		// renderRefused redraws the form with the code the user typed and the API's reason, the code
		// field marked when the refusal is about the code and the code form is drawn.
		renderRefused := func(message, errorField string) {
			settings, ok := reqctx.SettingsFrom(r.Context())
			if !ok {
				httpHelper.InternalServerError(w, r, reqctx.ErrNoSettings)
				return
			}
			// If the code form is no longer drawn (SMTP off, or neither a pending email change nor
			// an unverified current email), treat the refusal as form-level so the top notice shows
			// the API's sentence (#845, #947).
			codeForm := settings.SMTPEnabled && (user.PendingEmail != "" || (!user.EmailVerified && user.Email != ""))
			if errorField == "verificationCode" && !codeForm {
				errorField = ""
			}
			bind := map[string]interface{}{
				"savedSuccessfully": false,
				"email":             user.Email,
				"emailVerified":     user.EmailVerified,
				"pendingEmail":      user.PendingEmail,
				"smtpEnabled":       settings.SMTPEnabled,
				"error":             message,
				"errorField":        errorField,
				"verificationCode":  verificationCode,
			}
			if renderErr := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/account_email_verification.html", bind); renderErr != nil {
				httpHelper.InternalServerError(w, r, renderErr)
			}
		}

		verifiedUser, verifyErr := apiClient.VerifyAccountEmail(r.Context(), jwtInfo.TokenResponse.AccessToken, req)
		if verifyErr != nil {
			if render.IsStepUpRequired(verifyErr) {
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, "/account/email-verification")
				return
			}
			render.HandleAPIErrorWithCallback(httpHelper, w, r, verifyErr, func(message string) {
				errorField := ""
				var apiErr *apiclient.APIError
				if errors.As(verifyErr, &apiErr) {
					switch apiErr.Code {
					case "INVALID_OR_EXPIRED_VERIFICATION_CODE":
						errorField = "verificationCode"
					case "EMAIL_ALREADY_EXISTS":
						// Confirmation lost to the unique rule (#947 decision 6): re-read the
						// profile so a dropped change disappears while any replacement asked for
						// in between stays shown, and clear the submitted code.
						freshUser, profileErr := apiClient.GetAccountProfile(r.Context(), jwtInfo.TokenResponse.AccessToken)
						if profileErr != nil {
							render.HandleAPIError(httpHelper, w, r, profileErr)
							return
						}
						user = freshUser
						verificationCode = ""
					}
				}
				renderRefused(message, errorField)
			})
			return
		}

		pagePath := "/account/email-verification"
		flashKey := ""
		if user.PendingEmail != "" {
			if verifiedUser != nil && verifiedUser.Email == user.PendingEmail && verifiedUser.EmailVerified {
				flashKey = "emailChanged"
			}
		} else if !user.EmailVerified && verifiedUser != nil && verifiedUser.Email == user.Email && verifiedUser.EmailVerified {
			flashKey = "savedSuccessfully"
		}
		if flashKey != "" {
			sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
			if err != nil {
				httpHelper.InternalServerError(w, r, err)
				return
			}
			sess.SetFlash(pagePath, flashKey, "true")
			if err := httpSession.Save(r, w, sess); err != nil {
				httpHelper.InternalServerError(w, r, err)
				return
			}
		}

		http.Redirect(w, r, baseURL+pagePath, http.StatusFound)
	}
}
