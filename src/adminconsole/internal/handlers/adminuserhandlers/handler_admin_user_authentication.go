package adminuserhandlers

import (
	"context"
	"fmt"
	"net/http"
	"strconv"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/sessionstore"
)

// userAuthenticationGetAPI is what the user authentication page GET needs: the user, callerCan and recovery code status.
type userAuthenticationGetAPI interface {
	GetUserRecoveryCodes(ctx context.Context, accessToken string, userID int64) (*api.UserRecoveryCodesResponse, error)
	GetUser(ctx context.Context, accessToken string, userID int64) (*api.GetUserResponse, error)
}

// userAuthenticationPostAPI is what the user authentication page POST needs: the user with
// callerCan, and the password and OTP writes.
type userAuthenticationPostAPI interface {
	userAuthenticationGetAPI
	UpdateUserOTP(ctx context.Context, accessToken string, userID int64, request *api.UpdateUserOTPRequest) (*api.UserResponse, error)
	UpdateUserPassword(ctx context.Context, accessToken string, userID int64, request *api.UpdateUserPasswordRequest) (*api.UserResponse, error)
}

func HandleAuthenticationGet(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient userAuthenticationGetAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		idStr := r.PathValue("userId")
		if len(idStr) == 0 {
			httpHelper.NotFound(w, r)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			httpHelper.NotFound(w, r)
			return
		}

		// Get JWT info from context to extract access token
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}
		accessToken := jwtInfo.TokenResponse.AccessToken

		userResp, err := apiClient.GetUser(r.Context(), accessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if userResp == nil {
			httpHelper.NotFound(w, r)
			return
		}
		user := &userResp.User

		codes, err := apiClient.GetUserRecoveryCodes(r.Context(), accessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		_, savedSuccessfully := sess.TakeFlash(r.URL.Path, "savedSuccessfully")
		_, removed := sess.TakeFlash(r.URL.Path, "recoveryCodesRemoved")
		removalError, hasRemovalError := sess.TakeFlash(r.URL.Path, "recoveryCodesError")
		if savedSuccessfully || removed || hasRemovalError {
			err = httpSession.Save(r, w, sess)
			if err != nil {
				httpHelper.InternalServerError(w, r, err)
				return
			}
		}

		bind := map[string]interface{}{
			"user":                 user,
			"callerCan":            userResp.CallerCan,
			"verifyCredentials":    userResp.CallerCan.CredentialVerificationRequired,
			"otpEnabled":           user.OTPEnabled,
			"page":                 r.URL.Query().Get("page"),
			"query":                r.URL.Query().Get("query"),
			"savedSuccessfully":    savedSuccessfully,
			"recoveryCodes":        codes,
			"recoveryCodesRemoved": removed,
			"recoveryCodesError":   removalError,
			"passwordRules":        render.PasswordRulesHint(r),
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_users_authentication.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func HandleAuthenticationPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient userAuthenticationPostAPI,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		idStr := r.PathValue("userId")
		if len(idStr) == 0 {
			httpHelper.NotFound(w, r)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			httpHelper.NotFound(w, r)
			return
		}

		// Get JWT info from context to extract access token
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}
		accessToken := jwtInfo.TokenResponse.AccessToken

		userResp, err := apiClient.GetUser(r.Context(), accessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if userResp == nil {
			httpHelper.NotFound(w, r)
			return
		}
		user := &userResp.User

		renderError := func(message, errorField string) {
			codes, statusErr := apiClient.GetUserRecoveryCodes(r.Context(), accessToken, id)
			if statusErr != nil {
				render.HandleAPIError(httpHelper, w, r, statusErr)
				return
			}

			bind := map[string]interface{}{
				"user":              user,
				"callerCan":         userResp.CallerCan,
				"otpEnabled":        r.PostFormValue("otpEnabled") == "on",
				"page":              r.URL.Query().Get("page"),
				"query":             r.URL.Query().Get("query"),
				"recoveryCodes":     codes,
				"verifyCredentials": userResp.CallerCan.CredentialVerificationRequired,
				"error":             message,
				"errorField":        errorField,
				"passwordRules":     render.PasswordRulesHint(r),
			}

			renderErr := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_users_authentication.html", bind)
			if renderErr != nil {
				httpHelper.InternalServerError(w, r, renderErr)
			}
		}

		pagePath := fmt.Sprintf("/admin/users/%v/authentication", user.ID)

		// Handle password update.
		//
		// r.PostFormValue rather than r.FormValue: r.Form merges the URL query behind the request
		// body, so /admin/users/{userId}/authentication?newPassword=... would have set another
		// account's password, leaving it in the browser's history, in the Referer of anything the
		// page loads, and in the access log of every proxy in front of the deployment. This route is
		// POST-only with a separate GET handler rendering the form, so the query was never a
		// submission (#202).
		newPassword := r.PostFormValue("newPassword")
		if len(newPassword) > 0 {
			passwordReq := &api.UpdateUserPasswordRequest{
				NewPassword: newPassword,
			}
			_, updateUserPasswordErr := apiClient.UpdateUserPassword(r.Context(), accessToken, id, passwordReq)
			if updateUserPasswordErr != nil {
				if render.IsStepUpRequired(updateUserPasswordErr) {
					render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, pagePath)
					return
				}
				render.HandleAPIErrorWithCallback(httpHelper, w, r, updateUserPasswordErr, func(message string) {
					errorField := "newPassword"
					if render.IsAccessRefused(updateUserPasswordErr) {
						errorField = ""
					}
					renderError(message, errorField)
				})
				return
			}
		}

		// Handle OTP toggle
		if user.OTPEnabled {
			otpEnabled := r.PostFormValue("otpEnabled") == "on"
			if !otpEnabled {
				otpReq := &api.UpdateUserOTPRequest{
					Enabled: false,
				}
				_, updateUserOTPErr := apiClient.UpdateUserOTP(r.Context(), accessToken, id, otpReq)
				if updateUserOTPErr != nil {
					if render.IsStepUpRequired(updateUserOTPErr) {
						render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, pagePath)
						return
					}
					render.HandleAPIErrorWithCallback(httpHelper, w, r, updateUserOTPErr, func(message string) {
						renderError(message, "")
					})
					return
				}
			}
		}

		// Set success flash
		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		sess.TakeFlash(pagePath, "recoveryCodesRemoved")
		sess.TakeFlash(pagePath, "recoveryCodesError")
		sess.SetFlash(pagePath, "savedSuccessfully", "true")
		err = httpSession.Save(r, w, sess)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		http.Redirect(w, r, withListPosition(baseURL, pagePath, r), http.StatusFound)
	}
}

type removeRecoveryCodesAPI interface {
	DeleteUserRecoveryCodes(ctx context.Context, accessToken string, userID int64) error
}

// HandleRemoveRecoveryCodesPost always returns to a fresh view of both credentials.
// This form submits neither a password nor the OTP checkbox.
func HandleRemoveRecoveryCodesPost(helper HTTPHelper, store sessionstore.Store, client removeRecoveryCodesAPI, signIn render.StepUpPreparer, baseURL string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("userId"), 10, 64)
		if err != nil {
			helper.NotFound(w, r)
			return
		}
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
		path := fmt.Sprintf("/admin/users/%d/authentication", id)
		redirect := func(message string) {
			sess.TakeFlash(path, "savedSuccessfully")
			if message != "" {
				sess.TakeFlash(path, "recoveryCodesRemoved")
				sess.SetFlash(path, "recoveryCodesError", message)
			} else {
				sess.TakeFlash(path, "recoveryCodesError")
				sess.SetFlash(path, "recoveryCodesRemoved", "true")
			}
			if err := store.Save(r, w, sess); err != nil {
				helper.InternalServerError(w, r, err)
				return
			}
			http.Redirect(w, r, withListPosition(baseURL, path, r)+"#recoveryCodes", http.StatusFound)
		}
		if err := client.DeleteUserRecoveryCodes(r.Context(), info.TokenResponse.AccessToken, id); err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(helper, w, r, signIn, baseURL, path)
				return
			}
			render.HandleAPIErrorWithCallback(helper, w, r, err, redirect)
			return
		}
		redirect("")
	}
}
