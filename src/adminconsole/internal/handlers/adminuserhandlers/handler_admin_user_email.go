package adminuserhandlers

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/sessionstore"
)

// userEmailGetAPI is what the user email page GET needs: the user with callerCan.
type userEmailGetAPI interface {
	GetUser(ctx context.Context, accessToken string, userID int64) (*api.GetUserResponse, error)
}

// userEmailPostAPI is what the user email page POST needs: the user with callerCan, and the email
// write.
type userEmailPostAPI interface {
	GetUser(ctx context.Context, accessToken string, userID int64) (*api.GetUserResponse, error)
	UpdateUserEmail(ctx context.Context, accessToken string, userID int64, request *api.UpdateUserEmailRequest) (*api.UserResponse, error)
}

func HandleEmailGet(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient userEmailGetAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		if render.IdentifierPolicy(r.Context()).Collection == "none" {
			httpHelper.NotFound(w, r)
			return
		}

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

		userResp, err := apiClient.GetUser(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if userResp == nil {
			httpHelper.NotFound(w, r)
			return
		}
		user := &userResp.User

		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		_, savedSuccessfully := sess.TakeFlash(r.URL.Path, "savedSuccessfully")
		if savedSuccessfully {
			err = httpSession.Save(r, w, sess)
			if err != nil {
				httpHelper.InternalServerError(w, r, err)
				return
			}
		}

		bind := map[string]interface{}{
			"user":              user,
			"callerCan":         userResp.CallerCan,
			"verifyCredentials": userResp.CallerCan.CredentialVerificationRequired,
			"email":             user.Email,
			"emailVerified":     user.EmailVerified,
			"pendingEmail":      user.PendingEmail,
			"page":              r.URL.Query().Get("page"),
			"query":             r.URL.Query().Get("query"),
			"savedSuccessfully": savedSuccessfully,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_users_email.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func HandleEmailPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient userEmailPostAPI,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		if render.IdentifierPolicy(r.Context()).Collection == "none" {
			httpHelper.NotFound(w, r)
			return
		}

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

		// Get user first for error handling template
		userResp, err := apiClient.GetUser(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if userResp == nil {
			httpHelper.NotFound(w, r)
			return
		}
		user := &userResp.User

		// Create update request
		updateReq := &api.UpdateUserEmailRequest{
			Email:         strings.ToLower(strings.TrimSpace(r.PostFormValue("email"))),
			EmailVerified: r.PostFormValue("emailVerified") == "on",
		}

		// Update user email via API
		if r.PostFormValue("remove") == "yes" && r.PostFormValue("confirmRemoval") == "on" {
			updateReq = &api.UpdateUserEmailRequest{Remove: true}
		}
		updatedUser, err := apiClient.UpdateUserEmail(r.Context(), jwtInfo.TokenResponse.AccessToken, id, updateReq)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, fmt.Sprintf("/admin/users/%v/email", id))
				return
			}
			// The classifier decides which failures the form can show: a 400 the API's validation
			// refused, a 409 for an address another account took after that validation passed (#425),
			// and a 403 access refusal (#1127 decision 18).
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(errorMessage string) {
				errorField := "email"
				formEmail := updateReq.Email
				formEmailVerified := updateReq.EmailVerified
				if updateReq.Remove {
					errorField = ""
					formEmail = user.Email
					formEmailVerified = user.EmailVerified
				} else if render.IsAccessRefused(err) {
					errorField = ""
				}
				bind := map[string]interface{}{
					"user":          user,
					"callerCan":     userResp.CallerCan,
					"email":         formEmail,
					"emailVerified": formEmailVerified,
					"pendingEmail":  user.PendingEmail,
					"page":          r.URL.Query().Get("page"),
					"query":         r.URL.Query().Get("query"),
					"error":         errorMessage,
					"errorField":    errorField,
				}

				renderErr := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_users_email.html", bind)
				if renderErr != nil {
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

		pagePath := fmt.Sprintf("/admin/users/%v/email", updatedUser.ID)
		sess.SetFlash(pagePath, "savedSuccessfully", "true")
		err = httpSession.Save(r, w, sess)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		http.Redirect(w, r, withListPosition(baseURL, pagePath, r), http.StatusFound)
	}
}
