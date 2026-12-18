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
	"github.com/leodip/goiabada/core/i18n"
)

// userDeleteGetAPI is what the user delete page GET needs: the user with callerCan, and the groups
// it warns about.
type userDeleteGetAPI interface {
	GetUser(ctx context.Context, accessToken string, userID int64) (*api.GetUserResponse, error)
	GetUserGroups(ctx context.Context, accessToken string, userID int64) (*api.UserResponse, []api.GroupResponse, error)
}

// userDeletePostAPI is what the user delete page POST needs: the user with callerCan, the groups
// it warns about, and the delete.
type userDeletePostAPI interface {
	DeleteUser(ctx context.Context, accessToken string, userID int64) error
	GetUser(ctx context.Context, accessToken string, userID int64) (*api.GetUserResponse, error)
	GetUserGroups(ctx context.Context, accessToken string, userID int64) (*api.UserResponse, []api.GroupResponse, error)
}

func HandleDeleteGet(
	httpHelper HTTPHelper,
	apiClient userDeleteGetAPI,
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

		// The memberships are loaded rather than read off the user, because GET
		// /api/v1/admin/users/{id} serves none: the page listed "none" for every user,
		// whatever their real membership, and this is a confirmation screen for a
		// destructive action, so under-reporting what it discards is the whole defect (#350).
		_, groups, err := apiClient.GetUserGroups(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}

		bind := map[string]interface{}{
			"user":         user,
			"callerCan":    userResp.CallerCan,
			"userFullName": render.UserFullName(user),
			"groups":       groups,
			"page":         r.URL.Query().Get("page"),
			"query":        r.URL.Query().Get("query"),
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_users_delete.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func HandleDeletePost(
	httpHelper HTTPHelper,
	apiClient userDeletePostAPI,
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

		typed := strings.TrimSpace(r.PostFormValue("email"))

		// A refusal the administrator can resolve, 409 LAST_ADMINISTRATOR when the user is the last
		// one holding manage, or an access refusal (403), is shown on the confirmation page again
		// rather than as the 500 page (#402 decision 12, #1127 decision 18).
		renderError := func(message, errorField string) {
			userResp, getErr := apiClient.GetUser(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
			if getErr != nil {
				render.HandleAPIError(httpHelper, w, r, getErr)
				return
			}
			if userResp == nil {
				httpHelper.NotFound(w, r)
				return
			}
			user := &userResp.User
			_, groups, getErr := apiClient.GetUserGroups(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
			if getErr != nil {
				render.HandleAPIError(httpHelper, w, r, getErr)
				return
			}

			bind := map[string]interface{}{
				"user":         user,
				"callerCan":    userResp.CallerCan,
				"userFullName": render.UserFullName(user),
				"groups":       groups,
				"typedEmail":   typed,
				"page":         r.URL.Query().Get("page"),
				"query":        r.URL.Query().Get("query"),
				"error":        message,
				"errorField":   errorField,
			}
			if renderErr := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_users_delete.html", bind); renderErr != nil {
				httpHelper.InternalServerError(w, r, renderErr)
			}
		}

		// Re-read the current sign-in name before checking the confirmation.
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
		expected := render.IdentifierPolicy(r.Context()).Label(user.Email, user.Username, user.Subject)
		if expected != user.Email && (typed == "" || !strings.EqualFold(typed, expected)) {
			renderError(i18n.T(r.Context(), "adminconsole.refusal.user_delete.confirm_identifier", "identifier", expected), "email")
			return
		}
		if typed == "" {
			renderError(i18n.T(r.Context(), "adminconsole.refusal.user_delete.email_required"), "email")
			return
		}
		if !strings.EqualFold(typed, expected) {
			renderError(i18n.T(r.Context(), "adminconsole.refusal.user_delete.email_mismatch"), "email")
			return
		}

		err = apiClient.DeleteUser(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, fmt.Sprintf("/admin/users/%d/delete", id))
				return
			}
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
				errorField := "email"
				if render.IsAccessRefused(err) {
					errorField = ""
				}
				renderError(message, errorField)
			})
			return
		}

		http.Redirect(w, r, withListPosition(baseURL, "/admin/users/", r), http.StatusFound)
	}
}
