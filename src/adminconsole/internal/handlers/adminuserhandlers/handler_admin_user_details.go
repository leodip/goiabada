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

// userDetailsGetAPI is what the user details page GET needs: the user with callerCan.
type userDetailsGetAPI interface {
	GetUser(ctx context.Context, accessToken string, userID int64) (*api.GetUserResponse, error)
}

// userDetailsPostAPI is what the user details page POST needs: the user with callerCan (for
// redrawing after a refusal) and the enabled write.
type userDetailsPostAPI interface {
	GetUser(ctx context.Context, accessToken string, userID int64) (*api.GetUserResponse, error)
	UpdateUserEnabled(ctx context.Context, accessToken string, userID int64, enabled bool) (*api.UserResponse, error)
}

func HandleDetailsGet(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient userDetailsGetAPI,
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

		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		_, savedSuccessfully := sess.TakeFlash(r.URL.Path, "savedSuccessfully")
		_, userCreated := sess.TakeFlash(r.URL.Path, "userCreated")
		_, setupEmailNotSent := sess.TakeFlash(r.URL.Path, "setupEmailNotSent")
		if savedSuccessfully || userCreated || setupEmailNotSent {
			err = httpSession.Save(r, w, sess)
			if err != nil {
				httpHelper.InternalServerError(w, r, err)
				return
			}
		}

		bind := map[string]interface{}{
			"user":              user,
			"callerCan":         userResp.CallerCan,
			"userFullName":      render.UserFullName(user),
			"page":              r.URL.Query().Get("page"),
			"query":             r.URL.Query().Get("query"),
			"savedSuccessfully": savedSuccessfully,
			"userCreated":       userCreated,
			"setupEmailNotSent": setupEmailNotSent,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_users_details.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func HandleDetailsPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient userDetailsPostAPI,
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

		// A refusal the administrator can resolve, 409 LAST_ADMINISTRATOR when disabling the last
		// user holding manage, or an access refusal (403 INSUFFICIENT_SCOPE / MANAGE_SCOPE_REQUIRED),
		// is shown on the details page again, with the user as stored, rather than as the 500 page
		// (#402 decision 12, #1127 decision 18). The Enabled switch is drawn as stored too, the one
		// exception to the rule that a refused save keeps its inputs as submitted (#562 decision 10).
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

			bind := map[string]interface{}{
				"user":         user,
				"callerCan":    userResp.CallerCan,
				"userFullName": render.UserFullName(user),
				"page":         r.URL.Query().Get("page"),
				"query":        r.URL.Query().Get("query"),
				"error":        message,
				"errorField":   errorField,
			}
			if renderErr := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_users_details.html", bind); renderErr != nil {
				httpHelper.InternalServerError(w, r, renderErr)
			}
		}

		pagePath := fmt.Sprintf("/admin/users/%v/details", id)

		enabled := r.FormValue("enabled") == "on"
		_, err = apiClient.UpdateUserEnabled(r.Context(), jwtInfo.TokenResponse.AccessToken, id, enabled)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, pagePath)
				return
			}
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
				errorField := "enabled"
				if render.IsAccessRefused(err) {
					errorField = ""
				}
				renderError(message, errorField)
			})
			return
		}

		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		sess.SetFlash(pagePath, "savedSuccessfully", "true")
		err = httpSession.Save(r, w, sess)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		http.Redirect(w, r, withListPosition(baseURL, pagePath, r), http.StatusFound)
	}
}
