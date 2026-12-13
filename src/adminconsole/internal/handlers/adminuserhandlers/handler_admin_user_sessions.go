package adminuserhandlers

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
)

// userSessionsGetAPI is what the user sessions page GET needs: the user with callerCan, its
// live sessions, and its active remembered browsers.
type userSessionsGetAPI interface {
	GetUser(ctx context.Context, accessToken string, userID int64) (*api.GetUserResponse, error)
	GetUserSessionsByUserID(ctx context.Context, accessToken string, userID int64) ([]api.UserSessionDetailResponse, error)
	GetUserRememberedBrowsersByUserID(ctx context.Context, accessToken string, userID int64) ([]api.RememberedBrowserResponse, error)
}

// userSessionsPostAPI is what the user sessions page POST needs: the user, its sessions, and the
// revoke of one.
type userSessionsPostAPI interface {
	DeleteUserSessionByID(ctx context.Context, accessToken string, sessionID int64) error
	GetUserByID(ctx context.Context, accessToken string, userID int64) (*api.UserResponse, error)
	GetUserSessionsByUserID(ctx context.Context, accessToken string, userID int64) ([]api.UserSessionDetailResponse, error)
}

// userRememberedBrowserForgetAPI is what forgetting one remembered browser for a user needs.
type userRememberedBrowserForgetAPI interface {
	ForgetUserRememberedBrowser(ctx context.Context, accessToken string, userID int64, managementID string) error
}

// userRememberedBrowserForgetAllAPI is what forgetting all remembered browsers for a user needs.
type userRememberedBrowserForgetAllAPI interface {
	ForgetAllUserRememberedBrowsers(ctx context.Context, accessToken string, userID int64) error
}

func HandleSessionsGet(
	httpHelper HTTPHelper,
	apiClient userSessionsGetAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		// Get JWT info from context to extract access token
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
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

		// Get user details via API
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

		// Get the user's sessions via API
		sessions, err := apiClient.GetUserSessionsByUserID(r.Context(), jwtInfo.TokenResponse.AccessToken, user.ID)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}

		sessionInfoArr := render.SessionInfos(sessions)

		// Fetch active remembered browsers independently so a transient failure keeps live
		// sessions usable, while authentication, authorization and missing-resource responses
		// still route through the page classifier (#1170 decision 7).
		var rememberedBrowsers []render.RememberedBrowserInfo
		rememberedBrowsersLoadError := false
		rawBrowsers, err := apiClient.GetUserRememberedBrowsersByUserID(r.Context(), jwtInfo.TokenResponse.AccessToken, user.ID)
		if err != nil {
			if render.IsPageStopAPIError(err) {
				render.HandleAPIError(httpHelper, w, r, err)
				return
			}
			slog.WarnContext(r.Context(), "unable to fetch user remembered browsers", "error", err, "user_id", user.ID)
			rememberedBrowsersLoadError = true
		} else {
			rememberedBrowsers = render.RememberedBrowserInfos(rawBrowsers)
		}

		bind := map[string]interface{}{
			"user":                        user,
			"callerCan":                   userResp.CallerCan,
			"sessions":                    sessionInfoArr,
			"rememberedBrowsers":          rememberedBrowsers,
			"rememberedBrowsersLoadError": rememberedBrowsersLoadError,
			"page":                        r.URL.Query().Get("page"),
			"query":                       r.URL.Query().Get("query"),
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_users_sessions.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func HandleSessionsPost(
	httpHelper HTTPHelper,
	apiClient userSessionsPostAPI,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		// Get JWT info from context to extract access token
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.JSONError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		idStr := r.PathValue("userId")
		if len(idStr) == 0 {
			render.JSONNotFound(httpHelper, w, r)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			render.JSONNotFound(httpHelper, w, r)
			return
		}

		// Verify user exists via API
		user, err := apiClient.GetUserByID(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			render.HandleAPIErrorJSON(httpHelper, w, r, err)
			return
		}
		if user == nil {
			render.JSONNotFound(httpHelper, w, r)
			return
		}

		var data map[string]interface{}
		decoder := json.NewDecoder(r.Body)
		if decodeErr := decoder.Decode(&data); decodeErr != nil {
			render.JSONBadRequestBody(httpHelper, w, r)
			return
		}

		userSessionID, ok := data["userSessionId"].(float64)
		if !ok || userSessionID == 0 {
			render.JSONBadRequestBody(httpHelper, w, r)
			return
		}

		// Whether the row being deleted is the caller's own is a field on that row. The auth
		// server computes isCurrent from the sid claim of the very token this request forwards,
		// so this is the same comparison the console used to make for itself, now made once and
		// in one place (#373).
		sessions, err := apiClient.GetUserSessionsByUserID(r.Context(), jwtInfo.TokenResponse.AccessToken, user.ID)
		if err != nil {
			render.HandleAPIErrorJSON(httpHelper, w, r, err)
			return
		}

		isDeletingCurrentSession := false
		for _, es := range sessions {
			if es.ID == int64(userSessionID) && es.IsCurrent {
				isDeletingCurrentSession = true
				break
			}
		}

		// If deleting the current session, return special response to trigger logout
		if isDeletingCurrentSession {
			// Return special response telling frontend to redirect to logout endpoint
			// This ensures proper logout flow with auth server
			result := struct {
				Success          bool
				IsCurrentSession bool
			}{
				Success:          true,
				IsCurrentSession: true,
			}
			httpHelper.EncodeJSON(w, r, result)
			return
		}

		// Delete the user session via API
		err = apiClient.DeleteUserSessionByID(r.Context(), jwtInfo.TokenResponse.AccessToken, int64(userSessionID))
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpJSON(httpHelper, w, r, signIn, baseURL, fmt.Sprintf("/admin/users/%d/sessions", id))
				return
			}
			render.HandleAPIErrorJSON(httpHelper, w, r, err)
			return
		}

		result := struct {
			Success bool
		}{
			Success: true,
		}
		httpHelper.EncodeJSON(w, r, result)
	}
}

// HandleSessionsForgetRememberedBrowserPost forgets one remembered browser for a selected user,
// reading the canonical 32-character lowercase hex managementId from the POST body so it never
// enters console paths or queries (#1170 decision 7).
func HandleSessionsForgetRememberedBrowserPost(
	httpHelper HTTPHelper,
	apiClient userRememberedBrowserForgetAPI,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.JSONError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		idStr := r.PathValue("userId")
		if len(idStr) == 0 {
			render.JSONNotFound(httpHelper, w, r)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil || id <= 0 {
			render.JSONNotFound(httpHelper, w, r)
			return
		}

		var body struct {
			ManagementID string `json:"managementId"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			render.JSONBadRequestBody(httpHelper, w, r)
			return
		}
		if !render.IsCanonicalRememberedBrowserManagementID(body.ManagementID) {
			render.JSONBadRequestBody(httpHelper, w, r)
			return
		}

		if err := apiClient.ForgetUserRememberedBrowser(r.Context(), jwtInfo.TokenResponse.AccessToken, id, body.ManagementID); err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpJSON(httpHelper, w, r, signIn, baseURL, fmt.Sprintf("/admin/users/%d/sessions", id))
				return
			}
			render.HandleAPIErrorJSON(httpHelper, w, r, err)
			return
		}

		httpHelper.EncodeJSON(w, r, struct{ Success bool }{Success: true})
	}
}

// HandleSessionsForgetAllRememberedBrowsersPost forgets all remembered browsers for a selected
// user via a distinct explicit action (#1170 decision 7).
func HandleSessionsForgetAllRememberedBrowsersPost(
	httpHelper HTTPHelper,
	apiClient userRememberedBrowserForgetAllAPI,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.JSONError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		idStr := r.PathValue("userId")
		if len(idStr) == 0 {
			render.JSONNotFound(httpHelper, w, r)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil || id <= 0 {
			render.JSONNotFound(httpHelper, w, r)
			return
		}

		if err := apiClient.ForgetAllUserRememberedBrowsers(r.Context(), jwtInfo.TokenResponse.AccessToken, id); err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpJSON(httpHelper, w, r, signIn, baseURL, fmt.Sprintf("/admin/users/%d/sessions", id))
				return
			}
			render.HandleAPIErrorJSON(httpHelper, w, r, err)
			return
		}

		httpHelper.EncodeJSON(w, r, struct{ Success bool }{Success: true})
	}
}
