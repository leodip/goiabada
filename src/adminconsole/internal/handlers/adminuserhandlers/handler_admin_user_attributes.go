package adminuserhandlers

import (
	"context"
	"fmt"
	"net/http"
	"strconv"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
)

// userAttributesGetAPI is what the user attributes page GET needs: the user with callerCan and its
// attributes.
type userAttributesGetAPI interface {
	GetUser(ctx context.Context, accessToken string, userID int64) (*api.GetUserResponse, error)
	GetUserAttributesByUserID(ctx context.Context, accessToken string, userID int64) ([]api.UserAttributeResponse, error)
}

// userAttributesRemoveAPI is what the user attributes remove POST needs: the user, its attributes,
// and the delete of one.
type userAttributesRemoveAPI interface {
	DeleteUserAttribute(ctx context.Context, accessToken string, attributeID int64) error
	GetUserAttributesByUserID(ctx context.Context, accessToken string, userID int64) ([]api.UserAttributeResponse, error)
	GetUserByID(ctx context.Context, accessToken string, userID int64) (*api.UserResponse, error)
}

func HandleAttributesGet(
	httpHelper HTTPHelper,
	apiClient userAttributesGetAPI,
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

		attributes, err := apiClient.GetUserAttributesByUserID(r.Context(), jwtInfo.TokenResponse.AccessToken, user.ID)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}

		bind := map[string]interface{}{
			"user":       user,
			"callerCan":  userResp.CallerCan,
			"attributes": attributes,
			"page":       r.URL.Query().Get("page"),
			"query":      r.URL.Query().Get("query"),
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_users_attributes.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func HandleAttributesRemovePost(
	httpHelper HTTPHelper,
	apiClient userAttributesRemoveAPI,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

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

		// Get JWT info from context to extract access token
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.JSONError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		user, err := apiClient.GetUserByID(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			render.HandleAPIErrorJSON(httpHelper, w, r, err)
			return
		}
		if user == nil {
			render.JSONNotFound(httpHelper, w, r)
			return
		}

		attributes, err := apiClient.GetUserAttributesByUserID(r.Context(), jwtInfo.TokenResponse.AccessToken, user.ID)
		if err != nil {
			render.HandleAPIErrorJSON(httpHelper, w, r, err)
			return
		}

		attributeIDStr := r.PathValue("attributeId")
		if len(attributeIDStr) == 0 {
			render.JSONNotFound(httpHelper, w, r)
			return
		}

		attributeID, err := strconv.ParseInt(attributeIDStr, 10, 64)
		if err != nil {
			render.JSONNotFound(httpHelper, w, r)
			return
		}

		found := false
		for _, attribute := range attributes {
			if attribute.ID == attributeID {
				found = true
				break
			}
		}

		if !found {
			render.JSONNotFound(httpHelper, w, r)
			return
		}

		err = apiClient.DeleteUserAttribute(r.Context(), jwtInfo.TokenResponse.AccessToken, attributeID)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpJSON(httpHelper, w, r, signIn, baseURL, fmt.Sprintf("/admin/users/%d/attributes", id))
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
