package admingrouphandlers

import (
	"context"
	"net/http"
	"strconv"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
)

// groupAttributesGetAPI is what the group attributes page GET needs: the group with callerCan and
// its attributes.
type groupAttributesGetAPI interface {
	GetGroup(ctx context.Context, accessToken string, groupID int64) (*api.GetGroupResponse, error)
	GetGroupAttributesByGroupID(ctx context.Context, accessToken string, groupID int64) ([]api.GroupAttributeResponse, error)
}

// groupAttributesRemoveAPI is what the group attributes remove POST needs: the delete of one.
type groupAttributesRemoveAPI interface {
	DeleteGroupAttribute(ctx context.Context, accessToken string, attributeID int64) error
}

func HandleAttributesGet(
	httpHelper HTTPHelper,
	apiClient groupAttributesGetAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		idStr := r.PathValue("groupId")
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

		// Get group via API
		groupResp, err := apiClient.GetGroup(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if groupResp == nil {
			httpHelper.NotFound(w, r)
			return
		}
		group := &groupResp.Group

		// Get group attributes via API
		attributes, err := apiClient.GetGroupAttributesByGroupID(r.Context(), jwtInfo.TokenResponse.AccessToken, group.ID)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}

		bind := map[string]interface{}{
			"groupId":         group.ID,
			"groupIdentifier": group.GroupIdentifier,
			"description":     group.Description,
			"callerCan":       groupResp.CallerCan,
			"attributes":      attributes,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_groups_attributes.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func HandleAttributesRemovePost(
	httpHelper HTTPHelper,
	apiClient groupAttributesRemoveAPI,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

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

		// Get JWT info from context to extract access token
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.JSONError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		// Delete group attribute via API (audit logging handled by AuthServer)
		err = apiClient.DeleteGroupAttribute(r.Context(), jwtInfo.TokenResponse.AccessToken, attributeID)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpJSON(httpHelper, w, r, signIn, baseURL, groupTabReturnPath(r, "attributes"))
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
