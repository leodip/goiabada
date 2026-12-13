package admingrouphandlers

import (
	"context"
	"fmt"
	"net/http"
	"strconv"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
)

// groupAttributesEditGetAPI is what the edit group attribute page GET needs: the group with
// callerCan and the attribute.
type groupAttributesEditGetAPI interface {
	GetGroup(ctx context.Context, accessToken string, groupID int64) (*api.GetGroupResponse, error)
	GetGroupAttributeByID(ctx context.Context, accessToken string, attributeID int64) (*api.GroupAttributeResponse, error)
}

// groupAttributesEditPostAPI is what the edit group attribute page POST needs: the group with
// callerCan, the attribute, and the write.
type groupAttributesEditPostAPI interface {
	GetGroup(ctx context.Context, accessToken string, groupID int64) (*api.GetGroupResponse, error)
	GetGroupAttributeByID(ctx context.Context, accessToken string, attributeID int64) (*api.GroupAttributeResponse, error)
	UpdateGroupAttribute(ctx context.Context, accessToken string, attributeID int64, request *api.UpdateGroupAttributeRequest) (*api.GroupAttributeResponse, error)
}

func HandleAttributesEditGet(
	httpHelper HTTPHelper,
	apiClient groupAttributesEditGetAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		idStr := r.PathValue("groupId")
		if len(idStr) == 0 {
			httpHelper.NotFound(w, r)
			return
		}

		groupID, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			httpHelper.NotFound(w, r)
			return
		}

		idStr = r.PathValue("attributeId")
		if len(idStr) == 0 {
			httpHelper.NotFound(w, r)
			return
		}

		attributeID, err := strconv.ParseInt(idStr, 10, 64)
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
		groupResp, err := apiClient.GetGroup(r.Context(), jwtInfo.TokenResponse.AccessToken, groupID)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if groupResp == nil {
			httpHelper.NotFound(w, r)
			return
		}
		group := &groupResp.Group

		// Get attribute via API
		attribute, err := apiClient.GetGroupAttributeByID(r.Context(), jwtInfo.TokenResponse.AccessToken, attributeID)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if attribute == nil || attribute.GroupID != group.ID {
			httpHelper.NotFound(w, r)
			return
		}

		bind := map[string]interface{}{
			"group":           group,
			"callerCan":       groupResp.CallerCan,
			"attribute":       attribute,
			"storedAttribute": attribute,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_groups_attributes_edit.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func HandleAttributesEditPost(
	httpHelper HTTPHelper,
	apiClient groupAttributesEditPostAPI,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		idStr := r.PathValue("groupId")
		if len(idStr) == 0 {
			httpHelper.NotFound(w, r)
			return
		}

		groupID, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			httpHelper.NotFound(w, r)
			return
		}

		idStr = r.PathValue("attributeId")
		if len(idStr) == 0 {
			httpHelper.NotFound(w, r)
			return
		}

		attributeID, err := strconv.ParseInt(idStr, 10, 64)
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

		// Get group via API for the redirect and error rendering
		groupResp, err := apiClient.GetGroup(r.Context(), jwtInfo.TokenResponse.AccessToken, groupID)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if groupResp == nil {
			httpHelper.NotFound(w, r)
			return
		}
		group := &groupResp.Group

		// Get current attribute for error rendering
		currentAttribute, err := apiClient.GetGroupAttributeByID(r.Context(), jwtInfo.TokenResponse.AccessToken, attributeID)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if currentAttribute == nil || currentAttribute.GroupID != group.ID {
			httpHelper.NotFound(w, r)
			return
		}

		// Extract form values
		key := r.FormValue("attributeKey")
		value := r.FormValue("attributeValue")
		includeInAccessToken := r.FormValue("includeInAccessToken") == "on"
		includeInIDToken := r.FormValue("includeInIdToken") == "on"

		// Create a temporary attribute for error rendering: its inputs show what was submitted, and
		// the title names the attribute as stored, never a refused key or an empty one (#562
		// decision 6)
		tempAttribute := *currentAttribute
		tempAttribute.Key = key
		tempAttribute.Value = value
		tempAttribute.IncludeInAccessToken = includeInAccessToken
		tempAttribute.IncludeInIDToken = includeInIDToken

		renderError := func(message, errorField string) {
			bind := map[string]interface{}{
				"group":           group,
				"callerCan":       groupResp.CallerCan,
				"attribute":       &tempAttribute,
				"storedAttribute": currentAttribute,
				"error":           message,
				"errorField":      errorField,
			}

			renderErr := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_groups_attributes_edit.html", bind)
			if renderErr != nil {
				httpHelper.InternalServerError(w, r, renderErr)
			}
		}

		// Update group attribute via API (validation handled by AuthServer)
		updateReq := &api.UpdateGroupAttributeRequest{
			Key:                  key,
			Value:                value,
			IncludeInAccessToken: includeInAccessToken,
			IncludeInIDToken:     includeInIDToken,
		}

		_, err = apiClient.UpdateGroupAttribute(r.Context(), jwtInfo.TokenResponse.AccessToken, attributeID, updateReq)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, fmt.Sprintf("/admin/groups/%v/attributes/edit/%v", group.ID, attributeID))
				return
			}
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
				renderError(message, render.ErrorField(err, render.AttributeErrorFields))
			})
			return
		}

		http.Redirect(w, r, fmt.Sprintf("/admin/groups/%v/attributes", group.ID), http.StatusFound)
	}
}
