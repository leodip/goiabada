package admingrouphandlers

import (
	"context"
	"fmt"
	"net/http"
	"strconv"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
)

// groupDeleteGetAPI is what the group delete page GET needs: the group with callerCan.
type groupDeleteGetAPI interface {
	GetGroup(ctx context.Context, accessToken string, groupID int64) (*api.GetGroupResponse, error)
}

// groupDeletePostAPI is what the group delete page POST needs: the group with callerCan, and the
// delete.
type groupDeletePostAPI interface {
	DeleteGroup(ctx context.Context, accessToken string, groupID int64) error
	GetGroup(ctx context.Context, accessToken string, groupID int64) (*api.GetGroupResponse, error)
}

func HandleDeleteGet(
	httpHelper HTTPHelper,
	apiClient groupDeleteGetAPI,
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

		countOfUsers := group.MemberCount
		countOfClients := group.ClientMemberCount

		bind := map[string]interface{}{
			"group":          group,
			"callerCan":      groupResp.CallerCan,
			"countOfUsers":   countOfUsers,
			"countOfClients": countOfClients,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_groups_delete.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func HandleDeletePost(
	httpHelper HTTPHelper,
	apiClient groupDeletePostAPI,
	signIn render.StepUpPreparer,
	baseURL string,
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

		countOfUsers := group.MemberCount
		countOfClients := group.ClientMemberCount
		groupIdentifier := r.FormValue("groupIdentifier")

		renderError := func(message, errorField string) {
			bind := map[string]interface{}{
				"group":                group,
				"callerCan":            groupResp.CallerCan,
				"countOfUsers":         countOfUsers,
				"countOfClients":       countOfClients,
				"typedGroupIdentifier": groupIdentifier,
				"error":                message,
				"errorField":           errorField,
			}

			renderErr := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_groups_delete.html", bind)
			if renderErr != nil {
				httpHelper.InternalServerError(w, r, renderErr)
			}
		}

		if len(groupIdentifier) == 0 {
			renderError(i18n.T(r.Context(), "adminconsole.refusal.group_delete.identifier_required"), "groupIdentifier")
			return
		}

		if group.GroupIdentifier != groupIdentifier {
			renderError(i18n.T(r.Context(), "adminconsole.refusal.group_delete.identifier_mismatch"), "groupIdentifier")
			return
		}

		// Delete the group via API. A refusal the administrator can resolve, 409
		// LAST_ADMINISTRATOR when the group gives the last one manage, or an access refusal (403),
		// is shown on this page rather than as the 500 page (#402 decision 12, #1127 decision 18).
		err = apiClient.DeleteGroup(r.Context(), jwtInfo.TokenResponse.AccessToken, group.ID)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, fmt.Sprintf("/admin/groups/%v/delete", group.ID))
				return
			}
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
				errorField := "groupIdentifier"
				if render.IsAccessRefused(err) {
					errorField = ""
				}
				renderError(message, errorField)
			})
			return
		}

		http.Redirect(w, r, fmt.Sprintf("%v/admin/groups", baseURL), http.StatusFound)
	}
}
