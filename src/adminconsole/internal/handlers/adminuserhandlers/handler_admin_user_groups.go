package adminuserhandlers

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/sessionstore"
)

// userGroupsGetAPI is what the user groups page GET needs: the user with callerCan, their
// memberships, and the groups with each candidate's callerCan to choose from (#1127 decision 13, D1).
type userGroupsGetAPI interface {
	GetGroups(ctx context.Context, accessToken string) ([]api.GroupListItemResponse, error)
	GetUser(ctx context.Context, accessToken string, userID int64) (*api.GetUserResponse, error)
	GetUserGroups(ctx context.Context, accessToken string, userID int64) (*api.UserResponse, []api.GroupResponse, error)
}

// userGroupsPostAPI is what the user groups save POST needs.
type userGroupsPostAPI interface {
	UpdateUserGroups(ctx context.Context, accessToken string, userID int64, request *api.UpdateUserGroupsRequest) (*api.UserResponse, []api.GroupResponse, error)
}

func HandleGroupsGet(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient userGroupsGetAPI,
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

		// Read the user's own envelope for callerCan beside the memberships read (#1127 decision 13).
		userResp, err := apiClient.GetUser(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if userResp == nil {
			httpHelper.NotFound(w, r)
			return
		}

		// Get user and their groups
		user, userGroups, err := apiClient.GetUserGroups(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}

		// The groups the user belongs to, in the order the tab lists them: by identifier.
		memberships := make([]groupMembership, 0, len(userGroups))
		for _, grp := range userGroups {
			memberships = append(memberships, groupMembership{ID: grp.ID, GroupIdentifier: grp.GroupIdentifier})
		}
		sort.Slice(memberships, func(i, j int) bool {
			return memberships[i].GroupIdentifier < memberships[j].GroupIdentifier
		})

		// Load group choices only when the picker will be drawn.
		groupChoices := []render.Choice{}
		if jwtInfo.HasAbility(abilities.UsersAccessWrite) && userResp.CallerCan.Change {
			allGroups, allGroupsErr := apiClient.GetGroups(r.Context(), jwtInfo.TokenResponse.AccessToken)
			if allGroupsErr != nil {
				render.HandleAPIError(httpHelper, w, r, allGroupsErr)
				return
			}
			eligible := make([]api.GroupResponse, 0, len(allGroups))
			for _, grp := range allGroups {
				if grp.CallerCan.Change {
					eligible = append(eligible, grp.GroupResponse)
				}
			}
			groupChoices = render.GroupChoices(eligible)
		}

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
			"memberships":       memberships,
			"groupChoices":      groupChoices,
			"page":              r.URL.Query().Get("page"),
			"query":             r.URL.Query().Get("query"),
			"savedSuccessfully": savedSuccessfully,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_users_groups.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func HandleGroupsPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient userGroupsPostAPI,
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

		body, err := io.ReadAll(r.Body)
		if err != nil {
			render.JSONBadRequestBody(httpHelper, w, r)
			return
		}

		var data GroupsPostInput
		err = json.Unmarshal(body, &data)
		if err != nil {
			render.JSONBadRequestBody(httpHelper, w, r)
			return
		}

		// Create API request for updating user groups
		request := &api.UpdateUserGroupsRequest{
			GroupIDs:         data.AssignedGroupsIDs,
			ExpectedGroupIDs: data.ExpectedGroupIDs,
		}

		// Call API to update user groups (this handles all the business logic including audit logging)
		_, _, err = apiClient.UpdateUserGroups(r.Context(), jwtInfo.TokenResponse.AccessToken, id, request)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpJSON(httpHelper, w, r, signIn, baseURL, fmt.Sprintf("/admin/users/%d/groups", id))
				return
			}
			render.HandleAPIErrorJSON(httpHelper, w, r, err)
			return
		}

		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.JSONError(w, r, err)
			return
		}

		// For the page this was posted from, which its script reloads on success.
		sess.SetFlash(r.URL.Path, "savedSuccessfully", "true")
		err = httpSession.Save(r, w, sess)
		if err != nil {
			httpHelper.JSONError(w, r, err)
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
