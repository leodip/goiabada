package admingrouphandlers

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/personname"
)

// groupMembersAddGetAPI is what the add member page GET needs: the group with callerCan.
type groupMembersAddGetAPI interface {
	GetGroup(ctx context.Context, accessToken string, groupID int64) (*api.GetGroupResponse, error)
}

// groupMembersSearchAPI is what the member search GET needs: the group with callerCan, the
// annotated user search, and each candidate user's callerCan.
type groupMembersSearchAPI interface {
	GetGroup(ctx context.Context, accessToken string, groupID int64) (*api.GetGroupResponse, error)
	GetUser(ctx context.Context, accessToken string, userID int64) (*api.GetUserResponse, error)
	SearchUsersWithGroupAnnotation(ctx context.Context, accessToken, query string, groupID int64, page, size int) ([]api.UserWithGroupMembershipResponse, int, error)
}

// groupMembersAddPostAPI is what the add member POST needs: the add.
type groupMembersAddPostAPI interface {
	AddUserToGroup(ctx context.Context, accessToken string, groupID int64, userID int64) error
}

func HandleMembersAddGet(
	httpHelper HTTPHelper,
	apiClient groupMembersAddGetAPI,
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

		bind := map[string]interface{}{
			"groupId":         group.ID,
			"groupIdentifier": group.GroupIdentifier,
			"callerCan":       groupResp.CallerCan,
			"description":     group.Description,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_groups_members_add.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func HandleMembersSearchGet(
	httpHelper HTTPHelper,
	apiClient groupMembersSearchAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		result := SearchResult{}

		idStr := r.PathValue("groupId")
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

		groupResp, err := apiClient.GetGroup(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			render.HandleAPIErrorJSON(httpHelper, w, r, err)
			return
		}
		if groupResp == nil {
			render.JSONNotFound(httpHelper, w, r)
			return
		}
		group := &groupResp.Group

		query := strings.TrimSpace(r.URL.Query().Get("query"))
		if len(query) == 0 {
			httpHelper.EncodeJSON(w, r, result)
			return
		}

		users, _, err := apiClient.SearchUsersWithGroupAnnotation(r.Context(), jwtInfo.TokenResponse.AccessToken, query, group.ID, 1, 15)
		if err != nil {
			render.HandleAPIErrorJSON(httpHelper, w, r, err)
			return
		}

		fullAdmin := jwtInfo.HasAbility(abilities.FullAdministrator)
		usersResult := make([]UserResult, 0, len(users))
		for _, user := range users {
			canChange := false
			if !user.InGroup && groupResp.CallerCan.Change {
				if fullAdmin {
					canChange = true
				} else {
					userResp, userErr := apiClient.GetUser(r.Context(), jwtInfo.TokenResponse.AccessToken, user.ID)
					if userErr != nil {
						var apiErr *apiclient.APIError
						if !errors.As(userErr, &apiErr) || apiErr.StatusCode != http.StatusNotFound {
							render.HandleAPIErrorJSON(httpHelper, w, r, userErr)
							return
						}
					} else if userResp != nil && userResp.CallerCan.Change {
						canChange = true
					}
				}
			}
			usersResult = append(usersResult, UserResult{
				ID:           user.ID,
				Subject:      user.Subject,
				Username:     user.Username,
				Email:        user.Email,
				GivenName:    user.GivenName,
				MiddleName:   user.MiddleName,
				FamilyName:   user.FamilyName,
				FullName:     personname.FullName(user.GivenName, user.MiddleName, user.FamilyName),
				AddedToGroup: user.InGroup,
				CanChange:    canChange,
			})
		}

		result.Users = usersResult
		httpHelper.EncodeJSON(w, r, result)
	}
}

func HandleMembersAddPost(
	httpHelper HTTPHelper,
	apiClient groupMembersAddPostAPI,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		idStr := r.PathValue("groupId")
		if len(idStr) == 0 {
			render.JSONNotFound(httpHelper, w, r)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			render.JSONNotFound(httpHelper, w, r)
			return
		}

		userIDStr := r.URL.Query().Get("userId")
		if len(userIDStr) == 0 {
			render.JSONNotFound(httpHelper, w, r)
			return
		}

		userID, err := strconv.ParseInt(userIDStr, 10, 64)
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

		err = apiClient.AddUserToGroup(r.Context(), jwtInfo.TokenResponse.AccessToken, id, userID)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpJSON(httpHelper, w, r, signIn, baseURL, fmt.Sprintf("/admin/groups/%d/members/add", id))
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
