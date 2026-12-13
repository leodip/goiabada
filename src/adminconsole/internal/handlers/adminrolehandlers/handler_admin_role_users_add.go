package adminrolehandlers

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

const userSearchMaxResults = 15

// roleUsersAddGetAPI is what the add-users page GET needs: the role with callerCan.
type roleUsersAddGetAPI interface {
	GetRole(ctx context.Context, accessToken string, roleID int64) (*api.GetRoleResponse, error)
}

// roleUsersSearchAPI is what the add-users search GET needs: the role with callerCan, the user
// search, each found user's roles (to mark direct holders), and each candidate user's callerCan.
type roleUsersSearchAPI interface {
	GetRole(ctx context.Context, accessToken string, roleID int64) (*api.GetRoleResponse, error)
	GetUser(ctx context.Context, accessToken string, userID int64) (*api.GetUserResponse, error)
	GetUserRoles(ctx context.Context, accessToken string, userID int64) (*api.UserResponse, []api.RoleResponse, error)
	SearchUsersPaginated(ctx context.Context, accessToken, query string, page, pageSize int) ([]api.UserResponse, int, error)
}

// roleUsersAddPostAPI is what the single-user add POST needs: the add.
type roleUsersAddPostAPI interface {
	AddRoleUser(ctx context.Context, accessToken string, roleID, userID int64) error
}

func HandleUsersAddGet(
	httpHelper HTTPHelper,
	apiClient roleUsersAddGetAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("roleId")
		if len(idStr) == 0 {
			httpHelper.NotFound(w, r)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			httpHelper.NotFound(w, r)
			return
		}

		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		roleResp, err := apiClient.GetRole(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if roleResp == nil {
			httpHelper.NotFound(w, r)
			return
		}
		role := &roleResp.Role

		bind := map[string]interface{}{
			"roleId":         role.ID,
			"roleIdentifier": role.RoleIdentifier,
			"callerCan":      roleResp.CallerCan,
			"description":    role.Description,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_roles_users_add.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func HandleUsersSearchGet(
	httpHelper HTTPHelper,
	apiClient roleUsersSearchAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		result := UserSearchResult{}

		idStr := r.PathValue("roleId")
		if len(idStr) == 0 {
			render.JSONNotFound(httpHelper, w, r)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			render.JSONNotFound(httpHelper, w, r)
			return
		}

		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.JSONError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		accessToken := jwtInfo.TokenResponse.AccessToken
		roleResp, err := apiClient.GetRole(r.Context(), accessToken, id)
		if err != nil {
			render.HandleAPIErrorJSON(httpHelper, w, r, err)
			return
		}
		if roleResp == nil {
			render.JSONNotFound(httpHelper, w, r)
			return
		}
		role := &roleResp.Role

		query := strings.TrimSpace(r.URL.Query().Get("query"))
		if len(query) == 0 {
			httpHelper.EncodeJSON(w, r, result)
			return
		}

		users, _, err := apiClient.SearchUsersPaginated(r.Context(), accessToken, query, 1, userSearchMaxResults)
		if err != nil {
			render.HandleAPIErrorJSON(httpHelper, w, r, err)
			return
		}
		if len(users) > userSearchMaxResults {
			users = users[:userSearchMaxResults]
		}

		fullAdmin := jwtInfo.HasAbility(abilities.FullAdministrator)
		usersResult := make([]UserResult, 0, len(users))
		for _, user := range users {
			_, roles, err := apiClient.GetUserRoles(r.Context(), accessToken, user.ID)
			if err != nil {
				render.HandleAPIErrorJSON(httpHelper, w, r, err)
				return
			}
			holdsRole := false
			for _, assigned := range roles {
				if assigned.ID == role.ID {
					holdsRole = true
					break
				}
			}
			canChange := false
			if !holdsRole && roleResp.CallerCan.Change {
				if fullAdmin {
					canChange = true
				} else {
					userResp, userErr := apiClient.GetUser(r.Context(), accessToken, user.ID)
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
				ID:         user.ID,
				Subject:    user.Subject,
				Username:   user.Username,
				Email:      user.Email,
				GivenName:  user.GivenName,
				MiddleName: user.MiddleName,
				FamilyName: user.FamilyName,
				FullName:   personname.FullName(user.GivenName, user.MiddleName, user.FamilyName),
				HoldsRole:  holdsRole,
				CanChange:  canChange,
			})
		}

		result.Users = usersResult
		httpHelper.EncodeJSON(w, r, result)
	}
}

func HandleUsersAddPost(
	httpHelper HTTPHelper,
	apiClient roleUsersAddPostAPI,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("roleId")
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

		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.JSONError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		err = apiClient.AddRoleUser(r.Context(), jwtInfo.TokenResponse.AccessToken, id, userID)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpJSON(httpHelper, w, r, signIn, baseURL, fmt.Sprintf("/admin/roles/%d/users/add", id))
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
