package adminrolehandlers

import (
	"context"
	"errors"
	"net/http"
	"strconv"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/pagination"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
)

// roleUsersAPI is what the role users tab needs: the role with callerCan, its direct user
// holders, and each holder's callerCan when the caller may remove holders.
type roleUsersAPI interface {
	GetRole(ctx context.Context, accessToken string, roleID int64) (*api.GetRoleResponse, error)
	GetRoleUsers(ctx context.Context, accessToken string, roleID int64, page, size int) ([]api.UserResponse, int, error)
	GetUser(ctx context.Context, accessToken string, userID int64) (*api.GetUserResponse, error)
}

func HandleUsersGet(
	httpHelper HTTPHelper,
	apiClient roleUsersAPI,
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

		pageInt := pagination.ParsePage(r.URL.Query().Get("page"))

		const pageSize = 10
		users, total, err := apiClient.GetRoleUsers(r.Context(), jwtInfo.TokenResponse.AccessToken, role.ID, pageInt, pageSize)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}

		if clamped := pagination.ClampPage(total, pageSize, pageInt); clamped != pageInt {
			pageInt = clamped
			users, total, err = apiClient.GetRoleUsers(r.Context(), jwtInfo.TokenResponse.AccessToken, role.ID, pageInt, pageSize)
			if err != nil {
				render.HandleAPIError(httpHelper, w, r, err)
				return
			}
		}

		holderCanChange := make(map[int64]bool, len(users))
		if jwtInfo.HasAbility(abilities.UsersAccessWrite) && roleResp.CallerCan.Change {
			if jwtInfo.HasAbility(abilities.FullAdministrator) {
				for _, u := range users {
					holderCanChange[u.ID] = true
				}
			} else {
				for _, u := range users {
					userResp, userErr := apiClient.GetUser(r.Context(), jwtInfo.TokenResponse.AccessToken, u.ID)
					if userErr != nil {
						var apiErr *apiclient.APIError
						if errors.As(userErr, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
							continue
						}
						render.HandleAPIError(httpHelper, w, r, userErr)
						return
					}
					if userResp != nil && userResp.CallerCan.Change {
						holderCanChange[u.ID] = true
					}
				}
			}
		}

		pageResult := UsersPageResult{
			Page:     pageInt,
			PageSize: pageSize,
			Total:    total,
			Users:    users,
		}

		p := pagination.New(total, pageSize, pageInt, 5)

		bind := map[string]interface{}{
			"roleId":          role.ID,
			"roleIdentifier":  role.RoleIdentifier,
			"callerCan":       roleResp.CallerCan,
			"holderCanChange": holderCanChange,
			"pageResult":      pageResult,
			"paginator":       p,
			"description":     role.Description,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_roles_users.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}
