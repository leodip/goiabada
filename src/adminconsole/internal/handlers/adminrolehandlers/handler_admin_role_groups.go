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

// roleGroupsAPI is what the role groups tab needs: the role with callerCan, its direct group
// holders, and each holder's callerCan when the caller may remove holders.
type roleGroupsAPI interface {
	GetGroup(ctx context.Context, accessToken string, groupID int64) (*api.GetGroupResponse, error)
	GetRole(ctx context.Context, accessToken string, roleID int64) (*api.GetRoleResponse, error)
	GetRoleGroups(ctx context.Context, accessToken string, roleID int64, page, size int) ([]api.GroupResponse, int, error)
}

func HandleGroupsGet(
	httpHelper HTTPHelper,
	apiClient roleGroupsAPI,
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
		groups, total, err := apiClient.GetRoleGroups(r.Context(), jwtInfo.TokenResponse.AccessToken, role.ID, pageInt, pageSize)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}

		if clamped := pagination.ClampPage(total, pageSize, pageInt); clamped != pageInt {
			pageInt = clamped
			groups, total, err = apiClient.GetRoleGroups(r.Context(), jwtInfo.TokenResponse.AccessToken, role.ID, pageInt, pageSize)
			if err != nil {
				render.HandleAPIError(httpHelper, w, r, err)
				return
			}
		}

		holderCanChange := make(map[int64]bool, len(groups))
		hasClientBlockedGroups := false
		if jwtInfo.HasAbility(abilities.GroupsAccessWrite) && roleResp.CallerCan.Change {
			if jwtInfo.HasAbility(abilities.FullAdministrator) {
				for _, g := range groups {
					holderCanChange[g.ID] = true
				}
			} else {
				for _, g := range groups {
					groupResp, groupErr := apiClient.GetGroup(r.Context(), jwtInfo.TokenResponse.AccessToken, g.ID)
					if groupErr != nil {
						var apiErr *apiclient.APIError
						if errors.As(groupErr, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
							continue
						}
						render.HandleAPIError(httpHelper, w, r, groupErr)
						return
					}
					if groupResp != nil {
						if groupResp.CallerCan.ChangeHoldings {
							holderCanChange[g.ID] = true
						} else if groupResp.CallerCan.Change {
							hasClientBlockedGroups = true
						}
					}
				}
			}
		}

		pageResult := GroupsPageResult{
			Page:     pageInt,
			PageSize: pageSize,
			Total:    total,
			Groups:   groups,
		}

		p := pagination.New(total, pageSize, pageInt, 5)

		bind := map[string]interface{}{
			"roleId":                 role.ID,
			"roleIdentifier":         role.RoleIdentifier,
			"callerCan":              roleResp.CallerCan,
			"holderCanChange":        holderCanChange,
			"hasClientBlockedGroups": hasClientBlockedGroups,
			"pageResult":             pageResult,
			"paginator":              p,
			"description":            role.Description,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_roles_groups.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}
