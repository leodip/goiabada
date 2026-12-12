package adminrolehandlers

import (
	"context"
	"fmt"
	"net/http"
	"strconv"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
)

// roleHoldersAPI is what Everyone with this role needs: the role header and the combined holders
// read (#1121).
type roleHoldersAPI interface {
	GetRole(ctx context.Context, accessToken string, roleID int64) (*api.GetRoleResponse, error)
	GetRoleHolders(ctx context.Context, accessToken string, roleID int64, page, clientsPage, size int) (*api.GetHoldersResponse, error)
}

func HandleHoldersGet(
	httpHelper HTTPHelper,
	apiClient roleHoldersAPI,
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
		accessToken := jwtInfo.TokenResponse.AccessToken

		roleResp, err := apiClient.GetRole(r.Context(), accessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if roleResp == nil {
			httpHelper.NotFound(w, r)
			return
		}
		role := &roleResp.Role

		canUsersAndGroups := jwtInfo.HasAbility(abilities.UsersAccessRead)
		canClients := jwtInfo.HasAbility(abilities.ClientsRead)
		baseURL := fmt.Sprintf("/admin/roles/%d/holders", role.ID)

		holdersState, err := render.LoadHoldersPage(r, canUsersAndGroups, canClients, baseURL,
			func(page, clientsPage, size int) (*api.GetHoldersResponse, error) {
				return apiClient.GetRoleHolders(r.Context(), accessToken, role.ID, page, clientsPage, size)
			})
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}

		bind := map[string]interface{}{
			"roleId":         role.ID,
			"roleIdentifier": role.RoleIdentifier,
			"description":    role.Description,
			"holdersState":   holdersState,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_roles_holders.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}
