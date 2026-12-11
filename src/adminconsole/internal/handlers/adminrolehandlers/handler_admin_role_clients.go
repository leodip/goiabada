package adminrolehandlers

import (
	"context"
	"net/http"
	"strconv"

	"github.com/leodip/goiabada/adminconsole/internal/pagination"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
)

// roleClientsAPI is what the role clients tab needs: the role with callerCan, and its direct
// client holders.
type roleClientsAPI interface {
	GetRole(ctx context.Context, accessToken string, roleID int64) (*api.GetRoleResponse, error)
	GetRoleClients(ctx context.Context, accessToken string, roleID int64, page, size int) ([]api.ClientResponse, int, error)
}

func HandleClientsGet(
	httpHelper HTTPHelper,
	apiClient roleClientsAPI,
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
		clients, total, err := apiClient.GetRoleClients(r.Context(), jwtInfo.TokenResponse.AccessToken, role.ID, pageInt, pageSize)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}

		if clamped := pagination.ClampPage(total, pageSize, pageInt); clamped != pageInt {
			pageInt = clamped
			clients, total, err = apiClient.GetRoleClients(r.Context(), jwtInfo.TokenResponse.AccessToken, role.ID, pageInt, pageSize)
			if err != nil {
				render.HandleAPIError(httpHelper, w, r, err)
				return
			}
		}

		pageResult := ClientsPageResult{
			Page:     pageInt,
			PageSize: pageSize,
			Total:    total,
			Clients:  clients,
		}

		p := pagination.New(total, pageSize, pageInt, 5)

		bind := map[string]interface{}{
			"roleId":         role.ID,
			"roleIdentifier": role.RoleIdentifier,
			"callerCan":      roleResp.CallerCan,
			"pageResult":     pageResult,
			"paginator":      p,
			"description":    role.Description,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_roles_clients.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}
