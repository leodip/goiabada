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

// roleClientsAPI is what the role clients tab needs: the role with callerCan, its direct client
// holders, and each holder's callerCan when the caller may remove holders.
type roleClientsAPI interface {
	GetClient(ctx context.Context, accessToken string, clientID int64) (*api.GetClientResponse, error)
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

		holderCanChange := make(map[int64]bool, len(clients))
		if jwtInfo.HasAbility(abilities.ClientsWrite) && roleResp.CallerCan.Change {
			if jwtInfo.HasAbility(abilities.FullAdministrator) {
				for _, c := range clients {
					holderCanChange[c.ID] = true
				}
			} else {
				for _, c := range clients {
					clientResp, clientErr := apiClient.GetClient(r.Context(), jwtInfo.TokenResponse.AccessToken, c.ID)
					if clientErr != nil {
						var apiErr *apiclient.APIError
						if errors.As(clientErr, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
							continue
						}
						render.HandleAPIError(httpHelper, w, r, clientErr)
						return
					}
					if clientResp != nil && clientResp.CallerCan.Change {
						holderCanChange[c.ID] = true
					}
				}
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
			"roleId":          role.ID,
			"roleIdentifier":  role.RoleIdentifier,
			"callerCan":       roleResp.CallerCan,
			"holderCanChange": holderCanChange,
			"pageResult":      pageResult,
			"paginator":       p,
			"description":     role.Description,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_roles_clients.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}
