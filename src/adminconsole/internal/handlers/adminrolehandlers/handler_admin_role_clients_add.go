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
)

// roleClientsAddGetAPI is what the add-clients page GET needs: the role with callerCan.
type roleClientsAddGetAPI interface {
	GetRole(ctx context.Context, accessToken string, roleID int64) (*api.GetRoleResponse, error)
}

// roleClientsSearchAPI is what the add-clients search GET needs: the role with callerCan, the full
// list of clients, the role's paged direct client holders (to mark holders), and each candidate
// client's callerCan.
type roleClientsSearchAPI interface {
	GetAllClients(ctx context.Context, accessToken string) ([]api.ClientResponse, error)
	GetClient(ctx context.Context, accessToken string, clientID int64) (*api.GetClientResponse, error)
	GetRole(ctx context.Context, accessToken string, roleID int64) (*api.GetRoleResponse, error)
	GetRoleClients(ctx context.Context, accessToken string, roleID int64, page, size int) ([]api.ClientResponse, int, error)
}

// roleClientsAddPostAPI is what the single-client add POST needs: the add.
type roleClientsAddPostAPI interface {
	AddRoleClient(ctx context.Context, accessToken string, roleID, clientID int64) error
}

func HandleClientsAddGet(
	httpHelper HTTPHelper,
	apiClient roleClientsAddGetAPI,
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

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_roles_clients_add.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func HandleClientsSearchGet(
	httpHelper HTTPHelper,
	apiClient roleClientsSearchAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		result := HolderSearchResult{}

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

		allClients, err := apiClient.GetAllClients(r.Context(), accessToken)
		if err != nil {
			render.HandleAPIErrorJSON(httpHelper, w, r, err)
			return
		}

		matched := filterClients(allClients, query)
		if len(matched) > holderSearchMaxResults {
			matched = matched[:holderSearchMaxResults]
		}

		candidateIDs := make(map[int64]struct{}, len(matched))
		for _, c := range matched {
			candidateIDs[c.ID] = struct{}{}
		}

		directHolders, err := readDirectHolderIDs(
			func(page, size int) ([]api.ClientResponse, int, error) {
				return apiClient.GetRoleClients(r.Context(), accessToken, role.ID, page, size)
			},
			func(c api.ClientResponse) int64 { return c.ID },
			candidateIDs,
		)
		if err != nil {
			render.HandleAPIErrorJSON(httpHelper, w, r, err)
			return
		}

		fullAdmin := jwtInfo.HasAbility(abilities.FullAdministrator)
		holders := make([]HolderResult, 0, len(matched))
		for _, c := range matched {
			holdsRole := directHolders[c.ID]
			canChange := false
			if !holdsRole && roleResp.CallerCan.Change {
				if fullAdmin {
					canChange = true
				} else {
					clientResp, clientErr := apiClient.GetClient(r.Context(), accessToken, c.ID)
					if clientErr != nil {
						var apiErr *apiclient.APIError
						if !errors.As(clientErr, &apiErr) || apiErr.StatusCode != http.StatusNotFound {
							render.HandleAPIErrorJSON(httpHelper, w, r, clientErr)
							return
						}
					} else if clientResp != nil && clientResp.CallerCan.Change {
						canChange = true
					}
				}
			}
			holders = append(holders, HolderResult{
				ID:          c.ID,
				Identifier:  c.ClientIdentifier,
				Description: c.Description,
				HoldsRole:   holdsRole,
				CanChange:   canChange,
			})
		}

		result.Holders = holders
		httpHelper.EncodeJSON(w, r, result)
	}
}

func HandleClientsAddPost(
	httpHelper HTTPHelper,
	apiClient roleClientsAddPostAPI,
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

		clientIDStr := r.URL.Query().Get("clientId")
		if len(clientIDStr) == 0 {
			render.JSONNotFound(httpHelper, w, r)
			return
		}

		clientID, err := strconv.ParseInt(clientIDStr, 10, 64)
		if err != nil {
			render.JSONNotFound(httpHelper, w, r)
			return
		}

		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.JSONError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		err = apiClient.AddRoleClient(r.Context(), jwtInfo.TokenResponse.AccessToken, id, clientID)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpJSON(httpHelper, w, r, signIn, baseURL, fmt.Sprintf("/admin/roles/%d/clients/add", id))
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

func filterClients(clients []api.ClientResponse, query string) []api.ClientResponse {
	needle := strings.ToLower(query)
	matched := make([]api.ClientResponse, 0)
	for _, c := range clients {
		if strings.Contains(strings.ToLower(c.ClientIdentifier), needle) ||
			strings.Contains(strings.ToLower(c.Description), needle) {
			matched = append(matched, c)
		}
	}
	return matched
}
