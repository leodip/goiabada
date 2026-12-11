package adminrolehandlers

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
)

const (
	holderSearchMaxResults = 15
	roleHolderReadPageSize = 200
)

// roleGroupsAddGetAPI is what the add-groups page GET needs: the role with callerCan.
type roleGroupsAddGetAPI interface {
	GetRole(ctx context.Context, accessToken string, roleID int64) (*api.GetRoleResponse, error)
}

// roleGroupsSearchAPI is what the add-groups search GET needs: the role with callerCan, the full
// list of groups, the role's paged direct group holders (to mark holders), and each candidate
// group's callerCan.
type roleGroupsSearchAPI interface {
	GetAllGroups(ctx context.Context, accessToken string) ([]api.GroupResponse, error)
	GetGroup(ctx context.Context, accessToken string, groupID int64) (*api.GetGroupResponse, error)
	GetRole(ctx context.Context, accessToken string, roleID int64) (*api.GetRoleResponse, error)
	GetRoleGroups(ctx context.Context, accessToken string, roleID int64, page, size int) ([]api.GroupResponse, int, error)
}

// roleGroupsAddPostAPI is what the single-group add POST needs: the add.
type roleGroupsAddPostAPI interface {
	AddRoleGroup(ctx context.Context, accessToken string, roleID, groupID int64) error
}

func HandleGroupsAddGet(
	httpHelper HTTPHelper,
	apiClient roleGroupsAddGetAPI,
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

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_roles_groups_add.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func HandleGroupsSearchGet(
	httpHelper HTTPHelper,
	apiClient roleGroupsSearchAPI,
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

		allGroups, err := apiClient.GetAllGroups(r.Context(), accessToken)
		if err != nil {
			render.HandleAPIErrorJSON(httpHelper, w, r, err)
			return
		}

		matched := filterGroups(allGroups, query)
		if len(matched) > holderSearchMaxResults {
			matched = matched[:holderSearchMaxResults]
		}

		candidateIDs := make(map[int64]struct{}, len(matched))
		for _, g := range matched {
			candidateIDs[g.ID] = struct{}{}
		}

		directHolders, err := readDirectHolderIDs(
			func(page, size int) ([]api.GroupResponse, int, error) {
				return apiClient.GetRoleGroups(r.Context(), accessToken, role.ID, page, size)
			},
			func(g api.GroupResponse) int64 { return g.ID },
			candidateIDs,
		)
		if err != nil {
			render.HandleAPIErrorJSON(httpHelper, w, r, err)
			return
		}

		fullAdmin := jwtInfo.HasAbility(abilities.FullAdministrator)
		holders := make([]HolderResult, 0, len(matched))
		for _, g := range matched {
			holdsRole := directHolders[g.ID]
			canChange := false
			if !holdsRole && roleResp.CallerCan.Change {
				if fullAdmin {
					canChange = true
				} else {
					groupResp, groupErr := apiClient.GetGroup(r.Context(), accessToken, g.ID)
					if groupErr != nil {
						var apiErr *apiclient.APIError
						if !errors.As(groupErr, &apiErr) || apiErr.StatusCode != http.StatusNotFound {
							render.HandleAPIErrorJSON(httpHelper, w, r, groupErr)
							return
						}
					} else if groupResp != nil && groupResp.CallerCan.Change {
						canChange = true
					}
				}
			}
			holders = append(holders, HolderResult{
				ID:          g.ID,
				Identifier:  g.GroupIdentifier,
				Description: g.Description,
				HoldsRole:   holdsRole,
				CanChange:   canChange,
			})
		}

		result.Holders = holders
		httpHelper.EncodeJSON(w, r, result)
	}
}

func HandleGroupsAddPost(
	httpHelper HTTPHelper,
	apiClient roleGroupsAddPostAPI,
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

		groupIDStr := r.URL.Query().Get("groupId")
		if len(groupIDStr) == 0 {
			render.JSONNotFound(httpHelper, w, r)
			return
		}

		groupID, err := strconv.ParseInt(groupIDStr, 10, 64)
		if err != nil {
			render.JSONNotFound(httpHelper, w, r)
			return
		}

		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.JSONError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		err = apiClient.AddRoleGroup(r.Context(), jwtInfo.TokenResponse.AccessToken, id, groupID)
		if err != nil {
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

func filterGroups(groups []api.GroupResponse, query string) []api.GroupResponse {
	needle := strings.ToLower(query)
	matched := make([]api.GroupResponse, 0)
	for _, g := range groups {
		if strings.Contains(strings.ToLower(g.GroupIdentifier), needle) ||
			strings.Contains(strings.ToLower(g.Description), needle) {
			matched = append(matched, g)
		}
	}
	return matched
}

// readDirectHolderIDs walks a role's paged direct-holder list, at most roleHolderReadPageSize
// (200) per page, until every candidate's state is known or the total reported by the Admin API
// has been read. It returns the subset of candidates that hold the role directly (#1117 decision 16).
func readDirectHolderIDs[T any](
	fetch func(page, size int) ([]T, int, error),
	idOf func(T) int64,
	candidates map[int64]struct{},
) (map[int64]bool, error) {
	holders := make(map[int64]bool, len(candidates))
	if len(candidates) == 0 {
		return holders, nil
	}

	seen := 0
	for page := 1; ; page++ {
		items, total, err := fetch(page, roleHolderReadPageSize)
		if err != nil {
			return nil, err
		}
		for _, item := range items {
			id := idOf(item)
			if _, wanted := candidates[id]; wanted {
				holders[id] = true
			}
		}
		if len(holders) == len(candidates) {
			return holders, nil
		}
		if len(items) == 0 {
			return holders, nil
		}
		seen += len(items)
		if seen >= total {
			return holders, nil
		}
	}
}
