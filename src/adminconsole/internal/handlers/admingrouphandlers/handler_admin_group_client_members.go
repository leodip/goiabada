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
)

const (
	groupClientSearchMaxResults = 15
	groupClientReadPageSize     = 200
)

// groupClientMembersAddGetAPI is what the add-clients page GET needs: the group with callerCan.
type groupClientMembersAddGetAPI interface {
	GetGroup(ctx context.Context, accessToken string, groupID int64) (*api.GetGroupResponse, error)
}

// groupClientMembersSearchAPI is what the add-clients search GET needs: the group with callerCan,
// the full list of clients, the group's paged client members (to mark existing members), and each
// candidate client's callerCan.
type groupClientMembersSearchAPI interface {
	GetAllClients(ctx context.Context, accessToken string) ([]api.ClientResponse, error)
	GetClient(ctx context.Context, accessToken string, clientID int64) (*api.GetClientResponse, error)
	GetGroup(ctx context.Context, accessToken string, groupID int64) (*api.GetGroupResponse, error)
	GetGroupClientMembers(ctx context.Context, accessToken string, groupID int64, page, size int) ([]api.ClientResponse, int, error)
}

// groupClientMembersAddPostAPI is what the single-client add POST needs: the add.
type groupClientMembersAddPostAPI interface {
	AddClientToGroup(ctx context.Context, accessToken string, groupID, clientID int64) error
}

// groupClientMembersRemoveAPI is what the remove-client endpoint needs: the one write it makes.
type groupClientMembersRemoveAPI interface {
	RemoveClientFromGroup(ctx context.Context, accessToken string, groupID, clientID int64) error
}

func HandleClientMembersAddGet(
	httpHelper HTTPHelper,
	apiClient groupClientMembersAddGetAPI,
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

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_groups_members_clients_add.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func HandleClientMembersSearchGet(
	httpHelper HTTPHelper,
	apiClient groupClientMembersSearchAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		result := ClientHolderSearchResult{}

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

		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.JSONError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		accessToken := jwtInfo.TokenResponse.AccessToken
		groupResp, err := apiClient.GetGroup(r.Context(), accessToken, id)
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

		allClients, err := apiClient.GetAllClients(r.Context(), accessToken)
		if err != nil {
			render.HandleAPIErrorJSON(httpHelper, w, r, err)
			return
		}

		matched := filterGroupClients(allClients, query)
		if len(matched) > groupClientSearchMaxResults {
			matched = matched[:groupClientSearchMaxResults]
		}

		candidateIDs := make(map[int64]struct{}, len(matched))
		for _, c := range matched {
			candidateIDs[c.ID] = struct{}{}
		}

		existingMembers, err := readGroupClientMemberIDs(
			func(page, size int) ([]api.ClientResponse, int, error) {
				return apiClient.GetGroupClientMembers(r.Context(), accessToken, group.ID, page, size)
			},
			candidateIDs,
		)
		if err != nil {
			render.HandleAPIErrorJSON(httpHelper, w, r, err)
			return
		}

		fullAdmin := jwtInfo.HasAbility(abilities.FullAdministrator)
		holders := make([]ClientHolderResult, 0, len(matched))
		for _, c := range matched {
			inGroup := existingMembers[c.ID]
			canChange := false
			if !inGroup && groupResp.CallerCan.Change {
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
			holders = append(holders, ClientHolderResult{
				ID:           c.ID,
				Identifier:   c.ClientIdentifier,
				Description:  c.Description,
				AddedToGroup: inGroup,
				CanChange:    canChange,
			})
		}

		result.Holders = holders
		httpHelper.EncodeJSON(w, r, result)
	}
}

func HandleClientMembersAddPost(
	httpHelper HTTPHelper,
	apiClient groupClientMembersAddPostAPI,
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

		err = apiClient.AddClientToGroup(r.Context(), jwtInfo.TokenResponse.AccessToken, id, clientID)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpJSON(httpHelper, w, r, signIn, baseURL, fmt.Sprintf("/admin/groups/%d/members/clients/add", id))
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

func HandleClientMembersRemovePost(
	httpHelper HTTPHelper,
	apiClient groupClientMembersRemoveAPI,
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

		clientIDStr := r.PathValue("clientId")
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

		err = apiClient.RemoveClientFromGroup(r.Context(), jwtInfo.TokenResponse.AccessToken, id, clientID)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpJSON(httpHelper, w, r, signIn, baseURL, fmt.Sprintf("/admin/groups/%d/members", id))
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

func filterGroupClients(clients []api.ClientResponse, query string) []api.ClientResponse {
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

// readGroupClientMemberIDs walks a group's paged client-members list until every candidate is
// accounted for or the total reported by the Admin API has been read.
func readGroupClientMemberIDs(
	fetch func(page, size int) ([]api.ClientResponse, int, error),
	candidates map[int64]struct{},
) (map[int64]bool, error) {
	members := make(map[int64]bool, len(candidates))
	if len(candidates) == 0 {
		return members, nil
	}

	seen := 0
	for page := 1; ; page++ {
		items, total, err := fetch(page, groupClientReadPageSize)
		if err != nil {
			return nil, err
		}
		for _, item := range items {
			if _, wanted := candidates[item.ID]; wanted {
				members[item.ID] = true
			}
		}
		if len(members) == len(candidates) || len(items) == 0 {
			return members, nil
		}
		seen += len(items)
		if seen >= total {
			return members, nil
		}
	}
}
