package admingrouphandlers

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/pagination"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
)

// groupMembersAPI is what the group members page needs: the group with callerCan, its user
// members, each user's callerCan when the caller may remove users, and (when clients.read is held)
// its paged client members and each client's callerCan when the caller may remove clients.
type groupMembersAPI interface {
	GetGroup(ctx context.Context, accessToken string, groupID int64) (*api.GetGroupResponse, error)
	GetGroupMembers(ctx context.Context, accessToken string, groupID int64, page, size int) ([]api.UserResponse, int, error)
	GetGroupClientMembers(ctx context.Context, accessToken string, groupID int64, page, size int) ([]api.ClientResponse, int, error)
	GetUser(ctx context.Context, accessToken string, userID int64) (*api.GetUserResponse, error)
	GetClient(ctx context.Context, accessToken string, clientID int64) (*api.GetClientResponse, error)
}

func HandleMembersGet(
	httpHelper HTTPHelper,
	apiClient groupMembersAPI,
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
		accessToken := jwtInfo.TokenResponse.AccessToken

		// Get group details
		groupResp, err := apiClient.GetGroup(r.Context(), accessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if groupResp == nil {
			httpHelper.NotFound(w, r)
			return
		}
		group := &groupResp.Group

		pageInt := pagination.ParsePage(r.URL.Query().Get("page"))

		const pageSize = 10
		users, total, err := apiClient.GetGroupMembers(r.Context(), accessToken, group.ID, pageInt, pageSize)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}

		// A page past the last one is only visible once the total has come back.
		// Ask again at the last page rather than render an empty list under a bar
		// that highlights a full one (#305).
		if clamped := pagination.ClampPage(total, pageSize, pageInt); clamped != pageInt {
			pageInt = clamped
			users, total, err = apiClient.GetGroupMembers(r.Context(), accessToken, group.ID, pageInt, pageSize)
			if err != nil {
				render.HandleAPIError(httpHelper, w, r, err)
				return
			}
		}

		fullAdmin := jwtInfo.HasAbility(abilities.FullAdministrator)
		holderCanChange := make(map[int64]bool, len(users))
		if jwtInfo.HasAbility(abilities.GroupsAccessWrite) && groupResp.CallerCan.Change {
			if fullAdmin {
				for _, u := range users {
					holderCanChange[u.ID] = true
				}
			} else {
				for _, u := range users {
					userResp, userErr := apiClient.GetUser(r.Context(), accessToken, u.ID)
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

		// Read client members only when clients.read is held; other group readers see only the
		// client count already carried on the group response (#1120 decision 13).
		canReadClients := jwtInfo.HasAbility(abilities.ClientsRead)
		clientsPageInt := 1
		var clients []api.ClientResponse
		clientsTotal := 0
		clientHolderCanChange := map[int64]bool{}
		if canReadClients {
			clientsPageInt = pagination.ParsePage(r.URL.Query().Get("clientsPage"))
			clients, clientsTotal, err = apiClient.GetGroupClientMembers(r.Context(), accessToken, group.ID, clientsPageInt, pageSize)
			if err != nil {
				render.HandleAPIError(httpHelper, w, r, err)
				return
			}
			if clamped := pagination.ClampPage(clientsTotal, pageSize, clientsPageInt); clamped != clientsPageInt {
				clientsPageInt = clamped
				clients, clientsTotal, err = apiClient.GetGroupClientMembers(r.Context(), accessToken, group.ID, clientsPageInt, pageSize)
				if err != nil {
					render.HandleAPIError(httpHelper, w, r, err)
					return
				}
			}

			clientHolderCanChange = make(map[int64]bool, len(clients))
			if jwtInfo.HasAbility(abilities.ClientsWrite) && groupResp.CallerCan.Change {
				if fullAdmin {
					for _, c := range clients {
						clientHolderCanChange[c.ID] = true
					}
				} else {
					for _, c := range clients {
						clientResp, clientErr := apiClient.GetClient(r.Context(), accessToken, c.ID)
						if clientErr != nil {
							var apiErr *apiclient.APIError
							if errors.As(clientErr, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
								continue
							}
							render.HandleAPIError(httpHelper, w, r, clientErr)
							return
						}
						if clientResp != nil && clientResp.CallerCan.Change {
							clientHolderCanChange[c.ID] = true
						}
					}
				}
			}
		}

		pageResult := PageResult{
			Page:     pageInt,
			PageSize: pageSize,
			Total:    total,
			Users:    users,
		}
		clientsPageResult := ClientsPageResult{
			Page:     clientsPageInt,
			PageSize: pageSize,
			Total:    clientsTotal,
			Clients:  clients,
		}

		p := pagination.New(total, pageSize, pageInt, 5)
		clientsPaginator := pagination.New(clientsTotal, pageSize, clientsPageInt, 5)

		membersURL := fmt.Sprintf("/admin/groups/%d/members", group.ID)
		usersPaginatorLink := membersURL
		if canReadClients && clientsPageInt > 1 {
			usersPaginatorLink = fmt.Sprintf("%s?clientsPage=%d", membersURL, clientsPageInt)
		}
		clientsPaginatorLink := membersURL
		if pageInt > 1 {
			clientsPaginatorLink = fmt.Sprintf("%s?page=%d", membersURL, pageInt)
		}

		bind := map[string]interface{}{
			"groupId":               group.ID,
			"groupIdentifier":       group.GroupIdentifier,
			"callerCan":             groupResp.CallerCan,
			"holderCanChange":       holderCanChange,
			"pageResult":            pageResult,
			"paginator":             p,
			"usersPaginatorLink":    usersPaginatorLink,
			"clientMemberCount":     group.ClientMemberCount,
			"clientHolderCanChange": clientHolderCanChange,
			"clientsPageResult":     clientsPageResult,
			"clientsPaginator":      clientsPaginator,
			"clientsPaginatorLink":  clientsPaginatorLink,
			"description":           group.Description,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_groups_members.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}
