package adminclienthandlers

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/sessionstore"
)

// clientGroupsGetAPI is what the client Groups tab GET needs: the client envelope with callerCan,
// the client's current groups, each current group's limited holdings preview, and the names-only
// group lookup when the picker will be drawn (#1120 decisions 8, 10 and 12).
type clientGroupsGetAPI interface {
	GetClient(ctx context.Context, accessToken string, clientID int64) (*api.GetClientResponse, error)
	GetClientGroups(ctx context.Context, accessToken string, clientID int64) (*api.ClientResponse, []api.LookupGroupResponse, error)
	GetGroupHoldings(ctx context.Context, accessToken string, groupID int64) (*api.GetGroupHoldingsResponse, error)
	GetLookupGroups(ctx context.Context, accessToken string) ([]api.LookupGroupResponse, error)
}

// clientGroupHoldingsGetAPI is what the candidate-group preview endpoint needs: only the limited
// holdings preview for one group (#1120 decisions 8, 10 and 12).
type clientGroupHoldingsGetAPI interface {
	GetGroupHoldings(ctx context.Context, accessToken string, groupID int64) (*api.GetGroupHoldingsResponse, error)
}

// clientGroupsPostAPI is what the client Groups tab save POST needs.
type clientGroupsPostAPI interface {
	UpdateClientGroups(ctx context.Context, accessToken string, clientID int64, request *api.UpdateClientGroupsRequest) (*api.ClientResponse, []api.LookupGroupResponse, error)
}

type groupHoldingsPreviewRole struct {
	ID             int64  `json:"id"`
	RoleIdentifier string `json:"roleIdentifier"`
}

type groupHoldingsPreviewResponse struct {
	ID                  int64                      `json:"id"`
	GroupIdentifier     string                     `json:"groupIdentifier"`
	Description         string                     `json:"description"`
	Permissions         []string                   `json:"permissions"`
	Roles               []groupHoldingsPreviewRole `json:"roles"`
	CanChangeMembership bool                       `json:"canChangeMembership"`
}

func sortedPermissionScopes(permissions []api.PermissionResponse) []string {
	scopes := make([]string, 0, len(permissions))
	for _, perm := range permissions {
		scopes = append(scopes, perm.Resource.ResourceIdentifier+":"+perm.PermissionIdentifier)
	}
	slices.Sort(scopes)
	return scopes
}

func sortedAssignedRoles(roles []api.RoleResponse) []AssignedRole {
	out := make([]AssignedRole, 0, len(roles))
	for _, role := range roles {
		out = append(out, AssignedRole{
			ID:             role.ID,
			RoleIdentifier: role.RoleIdentifier,
		})
	}
	slices.SortFunc(out, func(a, b AssignedRole) int {
		if c := strings.Compare(a.RoleIdentifier, b.RoleIdentifier); c != 0 {
			return c
		}
		return cmp.Compare(a.ID, b.ID)
	})
	return out
}

func HandleGroupsGet(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient clientGroupsGetAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("clientId")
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

		// Read the client's own envelope for callerCan beside the memberships read (#1127 decision 13).
		clientEnvelope, err := apiClient.GetClient(r.Context(), accessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if clientEnvelope == nil {
			httpHelper.NotFound(w, r)
			return
		}

		clientResp, clientGroups, err := apiClient.GetClientGroups(r.Context(), accessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if clientResp == nil {
			httpHelper.NotFound(w, r)
			return
		}

		sortedGroups := slices.Clone(clientGroups)
		slices.SortFunc(sortedGroups, func(a, b api.LookupGroupResponse) int {
			if c := strings.Compare(a.GroupIdentifier, b.GroupIdentifier); c != 0 {
				return c
			}
			return cmp.Compare(a.ID, b.ID)
		})

		adminClientGroups := ClientGroups{
			ClientID:                 clientResp.ID,
			ClientIdentifier:         clientResp.ClientIdentifier,
			ClientCredentialsEnabled: clientResp.ClientCredentialsEnabled,
			IsSystemLevelClient:      clientResp.IsSystemLevelClient,
			IsPublic:                 clientResp.IsPublic,
			Groups:                   make([]ClientGroupMembership, 0, len(sortedGroups)),
		}

		// Load each current group's limited holdings preview so permissions and roles show on load
		// for both readers and writers (#1120 decision 12).
		for _, grp := range sortedGroups {
			holdings, holdingsErr := apiClient.GetGroupHoldings(r.Context(), accessToken, grp.ID)
			if holdingsErr != nil {
				render.HandleAPIError(httpHelper, w, r, holdingsErr)
				return
			}
			if holdings == nil {
				httpHelper.NotFound(w, r)
				return
			}
			scopes := sortedPermissionScopes(holdings.Permissions)
			perms := make([]GroupPermission, 0, len(scopes))
			for _, scope := range scopes {
				perms = append(perms, GroupPermission{Scope: scope})
			}
			adminClientGroups.Groups = append(adminClientGroups.Groups, ClientGroupMembership{
				ID:              holdings.Group.ID,
				GroupIdentifier: holdings.Group.GroupIdentifier,
				Description:     holdings.Group.Description,
				Permissions:     perms,
				Roles:           sortedAssignedRoles(holdings.Roles),
				CanRemove:       holdings.CallerCan.ChangeClientMembers,
			})
		}

		// Read the names-only group lookup only when lookup.groups is held and the picker will be
		// drawn (#1120 decisions 8 and 12).
		groupChoices := []render.Choice{}
		if jwtInfo.HasAbility(abilities.LookupGroups) && jwtInfo.HasAbility(abilities.ClientsWrite) && clientEnvelope.CallerCan.Change {
			lookupGroups, lookupErr := apiClient.GetLookupGroups(r.Context(), accessToken)
			if lookupErr != nil {
				render.HandleAPIError(httpHelper, w, r, lookupErr)
				return
			}
			groupChoices = render.LookupGroupChoices(lookupGroups)
		}

		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		_, savedSuccessfully := sess.TakeFlash(r.URL.Path, "savedSuccessfully")
		if savedSuccessfully {
			err = httpSession.Save(r, w, sess)
			if err != nil {
				httpHelper.InternalServerError(w, r, err)
				return
			}
		}

		bind := map[string]interface{}{
			"client":            adminClientGroups,
			"callerCan":         clientEnvelope.CallerCan,
			"groupChoices":      groupChoices,
			"savedSuccessfully": savedSuccessfully,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_clients_groups.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func HandleGroupHoldingsGet(
	httpHelper HTTPHelper,
	apiClient clientGroupHoldingsGetAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		clientIDStr := r.PathValue("clientId")
		if len(clientIDStr) == 0 {
			render.JSONNotFound(httpHelper, w, r)
			return
		}
		if _, err := strconv.ParseInt(clientIDStr, 10, 64); err != nil {
			render.JSONNotFound(httpHelper, w, r)
			return
		}

		groupIDStr := r.PathValue("groupId")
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
		accessToken := jwtInfo.TokenResponse.AccessToken

		holdings, err := apiClient.GetGroupHoldings(r.Context(), accessToken, groupID)
		if err != nil {
			render.HandleAPIErrorJSON(httpHelper, w, r, err)
			return
		}
		if holdings == nil {
			render.JSONNotFound(httpHelper, w, r)
			return
		}

		assignedRoles := sortedAssignedRoles(holdings.Roles)
		roles := make([]groupHoldingsPreviewRole, 0, len(assignedRoles))
		for _, role := range assignedRoles {
			roles = append(roles, groupHoldingsPreviewRole(role))
		}

		result := groupHoldingsPreviewResponse{
			ID:                  holdings.Group.ID,
			GroupIdentifier:     holdings.Group.GroupIdentifier,
			Description:         holdings.Group.Description,
			Permissions:         sortedPermissionScopes(holdings.Permissions),
			Roles:               roles,
			CanChangeMembership: holdings.CallerCan.ChangeClientMembers,
		}
		httpHelper.EncodeJSON(w, r, result)
	}
}

func HandleGroupsPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient clientGroupsPostAPI,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("clientId")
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

		body, err := io.ReadAll(r.Body)
		if err != nil {
			render.JSONBadRequestBody(httpHelper, w, r)
			return
		}

		var data GroupsPostInput
		err = json.Unmarshal(body, &data)
		if err != nil {
			render.JSONBadRequestBody(httpHelper, w, r)
			return
		}

		request := &api.UpdateClientGroupsRequest{
			GroupIDs:         data.GroupIDs,
			ExpectedGroupIDs: data.ExpectedGroupIDs,
		}

		_, _, err = apiClient.UpdateClientGroups(r.Context(), accessToken, id, request)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpJSON(httpHelper, w, r, signIn, baseURL, fmt.Sprintf("/admin/clients/%d/groups", id))
				return
			}
			render.HandleAPIErrorJSON(httpHelper, w, r, err)
			return
		}

		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.JSONError(w, r, err)
			return
		}

		// For the page this was posted from, which its script reloads on success.
		sess.SetFlash(r.URL.Path, "savedSuccessfully", "true")
		err = httpSession.Save(r, w, sess)
		if err != nil {
			httpHelper.JSONError(w, r, err)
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
