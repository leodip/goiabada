package admingrouphandlers

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strconv"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/sessionstore"
)

// groupRolesGetAPI is what the group Roles tab GET needs: the group with callerCan, its direct
// roles, and all roles (with each candidate's callerCan) for the choice when roles.read is held
// (#1127 decision 13).
type groupRolesGetAPI interface {
	GetAllRoles(ctx context.Context, accessToken string) ([]api.RoleResponse, error)
	GetGroup(ctx context.Context, accessToken string, groupID int64) (*api.GetGroupResponse, error)
	GetGroupRoles(ctx context.Context, accessToken string, groupID int64) (*api.GroupResponse, []api.RoleResponse, error)
	GetRole(ctx context.Context, accessToken string, roleID int64) (*api.GetRoleResponse, error)
}

// groupRolesPostAPI is what the group Roles tab save POST needs.
type groupRolesPostAPI interface {
	GetAllRoles(ctx context.Context, accessToken string) ([]api.RoleResponse, error)
	GetGroupRoles(ctx context.Context, accessToken string, groupID int64) (*api.GroupResponse, []api.RoleResponse, error)
	UpdateGroupRoles(ctx context.Context, accessToken string, groupID int64, request *api.UpdateGroupRolesRequest) error
}

func HandleRolesGet(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient groupRolesGetAPI,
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
		accessToken := jwtInfo.TokenResponse.AccessToken

		// Read the group's own envelope for callerCan beside the direct roles read (#1127 decision 13).
		groupResp, err := apiClient.GetGroup(r.Context(), accessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if groupResp == nil {
			httpHelper.NotFound(w, r)
			return
		}

		group, groupRoles, err := apiClient.GetGroupRoles(r.Context(), accessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if group == nil {
			httpHelper.NotFound(w, r)
			return
		}

		groupDisplay := struct {
			GroupID         int64
			GroupIdentifier string
		}{
			GroupID:         group.ID,
			GroupIdentifier: group.GroupIdentifier,
		}

		assigned := make([]assignedRole, 0, len(groupRoles))
		for _, role := range groupRoles {
			assigned = append(assigned, assignedRole{
				ID:             role.ID,
				RoleIdentifier: role.RoleIdentifier,
			})
		}
		sort.Slice(assigned, func(i, j int) bool {
			return assigned[i].RoleIdentifier < assigned[j].RoleIdentifier
		})

		// Read the role choices only when roles.read is held and the picker will be drawn.
		roleChoices := []render.Choice{}
		if jwtInfo.HasAbility(abilities.RolesRead) && jwtInfo.HasAbility(abilities.GroupsAccessWrite) && groupResp.CallerCan.Change {
			allRoles, allRolesErr := apiClient.GetAllRoles(r.Context(), accessToken)
			if allRolesErr != nil {
				render.HandleAPIError(httpHelper, w, r, allRolesErr)
				return
			}
			sort.Slice(allRoles, func(i, j int) bool {
				return allRoles[i].RoleIdentifier < allRoles[j].RoleIdentifier
			})
			eligible := allRoles
			if !jwtInfo.HasAbility(abilities.FullAdministrator) {
				eligible = make([]api.RoleResponse, 0, len(allRoles))
				for _, role := range allRoles {
					roleResp, roleErr := apiClient.GetRole(r.Context(), accessToken, role.ID)
					if roleErr != nil {
						var apiErr *apiclient.APIError
						if errors.As(roleErr, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
							continue
						}
						render.HandleAPIError(httpHelper, w, r, roleErr)
						return
					}
					if roleResp != nil && roleResp.CallerCan.Change {
						eligible = append(eligible, role)
					}
				}
			}
			roleChoices = render.RoleChoices(eligible)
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
			"group":             groupDisplay,
			"callerCan":         groupResp.CallerCan,
			"roles":             assigned,
			"roleChoices":       roleChoices,
			"savedSuccessfully": savedSuccessfully,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_groups_roles.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func HandleRolesPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient groupRolesPostAPI,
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

		var data RolesPostInput
		err = json.Unmarshal(body, &data)
		if err != nil {
			render.JSONBadRequestBody(httpHelper, w, r)
			return
		}

		request := &api.UpdateGroupRolesRequest{
			RoleIDs:         data.RoleIDs,
			ExpectedRoleIDs: data.ExpectedRoleIDs,
		}

		err = apiClient.UpdateGroupRoles(r.Context(), accessToken, id, request)
		if err != nil {
			render.HandleHolderRolesSaveError(httpHelper, w, r, err, data.RoleIDs, data.RoleIdentifiers,
				func() (bool, error) {
					group, _, getErr := apiClient.GetGroupRoles(r.Context(), accessToken, id)
					return group != nil, getErr
				},
				func() ([]api.RoleResponse, error) {
					return apiClient.GetAllRoles(r.Context(), accessToken)
				},
			)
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
