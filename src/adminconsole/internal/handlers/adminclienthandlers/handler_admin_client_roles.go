package adminclienthandlers

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/sessionstore"
)

// clientRolesGetAPI is what the client Roles tab GET needs: the client envelope with callerCan,
// the client's direct roles, and all roles with each candidate's callerCan for the choice when
// roles.read is held (#1127 decision 13, D1).
type clientRolesGetAPI interface {
	GetClient(ctx context.Context, accessToken string, clientID int64) (*api.GetClientResponse, error)
	GetClientRoles(ctx context.Context, accessToken string, clientID int64) (*api.ClientResponse, []api.RoleResponse, error)
	GetRoles(ctx context.Context, accessToken string) ([]api.RoleListItemResponse, error)
}

// clientRolesPostAPI is what the client Roles tab save POST needs.
type clientRolesPostAPI interface {
	GetAllRoles(ctx context.Context, accessToken string) ([]api.RoleResponse, error)
	GetClientRoles(ctx context.Context, accessToken string, clientID int64) (*api.ClientResponse, []api.RoleResponse, error)
	UpdateClientRoles(ctx context.Context, accessToken string, clientID int64, request *api.UpdateClientRolesRequest) error
}

func HandleRolesGet(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient clientRolesGetAPI,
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

		// Read the client's own envelope for callerCan beside the direct roles read (#1127 decision 13).
		clientEnvelope, err := apiClient.GetClient(r.Context(), accessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if clientEnvelope == nil {
			httpHelper.NotFound(w, r)
			return
		}

		clientResp, clientRoles, err := apiClient.GetClientRoles(r.Context(), accessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if clientResp == nil {
			httpHelper.NotFound(w, r)
			return
		}

		adminClientRoles := ClientRoles{
			ClientID:                 clientResp.ID,
			ClientIdentifier:         clientResp.ClientIdentifier,
			ClientCredentialsEnabled: clientResp.ClientCredentialsEnabled,
			IsSystemLevelClient:      clientResp.IsSystemLevelClient,
			IsPublic:                 clientResp.IsPublic,
			Roles:                    make([]AssignedRole, 0, len(clientRoles)),
		}
		for _, role := range clientRoles {
			adminClientRoles.Roles = append(adminClientRoles.Roles, AssignedRole{
				ID:             role.ID,
				RoleIdentifier: role.RoleIdentifier,
			})
		}
		sort.Slice(adminClientRoles.Roles, func(i, j int) bool {
			return adminClientRoles.Roles[i].RoleIdentifier < adminClientRoles.Roles[j].RoleIdentifier
		})

		// Read the role choices only when roles.read is held and the picker will be drawn.
		roleChoices := []render.Choice{}
		if jwtInfo.HasAbility(abilities.RolesRead) && jwtInfo.HasAbility(abilities.ClientsWrite) && clientEnvelope.CallerCan.Change {
			allRoles, allRolesErr := apiClient.GetRoles(r.Context(), accessToken)
			if allRolesErr != nil {
				render.HandleAPIError(httpHelper, w, r, allRolesErr)
				return
			}
			eligible := make([]api.RoleResponse, 0, len(allRoles))
			for _, role := range allRoles {
				if role.CallerCan.Change {
					eligible = append(eligible, role.RoleResponse)
				}
			}
			sort.Slice(eligible, func(i, j int) bool {
				return eligible[i].RoleIdentifier < eligible[j].RoleIdentifier
			})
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
			"client":            adminClientRoles,
			"callerCan":         clientEnvelope.CallerCan,
			"roleChoices":       roleChoices,
			"savedSuccessfully": savedSuccessfully,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_clients_roles.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func HandleRolesPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient clientRolesPostAPI,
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

		var data RolesPostInput
		err = json.Unmarshal(body, &data)
		if err != nil {
			render.JSONBadRequestBody(httpHelper, w, r)
			return
		}

		request := &api.UpdateClientRolesRequest{
			RoleIDs:         data.RoleIDs,
			ExpectedRoleIDs: data.ExpectedRoleIDs,
		}

		err = apiClient.UpdateClientRoles(r.Context(), accessToken, id, request)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpJSON(httpHelper, w, r, signIn, baseURL, fmt.Sprintf("/admin/clients/%d/roles", id))
				return
			}
			var getAllRoles func() ([]api.RoleResponse, error)
			if jwtInfo.HasAbility(abilities.RolesRead) {
				getAllRoles = func() ([]api.RoleResponse, error) {
					return apiClient.GetAllRoles(r.Context(), accessToken)
				}
			}
			render.HandleHolderRolesSaveError(httpHelper, w, r, err, data.RoleIDs, data.RoleIdentifiers,
				func() (bool, error) {
					clientResp, _, getErr := apiClient.GetClientRoles(r.Context(), accessToken, id)
					return clientResp != nil, getErr
				},
				getAllRoles,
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
