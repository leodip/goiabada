package admingrouphandlers

import (
	"context"
	"encoding/json"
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

// groupPermissionsGetAPI is what the group permissions page GET needs: the group with callerCan,
// its granted permissions, and the names-only resource lookup when held (#1127 decisions 13, 14).
type groupPermissionsGetAPI interface {
	GetGroup(ctx context.Context, accessToken string, groupID int64) (*api.GetGroupResponse, error)
	GetGroupPermissions(ctx context.Context, accessToken string, groupID int64) (*api.GroupResponse, []api.PermissionResponse, error)
	GetLookupResources(ctx context.Context, accessToken string) ([]api.LookupResourceResponse, error)
}

// groupPermissionsPostAPI is what the group permissions save POST needs.
type groupPermissionsPostAPI interface {
	UpdateGroupPermissions(ctx context.Context, accessToken string, groupID int64, request *api.UpdateGroupPermissionsRequest) error
}

func HandlePermissionsGet(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient groupPermissionsGetAPI,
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

		// Read the group's own envelope for callerCan beside the permissions read (#1127 decision 13).
		groupResp, err := apiClient.GetGroup(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if groupResp == nil {
			httpHelper.NotFound(w, r)
			return
		}

		// Get group and permissions via API
		group, groupPermissions, err := apiClient.GetGroupPermissions(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if group == nil {
			httpHelper.NotFound(w, r)
			return
		}

		groupPermsDisplay := struct {
			GroupID         int64
			GroupIdentifier string
		}{
			GroupID:         group.ID,
			GroupIdentifier: group.GroupIdentifier,
		}

		// The permissions the group holds, in the order the tab lists them: by scope.
		granted := make([]grantedPermission, 0, len(groupPermissions))
		for _, permission := range groupPermissions {
			granted = append(granted, grantedPermission{
				ID:               permission.ID,
				Scope:            permission.Resource.ResourceIdentifier + ":" + permission.PermissionIdentifier,
				IsAdministrative: builtin.IsAdministrativePermission(permission.Resource.ResourceIdentifier, permission.PermissionIdentifier),
			})
		}
		sort.Slice(granted, func(i, j int) bool {
			return granted[i].Scope < granted[j].Scope
		})

		// Read the names-only resource lookup only when lookup.permissions is held and the picker
		// will be drawn (#1127 decision 14, #1120 decision 11).
		resourceChoices := []render.Choice{}
		if jwtInfo.HasAbility(abilities.LookupPermissions) && jwtInfo.HasAbility(abilities.GroupsAccessWrite) && groupResp.CallerCan.ChangeHoldings {
			resources, resourcesErr := apiClient.GetLookupResources(r.Context(), jwtInfo.TokenResponse.AccessToken)
			if resourcesErr != nil {
				render.HandleAPIError(httpHelper, w, r, resourcesErr)
				return
			}
			sort.Slice(resources, func(i, j int) bool {
				return resources[i].ResourceIdentifier < resources[j].ResourceIdentifier
			})
			resourceChoices = render.LookupResourceChoices(resources)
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
			"group":             groupPermsDisplay,
			"callerCan":         groupResp.CallerCan,
			"granted":           granted,
			"resources":         resourceChoices,
			"savedSuccessfully": savedSuccessfully,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_groups_permissions.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func HandlePermissionsPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient groupPermissionsPostAPI,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		body, err := io.ReadAll(r.Body)
		if err != nil {
			render.JSONBadRequestBody(httpHelper, w, r)
			return
		}

		var data PermissionsPostInput
		err = json.Unmarshal(body, &data)
		if err != nil {
			render.JSONBadRequestBody(httpHelper, w, r)
			return
		}

		// Get JWT info from context to extract access token
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.JSONError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		// Update group permissions via API (includes validation, security, and audit logging)
		updateReq := &api.UpdateGroupPermissionsRequest{
			PermissionIDs:         data.AssignedPermissionsIDs,
			ExpectedPermissionIDs: data.ExpectedPermissionIDs,
		}

		err = apiClient.UpdateGroupPermissions(r.Context(), jwtInfo.TokenResponse.AccessToken, data.GroupID, updateReq)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpJSON(httpHelper, w, r, signIn, baseURL, groupTabReturnPath(r, "permissions"))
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
