package adminresourcehandlers

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
)

// resourceEveryoneWithPermissionAPI is what the everyone-with-permission page needs: the resource,
// its permissions, and the combined holders read for a chosen permission (#1121).
type resourceEveryoneWithPermissionAPI interface {
	GetPermissionsByResource(ctx context.Context, accessToken string, resourceID int64) ([]api.ResourcePermissionResponse, error)
	GetResourceByID(ctx context.Context, accessToken string, resourceID int64) (*api.ResourceResponse, error)
	GetPermissionHolders(ctx context.Context, accessToken string, permissionID int64, page, clientsPage, size int) (*api.GetHoldersResponse, error)
}

func HandleEveryoneWithPermissionGet(
	httpHelper HTTPHelper,
	apiClient resourceEveryoneWithPermissionAPI,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		loaded, err := loadResourcePermissions(r, apiClient)
		if errors.Is(err, errNoSuchResource) {
			httpHelper.NotFound(w, r)
			return
		}
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		resource, permissions, accessToken, jwtInfo := loaded.resource, loaded.permissions, loaded.accessToken, loaded.jwtInfo

		selectedPermissionStr := r.URL.Query().Get("permission")
		if len(selectedPermissionStr) == 0 {
			if len(permissions) > 0 {
				selectedPermissionStr = strconv.FormatInt(permissions[0].ID, 10)
			} else {
				selectedPermissionStr = "0"
			}
		}
		selectedPermission, err := strconv.ParseInt(selectedPermissionStr, 10, 64)
		if err != nil {
			httpHelper.NotFound(w, r)
			return
		}
		if selectedPermission < 0 || (selectedPermission == 0 && len(permissions) > 0) {
			httpHelper.NotFound(w, r)
			return
		}

		selectedPermissionIdentifier := ""
		if selectedPermission > 0 {
			var found bool
			for _, permission := range permissions {
				if permission.ID == selectedPermission {
					found = true
					selectedPermissionIdentifier = permission.PermissionIdentifier
					break
				}
			}
			if !found {
				httpHelper.NotFound(w, r)
				return
			}
		}

		var holdersState render.HoldersPageState
		if selectedPermission > 0 {
			canUsersAndGroups := jwtInfo.HasAbility(abilities.UsersAccessRead)
			canClients := jwtInfo.HasAbility(abilities.ClientsRead)
			baseURL := fmt.Sprintf("/admin/resources/%d/everyone-with-permission?permission=%d", resource.ID, selectedPermission)

			holdersState, err = render.LoadHoldersPage(r, canUsersAndGroups, canClients, baseURL,
				func(page, clientsPage, size int) (*api.GetHoldersResponse, error) {
					return apiClient.GetPermissionHolders(r.Context(), accessToken, selectedPermission, page, clientsPage, size)
				})
			if err != nil {
				render.HandleAPIError(httpHelper, w, r, err)
				return
			}
		}

		bind := map[string]interface{}{
			"resourceId":                   resource.ID,
			"resourceIdentifier":           resource.ResourceIdentifier,
			"description":                  resource.Description,
			"isSystemLevelResource":        resource.IsSystemLevelResource,
			"permissions":                  permissions,
			"permissionChoices":            render.PermissionChoices(permissions),
			"selectedPermission":           selectedPermission,
			"selectedPermissionIdentifier": selectedPermissionIdentifier,
			"holdersState":                 holdersState,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_resources_everyone_with_permission.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}
