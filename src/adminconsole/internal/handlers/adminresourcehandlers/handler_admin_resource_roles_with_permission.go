package adminresourcehandlers

import (
	"context"
	"errors"
	"net/http"
	"strconv"

	"github.com/leodip/goiabada/adminconsole/internal/pagination"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/core/api"
)

// resourceRolesWithPermissionAPI is what the roles-with-permission page needs: the resource,
// its permissions, and the roles containing a chosen permission.
type resourceRolesWithPermissionAPI interface {
	GetPermissionsByResource(ctx context.Context, accessToken string, resourceID int64) ([]api.ResourcePermissionResponse, error)
	GetResourceByID(ctx context.Context, accessToken string, resourceID int64) (*api.ResourceResponse, error)
	GetRolesByPermission(ctx context.Context, accessToken string, permissionID int64, page, size int) ([]api.RoleResponse, int, error)
}

func HandleRolesWithPermissionGet(
	httpHelper HTTPHelper,
	apiClient resourceRolesWithPermissionAPI,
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
		resource, permissions, accessToken := loaded.resource, loaded.permissions, loaded.accessToken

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

		pageInt := pagination.ParsePage(r.URL.Query().Get("page"))

		const pageSize = 10
		var rolesWithPermission []api.RoleResponse
		var total int
		if selectedPermission > 0 {
			rolesWithPermission, total, err = apiClient.GetRolesByPermission(r.Context(), accessToken, selectedPermission, pageInt, pageSize)
			if err != nil {
				render.HandleAPIError(httpHelper, w, r, err)
				return
			}

			// A page past the last one is only visible once the total has come
			// back. Ask again at the last page rather than render an empty list
			// under a bar that highlights a full one (#305).
			if clamped := pagination.ClampPage(total, pageSize, pageInt); clamped != pageInt {
				pageInt = clamped
				rolesWithPermission, total, err = apiClient.GetRolesByPermission(r.Context(), accessToken, selectedPermission, pageInt, pageSize)
				if err != nil {
					render.HandleAPIError(httpHelper, w, r, err)
					return
				}
			}
		} else {
			pageInt = 1
		}

		pageResult := RolesWithPermissionPageResult{
			Page:     pageInt,
			PageSize: pageSize,
			Total:    total,
			Roles:    rolesWithPermission,
		}

		p := pagination.New(total, pageSize, pageInt, 5)

		bind := map[string]interface{}{
			"resourceId":                   resource.ID,
			"resourceIdentifier":           resource.ResourceIdentifier,
			"description":                  resource.Description,
			"isSystemLevelResource":        resource.IsSystemLevelResource,
			"permissions":                  permissions,
			"permissionChoices":            render.PermissionChoices(permissions),
			"selectedPermission":           selectedPermission,
			"selectedPermissionIdentifier": selectedPermissionIdentifier,
			"pageResult":                   pageResult,
			"paginator":                    p,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_resources_roles_with_permission.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}
