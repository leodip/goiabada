package adminresourcehandlers

import (
	"context"
	"fmt"
	"net/http"
	"strconv"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
)

// resourceDeleteGetAPI is what the resource delete page GET needs: the resource and the
// permissions it warns about.
type resourceDeleteGetAPI interface {
	GetPermissionsByResource(ctx context.Context, accessToken string, resourceID int64) ([]api.ResourcePermissionResponse, error)
	GetResourceByID(ctx context.Context, accessToken string, resourceID int64) (*api.ResourceResponse, error)
}

// resourceDeletePostAPI is what the resource delete page POST needs: the resource, the
// permissions it warns about, and the delete.
type resourceDeletePostAPI interface {
	DeleteResource(ctx context.Context, accessToken string, resourceID int64) error
	GetPermissionsByResource(ctx context.Context, accessToken string, resourceID int64) ([]api.ResourcePermissionResponse, error)
	GetResourceByID(ctx context.Context, accessToken string, resourceID int64) (*api.ResourceResponse, error)
}

func HandleDeleteGet(
	httpHelper HTTPHelper,
	apiClient resourceDeleteGetAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("resourceId")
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

		resource, err := apiClient.GetResourceByID(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}

		permissions, err := apiClient.GetPermissionsByResource(r.Context(), jwtInfo.TokenResponse.AccessToken, resource.ID)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}

		bind := map[string]interface{}{
			"resource":              resource,
			"permissions":           permissions,
			"isSystemLevelResource": resource.IsSystemLevelResource,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_resources_delete.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func HandleDeletePost(
	httpHelper HTTPHelper,
	apiClient resourceDeletePostAPI,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		idStr := r.PathValue("resourceId")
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

		resource, err := apiClient.GetResourceByID(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}

		permissions, err := apiClient.GetPermissionsByResource(r.Context(), jwtInfo.TokenResponse.AccessToken, resource.ID)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}

		resourceIdentifier := r.FormValue("resourceIdentifier")

		renderError := func(message, errorField string) {
			bind := map[string]interface{}{
				"resource":                resource,
				"permissions":             permissions,
				"isSystemLevelResource":   resource.IsSystemLevelResource,
				"typedResourceIdentifier": resourceIdentifier,
				"error":                   message,
				"errorField":              errorField,
			}

			renderErr := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_resources_delete.html", bind)
			if renderErr != nil {
				httpHelper.InternalServerError(w, r, renderErr)
			}
		}

		// System-level resource protection: block deletion
		if resource.IsSystemLevelResource {
			renderError(i18n.T(r.Context(), "adminconsole.refusal.resource_delete.system_level"), "")
			return
		}

		if len(resourceIdentifier) == 0 {
			renderError(i18n.T(r.Context(), "adminconsole.refusal.resource_delete.identifier_required"), "resourceIdentifier")
			return
		}

		if resource.ResourceIdentifier != resourceIdentifier {
			renderError(i18n.T(r.Context(), "adminconsole.refusal.resource_delete.identifier_mismatch"), "resourceIdentifier")
			return
		}

		// Call API to delete the resource. A refusal (including an access refusal 403) is shown on
		// this form rather than leaving for /unauthorized or the 500 page (#1127 decision 18).
		err = apiClient.DeleteResource(r.Context(), jwtInfo.TokenResponse.AccessToken, resource.ID)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, fmt.Sprintf("/admin/resources/%v/delete", resource.ID))
				return
			}
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
				errorField := "resourceIdentifier"
				if render.IsAccessRefused(err) {
					errorField = ""
				}
				renderError(message, errorField)
			})
			return
		}

		http.Redirect(w, r, fmt.Sprintf("%v/admin/resources", baseURL), http.StatusFound)
	}
}
