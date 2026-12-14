package adminresourcehandlers

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/sessionstore"
)

// resourceSettingsGetAPI is what the resource settings page GET needs: the resource read.
type resourceSettingsGetAPI interface {
	GetResourceByID(ctx context.Context, accessToken string, resourceID int64) (*api.ResourceResponse, error)
}

// resourceSettingsPostAPI is what the resource settings page POST needs: the resource, and the
// write.
type resourceSettingsPostAPI interface {
	GetResourceByID(ctx context.Context, accessToken string, resourceID int64) (*api.ResourceResponse, error)
	UpdateResource(ctx context.Context, accessToken string, resourceID int64, request *api.UpdateResourceRequest) (*api.ResourceResponse, error)
}

func HandleSettingsGet(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient resourceSettingsGetAPI,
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
			"resourceId":            resource.ID,
			"storedResource":        resource,
			"resourceIdentifier":    resource.ResourceIdentifier,
			"description":           resource.Description,
			"multilineDescription":  render.UseMultilineDescription(resource.Description, resource.Description),
			"isSystemLevelResource": resource.IsSystemLevelResource,
			"savedSuccessfully":     savedSuccessfully,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_resources_settings.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func HandleSettingsPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient resourceSettingsPostAPI,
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

		// The resource as stored: whether it is system-level, and what a refused save is drawn with,
		// the page title and the original identifier the rename question compares against standing
		// for the resource as it is, so the same rename attempted again is asked again (#562
		// decision 6).
		resource, err := apiClient.GetResourceByID(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		isSystemLevelResource := resource.IsSystemLevelResource

		resourceIdentifier := r.FormValue("resourceIdentifier")
		rawDescription := r.FormValue("description")
		resolvedDescription, _ := render.ResolveSubmittedDescription(resource.Description, rawDescription)
		draftDescription := render.NormalizeDescriptionLineEndings(rawDescription)

		renderError := func(message, errorField string) {
			bind := map[string]interface{}{
				"resourceId":            id,
				"storedResource":        resource,
				"resourceIdentifier":    resourceIdentifier,
				"description":           draftDescription,
				"multilineDescription":  render.UseMultilineDescription(resource.Description, draftDescription),
				"isSystemLevelResource": isSystemLevelResource,
				"error":                 message,
				"errorField":            errorField,
			}

			renderErr := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_resources_settings.html", bind)
			if renderErr != nil {
				httpHelper.InternalServerError(w, r, renderErr)
			}
		}

		// Build API request
		req := &api.UpdateResourceRequest{
			ResourceIdentifier: strings.TrimSpace(resourceIdentifier),
			Description:        resolvedDescription,
		}

		pagePath := fmt.Sprintf("/admin/resources/%v/settings", id)

		// Call API
		_, err = apiClient.UpdateResource(r.Context(), jwtInfo.TokenResponse.AccessToken, id, req)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, pagePath)
				return
			}
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
				renderError(message, render.ErrorField(err, resourceErrorFields))
			})
			return
		}

		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		sess.SetFlash(pagePath, "savedSuccessfully", "true")
		err = httpSession.Save(r, w, sess)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		http.Redirect(w, r, baseURL+pagePath, http.StatusFound)
	}
}
