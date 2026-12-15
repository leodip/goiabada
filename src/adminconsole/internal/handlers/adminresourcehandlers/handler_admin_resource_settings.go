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

func expectedResourceSettingsFromResponse(resource *api.ResourceResponse) api.ExpectedResourceSettings {
	return api.ExpectedResourceSettings{
		ResourceIdentifier: resource.ResourceIdentifier,
		Description:        resource.Description,
	}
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
		if resource == nil {
			httpHelper.NotFound(w, r)
			return
		}

		expectedSettings, err := render.EncodeExpectedSettings(expectedResourceSettingsFromResponse(resource))
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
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
			"isSystemLevelResource": resource.IsSystemLevelResource,
			"expectedSettings":      expectedSettings,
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

		pagePath := fmt.Sprintf("/admin/resources/%v/settings", id)

		// The resource as stored: whether it is system-level, and what a refused save is drawn with,
		// the page title and the original identifier the rename question compares against standing
		// for the resource as it is, so the same rename attempted again is asked again (#562
		// decision 6).
		resource, err := apiClient.GetResourceByID(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, pagePath)
				return
			}
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if resource == nil {
			httpHelper.NotFound(w, r)
			return
		}
		isSystemLevelResource := resource.IsSystemLevelResource

		if err = r.ParseForm(); err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		renderStoredWithError := func(current *api.ResourceResponse, message string) {
			freshExpected, encodeErr := render.EncodeExpectedSettings(expectedResourceSettingsFromResponse(current))
			if encodeErr != nil {
				httpHelper.InternalServerError(w, r, encodeErr)
				return
			}
			bind := map[string]interface{}{
				"resourceId":            current.ID,
				"storedResource":        current,
				"resourceIdentifier":    current.ResourceIdentifier,
				"description":           current.Description,
				"isSystemLevelResource": current.IsSystemLevelResource,
				"expectedSettings":      freshExpected,
				"error":                 message,
				"errorField":            "",
			}
			if renderErr := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_resources_settings.html", bind); renderErr != nil {
				httpHelper.InternalServerError(w, r, renderErr)
			}
		}

		expected, expectedOK := render.DecodeExpectedResourceSettings(r.PostForm["expectedSettings"])
		descValues := r.PostForm["description"]
		if !expectedOK || len(descValues) != 1 {
			// Refuse missing, repeated, query-only, malformed, or pre-upgrade form baselines
			// locally without writing, showing current authorized settings for review (#1202
			// decision 7).
			renderStoredWithError(resource, render.StaleSettingsFormMessage(r.Context()))
			return
		}

		// Parse form data from POST body only (no query fallback).
		resourceIdentifier := r.PostFormValue("resourceIdentifier")
		rawDescription := descValues[0]
		resolvedDescription, _ := render.ResolveSubmittedDescription(expected.Description, rawDescription)
		draftDescription := render.NormalizeDescriptionLineEndings(rawDescription)

		originalExpectedSettings, err := render.EncodeExpectedSettings(expected)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		renderError := func(message, errorField string) {
			bind := map[string]interface{}{
				"resourceId":            id,
				"storedResource":        resource,
				"resourceIdentifier":    resourceIdentifier,
				"description":           draftDescription,
				"isSystemLevelResource": isSystemLevelResource,
				"expectedSettings":      originalExpectedSettings,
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
			ExpectedSettings:   &expected,
		}

		// Call API
		_, err = apiClient.UpdateResource(r.Context(), jwtInfo.TokenResponse.AccessToken, id, req)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, pagePath)
				return
			}
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
				if render.IsConcurrentUpdate(err) {
					// Reload fresh stored state after a concurrent-update conflict so the
					// administrator reviews current values before reapplying (#1202 decision 7).
					freshResource, reloadErr := apiClient.GetResourceByID(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
					if reloadErr != nil {
						if render.IsStepUpRequired(reloadErr) {
							render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, pagePath)
							return
						}
						render.HandleAPIError(httpHelper, w, r, reloadErr)
						return
					}
					if freshResource == nil {
						httpHelper.NotFound(w, r)
						return
					}
					renderStoredWithError(freshResource, message)
					return
				}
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
