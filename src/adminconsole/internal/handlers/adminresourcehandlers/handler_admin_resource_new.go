package adminresourcehandlers

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
)

func HandleNewGet(
	httpHelper HTTPHelper,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		bind := map[string]interface{}{}

		err := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_resources_new.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

// resourceNewAPI is what the new resource page needs: the one write it makes.
type resourceNewAPI interface {
	CreateResource(ctx context.Context, accessToken string, request *api.CreateResourceRequest) (*api.ResourceResponse, error)
}

func HandleNewPost(
	httpHelper HTTPHelper,
	apiClient resourceNewAPI,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		rawDescription := r.FormValue("description")
		draftDescription := render.NormalizeDescriptionLineEndings(rawDescription)

		renderError := func(message, errorField string) {
			bind := map[string]interface{}{
				"error":              message,
				"errorField":         errorField,
				"resourceIdentifier": r.FormValue("resourceIdentifier"),
				"description":        draftDescription,
			}

			err := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_resources_new.html", bind)
			if err != nil {
				httpHelper.InternalServerError(w, r, err)
			}
		}

		// Get JWT info from context to extract access token
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		// Parse form data
		resourceIdentifier := strings.TrimSpace(r.FormValue("resourceIdentifier"))
		description, _ := render.ResolveSubmittedDescription("", rawDescription)

		// Build API request and call authserver
		req := &api.CreateResourceRequest{
			ResourceIdentifier: resourceIdentifier,
			Description:        description,
		}

		_, err := apiClient.CreateResource(r.Context(), jwtInfo.TokenResponse.AccessToken, req)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, "/admin/resources/new")
				return
			}
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
				renderError(message, render.ErrorField(err, resourceErrorFields))
			})
			return
		}

		http.Redirect(w, r, fmt.Sprintf("%v/admin/resources", baseURL), http.StatusFound)
	}
}
