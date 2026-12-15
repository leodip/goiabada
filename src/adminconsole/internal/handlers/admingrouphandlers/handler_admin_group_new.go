package admingrouphandlers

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

		// A new group opens with both include switches on.
		bind := map[string]interface{}{
			"includeInAccessToken": true,
			"includeInIdToken":     true,
		}

		err := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_groups_new.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

// groupNewAPI is what the new group page needs: the one write it makes.
type groupNewAPI interface {
	CreateGroup(ctx context.Context, accessToken string, request *api.CreateGroupRequest) (*api.GroupResponse, error)
}

func HandleNewPost(
	httpHelper HTTPHelper,
	apiClient groupNewAPI,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		rawDescription := r.FormValue("description")
		draftDescription := render.NormalizeDescriptionLineEndings(rawDescription)

		// A refused group is drawn with every input as submitted, both switches included.
		renderError := func(message, errorField string) {
			bind := map[string]interface{}{
				"error":                message,
				"errorField":           errorField,
				"groupIdentifier":      r.FormValue("groupIdentifier"),
				"description":          draftDescription,
				"includeInAccessToken": r.FormValue("includeInAccessToken") == "on",
				"includeInIdToken":     r.FormValue("includeInIdToken") == "on",
			}

			err := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_groups_new.html", bind)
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
		groupIdentifier := strings.TrimSpace(r.FormValue("groupIdentifier"))
		description, _ := render.ResolveSubmittedDescription("", rawDescription)
		includeInIDToken := r.FormValue("includeInIdToken") == "on"
		includeInAccessToken := r.FormValue("includeInAccessToken") == "on"

		// Create API request
		createReq := &api.CreateGroupRequest{
			GroupIdentifier:      groupIdentifier,
			Description:          description,
			IncludeInIDToken:     includeInIDToken,
			IncludeInAccessToken: includeInAccessToken,
		}

		// Call API to create group
		_, err := apiClient.CreateGroup(r.Context(), jwtInfo.TokenResponse.AccessToken, createReq)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, "/admin/groups/new")
				return
			}
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
				renderError(message, render.ErrorField(err, groupErrorFields))
			})
			return
		}

		// Redirect on success
		http.Redirect(w, r, fmt.Sprintf("%v/admin/groups", baseURL), http.StatusFound)
	}
}
