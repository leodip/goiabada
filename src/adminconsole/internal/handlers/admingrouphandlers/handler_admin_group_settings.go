package admingrouphandlers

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

// groupSettingsGetAPI is what the group settings page GET needs: the group with callerCan.
type groupSettingsGetAPI interface {
	GetGroup(ctx context.Context, accessToken string, groupID int64) (*api.GetGroupResponse, error)
}

// groupSettingsPostAPI is what the group settings page POST needs: the group with callerCan and
// the write.
type groupSettingsPostAPI interface {
	GetGroup(ctx context.Context, accessToken string, groupID int64) (*api.GetGroupResponse, error)
	UpdateGroup(ctx context.Context, accessToken string, groupID int64, request *api.UpdateGroupRequest) (*api.GroupResponse, error)
}

func HandleSettingsGet(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient groupSettingsGetAPI,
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

		groupResp, err := apiClient.GetGroup(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if groupResp == nil {
			httpHelper.NotFound(w, r)
			return
		}
		group := &groupResp.Group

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
			"groupId":              group.ID,
			"storedGroup":          group,
			"callerCan":            groupResp.CallerCan,
			"groupIdentifier":      group.GroupIdentifier,
			"description":          group.Description,
			"includeInIdToken":     group.IncludeInIDToken,
			"includeInAccessToken": group.IncludeInAccessToken,
			"savedSuccessfully":    savedSuccessfully,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_groups_settings.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func HandleSettingsPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient groupSettingsPostAPI,
	signIn render.StepUpPreparer,
	baseURL string,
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

		// The group as stored, which a refused save is drawn with: the page title and the original
		// identifier the rename question compares against stand for the group as it is, so the same
		// rename attempted again is asked again (#562 decision 6).
		groupResp, err := apiClient.GetGroup(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if groupResp == nil {
			httpHelper.NotFound(w, r)
			return
		}
		group := &groupResp.Group

		// Parse form data
		groupIdentifier := strings.TrimSpace(r.FormValue("groupIdentifier"))
		rawDescription := r.FormValue("description")
		resolvedDescription, _ := render.ResolveSubmittedDescription(group.Description, rawDescription)
		draftDescription := render.NormalizeDescriptionLineEndings(rawDescription)
		includeInIDToken := r.FormValue("includeInIdToken") == "on"
		includeInAccessToken := r.FormValue("includeInAccessToken") == "on"

		renderError := func(message, errorField string) {
			bind := map[string]interface{}{
				"groupId":              group.ID,
				"storedGroup":          group,
				"callerCan":            groupResp.CallerCan,
				"groupIdentifier":      groupIdentifier,
				"description":          draftDescription,
				"includeInIdToken":     includeInIDToken,
				"includeInAccessToken": includeInAccessToken,
				"error":                message,
				"errorField":           errorField,
			}

			renderErr := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_groups_settings.html", bind)
			if renderErr != nil {
				httpHelper.InternalServerError(w, r, renderErr)
			}
		}

		// Create API request
		updateReq := &api.UpdateGroupRequest{
			GroupIdentifier:      groupIdentifier,
			Description:          resolvedDescription,
			IncludeInIDToken:     includeInIDToken,
			IncludeInAccessToken: includeInAccessToken,
		}

		pagePath := fmt.Sprintf("/admin/groups/%v/settings", id)

		// Call API to update group
		_, err = apiClient.UpdateGroup(r.Context(), jwtInfo.TokenResponse.AccessToken, id, updateReq)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, pagePath)
				return
			}
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
				renderError(message, render.ErrorField(err, groupErrorFields))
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
