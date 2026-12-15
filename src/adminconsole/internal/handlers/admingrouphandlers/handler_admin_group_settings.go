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

func expectedGroupSettingsFromResponse(group *api.GroupResponse) api.ExpectedGroupSettings {
	return api.ExpectedGroupSettings{
		GroupIdentifier:      group.GroupIdentifier,
		Description:          group.Description,
		IncludeInIDToken:     group.IncludeInIDToken,
		IncludeInAccessToken: group.IncludeInAccessToken,
	}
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

		expectedSettings, err := render.EncodeExpectedSettings(expectedGroupSettingsFromResponse(group))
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
			"groupId":              group.ID,
			"storedGroup":          group,
			"callerCan":            groupResp.CallerCan,
			"groupIdentifier":      group.GroupIdentifier,
			"description":          group.Description,
			"includeInIdToken":     group.IncludeInIDToken,
			"includeInAccessToken": group.IncludeInAccessToken,
			"expectedSettings":     expectedSettings,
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

		pagePath := fmt.Sprintf("/admin/groups/%v/settings", id)

		// The group as stored, which a refused save is drawn with: the page title and the original
		// identifier the rename question compares against stand for the group as it is, so the same
		// rename attempted again is asked again (#562 decision 6).
		groupResp, err := apiClient.GetGroup(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, pagePath)
				return
			}
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if groupResp == nil {
			httpHelper.NotFound(w, r)
			return
		}
		group := &groupResp.Group

		if err = r.ParseForm(); err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		renderStoredWithError := func(resp *api.GetGroupResponse, message string) {
			current := &resp.Group
			freshExpected, encodeErr := render.EncodeExpectedSettings(expectedGroupSettingsFromResponse(current))
			if encodeErr != nil {
				httpHelper.InternalServerError(w, r, encodeErr)
				return
			}
			bind := map[string]interface{}{
				"groupId":              current.ID,
				"storedGroup":          current,
				"callerCan":            resp.CallerCan,
				"groupIdentifier":      current.GroupIdentifier,
				"description":          current.Description,
				"includeInIdToken":     current.IncludeInIDToken,
				"includeInAccessToken": current.IncludeInAccessToken,
				"expectedSettings":     freshExpected,
				"error":                message,
				"errorField":           "",
			}
			if renderErr := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_groups_settings.html", bind); renderErr != nil {
				httpHelper.InternalServerError(w, r, renderErr)
			}
		}

		expected, expectedOK := render.DecodeExpectedGroupSettings(r.PostForm["expectedSettings"])
		descValues := r.PostForm["description"]
		if !expectedOK || len(descValues) != 1 {
			// Refuse missing, repeated, query-only, malformed, or pre-upgrade form baselines
			// locally without writing, showing current authorized settings for review (#1202
			// decision 7).
			renderStoredWithError(groupResp, render.StaleSettingsFormMessage(r.Context()))
			return
		}

		// Parse form data from POST body only (no query fallback).
		groupIdentifier := strings.TrimSpace(r.PostFormValue("groupIdentifier"))
		rawDescription := descValues[0]
		resolvedDescription, _ := render.ResolveSubmittedDescription(expected.Description, rawDescription)
		draftDescription := render.NormalizeDescriptionLineEndings(rawDescription)
		includeInIDToken := r.PostFormValue("includeInIdToken") == "on"
		includeInAccessToken := r.PostFormValue("includeInAccessToken") == "on"

		originalExpectedSettings, err := render.EncodeExpectedSettings(expected)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		renderError := func(message, errorField string) {
			bind := map[string]interface{}{
				"groupId":              group.ID,
				"storedGroup":          group,
				"callerCan":            groupResp.CallerCan,
				"groupIdentifier":      groupIdentifier,
				"description":          draftDescription,
				"includeInIdToken":     includeInIDToken,
				"includeInAccessToken": includeInAccessToken,
				"expectedSettings":     originalExpectedSettings,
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
			ExpectedSettings:     &expected,
		}

		// Call API to update group
		_, err = apiClient.UpdateGroup(r.Context(), jwtInfo.TokenResponse.AccessToken, id, updateReq)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, pagePath)
				return
			}
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
				if render.IsConcurrentUpdate(err) {
					// Reload fresh stored state and edit permissions after a concurrent-update
					// conflict so the administrator reviews current values before reapplying (#1202
					// decision 7).
					freshResp, reloadErr := apiClient.GetGroup(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
					if reloadErr != nil {
						if render.IsStepUpRequired(reloadErr) {
							render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, pagePath)
							return
						}
						render.HandleAPIError(httpHelper, w, r, reloadErr)
						return
					}
					if freshResp == nil {
						httpHelper.NotFound(w, r)
						return
					}
					renderStoredWithError(freshResp, message)
					return
				}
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
