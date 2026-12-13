package adminuserhandlers

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"

	"github.com/leodip/goiabada/adminconsole/internal/pagination"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/sessionstore"
)

// userPermissionsGetAPI is what the user permissions page GET needs: the user with callerCan,
// their direct and effective permissions, and the names-only resource lookup when held (#1127 decisions 13, 14, #1121).
type userPermissionsGetAPI interface {
	GetLookupResources(ctx context.Context, accessToken string) ([]api.LookupResourceResponse, error)
	GetUser(ctx context.Context, accessToken string, userID int64) (*api.GetUserResponse, error)
	GetUserEffectivePermissions(ctx context.Context, accessToken string, userID int64, page, size int) (*api.GetEffectivePermissionsResponse, error)
	GetUserPermissions(ctx context.Context, accessToken string, userID int64) (*api.UserResponse, []api.PermissionResponse, error)
}

// userPermissionsPostAPI is what the user permissions save POST needs.
type userPermissionsPostAPI interface {
	UpdateUserPermissions(ctx context.Context, accessToken string, userID int64, request *api.UpdateUserPermissionsRequest) error
}

func HandlePermissionsGet(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient userPermissionsGetAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		// Get JWT info from context to extract access token
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}
		accessToken := jwtInfo.TokenResponse.AccessToken

		idStr := r.PathValue("userId")
		if len(idStr) == 0 {
			httpHelper.NotFound(w, r)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			httpHelper.NotFound(w, r)
			return
		}

		// Read the user's own envelope for callerCan beside the permissions read (#1127 decision 13).
		userResp, err := apiClient.GetUser(r.Context(), accessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if userResp == nil {
			httpHelper.NotFound(w, r)
			return
		}

		// Get user permissions via API
		user, userPermissions, err := apiClient.GetUserPermissions(r.Context(), accessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if user == nil {
			httpHelper.NotFound(w, r)
			return
		}

		const effectivePageSize = 10
		effectivePage := pagination.ParsePage(r.URL.Query().Get("effectivePage"))
		effectivePermissions, err := apiClient.GetUserEffectivePermissions(r.Context(), accessToken, id, effectivePage, effectivePageSize)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if clamped := pagination.ClampPage(effectivePermissions.Total, effectivePageSize, effectivePage); clamped != effectivePage {
			effectivePage = clamped
			effectivePermissions, err = apiClient.GetUserEffectivePermissions(r.Context(), accessToken, id, effectivePage, effectivePageSize)
			if err != nil {
				render.HandleAPIError(httpHelper, w, r, err)
				return
			}
		}

		listPage := r.URL.Query().Get("page")
		listQuery := r.URL.Query().Get("query")
		effectivePaginatorLink := "/admin/users/" + strconv.FormatInt(user.ID, 10) + "/permissions"
		linkParams := url.Values{}
		if listPage != "" {
			linkParams.Set("page", listPage)
		}
		if listQuery != "" {
			linkParams.Set("query", listQuery)
		}
		if encoded := linkParams.Encode(); encoded != "" {
			effectivePaginatorLink += "?" + encoded
		}

		// The permissions the user holds, in the order the tab lists them: by scope.
		granted := make([]grantedPermission, 0, len(userPermissions))
		for _, permission := range userPermissions {
			granted = append(granted, grantedPermission{
				ID:               permission.ID,
				Scope:            permission.Resource.ResourceIdentifier + ":" + permission.PermissionIdentifier,
				IsAdministrative: builtin.IsAdministrativePermission(permission.Resource.ResourceIdentifier, permission.PermissionIdentifier),
			})
		}
		sort.Slice(granted, func(i, j int) bool {
			return granted[i].Scope < granted[j].Scope
		})

		// Read the names-only resource lookup only when lookup.permissions is held (#1127 decision 14).
		resourceChoices := []render.Choice{}
		if jwtInfo.HasAbility(abilities.LookupPermissions) && jwtInfo.HasAbility(abilities.UsersAccessWrite) && userResp.CallerCan.Change {
			resources, resourcesErr := apiClient.GetLookupResources(r.Context(), accessToken)
			if resourcesErr != nil {
				render.HandleAPIError(httpHelper, w, r, resourcesErr)
				return
			}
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
			"user":                   user,
			"callerCan":              userResp.CallerCan,
			"granted":                granted,
			"effectivePermissions":   effectivePermissions,
			"effectivePaginator":     pagination.New(effectivePermissions.Total, effectivePageSize, effectivePage, 5),
			"effectivePaginatorLink": effectivePaginatorLink,
			"resources":              resourceChoices,
			"page":                   listPage,
			"query":                  listQuery,
			"savedSuccessfully":      savedSuccessfully,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_users_permissions.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func HandlePermissionsPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient userPermissionsPostAPI,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		// Get JWT info from context to extract access token
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.JSONError(w, r, reqctx.ErrNoJWTInfo)
			return
		}
		accessToken := jwtInfo.TokenResponse.AccessToken

		idStr := r.PathValue("userId")
		if len(idStr) == 0 {
			render.JSONNotFound(httpHelper, w, r)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			render.JSONNotFound(httpHelper, w, r)
			return
		}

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

		// Convert to API request format
		request := &api.UpdateUserPermissionsRequest{
			PermissionIDs:         data.AssignedPermissionsIDs,
			ExpectedPermissionIDs: data.ExpectedPermissionIDs,
		}

		// Update user permissions via API (includes validation and audit logging)
		err = apiClient.UpdateUserPermissions(r.Context(), accessToken, id, request)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpJSON(httpHelper, w, r, signIn, baseURL, fmt.Sprintf("/admin/users/%d/permissions", id))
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
