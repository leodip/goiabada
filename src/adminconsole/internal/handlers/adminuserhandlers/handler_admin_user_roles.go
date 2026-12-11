package adminuserhandlers

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"strconv"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/sessionstore"
)

// userRolesAPI is what the user Roles tab needs: the roles to choose from, and the user's own
// direct role set.
type userRolesAPI interface {
	GetAllRoles(ctx context.Context, accessToken string) ([]api.RoleResponse, error)
	GetUserRoles(ctx context.Context, accessToken string, userID int64) (*api.UserResponse, []api.RoleResponse, error)
	UpdateUserRoles(ctx context.Context, accessToken string, userID int64, request *api.UpdateUserRolesRequest) error
}

func HandleRolesGet(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient userRolesAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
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

		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}
		accessToken := jwtInfo.TokenResponse.AccessToken

		user, userRoles, err := apiClient.GetUserRoles(r.Context(), accessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if user == nil {
			httpHelper.NotFound(w, r)
			return
		}

		assigned := make([]assignedRole, 0, len(userRoles))
		for _, role := range userRoles {
			assigned = append(assigned, assignedRole{
				ID:             role.ID,
				RoleIdentifier: role.RoleIdentifier,
			})
		}
		sort.Slice(assigned, func(i, j int) bool {
			return assigned[i].RoleIdentifier < assigned[j].RoleIdentifier
		})

		allRoles, err := apiClient.GetAllRoles(r.Context(), accessToken)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		sort.Slice(allRoles, func(i, j int) bool {
			return allRoles[i].RoleIdentifier < allRoles[j].RoleIdentifier
		})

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
			"user":              user,
			"roles":             assigned,
			"roleChoices":       render.RoleChoices(allRoles),
			"page":              r.URL.Query().Get("page"),
			"query":             r.URL.Query().Get("query"),
			"savedSuccessfully": savedSuccessfully,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_users_roles.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func HandleRolesPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient userRolesAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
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

		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.JSONError(w, r, reqctx.ErrNoJWTInfo)
			return
		}
		accessToken := jwtInfo.TokenResponse.AccessToken

		body, err := io.ReadAll(r.Body)
		if err != nil {
			render.JSONBadRequestBody(httpHelper, w, r)
			return
		}

		var data RolesPostInput
		err = json.Unmarshal(body, &data)
		if err != nil {
			render.JSONBadRequestBody(httpHelper, w, r)
			return
		}

		request := &api.UpdateUserRolesRequest{
			RoleIDs:         data.RoleIDs,
			ExpectedRoleIDs: data.ExpectedRoleIDs,
		}

		err = apiClient.UpdateUserRoles(r.Context(), accessToken, id, request)
		if err != nil {
			render.HandleHolderRolesSaveError(httpHelper, w, r, err, data.RoleIDs, data.RoleIdentifiers,
				func() (bool, error) {
					user, _, getErr := apiClient.GetUserRoles(r.Context(), accessToken, id)
					return user != nil, getErr
				},
				func() ([]api.RoleResponse, error) {
					return apiClient.GetAllRoles(r.Context(), accessToken)
				},
			)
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
