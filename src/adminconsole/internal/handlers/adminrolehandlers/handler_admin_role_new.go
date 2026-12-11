package adminrolehandlers

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/sessionstore"
)

func HandleNewGet(
	httpHelper HTTPHelper,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		bind := map[string]interface{}{}

		err := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_roles_new.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

// roleNewAPI is what the new role page needs: the one write it makes.
type roleNewAPI interface {
	CreateRole(ctx context.Context, accessToken string, request *api.CreateRoleRequest) (*api.RoleResponse, error)
}

func HandleNewPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient roleNewAPI,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		renderError := func(message, errorField string) {
			bind := map[string]interface{}{
				"error":          message,
				"errorField":     errorField,
				"roleIdentifier": r.FormValue("roleIdentifier"),
				"description":    r.FormValue("description"),
			}

			err := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_roles_new.html", bind)
			if err != nil {
				httpHelper.InternalServerError(w, r, err)
			}
		}

		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		roleIdentifier := strings.TrimSpace(r.FormValue("roleIdentifier"))
		description := strings.TrimSpace(r.FormValue("description"))

		createReq := &api.CreateRoleRequest{
			RoleIdentifier: roleIdentifier,
			Description:    description,
		}

		created, err := apiClient.CreateRole(r.Context(), jwtInfo.TokenResponse.AccessToken, createReq)
		if err != nil {
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
				renderError(message, render.ErrorField(err, roleErrorFields))
			})
			return
		}

		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		// Opens the Details tab until the Permissions tab lands (slice 7 moves this redirect to
		// /permissions).
		pagePath := fmt.Sprintf("/admin/roles/%v/details", created.ID)
		sess.SetFlash(pagePath, "roleCreated", "true")
		err = httpSession.Save(r, w, sess)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		http.Redirect(w, r, baseURL+pagePath, http.StatusFound)
	}
}
