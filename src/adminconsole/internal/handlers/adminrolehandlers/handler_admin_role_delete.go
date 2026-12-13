package adminrolehandlers

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
)

// roleDeleteGetAPI is what the role delete page GET needs: the role with callerCan.
type roleDeleteGetAPI interface {
	GetRole(ctx context.Context, accessToken string, roleID int64) (*api.GetRoleResponse, error)
}

// roleDeletePostAPI is what the role delete page POST needs: the role with callerCan and the
// delete.
type roleDeletePostAPI interface {
	DeleteRole(ctx context.Context, accessToken string, roleID int64, expectedUserCount, expectedGroupCount, expectedClientCount int) error
	GetRole(ctx context.Context, accessToken string, roleID int64) (*api.GetRoleResponse, error)
}

func HandleDeleteGet(
	httpHelper HTTPHelper,
	apiClient roleDeleteGetAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("roleId")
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

		roleResp, err := apiClient.GetRole(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if roleResp == nil {
			httpHelper.NotFound(w, r)
			return
		}
		role := &roleResp.Role

		bind := map[string]interface{}{
			"role":           role,
			"callerCan":      roleResp.CallerCan,
			"userCount":      role.UserCount,
			"groupCount":     role.GroupCount,
			"clientCount":    role.ClientCount,
			"roleIdentifier": "",
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_roles_delete.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func HandleDeletePost(
	httpHelper HTTPHelper,
	apiClient roleDeletePostAPI,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("roleId")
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

		roleResp, err := apiClient.GetRole(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if roleResp == nil {
			httpHelper.NotFound(w, r)
			return
		}
		role := &roleResp.Role

		typedIdentifier := r.FormValue("roleIdentifier")

		expectedUsers, okUsers := parseNonNegativeCount(r.FormValue("expectedUserCount"))
		expectedGroups, okGroups := parseNonNegativeCount(r.FormValue("expectedGroupCount"))
		expectedClients, okClients := parseNonNegativeCount(r.FormValue("expectedClientCount"))
		countsValid := okUsers && okGroups && okClients

		shownUsers, shownGroups, shownClients := role.UserCount, role.GroupCount, role.ClientCount
		if countsValid {
			shownUsers, shownGroups, shownClients = expectedUsers, expectedGroups, expectedClients
		}

		renderError := func(users, groups, clients int, message, errorField string) {
			bind := map[string]interface{}{
				"role":           role,
				"callerCan":      roleResp.CallerCan,
				"userCount":      users,
				"groupCount":     groups,
				"clientCount":    clients,
				"roleIdentifier": typedIdentifier,
				"error":          message,
				"errorField":     errorField,
			}

			renderErr := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_roles_delete.html", bind)
			if renderErr != nil {
				httpHelper.InternalServerError(w, r, renderErr)
			}
		}

		if len(typedIdentifier) == 0 {
			renderError(shownUsers, shownGroups, shownClients,
				i18n.T(r.Context(), "adminconsole.refusal.role_delete.identifier_required"),
				"roleIdentifier")
			return
		}

		if role.RoleIdentifier != typedIdentifier {
			renderError(shownUsers, shownGroups, shownClients,
				i18n.T(r.Context(), "adminconsole.refusal.role_delete.identifier_mismatch"),
				"roleIdentifier")
			return
		}

		if !countsValid {
			renderError(role.UserCount, role.GroupCount, role.ClientCount,
				i18n.T(r.Context(), "adminconsole.admin_roles.delete.holders_changed"),
				"")
			return
		}

		// Send the three counts the page showed, not the fresh counts read above, so the auth
		// server refuses the delete with ROLE_HOLDERS_CHANGED when direct holders changed
		// meanwhile (#1117 decision 5).
		err = apiClient.DeleteRole(r.Context(), jwtInfo.TokenResponse.AccessToken, role.ID,
			expectedUsers, expectedGroups, expectedClients)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, fmt.Sprintf("/admin/roles/%v/delete", role.ID))
				return
			}
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
				var apiErr *apiclient.APIError
				if errors.As(err, &apiErr) && apiErr.Code == "ROLE_HOLDERS_CHANGED" {
					newUsers, newGroups, newClients := role.UserCount, role.GroupCount, role.ClientCount
					if apiErr.UserCount != nil {
						newUsers = *apiErr.UserCount
					}
					if apiErr.GroupCount != nil {
						newGroups = *apiErr.GroupCount
					}
					if apiErr.ClientCount != nil {
						newClients = *apiErr.ClientCount
					}
					renderError(newUsers, newGroups, newClients,
						i18n.T(r.Context(), "adminconsole.admin_roles.delete.holders_changed"),
						"")
					return
				}
				renderError(shownUsers, shownGroups, shownClients, message, "")
			})
			return
		}

		http.Redirect(w, r, fmt.Sprintf("%v/admin/roles", baseURL), http.StatusFound)
	}
}

func parseNonNegativeCount(raw string) (int, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, false
	}
	n, err := strconv.Atoi(trimmed)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}
