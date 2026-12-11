package adminrolehandlers

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/leodip/goiabada/adminconsole/internal/pagination"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
)

// rolesAPI is what the roles list needs: the one read it filters and pages.
type rolesAPI interface {
	GetAllRoles(ctx context.Context, accessToken string) ([]api.RoleResponse, error)
}

func HandleListGet(
	httpHelper HTTPHelper,
	apiClient rolesAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		pageInt := pagination.ParsePage(r.URL.Query().Get("page"))
		query := strings.TrimSpace(r.URL.Query().Get("query"))

		const pageSize = 10

		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		allRoles, err := apiClient.GetAllRoles(r.Context(), jwtInfo.TokenResponse.AccessToken)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}

		matched := filterRoles(allRoles, query)
		total := len(matched)

		// The Admin API returns all roles at once, so clamping and slicing happen here. Clamping
		// bounds pageInt to the page count, and the two guards below hold the slice expression
		// in range regardless (#305, #1117 decision 12).
		pageInt = pagination.ClampPage(total, pageSize, pageInt)

		start := (pageInt - 1) * pageSize
		if start > total {
			start = total
		}
		end := start + pageSize
		if end > total {
			end = total
		}
		pageRoles := matched[start:end]

		pageResult := PageResult{
			Page:     pageInt,
			PageSize: pageSize,
			Total:    total,
			Query:    query,
			Roles:    pageRoles,
		}

		p := pagination.New(total, pageSize, pageInt, 5)

		bind := map[string]interface{}{
			"pageResult":    pageResult,
			"paginator":     p,
			"paginatorLink": rolesListLink(query),
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_roles.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func filterRoles(roles []api.RoleResponse, query string) []api.RoleResponse {
	if query == "" {
		return roles
	}
	needle := strings.ToLower(query)
	matched := make([]api.RoleResponse, 0, len(roles))
	for _, role := range roles {
		if strings.Contains(strings.ToLower(role.RoleIdentifier), needle) ||
			strings.Contains(strings.ToLower(role.Description), needle) {
			matched = append(matched, role)
		}
	}
	return matched
}

// rolesListLink is the list's address for a search, the base the paginator adds each page to.
func rolesListLink(query string) string {
	const path = "/admin/roles"
	if query == "" {
		return path
	}
	return path + "?" + url.Values{"query": {query}}.Encode()
}
