package admingrouphandlers

import (
	"context"
	"net/http"
	"strconv"

	"github.com/leodip/goiabada/adminconsole/internal/pagination"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
)

// groupMembersAPI is what the group members page needs: the group with callerCan, and its members.
type groupMembersAPI interface {
	GetGroup(ctx context.Context, accessToken string, groupID int64) (*api.GetGroupResponse, error)
	GetGroupMembers(ctx context.Context, accessToken string, groupID int64, page, size int) ([]api.UserResponse, int, error)
}

func HandleMembersGet(
	httpHelper HTTPHelper,
	apiClient groupMembersAPI,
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

		// Get group details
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

		pageInt := pagination.ParsePage(r.URL.Query().Get("page"))

		const pageSize = 10
		users, total, err := apiClient.GetGroupMembers(r.Context(), jwtInfo.TokenResponse.AccessToken, group.ID, pageInt, pageSize)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}

		// A page past the last one is only visible once the total has come back.
		// Ask again at the last page rather than render an empty list under a bar
		// that highlights a full one (#305).
		if clamped := pagination.ClampPage(total, pageSize, pageInt); clamped != pageInt {
			pageInt = clamped
			users, total, err = apiClient.GetGroupMembers(r.Context(), jwtInfo.TokenResponse.AccessToken, group.ID, pageInt, pageSize)
			if err != nil {
				render.HandleAPIError(httpHelper, w, r, err)
				return
			}
		}

		pageResult := PageResult{
			Page:     pageInt,
			PageSize: pageSize,
			Total:    total,
			Users:    users,
		}

		p := pagination.New(total, pageSize, pageInt, 5)

		bind := map[string]interface{}{
			"groupId":         group.ID,
			"groupIdentifier": group.GroupIdentifier,
			"callerCan":       groupResp.CallerCan,
			"pageResult":      pageResult,
			"paginator":       p,
			"description":     group.Description,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_groups_members.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}
