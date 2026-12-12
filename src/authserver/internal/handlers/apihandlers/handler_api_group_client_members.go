package apihandlers

import (
	"context"
	"database/sql"
	"net/http"
	"strconv"

	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
)

// groupClientMembersReadDatabase is what GET /api/v1/admin/groups/{id}/client-members needs: the
// group row and its paged client members (#1120 decision 7).
type groupClientMembersReadDatabase interface {
	GetGroupByID(ctx context.Context, tx *sql.Tx, groupID int64) (*record.Group, error)
	GetGroupClientMembersPaginated(ctx context.Context, tx *sql.Tx, groupID int64, page int, pageSize int) ([]record.Client, int, error)
}

// HandleGroupClientMembersGet - GET /api/v1/admin/groups/{id}/client-members
func HandleGroupClientMembersGet(database groupClientMembersReadDatabase) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("id")
		if idStr == "" {
			writeJSONError(w, "Group ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid group ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		group, err := database.GetGroupByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting group by ID for client members"), "group_id", id)
			return
		}
		if group == nil {
			writeJSONError(w, "Group not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		page := 1
		if pageStr := r.URL.Query().Get("page"); pageStr != "" {
			if p, parseErr := strconv.Atoi(pageStr); parseErr == nil && p > 0 {
				page = p
			}
		}

		size := 10
		if sizeStr := r.URL.Query().Get("size"); sizeStr != "" {
			if s, parseErr := strconv.Atoi(sizeStr); parseErr == nil && s > 0 && s <= 200 {
				size = s
			}
		}

		clients, total, err := database.GetGroupClientMembersPaginated(r.Context(), nil, group.ID, page, size)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting group client members paginated"), "group_id", group.ID, "page", page, "size", size)
			return
		}

		writeJSON(w, r, http.StatusOK, api.GetGroupClientMembersResponse{
			Members: apimapping.ToClientResponses(r.Context(), clients),
			Total:   total,
			Page:    page,
			Size:    size,
		})
	}
}
