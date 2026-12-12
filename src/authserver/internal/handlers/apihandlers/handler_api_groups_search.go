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

// groupsSearchDatabase is what the group search endpoint needs: one page of groups, their member
// counts and the permissions they carry.
type groupsSearchDatabase interface {
	groupMemberCounter
	GetAllGroupsPaginated(ctx context.Context, tx *sql.Tx, page int, pageSize int) ([]record.Group, int, error)
	GetGroupPermissionsByGroupIDs(ctx context.Context, tx *sql.Tx, groupIDs []int64) ([]record.GroupPermission, error)
	GetPermissionByID(ctx context.Context, tx *sql.Tx, permissionID int64) (*record.Permission, error)
}

// HandleGroupsSearchGet
// GET /api/v1/admin/groups/search?annotatePermissionId={permissionId}&page={page}&size={size}
// Returns paginated groups annotated with whether they have the specified permission.
func HandleGroupsSearchGet(
	database groupsSearchDatabase,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Parse and validate annotatePermissionId
		permStr := r.URL.Query().Get("annotatePermissionId")
		if permStr == "" {
			writeJSONError(w, "annotatePermissionId is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}
		permID, err := strconv.ParseInt(permStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid annotatePermissionId", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		// Ensure permission exists
		perm, err := database.GetPermissionByID(r.Context(), nil, permID)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting permission by ID for annotation"), "permission_id", permID)
			return
		}
		if perm == nil {
			writeJSONError(w, "Permission not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// Pagination params
		page := 1
		size := 10
		if v := r.URL.Query().Get("page"); v != "" {
			if p, parseErr := strconv.Atoi(v); parseErr == nil && p > 0 {
				page = p
			}
		}
		if v := r.URL.Query().Get("size"); v != "" {
			if s, parseErr := strconv.Atoi(v); parseErr == nil && s > 0 && s <= 200 {
				size = s
			}
		}

		// Fetch groups with server-side pagination
		groups, total, err := database.GetAllGroupsPaginated(r.Context(), nil, page, size)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting groups paginated"), "page", page, "size", size)
			return
		}

		annotated := make([]api.GroupWithPermissionResponse, 0, len(groups))

		if len(groups) > 0 {
			// Build list of group IDs
			groupIDs := make([]int64, len(groups))
			for i := range groups {
				groupIDs[i] = groups[i].ID
			}

			// Load permissions for all groups in batch
			gp, err := database.GetGroupPermissionsByGroupIDs(r.Context(), nil, groupIDs)
			if err != nil {
				writeInternalServerError(w, r, errs.Wrap(err, "database error getting group permissions by group IDs"), "group_count", len(groupIDs))
				return
			}

			// Map groupId -> has permID
			hasPerm := make(map[int64]bool, len(groupIDs))
			for _, g := range gp {
				if g.PermissionID == permID {
					hasPerm[g.GroupID] = true
				}
			}

			memberCounts, clientMemberCounts, err := countGroupMembers(r.Context(), database, groups)
			if err != nil {
				writeInternalServerError(w, r, err)
				return
			}

			// Build annotated responses with user and client member counts for the returned page.
			for i := range groups {
				gr := apimapping.ToGroupResponse(&groups[i], memberCounts[groups[i].ID], clientMemberCounts[groups[i].ID])
				if gr == nil {
					continue
				}
				annotated = append(annotated, api.GroupWithPermissionResponse{
					GroupResponse: *gr,
					HasPermission: hasPerm[groups[i].ID],
				})
			}
		}

		resp := api.SearchGroupsWithPermissionAnnotationResponse{
			Groups: annotated,
			Total:  total,
			Page:   page,
			Size:   size,
		}
		writeJSON(w, r, http.StatusOK, resp)
	}
}
