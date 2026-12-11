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

// permissionRolesDatabase is what the roles-with-permission endpoint needs: the permission, one
// page of the roles containing it, and each role's direct holder counts.
type permissionRolesDatabase interface {
	GetPermissionByID(ctx context.Context, tx *sql.Tx, permissionID int64) (*record.Permission, error)
	GetRolesByPermissionIDPaginated(ctx context.Context, tx *sql.Tx, permissionID int64, page int, pageSize int) ([]record.Role, int, error)
	GetRoleVisibleClientsByRoleIDs(ctx context.Context, tx *sql.Tx, roleIDs []int64) ([]record.RoleVisibleClient, error)
	CountHoldersPerRole(ctx context.Context, tx *sql.Tx) (map[int64]record.RoleHolderCounts, error)
}

func HandlePermissionRolesGet(database permissionRolesDatabase) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("id")
		if idStr == "" {
			writeJSONError(w, "Permission ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}
		permissionID, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid permission ID format", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		perm, err := database.GetPermissionByID(r.Context(), nil, permissionID)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "error getting permission by ID for roles listing"), "permission_id", permissionID)
			return
		}
		if perm == nil {
			writeJSONError(w, "Permission not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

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

		roles, total, err := database.GetRolesByPermissionIDPaginated(r.Context(), nil, permissionID, page, size)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "error getting roles by permission paginated"), "permission_id", permissionID, "page", page, "size", size)
			return
		}

		var counts map[int64]record.RoleHolderCounts
		var visibleClientIDs map[int64][]int64
		if len(roles) > 0 {
			counts, err = database.CountHoldersPerRole(r.Context(), nil)
			if err != nil {
				writeInternalServerError(w, r, errs.Wrap(err, "error counting holders per role"), "permission_id", permissionID)
				return
			}
			visibleClientIDs, err = loadRoleVisibleClientIDsByRoleID(r.Context(), database, roles)
			if err != nil {
				writeInternalServerError(w, r, err, "permission_id", permissionID)
				return
			}
		}

		writeJSON(w, r, http.StatusOK, api.GetRolesByPermissionResponse{
			Roles: apimapping.ToRoleResponses(roles, counts, visibleClientIDs),
			Total: total,
			Page:  page,
			Size:  size,
		})
	}
}
