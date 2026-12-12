package apihandlers

import (
	"context"
	"database/sql"
	"net/http"
	"strconv"

	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/middleware"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
)

type permissionHoldersDatabase interface {
	GetPermissionByID(ctx context.Context, tx *sql.Tx, permissionID int64) (*record.Permission, error)
	GetPermissionUserAndGroupHoldersPaginated(ctx context.Context, tx *sql.Tx, permissionID int64, page int, pageSize int) ([]record.Holder, int, error)
	GetPermissionClientHoldersPaginated(ctx context.Context, tx *sql.Tx, permissionID int64, page int, pageSize int) ([]record.Holder, int, error)
}

func HandlePermissionHoldersGet(database permissionHoldersDatabase) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		canUsersAndGroups := callerHasAbility(r, abilities.UsersAccessRead)
		canClients := callerHasAbility(r, abilities.ClientsRead)
		if !canUsersAndGroups && !canClients {
			w.Header().Set("WWW-Authenticate", middleware.InsufficientScopeChallenge(r.Context(), "Insufficient scope", ""))
			writeJSONError(w, "Insufficient scope", "INSUFFICIENT_SCOPE", http.StatusForbidden)
			return
		}

		idStr := r.PathValue("id")
		if idStr == "" {
			writeJSONError(w, "Permission ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}
		permissionID, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid permission ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		perm, err := database.GetPermissionByID(r.Context(), nil, permissionID)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting permission by ID for holders"), "permission_id", permissionID)
			return
		}
		if perm == nil {
			writeJSONError(w, "Permission not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		usersPage, clientsPage, size := parseHoldersPagination(r)

		var resp api.GetHoldersResponse
		if canUsersAndGroups {
			holders, total, qErr := database.GetPermissionUserAndGroupHoldersPaginated(r.Context(), nil, perm.ID, usersPage, size)
			if qErr != nil {
				writeInternalServerError(w, r, errs.Wrap(qErr, "database error getting permission user and group holders"), "permission_id", perm.ID, "page", usersPage, "size", size)
				return
			}
			resp.UsersAndGroups = &api.HolderPartResponse{
				Holders: apimapping.ToHolderResponses(holders),
				Total:   total,
				Page:    usersPage,
				Size:    size,
			}
		}

		if canClients {
			holders, total, qErr := database.GetPermissionClientHoldersPaginated(r.Context(), nil, perm.ID, clientsPage, size)
			if qErr != nil {
				writeInternalServerError(w, r, errs.Wrap(qErr, "database error getting permission client holders"), "permission_id", perm.ID, "clients_page", clientsPage, "size", size)
				return
			}
			resp.Clients = &api.HolderPartResponse{
				Holders: apimapping.ToHolderResponses(holders),
				Total:   total,
				Page:    clientsPage,
				Size:    size,
			}
		}

		writeJSON(w, r, http.StatusOK, resp)
	}
}
