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

type roleAllHoldersDatabase interface {
	GetRoleByID(ctx context.Context, tx *sql.Tx, roleID int64) (*record.Role, error)
	GetRoleUserAndGroupHoldersPaginated(ctx context.Context, tx *sql.Tx, roleID int64, page int, pageSize int) ([]record.Holder, int, error)
	GetRoleClientHoldersPaginated(ctx context.Context, tx *sql.Tx, roleID int64, page int, pageSize int) ([]record.Holder, int, error)
}

// parseHoldersPagination parses one-based page, optional clientsPage, and size (1..200, default 10)
// for two-part holder endpoints (#1121). When clientsPage is absent from the query string, clients
// follow page; when clientsPage is present (even empty or invalid), clients use its positive
// integer value or default to 1.
func parseHoldersPagination(r *http.Request) (usersPage, clientsPage, size int) {
	usersPage, size = parseRoleHoldersPagination(r)
	q := r.URL.Query()
	if _, present := q["clientsPage"]; !present {
		return usersPage, usersPage, size
	}
	clientsPage = 1
	if v := q.Get("clientsPage"); v != "" {
		if p, err := strconv.Atoi(v); err == nil && p > 0 {
			clientsPage = p
		}
	}
	return usersPage, clientsPage, size
}

func HandleRoleHoldersGet(database roleAllHoldersDatabase) http.HandlerFunc {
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
			writeJSONError(w, "Role ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}
		roleID, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid role ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		role, err := database.GetRoleByID(r.Context(), nil, roleID)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting role by ID for holders"), "role_id", roleID)
			return
		}
		if role == nil {
			writeJSONError(w, "Role not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		usersPage, clientsPage, size := parseHoldersPagination(r)

		var resp api.GetHoldersResponse
		if canUsersAndGroups {
			holders, total, qErr := database.GetRoleUserAndGroupHoldersPaginated(r.Context(), nil, role.ID, usersPage, size)
			if qErr != nil {
				writeInternalServerError(w, r, errs.Wrap(qErr, "database error getting role user and group holders"), "role_id", role.ID, "page", usersPage, "size", size)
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
			holders, total, qErr := database.GetRoleClientHoldersPaginated(r.Context(), nil, role.ID, clientsPage, size)
			if qErr != nil {
				writeInternalServerError(w, r, errs.Wrap(qErr, "database error getting role client holders"), "role_id", role.ID, "clients_page", clientsPage, "size", size)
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
