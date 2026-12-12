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

type userEffectivePermissionsDatabase interface {
	GetUserByID(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	GetUserEffectivePermissionsPaginated(ctx context.Context, tx *sql.Tx, userID int64, page int, pageSize int) ([]record.EffectivePermission, int, error)
}

func HandleUserEffectivePermissionsGet(database userEffectivePermissionsDatabase) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("id")
		if len(idStr) == 0 {
			writeJSONError(w, "User ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid user ID format", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		user, err := database.GetUserByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "failed to get user by ID"), "user_id", id)
			return
		}
		if user == nil {
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		page, size := parseRoleHoldersPagination(r)
		perms, total, err := database.GetUserEffectivePermissionsPaginated(r.Context(), nil, user.ID, page, size)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "failed to get user effective permissions"), "user_id", user.ID, "page", page, "size", size)
			return
		}

		writeJSON(w, r, http.StatusOK, api.GetEffectivePermissionsResponse{
			Permissions: apimapping.ToEffectivePermissionResponses(perms),
			Total:       total,
			Page:        page,
			Size:        size,
		})
	}
}

type clientEffectivePermissionsDatabase interface {
	GetClientByID(ctx context.Context, tx *sql.Tx, clientID int64) (*record.Client, error)
	GetClientEffectivePermissionsPaginated(ctx context.Context, tx *sql.Tx, clientID int64, page int, pageSize int) ([]record.EffectivePermission, int, error)
}

func HandleClientEffectivePermissionsGet(database clientEffectivePermissionsDatabase) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("id")
		if len(idStr) == 0 {
			writeJSONError(w, "Client ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid client ID format", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		client, err := database.GetClientByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "failed to get client by ID"), "client_id", id)
			return
		}
		if client == nil {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		page, size := parseRoleHoldersPagination(r)
		perms, total, err := database.GetClientEffectivePermissionsPaginated(r.Context(), nil, client.ID, page, size)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "failed to get client effective permissions"), "client_id", client.ID, "page", page, "size", size)
			return
		}

		writeJSON(w, r, http.StatusOK, api.GetEffectivePermissionsResponse{
			Permissions: apimapping.ToEffectivePermissionResponses(perms),
			Total:       total,
			Page:        page,
			Size:        size,
		})
	}
}
