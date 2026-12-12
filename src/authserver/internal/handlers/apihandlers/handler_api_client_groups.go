package apihandlers

import (
	"cmp"
	"context"
	"database/sql"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
)

// clientGroupsReadDatabase is what GET /api/v1/admin/clients/{id}/groups needs: the client, its
// group memberships, and those groups' identity rows (#1120 decision 7).
type clientGroupsReadDatabase interface {
	GetClientByID(ctx context.Context, tx *sql.Tx, clientID int64) (*record.Client, error)
	GetClientGroupsByClientID(ctx context.Context, tx *sql.Tx, clientID int64) ([]record.ClientGroup, error)
	GetGroupsByIDs(ctx context.Context, tx *sql.Tx, groupIDs []int64) ([]record.Group, error)
}

// HandleClientGroupsGet - GET /api/v1/admin/clients/{id}/groups
func HandleClientGroupsGet(database clientGroupsReadDatabase) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("id")
		if idStr == "" {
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
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting client by ID for groups"), "client_id", id)
			return
		}
		if client == nil {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		memberships, err := database.GetClientGroupsByClientID(r.Context(), nil, client.ID)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting client groups"), "client_id", client.ID)
			return
		}

		var groups []record.Group
		if len(memberships) > 0 {
			groupIDs := make([]int64, 0, len(memberships))
			for _, m := range memberships {
				groupIDs = append(groupIDs, m.GroupID)
			}
			groups, err = database.GetGroupsByIDs(r.Context(), nil, firstOccurrences(groupIDs))
			if err != nil {
				writeInternalServerError(w, r, errs.Wrap(err, "database error loading groups for client"), "client_id", client.ID)
				return
			}
		}

		groupResponses := apimapping.ToLookupGroupResponses(groups)
		slices.SortFunc(groupResponses, func(a, b api.LookupGroupResponse) int {
			if c := strings.Compare(a.GroupIdentifier, b.GroupIdentifier); c != 0 {
				return c
			}
			return cmp.Compare(a.ID, b.ID)
		})

		writeJSON(w, r, http.StatusOK, api.GetClientGroupsResponse{
			Client: *apimapping.ToClientResponse(r.Context(), client),
			Groups: groupResponses,
		})
	}
}
