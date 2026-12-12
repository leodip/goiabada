package apihandlers

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
)

var errClientGroupsNotFound = errors.New("client groups not found")

// clientGroupsReadDatabase is what GET /api/v1/admin/clients/{id}/groups needs: the client, its
// group memberships, and those groups' identity rows (#1120 decision 7).
type clientGroupsReadDatabase interface {
	GetClientByID(ctx context.Context, tx *sql.Tx, clientID int64) (*record.Client, error)
	GetClientGroupsByClientID(ctx context.Context, tx *sql.Tx, clientID int64) ([]record.ClientGroup, error)
	GetGroupsByIDs(ctx context.Context, tx *sql.Tx, groupIDs []int64) ([]record.Group, error)
}

// clientGroupsDatabase is what PUT /api/v1/admin/clients/{id}/groups needs: the client, the
// groups, the rows that join them, the administrators' lock, and what the administrative policy
// reads to judge a save (#1120 decisions 5, 7 and 9).
type clientGroupsDatabase interface {
	clientGroupsReadDatabase
	clientTargetPolicyDatabase
	AcquireManagePermissionRow(ctx context.Context, tx *sql.Tx) (int64, error)
	CreateClientGroup(ctx context.Context, tx *sql.Tx, clientGroup *record.ClientGroup) error
	DeleteClientGroup(ctx context.Context, tx *sql.Tx, clientGroupID int64) error
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
}

func loadClientLookupGroupResponses(ctx context.Context, database clientGroupsReadDatabase, clientID int64) ([]api.LookupGroupResponse, error) {
	memberships, err := database.GetClientGroupsByClientID(ctx, nil, clientID)
	if err != nil {
		return nil, errs.Wrap(err, "database error getting client groups")
	}

	var groups []record.Group
	if len(memberships) > 0 {
		groupIDs := make([]int64, 0, len(memberships))
		for _, m := range memberships {
			groupIDs = append(groupIDs, m.GroupID)
		}
		groups, err = database.GetGroupsByIDs(ctx, nil, firstOccurrences(groupIDs))
		if err != nil {
			return nil, errs.Wrap(err, "database error loading groups for client")
		}
	}

	groupResponses := apimapping.ToLookupGroupResponses(groups)
	slices.SortFunc(groupResponses, func(a, b api.LookupGroupResponse) int {
		if c := strings.Compare(a.GroupIdentifier, b.GroupIdentifier); c != 0 {
			return c
		}
		return cmp.Compare(a.ID, b.ID)
	})
	return groupResponses, nil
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

		groupResponses, err := loadClientLookupGroupResponses(r.Context(), database, client.ID)
		if err != nil {
			writeInternalServerError(w, r, err, "client_id", client.ID)
			return
		}

		writeJSON(w, r, http.StatusOK, api.GetClientGroupsResponse{
			Client: *apimapping.ToClientResponse(r.Context(), client),
			Groups: groupResponses,
		})
	}
}

// HandleClientGroupsPut - PUT /api/v1/admin/clients/{id}/groups
// Replaces the full set of groups a client belongs to atomically under AcquireManagePermissionRow
// with both administrative ceilings and post-commit membership and administrative audit events
// (#1120 decisions 5, 7, 9 and 15).
func HandleClientGroupsPut(database clientGroupsDatabase, auditLogger AuditLogger) http.HandlerFunc {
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

		var request api.UpdateClientGroupsRequest
		if decodeErr := json.NewDecoder(r.Body).Decode(&request); decodeErr != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}

		// Refused on the body alone, before deduplication or any query, matching PUT /users/{id}/groups.
		if len(request.GroupIDs) > maxGroupIDsPerRequest {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientGroupsTooMany, nil))
			return
		}

		// The set as the caller loaded it, required as on every list save: absent or null decodes
		// to nil and is refused, [] means the caller read no memberships (#428).
		if request.ExpectedGroupIDs == nil {
			writeJSONError(w, "expectedGroupIds is required: send the group ids as you last read them, or [] if there were none.", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		wanted := firstOccurrences(request.GroupIDs)

		client, err := database.GetClientByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting client by ID for groups update"), "client_id", id)
			return
		}
		if client == nil {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// Validate all requested groups exist.
		if len(wanted) > 0 {
			groups, getGroupsErr := database.GetGroupsByIDs(r.Context(), nil, wanted)
			if getGroupsErr != nil {
				writeInternalServerError(w, r, errs.Wrap(getGroupsErr, "database error getting groups by IDs for client groups validation"), "group_ids", wanted, "client_id", client.ID)
				return
			}
			if len(groups) != len(wanted) {
				writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientGroupsNotFound, nil))
				return
			}
		}

		// Both ceilings before the transaction, then re-checked inside under AcquireManagePermissionRow
		// (#1120 decisions 5 and 9).
		if !clientGroupsCeilingAllows(w, r, database, auditLogger, client.ID, wanted, request.ExpectedGroupIDs) {
			return
		}
		if !clientTargetCeilingAllows(w, r, database, auditLogger, client) {
			return
		}
		holdsManage := callerHoldsManage(r)

		membershipKey := func(cg record.ClientGroup) int64 { return cg.GroupID }
		membershipID := func(cg record.ClientGroup) int64 { return cg.ID }

		// Clients never count toward the last enabled user holding authserver:manage (#1120 decision 5),
		// so the transaction takes AcquireManagePermissionRow directly to serialize with group
		// permission/role saves, group deletion and concurrent membership writes (#1120 decision 9).
		var savedClient *record.Client
		var added, removed []int64
		var joined, left []administrativeGroup
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			if _, lockErr := database.AcquireManagePermissionRow(r.Context(), tx); lockErr != nil {
				return errs.Wrap(lockErr, "unable to take the administrators' lock")
			}

			currentClient, readErr := database.GetClientByID(r.Context(), tx, client.ID)
			if readErr != nil {
				return errs.Wrap(readErr, "database error reloading client under lock")
			}
			if currentClient == nil {
				return errClientNotFound
			}

			stored, loadErr := database.GetClientGroupsByClientID(r.Context(), tx, client.ID)
			if loadErr != nil {
				return errs.Wrap(loadErr, "database error loading client groups before update")
			}
			if !sameSet(stored, membershipKey, request.ExpectedGroupIDs) {
				return errListChanged
			}

			insert, remove := replaceSet(stored, membershipKey, membershipID, wanted)
			attemptRemoved := revokedKeys(stored, membershipKey, wanted)
			if len(insert) > 0 {
				existing, getGroupsErr := database.GetGroupsByIDs(r.Context(), tx, insert)
				if getGroupsErr != nil {
					return errs.Wrap(getGroupsErr, "database error verifying groups under lock")
				}
				if len(existing) != len(insert) {
					return errClientGroupsNotFound
				}
			}
			if !holdsManage {
				changed := append(append([]int64{}, insert...), attemptRemoved...)
				if ceilingErr := checkClientMembershipCeilingTx(r.Context(), database, tx, client.ID, changed); ceilingErr != nil {
					return ceilingErr
				}
				if ceilingErr := checkClientTargetCeilingTx(r.Context(), database, tx, currentClient); ceilingErr != nil {
					return ceilingErr
				}
			}

			for _, rowID := range remove {
				if deleteErr := database.DeleteClientGroup(r.Context(), tx, rowID); deleteErr != nil {
					return errs.Wrapf(deleteErr, "database error deleting client group membership %d", rowID)
				}
			}
			for _, groupID := range insert {
				if createErr := database.CreateClientGroup(r.Context(), tx, &record.ClientGroup{
					ClientID: client.ID,
					GroupID:  groupID,
				}); createErr != nil {
					return errs.Wrapf(createErr, "database error adding client to group %d", groupID)
				}
			}

			var attemptJoined, attemptLeft []administrativeGroup
			if holdsManage {
				if changed := append(append([]int64{}, insert...), attemptRemoved...); len(changed) > 0 {
					groups, readErr := administrativeGroups(r.Context(), database, tx, changed)
					if readErr != nil {
						return readErr
					}
					for _, group := range groups {
						if slices.Contains(insert, group.id) {
							attemptJoined = append(attemptJoined, group)
						} else {
							attemptLeft = append(attemptLeft, group)
						}
					}
				}
			}
			savedClient = currentClient
			added, removed = insert, attemptRemoved
			joined, left = attemptJoined, attemptLeft
			return nil
		})
		if handleAdministratorChangeRefused(w, r, auditLogger, err) {
			return
		}
		if errors.Is(err, errClientNotFound) {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if errors.Is(err, errClientGroupsNotFound) {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientGroupsNotFound, nil))
			return
		}
		if err != nil {
			writeListSaveFailure(w, r, err, "client_id", client.ID)
			return
		}

		// Audit after commit from the committed attempt: ordinary events first, then
		// administrative_permission_changed per administrative group joined or left (#1120 decision 15).
		loggedInSubject := callerSubject(r)
		for _, groupID := range added {
			auditLogger.Log(r.Context(), audit.EventClientAddedToGroup, map[string]interface{}{
				"client_id":      client.ID,
				"group_id":       groupID,
				"logged_in_user": loggedInSubject,
			})
		}
		for _, groupID := range removed {
			auditLogger.Log(r.Context(), audit.EventClientRemovedFromGroup, map[string]interface{}{
				"client_id":      client.ID,
				"group_id":       groupID,
				"logged_in_user": loggedInSubject,
			})
		}
		recordClientMembershipChanges(r, auditLogger, client.ID, changeGranted, joined)
		recordClientMembershipChanges(r, auditLogger, client.ID, changeRevoked, left)

		groupResponses, err := loadClientLookupGroupResponses(r.Context(), database, client.ID)
		if err != nil {
			writeInternalServerError(w, r, err, "client_id", client.ID)
			return
		}

		writeJSON(w, r, http.StatusOK, api.GetClientGroupsResponse{
			Client: *apimapping.ToClientResponse(r.Context(), savedClient),
			Groups: groupResponses,
		})
	}
}
