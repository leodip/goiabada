package apihandlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
)

// groupClientMembersReadDatabase is what GET /api/v1/admin/groups/{id}/client-members needs: the
// group row and its paged client members (#1120 decision 7).
type groupClientMembersReadDatabase interface {
	GetGroupByID(ctx context.Context, tx *sql.Tx, groupID int64) (*record.Group, error)
	GetGroupClientMembersPaginated(ctx context.Context, tx *sql.Tx, groupID int64, page int, pageSize int) ([]record.Client, int, error)
}

// groupClientMembersDatabase is what POST /api/v1/admin/groups/{id}/client-members and
// DELETE /api/v1/admin/groups/{id}/client-members/{clientId} need (#1120 decisions 5, 7 and 9).
type groupClientMembersDatabase interface {
	groupClientMembersReadDatabase
	clientTargetPolicyDatabase
	AcquireManagePermissionRow(ctx context.Context, tx *sql.Tx) (int64, error)
	CreateClientGroup(ctx context.Context, tx *sql.Tx, clientGroup *record.ClientGroup) error
	DeleteClientGroup(ctx context.Context, tx *sql.Tx, clientGroupID int64) error
	GetClientByID(ctx context.Context, tx *sql.Tx, clientID int64) (*record.Client, error)
	GetClientGroupByClientIDAndGroupID(ctx context.Context, tx *sql.Tx, clientID, groupID int64) (*record.ClientGroup, error)
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
}

var (
	errGroupClientMemberAlreadyMember = errors.New("the client is already a member of the group")
	errGroupClientMemberNotMember     = errors.New("the client is not a member of the group")
)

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

// HandleGroupClientMemberAddPost - POST /api/v1/admin/groups/{id}/client-members
// Adds one client to a group under AcquireManagePermissionRow with both administrative ceilings
// and post-commit membership and administrative audit events (#1120 decisions 5, 7, 9 and 15).
func HandleGroupClientMemberAddPost(database groupClientMembersDatabase, auditLogger AuditLogger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("id")
		if idStr == "" {
			writeJSONError(w, "Group ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		groupID, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid group ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		var addReq api.AddGroupClientMemberRequest
		if decodeErr := json.NewDecoder(r.Body).Decode(&addReq); decodeErr != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}

		group, err := database.GetGroupByID(r.Context(), nil, groupID)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting group by ID for client member add"), "group_id", groupID)
			return
		}
		if group == nil {
			writeJSONError(w, "Group not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		client, err := database.GetClientByID(r.Context(), nil, addReq.ClientID)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting client by ID for group client member add"), "client_id", addReq.ClientID, "group_id", groupID)
			return
		}
		if client == nil {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		existing, err := database.GetClientGroupByClientIDAndGroupID(r.Context(), nil, client.ID, group.ID)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error checking existing group client membership"), "client_id", client.ID, "group_id", group.ID)
			return
		}
		if existing != nil {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeGroupClientMemberAlreadyMember, nil))
			return
		}

		if !clientMembershipCeilingAllows(w, r, database, auditLogger, client.ID, []int64{group.ID}) {
			return
		}
		if !clientTargetCeilingAllows(w, r, database, auditLogger, client) {
			return
		}
		holdsManage := callerHoldsManage(r)

		var administrative []administrativeGroup
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			var attemptAdmin []administrativeGroup
			if _, lockErr := database.AcquireManagePermissionRow(r.Context(), tx); lockErr != nil {
				return errs.Wrap(lockErr, "unable to take the administrators' lock")
			}
			currentGroup, groupErr := database.GetGroupByID(r.Context(), tx, group.ID)
			if groupErr != nil {
				return errs.Wrap(groupErr, "database error reloading group under lock")
			}
			if currentGroup == nil {
				return errGroupNotFound
			}
			currentClient, clientErr := database.GetClientByID(r.Context(), tx, client.ID)
			if clientErr != nil {
				return errs.Wrap(clientErr, "database error reloading client under lock")
			}
			if currentClient == nil {
				return errClientNotFound
			}
			currentMembership, checkErr := database.GetClientGroupByClientIDAndGroupID(r.Context(), tx, client.ID, group.ID)
			if checkErr != nil {
				return errs.Wrap(checkErr, "database error checking existing group client membership under lock")
			}
			if currentMembership != nil {
				return errGroupClientMemberAlreadyMember
			}
			if !holdsManage {
				if ceilingErr := checkClientMembershipCeilingTx(r.Context(), database, tx, client.ID, []int64{group.ID}); ceilingErr != nil {
					return ceilingErr
				}
				if ceilingErr := checkClientTargetCeilingTx(r.Context(), database, tx, currentClient); ceilingErr != nil {
					return ceilingErr
				}
			}
			if createErr := database.CreateClientGroup(r.Context(), tx, &record.ClientGroup{
				ClientID: client.ID,
				GroupID:  group.ID,
			}); createErr != nil {
				if errors.Is(createErr, data.ErrUniqueViolation) {
					return errGroupClientMemberAlreadyMember
				}
				return errs.Wrap(createErr, "database error creating client group membership")
			}
			if holdsManage {
				groups, readErr := administrativeGroups(r.Context(), database, tx, []int64{group.ID})
				if readErr != nil {
					return readErr
				}
				attemptAdmin = groups
			}
			administrative = attemptAdmin
			return nil
		})
		if errors.Is(err, errGroupNotFound) {
			writeJSONError(w, "Group not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if errors.Is(err, errClientNotFound) {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if errors.Is(err, errGroupClientMemberAlreadyMember) {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeGroupClientMemberAlreadyMember, nil))
			return
		}
		if handleAdministratorChangeRefused(w, r, auditLogger, err) {
			return
		}
		if err != nil {
			writeInternalServerError(w, r, err, "client_id", client.ID, "group_id", group.ID)
			return
		}

		auditLogger.Log(r.Context(), audit.EventClientAddedToGroup, map[string]interface{}{
			"client_id":      client.ID,
			"group_id":       group.ID,
			"logged_in_user": callerSubject(r),
		})
		recordClientMembershipChanges(r, auditLogger, client.ID, changeGranted, administrative)

		writeJSON(w, r, http.StatusCreated, api.SuccessResponse{Success: true})
	}
}

// HandleGroupClientMemberDelete - DELETE /api/v1/admin/groups/{id}/client-members/{clientId}
// Removes one client from a group under AcquireManagePermissionRow with both administrative
// ceilings and post-commit membership and administrative audit events (#1120 decisions 5, 7, 9
// and 15). Clients never count toward the last-administrator guard.
func HandleGroupClientMemberDelete(database groupClientMembersDatabase, auditLogger AuditLogger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		groupIDStr := r.PathValue("id")
		if groupIDStr == "" {
			writeJSONError(w, "Group ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		groupID, err := strconv.ParseInt(groupIDStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid group ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		clientIDStr := r.PathValue("clientId")
		if clientIDStr == "" {
			writeJSONError(w, "Client ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		clientID, err := strconv.ParseInt(clientIDStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid client ID format", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		group, err := database.GetGroupByID(r.Context(), nil, groupID)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting group by ID for client member delete"), "group_id", groupID)
			return
		}
		if group == nil {
			writeJSONError(w, "Group not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		client, err := database.GetClientByID(r.Context(), nil, clientID)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting client by ID for group client member delete"), "client_id", clientID, "group_id", groupID)
			return
		}
		if client == nil {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		clientGroup, err := database.GetClientGroupByClientIDAndGroupID(r.Context(), nil, client.ID, group.ID)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error checking group client membership for delete"), "client_id", client.ID, "group_id", group.ID)
			return
		}
		if clientGroup == nil {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeGroupClientMemberNotMember, nil))
			return
		}

		if !clientMembershipCeilingAllows(w, r, database, auditLogger, client.ID, []int64{group.ID}) {
			return
		}
		if !clientTargetCeilingAllows(w, r, database, auditLogger, client) {
			return
		}
		holdsManage := callerHoldsManage(r)

		var administrative []administrativeGroup
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			var attemptAdmin []administrativeGroup
			if _, lockErr := database.AcquireManagePermissionRow(r.Context(), tx); lockErr != nil {
				return errs.Wrap(lockErr, "unable to take the administrators' lock")
			}
			currentMembership, checkErr := database.GetClientGroupByClientIDAndGroupID(r.Context(), tx, client.ID, group.ID)
			if checkErr != nil {
				return errs.Wrap(checkErr, "database error reloading group client membership under lock")
			}
			if currentMembership == nil {
				currentGroup, groupErr := database.GetGroupByID(r.Context(), tx, group.ID)
				if groupErr != nil {
					return errs.Wrap(groupErr, "database error reloading group under lock")
				}
				if currentGroup == nil {
					return errGroupNotFound
				}
				currentClient, clientErr := database.GetClientByID(r.Context(), tx, client.ID)
				if clientErr != nil {
					return errs.Wrap(clientErr, "database error reloading client under lock")
				}
				if currentClient == nil {
					return errClientNotFound
				}
				return errGroupClientMemberNotMember
			}
			if !holdsManage {
				currentClient, clientErr := database.GetClientByID(r.Context(), tx, client.ID)
				if clientErr != nil {
					return errs.Wrap(clientErr, "database error reloading client under lock")
				}
				if currentClient == nil {
					return errClientNotFound
				}
				if ceilingErr := checkClientMembershipCeilingTx(r.Context(), database, tx, client.ID, []int64{group.ID}); ceilingErr != nil {
					return ceilingErr
				}
				if ceilingErr := checkClientTargetCeilingTx(r.Context(), database, tx, currentClient); ceilingErr != nil {
					return ceilingErr
				}
			}
			if deleteErr := database.DeleteClientGroup(r.Context(), tx, currentMembership.ID); deleteErr != nil {
				return errs.Wrap(deleteErr, "database error deleting client group membership")
			}
			if holdsManage {
				groups, readErr := administrativeGroups(r.Context(), database, tx, []int64{group.ID})
				if readErr != nil {
					return readErr
				}
				attemptAdmin = groups
			}
			administrative = attemptAdmin
			return nil
		})
		if errors.Is(err, errGroupNotFound) {
			writeJSONError(w, "Group not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if errors.Is(err, errClientNotFound) {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if errors.Is(err, errGroupClientMemberNotMember) {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeGroupClientMemberNotMember, nil))
			return
		}
		if handleAdministratorChangeRefused(w, r, auditLogger, err) {
			return
		}
		if err != nil {
			writeInternalServerError(w, r, err, "client_group_id", clientGroup.ID, "client_id", client.ID, "group_id", group.ID)
			return
		}

		auditLogger.Log(r.Context(), audit.EventClientRemovedFromGroup, map[string]interface{}{
			"client_id":      client.ID,
			"group_id":       group.ID,
			"logged_in_user": callerSubject(r),
		})
		recordClientMembershipChanges(r, auditLogger, client.ID, changeRevoked, administrative)

		writeJSON(w, r, http.StatusOK, api.SuccessResponse{Success: true})
	}
}
