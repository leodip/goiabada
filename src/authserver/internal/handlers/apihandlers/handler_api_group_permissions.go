package apihandlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"

	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
)

var (
	errGroupNewUserDefaultAdministrativePermission = errors.New("cannot add an administrative permission to a group given to new users")
	errGroupNewUserDefaultAdministrativeRole       = errors.New("cannot assign an administrative role to a group given to new users")
)

// groupPermissionsDatabase is what the group permission endpoints need: the group's grants and
// the catalogue they are granted from, and what the administrative policy and new-user default
// guard read to judge a save.
type groupPermissionsDatabase interface {
	administrativeGroupPolicyDatabase
	groupClientMembersPolicyDatabase
	groupMemberCounter
	lastAdministratorDatabase
	CreateGroupPermission(ctx context.Context, tx *sql.Tx, groupPermission *record.GroupPermission) error
	DeleteGroupPermission(ctx context.Context, tx *sql.Tx, groupPermissionID int64) error
	GetGroupByID(ctx context.Context, tx *sql.Tx, groupID int64) (*record.Group, error)
	GetGroupPermissionsByGroupID(ctx context.Context, tx *sql.Tx, groupID int64) ([]record.GroupPermission, error)
	GetPermissionByID(ctx context.Context, tx *sql.Tx, permissionID int64) (*record.Permission, error)
	GetResourceByID(ctx context.Context, tx *sql.Tx, resourceID int64) (*record.Resource, error)
	GroupLoadPermissions(ctx context.Context, tx *sql.Tx, group *record.Group) error
	IsGroupInNewUserDefaults(ctx context.Context, tx *sql.Tx, groupID int64) (bool, error)
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
}

func HandleGroupPermissionsGet(
	database groupPermissionsDatabase,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("id")
		if len(idStr) == 0 {
			writeJSONError(w, "Group ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid group ID format", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		group, err := database.GetGroupByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting group by ID for permissions"), "group_id", id)
			return
		}
		if group == nil {
			writeJSONError(w, "Group not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		err = database.GroupLoadPermissions(r.Context(), nil, group)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading group permissions"), "group_id", group.ID)
			return
		}

		// Load resource information for each permission
		for i := range group.Permissions {
			resource, getResourceErr := database.GetResourceByID(r.Context(), nil, group.Permissions[i].ResourceID)
			if getResourceErr != nil {
				writeInternalServerError(w, r, errs.Wrap(getResourceErr, "database error getting resource by ID for permission"), "resource_id", group.Permissions[i].ResourceID, "group_id", group.ID)
				return
			}
			if resource != nil {
				group.Permissions[i].Resource = *resource
			}
		}

		memberCounts, clientMemberCounts, err := countGroupMembers(r.Context(), database, []record.Group{*group})
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}

		response := api.GetGroupPermissionsResponse{
			Group:       *apimapping.ToGroupResponse(group, memberCounts[group.ID], clientMemberCounts[group.ID]),
			Permissions: apimapping.ToPermissionResponses(group.Permissions),
		}

		writeJSON(w, r, http.StatusOK, response)
	}
}

func HandleGroupPermissionsPut(
	database groupPermissionsDatabase,
	auditLogger AuditLogger,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("id")
		if len(idStr) == 0 {
			writeJSONError(w, "Group ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid group ID format", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		group, err := database.GetGroupByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting group by ID for permissions update"), "group_id", id)
			return
		}
		if group == nil {
			writeJSONError(w, "Group not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		var request api.UpdateGroupPermissionsRequest
		if decodeErr := json.NewDecoder(r.Body).Decode(&request); decodeErr != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}

		// The set as the caller loaded it, required as it is on every list save: absent or null
		// decodes to nil and is refused, [] means the caller read no grants (#428).
		if request.ExpectedPermissionIDs == nil {
			writeJSONError(w, "expectedPermissionIds is required: send the permission ids as you last read them, or [] if there were none.", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		// Deduplicate permission IDs, so each is validated once and audited once.
		wanted := firstOccurrences(request.PermissionIDs)

		// Validate that all requested permissions exist
		for _, permissionID := range wanted {
			permission, getErr := database.GetPermissionByID(r.Context(), nil, permissionID)
			if getErr != nil {
				writeInternalServerError(w, r, errs.Wrap(getErr, "database error getting permission by ID for validation"), "permission_id", permissionID, "group_id", group.ID)
				return
			}
			if permission == nil {
				writeJSONError(w, "Permission not found", "NOT_FOUND", http.StatusNotFound)
				return
			}
		}

		// The grant ceiling, after the request's 400 and 404 answers and before the transaction:
		// only authserver:manage grants or revokes an administrative permission. What it read is
		// what the save's administrative_permission_changed records are written from (#402).
		administrative, allowed := grantCeilingAllows(w, r, database, auditLogger, targetKindGroup, group.ID, wanted, request.ExpectedPermissionIDs)
		if !allowed {
			return
		}

		// The grant ceiling judged what the save changes; this judges whom it changes (#402 decision 1).
		if !groupTargetCeilingAllows(w, r, database, auditLogger, group.ID) {
			return
		}
		if !groupClientMembersScopeAllows(w, r, database, group.ID) {
			return
		}
		holdsManage := callerHoldsManage(r)
		holdsClientsWrite := callerHasClientsWrite(r)

		grantKey := func(gp record.GroupPermission) int64 { return gp.PermissionID }
		grantID := func(gp record.GroupPermission) int64 { return gp.ID }

		// One transaction, as the user permission save: a failure part way through commits
		// nothing, replaceSet collapses any pre-existing duplicate rows on group_permissions, and a
		// deadlock victim is rerun whole with the plan recomputed from the rows read on the
		// transaction (#301, #406, #428).
		//
		// The rows are read once, on the transaction, and deleted by the ids that read returned,
		// so neither of the two nil results #425 guarded is left to arrive: the second "get one"
		// lookup a revocation made, and the second GetPermissionByID a grant made, are both gone.
		// A permission deleted after the validation above read it fails the insert's foreign key,
		// which undoes the whole save as one 500 (#406).
		//
		// Revoking manage from a group takes it from every member at once and can remove the last
		// administrator, so the transaction takes the administrators' lock first and the save is
		// refused, rolled back, when it would leave no enabled user holding manage (#402 decisions
		// 10 and 11). Under the same lock, callers without authserver:manage re-check both the
		// target ceiling and the client-members scope requirement (#1120 decision 9).
		var granted, revoked []int64
		var groupUserCount, groupClientCount int
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			administrators, lockErr := lockAdministrators(r.Context(), database, tx)
			if lockErr != nil {
				return lockErr
			}

			currentGroup, readErr := database.GetGroupByID(r.Context(), tx, group.ID)
			if readErr != nil {
				return errs.Wrap(readErr, "database error reloading group under lock")
			}
			if currentGroup == nil {
				return errGroupNotFound
			}

			stored, loadErr := database.GetGroupPermissionsByGroupID(r.Context(), tx, group.ID)
			if loadErr != nil {
				return errs.Wrap(loadErr, "database error loading group permissions before update")
			}
			if !sameSet(stored, grantKey, request.ExpectedPermissionIDs) {
				return errListChanged
			}

			insert, remove := replaceSet(stored, grantKey, grantID, wanted)
			attemptRevoked := revokedKeys(stored, grantKey, wanted)
			if !holdsManage {
				if ceilingErr := checkGroupTargetCeilingTx(r.Context(), database, tx, group.ID); ceilingErr != nil {
					return ceilingErr
				}
				if !holdsClientsWrite {
					if scopeErr := checkGroupClientMembersScopeTx(r.Context(), database, tx, group.ID); scopeErr != nil {
						return scopeErr
					}
				}
			} else {
				// Even authserver:manage cannot promote a group in new-user defaults under the
				// administrators' lock (#1122 decisions 10 and 11).
				if containsAnyAdministrative(insert, administrative) {
					inDefaults, defaultErr := database.IsGroupInNewUserDefaults(r.Context(), tx, group.ID)
					if defaultErr != nil {
						return errs.Wrap(defaultErr, "database error checking new-user default groups under lock")
					}
					if inDefaults {
						return errGroupNewUserDefaultAdministrativePermission
					}
				}
				if decideErr := administrators.decide(r.Context(), slices.Contains(attemptRevoked, administrators.manageID)); decideErr != nil {
					return decideErr
				}
			}
			for _, rowID := range remove {
				if deleteErr := database.DeleteGroupPermission(r.Context(), tx, rowID); deleteErr != nil {
					return errs.Wrapf(deleteErr, "database error deleting group permission %d", rowID)
				}
			}
			for _, permissionID := range insert {
				if createErr := database.CreateGroupPermission(r.Context(), tx, &record.GroupPermission{
					GroupID:      group.ID,
					PermissionID: permissionID,
				}); createErr != nil {
					return errs.Wrapf(createErr, "database error granting permission %d", permissionID)
				}
			}
			var attemptUserCount, attemptClientCount int
			if holdsManage {
				if guardErr := administrators.leavesAnAdministrator(r.Context()); guardErr != nil {
					return guardErr
				}
				if containsAnyAdministrative(insert, administrative) || containsAnyAdministrative(attemptRevoked, administrative) {
					var countErr error
					attemptUserCount, attemptClientCount, countErr = countGroupMembersTx(r.Context(), database, tx, group.ID)
					if countErr != nil {
						return countErr
					}
				}
			}
			granted, revoked = insert, attemptRevoked
			groupUserCount, groupClientCount = attemptUserCount, attemptClientCount
			return nil
		})
		if handleAdministratorChangeRefused(w, r, auditLogger, err) {
			return
		}
		if handleGroupClientMembersScopeRequired(w, r, err) {
			return
		}
		if errors.Is(err, errGroupNotFound) {
			writeJSONError(w, "Group not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if errors.Is(err, errGroupNewUserDefaultAdministrativePermission) {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeGroupNewUserDefaultAdministrativePermission, nil))
			return
		}
		if errors.Is(err, errLastAdministrator) {
			writeLastAdministrator(w, r)
			return
		}
		if err != nil {
			writeListSaveFailure(w, r, err, "group_id", group.ID)
			return
		}

		// Audit, once the save has committed: one event per grant made and per grant withdrawn,
		// from the plan of the attempt that committed (#428).
		for _, permissionID := range granted {
			auditLogger.Log(r.Context(), audit.EventAddedGroupPermission, map[string]interface{}{
				"group_id":       group.ID,
				"permission_id":  permissionID,
				"logged_in_user": callerSubject(r),
			})
		}
		for _, permissionID := range revoked {
			auditLogger.Log(r.Context(), audit.EventDeletedGroupPermission, map[string]interface{}{
				"group_id":       group.ID,
				"permission_id":  permissionID,
				"logged_in_user": callerSubject(r),
			})
		}
		recordGroupAdministrativePermissionChanges(r, auditLogger, administrative, group.ID, granted, revoked, groupUserCount, groupClientCount)

		// Return success response
		response := api.SuccessResponse{Success: true}
		writeJSON(w, r, http.StatusOK, response)
	}
}
