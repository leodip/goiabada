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

// errClientNotFound is returned inside a client role write transaction when the client vanished
// before the lock was acquired.
var errClientNotFound = errors.New("client not found")

type userRolesDatabase interface {
	userTargetPolicyDatabase
	lastAdministratorDatabase
	CountHoldersPerRole(ctx context.Context, tx *sql.Tx) (map[int64]record.RoleHolderCounts, error)
	CreateUserRole(ctx context.Context, tx *sql.Tx, userRole *record.UserRole) error
	DeleteUserRole(ctx context.Context, tx *sql.Tx, userRoleID int64) error
	GetRolesByIDs(ctx context.Context, tx *sql.Tx, roleIDs []int64) ([]record.Role, error)
	GetRoleVisibleClientsByRoleIDs(ctx context.Context, tx *sql.Tx, roleIDs []int64) ([]record.RoleVisibleClient, error)
	GetUserByID(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	GetUserRolesByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]record.UserRole, error)
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
}

type groupRolesDatabase interface {
	administrativeGroupPolicyDatabase
	groupClientMembersPolicyDatabase
	groupMemberCounter
	lastAdministratorDatabase
	CountHoldersPerRole(ctx context.Context, tx *sql.Tx) (map[int64]record.RoleHolderCounts, error)
	CreateGroupRole(ctx context.Context, tx *sql.Tx, groupRole *record.GroupRole) error
	DeleteGroupRole(ctx context.Context, tx *sql.Tx, groupRoleID int64) error
	GetGroupByID(ctx context.Context, tx *sql.Tx, groupID int64) (*record.Group, error)
	GetGroupRolesByGroupID(ctx context.Context, tx *sql.Tx, groupID int64) ([]record.GroupRole, error)
	GetRolesByIDs(ctx context.Context, tx *sql.Tx, roleIDs []int64) ([]record.Role, error)
	GetRoleVisibleClientsByRoleIDs(ctx context.Context, tx *sql.Tx, roleIDs []int64) ([]record.RoleVisibleClient, error)
	IsGroupInNewUserDefaults(ctx context.Context, tx *sql.Tx, groupID int64) (bool, error)
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
}

type clientRolesDatabase interface {
	clientTargetPolicyDatabase
	AcquireManagePermissionRow(ctx context.Context, tx *sql.Tx) (int64, error)
	CountHoldersPerRole(ctx context.Context, tx *sql.Tx) (map[int64]record.RoleHolderCounts, error)
	CreateClientRole(ctx context.Context, tx *sql.Tx, clientRole *record.ClientRole) error
	DeleteClientRole(ctx context.Context, tx *sql.Tx, clientRoleID int64) error
	GetClientByID(ctx context.Context, tx *sql.Tx, clientID int64) (*record.Client, error)
	GetClientRolesByClientID(ctx context.Context, tx *sql.Tx, clientID int64) ([]record.ClientRole, error)
	GetRolesByIDs(ctx context.Context, tx *sql.Tx, roleIDs []int64) ([]record.Role, error)
	GetRoleVisibleClientsByRoleIDs(ctx context.Context, tx *sql.Tx, roleIDs []int64) ([]record.RoleVisibleClient, error)
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
}

type rolesWithCountsReader interface {
	GetRolesByIDs(ctx context.Context, tx *sql.Tx, roleIDs []int64) ([]record.Role, error)
	GetRoleVisibleClientsByRoleIDs(ctx context.Context, tx *sql.Tx, roleIDs []int64) ([]record.RoleVisibleClient, error)
	CountHoldersPerRole(ctx context.Context, tx *sql.Tx) (map[int64]record.RoleHolderCounts, error)
}

func loadRoleResponses(ctx context.Context, database rolesWithCountsReader, roleIDs []int64) ([]api.RoleResponse, error) {
	if len(roleIDs) == 0 {
		return []api.RoleResponse{}, nil
	}
	roles, err := database.GetRolesByIDs(ctx, nil, firstOccurrences(roleIDs))
	if err != nil {
		return nil, errs.Wrap(err, "database error loading roles by IDs")
	}
	if len(roles) == 0 {
		return []api.RoleResponse{}, nil
	}
	counts, err := database.CountHoldersPerRole(ctx, nil)
	if err != nil {
		return nil, errs.Wrap(err, "database error counting holders per role")
	}
	visibleClientIDs, err := loadRoleVisibleClientIDsByRoleID(ctx, database, roles)
	if err != nil {
		return nil, err
	}
	return apimapping.ToRoleResponses(roles, counts, visibleClientIDs), nil
}

func partitionChangedAdministrativeRoles(ctx context.Context, database roleAssignmentPolicyDatabase, tx *sql.Tx,
	added, removed []int64) (granted, revoked []administrativeRole, err error) {
	changed := append(append([]int64{}, added...), removed...)
	if len(changed) == 0 {
		return nil, nil, nil
	}
	roles, err := administrativeRoles(ctx, database, tx, changed)
	if err != nil {
		return nil, nil, err
	}
	for _, role := range roles {
		if slices.Contains(added, role.id) {
			granted = append(granted, role)
		} else {
			revoked = append(revoked, role)
		}
	}
	return granted, revoked, nil
}

func HandleUserRolesGet(database userRolesDatabase) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("id")
		if idStr == "" {
			writeJSONError(w, "User ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid user ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		user, err := database.GetUserByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting user by ID for roles"), "user_id", id)
			return
		}
		if user == nil {
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		assignments, err := database.GetUserRolesByUserID(r.Context(), nil, user.ID)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting user roles"), "user_id", user.ID)
			return
		}
		roleIDs := make([]int64, 0, len(assignments))
		for _, a := range assignments {
			roleIDs = append(roleIDs, a.RoleID)
		}
		rolesResp, err := loadRoleResponses(r.Context(), database, roleIDs)
		if err != nil {
			writeInternalServerError(w, r, err, "user_id", user.ID)
			return
		}

		writeJSON(w, r, http.StatusOK, api.GetUserRolesResponse{
			User:  *apimapping.ToUserResponse(user),
			Roles: rolesResp,
		})
	}
}

func HandleUserRolesPut(database userRolesDatabase, auditLogger AuditLogger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("id")
		if idStr == "" {
			writeJSONError(w, "User ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid user ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		var request api.UpdateUserRolesRequest
		if decodeErr := json.NewDecoder(r.Body).Decode(&request); decodeErr != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}
		if request.ExpectedRoleIDs == nil {
			writeJSONError(w, "expectedRoleIds is required: send the role ids as you last read them, or [] if there were none.", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}
		wanted := firstOccurrences(request.RoleIDs)

		user, err := database.GetUserByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting user by ID for roles update"), "user_id", id)
			return
		}
		if user == nil {
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		if len(wanted) > 0 {
			roles, rolesErr := database.GetRolesByIDs(r.Context(), nil, wanted)
			if rolesErr != nil {
				writeInternalServerError(w, r, errs.Wrap(rolesErr, "database error validating role IDs for user roles update"), "user_id", user.ID, "role_ids", wanted)
				return
			}
			if len(roles) != len(wanted) {
				writeJSONError(w, "Role not found", "NOT_FOUND", http.StatusNotFound)
				return
			}
		}

		if !holderRolesGrantCeilingAllows(w, r, database, auditLogger, targetKindUser, user.ID, wanted, request.ExpectedRoleIDs, func() ([]int64, error) {
			stored, readErr := database.GetUserRolesByUserID(r.Context(), nil, user.ID)
			if readErr != nil {
				return nil, readErr
			}
			ids := make([]int64, 0, len(stored))
			for _, ur := range stored {
				ids = append(ids, ur.RoleID)
			}
			return ids, nil
		}) {
			return
		}
		if !userTargetCeilingAllows(w, r, database, auditLogger, user.ID) {
			return
		}
		holdsManage := callerHoldsManage(r)

		roleKey := func(ur record.UserRole) int64 { return ur.RoleID }
		rowID := func(ur record.UserRole) int64 { return ur.ID }

		var added, removed []int64
		var grantedAdmin, revokedAdmin []administrativeRole
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			administrators, lockErr := lockAdministrators(r.Context(), database, tx)
			if lockErr != nil {
				return lockErr
			}
			stored, loadErr := database.GetUserRolesByUserID(r.Context(), tx, user.ID)
			if loadErr != nil {
				return errs.Wrap(loadErr, "database error loading user roles before update")
			}
			if !sameSet(stored, roleKey, request.ExpectedRoleIDs) {
				return errListChanged
			}

			insert, remove := replaceSet(stored, roleKey, rowID, wanted)
			attemptRemoved := revokedKeys(stored, roleKey, wanted)
			if !holdsManage {
				changed := append(append([]int64{}, insert...), attemptRemoved...)
				if ceilingErr := checkRoleAssignmentCeilingTx(r.Context(), database, tx, targetKindUser, user.ID, changed); ceilingErr != nil {
					return ceilingErr
				}
				if ceilingErr := checkUserTargetCeilingTx(r.Context(), database, tx, user.ID); ceilingErr != nil {
					return ceilingErr
				}
			} else {
				removesManage, guardReadErr := administrators.rolesGiveManage(r.Context(), attemptRemoved)
				if guardReadErr != nil {
					return guardReadErr
				}
				if decideErr := administrators.decide(r.Context(), removesManage); decideErr != nil {
					return decideErr
				}
			}

			for _, idToDelete := range remove {
				if deleteErr := database.DeleteUserRole(r.Context(), tx, idToDelete); deleteErr != nil {
					return errs.Wrapf(deleteErr, "database error deleting user role %d", idToDelete)
				}
			}
			for _, roleID := range insert {
				if createErr := database.CreateUserRole(r.Context(), tx, &record.UserRole{
					UserID: user.ID,
					RoleID: roleID,
				}); createErr != nil {
					return errs.Wrapf(createErr, "database error assigning role %d to user", roleID)
				}
			}

			var attemptGranted, attemptRevoked []administrativeRole
			if holdsManage {
				if guardErr := administrators.leavesAnAdministrator(r.Context()); guardErr != nil {
					return guardErr
				}
				var readErr error
				attemptGranted, attemptRevoked, readErr = partitionChangedAdministrativeRoles(r.Context(), database, tx, insert, attemptRemoved)
				if readErr != nil {
					return readErr
				}
			}
			added, removed = insert, attemptRemoved
			grantedAdmin, revokedAdmin = attemptGranted, attemptRevoked
			return nil
		})
		if handleAdministratorChangeRefused(w, r, auditLogger, err) {
			return
		}
		if errors.Is(err, errLastAdministrator) {
			writeLastAdministrator(w, r)
			return
		}
		if err != nil {
			writeListSaveFailure(w, r, err, "user_id", user.ID)
			return
		}

		loggedInSubject := callerSubject(r)
		for _, roleID := range added {
			auditLogger.Log(r.Context(), audit.EventAddedUserRole, map[string]interface{}{
				"user_id":        user.ID,
				"role_id":        roleID,
				"logged_in_user": loggedInSubject,
			})
		}
		for _, roleID := range removed {
			auditLogger.Log(r.Context(), audit.EventDeletedUserRole, map[string]interface{}{
				"user_id":        user.ID,
				"role_id":        roleID,
				"logged_in_user": loggedInSubject,
			})
		}
		recordRoleAssignmentAdminChanges(r, auditLogger, targetKindUser, user.ID, changeGranted, grantedAdmin)
		recordRoleAssignmentAdminChanges(r, auditLogger, targetKindUser, user.ID, changeRevoked, revokedAdmin)

		writeJSON(w, r, http.StatusOK, api.SuccessResponse{Success: true})
	}
}

func HandleGroupRolesGet(database groupRolesDatabase) http.HandlerFunc {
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
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting group by ID for roles"), "group_id", id)
			return
		}
		if group == nil {
			writeJSONError(w, "Group not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		assignments, err := database.GetGroupRolesByGroupID(r.Context(), nil, group.ID)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting group roles"), "group_id", group.ID)
			return
		}
		roleIDs := make([]int64, 0, len(assignments))
		for _, a := range assignments {
			roleIDs = append(roleIDs, a.RoleID)
		}
		rolesResp, err := loadRoleResponses(r.Context(), database, roleIDs)
		if err != nil {
			writeInternalServerError(w, r, err, "group_id", group.ID)
			return
		}
		memberCounts, clientMemberCounts, err := countGroupMembers(r.Context(), database, []record.Group{*group})
		if err != nil {
			writeInternalServerError(w, r, err, "group_id", group.ID)
			return
		}

		writeJSON(w, r, http.StatusOK, api.GetGroupRolesResponse{
			Group: *apimapping.ToGroupResponse(group, memberCounts[group.ID], clientMemberCounts[group.ID]),
			Roles: rolesResp,
		})
	}
}

func HandleGroupRolesPut(database groupRolesDatabase, auditLogger AuditLogger) http.HandlerFunc {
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

		var request api.UpdateGroupRolesRequest
		if decodeErr := json.NewDecoder(r.Body).Decode(&request); decodeErr != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}
		if request.ExpectedRoleIDs == nil {
			writeJSONError(w, "expectedRoleIds is required: send the role ids as you last read them, or [] if there were none.", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}
		wanted := firstOccurrences(request.RoleIDs)

		group, err := database.GetGroupByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting group by ID for roles update"), "group_id", id)
			return
		}
		if group == nil {
			writeJSONError(w, "Group not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		if len(wanted) > 0 {
			roles, rolesErr := database.GetRolesByIDs(r.Context(), nil, wanted)
			if rolesErr != nil {
				writeInternalServerError(w, r, errs.Wrap(rolesErr, "database error validating role IDs for group roles update"), "group_id", group.ID, "role_ids", wanted)
				return
			}
			if len(roles) != len(wanted) {
				writeJSONError(w, "Role not found", "NOT_FOUND", http.StatusNotFound)
				return
			}
		}

		if !holderRolesGrantCeilingAllows(w, r, database, auditLogger, targetKindGroup, group.ID, wanted, request.ExpectedRoleIDs, func() ([]int64, error) {
			stored, readErr := database.GetGroupRolesByGroupID(r.Context(), nil, group.ID)
			if readErr != nil {
				return nil, readErr
			}
			ids := make([]int64, 0, len(stored))
			for _, gr := range stored {
				ids = append(ids, gr.RoleID)
			}
			return ids, nil
		}) {
			return
		}
		if !groupTargetCeilingAllows(w, r, database, auditLogger, group.ID) {
			return
		}
		if !groupClientMembersScopeAllows(w, r, database, group.ID) {
			return
		}
		holdsManage := callerHoldsManage(r)
		holdsClientsWrite := callerHasClientsWrite(r)

		roleKey := func(gr record.GroupRole) int64 { return gr.RoleID }
		rowID := func(gr record.GroupRole) int64 { return gr.ID }

		var added, removed []int64
		var grantedAdmin, revokedAdmin []administrativeRole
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
			stored, loadErr := database.GetGroupRolesByGroupID(r.Context(), tx, group.ID)
			if loadErr != nil {
				return errs.Wrap(loadErr, "database error loading group roles before update")
			}
			if !sameSet(stored, roleKey, request.ExpectedRoleIDs) {
				return errListChanged
			}

			insert, remove := replaceSet(stored, roleKey, rowID, wanted)
			attemptRemoved := revokedKeys(stored, roleKey, wanted)
			var attemptGranted, attemptRevoked []administrativeRole
			if !holdsManage {
				changed := append(append([]int64{}, insert...), attemptRemoved...)
				if ceilingErr := checkRoleAssignmentCeilingTx(r.Context(), database, tx, targetKindGroup, group.ID, changed); ceilingErr != nil {
					return ceilingErr
				}
				if ceilingErr := checkGroupTargetCeilingTx(r.Context(), database, tx, group.ID); ceilingErr != nil {
					return ceilingErr
				}
				if !holdsClientsWrite {
					if scopeErr := checkGroupClientMembersScopeTx(r.Context(), database, tx, group.ID); scopeErr != nil {
						return scopeErr
					}
				}
			} else {
				// Even authserver:manage cannot assign an administrative role to a group in
				// new-user defaults under the administrators' lock (#1122 decisions 10 and 11).
				if len(insert) > 0 {
					var readErr error
					attemptGranted, readErr = administrativeRoles(r.Context(), database, tx, insert)
					if readErr != nil {
						return readErr
					}
					if len(attemptGranted) > 0 {
						inDefaults, defaultErr := database.IsGroupInNewUserDefaults(r.Context(), tx, group.ID)
						if defaultErr != nil {
							return errs.Wrap(defaultErr, "database error checking new-user default groups under lock")
						}
						if inDefaults {
							return errGroupNewUserDefaultAdministrativeRole
						}
					}
				}
				removesManage, guardReadErr := administrators.rolesGiveManage(r.Context(), attemptRemoved)
				if guardReadErr != nil {
					return guardReadErr
				}
				if decideErr := administrators.decide(r.Context(), removesManage); decideErr != nil {
					return decideErr
				}
			}

			for _, idToDelete := range remove {
				if deleteErr := database.DeleteGroupRole(r.Context(), tx, idToDelete); deleteErr != nil {
					return errs.Wrapf(deleteErr, "database error deleting group role %d", idToDelete)
				}
			}
			for _, roleID := range insert {
				if createErr := database.CreateGroupRole(r.Context(), tx, &record.GroupRole{
					GroupID: group.ID,
					RoleID:  roleID,
				}); createErr != nil {
					return errs.Wrapf(createErr, "database error assigning role %d to group", roleID)
				}
			}

			var attemptUserCount, attemptClientCount int
			if holdsManage {
				if guardErr := administrators.leavesAnAdministrator(r.Context()); guardErr != nil {
					return guardErr
				}
				if len(attemptRemoved) > 0 {
					var readErr error
					attemptRevoked, readErr = administrativeRoles(r.Context(), database, tx, attemptRemoved)
					if readErr != nil {
						return readErr
					}
				}
				if len(attemptGranted) > 0 || len(attemptRevoked) > 0 {
					var countErr error
					attemptUserCount, attemptClientCount, countErr = countGroupMembersTx(r.Context(), database, tx, group.ID)
					if countErr != nil {
						return countErr
					}
				}
			}
			added, removed = insert, attemptRemoved
			grantedAdmin, revokedAdmin = attemptGranted, attemptRevoked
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
		if errors.Is(err, errGroupNewUserDefaultAdministrativeRole) {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeGroupNewUserDefaultAdministrativeRole, nil))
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

		loggedInSubject := callerSubject(r)
		for _, roleID := range added {
			auditLogger.Log(r.Context(), audit.EventAddedGroupRole, map[string]interface{}{
				"group_id":       group.ID,
				"role_id":        roleID,
				"logged_in_user": loggedInSubject,
			})
		}
		for _, roleID := range removed {
			auditLogger.Log(r.Context(), audit.EventDeletedGroupRole, map[string]interface{}{
				"group_id":       group.ID,
				"role_id":        roleID,
				"logged_in_user": loggedInSubject,
			})
		}
		recordGroupRoleAssignmentAdminChanges(r, auditLogger, group.ID, changeGranted, grantedAdmin, groupUserCount, groupClientCount)
		recordGroupRoleAssignmentAdminChanges(r, auditLogger, group.ID, changeRevoked, revokedAdmin, groupUserCount, groupClientCount)

		writeJSON(w, r, http.StatusOK, api.SuccessResponse{Success: true})
	}
}

func HandleClientRolesGet(database clientRolesDatabase) http.HandlerFunc {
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
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting client by ID for roles"), "client_id", id)
			return
		}
		if client == nil {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		assignments, err := database.GetClientRolesByClientID(r.Context(), nil, client.ID)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting client roles"), "client_id", client.ID)
			return
		}
		roleIDs := make([]int64, 0, len(assignments))
		for _, a := range assignments {
			roleIDs = append(roleIDs, a.RoleID)
		}
		rolesResp, err := loadRoleResponses(r.Context(), database, roleIDs)
		if err != nil {
			writeInternalServerError(w, r, err, "client_id", client.ID)
			return
		}

		writeJSON(w, r, http.StatusOK, api.GetClientRolesResponse{
			Client: *apimapping.ToClientResponse(r.Context(), client),
			Roles:  rolesResp,
		})
	}
}

func HandleClientRolesPut(database clientRolesDatabase, auditLogger AuditLogger) http.HandlerFunc {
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

		var request api.UpdateClientRolesRequest
		if decodeErr := json.NewDecoder(r.Body).Decode(&request); decodeErr != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}
		if request.ExpectedRoleIDs == nil {
			writeJSONError(w, "expectedRoleIds is required: send the role ids as you last read them, or [] if there were none.", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}
		wanted := firstOccurrences(request.RoleIDs)

		client, err := database.GetClientByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting client by ID for roles update"), "client_id", id)
			return
		}
		if client == nil {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		if len(wanted) > 0 {
			roles, rolesErr := database.GetRolesByIDs(r.Context(), nil, wanted)
			if rolesErr != nil {
				writeInternalServerError(w, r, errs.Wrap(rolesErr, "database error validating role IDs for client roles update"), "client_id", client.ID, "role_ids", wanted)
				return
			}
			if len(roles) != len(wanted) {
				writeJSONError(w, "Role not found", "NOT_FOUND", http.StatusNotFound)
				return
			}
		}

		if !holderRolesGrantCeilingAllows(w, r, database, auditLogger, targetKindClient, client.ID, wanted, request.ExpectedRoleIDs, func() ([]int64, error) {
			stored, readErr := database.GetClientRolesByClientID(r.Context(), nil, client.ID)
			if readErr != nil {
				return nil, readErr
			}
			ids := make([]int64, 0, len(stored))
			for _, cr := range stored {
				ids = append(ids, cr.RoleID)
			}
			return ids, nil
		}) {
			return
		}
		if !clientTargetCeilingAllows(w, r, database, auditLogger, client) {
			return
		}
		holdsManage := callerHoldsManage(r)

		roleKey := func(cr record.ClientRole) int64 { return cr.RoleID }
		rowID := func(cr record.ClientRole) int64 { return cr.ID }

		var added, removed []int64
		var grantedAdmin, revokedAdmin []administrativeRole
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			if _, lockErr := database.AcquireManagePermissionRow(r.Context(), tx); lockErr != nil {
				return errs.Wrap(lockErr, "unable to take the administrators' lock")
			}
			var currentClient *record.Client
			if !holdsManage {
				var readErr error
				currentClient, readErr = database.GetClientByID(r.Context(), tx, client.ID)
				if readErr != nil {
					return errs.Wrap(readErr, "database error reloading client under lock")
				}
				if currentClient == nil {
					return errClientNotFound
				}
			}

			stored, loadErr := database.GetClientRolesByClientID(r.Context(), tx, client.ID)
			if loadErr != nil {
				return errs.Wrap(loadErr, "database error loading client roles before update")
			}
			if !sameSet(stored, roleKey, request.ExpectedRoleIDs) {
				return errListChanged
			}

			insert, remove := replaceSet(stored, roleKey, rowID, wanted)
			attemptRemoved := revokedKeys(stored, roleKey, wanted)
			if !holdsManage {
				changed := append(append([]int64{}, insert...), attemptRemoved...)
				if ceilingErr := checkRoleAssignmentCeilingTx(r.Context(), database, tx, targetKindClient, client.ID, changed); ceilingErr != nil {
					return ceilingErr
				}
				if ceilingErr := checkClientTargetCeilingTx(r.Context(), database, tx, currentClient); ceilingErr != nil {
					return ceilingErr
				}
			}

			for _, idToDelete := range remove {
				if deleteErr := database.DeleteClientRole(r.Context(), tx, idToDelete); deleteErr != nil {
					return errs.Wrapf(deleteErr, "database error deleting client role %d", idToDelete)
				}
			}
			for _, roleID := range insert {
				if createErr := database.CreateClientRole(r.Context(), tx, &record.ClientRole{
					ClientID: client.ID,
					RoleID:   roleID,
				}); createErr != nil {
					return errs.Wrapf(createErr, "database error assigning role %d to client", roleID)
				}
			}

			var attemptGranted, attemptRevoked []administrativeRole
			if holdsManage {
				var readErr error
				attemptGranted, attemptRevoked, readErr = partitionChangedAdministrativeRoles(r.Context(), database, tx, insert, attemptRemoved)
				if readErr != nil {
					return readErr
				}
			}
			added, removed = insert, attemptRemoved
			grantedAdmin, revokedAdmin = attemptGranted, attemptRevoked
			return nil
		})
		if handleAdministratorChangeRefused(w, r, auditLogger, err) {
			return
		}
		if errors.Is(err, errClientNotFound) {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if err != nil {
			writeListSaveFailure(w, r, err, "client_id", client.ID)
			return
		}

		loggedInSubject := callerSubject(r)
		for _, roleID := range added {
			auditLogger.Log(r.Context(), audit.EventAddedClientRole, map[string]interface{}{
				"client_id":      client.ID,
				"role_id":        roleID,
				"logged_in_user": loggedInSubject,
			})
		}
		for _, roleID := range removed {
			auditLogger.Log(r.Context(), audit.EventDeletedClientRole, map[string]interface{}{
				"client_id":      client.ID,
				"role_id":        roleID,
				"logged_in_user": loggedInSubject,
			})
		}
		recordRoleAssignmentAdminChanges(r, auditLogger, targetKindClient, client.ID, changeGranted, grantedAdmin)
		recordRoleAssignmentAdminChanges(r, auditLogger, targetKindClient, client.ID, changeRevoked, revokedAdmin)

		writeJSON(w, r, http.StatusOK, api.SuccessResponse{Success: true})
	}
}
