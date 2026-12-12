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

var (
	errRoleAlreadyAssigned = errors.New("the holder already holds this role")
	errRoleNotAssigned     = errors.New("the holder does not hold this role")
	errUserNotFound        = errors.New("user not found")
	errGroupNotFound       = errors.New("group not found")
)

type roleUsersDatabase interface {
	userTargetPolicyDatabase
	lastAdministratorDatabase
	CreateUserRole(ctx context.Context, tx *sql.Tx, userRole *record.UserRole) error
	DeleteUserRole(ctx context.Context, tx *sql.Tx, userRoleID int64) error
	GetRoleByID(ctx context.Context, tx *sql.Tx, roleID int64) (*record.Role, error)
	GetRoleUsersPaginated(ctx context.Context, tx *sql.Tx, roleID int64, page int, pageSize int) ([]record.User, int, error)
	GetUserByID(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	GetUserRoleByUserIDAndRoleID(ctx context.Context, tx *sql.Tx, userID, roleID int64) (*record.UserRole, error)
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
}

type roleGroupsDatabase interface {
	administrativeGroupPolicyDatabase
	groupClientMembersPolicyDatabase
	groupMemberCounter
	lastAdministratorDatabase
	CreateGroupRole(ctx context.Context, tx *sql.Tx, groupRole *record.GroupRole) error
	DeleteGroupRole(ctx context.Context, tx *sql.Tx, groupRoleID int64) error
	GetGroupByID(ctx context.Context, tx *sql.Tx, groupID int64) (*record.Group, error)
	GetGroupRoleByGroupIDAndRoleID(ctx context.Context, tx *sql.Tx, groupID, roleID int64) (*record.GroupRole, error)
	GetRoleByID(ctx context.Context, tx *sql.Tx, roleID int64) (*record.Role, error)
	GetRoleGroupsPaginated(ctx context.Context, tx *sql.Tx, roleID int64, page int, pageSize int) ([]record.Group, int, error)
	IsGroupInNewUserDefaults(ctx context.Context, tx *sql.Tx, groupID int64) (bool, error)
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
}

type roleClientsDatabase interface {
	clientTargetPolicyDatabase
	AcquireManagePermissionRow(ctx context.Context, tx *sql.Tx) (int64, error)
	CreateClientRole(ctx context.Context, tx *sql.Tx, clientRole *record.ClientRole) error
	DeleteClientRole(ctx context.Context, tx *sql.Tx, clientRoleID int64) error
	GetClientByID(ctx context.Context, tx *sql.Tx, clientID int64) (*record.Client, error)
	GetClientRoleByClientIDAndRoleID(ctx context.Context, tx *sql.Tx, clientID, roleID int64) (*record.ClientRole, error)
	GetRoleByID(ctx context.Context, tx *sql.Tx, roleID int64) (*record.Role, error)
	GetRoleClientsPaginated(ctx context.Context, tx *sql.Tx, roleID int64, page int, pageSize int) ([]record.Client, int, error)
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
}

func parseRoleHoldersPagination(r *http.Request) (page, size int) {
	page = 1
	if v := r.URL.Query().Get("page"); v != "" {
		if p, err := strconv.Atoi(v); err == nil && p > 0 {
			page = p
		}
	}
	size = 10
	if v := r.URL.Query().Get("size"); v != "" {
		if s, err := strconv.Atoi(v); err == nil && s > 0 && s <= 200 {
			size = s
		}
	}
	return page, size
}

func HandleRoleUsersGet(database roleUsersDatabase) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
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
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting role by ID for users"), "role_id", roleID)
			return
		}
		if role == nil {
			writeJSONError(w, "Role not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		page, size := parseRoleHoldersPagination(r)
		users, total, err := database.GetRoleUsersPaginated(r.Context(), nil, role.ID, page, size)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting role users paginated"), "role_id", role.ID, "page", page, "size", size)
			return
		}
		userResponses := apimapping.ToUserResponses(users)
		if userResponses == nil {
			userResponses = []api.UserResponse{}
		}

		writeJSON(w, r, http.StatusOK, api.GetRoleUsersResponse{
			Users: userResponses,
			Total: total,
			Page:  page,
			Size:  size,
		})
	}
}

func HandleRoleUserAddPost(database roleUsersDatabase, auditLogger AuditLogger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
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

		var addReq api.AddRoleUserRequest
		if decodeErr := json.NewDecoder(r.Body).Decode(&addReq); decodeErr != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}

		role, err := database.GetRoleByID(r.Context(), nil, roleID)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting role by ID for user add"), "role_id", roleID)
			return
		}
		if role == nil {
			writeJSONError(w, "Role not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		user, err := database.GetUserByID(r.Context(), nil, addReq.UserID)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting user by ID for role add"), "user_id", addReq.UserID, "role_id", role.ID)
			return
		}
		if user == nil {
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		existing, err := database.GetUserRoleByUserIDAndRoleID(r.Context(), nil, user.ID, role.ID)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error checking existing user role"), "user_id", user.ID, "role_id", role.ID)
			return
		}
		if existing != nil {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeRoleUserAlreadyHolds, nil))
			return
		}

		if !roleAssignmentCeilingAllows(w, r, database, auditLogger, targetKindUser, user.ID, []int64{role.ID}) {
			return
		}
		if !userTargetCeilingAllows(w, r, database, auditLogger, user.ID) {
			return
		}
		holdsManage := callerHoldsManage(r)

		var adminRoles []administrativeRole
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			adminRoles = nil
			if _, lockErr := database.AcquireManagePermissionRow(r.Context(), tx); lockErr != nil {
				return errs.Wrap(lockErr, "unable to take the administrators' lock")
			}
			currentRole, roleErr := database.GetRoleByID(r.Context(), tx, role.ID)
			if roleErr != nil {
				return errs.Wrap(roleErr, "database error reloading role under lock")
			}
			if currentRole == nil {
				return errRoleNotFound
			}
			currentUser, userErr := database.GetUserByID(r.Context(), tx, user.ID)
			if userErr != nil {
				return errs.Wrap(userErr, "database error reloading user under lock")
			}
			if currentUser == nil {
				return errUserNotFound
			}
			currentAssignment, checkErr := database.GetUserRoleByUserIDAndRoleID(r.Context(), tx, user.ID, role.ID)
			if checkErr != nil {
				return errs.Wrap(checkErr, "database error checking existing user role under lock")
			}
			if currentAssignment != nil {
				return errRoleAlreadyAssigned
			}
			if !holdsManage {
				if ceilingErr := checkRoleAssignmentCeilingTx(r.Context(), database, tx, targetKindUser, user.ID, []int64{role.ID}); ceilingErr != nil {
					return ceilingErr
				}
				if ceilingErr := checkUserTargetCeilingTx(r.Context(), database, tx, user.ID); ceilingErr != nil {
					return ceilingErr
				}
			}
			if createErr := database.CreateUserRole(r.Context(), tx, &record.UserRole{
				UserID: user.ID,
				RoleID: role.ID,
			}); createErr != nil {
				if errors.Is(createErr, data.ErrUniqueViolation) {
					return errRoleAlreadyAssigned
				}
				return errs.Wrap(createErr, "database error creating user role")
			}
			if holdsManage {
				roles, readErr := administrativeRoles(r.Context(), database, tx, []int64{role.ID})
				if readErr != nil {
					return readErr
				}
				adminRoles = roles
			}
			return nil
		})
		if errors.Is(err, errRoleNotFound) {
			writeJSONError(w, "Role not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if errors.Is(err, errUserNotFound) {
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if errors.Is(err, errRoleAlreadyAssigned) {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeRoleUserAlreadyHolds, nil))
			return
		}
		if handleAdministratorChangeRefused(w, r, auditLogger, err) {
			return
		}
		if err != nil {
			writeInternalServerError(w, r, err, "user_id", user.ID, "role_id", role.ID)
			return
		}

		auditLogger.Log(r.Context(), audit.EventAddedUserRole, map[string]interface{}{
			"user_id":        user.ID,
			"role_id":        role.ID,
			"logged_in_user": callerSubject(r),
		})
		recordRoleAssignmentAdminChanges(r, auditLogger, targetKindUser, user.ID, changeGranted, adminRoles)

		writeJSON(w, r, http.StatusCreated, api.SuccessResponse{Success: true})
	}
}

func HandleRoleUserDelete(database roleUsersDatabase, auditLogger AuditLogger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		roleIDStr := r.PathValue("id")
		if roleIDStr == "" {
			writeJSONError(w, "Role ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}
		roleID, err := strconv.ParseInt(roleIDStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid role ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		userIDStr := r.PathValue("userId")
		if userIDStr == "" {
			writeJSONError(w, "User ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}
		userID, err := strconv.ParseInt(userIDStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid user ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		role, err := database.GetRoleByID(r.Context(), nil, roleID)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting role by ID for user delete"), "role_id", roleID)
			return
		}
		if role == nil {
			writeJSONError(w, "Role not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		user, err := database.GetUserByID(r.Context(), nil, userID)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting user by ID for role delete"), "user_id", userID, "role_id", role.ID)
			return
		}
		if user == nil {
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		userRole, err := database.GetUserRoleByUserIDAndRoleID(r.Context(), nil, user.ID, role.ID)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error checking user role for delete"), "user_id", user.ID, "role_id", role.ID)
			return
		}
		if userRole == nil {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeRoleUserNotHolder, nil))
			return
		}

		if !roleAssignmentCeilingAllows(w, r, database, auditLogger, targetKindUser, user.ID, []int64{role.ID}) {
			return
		}
		if !userTargetCeilingAllows(w, r, database, auditLogger, user.ID) {
			return
		}
		holdsManage := callerHoldsManage(r)

		var adminRoles []administrativeRole
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			adminRoles = nil
			administrators, lockErr := lockAdministrators(r.Context(), database, tx)
			if lockErr != nil {
				return lockErr
			}
			currentAssignment, checkErr := database.GetUserRoleByUserIDAndRoleID(r.Context(), tx, user.ID, role.ID)
			if checkErr != nil {
				return errs.Wrap(checkErr, "database error reloading user role under lock")
			}
			if currentAssignment == nil {
				currentRole, roleErr := database.GetRoleByID(r.Context(), tx, role.ID)
				if roleErr != nil {
					return errs.Wrap(roleErr, "database error reloading role under lock")
				}
				if currentRole == nil {
					return errRoleNotFound
				}
				currentUser, userErr := database.GetUserByID(r.Context(), tx, user.ID)
				if userErr != nil {
					return errs.Wrap(userErr, "database error reloading user under lock")
				}
				if currentUser == nil {
					return errUserNotFound
				}
				return errRoleNotAssigned
			}
			if !holdsManage {
				if ceilingErr := checkRoleAssignmentCeilingTx(r.Context(), database, tx, targetKindUser, user.ID, []int64{role.ID}); ceilingErr != nil {
					return ceilingErr
				}
				if ceilingErr := checkUserTargetCeilingTx(r.Context(), database, tx, user.ID); ceilingErr != nil {
					return ceilingErr
				}
			} else {
				givesManage, readErr := administrators.rolesGiveManage(r.Context(), []int64{role.ID})
				if readErr != nil {
					return readErr
				}
				if decideErr := administrators.decide(r.Context(), givesManage); decideErr != nil {
					return decideErr
				}
			}
			if deleteErr := database.DeleteUserRole(r.Context(), tx, currentAssignment.ID); deleteErr != nil {
				return errs.Wrap(deleteErr, "database error deleting user role")
			}
			if holdsManage {
				if guardErr := administrators.leavesAnAdministrator(r.Context()); guardErr != nil {
					return guardErr
				}
				roles, readErr := administrativeRoles(r.Context(), database, tx, []int64{role.ID})
				if readErr != nil {
					return readErr
				}
				adminRoles = roles
			}
			return nil
		})
		if errors.Is(err, errRoleNotFound) {
			writeJSONError(w, "Role not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if errors.Is(err, errUserNotFound) {
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if errors.Is(err, errRoleNotAssigned) {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeRoleUserNotHolder, nil))
			return
		}
		if handleAdministratorChangeRefused(w, r, auditLogger, err) {
			return
		}
		if errors.Is(err, errLastAdministrator) {
			writeLastAdministrator(w, r)
			return
		}
		if err != nil {
			writeInternalServerError(w, r, err, "user_id", user.ID, "role_id", role.ID)
			return
		}

		auditLogger.Log(r.Context(), audit.EventDeletedUserRole, map[string]interface{}{
			"user_id":        user.ID,
			"role_id":        role.ID,
			"logged_in_user": callerSubject(r),
		})
		recordRoleAssignmentAdminChanges(r, auditLogger, targetKindUser, user.ID, changeRevoked, adminRoles)

		writeJSON(w, r, http.StatusOK, api.SuccessResponse{Success: true})
	}
}

func HandleRoleGroupsGet(database roleGroupsDatabase) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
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
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting role by ID for groups"), "role_id", roleID)
			return
		}
		if role == nil {
			writeJSONError(w, "Role not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		page, size := parseRoleHoldersPagination(r)
		groups, total, err := database.GetRoleGroupsPaginated(r.Context(), nil, role.ID, page, size)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting role groups paginated"), "role_id", role.ID, "page", page, "size", size)
			return
		}
		memberCounts, clientMemberCounts, err := countGroupMembers(r.Context(), database, groups)
		if err != nil {
			writeInternalServerError(w, r, err, "role_id", role.ID)
			return
		}

		writeJSON(w, r, http.StatusOK, api.GetRoleGroupsResponse{
			Groups: apimapping.ToGroupResponses(groups, memberCounts, clientMemberCounts),
			Total:  total,
			Page:   page,
			Size:   size,
		})
	}
}

func HandleRoleGroupAddPost(database roleGroupsDatabase, auditLogger AuditLogger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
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

		var addReq api.AddRoleGroupRequest
		if decodeErr := json.NewDecoder(r.Body).Decode(&addReq); decodeErr != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}

		role, err := database.GetRoleByID(r.Context(), nil, roleID)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting role by ID for group add"), "role_id", roleID)
			return
		}
		if role == nil {
			writeJSONError(w, "Role not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		group, err := database.GetGroupByID(r.Context(), nil, addReq.GroupID)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting group by ID for role add"), "group_id", addReq.GroupID, "role_id", role.ID)
			return
		}
		if group == nil {
			writeJSONError(w, "Group not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		existing, err := database.GetGroupRoleByGroupIDAndRoleID(r.Context(), nil, group.ID, role.ID)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error checking existing group role"), "group_id", group.ID, "role_id", role.ID)
			return
		}
		if existing != nil {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeRoleGroupAlreadyHolds, nil))
			return
		}

		if !roleAssignmentCeilingAllows(w, r, database, auditLogger, targetKindGroup, group.ID, []int64{role.ID}) {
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

		var adminRoles []administrativeRole
		var groupUserCount, groupClientCount int
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			var attemptAdminRoles []administrativeRole
			var attemptUserCount, attemptClientCount int
			if _, lockErr := database.AcquireManagePermissionRow(r.Context(), tx); lockErr != nil {
				return errs.Wrap(lockErr, "unable to take the administrators' lock")
			}
			currentRole, roleErr := database.GetRoleByID(r.Context(), tx, role.ID)
			if roleErr != nil {
				return errs.Wrap(roleErr, "database error reloading role under lock")
			}
			if currentRole == nil {
				return errRoleNotFound
			}
			currentGroup, groupErr := database.GetGroupByID(r.Context(), tx, group.ID)
			if groupErr != nil {
				return errs.Wrap(groupErr, "database error reloading group under lock")
			}
			if currentGroup == nil {
				return errGroupNotFound
			}
			currentAssignment, checkErr := database.GetGroupRoleByGroupIDAndRoleID(r.Context(), tx, group.ID, role.ID)
			if checkErr != nil {
				return errs.Wrap(checkErr, "database error checking existing group role under lock")
			}
			if currentAssignment != nil {
				return errRoleAlreadyAssigned
			}
			if !holdsManage {
				if ceilingErr := checkRoleAssignmentCeilingTx(r.Context(), database, tx, targetKindGroup, group.ID, []int64{role.ID}); ceilingErr != nil {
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
				roles, readErr := administrativeRoles(r.Context(), database, tx, []int64{role.ID})
				if readErr != nil {
					return readErr
				}
				attemptAdminRoles = roles
				if len(attemptAdminRoles) > 0 {
					inDefaults, defaultErr := database.IsGroupInNewUserDefaults(r.Context(), tx, group.ID)
					if defaultErr != nil {
						return errs.Wrap(defaultErr, "database error checking new-user default groups under lock")
					}
					if inDefaults {
						return errGroupNewUserDefaultAdministrativeRole
					}
				}
			}
			if createErr := database.CreateGroupRole(r.Context(), tx, &record.GroupRole{
				GroupID: group.ID,
				RoleID:  role.ID,
			}); createErr != nil {
				if errors.Is(createErr, data.ErrUniqueViolation) {
					return errRoleAlreadyAssigned
				}
				return errs.Wrap(createErr, "database error creating group role")
			}
			if holdsManage && len(attemptAdminRoles) > 0 {
				var countErr error
				attemptUserCount, attemptClientCount, countErr = countGroupMembersTx(r.Context(), database, tx, group.ID)
				if countErr != nil {
					return countErr
				}
			}
			adminRoles = attemptAdminRoles
			groupUserCount, groupClientCount = attemptUserCount, attemptClientCount
			return nil
		})
		if errors.Is(err, errRoleNotFound) {
			writeJSONError(w, "Role not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if errors.Is(err, errGroupNotFound) {
			writeJSONError(w, "Group not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if errors.Is(err, errRoleAlreadyAssigned) {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeRoleGroupAlreadyHolds, nil))
			return
		}
		if errors.Is(err, errGroupNewUserDefaultAdministrativeRole) {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeGroupNewUserDefaultAdministrativeRole, nil))
			return
		}
		if handleAdministratorChangeRefused(w, r, auditLogger, err) {
			return
		}
		if handleGroupClientMembersScopeRequired(w, r, err) {
			return
		}
		if err != nil {
			writeInternalServerError(w, r, err, "group_id", group.ID, "role_id", role.ID)
			return
		}

		auditLogger.Log(r.Context(), audit.EventAddedGroupRole, map[string]interface{}{
			"group_id":       group.ID,
			"role_id":        role.ID,
			"logged_in_user": callerSubject(r),
		})
		recordGroupRoleAssignmentAdminChanges(r, auditLogger, group.ID, changeGranted, adminRoles, groupUserCount, groupClientCount)

		writeJSON(w, r, http.StatusCreated, api.SuccessResponse{Success: true})
	}
}

func HandleRoleGroupDelete(database roleGroupsDatabase, auditLogger AuditLogger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		roleIDStr := r.PathValue("id")
		if roleIDStr == "" {
			writeJSONError(w, "Role ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}
		roleID, err := strconv.ParseInt(roleIDStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid role ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		groupIDStr := r.PathValue("groupId")
		if groupIDStr == "" {
			writeJSONError(w, "Group ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}
		groupID, err := strconv.ParseInt(groupIDStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid group ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		role, err := database.GetRoleByID(r.Context(), nil, roleID)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting role by ID for group delete"), "role_id", roleID)
			return
		}
		if role == nil {
			writeJSONError(w, "Role not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		group, err := database.GetGroupByID(r.Context(), nil, groupID)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting group by ID for role delete"), "group_id", groupID, "role_id", role.ID)
			return
		}
		if group == nil {
			writeJSONError(w, "Group not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		groupRole, err := database.GetGroupRoleByGroupIDAndRoleID(r.Context(), nil, group.ID, role.ID)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error checking group role for delete"), "group_id", group.ID, "role_id", role.ID)
			return
		}
		if groupRole == nil {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeRoleGroupNotHolder, nil))
			return
		}

		if !roleAssignmentCeilingAllows(w, r, database, auditLogger, targetKindGroup, group.ID, []int64{role.ID}) {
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

		var adminRoles []administrativeRole
		var groupUserCount, groupClientCount int
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			var attemptAdminRoles []administrativeRole
			var attemptUserCount, attemptClientCount int
			administrators, lockErr := lockAdministrators(r.Context(), database, tx)
			if lockErr != nil {
				return lockErr
			}
			currentAssignment, checkErr := database.GetGroupRoleByGroupIDAndRoleID(r.Context(), tx, group.ID, role.ID)
			if checkErr != nil {
				return errs.Wrap(checkErr, "database error reloading group role under lock")
			}
			if currentAssignment == nil {
				currentRole, roleErr := database.GetRoleByID(r.Context(), tx, role.ID)
				if roleErr != nil {
					return errs.Wrap(roleErr, "database error reloading role under lock")
				}
				if currentRole == nil {
					return errRoleNotFound
				}
				currentGroup, groupErr := database.GetGroupByID(r.Context(), tx, group.ID)
				if groupErr != nil {
					return errs.Wrap(groupErr, "database error reloading group under lock")
				}
				if currentGroup == nil {
					return errGroupNotFound
				}
				return errRoleNotAssigned
			}
			if !holdsManage {
				if ceilingErr := checkRoleAssignmentCeilingTx(r.Context(), database, tx, targetKindGroup, group.ID, []int64{role.ID}); ceilingErr != nil {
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
				givesManage, readErr := administrators.rolesGiveManage(r.Context(), []int64{role.ID})
				if readErr != nil {
					return readErr
				}
				if decideErr := administrators.decide(r.Context(), givesManage); decideErr != nil {
					return decideErr
				}
			}
			if deleteErr := database.DeleteGroupRole(r.Context(), tx, currentAssignment.ID); deleteErr != nil {
				return errs.Wrap(deleteErr, "database error deleting group role")
			}
			if holdsManage {
				if guardErr := administrators.leavesAnAdministrator(r.Context()); guardErr != nil {
					return guardErr
				}
				roles, readErr := administrativeRoles(r.Context(), database, tx, []int64{role.ID})
				if readErr != nil {
					return readErr
				}
				attemptAdminRoles = roles
				if len(attemptAdminRoles) > 0 {
					attemptUserCount, attemptClientCount, readErr = countGroupMembersTx(r.Context(), database, tx, group.ID)
					if readErr != nil {
						return readErr
					}
				}
			}
			adminRoles = attemptAdminRoles
			groupUserCount, groupClientCount = attemptUserCount, attemptClientCount
			return nil
		})
		if errors.Is(err, errRoleNotFound) {
			writeJSONError(w, "Role not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if errors.Is(err, errGroupNotFound) {
			writeJSONError(w, "Group not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if errors.Is(err, errRoleNotAssigned) {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeRoleGroupNotHolder, nil))
			return
		}
		if handleAdministratorChangeRefused(w, r, auditLogger, err) {
			return
		}
		if handleGroupClientMembersScopeRequired(w, r, err) {
			return
		}
		if errors.Is(err, errLastAdministrator) {
			writeLastAdministrator(w, r)
			return
		}
		if err != nil {
			writeInternalServerError(w, r, err, "group_id", group.ID, "role_id", role.ID)
			return
		}

		auditLogger.Log(r.Context(), audit.EventDeletedGroupRole, map[string]interface{}{
			"group_id":       group.ID,
			"role_id":        role.ID,
			"logged_in_user": callerSubject(r),
		})
		recordGroupRoleAssignmentAdminChanges(r, auditLogger, group.ID, changeRevoked, adminRoles, groupUserCount, groupClientCount)

		writeJSON(w, r, http.StatusOK, api.SuccessResponse{Success: true})
	}
}

func HandleRoleClientsGet(database roleClientsDatabase) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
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
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting role by ID for clients"), "role_id", roleID)
			return
		}
		if role == nil {
			writeJSONError(w, "Role not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		page, size := parseRoleHoldersPagination(r)
		clients, total, err := database.GetRoleClientsPaginated(r.Context(), nil, role.ID, page, size)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting role clients paginated"), "role_id", role.ID, "page", page, "size", size)
			return
		}

		writeJSON(w, r, http.StatusOK, api.GetRoleClientsResponse{
			Clients: apimapping.ToClientResponses(r.Context(), clients),
			Total:   total,
			Page:    page,
			Size:    size,
		})
	}
}

func HandleRoleClientAddPost(database roleClientsDatabase, auditLogger AuditLogger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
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

		var addReq api.AddRoleClientRequest
		if decodeErr := json.NewDecoder(r.Body).Decode(&addReq); decodeErr != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}

		role, err := database.GetRoleByID(r.Context(), nil, roleID)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting role by ID for client add"), "role_id", roleID)
			return
		}
		if role == nil {
			writeJSONError(w, "Role not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		client, err := database.GetClientByID(r.Context(), nil, addReq.ClientID)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting client by ID for role add"), "client_id", addReq.ClientID, "role_id", role.ID)
			return
		}
		if client == nil {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		existing, err := database.GetClientRoleByClientIDAndRoleID(r.Context(), nil, client.ID, role.ID)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error checking existing client role"), "client_id", client.ID, "role_id", role.ID)
			return
		}
		if existing != nil {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeRoleClientAlreadyHolds, nil))
			return
		}

		if !roleAssignmentCeilingAllows(w, r, database, auditLogger, targetKindClient, client.ID, []int64{role.ID}) {
			return
		}
		if !clientTargetCeilingAllows(w, r, database, auditLogger, client) {
			return
		}
		holdsManage := callerHoldsManage(r)

		var adminRoles []administrativeRole
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			adminRoles = nil
			if _, lockErr := database.AcquireManagePermissionRow(r.Context(), tx); lockErr != nil {
				return errs.Wrap(lockErr, "unable to take the administrators' lock")
			}
			currentRole, roleErr := database.GetRoleByID(r.Context(), tx, role.ID)
			if roleErr != nil {
				return errs.Wrap(roleErr, "database error reloading role under lock")
			}
			if currentRole == nil {
				return errRoleNotFound
			}
			currentClient, clientErr := database.GetClientByID(r.Context(), tx, client.ID)
			if clientErr != nil {
				return errs.Wrap(clientErr, "database error reloading client under lock")
			}
			if currentClient == nil {
				return errClientNotFound
			}
			currentAssignment, checkErr := database.GetClientRoleByClientIDAndRoleID(r.Context(), tx, client.ID, role.ID)
			if checkErr != nil {
				return errs.Wrap(checkErr, "database error checking existing client role under lock")
			}
			if currentAssignment != nil {
				return errRoleAlreadyAssigned
			}
			if !holdsManage {
				if ceilingErr := checkRoleAssignmentCeilingTx(r.Context(), database, tx, targetKindClient, client.ID, []int64{role.ID}); ceilingErr != nil {
					return ceilingErr
				}
				if ceilingErr := checkClientTargetCeilingTx(r.Context(), database, tx, currentClient); ceilingErr != nil {
					return ceilingErr
				}
			}
			if createErr := database.CreateClientRole(r.Context(), tx, &record.ClientRole{
				ClientID: client.ID,
				RoleID:   role.ID,
			}); createErr != nil {
				if errors.Is(createErr, data.ErrUniqueViolation) {
					return errRoleAlreadyAssigned
				}
				return errs.Wrap(createErr, "database error creating client role")
			}
			if holdsManage {
				roles, readErr := administrativeRoles(r.Context(), database, tx, []int64{role.ID})
				if readErr != nil {
					return readErr
				}
				adminRoles = roles
			}
			return nil
		})
		if errors.Is(err, errRoleNotFound) {
			writeJSONError(w, "Role not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if errors.Is(err, errClientNotFound) {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if errors.Is(err, errRoleAlreadyAssigned) {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeRoleClientAlreadyHolds, nil))
			return
		}
		if handleAdministratorChangeRefused(w, r, auditLogger, err) {
			return
		}
		if err != nil {
			writeInternalServerError(w, r, err, "client_id", client.ID, "role_id", role.ID)
			return
		}

		auditLogger.Log(r.Context(), audit.EventAddedClientRole, map[string]interface{}{
			"client_id":      client.ID,
			"role_id":        role.ID,
			"logged_in_user": callerSubject(r),
		})
		recordRoleAssignmentAdminChanges(r, auditLogger, targetKindClient, client.ID, changeGranted, adminRoles)

		writeJSON(w, r, http.StatusCreated, api.SuccessResponse{Success: true})
	}
}

func HandleRoleClientDelete(database roleClientsDatabase, auditLogger AuditLogger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		roleIDStr := r.PathValue("id")
		if roleIDStr == "" {
			writeJSONError(w, "Role ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}
		roleID, err := strconv.ParseInt(roleIDStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid role ID", "VALIDATION_ERROR", http.StatusBadRequest)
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

		role, err := database.GetRoleByID(r.Context(), nil, roleID)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting role by ID for client delete"), "role_id", roleID)
			return
		}
		if role == nil {
			writeJSONError(w, "Role not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		client, err := database.GetClientByID(r.Context(), nil, clientID)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting client by ID for role delete"), "client_id", clientID, "role_id", role.ID)
			return
		}
		if client == nil {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		clientRole, err := database.GetClientRoleByClientIDAndRoleID(r.Context(), nil, client.ID, role.ID)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error checking client role for delete"), "client_id", client.ID, "role_id", role.ID)
			return
		}
		if clientRole == nil {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeRoleClientNotHolder, nil))
			return
		}

		if !roleAssignmentCeilingAllows(w, r, database, auditLogger, targetKindClient, client.ID, []int64{role.ID}) {
			return
		}
		if !clientTargetCeilingAllows(w, r, database, auditLogger, client) {
			return
		}
		holdsManage := callerHoldsManage(r)

		var adminRoles []administrativeRole
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			adminRoles = nil
			if _, lockErr := database.AcquireManagePermissionRow(r.Context(), tx); lockErr != nil {
				return errs.Wrap(lockErr, "unable to take the administrators' lock")
			}
			currentAssignment, checkErr := database.GetClientRoleByClientIDAndRoleID(r.Context(), tx, client.ID, role.ID)
			if checkErr != nil {
				return errs.Wrap(checkErr, "database error reloading client role under lock")
			}
			if currentAssignment == nil {
				currentRole, roleErr := database.GetRoleByID(r.Context(), tx, role.ID)
				if roleErr != nil {
					return errs.Wrap(roleErr, "database error reloading role under lock")
				}
				if currentRole == nil {
					return errRoleNotFound
				}
				currentClient, clientErr := database.GetClientByID(r.Context(), tx, client.ID)
				if clientErr != nil {
					return errs.Wrap(clientErr, "database error reloading client under lock")
				}
				if currentClient == nil {
					return errClientNotFound
				}
				return errRoleNotAssigned
			}
			if !holdsManage {
				currentClient, clientErr := database.GetClientByID(r.Context(), tx, client.ID)
				if clientErr != nil {
					return errs.Wrap(clientErr, "database error reloading client under lock")
				}
				if currentClient == nil {
					return errClientNotFound
				}
				if ceilingErr := checkRoleAssignmentCeilingTx(r.Context(), database, tx, targetKindClient, client.ID, []int64{role.ID}); ceilingErr != nil {
					return ceilingErr
				}
				if ceilingErr := checkClientTargetCeilingTx(r.Context(), database, tx, currentClient); ceilingErr != nil {
					return ceilingErr
				}
			}
			if deleteErr := database.DeleteClientRole(r.Context(), tx, currentAssignment.ID); deleteErr != nil {
				return errs.Wrap(deleteErr, "database error deleting client role")
			}
			if holdsManage {
				roles, readErr := administrativeRoles(r.Context(), database, tx, []int64{role.ID})
				if readErr != nil {
					return readErr
				}
				adminRoles = roles
			}
			return nil
		})
		if errors.Is(err, errRoleNotFound) {
			writeJSONError(w, "Role not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if errors.Is(err, errClientNotFound) {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if errors.Is(err, errRoleNotAssigned) {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeRoleClientNotHolder, nil))
			return
		}
		if handleAdministratorChangeRefused(w, r, auditLogger, err) {
			return
		}
		if err != nil {
			writeInternalServerError(w, r, err, "client_id", client.ID, "role_id", role.ID)
			return
		}

		auditLogger.Log(r.Context(), audit.EventDeletedClientRole, map[string]interface{}{
			"client_id":      client.ID,
			"role_id":        role.ID,
			"logged_in_user": callerSubject(r),
		})
		recordRoleAssignmentAdminChanges(r, auditLogger, targetKindClient, client.ID, changeRevoked, adminRoles)

		writeJSON(w, r, http.StatusOK, api.SuccessResponse{Success: true})
	}
}
