package apihandlers

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/apiresponse"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
)

var errRoleNewUserDefaultAdministrativePermission = errors.New("cannot add an administrative permission to a role given to new users")

// rolePermissionsDatabase is what the role permission endpoints need: the role, its permissions,
// holder counts, reach, and what the administrative policy, new-user default guard and
// last-administrator guard read.
type rolePermissionsDatabase interface {
	administrativeRolePolicyDatabase
	lastAdministratorDatabase
	CountRoleHolders(ctx context.Context, tx *sql.Tx, roleID int64) (record.RoleHolderCounts, error)
	CreateRolePermission(ctx context.Context, tx *sql.Tx, rolePermission *record.RolePermission) error
	DeleteRolePermission(ctx context.Context, tx *sql.Tx, rolePermissionID int64) error
	GetPermissionByID(ctx context.Context, tx *sql.Tx, permissionID int64) (*record.Permission, error)
	GetRoleByID(ctx context.Context, tx *sql.Tx, roleID int64) (*record.Role, error)
	GetRoleReach(ctx context.Context, tx *sql.Tx, roleID int64) (record.RoleReach, error)
	GetRoleVisibleClientsByRoleID(ctx context.Context, tx *sql.Tx, roleID int64) ([]record.RoleVisibleClient, error)
	IsRoleInNewUserDefaults(ctx context.Context, tx *sql.Tx, roleID int64) (bool, error)
	PermissionsLoadResources(ctx context.Context, tx *sql.Tx, permissions []record.Permission) error
	RoleLoadPermissions(ctx context.Context, tx *sql.Tx, role *record.Role) error
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
}

func HandleRolePermissionsGet(database rolePermissionsDatabase) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("id")
		if len(idStr) == 0 {
			writeJSONError(w, "Role ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid role ID format", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		role, err := database.GetRoleByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting role by ID for permissions"), "role_id", id)
			return
		}
		if role == nil {
			writeJSONError(w, "Role not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		if err = database.RoleLoadPermissions(r.Context(), nil, role); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading role permissions"), "role_id", role.ID)
			return
		}

		if len(role.Permissions) > 0 {
			if err = database.PermissionsLoadResources(r.Context(), nil, role.Permissions); err != nil {
				writeInternalServerError(w, r, errs.Wrap(err, "database error loading resources for role permissions"), "role_id", role.ID)
				return
			}
		}

		counts, err := database.CountRoleHolders(r.Context(), nil, role.ID)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error counting role holders"), "role_id", role.ID)
			return
		}

		var visibleClientIDs []int64
		if !role.VisibleToAllClients {
			links, visErr := database.GetRoleVisibleClientsByRoleID(r.Context(), nil, role.ID)
			if visErr != nil {
				writeInternalServerError(w, r, errs.Wrap(visErr, "database error getting role visible clients"), "role_id", role.ID)
				return
			}
			visibleClientIDs = visibleClientIDsFromLinks(links)
		}

		permissionsResp := apimapping.ToPermissionResponses(role.Permissions)
		if permissionsResp == nil {
			permissionsResp = []api.PermissionResponse{}
		}

		writeJSON(w, r, http.StatusOK, api.GetRolePermissionsResponse{
			Role:        *apimapping.ToRoleResponse(role, counts, visibleClientIDs),
			Permissions: permissionsResp,
		})
	}
}

func HandleRolePermissionsPut(
	database rolePermissionsDatabase,
	auditLogger AuditLogger,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("id")
		if len(idStr) == 0 {
			writeJSONError(w, "Role ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid role ID format", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		role, err := database.GetRoleByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting role by ID for permissions update"), "role_id", id)
			return
		}
		if role == nil {
			writeJSONError(w, "Role not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		var request api.UpdateRolePermissionsRequest
		obj, ok := decodePutBody(w, r, &request, putDecodeOptions{
			missingRefusals: map[string]putFieldRefusal{
				"expectedPermissionIds": validationRequiredField("expectedPermissionIds", "expectedPermissionIds is required: send the permission ids as you last read them, or [] if there were none."),
				"expectedUserCount":     validationRequiredField("expectedUserCount", "expectedUserCount is required and must be a non-negative integer."),
				"expectedGroupCount":    validationRequiredField("expectedGroupCount", "expectedGroupCount is required and must be a non-negative integer."),
				"expectedClientCount":   validationRequiredField("expectedClientCount", "expectedClientCount is required and must be a non-negative integer."),
			},
		})
		if !ok {
			return
		}

		if *request.ExpectedUserCount < 0 {
			apiresponse.WriteErrorAt(w, "expectedUserCount is required and must be a non-negative integer.", "VALIDATION_ERROR", jsonPointer("expectedUserCount"), http.StatusBadRequest)
			return
		}
		if *request.ExpectedGroupCount < 0 {
			apiresponse.WriteErrorAt(w, "expectedGroupCount is required and must be a non-negative integer.", "VALIDATION_ERROR", jsonPointer("expectedGroupCount"), http.StatusBadRequest)
			return
		}
		if *request.ExpectedClientCount < 0 {
			apiresponse.WriteErrorAt(w, "expectedClientCount is required and must be a non-negative integer.", "VALIDATION_ERROR", jsonPointer("expectedClientCount"), http.StatusBadRequest)
			return
		}
		expectedCounts := record.RoleHolderCounts{
			UserCount:   *request.ExpectedUserCount,
			GroupCount:  *request.ExpectedGroupCount,
			ClientCount: *request.ExpectedClientCount,
		}

		wanted := firstOccurrences(request.PermissionIDs)
		for _, permissionID := range wanted {
			permission, getErr := database.GetPermissionByID(r.Context(), nil, permissionID)
			if getErr != nil {
				writeInternalServerError(w, r, errs.Wrap(getErr, "database error getting permission by ID for validation"), "permission_id", permissionID, "role_id", role.ID)
				return
			}
			if permission == nil {
				writeJSONError(w, "Permission not found", "NOT_FOUND", http.StatusNotFound)
				return
			}
		}

		// Grant ceiling, then target ceiling before the transaction (#1116 decisions 12 and 15).
		administrative, allowed := grantCeilingAllows(w, r, database, auditLogger, targetKindRole, role.ID, wanted, request.ExpectedPermissionIDs)
		if !allowed {
			return
		}
		if !roleTargetCeilingAllows(w, r, database, auditLogger, role.ID) {
			return
		}

		// A save adding an administrative permission must carry the reach fingerprint read from
		// GET /roles/{id}/reach; it is ignored elsewhere (#1116 decision 18).
		plannedGranted, _ := grantedAndRevoked(wanted, request.ExpectedPermissionIDs)
		expectedFingerprint := strings.TrimSpace(request.ExpectedReachFingerprint)
		if containsAnyAdministrative(plannedGranted, administrative) {
			if !requirePutField(w, r, obj, "expectedReachFingerprint", putKindString, validationRequiredField("expectedReachFingerprint", "expectedReachFingerprint is required when adding an administrative permission.")) {
				return
			}
			if expectedFingerprint == "" {
				apiresponse.WriteErrorAt(w, "expectedReachFingerprint is required when adding an administrative permission.", "VALIDATION_ERROR", jsonPointer("expectedReachFingerprint"), http.StatusBadRequest)
				return
			}
		}

		holdsManage := callerHoldsManage(r)
		grantKey := func(rp record.RolePermission) int64 { return rp.PermissionID }
		grantID := func(rp record.RolePermission) int64 { return rp.ID }

		var granted, revoked []int64
		var savedCounts record.RoleHolderCounts
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			administrators, lockErr := lockAdministrators(r.Context(), database, tx)
			if lockErr != nil {
				return lockErr
			}
			currentRole, readErr := database.GetRoleByID(r.Context(), tx, role.ID)
			if readErr != nil {
				return errs.Wrap(readErr, "database error reloading role under lock")
			}
			if currentRole == nil {
				return errRoleNotFound
			}

			stored, loadErr := database.GetRolePermissionsByRoleID(r.Context(), tx, currentRole.ID)
			if loadErr != nil {
				return errs.Wrap(loadErr, "database error loading role permissions before update")
			}

			// Re-check the target ceiling under the administrators' lock so a granular caller
			// racing with an administrative grant onto this role is refused 403 (#1116 decision 15).
			if !holdsManage {
				adminPermIDs, _, adminErr := roleAdministrativePermissionsFromRows(r.Context(), database, tx, stored)
				if adminErr != nil {
					return adminErr
				}
				if len(adminPermIDs) > 0 {
					return &errAdministratorChangeRefused{refusal: roleTargetRefusal(currentRole.ID)}
				}
			}

			// Conflict precedence (#1116 decision 17):
			// 1. Stored permissions vs expectedPermissionIds (CONCURRENT_UPDATE)
			// 2. Direct holder counts vs expected counts (ROLE_HOLDERS_CHANGED)
			// 3. Reach fingerprint when adding an administrative permission (ROLE_REACH_CHANGED)
			if !sameSet(stored, grantKey, request.ExpectedPermissionIDs) {
				return errListChanged
			}

			counts, countErr := database.CountRoleHolders(r.Context(), tx, currentRole.ID)
			if countErr != nil {
				return errs.Wrap(countErr, "database error counting role holders before update")
			}
			if counts != expectedCounts {
				return &errRoleHoldersChanged{counts: counts}
			}

			insert, remove := replaceSet(stored, grantKey, grantID, wanted)
			attemptRevoked := revokedKeys(stored, grantKey, wanted)

			if containsAnyAdministrative(insert, administrative) {
				reach, reachErr := database.GetRoleReach(r.Context(), tx, currentRole.ID)
				if reachErr != nil {
					return errs.Wrap(reachErr, "database error reading role reach under lock")
				}
				if roleReachFingerprint(reach) != expectedFingerprint {
					return errRoleReachChanged
				}
				// Even authserver:manage cannot promote a role reached by new-user defaults
				// (directly or through a default group) under the administrators' lock (#1122
				// decisions 10 and 11).
				inDefaults, defaultErr := database.IsRoleInNewUserDefaults(r.Context(), tx, currentRole.ID)
				if defaultErr != nil {
					return errs.Wrap(defaultErr, "database error checking new-user default roles under lock")
				}
				if inDefaults {
					return errRoleNewUserDefaultAdministrativePermission
				}
			}

			if decideErr := administrators.decide(r.Context(), slices.Contains(attemptRevoked, administrators.manageID)); decideErr != nil {
				return decideErr
			}

			for _, rowID := range remove {
				if deleteErr := database.DeleteRolePermission(r.Context(), tx, rowID); deleteErr != nil {
					return errs.Wrapf(deleteErr, "database error deleting role permission %d", rowID)
				}
			}
			for _, permissionID := range insert {
				if createErr := database.CreateRolePermission(r.Context(), tx, &record.RolePermission{
					RoleID:       currentRole.ID,
					PermissionID: permissionID,
				}); createErr != nil {
					return errs.Wrapf(createErr, "database error granting permission %d to role", permissionID)
				}
			}
			if guardErr := administrators.leavesAnAdministrator(r.Context()); guardErr != nil {
				return guardErr
			}

			granted, revoked, savedCounts = insert, attemptRevoked, counts
			return nil
		})
		if handleAdministratorChangeRefused(w, r, auditLogger, err) {
			return
		}
		if errors.Is(err, errRoleNotFound) {
			writeJSONError(w, "Role not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if handleRoleHoldersChanged(w, r, err) {
			return
		}
		if errors.Is(err, errRoleReachChanged) {
			writeRoleReachChanged(w, r)
			return
		}
		if errors.Is(err, errRoleNewUserDefaultAdministrativePermission) {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeRoleNewUserDefaultAdministrativePermission, nil))
			return
		}
		if errors.Is(err, errLastAdministrator) {
			writeLastAdministrator(w, r)
			return
		}
		if err != nil {
			writeListSaveFailure(w, r, err, "role_id", role.ID)
			return
		}

		for _, permissionID := range granted {
			auditLogger.Log(r.Context(), audit.EventAddedRolePermission, map[string]interface{}{
				"role_id":        role.ID,
				"permission_id":  permissionID,
				"logged_in_user": callerSubject(r),
			})
		}
		for _, permissionID := range revoked {
			auditLogger.Log(r.Context(), audit.EventDeletedRolePermission, map[string]interface{}{
				"role_id":        role.ID,
				"permission_id":  permissionID,
				"logged_in_user": callerSubject(r),
			})
		}
		recordRoleAdministrativePermissionChanges(r, auditLogger, administrative, role.ID, granted, revoked, savedCounts)

		writeJSON(w, r, http.StatusOK, api.SuccessResponse{Success: true})
	}
}
