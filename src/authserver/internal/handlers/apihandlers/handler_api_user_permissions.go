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
)

// userPermissionsDatabase is what the user permission endpoints need: the user's grants and the
// catalogue they are granted from, and what the administrative policy reads to judge a save.
type userPermissionsDatabase interface {
	userTargetPolicyDatabase
	lastAdministratorDatabase
	CreateUserPermission(ctx context.Context, tx *sql.Tx, userPermission *record.UserPermission) error
	DeleteUserPermission(ctx context.Context, tx *sql.Tx, userPermissionID int64) error
	GetPermissionByID(ctx context.Context, tx *sql.Tx, permissionID int64) (*record.Permission, error)
	GetUserByID(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	GetUserPermissionsByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]record.UserPermission, error)
	PermissionsLoadResources(ctx context.Context, tx *sql.Tx, permissions []record.Permission) error
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
	UserLoadPermissions(ctx context.Context, tx *sql.Tx, user *record.User) error
}

func HandleUserPermissionsGet(
	database userPermissionsDatabase,
) http.HandlerFunc {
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

		err = database.UserLoadPermissions(r.Context(), nil, user)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "failed to load user permissions"), "user_id", user.ID)
			return
		}

		if len(user.Permissions) > 0 {
			if err := database.PermissionsLoadResources(r.Context(), nil, user.Permissions); err != nil {
				writeInternalServerError(w, r, errs.Wrap(err, "failed to load permission resources"), "user_id", user.ID)
				return
			}
		}

		response := api.GetUserPermissionsResponse{
			User:        *apimapping.ToUserResponse(user),
			Permissions: apimapping.ToPermissionResponses(user.Permissions),
		}

		writeJSON(w, r, http.StatusOK, response)
	}
}

func HandleUserPermissionsPut(
	database userPermissionsDatabase,
	auditLogger AuditLogger,
) http.HandlerFunc {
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

		var request api.UpdateUserPermissionsRequest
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

		// Deduplicated as the group and client saves always were. This one was not, and a repeated
		// id stored two grant rows, of which a later revocation deleted one and left the other
		// granting the permission (#406).
		wanted := firstOccurrences(request.PermissionIDs)

		// Validate that all requested permissions exist
		for _, permissionID := range wanted {
			permission, getErr := database.GetPermissionByID(r.Context(), nil, permissionID)
			if getErr != nil {
				writeInternalServerError(w, r, errs.Wrap(getErr, "failed to get permission by ID during validation"), "user_id", user.ID, "permission_id", permissionID)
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
		administrative, allowed := grantCeilingAllows(w, r, database, auditLogger, targetKindUser, user.ID, wanted, request.ExpectedPermissionIDs)
		if !allowed {
			return
		}

		// The grant ceiling judged what the save changes; this judges whom it changes (#402 decision 1).
		if !userTargetCeilingAllows(w, r, database, auditLogger, user.ID) {
			return
		}
		holdsManage := callerHoldsManage(r)

		grantKey := func(up record.UserPermission) int64 { return up.PermissionID }
		grantID := func(up record.UserPermission) int64 { return up.ID }

		// One transaction, so a failure part way through commits nothing and the 500 is true: an
		// administrator revoking one permission and granting another ends with both changes or
		// neither, where the autocommitted writes this replaced could leave the revocation undone
		// under a 500 (#406). Takes the administrators' lock first on every attempt, serializing
		// concurrent Admin API saves of one user's grants so an otherwise permitted save whose
		// expected set differs on reread returns 409 CONCURRENT_UPDATE with nothing written. Under
		// the same lock, callers without authserver:manage re-check the user's target ceiling, and authserver:manage callers
		// check the last-administrator guard so revoking manage cannot leave no enabled user
		// holding it (#402 decisions 10 and 11). users_permissions has no unique key; replaceSet
		// still collapses any historical duplicate rows (such as rows left by older versions
		// before request deduplication and locking, or seeded directly). Opened through
		// RunInTransaction, so a deadlock victim is rerun whole (#301). The body is safe to rerun:
		// the plan is recomputed from the rows read on the transaction on every attempt, what is
		// audited is assigned only by an attempt that reached its end, and nothing is written to
		// the response inside it (#428, #1135).
		//
		// A permission deleted after the validation above read it fails the insert's foreign key,
		// which undoes the whole save as one 500; the second lookup the add loop made to catch it
		// went with the loop (#406).
		var granted, revoked []int64
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			administrators, lockErr := lockAdministrators(r.Context(), database, tx)
			if lockErr != nil {
				return lockErr
			}

			stored, loadErr := database.GetUserPermissionsByUserID(r.Context(), tx, user.ID)
			if loadErr != nil {
				return errs.Wrap(loadErr, "database error loading user permissions before update")
			}
			if !sameSet(stored, grantKey, request.ExpectedPermissionIDs) {
				return errListChanged
			}

			insert, remove := replaceSet(stored, grantKey, grantID, wanted)
			attemptRevoked := revokedKeys(stored, grantKey, wanted)
			if !holdsManage {
				if ceilingErr := checkUserTargetCeilingTx(r.Context(), database, tx, user.ID); ceilingErr != nil {
					return ceilingErr
				}
			} else {
				if decideErr := administrators.decide(r.Context(), slices.Contains(attemptRevoked, administrators.manageID)); decideErr != nil {
					return decideErr
				}
			}
			for _, rowID := range remove {
				if deleteErr := database.DeleteUserPermission(r.Context(), tx, rowID); deleteErr != nil {
					return errs.Wrapf(deleteErr, "database error deleting user permission %d", rowID)
				}
			}
			for _, permissionID := range insert {
				if createErr := database.CreateUserPermission(r.Context(), tx, &record.UserPermission{
					UserID:       user.ID,
					PermissionID: permissionID,
				}); createErr != nil {
					return errs.Wrapf(createErr, "database error granting permission %d", permissionID)
				}
			}
			if holdsManage {
				if guardErr := administrators.leavesAnAdministrator(r.Context()); guardErr != nil {
					return guardErr
				}
			}
			granted, revoked = insert, attemptRevoked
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

		// Audit, once the save has committed: one event per grant made and per grant withdrawn,
		// from the plan of the attempt that committed (#428).
		for _, permissionID := range granted {
			auditLogger.Log(r.Context(), audit.EventAddedUserPermission, map[string]interface{}{
				"user_id":        user.ID,
				"permission_id":  permissionID,
				"logged_in_user": callerSubject(r),
			})
		}
		for _, permissionID := range revoked {
			auditLogger.Log(r.Context(), audit.EventDeletedUserPermission, map[string]interface{}{
				"user_id":        user.ID,
				"permission_id":  permissionID,
				"logged_in_user": callerSubject(r),
			})
		}
		recordAdministrativePermissionChanges(r, auditLogger, administrative, targetKindUser, user.ID, granted, revoked)

		// Return success response
		response := api.SuccessResponse{Success: true}
		writeJSON(w, r, http.StatusOK, response)
	}
}
