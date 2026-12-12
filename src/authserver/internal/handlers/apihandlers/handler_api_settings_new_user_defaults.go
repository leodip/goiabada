package apihandlers

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
)

var (
	errNewUserDefaultsRoleNotFound        = errors.New("one or more new-user default roles not found")
	errNewUserDefaultsGroupNotFound       = errors.New("one or more new-user default groups not found")
	errNewUserDefaultsRoleAdministrative  = errors.New("one or more new-user default roles include administrative permissions")
	errNewUserDefaultsGroupAdministrative = errors.New("one or more new-user default groups include administrative permissions")
)

// settingsNewUserDefaultsReader is what GET /api/v1/admin/settings/new-user-defaults needs: the
// shared administrators' lock and a transactional read of both default sets so concurrent saves
// cannot interleave roles and groups on locking READ COMMITTED engines (#1122 decisions 5, 8 and 11).
type settingsNewUserDefaultsReader interface {
	AcquireManagePermissionRowForShare(ctx context.Context, tx *sql.Tx) (int64, error)
	GetNewUserDefaults(ctx context.Context, tx *sql.Tx, settingsID int64) (record.NewUserDefaults, error)
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
}

// settingsNewUserDefaultsDatabase is what PUT /api/v1/admin/settings/new-user-defaults needs:
// the administrators' lock, both default sets, target lookups, administrative policy reads, and
// transactional replacement (#1122 decisions 8, 9 and 11).
type settingsNewUserDefaultsDatabase interface {
	administrativeGroupPolicyDatabase
	AcquireManagePermissionRow(ctx context.Context, tx *sql.Tx) (int64, error)
	CreateNewUserDefaultGroup(ctx context.Context, tx *sql.Tx, link *record.NewUserDefaultGroup) error
	CreateNewUserDefaultRole(ctx context.Context, tx *sql.Tx, link *record.NewUserDefaultRole) error
	DeleteNewUserDefaultGroup(ctx context.Context, tx *sql.Tx, id int64) error
	DeleteNewUserDefaultRole(ctx context.Context, tx *sql.Tx, id int64) error
	GetGroupsByIDs(ctx context.Context, tx *sql.Tx, groupIDs []int64) ([]record.Group, error)
	GetNewUserDefaultGroupsBySettingsID(ctx context.Context, tx *sql.Tx, settingsID int64) ([]record.NewUserDefaultGroup, error)
	GetNewUserDefaultRolesBySettingsID(ctx context.Context, tx *sql.Tx, settingsID int64) ([]record.NewUserDefaultRole, error)
	GetRolesByIDs(ctx context.Context, tx *sql.Tx, roleIDs []int64) ([]record.Role, error)
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
}

// HandleSettingsNewUserDefaultsGet - GET /api/v1/admin/settings/new-user-defaults
func HandleSettingsNewUserDefaultsGet(database settingsNewUserDefaultsReader) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}

		var defaults record.NewUserDefaults
		err := database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			if _, lockErr := database.AcquireManagePermissionRowForShare(r.Context(), tx); lockErr != nil {
				return errs.Wrap(lockErr, "unable to take the shared administrators' lock")
			}

			var readErr error
			defaults, readErr = database.GetNewUserDefaults(r.Context(), tx, settings.ID)
			if readErr != nil {
				return errs.Wrap(readErr, "database error reading new user defaults")
			}
			return nil
		})
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}

		writeJSON(w, r, http.StatusOK, apimapping.ToSettingsNewUserDefaultsResponse(defaults))
	}
}

// HandleSettingsNewUserDefaultsPut - PUT /api/v1/admin/settings/new-user-defaults
// Replaces both default lists atomically under AcquireManagePermissionRow, comparing both
// expected sets before checking target existence (so a stale set answers 409 CONCURRENT_UPDATE
// even when a requested target was deleted) and refusing administrative roles or groups for every
// caller including authserver:manage (#1122 decisions 6, 8, 9 and 11).
func HandleSettingsNewUserDefaultsPut(database settingsNewUserDefaultsDatabase, auditLogger AuditLogger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}

		var request api.UpdateSettingsNewUserDefaultsRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}

		// Refused on the body alone, before deduplication or any query, matching PUT /users/{id}/groups.
		if len(request.GroupIDs) > maxGroupIDsPerRequest {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeNewUserDefaultsGroupsTooMany, nil))
			return
		}

		if request.ExpectedRoleIDs == nil {
			writeJSONError(w, "expectedRoleIds is required: send the role ids as you last read them, or [] if there were none.", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}
		if request.ExpectedGroupIDs == nil {
			writeJSONError(w, "expectedGroupIds is required: send the group ids as you last read them, or [] if there were none.", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		wantedRoles := firstOccurrences(request.RoleIDs)
		wantedGroups := firstOccurrences(request.GroupIDs)

		roleKey := func(link record.NewUserDefaultRole) int64 { return link.RoleID }
		roleRowID := func(link record.NewUserDefaultRole) int64 { return link.ID }
		groupKey := func(link record.NewUserDefaultGroup) int64 { return link.GroupID }
		groupRowID := func(link record.NewUserDefaultGroup) int64 { return link.ID }

		var saved record.NewUserDefaults
		var addedRoles, removedRoles []record.NewUserDefaultRoleItem
		var addedGroups, removedGroups []record.NewUserDefaultGroupItem

		err := database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			if _, lockErr := database.AcquireManagePermissionRow(r.Context(), tx); lockErr != nil {
				return errs.Wrap(lockErr, "unable to take the administrators' lock")
			}

			storedRoles, err := database.GetNewUserDefaultRolesBySettingsID(r.Context(), tx, settings.ID)
			if err != nil {
				return errs.Wrap(err, "database error loading new user default roles before update")
			}
			storedGroups, err := database.GetNewUserDefaultGroupsBySettingsID(r.Context(), tx, settings.ID)
			if err != nil {
				return errs.Wrap(err, "database error loading new user default groups before update")
			}

			// Compare both expected sets before checking whether requested targets exist so a
			// stale set (including one invalidated by a cascade deletion) answers 409 rather than
			// being masked by a missing-target 400 (#1122 decision 8).
			if !sameSet(storedRoles, roleKey, request.ExpectedRoleIDs) || !sameSet(storedGroups, groupKey, request.ExpectedGroupIDs) {
				return errListChanged
			}

			insertRoles, removeRoleRows := replaceSet(storedRoles, roleKey, roleRowID, wantedRoles)
			attemptRemovedRoleIDs := revokedKeys(storedRoles, roleKey, wantedRoles)
			insertGroups, removeGroupRows := replaceSet(storedGroups, groupKey, groupRowID, wantedGroups)
			attemptRemovedGroupIDs := revokedKeys(storedGroups, groupKey, wantedGroups)

			roleByID := make(map[int64]record.Role, len(wantedRoles)+len(attemptRemovedRoleIDs))
			if allRoleIDs := firstOccurrences(append(slices.Clone(wantedRoles), attemptRemovedRoleIDs...)); len(allRoleIDs) > 0 {
				roles, rolesErr := database.GetRolesByIDs(r.Context(), tx, allRoleIDs)
				if rolesErr != nil {
					return errs.Wrap(rolesErr, "database error loading roles for new user defaults update")
				}
				for _, role := range roles {
					roleByID[role.ID] = role
				}
				for _, roleID := range wantedRoles {
					if _, exists := roleByID[roleID]; !exists {
						return errNewUserDefaultsRoleNotFound
					}
				}
			}

			groupByID := make(map[int64]record.Group, len(wantedGroups)+len(attemptRemovedGroupIDs))
			if allGroupIDs := firstOccurrences(append(slices.Clone(wantedGroups), attemptRemovedGroupIDs...)); len(allGroupIDs) > 0 {
				groups, groupsErr := database.GetGroupsByIDs(r.Context(), tx, allGroupIDs)
				if groupsErr != nil {
					return errs.Wrap(groupsErr, "database error loading groups for new user defaults update")
				}
				for _, group := range groups {
					groupByID[group.ID] = group
				}
				for _, groupID := range wantedGroups {
					if _, exists := groupByID[groupID]; !exists {
						return errNewUserDefaultsGroupNotFound
					}
				}
			}

			// Eligibility check under the administrators' lock applies to every caller, including
			// authserver:manage (#1122 decisions 9 and 11).
			if len(wantedRoles) > 0 {
				adminRoles, checkErr := administrativeRoles(r.Context(), database, tx, wantedRoles)
				if checkErr != nil {
					return checkErr
				}
				if len(adminRoles) > 0 {
					return errNewUserDefaultsRoleAdministrative
				}
			}
			if len(wantedGroups) > 0 {
				adminGroups, checkErr := administrativeGroups(r.Context(), database, tx, wantedGroups)
				if checkErr != nil {
					return checkErr
				}
				if len(adminGroups) > 0 {
					return errNewUserDefaultsGroupAdministrative
				}
			}

			for _, rowID := range removeRoleRows {
				if deleteErr := database.DeleteNewUserDefaultRole(r.Context(), tx, rowID); deleteErr != nil {
					return errs.Wrapf(deleteErr, "database error deleting new user default role %d", rowID)
				}
			}
			for _, roleID := range insertRoles {
				if createErr := database.CreateNewUserDefaultRole(r.Context(), tx, &record.NewUserDefaultRole{
					SettingsID: settings.ID,
					RoleID:     roleID,
				}); createErr != nil {
					return errs.Wrapf(createErr, "database error creating new user default role %d", roleID)
				}
			}
			for _, rowID := range removeGroupRows {
				if deleteErr := database.DeleteNewUserDefaultGroup(r.Context(), tx, rowID); deleteErr != nil {
					return errs.Wrapf(deleteErr, "database error deleting new user default group %d", rowID)
				}
			}
			for _, groupID := range insertGroups {
				if createErr := database.CreateNewUserDefaultGroup(r.Context(), tx, &record.NewUserDefaultGroup{
					SettingsID: settings.ID,
					GroupID:    groupID,
				}); createErr != nil {
					return errs.Wrapf(createErr, "database error creating new user default group %d", groupID)
				}
			}

			saved = record.NewUserDefaults{
				Roles:  sortedNewUserDefaultRoleItems(wantedRoles, roleByID),
				Groups: sortedNewUserDefaultGroupItems(wantedGroups, groupByID),
			}
			addedRoles = sortedNewUserDefaultRoleItems(insertRoles, roleByID)
			removedRoles = sortedNewUserDefaultRoleItems(attemptRemovedRoleIDs, roleByID)
			addedGroups = sortedNewUserDefaultGroupItems(insertGroups, groupByID)
			removedGroups = sortedNewUserDefaultGroupItems(attemptRemovedGroupIDs, groupByID)
			return nil
		})
		if errors.Is(err, errNewUserDefaultsRoleNotFound) {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeNewUserDefaultsRoleNotFound, nil))
			return
		}
		if errors.Is(err, errNewUserDefaultsGroupNotFound) {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeNewUserDefaultsGroupNotFound, nil))
			return
		}
		if errors.Is(err, errNewUserDefaultsRoleAdministrative) {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeNewUserDefaultsRoleAdministrative, nil))
			return
		}
		if errors.Is(err, errNewUserDefaultsGroupAdministrative) {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeNewUserDefaultsGroupAdministrative, nil))
			return
		}
		if err != nil {
			writeListSaveFailure(w, r, err, "settings_id", settings.ID)
			return
		}

		auditLogger.Log(r.Context(), audit.EventUpdatedNewUserDefaults, map[string]interface{}{
			"logged_in_user": callerSubject(r),
			"added_roles":    newUserDefaultRoleAuditItems(addedRoles),
			"removed_roles":  newUserDefaultRoleAuditItems(removedRoles),
			"added_groups":   newUserDefaultGroupAuditItems(addedGroups),
			"removed_groups": newUserDefaultGroupAuditItems(removedGroups),
		})

		writeJSON(w, r, http.StatusOK, apimapping.ToSettingsNewUserDefaultsResponse(saved))
	}
}

func sortedNewUserDefaultRoleItems(ids []int64, byID map[int64]record.Role) []record.NewUserDefaultRoleItem {
	items := make([]record.NewUserDefaultRoleItem, 0, len(ids))
	for _, id := range ids {
		items = append(items, record.NewUserDefaultRoleItem{
			ID:             id,
			RoleIdentifier: byID[id].RoleIdentifier,
		})
	}
	slices.SortFunc(items, func(a, b record.NewUserDefaultRoleItem) int {
		if c := strings.Compare(a.RoleIdentifier, b.RoleIdentifier); c != 0 {
			return c
		}
		return cmp.Compare(a.ID, b.ID)
	})
	return items
}

func sortedNewUserDefaultGroupItems(ids []int64, byID map[int64]record.Group) []record.NewUserDefaultGroupItem {
	items := make([]record.NewUserDefaultGroupItem, 0, len(ids))
	for _, id := range ids {
		items = append(items, record.NewUserDefaultGroupItem{
			ID:              id,
			GroupIdentifier: byID[id].GroupIdentifier,
		})
	}
	slices.SortFunc(items, func(a, b record.NewUserDefaultGroupItem) int {
		if c := strings.Compare(a.GroupIdentifier, b.GroupIdentifier); c != 0 {
			return c
		}
		return cmp.Compare(a.ID, b.ID)
	})
	return items
}

func newUserDefaultRoleAuditItems(items []record.NewUserDefaultRoleItem) []map[string]interface{} {
	out := make([]map[string]interface{}, len(items))
	for i, item := range items {
		out[i] = map[string]interface{}{
			"id":              item.ID,
			"role_identifier": item.RoleIdentifier,
		}
	}
	return out
}

func newUserDefaultGroupAuditItems(items []record.NewUserDefaultGroupItem) []map[string]interface{} {
	out := make([]map[string]interface{}, len(items))
	for i, item := range items {
		out[i] = map[string]interface{}{
			"id":               item.ID,
			"group_identifier": item.GroupIdentifier,
		}
	}
	return out
}
