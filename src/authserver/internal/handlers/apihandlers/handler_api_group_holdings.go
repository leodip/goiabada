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

// groupHoldingsDatabase is what GET /api/v1/admin/groups/{id}/holdings needs: the group, its own
// permissions (with their resources), its assigned roles, and what the administrative policy reads
// to decide callerCan.changeClientMembers (#1120 decisions 8 and 10).
type groupHoldingsDatabase interface {
	administrativeGroupPolicyDatabase
	rolesWithCountsReader
	GetGroupByID(ctx context.Context, tx *sql.Tx, groupID int64) (*record.Group, error)
	GroupLoadPermissions(ctx context.Context, tx *sql.Tx, group *record.Group) error
	PermissionsLoadResources(ctx context.Context, tx *sql.Tx, permissions []record.Permission) error
	GetGroupRolesByGroupID(ctx context.Context, tx *sql.Tx, groupID int64) ([]record.GroupRole, error)
}

// HandleGroupHoldingsGet - GET /api/v1/admin/groups/{id}/holdings
func HandleGroupHoldingsGet(database groupHoldingsDatabase) http.HandlerFunc {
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
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting group by ID for holdings"), "group_id", id)
			return
		}
		if group == nil {
			writeJSONError(w, "Group not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		if err = database.GroupLoadPermissions(r.Context(), nil, group); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading group permissions for holdings"), "group_id", group.ID)
			return
		}
		if len(group.Permissions) > 0 {
			if err = database.PermissionsLoadResources(r.Context(), nil, group.Permissions); err != nil {
				writeInternalServerError(w, r, errs.Wrap(err, "database error loading permission resources for group holdings"), "group_id", group.ID)
				return
			}
		}

		permissionsResp := apimapping.ToPermissionResponses(group.Permissions)
		if permissionsResp == nil {
			permissionsResp = []api.PermissionResponse{}
		}
		slices.SortFunc(permissionsResp, func(a, b api.PermissionResponse) int {
			if c := strings.Compare(a.Resource.ResourceIdentifier, b.Resource.ResourceIdentifier); c != 0 {
				return c
			}
			if c := strings.Compare(a.PermissionIdentifier, b.PermissionIdentifier); c != 0 {
				return c
			}
			return cmp.Compare(a.ID, b.ID)
		})

		assignments, err := database.GetGroupRolesByGroupID(r.Context(), nil, group.ID)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting group roles for holdings"), "group_id", group.ID)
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
		slices.SortFunc(rolesResp, func(a, b api.RoleResponse) int {
			if c := strings.Compare(a.RoleIdentifier, b.RoleIdentifier); c != 0 {
				return c
			}
			return cmp.Compare(a.ID, b.ID)
		})

		callerCan, err := groupHoldingsCallerCan(r, database, group.ID)
		if err != nil {
			writeInternalServerError(w, r, err, "group_id", group.ID)
			return
		}

		writeJSON(w, r, http.StatusOK, api.GetGroupHoldingsResponse{
			Group:       *apimapping.ToLookupGroupResponse(group),
			Permissions: permissionsResp,
			Roles:       rolesResp,
			CallerCan:   callerCan,
		})
	}
}
