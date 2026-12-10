package apihandlers

import (
	"database/sql"
	"slices"

	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/mock"
)

// guardTx is the transaction the stub hands the body of a write that ran outside any transaction
// before the last-administrator guard: a group deletion, a group member's removal, a user's
// deletion. Not nil, so a write expected on it cannot be matched by one made outside it.
var guardTx = &sql.Tx{}

// expectAdministratorsLock registers the acquisition every write the last-administrator guard
// covers makes as the first statement of its transaction, answering manage's id (#402 decision 11).
func expectAdministratorsLock(database *datamocks.Database, tx *sql.Tx) {
	database.On("AcquireManagePermissionRow", mock.Anything, tx).Return(permManage, nil).Once()
}

// expectHoldersCounted registers the guard's two counts of the enabled users holding manage, before
// the write and after it.
func expectHoldersCounted(database *datamocks.Database, tx *sql.Tx, before, after int) {
	database.On("CountEnabledUsersHoldingPermission", mock.Anything, tx, permManage).Return(before, nil).Once()
	database.On("CountEnabledUsersHoldingPermission", mock.Anything, tx, permManage).Return(after, nil).Once()
}

// expectGuardOfGroup registers what the guard reads, on tx, to decide whether leaving or deleting
// group removes a holder of manage (directly or through a role), and, when the group gives manage,
// the two counts of a removal that leaves another administrator.
func expectGuardOfGroup(database *datamocks.Database, tx *sql.Tx, group int64) {
	var rows []record.GroupPermission
	for _, permissionID := range groupPermissionRows[group] {
		rows = append(rows, record.GroupPermission{GroupID: group, PermissionID: permissionID})
	}
	database.On("GetGroupPermissionsByGroupIDs", mock.Anything, tx, []int64{group}).Return(rows, nil).Once()
	if slices.Contains(groupPermissionRows[group], permManage) {
		expectHoldersCounted(database, tx, 2, 1)
		return
	}
	var groupRoles []record.GroupRole
	var roleIDs []int64
	var rolePerms []record.RolePermission
	givesManage := false
	for _, roleID := range groupRoleRows[group] {
		groupRoles = append(groupRoles, record.GroupRole{GroupID: group, RoleID: roleID})
		roleIDs = append(roleIDs, roleID)
		for _, permissionID := range rolePermissionRows[roleID] {
			rolePerms = append(rolePerms, record.RolePermission{RoleID: roleID, PermissionID: permissionID})
			if permissionID == permManage {
				givesManage = true
			}
		}
	}
	database.On("GetGroupRolesByGroupIDs", mock.Anything, tx, []int64{group}).Return(groupRoles, nil).Once()
	if len(roleIDs) > 0 {
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, firstOccurrences(roleIDs)).Return(rolePerms, nil).Once()
	}
	if givesManage {
		expectHoldersCounted(database, tx, 2, 1)
	}
}

// expectGuardOfOrdinaryUser registers the administrators' lock on tx and the guard's reads of a user
// who holds manage neither directly, through a role, nor through a group, so disabling or deleting
// them counts nothing.
func expectGuardOfOrdinaryUser(database *datamocks.Database, tx *sql.Tx, userID int64) {
	expectAdministratorsLock(database, tx)
	database.On("GetUserPermissionByUserIDAndPermissionID", mock.Anything, tx, userID, permManage).
		Return((*record.UserPermission)(nil), nil).Once()
	database.On("GetUserRolesByUserID", mock.Anything, tx, userID).Return([]record.UserRole{}, nil).Once()
	database.On("GetUserGroupsByUserID", mock.Anything, tx, userID).Return([]record.UserGroup{}, nil).Once()
}
