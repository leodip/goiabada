package permissions

import (
	"context"
	"database/sql"
	"errors"
	"slices"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
)

// The last-administrator guard. An administrator remains while at least one enabled user holds
// authserver:manage, directly, through any of their roles, or through any of their groups (the
// groups' own permissions or the groups' roles); clients do not count, because the guard exists so
// that a person can still sign in to the admin console and repair things. Each guarded write is
// refused, 409 LAST_ADMINISTRATOR with nothing written and no audit record, only when it would
// bring the count to zero (#402 decisions 10 and 12, #1116 decision 14).
//
// Each runs in a transaction whose first statement takes the manage permission's row, then decides
// under that lock, from rows read on the transaction, whether it removes a holder, and only then
// counts, writes and counts again.

// LastAdministratorDatabase is what the guard reads: the lock, the count, and what the groups
// involved hold, directly or through their roles.
type LastAdministratorDatabase interface {
	AcquireManagePermissionRow(ctx context.Context, tx *sql.Tx) (int64, error)
	CountEnabledUsersHoldingPermission(ctx context.Context, tx *sql.Tx, permissionID int64) (int, error)
	GetGroupPermissionsByGroupIDs(ctx context.Context, tx *sql.Tx, groupIDs []int64) ([]record.GroupPermission, error)
	GetGroupRolesByGroupIDs(ctx context.Context, tx *sql.Tx, groupIDs []int64) ([]record.GroupRole, error)
	GetRolePermissionsByRoleIDs(ctx context.Context, tx *sql.Tx, roleIDs []int64) ([]record.RolePermission, error)
}

// UserRemovalDatabase is what the guard reads to decide whether disabling or deleting a user removes
// a holder: beside the above, the user's direct grant, their roles and their groups.
type UserRemovalDatabase interface {
	LastAdministratorDatabase
	GetUserGroupsByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]record.UserGroup, error)
	GetUserPermissionByUserIDAndPermissionID(ctx context.Context, tx *sql.Tx, userID, permissionID int64) (*record.UserPermission, error)
	GetUserRolesByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]record.UserRole, error)
}

// ErrLastAdministrator is what a guarded write's transaction returns when the write would leave no
// enabled user holding authserver:manage.
var ErrLastAdministrator = errors.New("the change would leave no enabled user holding authserver:manage")

// AdministratorRemoval is one guarded write's hold on the administrators, from the lock to the
// check after the write.
type AdministratorRemoval struct {
	database LastAdministratorDatabase
	tx       *sql.Tx
	manageID int64
	removes  bool
	before   int
}

// LockAdministrators takes the manage permission's row on tx, which must be the transaction's first
// statement, and answers the hold the rest of the guard goes through.
func LockAdministrators(ctx context.Context, database LastAdministratorDatabase, tx *sql.Tx) (*AdministratorRemoval, error) {
	manageID, err := database.AcquireManagePermissionRow(ctx, tx)
	if err != nil {
		return nil, errs.Wrap(err, "unable to take the administrators' lock")
	}
	return &AdministratorRemoval{database: database, tx: tx, manageID: manageID}, nil
}

// ManageID returns the database ID of the authserver:manage permission locked by this hold.
func (a *AdministratorRemoval) ManageID() int64 {
	return a.manageID
}

// Decide records whether the write removes a holder of manage, decided by the caller from rows it
// read on the transaction after the lock, and, when it does, counts the holders before the write.
func (a *AdministratorRemoval) Decide(ctx context.Context, removes bool) error {
	a.removes = removes
	if !removes {
		return nil
	}
	before, err := a.database.CountEnabledUsersHoldingPermission(ctx, a.tx, a.manageID)
	if err != nil {
		return errs.Wrap(err, "unable to count the administrators before the change")
	}
	a.before = before
	return nil
}

// LeavesAnAdministrator counts the holders again after the write, on the transaction, and answers
// ErrLastAdministrator when the write brought the count to zero, which rolls it back.
func (a *AdministratorRemoval) LeavesAnAdministrator(ctx context.Context) error {
	if !a.removes {
		return nil
	}
	after, err := a.database.CountEnabledUsersHoldingPermission(ctx, a.tx, a.manageID)
	if err != nil {
		return errs.Wrap(err, "unable to count the administrators after the change")
	}
	if a.before > 0 && after == 0 {
		return ErrLastAdministrator
	}
	return nil
}

// RolesGiveManage reports whether any of roleIDs contains manage, read on the transaction.
func (a *AdministratorRemoval) RolesGiveManage(ctx context.Context, roleIDs []int64) (bool, error) {
	if len(roleIDs) == 0 {
		return false, nil
	}
	grants, err := a.database.GetRolePermissionsByRoleIDs(ctx, a.tx, uniqueInt64s(roleIDs))
	if err != nil {
		return false, errs.Wrap(err, "unable to read the roles' permissions for the last-administrator guard")
	}
	return slices.ContainsFunc(grants, func(grant record.RolePermission) bool {
		return grant.PermissionID == a.manageID
	}), nil
}

// GroupsGiveManage reports whether any of groupIDs holds manage, directly or through any of its
// roles, read on the transaction.
func (a *AdministratorRemoval) GroupsGiveManage(ctx context.Context, groupIDs []int64) (bool, error) {
	if len(groupIDs) == 0 {
		return false, nil
	}
	grants, err := a.database.GetGroupPermissionsByGroupIDs(ctx, a.tx, groupIDs)
	if err != nil {
		return false, errs.Wrap(err, "unable to read the groups' permissions for the last-administrator guard")
	}
	if slices.ContainsFunc(grants, func(grant record.GroupPermission) bool {
		return grant.PermissionID == a.manageID
	}) {
		return true, nil
	}
	groupRoles, err := a.database.GetGroupRolesByGroupIDs(ctx, a.tx, groupIDs)
	if err != nil {
		return false, errs.Wrap(err, "unable to read the groups' roles for the last-administrator guard")
	}
	roleIDs := make([]int64, 0, len(groupRoles))
	for _, gr := range groupRoles {
		roleIDs = append(roleIDs, gr.RoleID)
	}
	return a.RolesGiveManage(ctx, roleIDs)
}

// UserHoldsManage reports whether the user holds manage, directly, through any of their roles, or
// through any of their groups (the groups' own permissions or the groups' roles), read on the
// transaction.
func (a *AdministratorRemoval) UserHoldsManage(ctx context.Context, database UserRemovalDatabase, userID int64) (bool, error) {
	direct, err := database.GetUserPermissionByUserIDAndPermissionID(ctx, a.tx, userID, a.manageID)
	if err != nil {
		return false, errs.Wrap(err, "unable to read the user's grant for the last-administrator guard")
	}
	if direct != nil {
		return true, nil
	}
	userRoles, err := database.GetUserRolesByUserID(ctx, a.tx, userID)
	if err != nil {
		return false, errs.Wrap(err, "unable to read the user's roles for the last-administrator guard")
	}
	roleIDs := make([]int64, 0, len(userRoles))
	for _, ur := range userRoles {
		roleIDs = append(roleIDs, ur.RoleID)
	}
	holdsByRole, err := a.RolesGiveManage(ctx, roleIDs)
	if err != nil {
		return false, err
	}
	if holdsByRole {
		return true, nil
	}
	memberships, err := database.GetUserGroupsByUserID(ctx, a.tx, userID)
	if err != nil {
		return false, errs.Wrap(err, "unable to read the user's groups for the last-administrator guard")
	}
	groupIDs := make([]int64, 0, len(memberships))
	for _, membership := range memberships {
		groupIDs = append(groupIDs, membership.GroupID)
	}
	return a.GroupsGiveManage(ctx, groupIDs)
}

func uniqueInt64s(ids []int64) []int64 {
	seen := make(map[int64]bool, len(ids))
	out := make([]int64, 0, len(ids))
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}
