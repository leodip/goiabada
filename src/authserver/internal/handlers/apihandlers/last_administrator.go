package apihandlers

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"slices"

	"github.com/leodip/goiabada/authserver/internal/errcode"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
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
// counts, writes and counts again. Two removals of the last two administrators touch no common row
// otherwise, and each would count the other still there: with the row taken first, the second
// waits, and every read it makes after the wait sees what the first committed. A decision taken
// from rows read before the lock could miss a grant of manage made between the read and the write
// (#402 decision 11).
//
// Counting after the write, on the transaction, counts what the write itself changed, whichever of
// the six it is, so the guard needs no model of each write's effect: a user who keeps manage through
// another group, or directly, is still counted. Counting before it is what tells "brings the count
// to zero" from "the count was zero already", which a database with no enabled holder left can
// reach by an edit outside this server; a write there removes no one and is not refused.

// lastAdministratorDatabase is what the guard reads: the lock, the count, and what the groups
// involved hold, directly or through their roles.
type lastAdministratorDatabase interface {
	AcquireManagePermissionRow(ctx context.Context, tx *sql.Tx) (int64, error)
	CountEnabledUsersHoldingPermission(ctx context.Context, tx *sql.Tx, permissionID int64) (int, error)
	GetGroupPermissionsByGroupIDs(ctx context.Context, tx *sql.Tx, groupIDs []int64) ([]record.GroupPermission, error)
	GetGroupRolesByGroupIDs(ctx context.Context, tx *sql.Tx, groupIDs []int64) ([]record.GroupRole, error)
	GetRolePermissionsByRoleIDs(ctx context.Context, tx *sql.Tx, roleIDs []int64) ([]record.RolePermission, error)
}

// userRemovalDatabase is what the guard reads to decide whether disabling or deleting a user removes
// a holder: beside the above, the user's direct grant, their roles and their groups.
type userRemovalDatabase interface {
	lastAdministratorDatabase
	GetUserGroupsByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]record.UserGroup, error)
	GetUserPermissionByUserIDAndPermissionID(ctx context.Context, tx *sql.Tx, userID, permissionID int64) (*record.UserPermission, error)
	GetUserRolesByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]record.UserRole, error)
}

// errLastAdministrator is what a guarded write's transaction returns when the write would leave no
// enabled user holding manage. The transaction is rolled back, and writeLastAdministrator answers it.
var errLastAdministrator = errors.New("the change would leave no enabled user holding authserver:manage")

// writeLastAdministrator answers errLastAdministrator: 409, because RFC 9110 section 15.5.10 names a
// conflict "with the current state of the target resource" that "the user might be able to resolve
// ... and resubmit", and granting manage to another user first resolves it. Not audited: the caller
// holds manage and is authorized, and it is the state that forbids the change, as with the other
// 409s on this surface (#402 decision 12). The sentence is in the request's language, which the
// admin console shows as it is (#559).
func writeLastAdministrator(w http.ResponseWriter, r *http.Request) {
	writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.LastAdministrator, nil), "LAST_ADMINISTRATOR", http.StatusConflict)
}

// administratorRemoval is one guarded write's hold on the administrators, from the lock to the
// check after the write.
type administratorRemoval struct {
	database lastAdministratorDatabase
	tx       *sql.Tx
	// manageID is the manage permission's id, answered by the lock.
	manageID int64
	// removes is the decision: the write takes manage from someone, so the holders are counted.
	removes bool
	before  int
}

// lockAdministrators takes the manage permission's row on tx, which must be the transaction's first
// statement, and answers the hold the rest of the guard goes through.
func lockAdministrators(ctx context.Context, database lastAdministratorDatabase, tx *sql.Tx) (*administratorRemoval, error) {
	manageID, err := database.AcquireManagePermissionRow(ctx, tx)
	if err != nil {
		return nil, errs.Wrap(err, "unable to take the administrators' lock")
	}
	return &administratorRemoval{database: database, tx: tx, manageID: manageID}, nil
}

// decide records whether the write removes a holder of manage, decided by the caller from rows it
// read on the transaction after the lock, and, when it does, counts the holders before the write.
func (a *administratorRemoval) decide(ctx context.Context, removes bool) error {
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

// leavesAnAdministrator counts the holders again after the write, on the transaction, and answers
// errLastAdministrator when the write brought the count to zero, which rolls it back.
func (a *administratorRemoval) leavesAnAdministrator(ctx context.Context) error {
	if !a.removes {
		return nil
	}
	after, err := a.database.CountEnabledUsersHoldingPermission(ctx, a.tx, a.manageID)
	if err != nil {
		return errs.Wrap(err, "unable to count the administrators after the change")
	}
	if a.before > 0 && after == 0 {
		return errLastAdministrator
	}
	return nil
}

// rolesGiveManage reports whether any of roleIDs contains manage, read on the transaction.
func (a *administratorRemoval) rolesGiveManage(ctx context.Context, roleIDs []int64) (bool, error) {
	if len(roleIDs) == 0 {
		return false, nil
	}
	grants, err := a.database.GetRolePermissionsByRoleIDs(ctx, a.tx, firstOccurrences(roleIDs))
	if err != nil {
		return false, errs.Wrap(err, "unable to read the roles' permissions for the last-administrator guard")
	}
	return slices.ContainsFunc(grants, func(grant record.RolePermission) bool {
		return grant.PermissionID == a.manageID
	}), nil
}

// groupsGiveManage reports whether any of groupIDs holds manage, directly or through any of its
// roles, read on the transaction.
func (a *administratorRemoval) groupsGiveManage(ctx context.Context, groupIDs []int64) (bool, error) {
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
	return a.rolesGiveManage(ctx, roleIDs)
}

// userHoldsManage reports whether the user holds manage, directly, through any of their roles, or
// through any of their groups (the groups' own permissions or the groups' roles), read on the
// transaction.
func (a *administratorRemoval) userHoldsManage(ctx context.Context, database userRemovalDatabase, userID int64) (bool, error) {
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
	holdsByRole, err := a.rolesGiveManage(ctx, roleIDs)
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
	return a.groupsGiveManage(ctx, groupIDs)
}
