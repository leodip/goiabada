package apihandlers

import (
	"context"
	"database/sql"
	"net/http"

	"github.com/leodip/goiabada/authserver/internal/errcode"
	"github.com/leodip/goiabada/authserver/internal/permissions"
	"github.com/leodip/goiabada/core/i18n"
)

// Thin HTTP-edge aliases over permissions.LockAdministrators and permissions.ErrLastAdministrator.
type (
	lastAdministratorDatabase = permissions.LastAdministratorDatabase
	userRemovalDatabase       = permissions.UserRemovalDatabase
)

var errLastAdministrator = permissions.ErrLastAdministrator

// writeLastAdministrator answers errLastAdministrator: 409, because RFC 9110 section 15.5.10 names a
// conflict "with the current state of the target resource" that "the user might be able to resolve
// ... and resubmit", and granting manage to another user first resolves it. Not audited: the caller
// holds manage and is authorized, and it is the state that forbids the change, as with the other
// 409s on this surface (#402 decision 12). The sentence is in the request's language, which the
// admin console shows as it is (#559).
func writeLastAdministrator(w http.ResponseWriter, r *http.Request) {
	writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.LastAdministrator, nil), "LAST_ADMINISTRATOR", http.StatusConflict)
}

type administratorRemoval struct {
	inner    *permissions.AdministratorRemoval
	manageID int64
}

func lockAdministrators(ctx context.Context, database lastAdministratorDatabase, tx *sql.Tx) (*administratorRemoval, error) {
	inner, err := permissions.LockAdministrators(ctx, database, tx)
	if err != nil {
		return nil, err
	}
	return &administratorRemoval{inner: inner, manageID: inner.ManageID()}, nil
}

func (a *administratorRemoval) decide(ctx context.Context, removes bool) error {
	return a.inner.Decide(ctx, removes)
}

func (a *administratorRemoval) leavesAnAdministrator(ctx context.Context) error {
	return a.inner.LeavesAnAdministrator(ctx)
}

func (a *administratorRemoval) rolesGiveManage(ctx context.Context, roleIDs []int64) (bool, error) {
	return a.inner.RolesGiveManage(ctx, roleIDs)
}

func (a *administratorRemoval) groupsGiveManage(ctx context.Context, groupIDs []int64) (bool, error) {
	return a.inner.GroupsGiveManage(ctx, groupIDs)
}

func (a *administratorRemoval) userHoldsManage(ctx context.Context, database userRemovalDatabase, userID int64) (bool, error) {
	return a.inner.UserHoldsManage(ctx, database, userID)
}
