package commondb

import (
	"context"
	"database/sql"
	"time"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
)

// userRoleColumns is the users_roles table as scanUserRole reads it.
var userRoleColumns = columnList{
	sqlite:   "id, created_at, updated_at, user_id, role_id",
	mysql:    "id, created_at, updated_at, user_id, role_id",
	postgres: "id, created_at, updated_at, user_id, role_id",
	mssql:    "id, created_at, updated_at, user_id, role_id",
}

// scanUserRole reads one row selected with userRoleColumns.
func scanUserRole(row rowScanner, userRole *record.UserRole) error {
	return row.Scan(
		&userRole.ID,
		&userRole.CreatedAt,
		&userRole.UpdatedAt,
		&userRole.UserID,
		&userRole.RoleID,
	)
}

var insertUserRole = statement{
	sqlite:   "INSERT INTO users_roles (created_at, updated_at, user_id, role_id) VALUES (?, ?, ?, ?)",
	mysql:    "INSERT INTO users_roles (created_at, updated_at, user_id, role_id) VALUES (?, ?, ?, ?)",
	postgres: "INSERT INTO users_roles (created_at, updated_at, user_id, role_id) VALUES ($1, $2, $3, $4) RETURNING id",
	mssql:    "INSERT INTO users_roles (created_at, updated_at, user_id, role_id) OUTPUT INSERTED.id VALUES (@p1, @p2, @p3, @p4)",
}

var selectUserRoleByID = statement{
	sqlite:   "SELECT " + userRoleColumns.sqlite + " FROM users_roles WHERE id = ?",
	mysql:    "SELECT " + userRoleColumns.mysql + " FROM users_roles WHERE id = ?",
	postgres: "SELECT " + userRoleColumns.postgres + " FROM users_roles WHERE id = $1",
	mssql:    "SELECT " + userRoleColumns.mssql + " FROM users_roles WHERE id = @p1",
}

var selectUserRoleByUserIDAndRoleID = statement{
	sqlite:   "SELECT " + userRoleColumns.sqlite + " FROM users_roles WHERE user_id = ? AND role_id = ?",
	mysql:    "SELECT " + userRoleColumns.mysql + " FROM users_roles WHERE user_id = ? AND role_id = ?",
	postgres: "SELECT " + userRoleColumns.postgres + " FROM users_roles WHERE user_id = $1 AND role_id = $2",
	mssql:    "SELECT " + userRoleColumns.mssql + " FROM users_roles WHERE user_id = @p1 AND role_id = @p2",
}

var selectUserRolesByUserID = statement{
	sqlite:   "SELECT " + userRoleColumns.sqlite + " FROM users_roles WHERE user_id = ?",
	mysql:    "SELECT " + userRoleColumns.mysql + " FROM users_roles WHERE user_id = ?",
	postgres: "SELECT " + userRoleColumns.postgres + " FROM users_roles WHERE user_id = $1",
	mssql:    "SELECT " + userRoleColumns.mssql + " FROM users_roles WHERE user_id = @p1",
}

// selectUserRolesWhere is completed by an IN list of user ids.
var selectUserRolesWhere = statement{
	sqlite:   "SELECT " + userRoleColumns.sqlite + " FROM users_roles WHERE ",
	mysql:    "SELECT " + userRoleColumns.mysql + " FROM users_roles WHERE ",
	postgres: "SELECT " + userRoleColumns.postgres + " FROM users_roles WHERE ",
	mssql:    "SELECT " + userRoleColumns.mssql + " FROM users_roles WHERE ",
}

var deleteUserRole = statement{
	sqlite:   "DELETE FROM users_roles WHERE id = ?",
	mysql:    "DELETE FROM users_roles WHERE id = ?",
	postgres: "DELETE FROM users_roles WHERE id = $1",
	mssql:    "DELETE FROM users_roles WHERE id = @p1",
}

func (d *Database) CreateUserRole(ctx context.Context, tx *sql.Tx, userRole *record.UserRole) error {
	if userRole.UserID == 0 {
		return errs.New("can't create userRole with user_id 0")
	}
	if userRole.RoleID == 0 {
		return errs.New("can't create userRole with role_id 0")
	}

	now := time.Now().UTC()

	originalCreatedAt := userRole.CreatedAt
	originalUpdatedAt := userRole.UpdatedAt
	userRole.CreatedAt = sql.NullTime{Time: now, Valid: true}
	userRole.UpdatedAt = sql.NullTime{Time: now, Valid: true}

	id, err := d.insert(ctx, tx, insertUserRole, "userRole",
		userRole.CreatedAt, userRole.UpdatedAt, userRole.UserID, userRole.RoleID)
	if err != nil {
		userRole.CreatedAt = originalCreatedAt
		userRole.UpdatedAt = originalUpdatedAt
		return err
	}

	userRole.ID = id
	return nil
}

func (d *Database) GetUserRoleByID(ctx context.Context, tx *sql.Tx, userRoleID int64) (*record.UserRole, error) {
	return queryOne(ctx, d, tx, selectUserRoleByID.text(d.Dialect), []any{userRoleID},
		scanUserRole, "userRole")
}

func (d *Database) GetUserRoleByUserIDAndRoleID(ctx context.Context, tx *sql.Tx, userID, roleID int64) (*record.UserRole, error) {
	return queryOne(ctx, d, tx, selectUserRoleByUserIDAndRoleID.text(d.Dialect),
		[]any{userID, roleID}, scanUserRole, "userRole")
}

func (d *Database) GetUserRolesByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]record.UserRole, error) {
	return queryAll(ctx, d, tx, nil, selectUserRolesByUserID.text(d.Dialect), []any{userID},
		scanUserRole, "userRole")
}

func (d *Database) GetUserRolesByUserIDs(ctx context.Context, tx *sql.Tx, userIDs []int64) ([]record.UserRole, error) {
	if len(userIDs) == 0 {
		return nil, nil
	}

	var userRoles []record.UserRole
	err := forEachIDBatch(userIDs, func(batch []int64) error {
		query := selectUserRolesWhere.text(d.Dialect) + inList(d.Dialect, "user_id", 1, len(batch))
		var err error
		userRoles, err = queryAll(ctx, d, tx, userRoles, query, int64Args(batch),
			scanUserRole, "userRole")
		return err
	})
	if err != nil {
		return nil, err
	}

	return userRoles, nil
}

func (d *Database) DeleteUserRole(ctx context.Context, tx *sql.Tx, userRoleID int64) error {
	_, err := d.ExecSQL(ctx, tx, deleteUserRole.text(d.Dialect), userRoleID)
	if err != nil {
		return errs.Wrap(err, "unable to delete userRole")
	}
	return nil
}
