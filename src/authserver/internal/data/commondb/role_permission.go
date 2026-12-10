package commondb

import (
	"context"
	"database/sql"
	"time"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
)

// rolePermissionColumns is the roles_permissions table as scanRolePermission reads it.
var rolePermissionColumns = columnList{
	sqlite:   "id, created_at, updated_at, role_id, permission_id",
	mysql:    "id, created_at, updated_at, role_id, permission_id",
	postgres: "id, created_at, updated_at, role_id, permission_id",
	mssql:    "id, created_at, updated_at, role_id, permission_id",
}

// scanRolePermission reads one row selected with rolePermissionColumns.
func scanRolePermission(row rowScanner, rolePermission *record.RolePermission) error {
	return row.Scan(
		&rolePermission.ID,
		&rolePermission.CreatedAt,
		&rolePermission.UpdatedAt,
		&rolePermission.RoleID,
		&rolePermission.PermissionID,
	)
}

var insertRolePermission = statement{
	sqlite:   "INSERT INTO roles_permissions (created_at, updated_at, role_id, permission_id) VALUES (?, ?, ?, ?)",
	mysql:    "INSERT INTO roles_permissions (created_at, updated_at, role_id, permission_id) VALUES (?, ?, ?, ?)",
	postgres: "INSERT INTO roles_permissions (created_at, updated_at, role_id, permission_id) VALUES ($1, $2, $3, $4) RETURNING id",
	mssql:    "INSERT INTO roles_permissions (created_at, updated_at, role_id, permission_id) OUTPUT INSERTED.id VALUES (@p1, @p2, @p3, @p4)",
}

var selectRolePermissionByID = statement{
	sqlite:   "SELECT " + rolePermissionColumns.sqlite + " FROM roles_permissions WHERE id = ?",
	mysql:    "SELECT " + rolePermissionColumns.mysql + " FROM roles_permissions WHERE id = ?",
	postgres: "SELECT " + rolePermissionColumns.postgres + " FROM roles_permissions WHERE id = $1",
	mssql:    "SELECT " + rolePermissionColumns.mssql + " FROM roles_permissions WHERE id = @p1",
}

var selectRolePermissionByRoleIDAndPermissionID = statement{
	sqlite:   "SELECT " + rolePermissionColumns.sqlite + " FROM roles_permissions WHERE role_id = ? AND permission_id = ?",
	mysql:    "SELECT " + rolePermissionColumns.mysql + " FROM roles_permissions WHERE role_id = ? AND permission_id = ?",
	postgres: "SELECT " + rolePermissionColumns.postgres + " FROM roles_permissions WHERE role_id = $1 AND permission_id = $2",
	mssql:    "SELECT " + rolePermissionColumns.mssql + " FROM roles_permissions WHERE role_id = @p1 AND permission_id = @p2",
}

var selectRolePermissionsByRoleID = statement{
	sqlite:   "SELECT " + rolePermissionColumns.sqlite + " FROM roles_permissions WHERE role_id = ?",
	mysql:    "SELECT " + rolePermissionColumns.mysql + " FROM roles_permissions WHERE role_id = ?",
	postgres: "SELECT " + rolePermissionColumns.postgres + " FROM roles_permissions WHERE role_id = $1",
	mssql:    "SELECT " + rolePermissionColumns.mssql + " FROM roles_permissions WHERE role_id = @p1",
}

// selectRolePermissionsWhere is completed by an IN list of role ids.
var selectRolePermissionsWhere = statement{
	sqlite:   "SELECT " + rolePermissionColumns.sqlite + " FROM roles_permissions WHERE ",
	mysql:    "SELECT " + rolePermissionColumns.mysql + " FROM roles_permissions WHERE ",
	postgres: "SELECT " + rolePermissionColumns.postgres + " FROM roles_permissions WHERE ",
	mssql:    "SELECT " + rolePermissionColumns.mssql + " FROM roles_permissions WHERE ",
}

var deleteRolePermission = statement{
	sqlite:   "DELETE FROM roles_permissions WHERE id = ?",
	mysql:    "DELETE FROM roles_permissions WHERE id = ?",
	postgres: "DELETE FROM roles_permissions WHERE id = $1",
	mssql:    "DELETE FROM roles_permissions WHERE id = @p1",
}

func (d *Database) CreateRolePermission(ctx context.Context, tx *sql.Tx, rolePermission *record.RolePermission) error {
	if rolePermission.RoleID == 0 {
		return errs.New("can't create rolePermission with role_id 0")
	}
	if rolePermission.PermissionID == 0 {
		return errs.New("can't create rolePermission with permission_id 0")
	}

	now := time.Now().UTC()

	originalCreatedAt := rolePermission.CreatedAt
	originalUpdatedAt := rolePermission.UpdatedAt
	rolePermission.CreatedAt = sql.NullTime{Time: now, Valid: true}
	rolePermission.UpdatedAt = sql.NullTime{Time: now, Valid: true}

	id, err := d.insert(ctx, tx, insertRolePermission, "rolePermission",
		rolePermission.CreatedAt, rolePermission.UpdatedAt, rolePermission.RoleID, rolePermission.PermissionID)
	if err != nil {
		rolePermission.CreatedAt = originalCreatedAt
		rolePermission.UpdatedAt = originalUpdatedAt
		return err
	}

	rolePermission.ID = id
	return nil
}

func (d *Database) GetRolePermissionByID(ctx context.Context, tx *sql.Tx, rolePermissionID int64) (*record.RolePermission, error) {
	return queryOne(ctx, d, tx, selectRolePermissionByID.text(d.Dialect), []any{rolePermissionID},
		scanRolePermission, "rolePermission")
}

func (d *Database) GetRolePermissionByRoleIDAndPermissionID(ctx context.Context, tx *sql.Tx, roleID, permissionID int64) (*record.RolePermission, error) {
	return queryOne(ctx, d, tx, selectRolePermissionByRoleIDAndPermissionID.text(d.Dialect),
		[]any{roleID, permissionID}, scanRolePermission, "rolePermission")
}

func (d *Database) GetRolePermissionsByRoleID(ctx context.Context, tx *sql.Tx, roleID int64) ([]record.RolePermission, error) {
	return queryAll(ctx, d, tx, nil, selectRolePermissionsByRoleID.text(d.Dialect), []any{roleID},
		scanRolePermission, "rolePermission")
}

func (d *Database) GetRolePermissionsByRoleIDs(ctx context.Context, tx *sql.Tx, roleIDs []int64) ([]record.RolePermission, error) {
	if len(roleIDs) == 0 {
		return nil, nil
	}

	var rolePermissions []record.RolePermission
	err := forEachIDBatch(roleIDs, func(batch []int64) error {
		query := selectRolePermissionsWhere.text(d.Dialect) + inList(d.Dialect, "role_id", 1, len(batch))
		var err error
		rolePermissions, err = queryAll(ctx, d, tx, rolePermissions, query, int64Args(batch),
			scanRolePermission, "rolePermission")
		return err
	})
	if err != nil {
		return nil, err
	}

	return rolePermissions, nil
}

func (d *Database) DeleteRolePermission(ctx context.Context, tx *sql.Tx, rolePermissionID int64) error {
	_, err := d.ExecSQL(ctx, tx, deleteRolePermission.text(d.Dialect), rolePermissionID)
	if err != nil {
		return errs.Wrap(err, "unable to delete rolePermission")
	}
	return nil
}
