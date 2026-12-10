package commondb

import (
	"context"
	"database/sql"
	"time"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
)

// groupRoleColumns is the groups_roles table as scanGroupRole reads it.
var groupRoleColumns = columnList{
	sqlite:   "id, created_at, updated_at, group_id, role_id",
	mysql:    "id, created_at, updated_at, group_id, role_id",
	postgres: "id, created_at, updated_at, group_id, role_id",
	mssql:    "id, created_at, updated_at, group_id, role_id",
}

// scanGroupRole reads one row selected with groupRoleColumns.
func scanGroupRole(row rowScanner, groupRole *record.GroupRole) error {
	return row.Scan(
		&groupRole.ID,
		&groupRole.CreatedAt,
		&groupRole.UpdatedAt,
		&groupRole.GroupID,
		&groupRole.RoleID,
	)
}

var insertGroupRole = statement{
	sqlite:   "INSERT INTO groups_roles (created_at, updated_at, group_id, role_id) VALUES (?, ?, ?, ?)",
	mysql:    "INSERT INTO groups_roles (created_at, updated_at, group_id, role_id) VALUES (?, ?, ?, ?)",
	postgres: "INSERT INTO groups_roles (created_at, updated_at, group_id, role_id) VALUES ($1, $2, $3, $4) RETURNING id",
	mssql:    "INSERT INTO groups_roles (created_at, updated_at, group_id, role_id) OUTPUT INSERTED.id VALUES (@p1, @p2, @p3, @p4)",
}

var selectGroupRoleByID = statement{
	sqlite:   "SELECT " + groupRoleColumns.sqlite + " FROM groups_roles WHERE id = ?",
	mysql:    "SELECT " + groupRoleColumns.mysql + " FROM groups_roles WHERE id = ?",
	postgres: "SELECT " + groupRoleColumns.postgres + " FROM groups_roles WHERE id = $1",
	mssql:    "SELECT " + groupRoleColumns.mssql + " FROM groups_roles WHERE id = @p1",
}

var selectGroupRoleByGroupIDAndRoleID = statement{
	sqlite:   "SELECT " + groupRoleColumns.sqlite + " FROM groups_roles WHERE group_id = ? AND role_id = ?",
	mysql:    "SELECT " + groupRoleColumns.mysql + " FROM groups_roles WHERE group_id = ? AND role_id = ?",
	postgres: "SELECT " + groupRoleColumns.postgres + " FROM groups_roles WHERE group_id = $1 AND role_id = $2",
	mssql:    "SELECT " + groupRoleColumns.mssql + " FROM groups_roles WHERE group_id = @p1 AND role_id = @p2",
}

var selectGroupRolesByGroupID = statement{
	sqlite:   "SELECT " + groupRoleColumns.sqlite + " FROM groups_roles WHERE group_id = ?",
	mysql:    "SELECT " + groupRoleColumns.mysql + " FROM groups_roles WHERE group_id = ?",
	postgres: "SELECT " + groupRoleColumns.postgres + " FROM groups_roles WHERE group_id = $1",
	mssql:    "SELECT " + groupRoleColumns.mssql + " FROM groups_roles WHERE group_id = @p1",
}

// selectGroupRolesWhere is completed by an IN list of group ids.
var selectGroupRolesWhere = statement{
	sqlite:   "SELECT " + groupRoleColumns.sqlite + " FROM groups_roles WHERE ",
	mysql:    "SELECT " + groupRoleColumns.mysql + " FROM groups_roles WHERE ",
	postgres: "SELECT " + groupRoleColumns.postgres + " FROM groups_roles WHERE ",
	mssql:    "SELECT " + groupRoleColumns.mssql + " FROM groups_roles WHERE ",
}

var deleteGroupRole = statement{
	sqlite:   "DELETE FROM groups_roles WHERE id = ?",
	mysql:    "DELETE FROM groups_roles WHERE id = ?",
	postgres: "DELETE FROM groups_roles WHERE id = $1",
	mssql:    "DELETE FROM groups_roles WHERE id = @p1",
}

func (d *Database) CreateGroupRole(ctx context.Context, tx *sql.Tx, groupRole *record.GroupRole) error {
	if groupRole.GroupID == 0 {
		return errs.New("can't create groupRole with group_id 0")
	}
	if groupRole.RoleID == 0 {
		return errs.New("can't create groupRole with role_id 0")
	}

	now := time.Now().UTC()

	originalCreatedAt := groupRole.CreatedAt
	originalUpdatedAt := groupRole.UpdatedAt
	groupRole.CreatedAt = sql.NullTime{Time: now, Valid: true}
	groupRole.UpdatedAt = sql.NullTime{Time: now, Valid: true}

	id, err := d.insert(ctx, tx, insertGroupRole, "groupRole",
		groupRole.CreatedAt, groupRole.UpdatedAt, groupRole.GroupID, groupRole.RoleID)
	if err != nil {
		groupRole.CreatedAt = originalCreatedAt
		groupRole.UpdatedAt = originalUpdatedAt
		return err
	}

	groupRole.ID = id
	return nil
}

func (d *Database) GetGroupRoleByID(ctx context.Context, tx *sql.Tx, groupRoleID int64) (*record.GroupRole, error) {
	return queryOne(ctx, d, tx, selectGroupRoleByID.text(d.Dialect), []any{groupRoleID},
		scanGroupRole, "groupRole")
}

func (d *Database) GetGroupRoleByGroupIDAndRoleID(ctx context.Context, tx *sql.Tx, groupID, roleID int64) (*record.GroupRole, error) {
	return queryOne(ctx, d, tx, selectGroupRoleByGroupIDAndRoleID.text(d.Dialect),
		[]any{groupID, roleID}, scanGroupRole, "groupRole")
}

func (d *Database) GetGroupRolesByGroupID(ctx context.Context, tx *sql.Tx, groupID int64) ([]record.GroupRole, error) {
	return queryAll(ctx, d, tx, nil, selectGroupRolesByGroupID.text(d.Dialect), []any{groupID},
		scanGroupRole, "groupRole")
}

func (d *Database) GetGroupRolesByGroupIDs(ctx context.Context, tx *sql.Tx, groupIDs []int64) ([]record.GroupRole, error) {
	if len(groupIDs) == 0 {
		return nil, nil
	}

	var groupRoles []record.GroupRole
	err := forEachIDBatch(groupIDs, func(batch []int64) error {
		query := selectGroupRolesWhere.text(d.Dialect) + inList(d.Dialect, "group_id", 1, len(batch))
		var err error
		groupRoles, err = queryAll(ctx, d, tx, groupRoles, query, int64Args(batch),
			scanGroupRole, "groupRole")
		return err
	})
	if err != nil {
		return nil, err
	}

	return groupRoles, nil
}

func (d *Database) DeleteGroupRole(ctx context.Context, tx *sql.Tx, groupRoleID int64) error {
	_, err := d.ExecSQL(ctx, tx, deleteGroupRole.text(d.Dialect), groupRoleID)
	if err != nil {
		return errs.Wrap(err, "unable to delete groupRole")
	}
	return nil
}
