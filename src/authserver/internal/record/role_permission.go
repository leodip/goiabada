package record

import "database/sql"

type RolePermission struct {
	ID           int64        `db:"id" fieldtag:"pk"`
	CreatedAt    sql.NullTime `db:"created_at" fieldtag:"dont-update"`
	UpdatedAt    sql.NullTime `db:"updated_at"`
	RoleID       int64        `db:"role_id"`
	PermissionID int64        `db:"permission_id"`
}
