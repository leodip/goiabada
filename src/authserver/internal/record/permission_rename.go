package record

import "time"

// PermissionRename records that an upgrade renamed an operator's permission on the authserver
// resource to make room for a new built-in permission (#1126 decision 16).
//
// PermissionID is intentionally not a foreign key: the row stays after its permission is deleted
// so the access-token liveness check keeps refusing tokens signed before the rename.
type PermissionRename struct {
	ID                      int64     `db:"id" fieldtag:"pk"`
	PermissionID            int64     `db:"permission_id"`
	OldPermissionIdentifier string    `db:"old_permission_identifier"`
	NewPermissionIdentifier string    `db:"new_permission_identifier"`
	RenamedAt               time.Time `db:"renamed_at"`
}
