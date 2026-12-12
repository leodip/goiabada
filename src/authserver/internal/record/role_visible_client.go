package record

import "database/sql"

// RoleVisibleClient lists one client that may receive a role's identifier when the role is
// restricted to chosen clients (VisibleToAllClients is false) (#1119 decisions 9 and 11). A role
// lists a client once, and the row goes with either side on deletion. It is independent of
// ClientRole (which grants the role's permissions to a client) and is created and deleted, never
// rewritten.
type RoleVisibleClient struct {
	ID        int64        `db:"id" fieldtag:"pk"`
	CreatedAt sql.NullTime `db:"created_at" fieldtag:"dont-update"`
	RoleID    int64        `db:"role_id"`
	ClientID  int64        `db:"client_id"`
}
