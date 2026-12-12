package record

import "database/sql"

// ClientGroup records one client's membership in a group (#1120 decision 2). A client belongs to
// a group at most once, and the row goes with either side on deletion. It is created and deleted,
// never rewritten.
type ClientGroup struct {
	ID        int64        `db:"id" fieldtag:"pk"`
	CreatedAt sql.NullTime `db:"created_at" fieldtag:"dont-update"`
	UpdatedAt sql.NullTime `db:"updated_at"`
	ClientID  int64        `db:"client_id"`
	GroupID   int64        `db:"group_id"`
}
