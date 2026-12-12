package record

import "database/sql"

type Role struct {
	ID                   int64        `db:"id" fieldtag:"pk"`
	CreatedAt            sql.NullTime `db:"created_at" fieldtag:"dont-update"`
	UpdatedAt            sql.NullTime `db:"updated_at"`
	RoleIdentifier       string       `db:"role_identifier"`
	Description          string       `db:"description"`
	Permissions          []Permission `db:"-"`
	IncludeInIDToken     bool         `db:"include_in_id_token"`
	IncludeInAccessToken bool         `db:"include_in_access_token"`
	VisibleToAllClients  bool         `db:"visible_to_all_clients"`
}

// RoleHolderCounts is how many users, groups and clients hold one role directly (#1116 decision 17).
type RoleHolderCounts struct {
	UserCount   int
	GroupCount  int
	ClientCount int
}

// RoleReach is the deduplicated, id-ordered sets of users (held directly or through a group,
// disabled users included) and clients (held directly or through a group, public, disabled and
// flow-off clients included) that a role reaches (#1116 decision 18, #1120 decision 4).
type RoleReach struct {
	UserIDs   []int64
	ClientIDs []int64
}
