package record

import "database/sql"

// NewUserDefaultRole links the singleton settings row to a role assigned to every newly created
// user (#1122 decision 3). A role is linked at most once per settings row, and the row goes with
// either side on deletion. It is created and deleted, never rewritten.
type NewUserDefaultRole struct {
	ID         int64        `db:"id" fieldtag:"pk"`
	CreatedAt  sql.NullTime `db:"created_at" fieldtag:"dont-update"`
	UpdatedAt  sql.NullTime `db:"updated_at"`
	SettingsID int64        `db:"settings_id"`
	RoleID     int64        `db:"role_id"`
}

// NewUserDefaultGroup links the singleton settings row to a group joined by every newly created
// user (#1122 decision 3). A group is linked at most once per settings row, and the row goes with
// either side on deletion. It is created and deleted, never rewritten.
type NewUserDefaultGroup struct {
	ID         int64        `db:"id" fieldtag:"pk"`
	CreatedAt  sql.NullTime `db:"created_at" fieldtag:"dont-update"`
	UpdatedAt  sql.NullTime `db:"updated_at"`
	SettingsID int64        `db:"settings_id"`
	GroupID    int64        `db:"group_id"`
}

// NewUserDefaultRoleItem names one selected default role without broader role details (#1122
// decision 8).
type NewUserDefaultRoleItem struct {
	ID             int64
	RoleIdentifier string
}

// NewUserDefaultGroupItem names one selected default group without broader group details (#1122
// decision 8).
type NewUserDefaultGroupItem struct {
	ID              int64
	GroupIdentifier string
}

// NewUserDefaults is the coherent pair of default roles and groups for a settings row, each sorted
// by identifier ascending (breaking ties by ID) (#1122 decision 8).
type NewUserDefaults struct {
	Roles  []NewUserDefaultRoleItem
	Groups []NewUserDefaultGroupItem
}
