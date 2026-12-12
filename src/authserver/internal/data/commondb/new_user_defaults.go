package commondb

import (
	"cmp"
	"context"
	"database/sql"
	"slices"
	"strings"
	"time"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
)

// New-user default roles and groups (#1122 decisions 3 and 8). Each link row is created and
// deleted, never rewritten, so there is no whole-row UPDATE.

var newUserDefaultRoleColumns = columnList{
	sqlite:   "id, created_at, updated_at, settings_id, role_id",
	mysql:    "id, created_at, updated_at, settings_id, role_id",
	postgres: "id, created_at, updated_at, settings_id, role_id",
	mssql:    "id, created_at, updated_at, settings_id, role_id",
}

func scanNewUserDefaultRole(row rowScanner, link *record.NewUserDefaultRole) error {
	return row.Scan(
		&link.ID,
		&link.CreatedAt,
		&link.UpdatedAt,
		&link.SettingsID,
		&link.RoleID,
	)
}

var insertNewUserDefaultRole = statement{
	sqlite:   "INSERT INTO new_user_default_roles (created_at, updated_at, settings_id, role_id) VALUES (?, ?, ?, ?)",
	mysql:    "INSERT INTO new_user_default_roles (created_at, updated_at, settings_id, role_id) VALUES (?, ?, ?, ?)",
	postgres: "INSERT INTO new_user_default_roles (created_at, updated_at, settings_id, role_id) VALUES ($1, $2, $3, $4) RETURNING id",
	mssql:    "INSERT INTO new_user_default_roles (created_at, updated_at, settings_id, role_id) OUTPUT INSERTED.id VALUES (@p1, @p2, @p3, @p4)",
}

var selectNewUserDefaultRolesBySettingsID = statement{
	sqlite:   "SELECT " + newUserDefaultRoleColumns.sqlite + " FROM new_user_default_roles WHERE settings_id = ? ORDER BY id",
	mysql:    "SELECT " + newUserDefaultRoleColumns.mysql + " FROM new_user_default_roles WHERE settings_id = ? ORDER BY id",
	postgres: "SELECT " + newUserDefaultRoleColumns.postgres + " FROM new_user_default_roles WHERE settings_id = $1 ORDER BY id",
	mssql:    "SELECT " + newUserDefaultRoleColumns.mssql + " FROM new_user_default_roles WHERE settings_id = @p1 ORDER BY id",
}

var deleteNewUserDefaultRole = statement{
	sqlite:   "DELETE FROM new_user_default_roles WHERE id = ?",
	mysql:    "DELETE FROM new_user_default_roles WHERE id = ?",
	postgres: "DELETE FROM new_user_default_roles WHERE id = $1",
	mssql:    "DELETE FROM new_user_default_roles WHERE id = @p1",
}

var newUserDefaultGroupColumns = columnList{
	sqlite:   "id, created_at, updated_at, settings_id, group_id",
	mysql:    "id, created_at, updated_at, settings_id, group_id",
	postgres: "id, created_at, updated_at, settings_id, group_id",
	mssql:    "id, created_at, updated_at, settings_id, group_id",
}

func scanNewUserDefaultGroup(row rowScanner, link *record.NewUserDefaultGroup) error {
	return row.Scan(
		&link.ID,
		&link.CreatedAt,
		&link.UpdatedAt,
		&link.SettingsID,
		&link.GroupID,
	)
}

var insertNewUserDefaultGroup = statement{
	sqlite:   "INSERT INTO new_user_default_groups (created_at, updated_at, settings_id, group_id) VALUES (?, ?, ?, ?)",
	mysql:    "INSERT INTO new_user_default_groups (created_at, updated_at, settings_id, group_id) VALUES (?, ?, ?, ?)",
	postgres: "INSERT INTO new_user_default_groups (created_at, updated_at, settings_id, group_id) VALUES ($1, $2, $3, $4) RETURNING id",
	mssql:    "INSERT INTO new_user_default_groups (created_at, updated_at, settings_id, group_id) OUTPUT INSERTED.id VALUES (@p1, @p2, @p3, @p4)",
}

var selectNewUserDefaultGroupsBySettingsID = statement{
	sqlite:   "SELECT " + newUserDefaultGroupColumns.sqlite + " FROM new_user_default_groups WHERE settings_id = ? ORDER BY id",
	mysql:    "SELECT " + newUserDefaultGroupColumns.mysql + " FROM new_user_default_groups WHERE settings_id = ? ORDER BY id",
	postgres: "SELECT " + newUserDefaultGroupColumns.postgres + " FROM new_user_default_groups WHERE settings_id = $1 ORDER BY id",
	mssql:    "SELECT " + newUserDefaultGroupColumns.mssql + " FROM new_user_default_groups WHERE settings_id = @p1 ORDER BY id",
}

var deleteNewUserDefaultGroup = statement{
	sqlite:   "DELETE FROM new_user_default_groups WHERE id = ?",
	mysql:    "DELETE FROM new_user_default_groups WHERE id = ?",
	postgres: "DELETE FROM new_user_default_groups WHERE id = $1",
	mssql:    "DELETE FROM new_user_default_groups WHERE id = @p1",
}

// selectNewUserDefaults reads both default sets and their live target identifiers (#1122 decision 8).
// Callers that need a coherent pair against concurrent saves on locking READ COMMITTED engines
// (such as SQL Server) execute it inside a transaction after AcquireManagePermissionRowForShare.
var selectNewUserDefaults = statement{
	sqlite: "SELECT 'role' AS kind, roles.id AS target_id, roles.role_identifier AS identifier " +
		"FROM new_user_default_roles " +
		"INNER JOIN roles ON roles.id = new_user_default_roles.role_id " +
		"WHERE new_user_default_roles.settings_id = ? " +
		"UNION ALL " +
		`SELECT 'group' AS kind, "groups".id AS target_id, "groups".group_identifier AS identifier ` +
		"FROM new_user_default_groups " +
		`INNER JOIN "groups" ON "groups".id = new_user_default_groups.group_id ` +
		"WHERE new_user_default_groups.settings_id = ?",
	mysql: "SELECT 'role' AS kind, roles.id AS target_id, roles.role_identifier AS identifier " +
		"FROM new_user_default_roles " +
		"INNER JOIN roles ON roles.id = new_user_default_roles.role_id " +
		"WHERE new_user_default_roles.settings_id = ? " +
		"UNION ALL " +
		"SELECT 'group' AS kind, `groups`.id AS target_id, `groups`.group_identifier AS identifier " +
		"FROM new_user_default_groups " +
		"INNER JOIN `groups` ON `groups`.id = new_user_default_groups.group_id " +
		"WHERE new_user_default_groups.settings_id = ?",
	postgres: "SELECT 'role' AS kind, roles.id AS target_id, roles.role_identifier AS identifier " +
		"FROM new_user_default_roles " +
		"INNER JOIN roles ON roles.id = new_user_default_roles.role_id " +
		"WHERE new_user_default_roles.settings_id = $1 " +
		"UNION ALL " +
		`SELECT 'group' AS kind, "groups".id AS target_id, "groups".group_identifier AS identifier ` +
		"FROM new_user_default_groups " +
		`INNER JOIN "groups" ON "groups".id = new_user_default_groups.group_id ` +
		"WHERE new_user_default_groups.settings_id = $2",
	mssql: "SELECT 'role' AS kind, roles.id AS target_id, roles.role_identifier AS identifier " +
		"FROM new_user_default_roles " +
		"INNER JOIN roles ON roles.id = new_user_default_roles.role_id " +
		"WHERE new_user_default_roles.settings_id = @p1 " +
		"UNION ALL " +
		`SELECT 'group' AS kind, "groups".id AS target_id, "groups".group_identifier AS identifier ` +
		"FROM new_user_default_groups " +
		`INNER JOIN "groups" ON "groups".id = new_user_default_groups.group_id ` +
		"WHERE new_user_default_groups.settings_id = @p2",
}

func (d *Database) CreateNewUserDefaultRole(ctx context.Context, tx *sql.Tx, link *record.NewUserDefaultRole) error {
	if link.SettingsID == 0 {
		return errs.New("can't create newUserDefaultRole with settings_id 0")
	}
	if link.RoleID == 0 {
		return errs.New("can't create newUserDefaultRole with role_id 0")
	}

	now := time.Now().UTC()
	originalCreatedAt := link.CreatedAt
	originalUpdatedAt := link.UpdatedAt
	link.CreatedAt = sql.NullTime{Time: now, Valid: true}
	link.UpdatedAt = sql.NullTime{Time: now, Valid: true}

	id, err := d.insert(ctx, tx, insertNewUserDefaultRole, "newUserDefaultRole",
		link.CreatedAt, link.UpdatedAt, link.SettingsID, link.RoleID)
	if err != nil {
		link.CreatedAt = originalCreatedAt
		link.UpdatedAt = originalUpdatedAt
		return err
	}

	link.ID = id
	return nil
}

func (d *Database) GetNewUserDefaultRolesBySettingsID(ctx context.Context, tx *sql.Tx, settingsID int64) ([]record.NewUserDefaultRole, error) {
	return queryAll(ctx, d, tx, nil, selectNewUserDefaultRolesBySettingsID.text(d.Dialect), []any{settingsID},
		scanNewUserDefaultRole, "newUserDefaultRole")
}

func (d *Database) DeleteNewUserDefaultRole(ctx context.Context, tx *sql.Tx, id int64) error {
	_, err := d.ExecSQL(ctx, tx, deleteNewUserDefaultRole.text(d.Dialect), id)
	if err != nil {
		return errs.Wrap(err, "unable to delete newUserDefaultRole")
	}
	return nil
}

func (d *Database) CreateNewUserDefaultGroup(ctx context.Context, tx *sql.Tx, link *record.NewUserDefaultGroup) error {
	if link.SettingsID == 0 {
		return errs.New("can't create newUserDefaultGroup with settings_id 0")
	}
	if link.GroupID == 0 {
		return errs.New("can't create newUserDefaultGroup with group_id 0")
	}

	now := time.Now().UTC()
	originalCreatedAt := link.CreatedAt
	originalUpdatedAt := link.UpdatedAt
	link.CreatedAt = sql.NullTime{Time: now, Valid: true}
	link.UpdatedAt = sql.NullTime{Time: now, Valid: true}

	id, err := d.insert(ctx, tx, insertNewUserDefaultGroup, "newUserDefaultGroup",
		link.CreatedAt, link.UpdatedAt, link.SettingsID, link.GroupID)
	if err != nil {
		link.CreatedAt = originalCreatedAt
		link.UpdatedAt = originalUpdatedAt
		return err
	}

	link.ID = id
	return nil
}

func (d *Database) GetNewUserDefaultGroupsBySettingsID(ctx context.Context, tx *sql.Tx, settingsID int64) ([]record.NewUserDefaultGroup, error) {
	return queryAll(ctx, d, tx, nil, selectNewUserDefaultGroupsBySettingsID.text(d.Dialect), []any{settingsID},
		scanNewUserDefaultGroup, "newUserDefaultGroup")
}

func (d *Database) DeleteNewUserDefaultGroup(ctx context.Context, tx *sql.Tx, id int64) error {
	_, err := d.ExecSQL(ctx, tx, deleteNewUserDefaultGroup.text(d.Dialect), id)
	if err != nil {
		return errs.Wrap(err, "unable to delete newUserDefaultGroup")
	}
	return nil
}

func (d *Database) GetNewUserDefaults(ctx context.Context, tx *sql.Tx, settingsID int64) (record.NewUserDefaults, error) {
	rows, err := d.QuerySQL(ctx, tx, selectNewUserDefaults.text(d.Dialect), settingsID, settingsID)
	if err != nil {
		return record.NewUserDefaults{}, errs.Wrap(err, "unable to read new user defaults")
	}
	defer func() { _ = rows.Close() }()

	return scanNewUserDefaultsRows(rows)
}

func scanNewUserDefaultsRows(rows *sql.Rows) (record.NewUserDefaults, error) {
	result := record.NewUserDefaults{
		Roles:  []record.NewUserDefaultRoleItem{},
		Groups: []record.NewUserDefaultGroupItem{},
	}

	for rows.Next() {
		var kind string
		var targetID int64
		var identifier string
		if scanErr := rows.Scan(&kind, &targetID, &identifier); scanErr != nil {
			return record.NewUserDefaults{}, errs.Wrap(scanErr, "unable to scan new user default")
		}
		switch kind {
		case "role":
			result.Roles = append(result.Roles, record.NewUserDefaultRoleItem{
				ID:             targetID,
				RoleIdentifier: identifier,
			})
		case "group":
			result.Groups = append(result.Groups, record.NewUserDefaultGroupItem{
				ID:              targetID,
				GroupIdentifier: identifier,
			})
		default:
			return record.NewUserDefaults{}, errs.Errorf("unexpected new user default kind %q", kind)
		}
	}
	if err := rows.Err(); err != nil {
		return record.NewUserDefaults{}, errs.Wrap(err, "unable to read new user defaults")
	}

	slices.SortFunc(result.Roles, func(a, b record.NewUserDefaultRoleItem) int {
		if c := strings.Compare(a.RoleIdentifier, b.RoleIdentifier); c != 0 {
			return c
		}
		return cmp.Compare(a.ID, b.ID)
	})
	slices.SortFunc(result.Groups, func(a, b record.NewUserDefaultGroupItem) int {
		if c := strings.Compare(a.GroupIdentifier, b.GroupIdentifier); c != 0 {
			return c
		}
		return cmp.Compare(a.ID, b.ID)
	})

	return result, nil
}

var selectIsGroupInNewUserDefaults = statement{
	sqlite:   "SELECT 1 FROM new_user_default_groups WHERE group_id = ? LIMIT 1",
	mysql:    "SELECT 1 FROM new_user_default_groups WHERE group_id = ? LIMIT 1",
	postgres: "SELECT 1 FROM new_user_default_groups WHERE group_id = $1 LIMIT 1",
	mssql:    "SELECT TOP 1 1 FROM new_user_default_groups WHERE group_id = @p1",
}

// selectIsRoleInNewUserDefaults reports whether a role is reached by the new-user default policy,
// either selected directly in new_user_default_roles or held by a group selected in
// new_user_default_groups (#1122 decision 10).
var selectIsRoleInNewUserDefaults = statement{
	sqlite: "SELECT 1 WHERE EXISTS (SELECT 1 FROM new_user_default_roles WHERE role_id = ?) " +
		"OR EXISTS (SELECT 1 FROM new_user_default_groups INNER JOIN groups_roles ON groups_roles.group_id = new_user_default_groups.group_id WHERE groups_roles.role_id = ?)",
	mysql: "SELECT 1 FROM DUAL WHERE EXISTS (SELECT 1 FROM new_user_default_roles WHERE role_id = ?) " +
		"OR EXISTS (SELECT 1 FROM new_user_default_groups INNER JOIN groups_roles ON groups_roles.group_id = new_user_default_groups.group_id WHERE groups_roles.role_id = ?)",
	postgres: "SELECT 1 WHERE EXISTS (SELECT 1 FROM new_user_default_roles WHERE role_id = $1) " +
		"OR EXISTS (SELECT 1 FROM new_user_default_groups INNER JOIN groups_roles ON groups_roles.group_id = new_user_default_groups.group_id WHERE groups_roles.role_id = $2)",
	mssql: "SELECT 1 WHERE EXISTS (SELECT 1 FROM new_user_default_roles WHERE role_id = @p1) " +
		"OR EXISTS (SELECT 1 FROM new_user_default_groups INNER JOIN groups_roles ON groups_roles.group_id = new_user_default_groups.group_id WHERE groups_roles.role_id = @p2)",
}

func (d *Database) IsGroupInNewUserDefaults(ctx context.Context, tx *sql.Tx, groupID int64) (bool, error) {
	rows, err := d.QuerySQL(ctx, tx, selectIsGroupInNewUserDefaults.text(d.Dialect), groupID)
	if err != nil {
		return false, errs.Wrap(err, "unable to check whether group is in new user defaults")
	}
	defer func() { _ = rows.Close() }()

	if rows.Next() {
		var hit int
		if err := rows.Scan(&hit); err != nil {
			return false, errs.Wrap(err, "unable to scan new user default group check")
		}
		return true, nil
	}
	if err := rows.Err(); err != nil {
		return false, errs.Wrap(err, "unable to read new user default group check")
	}
	return false, nil
}

func (d *Database) IsRoleInNewUserDefaults(ctx context.Context, tx *sql.Tx, roleID int64) (bool, error) {
	rows, err := d.QuerySQL(ctx, tx, selectIsRoleInNewUserDefaults.text(d.Dialect), roleID, roleID)
	if err != nil {
		return false, errs.Wrap(err, "unable to check whether role is in new user defaults")
	}
	defer func() { _ = rows.Close() }()

	if rows.Next() {
		var hit int
		if err := rows.Scan(&hit); err != nil {
			return false, errs.Wrap(err, "unable to scan new user default role check")
		}
		return true, nil
	}
	if err := rows.Err(); err != nil {
		return false, errs.Wrap(err, "unable to read new user default role check")
	}
	return false, nil
}

// insertUserRolesFromNewUserDefaults inserts the live default roles for a newly created user in
// one statement joining the default table to surviving roles (#1122 decision 5).
var insertUserRolesFromNewUserDefaults = statement{
	sqlite: "INSERT INTO users_roles (created_at, updated_at, user_id, role_id) " +
		"SELECT DISTINCT ?, ?, ?, roles.id FROM new_user_default_roles " +
		"INNER JOIN roles ON roles.id = new_user_default_roles.role_id",
	mysql: "INSERT INTO users_roles (created_at, updated_at, user_id, role_id) " +
		"SELECT DISTINCT ?, ?, ?, roles.id FROM new_user_default_roles " +
		"INNER JOIN roles ON roles.id = new_user_default_roles.role_id",
	postgres: "INSERT INTO users_roles (created_at, updated_at, user_id, role_id) " +
		"SELECT DISTINCT $1::timestamp, $2::timestamp, $3::bigint, roles.id FROM new_user_default_roles " +
		"INNER JOIN roles ON roles.id = new_user_default_roles.role_id",
	mssql: "INSERT INTO users_roles (created_at, updated_at, user_id, role_id) " +
		"SELECT DISTINCT @p1, @p2, @p3, roles.id FROM new_user_default_roles " +
		"INNER JOIN roles ON roles.id = new_user_default_roles.role_id",
}

// insertUserGroupsFromNewUserDefaults inserts the live default group memberships for a newly
// created user in one statement joining the default table to surviving groups (#1122 decision 5).
var insertUserGroupsFromNewUserDefaults = statement{
	sqlite: "INSERT INTO users_groups (created_at, updated_at, user_id, group_id) " +
		`SELECT DISTINCT ?, ?, ?, "groups".id FROM new_user_default_groups ` +
		`INNER JOIN "groups" ON "groups".id = new_user_default_groups.group_id`,
	mysql: "INSERT INTO users_groups (created_at, updated_at, user_id, group_id) " +
		"SELECT DISTINCT ?, ?, ?, `groups`.id FROM new_user_default_groups " +
		"INNER JOIN `groups` ON `groups`.id = new_user_default_groups.group_id",
	postgres: "INSERT INTO users_groups (created_at, updated_at, user_id, group_id) " +
		`SELECT DISTINCT $1::timestamp, $2::timestamp, $3::bigint, "groups".id FROM new_user_default_groups ` +
		`INNER JOIN "groups" ON "groups".id = new_user_default_groups.group_id`,
	mssql: "INSERT INTO users_groups (created_at, updated_at, user_id, group_id) " +
		`SELECT DISTINCT @p1, @p2, @p3, "groups".id FROM new_user_default_groups ` +
		`INNER JOIN "groups" ON "groups".id = new_user_default_groups.group_id`,
}

// selectAppliedUserDefaults reads the direct roles and group memberships written for a newly
// created user on the creation transaction so created_user records the exact committed grants
// (#1122 decision 6).
var selectAppliedUserDefaults = statement{
	sqlite: "SELECT 'role' AS kind, roles.id AS target_id, roles.role_identifier AS identifier " +
		"FROM users_roles " +
		"INNER JOIN roles ON roles.id = users_roles.role_id " +
		"WHERE users_roles.user_id = ? " +
		"UNION ALL " +
		`SELECT 'group' AS kind, "groups".id AS target_id, "groups".group_identifier AS identifier ` +
		"FROM users_groups " +
		`INNER JOIN "groups" ON "groups".id = users_groups.group_id ` +
		"WHERE users_groups.user_id = ?",
	mysql: "SELECT 'role' AS kind, roles.id AS target_id, roles.role_identifier AS identifier " +
		"FROM users_roles " +
		"INNER JOIN roles ON roles.id = users_roles.role_id " +
		"WHERE users_roles.user_id = ? " +
		"UNION ALL " +
		"SELECT 'group' AS kind, `groups`.id AS target_id, `groups`.group_identifier AS identifier " +
		"FROM users_groups " +
		"INNER JOIN `groups` ON `groups`.id = users_groups.group_id " +
		"WHERE users_groups.user_id = ?",
	postgres: "SELECT 'role' AS kind, roles.id AS target_id, roles.role_identifier AS identifier " +
		"FROM users_roles " +
		"INNER JOIN roles ON roles.id = users_roles.role_id " +
		"WHERE users_roles.user_id = $1 " +
		"UNION ALL " +
		`SELECT 'group' AS kind, "groups".id AS target_id, "groups".group_identifier AS identifier ` +
		"FROM users_groups " +
		`INNER JOIN "groups" ON "groups".id = users_groups.group_id ` +
		"WHERE users_groups.user_id = $2",
	mssql: "SELECT 'role' AS kind, roles.id AS target_id, roles.role_identifier AS identifier " +
		"FROM users_roles " +
		"INNER JOIN roles ON roles.id = users_roles.role_id " +
		"WHERE users_roles.user_id = @p1 " +
		"UNION ALL " +
		`SELECT 'group' AS kind, "groups".id AS target_id, "groups".group_identifier AS identifier ` +
		"FROM users_groups " +
		`INNER JOIN "groups" ON "groups".id = users_groups.group_id ` +
		"WHERE users_groups.user_id = @p2",
}

func (d *Database) ApplyNewUserDefaults(ctx context.Context, tx *sql.Tx, userID int64) (record.NewUserDefaults, error) {
	if tx == nil {
		return record.NewUserDefaults{}, errs.New("applying new user defaults requires a transaction")
	}
	if userID == 0 {
		return record.NewUserDefaults{}, errs.New("can't apply new user defaults with user_id 0")
	}

	now := sql.NullTime{Time: time.Now().UTC(), Valid: true}

	roleRes, err := d.ExecSQL(ctx, tx, insertUserRolesFromNewUserDefaults.text(d.Dialect), now, now, userID)
	if err != nil {
		return record.NewUserDefaults{}, errs.Wrap(err, "unable to apply new user default roles")
	}
	rolesAffected, err := roleRes.RowsAffected()
	if err != nil {
		return record.NewUserDefaults{}, errs.Wrap(err, "unable to read applied new user default roles count")
	}

	groupRes, err := d.ExecSQL(ctx, tx, insertUserGroupsFromNewUserDefaults.text(d.Dialect), now, now, userID)
	if err != nil {
		return record.NewUserDefaults{}, errs.Wrap(err, "unable to apply new user default groups")
	}
	groupsAffected, err := groupRes.RowsAffected()
	if err != nil {
		return record.NewUserDefaults{}, errs.Wrap(err, "unable to read applied new user default groups count")
	}

	if rolesAffected == 0 && groupsAffected == 0 {
		return record.NewUserDefaults{
			Roles:  []record.NewUserDefaultRoleItem{},
			Groups: []record.NewUserDefaultGroupItem{},
		}, nil
	}

	rows, err := d.QuerySQL(ctx, tx, selectAppliedUserDefaults.text(d.Dialect), userID, userID)
	if err != nil {
		return record.NewUserDefaults{}, errs.Wrap(err, "unable to read applied new user defaults")
	}
	defer func() { _ = rows.Close() }()

	return scanNewUserDefaultsRows(rows)
}
