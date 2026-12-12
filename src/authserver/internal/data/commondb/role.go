package commondb

import (
	"context"
	"database/sql"
	"time"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
)

// roleColumns is the roles table as scanRole reads it, each column qualified by its table so the
// list reads the same in a join with roles_permissions, whose own id, created_at and updated_at it
// would otherwise name ambiguously.
var roleColumns = columnList{
	sqlite:   "roles.id, roles.created_at, roles.updated_at, roles.role_identifier, roles.description, roles.include_in_id_token, roles.include_in_access_token, roles.visible_to_all_clients",
	mysql:    "roles.id, roles.created_at, roles.updated_at, roles.role_identifier, roles.description, roles.include_in_id_token, roles.include_in_access_token, roles.visible_to_all_clients",
	postgres: "roles.id, roles.created_at, roles.updated_at, roles.role_identifier, roles.description, roles.include_in_id_token, roles.include_in_access_token, roles.visible_to_all_clients",
	mssql:    "roles.id, roles.created_at, roles.updated_at, roles.role_identifier, roles.description, roles.include_in_id_token, roles.include_in_access_token, roles.visible_to_all_clients",
}

// scanRole reads one row selected with roleColumns.
func scanRole(row rowScanner, role *record.Role) error {
	return row.Scan(
		&role.ID,
		&role.CreatedAt,
		&role.UpdatedAt,
		&role.RoleIdentifier,
		&role.Description,
		&role.IncludeInIDToken,
		&role.IncludeInAccessToken,
		&role.VisibleToAllClients,
	)
}

func scanInt64(row rowScanner, value *int64) error {
	return row.Scan(value)
}

var insertRole = statement{
	sqlite: "INSERT INTO roles (created_at, updated_at, role_identifier, description, include_in_id_token, include_in_access_token, visible_to_all_clients) " +
		"VALUES (?, ?, ?, ?, ?, ?, ?)",
	mysql: "INSERT INTO roles (created_at, updated_at, role_identifier, description, include_in_id_token, include_in_access_token, visible_to_all_clients) " +
		"VALUES (?, ?, ?, ?, ?, ?, ?)",
	postgres: "INSERT INTO roles (created_at, updated_at, role_identifier, description, include_in_id_token, include_in_access_token, visible_to_all_clients) " +
		"VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id",
	mssql: "INSERT INTO roles (created_at, updated_at, role_identifier, description, include_in_id_token, include_in_access_token, visible_to_all_clients) " +
		"OUTPUT INSERTED.id VALUES (@p1, @p2, @p3, @p4, @p5, @p6, @p7)",
}

// updateRole writes the whole row but created_at, which is dont-update.
var updateRole = statement{
	sqlite: "UPDATE roles SET updated_at = ?, role_identifier = ?, description = ?, include_in_id_token = ?, " +
		"include_in_access_token = ?, visible_to_all_clients = ? WHERE id = ?",
	mysql: "UPDATE roles SET updated_at = ?, role_identifier = ?, description = ?, include_in_id_token = ?, " +
		"include_in_access_token = ?, visible_to_all_clients = ? WHERE id = ?",
	postgres: "UPDATE roles SET updated_at = $1, role_identifier = $2, description = $3, include_in_id_token = $4, " +
		"include_in_access_token = $5, visible_to_all_clients = $6 WHERE id = $7",
	mssql: "UPDATE roles SET updated_at = @p1, role_identifier = @p2, description = @p3, include_in_id_token = @p4, " +
		"include_in_access_token = @p5, visible_to_all_clients = @p6 WHERE id = @p7",
}

var selectRoleByID = statement{
	sqlite:   "SELECT " + roleColumns.sqlite + " FROM roles WHERE id = ?",
	mysql:    "SELECT " + roleColumns.mysql + " FROM roles WHERE id = ?",
	postgres: "SELECT " + roleColumns.postgres + " FROM roles WHERE id = $1",
	mssql:    "SELECT " + roleColumns.mssql + " FROM roles WHERE id = @p1",
}

var selectRoleByRoleIdentifier = statement{
	sqlite:   "SELECT " + roleColumns.sqlite + " FROM roles WHERE role_identifier = ?",
	mysql:    "SELECT " + roleColumns.mysql + " FROM roles WHERE role_identifier = ?",
	postgres: "SELECT " + roleColumns.postgres + " FROM roles WHERE role_identifier = $1",
	mssql:    "SELECT " + roleColumns.mssql + " FROM roles WHERE role_identifier = @p1",
}

// selectRolesWhere is completed by an IN list of role ids.
var selectRolesWhere = statement{
	sqlite:   "SELECT " + roleColumns.sqlite + " FROM roles WHERE ",
	mysql:    "SELECT " + roleColumns.mysql + " FROM roles WHERE ",
	postgres: "SELECT " + roleColumns.postgres + " FROM roles WHERE ",
	mssql:    "SELECT " + roleColumns.mssql + " FROM roles WHERE ",
}

var selectAllRoles = statement{
	sqlite:   "SELECT " + roleColumns.sqlite + " FROM roles ORDER BY roles.role_identifier ASC, roles.id ASC",
	mysql:    "SELECT " + roleColumns.mysql + " FROM roles ORDER BY roles.role_identifier ASC, roles.id ASC",
	postgres: "SELECT " + roleColumns.postgres + " FROM roles ORDER BY roles.role_identifier ASC, roles.id ASC",
	mssql:    "SELECT " + roleColumns.mssql + " FROM roles ORDER BY roles.role_identifier ASC, roles.id ASC",
}

var deleteRole = statement{
	sqlite:   "DELETE FROM roles WHERE id = ?",
	mysql:    "DELETE FROM roles WHERE id = ?",
	postgres: "DELETE FROM roles WHERE id = $1",
	mssql:    "DELETE FROM roles WHERE id = @p1",
}

// selectRolesByPermissionIDPage binds permission id, page size, offset (offset before size on MSSQL).
var selectRolesByPermissionIDPage = statement{
	sqlite: "SELECT " + roleColumns.sqlite + " FROM roles INNER JOIN roles_permissions ON roles.id = roles_permissions.role_id " +
		"WHERE roles_permissions.permission_id = ? ORDER BY roles.role_identifier ASC, roles.id ASC LIMIT ? OFFSET ?",
	mysql: "SELECT " + roleColumns.mysql + " FROM roles INNER JOIN roles_permissions ON roles.id = roles_permissions.role_id " +
		"WHERE roles_permissions.permission_id = ? ORDER BY roles.role_identifier ASC, roles.id ASC LIMIT ? OFFSET ?",
	postgres: "SELECT " + roleColumns.postgres + " FROM roles INNER JOIN roles_permissions ON roles.id = roles_permissions.role_id " +
		"WHERE roles_permissions.permission_id = $1 ORDER BY roles.role_identifier ASC, roles.id ASC LIMIT $2 OFFSET $3",
	mssql: "SELECT " + roleColumns.mssql + " FROM roles INNER JOIN roles_permissions ON roles.id = roles_permissions.role_id " +
		"WHERE roles_permissions.permission_id = @p1 ORDER BY roles.role_identifier ASC, roles.id ASC " +
		"OFFSET @p3 ROWS FETCH NEXT @p2 ROWS ONLY",
}

var countRolesByPermissionID = statement{
	sqlite: "SELECT count(*) FROM roles INNER JOIN roles_permissions ON roles.id = roles_permissions.role_id " +
		"WHERE roles_permissions.permission_id = ?",
	mysql: "SELECT count(*) FROM roles INNER JOIN roles_permissions ON roles.id = roles_permissions.role_id " +
		"WHERE roles_permissions.permission_id = ?",
	postgres: "SELECT count(*) FROM roles INNER JOIN roles_permissions ON roles.id = roles_permissions.role_id " +
		"WHERE roles_permissions.permission_id = $1",
	mssql: "SELECT count(*) FROM roles INNER JOIN roles_permissions ON roles.id = roles_permissions.role_id " +
		"WHERE roles_permissions.permission_id = @p1",
}

// selectRoleUsersPage binds role id, page size, offset (offset before size on MSSQL).
var selectRoleUsersPage = statement{
	sqlite: "SELECT " + userColumns.sqlite + " FROM users INNER JOIN users_roles ON users.id = users_roles.user_id " +
		"WHERE users_roles.role_id = ? ORDER BY users.given_name ASC, users.id ASC LIMIT ? OFFSET ?",
	mysql: "SELECT " + userColumns.mysql + " FROM users INNER JOIN users_roles ON users.id = users_roles.user_id " +
		"WHERE users_roles.role_id = ? ORDER BY users.given_name ASC, users.id ASC LIMIT ? OFFSET ?",
	postgres: "SELECT " + userColumns.postgres + " FROM users INNER JOIN users_roles ON users.id = users_roles.user_id " +
		"WHERE users_roles.role_id = $1 ORDER BY users.given_name ASC, users.id ASC LIMIT $2 OFFSET $3",
	mssql: "SELECT " + userColumns.mssql + " FROM users INNER JOIN users_roles ON users.id = users_roles.user_id " +
		"WHERE users_roles.role_id = @p1 ORDER BY users.given_name ASC, users.id ASC " +
		"OFFSET @p3 ROWS FETCH NEXT @p2 ROWS ONLY",
}

var countRoleUsersJoined = statement{
	sqlite: "SELECT count(*) FROM users INNER JOIN users_roles ON users.id = users_roles.user_id " +
		"WHERE users_roles.role_id = ?",
	mysql: "SELECT count(*) FROM users INNER JOIN users_roles ON users.id = users_roles.user_id " +
		"WHERE users_roles.role_id = ?",
	postgres: "SELECT count(*) FROM users INNER JOIN users_roles ON users.id = users_roles.user_id " +
		"WHERE users_roles.role_id = $1",
	mssql: "SELECT count(*) FROM users INNER JOIN users_roles ON users.id = users_roles.user_id " +
		"WHERE users_roles.role_id = @p1",
}

// selectRoleGroupsPage binds role id, page size, offset (offset before size on MSSQL).
var selectRoleGroupsPage = statement{
	sqlite: "SELECT " + qualifiedGroupColumns.sqlite + ` FROM "groups" INNER JOIN groups_roles ON "groups".id = groups_roles.group_id ` +
		`WHERE groups_roles.role_id = ? ORDER BY "groups".group_identifier ASC, "groups".id ASC LIMIT ? OFFSET ?`,
	mysql: "SELECT " + qualifiedGroupColumns.mysql + " FROM `groups` INNER JOIN groups_roles ON `groups`.id = groups_roles.group_id " +
		"WHERE groups_roles.role_id = ? ORDER BY `groups`.group_identifier ASC, `groups`.id ASC LIMIT ? OFFSET ?",
	postgres: "SELECT " + qualifiedGroupColumns.postgres + ` FROM "groups" INNER JOIN groups_roles ON "groups".id = groups_roles.group_id ` +
		`WHERE groups_roles.role_id = $1 ORDER BY "groups".group_identifier ASC, "groups".id ASC LIMIT $2 OFFSET $3`,
	mssql: "SELECT " + qualifiedGroupColumns.mssql + ` FROM "groups" INNER JOIN groups_roles ON "groups".id = groups_roles.group_id ` +
		`WHERE groups_roles.role_id = @p1 ORDER BY "groups".group_identifier ASC, "groups".id ASC ` +
		"OFFSET @p3 ROWS FETCH NEXT @p2 ROWS ONLY",
}

var countRoleGroupsJoined = statement{
	sqlite:   `SELECT count(*) FROM "groups" INNER JOIN groups_roles ON "groups".id = groups_roles.group_id WHERE groups_roles.role_id = ?`,
	mysql:    "SELECT count(*) FROM `groups` INNER JOIN groups_roles ON `groups`.id = groups_roles.group_id WHERE groups_roles.role_id = ?",
	postgres: `SELECT count(*) FROM "groups" INNER JOIN groups_roles ON "groups".id = groups_roles.group_id WHERE groups_roles.role_id = $1`,
	mssql:    `SELECT count(*) FROM "groups" INNER JOIN groups_roles ON "groups".id = groups_roles.group_id WHERE groups_roles.role_id = @p1`,
}

// selectRoleClientsPage binds role id, page size, offset (offset before size on MSSQL).
var selectRoleClientsPage = statement{
	sqlite: "SELECT " + qualifiedClientColumns.sqlite + " FROM clients INNER JOIN clients_roles ON clients.id = clients_roles.client_id " +
		"WHERE clients_roles.role_id = ? ORDER BY clients.client_identifier ASC, clients.id ASC LIMIT ? OFFSET ?",
	mysql: "SELECT " + qualifiedClientColumns.mysql + " FROM clients INNER JOIN clients_roles ON clients.id = clients_roles.client_id " +
		"WHERE clients_roles.role_id = ? ORDER BY clients.client_identifier ASC, clients.id ASC LIMIT ? OFFSET ?",
	postgres: "SELECT " + qualifiedClientColumns.postgres + " FROM clients INNER JOIN clients_roles ON clients.id = clients_roles.client_id " +
		"WHERE clients_roles.role_id = $1 ORDER BY clients.client_identifier ASC, clients.id ASC LIMIT $2 OFFSET $3",
	mssql: "SELECT " + qualifiedClientColumns.mssql + " FROM clients INNER JOIN clients_roles ON clients.id = clients_roles.client_id " +
		"WHERE clients_roles.role_id = @p1 ORDER BY clients.client_identifier ASC, clients.id ASC " +
		"OFFSET @p3 ROWS FETCH NEXT @p2 ROWS ONLY",
}

var countRoleClientsJoined = statement{
	sqlite: "SELECT count(*) FROM clients INNER JOIN clients_roles ON clients.id = clients_roles.client_id " +
		"WHERE clients_roles.role_id = ?",
	mysql: "SELECT count(*) FROM clients INNER JOIN clients_roles ON clients.id = clients_roles.client_id " +
		"WHERE clients_roles.role_id = ?",
	postgres: "SELECT count(*) FROM clients INNER JOIN clients_roles ON clients.id = clients_roles.client_id " +
		"WHERE clients_roles.role_id = $1",
	mssql: "SELECT count(*) FROM clients INNER JOIN clients_roles ON clients.id = clients_roles.client_id " +
		"WHERE clients_roles.role_id = @p1",
}

// countRoleHolders counts direct users, groups and clients holding one role in a single statement.
var countRoleHolders = statement{
	sqlite: "SELECT " +
		"(SELECT count(*) FROM users_roles WHERE role_id = ?), " +
		"(SELECT count(*) FROM groups_roles WHERE role_id = ?), " +
		"(SELECT count(*) FROM clients_roles WHERE role_id = ?)",
	mysql: "SELECT " +
		"(SELECT count(*) FROM users_roles WHERE role_id = ?), " +
		"(SELECT count(*) FROM groups_roles WHERE role_id = ?), " +
		"(SELECT count(*) FROM clients_roles WHERE role_id = ?)",
	postgres: "SELECT " +
		"(SELECT count(*) FROM users_roles WHERE role_id = $1), " +
		"(SELECT count(*) FROM groups_roles WHERE role_id = $2), " +
		"(SELECT count(*) FROM clients_roles WHERE role_id = $3)",
	mssql: "SELECT " +
		"(SELECT count(*) FROM users_roles WHERE role_id = @p1), " +
		"(SELECT count(*) FROM groups_roles WHERE role_id = @p2), " +
		"(SELECT count(*) FROM clients_roles WHERE role_id = @p3)",
}

// countHoldersPerRole counts direct users, groups and clients per role across all roles in one statement.
var countHoldersPerRole = statement{
	sqlite: "SELECT role_id, 'u', count(*) FROM users_roles GROUP BY role_id " +
		"UNION ALL SELECT role_id, 'g', count(*) FROM groups_roles GROUP BY role_id " +
		"UNION ALL SELECT role_id, 'c', count(*) FROM clients_roles GROUP BY role_id",
	mysql: "SELECT role_id, 'u', count(*) FROM users_roles GROUP BY role_id " +
		"UNION ALL SELECT role_id, 'g', count(*) FROM groups_roles GROUP BY role_id " +
		"UNION ALL SELECT role_id, 'c', count(*) FROM clients_roles GROUP BY role_id",
	postgres: "SELECT role_id, 'u', count(*) FROM users_roles GROUP BY role_id " +
		"UNION ALL SELECT role_id, 'g', count(*) FROM groups_roles GROUP BY role_id " +
		"UNION ALL SELECT role_id, 'c', count(*) FROM clients_roles GROUP BY role_id",
	mssql: "SELECT role_id, 'u', count(*) FROM users_roles GROUP BY role_id " +
		"UNION ALL SELECT role_id, 'g', count(*) FROM groups_roles GROUP BY role_id " +
		"UNION ALL SELECT role_id, 'c', count(*) FROM clients_roles GROUP BY role_id",
}

// selectRoleReachUserIDs reads the deduplicated, ascending user ids reached by one role directly
// or through any of its groups, including disabled users (#1116 decision 18).
var selectRoleReachUserIDs = statement{
	sqlite: "SELECT user_id FROM users_roles WHERE role_id = ? " +
		"UNION " +
		"SELECT users_groups.user_id FROM groups_roles " +
		"INNER JOIN users_groups ON users_groups.group_id = groups_roles.group_id " +
		"WHERE groups_roles.role_id = ? " +
		"ORDER BY user_id ASC",
	mysql: "SELECT user_id FROM users_roles WHERE role_id = ? " +
		"UNION " +
		"SELECT users_groups.user_id FROM groups_roles " +
		"INNER JOIN users_groups ON users_groups.group_id = groups_roles.group_id " +
		"WHERE groups_roles.role_id = ? " +
		"ORDER BY user_id ASC",
	postgres: "SELECT user_id FROM users_roles WHERE role_id = $1 " +
		"UNION " +
		"SELECT users_groups.user_id FROM groups_roles " +
		"INNER JOIN users_groups ON users_groups.group_id = groups_roles.group_id " +
		"WHERE groups_roles.role_id = $2 " +
		"ORDER BY user_id ASC",
	mssql: "SELECT user_id FROM users_roles WHERE role_id = @p1 " +
		"UNION " +
		"SELECT users_groups.user_id FROM groups_roles " +
		"INNER JOIN users_groups ON users_groups.group_id = groups_roles.group_id " +
		"WHERE groups_roles.role_id = @p2 " +
		"ORDER BY user_id ASC",
}

// selectRoleReachClientIDs reads the deduplicated, ascending client ids reached by one role
// directly or through any of its groups, including public, disabled and flow-off clients (#1116
// decision 18, #1120 decision 4).
var selectRoleReachClientIDs = statement{
	sqlite: "SELECT client_id FROM clients_roles WHERE role_id = ? " +
		"UNION " +
		"SELECT clients_groups.client_id FROM groups_roles " +
		"INNER JOIN clients_groups ON clients_groups.group_id = groups_roles.group_id " +
		"WHERE groups_roles.role_id = ? " +
		"ORDER BY client_id ASC",
	mysql: "SELECT client_id FROM clients_roles WHERE role_id = ? " +
		"UNION " +
		"SELECT clients_groups.client_id FROM groups_roles " +
		"INNER JOIN clients_groups ON clients_groups.group_id = groups_roles.group_id " +
		"WHERE groups_roles.role_id = ? " +
		"ORDER BY client_id ASC",
	postgres: "SELECT client_id FROM clients_roles WHERE role_id = $1 " +
		"UNION " +
		"SELECT clients_groups.client_id FROM groups_roles " +
		"INNER JOIN clients_groups ON clients_groups.group_id = groups_roles.group_id " +
		"WHERE groups_roles.role_id = $2 " +
		"ORDER BY client_id ASC",
	mssql: "SELECT client_id FROM clients_roles WHERE role_id = @p1 " +
		"UNION " +
		"SELECT clients_groups.client_id FROM groups_roles " +
		"INNER JOIN clients_groups ON clients_groups.group_id = groups_roles.group_id " +
		"WHERE groups_roles.role_id = @p2 " +
		"ORDER BY client_id ASC",
}

func (d *Database) CreateRole(ctx context.Context, tx *sql.Tx, role *record.Role) error {
	now := time.Now().UTC()

	originalCreatedAt := role.CreatedAt
	originalUpdatedAt := role.UpdatedAt
	role.CreatedAt = sql.NullTime{Time: now, Valid: true}
	role.UpdatedAt = sql.NullTime{Time: now, Valid: true}

	id, err := d.insert(ctx, tx, insertRole, "role",
		role.CreatedAt, role.UpdatedAt, role.RoleIdentifier, role.Description,
		role.IncludeInIDToken, role.IncludeInAccessToken, role.VisibleToAllClients)
	if err != nil {
		role.CreatedAt = originalCreatedAt
		role.UpdatedAt = originalUpdatedAt
		return err
	}

	role.ID = id
	return nil
}

func (d *Database) UpdateRole(ctx context.Context, tx *sql.Tx, role *record.Role) error {
	if role.ID == 0 {
		return errs.New("can't update role with id 0")
	}

	originalUpdatedAt := role.UpdatedAt
	role.UpdatedAt = sql.NullTime{Time: time.Now().UTC(), Valid: true}

	_, err := d.ExecSQL(ctx, tx, updateRole.text(d.Dialect),
		role.UpdatedAt, role.RoleIdentifier, role.Description, role.IncludeInIDToken, role.IncludeInAccessToken,
		role.VisibleToAllClients, role.ID)
	if err != nil {
		role.UpdatedAt = originalUpdatedAt
		return errs.Wrap(err, "unable to update role")
	}

	return nil
}

func (d *Database) GetRoleByID(ctx context.Context, tx *sql.Tx, roleID int64) (*record.Role, error) {
	return queryOne(ctx, d, tx, selectRoleByID.text(d.Dialect), []any{roleID}, scanRole, "role")
}

func (d *Database) GetRoleByRoleIdentifier(ctx context.Context, tx *sql.Tx, roleIdentifier string) (*record.Role, error) {
	role, err := queryOne(ctx, d, tx, selectRoleByRoleIdentifier.text(d.Dialect), []any{roleIdentifier},
		scanRole, "role")
	if err != nil {
		return nil, err
	}
	// The engine may have folded a value this lookup did not ask for; see
	// engineFoldedTheMatch.
	if role != nil && engineFoldedTheMatch(role.RoleIdentifier, roleIdentifier) {
		return nil, nil
	}

	return role, nil
}

func (d *Database) GetRolesByIDs(ctx context.Context, tx *sql.Tx, roleIDs []int64) ([]record.Role, error) {
	if len(roleIDs) == 0 {
		return nil, nil
	}

	var roles []record.Role
	err := forEachIDBatch(roleIDs, func(batch []int64) error {
		query := selectRolesWhere.text(d.Dialect) + inList(d.Dialect, "id", 1, len(batch))
		var err error
		roles, err = queryAll(ctx, d, tx, roles, query, int64Args(batch), scanRole, "role")
		return err
	})
	if err != nil {
		return nil, err
	}

	return roles, nil
}

func (d *Database) GetAllRoles(ctx context.Context, tx *sql.Tx) ([]record.Role, error) {
	return queryAll(ctx, d, tx, nil, selectAllRoles.text(d.Dialect), nil, scanRole, "role")
}

func (d *Database) DeleteRole(ctx context.Context, tx *sql.Tx, roleID int64) error {
	_, err := d.ExecSQL(ctx, tx, deleteRole.text(d.Dialect), roleID)
	if err != nil {
		return errs.Wrap(err, "unable to delete role")
	}
	return nil
}

func (d *Database) RoleLoadPermissions(ctx context.Context, tx *sql.Tx, role *record.Role) error {
	if role == nil {
		return nil
	}

	rolePermissions, err := d.GetRolePermissionsByRoleIDs(ctx, tx, []int64{role.ID})
	if err != nil {
		return errs.Wrap(err, "unable to get role permissions")
	}

	permissionIDs := make([]int64, len(rolePermissions))
	for i, rp := range rolePermissions {
		permissionIDs[i] = rp.PermissionID
	}

	permissions, err := d.GetPermissionsByIDs(ctx, tx, permissionIDs)
	if err != nil {
		return errs.Wrap(err, "unable to get permissions")
	}

	role.Permissions = make([]record.Permission, len(permissions))
	copy(role.Permissions, permissions)

	return nil
}

func (d *Database) RolesLoadPermissions(ctx context.Context, tx *sql.Tx, roles []record.Role) error {
	if roles == nil {
		return nil
	}

	roleIDs := make([]int64, len(roles))
	for i, role := range roles {
		roleIDs[i] = role.ID
	}

	rolePermissions, err := d.GetRolePermissionsByRoleIDs(ctx, tx, roleIDs)
	if err != nil {
		return errs.Wrap(err, "unable to get role permissions")
	}

	permissionIDs := make([]int64, len(rolePermissions))
	for i, rp := range rolePermissions {
		permissionIDs[i] = rp.PermissionID
	}

	permissions, err := d.GetPermissionsByIDs(ctx, tx, permissionIDs)
	if err != nil {
		return errs.Wrap(err, "unable to get permissions")
	}

	permissionsMap := make(map[int64]record.Permission, len(permissions))
	for _, permission := range permissions {
		permissionsMap[permission.ID] = permission
	}

	rolePermissionsMap := make(map[int64][]record.RolePermission)
	for _, rp := range rolePermissions {
		rolePermissionsMap[rp.RoleID] = append(rolePermissionsMap[rp.RoleID], rp)
	}

	for i, role := range roles {
		role.Permissions = make([]record.Permission, len(rolePermissionsMap[role.ID]))
		for j, rp := range rolePermissionsMap[role.ID] {
			role.Permissions[j] = permissionsMap[rp.PermissionID]
		}
		roles[i] = role
	}

	return nil
}

func (d *Database) queryCount(ctx context.Context, tx *sql.Tx, query string, args ...any) (int, error) {
	rows, err := d.QuerySQL(ctx, tx, query, args...)
	if err != nil {
		return 0, errs.Wrap(err, "unable to query database")
	}
	defer func() { _ = rows.Close() }()

	var total int
	if rows.Next() {
		if err := rows.Scan(&total); err != nil {
			return 0, errs.Wrap(err, "unable to scan count")
		}
	}
	if err := rows.Err(); err != nil {
		return 0, errs.Wrap(err, "unable to read count results")
	}
	return total, nil
}

func (d *Database) GetRolesByPermissionIDPaginated(ctx context.Context, tx *sql.Tx, permissionID int64, page int, pageSize int) ([]record.Role, int, error) {
	if permissionID <= 0 {
		return nil, 0, errs.New("permission id must be greater than 0")
	}
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 10
	}

	roles, err := queryAll(ctx, d, tx, nil, selectRolesByPermissionIDPage.text(d.Dialect),
		[]any{permissionID, pageSize, PageOffset(page, pageSize)}, scanRole, "role")
	if err != nil {
		return nil, 0, err
	}

	total, err := d.queryCount(ctx, tx, countRolesByPermissionID.text(d.Dialect), permissionID)
	if err != nil {
		return nil, 0, err
	}

	return roles, total, nil
}

func (d *Database) GetRoleUsersPaginated(ctx context.Context, tx *sql.Tx, roleID int64, page int, pageSize int) ([]record.User, int, error) {
	if roleID <= 0 {
		return nil, 0, errs.New("role id must be greater than 0")
	}
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 10
	}

	users, err := queryAll(ctx, d, tx, nil, selectRoleUsersPage.text(d.Dialect),
		[]any{roleID, pageSize, PageOffset(page, pageSize)}, scanUser, "user")
	if err != nil {
		return nil, 0, err
	}

	total, err := d.queryCount(ctx, tx, countRoleUsersJoined.text(d.Dialect), roleID)
	if err != nil {
		return nil, 0, err
	}

	return users, total, nil
}

func (d *Database) GetRoleGroupsPaginated(ctx context.Context, tx *sql.Tx, roleID int64, page int, pageSize int) ([]record.Group, int, error) {
	if roleID <= 0 {
		return nil, 0, errs.New("role id must be greater than 0")
	}
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 10
	}

	groups, err := queryAll(ctx, d, tx, nil, selectRoleGroupsPage.text(d.Dialect),
		[]any{roleID, pageSize, PageOffset(page, pageSize)}, scanGroup, "group")
	if err != nil {
		return nil, 0, err
	}

	total, err := d.queryCount(ctx, tx, countRoleGroupsJoined.text(d.Dialect), roleID)
	if err != nil {
		return nil, 0, err
	}

	return groups, total, nil
}

func (d *Database) GetRoleClientsPaginated(ctx context.Context, tx *sql.Tx, roleID int64, page int, pageSize int) ([]record.Client, int, error) {
	if roleID <= 0 {
		return nil, 0, errs.New("role id must be greater than 0")
	}
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 10
	}

	clients, err := queryAll(ctx, d, tx, nil, selectRoleClientsPage.text(d.Dialect),
		[]any{roleID, pageSize, PageOffset(page, pageSize)}, scanClient, "client")
	if err != nil {
		return nil, 0, err
	}

	total, err := d.queryCount(ctx, tx, countRoleClientsJoined.text(d.Dialect), roleID)
	if err != nil {
		return nil, 0, err
	}

	return clients, total, nil
}

func (d *Database) CountRoleHolders(ctx context.Context, tx *sql.Tx, roleID int64) (record.RoleHolderCounts, error) {
	if roleID <= 0 {
		return record.RoleHolderCounts{}, errs.New("role id must be greater than 0")
	}

	rows, err := d.QuerySQL(ctx, tx, countRoleHolders.text(d.Dialect), roleID, roleID, roleID)
	if err != nil {
		return record.RoleHolderCounts{}, errs.Wrap(err, "unable to count role holders")
	}
	defer func() { _ = rows.Close() }()

	var counts record.RoleHolderCounts
	if rows.Next() {
		if err := rows.Scan(&counts.UserCount, &counts.GroupCount, &counts.ClientCount); err != nil {
			return record.RoleHolderCounts{}, errs.Wrap(err, "unable to scan role holder counts")
		}
	}
	if err := rows.Err(); err != nil {
		return record.RoleHolderCounts{}, errs.Wrap(err, "unable to read role holder counts")
	}

	return counts, nil
}

func (d *Database) CountHoldersPerRole(ctx context.Context, tx *sql.Tx) (map[int64]record.RoleHolderCounts, error) {
	rows, err := d.QuerySQL(ctx, tx, countHoldersPerRole.text(d.Dialect))
	if err != nil {
		return nil, errs.Wrap(err, "unable to count holders per role")
	}
	defer func() { _ = rows.Close() }()

	counts := map[int64]record.RoleHolderCounts{}
	for rows.Next() {
		var roleID int64
		var kind string
		var count int
		if err := rows.Scan(&roleID, &kind, &count); err != nil {
			return nil, errs.Wrap(err, "unable to scan role holder count")
		}
		entry := counts[roleID]
		switch kind {
		case "u":
			entry.UserCount = count
		case "g":
			entry.GroupCount = count
		case "c":
			entry.ClientCount = count
		}
		counts[roleID] = entry
	}
	if err := rows.Err(); err != nil {
		return nil, errs.Wrap(err, "unable to read holders per role")
	}

	return counts, nil
}

func (d *Database) GetRoleReach(ctx context.Context, tx *sql.Tx, roleID int64) (record.RoleReach, error) {
	if roleID <= 0 {
		return record.RoleReach{}, errs.New("role id must be greater than 0")
	}

	userIDs, err := queryAll(ctx, d, tx, nil, selectRoleReachUserIDs.text(d.Dialect),
		[]any{roleID, roleID}, scanInt64, "role reach user id")
	if err != nil {
		return record.RoleReach{}, err
	}

	clientIDs, err := queryAll(ctx, d, tx, nil, selectRoleReachClientIDs.text(d.Dialect),
		[]any{roleID, roleID}, scanInt64, "role reach client id")
	if err != nil {
		return record.RoleReach{}, err
	}

	return record.RoleReach{
		UserIDs:   userIDs,
		ClientIDs: clientIDs,
	}, nil
}
