package commondb

import (
	"context"
	"database/sql"
	"time"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
)

// groupColumns is the groups table as scanGroup reads it. The table's name is a reserved word,
// quoted in every statement naming it: with backticks on MySQL, double quotes on the other three.
var groupColumns = columnList{
	sqlite:   "id, created_at, updated_at, group_identifier, description, include_in_id_token, include_in_access_token",
	mysql:    "id, created_at, updated_at, group_identifier, description, include_in_id_token, include_in_access_token",
	postgres: "id, created_at, updated_at, group_identifier, description, include_in_id_token, include_in_access_token",
	mssql:    "id, created_at, updated_at, group_identifier, description, include_in_id_token, include_in_access_token",
}

// qualifiedGroupColumns is groupColumns named by table, for joins with tables that also carry id,
// created_at and updated_at, such as groups_roles.
var qualifiedGroupColumns = columnList{
	sqlite:   `"groups".id, "groups".created_at, "groups".updated_at, "groups".group_identifier, "groups".description, "groups".include_in_id_token, "groups".include_in_access_token`,
	mysql:    "`groups`.id, `groups`.created_at, `groups`.updated_at, `groups`.group_identifier, `groups`.description, `groups`.include_in_id_token, `groups`.include_in_access_token",
	postgres: `"groups".id, "groups".created_at, "groups".updated_at, "groups".group_identifier, "groups".description, "groups".include_in_id_token, "groups".include_in_access_token`,
	mssql:    `"groups".id, "groups".created_at, "groups".updated_at, "groups".group_identifier, "groups".description, "groups".include_in_id_token, "groups".include_in_access_token`,
}

// scanGroup reads one row selected with groupColumns.
func scanGroup(row rowScanner, group *record.Group) error {
	return row.Scan(
		&group.ID,
		&group.CreatedAt,
		&group.UpdatedAt,
		&group.GroupIdentifier,
		&group.Description,
		&group.IncludeInIDToken,
		&group.IncludeInAccessToken,
	)
}

var insertGroup = statement{
	sqlite: `INSERT INTO "groups" (created_at, updated_at, group_identifier, description, include_in_id_token, include_in_access_token) ` +
		`VALUES (?, ?, ?, ?, ?, ?)`,
	mysql: "INSERT INTO `groups` (created_at, updated_at, group_identifier, description, include_in_id_token, include_in_access_token) " +
		"VALUES (?, ?, ?, ?, ?, ?)",
	postgres: `INSERT INTO "groups" (created_at, updated_at, group_identifier, description, include_in_id_token, include_in_access_token) ` +
		`VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
	mssql: `INSERT INTO "groups" (created_at, updated_at, group_identifier, description, include_in_id_token, include_in_access_token) ` +
		`OUTPUT INSERTED.id VALUES (@p1, @p2, @p3, @p4, @p5, @p6)`,
}

// updateGroup writes the whole row but created_at, which is dont-update.
var updateGroup = statement{
	sqlite: `UPDATE "groups" SET updated_at = ?, group_identifier = ?, description = ?, include_in_id_token = ?, ` +
		`include_in_access_token = ? WHERE id = ?`,
	mysql: "UPDATE `groups` SET updated_at = ?, group_identifier = ?, description = ?, include_in_id_token = ?, " +
		"include_in_access_token = ? WHERE id = ?",
	postgres: `UPDATE "groups" SET updated_at = $1, group_identifier = $2, description = $3, include_in_id_token = $4, ` +
		`include_in_access_token = $5 WHERE id = $6`,
	mssql: `UPDATE "groups" SET updated_at = @p1, group_identifier = @p2, description = @p3, include_in_id_token = @p4, ` +
		`include_in_access_token = @p5 WHERE id = @p6`,
}

var selectGroupByID = statement{
	sqlite:   "SELECT " + groupColumns.sqlite + ` FROM "groups" WHERE id = ?`,
	mysql:    "SELECT " + groupColumns.mysql + " FROM `groups` WHERE id = ?",
	postgres: "SELECT " + groupColumns.postgres + ` FROM "groups" WHERE id = $1`,
	mssql:    "SELECT " + groupColumns.mssql + ` FROM "groups" WHERE id = @p1`,
}

var selectGroupByGroupIdentifier = statement{
	sqlite:   "SELECT " + groupColumns.sqlite + ` FROM "groups" WHERE group_identifier = ?`,
	mysql:    "SELECT " + groupColumns.mysql + " FROM `groups` WHERE group_identifier = ?",
	postgres: "SELECT " + groupColumns.postgres + ` FROM "groups" WHERE group_identifier = $1`,
	mssql:    "SELECT " + groupColumns.mssql + ` FROM "groups" WHERE group_identifier = @p1`,
}

// selectGroupsWhere is completed by an IN list of group ids.
var selectGroupsWhere = statement{
	sqlite:   "SELECT " + groupColumns.sqlite + ` FROM "groups" WHERE `,
	mysql:    "SELECT " + groupColumns.mysql + " FROM `groups` WHERE ",
	postgres: "SELECT " + groupColumns.postgres + ` FROM "groups" WHERE `,
	mssql:    "SELECT " + groupColumns.mssql + ` FROM "groups" WHERE `,
}

var selectAllGroups = statement{
	sqlite:   "SELECT " + groupColumns.sqlite + ` FROM "groups"`,
	mysql:    "SELECT " + groupColumns.mysql + " FROM `groups`",
	postgres: "SELECT " + groupColumns.postgres + ` FROM "groups"`,
	mssql:    "SELECT " + groupColumns.mssql + ` FROM "groups"`,
}

// selectGroupsPage binds the page size, then the offset. SQL Server pages with OFFSET … FETCH
// after its ORDER BY, naming the offset first, so its text numbers the two the other way round.
var selectGroupsPage = statement{
	sqlite:   "SELECT " + groupColumns.sqlite + ` FROM "groups" ORDER BY group_identifier ASC LIMIT ? OFFSET ?`,
	mysql:    "SELECT " + groupColumns.mysql + " FROM `groups` ORDER BY group_identifier ASC LIMIT ? OFFSET ?",
	postgres: "SELECT " + groupColumns.postgres + ` FROM "groups" ORDER BY group_identifier ASC LIMIT $1 OFFSET $2`,
	mssql: "SELECT " + groupColumns.mssql + ` FROM "groups" ORDER BY group_identifier ASC ` +
		`OFFSET @p2 ROWS FETCH NEXT @p1 ROWS ONLY`,
}

var countGroups = statement{
	sqlite:   `SELECT count(*) FROM "groups"`,
	mysql:    "SELECT count(*) FROM `groups`",
	postgres: `SELECT count(*) FROM "groups"`,
	mssql:    `SELECT count(*) FROM "groups"`,
}

// selectGroupMembersPage is the members of one group, a page at a time: the group id, then the
// page size, then the offset, which SQL Server's OFFSET … FETCH names before the page size.
// given_name does not order the rows totally, so paging over it alone can repeat a user on the
// next page and skip another; see selectUsersPage in user.go for the full reason (#112).
var selectGroupMembersPage = statement{
	sqlite: "SELECT " + userColumns.sqlite + " FROM users INNER JOIN users_groups ON users.id = users_groups.user_id " +
		"WHERE users_groups.group_id = ? ORDER BY users.given_name ASC, users.id ASC LIMIT ? OFFSET ?",
	mysql: "SELECT " + userColumns.mysql + " FROM users INNER JOIN users_groups ON users.id = users_groups.user_id " +
		"WHERE users_groups.group_id = ? ORDER BY users.given_name ASC, users.id ASC LIMIT ? OFFSET ?",
	postgres: "SELECT " + userColumns.postgres + " FROM users INNER JOIN users_groups ON users.id = users_groups.user_id " +
		"WHERE users_groups.group_id = $1 ORDER BY users.given_name ASC, users.id ASC LIMIT $2 OFFSET $3",
	mssql: "SELECT " + userColumns.mssql + " FROM users INNER JOIN users_groups ON users.id = users_groups.user_id " +
		"WHERE users_groups.group_id = @p1 ORDER BY users.given_name ASC, users.id ASC " +
		"OFFSET @p3 ROWS FETCH NEXT @p2 ROWS ONLY",
}

// countGroupMembersJoined counts the rows selectGroupMembersPage pages through, over the same join.
var countGroupMembersJoined = statement{
	sqlite: "SELECT count(*) FROM users INNER JOIN users_groups ON users.id = users_groups.user_id " +
		"WHERE users_groups.group_id = ?",
	mysql: "SELECT count(*) FROM users INNER JOIN users_groups ON users.id = users_groups.user_id " +
		"WHERE users_groups.group_id = ?",
	postgres: "SELECT count(*) FROM users INNER JOIN users_groups ON users.id = users_groups.user_id " +
		"WHERE users_groups.group_id = $1",
	mssql: "SELECT count(*) FROM users INNER JOIN users_groups ON users.id = users_groups.user_id " +
		"WHERE users_groups.group_id = @p1",
}

var countGroupMembers = statement{
	sqlite:   "SELECT count(*) FROM users_groups WHERE group_id = ?",
	mysql:    "SELECT count(*) FROM users_groups WHERE group_id = ?",
	postgres: "SELECT count(*) FROM users_groups WHERE group_id = $1",
	mssql:    "SELECT count(*) FROM users_groups WHERE group_id = @p1",
}

// selectGroupClientMembersPage binds group id, page size, offset (offset before size on MSSQL).
var selectGroupClientMembersPage = statement{
	sqlite: "SELECT " + qualifiedClientColumns.sqlite + " FROM clients INNER JOIN clients_groups ON clients.id = clients_groups.client_id " +
		"WHERE clients_groups.group_id = ? ORDER BY clients.client_identifier ASC, clients.id ASC LIMIT ? OFFSET ?",
	mysql: "SELECT " + qualifiedClientColumns.mysql + " FROM clients INNER JOIN clients_groups ON clients.id = clients_groups.client_id " +
		"WHERE clients_groups.group_id = ? ORDER BY clients.client_identifier ASC, clients.id ASC LIMIT ? OFFSET ?",
	postgres: "SELECT " + qualifiedClientColumns.postgres + " FROM clients INNER JOIN clients_groups ON clients.id = clients_groups.client_id " +
		"WHERE clients_groups.group_id = $1 ORDER BY clients.client_identifier ASC, clients.id ASC LIMIT $2 OFFSET $3",
	mssql: "SELECT " + qualifiedClientColumns.mssql + " FROM clients INNER JOIN clients_groups ON clients.id = clients_groups.client_id " +
		"WHERE clients_groups.group_id = @p1 ORDER BY clients.client_identifier ASC, clients.id ASC " +
		"OFFSET @p3 ROWS FETCH NEXT @p2 ROWS ONLY",
}

var countGroupClientMembersJoined = statement{
	sqlite: "SELECT count(*) FROM clients INNER JOIN clients_groups ON clients.id = clients_groups.client_id " +
		"WHERE clients_groups.group_id = ?",
	mysql: "SELECT count(*) FROM clients INNER JOIN clients_groups ON clients.id = clients_groups.client_id " +
		"WHERE clients_groups.group_id = ?",
	postgres: "SELECT count(*) FROM clients INNER JOIN clients_groups ON clients.id = clients_groups.client_id " +
		"WHERE clients_groups.group_id = $1",
	mssql: "SELECT count(*) FROM clients INNER JOIN clients_groups ON clients.id = clients_groups.client_id " +
		"WHERE clients_groups.group_id = @p1",
}

var countGroupClientMembers = statement{
	sqlite:   "SELECT count(*) FROM clients_groups WHERE group_id = ?",
	mysql:    "SELECT count(*) FROM clients_groups WHERE group_id = ?",
	postgres: "SELECT count(*) FROM clients_groups WHERE group_id = $1",
	mssql:    "SELECT count(*) FROM clients_groups WHERE group_id = @p1",
}

var countGroupClientMembersByGroupIDsPrefix = statement{
	sqlite:   "SELECT group_id, count(*) FROM clients_groups WHERE ",
	mysql:    "SELECT group_id, count(*) FROM clients_groups WHERE ",
	postgres: "SELECT group_id, count(*) FROM clients_groups WHERE ",
	mssql:    "SELECT group_id, count(*) FROM clients_groups WHERE ",
}

var countGroupClientMembersByGroupIDsSuffix = statement{
	sqlite:   " GROUP BY group_id",
	mysql:    " GROUP BY group_id",
	postgres: " GROUP BY group_id",
	mssql:    " GROUP BY group_id",
}

var deleteGroup = statement{
	sqlite:   `DELETE FROM "groups" WHERE id = ?`,
	mysql:    "DELETE FROM `groups` WHERE id = ?",
	postgres: `DELETE FROM "groups" WHERE id = $1`,
	mssql:    `DELETE FROM "groups" WHERE id = @p1`,
}

func (d *Database) CreateGroup(ctx context.Context, tx *sql.Tx, group *record.Group) error {

	now := time.Now().UTC()

	originalCreatedAt := group.CreatedAt
	originalUpdatedAt := group.UpdatedAt
	group.CreatedAt = sql.NullTime{Time: now, Valid: true}
	group.UpdatedAt = sql.NullTime{Time: now, Valid: true}

	id, err := d.insert(ctx, tx, insertGroup, "group",
		group.CreatedAt, group.UpdatedAt, group.GroupIdentifier, group.Description, group.IncludeInIDToken,
		group.IncludeInAccessToken)
	if err != nil {
		group.CreatedAt = originalCreatedAt
		group.UpdatedAt = originalUpdatedAt
		return err
	}

	group.ID = id
	return nil
}

func (d *Database) UpdateGroup(ctx context.Context, tx *sql.Tx, group *record.Group) error {

	if group.ID == 0 {
		return errs.New("can't update group with id 0")
	}

	originalUpdatedAt := group.UpdatedAt
	group.UpdatedAt = sql.NullTime{Time: time.Now().UTC(), Valid: true}

	_, err := d.ExecSQL(ctx, tx, updateGroup.text(d.Dialect),
		group.UpdatedAt, group.GroupIdentifier, group.Description, group.IncludeInIDToken, group.IncludeInAccessToken,
		group.ID)
	if err != nil {
		group.UpdatedAt = originalUpdatedAt
		return errs.Wrap(err, "unable to update group")
	}

	return nil
}

func (d *Database) GetGroupByID(ctx context.Context, tx *sql.Tx, groupID int64) (*record.Group, error) {
	return queryOne(ctx, d, tx, selectGroupByID.text(d.Dialect), []any{groupID}, scanGroup, "group")
}

func (d *Database) GetGroupsByIDs(ctx context.Context, tx *sql.Tx, groupIDs []int64) ([]record.Group, error) {

	if len(groupIDs) == 0 {
		return nil, nil
	}

	var groups []record.Group

	err := forEachIDBatch(groupIDs, func(batch []int64) error {
		query := selectGroupsWhere.text(d.Dialect) + inList(d.Dialect, "id", 1, len(batch))
		var err error
		groups, err = queryAll(ctx, d, tx, groups, query, int64Args(batch), scanGroup, "group")
		return err
	})
	if err != nil {
		return nil, err
	}

	return groups, nil
}

func (d *Database) GroupLoadPermissions(ctx context.Context, tx *sql.Tx, group *record.Group) error {

	if group == nil {
		return nil
	}

	groupPermissions, err := d.GetGroupPermissionsByGroupIDs(ctx, tx, []int64{group.ID})
	if err != nil {
		return errs.Wrap(err, "unable to get group permissions")
	}

	permissionIDs := make([]int64, len(groupPermissions))
	for i, groupPermission := range groupPermissions {
		permissionIDs[i] = groupPermission.PermissionID
	}

	permissions, err := d.GetPermissionsByIDs(ctx, tx, permissionIDs)
	if err != nil {
		return errs.Wrap(err, "unable to get permissions")
	}

	group.Permissions = make([]record.Permission, len(permissions))
	copy(group.Permissions, permissions)

	return nil
}

func (d *Database) GroupsLoadPermissions(ctx context.Context, tx *sql.Tx, groups []record.Group) error {

	if groups == nil {
		return nil
	}

	groupIDs := make([]int64, len(groups))
	for i, group := range groups {
		groupIDs[i] = group.ID
	}

	groupPermissions, err := d.GetGroupPermissionsByGroupIDs(ctx, tx, groupIDs)
	if err != nil {
		return errs.Wrap(err, "unable to get group permissions")
	}

	permissionIDs := make([]int64, len(groupPermissions))
	for i, groupPermission := range groupPermissions {
		permissionIDs[i] = groupPermission.PermissionID
	}

	permissions, err := d.GetPermissionsByIDs(ctx, tx, permissionIDs)
	if err != nil {
		return errs.Wrap(err, "unable to get permissions")
	}

	permissionsMap := make(map[int64]record.Permission)
	for _, permission := range permissions {
		permissionsMap[permission.ID] = permission
	}

	groupPermissionsMap := make(map[int64][]record.GroupPermission)
	for _, groupPermission := range groupPermissions {
		groupPermissionsMap[groupPermission.GroupID] = append(groupPermissionsMap[groupPermission.GroupID], groupPermission)
	}

	for i, group := range groups {
		group.Permissions = make([]record.Permission, len(groupPermissionsMap[group.ID]))
		for j, groupPermission := range groupPermissionsMap[group.ID] {
			group.Permissions[j] = permissionsMap[groupPermission.PermissionID]
		}
		groups[i] = group
	}

	return nil
}

func (d *Database) GroupsLoadAttributes(ctx context.Context, tx *sql.Tx, groups []record.Group) error {

	if groups == nil {
		return nil
	}

	groupIDs := make([]int64, len(groups))
	for i, group := range groups {
		groupIDs[i] = group.ID
	}

	groupAttributes, err := d.GetGroupAttributesByGroupIDs(ctx, tx, groupIDs)
	if err != nil {
		return errs.Wrap(err, "unable to get group attributes")
	}

	groupAttributesMap := make(map[int64][]record.GroupAttribute)
	for _, groupAttribute := range groupAttributes {
		groupAttributesMap[groupAttribute.GroupID] = append(groupAttributesMap[groupAttribute.GroupID], groupAttribute)
	}

	for i, group := range groups {
		group.Attributes = groupAttributesMap[group.ID]
		groups[i] = group
	}

	return nil
}

func (d *Database) GetGroupByGroupIdentifier(ctx context.Context, tx *sql.Tx, groupIdentifier string) (*record.Group, error) {

	group, err := queryOne(ctx, d, tx, selectGroupByGroupIdentifier.text(d.Dialect), []any{groupIdentifier},
		scanGroup, "group")
	if err != nil {
		return nil, err
	}
	// The engine may have folded a value this lookup did not ask for; see
	// engineFoldedTheMatch.
	if group != nil && engineFoldedTheMatch(group.GroupIdentifier, groupIdentifier) {
		return nil, nil
	}

	return group, nil
}

func (d *Database) GetAllGroups(ctx context.Context, tx *sql.Tx) ([]record.Group, error) {
	return queryAll(ctx, d, tx, nil, selectAllGroups.text(d.Dialect), nil, scanGroup, "group")
}

func (d *Database) GetAllGroupsPaginated(ctx context.Context, tx *sql.Tx, page int, pageSize int) ([]record.Group, int, error) {
	if page < 1 {
		page = 1
	}

	if pageSize < 1 {
		pageSize = 10
	}

	groups, err := queryAll(ctx, d, tx, nil, selectGroupsPage.text(d.Dialect),
		[]any{pageSize, PageOffset(page, pageSize)}, scanGroup, "group")
	if err != nil {
		return nil, 0, err
	}

	rows, err := d.QuerySQL(ctx, tx, countGroups.text(d.Dialect))
	if err != nil {
		return nil, 0, errs.Wrap(err, "unable to query database")
	}
	defer func() { _ = rows.Close() }()

	var total int
	if rows.Next() {
		err = rows.Scan(&total)
		if err != nil {
			return nil, 0, errs.Wrap(err, "unable to scan count")
		}
	}
	if err := rows.Err(); err != nil {
		return nil, 0, errs.Wrap(err, "unable to read count results")
	}

	return groups, total, nil
}

func (d *Database) GetGroupMembersPaginated(ctx context.Context, tx *sql.Tx, groupID int64, page int, pageSize int) ([]record.User, int, error) {
	if groupID <= 0 {
		return nil, 0, errs.New("group id must be greater than 0")
	}

	if page < 1 {
		page = 1
	}

	if pageSize < 1 {
		pageSize = 10
	}

	users, err := queryAll(ctx, d, tx, nil, selectGroupMembersPage.text(d.Dialect),
		[]any{groupID, pageSize, PageOffset(page, pageSize)}, scanUser, "user")
	if err != nil {
		return nil, 0, err
	}

	rows, err := d.QuerySQL(ctx, tx, countGroupMembersJoined.text(d.Dialect), groupID)
	if err != nil {
		return nil, 0, errs.Wrap(err, "unable to query database")
	}
	defer func() { _ = rows.Close() }()

	var total int
	if rows.Next() {
		err = rows.Scan(&total)
		if err != nil {
			return nil, 0, errs.Wrap(err, "unable to scan count")
		}
	}
	if err := rows.Err(); err != nil {
		return nil, 0, errs.Wrap(err, "unable to read count results")
	}

	return users, total, nil
}

func (d *Database) CountGroupMembers(ctx context.Context, tx *sql.Tx, groupID int64) (int, error) {
	if groupID <= 0 {
		return 0, errs.New("group id must be greater than 0")
	}

	rows, err := d.QuerySQL(ctx, tx, countGroupMembers.text(d.Dialect), groupID)
	if err != nil {
		return 0, errs.Wrap(err, "unable to query database")
	}
	defer func() { _ = rows.Close() }()

	var count int
	if rows.Next() {
		err = rows.Scan(&count)
		if err != nil {
			return 0, errs.Wrap(err, "unable to scan count")
		}
		return count, nil
	}
	if err := rows.Err(); err != nil {
		return 0, errs.Wrap(err, "unable to read query results")
	}

	return 0, nil
}

func (d *Database) GetGroupClientMembersPaginated(ctx context.Context, tx *sql.Tx, groupID int64, page int, pageSize int) ([]record.Client, int, error) {
	if groupID <= 0 {
		return nil, 0, errs.New("group id must be greater than 0")
	}
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 10
	}

	clients, err := queryAll(ctx, d, tx, nil, selectGroupClientMembersPage.text(d.Dialect),
		[]any{groupID, pageSize, PageOffset(page, pageSize)}, scanClient, "client")
	if err != nil {
		return nil, 0, err
	}

	total, err := d.queryCount(ctx, tx, countGroupClientMembersJoined.text(d.Dialect), groupID)
	if err != nil {
		return nil, 0, err
	}

	return clients, total, nil
}

func (d *Database) CountGroupClientMembers(ctx context.Context, tx *sql.Tx, groupID int64) (int, error) {
	if groupID <= 0 {
		return 0, errs.New("group id must be greater than 0")
	}

	return d.queryCount(ctx, tx, countGroupClientMembers.text(d.Dialect), groupID)
}

func (d *Database) CountGroupClientMembersByGroupIDs(ctx context.Context, tx *sql.Tx, groupIDs []int64) (map[int64]int, error) {
	counts := map[int64]int{}
	if len(groupIDs) == 0 {
		return counts, nil
	}

	err := forEachIDBatch(groupIDs, func(batch []int64) error {
		query := countGroupClientMembersByGroupIDsPrefix.text(d.Dialect) +
			inList(d.Dialect, "group_id", 1, len(batch)) +
			countGroupClientMembersByGroupIDsSuffix.text(d.Dialect)
		rows, err := d.QuerySQL(ctx, tx, query, int64Args(batch)...)
		if err != nil {
			return errs.Wrap(err, "unable to count client members per group")
		}
		defer func() { _ = rows.Close() }()

		for rows.Next() {
			var groupID int64
			var count int
			if err := rows.Scan(&groupID, &count); err != nil {
				return errs.Wrap(err, "unable to scan client member count")
			}
			counts[groupID] = count
		}
		if err := rows.Err(); err != nil {
			return errs.Wrap(err, "unable to read client member counts")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	return counts, nil
}

func (d *Database) DeleteGroup(ctx context.Context, tx *sql.Tx, groupID int64) error {

	_, err := d.ExecSQL(ctx, tx, deleteGroup.text(d.Dialect), groupID)
	if err != nil {
		return errs.Wrap(err, "unable to delete group")
	}

	return nil
}
