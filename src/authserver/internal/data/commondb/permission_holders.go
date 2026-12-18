package commondb

import (
	"context"
	"database/sql"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
)

func permissionHeldUsersSQL(p1, p2, p3, p4 string) string {
	return "SELECT users_permissions.user_id AS user_id FROM users_permissions WHERE users_permissions.permission_id = " + p1 + " " +
		"UNION " +
		"SELECT users_roles.user_id AS user_id FROM roles_permissions " +
		"INNER JOIN users_roles ON users_roles.role_id = roles_permissions.role_id " +
		"WHERE roles_permissions.permission_id = " + p2 + " " +
		"UNION " +
		"SELECT users_groups.user_id AS user_id FROM groups_permissions " +
		"INNER JOIN users_groups ON users_groups.group_id = groups_permissions.group_id " +
		"WHERE groups_permissions.permission_id = " + p3 + " " +
		"UNION " +
		"SELECT users_groups.user_id AS user_id FROM roles_permissions " +
		"INNER JOIN groups_roles ON groups_roles.role_id = roles_permissions.role_id " +
		"INNER JOIN users_groups ON users_groups.group_id = groups_roles.group_id " +
		"WHERE roles_permissions.permission_id = " + p4
}

func permissionHeldGroupsSQL(p5, p6 string) string {
	return "SELECT groups_permissions.group_id AS group_id FROM groups_permissions WHERE groups_permissions.permission_id = " + p5 + " " +
		"UNION " +
		"SELECT groups_roles.group_id AS group_id FROM roles_permissions " +
		"INNER JOIN groups_roles ON groups_roles.role_id = roles_permissions.role_id " +
		"WHERE roles_permissions.permission_id = " + p6
}

func permissionUserAndGroupHoldersUnionSQL(p1, p2, p3, p4, p5, p6, groupsTable, emptyText, falseBool string) string {
	return "SELECT 0 AS kind_rank, 'user' AS kind, users.id AS id, " +
		"COALESCE(users.given_name, " + emptyText + ") AS sort_key, " +
		"users.subject AS subject, users.email AS email, users.username AS username, " +
		"users.given_name AS given_name, users.middle_name AS middle_name, users.family_name AS family_name, " +
		emptyText + " AS group_identifier, " + emptyText + " AS description, " +
		"users.enabled AS enabled " +
		"FROM users " +
		"INNER JOIN (" + permissionHeldUsersSQL(p1, p2, p3, p4) + ") AS held_users ON held_users.user_id = users.id " +
		"UNION ALL " +
		"SELECT 1 AS kind_rank, 'group' AS kind, " + groupsTable + ".id AS id, " +
		groupsTable + ".group_identifier AS sort_key, " +
		emptyText + " AS subject, " + emptyText + " AS email, " + emptyText + " AS username, " +
		emptyText + " AS given_name, " + emptyText + " AS middle_name, " + emptyText + " AS family_name, " +
		groupsTable + ".group_identifier AS group_identifier, " + groupsTable + ".description AS description, " +
		falseBool + " AS enabled " +
		"FROM " + groupsTable + " " +
		"INNER JOIN (" + permissionHeldGroupsSQL(p5, p6) + ") AS held_groups ON held_groups.group_id = " + groupsTable + ".id"
}

var selectPermissionUserAndGroupHoldersPage = statement{
	sqlite: "SELECT h.kind, h.id, h.subject, h.email, h.username, h.given_name, h.middle_name, h.family_name, " +
		"h.group_identifier, h.description, h.enabled FROM (" +
		permissionUserAndGroupHoldersUnionSQL("?", "?", "?", "?", "?", "?", `"groups"`, "''", "0") +
		") AS h ORDER BY h.kind_rank ASC, h.sort_key ASC, h.id ASC LIMIT ? OFFSET ?",
	mysql: "SELECT h.kind, h.id, h.subject, h.email, h.username, h.given_name, h.middle_name, h.family_name, " +
		"h.group_identifier, h.description, h.enabled FROM (" +
		permissionUserAndGroupHoldersUnionSQL("?", "?", "?", "?", "?", "?", "`groups`", "''", "0") +
		") AS h ORDER BY h.kind_rank ASC, h.sort_key ASC, h.id ASC LIMIT ? OFFSET ?",
	postgres: "SELECT h.kind, h.id, h.subject, h.email, h.username, h.given_name, h.middle_name, h.family_name, " +
		"h.group_identifier, h.description, h.enabled FROM (" +
		permissionUserAndGroupHoldersUnionSQL("$1", "$2", "$3", "$4", "$5", "$6", `"groups"`, "CAST('' AS TEXT)", "FALSE") +
		") AS h ORDER BY h.kind_rank ASC, h.sort_key ASC, h.id ASC LIMIT $7 OFFSET $8",
	mssql: "SELECT h.kind, h.id, h.subject, h.email, h.username, h.given_name, h.middle_name, h.family_name, " +
		"h.group_identifier, h.description, h.enabled FROM (" +
		permissionUserAndGroupHoldersUnionSQL("@p1", "@p2", "@p3", "@p4", "@p5", "@p6", `"groups"`, "N''", "CAST(0 AS BIT)") +
		") AS h ORDER BY h.kind_rank ASC, h.sort_key ASC, h.id ASC OFFSET @p8 ROWS FETCH NEXT @p7 ROWS ONLY",
}

func countPermissionUserAndGroupHoldersSQL(p1, p2, p3, p4, p5, p6, groupsTable string) string {
	return "SELECT " +
		"(SELECT count(*) FROM users INNER JOIN (" + permissionHeldUsersSQL(p1, p2, p3, p4) + ") AS held_users ON held_users.user_id = users.id) + " +
		"(SELECT count(*) FROM " + groupsTable + " INNER JOIN (" + permissionHeldGroupsSQL(p5, p6) + ") AS held_groups ON held_groups.group_id = " + groupsTable + ".id)"
}

var countPermissionUserAndGroupHolders = statement{
	sqlite:   countPermissionUserAndGroupHoldersSQL("?", "?", "?", "?", "?", "?", `"groups"`),
	mysql:    countPermissionUserAndGroupHoldersSQL("?", "?", "?", "?", "?", "?", "`groups`"),
	postgres: countPermissionUserAndGroupHoldersSQL("$1", "$2", "$3", "$4", "$5", "$6", `"groups"`),
	mssql:    countPermissionUserAndGroupHoldersSQL("@p1", "@p2", "@p3", "@p4", "@p5", "@p6", `"groups"`),
}

func permissionUserRoutesInnerSQL(p1, p2, p3, p4, groupsTable, nullID, nullText string) string {
	return "SELECT users_permissions.user_id AS user_id, 'direct' AS route_kind, " +
		nullID + " AS role_id, " + nullText + " AS role_identifier, " +
		nullID + " AS group_id, " + nullText + " AS group_identifier " +
		"FROM users_permissions WHERE users_permissions.permission_id = " + p1 + " " +
		"UNION " +
		"SELECT users_roles.user_id AS user_id, 'role' AS route_kind, " +
		"roles.id AS role_id, roles.role_identifier AS role_identifier, " +
		nullID + " AS group_id, " + nullText + " AS group_identifier " +
		"FROM roles_permissions " +
		"INNER JOIN users_roles ON users_roles.role_id = roles_permissions.role_id " +
		"INNER JOIN roles ON roles.id = roles_permissions.role_id " +
		"WHERE roles_permissions.permission_id = " + p2 + " " +
		"UNION " +
		"SELECT users_groups.user_id AS user_id, 'group' AS route_kind, " +
		nullID + " AS role_id, " + nullText + " AS role_identifier, " +
		groupsTable + ".id AS group_id, " + groupsTable + ".group_identifier AS group_identifier " +
		"FROM groups_permissions " +
		"INNER JOIN users_groups ON users_groups.group_id = groups_permissions.group_id " +
		"INNER JOIN " + groupsTable + " ON " + groupsTable + ".id = groups_permissions.group_id " +
		"WHERE groups_permissions.permission_id = " + p3 + " " +
		"UNION " +
		"SELECT users_groups.user_id AS user_id, 'group_role' AS route_kind, " +
		"roles.id AS role_id, roles.role_identifier AS role_identifier, " +
		groupsTable + ".id AS group_id, " + groupsTable + ".group_identifier AS group_identifier " +
		"FROM roles_permissions " +
		"INNER JOIN groups_roles ON groups_roles.role_id = roles_permissions.role_id " +
		"INNER JOIN users_groups ON users_groups.group_id = groups_roles.group_id " +
		"INNER JOIN roles ON roles.id = roles_permissions.role_id " +
		"INNER JOIN " + groupsTable + " ON " + groupsTable + ".id = groups_roles.group_id " +
		"WHERE roles_permissions.permission_id = " + p4
}

func permissionUserRoutesSQL(p1, p2, p3, p4, groupsTable, nullID, nullText string) string {
	return "SELECT routes.user_id, routes.route_kind, routes.role_id, routes.role_identifier, " +
		"routes.group_id, routes.group_identifier FROM (" +
		permissionUserRoutesInnerSQL(p1, p2, p3, p4, groupsTable, nullID, nullText) +
		") AS routes WHERE "
}

var selectPermissionUserRoutesWhere = statement{
	sqlite:   permissionUserRoutesSQL("?", "?", "?", "?", `"groups"`, "NULL", "NULL"),
	mysql:    permissionUserRoutesSQL("?", "?", "?", "?", "`groups`", "NULL", "NULL"),
	postgres: permissionUserRoutesSQL("$1", "$2", "$3", "$4", `"groups"`, "CAST(NULL AS BIGINT)", "CAST(NULL AS TEXT)"),
	mssql:    permissionUserRoutesSQL("@p1", "@p2", "@p3", "@p4", `"groups"`, "CAST(NULL AS BIGINT)", "CAST(NULL AS NVARCHAR(40))"),
}

func permissionGroupRoutesInnerSQL(p1, p2, nullID, nullText string) string {
	return "SELECT groups_permissions.group_id AS group_id, 'direct' AS route_kind, " +
		nullID + " AS role_id, " + nullText + " AS role_identifier " +
		"FROM groups_permissions WHERE groups_permissions.permission_id = " + p1 + " " +
		"UNION " +
		"SELECT groups_roles.group_id AS group_id, 'role' AS route_kind, " +
		"roles.id AS role_id, roles.role_identifier AS role_identifier " +
		"FROM roles_permissions " +
		"INNER JOIN groups_roles ON groups_roles.role_id = roles_permissions.role_id " +
		"INNER JOIN roles ON roles.id = roles_permissions.role_id " +
		"WHERE roles_permissions.permission_id = " + p2
}

func permissionGroupRoutesSQL(p1, p2, nullID, nullText string) string {
	return "SELECT routes.group_id, routes.route_kind, routes.role_id, routes.role_identifier FROM (" +
		permissionGroupRoutesInnerSQL(p1, p2, nullID, nullText) +
		") AS routes WHERE "
}

var selectPermissionGroupRoutesWhere = statement{
	sqlite:   permissionGroupRoutesSQL("?", "?", "NULL", "NULL"),
	mysql:    permissionGroupRoutesSQL("?", "?", "NULL", "NULL"),
	postgres: permissionGroupRoutesSQL("$1", "$2", "CAST(NULL AS BIGINT)", "CAST(NULL AS TEXT)"),
	mssql:    permissionGroupRoutesSQL("@p1", "@p2", "CAST(NULL AS BIGINT)", "CAST(NULL AS NVARCHAR(40))"),
}

func permissionUserAndGroupRoutesSQL(p1, p2, p3, p4, p5, p6, groupsTable, nullID, nullText string) string {
	return "SELECT routes.holder_kind, routes.holder_id, routes.route_kind, routes.role_id, routes.role_identifier, " +
		"routes.group_id, routes.group_identifier FROM (" +
		"SELECT 'user' AS holder_kind, user_routes.user_id AS holder_id, user_routes.route_kind, " +
		"user_routes.role_id, user_routes.role_identifier, user_routes.group_id, user_routes.group_identifier " +
		"FROM (" + permissionUserRoutesInnerSQL(p1, p2, p3, p4, groupsTable, nullID, nullText) + ") AS user_routes " +
		"UNION ALL " +
		"SELECT 'group' AS holder_kind, group_routes.group_id AS holder_id, group_routes.route_kind, " +
		"group_routes.role_id, group_routes.role_identifier, " + nullID + " AS group_id, " + nullText + " AS group_identifier " +
		"FROM (" + permissionGroupRoutesInnerSQL(p5, p6, nullID, nullText) + ") AS group_routes" +
		") AS routes WHERE "
}

var selectPermissionUserAndGroupRoutesWhere = statement{
	sqlite:   permissionUserAndGroupRoutesSQL("?", "?", "?", "?", "?", "?", `"groups"`, "NULL", "NULL"),
	mysql:    permissionUserAndGroupRoutesSQL("?", "?", "?", "?", "?", "?", "`groups`", "NULL", "NULL"),
	postgres: permissionUserAndGroupRoutesSQL("$1", "$2", "$3", "$4", "$5", "$6", `"groups"`, "CAST(NULL AS BIGINT)", "CAST(NULL AS TEXT)"),
	mssql:    permissionUserAndGroupRoutesSQL("@p1", "@p2", "@p3", "@p4", "@p5", "@p6", `"groups"`, "CAST(NULL AS BIGINT)", "CAST(NULL AS NVARCHAR(40))"),
}

func permissionHeldClientsSQL(p1, p2, p3, p4 string) string {
	return "SELECT clients_permissions.client_id AS client_id FROM clients_permissions WHERE clients_permissions.permission_id = " + p1 + " " +
		"UNION " +
		"SELECT clients_roles.client_id AS client_id FROM roles_permissions " +
		"INNER JOIN clients_roles ON clients_roles.role_id = roles_permissions.role_id " +
		"WHERE roles_permissions.permission_id = " + p2 + " " +
		"UNION " +
		"SELECT clients_groups.client_id AS client_id FROM groups_permissions " +
		"INNER JOIN clients_groups ON clients_groups.group_id = groups_permissions.group_id " +
		"WHERE groups_permissions.permission_id = " + p3 + " " +
		"UNION " +
		"SELECT clients_groups.client_id AS client_id FROM roles_permissions " +
		"INNER JOIN groups_roles ON groups_roles.role_id = roles_permissions.role_id " +
		"INNER JOIN clients_groups ON clients_groups.group_id = groups_roles.group_id " +
		"WHERE roles_permissions.permission_id = " + p4
}

var selectPermissionClientHoldersPage = statement{
	sqlite: "SELECT clients.id, clients.client_identifier, clients.description, " +
		"clients.enabled, clients.is_public, clients.client_credentials_enabled " +
		"FROM clients " +
		"INNER JOIN (" + permissionHeldClientsSQL("?", "?", "?", "?") + ") AS held ON held.client_id = clients.id " +
		"ORDER BY clients.client_identifier ASC, clients.id ASC LIMIT ? OFFSET ?",
	mysql: "SELECT clients.id, clients.client_identifier, clients.description, " +
		"clients.enabled, clients.is_public, clients.client_credentials_enabled " +
		"FROM clients " +
		"INNER JOIN (" + permissionHeldClientsSQL("?", "?", "?", "?") + ") AS held ON held.client_id = clients.id " +
		"ORDER BY clients.client_identifier ASC, clients.id ASC LIMIT ? OFFSET ?",
	postgres: "SELECT clients.id, clients.client_identifier, clients.description, " +
		"clients.enabled, clients.is_public, clients.client_credentials_enabled " +
		"FROM clients " +
		"INNER JOIN (" + permissionHeldClientsSQL("$1", "$2", "$3", "$4") + ") AS held ON held.client_id = clients.id " +
		"ORDER BY clients.client_identifier ASC, clients.id ASC LIMIT $5 OFFSET $6",
	mssql: "SELECT clients.id, clients.client_identifier, clients.description, " +
		"clients.enabled, clients.is_public, clients.client_credentials_enabled " +
		"FROM clients " +
		"INNER JOIN (" + permissionHeldClientsSQL("@p1", "@p2", "@p3", "@p4") + ") AS held ON held.client_id = clients.id " +
		"ORDER BY clients.client_identifier ASC, clients.id ASC OFFSET @p6 ROWS FETCH NEXT @p5 ROWS ONLY",
}

var countPermissionClientHolders = statement{
	sqlite:   "SELECT count(*) FROM clients INNER JOIN (" + permissionHeldClientsSQL("?", "?", "?", "?") + ") AS held ON held.client_id = clients.id",
	mysql:    "SELECT count(*) FROM clients INNER JOIN (" + permissionHeldClientsSQL("?", "?", "?", "?") + ") AS held ON held.client_id = clients.id",
	postgres: "SELECT count(*) FROM clients INNER JOIN (" + permissionHeldClientsSQL("$1", "$2", "$3", "$4") + ") AS held ON held.client_id = clients.id",
	mssql:    "SELECT count(*) FROM clients INNER JOIN (" + permissionHeldClientsSQL("@p1", "@p2", "@p3", "@p4") + ") AS held ON held.client_id = clients.id",
}

func permissionClientRoutesSQL(p1, p2, p3, p4, groupsTable, nullID, nullText string) string {
	return "SELECT routes.client_id, routes.route_kind, routes.role_id, routes.role_identifier, " +
		"routes.group_id, routes.group_identifier FROM (" +
		"SELECT clients_permissions.client_id AS client_id, 'direct' AS route_kind, " +
		nullID + " AS role_id, " + nullText + " AS role_identifier, " +
		nullID + " AS group_id, " + nullText + " AS group_identifier " +
		"FROM clients_permissions WHERE clients_permissions.permission_id = " + p1 + " " +
		"UNION " +
		"SELECT clients_roles.client_id AS client_id, 'role' AS route_kind, " +
		"roles.id AS role_id, roles.role_identifier AS role_identifier, " +
		nullID + " AS group_id, " + nullText + " AS group_identifier " +
		"FROM roles_permissions " +
		"INNER JOIN clients_roles ON clients_roles.role_id = roles_permissions.role_id " +
		"INNER JOIN roles ON roles.id = roles_permissions.role_id " +
		"WHERE roles_permissions.permission_id = " + p2 + " " +
		"UNION " +
		"SELECT clients_groups.client_id AS client_id, 'group' AS route_kind, " +
		nullID + " AS role_id, " + nullText + " AS role_identifier, " +
		groupsTable + ".id AS group_id, " + groupsTable + ".group_identifier AS group_identifier " +
		"FROM groups_permissions " +
		"INNER JOIN clients_groups ON clients_groups.group_id = groups_permissions.group_id " +
		"INNER JOIN " + groupsTable + " ON " + groupsTable + ".id = groups_permissions.group_id " +
		"WHERE groups_permissions.permission_id = " + p3 + " " +
		"UNION " +
		"SELECT clients_groups.client_id AS client_id, 'group_role' AS route_kind, " +
		"roles.id AS role_id, roles.role_identifier AS role_identifier, " +
		groupsTable + ".id AS group_id, " + groupsTable + ".group_identifier AS group_identifier " +
		"FROM roles_permissions " +
		"INNER JOIN groups_roles ON groups_roles.role_id = roles_permissions.role_id " +
		"INNER JOIN clients_groups ON clients_groups.group_id = groups_roles.group_id " +
		"INNER JOIN roles ON roles.id = roles_permissions.role_id " +
		"INNER JOIN " + groupsTable + " ON " + groupsTable + ".id = groups_roles.group_id " +
		"WHERE roles_permissions.permission_id = " + p4 +
		") AS routes WHERE "
}

var selectPermissionClientRoutesWhere = statement{
	sqlite:   permissionClientRoutesSQL("?", "?", "?", "?", `"groups"`, "NULL", "NULL"),
	mysql:    permissionClientRoutesSQL("?", "?", "?", "?", "`groups`", "NULL", "NULL"),
	postgres: permissionClientRoutesSQL("$1", "$2", "$3", "$4", `"groups"`, "CAST(NULL AS BIGINT)", "CAST(NULL AS TEXT)"),
	mssql:    permissionClientRoutesSQL("@p1", "@p2", "@p3", "@p4", `"groups"`, "CAST(NULL AS BIGINT)", "CAST(NULL AS NVARCHAR(40))"),
}

type scannedHolderPermissionRoute struct {
	holderID int64
	route    record.PermissionRoute
}

func scanHolderPermissionRouteRow(row rowScanner, out *scannedHolderPermissionRoute) error {
	var kind string
	var roleID sql.NullInt64
	var roleIdentifier sql.NullString
	var groupID sql.NullInt64
	var groupIdentifier sql.NullString
	if err := row.Scan(&out.holderID, &kind, &roleID, &roleIdentifier, &groupID, &groupIdentifier); err != nil {
		return err
	}
	out.route = record.PermissionRoute{
		Kind:            record.PermissionRouteKind(kind),
		RoleID:          roleID.Int64,
		RoleIdentifier:  roleIdentifier.String,
		GroupID:         groupID.Int64,
		GroupIdentifier: groupIdentifier.String,
	}
	return nil
}

func scanGroupPermissionRouteRow(row rowScanner, out *scannedHolderPermissionRoute) error {
	var kind string
	var roleID sql.NullInt64
	var roleIdentifier sql.NullString
	if err := row.Scan(&out.holderID, &kind, &roleID, &roleIdentifier); err != nil {
		return err
	}
	out.route = record.PermissionRoute{
		Kind:           record.PermissionRouteKind(kind),
		RoleID:         roleID.Int64,
		RoleIdentifier: roleIdentifier.String,
	}
	return nil
}

type scannedMixedHolderPermissionRoute struct {
	holderKind record.HolderKind
	holderID   int64
	route      record.PermissionRoute
}

func scanMixedHolderPermissionRouteRow(row rowScanner, out *scannedMixedHolderPermissionRoute) error {
	var holderKind string
	var routeKind string
	var roleID sql.NullInt64
	var roleIdentifier sql.NullString
	var groupID sql.NullInt64
	var groupIdentifier sql.NullString
	if err := row.Scan(&holderKind, &out.holderID, &routeKind, &roleID, &roleIdentifier, &groupID, &groupIdentifier); err != nil {
		return err
	}
	out.holderKind = record.HolderKind(holderKind)
	out.route = record.PermissionRoute{
		Kind:            record.PermissionRouteKind(routeKind),
		RoleID:          roleID.Int64,
		RoleIdentifier:  roleIdentifier.String,
		GroupID:         groupID.Int64,
		GroupIdentifier: groupIdentifier.String,
	}
	return nil
}

// GetPermissionUserAndGroupHoldersPaginated returns one page of distinct users and groups holding
// permissionID with all of their distinct routes, plus the combined total user and group count
// (#1121).
func (d *Database) GetPermissionUserAndGroupHoldersPaginated(ctx context.Context, tx *sql.Tx, permissionID int64, page int, pageSize int) ([]record.Holder, int, error) {
	if permissionID <= 0 {
		return nil, 0, errs.New("permission id must be greater than 0")
	}
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 10
	}

	holders, err := queryAll(ctx, d, tx, nil, selectPermissionUserAndGroupHoldersPage.text(d.Dialect),
		[]any{permissionID, permissionID, permissionID, permissionID, permissionID, permissionID, pageSize, PageOffset(page, pageSize)},
		scanUserAndGroupHolderHeader, "permission user and group holder")
	if err != nil {
		return nil, 0, err
	}

	total, err := d.queryCount(ctx, tx, countPermissionUserAndGroupHolders.text(d.Dialect),
		permissionID, permissionID, permissionID, permissionID, permissionID, permissionID)
	if err != nil {
		return nil, 0, err
	}

	if len(holders) == 0 {
		return holders, total, nil
	}

	var userIDs, groupIDs []int64
	for _, h := range holders {
		if h.Kind == record.HolderKindUser {
			userIDs = append(userIDs, h.ID)
		} else {
			groupIDs = append(groupIDs, h.ID)
		}
	}

	routesByUser := make(map[int64][]record.PermissionRoute, len(userIDs))
	routesByGroup := make(map[int64][]record.PermissionRoute, len(groupIDs))
	// Bind user and group IDs separately so colliding numeric IDs across kinds stay distinct
	// rather than being deduplicated by the integer-only forEachIDBatch. Both slices come from
	// the DISTINCT UNION page and share the maxIDsPerStatement budget here, falling back to
	// forEachIDBatch per kind if a direct caller ever exceeds it (#1121).
	if len(userIDs) > 0 && len(groupIDs) > 0 && len(userIDs)+len(groupIDs) <= maxIDsPerStatement {
		query := selectPermissionUserAndGroupRoutesWhere.text(d.Dialect) +
			"(routes.holder_kind = 'user' AND " + inList(d.Dialect, "routes.holder_id", 7, len(userIDs)) + ") OR " +
			"(routes.holder_kind = 'group' AND " + inList(d.Dialect, "routes.holder_id", 7+len(userIDs), len(groupIDs)) + ")"
		args := make([]any, 0, 6+len(userIDs)+len(groupIDs))
		args = append(args, permissionID, permissionID, permissionID, permissionID, permissionID, permissionID)
		args = append(args, int64Args(userIDs)...)
		args = append(args, int64Args(groupIDs)...)

		scanned, qErr := queryAll(ctx, d, tx, nil, query, args, scanMixedHolderPermissionRouteRow, "permission user and group holder route")
		if qErr != nil {
			return nil, 0, qErr
		}
		for _, row := range scanned {
			if row.holderKind == record.HolderKindUser {
				routesByUser[row.holderID] = append(routesByUser[row.holderID], row.route)
			} else {
				routesByGroup[row.holderID] = append(routesByGroup[row.holderID], row.route)
			}
		}
	} else {
		if len(userIDs) > 0 {
			err = forEachIDBatch(userIDs, func(batch []int64) error {
				query := selectPermissionUserRoutesWhere.text(d.Dialect) +
					inList(d.Dialect, "routes.user_id", 5, len(batch))
				args := make([]any, 0, 4+len(batch))
				args = append(args, permissionID, permissionID, permissionID, permissionID)
				args = append(args, int64Args(batch)...)

				scanned, qErr := queryAll(ctx, d, tx, nil, query, args, scanHolderPermissionRouteRow, "permission user holder route")
				if qErr != nil {
					return qErr
				}
				for _, row := range scanned {
					routesByUser[row.holderID] = append(routesByUser[row.holderID], row.route)
				}
				return nil
			})
			if err != nil {
				return nil, 0, err
			}
		}

		if len(groupIDs) > 0 {
			err = forEachIDBatch(groupIDs, func(batch []int64) error {
				query := selectPermissionGroupRoutesWhere.text(d.Dialect) +
					inList(d.Dialect, "routes.group_id", 3, len(batch))
				args := make([]any, 0, 2+len(batch))
				args = append(args, permissionID, permissionID)
				args = append(args, int64Args(batch)...)

				scanned, qErr := queryAll(ctx, d, tx, nil, query, args, scanGroupPermissionRouteRow, "permission group holder route")
				if qErr != nil {
					return qErr
				}
				for _, row := range scanned {
					routesByGroup[row.holderID] = append(routesByGroup[row.holderID], row.route)
				}
				return nil
			})
			if err != nil {
				return nil, 0, err
			}
		}
	}

	out := make([]record.Holder, 0, len(holders))
	for _, h := range holders {
		var routes []record.PermissionRoute
		if h.Kind == record.HolderKindUser {
			routes = routesByUser[h.ID]
		} else {
			routes = routesByGroup[h.ID]
		}
		if len(routes) == 0 {
			continue
		}
		sortPermissionRoutes(routes)
		h.Routes = routes
		out = append(out, h)
	}

	return out, total, nil
}

// GetPermissionClientHoldersPaginated returns one page of distinct clients holding permissionID
// with all of their distinct routes, plus the total distinct client count (#1121).
func (d *Database) GetPermissionClientHoldersPaginated(ctx context.Context, tx *sql.Tx, permissionID int64, page int, pageSize int) ([]record.Holder, int, error) {
	if permissionID <= 0 {
		return nil, 0, errs.New("permission id must be greater than 0")
	}
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 10
	}

	holders, err := queryAll(ctx, d, tx, nil, selectPermissionClientHoldersPage.text(d.Dialect),
		[]any{permissionID, permissionID, permissionID, permissionID, pageSize, PageOffset(page, pageSize)},
		scanClientHolderHeader, "permission client holder")
	if err != nil {
		return nil, 0, err
	}

	total, err := d.queryCount(ctx, tx, countPermissionClientHolders.text(d.Dialect),
		permissionID, permissionID, permissionID, permissionID)
	if err != nil {
		return nil, 0, err
	}

	if len(holders) == 0 {
		return holders, total, nil
	}

	clientIDs := make([]int64, len(holders))
	for i, h := range holders {
		clientIDs[i] = h.ID
	}

	routesByClient := make(map[int64][]record.PermissionRoute, len(holders))
	err = forEachIDBatch(clientIDs, func(batch []int64) error {
		query := selectPermissionClientRoutesWhere.text(d.Dialect) +
			inList(d.Dialect, "routes.client_id", 5, len(batch))
		args := make([]any, 0, 4+len(batch))
		args = append(args, permissionID, permissionID, permissionID, permissionID)
		args = append(args, int64Args(batch)...)

		scanned, qErr := queryAll(ctx, d, tx, nil, query, args, scanHolderPermissionRouteRow, "permission client holder route")
		if qErr != nil {
			return qErr
		}
		for _, row := range scanned {
			routesByClient[row.holderID] = append(routesByClient[row.holderID], row.route)
		}
		return nil
	})
	if err != nil {
		return nil, 0, err
	}

	out := make([]record.Holder, 0, len(holders))
	for _, h := range holders {
		routes := routesByClient[h.ID]
		if len(routes) == 0 {
			continue
		}
		sortPermissionRoutes(routes)
		h.Routes = routes
		out = append(out, h)
	}

	return out, total, nil
}
