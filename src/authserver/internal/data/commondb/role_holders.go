package commondb

import (
	"context"
	"database/sql"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
)

func roleHeldUsersSQL(p1, p2 string) string {
	return "SELECT users_roles.user_id AS user_id FROM users_roles WHERE users_roles.role_id = " + p1 + " " +
		"UNION " +
		"SELECT users_groups.user_id AS user_id FROM groups_roles " +
		"INNER JOIN users_groups ON users_groups.group_id = groups_roles.group_id " +
		"WHERE groups_roles.role_id = " + p2
}

func roleHeldGroupsSQL(p3 string) string {
	return "SELECT DISTINCT groups_roles.group_id AS group_id FROM groups_roles WHERE groups_roles.role_id = " + p3
}

func roleUserAndGroupHoldersUnionSQL(p1, p2, p3, groupsTable, emptyText, falseBool string) string {
	return "SELECT 0 AS kind_rank, 'user' AS kind, users.id AS id, " +
		"COALESCE(users.given_name, " + emptyText + ") AS sort_key, " +
		"users.subject AS subject, users.email AS email, users.username AS username, " +
		"users.given_name AS given_name, users.middle_name AS middle_name, users.family_name AS family_name, " +
		emptyText + " AS group_identifier, " + emptyText + " AS description, " +
		"users.enabled AS enabled " +
		"FROM users " +
		"INNER JOIN (" + roleHeldUsersSQL(p1, p2) + ") AS held_users ON held_users.user_id = users.id " +
		"UNION ALL " +
		"SELECT 1 AS kind_rank, 'group' AS kind, " + groupsTable + ".id AS id, " +
		groupsTable + ".group_identifier AS sort_key, " +
		emptyText + " AS subject, " + emptyText + " AS email, " + emptyText + " AS username, " +
		emptyText + " AS given_name, " + emptyText + " AS middle_name, " + emptyText + " AS family_name, " +
		groupsTable + ".group_identifier AS group_identifier, " + groupsTable + ".description AS description, " +
		falseBool + " AS enabled " +
		"FROM " + groupsTable + " " +
		"INNER JOIN (" + roleHeldGroupsSQL(p3) + ") AS held_groups ON held_groups.group_id = " + groupsTable + ".id"
}

var selectRoleUserAndGroupHoldersPage = statement{
	sqlite: "SELECT h.kind, h.id, h.subject, h.email, h.username, h.given_name, h.middle_name, h.family_name, " +
		"h.group_identifier, h.description, h.enabled FROM (" +
		roleUserAndGroupHoldersUnionSQL("?", "?", "?", `"groups"`, "''", "0") +
		") AS h ORDER BY h.kind_rank ASC, h.sort_key ASC, h.id ASC LIMIT ? OFFSET ?",
	mysql: "SELECT h.kind, h.id, h.subject, h.email, h.username, h.given_name, h.middle_name, h.family_name, " +
		"h.group_identifier, h.description, h.enabled FROM (" +
		roleUserAndGroupHoldersUnionSQL("?", "?", "?", "`groups`", "''", "0") +
		") AS h ORDER BY h.kind_rank ASC, h.sort_key ASC, h.id ASC LIMIT ? OFFSET ?",
	postgres: "SELECT h.kind, h.id, h.subject, h.email, h.username, h.given_name, h.middle_name, h.family_name, " +
		"h.group_identifier, h.description, h.enabled FROM (" +
		roleUserAndGroupHoldersUnionSQL("$1", "$2", "$3", `"groups"`, "CAST('' AS TEXT)", "FALSE") +
		") AS h ORDER BY h.kind_rank ASC, h.sort_key ASC, h.id ASC LIMIT $4 OFFSET $5",
	mssql: "SELECT h.kind, h.id, h.subject, h.email, h.username, h.given_name, h.middle_name, h.family_name, " +
		"h.group_identifier, h.description, h.enabled FROM (" +
		roleUserAndGroupHoldersUnionSQL("@p1", "@p2", "@p3", `"groups"`, "N''", "CAST(0 AS BIT)") +
		") AS h ORDER BY h.kind_rank ASC, h.sort_key ASC, h.id ASC OFFSET @p5 ROWS FETCH NEXT @p4 ROWS ONLY",
}

func countRoleUserAndGroupHoldersSQL(p1, p2, p3, groupsTable string) string {
	return "SELECT " +
		"(SELECT count(*) FROM users INNER JOIN (" + roleHeldUsersSQL(p1, p2) + ") AS held_users ON held_users.user_id = users.id) + " +
		"(SELECT count(*) FROM " + groupsTable + " INNER JOIN (" + roleHeldGroupsSQL(p3) + ") AS held_groups ON held_groups.group_id = " + groupsTable + ".id)"
}

var countRoleUserAndGroupHolders = statement{
	sqlite:   countRoleUserAndGroupHoldersSQL("?", "?", "?", `"groups"`),
	mysql:    countRoleUserAndGroupHoldersSQL("?", "?", "?", "`groups`"),
	postgres: countRoleUserAndGroupHoldersSQL("$1", "$2", "$3", `"groups"`),
	mssql:    countRoleUserAndGroupHoldersSQL("@p1", "@p2", "@p3", `"groups"`),
}

func roleUserRoutesSQL(p1, p2, groupsTable, nullID, nullText string) string {
	return "SELECT routes.user_id, routes.route_kind, routes.group_id, routes.group_identifier FROM (" +
		"SELECT users_roles.user_id AS user_id, 'direct' AS route_kind, " +
		nullID + " AS group_id, " + nullText + " AS group_identifier " +
		"FROM users_roles WHERE users_roles.role_id = " + p1 + " " +
		"UNION " +
		"SELECT users_groups.user_id AS user_id, 'group' AS route_kind, " +
		groupsTable + ".id AS group_id, " + groupsTable + ".group_identifier AS group_identifier " +
		"FROM groups_roles " +
		"INNER JOIN users_groups ON users_groups.group_id = groups_roles.group_id " +
		"INNER JOIN " + groupsTable + " ON " + groupsTable + ".id = groups_roles.group_id " +
		"WHERE groups_roles.role_id = " + p2 +
		") AS routes WHERE "
}

var selectRoleUserRoutesWhere = statement{
	sqlite:   roleUserRoutesSQL("?", "?", `"groups"`, "NULL", "NULL"),
	mysql:    roleUserRoutesSQL("?", "?", "`groups`", "NULL", "NULL"),
	postgres: roleUserRoutesSQL("$1", "$2", `"groups"`, "CAST(NULL AS BIGINT)", "CAST(NULL AS TEXT)"),
	mssql:    roleUserRoutesSQL("@p1", "@p2", `"groups"`, "CAST(NULL AS BIGINT)", "CAST(NULL AS NVARCHAR(40))"),
}

func roleHeldClientsSQL(p1, p2 string) string {
	return "SELECT clients_roles.client_id AS client_id FROM clients_roles WHERE clients_roles.role_id = " + p1 + " " +
		"UNION " +
		"SELECT clients_groups.client_id AS client_id FROM groups_roles " +
		"INNER JOIN clients_groups ON clients_groups.group_id = groups_roles.group_id " +
		"WHERE groups_roles.role_id = " + p2
}

var selectRoleClientHoldersPage = statement{
	sqlite: "SELECT clients.id, clients.client_identifier, clients.description, " +
		"clients.enabled, clients.is_public, clients.client_credentials_enabled " +
		"FROM clients " +
		"INNER JOIN (" + roleHeldClientsSQL("?", "?") + ") AS held ON held.client_id = clients.id " +
		"ORDER BY clients.client_identifier ASC, clients.id ASC LIMIT ? OFFSET ?",
	mysql: "SELECT clients.id, clients.client_identifier, clients.description, " +
		"clients.enabled, clients.is_public, clients.client_credentials_enabled " +
		"FROM clients " +
		"INNER JOIN (" + roleHeldClientsSQL("?", "?") + ") AS held ON held.client_id = clients.id " +
		"ORDER BY clients.client_identifier ASC, clients.id ASC LIMIT ? OFFSET ?",
	postgres: "SELECT clients.id, clients.client_identifier, clients.description, " +
		"clients.enabled, clients.is_public, clients.client_credentials_enabled " +
		"FROM clients " +
		"INNER JOIN (" + roleHeldClientsSQL("$1", "$2") + ") AS held ON held.client_id = clients.id " +
		"ORDER BY clients.client_identifier ASC, clients.id ASC LIMIT $3 OFFSET $4",
	mssql: "SELECT clients.id, clients.client_identifier, clients.description, " +
		"clients.enabled, clients.is_public, clients.client_credentials_enabled " +
		"FROM clients " +
		"INNER JOIN (" + roleHeldClientsSQL("@p1", "@p2") + ") AS held ON held.client_id = clients.id " +
		"ORDER BY clients.client_identifier ASC, clients.id ASC OFFSET @p4 ROWS FETCH NEXT @p3 ROWS ONLY",
}

var countRoleClientHolders = statement{
	sqlite:   "SELECT count(*) FROM clients INNER JOIN (" + roleHeldClientsSQL("?", "?") + ") AS held ON held.client_id = clients.id",
	mysql:    "SELECT count(*) FROM clients INNER JOIN (" + roleHeldClientsSQL("?", "?") + ") AS held ON held.client_id = clients.id",
	postgres: "SELECT count(*) FROM clients INNER JOIN (" + roleHeldClientsSQL("$1", "$2") + ") AS held ON held.client_id = clients.id",
	mssql:    "SELECT count(*) FROM clients INNER JOIN (" + roleHeldClientsSQL("@p1", "@p2") + ") AS held ON held.client_id = clients.id",
}

func roleClientRoutesSQL(p1, p2, groupsTable, nullID, nullText string) string {
	return "SELECT routes.client_id, routes.route_kind, routes.group_id, routes.group_identifier FROM (" +
		"SELECT clients_roles.client_id AS client_id, 'direct' AS route_kind, " +
		nullID + " AS group_id, " + nullText + " AS group_identifier " +
		"FROM clients_roles WHERE clients_roles.role_id = " + p1 + " " +
		"UNION " +
		"SELECT clients_groups.client_id AS client_id, 'group' AS route_kind, " +
		groupsTable + ".id AS group_id, " + groupsTable + ".group_identifier AS group_identifier " +
		"FROM groups_roles " +
		"INNER JOIN clients_groups ON clients_groups.group_id = groups_roles.group_id " +
		"INNER JOIN " + groupsTable + " ON " + groupsTable + ".id = groups_roles.group_id " +
		"WHERE groups_roles.role_id = " + p2 +
		") AS routes WHERE "
}

var selectRoleClientRoutesWhere = statement{
	sqlite:   roleClientRoutesSQL("?", "?", `"groups"`, "NULL", "NULL"),
	mysql:    roleClientRoutesSQL("?", "?", "`groups`", "NULL", "NULL"),
	postgres: roleClientRoutesSQL("$1", "$2", `"groups"`, "CAST(NULL AS BIGINT)", "CAST(NULL AS TEXT)"),
	mssql:    roleClientRoutesSQL("@p1", "@p2", `"groups"`, "CAST(NULL AS BIGINT)", "CAST(NULL AS NVARCHAR(40))"),
}

func scanUserAndGroupHolderHeader(row rowScanner, h *record.Holder) error {
	var kind string
	var subject, email, username, givenName, middleName, familyName, groupIdentifier, description sql.NullString
	var enabled bool
	if err := row.Scan(
		&kind,
		&h.ID,
		&subject, &email,
		&username,
		&givenName,
		&middleName,
		&familyName,
		&groupIdentifier,
		&description,
		&enabled,
	); err != nil {
		return err
	}
	h.Kind = record.HolderKind(kind)
	if h.Kind == record.HolderKindUser {
		h.Subject = subject.String
		h.Email = email.String
		h.Username = username.String
		h.GivenName = givenName.String
		h.MiddleName = middleName.String
		h.FamilyName = familyName.String
		h.Enabled = enabled
	} else {
		h.GroupIdentifier = groupIdentifier.String
		h.Description = description.String
	}
	return nil
}

func scanClientHolderHeader(row rowScanner, h *record.Holder) error {
	var description sql.NullString
	if err := row.Scan(
		&h.ID,
		&h.ClientIdentifier,
		&description,
		&h.Enabled,
		&h.IsPublic,
		&h.ClientCredentialsEnabled,
	); err != nil {
		return err
	}
	h.Kind = record.HolderKindClient
	h.Description = description.String
	return nil
}

type scannedHolderGroupRoute struct {
	holderID int64
	route    record.PermissionRoute
}

func scanHolderGroupRouteRow(row rowScanner, out *scannedHolderGroupRoute) error {
	var kind string
	var groupID sql.NullInt64
	var groupIdentifier sql.NullString
	if err := row.Scan(&out.holderID, &kind, &groupID, &groupIdentifier); err != nil {
		return err
	}
	out.route = record.PermissionRoute{
		Kind:            record.PermissionRouteKind(kind),
		GroupID:         groupID.Int64,
		GroupIdentifier: groupIdentifier.String,
	}
	return nil
}

// GetRoleUserAndGroupHoldersPaginated returns one page of distinct users and groups holding
// roleID with all of their distinct routes, plus the combined total user and group count (#1121).
func (d *Database) GetRoleUserAndGroupHoldersPaginated(ctx context.Context, tx *sql.Tx, roleID int64, page int, pageSize int) ([]record.Holder, int, error) {
	if roleID <= 0 {
		return nil, 0, errs.New("role id must be greater than 0")
	}
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 10
	}

	holders, err := queryAll(ctx, d, tx, nil, selectRoleUserAndGroupHoldersPage.text(d.Dialect),
		[]any{roleID, roleID, roleID, pageSize, PageOffset(page, pageSize)},
		scanUserAndGroupHolderHeader, "role user and group holder")
	if err != nil {
		return nil, 0, err
	}

	total, err := d.queryCount(ctx, tx, countRoleUserAndGroupHolders.text(d.Dialect), roleID, roleID, roleID)
	if err != nil {
		return nil, 0, err
	}

	if len(holders) == 0 {
		return holders, total, nil
	}

	var userIDs []int64
	for _, h := range holders {
		if h.Kind == record.HolderKindUser {
			userIDs = append(userIDs, h.ID)
		}
	}

	routesByUser := make(map[int64][]record.PermissionRoute, len(userIDs))
	if len(userIDs) > 0 {
		err = forEachIDBatch(userIDs, func(batch []int64) error {
			query := selectRoleUserRoutesWhere.text(d.Dialect) +
				inList(d.Dialect, "routes.user_id", 3, len(batch))
			args := make([]any, 0, 2+len(batch))
			args = append(args, roleID, roleID)
			args = append(args, int64Args(batch)...)

			scanned, qErr := queryAll(ctx, d, tx, nil, query, args, scanHolderGroupRouteRow, "role user holder route")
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

	out := make([]record.Holder, 0, len(holders))
	for _, h := range holders {
		if h.Kind == record.HolderKindGroup {
			h.Routes = []record.PermissionRoute{{Kind: record.PermissionRouteKindDirect}}
			out = append(out, h)
			continue
		}
		routes := routesByUser[h.ID]
		if len(routes) == 0 {
			continue
		}
		sortPermissionRoutes(routes)
		h.Routes = routes
		out = append(out, h)
	}

	return out, total, nil
}

// GetRoleClientHoldersPaginated returns one page of distinct clients holding roleID with all of
// their distinct routes, plus the total distinct client count (#1121).
func (d *Database) GetRoleClientHoldersPaginated(ctx context.Context, tx *sql.Tx, roleID int64, page int, pageSize int) ([]record.Holder, int, error) {
	if roleID <= 0 {
		return nil, 0, errs.New("role id must be greater than 0")
	}
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 10
	}

	holders, err := queryAll(ctx, d, tx, nil, selectRoleClientHoldersPage.text(d.Dialect),
		[]any{roleID, roleID, pageSize, PageOffset(page, pageSize)},
		scanClientHolderHeader, "role client holder")
	if err != nil {
		return nil, 0, err
	}

	total, err := d.queryCount(ctx, tx, countRoleClientHolders.text(d.Dialect), roleID, roleID)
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
		query := selectRoleClientRoutesWhere.text(d.Dialect) +
			inList(d.Dialect, "routes.client_id", 3, len(batch))
		args := make([]any, 0, 2+len(batch))
		args = append(args, roleID, roleID)
		args = append(args, int64Args(batch)...)

		scanned, qErr := queryAll(ctx, d, tx, nil, query, args, scanHolderGroupRouteRow, "role client holder route")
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
