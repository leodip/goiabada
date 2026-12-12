package commondb

import (
	"cmp"
	"context"
	"database/sql"
	"slices"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
)

// userHeldPermissionIDsSQL builds the 4-branch UNION of distinct permission IDs held by one user
// directly, through a direct role, through a group's own permission, or through a group's role.
func userHeldPermissionIDsSQL(p1, p2, p3, p4 string) string {
	return "SELECT users_permissions.permission_id FROM users_permissions WHERE users_permissions.user_id = " + p1 + " " +
		"UNION " +
		"SELECT roles_permissions.permission_id FROM users_roles " +
		"INNER JOIN roles_permissions ON roles_permissions.role_id = users_roles.role_id " +
		"WHERE users_roles.user_id = " + p2 + " " +
		"UNION " +
		"SELECT groups_permissions.permission_id FROM users_groups " +
		"INNER JOIN groups_permissions ON groups_permissions.group_id = users_groups.group_id " +
		"WHERE users_groups.user_id = " + p3 + " " +
		"UNION " +
		"SELECT roles_permissions.permission_id FROM users_groups " +
		"INNER JOIN groups_roles ON groups_roles.group_id = users_groups.group_id " +
		"INNER JOIN roles_permissions ON roles_permissions.role_id = groups_roles.role_id " +
		"WHERE users_groups.user_id = " + p4
}

// selectUserEffectivePermissionsPage reads one page of distinct permissions held by a user,
// ordered by resource identifier, permission identifier, and permission ID (#1121).
var selectUserEffectivePermissionsPage = statement{
	sqlite: "SELECT permissions.id, permissions.permission_identifier, permissions.description, " +
		"permissions.resource_id, resources.resource_identifier " +
		"FROM permissions " +
		"INNER JOIN (" + userHeldPermissionIDsSQL("?", "?", "?", "?") + ") AS held ON held.permission_id = permissions.id " +
		"INNER JOIN resources ON resources.id = permissions.resource_id " +
		"ORDER BY resources.resource_identifier ASC, permissions.permission_identifier ASC, permissions.id ASC " +
		"LIMIT ? OFFSET ?",
	mysql: "SELECT permissions.id, permissions.permission_identifier, permissions.description, " +
		"permissions.resource_id, resources.resource_identifier " +
		"FROM permissions " +
		"INNER JOIN (" + userHeldPermissionIDsSQL("?", "?", "?", "?") + ") AS held ON held.permission_id = permissions.id " +
		"INNER JOIN resources ON resources.id = permissions.resource_id " +
		"ORDER BY resources.resource_identifier ASC, permissions.permission_identifier ASC, permissions.id ASC " +
		"LIMIT ? OFFSET ?",
	postgres: "SELECT permissions.id, permissions.permission_identifier, permissions.description, " +
		"permissions.resource_id, resources.resource_identifier " +
		"FROM permissions " +
		"INNER JOIN (" + userHeldPermissionIDsSQL("$1", "$2", "$3", "$4") + ") AS held ON held.permission_id = permissions.id " +
		"INNER JOIN resources ON resources.id = permissions.resource_id " +
		"ORDER BY resources.resource_identifier ASC, permissions.permission_identifier ASC, permissions.id ASC " +
		"LIMIT $5 OFFSET $6",
	mssql: "SELECT permissions.id, permissions.permission_identifier, permissions.description, " +
		"permissions.resource_id, resources.resource_identifier " +
		"FROM permissions " +
		"INNER JOIN (" + userHeldPermissionIDsSQL("@p1", "@p2", "@p3", "@p4") + ") AS held ON held.permission_id = permissions.id " +
		"INNER JOIN resources ON resources.id = permissions.resource_id " +
		"ORDER BY resources.resource_identifier ASC, permissions.permission_identifier ASC, permissions.id ASC " +
		"OFFSET @p6 ROWS FETCH NEXT @p5 ROWS ONLY",
}

// countUserEffectivePermissions counts the distinct permissions selectUserEffectivePermissionsPage
// pages over (#1121).
var countUserEffectivePermissions = statement{
	sqlite: "SELECT count(*) FROM permissions " +
		"INNER JOIN (" + userHeldPermissionIDsSQL("?", "?", "?", "?") + ") AS held ON held.permission_id = permissions.id " +
		"INNER JOIN resources ON resources.id = permissions.resource_id",
	mysql: "SELECT count(*) FROM permissions " +
		"INNER JOIN (" + userHeldPermissionIDsSQL("?", "?", "?", "?") + ") AS held ON held.permission_id = permissions.id " +
		"INNER JOIN resources ON resources.id = permissions.resource_id",
	postgres: "SELECT count(*) FROM permissions " +
		"INNER JOIN (" + userHeldPermissionIDsSQL("$1", "$2", "$3", "$4") + ") AS held ON held.permission_id = permissions.id " +
		"INNER JOIN resources ON resources.id = permissions.resource_id",
	mssql: "SELECT count(*) FROM permissions " +
		"INNER JOIN (" + userHeldPermissionIDsSQL("@p1", "@p2", "@p3", "@p4") + ") AS held ON held.permission_id = permissions.id " +
		"INNER JOIN resources ON resources.id = permissions.resource_id",
}

// userEffectivePermissionRoutesSQL builds the 4-branch UNION of distinct routes for one user,
// completed by a WHERE routes.permission_id IN (...) predicate on the outer query (#1121).
func userEffectivePermissionRoutesSQL(p1, p2, p3, p4, groupsTable, nullID, nullText string) string {
	return "SELECT routes.permission_id, routes.route_kind, routes.role_id, routes.role_identifier, " +
		"routes.group_id, routes.group_identifier FROM (" +
		"SELECT users_permissions.permission_id, 'direct' AS route_kind, " +
		nullID + " AS role_id, " + nullText + " AS role_identifier, " +
		nullID + " AS group_id, " + nullText + " AS group_identifier " +
		"FROM users_permissions WHERE users_permissions.user_id = " + p1 + " " +
		"UNION " +
		"SELECT roles_permissions.permission_id, 'role' AS route_kind, " +
		"roles.id AS role_id, roles.role_identifier AS role_identifier, " +
		nullID + " AS group_id, " + nullText + " AS group_identifier " +
		"FROM users_roles " +
		"INNER JOIN roles ON roles.id = users_roles.role_id " +
		"INNER JOIN roles_permissions ON roles_permissions.role_id = users_roles.role_id " +
		"WHERE users_roles.user_id = " + p2 + " " +
		"UNION " +
		"SELECT groups_permissions.permission_id, 'group' AS route_kind, " +
		nullID + " AS role_id, " + nullText + " AS role_identifier, " +
		groupsTable + ".id AS group_id, " + groupsTable + ".group_identifier AS group_identifier " +
		"FROM users_groups " +
		"INNER JOIN " + groupsTable + " ON " + groupsTable + ".id = users_groups.group_id " +
		"INNER JOIN groups_permissions ON groups_permissions.group_id = users_groups.group_id " +
		"WHERE users_groups.user_id = " + p3 + " " +
		"UNION " +
		"SELECT roles_permissions.permission_id, 'group_role' AS route_kind, " +
		"roles.id AS role_id, roles.role_identifier AS role_identifier, " +
		groupsTable + ".id AS group_id, " + groupsTable + ".group_identifier AS group_identifier " +
		"FROM users_groups " +
		"INNER JOIN " + groupsTable + " ON " + groupsTable + ".id = users_groups.group_id " +
		"INNER JOIN groups_roles ON groups_roles.group_id = users_groups.group_id " +
		"INNER JOIN roles ON roles.id = groups_roles.role_id " +
		"INNER JOIN roles_permissions ON roles_permissions.role_id = groups_roles.role_id " +
		"WHERE users_groups.user_id = " + p4 +
		") AS routes WHERE "
}

var selectUserEffectivePermissionRoutesWhere = statement{
	sqlite:   userEffectivePermissionRoutesSQL("?", "?", "?", "?", `"groups"`, "NULL", "NULL"),
	mysql:    userEffectivePermissionRoutesSQL("?", "?", "?", "?", "`groups`", "NULL", "NULL"),
	postgres: userEffectivePermissionRoutesSQL("$1", "$2", "$3", "$4", `"groups"`, "CAST(NULL AS BIGINT)", "CAST(NULL AS TEXT)"),
	mssql:    userEffectivePermissionRoutesSQL("@p1", "@p2", "@p3", "@p4", `"groups"`, "CAST(NULL AS BIGINT)", "CAST(NULL AS NVARCHAR(40))"),
}

func scanEffectivePermissionHeader(row rowScanner, p *record.EffectivePermission) error {
	return row.Scan(
		&p.ID,
		&p.PermissionIdentifier,
		&p.Description,
		&p.ResourceID,
		&p.ResourceIdentifier,
	)
}

type scannedPermissionRoute struct {
	permissionID int64
	route        record.PermissionRoute
}

func scanPermissionRouteRow(row rowScanner, out *scannedPermissionRoute) error {
	var kind string
	var roleID sql.NullInt64
	var roleIdentifier sql.NullString
	var groupID sql.NullInt64
	var groupIdentifier sql.NullString
	if err := row.Scan(&out.permissionID, &kind, &roleID, &roleIdentifier, &groupID, &groupIdentifier); err != nil {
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

func permissionRouteKindRank(kind record.PermissionRouteKind) int {
	switch kind {
	case record.PermissionRouteKindDirect:
		return 0
	case record.PermissionRouteKindRole:
		return 1
	case record.PermissionRouteKindGroup:
		return 2
	case record.PermissionRouteKindGroupRole:
		return 3
	default:
		return 4
	}
}

// sortPermissionRoutes orders routes deterministically across all database engines:
// direct, then role, then group, then group_role, breaking ties by named intermediaries and IDs.
func sortPermissionRoutes(routes []record.PermissionRoute) {
	slices.SortFunc(routes, func(a, b record.PermissionRoute) int {
		if c := cmp.Compare(permissionRouteKindRank(a.Kind), permissionRouteKindRank(b.Kind)); c != 0 {
			return c
		}
		if c := cmp.Compare(a.RoleIdentifier, b.RoleIdentifier); c != 0 {
			return c
		}
		if c := cmp.Compare(a.RoleID, b.RoleID); c != 0 {
			return c
		}
		if c := cmp.Compare(a.GroupIdentifier, b.GroupIdentifier); c != 0 {
			return c
		}
		return cmp.Compare(a.GroupID, b.GroupID)
	})
}

// GetUserEffectivePermissionsPaginated returns one page of distinct permissions held by userID
// with all of their distinct routes, plus the total distinct permission count (#1121).
func (d *Database) GetUserEffectivePermissionsPaginated(ctx context.Context, tx *sql.Tx, userID int64, page int, pageSize int) ([]record.EffectivePermission, int, error) {
	if userID <= 0 {
		return nil, 0, errs.New("user id must be greater than 0")
	}
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 10
	}

	perms, err := queryAll(ctx, d, tx, nil, selectUserEffectivePermissionsPage.text(d.Dialect),
		[]any{userID, userID, userID, userID, pageSize, PageOffset(page, pageSize)},
		scanEffectivePermissionHeader, "user effective permission")
	if err != nil {
		return nil, 0, err
	}

	total, err := d.queryCount(ctx, tx, countUserEffectivePermissions.text(d.Dialect),
		userID, userID, userID, userID)
	if err != nil {
		return nil, 0, err
	}

	if len(perms) == 0 {
		return perms, total, nil
	}

	permIDs := make([]int64, len(perms))
	for i, p := range perms {
		permIDs[i] = p.ID
	}

	routesByPerm := make(map[int64][]record.PermissionRoute, len(perms))
	err = forEachIDBatch(permIDs, func(batch []int64) error {
		query := selectUserEffectivePermissionRoutesWhere.text(d.Dialect) +
			inList(d.Dialect, "routes.permission_id", 5, len(batch))
		args := make([]any, 0, 4+len(batch))
		args = append(args, userID, userID, userID, userID)
		args = append(args, int64Args(batch)...)

		scanned, qErr := queryAll(ctx, d, tx, nil, query, args, scanPermissionRouteRow, "user effective permission route")
		if qErr != nil {
			return qErr
		}
		for _, row := range scanned {
			routesByPerm[row.permissionID] = append(routesByPerm[row.permissionID], row.route)
		}
		return nil
	})
	if err != nil {
		return nil, 0, err
	}

	out := make([]record.EffectivePermission, 0, len(perms))
	for _, p := range perms {
		routes := routesByPerm[p.ID]
		if len(routes) == 0 {
			continue
		}
		sortPermissionRoutes(routes)
		p.Routes = routes
		out = append(out, p)
	}

	return out, total, nil
}
