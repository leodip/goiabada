package datatests

import (
	"context"
	"fmt"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/data/schemadump"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The two versions migration 000104 sits between on all four engines.
const (
	beforeRoles000104 = 103
	roles000104       = 104
)

var roleTables000104 = []string{
	"roles",
	"roles_permissions",
	"users_roles",
	"clients_roles",
	"groups_roles",
}

type roleJoinSpec000104 struct {
	table      string
	firstCol   string
	firstRef   string
	secondCol  string
	secondRef  string
	uniqueName string
}

var roleJoinSpecs000104 = []roleJoinSpec000104{
	{
		table:      "roles_permissions",
		firstCol:   "role_id",
		firstRef:   "roles",
		secondCol:  "permission_id",
		secondRef:  "permissions",
		uniqueName: "idx_roles_permissions_role_id_permission_id",
	},
	{
		table:      "users_roles",
		firstCol:   "user_id",
		firstRef:   "users",
		secondCol:  "role_id",
		secondRef:  "roles",
		uniqueName: "idx_users_roles_user_id_role_id",
	},
	{
		table:      "clients_roles",
		firstCol:   "client_id",
		firstRef:   "clients",
		secondCol:  "role_id",
		secondRef:  "roles",
		uniqueName: "idx_clients_roles_client_id_role_id",
	},
	{
		table:      "groups_roles",
		firstCol:   "group_id",
		firstRef:   "groups",
		secondCol:  "role_id",
		secondRef:  "roles",
		uniqueName: "idx_groups_roles_group_id_role_id",
	},
}

// TestMigration000104_Roles exercises the migration that adds the five roles tables (roles,
// roles_permissions, users_roles, clients_roles, groups_roles) on all four engines (#1116
// decisions 2 and 5).
//
// The properties:
//
//  1. None of the five tables exists at 000103.
//  2. Users, clients and groups seeded with permissions at 000103 keep their exact scopes after
//     migrating to 000104 (nothing is converted), and all five new tables start empty.
//  3. roles carries unique role_identifier, nullable description, and NOT NULL token switches
//     defaulting to true; each join table carries its unique pair index, idx_<table>_<column>
//     indexes on both join columns, and ON DELETE CASCADE foreign keys on both join columns.
//  4. Duplicate identifiers and duplicate join pairs are refused by their unique keys, and
//     deleting a role, permission, resource, user, client or group cascades away its join rows.
//
// Run per dialect via: ./run-tests.sh --type data --db <sqlite|mysql|postgres|mssql>
//
//	--run TestMigration000104_Roles
func TestMigration000104_Roles(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newIsolatedDB(t)

	// 1. Migrate straight to 000103 and verify none of the five tables exists yet.
	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeRoles000104),
		"migrate to %06d on %s", beforeRoles000104, dbType())
	beforeSchema := dumpSchema(t, h)
	for _, table := range roleTables000104 {
		_, exists := beforeSchema.Table(table)
		require.Falsef(t, exists, "%s must not exist at 000103 on %s", table, dbType())
	}

	// 2. Seed a user, a client and a group holding permissions at 000103 via SQL.
	resID := seedResource(t, h, "m000104-api", "Migration 000104 API")
	pDirectID := seedPermission(t, h, resID, "read", "Read")
	pGroupID := seedPermission(t, h, resID, "write", "Write")
	pClientID := seedPermission(t, h, resID, "sync", "Sync")

	userID := seedUser(t, h, userSeed{Enabled: true})
	groupID := seedGroup(t, h, "m000104-editors", "Editors")
	clientID := seedClient(t, h, "m000104-svc")

	seedUserPermission(t, h, userID, pDirectID)
	seedGroupPermission(t, h, groupID, pGroupID)
	_, err := h.SQL.ExecContext(ctx, fmt.Sprintf(
		"INSERT INTO users_groups (user_id, group_id) VALUES (%d, %d)", userID, groupID))
	require.NoError(t, err, "seed user group membership")
	seedClientPermission(t, h, clientID, pClientID)

	// Apply 000104.
	require.NoErrorf(t, h.Migrator.Migrate(ctx, roles000104),
		"apply %06d on %s", roles000104, dbType())

	// All five tables exist and are empty right after the upgrade.
	for _, table := range roleTables000104 {
		assertRowCount000104(t, h, table, 0)
	}

	// 3. Check the schema shape at 000104.
	assertRolesShape000104(t, h)

	// Advance to head before calling data-layer readers, so the test stays valid as later
	// migrations and data-layer changes land.
	migrateToHead000063(t, h)

	userScopes, err := h.DB.GetUserPermissionScopes(ctx, nil, userID)
	require.NoError(t, err)
	assert.ElementsMatchf(t, []string{"m000104-api:read", "m000104-api:write"}, userScopes,
		"user scopes must be unchanged after migrating to 000104 on %s", dbType())

	clientScopes, err := h.DB.GetClientPermissionScopes(ctx, nil, clientID)
	require.NoError(t, err)
	assert.ElementsMatchf(t, []string{"m000104-api:sync"}, clientScopes,
		"client scopes must be unchanged after migrating to 000104 on %s", dbType())

	groupPerms, err := h.DB.GetGroupPermissionsByGroupIDs(ctx, nil, []int64{groupID})
	require.NoError(t, err)
	require.Lenf(t, groupPerms, 1, "group must keep its own permission after migrating to 000104 on %s", dbType())
	assert.Equal(t, pGroupID, groupPerms[0].PermissionID)

	// 4. Exercise defaults, unique constraints, and cascading deletes on the new tables.
	roleID := insertRoleDefaults000104(t, h, "role-alpha")
	var inIDToken, inAccessToken bool
	require.NoError(t, h.SQL.QueryRowContext(ctx,
		"SELECT include_in_id_token, include_in_access_token FROM roles WHERE id = "+seedBindAt(1), roleID).
		Scan(&inIDToken, &inAccessToken))
	assert.Truef(t, inIDToken, "roles.include_in_id_token must default to true on %s", dbType())
	assert.Truef(t, inAccessToken, "roles.include_in_access_token must default to true on %s", dbType())

	// Duplicate role_identifier is refused.
	_, dupRoleErr := h.SQL.ExecContext(ctx,
		"INSERT INTO roles (role_identifier) VALUES ("+seedBindAt(1)+")", "role-alpha")
	assertUniqueRefusal(t, dupRoleErr, "roles.role_identifier", "idx_roles_role_identifier",
		"duplicate role_identifier must be refused")

	// Insert into each join table and verify duplicate pairs are refused.
	execJoinInsert000104(t, h, "roles_permissions", "role_id", "permission_id", roleID, pDirectID)
	_, dupErr := h.SQL.ExecContext(ctx, fmt.Sprintf(
		"INSERT INTO roles_permissions (role_id, permission_id) VALUES (%d, %d)", roleID, pDirectID))
	assertUniqueRefusal(t, dupErr, "roles_permissions.role_id, roles_permissions.permission_id",
		"idx_roles_permissions_role_id_permission_id", "duplicate roles_permissions pair must be refused")

	execJoinInsert000104(t, h, "users_roles", "user_id", "role_id", userID, roleID)
	_, dupErr = h.SQL.ExecContext(ctx, fmt.Sprintf(
		"INSERT INTO users_roles (user_id, role_id) VALUES (%d, %d)", userID, roleID))
	assertUniqueRefusal(t, dupErr, "users_roles.user_id, users_roles.role_id",
		"idx_users_roles_user_id_role_id", "duplicate users_roles pair must be refused")

	execJoinInsert000104(t, h, "clients_roles", "client_id", "role_id", clientID, roleID)
	_, dupErr = h.SQL.ExecContext(ctx, fmt.Sprintf(
		"INSERT INTO clients_roles (client_id, role_id) VALUES (%d, %d)", clientID, roleID))
	assertUniqueRefusal(t, dupErr, "clients_roles.client_id, clients_roles.role_id",
		"idx_clients_roles_client_id_role_id", "duplicate clients_roles pair must be refused")

	execJoinInsert000104(t, h, "groups_roles", "group_id", "role_id", groupID, roleID)
	_, dupErr = h.SQL.ExecContext(ctx, fmt.Sprintf(
		"INSERT INTO groups_roles (group_id, role_id) VALUES (%d, %d)", groupID, roleID))
	assertUniqueRefusal(t, dupErr, "groups_roles.group_id, groups_roles.role_id",
		"idx_groups_roles_group_id_role_id", "duplicate groups_roles pair must be refused")

	// Deleting the role cascades away its rows in all four join tables.
	_, err = h.SQL.ExecContext(ctx, "DELETE FROM roles WHERE id = "+seedBindAt(1), roleID)
	require.NoError(t, err, "delete role")
	for _, spec := range roleJoinSpecs000104 {
		assertRowCount000104(t, h, spec.table, 0)
	}

	// Deleting a permission, a resource, a user, a client or a group cascades away its join rows.
	role2ID := insertRoleDefaults000104(t, h, "role-beta")
	res2ID := seedResource(t, h, "m000104-res2", "Resource 2")
	pRes2ID := seedPermission(t, h, res2ID, "use", "Use")
	execJoinInsert000104(t, h, "roles_permissions", "role_id", "permission_id", role2ID, pDirectID)
	execJoinInsert000104(t, h, "roles_permissions", "role_id", "permission_id", role2ID, pRes2ID)
	execJoinInsert000104(t, h, "users_roles", "user_id", "role_id", userID, role2ID)
	execJoinInsert000104(t, h, "clients_roles", "client_id", "role_id", clientID, role2ID)
	execJoinInsert000104(t, h, "groups_roles", "group_id", "role_id", groupID, role2ID)

	_, err = h.SQL.ExecContext(ctx, "DELETE FROM permissions WHERE id = "+seedBindAt(1), pDirectID)
	require.NoError(t, err, "delete permission")
	assertRowCount000104(t, h, "roles_permissions", 1)

	_, err = h.SQL.ExecContext(ctx, "DELETE FROM resources WHERE id = "+seedBindAt(1), res2ID)
	require.NoError(t, err, "delete resource")
	assertRowCount000104(t, h, "roles_permissions", 0)

	_, err = h.SQL.ExecContext(ctx, "DELETE FROM users WHERE id = "+seedBindAt(1), userID)
	require.NoError(t, err, "delete user")
	assertRowCount000104(t, h, "users_roles", 0)

	_, err = h.SQL.ExecContext(ctx, "DELETE FROM clients WHERE id = "+seedBindAt(1), clientID)
	require.NoError(t, err, "delete client")
	assertRowCount000104(t, h, "clients_roles", 0)

	_, err = h.SQL.ExecContext(ctx, "DELETE FROM "+groupsTable()+" WHERE id = "+seedBindAt(1), groupID)
	require.NoError(t, err, "delete group")
	assertRowCount000104(t, h, "groups_roles", 0)
}

func assertRolesShape000104(t *testing.T, h *isolatedDB) {
	t.Helper()

	rolesTable := schemadump.TableShape(dumpTable(t, h, "roles"))
	identCol, ok := rolesTable.Column("role_identifier")
	require.Truef(t, ok, "roles.role_identifier must exist on %s", dbType())
	assert.Falsef(t, identCol.Nullable, "roles.role_identifier must be NOT NULL on %s", dbType())

	descCol, ok := rolesTable.Column("description")
	require.Truef(t, ok, "roles.description must exist on %s", dbType())
	assert.Truef(t, descCol.Nullable, "roles.description must be nullable on %s", dbType())

	for _, sw := range []struct {
		col         string
		defaultName string
	}{
		{"include_in_id_token", "df_roles_include_in_id_token"},
		{"include_in_access_token", "df_roles_include_in_access_token"},
	} {
		col, exists := rolesTable.Column(sw.col)
		require.Truef(t, exists, "roles.%s must exist on %s", sw.col, dbType())
		assert.Falsef(t, col.Nullable, "roles.%s must be NOT NULL on %s", sw.col, dbType())
		assert.Truef(t, col.HasDefault, "roles.%s must carry a default on %s", sw.col, dbType())
		assert.Equalf(t, keepSignedInType000103(), col.Type, "roles.%s type on %s", sw.col, dbType())
		if dbType() == data.MSSQL {
			assert.Equal(t, sw.defaultName, col.DefaultName)
		}
	}

	identIdx := describeIndex(t, h, "roles", "idx_roles_role_identifier")
	require.Truef(t, identIdx.Exists, "roles.idx_roles_role_identifier must exist on %s", dbType())
	assert.Truef(t, identIdx.Unique, "roles.idx_roles_role_identifier must be unique on %s", dbType())
	assert.Equal(t, []string{"role_identifier"}, identIdx.Columns)

	for _, spec := range roleJoinSpecs000104 {
		shape := dumpTable(t, h, spec.table)

		uniqueIdx := shape.index(spec.uniqueName)
		require.Truef(t, uniqueIdx.Exists, "%s.%s must exist on %s", spec.table, spec.uniqueName, dbType())
		assert.Truef(t, uniqueIdx.Unique, "%s.%s must be unique on %s", spec.table, spec.uniqueName, dbType())
		assert.Equal(t, []string{spec.firstCol, spec.secondCol}, uniqueIdx.Columns)

		for _, col := range []string{spec.firstCol, spec.secondCol} {
			idxName := fmt.Sprintf("idx_%s_%s", spec.table, col)
			idx := shape.index(idxName)
			require.Truef(t, idx.Exists, "%s.%s must exist on %s", spec.table, idxName, dbType())
			assert.Falsef(t, idx.Unique, "%s.%s must not be unique on %s", spec.table, idxName, dbType())
			assert.Equal(t, []string{col}, idx.Columns)
		}

		assert.Equal(t,
			foreignKeyShape{Column: spec.firstCol, RefTable: spec.firstRef, RefColumn: "id", OnDelete: "CASCADE"},
			shape.foreignKey(t, spec.firstCol),
			"%s.%s foreign key on %s", spec.table, spec.firstCol, dbType())
		assert.Equal(t,
			foreignKeyShape{Column: spec.secondCol, RefTable: spec.secondRef, RefColumn: "id", OnDelete: "CASCADE"},
			shape.foreignKey(t, spec.secondCol),
			"%s.%s foreign key on %s", spec.table, spec.secondCol, dbType())
	}
}

func assertRowCount000104(t *testing.T, h *isolatedDB, table string, want int) {
	t.Helper()
	var count int
	require.NoErrorf(t, h.SQL.QueryRowContext(context.Background(), "SELECT COUNT(*) FROM "+table).Scan(&count),
		"count rows in %s on %s", table, dbType())
	assert.Equalf(t, want, count, "row count in %s on %s", table, dbType())
}

func insertRoleDefaults000104(t *testing.T, h *isolatedDB, identifier string) int64 {
	t.Helper()
	_, err := h.SQL.ExecContext(context.Background(),
		"INSERT INTO roles (role_identifier) VALUES ("+seedBindAt(1)+")", identifier)
	require.NoErrorf(t, err, "insert role %s on %s", identifier, dbType())
	return seedIDByIdentifier(t, h, "roles", "role_identifier", identifier)
}

func execJoinInsert000104(t *testing.T, h *isolatedDB, table, col1, col2 string, id1, id2 int64) {
	t.Helper()
	_, err := h.SQL.ExecContext(context.Background(),
		fmt.Sprintf("INSERT INTO %s (%s, %s) VALUES (%d, %d)", table, col1, col2, id1, id2))
	require.NoErrorf(t, err, "insert (%d, %d) into %s on %s", id1, id2, table, dbType())
}
