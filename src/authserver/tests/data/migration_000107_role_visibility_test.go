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

const (
	beforeRoleVisibility000107 = 106
	roleVisibility000107       = 107
)

// TestMigration000107_RoleVisibility holds migration 000107 (#1119 decisions 9, 10 and 11) on all
// four engines:
//
//   - roles.visible_to_all_clients is absent at 000106 and roles_visible_clients does not exist;
//   - migrating from 000106 to 000107 adds visible_to_all_clients (NOT NULL, default true, named
//     constraint df_roles_visible_to_all_clients on SQL Server) and roles_visible_clients with
//     unique (role_id, client_id), non-unique client_id index, and ON DELETE CASCADE foreign keys
//     on both role_id and client_id;
//   - existing roles (ordinary with mixed switches and standard admin roles with both switches off)
//     start visible to all clients while preserving their token switches, permissions, and user,
//     group and client holder assignments;
//   - new SQL inserts omitting visible_to_all_clients default to true, explicit false persists,
//     duplicate (role_id, client_id) pairs are refused, visibility rows are independent of
//     clients_roles, deleting a role removes only its visibility rows, and deleting a client
//     removes it across roles while leaving an emptied restricted role restricted.
func TestMigration000107_RoleVisibility(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newIsolatedDB(t)

	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeRoleVisibility000107),
		"migrate to %06d on %s", beforeRoleVisibility000107, dbType())

	beforeTables := listTables(t, h)
	assert.NotContains(t, beforeTables, "roles_visible_clients",
		"roles_visible_clients must not exist at 000106 on %s", dbType())
	rolesBefore := schemadump.TableShape(dumpTable(t, h, "roles"))
	_, hasColBefore := rolesBefore.Column("visible_to_all_clients")
	assert.Falsef(t, hasColBefore, "roles.visible_to_all_clients must not exist at 000106 on %s", dbType())

	// Seed pre-upgrade state at 000106: ordinary roles with distinct switch states, an operator
	// role taking a standard name with switches on, standard admin roles with switches off,
	// permissions, and user/group/client assignments.
	resID := seedResource(t, h, "m000107-api", "Migration 000107 API")
	permID := seedPermission(t, h, resID, "approve", "Approve")

	bothOnRoleID := seedRole000106(t, h, "authserver-user-administrator", "Operator role taking a standard name", true, true)
	idOnlyRoleID := seedRole000106(t, h, "id-only", "ID only", true, false)
	accessOnlyRoleID := seedRole000106(t, h, "access-only", "Access only", false, true)
	bothOffRoleID := seedRole000106(t, h, "authserver-administrator", "Standard admin", false, false)

	userID := seedUser(t, h, userSeed{Enabled: true})
	groupID := seedGroup(t, h, "m000107-grp", "Group")
	clientA := seedClient(t, h, "m000107-payroll")
	clientB := seedClient(t, h, "m000107-blog")

	execJoinInsert000104(t, h, "roles_permissions", "role_id", "permission_id", bothOnRoleID, permID)
	execJoinInsert000104(t, h, "users_roles", "user_id", "role_id", userID, bothOnRoleID)
	execJoinInsert000104(t, h, "groups_roles", "group_id", "role_id", groupID, idOnlyRoleID)
	execJoinInsert000104(t, h, "clients_roles", "client_id", "role_id", clientA, accessOnlyRoleID)

	// Apply 000107.
	require.NoErrorf(t, h.Migrator.Migrate(ctx, roleVisibility000107),
		"apply %06d on %s", roleVisibility000107, dbType())

	assert.ElementsMatchf(t, append(append([]string{}, beforeTables...), "roles_visible_clients"), listTables(t, h),
		"000107 must add roles_visible_clients and no other table on %s", dbType())
	assertRowCount000104(t, h, "roles_visible_clients", 0)

	assertRoleVisibilityShape000107(t, h, len(rolesBefore.Columns))

	// Existing roles keep their exact token switches and default to visible_to_all_clients = true.
	for _, want := range []struct {
		id       int64
		inID     bool
		inAccess bool
	}{
		{bothOnRoleID, true, true},
		{idOnlyRoleID, true, false},
		{accessOnlyRoleID, false, true},
		{bothOffRoleID, false, false},
	} {
		var inID, inAccess, visibleAll bool
		require.NoError(t, h.SQL.QueryRowContext(ctx,
			"SELECT include_in_id_token, include_in_access_token, visible_to_all_clients FROM roles WHERE id = "+seedBindAt(1),
			want.id).Scan(&inID, &inAccess, &visibleAll))
		assert.Equal(t, want.inID, inID, "include_in_id_token preserved for role %d on %s", want.id, dbType())
		assert.Equal(t, want.inAccess, inAccess, "include_in_access_token preserved for role %d on %s", want.id, dbType())
		assert.Truef(t, visibleAll, "existing role %d must start visible_to_all_clients = true on %s", want.id, dbType())
	}

	// Existing permissions and holder assignments survive untouched.
	assertRowCount000104(t, h, "roles_permissions", 1)
	assertRowCount000104(t, h, "users_roles", 1)
	assertRowCount000104(t, h, "groups_roles", 1)
	assertRowCount000104(t, h, "clients_roles", 1)

	// New row omitting visible_to_all_clients defaults to true; explicit false persists.
	defaultRoleID := insertRoleDefaults000104(t, h, "m000107-default")
	var defaultVisible bool
	require.NoError(t, h.SQL.QueryRowContext(ctx,
		"SELECT visible_to_all_clients FROM roles WHERE id = "+seedBindAt(1), defaultRoleID).Scan(&defaultVisible))
	assert.Truef(t, defaultVisible, "new role omitting visible_to_all_clients must default to true on %s", dbType())

	_, err := h.SQL.ExecContext(ctx,
		"INSERT INTO roles (role_identifier, visible_to_all_clients) VALUES ("+seedBinds(2)+")",
		"m000107-restricted", false)
	require.NoError(t, err, "insert role with explicit visible_to_all_clients = false")
	restrictedRoleID := seedIDByIdentifier(t, h, "roles", "role_identifier", "m000107-restricted")
	var restrictedVisible bool
	require.NoError(t, h.SQL.QueryRowContext(ctx,
		"SELECT visible_to_all_clients FROM roles WHERE id = "+seedBindAt(1), restrictedRoleID).Scan(&restrictedVisible))
	assert.Falsef(t, restrictedVisible, "explicit visible_to_all_clients = false must persist on %s", dbType())

	// Second restricted role to test multi-role client deletion and empty restricted list.
	_, err = h.SQL.ExecContext(ctx,
		"INSERT INTO roles (role_identifier, visible_to_all_clients) VALUES ("+seedBinds(2)+")",
		"m000107-sole-client", false)
	require.NoError(t, err)
	soleClientRoleID := seedIDByIdentifier(t, h, "roles", "role_identifier", "m000107-sole-client")

	// Unique pair enforcement and independence from clients_roles.
	execJoinInsert000104(t, h, "roles_visible_clients", "role_id", "client_id", restrictedRoleID, clientA)
	execJoinInsert000104(t, h, "roles_visible_clients", "role_id", "client_id", restrictedRoleID, clientB)
	execJoinInsert000104(t, h, "roles_visible_clients", "role_id", "client_id", soleClientRoleID, clientA)

	_, dupErr := h.SQL.ExecContext(ctx, fmt.Sprintf(
		"INSERT INTO roles_visible_clients (role_id, client_id) VALUES (%d, %d)", restrictedRoleID, clientA))
	assertUniqueRefusal(t, dupErr, "roles_visible_clients.role_id, roles_visible_clients.client_id",
		"idx_roles_visible_clients_role_id_client_id", "duplicate roles_visible_clients pair must be refused")

	// Adding visibility links creates no direct holder assignment in clients_roles.
	var restrictedHolders int
	require.NoError(t, h.SQL.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM clients_roles WHERE role_id = "+seedBindAt(1), restrictedRoleID).Scan(&restrictedHolders))
	assert.Zero(t, restrictedHolders, "visibility links must never create clients_roles rows")

	// Deleting clientA removes it from both roles' visibility lists, leaves clientB on
	// restrictedRoleID, and leaves soleClientRoleID empty AND still restricted (visible_to_all_clients = false).
	_, err = h.SQL.ExecContext(ctx, "DELETE FROM clients WHERE id = "+seedBindAt(1), clientA)
	require.NoError(t, err, "delete clientA")

	var remainingForRestricted, remainingForSole int
	require.NoError(t, h.SQL.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM roles_visible_clients WHERE role_id = "+seedBindAt(1), restrictedRoleID).Scan(&remainingForRestricted))
	assert.Equal(t, 1, remainingForRestricted, "unrelated clientB visibility row must survive clientA deletion")
	require.NoError(t, h.SQL.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM roles_visible_clients WHERE role_id = "+seedBindAt(1), soleClientRoleID).Scan(&remainingForSole))
	assert.Zero(t, remainingForSole, "last selected client disappearing leaves empty list")

	var soleVisibleAfter bool
	require.NoError(t, h.SQL.QueryRowContext(ctx,
		"SELECT visible_to_all_clients FROM roles WHERE id = "+seedBindAt(1), soleClientRoleID).Scan(&soleVisibleAfter))
	assert.Falsef(t, soleVisibleAfter, "an emptied restricted role must stay restricted on %s", dbType())

	// Deleting restrictedRoleID removes its remaining visibility row and keeps clientB.
	_, err = h.SQL.ExecContext(ctx, "DELETE FROM roles WHERE id = "+seedBindAt(1), restrictedRoleID)
	require.NoError(t, err, "delete restrictedRoleID")
	assertRowCount000104(t, h, "roles_visible_clients", 0)
	var clientBCount int
	require.NoError(t, h.SQL.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM clients WHERE id = "+seedBindAt(1), clientB).Scan(&clientBCount))
	assert.Equal(t, 1, clientBCount, "deleting a role must not delete its visible clients")
}

func assertRoleVisibilityShape000107(t *testing.T, h *isolatedDB, roleColumnsBefore int) {
	t.Helper()
	engine := dbType()

	idType := map[data.Dialect]string{
		data.MySQL: "bigint unsigned", data.Postgres: "bigint", data.MSSQL: "bigint", data.SQLite: "INTEGER",
	}[engine]
	createdAtType := map[data.Dialect]string{
		data.MySQL: "datetime(6)", data.Postgres: "timestamp(6) without time zone", data.MSSQL: "datetime2(6)", data.SQLite: "DATETIME",
	}[engine]

	rolesTable := schemadump.TableShape(dumpTable(t, h, "roles"))
	assert.Len(t, rolesTable.Columns, roleColumnsBefore+1, "roles gains one column on %s", engine)

	visCol, ok := rolesTable.Column("visible_to_all_clients")
	require.Truef(t, ok, "roles.visible_to_all_clients must exist on %s", engine)
	assert.Falsef(t, visCol.Nullable, "roles.visible_to_all_clients must be NOT NULL on %s", engine)
	assert.Truef(t, visCol.HasDefault, "roles.visible_to_all_clients must carry a default on %s", engine)
	assert.Equalf(t, keepSignedInType000103(), visCol.Type, "roles.visible_to_all_clients type on %s", engine)
	if engine == data.MSSQL {
		assert.Equal(t, "df_roles_visible_to_all_clients", visCol.DefaultName)
	}

	shape := dumpTable(t, h, "roles_visible_clients")
	assert.Len(t, shape.Columns, 4, "roles_visible_clients has id, created_at, role_id, client_id on %s", engine)

	idCol := shape.column(t, "id")
	assert.Equal(t, idType, idCol.Type)
	assert.True(t, idCol.Generated)

	assert.Equal(t, createdAtType, shape.column(t, "created_at").Type)

	for _, colName := range []string{"role_id", "client_id"} {
		col := shape.column(t, colName)
		assert.Equal(t, idType, col.Type, "%s type on %s", colName, engine)
		assert.False(t, col.Nullable, "%s is NOT NULL on %s", colName, engine)
	}

	assert.Len(t, shape.ForeignKeys, 2, "roles_visible_clients carries two foreign keys on %s", engine)
	assert.Equal(t,
		foreignKeyShape{Column: "role_id", RefTable: "roles", RefColumn: "id", OnDelete: "CASCADE"},
		shape.foreignKey(t, "role_id"),
		"roles_visible_clients.role_id foreign key on %s", engine)
	assert.Equal(t,
		foreignKeyShape{Column: "client_id", RefTable: "clients", RefColumn: "id", OnDelete: "CASCADE"},
		shape.foreignKey(t, "client_id"),
		"roles_visible_clients.client_id foreign key on %s", engine)

	pairIdx := shape.index("idx_roles_visible_clients_role_id_client_id")
	require.Truef(t, pairIdx.Exists, "idx_roles_visible_clients_role_id_client_id must exist on %s", engine)
	assert.True(t, pairIdx.Unique)
	assert.Equal(t, []string{"role_id", "client_id"}, pairIdx.Columns)
	assert.NotEqual(t, schemadump.OriginPrimaryKey, pairIdx.Origin)

	clientIdx := shape.index("idx_roles_visible_clients_client_id")
	require.Truef(t, clientIdx.Exists, "idx_roles_visible_clients_client_id must exist on %s", engine)
	assert.False(t, clientIdx.Unique)
	assert.Equal(t, []string{"client_id"}, clientIdx.Columns)
}
