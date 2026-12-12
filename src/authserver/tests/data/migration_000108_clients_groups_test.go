package datatests

import (
	"context"
	"fmt"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/data/migrator"
	"github.com/leodip/goiabada/authserver/internal/data/schemadump"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	beforeClientsGroups000108 = 107
	clientsGroups000108       = 108
)

// TestMigration000108_ClientsGroups holds migration 000108 (#1120 decision 2) on all four engines:
//
//   - clients_groups does not exist at 000107;
//   - migrating from 000107 to 000108 adds clients_groups and no other table, with id, created_at,
//     updated_at, client_id (NOT NULL), group_id (NOT NULL), unique (client_id, group_id),
//     non-unique client_id and group_id indexes, and ON DELETE CASCADE foreign keys on both
//     client_id and group_id;
//   - existing users, groups, clients, users_groups, clients_roles and groups_roles survive
//     untouched and clients_groups starts empty (no inferred memberships);
//   - duplicate (client_id, group_id) pairs are refused, deleting a client removes only its
//     memberships while keeping its groups and other clients' memberships, and deleting a group
//     removes only its memberships while keeping its clients and other groups' memberships;
//   - stepping back to 000107 is refused with MissingDownError without changing the recorded
//     version or data.
func TestMigration000108_ClientsGroups(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newIsolatedDB(t)

	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeClientsGroups000108),
		"migrate to %06d on %s", beforeClientsGroups000108, dbType())

	beforeTables := listTables(t, h)
	assert.NotContains(t, beforeTables, "clients_groups",
		"clients_groups must not exist at 000107 on %s", dbType())

	// Seed pre-upgrade state at 000107: users, groups, clients, roles and existing links so the
	// migration is exercised on a populated database and must infer no client memberships.
	resID := seedResource(t, h, "m000108-api", "Migration 000108 API")
	permID := seedPermission(t, h, resID, "read", "Read")
	roleID := insertRoleDefaults000104(t, h, "m000108-role")
	userID := seedUser(t, h, userSeed{Enabled: true})
	groupA := seedGroup(t, h, "m000108-grp-a", "Group A")
	groupB := seedGroup(t, h, "m000108-grp-b", "Group B")
	clientA := seedClient(t, h, "m000108-client-a")
	clientB := seedClient(t, h, "m000108-client-b")

	execJoinInsert000104(t, h, "users_groups", "user_id", "group_id", userID, groupA)
	execJoinInsert000104(t, h, "groups_permissions", "group_id", "permission_id", groupA, permID)
	execJoinInsert000104(t, h, "clients_permissions", "client_id", "permission_id", clientA, permID)
	execJoinInsert000104(t, h, "clients_roles", "client_id", "role_id", clientA, roleID)
	execJoinInsert000104(t, h, "groups_roles", "group_id", "role_id", groupA, roleID)

	// Apply 000108.
	require.NoErrorf(t, h.Migrator.Migrate(ctx, clientsGroups000108),
		"apply %06d on %s", clientsGroups000108, dbType())

	assert.ElementsMatchf(t, append(append([]string{}, beforeTables...), "clients_groups"), listTables(t, h),
		"000108 must add clients_groups and no other table on %s", dbType())
	assertRowCount000104(t, h, "clients_groups", 0)

	// Existing rows survive untouched.
	assertRowCount000104(t, h, "users_groups", 1)
	assertRowCount000104(t, h, "groups_permissions", 1)
	assertRowCount000104(t, h, "clients_permissions", 1)
	assertRowCount000104(t, h, "clients_roles", 1)
	assertRowCount000104(t, h, "groups_roles", 1)

	assertClientsGroupsShape000108(t, h)

	// Insert memberships across both clients and both groups, then verify uniqueness.
	execJoinInsert000104(t, h, "clients_groups", "client_id", "group_id", clientA, groupA)
	execJoinInsert000104(t, h, "clients_groups", "client_id", "group_id", clientA, groupB)
	execJoinInsert000104(t, h, "clients_groups", "client_id", "group_id", clientB, groupA)
	execJoinInsert000104(t, h, "clients_groups", "client_id", "group_id", clientB, groupB)
	assertRowCount000104(t, h, "clients_groups", 4)

	_, dupErr := h.SQL.ExecContext(ctx, fmt.Sprintf(
		"INSERT INTO clients_groups (client_id, group_id) VALUES (%d, %d)", clientA, groupA))
	assertUniqueRefusal(t, dupErr, "clients_groups.client_id, clients_groups.group_id",
		"idx_clients_groups_client_id_group_id", "duplicate clients_groups pair must be refused")

	// Stepping back to 000107 is refused (no .down.sql at or below the new rollback floor)
	// and leaves version and data untouched.
	downErr := h.Migrator.Migrate(ctx, beforeClientsGroups000108)
	var missingDown migrator.MissingDownError
	require.ErrorAsf(t, downErr, &missingDown,
		"rolling back from 000108 to 000107 must fail with MissingDownError on %s", dbType())
	assert.Equal(t, clientsGroups000108, missingDown.Version)

	version, dirty, err := h.Migrator.Version(ctx)
	require.NoError(t, err)
	assert.Equal(t, clientsGroups000108, version)
	assert.False(t, dirty)
	assertRowCount000104(t, h, "clients_groups", 4)

	// Deleting clientA cascades only clientA's memberships; clientB's and both groups survive.
	_, err = h.SQL.ExecContext(ctx, "DELETE FROM clients WHERE id = "+seedBindAt(1), clientA)
	require.NoError(t, err, "delete clientA")
	assertRowCount000104(t, h, "clients_groups", 2)

	var clientACount, clientBCount int
	require.NoError(t, h.SQL.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM clients_groups WHERE client_id = "+seedBindAt(1), clientA).Scan(&clientACount))
	assert.Zero(t, clientACount, "deleted clientA must have no remaining clients_groups rows")
	require.NoError(t, h.SQL.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM clients_groups WHERE client_id = "+seedBindAt(1), clientB).Scan(&clientBCount))
	assert.Equal(t, 2, clientBCount, "clientB memberships must survive clientA deletion")

	// Deleting groupA cascades only groupA's remaining membership; clientB and groupB survive.
	_, err = h.SQL.ExecContext(ctx, "DELETE FROM "+quotedGroupsTable000108()+" WHERE id = "+seedBindAt(1), groupA)
	require.NoError(t, err, "delete groupA")
	assertRowCount000104(t, h, "clients_groups", 1)

	var remainingGroupID int64
	require.NoError(t, h.SQL.QueryRowContext(ctx,
		"SELECT group_id FROM clients_groups WHERE client_id = "+seedBindAt(1), clientB).Scan(&remainingGroupID))
	assert.Equal(t, groupB, remainingGroupID, "only clientB's membership in groupB must survive")

	var survivingClientB int
	require.NoError(t, h.SQL.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM clients WHERE id = "+seedBindAt(1), clientB).Scan(&survivingClientB))
	assert.Equal(t, 1, survivingClientB, "deleting a group must not delete its member clients")
}

func quotedGroupsTable000108() string {
	if dbType() == data.MySQL {
		return "`groups`"
	}
	return `"groups"`
}

func assertClientsGroupsShape000108(t *testing.T, h *isolatedDB) {
	t.Helper()
	engine := dbType()

	idType := map[data.Dialect]string{
		data.MySQL: "bigint unsigned", data.Postgres: "bigint", data.MSSQL: "bigint", data.SQLite: "INTEGER",
	}[engine]
	timestampType := map[data.Dialect]string{
		data.MySQL: "datetime(6)", data.Postgres: "timestamp(6) without time zone", data.MSSQL: "datetime2(6)", data.SQLite: "DATETIME",
	}[engine]

	shape := dumpTable(t, h, "clients_groups")
	assert.Len(t, shape.Columns, 5, "clients_groups has id, created_at, updated_at, client_id, group_id on %s", engine)

	idCol := shape.column(t, "id")
	assert.Equal(t, idType, idCol.Type)
	assert.True(t, idCol.Generated)

	for _, colName := range []string{"created_at", "updated_at"} {
		col := shape.column(t, colName)
		assert.Equal(t, timestampType, col.Type, "%s type on %s", colName, engine)
		assert.True(t, col.Nullable, "%s is nullable on %s", colName, engine)
	}

	for _, colName := range []string{"client_id", "group_id"} {
		col := shape.column(t, colName)
		assert.Equal(t, idType, col.Type, "%s type on %s", colName, engine)
		assert.False(t, col.Nullable, "%s is NOT NULL on %s", colName, engine)
	}

	assert.Len(t, shape.ForeignKeys, 2, "clients_groups carries two foreign keys on %s", engine)
	assert.Equal(t,
		foreignKeyShape{Column: "client_id", RefTable: "clients", RefColumn: "id", OnDelete: "CASCADE"},
		shape.foreignKey(t, "client_id"),
		"clients_groups.client_id foreign key on %s", engine)
	assert.Equal(t,
		foreignKeyShape{Column: "group_id", RefTable: "groups", RefColumn: "id", OnDelete: "CASCADE"},
		shape.foreignKey(t, "group_id"),
		"clients_groups.group_id foreign key on %s", engine)

	pairIdx := shape.index("idx_clients_groups_client_id_group_id")
	require.Truef(t, pairIdx.Exists, "idx_clients_groups_client_id_group_id must exist on %s", engine)
	assert.True(t, pairIdx.Unique)
	assert.Equal(t, []string{"client_id", "group_id"}, pairIdx.Columns)
	assert.NotEqual(t, schemadump.OriginPrimaryKey, pairIdx.Origin)

	clientIdx := shape.index("idx_clients_groups_client_id")
	require.Truef(t, clientIdx.Exists, "idx_clients_groups_client_id must exist on %s", engine)
	assert.False(t, clientIdx.Unique)
	assert.Equal(t, []string{"client_id"}, clientIdx.Columns)

	groupIdx := shape.index("idx_clients_groups_group_id")
	require.Truef(t, groupIdx.Exists, "idx_clients_groups_group_id must exist on %s", engine)
	assert.False(t, groupIdx.Unique)
	assert.Equal(t, []string{"group_id"}, groupIdx.Columns)
}
