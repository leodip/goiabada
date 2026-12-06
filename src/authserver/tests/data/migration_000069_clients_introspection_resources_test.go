package datatests

import (
	"context"
	"fmt"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/data/schemadump"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Migration 000069 (#676 decisions 5 and 14) creates clients_introspection_resources on all four
// engines, the link table between clients and the resources whose tokens each may introspect. This
// holds the migration to the claims its comments make, against an ISOLATED database of the
// configured dialect (see migration_testdb_helper_test.go):
//
//   - id is the key, created_at a microsecond datetime, client_id and resource_id NOT NULL with the
//     id columns' types;
//   - a client lists a resource once, so the pair is unique;
//   - each side's foreign key cascades, so deleting a client or a resource removes its links;
//   - nothing else in the schema changes.
//
// That the down migration drops the table and 000069 applies again is held by
// TestMigrationChain_EveryDownRestoresTheCatalog.
//
// Run per dialect via: ./run-tests.sh --type data --db <sqlite|mysql|postgres|mssql>
//
//	--run TestMigration000069_ClientsIntrospectionResources
func TestMigration000069_ClientsIntrospectionResources(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newIsolatedDB(t)

	require.NoError(t, h.Migrator.Migrate(ctx, 68), "migrate to 68")
	before := listTables(t, h)
	assert.NotContains(t, before, "clients_introspection_resources",
		"the table must not exist before 000069, so what is found afterwards is what 000069 added")

	require.NoError(t, h.Migrator.Migrate(ctx, 69), "apply 000069")
	assertClientsIntrospectionResourcesShape(t, h)
	assertClientsIntrospectionResourcesBehaviour(t, h)
	assert.ElementsMatch(t, append(append([]string{}, before...), "clients_introspection_resources"), listTables(t, h),
		"000069 must add the one table and no other")
}

func assertClientsIntrospectionResourcesShape(t *testing.T, h *isolatedDB) {
	t.Helper()
	idType := map[data.Dialect]string{
		data.MySQL: "bigint unsigned", data.Postgres: "bigint", data.MSSQL: "bigint", data.SQLite: "INTEGER",
	}
	createdAtType := map[data.Dialect]string{
		data.MySQL: "datetime(6)", data.Postgres: "timestamp(6) without time zone", data.MSSQL: "datetime2(6)", data.SQLite: "DATETIME",
	}
	engine := dbType()

	shape := dumpTable(t, h, "clients_introspection_resources")
	assert.Len(t, shape.Columns, 4, "id, created_at, client_id and resource_id")

	id := shape.column(t, "id")
	assert.Equal(t, idType[engine], id.Type, "id's type")
	assert.True(t, id.Generated, "id is generated")

	createdAt := shape.column(t, "created_at")
	assert.Equal(t, createdAtType[engine], createdAt.Type, "created_at keeps the microseconds Go writes")

	for _, column := range []string{"client_id", "resource_id"} {
		c := shape.column(t, column)
		assert.Equalf(t, idType[engine], c.Type, "%s has the type of the id it names", column)
		assert.Falsef(t, c.Nullable, "%s is NOT NULL", column)
	}

	for column, table := range map[string]string{"client_id": "clients", "resource_id": "resources"} {
		fk := shape.foreignKey(t, column)
		assert.Equalf(t, table, fk.RefTable, "%s references %s", column, table)
		assert.Equal(t, "id", fk.RefColumn, "by id")
		assert.Equalf(t, "CASCADE", fk.OnDelete, "deleting the %s row removes its links", table)
	}
	assert.Len(t, shape.ForeignKeys, 2, "the two foreign keys and no more")

	pair := shape.index("idx_clients_introspection_resources_client_resource")
	require.Truef(t, pair.Exists, "the pair's unique index; indexes read: %v", shape.Indexes)
	assert.True(t, pair.Unique, "a client lists a resource once")
	assert.Equal(t, []string{"client_id", "resource_id"}, pair.Columns, "over the pair, client first")
	assert.NotEqual(t, schemadump.OriginPrimaryKey, pair.Origin, "and it is not the key")

	resource := shape.index("idx_clients_introspection_resources_resource_id")
	require.Truef(t, resource.Exists, "the resource side's index, for its cascade; indexes read: %v", shape.Indexes)
	assert.False(t, resource.Unique, "many clients list one resource")
	assert.Equal(t, []string{"resource_id"}, resource.Columns, "over resource_id alone")
}

// assertClientsIntrospectionResourcesBehaviour holds the key and the cascades to what they do. The
// resource is written through the isolated handle's own data layer and the client by seedClient;
// the links and the deletions are plain SQL on the table under test.
// Literals rather than placeholders because the four dialects disagree on placeholder syntax, and
// every value here is test-controlled.
func assertClientsIntrospectionResourcesBehaviour(t *testing.T, h *isolatedDB) {
	t.Helper()
	ctx := context.Background()
	exec := func(query string, args ...any) error {
		_, err := h.SQL.ExecContext(ctx, fmt.Sprintf(query, args...))
		return err
	}
	newResource := func() int64 {
		resource := &record.Resource{ResourceIdentifier: "intro-resource-" + fake.LetterN(8)}
		require.NoError(t, h.DB.CreateResource(ctx, nil, resource), "CreateResource")
		return resource.ID
	}
	// Seeded in SQL: the data layer writes every column the record carries at head, which a
	// database at 000069 lacks (migration_seed_sql_test.go).
	client := &record.Client{ID: seedClient(t, h, "intro-client-"+fake.LetterN(8))}
	resourceID := newResource()
	count := func() int64 {
		var n int64
		require.NoError(t, h.SQL.QueryRowContext(ctx, fmt.Sprintf(
			"SELECT COUNT(*) FROM clients_introspection_resources WHERE client_id = %d", client.ID)).Scan(&n))
		return n
	}

	link := "INSERT INTO clients_introspection_resources (client_id, resource_id) VALUES (%d, %d)"
	require.NoError(t, exec(link, client.ID, resourceID), "the first link is accepted")
	require.Error(t, exec(link, client.ID, resourceID), "a second link of the pair is refused by the key")
	assert.Equal(t, int64(1), count(), "and writes nothing")
	require.Error(t, exec(link, client.ID, resourceID+1_000_000), "a link to no resource is refused")

	require.NoError(t, exec("DELETE FROM resources WHERE id = %d", resourceID))
	assert.Equal(t, int64(0), count(), "deleting the resource removed the link")

	resourceID = newResource()
	require.NoError(t, exec(link, client.ID, resourceID))
	require.NoError(t, exec("DELETE FROM clients WHERE id = %d", client.ID))
	assert.Equal(t, int64(0), count(), "deleting the client removed the link")

	require.NoError(t, exec("DELETE FROM resources WHERE id = %d", resourceID))
}
