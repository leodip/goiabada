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

// Migration 000118 (#1275) creates client_account_return_uris on all four engines, a client's
// Account return URIs for authserver account cards, mirroring redirect_uris and
// post_logout_redirect_uris.
//
// Run per dialect via: ./run-tests.sh --type data --db <sqlite|mysql|postgres|mssql>
//
//	--run TestMigration000118_ClientAccountReturnURIs
func TestMigration000118_ClientAccountReturnURIs(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newIsolatedDB(t)

	require.NoError(t, h.Migrator.Migrate(ctx, 117), "migrate to 117")
	before := listTables(t, h)
	assert.NotContains(t, before, "client_account_return_uris",
		"the table must not exist before 000118, so what is found afterwards is what 000118 added")
	redirectURIs := dumpTable(t, h, "redirect_uris")

	require.NoError(t, h.Migrator.Migrate(ctx, 118), "apply 000118")
	assertAccountReturnURIsShape(t, h, redirectURIs)
	assertAccountReturnURIsBehaviour(t, h)
	assert.ElementsMatch(t, append(append([]string{}, before...), "client_account_return_uris"), listTables(t, h),
		"000118 must add the one table and no other")
	assert.Equal(t, redirectURIs, dumpTable(t, h, "redirect_uris"), "000118 leaves redirect_uris as it was")

	require.NoError(t, h.Migrator.Migrate(ctx, 117), "roll back 000118")
	assert.NotContains(t, listTables(t, h), "client_account_return_uris", "down migration drops the table")

	require.NoError(t, h.Migrator.Migrate(ctx, 118), "re-apply 000118")
	assertAccountReturnURIsShape(t, h, redirectURIs)
}

func assertAccountReturnURIsShape(t *testing.T, h *isolatedDB, redirectURIs tableShape) {
	t.Helper()
	idType := map[data.Dialect]string{
		data.MySQL: "bigint unsigned", data.Postgres: "bigint", data.MSSQL: "bigint", data.SQLite: "INTEGER",
	}
	createdAtType := map[data.Dialect]string{
		data.MySQL: "datetime(6)", data.Postgres: "timestamp(6) without time zone", data.MSSQL: "datetime2(6)", data.SQLite: "DATETIME",
	}
	uriType := map[data.Dialect]string{
		data.MySQL: "varchar(2048)", data.Postgres: "character varying(2048)", data.MSSQL: "nvarchar(2048)", data.SQLite: "TEXT",
	}
	uriCollation := map[data.Dialect]string{
		data.MySQL: "utf8mb4_0900_as_cs", data.MSSQL: "Latin1_General_100_CS_AS_KS_WS_SC_UTF8", data.Postgres: "default", data.SQLite: "BINARY",
	}
	engine := dbType()

	shape := dumpTable(t, h, "client_account_return_uris")
	assert.Len(t, shape.Columns, 4, "id, created_at, uri and client_id")

	id := shape.column(t, "id")
	assert.Equal(t, idType[engine], id.Type, "id's type")
	assert.True(t, id.Generated, "id is generated")

	createdAt := shape.column(t, "created_at")
	assert.Equal(t, createdAtType[engine], createdAt.Type, "created_at keeps the microseconds Go writes")
	assert.True(t, createdAt.Nullable, "created_at is nullable, as redirect_uris' is")

	uri := shape.column(t, "uri")
	assert.Equal(t, uriType[engine], uri.Type, "uri is as wide as redirect_uris.uri")
	assert.False(t, uri.Nullable, "uri is NOT NULL")
	assert.Equal(t, uriCollation[engine], uri.Collation, "uri compares case-sensitively")

	clientID := shape.column(t, "client_id")
	assert.Equal(t, idType[engine], clientID.Type, "client_id has the type of the id it names")
	assert.False(t, clientID.Nullable, "client_id is NOT NULL")

	fk := shape.foreignKey(t, "client_id")
	assert.Equal(t, "clients", fk.RefTable, "client_id references clients")
	assert.Equal(t, "id", fk.RefColumn, "by id")
	assert.Equal(t, "CASCADE", fk.OnDelete, "deleting the client removes its Account return URIs")
	assert.Len(t, shape.ForeignKeys, 1, "the one foreign key")

	for _, index := range shape.Indexes {
		assert.Falsef(t, index.Unique && index.Origin != schemadump.OriginPrimaryKey,
			"no unique index but the key: a duplicate is the list save's to refuse; indexes read: %v", shape.Indexes)
	}

	assert.Equal(t, columnsOutside(redirectURIs, "redirect_uris"), columnsOutside(shape, "client_account_return_uris"),
		"the columns mirror redirect_uris'")
	assert.Equal(t, redirectURIs.ForeignKeys, shape.ForeignKeys, "the foreign key mirrors redirect_uris'")
	assert.Equal(t, indexOutlines(redirectURIs), indexOutlines(shape), "the indexes mirror redirect_uris'")
}

func assertAccountReturnURIsBehaviour(t *testing.T, h *isolatedDB) {
	t.Helper()
	ctx := context.Background()
	exec := func(query string, args ...any) error {
		_, err := h.SQL.ExecContext(ctx, fmt.Sprintf(query, args...))
		return err
	}
	client := &record.Client{ID: seedClient(t, h, "account-return-client-"+fake.LetterN(8))}
	count := func() int64 {
		var n int64
		require.NoError(t, h.SQL.QueryRowContext(ctx, fmt.Sprintf(
			"SELECT COUNT(*) FROM client_account_return_uris WHERE client_id = %d", client.ID)).Scan(&n))
		return n
	}

	row := "INSERT INTO client_account_return_uris (uri, client_id) VALUES ('https://app.example/settings', %d)"
	require.NoError(t, exec(row, client.ID), "the first row is accepted")
	require.NoError(t, exec(row, client.ID), "and so is a duplicate: no unique index")
	assert.Equal(t, int64(2), count(), "two rows")
	require.Error(t, exec(row, client.ID+1_000_000), "a row naming no client is refused")

	require.NoError(t, exec("DELETE FROM clients WHERE id = %d", client.ID))
	assert.Equal(t, int64(0), count(), "deleting the client removed its rows")
}
