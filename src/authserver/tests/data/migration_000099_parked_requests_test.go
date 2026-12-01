package datatests

import (
	"context"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The two versions migration 000099 sits between. Literals: nothing in production code names this
// pair, and deriving them from a helper would test the helper against itself.
const (
	beforeParkedRequests000099 = 98
	parkedRequests000099       = 99
)

// Migration 000099 (#948 decision 2) replaces authorize_requests with parked_requests on all four
// engines, adding the endpoint column so /auth/authorize and /auth/logout share one table while
// keeping their handles scoped to the endpoint that issued them.
//
//   - before 000099, authorize_requests exists and parked_requests does not;
//   - after 000099, parked_requests exists with the endpoint column (case-sensitive on MySQL and
//     SQL Server, NOT NULL), the existing columns and unbounded request_form, and its two indexes
//     (unique handle_hash, plain expires_at), and authorize_requests is gone;
//   - after rolling back to 000098, authorize_requests is back with its 000053 shape and
//     parked_requests is gone;
//   - re-applying 000099 restores parked_requests and drops authorize_requests again.
//
// Run per dialect via: ./run-tests.sh --type data --db <sqlite|mysql|postgres|mssql>
//
//	--run TestMigration000099_ParkedRequests
func TestMigration000099_ParkedRequests(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newIsolatedDB(t)

	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeParkedRequests000099), "migrate to 000098 on %s", dbType())
	before := listTables(t, h)
	assert.Contains(t, before, "authorize_requests",
		"authorize_requests must exist at 000098 before 000099 replaces it")
	assert.NotContains(t, before, "parked_requests",
		"parked_requests must not exist at 000098, so what is found afterwards is what 000099 added")

	expectedAfterUp := replaceTableName(before, "authorize_requests", "parked_requests")

	require.NoErrorf(t, h.Migrator.Migrate(ctx, parkedRequests000099), "apply 000099 on %s", dbType())
	afterUp := listTables(t, h)
	assert.Contains(t, afterUp, "parked_requests", "000099 must create parked_requests")
	assert.NotContains(t, afterUp, "authorize_requests", "000099 must drop authorize_requests")
	assert.ElementsMatch(t, expectedAfterUp, afterUp, "000099 must replace authorize_requests with parked_requests and change no other table")
	assertParkedRequestsShape(t, h, "after apply")

	// Down, then up again. SQL Server's and MySQL's DDL behave differently in both directions.
	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeParkedRequests000099), "roll back 000099 to 000098 on %s", dbType())
	afterDown := listTables(t, h)
	assert.Contains(t, afterDown, "authorize_requests", "the down migration must recreate authorize_requests")
	assert.NotContains(t, afterDown, "parked_requests", "the down migration must drop parked_requests")
	assert.ElementsMatch(t, before, afterDown, "the down migration must restore the 000098 table set")
	assertAuthorizeRequestsShape(t, h, "after 000099 down")

	require.NoErrorf(t, h.Migrator.Migrate(ctx, parkedRequests000099), "apply 000099 again on %s", dbType())
	afterReapply := listTables(t, h)
	assert.Contains(t, afterReapply, "parked_requests", "re-applying 000099 must create parked_requests")
	assert.NotContains(t, afterReapply, "authorize_requests", "re-applying 000099 must drop authorize_requests")
	assert.ElementsMatch(t, expectedAfterUp, afterReapply, "re-applying 000099 must leave the same table set")
	assertParkedRequestsShape(t, h, "after down then up")
}

// replaceTableName returns a copy of tables with oldName replaced by newName.
func replaceTableName(tables []string, oldName, newName string) []string {
	out := make([]string, len(tables))
	for i, name := range tables {
		if name == oldName {
			out[i] = newName
		} else {
			out[i] = name
		}
	}
	return out
}

// assertParkedRequestsShape holds parked_requests to the shape migration 000099 promises.
func assertParkedRequestsShape(t *testing.T, h *isolatedDB, when string) {
	t.Helper()

	stringCollation := map[data.Dialect]string{
		data.MySQL:    "utf8mb4_0900_as_cs",
		data.MSSQL:    "Latin1_General_100_CS_AS_KS_WS_SC_UTF8",
		data.Postgres: "default",
		data.SQLite:   "BINARY",
	}
	endpointType := map[data.Dialect]string{
		data.MySQL: "varchar(32)", data.Postgres: "character varying(32)", data.MSSQL: "nvarchar(32)", data.SQLite: "TEXT",
	}
	handleHashType := map[data.Dialect]string{
		data.MySQL: "varchar(64)", data.Postgres: "character varying(64)", data.MSSQL: "nvarchar(64)", data.SQLite: "TEXT",
	}
	requestFormType := map[data.Dialect]string{
		data.MySQL: "longtext", data.Postgres: "text", data.MSSQL: "nvarchar(max)", data.SQLite: "TEXT",
	}
	engine := dbType()

	shape := dumpTable(t, h, "parked_requests")

	endpoint := shape.column(t, "endpoint")
	assert.Equalf(t, endpointType[engine], endpoint.Type, "endpoint's type %s", when)
	assert.Falsef(t, endpoint.Nullable, "endpoint is NOT NULL %s", when)
	assert.Equalf(t, stringCollation[engine], endpoint.Collation,
		"endpoint's effective collation is the case-sensitive one %s", when)

	handleHash := shape.column(t, "handle_hash")
	assert.Equalf(t, handleHashType[engine], handleHash.Type, "handle_hash's type %s", when)
	assert.Falsef(t, handleHash.Nullable, "handle_hash is NOT NULL %s", when)
	assert.Equalf(t, stringCollation[engine], handleHash.Collation,
		"handle_hash's effective collation is the case-sensitive one %s", when)

	requestForm := shape.column(t, "request_form")
	assert.Equalf(t, requestFormType[engine], requestForm.Type,
		"request_form is the engine's unbounded text type %s: the merged query and body can pass 65,535 bytes", when)
	assert.Falsef(t, requestForm.Nullable, "request_form is NOT NULL %s", when)
	assert.Equalf(t, stringCollation[engine], requestForm.Collation, "request_form is pinned like handle_hash %s", when)

	assert.Falsef(t, shape.column(t, "expires_at").Nullable, "expires_at is NOT NULL %s", when)
	assert.Truef(t, shape.column(t, "created_at").Nullable, "created_at, as on every table here %s", when)
	assert.Truef(t, shape.column(t, "updated_at").Nullable, "updated_at, as on every table here %s", when)
	assert.Lenf(t, shape.Columns, 7, "the seven columns and no more %s", when)
	assert.Emptyf(t, shape.ForeignKeys, "a parked request belongs to no row of another table %s", when)

	lookup := describeIndex(t, h, "parked_requests", "idx_parked_requests_handle_hash")
	assert.Truef(t, lookup.Exists, "the handle lookup index exists %s", when)
	assert.Truef(t, lookup.Unique, "and is unique, or one link could name two requests %s", when)
	assert.Equalf(t, []string{"handle_hash"}, lookup.Columns, "over the digest alone %s", when)

	sweep := describeIndex(t, h, "parked_requests", "idx_parked_requests_expires_at")
	assert.Truef(t, sweep.Exists, "the sweep's index exists %s", when)
	assert.Falsef(t, sweep.Unique, "and is not unique: many requests expire at one instant %s", when)
	assert.Equalf(t, []string{"expires_at"}, sweep.Columns, "over expires_at alone %s", when)
}
