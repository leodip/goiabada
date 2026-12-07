package datatests

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/data/schemadump"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The two versions migration 000088 sits between. Literals: nothing in production code names this
// number.
const (
	beforeCodeDPoPJkt000088 = 87
	codeDPoPJkt000088       = 88
)

// Migration 000088 (#42 decision 14) adds codes.dpop_jkt, the thumbprint of the DPoP key an
// authorization request bound its code to with dpop_jkt, on all four engines. This holds it to the
// claims its comments make, against an ISOLATED database of the configured dialect (see
// migration_testdb_helper_test.go):
//
//   - the column is absent at 000087, so what is found afterwards is what 000088 added;
//   - it is a 64-wide string, pinned case-sensitive, NULLABLE with no default: NULL is a code bound
//     to no key, which every existing code is;
//   - a code written before the migration reads NULL, so no existing code is bound, and survives a
//     down-then-up round trip (88 -> 87 -> 88) still reading NULL;
//   - nothing else in codes changes. That the down migration drops the column and 000088 applies
//     again is held by TestMigrationChain_EveryDownRestoresTheCatalog.
//
// Run per dialect via: ./run-tests.sh --type data --db <sqlite|mysql|postgres|mssql>
//
//	--run TestMigration000088_CodeDPoPJkt
func TestMigration000088_CodeDPoPJkt(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newIsolatedDB(t)

	require.NoError(t, h.Migrator.Migrate(ctx, beforeCodeDPoPJkt000088), "migrate to 87")
	before := dumpTable(t, h, "codes")
	_, found := schemadump.TableShape(before).Column("dpop_jkt")
	require.False(t, found, "codes.dpop_jkt must not exist at 000087")
	codeHash := seedPreMigration000088Code(t, h)

	require.NoError(t, h.Migrator.Migrate(ctx, codeDPoPJkt000088), "apply 000088")
	assertCodeDPoPJktShape000088(t, h, before)
	assertSeededCodeUnbound000088(t, h, codeHash, "after apply")

	require.NoError(t, h.Migrator.Migrate(ctx, beforeCodeDPoPJkt000088), "roll back to 87")
	require.NoError(t, h.Migrator.Migrate(ctx, codeDPoPJkt000088), "apply 000088 again")
	assertSeededCodeUnbound000088(t, h, codeHash, "after down then up")
}

func assertCodeDPoPJktShape000088(t *testing.T, h *isolatedDB, before tableShape) {
	t.Helper()

	stringCollation := map[data.Dialect]string{
		data.MySQL:    "utf8mb4_0900_as_cs",
		data.MSSQL:    "Latin1_General_100_CS_AS_KS_WS_SC_UTF8",
		data.Postgres: "default",
		data.SQLite:   "BINARY",
	}
	jktType := map[data.Dialect]string{
		data.MySQL: "varchar(64)", data.Postgres: "character varying(64)", data.MSSQL: "nvarchar(64)", data.SQLite: "TEXT",
	}
	engine := dbType()

	after := dumpTable(t, h, "codes")
	jkt := after.column(t, "dpop_jkt")
	assert.Equal(t, jktType[engine], jkt.Type, "dpop_jkt's type")
	assert.True(t, jkt.Nullable, "dpop_jkt is nullable: NULL is a code bound to no key")
	assert.False(t, jkt.HasDefault, "dpop_jkt has no default")
	assert.Equal(t, stringCollation[engine], jkt.Collation, "dpop_jkt's effective collation is the case-sensitive one")

	var others []columnShape
	for _, c := range after.Columns {
		if c.Name != "dpop_jkt" {
			others = append(others, c)
		}
	}
	assert.Equal(t, before.Columns, others, "every other column is as it was")
	assert.Equal(t, before.Indexes, after.Indexes, "the indexes are as they were")
	assert.Equal(t, before.ForeignKeys, after.ForeignKeys, "the foreign keys are as they were")
}

// seedPreMigration000088Code inserts a code as a release before 000088 wrote it, in SQL rather than
// through the ORM, whose record follows the head schema. The values are test-controlled literals,
// but for authenticated_at, bound, since the four dialects disagree on a timestamp literal.
func seedPreMigration000088Code(t *testing.T, h *isolatedDB) string {
	t.Helper()
	random := fake.LetterN(6)

	clientID := seedClient(t, h, "mig88_client_"+random)
	userID := seedUser(t, h, userSeed{Enabled: true, Subject: fake.UUID(), Username: "mig88_" + random})

	falseLit, _ := boolLiterals000031()
	codeHash := "mig88_hash_" + random
	_, err := h.SQL.Exec(fmt.Sprintf(`INSERT INTO codes
		(code_hash, client_id, scope, state, nonce, redirect_uri, user_id, ip_address, user_agent,
		 response_mode, authenticated_at, session_identifier, acr_level, auth_methods, used)
		VALUES ('%s', %d, 'openid', 'state', 'nonce', 'https://example.com/cb', %d, '192.0.2.1', 'probe',
		        'query', %s, 'session', 'urn:goiabada:level1', 'pwd', %s)`,
		codeHash, clientID, userID, seedBindAt(1), falseLit),
		time.Now().UTC().Truncate(time.Second))
	require.NoError(t, err, "seed a pre-000088 code")
	return codeHash
}

// assertSeededCodeUnbound000088 reads the seeded row back in SQL, so NULL is shown to arrive as a
// code bound to no key. Not through the data layer, whose statements follow the head schema and
// would name any column a later migration adds.
func assertSeededCodeUnbound000088(t *testing.T, h *isolatedDB, codeHash string, when string) {
	t.Helper()
	var binding sql.NullString
	var scope string
	err := h.SQL.QueryRowContext(context.Background(), fmt.Sprintf(
		"SELECT dpop_jkt, scope FROM codes WHERE code_hash = '%s'", codeHash)).
		Scan(&binding, &scope)
	require.NoErrorf(t, err, "read the seeded code %s", when)
	assert.Falsef(t, binding.Valid, "a code from before 000088 is bound to no key %s, read %v", when, binding)
	assert.Equalf(t, "openid", scope, "the rest of the row survives %s", when)
}
