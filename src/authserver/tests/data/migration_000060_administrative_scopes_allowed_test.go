package datatests

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data/schemadump"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The two versions migration 000060 sits between. Literals, as for 000059: nothing in production
// code names this number.
const (
	beforeAdministrativeScopesAllowed000060 = 59
	administrativeScopesAllowed000060       = 60
)

// TestMigration000060_AdministrativeScopesAllowed exercises the migration that adds a client's
// allowance to request the administrative scopes (#499 decisions 3 and 8), against a REAL engine
// of the configured dialect (see migration_testdb_helper_test.go).
//
// The properties, in order:
//
//  1. clients.administrative_scopes_allowed is absent at 000059, and once 000060 has run it is the
//     only thing about the table that moved: NOT NULL, defaulting to false, with the very shape
//     created_via_dcr has on the same engine, the other yes/no column 000029 added to this table.
//     A default of true would allow every client a later writer forgets to set.
//
//  2. The backfill, against rows that predate the column. After an upgrade the admin console's
//     client, matched by its built-in identifier, is allowed and no other client is: not one
//     differing from it only by case or by a suffix, and not an ordinary client.
//
//  3. Rolling back 000060 -> 000059 and re-applying 000060 keeps all four seeded clients and
//     re-establishes the backfill regardless of what each row held before the rollback.
//
// That the down migration restores the table shape and 000060 applies again is held by
// TestMigrationChain_EveryDownRestoresTheCatalog.
//
// Run per dialect via: ./run-tests.sh --type data --db <sqlite|mysql|postgres|mssql>
//
//	--run TestMigration000060_AdministrativeScopesAllowed
func TestMigration000060_AdministrativeScopesAllowed(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newIsolatedDB(t)

	// FORWARD to 000059 from an empty database, never down to it, so that `before` is what the
	// chain built and not what 000060's own down wrote.
	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeAdministrativeScopesAllowed000060),
		"migrate an empty database up to 000059 on %s", dbType())

	// 1. Absent before.
	before := dumpTable(t, h, "clients")
	_, exists := schemadump.TableShape(before).Column("administrative_scopes_allowed")
	require.Falsef(t, exists, "clients.administrative_scopes_allowed must not exist at 000059 on %s", dbType())

	// 2. Seed the rows that predate the column directly at 000059 via SQL rather than through the
	// ORM, which writes every column the record carries at head (#510).
	random := fake.LetterN(6)
	cases := []struct {
		identifier string
		want       bool
		why        string
	}{
		{"admin-console-client", true,
			"the admin console's client, by its built-in identifier, is the one client allowed after an upgrade"},
		{"Admin-Console-Client", false,
			"client identifiers are case-sensitive (RFC 6749 section 1.9), so this is another client"},
		{"admin-console-client-" + random, false,
			"the match is the whole identifier, not a prefix"},
		{"reporting_" + random, false,
			"every other client starts not allowed"},
	}

	ids := make([]int64, len(cases))
	for i, c := range cases {
		ids[i] = seedClient(t, h, c.identifier)
	}

	require.NoErrorf(t, h.Migrator.Migrate(ctx, administrativeScopesAllowed000060), "apply 000060 on %s", dbType())
	assertAdministrativeScopesAllowedShape000060(t, h, before)

	for i, c := range cases {
		assert.Equalf(t, c.want, readAdministrativeScopesAllowed000060(t, h, ids[i]),
			"%s: administrative_scopes_allowed on %s, because %s", c.identifier, dbType(), c.why)
	}

	// 3. Flip values at 000060, then roll back 000060 -> 000059 and re-apply 000060 to verify
	// every seeded client survives rollback and receives the backfill again.
	for i, c := range cases {
		_, err := h.SQL.Exec(fmt.Sprintf(
			"UPDATE clients SET administrative_scopes_allowed = %s WHERE id = %d",
			sqlBool000080(!c.want), ids[i]))
		require.NoErrorf(t, err, "invert administrative_scopes_allowed for %s on %s", c.identifier, dbType())
	}
	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeAdministrativeScopesAllowed000060), "roll back 000060 on %s", dbType())
	require.NoErrorf(t, h.Migrator.Migrate(ctx, administrativeScopesAllowed000060), "re-apply 000060 on %s", dbType())

	for i, c := range cases {
		assert.Equalf(t, c.want, readAdministrativeScopesAllowed000060(t, h, ids[i]),
			"[after down/up] %s: administrative_scopes_allowed on %s, because %s", c.identifier, dbType(), c.why)
	}
}

// assertAdministrativeScopesAllowedShape000060 holds clients to the shape 000059 built plus one
// column, and that column to created_via_dcr's type, nullability and default on the same engine:
// both are a yes/no defaulting to no, and comparing against the engine's own spelling of one is
// what keeps this from carrying four per-engine literals.
func assertAdministrativeScopesAllowedShape000060(t *testing.T, h *isolatedDB, before tableShape) {
	t.Helper()
	after := schemadump.TableShape(dumpTable(t, h, "clients"))

	added, ok := after.Column("administrative_scopes_allowed")
	require.Truef(t, ok, "clients.administrative_scopes_allowed must exist on %s", dbType())
	sibling, ok := after.Column("created_via_dcr")
	require.Truef(t, ok, "clients.created_via_dcr must exist on %s", dbType())

	assert.Falsef(t, added.Nullable, "clients.administrative_scopes_allowed must be NOT NULL on %s", dbType())
	assert.Equalf(t, sibling.Type, added.Type, "type on %s", dbType())
	assert.Truef(t, added.HasDefault, "clients.administrative_scopes_allowed must carry a default on %s", dbType())
	assert.Equalf(t, sibling.Default, added.Default,
		"clients.administrative_scopes_allowed must default to false, as created_via_dcr does, on %s", dbType())

	withoutAdded := after
	withoutAdded.Columns = slices.DeleteFunc(slices.Clone(after.Columns),
		func(c schemadump.ColumnShape) bool { return c.Name == "administrative_scopes_allowed" })
	assert.Equalf(t, schemadump.TableShape(before), withoutAdded,
		"000060 must add the one column and touch nothing else of clients on %s", dbType())
}

func readAdministrativeScopesAllowed000060(t *testing.T, h *isolatedDB, clientID int64) bool {
	t.Helper()
	var allowed bool
	q := fmt.Sprintf("SELECT administrative_scopes_allowed FROM clients WHERE id = %d", clientID)
	require.NoErrorf(t, h.SQL.QueryRow(q).Scan(&allowed), "read clients.administrative_scopes_allowed on %s", dbType())
	return allowed
}
