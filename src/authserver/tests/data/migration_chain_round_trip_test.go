package datatests

import (
	"context"
	"fmt"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data/migrator"
	"github.com/leodip/goiabada/authserver/internal/data/schemadump"
	"github.com/stretchr/testify/require"
)

// TestMigrationChain_EveryDownRestoresTheCatalog walks one engine's whole migration chain up to
// head, back down to the rollback floor (version 109), and up again, holding the catalog at every
// version from the floor up to what it was the first time that version was reached. When the
// rollback floor is the head, there is no migration above it to roll back and the test skips
// naming the floor, so it runs again once a later release adds a migration above it.
//
// Every up migration stays walked on every engine, from the first migration to head. Down
// migrations stop at migrator.RollbackFloor because `goiabada-authserver migrate to <version>`
// refuses any target below it (#268).
//
// What it asserts, and what it deliberately does not. Catalog equality: columns with their types,
// nullability, collations and defaults, indexes with their key columns and uniqueness, and
// foreign keys with their actions, read out of the engine's own catalog through schemadump and
// compared as the encoded text a golden file is written in. It says nothing about rows. A down
// loses data by construction, so row preservation is the migration author's job; what this test
// exists to catch is the down that RUNS and leaves a column, an index or a nullability behind,
// which nothing else in the repository can see.
//
// The recorded version is part of the compared bytes rather than a separate assertion, because
// schemadump.Encode puts it in the header. So a step that moved the schema correctly and the
// marker wrongly, or the reverse, fails here as a difference in the first line.
//
// Run per dialect via: ./run-tests.sh --type data --db <sqlite|mysql|postgres|mssql>
//
//	--run TestMigrationChain_EveryDownRestoresTheCatalog
func TestMigrationChain_EveryDownRestoresTheCatalog(t *testing.T) {
	t.Parallel()

	h := newIsolatedDB(t)

	// The engine's own carried versions, ascending. Plan answers exactly the versions a
	// Migrate to head would step through, read off the empty database, so the four sets' gaps
	// (PostgreSQL and SQL Server have no 000002, only SQL Server has 000015, and most of 000036
	// to 000043 are on one or two engines) come from the source rather than from a list written down here that
	// the next migration would make wrong.
	versions, err := h.Migrator.Plan(context.Background(), h.Migrator.Head())
	require.NoErrorf(t, err, "plan the whole chain on %s", dbType())
	require.NotEmptyf(t, versions, "%s carries no migrations at all", dbType())

	floorIdx := -1
	for i, v := range versions {
		if v == migrator.RollbackFloor {
			floorIdx = i
			break
		}
	}
	require.GreaterOrEqualf(t, floorIdx, 0,
		"%s migration plan must carry the rollback floor %06d", dbType(), migrator.RollbackFloor)
	require.Equalf(t, h.Migrator.Head(), versions[len(versions)-1],
		"the plan must end at the head this binary carries for %s", dbType())

	if floorIdx == len(versions)-1 {
		t.Skipf("the rollback floor %06d is the head on %s; there is no migration above it to roll back",
			migrator.RollbackFloor, dbType())
	}

	// Up through every migration below the rollback floor, then step one version at a time to
	// head while recording the catalog from the rollback floor up.
	require.NoErrorf(t, h.Migrator.Migrate(context.Background(), migrator.RollbackFloor),
		"apply the chain up to the rollback floor %06d on %s", migrator.RollbackFloor, dbType())
	recorded := make(map[int]string, len(versions)-floorIdx)
	recorded[migrator.RollbackFloor] = encodeCatalogAt(t, h, migrator.RollbackFloor, "on the way up")
	for _, v := range versions[floorIdx+1:] {
		require.NoErrorf(t, h.Migrator.Migrate(context.Background(), v), "apply %06d on %s", v, dbType())
		recorded[v] = encodeCatalogAt(t, h, v, "on the way up")
	}
	require.Equalf(t, h.Migrator.Head(), versions[len(versions)-1],
		"the plan must end at the head this binary carries for %s", dbType())

	mismatches := newCatalogMismatches()

	// Down to the rollback floor, comparing at every landing. The landing is the PREVIOUS
	// version the engine carries, which is the marker a down step writes.
	for i := len(versions) - 1; i > floorIdx; i-- {
		target := versions[i-1]
		require.NoErrorf(t, h.Migrator.Migrate(context.Background(), target),
			"roll back %06d on %s. A down that will not run is a rollback an operator cannot perform",
			versions[i], dbType())

		mismatches.compare(t, recorded[target], encodeCatalogAt(t, h, target, "after rolling back "+formatChainVersion(versions[i])),
			target, fmt.Sprintf("rolling %06d back left the catalog at %06d different from what applying %06d built",
				versions[i], target, target))
	}

	// Up again from the rollback floor to head, comparing at every version. This is what catches
	// a down whose residue the catalog comparison cannot see but the next up can: a row a data
	// migration re-inserts, or a column an ALTER refuses to add twice.
	for _, v := range versions[floorIdx+1:] {
		require.NoErrorf(t, h.Migrator.Migrate(context.Background(), v),
			"re-apply %06d on %s after rolling back to %06d", v, dbType(), migrator.RollbackFloor)
		mismatches.compare(t, recorded[v], encodeCatalogAt(t, h, v, "on the second way up"),
			v, fmt.Sprintf("re-applying %06d after rolling back to %06d built a different catalog from the first time",
				v, migrator.RollbackFloor))
	}

	mismatches.report(t)
}

// encodeCatalogAt reads the catalog and the recorded migration version and encodes them the way
// a golden file is written, which is the form the comparison is made in: canonical, ordered, and
// with engine-invented names masked, so two dumps of the same schema are the same bytes whatever
// order the catalog answered in.
func encodeCatalogAt(t *testing.T, h *isolatedDB, want int, when string) string {
	t.Helper()

	migrated, err := schemadump.MigratedVersion(context.Background(), h.SQL, dbType())
	require.NoErrorf(t, err, "read the recorded version %s at %06d on %s", when, want, dbType())

	schema := dumpSchema(t, h)
	require.NotEmptyf(t, schema, "the %s dump read no tables at all %s at %06d", dbType(), when, want)

	encoded, err := schemadump.Encode(schemadump.Golden{
		Dialect: dbType(), Migrated: migrated, Schema: schema,
	})
	require.NoErrorf(t, err, "encode the catalog %s at %06d on %s", when, want, dbType())
	return string(encoded)
}

// catalogMismatches collects every version whose catalog disagreed, so one run of the chain names
// all of them.
//
// Only the first prints its diff. A down that leaves a column behind leaves it behind at every
// lower version too, so the cascade is longer than the finding and printing all of it buries the
// step that caused it.
type catalogMismatches struct {
	versions []int
	shown    bool
}

func newCatalogMismatches() *catalogMismatches { return &catalogMismatches{} }

func (c *catalogMismatches) compare(t *testing.T, want, got string, version int, what string) {
	t.Helper()
	if want == got {
		return
	}

	c.versions = append(c.versions, version)
	if c.shown {
		t.Errorf("%s on %s", what, dbType())
		return
	}
	c.shown = true
	t.Errorf("%s on %s.\n%s", what, dbType(), diffLines(want, got))
}

func (c *catalogMismatches) report(t *testing.T) {
	t.Helper()
	if len(c.versions) == 0 {
		return
	}
	t.Errorf("%d version(s) on %s do not round trip: %v. Each one is a down that ran and left the catalog different from what the up built",
		len(c.versions), dbType(), c.versions)
}

func formatChainVersion(v int) string { return fmt.Sprintf("%06d", v) }
