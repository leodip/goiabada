package datatests

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data/schemadump"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSchemaGolden_MatchesTheCommittedFile is seam 2, and the half of #284 that runs on all
// four engines: migrate a fresh database to head, verify the committed file parses and matches
// that database's migration version (#288), read its catalog, and hold it byte-for-byte to the
// file committed beside that engine's migrations.
//
// Parsing and byte comparison run as separate subtests on the same isolated database so a reader
// is told which failed: a file that does not parse is damaged or hand-edited, and a file that
// parses but disagrees is a schema that moved. schema_migrations is named because decision 7
// makes it a table like any other rather than one excluded by name, and a dump that quietly
// stopped including it would still compare equal to a golden file generated from the same
// mistake.
//
// Takes ~3-5 s on MySQL and SQL Server because it creates and migrates a fresh isolated database
// to head and dumps the entire catalog for byte-for-byte comparison with the committed golden file.
func TestSchemaGolden_MatchesTheCommittedFile(t *testing.T) {
	t.Parallel()

	h := newIsolatedDB(t)
	require.NoError(t, h.Migrator.Up(context.Background()), "migrate the isolated database to head on %s", dbType())

	migrated, err := schemadump.MigratedVersion(context.Background(), h.SQL, dbType())
	require.NoErrorf(t, err, "read the migration version of the freshly migrated %s database", dbType())

	path, err := schemadump.GoldenPath(dbType())
	require.NoErrorf(t, err, "locate the %s golden file", dbType())
	committed, err := os.ReadFile(path)
	require.NoErrorf(t, err, "read the committed golden file at %s", path)

	t.Run("committed_file_parses", func(t *testing.T) {
		g, parseErr := schemadump.Parse(committed)
		require.NoErrorf(t, parseErr, "parse the committed golden file at %s", path)
		assert.Equal(t, dbType(), g.Dialect, "%s names the engine it describes", path)

		_, ok := g.Schema.Table("schema_migrations")
		assert.Truef(t, ok, "%s records schema_migrations, which #284 decision 7 dumps like any other table", path)
		assert.Greaterf(t, len(g.Schema), 25, "%s records the whole schema, not a fragment of it", path)

		// The header's migration version, compared against the isolated database just migrated to
		// head on this engine (#288). The four numbers legitimately differ between engines, which
		// is why this is asserted per engine and never across them.
		assert.Equalf(t, migrated, g.Migrated,
			"%s records migration version %d, but %s migrates to %d. Regenerate all four with:\n"+
				"  cd src/authserver && go run ./cmd/schemadump",
			path, g.Migrated, dbType(), migrated)
	})

	t.Run("matches_the_committed_file", func(t *testing.T) {
		encoded, encErr := schemadump.Encode(schemadump.Golden{
			Dialect: dbType(), Migrated: migrated, Schema: dumpSchema(t, h),
		})
		require.NoErrorf(t, encErr, "encode the %s dump", dbType())

		if string(committed) == string(encoded) {
			return
		}
		t.Fatalf("the %s catalog is not what %s records.\n%s\n\nRegenerate all four with:\n"+
			"  cd src/authserver && go run ./cmd/schemadump\n"+
			"and commit the result. The four files move together.",
			dbType(), path, diffLines(string(committed), string(encoded)))
	})
}

// diffLines reports the lines each side has and the other does not. A line-by-line diff would
// be more familiar, but every record in a golden file carries its own table name, so a bare
// set difference already names what moved and where, and it does not drown a real change in
// the realignment that follows it.
func diffLines(committed, current string) string {
	inCurrent := map[string]int{}
	for _, l := range strings.Split(current, "\n") {
		inCurrent[l]++
	}
	inCommitted := map[string]int{}
	for _, l := range strings.Split(committed, "\n") {
		inCommitted[l]++
	}

	var b strings.Builder
	b.WriteString(describe("only in the committed file", committed, inCurrent))
	b.WriteString(describe("only in the database", current, inCommitted))
	return b.String()
}

// describe lists, in file order, the lines of side that the other side does not carry. The
// count map is decremented so a line the other side carries twice is only excused twice.
func describe(heading, side string, other map[string]int) string {
	const limit = 40

	var b strings.Builder
	shown := 0
	for _, l := range strings.Split(side, "\n") {
		if other[l] > 0 {
			other[l]--
			continue
		}
		if shown == 0 {
			b.WriteString("\n" + heading + ":\n")
		}
		if shown < limit {
			b.WriteString("  " + l + "\n")
		}
		shown++
	}
	if shown > limit {
		fmt.Fprintf(&b, "  ... and %d more\n", shown-limit)
	}
	return b.String()
}
