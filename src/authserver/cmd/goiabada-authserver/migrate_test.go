package main

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/data/migrator"
	"github.com/leodip/goiabada/authserver/internal/data/sqlitedb"
	"github.com/leodip/goiabada/authserver/internal/data/sqlitedb/sqlitedbtest"
	"github.com/leodip/goiabada/core/buildinfo"
)

// newTestMigrator gives each test its own SQLite file database and a migrator over the real
// embedded migration set, which is what seam 3 asks for: the command observed against the runner
// it will run against in production, not a double that agrees with it. A file rather than
// :memory: because the migrations create and drop real objects across many statements.
//
// It returns the data.Database as well, because runMigrate takes the database from #351 onward:
// migrateTo runs the email case pre-flight before an upward step, and that check reads the users
// table. The database satisfies runMigrate's one-method port as it is (#438).
func newTestMigrator(t *testing.T) (data.Database, *migrator.Migrator, *sql.DB) {
	t.Helper()

	path := filepath.Join(t.TempDir(), "migrate_test.db")
	db, err := sqlitedb.New(context.Background(), "file:"+path, false)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.DB.Close() })

	m, err := db.NewMigrator(context.Background(), nil)
	require.NoError(t, err)
	return db, m, db.DB
}

// newMigratedTestMigrator is newTestMigrator over a SQLite copy already at the head of the real
// migration set, for tests whose subject is a command running at or stepping down from head rather
// than migrating up from an empty database.
func newMigratedTestMigrator(t *testing.T) (data.Database, *migrator.Migrator, *sql.DB) {
	t.Helper()

	path := filepath.Join(t.TempDir(), "migrate_test.db")
	sqlitedbtest.WriteMigrated(t, path)
	db, err := sqlitedb.New(context.Background(), "file:"+path, false)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.DB.Close() })

	m, err := db.NewMigrator(context.Background(), nil)
	require.NoError(t, err)
	return db, m, db.DB
}

// head is the highest version the embedded migration set carries, and headf the way this command
// prints it. Derived from the migrator rather than written down: every migration added to the
// repository moves it, and #281 stage 1 found six assertions in this file spelling the old number.
// migrator.RollbackFloor is NOT the head and is deliberately still a literal: it is the head when `migrate to`
// was added, and it moves only when a release introduces a one-way data change (see migrator.RollbackFloor).
func head(m *migrator.Migrator) int {
	return m.Head()
}

func headf(m *migrator.Migrator) string {
	return fmt.Sprintf("%06d", head(m))
}

func TestMigrateVersion_NeverMigratedDatabase(t *testing.T) {
	t.Parallel()
	db, m, _ := newTestMigrator(t)
	var out bytes.Buffer

	code := runMigrate(context.Background(), []string{"version"}, db, m, migrator.RollbackFloor, &out)

	require.Equal(t, 0, code)
	assert.Contains(t, out.String(), "engine: sqlite")
	assert.Contains(t, out.String(), headf(m))
	assert.Contains(t, out.String(), "never been migrated")
}

func TestMigrateVersion_ReportsWhatTheDatabaseRecords(t *testing.T) {
	t.Parallel()
	db, m, _ := newMigratedTestMigrator(t)

	var out bytes.Buffer
	code := runMigrate(context.Background(), []string{"version"}, db, m, migrator.RollbackFloor, &out)

	require.Equal(t, 0, code)
	assert.Contains(t, out.String(), "the database records schema version "+headf(m))
	assert.NotContains(t, out.String(), "DIRTY")
}

// A dirty database is exactly when an operator runs `migrate version` first, so it has to answer
// there and say which of the two problems it is looking at.
func TestMigrateVersion_AnnouncesADirtyDatabase(t *testing.T) {
	t.Parallel()
	db, m, sqlDB := newMigratedTestMigrator(t)
	markDirty(t, m, sqlDB, head(m))

	var out bytes.Buffer
	code := runMigrate(context.Background(), []string{"version"}, db, m, migrator.RollbackFloor, &out)

	require.Equal(t, 0, code)
	assert.Contains(t, out.String(), headf(m))
	assert.Contains(t, out.String(), "DIRTY")
	assert.Contains(t, out.String(), "did not finish")
}

func TestMigrateTo_StepsUpToTheHeadAndPrintsThePlan(t *testing.T) {
	t.Parallel()
	db, m, _ := newTestMigrator(t)
	var out bytes.Buffer

	code := runMigrate(context.Background(), []string{"to", strconv.Itoa(head(m))}, db, m, migrator.RollbackFloor, &out)

	require.Equal(t, 0, code, out.String())
	assert.Contains(t, out.String(), "current schema version: none (never migrated)")
	assert.Contains(t, out.String(), "target schema version: "+headf(m))
	// Lowest first going up, and the whole chain is listed rather than summarised.
	assert.Contains(t, out.String(), "migrations to run, in order: 000001, ")
	assert.Contains(t, out.String(), headf(m))
	assert.Contains(t, out.String(), "now at schema version "+headf(m))

	version, dirty, err := m.Version(context.Background())
	require.NoError(t, err)
	assert.Equal(t, head(m), version)
	assert.False(t, dirty)
}

func TestMigrateTo_AlreadyThereIsNotAFailure(t *testing.T) {
	t.Parallel()
	db, m, _ := newMigratedTestMigrator(t)

	var out bytes.Buffer
	code := runMigrate(context.Background(), []string{"to", headf(m)}, db, m, migrator.RollbackFloor, &out)

	require.Equal(t, 0, code)
	assert.Contains(t, out.String(), "already at schema version "+headf(m))
	assert.NotContains(t, out.String(), "migrations to run")
}

// The direction the command exists for. migrator.RollbackFloor sits just below the head, so the steps down
// production allows are few; the floor is lowered here rather than in production so that the plan
// asserted is a long multi-step one, which is where the order and the listing matter.
func TestMigrateTo_StepsDownUnderALoweredFloor(t *testing.T) {
	t.Parallel()
	db, m, _ := newMigratedTestMigrator(t)

	var out bytes.Buffer
	code := runMigrate(context.Background(), []string{"to", "000041"}, db, m, 24, &out)

	require.Equal(t, 0, code, out.String())
	assert.Contains(t, out.String(), "current schema version: "+headf(m))
	assert.Contains(t, out.String(), "target schema version: 000041")
	// Highest first, these are the .down.sql files run from the top down, and the list is the
	// versions THIS engine carries rather than a count: 000067, 000052 and 000049 are on the other
	// three engines and 000042 is a MySQL migration, so SQLite steps from 000100 to 000099, 000098, 000097, 000096, 000095, 000094, 000093, 000092, 000091, 000090, 000089, 000088, 000087, 000086, 000085, 000084, 000083, 000082, 000081, 000080, 000079, 000078, 000077, 000076, 000075, 000074, 000073, 000072, 000071, 000070, 000069 and 000068, straight to 000066, then to 000065, 000064, 000063, 000062, 000061, 000060, 000059,
	// 000058, 000057, 000056, 000055, 000054, 000053 and 000051, then to 000050, straight from 000050 to 000048, and from 000043 to 000041. Spelled
	// out rather than derived, because the CHAIN is what is under test here: a migration added on
	// other engines alone must not appear in it.
	assert.Contains(t, out.String(), "migrations to run, in order: 000100, 000099, 000098, 000097, 000096, 000095, 000094, 000093, 000092, 000091, 000090, 000089, 000088, 000087, 000086, 000085, 000084, 000083, 000082, 000081, 000080, 000079, 000078, 000077, 000076, 000075, 000074, 000073, 000072, 000071, 000070, 000069, 000068, 000066, 000065, 000064, 000063, 000062, 000061, 000060, 000059, 000058, 000057, 000056, 000055, 000054, 000053, 000051, 000050, 000048, 000047, 000046, 000045, 000044, 000043\n")
	assert.Contains(t, out.String(), "now at schema version 000041")

	version, dirty, err := m.Version(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 41, version)
	assert.False(t, dirty)
}

// Both spellings of the same version reach the same number, and neither is read as octal.
func TestMigrateTo_AcceptsBareAndPaddedVersions(t *testing.T) {
	t.Parallel()
	for _, arg := range []string{"41", "000041"} {
		t.Run(arg, func(t *testing.T) {
			t.Parallel()
			db, m, _ := newTestMigrator(t)
			var out bytes.Buffer

			code := runMigrate(context.Background(), []string{"to", arg}, db, m, migrator.RollbackFloor, &out)

			// Below the floor, so refused, and the refusal names the number it parsed: 000041
			// for both forms, which is what shows the padded one was not read as octal 33.
			require.Equal(t, 1, code)
			assert.Contains(t, out.String(), "refusing to migrate to 000041")
			assert.NotContains(t, out.String(), "000033")
		})
	}
}

func TestMigrateTo_RefusesATargetBelowTheRollbackFloor(t *testing.T) {
	t.Parallel()
	db, m, _ := newMigratedTestMigrator(t)

	var out bytes.Buffer
	code := runMigrate(context.Background(), []string{"to", "30"}, db, m, migrator.RollbackFloor, &out)

	require.Equal(t, 1, code)
	assert.Contains(t, out.String(), "000030")
	assert.Contains(t, out.String(), "rollback is supported down to schema version")
	assert.Contains(t, out.String(), fmt.Sprintf("%06d", migrator.RollbackFloor),
		"the refusal names the FLOOR it enforces, which is not the head and does not move with it")
	assert.NotContains(t, out.String(), buildinfo.Version,
		"the running build is not the release that set the floor, so the refusal names no release")

	// It refused before touching anything.
	version, _, err := m.Version(context.Background())
	require.NoError(t, err)
	assert.Equal(t, head(m), version)
}

func TestMigrateTo_RefusesATargetAboveTheHead(t *testing.T) {
	t.Parallel()
	db, m, _ := newMigratedTestMigrator(t)

	var out bytes.Buffer
	aboveHead := head(m) + 1
	code := runMigrate(context.Background(), []string{"to", strconv.Itoa(aboveHead)}, db, m, migrator.RollbackFloor, &out)

	require.Equal(t, 1, code)
	assert.Contains(t, out.String(), fmt.Sprintf("%06d", aboveHead))
	assert.Contains(t, out.String(), headf(m))
	assert.Contains(t, out.String(), "newer release")
}

// A dirty database is refused before the plan is printed, so nothing suggests the command is
// about to run and the message is the runner's, which carries the two legal end states.
func TestMigrateTo_RefusesADirtyDatabase(t *testing.T) {
	t.Parallel()
	db, m, sqlDB := newMigratedTestMigrator(t)
	markDirty(t, m, sqlDB, head(m))

	var out bytes.Buffer
	code := runMigrate(context.Background(), []string{"to", strconv.Itoa(head(m))}, db, m, migrator.RollbackFloor, &out)

	require.Equal(t, 1, code)
	assert.Contains(t, out.String(), "dirty")
	assert.Contains(t, out.String(), headf(m))
	assert.NotContains(t, out.String(), "migrations to run")
}

func TestRunMigrate_UsageRefusals(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		args []string
		says string
	}{
		{"no subcommand", nil, "usage:"},
		{"unknown subcommand", []string{"sideways"}, `unknown migrate subcommand "sideways"`},
		{"version with an argument", []string{"version", "44"}, "takes no arguments"},
		{"to with no version", []string{"to"}, "exactly one version"},
		{"to with two versions", []string{"to", "44", "45"}, "exactly one version"},
		{"to with a word", []string{"to", "latest"}, `"latest" is not a schema version`},
		{"to with a negative number", []string{"to", "-1"}, `"-1" is not a schema version`},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			db, m, _ := newTestMigrator(t)
			var out bytes.Buffer

			code := runMigrate(context.Background(), c.args, db, m, migrator.RollbackFloor, &out)

			// 2, not 1: a mistyped command and a database that refused need different
			// responses, and the number is what a deployment script branches on. Asserted as
			// the literal for that reason: against the constant, both sides of the comparison
			// would move together and a renumbering would pass.
			require.Equal(t, 2, code)
			assert.Contains(t, out.String(), c.says)

			// Nothing was run.
			_, _, err := m.Version(context.Background())
			assert.ErrorIs(t, err, migrator.ErrNilVersion)
		})
	}
}

// markDirty leaves schema_migrations recording version at dirty, which is what an interrupted
// migration leaves behind. Written through the table rather than through the runner because the
// runner has no way to produce it deliberately, by design.
func markDirty(t *testing.T, m *migrator.Migrator, sqlDB *sql.DB, version int) {
	t.Helper()
	require.NoError(t, m.Force(context.Background(), version))
	// Force records the version clean, so the flag is flipped directly: the runner has no way to
	// leave a dirty row on purpose, which is the point of it.
	_, err := sqlDB.Exec("UPDATE schema_migrations SET dirty = 1")
	require.NoError(t, err)
}
