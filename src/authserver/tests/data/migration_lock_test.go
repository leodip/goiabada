package datatests

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"hash/crc32"
	"log/slog"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/data/datafactory"
	"github.com/leodip/goiabada/authserver/internal/data/migrator"
	"github.com/leodip/goiabada/authserver/internal/data/mssqldb"
	"github.com/leodip/goiabada/authserver/internal/data/mysqldb"
	"github.com/leodip/goiabada/authserver/internal/data/postgresdb"
	"github.com/leodip/goiabada/core/logging/logtest"
	mssql "github.com/microsoft/go-mssqldb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// migrationLockAnswerBudget is how long a start asked to stop has to answer, and how long a check
// that the migration lock is free has to take it. Each takes milliseconds when it works, and the
// budget is waited out only when it does not, so it is generous enough that no stall short of it
// fails a start or a release that works.
const migrationLockAnswerBudget = 20 * time.Second

// migrationLockPastTheOldGiveUp is how long a start queued behind the migration lock is held
// there by TestMigrationLock_AStartQueuedBehindTheLockWaitsPastTenSecondsAndSaysSo. MySQL's
// GET_LOCK used to wait ten seconds and then give up, so the queued process wrote an Error
// record, exited 1 and crash-looped; it waits indefinitely now, as PostgreSQL's and SQL Server's
// locks always did (#390 decision 6). Two seconds past the old limit, so a runner that still gave
// up would have done so with time to spare for the assertion to see it.
const migrationLockPastTheOldGiveUp = 12 * time.Second

// migrationLockRecordBudget is how long a start is allowed to take to reach the migration lock
// and say it is waiting: the open, the connection and, on SQL Server, the schema_migrations
// pre-create all come first.
const migrationLockRecordBudget = time.Minute

// migrationLockFinishBudget is how long the same migration is then allowed to take once the
// lock comes back. Generous: the whole chain runs inside it, and on SQL Server that is the
// slowest thing this package does.
const migrationLockFinishBudget = 3 * time.Minute

// TestMigrationLock_ARunnerWaitsForTheResourceAndGivesItBack is the only thing in this change
// that can tell a runner which TAKES the cross-process migration lock from one that never
// reaches for it (#268 decision 4, goal 2).
//
// Nothing else can. The lock resource names are pinned as strings by a unit test, which is a
// claim about a formula and not about a statement ever being issued; every chain, catalog and
// per-migration test in this package runs serially against its own isolated database, so all of
// them pass unchanged against an adapter with acquisition deleted. What would be lost is the one
// window the lock exists for: two Goiabada processes of different releases migrating one
// database during an upgrade, where the loser has to wait rather than apply the same files a
// second time over the winner's work.
//
// Modelled on database_create_test.go's holdCreationLock, which does this for #293's creation
// lock. The identity comes from the production symbol, migrator.MySQL / Postgres / SQLServer,
// rather than from a resource name restated here: a test holding the WRONG resource passes
// whatever the runner does.
//
// The holder is a second *sql.Conn out of the isolated database's own pool, which is a distinct
// SESSION on all three engines, and a session is all these locks are scoped to. Two processes
// are not needed, and could not be observed from inside one test anyway.
//
// SQLite is skipped: it has no session-scoped lock statement to contend on, and the runner
// excludes itself there with a process-wide mutex instead.
//
// Takes about 1-2 s on MySQL and SQL Server because it creates an isolated database and migrates
// the full chain once the lock is released.
//
// Run via: ./run-tests.sh --type data --db <mysql|postgres|mssql> --run TestMigrationLock
func TestMigrationLock_ARunnerWaitsForTheResourceAndGivesItBack(t *testing.T) {
	t.Parallel()

	if !hasSessionMigrationLock() {
		t.Skipf("%s has no session-scoped migration lock: its exclusion is a process-wide mutex", dbType())
	}

	h := newIsolatedDB(t)
	eng := migrationLockEngine(t, h.Name)

	release, waiters := holdMigrationLockWithWaiters(t, h, eng)
	done := runInBackground(func() error { return h.Migrator.Up(context.Background()) })

	awaitMigrationLockWaiter(t, waiters, done)

	release()
	select {
	case err := <-done:
		require.NoErrorf(t, err, "the chain must run once the lock is released on %s", dbType())
	case <-time.After(migrationLockFinishBudget):
		t.Fatalf("Up() did not finish within %s after the migration lock was released on %s",
			migrationLockFinishBudget, dbType())
	}

	// And the runner gave the resource back. This is the half acquisition alone does not buy: a
	// runner that locked and never unlocked would pass everything above and then block every
	// later migrator on this database, on all three server engines, for as long as the session
	// holding it lives.
	requireMigrationLockIsFree(t, h, eng, "after a successful migration")
}

// TestMigrationLock_AFailedMigrationStillGivesTheResourceBack is the error path of the same
// property, and it needs a database of its own: on MySQL and SQL Server the failure it forces
// leaves migration 000001 half applied, while on PostgreSQL the transactional step rolls back
// whole and leaves the database clean at NilVersion (#1319).
//
// The failure is a `clients` table pre-created by hand. Migration 000001 creates that table on
// all three engines, so the very first up file dies for a reason no renumbering can move, and
// the chain never gets far enough to depend on any down file. That matters here: the downs below
// 000024 have never been executed and two of them are recorded as broken on SQL Server, which is
// a later stage's problem and must not be this test's.
//
// Run via: ./run-tests.sh --type data --db <mysql|postgres|mssql> --run TestMigrationLock
func TestMigrationLock_AFailedMigrationStillGivesTheResourceBack(t *testing.T) {
	if !hasSessionMigrationLock() {
		t.Skipf("%s has no session-scoped migration lock: its exclusion is a process-wide mutex", dbType())
	}

	h := newIsolatedDB(t)
	eng := migrationLockEngine(t, h.Name)

	_, err := h.SQL.Exec("CREATE TABLE clients (id BIGINT NOT NULL)")
	require.NoErrorf(t, err, "seed the collision migration 000001 will hit on %s", dbType())

	upErr := h.Migrator.Up(context.Background())
	require.Errorf(t, upErr,
		"000001 must fail against a clients table that already exists on %s", dbType())
	assert.Containsf(t, upErr.Error(), "000001",
		"the failure must come from migration 000001 rather than an earlier lock error on %s: %v", dbType(), upErr)
	require.NotErrorIs(t, upErr, migrator.ErrMigrationLockNotHeld)

	version, dirty, verErr := h.Migrator.Version(context.Background())
	if dbType() == data.Postgres {
		var dirtyErr migrator.DirtyError
		require.NotErrorAsf(t, upErr, &dirtyErr, "PostgreSQL rolls back a failed step without reporting DirtyError: %v", upErr)
		assert.Truef(t, migrator.IsNilVersion(verErr),
			"PostgreSQL must roll back 000001 cleanly and leave schema_migrations empty, got version=%d dirty=%t err=%v", version, dirty, verErr)
		assert.False(t, dirty, "PostgreSQL must not mark a rolled-back migration dirty")
	} else {
		// On MySQL and SQL Server the dirty marker is the evidence the failure was the migration's
		// and not the fixture's: the runner writes it before the file runs and clears it after.
		require.NoErrorf(t, verErr, "read the version the failed migration recorded on %s", dbType())
		require.Truef(t, dirty, "the failed migration must leave the database dirty on %s", dbType())
		require.Equalf(t, 1, version, "and dirty at the version whose file failed on %s", dbType())
	}

	requireMigrationLockIsFree(t, h, eng, "after a migration whose file failed")
}

// TestMigrationLock_RefusesReacquiringLockAlreadyHeldBySession holds #1319's re-entrant refusal on
// all three server engines: taking the migration lock on a session that already holds it fails in
// the same statement with ErrMigrationLockNotHeld without incrementing the re-entrant lock count,
// so a single Unlock still releases the resource for another session. A second Unlock is refused:
// a start with nothing to migrate learns only there that the lock was not its own any more.
//
// Run via: ./run-tests.sh --type data --db <mysql|postgres|mssql> --run TestMigrationLock
func TestMigrationLock_RefusesReacquiringLockAlreadyHeldBySession(t *testing.T) {
	t.Parallel()

	if !hasSessionMigrationLock() {
		t.Skipf("%s has no session-scoped migration lock: its exclusion is a process-wide mutex", dbType())
	}

	ctx := context.Background()
	h := newIsolatedDB(t)
	eng := migrationLockEngine(t, h.Name)

	conn, err := h.SQL.Conn(ctx)
	require.NoErrorf(t, err, "pin a session on %s", dbType())
	defer func() { _ = conn.Close() }()

	require.NoErrorf(t, eng.Lock(ctx, conn), "initial lock acquisition must succeed on %s", dbType())
	unlocked := false
	t.Cleanup(func() {
		if !unlocked {
			_ = eng.Unlock(context.Background(), conn)
		}
	})

	require.ErrorIsf(t, eng.Lock(ctx, conn), migrator.ErrMigrationLockNotHeld,
		"Lock on a session that already holds the lock must refuse on %s", dbType())
	require.ErrorIsf(t, eng.LockReporting(ctx, conn, nil), migrator.ErrMigrationLockNotHeld,
		"LockReporting on a session that already holds the lock must refuse on %s", dbType())

	require.NoErrorf(t, eng.Unlock(ctx, conn), "one unlock must release the single held lock on %s", dbType())
	unlocked = true

	again := eng.Unlock(ctx, conn)
	require.Errorf(t, again, "releasing a lock the session no longer holds must be reported on %s", dbType())
	if dbType() != data.MSSQL { // where sp_releaseapplock raises an error of its own
		require.ErrorIsf(t, again, migrator.ErrMigrationLockNotHeld, "on %s", dbType())
	}

	// If either refused acquisition incremented the re-entrant lock count, the session still holds
	// the lock and a fresh pool cannot take it.
	requireMigrationLockIsFree(t, h, eng, "after one unlock following refused re-acquisitions")
}

// TestMigrationLock_StopsCleanlyWhenLockReleasedUnderRunningMigrator holds #1319 on all three
// server engines: if the session loses the migration lock during step 1, step 1 finishes clean and
// the runner refuses before step 2 with ErrMigrationLockNotHeld, leaving step 2 unapplied and the
// recorded version clean at 1.
//
// Run via: ./run-tests.sh --type data --db <mysql|postgres|mssql> --run TestMigrationLock
func TestMigrationLock_StopsCleanlyWhenLockReleasedUnderRunningMigrator(t *testing.T) {
	t.Parallel()

	if !hasSessionMigrationLock() {
		t.Skipf("%s has no session-scoped migration lock: its exclusion is a process-wide mutex", dbType())
	}

	ctx := context.Background()
	h := newIsolatedDB(t)
	eng := migrationLockEngine(t, h.Name)

	var releaseSQL string
	switch dbType() {
	case data.Postgres:
		releaseSQL = "SELECT pg_advisory_unlock_all();"
	case data.MySQL:
		releaseSQL = "SELECT RELEASE_ALL_LOCKS();"
	case data.MSSQL:
		var schema string
		require.NoError(t, h.SQL.QueryRowContext(ctx, "SELECT SCHEMA_NAME()").Scan(&schema))
		// Same golang-migrate resource formula as migrator.SQLServer: CRC32("<schema>\x00<db>") * salt.
		sum := crc32.ChecksumIEEE([]byte(schema+"\x00"+h.Name)) * 1486364155
		releaseSQL = fmt.Sprintf("EXEC sp_releaseapplock @Resource = N'%s', @LockOwner = 'Session';",
			strconv.FormatUint(uint64(sum), 10))
	}

	files := fstest.MapFS{
		"migrations/000001_first.up.sql": &fstest.MapFile{
			Data: []byte("CREATE TABLE lock_loss_t1 (id INT NOT NULL);\n" + releaseSQL + "\n"),
		},
		"migrations/000002_second.up.sql": &fstest.MapFile{
			Data: []byte("CREATE TABLE lock_loss_t2 (id INT NOT NULL);\n"),
		},
	}
	m, err := migrator.New(h.SQL, files, "migrations", eng)
	require.NoError(t, err)

	err = m.Up(ctx)
	require.ErrorIsf(t, err, migrator.ErrMigrationLockNotHeld,
		"runner must stop with ErrMigrationLockNotHeld when lock is released before step 2 on %s", dbType())

	version, dirty, verErr := m.Version(ctx)
	require.NoErrorf(t, verErr, "read version after lock loss on %s", dbType())
	assert.Equal(t, 1, version, "version must stop at step 1 on %s", dbType())
	assert.False(t, dirty, "version must remain clean after lock loss on %s", dbType())

	assert.True(t, tableExistsOnEngine(t, h, "lock_loss_t1"), "step 1 applied on %s", dbType())
	assert.False(t, tableExistsOnEngine(t, h, "lock_loss_t2"), "step 2 must not run after lock loss on %s", dbType())
	requireMigrationLockIsFree(t, h, eng, "after stopping on lost migration lock")
}

// TestMigrationLock_PostgresVersionMovedBetweenStepsStopsCleanly holds #1319 on PostgreSQL: when
// schema_migrations moves between two steps (as when another session migrates concurrently behind
// a misconfigured pooler), step 2 detects the unexpected version inside its transaction and stops
// with ErrMigrationLockNotHeld before executing step 2.
//
// Run via: ./run-tests.sh --type data --db postgres --run TestMigrationLock
func TestMigrationLock_PostgresVersionMovedBetweenStepsStopsCleanly(t *testing.T) {
	t.Parallel()

	if dbType() != data.Postgres {
		t.Skipf("in-transaction version continuity check is PostgreSQL-specific (skipped on %s)", dbType())
	}

	ctx := context.Background()
	h := newIsolatedDB(t)
	eng := migrationLockEngine(t, h.Name)

	_, err := h.SQL.ExecContext(ctx, `
		CREATE OR REPLACE FUNCTION bump_schema_migrations_version() RETURNS trigger AS $$
		BEGIN
			IF NEW.version = 1 AND NOT NEW.dirty THEN
				UPDATE schema_migrations SET version = 99 WHERE version = 1;
			END IF;
			RETURN NEW;
		END;
		$$ LANGUAGE plpgsql;
		CREATE TRIGGER bump_schema_migrations_after_step1
			AFTER INSERT ON schema_migrations
			FOR EACH ROW EXECUTE FUNCTION bump_schema_migrations_version();
	`)
	require.NoError(t, err)

	files := fstest.MapFS{
		"migrations/000001_first.up.sql":  &fstest.MapFile{Data: []byte("CREATE TABLE pg_moved_t1 (id INT NOT NULL);\n")},
		"migrations/000002_second.up.sql": &fstest.MapFile{Data: []byte("CREATE TABLE pg_moved_t2 (id INT NOT NULL);\n")},
	}
	m, err := migrator.New(h.SQL, files, "migrations", eng)
	require.NoError(t, err)

	err = m.Up(ctx)
	require.ErrorIs(t, err, migrator.ErrMigrationLockNotHeld)

	version, dirty, verErr := m.Version(ctx)
	require.NoError(t, verErr)
	assert.Equal(t, 99, version)
	assert.False(t, dirty)
	assert.True(t, tableExistsOnEngine(t, h, "pg_moved_t1"))
	assert.False(t, tableExistsOnEngine(t, h, "pg_moved_t2"), "step 2 must not apply when version moved")
	requireMigrationLockIsFree(t, h, eng, "after stopping on moved version")
}

// TestMigrationLock_PostgresFailingDownFileRollsBackCleanly holds #1319 on PostgreSQL for down
// steps: a failing .down.sql rolls back its statements and leaves schema_migrations clean at the
// version before the rollback.
//
// Run via: ./run-tests.sh --type data --db postgres --run TestMigrationLock
func TestMigrationLock_PostgresFailingDownFileRollsBackCleanly(t *testing.T) {
	t.Parallel()

	if dbType() != data.Postgres {
		t.Skipf("transactional step rollback is PostgreSQL-specific (skipped on %s)", dbType())
	}

	ctx := context.Background()
	h := newIsolatedDB(t)
	eng := migrationLockEngine(t, h.Name)

	files := fstest.MapFS{
		"migrations/000001_first.up.sql":   &fstest.MapFile{Data: []byte("CREATE TABLE pg_down_t1 (id INT NOT NULL);\n")},
		"migrations/000001_first.down.sql": &fstest.MapFile{Data: []byte("DROP TABLE pg_down_t1;\n")},
		"migrations/000002_second.up.sql":  &fstest.MapFile{Data: []byte("CREATE TABLE pg_down_t2 (id INT NOT NULL);\n")},
		// Use a syntactically valid runtime error after DROP TABLE so PostgreSQL actually executes
		// DROP TABLE before failing (a syntax error would reject the whole batch at parse time).
		"migrations/000002_second.down.sql": &fstest.MapFile{
			Data: []byte("DROP TABLE pg_down_t2;\nDO $$ BEGIN RAISE EXCEPTION 'injected down migration failure'; END $$;\n"),
		},
	}
	m, err := migrator.New(h.SQL, files, "migrations", eng)
	require.NoError(t, err)
	require.NoError(t, m.Up(ctx))

	downErr := m.Migrate(ctx, 1)
	require.Error(t, downErr)
	var dirtyErr migrator.DirtyError
	require.NotErrorAs(t, downErr, &dirtyErr)
	assert.Contains(t, downErr.Error(), "000002_second.down.sql")
	assert.Contains(t, downErr.Error(), "injected down migration failure")

	version, dirty, verErr := m.Version(ctx)
	require.NoError(t, verErr)
	assert.Equal(t, 2, version, "failed down step must leave schema at version 2")
	assert.False(t, dirty, "failed down step must stay clean on PostgreSQL")
	assert.True(t, tableExistsOnEngine(t, h, "pg_down_t2"), "dropped table must roll back on PostgreSQL")
	requireMigrationLockIsFree(t, h, eng, "after a failed PostgreSQL down migration")
}

func tableExistsOnEngine(t *testing.T, h *isolatedDB, table string) bool {
	t.Helper()
	var count int
	switch dbType() {
	case data.Postgres:
		require.NoError(t, h.SQL.QueryRow(
			"SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = $1", table).Scan(&count))
	case data.MySQL:
		require.NoError(t, h.SQL.QueryRow(
			"SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = ?", table).Scan(&count))
	case data.MSSQL:
		require.NoError(t, h.SQL.QueryRow(
			"SELECT COUNT(*) FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = SCHEMA_NAME() AND TABLE_NAME = @p1", table).Scan(&count))
	default:
		t.Fatalf("tableExistsOnEngine unsupported on %s", dbType())
	}
	return count > 0
}

// TestMigrationLock_AStartQueuedBehindTheLockWaitsPastTenSecondsAndSaysSo is #390 decisions 6
// and 7 on the real engines, through the start itself: datafactory.NewDatabase, the call the
// auth server's main makes, against a database whose migration lock another session holds.
//
// Two things a pod queued behind another pod's migration used to get wrong. On MySQL it gave up
// after ten seconds and crash-looped, the one engine-specific route into CrashLoopBackOff; on
// every engine it wrote nothing while it waited, so it could not be told from a hung one. So the
// start must say it is waiting, once, before it waits; still be waiting well past the old ten
// seconds; and then migrate, saying so, once the lock comes back.
//
// The hold is a second session out of the isolated database's own pool, as in the tests above,
// on the resource the production engine names. Holding the wrong resource would let a start that
// never reached for the lock pass the wait half, and fail only the record half, for the wrong
// reason.
//
// Stays serial (captures the global logger through logtest.CaptureSlog and asserts the 12 s wait)
// and takes ~12-14 s on MySQL, PostgreSQL and SQL Server because holding the lock for 12 s past
// MySQL's old 10 s give-up is the behavior under test.
//
// Run via: ./run-tests.sh --type data --db <mysql|postgres|mssql> --run TestMigrationLock
func TestMigrationLock_AStartQueuedBehindTheLockWaitsPastTenSecondsAndSaysSo(t *testing.T) {
	if !hasSessionMigrationLock() {
		t.Skipf("%s has no session-scoped migration lock: its exclusion is a process-wide mutex", dbType())
	}

	h := newIsolatedDB(t)
	eng := migrationLockEngine(t, h.Name)

	release := holdMigrationLock(t, h, eng)
	capture := logtest.CaptureSlog(t)
	done := startInBackground(t, h.Name)

	awaitRecord(t, capture, done, "waiting for the migration lock")
	select {
	case res := <-done:
		t.Fatalf("the start ended within %s of saying it was waiting, while the migration lock was still held (it answered %v). "+
			"A queued start must wait for the lock rather than give up and be restarted (#390 decision 6)",
			migrationLockPastTheOldGiveUp, res.err)
	case <-time.After(migrationLockPastTheOldGiveUp):
	}
	assert.Empty(t, recordsNamed(capture, "migrating the database"),
		"nothing may migrate while another session holds the lock")

	release()
	select {
	case res := <-done:
		require.NoErrorf(t, res.err, "the start must migrate once the lock is released on %s", dbType())
	case <-time.After(migrationLockFinishBudget):
		t.Fatalf("the start did not finish within %s after the migration lock was released on %s",
			migrationLockFinishBudget, dbType())
	}

	waits := recordsNamed(capture, "waiting for the migration lock")
	require.Len(t, waits, 1, "the wait is said once, however long it lasts")
	assert.Equal(t, slog.LevelInfo, waits[0].Level, "waiting is lifecycle, which is Info")
	assert.Empty(t, waits[0].Attrs, "the record names no resource: an operator has nothing to do with it")

	assert.Equal(t,
		[]string{"opening the database", "waiting for the migration lock", "migrating the database", "database migrated"},
		messageOrder(capture, "opening the database", "waiting for the migration lock", "migrating the database",
			"database migrated", "no need to migrate the database"),
		"the start waited, then migrated the never-migrated database, and said each in that order")
	migrating := recordsNamed(capture, "migrating the database")
	require.Len(t, migrating, 1)
	assert.Equal(t, int64(0), migrating[0].Attrs["from_version"], "the isolated database was never migrated")

	requireMigrationLockIsFree(t, h, eng, "after a start that waited for it")
}

// TestMigrationLock_AStartQueuedBehindAnotherPodsMigrationSaysSoTwice is decision 7's own example:
// the queued start waits, and when the lock comes back the other process has already migrated, so
// it writes the wait record and then "no need to migrate the database".
//
// Stays serial (captures the global logger through logtest.CaptureSlog) and takes ~1-1.5 s on
// MySQL and SQL Server to create and migrate its isolated database to head before starting the
// queued replica.
//
// Run via: ./run-tests.sh --type data --db <mysql|postgres|mssql> --run TestMigrationLock
func TestMigrationLock_AStartQueuedBehindAnotherPodsMigrationSaysSoTwice(t *testing.T) {
	if !hasSessionMigrationLock() {
		t.Skipf("%s has no session-scoped migration lock: its exclusion is a process-wide mutex", dbType())
	}

	h := newIsolatedDB(t)
	eng := migrationLockEngine(t, h.Name)
	require.NoErrorf(t, h.Migrator.Up(context.Background()), "the other pod's migration, already done, on %s", dbType())

	release := holdMigrationLock(t, h, eng)
	capture := logtest.CaptureSlog(t)
	done := startInBackground(t, h.Name)

	awaitRecord(t, capture, done, "waiting for the migration lock")
	release()
	select {
	case res := <-done:
		require.NoErrorf(t, res.err, "the start must carry on once the lock is released on %s", dbType())
	case <-time.After(migrationLockFinishBudget):
		t.Fatalf("the start did not finish within %s after the migration lock was released on %s",
			migrationLockFinishBudget, dbType())
	}

	assert.Equal(t,
		[]string{"waiting for the migration lock", "no need to migrate the database"},
		messageOrder(capture, "waiting for the migration lock", "migrating the database",
			"database migrated", "no need to migrate the database"))
}

// TestMigrationLock_AStartWithTheLockFreeSaysNothingAboutWaiting is the other half of the wait
// record: the start tries the lock without waiting first, and only a held lock is a wait to
// report. A start that wrote it every time would tell an operator nothing.
//
// Stays serial (captures the global logger through logtest.CaptureSlog) and takes ~1-1.5 s on
// MySQL and SQL Server to create and migrate its isolated database from empty.
//
// Run via: ./run-tests.sh --type data --db <mysql|postgres|mssql> --run TestMigrationLock
func TestMigrationLock_AStartWithTheLockFreeSaysNothingAboutWaiting(t *testing.T) {
	if !hasSessionMigrationLock() {
		t.Skipf("%s has no session-scoped migration lock: its exclusion is a process-wide mutex", dbType())
	}

	h := newIsolatedDB(t)
	eng := migrationLockEngine(t, h.Name)

	capture := logtest.CaptureSlog(t)
	res := <-startInBackground(t, h.Name)
	require.NoErrorf(t, res.err, "the start must migrate a database nobody else is migrating on %s", dbType())

	assert.Equal(t,
		[]string{"migrating the database", "database migrated"},
		messageOrder(capture, "waiting for the migration lock", "migrating the database",
			"database migrated", "no need to migrate the database"),
		"a free lock is taken at once, so there was no wait to say")

	requireMigrationLockIsFree(t, h, eng, "after a start that took it at once")
}

// TestMigrationLock_AStopWhileQueuedEndsTheWait is #390 decision 9 for the one wait decision 6
// made indefinite: a start queued behind another session's migration lock, asked to stop, stops
// waiting at once rather than when the lock comes back, migrates nothing, and leaves nothing behind
// that keeps the lock from the others once its holder releases it.
//
// Run via: ./run-tests.sh --type data --db <mysql|postgres|mssql> --run TestMigrationLock
func TestMigrationLock_AStopWhileQueuedEndsTheWait(t *testing.T) {
	if !hasSessionMigrationLock() {
		t.Skipf("%s has no session-scoped migration lock: its exclusion is a process-wide mutex", dbType())
	}

	h := newIsolatedDB(t)
	eng := migrationLockEngine(t, h.Name)

	release := holdMigrationLock(t, h, eng)
	capture := logtest.CaptureSlog(t)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	done := startInBackgroundWith(t, ctx, h.Name)

	awaitRecord(t, capture, done, "waiting for the migration lock")
	stop()
	select {
	case res := <-done:
		require.ErrorIsf(t, res.err, context.Canceled,
			"the stop is answered as the cancellation it was, so the process can tell it from a failure, on %s", dbType())
	case <-time.After(migrationLockAnswerBudget):
		t.Fatalf("the start went on waiting for the migration lock for %s after it was asked to stop on %s",
			migrationLockAnswerBudget, dbType())
	}
	assert.Empty(t, recordsNamed(capture, "migrating the database"), "a stopped start migrates nothing")
	assert.Empty(t, recordsNamed(capture, "database migration stopped"), "no migration was under way")

	release()
	requireMigrationLockIsFree(t, h, eng, "after a start queued behind it was stopped")
}

// TestMigrationLock_AStopDuringTheMigrationsGivesTheLockBack: a start stopped while it migrates
// releases the migration lock itself, as a finished one does, whatever became of its context. The
// stop arrives as the start says it is migrating, after the lock and before the first file, so it
// lands between files on every engine; the runner's own tests hold a stop landing inside a file.
//
// Run via: ./run-tests.sh --type data --db <mysql|postgres|mssql> --run TestMigrationLock
func TestMigrationLock_AStopDuringTheMigrationsGivesTheLockBack(t *testing.T) {
	if !hasSessionMigrationLock() {
		t.Skipf("%s has no session-scoped migration lock: its exclusion is a process-wide mutex", dbType())
	}

	h := newIsolatedDB(t)
	eng := migrationLockEngine(t, h.Name)

	capture := logtest.CaptureSlog(t)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	previous := slog.Default()
	slog.SetDefault(slog.New(stoppingHandler{Handler: previous.Handler(), message: "migrating the database", stop: stop}))
	t.Cleanup(func() { slog.SetDefault(previous) })

	var res startResult
	select {
	case res = <-startInBackgroundWith(t, ctx, h.Name):
	case <-time.After(migrationLockRecordBudget):
		t.Fatalf("the start did not stop within %s of being asked to on %s", migrationLockRecordBudget, dbType())
	}

	var stopped migrator.StoppedError
	require.ErrorAsf(t, res.err, &stopped, "a stop is answered as one on %s: %v", dbType(), res.err)
	assert.NotContainsf(t, res.err.Error(), "migration lock",
		"the release ran whatever became of the start's context, so nothing about the lock joins the stop on %s", dbType())
	require.Len(t, recordsNamed(capture, "database migration stopped"), 1)

	_, dirty, err := h.Migrator.Version(context.Background())
	assert.Truef(t, migrator.IsNilVersion(err), "nothing ran, so nothing is recorded on %s: %v", dbType(), err)
	assert.False(t, dirty)
	requireMigrationLockIsFree(t, h, eng, "after a start stopped while it migrated")
}

// stoppingHandler calls stop as soon as a record carrying message is written.
type stoppingHandler struct {
	slog.Handler
	message string
	stop    func()
}

func (h stoppingHandler) Handle(ctx context.Context, r slog.Record) error {
	err := h.Handler.Handle(ctx, r)
	if r.Message == h.message {
		h.stop()
	}
	return err
}

// startResult is what a start in the background answered.
type startResult struct{ err error }

// startInBackground runs datafactory.NewDatabase against the isolated database named, in a
// goroutine, as the auth server's main would, with Create off since the database exists. The
// opened pool is closed on t before the isolated database's own drop runs, which needs no session
// left on it.
func startInBackground(t *testing.T, name string) <-chan startResult {
	t.Helper()
	return startInBackgroundWith(t, context.Background(), name)
}

// startInBackgroundWith is startInBackground under ctx, which is how a case stops the start.
func startInBackgroundWith(t *testing.T, ctx context.Context, name string) <-chan startResult {
	t.Helper()
	cfg := appConfig.Database
	cfg.Name = name
	cfg.Create = false

	opened := make(chan data.Database, 1)
	t.Cleanup(func() {
		select {
		case db := <-opened:
			closeStarted(db)
		default:
		}
	})

	done := make(chan startResult, 1)
	go func() {
		db, err := datafactory.NewDatabase(ctx, &cfg, dataKey, nil, false)
		if db != nil {
			opened <- db
		}
		done <- startResult{err: err}
	}()
	return done
}

// closeStarted closes the pool a start opened.
func closeStarted(db data.Database) {
	switch concrete := db.(type) {
	case *mysqldb.Database:
		_ = concrete.DB.Close()
	case *postgresdb.Database:
		_ = concrete.DB.Close()
	case *mssqldb.Database:
		_ = concrete.DB.Close()
	}
}

// awaitRecord waits until the start writes message, failing if the start ends first or does not
// get there within migrationLockRecordBudget.
func awaitRecord(t *testing.T, capture *logtest.SlogCapture, done <-chan startResult, message string) {
	t.Helper()
	deadline := time.After(migrationLockRecordBudget)
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		if len(recordsNamed(capture, message)) > 0 {
			return
		}
		select {
		case res := <-done:
			t.Fatalf("the start ended (answering %v) without writing %q while another session held the migration lock on %s",
				res.err, message, dbType())
		case <-deadline:
			t.Fatalf("the start did not write %q within %s while another session held the migration lock on %s",
				message, migrationLockRecordBudget, dbType())
		case <-tick.C:
		}
	}
}

func recordsNamed(capture *logtest.SlogCapture, message string) []logtest.CapturedRecord {
	var found []logtest.CapturedRecord
	for _, r := range capture.Records() {
		if r.Message == message {
			found = append(found, r)
		}
	}
	return found
}

// messageOrder is the captured messages among wanted, in the order they were written.
func messageOrder(capture *logtest.SlogCapture, wanted ...string) []string {
	keep := map[string]bool{}
	for _, w := range wanted {
		keep[w] = true
	}
	var order []string
	for _, r := range capture.Records() {
		if keep[r.Message] {
			order = append(order, r.Message)
		}
	}
	return order
}

// TestMigrationLock_ThePreCreateGivesTheResourceBack covers the one place outside the runner
// that takes the migration lock: SQL Server's and PostgreSQL's schema_migrations pre-creates,
// each a catalog check followed by a CREATE, safe only while the lock is held (#293, #686
// section 10).
//
// It holds the same resource on the same instance, so it owes the same two things Migrator.run
// owes and for the same reasons: the lock has to come back, and a session that failed to give it
// back must not return to the pool. NewMigrator is where that happens, and newIsolatedDB already
// called it, so this drops the table that construction created, asks a SECOND construction
// against the same database and then takes the resource from a pool of its own. The drop is what
// puts the lock under test: a pre-create finding the table already there takes no lock at all,
// since there is nothing to create and the lock may be held by another process's migration, which
// the start then waits for in the runner, where it says so (#390 decision 7).
//
// Both DDL outcomes run, because they leave the function through different returns: a CREATE the
// server refuses returns its error with the lock still held, and only the deferred unlock gives it
// back on that path.
//
// SQL Server and PostgreSQL only, the engines whose pre-create reaches for the lock: MySQL and
// SQLite create the table with a plain IF NOT EXISTS, which their engines make atomic.
//
// Run via: ./run-tests.sh --type data --db <postgres|mssql> --run TestMigrationLock
func TestMigrationLock_ThePreCreateGivesTheResourceBack(t *testing.T) {
	if !preCreateTakesTheLock() {
		t.Skipf("%s pre-creates schema_migrations with one atomic statement, under no lock", dbType())
	}

	for _, failDDL := range []bool{false, true} {
		name := "the create succeeds"
		if failDDL {
			name = "the create fails"
		}
		t.Run(name, func(t *testing.T) {
			h := newIsolatedDB(t)
			eng := migrationLockEngine(t, h.Name)

			_, err := h.SQL.Exec("DROP TABLE schema_migrations")
			require.NoError(t, err, "clear the table the fixture's own construction created")
			if failDDL {
				// An object of the same name that is not a table: the pre-create's existence check
				// sees none and issues the CREATE, which the server refuses for the name. On
				// PostgreSQL a type, since to_regclass finds relations alone and the table's own
				// row type collides with it; on SQL Server a view, which is not of type U.
				collision := "CREATE VIEW schema_migrations AS SELECT CAST(0 AS BIGINT) AS version, CAST(0 AS BIT) AS dirty"
				if dbType() == data.Postgres {
					collision = "CREATE TYPE schema_migrations AS ENUM ('collision')"
				}
				_, err = h.SQL.Exec(collision)
				require.NoError(t, err, "seed the collision the CREATE will hit")
			}

			// The pre-create runs inside NewMigrator, so this is what puts the lock ceremony under
			// test rather than the runner's own.
			_, err = h.DB.NewMigrator(context.Background(), nil)
			if failDDL {
				require.Errorf(t, err, "the CREATE must fail on the seeded collision on %s", dbType())
				assert.Contains(t, err.Error(), "unable to create the schema_migrations table")
			} else {
				require.NoErrorf(t, err, "construct a second migrator, which pre-creates schema_migrations again on %s", dbType())
			}

			requireMigrationLockIsFree(t, h, eng, "after the schema_migrations pre-create")
		})
	}
}

// concurrentStarts is how many starts TestMigrationLock_StartsTogetherOnAnEmptyDatabaseAllSucceed
// runs at once: more than a Deployment's usual replicas plus its surge pod, so a pre-create that
// races shows within one run rather than once in many.
const concurrentStarts = 8

// TestMigrationLock_StartsTogetherOnAnEmptyDatabaseAllSucceed is a fresh install's first start:
// several replicas of the auth server, the setup wizard's default being two, opening one empty
// database at the same moment. Every start must come up, one migrating and the others finding it
// done, rather than any failing the pre-create of schema_migrations and being restarted.
//
// PostgreSQL's CREATE TABLE IF NOT EXISTS is not atomic: two sessions can both find the table
// absent, and the loser fails on pg_type's unique index (SQLSTATE 23505). Under Argo CD, the two
// pods of a fresh install hit it, and one restarted (#686 section 10).
//
// The drop leaves the isolated database as a first start finds it, with no version table.
// Stays serial (captures the global logger through logtest.CaptureSlog) and takes ~1-1.5 s on
// MySQL and SQL Server to create and migrate the isolated database under eight concurrent starts.
//
// Run via: ./run-tests.sh --type data --db <mysql|postgres|mssql> --run TestMigrationLock
func TestMigrationLock_StartsTogetherOnAnEmptyDatabaseAllSucceed(t *testing.T) {
	if !hasSessionMigrationLock() {
		t.Skipf("%s has no session-scoped migration lock: its exclusion is a process-wide mutex", dbType())
	}

	h := newIsolatedDB(t)
	_, err := h.SQL.Exec("DROP TABLE schema_migrations")
	require.NoError(t, err, "clear the table the fixture's own construction created")

	capture := logtest.CaptureSlog(t)
	starts := make([]<-chan startResult, concurrentStarts)
	for i := range starts {
		starts[i] = startInBackground(t, h.Name)
	}
	for i, done := range starts {
		select {
		case res := <-done:
			require.NoErrorf(t, res.err, "start %d of %d on an empty %s database", i+1, concurrentStarts, dbType())
		case <-time.After(migrationLockFinishBudget):
			t.Fatalf("start %d of %d did not finish within %s on %s", i+1, concurrentStarts, migrationLockFinishBudget, dbType())
		}
	}

	assert.Len(t, recordsNamed(capture, "database migrated"), 1, "one start migrates")
	assert.Len(t, recordsNamed(capture, "no need to migrate the database"), concurrentStarts-1,
		"every other start finds the schema at head")
}

// releaseApplockStatement is the fragment identifying the one statement the fault below refuses.
// It is matched rather than restated in full because the engine builds it with its own
// placeholder; matching the procedure name is enough to pick it out of everything else the
// pre-create issues, and too little to pick out anything it should not.
const releaseApplockStatement = "sp_releaseapplock"

// errPrecreateUnlockFault is the failure injected into that statement. A sentinel, so the
// assertion is identity rather than a string match on whatever the driver would have said.
var errPrecreateUnlockFault = errors.New("injected sp_releaseapplock failure")

// TestMigrationLock_ThePreCreateGivesTheResourceBackWhenTheReleaseFails is the failure half of the
// test above, and the only thing that can tell the pre-create's cleanup from its absence.
//
// The test above exercises a release that works, which is every run against a healthy database, so
// it stays green with the cleanup deleted: on that path the code being protected never executes.
// What the cleanup exists for is the other path. When sp_releaseapplock fails, the session still
// holds an exclusive session-scoped lock that later migrators wait on indefinitely, and returning
// it to the pool hands that lock to the next borrower for the life of the process. So the failure
// has to be reported rather than swallowed, and the connection destroyed rather than pooled.
//
// The fault goes into the real go-mssqldb driver rather than a fake one, and into exactly one
// statement. Acquisition, the catalog check, the CREATE and the release are all issued against the
// real SQL Server; only the release's answer is replaced. A scripted driver would prove the code
// calls something, and nothing about whether a real exclusive lock came back, which is the only
// question here. NewMigrator is called unchanged: no production seam, hook or build tag stands
// behind this, which is what makes it a test of the shipped path.
//
// Both DDL outcomes run, because they leave the function through different returns. A successful
// CREATE reaches the end and the deferred unlock supplies the error; a failing CREATE is already
// returning one, and the unlock's has to join it rather than replace it.
//
// SQL Server only: the fault goes into the go-mssqldb driver. PostgreSQL's pre-create releases
// the lock through the same deferred unlock, written the same way.
//
// Run via: ./run-tests.sh --type data --db mssql --run TestMigrationLock
func TestMigrationLock_ThePreCreateGivesTheResourceBackWhenTheReleaseFails(t *testing.T) {
	if dbType() != data.MSSQL {
		t.Skipf("the go-mssqldb fault driver tests SQL Server only (skipped on %s)", dbType())
	}

	for _, failDDL := range []bool{false, true} {
		name := "the create succeeds"
		if failDDL {
			name = "the create fails too"
		}
		t.Run(name, func(t *testing.T) {
			h := newIsolatedDB(t)
			db, ok := h.DB.(*mssqldb.Database)
			require.True(t, ok, "the mssql database must be the concrete type whose pool this swaps")

			// newIsolatedDB already pre-created the table, so without this the CREATE would be a
			// no-op and the succeeding-DDL case would never reach it.
			_, err := h.SQL.Exec("DROP TABLE schema_migrations")
			require.NoError(t, err, "clear the table the fixture's own construction created")
			if failDDL {
				// A VIEW is not an object of type U, so the pre-create's IF OBJECT_ID guard sees
				// nothing and issues the CREATE, which SQL Server then refuses for the name.
				_, err = h.SQL.Exec("CREATE VIEW schema_migrations AS SELECT CAST(0 AS BIGINT) AS version, CAST(0 AS BIT) AS dirty")
				require.NoError(t, err, "seed the collision the CREATE will hit")
			}

			faultPool := precreateFaultPool(t, h.Name)
			original := db.DB
			db.DB = faultPool
			t.Cleanup(func() { db.DB = original })

			_, err = db.NewMigrator(context.Background(), nil)
			require.ErrorIs(t, err, errPrecreateUnlockFault,
				"a release that failed must reach the caller: it is the only notice that this database now carries a lock held against every later migrator")
			if failDDL {
				assert.Contains(t, err.Error(), "unable to create the schema_migrations table",
					"and it must join the CREATE's failure rather than replacing it")
			}

			// The session that failed to release must not go back to the pool. Both counters,
			// because InUse alone is zero for a connection sitting idle in the pool still holding
			// the lock, which is the exact state being ruled out.
			stats := faultPool.Stats()
			assert.Equal(t, 0, stats.InUse, "the connection must not still be checked out")
			assert.Equal(t, 0, stats.OpenConnections,
				"the session that failed to release the lock must be destroyed, not pooled for the next borrower")

			// And the resource is actually free, observed from a session that is definitely not
			// that one. This is the assertion the counters cannot make: a pool's connection count
			// says nothing about what the server still holds.
			requireMigrationLockIsFree(t, h, migrationLockEngine(t, h.Name), "after a pre-create whose release failed")
		})
	}
}

// precreateFaultPool opens a pool to an existing database through the real SQL Server driver, with
// every statement but sp_releaseapplock going to the server untouched.
//
// One connection, so the assertions about open connections describe the one session that took the
// lock rather than a pool that happened to have others.
func precreateFaultPool(t *testing.T, name string) *sql.DB {
	t.Helper()
	cfg := &appConfig.Database

	connector, err := mssql.NewConnector(msSQLDatabaseDSN(cfg.Username, cfg.Password, name, cfg))
	require.NoErrorf(t, err, "build a real SQL Server connector to %s", name)

	pool := sql.OpenDB(precreateFaultConnector{Connector: connector})
	pool.SetMaxOpenConns(1)
	pool.SetMaxIdleConns(1)
	t.Cleanup(func() { _ = pool.Close() })
	return pool
}

// precreateFaultConnector hands out real connections wrapped so one statement can fail.
type precreateFaultConnector struct{ *mssql.Connector }

func (c precreateFaultConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	// The concrete type, not the driver.Conn interface, and deliberately: database/sql picks its
	// path by testing the connection for optional interfaces (ConnBeginTx, NamedValueChecker,
	// QueryerContext and the rest), and a wrapper embedding the interface would hide every one of
	// them. The parameterised lock statements need them, so such a fixture would change the very
	// behaviour it is here to observe.
	native, ok := conn.(*mssql.Conn)
	if !ok {
		_ = conn.Close()
		return nil, fmt.Errorf("unexpected SQL Server connection type %T", conn)
	}
	return &precreateFaultConn{Conn: native}, nil
}

// precreateFaultConn refuses the release statement and passes everything else through.
//
// The fault sits on the prepared statement rather than on an ExecContext override because
// go-mssqldb's Conn implements no driver.ExecerContext, so database/sql prepares every statement
// it issues and that is the only path the release can take. Adding an override would introduce a
// path the driver does not have. Should a later version of the driver add one, this stops
// intercepting and the assertions below fail rather than quietly passing, which is the direction
// a fixture like this has to fail in.
type precreateFaultConn struct{ *mssql.Conn }

func (c *precreateFaultConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	stmt, err := c.Conn.PrepareContext(ctx, query)
	if err != nil || !strings.Contains(query, releaseApplockStatement) {
		return stmt, err
	}
	return precreateFaultStmt{Stmt: stmt}, nil
}

func (c *precreateFaultConn) Prepare(query string) (driver.Stmt, error) {
	return c.PrepareContext(context.Background(), query)
}

// precreateFaultStmt is the prepared form of the same refusal.
type precreateFaultStmt struct{ driver.Stmt }

func (s precreateFaultStmt) Exec([]driver.Value) (driver.Result, error) {
	return nil, errPrecreateUnlockFault
}

func (s precreateFaultStmt) ExecContext(context.Context, []driver.NamedValue) (driver.Result, error) {
	return nil, errPrecreateUnlockFault
}

// hasSessionMigrationLock is the three engines whose migration lock is a statement rather than a
// process-wide mutex.
func hasSessionMigrationLock() bool {
	switch dbType() {
	case data.MySQL, data.Postgres, data.MSSQL:
		return true
	default:
		return false
	}
}

// migrationLockEngine is the engine value the runner itself builds for this dialect and this
// database, which is where the lock's resource name comes from.
func migrationLockEngine(t *testing.T, name string) migrator.Engine {
	t.Helper()
	require.NotEmptyf(t, name, "the isolated database on %s must carry its server-side name, which the lock resource is computed over", dbType())

	switch dbType() {
	case data.MySQL:
		return migrator.MySQL(name)
	case data.Postgres:
		return migrator.Postgres(name)
	case data.MSSQL:
		return migrator.SQLServer(name)
	default:
		t.Fatalf("%s has no session-scoped migration lock", dbType())
		return migrator.Engine{}
	}
}

// holdMigrationLock takes the migration lock on a session of its own and returns the function
// that gives it back. The release is also registered on t, so a failing assertion never leaves
// the resource held for whatever runs next; calling it twice is harmless.
func holdMigrationLock(t *testing.T, h *isolatedDB, eng migrator.Engine) func() {
	t.Helper()
	release, _ := holdMigrationLockWithWaiters(t, h, eng)
	return release
}

// holdMigrationLockWithWaiters is holdMigrationLock plus a query returning how many sessions are
// currently queued behind this isolated database's migration lock.
func holdMigrationLockWithWaiters(t *testing.T, h *isolatedDB, eng migrator.Engine) (func(), func() int) {
	t.Helper()
	ctx := context.Background()

	// The isolated database's own pool is enough HERE, unlike requireMigrationLockIsFree
	// below: this connection is pinned before the runner asks for one and stays pinned while
	// it works, so database/sql cannot hand the same session to both.
	conn, err := h.SQL.Conn(ctx)
	require.NoErrorf(t, err, "pin a second session to hold the migration lock on %s", dbType())
	connClosed := false
	closeConn := func() {
		if connClosed {
			return
		}
		connClosed = true
		require.NoErrorf(t, conn.Close(), "give the holding session back on %s", dbType())
	}
	t.Cleanup(closeConn)

	require.NoErrorf(t, eng.Lock(ctx, conn), "take the migration lock the runner serialises on, on %s", dbType())

	released := false
	release := func() {
		if released {
			return
		}
		released = true
		// The unlock error is asserted rather than discarded: an unlock that did not happen
		// leaves the operation under test blocked, and the failure would otherwise surface as a
		// timeout naming the runner instead of this fixture.
		require.NoErrorf(t, eng.Unlock(ctx, conn), "release the migration lock on %s", dbType())
		closeConn()
	}
	t.Cleanup(release)

	var waiters func() int
	switch dbType() {
	case data.MySQL:
		var resource string
		err := conn.QueryRowContext(ctx, `SELECT OBJECT_NAME FROM performance_schema.metadata_locks
			WHERE OBJECT_TYPE = 'USER LEVEL LOCK' AND LOCK_STATUS = 'GRANTED' AND OWNER_THREAD_ID = PS_CURRENT_THREAD_ID()
			LIMIT 1`).Scan(&resource)
		require.NoError(t, err, "read the MySQL GET_LOCK resource held by the pinned session")
		waiters = func() int {
			var waiting int
			require.NoError(t, h.SQL.QueryRow(`SELECT COUNT(*) FROM performance_schema.metadata_locks
				WHERE OBJECT_TYPE = 'USER LEVEL LOCK' AND LOCK_STATUS = 'PENDING' AND OBJECT_NAME = ?`, resource).Scan(&waiting))
			return waiting
		}
	case data.Postgres, data.MSSQL:
		waiters = func() int { return queuedForTheLock(t, h) }
	}

	return release, waiters
}

// awaitMigrationLockWaiter waits until the engine reports a session queued behind the migration
// lock, failing if done completes first (meaning the runner never blocked on the lock) or if the
// wait exceeds migrationLockRecordBudget.
func awaitMigrationLockWaiter(t *testing.T, waiters func() int, done <-chan error) {
	t.Helper()
	deadline := time.After(migrationLockRecordBudget)
	tick := time.NewTicker(pollEvery)
	defer tick.Stop()
	for {
		if waiters() > 0 {
			select {
			case err := <-done:
				t.Fatalf("Up() completed while another session held the migration lock (it answered %v). "+
					"The runner is not taking the lock, so two binaries of different releases would migrate one database at once (#268 decision 4)", err)
			default:
				return
			}
		}
		select {
		case err := <-done:
			t.Fatalf("Up() completed without waiting for the held migration lock (it answered %v). "+
				"The runner is not taking the lock, so two binaries of different releases would migrate one database at once (#268 decision 4)", err)
		case <-deadline:
			t.Fatalf("Up() was never seen queued behind the migration lock within %s on %s", migrationLockRecordBudget, dbType())
		case <-tick.C:
		}
	}
}

// requireMigrationLockIsFree takes the resource from a session that is definitely not the
// runner's, under a bounded context, which is what says the runner released it. Bounded because
// all three server locks wait indefinitely, for as long as the session holding the lock lives:
// without a deadline a runner that leaked the lock would hang the tier rather than fail this test.
//
// FROM A POOL OF ITS OWN, and that is the whole correctness of this check rather than a
// stylistic choice. All three locks are re-entrant within one session, and the runner gives its
// connection back to the pool when it is done. Asking that same pool for a connection here
// hands back the very session the runner used, which re-takes its own lock and succeeds whether
// the release happened or not. Measured: with the runner's unlock deleted, this passed on
// PostgreSQL until the pool was separated (#268).
func requireMigrationLockIsFree(t *testing.T, h *isolatedDB, eng migrator.Engine, when string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), migrationLockAnswerBudget)
	defer cancel()

	pool := freshPoolTo(t, h.Name)
	conn, err := pool.Conn(ctx)
	require.NoErrorf(t, err, "pin a session of its own to re-take the migration lock %s on %s", when, dbType())
	defer func() { _ = conn.Close() }()

	require.NoErrorf(t, eng.Lock(ctx, conn),
		"the migration lock must be free %s on %s: the runner takes it for one operation and gives it back (#268 decision 8)",
		when, dbType())
	require.NoErrorf(t, eng.Unlock(ctx, conn), "release the migration lock again %s on %s", when, dbType())
}

// freshPoolTo opens a second connection pool to an existing database through the engine's own
// production constructor, with Create false so it touches nothing, and registers its close on t.
// Every connection it makes is a session no other pool in this test can be holding.
func freshPoolTo(t *testing.T, name string) *sql.DB {
	t.Helper()
	cfg := &appConfig.Database

	switch dbType() {
	case data.MySQL:
		db, err := mysqldb.New(context.Background(), &mysqldb.DatabaseConfig{
			Username: cfg.Username, Password: cfg.Password,
			Host: cfg.Host, Port: cfg.Port, Name: name, Create: false,
		}, false)
		require.NoErrorf(t, err, "open a second pool to %s", name)
		t.Cleanup(func() { _ = db.DB.Close() })
		return db.DB

	case data.Postgres:
		db, err := postgresdb.New(context.Background(), &postgresdb.DatabaseConfig{
			Username: cfg.Username, Password: cfg.Password,
			Host: cfg.Host, Port: cfg.Port, Name: name, Create: false,
		}, false)
		require.NoErrorf(t, err, "open a second pool to %s", name)
		t.Cleanup(func() { _ = db.DB.Close() })
		return db.DB

	case data.MSSQL:
		db, err := mssqldb.New(context.Background(), &mssqldb.DatabaseConfig{
			Username: cfg.Username, Password: cfg.Password,
			Host: cfg.Host, Port: cfg.Port, Name: name, Create: false,
		}, false)
		require.NoErrorf(t, err, "open a second pool to %s", name)
		t.Cleanup(func() { _ = db.DB.Close() })
		return db.DB

	default:
		t.Fatalf("freshPoolTo has no constructor for %s", dbType())
		return nil
	}
}

// runInBackground starts fn and answers on a buffered channel, so the goroutine finishes even
// when the test has already given up waiting for it.
func runInBackground(fn func() error) <-chan error {
	done := make(chan error, 1)
	go func() { done <- fn() }()
	return done
}
