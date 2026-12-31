// Package migrator applies a set of embedded .up.sql / .down.sql files to a database and records
// how far it got in a schema_migrations table.
//
// It replaces github.com/golang-migrate/migrate/v4, whose schema_migrations table and cross-process
// lock resources it reproduces deliberately and exactly. SQLite, MySQL and SQL Server keep the
// dirty marker written before a file runs and cleared after it (with SQLite wrapping each file in
// a transaction and MySQL/SQL Server running files bare); PostgreSQL runs each step (lock check,
// version check, file and clean version write) inside one transaction so a failed step rolls back
// whole instead of leaving the database dirty (#1319). A database migrated by an earlier release
// and then opened by this one sees no difference: no step is re-run and none is skipped (#268).
//
// What it does differently is narrow and deliberate. Every read of the version table is
// fail-closed, where the library's SQLite driver answered "never migrated" on any read error and
// so re-ran the chain from the first migration against a populated database. It takes a
// connection out of the pool for the duration of one operation and gives it back, where the
// library pinned one connection per pool for the life of the process; there is nothing here for a
// caller to close. And a step down across a version with no down file is refused whole before any
// file runs, where the library ran nothing and still recorded the lower version.
package migrator

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io/fs"
	"time"

	"github.com/leodip/goiabada/core/errs"
)

// RollbackFloor is the lowest schema version `migrate to` will step down to. It started at 44 when
// `migrate to` was added (#268), moved to 104 when roles were added (#1116 decision 5), moved to
// 106 when the finer administrative permissions and standard administrator roles upgrade was added
// (#1126 decision 18), moved to 107 when per-client role visibility was added (#1119 decision 9),
// moved to 108 when client group memberships were added (#1120 decision 2), and moved to 109 when
// new-user default roles and groups were added (#1122 decision 3). The floor does not move with the
// head, and no release is named beside it, because the binary printing a refusal is not the
// release that set the floor.
//
// Rolling back past 109 would drop new_user_default_roles and new_user_default_groups, discarding
// the registration policy; rolling back past 108 would drop clients_groups, erasing client group
// memberships; rolling back past 107 would drop roles.visible_to_all_clients and
// roles_visible_clients, erasing visibility restrictions configured for roles; rolling back past
// 106 would reverse a one-way upgrade that renames colliding operator permissions on authserver,
// clears grants carrying their old scopes and adds the standard administrator roles; rolling back
// past 104 would drop the roles tables, locking out administrators who hold authserver:manage
// through a role. Earlier releases below 44 also changed stored data outside SQL migrations
// (encrypted TOTP secrets and the environment-held data encryption key in v1.6.0). Rollback is
// therefore supported only between releases carrying this schema or a later one, and the floor is
// what enforces it.
//
// It moves only when a later release introduces another one-way change, and that release says so in
// its notes. No .down.sql file is kept at or below this version; the runner itself does not read
// this constant, but refuses any step down whose path crosses a version with no down file, while
// `migrate to`, the migration source rules and the data tier's chain test all read it (#268,
// #1069, #1116, #1126, #1119, #1120, #1122).
const RollbackFloor = 109

// Migrator applies one engine's migration set to one database.
type Migrator struct {
	db  *sql.DB
	src *source
	eng Engine
}

// New parses the migration files eagerly, so a malformed set is a construction failure rather
// than a surprise half way up the chain. It touches the database not at all.
func New(db *sql.DB, files fs.FS, dir string, eng Engine) (*Migrator, error) {
	if db == nil {
		return nil, errs.New("migrator: no database")
	}
	src, err := newSource(files, dir)
	if err != nil {
		return nil, err
	}
	return &Migrator{db: db, src: src, eng: eng}, nil
}

// Head is the highest version this binary carries for this engine, which is the version Up
// migrates to and the version a release expects a database to be at.
func (m *Migrator) Head() int { return m.src.head() }

// Engine names the engine this migrator was built for.
func (m *Migrator) Engine() string { return m.eng.name }

// Version answers the version recorded in schema_migrations and whether it is dirty. A database
// with no row answers errNilVersion (tested by callers with IsNilVersion), which is what a caller
// distinguishing "never migrated" from "at version 0" tests for.
func (m *Migrator) Version(ctx context.Context) (version int, dirty bool, err error) {
	err = m.withConn(ctx, func(ctx context.Context, conn *sql.Conn) error {
		v, d, readVersionErr := m.readVersion(ctx, conn)
		if readVersionErr != nil {
			return readVersionErr
		}
		if v == NilVersion && !d {
			return errNilVersion
		}
		version, dirty = v, d
		return nil
	})
	if err != nil {
		return NilVersion, false, err
	}
	return version, dirty, nil
}

// Up migrates to the highest version this binary carries. It answers errNoChange (tested by
// callers with IsNoChange) when there is nothing to do, and StoppedError when ctx ends between
// two files.
//
// It checks the version the database records against the migration set and refuses one it does
// not carry. That is what stops an older binary migrating a database a newer release already
// migrated: the recorded version is simply not among its files, and running its own chain from
// there would apply migrations that have already been applied.
func (m *Migrator) Up(ctx context.Context) error {
	return m.up(ctx, noProgress{}, nil)
}

// up is Up, telling progress what it does: the wait for the lock, if there is one, and the
// migration around its files, if there are any. Nothing is reported for a database at head,
// which the caller learns from IsNoChange, or after a file fails, since the schema did not reach
// head. beforeMigrating, when there is one, runs once there is something to migrate, under the
// lock and before the first file; its refusal is up's answer, with nothing written.
func (m *Migrator) up(ctx context.Context, progress Progress, beforeMigrating BeforeMigrating) error {
	return m.run(ctx, progress, func(ctx context.Context, conn *sql.Conn, discard func()) error {
		current, err := m.currentVersion(ctx, conn)
		if err != nil {
			return err
		}
		head := m.src.head()
		steps, err := m.stepsFrom(current, head)
		if err != nil {
			return err
		}
		if beforeMigrating != nil {
			if err := beforeMigrating(ctx, conn, current, head); err != nil {
				return err
			}
		}
		progress.Migrating(current, head, len(steps))
		started := time.Now()
		if err := m.apply(ctx, conn, discard, current, steps); err != nil {
			return err
		}
		progress.Migrated(current, head, len(steps), time.Since(started))
		return nil
	})
}

// Migrate steps the schema to target in whichever direction that is, one migration at a time.
// Pass NilVersion to step all the way down to an unmigrated database when every migration on the
// path carries a down file. A step down whose path crosses a version with no down file is refused
// whole with MissingDownError before any file runs and before schema_migrations is touched. It
// answers errNoChange (tested by callers with IsNoChange) when the database is already there, and
// StoppedError when ctx ends between two files.
func (m *Migrator) Migrate(ctx context.Context, target int) error {
	return m.MigrateWithPreflight(ctx, target, nil)
}

// MigrateWithPreflight validates the actual transition on the locked connection before marking any file dirty.
func (m *Migrator) MigrateWithPreflight(ctx context.Context, target int, before BeforeMigrating) error {
	return m.run(ctx, noProgress{}, func(ctx context.Context, conn *sql.Conn, discard func()) error {
		current, err := m.currentVersion(ctx, conn)
		if err != nil {
			return err
		}
		if checkCarriedErr := m.checkCarried(target); checkCarriedErr != nil {
			return checkCarriedErr
		}
		steps, err := m.stepsFrom(current, target)
		if err != nil {
			return err
		}
		if before != nil {
			if err := before(ctx, conn, current, target); err != nil {
				return err
			}
		}
		return m.apply(ctx, conn, discard, current, steps)
	})
}

// Force records a version and clears the dirty flag without running anything. It is the manual
// repair after an interrupted migration, and the tests use it to place a database at a version so
// one migration can be exercised on its own.
func (m *Migrator) Force(ctx context.Context, version int) error {
	return m.run(ctx, noProgress{}, func(ctx context.Context, conn *sql.Conn, _ func()) error {
		return m.setVersion(ctx, conn, version, false, true)
	})
}

// Plan answers the versions whose migration files a Migrate(target) would run, in the order it
// would run them, and runs nothing. Going up those are the .up.sql files being applied; going
// down they are the .down.sql files being rolled back, so the list reads highest first. It is
// what an operator is shown before a step down, and it answers the same refusals Migrate would.
func (m *Migrator) Plan(ctx context.Context, target int) ([]int, error) {
	var versions []int
	err := m.withConn(ctx, func(ctx context.Context, conn *sql.Conn) error {
		current, err := m.currentVersion(ctx, conn)
		if err != nil {
			return err
		}
		if checkCarriedErr := m.checkCarried(target); checkCarriedErr != nil {
			return checkCarriedErr
		}
		steps, err := m.stepsFrom(current, target)
		if err != nil {
			return err
		}
		versions = make([]int, 0, len(steps))
		for _, s := range steps {
			versions = append(versions, s.apply)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return versions, nil
}

// ---------------------------------------------------------------------------
// The connection, and the lock on it
// ---------------------------------------------------------------------------

// withConn takes one connection from the pool, runs fn on it, and gives it back before returning.
// Every version read, every bookkeeping write and every migration file in one operation goes
// through that single connection, which is what makes a session-scoped lock cover them.
//
// The context is the caller's. It used to be a context.Background() opened here, which made every
// driver call in this package uncancellable however the operation was started: an operator who
// interrupted `goiabada-authserver migrate` and a start that gave up both waited for the engine
// regardless. Whoever owns the operation owns its lifetime (#386).
func (m *Migrator) withConn(ctx context.Context, fn func(ctx context.Context, conn *sql.Conn) error) (err error) {
	conn, err := m.db.Conn(ctx)
	if err != nil {
		return errs.Errorf("unable to take a connection for the migration: %w", err)
	}
	defer func() {
		// ErrConnDone is what Close answers for a connection already disposed of by run's
		// discard (after a failed unwrapped migration file or a failed unlock), which is a
		// deliberate outcome rather than a failure.
		if cerr := conn.Close(); cerr != nil && !errors.Is(cerr, sql.ErrConnDone) {
			err = errs.Join(err, cerr)
		}
	}()
	return fn(ctx, conn)
}

// RunInLockedTx opens a transaction on conn, confirms that the transaction's session still holds
// this engine's migration lock, runs fn on it, and commits. PostgreSQL's schema_migrations
// pre-create uses it so the lock check and CREATE TABLE run on one backend session even behind a
// transaction-mode connection pooler (#1319).
func (e Engine) RunInLockedTx(ctx context.Context, conn *sql.Conn, fn func(tx *sql.Tx) error) error {
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return errs.Errorf("unable to start the transaction: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	if err := e.CheckLockTx(ctx, tx); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return errs.Errorf("unable to commit the transaction: %w", err)
	}
	committed = true
	return nil
}

// run is withConn plus the cross-process migration lock, taken before the work and released after
// it whatever happened.
//
// A failed unlock is never swallowed. It joins the operation's error when there is one and
// becomes the operation's error when there is not, because a lock that did not come back is one
// every other migrator on this database waits on, on all three server engines, for as long as the
// session holding it lives, and an operation reported as successful is the one nobody investigates.
//
// And the session that failed to unlock does not go back to the pool. It is handed
// driver.ErrBadConn so database/sql discards it, rather than lending the next borrower a
// connection that holds a migration lock for the rest of the process's life. Returning it is
// exactly the leak this package exists to end, in the one case where it is invisible.
//
// When the connection failed a lock-ownership check (ErrMigrationLockNotHeld), the session is
// discarded without calling unlock: on a direct connection closing it drops the session cleanly,
// and behind a transaction-mode pooler skipping unlock avoids releasing another process's lock
// or masking the pooler diagnosis with a secondary unlock error (#1319).
//
// progress is told when the lock is held by another session and the operation is about to wait
// for it; see Engine.LockReporting.
func (m *Migrator) run(ctx context.Context, progress Progress, fn func(ctx context.Context, conn *sql.Conn, discard func()) error) error {
	return m.withConn(ctx, func(ctx context.Context, conn *sql.Conn) (err error) {
		discarded := false
		discard := func() {
			if discarded {
				return
			}
			discarded = true
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		}
		if m.eng.lock == nil {
			// SQLite: no session-scoped lock statement exists, so the exclusion is in-process.
			sqliteMigrationMu.Lock()
			defer sqliteMigrationMu.Unlock()
		} else {
			if lockErr := m.eng.LockReporting(ctx, conn, progress); lockErr != nil {
				if errors.Is(lockErr, ErrMigrationLockNotHeld) {
					discard()
				}
				return lockErr
			}
			defer func() {
				if discarded {
					// Closing the discarded connection ends the session on the server, rolling
					// back any open transaction and releasing the session-scoped migration lock.
					return
				}
				if errors.Is(err, ErrMigrationLockNotHeld) {
					discard()
					return
				}
				// The release runs whatever became of ctx: an operation stopped between two files
				// still gives the lock back, rather than leaving it to the connection's close.
				if unlockErr := m.eng.unlock(context.WithoutCancel(ctx), conn); unlockErr != nil {
					err = errs.Join(err, unlockErr)
					discard()
				}
			}()
		}
		return fn(ctx, conn, discard)
	})
}

// ---------------------------------------------------------------------------
// The version table
// ---------------------------------------------------------------------------

// queryer is the narrow QueryContext port shared by *sql.Conn and *sql.Tx so readVersion runs
// identically inside and outside a transaction.
type queryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// readVersion reads schema_migrations fail-closed (decision 5): every driver error is returned,
// an empty table is NilVersion, and more than one row is refused naming every row. The runner's
// own writes cannot produce two rows, so a second one is a hand edit or corruption, and choosing
// one of them is how a database gets migrated from a version it is not at.
func (m *Migrator) readVersion(ctx context.Context, q queryer) (int, bool, error) {
	rows, err := q.QueryContext(ctx, "SELECT version, dirty FROM "+migrationsTable)
	if err != nil {
		return NilVersion, false, errs.Errorf("unable to read %s: %w", migrationsTable, err)
	}
	defer func() { _ = rows.Close() }()

	var recorded []RecordedVersion
	for rows.Next() {
		var r RecordedVersion
		if err := rows.Scan(&r.Version, &r.Dirty); err != nil {
			return NilVersion, false, errs.Errorf("unable to read a %s row: %w", migrationsTable, err)
		}
		recorded = append(recorded, r)
	}
	if err := rows.Err(); err != nil {
		return NilVersion, false, errs.Errorf("unable to read %s: %w", migrationsTable, err)
	}

	switch len(recorded) {
	case 0:
		return NilVersion, false, nil
	case 1:
		return recorded[0].Version, recorded[0].Dirty, nil
	default:
		return NilVersion, false, MultipleVersionsError{Rows: recorded}
	}
}

// currentVersion is the version an operation starts from, with the two refusals every operation
// owes: a dirty database, and a recorded version this binary carries no migration for.
func (m *Migrator) currentVersion(ctx context.Context, conn *sql.Conn) (int, error) {
	current, dirty, err := m.readVersion(ctx, conn)
	if err != nil {
		return NilVersion, err
	}
	if dirty {
		// The row records the version reached and nothing about direction, so which file was
		// running is not knowable from here; DirtyError says so rather than guessing.
		return NilVersion, DirtyError{
			Version: current,
			Applied: AppliedUnknown,
			Below:   m.src.prev(current),
			Above:   m.src.next(current),
			// Whether the endpoints below and above mean anything at all. A marker this binary
			// carries no file for came from a newer release, whose set may carry versions between
			// it and the nearest one here (#268).
			Carried: current == NilVersion || m.src.exists(current),
		}
	}
	if current != NilVersion {
		if err := m.checkCarried(current); err != nil {
			return NilVersion, err
		}
	}
	return current, nil
}

// checkCarried refuses a version this binary has no file for, in either direction. A version with
// only a down file counts as carried, which is what golang-migrate's versionExists accepted and
// what lets a database sit at a version whose up file a later release removed.
func (m *Migrator) checkCarried(v int) error {
	if v == NilVersion || m.src.exists(v) {
		return nil
	}
	below, above := m.src.neighbours(v)
	return UnknownVersionError{
		Version: v,
		Engine:  m.eng.name,
		Head:    m.src.head(),
		Below:   below,
		Above:   above,
	}
}

// setVersion rewrites the one row of schema_migrations, in a transaction, exactly as
// golang-migrate's drivers did. When checkLock is true, it confirms inside the same transaction
// that the session still holds the migration lock before modifying schema_migrations (used before
// marking a step dirty on MySQL and SQL Server and by Force, and intentionally omitted when
// clearing dirty after a migration file has already succeeded so a pooler switching sessions
// after the file cannot strand it dirty) (#1319).
//
// The transaction is the point: DELETE and INSERT standing alone would leave an empty table if
// the insert failed, and an empty table reads as "never migrated", which re-runs the whole chain
// against a populated database.
//
// The nil version is written when it is dirty, and only then. That is golang-migrate's own
// workaround for its issue 330: a down step off the first migration marks NilVersion, and without
// the row an interruption there would look like a clean, unmigrated database.
func (m *Migrator) setVersion(ctx context.Context, conn *sql.Conn, version int, dirty bool, checkLock bool) error {
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return errs.Errorf("unable to start the %s transaction: %w", migrationsTable, err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()

	if checkLock {
		if err := m.eng.CheckLockTx(ctx, tx); err != nil {
			return err
		}
	}

	if err := m.writeVersionTx(ctx, tx, version, dirty); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return errs.Errorf("unable to commit the %s transaction: %w", migrationsTable, err)
	}
	committed = true
	return nil
}

// writeVersionTx rewrites schema_migrations inside a caller-owned transaction.
func (m *Migrator) writeVersionTx(ctx context.Context, tx *sql.Tx, version int, dirty bool) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM "+migrationsTable); err != nil {
		return errs.Errorf("unable to clear %s: %w", migrationsTable, err)
	}

	if version >= 0 || (version == NilVersion && dirty) {
		//nolint:gosec // G201: migrationsTable is a constant and the placeholders are the engine's own; the values are bound
		insert := fmt.Sprintf("INSERT INTO %s (version, dirty) VALUES (%s, %s)",
			migrationsTable, m.eng.placeholder(1), m.eng.placeholder(2))
		if _, err := tx.ExecContext(ctx, insert, version, dirty); err != nil {
			return errs.Errorf("unable to record version %s in %s: %w", formatVersion(version), migrationsTable, err)
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Stepping
// ---------------------------------------------------------------------------

// step is one migration file and the marker written around it. On an up step the two are the same
// version; on a down step the file is the version being removed and the marker is the version
// being returned to.
type step struct {
	apply  int
	up     bool
	marker int
}

// stepsFrom builds the ordered steps between two versions, or errNoChange when there are none. It
// walks the versions this engine actually carries rather than counting, because the four sets
// have different gaps: PostgreSQL has no 000002, three engines have no 000015, and 000036 to
// 000043 are each on one or two engines.
//
// Going down, every version being rolled back must carry a .down.sql file; if any version along
// the path lacks one, stepsFrom returns MissingDownError so Plan and Migrate both refuse the
// whole step down before any file runs.
func (m *Migrator) stepsFrom(current, target int) ([]step, error) {
	if current == target {
		return nil, errNoChange
	}

	var steps []step
	if current < target {
		if current == NilVersion {
			first := m.src.first()
			if first == NilVersion {
				return nil, errs.New("this binary carries no migrations for this engine")
			}
			steps = append(steps, step{apply: first, up: true, marker: first})
			current = first
		}
		for current < target {
			next := m.src.next(current)
			if next == NilVersion {
				return nil, errs.Errorf("this binary carries no migration above %s", formatVersion(current))
			}
			steps = append(steps, step{apply: next, up: true, marker: next})
			current = next
		}
		return steps, nil
	}

	for current > target && current != NilVersion {
		if !m.src.hasDown(current) {
			return nil, MissingDownError{
				Version: current,
				Engine:  m.eng.name,
			}
		}
		prev := m.src.prev(current)
		steps = append(steps, step{apply: current, up: false, marker: prev})
		if prev == NilVersion {
			// The bottom of the set: the first migration has just been rolled back and the
			// database is unmigrated again.
			break
		}
		current = prev
	}
	return steps, nil
}

// apply runs the steps in order. On PostgreSQL (stepTx) each step runs in one transaction
// holding the lock check, version check, file and clean version write; on the other engines it
// writes the dirty marker before each file and clears it after. from is the version the database
// is at before the first step.
//
// ctx is read before each step and reaches none of them. A step, its file and its bookkeeping
// writes, runs to its end under a context ctx's end cannot cut short, and once ctx has ended no
// further step starts: the runner answers StoppedError with the schema clean at the version it
// reached (#390 decision 9). Cutting the running file short instead rolls back on PostgreSQL and
// leaves it dirty on the other engines (and on MySQL and SQL Server, which run a file bare,
// partly applied; the next start then refuses until an operator repairs it). A file longer than
// the time the platform allows a stop is still ended by its kill, which nothing here can prevent.
func (m *Migrator) apply(ctx context.Context, conn *sql.Conn, discard func(), from int, steps []step) error {
	unstoppable := context.WithoutCancel(ctx)
	reached := from
	for i, s := range steps {
		if stopErr := ctx.Err(); stopErr != nil {
			return StoppedError{From: from, Reached: reached, Applied: i, Remaining: len(steps) - i, Cause: stopErr}
		}
		if err := m.applyStep(unstoppable, conn, discard, reached, s); err != nil {
			return err
		}
		reached = s.marker
	}
	return nil
}

// applyStep runs one step of apply: in a single transaction on stepTx engines (PostgreSQL), or
// with the dirty marker, the file and the clean marker on the others.
func (m *Migrator) applyStep(ctx context.Context, conn *sql.Conn, discard func(), expectedFrom int, s step) error {
	if m.eng.stepTx {
		return m.applyStepInTx(ctx, conn, discard, expectedFrom, s)
	}

	if err := m.setVersion(ctx, conn, s.marker, true, true); err != nil {
		return err
	}

	body, name, present, err := m.readFile(s)
	if err != nil {
		return err
	}
	if present {
		if err := m.runFile(ctx, conn, discard, body); err != nil {
			return errs.Errorf("migration %s failed: %w; %w", name, err,
				// Below is the source's own predecessor of the marker, never marker minus
				// one: the sets have gaps, and beneath the first migration there is no
				// version at all rather than 000000.
				DirtyError{Version: s.marker, Applied: s.apply, Below: m.src.prev(s.marker),
					Above: NilVersion, Carried: true})
		}
	}
	// Going up, a version with no up file runs nothing and still moves the marker, matching
	// golang-migrate. Going down, stepsFrom already refused any path across a version with no
	// down file before apply began.

	if err := m.setVersion(ctx, conn, s.marker, false, false); err != nil {
		return err
	}
	return nil
}

// applyStepInTx runs a PostgreSQL migration step in one transaction: confirm lock ownership on
// this session, re-read schema_migrations to confirm the version has not moved, execute the file,
// and write the clean new version row. Any failure rolls back the whole step, leaving the
// database clean at expectedFrom rather than marked dirty (#1319).
func (m *Migrator) applyStepInTx(ctx context.Context, conn *sql.Conn, discard func(), expectedFrom int, s step) (err error) {
	body, name, present, readFileErr := m.readFile(s)
	if readFileErr != nil {
		return readFileErr
	}

	tx, beginErr := conn.BeginTx(ctx, nil)
	if beginErr != nil {
		return errs.Errorf("unable to start the migration transaction: %w", beginErr)
	}
	committed := false
	defer func() {
		if committed {
			return
		}
		if rerr := tx.Rollback(); rerr != nil && !errors.Is(rerr, sql.ErrTxDone) {
			err = errs.Join(err, rerr)
			discard()
		}
	}()

	if lockErr := m.eng.CheckLockTx(ctx, tx); lockErr != nil {
		return lockErr
	}

	current, dirty, verErr := m.readVersion(ctx, tx)
	if verErr != nil {
		return verErr
	}
	if dirty || current != expectedFrom {
		if dirty {
			return errs.Errorf("schema version changed from %s to %s (dirty) before running migration %s: %w",
				formatVersion(expectedFrom), formatVersion(current), formatVersion(s.apply), ErrMigrationLockNotHeld)
		}
		return errs.Errorf("schema version changed from %s to %s before running migration %s: %w",
			formatVersion(expectedFrom), formatVersion(current), formatVersion(s.apply), ErrMigrationLockNotHeld)
	}

	if present {
		if _, execErr := tx.ExecContext(ctx, string(body)); execErr != nil {
			return errs.Errorf("migration %s failed (rolled back; schema remains clean at version %s): %w",
				name, formatVersion(expectedFrom), execErr)
		}
	}

	if writeErr := m.writeVersionTx(ctx, tx, s.marker, false); writeErr != nil {
		return writeErr
	}

	if commitErr := tx.Commit(); commitErr != nil {
		return errs.Errorf("unable to commit migration %s: %w", formatVersion(s.apply), commitErr)
	}
	committed = true
	return nil
}

func (m *Migrator) readFile(s step) ([]byte, string, bool, error) {
	if s.up {
		return m.src.readUp(s.apply)
	}
	return m.src.readDown(s.apply)
}

// runFile hands the whole file to one Exec, with no arguments and no statement splitting, which
// is what golang-migrate did on every engine. MySQL needs multiStatements=true in its DSN for
// that to work and already has it.
//
// PostgreSQL steps do not reach runFile: applyStepInTx runs each PostgreSQL file and its clean
// version write together in one transaction so a failed step rolls back cleanly (#1319).
// Among the remaining engines, the transaction wrap here is SQLite's alone. MySQL and SQL Server
// run the file bare, and their migrations are written around that: SQL Server's 000040 opens its
// own BEGIN TRANSACTION with SET XACT_ABORT ON, which an outer transaction would break. When an
// unwrapped file fails, the connection is discarded rather than returned to the pool: a MySQL
// file that opened its own transaction and failed before COMMIT would otherwise leave that
// transaction open on the pooled connection, exposing half-done writes to the next borrower and
// letting the next transaction on it commit them (#1126 decision 26).
func (m *Migrator) runFile(ctx context.Context, conn *sql.Conn, discard func(), body []byte) error {
	if !m.eng.txWrap {
		if _, err := conn.ExecContext(ctx, string(body)); err != nil {
			discard()
			return err
		}
		return nil
	}

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, string(body)); err != nil {
		if rerr := tx.Rollback(); rerr != nil && !errors.Is(rerr, sql.ErrTxDone) {
			return errs.Join(err, rerr)
		}
		return err
	}
	return tx.Commit()
}
