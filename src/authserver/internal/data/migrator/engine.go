package migrator

import (
	"context"
	"database/sql"
	"fmt"
	"hash/crc32"
	"strconv"
	"strings"
	"sync"

	"github.com/leodip/goiabada/core/errs"
)

// advisoryLockIDSalt is golang-migrate's own salt, copied from its database/util.go. It is not a
// magic number we chose and it must not be changed: see advisoryLockID (#268).
const advisoryLockIDSalt uint32 = 1486364155

// advisoryLockID derives the lock resource name from the database name and whatever extra parts
// an engine's driver mixed in. It is a byte-for-byte copy of golang-migrate's
// database.GenerateAdvisoryLockId, and the value it produces is an INTER-PROCESS CONTRACT rather
// than an implementation detail.
//
// Two Goiabada processes exclude each other during a migration only if they compute the same
// name. During an upgrade one replica runs the previous release, which computes this name with
// golang-migrate, and another runs this one. Change the formula, the salt or the order the parts
// are joined in and the two releases take different locks, which means both migrate the same
// database at the same time, each seeing a clean version row the other is about to overwrite.
// The values this produces for Goiabada's own database names are pinned by a unit test (#268).
func advisoryLockID(name string, extra ...string) string {
	if len(extra) > 0 {
		name = strings.Join(append(extra, name), "\x00")
	}
	sum := crc32.ChecksumIEEE([]byte(name))
	sum *= advisoryLockIDSalt
	return strconv.FormatUint(uint64(sum), 10)
}

// migrationsTable is the name every engine's version table has. golang-migrate made it
// configurable and Goiabada never configured it, but it is part of two lock resource names, so it
// is spelled once here.
const migrationsTable = "schema_migrations"

// sqliteMigrationMu serialises migrations across every SQLite migrator in this process.
//
// SQLite is the one engine with no session-scoped lock statement, so golang-migrate's driver held
// nothing but a per-instance flag. Cross-process exclusion on a SQLite database is the file lock
// the engine itself takes; what is left for the runner is the in-process case, and one mutex for
// the process covers it without needing to decide whether two DSNs name the same file.
//
// ceiling: process-wide rather than per database file, so two SQLite migrations in one process
// run one after the other even when they touch different files. Revisit when a caller migrates
// several SQLite databases concurrently and the serialisation shows up as wall clock; keying the
// mutex by resolved file path is the next shape (#268).
var sqliteMigrationMu sync.Mutex

// queryRower is the narrow database handle shared by *sql.Conn and *sql.Tx so lock checks can
// run on either a pinned connection or an open transaction.
type queryRower interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Engine is the per-engine half of the runner: the handful of places where four engines that
// otherwise run the same SQL genuinely differ.
type Engine struct {
	// name is what refusals call this engine, and it matches the flavour names used elsewhere in
	// the data layer.
	name string

	// txWrap says whether a migration file runs inside a transaction the runner opens around the
	// file alone, keeping separate dirty/clean schema_migrations writes. SQLite uses this: its
	// 000039 and 000043 are written around the wrapper (PRAGMA foreign_keys is a no-op inside a
	// transaction). MySQL and SQL Server run files bare (SQL Server's 000040 opens its own
	// BEGIN TRANSACTION with SET XACT_ABORT ON, which an outer transaction would break).
	txWrap bool

	// stepTx says whether each migration step runs as one transaction the runner opens: confirm
	// this session holds the migration lock, re-read schema_migrations and confirm the expected
	// version, execute the file, and write the new clean version row. PostgreSQL uses this: a
	// transaction-mode connection pooler pins one transaction to one backend session, and a
	// failing PostgreSQL migration rolls back whole so the database stays clean at the prior
	// version instead of being marked dirty (#1319).
	stepTx bool

	// placeholder renders the i-th (1-based) bind marker for this engine's driver. Only the
	// bookkeeping INSERT is parameterised; migration files run with no arguments at all.
	placeholder func(i int) string

	// lock and unlock take and release the cross-process migration lock on one connection. Both
	// are nil on SQLite, which takes sqliteMigrationMu instead. lock waits for as long as another
	// session holds the lock, on every engine: the holder's lock is released when its session
	// ends, so a dead holder strands nobody, and how long a start may take is the platform's
	// startup probe's to decide, not a number in here (#390 decision 6). Both lock and tryLock
	// refuse with ErrMigrationLockNotHeld in the same statement when the session already holds
	// the lock (#1319).
	lock   func(ctx context.Context, conn *sql.Conn) error
	unlock func(ctx context.Context, conn *sql.Conn) error

	// tryLock takes the same lock on the same resource without waiting, and answers whether it
	// did. The runner asks it first, so it knows a wait is coming before it waits and can tell
	// the starting process, which says so (#390 decision 7). When it answers true the lock is
	// held and lock must not be issued as well: GET_LOCK and PostgreSQL's advisory locks count
	// re-entrant acquisitions, so the one release would leave the lock held for the life of the
	// session. Nil where lock is.
	tryLock func(ctx context.Context, conn *sql.Conn) (bool, error)

	// holdsLock reports whether q's session currently holds this engine's migration lock. Nil
	// where lock is (SQLite).
	holdsLock func(ctx context.Context, q queryRower) (bool, error)
}

// Name is the engine's name, as it appears in a refusal.
func (e Engine) Name() string { return e.name }

// Lock takes this engine's cross-process migration lock on conn, and Unlock releases it. They
// are the same statements on the same resource the runner itself uses, exported for the callers
// outside this package that have to hold that exact resource: SQL Server's and PostgreSQL's
// schema_migrations pre-creates, a check followed by a create on both, safe only while the
// migration lock is held (#293, #686 section 10), take it through LockReporting and release it
// with Unlock, and the data tier's lock tests hold it from a session of their own with this pair.
//
// Both are no-ops on SQLite, which has no session-scoped lock statement at all; the runner
// excludes itself there with sqliteMigrationMu, which run takes and this pair cannot, since a
// mutex has to be released by the goroutine that took it and these are two calls.
//
// The lock is scoped to the SESSION, so both must be issued on one *sql.Conn pinned out of the
// pool. Against a pooled *sql.DB the release can land on a different session and leave the lock
// held for the life of the process, blocking every later migrator on the database.
func (e Engine) Lock(ctx context.Context, conn *sql.Conn) error {
	if e.lock == nil {
		return nil
	}
	return e.lock(ctx, conn)
}

// LockReporting is Lock, trying the lock without waiting first, and only when another session
// holds it telling progress, once, and then waiting for it. A wait is what makes a starting process
// look hung, so it is said before it begins, and a lock taken at once is no wait to say (#390
// decision 7). The runner takes its lock through this, and so do SQL Server's and PostgreSQL's
// schema_migrations pre-creates, which can queue behind another process's migration as the runner
// can. An engine with no try statement waits without telling, and progress may be nil.
func (e Engine) LockReporting(ctx context.Context, conn *sql.Conn, progress Progress) error {
	if e.lock == nil {
		return nil
	}
	if progress == nil {
		progress = noProgress{}
	}
	if e.tryLock != nil {
		acquired, err := e.tryLock(ctx, conn)
		if err != nil {
			return err
		}
		if acquired {
			return nil
		}
		progress.WaitingForLock()
	}
	return e.lock(ctx, conn)
}

// Unlock releases what Lock took, on the same connection. See Lock.
func (e Engine) Unlock(ctx context.Context, conn *sql.Conn) error {
	if e.unlock == nil {
		return nil
	}
	return e.unlock(ctx, conn)
}

// CheckLock confirms that conn's session currently holds this engine's migration lock, answering
// ErrMigrationLockNotHeld when it does not. No-op on SQLite.
func (e Engine) CheckLock(ctx context.Context, conn *sql.Conn) error {
	return e.checkLock(ctx, conn)
}

// CheckLockTx confirms that tx's session currently holds this engine's migration lock, answering
// ErrMigrationLockNotHeld when it does not. No-op on SQLite.
func (e Engine) CheckLockTx(ctx context.Context, tx *sql.Tx) error {
	return e.checkLock(ctx, tx)
}

func (e Engine) checkLock(ctx context.Context, q queryRower) error {
	if e.holdsLock == nil {
		return nil
	}
	held, err := e.holdsLock(ctx, q)
	if err != nil {
		return err
	}
	if !held {
		return ErrMigrationLockNotHeld
	}
	return nil
}

func questionMark(int) string { return "?" }

// SQLite has no lock statement and no transaction to sit inside, since the runner opens one
// around every file itself.
func SQLite() Engine {
	return Engine{
		name:        "sqlite",
		txWrap:      true,
		placeholder: questionMark,
	}
}

// MySQL locks with GET_LOCK. The resource name is "<database>:schema_migrations", which is what
// golang-migrate's MySQL driver passed, and it must not change (#268).
//
// GET_LOCK is the one lock statement of the three with a timeout of its own. The runner used to
// pass ten seconds and give up after them, so a start queued behind another process's migration
// exited 1 and was restarted with growing back-off, which a multi-replica upgrade showed as
// CrashLoopBackOff. A negative timeout waits indefinitely, as PostgreSQL's and SQL Server's locks
// always have (#390 decision 6). A timeout of zero is the try.
func MySQL(dbName string) Engine {
	resource := advisoryLockID(fmt.Sprintf("%s:%s", dbName, migrationsTable))
	getLock := func(ctx context.Context, conn *sql.Conn, timeout int) (sql.NullInt64, error) {
		// Check in the same statement whether this session already holds the lock, refusing
		// without calling GET_LOCK (which is re-entrant and would increment the session's lock
		// count). Answers -1 when already held, 1 when taken, 0 when the timeout ran out first,
		// and NULL on an error such as the waiting session being killed (#1319).
		var result sql.NullInt64
		const query = "SELECT CASE WHEN COALESCE(IS_USED_LOCK(?) = CONNECTION_ID(), 0) = 1 THEN -1 ELSE GET_LOCK(?, ?) END"
		if err := conn.QueryRowContext(ctx, query, resource, resource, timeout).Scan(&result); err != nil {
			return result, errs.Errorf("unable to take the migration lock: %w", err)
		}
		return result, nil
	}
	return Engine{
		name:        "mysql",
		txWrap:      false,
		placeholder: questionMark,
		holdsLock: func(ctx context.Context, q queryRower) (bool, error) {
			// IS_USED_LOCK(?) = CONNECTION_ID() is NULL, not 0, when nobody holds the lock.
			var held bool
			if err := q.QueryRowContext(ctx,
				"SELECT COALESCE(IS_USED_LOCK(?) = CONNECTION_ID(), 0)", resource).Scan(&held); err != nil {
				return false, errs.Errorf("unable to check the migration lock: %w", err)
			}
			return held, nil
		},
		tryLock: func(ctx context.Context, conn *sql.Conn) (bool, error) {
			result, err := getLock(ctx, conn, 0)
			if err != nil {
				return false, err
			}
			if !result.Valid {
				return false, errs.New("unable to take the migration lock: GET_LOCK answered NULL")
			}
			if result.Int64 == -1 {
				return false, ErrMigrationLockNotHeld
			}
			return result.Int64 == 1, nil
		},
		lock: func(ctx context.Context, conn *sql.Conn) error {
			result, err := getLock(ctx, conn, -1)
			if err != nil {
				return err
			}
			if !result.Valid {
				return errs.New("unable to take the migration lock: GET_LOCK answered NULL")
			}
			if result.Int64 == -1 {
				return ErrMigrationLockNotHeld
			}
			// With no timeout, anything but 1 is a failure rather than a wait that ran out.
			if result.Int64 != 1 {
				return errs.Errorf("unable to take the migration lock: GET_LOCK answered %d", result.Int64)
			}
			return nil
		},
		unlock: func(ctx context.Context, conn *sql.Conn) error {
			// RELEASE_LOCK answers 1 when this session held the lock, 0 when another session
			// holds it and NULL when no such lock exists. This session took it a moment ago on
			// this same connection, so anything but 1 means the lock did not come back.
			var released sql.NullBool
			if err := conn.QueryRowContext(ctx, "SELECT RELEASE_LOCK(?)", resource).Scan(&released); err != nil {
				return errs.Errorf("unable to release the migration lock: %w", err)
			}
			if !released.Valid || !released.Bool {
				return errs.Errorf("the migration lock was not released: RELEASE_LOCK answered %v: %w",
					nullBoolString(released), ErrMigrationLockNotHeld)
			}
			return nil
		},
	}
}

// pgHoldsLockExpr checks pg_locks for this backend holding the session advisory lock keyed by $1.
// The key is an unsigned 32-bit integer, so it is cast through bigint to oid rather than a signed
// 32-bit integer (#1319).
const pgHoldsLockExpr = `EXISTS (
	SELECT 1 FROM pg_locks
	WHERE locktype = 'advisory'
	  AND database = (SELECT oid FROM pg_database WHERE datname = current_database())
	  AND classid = 0
	  AND objid = ($1::bigint)::oid
	  AND objsubid = 1
	  AND pid = pg_backend_pid()
	  AND granted
)`

// Postgres locks with pg_advisory_lock, which waits indefinitely, and tries with
// pg_try_advisory_lock on the same key. The resource name mixes in the schema the migrations
// table lives in, resolved on the connection, because that is what golang-migrate's PostgreSQL
// driver did. Each migration step runs inside one transaction (stepTx: true) that confirms lock
// ownership and version continuity before executing the file and recording the new version (#1319).
func Postgres(dbName string) Engine {
	resource := func(ctx context.Context, q queryRower) (string, error) {
		var schema string
		if err := q.QueryRowContext(ctx, "SELECT CURRENT_SCHEMA()").Scan(&schema); err != nil {
			return "", errs.Errorf("unable to read the current schema: %w", err)
		}
		return advisoryLockID(dbName, schema, migrationsTable), nil
	}
	return Engine{
		name:        "postgres",
		txWrap:      false,
		stepTx:      true,
		placeholder: func(i int) string { return "$" + strconv.Itoa(i) },
		holdsLock: func(ctx context.Context, q queryRower) (bool, error) {
			id, err := resource(ctx, q)
			if err != nil {
				return false, err
			}
			var held bool
			if err := q.QueryRowContext(ctx, "SELECT "+pgHoldsLockExpr, id).Scan(&held); err != nil {
				return false, errs.Errorf("unable to check the migration lock: %w", err)
			}
			return held, nil
		},
		tryLock: func(ctx context.Context, conn *sql.Conn) (bool, error) {
			id, err := resource(ctx, conn)
			if err != nil {
				return false, err
			}
			const query = `SELECT already_held,
				CASE WHEN already_held THEN false ELSE pg_try_advisory_lock($1) END
				FROM (SELECT ` + pgHoldsLockExpr + ` AS already_held) AS lock_state`
			var alreadyHeld bool
			var acquired sql.NullBool
			if err := conn.QueryRowContext(ctx, query, id).Scan(&alreadyHeld, &acquired); err != nil {
				return false, errs.Errorf("unable to take the migration lock: %w", err)
			}
			if alreadyHeld {
				return false, ErrMigrationLockNotHeld
			}
			if !acquired.Valid {
				return false, errs.New("unable to take the migration lock: pg_try_advisory_lock answered NULL")
			}
			return acquired.Bool, nil
		},
		lock: func(ctx context.Context, conn *sql.Conn) error {
			id, err := resource(ctx, conn)
			if err != nil {
				return err
			}
			const query = `SELECT already_held,
				CASE WHEN already_held THEN true ELSE (SELECT true FROM pg_advisory_lock($1)) END
				FROM (SELECT ` + pgHoldsLockExpr + ` AS already_held) AS lock_state`
			var alreadyHeld bool
			var done bool
			if err := conn.QueryRowContext(ctx, query, id).Scan(&alreadyHeld, &done); err != nil {
				return errs.Errorf("unable to take the migration lock: %w", err)
			}
			if alreadyHeld {
				return ErrMigrationLockNotHeld
			}
			return nil
		},
		unlock: func(ctx context.Context, conn *sql.Conn) error {
			id, err := resource(ctx, conn)
			if err != nil {
				return err
			}
			// pg_advisory_unlock answers false rather than erroring when the session does not
			// hold the lock, which golang-migrate discarded by running this through Exec. A
			// session that still holds an advisory lock blocks every other migrator on this
			// database indefinitely, so it is read.
			var released sql.NullBool
			if err := conn.QueryRowContext(ctx, "SELECT pg_advisory_unlock($1)", id).Scan(&released); err != nil {
				return errs.Errorf("unable to release the migration lock: %w", err)
			}
			if !released.Valid || !released.Bool {
				return errs.Errorf("the migration lock was not released: pg_advisory_unlock answered %v: %w",
					nullBoolString(released), ErrMigrationLockNotHeld)
			}
			return nil
		},
	}
}

// SQLServer locks with sp_getapplock at LockOwner='Session', which waits indefinitely
// (LockTimeout = -1), and tries with LockTimeout = 0. The resource name mixes in the schema,
// resolved on the connection.
func SQLServer(dbName string) Engine {
	resource := func(ctx context.Context, q queryRower) (string, error) {
		var schema string
		if err := q.QueryRowContext(ctx, "SELECT SCHEMA_NAME()").Scan(&schema); err != nil {
			return "", errs.Errorf("unable to read the current schema: %w", err)
		}
		return advisoryLockID(dbName, schema), nil
	}
	// getAppLock answers sp_getapplock's status: 0 when the lock was granted and 1 when it was
	// granted after waiting, -1 when the timeout ran out first, and any lower value a failure.
	// When the session already holds the lock, it refuses in the same batch without calling
	// sp_getapplock (#1319).
	getAppLock := func(ctx context.Context, conn *sql.Conn, timeout int) (int, error) {
		id, err := resource(ctx, conn)
		if err != nil {
			return 0, err
		}
		const query = `
		IF APPLOCK_MODE(N'public', @p1, N'Session') = N'Exclusive'
			SELECT CAST(1 AS bit), CAST(0 AS int);
		ELSE
		BEGIN
			DECLARE @lockResult int;
			EXEC @lockResult = sp_getapplock @Resource = @p1, @LockMode = 'Exclusive', @LockOwner = 'Session', @LockTimeout = @p2;
			SELECT CAST(0 AS bit), @lockResult;
		END`
		var alreadyHeld bool
		var status int
		if err := conn.QueryRowContext(ctx, query, id, timeout).Scan(&alreadyHeld, &status); err != nil {
			return 0, errs.Errorf("unable to take the migration lock: %w", err)
		}
		if alreadyHeld {
			return 0, ErrMigrationLockNotHeld
		}
		return status, nil
	}
	return Engine{
		name:        "sqlserver",
		txWrap:      false,
		placeholder: func(i int) string { return "@p" + strconv.Itoa(i) },
		holdsLock: func(ctx context.Context, q queryRower) (bool, error) {
			id, err := resource(ctx, q)
			if err != nil {
				return false, err
			}
			const query = `SELECT CASE WHEN APPLOCK_MODE(N'public', @p1, N'Session') = N'Exclusive' THEN CAST(1 AS bit) ELSE CAST(0 AS bit) END`
			var held bool
			if err := q.QueryRowContext(ctx, query, id).Scan(&held); err != nil {
				return false, errs.Errorf("unable to check the migration lock: %w", err)
			}
			return held, nil
		},
		tryLock: func(ctx context.Context, conn *sql.Conn) (bool, error) {
			status, err := getAppLock(ctx, conn, 0)
			if err != nil {
				return false, err
			}
			switch {
			case status >= 0:
				return true, nil
			case status == -1:
				return false, nil
			default:
				return false, errs.Errorf("unable to take the migration lock: sp_getapplock answered %d", status)
			}
		},
		lock: func(ctx context.Context, conn *sql.Conn) error {
			status, err := getAppLock(ctx, conn, -1)
			if err != nil {
				return err
			}
			// -1 is the timeout, which this call cannot reach with LockTimeout = -1, so every
			// negative value is a failure.
			if status < 0 {
				return errs.Errorf("unable to take the migration lock: sp_getapplock answered %d", status)
			}
			return nil
		},
		unlock: func(ctx context.Context, conn *sql.Conn) error {
			id, err := resource(ctx, conn)
			if err != nil {
				return err
			}
			// sp_releaseapplock raises an error rather than answering a code when the session
			// does not hold the lock, so the Exec error is the whole signal here.
			if _, err := conn.ExecContext(ctx,
				`EXEC sp_releaseapplock @Resource = @p1, @LockOwner = 'Session'`, id); err != nil {
				return errs.Errorf("the migration lock was not released: %w", err)
			}
			return nil
		},
	}
}

func nullBoolString(b sql.NullBool) string {
	if !b.Valid {
		return "NULL"
	}
	return strconv.FormatBool(b.Bool)
}
