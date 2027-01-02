// Package commondb is the SQL every engine shares: the one implementation of data.Database, which
// each of the four engine packages embeds and overrides only where its own dialect needs a
// different statement. It also owns the two chokepoints every statement passes through, ExecSQL
// and QuerySQL, and RunInTransaction, the one way a transaction is opened.
package commondb

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/core/errs"
)

// Database is the one implementation of the data.Database interface, and the four engine
// adapters embed it rather than delegating to it method by method. Each adapter declares only
// the methods its engine needs different SQL for; every other method is promoted from here, so
// a query is written once and a signature changes once (#416).
//
// WHAT EMBEDDING DOES NOT BUY, stated because the shape invites the opposite belief: dynamic
// dispatch. A call this package makes on its own receiver resolves to the implementation below
// at compile time, whatever engine is running, so it never reaches the adapter's override even
// when the override is the only version that works on that engine. Common methods must not call
// an overridden method on their own receiver; #283 is the one that shipped: an audit insert that
// ended at LastInsertId, which two of the four drivers refuse.
//
// The compiler still holds each adapter to the whole interface, so an engine cannot lose a
// method by omission; what it cannot check is that a method promoted from here is right for
// that engine.
type Database struct {
	DB *sql.DB
	// Dialect names the engine this handle runs on, and picks the version of every statement
	// written per engine (#644).
	Dialect data.Dialect
	logSQL  bool

	// IsDeadlock reports whether an error is the engine aborting a transaction as a deadlock
	// victim, which is the one class of failure RunInTransaction reruns. Each dialect sets it
	// in its constructor, because only the driver knows its own error type: SQLSTATE 40P01 on
	// PostgreSQL, error 1213 on MySQL, error 1205 on SQL Server. Left nil, nothing is a
	// deadlock and every failure is returned on the first attempt, which is what a handle
	// built directly on this type gets by default rather than by remembering to opt out (#301).
	IsDeadlock func(error) bool

	// IsUniqueViolation reports whether an error is the engine refusing a write because a unique
	// index already holds that value. Each dialect sets it in its constructor, because only the
	// driver knows its own error type and its own number: SQLite 2067, MySQL 1062, PostgreSQL
	// SQLSTATE 23505, SQL Server 2627 for a UNIQUE constraint and 2601 for a unique index. Left
	// nil, nothing is a unique violation and every failure surfaces untagged, which is what a
	// handle built directly on this type gets by default rather than by remembering to opt out.
	//
	// wrapSQLError is the only consumer: a classified failure leaves the data layer carrying
	// data.ErrUniqueViolation, so no caller above it ever sees a driver number or a driver sentence
	// (#279).
	IsUniqueViolation func(error) bool

	// ExplicitIDInsertSQL answers the statements an INSERT naming its own id needs around it on
	// table, run on the same transaction. Each dialect that needs any sets it in its constructor:
	// SQL Server refuses an explicit identity value unless IDENTITY_INSERT is on for the table,
	// and PostgreSQL's serial sequence does not move past an id it did not hand out, so the next
	// insert through it would collide. Left nil, the insert runs alone, which is what SQLite and
	// MySQL do, since both advance their counters past an explicit id. CreateInitialSettings is
	// the only consumer (#424 decision 14).
	ExplicitIDInsertSQL func(table string) (before []string, after []string)

	// sleep is the pause between attempts, set by New to waitOrCancel. It is a field rather than
	// a call so a test can record the durations REQUESTED rather than time the wall clock, where a
	// scheduler stall longer than the gap between the two values reverses the comparison on a
	// correct helper. A field and not a package variable, so that replacing it changes one value
	// and leaves every other test free to run in parallel with the one that did (#438).
	sleep func(ctx context.Context, d time.Duration) error

	// now returns the current instant; defaults to time.Now so tests can pin the clock for
	// cutoff calculations and narrow-write timestamps without bounding against wall time (#872).
	now func() time.Time
}

// New builds the shared implementation over db, running each statement's version for dialect.
// The engine packages call it and then install their classifiers and hooks on the result.
func New(db *sql.DB, dialect data.Dialect, logSQL bool) *Database {
	return &Database{
		DB:      db,
		Dialect: dialect,
		logSQL:  logSQL,
		sleep:   waitOrCancel,
	}
}

func (d *Database) currentTime() time.Time {
	if d.now != nil {
		return d.now()
	}
	return time.Now()
}

// Close closes the connection pool, once nothing uses it any more: main defers it past the
// server's drain, and datafactory closes a database whose start failed. On SQLite it is also what
// keeps the database in one file: closing the last connection checkpoints the WAL into it and
// removes goiabada.db-wal and goiabada.db-shm, which sqlitedb's Close makes sure of when an
// interrupted connection was the last (#562). Left open, as it was until #542's live check, a
// stopped server left most of the data in goiabada.db-wal, so a copy of goiabada.db alone was a
// backup of almost nothing, and a directory another user took over still started, read-only.
func (d *Database) Close() error {
	return d.DB.Close()
}

func (d *Database) BeginTransaction(ctx context.Context) (*sql.Tx, error) {
	if d.logSQL {
		slog.InfoContext(ctx, "beginning transaction")
	}

	// BeginTx with nil options, which is sql.LevelDefault and read-write: no code in this
	// repository asks for an isolation level, and the context is here so that a caller who has
	// given up stops waiting for a connection the pool has not got. On SQLite, whose pool is
	// one connection, that wait is the whole of #413's self-deadlock (#386).
	tx, err := d.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, errs.Wrap(err, "unable to begin transaction")
	}
	return tx, nil
}

func (d *Database) CommitTransaction(ctx context.Context, tx *sql.Tx) error {
	_, err := d.commit(ctx, tx)
	return err
}

// commit is CommitTransaction, also reporting whether the commit was refused before the driver was
// asked for one, so that no COMMIT reached the engine and the transaction is known to be rolled
// back. That is decided from what is known before asking, never from the error that comes back: a
// driver cancelled while its COMMIT is in flight may answer the context's own error, bare, as pgx
// and go-mssqldb do, and that commit's outcome is unknown (#371).
//
// So a context already done is not asked to commit at all, and its error comes back refused. Nor
// is the transaction rolled back here: database/sql's own goroutine, started at BeginTx, rolls back
// every transaction whose context's Done closes, holding the connection while it does. A rollback
// of commit's own ran on the caller's goroutine, and go-mssqldb answers one on a cancelled context
// before it has read the reply and keeps the connection, so the caller's next transaction drew it
// and its BEGIN failed with "Read: EOF". After Tx.Commit, only sql.ErrTxDone on a done context is
// refused, because that is database/sql's rollback goroutine having finished the transaction first. A
// cancellation landing between the check and Tx.Commit's own is answered as unknown, which only
// asks the caller to look before it retries.
func (d *Database) commit(ctx context.Context, tx *sql.Tx) (refusedBeforeTheDriver bool, err error) {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return true, errs.Wrap(ctxErr, "unable to commit transaction")
	}

	if d.logSQL {
		slog.InfoContext(ctx, "committing transaction")
	}

	err = tx.Commit()
	if err != nil {
		refused := ctx.Err() != nil && errors.Is(err, sql.ErrTxDone)
		return refused, errs.Wrap(err, "unable to commit transaction")
	}
	return false, nil
}

func (d *Database) RollbackTransaction(ctx context.Context, tx *sql.Tx) error {
	if d.logSQL {
		slog.InfoContext(ctx, "rolling back transaction")
	}

	err := tx.Rollback()
	if err != nil {
		return errs.Wrap(err, "unable to rollback transaction")
	}
	return nil
}

// runInTransactionBackoff is the pause before the second and third attempt. Nothing precedes the
// first. Short, because a deadlock victim was rolled back the instant the engine found the cycle
// and the survivor is already past the rows it wanted; the pause only lets the survivor commit.
var runInTransactionBackoff = [...]time.Duration{25 * time.Millisecond, 100 * time.Millisecond}

// waitOrCancel is the real pause between attempts, the one New installs as Database.sleep.
//
// It takes the context and returns its error because the pause has to be interruptible: a caller
// that is already gone should not be held for another 100ms and then handed a fresh transaction.
// time.Sleep cannot be interrupted, so the wait is a select on ctx.Done(); the seam is still the
// field, and a test that wants the real wait keeps it.
func waitOrCancel(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// RunInTransaction opens a transaction, runs fn on it, and commits when fn returns nil or
// rolls back when it does not. Every transaction owner in the repository opens its transaction
// through this, and never through a bare BeginTransaction, because this is where a deadlock is
// answered (#301).
//
// THE RULE. When the engine aborts the transaction as a deadlock victim, from inside fn or at
// the commit, the whole body is rerun, up to three attempts with a short pause before the
// second and third, and only the last such error surfaces, wrapped. Nothing else is rerun: any
// other error fn returns, or any other commit failure, is returned unchanged after one attempt.
// A commit that fails for a reason other than a deadlock has an outcome the client cannot know,
// since the server may have committed before the failure reached it, and replaying it would
// apply the body twice: such a failure carries data.ErrCommitOutcomeUnknown, so a caller can
// match what the text of the error cannot say (#371). A commit whose context is already done is
// never asked of the driver and does not carry it: that transaction was rolled back, and the run
// answers as a cancelled one. A cancellation landing while the driver's COMMIT is in flight does
// carry it, whatever the driver answers, the context's own error included.
//
// WHY IT HOLDS. Beyond the lock orders docs/development/data.md states, no additional global lock
// order is imposed, so two transactions on the same account can take the same rows in opposite
// orders and one of them is aborted. The engine
// rolls the victim back with nothing half applied, and every body written for this helper keeps
// its effects inside the transaction and writes its audit event after the commit, so running it
// again is running it for the first time. Lock-wait timeouts are not deadlocks: MySQL 1205 and
// PostgreSQL 55P03 mean a row is HELD, not that a cycle was broken, and rerunning would wait the
// same timeout again. SQLite runs on one connection and cannot deadlock.
//
// WHAT BREAKS IF THIS IS UNDONE. A body that keeps state outside the closure and appends to it
// sees the rolled-back attempt's rows on top of its own; a body that writes its audit event
// inside the transaction records an action a rollback undid. Both are the caller's to avoid, and
// disableAndRevoke is the worked example of the first.
//
// Rollback failures on the error path are logged and never returned: MySQL has already rolled a
// deadlock victim back server-side and says so, and returning that would replace the error the
// caller needs with a bookkeeping one.
func (d *Database) RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error {
	return d.runInTransaction(ctx, false, fn)
}

// runInTransactionSettlingWhateverTheStop is RunInTransaction, deadlock reruns and the unknown
// commit outcome included, for a body whose effect its caller counts the moment it commits: the
// re-encryption sweep's write (#492 decision 8). Its connection is taken under ctx, so a stop ends
// a wait for one, and the body's statements run under ctx, so a stop ends a wait for a row lock;
// the pause between attempts still answers the stop. Only the transaction itself is begun and
// committed under a context the stop does not reach: database/sql answers a cancelled BeginTx
// context by rolling back on its own goroutine, which could undo a write the caller then counts,
// and a commit refused for the stop would discard a body that succeeded. So once the body has
// succeeded the commit is asked for whatever the stop, and its answer settles the outcome.
func (d *Database) runInTransactionSettlingWhateverTheStop(ctx context.Context, fn func(tx *sql.Tx) error) error {
	return d.runInTransaction(ctx, true, fn)
}

// runInTransaction is RunInTransaction's loop, the transaction settled under ctx, or, when
// settleWhateverTheStop is set, under ctx without its cancellation.
func (d *Database) runInTransaction(ctx context.Context, settleWhateverTheStop bool, fn func(tx *sql.Tx) error) error {
	const attempts = 3

	var lastDeadlock error
	for attempt := 1; attempt <= attempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return abandoned("transaction", err, lastDeadlock)
		}

		if attempt > 1 {
			if err := d.sleep(ctx, runInTransactionBackoff[attempt-2]); err != nil {
				return abandoned("transaction", err, lastDeadlock)
			}
			slog.WarnContext(ctx, "rerunning a transaction the engine aborted as a deadlock victim",
				"attempt", attempt, "error", lastDeadlock)
		}

		err := d.runTransactionOnce(ctx, settleWhateverTheStop, fn)
		if err == nil {
			return nil
		}
		// The fifth cancellation exit, and the only one whose error arrives carrying nothing
		// about why. When the body SUCCEEDS and the cancellation lands between its last
		// statement and the commit, database/sql rolls the transaction back on the goroutine
		// BeginTx started. commit sees a context already done and answers its error without
		// asking; but a cancellation landing just after that check lets Tx.Commit find the
		// transaction finished and answer sql.ErrTxDone -- a bookkeeping sentinel saying only
		// that the transaction was already over, which matches neither context.Canceled nor
		// context.DeadlineExceeded, so without this the answer to a cancelled run was decided by
		// scheduling.
		// Both conditions are required: ErrTxDone on a LIVE context means the transaction was
		// finished by something other than this helper, which is a defect and keeps its own
		// error, exactly as the deferred rollback's suppression is written (#386 decision 13).
		if ctxErr := ctx.Err(); ctxErr != nil && errors.Is(err, sql.ErrTxDone) {
			return abandoned("transaction", ctxErr, lastDeadlock)
		}
		// The sixth exit: a cancellation that lands while a RERUN is running. The attempt
		// answers with the context's own error -- from BeginTx, from a statement fn issued, or
		// from Tx.Commit's ctx.Err() arm -- which is neither a deadlock nor the sentinel above,
		// so the arm below returned it and dropped the abort the helper was rerunning FOR. The
		// two checks at the top of the loop cannot cover this: ctx.Err() there and the backoff's
		// own select see only a cancellation that has ALREADY landed, never one arriving inside
		// an attempt. Decision 13 keeps that abort reachable whenever it was the reason for the
		// rerun, so this is a conformance gap and not a preference.
		//
		// Three conditions, each load-bearing. lastDeadlock is one because with nothing to join
		// the attempt's error is already the whole answer and goes back untouched, which is what
		// the cancelled-inside-the-body case pins. errors.Is against the context's error is one
		// because a failure that merely COINCIDES with a cancellation -- a constraint violation
		// on the last statement, say -- did not end the run through the context and keeps its
		// own error, the same way the sentinel arm above requires both of its conditions. And it
		// is err rather than ctxErr that is joined, so the statement's own wrapping survives
		// beside the abort (#386 decision 13, final review round 2 finding 1).
		if ctxErr := ctx.Err(); ctxErr != nil && lastDeadlock != nil && errors.Is(err, ctxErr) {
			return abandoned("transaction", err, lastDeadlock)
		}
		if !d.deadlock(err) {
			return err
		}
		lastDeadlock = err
	}

	return errs.Wrapf(lastDeadlock, "transaction aborted as a deadlock victim on all %d attempts", attempts)
}

// abandoned is what a cancelled run returns: the error carrying the cancellation, joined to the
// deadlock that was the reason the helper was about to try again when there was one. That first
// error is the context's own where the helper noticed the cancellation itself, and the attempt's
// error where the attempt noticed it first, which keeps the failing statement's wrapping.
//
// The context error wins because it is the one that decided the outcome -- the caller is gone, and
// nothing below chose that. The deadlock is joined rather than dropped because losing it leaves a
// record saying only "cancelled" for a transaction the engine had been aborting, which is the one
// fact worth keeping. Both stay reachable: errors.Is answers for context.Canceled and
// context.DeadlineExceeded, and errors.Is and errors.As still reach the engine's own abort
// (#386 decision 13).
//
// A cancellation arriving INSIDE an attempt comes through here only when a deadlock is waiting to
// be joined. With none, the statement's own context error is not a deadlock, so the loop returns it
// unchanged after one attempt, which is the same answer by the ordinary path.
//
// A cancellation arriving between a SUCCESSFUL fn and the commit does come through here, and the
// commit's sql.ErrTxDone is dropped rather than joined: unlike a deadlock it carries no fact worth
// keeping, saying only that the transaction database/sql had already rolled back was over.
//
// work names what was abandoned: a transaction, or a statement that had none around it.
func abandoned(work string, cancelled error, lastDeadlock error) error {
	if lastDeadlock != nil {
		return errs.Wrap(errs.Join(cancelled, lastDeadlock),
			work+" abandoned after the engine aborted it as a deadlock victim")
	}
	return errs.Wrap(cancelled, work+" abandoned")
}

// runTransactionOnce is one attempt. Its own function so the rollback is deferred, which is
// what makes a panicking fn leave no open transaction behind: the connection goes back to the
// pool clean instead of holding its locks until the pool closes it.
//
// With settleWhateverTheStop the transaction is begun on a connection taken under ctx, and begun
// and committed under ctx without its cancellation (runInTransactionSettlingWhateverTheStop).
func (d *Database) runTransactionOnce(ctx context.Context, settleWhateverTheStop bool, fn func(tx *sql.Tx) error) error {
	settle := ctx
	var tx *sql.Tx
	if settleWhateverTheStop {
		settle = context.WithoutCancel(ctx)
		conn, err := d.DB.Conn(ctx)
		if err != nil {
			return errs.Wrap(err, "unable to take a connection")
		}
		// Deferred first, so it runs last: the connection goes back to the pool once the
		// transaction on it has been committed or rolled back.
		defer func() { _ = conn.Close() }()
		if d.logSQL {
			slog.InfoContext(ctx, "beginning transaction")
		}
		tx, err = conn.BeginTx(settle, nil)
		if err != nil {
			return errs.Wrap(err, "unable to begin transaction")
		}
	} else {
		var err error
		tx, err = d.BeginTransaction(ctx)
		if err != nil {
			return err
		}
	}

	// Once Commit has been attempted the transaction is finished whatever it answered, and
	// database/sql refuses a Rollback after it. The deferred rollback therefore covers exactly
	// the two exits before the commit: fn returning an error and fn panicking.
	//
	// A THIRD FINISHED STATE arrives with the context. When ctx is done, database/sql rolls the
	// transaction back on the goroutine it started at BeginTx, so by the time this runs the
	// rollback the caller needed has already happened and tx.Rollback answers sql.ErrTxDone.
	// Nothing failed there, so it earns no record: warning on it would put a line in the log for
	// every cancelled request that was inside a transaction, which is an operator sent after a
	// non-event. Only a rollback that failed for some OTHER reason is still worth the warning,
	// and a live context still reports ErrTxDone as the anomaly it would be (#386).
	//
	// A transaction settled whatever the stop is not bound to ctx, so database/sql does not roll
	// it back; the stop reaches its statement instead, and a driver may answer that by closing
	// the connection, as pgx does, so the rollback then fails on a closed connection, which the
	// engine answers by rolling the transaction back. That is the same non-event, and earns no
	// record either.
	committing := false
	defer func() {
		if committing {
			return
		}
		rollbackErr := d.RollbackTransaction(ctx, tx)
		if rollbackErr == nil || (ctx.Err() != nil && (settleWhateverTheStop || errors.Is(rollbackErr, sql.ErrTxDone))) {
			return
		}
		slog.WarnContext(ctx, "rolling back a failed transaction reported an error, which is ignored because the transaction's own error is the one the caller needs",
			"error", rollbackErr)
	}()

	if err := fn(tx); err != nil {
		return err
	}

	committing = true
	refusedBeforeTheDriver, commitErr := d.commit(settle, tx)
	// A deadlock at the commit returns unchanged, so RunInTransaction reruns the whole body; so
	// does a commit refused before the driver was asked, because a cancelled context rolled it
	// back and its outcome is known. Any other commit failure is tagged with the
	// sentinel that says its outcome is unknown, the one fact the driver's own text never
	// carries (#371).
	if commitErr != nil && !refusedBeforeTheDriver && !d.deadlock(commitErr) {
		return errs.Errorf("%w: %w", data.ErrCommitOutcomeUnknown, commitErr)
	}
	return commitErr
}

// deadlock consults the dialect's classifier, treating none as "nothing is a deadlock".
// Sanitized errors from remembered-browser operations preserve deadlock classification without
// retaining sensitive driver error text (#1169 decision 7).
func (d *Database) deadlock(err error) bool {
	var sanitized *sanitizedSQLError
	if errors.As(err, &sanitized) && sanitized.deadlock {
		return true
	}
	return d.IsDeadlock != nil && d.IsDeadlock(err)
}

// uniqueViolation consults the dialect's classifier, treating none as "nothing is a unique
// violation".
func (d *Database) uniqueViolation(err error) bool {
	return d.IsUniqueViolation != nil && d.IsUniqueViolation(err)
}

// wrapSQLError wraps a failure the driver reported with msg, tagging a unique-key violation with
// the data.ErrUniqueViolation sentinel first. Nil in, nil out.
//
// It is the one place a driver's dialect-specific refusal becomes something the rest of the tree
// can match: above this, a caller asks errors.Is(err, data.ErrUniqueViolation) and never a number,
// a type or a sentence. The driver's own error stays in the tree and is still reachable through
// errors.As, for the rare caller that needs to know which key was violated.
//
// The message on the tagged branch reads "<msg>: unique constraint violation: <driver text>": the
// prefix is the only change to what this layer has always printed. errs.Errorf carries both %w
// verbs, so the sentinel and the driver error are both unwrappable and the tree still holds exactly
// one stack, the origin's, since neither operand brought one.
func (d *Database) wrapSQLError(err error, msg string) error {
	if err == nil {
		return nil
	}
	if d.uniqueViolation(err) {
		return errs.Wrap(errs.Errorf("%w: %w", data.ErrUniqueViolation, err), msg)
	}
	return errs.Wrap(err, msg)
}

// inTransaction runs fn inside a transaction: the caller's when one was supplied,
// otherwise one of its own that it commits or rolls back. It lets a method that
// needs several statements be atomic without forcing every caller to open a
// transaction, and without silently splitting the work when they didn't.
//
// Only the nil half retries: handed no transaction this method is the owner and goes
// through RunInTransaction, so a deadlock reruns fn; handed one, it is a nested callee
// and returns the error to the owner, whose rerun covers the whole body rather than
// this piece of it.
func (d *Database) inTransaction(ctx context.Context, tx *sql.Tx, fn func(tx *sql.Tx) error) error {
	if tx != nil {
		return fn(tx)
	}

	return d.RunInTransaction(ctx, fn)
}

// rerunningVictim runs one statement, and answers a deadlock as RunInTransaction does when the
// statement has no transaction around it: it is a transaction of its own, which the engine rolled
// back whole, so it is run again, up to three times in all with the same pauses, and only the last
// deadlock surfaces. On SQL Server even a read can be the victim: one that finds its row through a
// secondary index holds the index's entry while it waits for the row, and a delete holds the row
// while it waits for the entry. Any other error is returned as it is, and one that a cancelled ctx
// ended a rerun with is joined to the deadlock that caused the rerun (see abandoned).
//
// A statement of a caller's transaction runs once: the victim is the whole transaction, and its
// owner reruns it.
func rerunningVictim[T any](ctx context.Context, d *Database, tx *sql.Tx, run func() (T, error)) (T, error) {
	result, err := run()
	for i, pause := range runInTransactionBackoff {
		if err == nil || tx != nil || !d.deadlock(err) {
			return result, err
		}
		victim := err
		if stopped := d.sleep(ctx, pause); stopped != nil {
			return result, abandoned("statement", stopped, victim)
		}
		// The driver's text stays out of the record: a caller may keep it out of its error too.
		slog.WarnContext(ctx, "rerunning a statement the engine aborted as a deadlock victim", "attempt", i+2)
		result, err = run()
		if ctxErr := ctx.Err(); ctxErr != nil && errors.Is(err, ctxErr) {
			return result, abandoned("statement", err, victim)
		}
	}
	return result, err
}

// log writes one record per statement when GOIABADA_AUTHSERVER_LOG_SQL is on.
//
// It takes no arguments beyond the statement, and that is the point rather than a
// simplification. It used to write a second record listing every bound value, and
// nothing at this layer can tell a password hash, a TOTP seed or an encrypted
// client secret from a page size: every value the product writes to the database
// passes through here. Every other logger in this tree already bounds or redacts
// what it writes (#145, #159), and a flag an operator turns on to see which
// queries run should not be the one path that publishes what they ran with.
// Restore the arguments and the log carries credentials in the clear (#320).
func (d *Database) log(ctx context.Context, sql string) {
	if d.logSQL {
		slog.InfoContext(ctx, "sql", "statement", sql)
	}
}

// ExecSQL runs a statement that answers no rows, and runs it again when it has no transaction and the
// engine aborts it as a deadlock victim (rerunningVictim).
func (d *Database) ExecSQL(ctx context.Context, tx *sql.Tx, statement string, args ...any) (sql.Result, error) {
	return rerunningVictim(ctx, d, tx, func() (sql.Result, error) {
		d.log(ctx, statement)

		if tx != nil {
			result, err := tx.ExecContext(ctx, statement, args...)
			if err != nil {
				return nil, d.wrapSQLError(err, "unable to execute SQL")
			}
			return result, nil
		}

		result, err := d.DB.ExecContext(ctx, statement, args...)
		if err != nil {
			return nil, d.wrapSQLError(err, "unable to execute SQL")
		}
		return result, nil
	})
}

// QuerySQL runs a query and returns its rows.
//
// Callers must check rows.Err() once iteration stops, not only the error returned
// here. A driver is free to report a failure through the result set rather than
// from the query call, and in that case Next() simply returns false. Reading a
// single row then means the caller cannot distinguish "no such row" from "the
// query failed", and every getter here reports a missing row as (nil, nil), so
// without the check a failed read is indistinguishable from a legitimate absence.
// For the getters behind permission and session lookups, that is the wrong
// direction to fail in.
func (d *Database) QuerySQL(ctx context.Context, tx *sql.Tx, sql string, args ...any) (*sql.Rows, error) {
	d.log(ctx, sql)

	if tx != nil {
		result, err := tx.QueryContext(ctx, sql, args...)
		if err != nil {
			return nil, d.wrapSQLError(err, "unable to execute SQL")
		}
		return result, nil
	}

	rows, err := d.DB.QueryContext(ctx, sql, args...)
	if err != nil {
		return nil, d.wrapSQLError(err, "unable to execute SQL")
	}
	return rows, nil
}

// insert runs one of a record's whole-row INSERTs and returns the id the engine gave the new row.
// Where that id comes back is each engine's own grammar, and each version of s says it in its own
// text: PostgreSQL's names RETURNING id and SQL Server's OUTPUT INSERTED.id, because pgx and
// go-mssqldb both refuse LastInsertId, so those two run as a query answering the id; SQLite and
// MySQL run as a statement and report it through LastInsertId. Nothing rewrites the text (#644).
//
// noun names the thing being inserted and reaches the two messages this can fail with, "unable to
// insert <noun>" and "unable to scan <noun> id". Both are what each engine's hand-written copy
// printed before they collapsed onto one helper, so no error text moved (#416).
func (d *Database) insert(ctx context.Context, tx *sql.Tx, s statement, noun string, args ...any) (int64, error) {
	switch d.Dialect {
	case data.Postgres, data.MSSQL:
		return d.insertReadingReturnedID(ctx, tx, s.text(d.Dialect), noun, args)
	default:
		return d.insertReadingLastInsertID(ctx, tx, s.text(d.Dialect), noun, args)
	}
}

// insertReadingLastInsertID is the SQLite and MySQL arm: the insert runs as a statement and the
// id is what the driver reports for it.
func (d *Database) insertReadingLastInsertID(ctx context.Context, tx *sql.Tx,
	statement string, noun string, args []any) (int64, error) {

	result, err := d.ExecSQL(ctx, tx, statement, args...)
	if err != nil {
		return 0, errs.Wrap(err, "unable to insert "+noun)
	}

	id, err := result.LastInsertId()
	if err != nil {
		return 0, errs.Wrap(err, "unable to get last insert id")
	}
	return id, nil
}

// insertReadingReturnedID is the PostgreSQL and SQL Server arm: the insert runs as a query and
// the id is the one row it answers with.
//
// THE DEFERRED VIOLATION is why it ends the way it does. pgx and go-mssqldb can both report a
// constraint violation through the result set rather than from the query call, and then Next()
// simply reports no row. Without the rows.Err() check the insert would read as a success with id
// 0, and data.ErrUniqueViolation -- which the handler above needs to answer 409 rather than 500 --
// would be unreachable on exactly the two engines that take this arm. It goes through
// wrapSQLError rather than errs.Wrap for that reason; the failure QuerySQL itself returns has
// already been through wrapSQLError (#279).
func (d *Database) insertReadingReturnedID(ctx context.Context, tx *sql.Tx,
	statement string, noun string, args []any) (int64, error) {

	return rerunningVictim(ctx, d, tx, func() (int64, error) {
		return d.insertReadingReturnedIDOnce(ctx, tx, statement, noun, args)
	})
}

func (d *Database) insertReadingReturnedIDOnce(ctx context.Context, tx *sql.Tx,
	statement string, noun string, args []any) (int64, error) {

	rows, err := d.QuerySQL(ctx, tx, statement, args...)
	if err != nil {
		return 0, errs.Wrap(err, "unable to insert "+noun)
	}
	defer func() { _ = rows.Close() }()

	// The result is read to its end: SQL Server sends the row before the statement finishes, and can
	// still report that it rolled the insert back.
	var id int64
	for rows.Next() {
		if err := rows.Scan(&id); err != nil {
			return 0, errs.Wrap(err, "unable to scan "+noun+" id")
		}
	}

	if err := rows.Err(); err != nil {
		return 0, d.wrapSQLError(err, "unable to insert "+noun)
	}

	return id, nil
}

// PoolStats reads the handle's own statistics, which every engine keeps the same way.
func (d *Database) PoolStats() sql.DBStats {
	return d.DB.Stats()
}

func (d *Database) IsEmpty(ctx context.Context) (bool, error) {
	settings, err := d.GetSettingsByID(ctx, nil, initialSettingsID)
	if err != nil {
		return false, errs.Wrap(err, "failed to check if database is empty")
	}

	return settings == nil, nil
}
