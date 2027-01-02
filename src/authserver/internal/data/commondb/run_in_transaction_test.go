package commondb

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// This file pins RunInTransaction's contract against the scripted driver, which is the only
// place the ATTEMPT COUNT, the backoff, the warning and the already-rolled-back victim can be
// observed: a real engine reports the outcome of a transaction and nothing about how many times
// the helper asked for one. The other half of the seam, that the same helper does the same thing
// against the four real engines and their real deadlock errors, is the data tier's
// (authserver/tests/data/run_in_transaction_test.go), and the per-driver classification of what
// IS a deadlock is each dialect package's own table.
//
// The classifier here is a test one, matching a sentinel with errors.Is, so these cases say
// nothing about any driver's error type. What they hold is the loop around the classifier: how
// many attempts, which errors are retried, which are returned as they were, and what a retry
// costs in time and in noise.

// errDeadlock stands in for the engine aborting a transaction as a deadlock victim.
var errDeadlock = errors.New("the engine chose this transaction as the deadlock victim")

// retryWarning is the text RunInTransaction logs once per rerun.
const retryWarning = "rerunning a transaction"

// retryingDB is the scripted database with the sentinel installed as its deadlock.
func retryingDB(t *testing.T, d *scriptedDriver) *Database {
	t.Helper()
	db := scriptedDB(t, d)
	db.IsDeadlock = func(err error) bool { return errors.Is(err, errDeadlock) }
	return db
}

// recordBackoff replaces db's pause with one that records what was asked of it, so the
// assertion is on the durations REQUESTED and never on the wall clock: a scheduler pause longer
// than 75ms inside the first interval would otherwise reverse a comparison of two measured gaps
// on a helper that is correct. The replacement is db's alone, so no other test sees it.
func recordBackoff(db *Database) *[]time.Duration {
	requested := []time.Duration{}
	db.sleep = func(_ context.Context, d time.Duration) error {
		requested = append(requested, d)
		return nil
	}
	return &requested
}

// retryWarnings counts the reruns the helper announced.
func retryWarnings(logs *logtest.SlogCapture) int {
	return warningsContaining(logs, retryWarning)
}

// rollbackWarning is the opener of the record the deferred rollback writes when the rollback it
// asked for answered with something other than success.
const rollbackWarning = "rolling back a failed transaction reported an error"

// rollbackWarnings counts those records, which is the only observable the deferred rollback's
// error arm has: it returns nothing and changes nothing the caller can see.
func rollbackWarnings(logs *logtest.SlogCapture) int {
	return warningsContaining(logs, rollbackWarning)
}

func warningsContaining(logs *logtest.SlogCapture, text string) int {
	n := 0
	for _, m := range messagesAt(logs, slog.LevelWarn) {
		if strings.Contains(m, text) {
			n++
		}
	}
	return n
}

// oneStatement is a body that issues one write on the transaction it was handed and returns
// whatever the driver answered, which is how a scripted failure reaches the helper by the path a
// real one takes: through ExecSQL's wrapping, not as a bare sentinel.
func oneStatement(db *Database, ran *int) func(tx *sql.Tx) error {
	return oneStatementOn(context.Background(), db, ran)
}

// oneStatementOn is oneStatement with the statement issued on a context of the caller's choosing,
// which is what the cancelled-inside-the-body case needs: the migration's end state is a body
// whose statements run on the same context RunInTransaction was given, and the exit being pinned
// is the one where the cancellation lands between the BEGIN and the statement.
func oneStatementOn(ctx context.Context, db *Database, ran *int) func(tx *sql.Tx) error {
	return oneStatementCapturing(ctx, db, ran, new(error))
}

// oneStatementCapturing is oneStatementOn with the statement's own error recorded, which is what
// the two error-IDENTITY cases need: both of the sixth exit's returned values -- the attempt
// error returned untouched when nothing preceded it, and the same error kept inside the join when
// a deadlock did -- are distinguishable from a lookalike only by comparing against the value
// RunInTransaction was actually handed. On a rerun it holds the last attempt's, which is the one
// the helper classified (#386 decision 13, final review round 3 findings 1 and 2).
func oneStatementCapturing(ctx context.Context, db *Database, ran *int, captured *error) func(tx *sql.Tx) error {
	return func(tx *sql.Tx) error {
		*ran++
		_, err := db.ExecSQL(ctx, tx, "UPDATE settings SET updated_at = updated_at")
		*captured = err
		return err
	}
}

func TestRunInTransaction_ASuccessfulBodyCommitsOnce(t *testing.T) {
	logs := logtest.CaptureSlog(t)
	d := &scriptedDriver{}
	db := retryingDB(t, d)
	requested := recordBackoff(db)
	ran := 0

	err := db.RunInTransaction(context.Background(), oneStatement(db, &ran))

	require.NoError(t, err)
	assert.Equal(t, 1, ran, "the body runs exactly once when it succeeds")
	c := d.settled(t)
	assert.Equal(t, 1, c.commits, "and its transaction is committed")
	assert.Zero(t, c.rollbacks)
	assert.Zero(t, c.openTx, "nothing is left open")
	assert.Empty(t, *requested, "nothing precedes the first attempt")
	assert.Zero(t, retryWarnings(logs), "a success is not worth a warning")
}

func TestRunInTransaction_APlainErrorRollsBackAndIsReturnedAsItWas(t *testing.T) {
	logs := logtest.CaptureSlog(t)
	boom := errors.New("connection reset by peer")
	d := &scriptedDriver{}
	db := retryingDB(t, d)
	requested := recordBackoff(db)
	ran := 0

	err := db.RunInTransaction(context.Background(), func(tx *sql.Tx) error {
		ran++
		return boom
	})

	require.Error(t, err)
	assert.Equal(t, boom, err, "the body's error comes back IDENTICAL, not wrapped: callers match it with errors.Is and read it as they wrote it")
	require.NotErrorIs(t, err, data.ErrCommitOutcomeUnknown,
		"the body's failure was rolled back, so its outcome is known")
	assert.Equal(t, 1, ran, "an error that is not a deadlock is not retried")
	c := d.settled(t)
	assert.Equal(t, 1, c.rollbacks, "the transaction is rolled back")
	assert.Zero(t, c.commits)
	assert.Zero(t, c.openTx)
	assert.Empty(t, *requested)
	assert.Zero(t, retryWarnings(logs))
}

func TestRunInTransaction_ADeadlockInTheBodyIsRerunAndTheRerunCommits(t *testing.T) {
	logs := logtest.CaptureSlog(t)
	// The first attempt's statement is the engine's deadlock abort; the second is answered
	// cleanly by running past the end of the script.
	d := &scriptedDriver{execs: []*scriptedExec{{err: errDeadlock}}}
	db := retryingDB(t, d)
	requested := recordBackoff(db)
	ran := 0

	err := db.RunInTransaction(context.Background(), oneStatement(db, &ran))

	require.NoError(t, err, "the second attempt succeeded, so the call does")
	assert.Equal(t, 2, ran, "two attempts")
	c := d.settled(t)
	assert.Equal(t, 1, c.rollbacks, "the aborted attempt was rolled back")
	assert.Equal(t, 1, c.commits, "and the rerun committed")
	assert.Zero(t, c.openTx)
	assert.Equal(t, []time.Duration{25 * time.Millisecond}, *requested, "one pause, before the second attempt")
	assert.Equal(t, 1, retryWarnings(logs), "exactly one warning, for the one rerun")
}

func TestRunInTransaction_ThreeDeadlocksExhaustTheAttemptsAndTheLastOneSurfaces(t *testing.T) {
	logs := logtest.CaptureSlog(t)
	d := &scriptedDriver{execs: []*scriptedExec{{err: errDeadlock}, {err: errDeadlock}, {err: errDeadlock}}}
	db := retryingDB(t, d)
	requested := recordBackoff(db)
	ran := 0

	err := db.RunInTransaction(context.Background(), oneStatement(db, &ran))

	require.Error(t, err)
	require.ErrorIs(t, err, errDeadlock, "the error unwraps to the last deadlock, so the caller can still see what it was")
	require.NotErrorIs(t, err, data.ErrCommitOutcomeUnknown,
		"every declared abort was rolled back, so the outcome is known")
	assert.Contains(t, err.Error(), "all 3 attempts", "and says the attempts were spent")
	assert.Equal(t, 3, ran, "three attempts, no more")
	c := d.settled(t)
	assert.Equal(t, 3, c.rollbacks)
	assert.Zero(t, c.commits, "nothing was ever committed")
	assert.Zero(t, c.openTx)
	assert.Equal(t, []time.Duration{25 * time.Millisecond, 100 * time.Millisecond}, *requested,
		"the backoff before attempts two and three, in that order, and nothing before the first")
	assert.Equal(t, 2, retryWarnings(logs), "one warning per rerun")
}

// TestRunInTransaction_AVictimTheEngineAlreadyRolledBackIsStillRerun is MySQL's shape. InnoDB
// rolls the victim back itself and the client's ROLLBACK then has nothing to do; some paths
// report that as an error. A helper that returned the rollback's error would replace the
// deadlock, which is the error that decides whether to retry, with a bookkeeping one, and the
// retry would never happen. This is the case that fails if rollback errors are returned.
func TestRunInTransaction_AVictimTheEngineAlreadyRolledBackIsStillRerun(t *testing.T) {
	logs := logtest.CaptureSlog(t)
	rolledBackAlready := errors.New("Error 1213: this transaction was already rolled back")
	d := &scriptedDriver{
		execs:        []*scriptedExec{{err: errDeadlock}, {err: errDeadlock}, {err: errDeadlock}},
		rollbackErrs: []error{rolledBackAlready, rolledBackAlready, rolledBackAlready},
	}
	db := retryingDB(t, d)
	recordBackoff(db)
	ran := 0

	err := db.RunInTransaction(context.Background(), oneStatement(db, &ran))

	require.Error(t, err)
	assert.Equal(t, 3, ran, "the rollback's complaint does not stop the rerun")
	require.ErrorIs(t, err, errDeadlock, "and what surfaces at exhaustion is the deadlock")
	require.NotErrorIs(t, err, rolledBackAlready, "never the rollback failure")
	assert.Equal(t, 3, rollbackWarnings(logs),
		"a rollback that failed on a LIVE context is still recorded, once per attempt; this is the negative that keeps the cancelled-transaction suppression narrow")
}

func TestRunInTransaction_ADeadlockAtCommitIsRerunAndTheRerunCommits(t *testing.T) {
	logs := logtest.CaptureSlog(t)
	// The body succeeds both times; it is the COMMIT that the engine aborts on the first.
	d := &scriptedDriver{commitErrs: []error{errDeadlock}}
	db := retryingDB(t, d)
	requested := recordBackoff(db)
	ran := 0

	err := db.RunInTransaction(context.Background(), oneStatement(db, &ran))

	require.NoError(t, err, "the second commit went through, so the call succeeds")
	assert.Equal(t, 2, ran, "two attempts")
	c := d.settled(t)
	assert.Equal(t, 2, c.commits, "two commits asked for, the first refused")
	assert.Zero(t, c.rollbacks, "a transaction whose commit failed is finished; database/sql refuses a rollback after it and none is attempted")
	assert.Zero(t, c.openTx)
	assert.Equal(t, []time.Duration{25 * time.Millisecond}, *requested)
	assert.Equal(t, 1, retryWarnings(logs))
}

func TestRunInTransaction_ThreeDeadlocksAtCommitExhaustTheAttempts(t *testing.T) {
	d := &scriptedDriver{commitErrs: []error{errDeadlock, errDeadlock, errDeadlock}}
	db := retryingDB(t, d)
	recordBackoff(db)
	ran := 0

	err := db.RunInTransaction(context.Background(), oneStatement(db, &ran))

	require.Error(t, err)
	require.ErrorIs(t, err, errDeadlock)
	require.NotErrorIs(t, err, data.ErrCommitOutcomeUnknown,
		"the exhausted reruns were rolled back, so the outcome is known")
	assert.Equal(t, 3, ran)
	assert.Equal(t, 3, d.settled(t).commits)
}

// TestRunInTransaction_ACommitThatFailsForAnyOtherReasonIsNotReplayed holds the decided line
// between an abort the engine DECLARED, which is known to have rolled back, and a commit whose
// outcome the client cannot know: the server may have committed before the failure reached the
// client, and replaying the body would apply it twice.
func TestRunInTransaction_ACommitThatFailsForAnyOtherReasonIsNotReplayed(t *testing.T) {
	logs := logtest.CaptureSlog(t)
	boom := errors.New("write: broken pipe")
	d := &scriptedDriver{commitErrs: []error{boom}}
	db := retryingDB(t, d)
	requested := recordBackoff(db)
	ran := 0

	err := db.RunInTransaction(context.Background(), oneStatement(db, &ran))

	require.Error(t, err)
	require.ErrorIs(t, err, boom, "the commit's own failure comes back")
	require.ErrorIs(t, err, data.ErrCommitOutcomeUnknown,
		"the one exit whose outcome the caller cannot know is tagged, so a caller matches the sentinel rather than the driver's text (#371)")
	assert.NotContains(t, err.Error(), "attempts", "with no retry wrapping, because there was no retry")
	assert.Equal(t, 1, ran, "ONE attempt")
	assert.Equal(t, 1, d.settled(t).commits)
	assert.Empty(t, *requested)
	assert.Zero(t, retryWarnings(logs))
}

func TestRunInTransaction_APanicInTheBodyPropagatesAndLeavesNoOpenTransaction(t *testing.T) {
	d := &scriptedDriver{}
	db := retryingDB(t, d)

	require.PanicsWithValue(t, "the body blew up", func() {
		_ = db.RunInTransaction(context.Background(), func(tx *sql.Tx) error {
			panic("the body blew up")
		})
	}, "the panic is the caller's to see, not something the helper swallows")

	c := d.settled(t)
	assert.Equal(t, 1, c.rollbacks, "the transaction was rolled back on the way out")
	assert.Zero(t, c.commits)
	assert.Zero(t, c.openTx, "so nothing holds its locks until the pool closes the connection")
}

// TestRunInTransaction_WithNoClassifierNothingIsADeadlock is the default a handle gets when no
// dialect installed a classifier, which is every Database built directly in a test and
// any future embedder that forgets: today's behaviour, one attempt, the error as it was.
func TestRunInTransaction_WithNoClassifierNothingIsADeadlock(t *testing.T) {
	d := &scriptedDriver{}
	db := scriptedDB(t, d)
	requested := recordBackoff(db)
	require.Nil(t, db.IsDeadlock, "the fixture only says anything if no classifier is installed")
	ran := 0

	err := db.RunInTransaction(context.Background(), func(tx *sql.Tx) error {
		ran++
		return errDeadlock
	})

	require.Error(t, err)
	assert.Equal(t, errDeadlock, err, "returned as it was")
	assert.Equal(t, 1, ran, "after one attempt")
	assert.Equal(t, 1, d.settled(t).rollbacks)
	assert.Empty(t, *requested)
}

// TestInTransaction_OnlyTheOwnerRetries pins which half of inTransaction retries. Handed no
// transaction it is the owner and goes through RunInTransaction; handed one it is a nested
// callee, and a deadlock inside it has to reach the owner untouched, because the owner's rerun
// covers the whole body and a callee that retried on its own would rerun a fragment of it
// inside a transaction the engine has already rolled back.
func TestInTransaction_OnlyTheOwnerRetries(t *testing.T) {
	t.Run("handed nil, it owns the transaction and retries", func(t *testing.T) {
		d := &scriptedDriver{execs: []*scriptedExec{{err: errDeadlock}}}
		db := retryingDB(t, d)
		recordBackoff(db)
		ran := 0

		err := db.inTransaction(context.Background(), nil, oneStatement(db, &ran))

		require.NoError(t, err)
		assert.Equal(t, 2, ran, "the deadlock was retried")
		assert.Equal(t, 1, d.settled(t).commits)
	})

	t.Run("handed a transaction, it runs once and returns the deadlock to the owner", func(t *testing.T) {
		d := &scriptedDriver{execs: []*scriptedExec{{err: errDeadlock}}}
		db := retryingDB(t, d)
		tx, err := db.BeginTransaction(context.Background())
		require.NoError(t, err)
		ran := 0

		err = db.inTransaction(context.Background(), tx, oneStatement(db, &ran))

		require.Error(t, err)
		require.ErrorIs(t, err, errDeadlock, "the owner gets the deadlock and decides")
		assert.Equal(t, 1, ran, "no retry from inside a transaction it does not own")
		held := d.counts()
		assert.Zero(t, held.commits, "and it neither commits nor rolls back what is not its own")
		assert.Zero(t, held.rollbacks)
		require.NoError(t, db.RollbackTransaction(context.Background(), tx))
	})
}

// A statement with no transaction around it is a transaction of its own, so a deadlock victim is run
// again as RunInTransaction reruns a body: a write, a read and an insert that reads its id, whether
// the driver reports the deadlock before a row or after one. What the aborted run read is not the
// answer: an insert's id names a row that was rolled back. A statement of a caller's transaction runs
// once, since rerunning it alone would lose what the transaction had already done.
func TestAStatementAbortedAsADeadlockVictim(t *testing.T) {
	ctx := context.Background()
	scanID := func(rows rowScanner, id *int64) error { return rows.Scan(id) }
	readOne := func(db *Database, tx *sql.Tx) (any, error) {
		id, err := queryOne(ctx, db, tx, "SELECT id FROM codes", nil, scanID, "code")
		if id == nil {
			return nil, err
		}
		return *id, err
	}
	insert := func(db *Database, tx *sql.Tx) (any, error) {
		return db.insertReadingReturnedID(ctx, tx, "INSERT INTO codes", "code", nil)
	}
	// The first run is aborted, before its row or after it, and the second answers id 8.
	beforeARow := func() []*scriptedRows {
		return []*scriptedRows{{cols: []string{"id"}, err: errDeadlock}, {cols: []string{"id"}, values: [][]driver.Value{{int64(8)}}}}
	}
	afterARow := func() []*scriptedRows {
		rows := beforeARow()
		rows[0].values, rows[0].failAt = [][]driver.Value{{int64(7)}}, 1
		return rows
	}

	for _, tc := range []struct {
		name   string
		script func() *scriptedDriver
		run    func(*Database, *sql.Tx) (any, error)
		want   any
	}{
		{
			name:   "a write",
			script: func() *scriptedDriver { return &scriptedDriver{execs: []*scriptedExec{{err: errDeadlock}}} },
			run: func(db *Database, tx *sql.Tx) (any, error) {
				_, err := db.ExecSQL(ctx, tx, "DELETE FROM codes WHERE id = 7")
				return nil, err
			},
		},
		{
			name:   "a read of every row, after one",
			script: func() *scriptedDriver { return &scriptedDriver{rows: afterARow()} },
			run: func(db *Database, tx *sql.Tx) (any, error) {
				return queryAll(ctx, db, tx, []int64{1}, "SELECT id FROM codes", nil, scanID, "code")
			},
			want: []int64{1, 8},
		},
		{name: "a read of one row", script: func() *scriptedDriver { return &scriptedDriver{rows: beforeARow()} }, run: readOne, want: int64(8)},
		{name: "a read of one row, after it", script: func() *scriptedDriver { return &scriptedDriver{rows: afterARow()} }, run: readOne, want: int64(8)},
		{name: "an insert", script: func() *scriptedDriver { return &scriptedDriver{rows: beforeARow()} }, run: insert, want: int64(8)},
		{name: "an insert, after its id", script: func() *scriptedDriver { return &scriptedDriver{rows: afterARow()} }, run: insert, want: int64(8)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := logtest.CaptureSlog(t)
			db := retryingDB(t, tc.script())
			requested := recordBackoff(db)
			got, err := tc.run(db, nil)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
			assert.Equal(t, []time.Duration{25 * time.Millisecond}, *requested, "one pause, before the rerun")
			assert.Equal(t, 1, warningsContaining(logs, "rerunning a statement"))

			owned := retryingDB(t, tc.script())
			requested = recordBackoff(owned)
			tx, err := owned.BeginTransaction(ctx)
			require.NoError(t, err)
			_, err = tc.run(owned, tx)
			require.ErrorIs(t, err, errDeadlock, "the transaction's owner reruns it")
			assert.Empty(t, *requested)
			require.NoError(t, owned.RollbackTransaction(ctx, tx))
		})
	}

	// The reads a token is accepted or refused by compare what came back in Go, and must not decide on
	// a row of a read that failed: the aborted run answers one way and the rerun the other.
	revocation := func(values ...[]driver.Value) *scriptedRows {
		return &scriptedRows{cols: []string{"jti"}, values: values}
	}
	aborted := func(rows *scriptedRows) *scriptedRows {
		rows.failAt, rows.err = len(rows.values), errDeadlock
		return rows
	}
	member := func(values ...[]driver.Value) *scriptedRows {
		return &scriptedRows{cols: []string{"recorded", "jti", "code_id"}, values: values}
	}
	owner := func(values ...[]driver.Value) *scriptedRows {
		return &scriptedRows{cols: []string{"jti", "client_id"}, values: values}
	}
	for _, tc := range []struct {
		name string
		rows func() []*scriptedRows
		run  func(*Database, *sql.Tx) (any, error)
		want any
	}{
		{
			name: "a revoked access token",
			rows: func() []*scriptedRows {
				return []*scriptedRows{aborted(revocation([]driver.Value{"jti-1"})), revocation()}
			},
			run:  func(db *Database, tx *sql.Tx) (any, error) { return db.IsAccessTokenRevoked(ctx, tx, "jti-1") },
			want: false,
		},
		{
			name: "a revoked family",
			rows: func() []*scriptedRows {
				return []*scriptedRows{aborted(revocation([]driver.Value{"jti-1"})), revocation()}
			},
			run:  func(db *Database, tx *sql.Tx) (any, error) { return db.IsRefreshTokenFamilyRevoked(ctx, tx, "jti-1") },
			want: false,
		},
		{
			name: "a live family",
			rows: func() []*scriptedRows {
				return []*scriptedRows{aborted(member([]driver.Value{nil, "jti-1", int64(5)})), member()}
			},
			run:  func(db *Database, tx *sql.Tx) (any, error) { return db.GetRefreshTokenFamilyLiveness(ctx, tx, "jti-1") },
			want: record.RefreshTokenFamilyLiveness{},
		},
		{
			name: "a refresh token's owner",
			rows: func() []*scriptedRows {
				return []*scriptedRows{aborted(owner([]driver.Value{"jti-1", int64(3)})), owner([]driver.Value{"jti-1", int64(4)})}
			},
			run: func(db *Database, tx *sql.Tx) (any, error) {
				clientID, _, err := db.GetRefreshTokenOwnerClientIDByJTI(ctx, tx, "jti-1")
				return clientID, err
			},
			want: int64(4),
		},
		{
			name: "a deleted client",
			rows: func() []*scriptedRows {
				deleted := &scriptedRows{cols: []string{"client_identifier", "deleted_at"},
					values: [][]driver.Value{{"client-1", time.Unix(0, 0).UTC()}}}
				return []*scriptedRows{aborted(deleted), {cols: deleted.cols}}
			},
			run: func(db *Database, tx *sql.Tx) (any, error) {
				deleted, err := db.GetDeletedClientByClientIdentifier(ctx, tx, "client-1")
				return deleted != nil, err
			},
			want: false,
		},
		{
			name: "a default group",
			rows: func() []*scriptedRows {
				return []*scriptedRows{aborted(&scriptedRows{cols: []string{"hit"}, values: [][]driver.Value{{int64(1)}}}), {cols: []string{"hit"}}}
			},
			run:  func(db *Database, tx *sql.Tx) (any, error) { return db.IsGroupInNewUserDefaults(ctx, tx, 7) },
			want: false,
		},
		{
			name: "a default role",
			rows: func() []*scriptedRows {
				return []*scriptedRows{aborted(&scriptedRows{cols: []string{"hit"}, values: [][]driver.Value{{int64(1)}}}), {cols: []string{"hit"}}}
			},
			run:  func(db *Database, tx *sql.Tx) (any, error) { return db.IsRoleInNewUserDefaults(ctx, tx, 7) },
			want: false,
		},
		{
			name: "the administrators who remain",
			rows: func() []*scriptedRows {
				return []*scriptedRows{
					aborted(&scriptedRows{cols: []string{"count"}, values: [][]driver.Value{{int64(3)}}}),
					{cols: []string{"count"}, values: [][]driver.Value{{int64(4)}}},
				}
			},
			run:  func(db *Database, tx *sql.Tx) (any, error) { return db.CountEnabledUsersHoldingPermission(ctx, tx, 7) },
			want: 4,
		},
		{
			name: "one row of several",
			rows: func() []*scriptedRows {
				return []*scriptedRows{
					aborted(&scriptedRows{cols: []string{"id"}, values: [][]driver.Value{{int64(7)}, {int64(9)}}}),
					{cols: []string{"id"}, values: [][]driver.Value{{int64(8)}, {int64(9)}}},
				}
			},
			run:  readOne,
			want: int64(8),
		},
	} {
		t.Run("a failure after the rows, "+tc.name, func(t *testing.T) {
			db := retryingDB(t, &scriptedDriver{rows: tc.rows()})
			recordBackoff(db)
			got, err := tc.run(db, nil)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)

			owned := retryingDB(t, &scriptedDriver{rows: tc.rows()})
			tx, err := owned.BeginTransaction(ctx)
			require.NoError(t, err)
			_, err = tc.run(owned, tx)
			require.ErrorIs(t, err, errDeadlock, "the transaction's owner reruns it")
			require.NoError(t, owned.RollbackTransaction(ctx, tx))
		})
	}

	// A generation is read back in the transaction that raised it, which commits what it answers.
	for name, raise := range map[string]func(*Database, *sql.Tx) (int64, error){
		"auth state": func(db *Database, tx *sql.Tx) (int64, error) { return db.IncrementUserAuthStateGeneration(ctx, tx, 7) },
		"level 2":    func(db *Database, tx *sql.Tx) (int64, error) { return db.IncrementUserLevel2Generation(ctx, tx, 7) },
	} {
		t.Run("a failure after the row, the "+name+" generation", func(t *testing.T) {
			db := retryingDB(t, &scriptedDriver{rows: []*scriptedRows{
				aborted(&scriptedRows{cols: []string{"generation"}, values: [][]driver.Value{{int64(2)}}}),
			}})
			tx, err := db.BeginTransaction(ctx)
			require.NoError(t, err)
			_, err = raise(db, tx)
			require.ErrorIs(t, err, errDeadlock)
			require.NoError(t, db.RollbackTransaction(ctx, tx))
		})
	}

	const write = "DELETE FROM codes WHERE id = 7"
	t.Run("every run aborted", func(t *testing.T) {
		db := retryingDB(t, &scriptedDriver{execs: []*scriptedExec{{err: errDeadlock}, {err: errDeadlock}, {err: errDeadlock}}})
		requested := recordBackoff(db)
		_, err := db.ExecSQL(ctx, nil, write)
		require.ErrorIs(t, err, errDeadlock)
		assert.Len(t, *requested, 2, "three runs, and the last deadlock surfaces")
	})

	// As RunInTransaction answers it (#386 decision 13): the cancellation decided the outcome, and the
	// deadlock is why there was a rerun to cancel.
	t.Run("a cancellation inside the rerun", func(t *testing.T) {
		cancelled, cancel := context.WithCancel(ctx)
		defer cancel()
		script := &scriptedDriver{execs: []*scriptedExec{{err: errDeadlock}, {during: cancel, err: context.Canceled}}}
		db := retryingDB(t, script)
		recordBackoff(db)
		_, err := db.ExecSQL(cancelled, nil, write)
		require.ErrorIs(t, err, context.Canceled)
		require.ErrorIs(t, err, errDeadlock)
		assert.Contains(t, err.Error(), "statement abandoned after the engine aborted it")
		assert.Len(t, script.statements, 2)
	})
}

// THE FOUR CANCELLATION EXITS, decision 13 of #386.
//
// A transaction helper that reruns a body has four places a cancellation can arrive: before the
// first attempt, inside the body, inside the pause between attempts, and between a deadlock and
// the rerun it triggered. Each is below, and each asserts the error IDENTITY it produces rather
// than merely that something failed, because the whole of the decision is which error wins and
// what stays reachable beside it.
//
// The scripted driver is the only seam where these are observable: a real engine reports the
// outcome of a transaction and nothing about how many attempts asked for one. It answers them
// truthfully only because it implements ConnBeginTx, StmtExecContext and StmtQueryContext:
// a legacy driver ignores a 100ms deadline for 700ms and
// reports no error at all, against which every case here would pass on a helper that dropped
// the context on the floor.

func TestRunInTransaction_ACancelledContextIsRefusedBeforeTheFirstAttempt(t *testing.T) {
	d := &scriptedDriver{}
	db := retryingDB(t, d)
	requested := recordBackoff(db)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ran := 0

	err := db.RunInTransaction(ctx, oneStatement(db, &ran))

	require.Error(t, err)
	require.ErrorIs(t, err, context.Canceled, "the context error is what the caller matches on")
	assert.Zero(t, ran, "the body never ran")
	c := d.settled(t)
	assert.Zero(t, c.openTx, "and no transaction was ever opened")
	assert.Zero(t, c.commits)
	assert.Zero(t, c.rollbacks)
	assert.Empty(t, *requested, "nothing precedes the first attempt, cancelled or not")
}

// statementBlock is a delay long enough that mid-statement cancellation tests always end their
// handCtx from scriptedExec.onEnter while spendInsideTheCall is blocked on ctx.Done(), rather than
// ever racing a wall-clock timer.
const statementBlock = time.Minute

// TestRunInTransaction_ADeadlineInsideTheBodyComesBackUnretried is the exit that does NOT go
// through abandoned, because on a first attempt there is no deadlock waiting to be joined: the
// statement's own context error is not a deadlock, so the ordinary not-a-deadlock arm returns it
// after one attempt. The same cancellation reached on a RERUN is the sixth exit below, where the
// abort that caused the rerun has to be kept. Asserted because the alternative -- a helper
// that classified a context error as retryable -- would spend three attempts and two backoffs on
// a caller that has already gone.
func TestRunInTransaction_ADeadlineInsideTheBodyComesBackUnretried(t *testing.T) {
	// The statement is entered on a live context and then meets its deadline while blocked.
	ctx := newHandCtx()
	defer ctx.end(context.Canceled, true)
	d := &scriptedDriver{execs: []*scriptedExec{{
		onEnter: func() { ctx.end(context.DeadlineExceeded, true) },
		delay:   statementBlock,
	}}}
	db := retryingDB(t, d)
	requested := recordBackoff(db)
	ran := 0

	err := db.RunInTransaction(ctx, oneStatementOn(ctx, db, &ran))

	require.Error(t, err)
	require.ErrorIs(t, err, context.DeadlineExceeded, "the deadline the statement met is what surfaces")
	assert.Equal(t, 1, ran, "one attempt: a context error is not a deadlock and is not rerun")
	c := d.settled(t)
	assert.Equal(t, 1, c.rollbacks, "the open transaction was rolled back on the way out")
	assert.Zero(t, c.commits)
	assert.Zero(t, c.openTx)
	assert.Empty(t, *requested, "and no backoff was spent on it")
}

// TestRunInTransaction_ACancellationWithNothingToJoinComesBackUntouched pins the lastDeadlock
// condition on the sixth exit, which is the difference between the case above and the rerun case
// below. The case above asserts what the returned error CARRIES, and a cancellation routed
// through abandoned with nothing to join carries exactly the same things -- the deadline is still
// reachable, one attempt was still spent, no backoff was still requested -- so it cannot tell the
// two apart. What separates them is the wrapper: with no deadlock waiting, the statement's own
// error is already the whole answer, and a "transaction abandoned" sentence added to it would
// describe a run that was abandoned in favour of nothing.
//
// Asserted on the value rather than on the text because that is the claim decision 13 makes: the
// error the body was handed is the error the caller gets (#386 decision 13, final review round 3
// finding 1).
func TestRunInTransaction_ACancellationWithNothingToJoinComesBackUntouched(t *testing.T) {
	// The same shape as the case above: one attempt, meeting its deadline inside its statement,
	// so no deadlock ever reaches lastDeadlock.
	ctx := newHandCtx()
	defer ctx.end(context.Canceled, true)
	d := &scriptedDriver{execs: []*scriptedExec{{
		onEnter: func() { ctx.end(context.DeadlineExceeded, true) },
		delay:   statementBlock,
	}}}
	db := retryingDB(t, d)
	requested := recordBackoff(db)
	ran := 0
	var captured error

	err := db.RunInTransaction(ctx, oneStatementCapturing(ctx, db, &ran, &captured))

	require.Error(t, err)
	require.Error(t, captured, "the statement answered, and its answer is what the helper classified")
	assert.Equal(t, captured, err, "the attempt's own error is returned as it was, not rewrapped")
	assert.NotContains(t, err.Error(), "transaction abandoned",
		"nothing was abandoned in favour of anything, so nothing says so")
	assert.Equal(t, 1, ran, "one attempt, as the case above")
	assert.Empty(t, *requested)
}

// TestRunInTransaction_ACancelledTransactionsRollbackIsNotRecordedAsAFailure is the log half of
// the case above, and it is a consequence of BeginTx that BeginTransaction's own tests cannot
// see. database/sql starts a goroutine at BeginTx that rolls the transaction back as soon as the
// context is done, so the deferred rollback in runTransactionOnce arrives second and is answered
// with sql.ErrTxDone. Nothing failed -- the rollback the caller needed already happened -- and
// recording it would put a warning in the log for every cancelled request that was inside a
// transaction, which is an operator sent after a non-event (#386).
func TestRunInTransaction_ACancelledTransactionsRollbackIsNotRecordedAsAFailure(t *testing.T) {
	logs := logtest.CaptureSlog(t)
	ctx := newHandCtx()
	defer ctx.end(context.Canceled, true)
	d := &scriptedDriver{execs: []*scriptedExec{{
		onEnter: func() { ctx.end(context.DeadlineExceeded, true) },
		delay:   statementBlock,
	}}}
	db := retryingDB(t, d)
	recordBackoff(db)
	ran := 0

	err := db.RunInTransaction(ctx, oneStatementOn(ctx, db, &ran))

	require.Error(t, err)
	require.ErrorIs(t, err, context.DeadlineExceeded, "the deadline is still what the caller gets")
	assert.Zero(t, rollbackWarnings(logs),
		"the transaction database/sql had already rolled back is not a rollback failure")
	assert.Equal(t, 1, d.settled(t).rollbacks, "and it was rolled back exactly once")
}

// TestRunInTransaction_AnAlreadyDoneRollbackOnALiveContextIsStillRecorded is the other side of
// that suppression, and the reason it is written as two conditions rather than one. ErrTxDone
// with no cancellation to explain it means the transaction was finished by something other than
// this helper, which is a defect and not a non-event, so it keeps its record. Suppressing on the
// error alone would have swallowed it (#386).
func TestRunInTransaction_AnAlreadyDoneRollbackOnALiveContextIsStillRecorded(t *testing.T) {
	logs := logtest.CaptureSlog(t)
	boom := errors.New("connection reset by peer")
	d := &scriptedDriver{
		execs:        []*scriptedExec{{err: boom}},
		rollbackErrs: []error{sql.ErrTxDone},
	}
	db := retryingDB(t, d)
	recordBackoff(db)
	ran := 0

	err := db.RunInTransaction(context.Background(), oneStatement(db, &ran))

	require.Error(t, err)
	require.ErrorIs(t, err, boom, "the body's error is still what the caller gets")
	assert.Equal(t, 1, rollbackWarnings(logs),
		"a transaction that was already finished with nothing cancelled is worth the record")
}

// TestRunInTransaction_ACancellationDuringTheBackoffStopsTheRerun exercises the real select: the
// stub cancels and then delegates to the sleep the helper actually ships with, so what is under
// test is that wait's ctx.Done() arm and not a stub's imitation of it.
func TestRunInTransaction_ACancellationDuringTheBackoffStopsTheRerun(t *testing.T) {
	logs := logtest.CaptureSlog(t)
	d := &scriptedDriver{execs: []*scriptedExec{{err: errDeadlock}, {err: errDeadlock}}}
	db := retryingDB(t, d)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	realSleep := db.sleep
	requested := []time.Duration{}
	db.sleep = func(ctx context.Context, delay time.Duration) error {
		requested = append(requested, delay)
		cancel()
		return realSleep(ctx, delay)
	}
	ran := 0

	err := db.RunInTransaction(ctx, oneStatement(db, &ran))

	require.Error(t, err)
	require.ErrorIs(t, err, context.Canceled, "the context error wins")
	require.ErrorIs(t, err, errDeadlock, "and the deadlock that caused the retry is joined to it, not dropped")
	assert.Equal(t, 1, ran, "the rerun never happened")
	c := d.settled(t)
	assert.Equal(t, 1, c.rollbacks)
	assert.Zero(t, c.commits)
	assert.Equal(t, []time.Duration{25 * time.Millisecond}, requested,
		"the pause was entered, which is what makes this a cancellation DURING the backoff")
	assert.Zero(t, retryWarnings(logs), "a rerun that never happened is not announced")
}

// TestRunInTransaction_ACancellationBetweenADeadlockAndItsRerunStopsTheLoop is the other joined
// case, and the one the loop's own ctx.Err() check owns: the cancellation is already in force
// when the next iteration begins, so the helper stops before it even reaches the pause.
func TestRunInTransaction_ACancellationBetweenADeadlockAndItsRerunStopsTheLoop(t *testing.T) {
	logs := logtest.CaptureSlog(t)
	d := &scriptedDriver{execs: []*scriptedExec{{err: errDeadlock}, {err: errDeadlock}}}
	db := retryingDB(t, d)
	requested := recordBackoff(db)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ran := 0

	err := db.RunInTransaction(ctx, func(tx *sql.Tx) error {
		ran++
		_, execErr := db.ExecSQL(context.Background(), tx, "UPDATE settings SET updated_at = updated_at")
		// The caller goes away while the first attempt is being rolled back.
		cancel()
		return execErr
	})

	require.Error(t, err)
	require.ErrorIs(t, err, context.Canceled)
	require.ErrorIs(t, err, errDeadlock, "errors.Is still reaches the engine's abort")
	assert.Equal(t, 1, ran, "one attempt, and no second one")
	assert.Empty(t, *requested, "the loop stopped before the pause, so no backoff was requested")
	assert.Zero(t, retryWarnings(logs))
}

// TestRunInTransaction_ACancellationInsideARerunJoinsTheDeadlockItWasRerunFor is the third
// joined case, and the one no other exit reaches. The two above see a cancellation that had
// ALREADY landed when the helper looked -- at the top of the loop, or in the pause -- and the
// commit race in run_in_transaction_cancel_commit_test.go sees one that lands after a successful
// body, where the error to classify is sql.ErrTxDone. This is the cancellation that arrives while
// the rerun is still inside its statement, so the attempt's own error IS the context error: not a
// deadlock, not the sentinel, and so returned by the ordinary not-a-deadlock arm with the abort
// that caused the rerun dropped. It pins all three of the arm's returned facts: the deadline, the
// joined abort, and the attempt error the join is built from (#386 decision 13, final review
// round 2 finding 1 and round 3 finding 2).
func TestRunInTransaction_ACancellationInsideARerunJoinsTheDeadlockItWasRerunFor(t *testing.T) {
	// The first attempt is aborted as a victim; the second enters its statement on a live context
	// and then meets its deadline while blocked, putting the cancellation INSIDE the rerun rather
	// than between the two attempts.
	ctx := newHandCtx()
	defer ctx.end(context.Canceled, true)
	d := &scriptedDriver{execs: []*scriptedExec{
		{err: errDeadlock},
		{onEnter: func() { ctx.end(context.DeadlineExceeded, true) }, delay: statementBlock},
	}}
	db := retryingDB(t, d)
	requested := recordBackoff(db)
	ran := 0
	var captured error

	err := db.RunInTransaction(ctx, oneStatementCapturing(ctx, db, &ran, &captured))

	require.Error(t, err)
	require.ErrorIs(t, err, context.DeadlineExceeded, "the deadline is what decided the outcome")
	require.ErrorIs(t, err, errDeadlock, "and the abort the helper was rerunning for stays reachable")
	// The third fact, and the one the two above cannot see: it is the RERUN'S OWN ERROR that is
	// joined and not the context's. Joining ctx.Err() instead would satisfy both assertions above
	// -- the deadline is reachable either way, and so is the deadlock -- while dropping the
	// failing statement's wrapping, which is the only thing in the tree that says WHERE the
	// cancellation was noticed.
	require.Error(t, captured, "the rerun's statement answered before the helper classified it")
	require.ErrorIs(t, err, captured, "the attempt's own error is what was joined, wrapping and all")
	assert.Contains(t, captured.Error(), "unable to execute SQL", "which is the statement's wrapping")
	assert.Contains(t, err.Error(), "unable to execute SQL", "and it survives into the joined tree")
	assert.Contains(t, err.Error(), "transaction abandoned after the engine aborted it")
	assert.Equal(t, 2, ran, "two attempts: the deadlock was rerun, and the rerun was the cancelled one")
	assert.Len(t, *requested, 1, "one backoff, for the one rerun")
}

// TestRunInTransaction_AnExhaustedRunIsStillTheDeadlockAndNotAContextError is the negative that
// makes the five above attributable. Decision 13 changes what a CANCELLED run returns and
// nothing else: three real deadlocks on a live context still answer exactly as they did, with
// the deadlock and the attempts-spent text and no context error anywhere in the tree.
func TestRunInTransaction_AnExhaustedRunIsStillTheDeadlockAndNotAContextError(t *testing.T) {
	d := &scriptedDriver{execs: []*scriptedExec{{err: errDeadlock}, {err: errDeadlock}, {err: errDeadlock}}}
	db := retryingDB(t, d)
	recordBackoff(db)
	ran := 0

	err := db.RunInTransaction(context.Background(), oneStatement(db, &ran))

	require.Error(t, err)
	require.ErrorIs(t, err, errDeadlock)
	assert.Contains(t, err.Error(), "all 3 attempts")
	require.NotErrorIs(t, err, context.Canceled, "a live context contributes nothing to the error")
	require.NotErrorIs(t, err, context.DeadlineExceeded)
	assert.Equal(t, 3, ran)
}

// TestRunInTransaction_OpensWithTheDefaultIsolationLevel pins the one thing BeginTx could have
// changed and did not. Nothing in this repository asks for an isolation level, and
// tests/data/rcsi_test.go's argument that SQL Server's error 3960 is unreachable rests on it.
func TestRunInTransaction_OpensWithTheDefaultIsolationLevel(t *testing.T) {
	d := &scriptedDriver{}
	db := retryingDB(t, d)
	ran := 0

	require.NoError(t, db.RunInTransaction(context.Background(), oneStatement(db, &ran)))

	require.Len(t, d.txOptions, 1)
	assert.Equal(t, sql.LevelDefault, sql.IsolationLevel(d.txOptions[0].Isolation),
		"BeginTx is called with nil options, which is LevelDefault")
	assert.False(t, d.txOptions[0].ReadOnly)
}

func TestScriptedExec_OnEnterEndsContextBeforeWait(t *testing.T) {
	ctx := newHandCtx()
	defer ctx.end(context.Canceled, true)
	d := &scriptedDriver{execs: []*scriptedExec{{
		onEnter: func() { ctx.end(context.DeadlineExceeded, true) },
		delay:   50 * time.Millisecond,
	}}}
	db := retryingDB(t, d)
	ran := 0

	err := db.RunInTransaction(ctx, oneStatementOn(ctx, db, &ran))

	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Equal(t, 1, ran)
	assert.Equal(t, 1, d.settled(t).rollbacks)
}
