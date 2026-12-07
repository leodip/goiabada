package integration

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data/sqlitedb"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sqlitedriver "modernc.org/sqlite"
)

// Engine-specific harness gates for parallel waiting tests in the integration tier (#1056):
//
// 1. SQLite (two-process WAL): in this tier two OS processes write the same SQLite file — the
// started goiabada-authserver binary and this test binary's direct database handle (for fixture
// setup and cleanup). Production runs one auth-server process on one connection (sqlitedb.Pool),
// so SQLite's RunInTransaction treats SQLITE_BUSY as non-retryable. Under parallel tests, a direct
// fixture write landing between a server transaction's SELECT and its first write triggers an
// immediate SQLITE_BUSY (snapshot upgrade failure, bypassing busy_timeout). sqliteProcessGate
// holds RLock around HTTP requests (keeping requests concurrent on the server's single connection)
// and Lock around direct SQLite writes/transactions in the test binary. WAL reads take no lock.
//
// 2. SQL Server (non-RCSI): goiabada_integration runs under SQL Server's default READ COMMITTED
// isolation without READ_COMMITTED_SNAPSHOT. When many waiting tests sign in simultaneously on a
// small user_sessions table, StartNewUserSession (INSERT user_sessions followed by SELECT WHERE
// user_id = ?) deadlocks across unrelated users (error 1205) and can exhaust RunInTransaction's
// three attempts. While parallel waiting tests are active (parallelWaitingActive > 0), their brief
// HTTP round-trips serialize through mssqlParallelHTTPMu so all 1–15s waits still overlap without
// triggering that deadlock. Serial tests — including concurrent double-spend and refresh-race
// tests — see parallelWaitingActive == 0 and take no lock.
//
// MySQL and PostgreSQL need neither gate.
var (
	sqliteGateEnabled     bool
	sqliteProcessGate     sync.RWMutex
	mssqlGateEnabled      bool
	mssqlParallelHTTPMu   sync.Mutex
	parallelWaitingActive atomic.Int32
)

// waitInParallel marks a waiting integration test as parallel and opts it into the SQL Server
// round-trip gate while it runs, leaving all of its waits (quietPeriod, browserPause, retry)
// overlapping with the other waiting tests.
func waitInParallel(t *testing.T) {
	t.Helper()
	t.Parallel()
	parallelWaitingActive.Add(1)
	t.Cleanup(func() { parallelWaitingActive.Add(-1) })
}

type integrationGateRoundTripper struct {
	base http.RoundTripper
}

func (r integrationGateRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if sqliteGateEnabled {
		sqliteProcessGate.RLock()
		defer sqliteProcessGate.RUnlock()
	} else if mssqlGateEnabled && parallelWaitingActive.Load() > 0 {
		mssqlParallelHTTPMu.Lock()
		defer mssqlParallelHTTPMu.Unlock()
	}
	return r.base.RoundTrip(req)
}

// wrapTransportForIntegrationGate wraps base on SQLite and SQL Server, and returns base unchanged
// on MySQL and PostgreSQL.
func wrapTransportForIntegrationGate(base http.RoundTripper) http.RoundTripper {
	if (!sqliteGateEnabled && !mssqlGateEnabled) || base == nil {
		return base
	}
	if _, already := base.(integrationGateRoundTripper); already {
		return base
	}
	return integrationGateRoundTripper{base: base}
}

// enableSQLiteProcessGate replaces sqliteDB's pool with one whose write statements and transactions
// acquire sqliteProcessGate.Lock(), and wraps http.DefaultTransport.
func enableSQLiteProcessGate(sqliteDB *sqlitedb.Database, dsn string) error {
	baseConnector, err := sqlitedriver.NewConnector(dsn)
	if err != nil {
		return err
	}
	db := sql.OpenDB(sqliteGatedConnector{base: baseConnector})
	sqlitedb.Pool().ApplyTo(db)
	if err := db.PingContext(context.Background()); err != nil {
		_ = db.Close()
		return err
	}

	old := sqliteDB.DB
	sqliteDB.DB = db
	_ = old.Close()

	sqliteGateEnabled = true
	http.DefaultTransport = wrapTransportForIntegrationGate(http.DefaultTransport)
	return nil
}

// enableMSSQLParallelHTTPGate activates mssqlParallelHTTPMu for HTTP round-trips made while
// parallel waiting tests are running.
func enableMSSQLParallelHTTPGate() {
	mssqlGateEnabled = true
	http.DefaultTransport = wrapTransportForIntegrationGate(http.DefaultTransport)
}

type sqliteGatedConnector struct {
	base driver.Connector
}

func (c sqliteGatedConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.base.Connect(ctx)
	if err != nil {
		return nil, err
	}
	execer, ok := conn.(driver.ExecerContext)
	if !ok {
		_ = conn.Close()
		return nil, driver.ErrBadConn
	}
	for _, stmt := range []string{"PRAGMA foreign_keys = ON;", "PRAGMA busy_timeout = 5000;"} {
		if _, err := execer.ExecContext(ctx, stmt, nil); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	return &sqliteGatedConn{conn: conn}, nil
}

func (c sqliteGatedConnector) Driver() driver.Driver {
	return c.base.Driver()
}

type sqliteGatedConn struct {
	conn driver.Conn
	inTx bool
}

func (c *sqliteGatedConn) Prepare(query string) (driver.Stmt, error) {
	stmt, err := c.conn.Prepare(query)
	if err != nil {
		return nil, err
	}
	return &sqliteGatedStmt{stmt: stmt, conn: c, writes: sqliteQueryWrites(query)}, nil
}

func (c *sqliteGatedConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	if prep, ok := c.conn.(driver.ConnPrepareContext); ok {
		stmt, err := prep.PrepareContext(ctx, query)
		if err != nil {
			return nil, err
		}
		return &sqliteGatedStmt{stmt: stmt, conn: c, writes: sqliteQueryWrites(query)}, nil
	}
	return c.Prepare(query)
}

func (c *sqliteGatedConn) Close() error {
	if c.inTx {
		c.inTx = false
		sqliteProcessGate.Unlock()
	}
	return c.conn.Close()
}

func (c *sqliteGatedConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}

func (c *sqliteGatedConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	sqliteProcessGate.Lock()
	var (
		tx  driver.Tx
		err error
	)
	if bt, ok := c.conn.(driver.ConnBeginTx); ok {
		tx, err = bt.BeginTx(ctx, opts)
	} else {
		//nolint:staticcheck // Fallback when the underlying conn does not implement ConnBeginTx.
		tx, err = c.conn.Begin()
	}
	if err != nil {
		sqliteProcessGate.Unlock()
		return nil, err
	}
	c.inTx = true
	return &sqliteGatedTx{tx: tx, conn: c}, nil
}

func (c *sqliteGatedConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	execer, ok := c.conn.(driver.ExecerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	if !c.inTx {
		sqliteProcessGate.Lock()
		defer sqliteProcessGate.Unlock()
	}
	return execer.ExecContext(ctx, query, args)
}

func (c *sqliteGatedConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	queryer, ok := c.conn.(driver.QueryerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	if !c.inTx && sqliteQueryWrites(query) {
		sqliteProcessGate.Lock()
		rows, err := queryer.QueryContext(ctx, query, args)
		if err != nil {
			sqliteProcessGate.Unlock()
			return nil, err
		}
		return &sqliteGatedRows{rows: rows}, nil
	}
	return queryer.QueryContext(ctx, query, args)
}

func (c *sqliteGatedConn) Ping(ctx context.Context) error {
	if pinger, ok := c.conn.(driver.Pinger); ok {
		return pinger.Ping(ctx)
	}
	return nil
}

func (c *sqliteGatedConn) CheckNamedValue(nv *driver.NamedValue) error {
	if checker, ok := c.conn.(driver.NamedValueChecker); ok {
		return checker.CheckNamedValue(nv)
	}
	return driver.ErrSkip
}

func (c *sqliteGatedConn) ResetSession(ctx context.Context) error {
	if resetter, ok := c.conn.(driver.SessionResetter); ok {
		return resetter.ResetSession(ctx)
	}
	return nil
}

type sqliteGatedTx struct {
	tx   driver.Tx
	conn *sqliteGatedConn
	done bool
}

func (t *sqliteGatedTx) Commit() error {
	err := t.tx.Commit()
	t.release()
	return err
}

func (t *sqliteGatedTx) Rollback() error {
	err := t.tx.Rollback()
	t.release()
	return err
}

func (t *sqliteGatedTx) release() {
	if t.done {
		return
	}
	t.done = true
	t.conn.inTx = false
	sqliteProcessGate.Unlock()
}

type sqliteGatedStmt struct {
	stmt   driver.Stmt
	conn   *sqliteGatedConn
	writes bool
}

func (s *sqliteGatedStmt) Close() error  { return s.stmt.Close() }
func (s *sqliteGatedStmt) NumInput() int { return s.stmt.NumInput() }

//nolint:staticcheck // driver.Stmt requires Exec alongside driver.StmtExecContext.
func (s *sqliteGatedStmt) Exec(args []driver.Value) (driver.Result, error) {
	if !s.conn.inTx {
		sqliteProcessGate.Lock()
		defer sqliteProcessGate.Unlock()
	}
	return s.stmt.Exec(args)
}

//nolint:staticcheck // driver.Stmt requires Query alongside driver.StmtQueryContext.
func (s *sqliteGatedStmt) Query(args []driver.Value) (driver.Rows, error) {
	if !s.conn.inTx && s.writes {
		sqliteProcessGate.Lock()
		rows, err := s.stmt.Query(args)
		if err != nil {
			sqliteProcessGate.Unlock()
			return nil, err
		}
		return &sqliteGatedRows{rows: rows}, nil
	}
	return s.stmt.Query(args)
}

func (s *sqliteGatedStmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	execer, ok := s.stmt.(driver.StmtExecContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	if !s.conn.inTx {
		sqliteProcessGate.Lock()
		defer sqliteProcessGate.Unlock()
	}
	return execer.ExecContext(ctx, args)
}

func (s *sqliteGatedStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	queryer, ok := s.stmt.(driver.StmtQueryContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	if !s.conn.inTx && s.writes {
		sqliteProcessGate.Lock()
		rows, err := queryer.QueryContext(ctx, args)
		if err != nil {
			sqliteProcessGate.Unlock()
			return nil, err
		}
		return &sqliteGatedRows{rows: rows}, nil
	}
	return queryer.QueryContext(ctx, args)
}

type sqliteGatedRows struct {
	rows driver.Rows
	done bool
}

func (r *sqliteGatedRows) Columns() []string              { return r.rows.Columns() }
func (r *sqliteGatedRows) Next(dest []driver.Value) error { return r.rows.Next(dest) }
func (r *sqliteGatedRows) Close() error {
	err := r.rows.Close()
	r.release()
	return err
}

func (r *sqliteGatedRows) release() {
	if r.done {
		return
	}
	r.done = true
	sqliteProcessGate.Unlock()
}

// sqliteQueryWrites reports whether a SQL statement executed through Query/QueryContext can write
// to SQLite (such as INSERT ... RETURNING, UPDATE ... RETURNING, DELETE ... RETURNING, a CTE, or
// a PRAGMA). Only single-statement SELECT and VALUES queries skip the writer lock.
func sqliteQueryWrites(query string) bool {
	s := query
	for {
		s = strings.TrimLeft(s, " \t\r\n")
		if strings.HasPrefix(s, "--") {
			nl := strings.IndexByte(s, '\n')
			if nl < 0 {
				return true
			}
			s = s[nl+1:]
			continue
		}
		if strings.HasPrefix(s, "/*") {
			end := strings.Index(s[2:], "*/")
			if end < 0 {
				return true
			}
			s = s[2+end+2:]
			continue
		}
		break
	}
	// Treat any multi-statement string defensively as a write.
	if semi := strings.IndexByte(s, ';'); semi >= 0 && strings.TrimSpace(s[semi+1:]) != "" {
		return true
	}
	i := 0
	for i < len(s) && ((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z')) {
		i++
	}
	switch strings.ToUpper(s[:i]) {
	case "SELECT", "VALUES":
		return false
	default:
		return true
	}
}

func (s *sqliteGatedStmt) CheckNamedValue(nv *driver.NamedValue) error {
	if checker, ok := s.stmt.(driver.NamedValueChecker); ok {
		return checker.CheckNamedValue(nv)
	}
	return driver.ErrSkip
}

// TestParallelHarnessGates guards the harness gates used by parallel waiting tests (#1056):
// the export helper's custom transport goes through wrapTransportForIntegrationGate, and on
// SQLite direct row-returning writes (INSERT ... RETURNING) acquire sqliteProcessGate.Lock().
func TestParallelHarnessGates(t *testing.T) {
	t.Run("export_helper_uses_integration_gate", func(t *testing.T) {
		var (
			writerAcquired bool
			acceptEncoding string
		)
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			acceptEncoding = r.Header.Get("Accept-Encoding")
			if sqliteGateEnabled {
				if sqliteProcessGate.TryLock() {
					writerAcquired = true
					sqliteProcessGate.Unlock()
				}
			} else if mssqlGateEnabled {
				if mssqlParallelHTTPMu.TryLock() {
					writerAcquired = true
					mssqlParallelHTTPMu.Unlock()
				}
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		}))
		defer srv.Close()

		if mssqlGateEnabled {
			parallelWaitingActive.Add(1)
			defer parallelWaitingActive.Add(-1)
		}

		ans := getExportURL(t, "", srv.URL, "")
		require.Equal(t, http.StatusOK, ans.status)
		assert.Empty(t, acceptEncoding, "DisableCompression must keep Go from injecting Accept-Encoding")
		assert.False(t, writerAcquired, "export round trip must hold the engine integration gate")
	})

	t.Run("sqlite_returning_write_acquires_writer_lock", func(t *testing.T) {
		if !sqliteGateEnabled {
			return
		}
		ctx := context.Background()
		const tmplName = "gate-test-email-template"
		const lang = "xx-gate"
		t.Cleanup(func() {
			_, _ = database.DeleteEmailTemplate(ctx, nil, tmplName, lang)
		})

		sqliteProcessGate.RLock()
		rlockHeld := true
		defer func() {
			if rlockHeld {
				sqliteProcessGate.RUnlock()
			}
		}()

		// Concurrent WAL reads still succeed while an HTTP reader holds RLock.
		_, readErr := database.GetSettingsByID(ctx, nil, 1)
		require.NoError(t, readErr, "WAL read must not block on RLock")

		done := make(chan error, 1)
		edit := &record.EmailTemplate{
			EmailTemplate: tmplName,
			Language:      lang,
			Subject:       sql.NullString{String: "Subject", Valid: true},
		}
		go func() {
			done <- database.SaveEmailTemplate(ctx, nil, edit)
		}()

		select {
		case err := <-done:
			t.Fatalf("SaveEmailTemplate (INSERT ... RETURNING) completed while HTTP reader held RLock (err=%v, id=%d)", err, edit.ID)
		case <-time.After(100 * time.Millisecond):
		}

		rlockHeld = false
		sqliteProcessGate.RUnlock()

		select {
		case err := <-done:
			require.NoError(t, err)
			assert.Positive(t, edit.ID)
		case <-time.After(5 * time.Second):
			t.Fatal("SaveEmailTemplate did not finish after RUnlock")
		}

		// Transaction-owned row-returning writes must not deadlock trying to re-acquire Lock.
		txErr := database.RunInTransaction(ctx, func(tx *sql.Tx) error {
			return database.SaveEmailTemplate(ctx, tx, &record.EmailTemplate{
				EmailTemplate: tmplName,
				Language:      lang,
				Subject:       sql.NullString{String: "Updated", Valid: true},
			})
		})
		require.NoError(t, txErr)

		// Prepared row-returning writes (Stmt.QueryContext) must also hold the writer lock until
		// the returned rows close.
		sqliteDB, ok := database.(*sqlitedb.Database)
		require.True(t, ok)
		stmt, err := sqliteDB.DB.PrepareContext(ctx,
			"INSERT INTO email_templates (created_at, updated_at, email_template, language, subject, button_label, body) "+
				"VALUES (?, ?, ?, ?, ?, ?, ?) "+
				"ON CONFLICT (email_template, language) DO UPDATE SET updated_at = excluded.updated_at, "+
				"subject = excluded.subject RETURNING id")
		require.NoError(t, err)
		defer func() { _ = stmt.Close() }()

		sqliteProcessGate.RLock()
		rlockHeld = true
		prepDone := make(chan error, 1)
		now := time.Now().UTC()
		go func() {
			var id int64
			prepDone <- stmt.QueryRowContext(ctx, now, now, tmplName, lang, "Prepared", nil, nil).Scan(&id)
		}()
		select {
		case err := <-prepDone:
			t.Fatalf("prepared INSERT ... RETURNING completed while HTTP reader held RLock (err=%v)", err)
		case <-time.After(100 * time.Millisecond):
		}
		rlockHeld = false
		sqliteProcessGate.RUnlock()
		select {
		case err := <-prepDone:
			require.NoError(t, err)
		case <-time.After(5 * time.Second):
			t.Fatal("prepared INSERT ... RETURNING did not finish after RUnlock")
		}

		// Parenthesized writable PRAGMAs (e.g. PRAGMA user_version(1), PRAGMA wal_checkpoint(TRUNCATE))
		// lack '=' and must also take the writer lock rather than bypassing sqliteProcessGate as reads.
		var origUserVersion int
		require.NoError(t, sqliteDB.DB.QueryRowContext(ctx, "PRAGMA user_version").Scan(&origUserVersion))
		t.Cleanup(func() {
			_, _ = sqliteDB.DB.ExecContext(context.Background(), fmt.Sprintf("PRAGMA user_version(%d)", origUserVersion))
		})
		nextUserVersion := origUserVersion + 1

		sqliteProcessGate.RLock()
		rlockHeld = true
		pragmaDone := make(chan error, 1)
		go func() {
			pragmaDone <- func() error {
				rows, qErr := sqliteDB.DB.QueryContext(ctx, fmt.Sprintf("PRAGMA user_version(%d)", nextUserVersion))
				if qErr != nil {
					return qErr
				}
				defer func() { _ = rows.Close() }()
				return rows.Err()
			}()
		}()
		select {
		case err := <-pragmaDone:
			t.Fatalf("PRAGMA user_version(%d) completed while HTTP reader held RLock (err=%v)", nextUserVersion, err)
		case <-time.After(100 * time.Millisecond):
		}
		rlockHeld = false
		sqliteProcessGate.RUnlock()
		select {
		case err := <-pragmaDone:
			require.NoError(t, err)
		case <-time.After(5 * time.Second):
			t.Fatal("PRAGMA user_version write did not finish after RUnlock")
		}
		var updatedUserVersion int
		require.NoError(t, sqliteDB.DB.QueryRowContext(ctx, "PRAGMA user_version").Scan(&updatedUserVersion))
		assert.Equal(t, nextUserVersion, updatedUserVersion)
	})

	t.Run("cleanup_sweep_hold_refuses_parallel_settings_write", func(t *testing.T) {
		originalCleanup := readSettingsRow(t).LastCleanupAt
		cleanupHoldMu.Lock()
		originalClaimed := cleanupClaimedByTests
		cleanupClaimedByTests = false
		cleanupHoldMu.Unlock()
		t.Cleanup(func() {
			cleanupHoldMu.Lock()
			cleanupClaimedByTests = originalClaimed
			cleanupHoldMu.Unlock()
			setLastCleanupAt(t, originalCleanup)
		})

		setLastCleanupAt(t, sql.NullTime{})
		require.False(t, readSettingsRow(t).LastCleanupAt.Valid, "precondition: cleanup interval is claimable")

		// While parallel waiting tests are active, an unclaimed cleanup hold must refuse rather
		// than writing settings.last_cleanup_at mid-parallel phase.
		parallelWaitingActive.Add(1)
		err := tryHoldOffCleanupSweep(t)
		parallelWaitingActive.Add(-1)
		require.Error(t, err, "unclaimed cleanup sweep hold must fail during the parallel phase")
		assert.False(t, readSettingsRow(t).LastCleanupAt.Valid, "parallel phase must leave settings.last_cleanup_at NULL")

		// Claiming once in serial setup succeeds, and subsequent parallel deadSessionCases calls
		// leave settings.last_cleanup_at and updated_at untouched.
		holdOffCleanupSweep(t)
		beforeParallel := readSettingsRow(t)
		require.True(t, beforeParallel.LastCleanupAt.Valid, "serial setup must claim the cleanup interval")

		t.Run("parallel_dead_session_cases_is_read_only", func(t *testing.T) {
			waitInParallel(t)
			cases := deadSessionCases(t)
			require.Len(t, cases, 2)
			afterParallel := readSettingsRow(t)
			assert.Equal(t, beforeParallel.LastCleanupAt, afterParallel.LastCleanupAt)
			assert.Equal(t, beforeParallel.UpdatedAt, afterParallel.UpdatedAt)
		})
	})
}
