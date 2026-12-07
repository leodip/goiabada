package integration

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data/sqlitedb"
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
	return &sqliteGatedStmt{stmt: stmt, conn: c}, nil
}

func (c *sqliteGatedConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	if prep, ok := c.conn.(driver.ConnPrepareContext); ok {
		stmt, err := prep.PrepareContext(ctx, query)
		if err != nil {
			return nil, err
		}
		return &sqliteGatedStmt{stmt: stmt, conn: c}, nil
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
	stmt driver.Stmt
	conn *sqliteGatedConn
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
	return queryer.QueryContext(ctx, args)
}

func (s *sqliteGatedStmt) CheckNamedValue(nv *driver.NamedValue) error {
	if checker, ok := s.stmt.(driver.NamedValueChecker); ok {
		return checker.CheckNamedValue(nv)
	}
	return driver.ErrSkip
}
