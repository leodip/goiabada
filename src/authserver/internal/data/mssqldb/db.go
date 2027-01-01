// Package mssqldb is the SQL Server adapter: the constructor that opens, and when asked creates,
// the application database, the migration chain SQL Server runs, and the handful of Database
// methods whose SQL differs from commondb's. Everything else is promoted from the embedded common
// implementation.
package mssqldb

import (
	"context"
	"crypto/x509"
	"database/sql"
	"database/sql/driver"
	"embed"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/data/commondb"
	"github.com/leodip/goiabada/authserver/internal/data/migrator"
	"github.com/leodip/goiabada/core/errs"
	mssql "github.com/microsoft/go-mssqldb"
	"github.com/microsoft/go-mssqldb/msdsn"
)

//go:embed migrations/*.sql
var mssqlMigrationsFs embed.FS

// Database declares only the methods SQL Server needs its own SQL for; the rest are promoted
// from the embedded common implementation. See commondb.Database for what embedding does
// and does not buy (#416).
type Database struct {
	*commondb.Database
	dbConfig *DatabaseConfig
}

// The compiler holds the adapter to the whole interface here, in its own package, so an engine
// missing a method fails where the method is missing rather than only where datafactory hands
// the adapter out (#438).
var _ data.Database = (*Database)(nil)

// DatabaseConfig is what SQL Server reads to connect: the credentials, the address, the database
// name, and whether it may create that database (#438 decision 3).
type DatabaseConfig struct {
	Username string
	Password string
	Host     string
	Port     int
	Name     string
	// Create decides whether the constructor may create the database when it is absent. It is
	// positive-sense, so the zero value does not create: every literal has to set it (#293).
	Create bool
	// Pool is the application database's connection pool; the maintenance connection a creating
	// start opens is not under it. nil leaves database/sql's own pool, unlimited, which only the
	// tools and the data tier's fixtures that call this constructor directly open with: the
	// server's comes through datafactory, which always passes one (#394).
	Pool *data.PoolConfig
	// TLSMode is GOIABADA_DB_TLS_MODE, the zero value reading as prefer, and TLSRoots the
	// authorities GOIABADA_DB_TLS_CA_FILE holds, nil for the system's roots. Both cover every
	// connection the constructor opens, the maintenance one included (#502).
	//
	// TLSServerName is the host name GOIABADA_DB_TLS_SERVER_NAME wants verify-full to check the
	// certificate against, empty leaving the host dialed, and it reaches the driver as its
	// hostNameInCertificate parameter. A client certificate is refused at the load outright, since
	// go-mssqldb takes none, so this configuration carries no pair (#546).
	TLSMode  data.TLSMode
	TLSRoots *x509.CertPool

	TLSServerName string
}

// New opens the SQL Server database dbConfig names, creating it first when dbConfig.Create says
// so. Every statement it issues runs under ctx, the caller's, the creation lock's wait included,
// so a start held behind that lock ends when the caller stops waiting (#438 decision 3).
func New(ctx context.Context, dbConfig *DatabaseConfig, logSQL bool) (*Database, error) {

	// One record where five used to be, and no password: the connection string is assembled
	// below from the same four values, so a startup problem is read off this line rather than
	// off four consecutive ones that a collector had no way to join (#320 decision 6).
	tlsMode := dbConfig.TLSMode.OrPrefer()
	slog.InfoContext(ctx, "using database", "type", "mssql", "username", dbConfig.Username,
		"host", dbConfig.Host, "port", dbConfig.Port, "name", dbConfig.Name, "tls_mode", string(tlsMode))

	// The configuration's load refuses any other value, so only a configuration built directly
	// reaches this, and it must not connect as prefer under another name (#502).
	if !tlsMode.Known() {
		return nil, errs.Errorf("GOIABADA_DB_TLS_MODE %q is not one of the five modes", tlsMode)
	}

	if dbConfig.Create {
		// Connect to master database first
		masterDB, err := open(MaintenanceConnConfig(dbConfig))
		if err != nil {
			return nil, errs.Wrap(err, "unable to open master database")
		}
		defer func() { _ = masterDB.Close() }() // Ensure we close the master connection

		// Test the connection
		err = masterDB.PingContext(ctx)
		if err != nil {
			return nil, errs.Wrap(err, "unable to connect to master database")
		}

		if err := createDatabaseUnderAppLock(ctx, masterDB, dbConfig.Name); err != nil {
			return nil, err
		}
	} else {
		// The operator says the database is already there, so nothing is created and master is
		// never opened, let alone pinged. That matters more here than on the other two engines:
		// an Azure SQL contained user cannot reach master at all, so the ping above would stop
		// a start that has everything it needs inside the application database (#293).
		slog.InfoContext(ctx, "database creation is disabled, so the database must already exist", "setting", "GOIABADA_DB_CREATE")
	}

	// Connect to the actual database
	db, err := open(ConnConfig(dbConfig))
	if err != nil {
		return nil, errs.Wrap(err, "unable to open database")
	}
	if dbConfig.Pool != nil {
		dbConfig.Pool.ApplyTo(db)
	}

	// Test the connection to the application database. This is also what makes an absent
	// database the constructor's error rather than the migrator's on the skipping arm: SQL
	// Server answers "Cannot open database ... requested by the login" here (#293).
	err = db.PingContext(ctx)
	if err != nil {
		_ = db.Close()
		return nil, errs.Wrap(err, "unable to connect to database")
	}

	commonDB := commondb.New(db, data.MSSQL, logSQL)
	commonDB.IsDeadlock = isDeadlock
	commonDB.IsUniqueViolation = isUniqueViolation
	commonDB.ExplicitIDInsertSQL = explicitIDInsertSQL

	mssqlDB := Database{
		Database: commonDB,
		dbConfig: dbConfig,
	}
	return &mssqlDB, nil
}

// open is sql.Open("sqlserver", dsn) for a configuration rather than a string, which is what
// carries the CA file's authorities and verify-ca's check of the chain alone: the "sqlserver"
// driver and NewConnectorConfig build the same connector from what msdsn.Parse reads. Like
// sql.Open it dials nothing.
func open(c msdsn.Config, err error) (*sql.DB, error) {
	if err != nil {
		return nil, err
	}
	return sql.OpenDB(mssql.NewConnectorConfig(c)), nil
}

// CreateDatabaseResource is the sp_getapplock resource createDatabaseUnderAppLock serializes on.
// It carries NO database name, deliberately.
//
// A name-bearing resource looks tighter and is broken. sp_getapplock compares its resource as
// binary, while sys.databases.name is compared under master's collation, which on a stock
// instance folds case, trailing space, Unicode normalization form and character width. Two
// Goiabada instances configured `goiabada` and `Goiabada` would take two DIFFERENT locks, both
// see zero rows from the IF NOT EXISTS check, and both run CREATE DATABASE: exactly the defect
// the lock exists to close, with a lock bolted on. Normalizing the name in Go cannot close it,
// because the equivalences are whatever the instance's collation says they are and any instance
// may be running a different one.
//
// So the lock is strictly wider than the thing it guards, which is the safe direction. The cost,
// stated so nobody has to rediscover it: creating two DIFFERENT Goiabada databases on one
// instance now serializes against each other, and with an untimed lock a stuck holder blocks
// both rather than one. That is bounded, because the lock spans a catalog check and one
// CREATE DATABASE and is taken once per database in the life of a deployment. That last clause
// is true only because createDatabaseUnderAppLock checks the catalog BEFORE reaching for the
// lock. See the note there.
//
// Deliberately distinct from the migration lock, migrator.SQLServer's resource, which
// ensureSchemaMigrationsTable takes below: that guards the schema_migrations table INSIDE an
// existing database, a different thing one layer down, and the two must not share a resource
// (#293).
//
// Exported because the resource is an inter-process contract rather than an implementation
// detail: anything that has to interoperate with a starting Goiabada, a test holding the lock
// from outside included, needs the identity itself and cannot restate it without becoming a
// second definition that is free to drift.
const CreateDatabaseResource = "goiabada:create-database"

// createDatabaseUnderAppLock runs the check-then-create batch with an exclusive application lock
// held across it, so that at most one process ever issues CREATE DATABASE.
//
// SQL Server has no atomic CREATE DATABASE IF NOT EXISTS, so the batch below is a check followed
// by a create and racing processes can all pass the check. Measured: 5 of 8 concurrent starts
// against an absent database failed. That is also why this serializes rather than tolerating the
// error and re-checking, which is what the issue proposed: most losers carry no error number and
// no message at all, only "Request failed but didn't provide reason", so there is frequently
// nothing to recognise. Two replicas against one fresh server is an ordinary topology (#293).
//
// sp_getapplock at LockOwner = 'Session' is scoped to one session, so the lock has to be taken,
// used and released on a single connection pinned out of the pool. Issued against the pooled
// *sql.DB, the release could land on a different session and leave the lock held for the life of
// the process, blocking every later start against this instance. Same hazard, same remedy, as
// ensureSchemaMigrationsTable below.
//
// Application locks are scoped to the database the session is in, and every racer is in master,
// so they do share one lock space. That is the whole reason this works.
//
// LockTimeout = -1 blocks until the lock is free rather than failing, which is what the migration
// lock already does: the holder is another process's create, and it is short. The wait is the
// caller's, though: it runs under ctx, and go-mssqldb abandons it when ctx ends, leaving the pool
// usable (#438 decision 3). The release below runs under the same ctx and may then fail, which
// leaves nothing held: the lock belongs to a session of the master pool, and New closes that pool
// on its way out.
//
// That is affordable only because the lock is reached ONLY when the database is absent. An
// application lock taken in master is shared with every session on the instance, so ANY login
// that can reach master (ordinary public access is enough, and it needs no rights at all
// inside Goiabada's database) can hold this resource indefinitely. Reaching for it
// unconditionally would put that stranger on the path of every ordinary restart for the life of
// the deployment, which is not the cost #293 decision 5 weighed. The unlocked pre-check below
// keeps the exposure inside the window where the database really is absent, which is the one
// start that has to create it.
//
// The pre-check cannot let a second creator through. It only returns early when the database is
// already there, and what decides whether CREATE DATABASE runs is still the IF NOT EXISTS inside
// the batch, under the lock. It is also no weaker than that check: both compare
// sys.databases.name against an nvarchar value under master's collation, so both fold case,
// trailing space, normalization form and width identically. Two instances configured `goiabada`
// and `Goiabada` against an absent database therefore both find nothing here, both take the
// constant resource, and the batch collapses them to one database exactly as before (#293).
func createDatabaseUnderAppLock(ctx context.Context, masterDB *sql.DB, name string) error {
	exists, err := databaseExists(ctx, masterDB, name)
	if err != nil {
		return err
	}
	if exists {
		return nil
	}

	// Create database if it doesn't exist.
	//
	// The collation is case-, accent-, width- and kanatype-SENSITIVE, so a value that differs
	// in case is a different value here exactly as it is on SQLite and PostgreSQL. RFC 6749
	// section 1.9 requires that of client_id, section 3.3 of scope and OpenID Connect Core
	// section 2 of sub; the previous CI_AI collation folded all three, so client_id=myapp
	// resolved a client registered as MyApp (#283). Migration 000040 converts an existing
	// database's 92 string columns to the same collation.
	//
	// IF NOT EXISTS, so a database an OPERATOR pre-created keeps their collation: the database
	// default cannot be moved from a migration, because ALTER DATABASE ... COLLATE blocks until
	// it times out with a second session attached, which is what a running application is. That
	// is why every string column a future migration adds must spell its own COLLATE clause
	// explicitly, naming the collation below, rather than relying on this line, and why a data
	// test migrates the whole chain into a hostile database and asserts every string column.
	//nolint:gosec // G201: the name passes through quoteLiteral and quoteIdentifier; CREATE DATABASE takes no parameter
	createDatabaseCommand := fmt.Sprintf(`
        IF NOT EXISTS (SELECT * FROM sys.databases WHERE name = N%s)
        BEGIN
            CREATE DATABASE %s
            COLLATE Latin1_General_100_CS_AS_KS_WS_SC_UTF8
        END`,
		quoteLiteral(name),
		quoteIdentifier(name),
	)

	conn, err := masterDB.Conn(ctx)
	if err != nil {
		return errs.Wrap(err, "unable to pin a connection for the database creation lock")
	}
	defer func() { _ = conn.Close() }()

	const takeLock = `DECLARE @lockResult int;
		EXEC @lockResult = sp_getapplock @Resource = @p1, @LockMode = 'Exclusive', @LockOwner = 'Session', @LockTimeout = -1;
		SELECT @lockResult;`
	var status int
	if err := conn.QueryRowContext(ctx, takeLock, CreateDatabaseResource).Scan(&status); err != nil {
		return errs.Wrap(err, "unable to take the database creation lock")
	}
	if status < 0 {
		return errs.Errorf("unable to take the database creation lock: sp_getapplock returned %d", status)
	}
	defer func() {
		_, _ = conn.ExecContext(ctx, `EXEC sp_releaseapplock @Resource = @p1, @LockOwner = 'Session'`, CreateDatabaseResource)
	}()

	if _, err := conn.ExecContext(ctx, createDatabaseCommand); err != nil {
		return errs.Wrap(err, "unable to create database")
	}
	return nil
}

// databaseExists asks sys.databases whether name is there, through master.
//
// The comparison is master's collation, which on a stock instance folds case and more. That is
// the same comparison the IF NOT EXISTS inside createDatabaseUnderAppLock's batch makes, and it
// has to be: this check stands in front of the lock, so anything it treats as present must be
// something the batch would also treat as present (#293).
func databaseExists(ctx context.Context, masterDB *sql.DB, name string) (bool, error) {
	var found int
	if err := masterDB.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM sys.databases WHERE name = @p1", name).Scan(&found); err != nil {
		return false, errs.Wrap(err, "unable to check whether the database exists")
	}
	return found > 0, nil
}

// isDeadlock is SQL Server's half of RunInTransaction's classifier: error 1205, raised on the
// session the server chose as the deadlock victim after rolling its transaction back. Both
// shapes of the driver's error are checked because mssql.Error has value receivers and the
// driver hands it out by value from one path and by pointer from another, and errors.As
// matches only the shape it was asked for (#301).
func isDeadlock(err error) bool {
	var byValue mssql.Error
	if errors.As(err, &byValue) {
		return byValue.Number == 1205
	}
	var byPointer *mssql.Error
	return errors.As(err, &byPointer) && byPointer.Number == 1205
}

// SQL Server spells a unique-key collision two ways depending on what enforces the key, and both
// were observed rather than remembered. 2627 is "Violation of UNIQUE KEY constraint", which the
// probe recorded for a UNIQUE constraint; 2601 is "Cannot insert duplicate key row ... with unique
// index", which a separate probe recorded for a unique index. Goiabada's schema uses both shapes on
// this engine, so a classifier accepting only one is right on the tables that were tested and
// silent on the rest (#279).
const (
	mssqlUniqueConstraint = 2627
	mssqlUniqueIndex      = 2601
)

// isUniqueViolation is SQL Server's row of the unique-key classifier table commondb's wrapSQLError consults.
//
// mssql.Error has VALUE receivers, so both the value and the pointer are errors and the driver
// hands out one shape from one path and the other from another; errors.As matches only the shape it
// was asked for, so both are checked, exactly as isDeadlock above does and for the same reason.
func isUniqueViolation(err error) bool {
	var byValue mssql.Error
	if errors.As(err, &byValue) {
		return byValue.Number == mssqlUniqueConstraint || byValue.Number == mssqlUniqueIndex
	}
	var byPointer *mssql.Error
	return errors.As(err, &byPointer) &&
		(byPointer.Number == mssqlUniqueConstraint || byPointer.Number == mssqlUniqueIndex)
}

// schemaMigrationsTableDDL pins the shape of the version table the runner keeps, which
// Goiabada creates before anything migrates rather than leaving to whatever applies the files
// (#284 decision 7). It builds what golang-migrate v4.19.1's SQL Server driver built
// itself, so a database created under either one has the same shape and this table reads the
// same on all four engines. SQLite is the engine where the library's shape actually differed;
// here it pins what was already true.
//
// Unqualified, so it lands in the caller's default schema, which is the same one the
// migration lock's resource name is computed over.
const schemaMigrationsTableDDL = `IF OBJECT_ID(N'schema_migrations', N'U') IS NULL
	CREATE TABLE schema_migrations (
		version BIGINT PRIMARY KEY NOT NULL,
		dirty BIT NOT NULL
	);`

// ensureSchemaMigrationsTable creates the version table at Goiabada's shape when it is not
// there yet, holding the migration lock while it does.
//
// SQL Server has no atomic CREATE TABLE IF NOT EXISTS, so the statement above is a check
// followed by a create and two processes starting against one empty database can both pass
// the check: the loser gets Msg 2714, "There is already an object named
// 'schema_migrations'", and fails to start. Two replicas against one database is an
// ordinary topology, not a hypothetical one. golang-migrate's own ensureVersionTable ran
// exactly this sequence and was safe only because it held sp_getapplock around it, so this
// takes the same lock on the same resource, and it must go on doing so: without it this
// function REMOVES a property the library already had.
//
// The resource is taken through the runner's own Engine rather than through a formula
// restated here, so the pre-create and the migration that follows it cannot drift onto
// different resources. It is the same value golang-migrate computed, deliberately: during an
// upgrade one replica runs the previous release and takes it with the library, and the two
// exclude each other only while the name matches (#268 decision 4).
//
// sp_getapplock at LockOwner = 'Session' is scoped to one session, so the lock has to be
// taken, used and released on a single connection pinned out of the pool. Issued against
// the pooled *sql.DB, the release could land on a different session and leave the lock held
// for the life of the process, blocking every later migrator.
//
// A table already there is answered before the lock, because there is nothing to create and the
// lock may be held by another process's migration for as long as that takes; the runner waits for
// the same lock next. Only a table that is absent, a first start, takes the lock, and the DDL checks
// again under it. That wait is not necessarily short: a start that found no table can queue behind
// another process that has since created it and begun migrating, and the runner holds the lock
// across its whole chain. So the lock is taken as the runner takes it, tried first, with progress
// told before a wait, and the start says it is waiting from here as it would from the runner (#390
// decision 7).
func (d *Database) ensureSchemaMigrationsTable(ctx context.Context, progress migrator.Progress) (err error) {
	var existing sql.NullInt64
	if checkErr := d.DB.QueryRowContext(ctx, `SELECT OBJECT_ID(N'schema_migrations', N'U')`).Scan(&existing); checkErr != nil {
		return errs.Wrap(checkErr, "unable to check for the schema_migrations table")
	}
	if existing.Valid {
		return nil
	}

	eng := migrator.SQLServer(d.dbConfig.Name)

	conn, err := d.DB.Conn(ctx)
	if err != nil {
		return errs.Wrap(err, "unable to pin a connection for the migration lock")
	}
	defer func() {
		// ErrConnDone is what Close answers for a connection the deferred unlock below already
		// disposed of, which is a deliberate outcome rather than a failure.
		if cerr := conn.Close(); cerr != nil && !errors.Is(cerr, sql.ErrConnDone) {
			err = errs.Join(err, cerr)
		}
	}()

	discarded := false
	discard := func() {
		if discarded {
			return
		}
		discarded = true
		_ = conn.Raw(func(any) error { return driver.ErrBadConn })
	}

	// The lock waits indefinitely, which is what the library did too, and a stop ends the wait.
	if lockErr := eng.LockReporting(ctx, conn, progress); lockErr != nil {
		if errors.Is(lockErr, migrator.ErrMigrationLockNotHeld) {
			discard()
		}
		return errs.Wrap(lockErr, "unable to take the migration lock")
	}
	defer func() {
		if discarded {
			return
		}
		if errors.Is(err, migrator.ErrMigrationLockNotHeld) {
			discard()
			return
		}
		// The same two obligations Migrator.run carries, for the same reasons, because this is
		// the same resource on the same instance. A lock that did not come back blocks every
		// later migrator on this database indefinitely, so reporting the start as successful is
		// the answer nobody investigates; and the session that still holds it must not go back
		// to the pool, where the next borrower would carry a migration lock for the life of the
		// process. driver.ErrBadConn is how database/sql is told to discard it (#268). The
		// release runs whatever became of ctx, as the runner's does.
		if unlockErr := eng.Unlock(context.WithoutCancel(ctx), conn); unlockErr != nil {
			err = errs.Join(err, errs.Wrap(unlockErr, "unable to release the migration lock"))
			discard()
		}
	}()

	if lockErr := eng.CheckLock(ctx, conn); lockErr != nil {
		return lockErr
	}
	if _, execErr := conn.ExecContext(ctx, schemaMigrationsTableDDL); execErr != nil {
		return errs.Wrap(execErr, "unable to create the schema_migrations table")
	}
	return nil
}

// NewMigrator builds a runner bound to this database and the embedded migration files.
// Startup brings it to head through UpToHead; tests use it to step to a specific version (e.g.
// seed at 000020, then apply 000021 in isolation).
//
// There is nothing to close. The runner takes a connection out of the pool for the duration
// of one operation and gives it back before returning (#268 decision 8).
//
// progress is told when the schema_migrations pre-create has to wait for the migration lock, and
// may be nil.
func (d *Database) NewMigrator(ctx context.Context, progress migrator.Progress) (*migrator.Migrator, error) {
	if err := d.ensureSchemaMigrationsTable(ctx, progress); err != nil {
		return nil, err
	}

	m, err := migrator.New(d.DB, mssqlMigrationsFs, "migrations", migrator.SQLServer(d.dbConfig.Name))
	if err != nil {
		return nil, errs.Wrap(err, "unable to create migration instance")
	}
	return m, nil
}

// quoteIdentifier wraps name in the brackets SQL Server spells an identifier with, doubling any
// closing bracket inside it, and quoteLiteral wraps it in the single quotes of a string literal,
// doubling any single quote inside it.
//
// The batch above needs both, because it names the database twice in two different syntaxes: as
// an identifier in CREATE DATABASE and as an nvarchar value compared against sys.databases.name.
// It was already bracketed, so SQL Server was never broken the way PostgreSQL was, where an
// unquoted CREATE DATABASE folds the name and the connection string does not. What these close
// is the rest of the class: a name carrying `]` used to escape the brackets and one carrying `'`
// used to end the literal early, and the name reaches both places by interpolation because an
// identifier cannot be a bind parameter and the literal sits inside a batch that is executed as
// one statement. GOIABADA_DB_NAME is operator-supplied configuration rather than user input, so
// this is hardening and not a live hole. Kept in the same shape on all three server engines
// (#293).
//
// Neither of these makes the check any narrower than it was. sys.databases.name is still
// compared under master's collation, which folds case and more, which is why CreateDatabaseResource
// above carries no name.
func quoteIdentifier(name string) string {
	return "[" + strings.ReplaceAll(name, "]", "]]") + "]"
}

func quoteLiteral(name string) string {
	return "'" + strings.ReplaceAll(name, "'", "''") + "'"
}
