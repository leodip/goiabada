package commondb

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
)

// rememberedBrowserColumns is the safe projection of remembered_browsers scanned into
// record.RememberedBrowser. secret_hash is intentionally omitted from every SELECT so digests stay
// confined to private storage writes and lookup predicates (#1169 decision 7).
var rememberedBrowserColumns = columnList{
	sqlite: "id, user_id, management_id, browser_name, browser_os, created_at, last_used_at, " +
		"expires_at, auth_state_generation, otp_config_generation",
	mysql: "id, user_id, management_id, browser_name, browser_os, created_at, last_used_at, " +
		"expires_at, auth_state_generation, otp_config_generation",
	postgres: "id, user_id, management_id, browser_name, browser_os, created_at, last_used_at, " +
		"expires_at, auth_state_generation, otp_config_generation",
	mssql: "id, user_id, management_id, browser_name, browser_os, created_at, last_used_at, " +
		"expires_at, auth_state_generation, otp_config_generation",
}

// scanRememberedBrowser reads one row selected with rememberedBrowserColumns and normalizes all
// timestamps to UTC.
func scanRememberedBrowser(row rowScanner, entry *record.RememberedBrowser) error {
	if err := row.Scan(
		&entry.ID,
		&entry.UserID,
		&entry.ManagementID,
		&entry.BrowserName,
		&entry.BrowserOS,
		&entry.CreatedAt,
		&entry.LastUsedAt,
		&entry.ExpiresAt,
		&entry.AuthStateGeneration,
		&entry.OTPConfigGeneration,
	); err != nil {
		return err
	}
	entry.CreatedAt = entry.CreatedAt.UTC()
	if entry.LastUsedAt.Valid {
		entry.LastUsedAt.Time = entry.LastUsedAt.Time.UTC()
	}
	entry.ExpiresAt = entry.ExpiresAt.UTC()
	return nil
}

// insertRememberedBrowser writes every column except id, taking secret_hash from the private
// digest argument rather than a field on record.RememberedBrowser.
var insertRememberedBrowser = statement{
	sqlite: "INSERT INTO remembered_browsers (user_id, management_id, secret_hash, browser_name, browser_os, " +
		"created_at, last_used_at, expires_at, auth_state_generation, otp_config_generation) " +
		"VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
	mysql: "INSERT INTO remembered_browsers (user_id, management_id, secret_hash, browser_name, browser_os, " +
		"created_at, last_used_at, expires_at, auth_state_generation, otp_config_generation) " +
		"VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
	postgres: "INSERT INTO remembered_browsers (user_id, management_id, secret_hash, browser_name, browser_os, " +
		"created_at, last_used_at, expires_at, auth_state_generation, otp_config_generation) " +
		"VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING id",
	mssql: "INSERT INTO remembered_browsers (user_id, management_id, secret_hash, browser_name, browser_os, " +
		"created_at, last_used_at, expires_at, auth_state_generation, otp_config_generation) " +
		"OUTPUT INSERTED.id VALUES (@p1, @p2, @p3, @p4, @p5, @p6, @p7, @p8, @p9, @p10)",
}

var selectRememberedBrowserByID = statement{
	sqlite:   "SELECT " + rememberedBrowserColumns.sqlite + " FROM remembered_browsers WHERE id = ?",
	mysql:    "SELECT " + rememberedBrowserColumns.mysql + " FROM remembered_browsers WHERE id = ?",
	postgres: "SELECT " + rememberedBrowserColumns.postgres + " FROM remembered_browsers WHERE id = $1",
	mssql:    "SELECT " + rememberedBrowserColumns.mssql + " FROM remembered_browsers WHERE id = @p1",
}

// selectRememberedBrowserByManagementID checks DATALENGTH on SQL Server as well as the Go-side
// canonical guard so a trailing-space-padded row cannot match under SQL Server's `=` padding rules
// (#283, #1169 decision 3).
var selectRememberedBrowserByManagementID = statement{
	sqlite:   "SELECT " + rememberedBrowserColumns.sqlite + " FROM remembered_browsers WHERE management_id = ?",
	mysql:    "SELECT " + rememberedBrowserColumns.mysql + " FROM remembered_browsers WHERE management_id = ?",
	postgres: "SELECT " + rememberedBrowserColumns.postgres + " FROM remembered_browsers WHERE management_id = $1",
	mssql: "SELECT " + rememberedBrowserColumns.mssql + " FROM remembered_browsers " +
		"WHERE management_id = @p1 AND DATALENGTH(management_id) = DATALENGTH(@p1)",
}

// selectRememberedBrowserBySecretHash compares secret_hash privately in the engine without ever
// projecting secret_hash back into Go. On SQL Server DATALENGTH closes trailing-space padding
// without needing to select the digest column (#1169 decisions 3 and 7).
var selectRememberedBrowserBySecretHash = statement{
	sqlite:   "SELECT " + rememberedBrowserColumns.sqlite + " FROM remembered_browsers WHERE secret_hash = ?",
	mysql:    "SELECT " + rememberedBrowserColumns.mysql + " FROM remembered_browsers WHERE secret_hash = ?",
	postgres: "SELECT " + rememberedBrowserColumns.postgres + " FROM remembered_browsers WHERE secret_hash = $1",
	mssql: "SELECT " + rememberedBrowserColumns.mssql + " FROM remembered_browsers " +
		"WHERE secret_hash = @p1 AND DATALENGTH(secret_hash) = DATALENGTH(@p1)",
}

// selectRememberedBrowserBySecretHashForUpdate reads the remembered_browsers row matching
// secret_hash as currently committed under a row lock on multi-connection engines so a MySQL
// REPEATABLE READ transaction still sees commits made while waiting on earlier locks (#1169
// decisions 5 and 7).
var selectRememberedBrowserBySecretHashForUpdate = statement{
	sqlite:   "SELECT " + rememberedBrowserColumns.sqlite + " FROM remembered_browsers WHERE secret_hash = ?",
	mysql:    "SELECT " + rememberedBrowserColumns.mysql + " FROM remembered_browsers WHERE secret_hash = ? FOR UPDATE",
	postgres: "SELECT " + rememberedBrowserColumns.postgres + " FROM remembered_browsers WHERE secret_hash = $1 FOR UPDATE",
	mssql: "SELECT " + rememberedBrowserColumns.mssql + " FROM remembered_browsers WITH (UPDLOCK, ROWLOCK) " +
		"WHERE secret_hash = @p1 AND DATALENGTH(secret_hash) = DATALENGTH(@p1)",
}

// selectRememberedBrowsersByUserID orders an owner's entries newest creation first, then highest
// numeric primary key on ties, matching idx_remembered_browsers_user_id_created_at_id (#1169
// decisions 3 and 7).
var selectRememberedBrowsersByUserID = statement{
	sqlite: "SELECT " + rememberedBrowserColumns.sqlite + " FROM remembered_browsers " +
		"WHERE user_id = ? ORDER BY created_at DESC, id DESC",
	mysql: "SELECT " + rememberedBrowserColumns.mysql + " FROM remembered_browsers " +
		"WHERE user_id = ? ORDER BY created_at DESC, id DESC",
	postgres: "SELECT " + rememberedBrowserColumns.postgres + " FROM remembered_browsers " +
		"WHERE user_id = $1 ORDER BY created_at DESC, id DESC",
	mssql: "SELECT " + rememberedBrowserColumns.mssql + " FROM remembered_browsers " +
		"WHERE user_id = @p1 ORDER BY created_at DESC, id DESC",
}

// selectRememberedBrowsersByUserIDForUpdate reads an owner's entries as currently committed under
// row locks on multi-connection engines so a MySQL REPEATABLE READ transaction still sees commits
// made while waiting on earlier locks (#1169 decision 7).
var selectRememberedBrowsersByUserIDForUpdate = statement{
	sqlite: "SELECT " + rememberedBrowserColumns.sqlite + " FROM remembered_browsers " +
		"WHERE user_id = ? ORDER BY created_at DESC, id DESC",
	mysql: "SELECT " + rememberedBrowserColumns.mysql + " FROM remembered_browsers " +
		"WHERE user_id = ? ORDER BY created_at DESC, id DESC FOR UPDATE",
	postgres: "SELECT " + rememberedBrowserColumns.postgres + " FROM remembered_browsers " +
		"WHERE user_id = $1 ORDER BY created_at DESC, id DESC FOR UPDATE",
	mssql: "SELECT " + rememberedBrowserColumns.mssql + " FROM remembered_browsers WITH (UPDLOCK, ROWLOCK) " +
		"WHERE user_id = @p1 ORDER BY created_at DESC, id DESC",
}

var deleteRememberedBrowserByUserIDAndManagementID = statement{
	sqlite:   "DELETE FROM remembered_browsers WHERE user_id = ? AND management_id = ?",
	mysql:    "DELETE FROM remembered_browsers WHERE user_id = ? AND management_id = ?",
	postgres: "DELETE FROM remembered_browsers WHERE user_id = $1 AND management_id = $2",
	mssql: "DELETE FROM remembered_browsers WHERE user_id = @p1 AND management_id = @p2 " +
		"AND DATALENGTH(management_id) = DATALENGTH(@p2)",
}

var deleteRememberedBrowsersByUserID = statement{
	sqlite:   "DELETE FROM remembered_browsers WHERE user_id = ?",
	mysql:    "DELETE FROM remembered_browsers WHERE user_id = ?",
	postgres: "DELETE FROM remembered_browsers WHERE user_id = $1",
	mssql:    "DELETE FROM remembered_browsers WHERE user_id = @p1",
}

var deleteAllRememberedBrowsers = statement{
	sqlite:   "DELETE FROM remembered_browsers",
	mysql:    "DELETE FROM remembered_browsers",
	postgres: "DELETE FROM remembered_browsers",
	mssql:    "DELETE FROM remembered_browsers",
}

// Engine-specific expiry-cap SQL (#1169 decision 4): MySQL, PostgreSQL, and SQL Server execute a
// single atomic bulk UPDATE over timezone-naive UTC microsecond columns (DATETIME(6), timestamp(6)
// without time zone, DATETIME2(6)), adding exact elapsed 24-hour days without ever increasing an
// earlier deadline. SQLite's built-in datetime functions truncate subsecond precision and reformat
// timestamps, so on SQLite's single connection CapRememberedBrowserExpiries reads (id, created_at,
// expires_at) inside the caller's transaction and writes exact UTC microsecond Go time.Time values.
const (
	selectRememberedBrowserExpiriesSQLite   = "SELECT id, created_at, expires_at FROM remembered_browsers ORDER BY id"
	updateRememberedBrowserExpirySQLite     = "UPDATE remembered_browsers SET expires_at = ? WHERE id = ?"
	capRememberedBrowserExpiriesMySQL       = "UPDATE remembered_browsers SET expires_at = DATE_ADD(created_at, INTERVAL ? DAY) WHERE expires_at > DATE_ADD(created_at, INTERVAL ? DAY)"
	capRememberedBrowserExpiriesPostgres    = "UPDATE remembered_browsers SET expires_at = created_at + ($1 * INTERVAL '24 hours') WHERE expires_at > created_at + ($1 * INTERVAL '24 hours')"
	capRememberedBrowserExpiriesMSSQL       = "UPDATE remembered_browsers SET expires_at = DATEADD(day, @p1, created_at) WHERE expires_at > DATEADD(day, @p1, created_at)"
	selectRememberedBrowserLastUsedSQLite   = "SELECT id, last_used_at FROM remembered_browsers WHERE user_id = ? AND management_id = ?"
	updateRememberedBrowserLastUsedSQLite   = "UPDATE remembered_browsers SET last_used_at = ? WHERE id = ?"
	recordRememberedBrowserLastUsedMySQL    = "UPDATE remembered_browsers SET last_used_at = ? WHERE user_id = ? AND management_id = ? AND (last_used_at IS NULL OR last_used_at < ?)"
	recordRememberedBrowserLastUsedPostgres = "UPDATE remembered_browsers SET last_used_at = $1 WHERE user_id = $2 AND management_id = $3 AND (last_used_at IS NULL OR last_used_at < $4)"
	recordRememberedBrowserLastUsedMSSQL    = "UPDATE remembered_browsers SET last_used_at = @p1 WHERE user_id = @p2 AND management_id = @p3 AND DATALENGTH(management_id) = DATALENGTH(@p3) AND (last_used_at IS NULL OR last_used_at < @p4)"

	// Cleanup sweep statements (#1169 decision 8): MySQL, PostgreSQL, and SQL Server delete
	// expired (expires_at <= now at UTC microsecond precision) and invalidated rows in one
	// statement. On SQLite, text timestamp comparisons can misorder whole-second vs fractional
	// instants, so invalidated rows are deleted via SQL and remaining rows are compared against
	// nowUTC in Go before batched deletion by id.
	deleteInvalidatedRememberedBrowsersSQLite = "DELETE FROM remembered_browsers " +
		"WHERE NOT EXISTS (" +
		"SELECT 1 FROM users " +
		"WHERE users.id = remembered_browsers.user_id " +
		"AND users.enabled = ? " +
		"AND users.otp_enabled = ? " +
		"AND users.otp_secret_encrypted IS NOT NULL " +
		"AND LENGTH(users.otp_secret_encrypted) > 0 " +
		"AND users.otp_consecutive_failures < ? " +
		"AND users.auth_state_generation = remembered_browsers.auth_state_generation " +
		"AND users.otp_config_generation = remembered_browsers.otp_config_generation" +
		")"
	selectRememberedBrowserExpiriesForSweepSQLite     = "SELECT id, expires_at FROM remembered_browsers ORDER BY id"
	deleteRememberedBrowsersWhereSQLite               = "DELETE FROM remembered_browsers WHERE "
	deleteExpiredOrInvalidatedRememberedBrowsersMySQL = "DELETE FROM remembered_browsers " +
		"WHERE expires_at <= ? " +
		"OR NOT EXISTS (" +
		"SELECT 1 FROM users " +
		"WHERE users.id = remembered_browsers.user_id " +
		"AND users.enabled = ? " +
		"AND users.otp_enabled = ? " +
		"AND users.otp_secret_encrypted IS NOT NULL " +
		"AND OCTET_LENGTH(users.otp_secret_encrypted) > 0 " +
		"AND users.otp_consecutive_failures < ? " +
		"AND users.auth_state_generation = remembered_browsers.auth_state_generation " +
		"AND users.otp_config_generation = remembered_browsers.otp_config_generation" +
		")"
	deleteExpiredOrInvalidatedRememberedBrowsersPostgres = "DELETE FROM remembered_browsers " +
		"WHERE expires_at <= $1 " +
		"OR NOT EXISTS (" +
		"SELECT 1 FROM users " +
		"WHERE users.id = remembered_browsers.user_id " +
		"AND users.enabled = $2 " +
		"AND users.otp_enabled = $3 " +
		"AND users.otp_secret_encrypted IS NOT NULL " +
		"AND OCTET_LENGTH(users.otp_secret_encrypted) > 0 " +
		"AND users.otp_consecutive_failures < $4 " +
		"AND users.auth_state_generation = remembered_browsers.auth_state_generation " +
		"AND users.otp_config_generation = remembered_browsers.otp_config_generation" +
		")"
	deleteExpiredOrInvalidatedRememberedBrowsersMSSQL = "DELETE FROM remembered_browsers " +
		"WHERE expires_at <= @p1 " +
		"OR NOT EXISTS (" +
		"SELECT 1 FROM users " +
		"WHERE users.id = remembered_browsers.user_id " +
		"AND users.enabled = @p2 " +
		"AND users.otp_enabled = @p3 " +
		"AND users.otp_secret_encrypted IS NOT NULL " +
		"AND DATALENGTH(users.otp_secret_encrypted) > 0 " +
		"AND users.otp_consecutive_failures < @p4 " +
		"AND users.auth_state_generation = remembered_browsers.auth_state_generation " +
		"AND users.otp_config_generation = remembered_browsers.otp_config_generation" +
		")"
)

// sanitizedSQLError strips driver-specific details (such as duplicate-key values echoed by MySQL
// and SQL Server, or PostgreSQL PgError.Detail) from remembered-browser data failures while
// preserving classification for ErrUniqueViolation, context cancellation/deadline, sql.ErrTxDone,
// and deadlock retries in RunInTransaction (#1169 decision 7).
type sanitizedSQLError struct {
	msg      string
	target   error
	deadlock bool
}

func (e *sanitizedSQLError) Error() string {
	if e.target != nil {
		return e.msg + ": " + e.target.Error()
	}
	if e.deadlock {
		return e.msg + ": transaction deadlock"
	}
	return e.msg
}

func (e *sanitizedSQLError) Unwrap() error {
	return e.target
}

func (d *Database) sanitizeRememberedBrowserError(err error, msg string) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, data.ErrUniqueViolation) || d.uniqueViolation(err):
		return errs.WithStack(&sanitizedSQLError{msg: msg, target: data.ErrUniqueViolation})
	case d.deadlock(err):
		return errs.WithStack(&sanitizedSQLError{msg: msg, deadlock: true})
	case errors.Is(err, context.Canceled):
		return errs.WithStack(&sanitizedSQLError{msg: msg, target: context.Canceled})
	case errors.Is(err, context.DeadlineExceeded):
		return errs.WithStack(&sanitizedSQLError{msg: msg, target: context.DeadlineExceeded})
	case errors.Is(err, sql.ErrTxDone):
		return errs.WithStack(&sanitizedSQLError{msg: msg, target: sql.ErrTxDone})
	default:
		return errs.WithStack(&sanitizedSQLError{msg: msg})
	}
}

func (d *Database) CreateRememberedBrowser(ctx context.Context, tx *sql.Tx, entry *record.RememberedBrowser,
	secretHash record.RememberedBrowserSecretHash) error {

	if entry == nil {
		return errs.New("can't create a nil remembered browser")
	}
	if entry.UserID <= 0 {
		return errs.New("user id must be greater than 0")
	}
	if !record.IsCanonicalRememberedBrowserManagementID(entry.ManagementID) {
		return errs.New("remembered browser management_id must be a canonical 32-character lowercase hex id")
	}
	if secretHash.IsZero() {
		return errs.New("can't create a remembered browser with an empty secret hash")
	}
	if entry.CreatedAt.IsZero() {
		return errs.New("can't create a remembered browser with zero created_at")
	}
	if entry.ExpiresAt.IsZero() {
		return errs.New("can't create a remembered browser with zero expires_at")
	}
	if len(entry.BrowserName) > record.RememberedBrowserNameMaxLen {
		return errs.Errorf("remembered browser name exceeds %d bytes", record.RememberedBrowserNameMaxLen)
	}
	if len(entry.BrowserOS) > record.RememberedBrowserOSMaxLen {
		return errs.Errorf("remembered browser OS exceeds %d bytes", record.RememberedBrowserOSMaxLen)
	}

	createdAt := entry.CreatedAt.UTC().Truncate(time.Microsecond)
	expiresAt := entry.ExpiresAt.UTC().Truncate(time.Microsecond)
	lastUsedAt := entry.LastUsedAt
	if lastUsedAt.Valid {
		lastUsedAt.Time = lastUsedAt.Time.UTC().Truncate(time.Microsecond)
	}

	id, err := d.insert(ctx, tx, insertRememberedBrowser, "remembered browser",
		entry.UserID, entry.ManagementID, secretHash, entry.BrowserName, entry.BrowserOS,
		createdAt, lastUsedAt, expiresAt, entry.AuthStateGeneration, entry.OTPConfigGeneration)
	if err != nil {
		return d.sanitizeRememberedBrowserError(err, "unable to insert remembered browser")
	}

	entry.ID = id
	entry.CreatedAt = createdAt
	entry.ExpiresAt = expiresAt
	entry.LastUsedAt = lastUsedAt
	return nil
}

func (d *Database) GetRememberedBrowserByID(ctx context.Context, tx *sql.Tx, rememberedBrowserID int64) (*record.RememberedBrowser, error) {
	entry, err := queryOne(ctx, d, tx, selectRememberedBrowserByID.text(d.Dialect), []any{rememberedBrowserID},
		scanRememberedBrowser, "remembered browser")
	if err != nil {
		return nil, d.sanitizeRememberedBrowserError(err, "unable to get remembered browser")
	}
	return entry, nil
}

func (d *Database) GetRememberedBrowserByManagementID(ctx context.Context, tx *sql.Tx, managementID string) (*record.RememberedBrowser, error) {
	if !record.IsCanonicalRememberedBrowserManagementID(managementID) {
		return nil, nil
	}

	entry, err := queryOne(ctx, d, tx, selectRememberedBrowserByManagementID.text(d.Dialect), []any{managementID},
		scanRememberedBrowser, "remembered browser")
	if err != nil {
		return nil, d.sanitizeRememberedBrowserError(err, "unable to get remembered browser")
	}
	if entry == nil || engineFoldedTheMatch(entry.ManagementID, managementID) {
		return nil, nil
	}
	return entry, nil
}

func (d *Database) GetRememberedBrowserBySecretHash(ctx context.Context, tx *sql.Tx,
	secretHash record.RememberedBrowserSecretHash) (*record.RememberedBrowser, error) {

	if secretHash.IsZero() {
		return nil, errs.New("can't get a remembered browser with an empty secret hash")
	}

	entry, err := queryOne(ctx, d, tx, selectRememberedBrowserBySecretHash.text(d.Dialect), []any{secretHash},
		scanRememberedBrowser, "remembered browser")
	if err != nil {
		return nil, d.sanitizeRememberedBrowserError(err, "unable to get remembered browser")
	}
	return entry, nil
}

func (d *Database) GetRememberedBrowserBySecretHashForUpdate(ctx context.Context, tx *sql.Tx,
	secretHash record.RememberedBrowserSecretHash) (*record.RememberedBrowser, error) {

	if tx == nil {
		return nil, errs.New("a locking read of remembered browsers requires a transaction: an autocommitted statement releases row locks before the caller can decide on them")
	}
	if secretHash.IsZero() {
		return nil, errs.New("can't get a remembered browser with an empty secret hash")
	}

	entry, err := queryOne(ctx, d, tx, selectRememberedBrowserBySecretHashForUpdate.text(d.Dialect), []any{secretHash},
		scanRememberedBrowser, "remembered browser")
	if err != nil {
		return nil, d.sanitizeRememberedBrowserError(err, "unable to get remembered browser")
	}
	return entry, nil
}

func (d *Database) GetRememberedBrowsersByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]record.RememberedBrowser, error) {
	if userID <= 0 {
		return nil, errs.New("user id must be greater than 0")
	}

	entries, err := queryAll(ctx, d, tx, nil, selectRememberedBrowsersByUserID.text(d.Dialect), []any{userID},
		scanRememberedBrowser, "remembered browser")
	if err != nil {
		return nil, d.sanitizeRememberedBrowserError(err, "unable to list remembered browsers")
	}
	return entries, nil
}

func (d *Database) GetRememberedBrowsersByUserIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) ([]record.RememberedBrowser, error) {
	if tx == nil {
		return nil, errs.New("a locking read of remembered browsers requires a transaction: an autocommitted statement releases row locks before the caller can decide on them")
	}
	if userID <= 0 {
		return nil, errs.New("user id must be greater than 0")
	}

	entries, err := queryAll(ctx, d, tx, nil, selectRememberedBrowsersByUserIDForUpdate.text(d.Dialect), []any{userID},
		scanRememberedBrowser, "remembered browser")
	if err != nil {
		return nil, d.sanitizeRememberedBrowserError(err, "unable to list remembered browsers")
	}
	return entries, nil
}

func (d *Database) DeleteRememberedBrowserByUserIDAndManagementID(ctx context.Context, tx *sql.Tx, userID int64, managementID string) (bool, error) {
	if userID <= 0 {
		return false, errs.New("user id must be greater than 0")
	}
	if !record.IsCanonicalRememberedBrowserManagementID(managementID) {
		return false, nil
	}

	result, err := d.ExecSQL(ctx, tx, deleteRememberedBrowserByUserIDAndManagementID.text(d.Dialect), userID, managementID)
	if err != nil {
		return false, d.sanitizeRememberedBrowserError(err, "unable to delete remembered browser")
	}
	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return false, d.sanitizeRememberedBrowserError(err, "unable to read deleted remembered browser count")
	}
	return rowsAffected > 0, nil
}

func (d *Database) DeleteRememberedBrowsersByUserID(ctx context.Context, tx *sql.Tx, userID int64) (int64, error) {
	if userID <= 0 {
		return 0, errs.New("user id must be greater than 0")
	}

	result, err := d.ExecSQL(ctx, tx, deleteRememberedBrowsersByUserID.text(d.Dialect), userID)
	if err != nil {
		return 0, d.sanitizeRememberedBrowserError(err, "unable to delete remembered browsers")
	}
	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return 0, d.sanitizeRememberedBrowserError(err, "unable to read deleted remembered browsers count")
	}
	return rowsAffected, nil
}

func (d *Database) DeleteAllRememberedBrowsers(ctx context.Context, tx *sql.Tx) (int64, error) {
	if tx == nil {
		return 0, errs.New("deleting all remembered browsers requires a transaction")
	}

	result, err := d.ExecSQL(ctx, tx, deleteAllRememberedBrowsers.text(d.Dialect))
	if err != nil {
		return 0, d.sanitizeRememberedBrowserError(err, "unable to delete all remembered browsers")
	}
	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return 0, d.sanitizeRememberedBrowserError(err, "unable to read deleted remembered browsers count")
	}
	return rowsAffected, nil
}

type rememberedBrowserExpiryCap struct {
	id        int64
	expiresAt time.Time
}

func (d *Database) loadRememberedBrowserExpiryCapsSQLite(ctx context.Context, tx *sql.Tx, lifetimeDays int) ([]rememberedBrowserExpiryCap, error) {
	rows, err := d.QuerySQL(ctx, tx, selectRememberedBrowserExpiriesSQLite)
	if err != nil {
		return nil, d.sanitizeRememberedBrowserError(err, "unable to read remembered browser expiries")
	}
	defer func() { _ = rows.Close() }()

	lifetime := time.Duration(lifetimeDays) * 24 * time.Hour
	var updates []rememberedBrowserExpiryCap
	for rows.Next() {
		var id int64
		var createdAt, expiresAt time.Time
		if scanErr := rows.Scan(&id, &createdAt, &expiresAt); scanErr != nil {
			return nil, d.sanitizeRememberedBrowserError(scanErr, "unable to scan remembered browser expiry")
		}
		createdUTC := createdAt.UTC().Truncate(time.Microsecond)
		expiresUTC := expiresAt.UTC().Truncate(time.Microsecond)
		capped := createdUTC.Add(lifetime)
		if expiresUTC.After(capped) {
			updates = append(updates, rememberedBrowserExpiryCap{id: id, expiresAt: capped})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, d.sanitizeRememberedBrowserError(err, "unable to iterate remembered browser expiries")
	}
	return updates, nil
}

func (d *Database) capRememberedBrowserExpiriesSQLite(ctx context.Context, tx *sql.Tx, lifetimeDays int) (int64, error) {
	updates, err := d.loadRememberedBrowserExpiryCapsSQLite(ctx, tx, lifetimeDays)
	if err != nil {
		return 0, err
	}
	var total int64
	for _, u := range updates {
		result, execErr := d.ExecSQL(ctx, tx, updateRememberedBrowserExpirySQLite, u.expiresAt, u.id)
		if execErr != nil {
			return 0, d.sanitizeRememberedBrowserError(execErr, "unable to cap remembered browser expiries")
		}
		affected, countErr := result.RowsAffected()
		if countErr != nil {
			return 0, d.sanitizeRememberedBrowserError(countErr, "unable to read capped remembered browser count")
		}
		total += affected
	}
	return total, nil
}

func (d *Database) CapRememberedBrowserExpiries(ctx context.Context, tx *sql.Tx, lifetimeDays int) (int64, error) {
	if tx == nil {
		return 0, errs.New("capping remembered browser expiries requires a transaction")
	}
	if lifetimeDays <= 0 {
		return 0, errs.New("remembered browser lifetime days must be greater than 0")
	}

	var result sql.Result
	var err error
	switch d.Dialect {
	case data.SQLite:
		return d.capRememberedBrowserExpiriesSQLite(ctx, tx, lifetimeDays)
	case data.MySQL:
		result, err = d.ExecSQL(ctx, tx, capRememberedBrowserExpiriesMySQL, lifetimeDays, lifetimeDays)
	case data.Postgres:
		result, err = d.ExecSQL(ctx, tx, capRememberedBrowserExpiriesPostgres, lifetimeDays)
	case data.MSSQL:
		result, err = d.ExecSQL(ctx, tx, capRememberedBrowserExpiriesMSSQL, lifetimeDays)
	default:
		return 0, errs.Errorf("unsupported dialect %q for capping remembered browser expiries", d.Dialect)
	}
	if err != nil {
		return 0, d.sanitizeRememberedBrowserError(err, "unable to cap remembered browser expiries")
	}
	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return 0, d.sanitizeRememberedBrowserError(err, "unable to read capped remembered browser count")
	}
	return rowsAffected, nil
}

func (d *Database) loadRememberedBrowserLastUsedSQLite(ctx context.Context, tx *sql.Tx, userID int64, managementID string) (int64, sql.NullTime, bool, error) {
	rows, err := d.QuerySQL(ctx, tx, selectRememberedBrowserLastUsedSQLite, userID, managementID)
	if err != nil {
		return 0, sql.NullTime{}, false, d.sanitizeRememberedBrowserError(err, "unable to read remembered browser last_used_at")
	}
	defer func() { _ = rows.Close() }()

	if !rows.Next() {
		if rowsErr := rows.Err(); rowsErr != nil {
			return 0, sql.NullTime{}, false, d.sanitizeRememberedBrowserError(rowsErr, "unable to read remembered browser last_used_at")
		}
		return 0, sql.NullTime{}, false, nil
	}

	var id int64
	var lastUsedAt sql.NullTime
	if scanErr := rows.Scan(&id, &lastUsedAt); scanErr != nil {
		return 0, sql.NullTime{}, false, d.sanitizeRememberedBrowserError(scanErr, "unable to scan remembered browser last_used_at")
	}
	if rowsErr := rows.Err(); rowsErr != nil {
		return 0, sql.NullTime{}, false, d.sanitizeRememberedBrowserError(rowsErr, "unable to read remembered browser last_used_at")
	}
	return id, lastUsedAt, true, nil
}

func (d *Database) recordRememberedBrowserLastUsedSQLite(ctx context.Context, tx *sql.Tx, userID int64, managementID string, usedAtUTC time.Time) (bool, error) {
	id, lastUsedAt, found, err := d.loadRememberedBrowserLastUsedSQLite(ctx, tx, userID, managementID)
	if err != nil || !found {
		return false, err
	}
	if lastUsedAt.Valid && !usedAtUTC.After(lastUsedAt.Time.UTC().Truncate(time.Microsecond)) {
		return false, nil
	}
	result, err := d.ExecSQL(ctx, tx, updateRememberedBrowserLastUsedSQLite, usedAtUTC, id)
	if err != nil {
		return false, d.sanitizeRememberedBrowserError(err, "unable to update remembered browser last_used_at")
	}
	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return false, d.sanitizeRememberedBrowserError(err, "unable to read updated remembered browser count")
	}
	return rowsAffected > 0, nil
}

func (d *Database) RecordRememberedBrowserLastUsedAt(ctx context.Context, tx *sql.Tx, userID int64, managementID string, usedAt time.Time) (bool, error) {
	if tx == nil {
		return false, errs.New("recording remembered browser last_used_at requires a transaction")
	}
	if userID <= 0 {
		return false, errs.New("user id must be greater than 0")
	}
	if usedAt.IsZero() {
		return false, errs.New("can't record zero last_used_at for remembered browser")
	}
	if !record.IsCanonicalRememberedBrowserManagementID(managementID) {
		return false, nil
	}

	usedAtUTC := usedAt.UTC().Truncate(time.Microsecond)

	var result sql.Result
	var err error
	switch d.Dialect {
	case data.SQLite:
		return d.recordRememberedBrowserLastUsedSQLite(ctx, tx, userID, managementID, usedAtUTC)
	case data.MySQL:
		result, err = d.ExecSQL(ctx, tx, recordRememberedBrowserLastUsedMySQL, usedAtUTC, userID, managementID, usedAtUTC)
	case data.Postgres:
		result, err = d.ExecSQL(ctx, tx, recordRememberedBrowserLastUsedPostgres, usedAtUTC, userID, managementID, usedAtUTC)
	case data.MSSQL:
		result, err = d.ExecSQL(ctx, tx, recordRememberedBrowserLastUsedMSSQL, usedAtUTC, userID, managementID, usedAtUTC)
	default:
		return false, errs.Errorf("unsupported dialect %q for recording remembered browser last_used_at", d.Dialect)
	}
	if err != nil {
		return false, d.sanitizeRememberedBrowserError(err, "unable to update remembered browser last_used_at")
	}
	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return false, d.sanitizeRememberedBrowserError(err, "unable to read updated remembered browser count")
	}
	return rowsAffected > 0, nil
}

func (d *Database) loadExpiredRememberedBrowserIDsSQLite(ctx context.Context, tx *sql.Tx, nowUTC time.Time) ([]int64, error) {
	rows, err := d.QuerySQL(ctx, tx, selectRememberedBrowserExpiriesForSweepSQLite)
	if err != nil {
		return nil, d.sanitizeRememberedBrowserError(err, "unable to read remembered browser expiries for sweep")
	}
	defer func() { _ = rows.Close() }()

	var expiredIDs []int64
	for rows.Next() {
		var id int64
		var expiresAt time.Time
		if scanErr := rows.Scan(&id, &expiresAt); scanErr != nil {
			return nil, d.sanitizeRememberedBrowserError(scanErr, "unable to scan remembered browser expiry for sweep")
		}
		if !expiresAt.UTC().Truncate(time.Microsecond).After(nowUTC) {
			expiredIDs = append(expiredIDs, id)
		}
	}
	if rowsErr := rows.Err(); rowsErr != nil {
		return nil, d.sanitizeRememberedBrowserError(rowsErr, "unable to iterate remembered browser expiries for sweep")
	}
	return expiredIDs, nil
}

func (d *Database) deleteExpiredOrInvalidatedRememberedBrowsersSQLite(ctx context.Context, tx *sql.Tx, nowUTC time.Time) (int64, error) {
	result, err := d.ExecSQL(ctx, tx, deleteInvalidatedRememberedBrowsersSQLite,
		true, true, int64(record.OTPConsecutiveFailureLimit))
	if err != nil {
		return 0, d.sanitizeRememberedBrowserError(err, "unable to delete invalidated remembered browsers")
	}
	total, err := result.RowsAffected()
	if err != nil {
		return 0, d.sanitizeRememberedBrowserError(err, "unable to read deleted remembered browsers count")
	}

	expiredIDs, err := d.loadExpiredRememberedBrowserIDsSQLite(ctx, tx, nowUTC)
	if err != nil {
		return 0, err
	}
	if len(expiredIDs) == 0 {
		return total, nil
	}

	err = forEachIDBatch(expiredIDs, func(batch []int64) error {
		query := deleteRememberedBrowsersWhereSQLite + inList(data.SQLite, "id", 1, len(batch))
		batchResult, execErr := d.ExecSQL(ctx, tx, query, int64Args(batch)...)
		if execErr != nil {
			return d.sanitizeRememberedBrowserError(execErr, "unable to delete expired remembered browsers")
		}
		affected, countErr := batchResult.RowsAffected()
		if countErr != nil {
			return d.sanitizeRememberedBrowserError(countErr, "unable to read deleted remembered browsers count")
		}
		total += affected
		return nil
	})
	if err != nil {
		return 0, err
	}
	return total, nil
}

func (d *Database) DeleteExpiredOrInvalidatedRememberedBrowsers(ctx context.Context, tx *sql.Tx, now time.Time) (int64, error) {
	if now.IsZero() {
		return 0, errs.New("can't sweep remembered browsers with zero now")
	}

	nowUTC := now.UTC().Truncate(time.Microsecond)
	failureLimit := int64(record.OTPConsecutiveFailureLimit)

	var result sql.Result
	var err error
	switch d.Dialect {
	case data.SQLite:
		return d.deleteExpiredOrInvalidatedRememberedBrowsersSQLite(ctx, tx, nowUTC)
	case data.MySQL:
		result, err = d.ExecSQL(ctx, tx, deleteExpiredOrInvalidatedRememberedBrowsersMySQL,
			nowUTC, true, true, failureLimit)
	case data.Postgres:
		result, err = d.ExecSQL(ctx, tx, deleteExpiredOrInvalidatedRememberedBrowsersPostgres,
			nowUTC, true, true, failureLimit)
	case data.MSSQL:
		result, err = d.ExecSQL(ctx, tx, deleteExpiredOrInvalidatedRememberedBrowsersMSSQL,
			nowUTC, true, true, failureLimit)
	default:
		return 0, errs.Errorf("unsupported dialect %q for sweeping remembered browsers", d.Dialect)
	}
	if err != nil {
		return 0, d.sanitizeRememberedBrowserError(err, "unable to delete expired or invalidated remembered browsers")
	}
	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return 0, d.sanitizeRememberedBrowserError(err, "unable to read deleted remembered browsers count")
	}
	return rowsAffected, nil
}
