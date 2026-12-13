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
