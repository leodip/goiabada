package commondb

import (
	"context"
	"database/sql"
	"time"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
)

// parkedRequestColumns is the parked_requests table as scanParkedRequest reads it.
var parkedRequestColumns = columnList{
	sqlite:   "id, created_at, updated_at, endpoint, handle_hash, request_form, expires_at",
	mysql:    "id, created_at, updated_at, endpoint, handle_hash, request_form, expires_at",
	postgres: "id, created_at, updated_at, endpoint, handle_hash, request_form, expires_at",
	mssql:    "id, created_at, updated_at, endpoint, handle_hash, request_form, expires_at",
}

// scanParkedRequest reads one row selected with parkedRequestColumns.
func scanParkedRequest(row rowScanner, parkedRequest *record.ParkedRequest) error {
	return row.Scan(
		&parkedRequest.ID,
		&parkedRequest.CreatedAt,
		&parkedRequest.UpdatedAt,
		&parkedRequest.Endpoint,
		&parkedRequest.HandleHash,
		&parkedRequest.RequestForm,
		&parkedRequest.ExpiresAt,
	)
}

var insertParkedRequest = statement{
	sqlite: "INSERT INTO parked_requests (created_at, updated_at, endpoint, handle_hash, request_form, " +
		"expires_at) VALUES (?, ?, ?, ?, ?, ?)",
	mysql: "INSERT INTO parked_requests (created_at, updated_at, endpoint, handle_hash, request_form, " +
		"expires_at) VALUES (?, ?, ?, ?, ?, ?)",
	postgres: "INSERT INTO parked_requests (created_at, updated_at, endpoint, handle_hash, request_form, " +
		"expires_at) VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
	mssql: "INSERT INTO parked_requests (created_at, updated_at, endpoint, handle_hash, request_form, " +
		"expires_at) OUTPUT INSERTED.id VALUES (@p1, @p2, @p3, @p4, @p5, @p6)",
}

// selectLiveParkedRequest binds the endpoint, the handle hash, then the instant the request must
// expire after. On SQL Server it takes the row with WITH (UPDLOCK, ROWLOCK) for the transaction so
// competing consumers of one handle queue at the read before holding the shared handle-index lock
// the winner's DELETE needs (#890). The other three engines stay plain reads: on MySQL a FOR UPDATE
// miss takes a gap lock on the handle index, and MySQL and PostgreSQL do not form the cycle.
var selectLiveParkedRequest = statement{
	sqlite: "SELECT " + parkedRequestColumns.sqlite + " FROM parked_requests " +
		"WHERE endpoint = ? AND handle_hash = ? AND expires_at > ?",
	mysql: "SELECT " + parkedRequestColumns.mysql + " FROM parked_requests " +
		"WHERE endpoint = ? AND handle_hash = ? AND expires_at > ?",
	postgres: "SELECT " + parkedRequestColumns.postgres + " FROM parked_requests " +
		"WHERE endpoint = $1 AND handle_hash = $2 AND expires_at > $3",
	mssql: "SELECT " + parkedRequestColumns.mssql + " FROM parked_requests WITH (UPDLOCK, ROWLOCK) " +
		"WHERE endpoint = @p1 AND handle_hash = @p2 AND expires_at > @p3",
}

var claimParkedRequest = statement{
	sqlite:   "DELETE FROM parked_requests WHERE id = ?",
	mysql:    "DELETE FROM parked_requests WHERE id = ?",
	postgres: "DELETE FROM parked_requests WHERE id = $1",
	mssql:    "DELETE FROM parked_requests WHERE id = @p1",
}

var deleteExpiredParkedRequests = statement{
	sqlite:   "DELETE FROM parked_requests WHERE expires_at < ?",
	mysql:    "DELETE FROM parked_requests WHERE expires_at < ?",
	postgres: "DELETE FROM parked_requests WHERE expires_at < $1",
	mssql:    "DELETE FROM parked_requests WHERE expires_at < @p1",
}

// A parked request is found by (endpoint, handle_hash), with handle_hash carrying the table's
// unique index, because the GET that consumes it holds only the handle the redirect carried and the
// row keeps its digest scoped to the endpoint that parked it (#246, #437, #948). An empty endpoint
// or hash is rejected rather than used as a filter, the rule the browser session methods state: no
// row carries either, so it can only be a caller bug, and matching on it would either return
// another request's row or sweep rows the caller never named.

func (d *Database) CreateParkedRequest(ctx context.Context, tx *sql.Tx, parkedRequest *record.ParkedRequest) error {

	if parkedRequest.Endpoint == "" {
		return errs.New("can't create a parked request with an empty endpoint")
	}

	if parkedRequest.HandleHash == "" {
		return errs.New("can't create a parked request with an empty handle hash")
	}

	if parkedRequest.ExpiresAt.IsZero() {
		return errs.New("can't create a parked request that never expires")
	}

	now := time.Now().UTC()

	originalCreatedAt := parkedRequest.CreatedAt
	originalUpdatedAt := parkedRequest.UpdatedAt
	parkedRequest.CreatedAt = sql.NullTime{Time: now, Valid: true}
	parkedRequest.UpdatedAt = sql.NullTime{Time: now, Valid: true}

	id, err := d.insert(ctx, tx, insertParkedRequest, "parked request",
		parkedRequest.CreatedAt, parkedRequest.UpdatedAt, parkedRequest.Endpoint, parkedRequest.HandleHash,
		parkedRequest.RequestForm, parkedRequest.ExpiresAt)
	if err != nil {
		parkedRequest.CreatedAt = originalCreatedAt
		parkedRequest.UpdatedAt = originalUpdatedAt
		return err
	}

	parkedRequest.ID = id
	return nil
}

// GetParkedRequestByEndpointAndHandleHash returns the live parked request for endpoint, or nil if
// there is none (including when the handle belongs to another endpoint).
//
// `now` is an active-expiry predicate rather than a hint: the statement matches only
// expires_at > now, so an expired request reads as absent whether or not the sweep has reached it.
// Deciding liveness in the engine, in the same statement that reads the row, is what stops a
// Go-side comparison racing a concurrent sweep.
//
// On SQL Server, the read takes the row with WITH (UPDLOCK, ROWLOCK) and holds it until the
// caller's transaction ends, so competing consumers of one handle queue at the read and find
// nothing once the winner commits rather than holding shared locks on the handle index against the
// winner's DELETE (#890). The other engines stay plain reads.
//
// The row that comes back is compared with both the endpoint and the hash it was asked for in Go.
// SQL Server pads for `=` under every collation, so a value with trailing spaces would find the
// row of the one without, and the column's collation cannot close that (reference/migrations.md,
// case handling).
//
// nil and an error are different answers. nil means there is no such request, which is a refusal
// the browser can act on; an error means the lookup could not be performed. Every failure below
// propagates instead of collapsing into nil, including rows.Err(), where a driver reports a fault
// it deferred to the result set.
func (d *Database) GetParkedRequestByEndpointAndHandleHash(ctx context.Context, tx *sql.Tx, endpoint, handleHash string,
	now time.Time) (*record.ParkedRequest, error) {

	if endpoint == "" {
		return nil, errs.New("can't get a parked request with an empty endpoint")
	}

	if handleHash == "" {
		return nil, errs.New("can't get a parked request with an empty handle hash")
	}

	parkedRequest, err := queryOne(ctx, d, tx, selectLiveParkedRequest.text(d.Dialect),
		[]any{endpoint, handleHash, now}, scanParkedRequest, "parked request")
	if err != nil {
		return nil, err
	}
	if parkedRequest == nil || parkedRequest.Endpoint != endpoint || parkedRequest.HandleHash != handleHash {
		return nil, nil
	}

	return parkedRequest, nil
}

// ClaimParkedRequest consumes one parked request, and reports whether THIS call deleted it. It
// is the one-winner claim that makes a handle single use, in the shape of MarkCodeAsUsed: a
// request is read and then claimed, and the caller may act on what it read only when the claim
// says it was the one that took it.
//
// A false return means no row was deleted, which is the request having been claimed by another
// call between this caller's read and this statement, or swept. The caller's job on false is to
// refuse as it would for an unknown handle.
//
// The count is exact on all four engines: a DELETE reports the rows it removed, not the rows it
// matched, so MySQL's changed-rows quirk does not reach it. On MySQL and PostgreSQL, two
// overlapping consumers both read the row and are serialised by the engine's row lock on the
// DELETE, where the second finds no row to remove. On SQL Server,
// GetParkedRequestByEndpointAndHandleHash already holds the row with WITH (UPDLOCK, ROWLOCK) so a
// second consumer waits at its read and finds nothing after the winner commits (#890); direct
// overlapping DELETEs still serialise on the DELETE's row lock. SQLite's single connection runs
// one transaction at a time.
func (d *Database) ClaimParkedRequest(ctx context.Context, tx *sql.Tx, parkedRequestID int64) (bool, error) {

	if parkedRequestID == 0 {
		return false, errs.New("can't claim the parked request with id 0")
	}

	result, err := d.ExecSQL(ctx, tx, claimParkedRequest.text(d.Dialect), parkedRequestID)
	if err != nil {
		return false, errs.Wrap(err, "unable to claim parked request")
	}

	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return false, errs.Wrap(err, "unable to get rows affected when claiming parked request")
	}

	return rowsAffected == 1, nil
}

// DeleteExpiredParkedRequests reaps on expires_at alone, across every endpoint. Every row it
// removes was already unusable, by the expires_at > now term the read carries; this is what stops
// the table growing rather than what makes a request expire.
func (d *Database) DeleteExpiredParkedRequests(ctx context.Context, tx *sql.Tx, now time.Time) error {

	_, err := d.ExecSQL(ctx, tx, deleteExpiredParkedRequests.text(d.Dialect), now)
	if err != nil {
		return errs.Wrap(err, "unable to delete expired parked requests")
	}

	return nil
}
