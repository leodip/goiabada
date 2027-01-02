package commondb

import (
	"context"
	"database/sql"

	"github.com/leodip/goiabada/core/errs"
)

// queryOne runs a read of one record and scans its first row, answering nil when there is none.
// noun reaches the scan failure's message, "unable to scan <noun>".
//
// rows.Err() is checked when no row came back, because a driver may report a failed query through
// the result set rather than from the call, and every getter here reports a missing row as
// (nil, nil): without the check a failed read would read as an absence. See QuerySQL. When a row did
// come back, the result is read to its end first, since a failure can follow a row: dropped there, a
// transaction the engine had aborted would carry on and fail on its next statement with another
// error, which nothing reruns.
func queryOne[T any](ctx context.Context, d *Database, tx *sql.Tx, query string, args []any,
	scan func(rowScanner, *T) error, noun string) (*T, error) {

	return rerunningVictim(ctx, d, tx, func() (*T, error) {
		return queryOneOnce(ctx, d, tx, query, args, scan, noun)
	})
}

func queryOneOnce[T any](ctx context.Context, d *Database, tx *sql.Tx, query string, args []any,
	scan func(rowScanner, *T) error, noun string) (*T, error) {

	rows, err := d.QuerySQL(ctx, tx, query, args...)
	if err != nil {
		return nil, errs.Wrap(err, "unable to query database")
	}
	defer func() { _ = rows.Close() }()

	if rows.Next() {
		var record T
		if err := scan(rows, &record); err != nil {
			return nil, errs.Wrap(err, "unable to scan "+noun)
		}
		for rows.Next() { // to the end of the result, where a failure after the row arrives
		}
		if err := rows.Err(); err != nil {
			return nil, errs.Wrap(err, "unable to read query results")
		}
		return &record, nil
	}
	if err := rows.Err(); err != nil {
		return nil, errs.Wrap(err, "unable to read query results")
	}

	return nil, nil
}

// queryAll runs a read of any number of records and scans every row, appending to into, which is
// how a read issued once per batch of ids gathers its batches. It answers into unchanged, nil
// included, when no row comes back.
func queryAll[T any](ctx context.Context, d *Database, tx *sql.Tx, into []T, query string, args []any,
	scan func(rowScanner, *T) error, noun string) ([]T, error) {

	// Each run starts from into as the caller gave it, so the rows an aborted read had already
	// returned are not kept.
	return rerunningVictim(ctx, d, tx, func() ([]T, error) {
		return queryAllOnce(ctx, d, tx, into, query, args, scan, noun)
	})
}

func queryAllOnce[T any](ctx context.Context, d *Database, tx *sql.Tx, into []T, query string, args []any,
	scan func(rowScanner, *T) error, noun string) ([]T, error) {

	rows, err := d.QuerySQL(ctx, tx, query, args...)
	if err != nil {
		return nil, errs.Wrap(err, "unable to query database")
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var record T
		if err := scan(rows, &record); err != nil {
			return nil, errs.Wrap(err, "unable to scan "+noun)
		}
		into = append(into, record)
	}

	if err := rows.Err(); err != nil {
		return nil, errs.Wrap(err, "unable to read query results")
	}

	return into, nil
}

// scanString reads a record that is one text column, such as an identifier read to compare it in Go.
func scanString(row rowScanner, value *string) error { return row.Scan(value) }

// scanNullInt64 reads a record that is one whole number or NULL, such as a link that may be unset.
func scanNullInt64(row rowScanner, value *sql.NullInt64) error { return row.Scan(value) }
