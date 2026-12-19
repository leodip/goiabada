package commondb

import (
	"context"
	"database/sql"
	"time"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
)

// A user's recovery codes (#257 decisions 2 and 3): one row per code of the user's current set,
// holding the code's SHA-256 in lowercase hex, never the code. A row is inserted with its set and
// deleted with it; the one write between is stamping used_at, once. There is no record type: no
// caller reads a row back, only whether a code was claimed, whether one exists and how many are
// left.

var deleteUserRecoveryCodes = statement{
	sqlite:   "DELETE FROM user_recovery_codes WHERE user_id = ?",
	mysql:    "DELETE FROM user_recovery_codes WHERE user_id = ?",
	postgres: "DELETE FROM user_recovery_codes WHERE user_id = $1",
	mssql:    "DELETE FROM user_recovery_codes WHERE user_id = @p1",
}

var insertUserRecoveryCode = statement{
	sqlite:   "INSERT INTO user_recovery_codes (user_id, code_hash, created_at) VALUES (?, ?, ?)",
	mysql:    "INSERT INTO user_recovery_codes (user_id, code_hash, created_at) VALUES (?, ?, ?)",
	postgres: "INSERT INTO user_recovery_codes (user_id, code_hash, created_at) VALUES ($1, $2, $3)",
	mssql:    "INSERT INTO user_recovery_codes (user_id, code_hash, created_at) VALUES (@p1, @p2, @p3)",
}

// tryUseUserRecoveryCode is TryUseUserRecoveryCode's claim: used_at IS NULL in the predicate is
// what makes it once.
var tryUseUserRecoveryCode = statement{
	sqlite:   "UPDATE user_recovery_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at IS NULL",
	mysql:    "UPDATE user_recovery_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at IS NULL",
	postgres: "UPDATE user_recovery_codes SET used_at = $1 WHERE user_id = $2 AND code_hash = $3 AND used_at IS NULL",
	mssql:    "UPDATE user_recovery_codes SET used_at = @p1 WHERE user_id = @p2 AND code_hash = @p3 AND used_at IS NULL",
}

var countUnusedUserRecoveryCodes = statement{
	sqlite:   "SELECT COUNT(*) FROM user_recovery_codes WHERE user_id = ? AND used_at IS NULL",
	mysql:    "SELECT COUNT(*) FROM user_recovery_codes WHERE user_id = ? AND used_at IS NULL",
	postgres: "SELECT COUNT(*) FROM user_recovery_codes WHERE user_id = $1 AND used_at IS NULL",
	mssql:    "SELECT COUNT(*) FROM user_recovery_codes WHERE user_id = @p1 AND used_at IS NULL",
}

// countUserRecoveryCodesWithHash is UserRecoveryCodeExists's read, which the unique index on the
// pair answers.
var countUserRecoveryCodesWithHash = statement{
	sqlite:   "SELECT COUNT(*) FROM user_recovery_codes WHERE user_id = ? AND code_hash = ?",
	mysql:    "SELECT COUNT(*) FROM user_recovery_codes WHERE user_id = ? AND code_hash = ?",
	postgres: "SELECT COUNT(*) FROM user_recovery_codes WHERE user_id = $1 AND code_hash = $2",
	mssql:    "SELECT COUNT(*) FROM user_recovery_codes WHERE user_id = @p1 AND code_hash = @p2",
}

// ReplaceUserRecoveryCodes deletes the user's set, used codes and unused alike, and inserts one
// unused row per hash. The transaction is required rather than optional: autocommitted, a failure
// between the deletion and the last insert would leave the user with part of a set, or none, and a
// set is shown once. An empty hash is refused before anything is written, since it can only be a
// caller that hashed nothing, and a row holding it would be claimed by one.
func (d *Database) ReplaceUserRecoveryCodes(ctx context.Context, tx *sql.Tx, userID int64, codeHashes []string) error {

	if tx == nil {
		return errs.New("replacing a user's recovery codes requires a transaction: autocommitted, a failure part way through leaves part of a set")
	}

	if userID == 0 {
		return errs.New("can't replace the recovery codes of a user with id 0")
	}

	for _, codeHash := range codeHashes {
		if codeHash == "" {
			return errs.New("can't store a recovery code with an empty hash")
		}
	}

	if _, err := d.DeleteUserRecoveryCodes(ctx, tx, userID); err != nil {
		return err
	}

	createdAt := time.Now().UTC()
	for _, codeHash := range codeHashes {
		if _, err := d.ExecSQL(ctx, tx, insertUserRecoveryCode.text(d.Dialect), userID, codeHash, createdAt); err != nil {
			return errs.Wrap(err, "unable to insert a recovery code")
		}
	}

	return nil
}

// DeleteUserRecoveryCodes reports whether a set was deleted, including a fully spent set.
func (d *Database) DeleteUserRecoveryCodes(ctx context.Context, tx *sql.Tx, userID int64) (bool, error) {
	result, err := d.ExecSQL(ctx, tx, deleteUserRecoveryCodes.text(d.Dialect), userID)
	if err != nil {
		return false, errs.Wrap(err, "unable to delete the user's recovery codes")
	}
	n, err := result.RowsAffected()
	if err != nil {
		return false, errs.Wrap(err, "unable to count deleted recovery codes")
	}
	return n > 0, nil
}

// TryUseUserRecoveryCode stamps used_at on the user's unused code with this hash, and reports
// whether this call did. Compare-and-set for the reason TryConsumeUserOTPStep is: a read and then an
// unconditional write lets two submissions of one code both pass.
//
// rowsAffected == 1 means this call transitioned the row on all four engines: the predicate requires
// used_at to be NULL and the SET writes a time, so the row always changes and MySQL's changed-rows
// accounting agrees with matched rows. The unique index on the pair means at most one row matches.
//
// An empty hash or a zero user id is an error rather than a benign false, as for
// TryConsumeForgotPasswordCode: either can only be a caller bug.
func (d *Database) TryUseUserRecoveryCode(ctx context.Context, tx *sql.Tx, userID int64, codeHash string) (bool, error) {

	if userID == 0 {
		return false, errs.New("can't use a recovery code of a user with id 0")
	}
	if codeHash == "" {
		return false, errs.New("can't use a recovery code with an empty hash")
	}

	result, err := d.ExecSQL(ctx, tx, tryUseUserRecoveryCode.text(d.Dialect), time.Now().UTC(), userID, codeHash)
	if err != nil {
		return false, errs.Wrap(err, "unable to use a recovery code")
	}

	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return false, errs.Wrap(err, "unable to get rows affected when using a recovery code")
	}

	return rowsAffected == 1, nil
}

// CountUnusedUserRecoveryCodes is how many of the user's codes have no used_at.
func (d *Database) CountUnusedUserRecoveryCodes(ctx context.Context, tx *sql.Tx, userID int64) (int, error) {

	return d.countRecoveryCodes(ctx, tx, userID, countUnusedUserRecoveryCodes)
}

func (d *Database) countRecoveryCodes(ctx context.Context, tx *sql.Tx, userID int64, stmt statement) (int, error) {
	count, err := queryOne(ctx, d, tx, stmt.text(d.Dialect), []any{userID},
		func(row rowScanner, n *int) error { return row.Scan(n) }, "recovery code count")
	if err != nil {
		return 0, err
	}
	if count == nil {
		return 0, errs.New("the recovery code count returned no row")
	}

	return *count, nil
}

// UserRecoveryCodeExists reports whether the user's set holds a code with this hash, used or not.
// The sign-in asks it only after TryUseUserRecoveryCode refused the code, to tell a used code of
// the current set, which it audits as a replay, from a code no set of the user's holds (#257
// decision 10). An empty hash or a zero user id is an error, as for TryUseUserRecoveryCode.
func (d *Database) UserRecoveryCodeExists(ctx context.Context, tx *sql.Tx, userID int64, codeHash string) (bool, error) {

	if userID == 0 {
		return false, errs.New("can't look up a recovery code of a user with id 0")
	}
	if codeHash == "" {
		return false, errs.New("can't look up a recovery code with an empty hash")
	}

	count, err := queryOne(ctx, d, tx, countUserRecoveryCodesWithHash.text(d.Dialect), []any{userID, codeHash},
		func(row rowScanner, n *int) error { return row.Scan(n) }, "recovery code lookup")
	if err != nil {
		return false, err
	}
	if count == nil {
		return false, errs.New("the recovery code lookup returned no row")
	}

	return *count > 0, nil
}

var countUserRecoveryCodes = statement{
	sqlite:   "SELECT COUNT(*) FROM user_recovery_codes WHERE user_id = ?",
	mysql:    "SELECT COUNT(*) FROM user_recovery_codes WHERE user_id = ?",
	postgres: "SELECT COUNT(*) FROM user_recovery_codes WHERE user_id = $1",
	mssql:    "SELECT COUNT(*) FROM user_recovery_codes WHERE user_id = @p1",
}

var advanceRecoveryFailures = statement{
	sqlite:   "UPDATE users SET recovery_code_consecutive_failures = recovery_code_consecutive_failures + 1 WHERE id = ? AND recovery_code_consecutive_failures < ?",
	mysql:    "UPDATE users SET recovery_code_consecutive_failures = recovery_code_consecutive_failures + 1 WHERE id = ? AND recovery_code_consecutive_failures < ?",
	postgres: "UPDATE users SET recovery_code_consecutive_failures = recovery_code_consecutive_failures + 1 WHERE id = $1 AND recovery_code_consecutive_failures < $2",
	mssql:    "UPDATE users SET recovery_code_consecutive_failures = recovery_code_consecutive_failures + 1 WHERE id = @p1 AND recovery_code_consecutive_failures < @p2",
}

var disableRecoveryCodes = statement{
	sqlite:   "UPDATE users SET recovery_code_consecutive_failures = ? WHERE id = ? AND recovery_code_consecutive_failures = ?",
	mysql:    "UPDATE users SET recovery_code_consecutive_failures = ? WHERE id = ? AND recovery_code_consecutive_failures = ?",
	postgres: "UPDATE users SET recovery_code_consecutive_failures = $1 WHERE id = $2 AND recovery_code_consecutive_failures = $3",
	mssql:    "UPDATE users SET recovery_code_consecutive_failures = @p1 WHERE id = @p2 AND recovery_code_consecutive_failures = @p3",
}

var clearRecoveryFailures = statement{
	sqlite:   "UPDATE users SET recovery_code_consecutive_failures = 0 WHERE id = ?",
	mysql:    "UPDATE users SET recovery_code_consecutive_failures = 0 WHERE id = ?",
	postgres: "UPDATE users SET recovery_code_consecutive_failures = 0 WHERE id = $1",
	mssql:    "UPDATE users SET recovery_code_consecutive_failures = 0 WHERE id = @p1",
}

// CountUserRecoveryCodes includes used codes so an exhausted set differs from a deleted set.
func (d *Database) CountUserRecoveryCodes(ctx context.Context, tx *sql.Tx, userID int64) (int, error) {
	return d.countRecoveryCodes(ctx, tx, userID, countUserRecoveryCodes)
}

// IncrementUserRecoveryCodeConsecutiveFailures reports only the final increment. The verifier
// holds the user's row across the claim, replay lookup and both conditional writes.
func (d *Database) IncrementUserRecoveryCodeConsecutiveFailures(ctx context.Context, tx *sql.Tx, userID int64) (bool, error) {
	if tx == nil || userID == 0 {
		return false, errs.New("incrementing recovery code failures requires a user and transaction")
	}
	const limit = record.RecoveryCodeConsecutiveFailureLimit
	advanced, err := d.casUserConsecutiveFailures(ctx, tx, advanceRecoveryFailures, userID, limit-1)
	if err != nil || advanced {
		return false, err
	}
	return d.casUserConsecutiveFailures(ctx, tx, disableRecoveryCodes, limit, userID, limit-1)
}

// ClearUserRecoveryCodeConsecutiveFailures commits with a successful claim or change of set.
func (d *Database) ClearUserRecoveryCodeConsecutiveFailures(ctx context.Context, tx *sql.Tx, userID int64) error {
	if tx == nil || userID == 0 {
		return errs.New("clearing recovery code failures requires a user and transaction")
	}
	_, err := d.ExecSQL(ctx, tx, clearRecoveryFailures.text(d.Dialect), userID)
	if err != nil {
		return errs.Wrap(err, "unable to clear recovery code failures")
	}
	return nil
}
