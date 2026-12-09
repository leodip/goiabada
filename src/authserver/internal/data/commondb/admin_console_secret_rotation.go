package commondb

import (
	"context"
	"database/sql"
	"time"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
)

// adminConsoleSecretRotationColumns is the admin_console_secret_rotations table as
// scanAdminConsoleSecretRotation reads it.
var adminConsoleSecretRotationColumns = columnList{
	sqlite: "id, created_at, updated_at, client_id, staged_secret_encrypted, started_at, " +
		"staged_last_used_at, staged_sign_in_verified_at, current_last_used_at, " +
		"current_sign_in_verified_at, current_used_since_staged_sign_in, staged_used_since_current_sign_in",
	mysql: "id, created_at, updated_at, client_id, staged_secret_encrypted, started_at, " +
		"staged_last_used_at, staged_sign_in_verified_at, current_last_used_at, " +
		"current_sign_in_verified_at, current_used_since_staged_sign_in, staged_used_since_current_sign_in",
	postgres: "id, created_at, updated_at, client_id, staged_secret_encrypted, started_at, " +
		"staged_last_used_at, staged_sign_in_verified_at, current_last_used_at, " +
		"current_sign_in_verified_at, current_used_since_staged_sign_in, staged_used_since_current_sign_in",
	mssql: "id, created_at, updated_at, client_id, staged_secret_encrypted, started_at, " +
		"staged_last_used_at, staged_sign_in_verified_at, current_last_used_at, " +
		"current_sign_in_verified_at, current_used_since_staged_sign_in, staged_used_since_current_sign_in",
}

func scanAdminConsoleSecretRotation(row rowScanner, r *record.AdminConsoleSecretRotation) error {
	return row.Scan(
		&r.ID,
		&r.CreatedAt,
		&r.UpdatedAt,
		&r.ClientID,
		&r.StagedSecretEncrypted,
		&r.StartedAt,
		&r.StagedLastUsedAt,
		&r.StagedSignInVerifiedAt,
		&r.CurrentLastUsedAt,
		&r.CurrentSignInVerifiedAt,
		&r.CurrentUsedSinceStagedSignIn,
		&r.StagedUsedSinceCurrentSignIn,
	)
}

var insertAdminConsoleSecretRotation = statement{
	sqlite: "INSERT INTO admin_console_secret_rotations (" +
		"created_at, updated_at, client_id, staged_secret_encrypted, started_at, " +
		"staged_last_used_at, staged_sign_in_verified_at, current_last_used_at, " +
		"current_sign_in_verified_at, current_used_since_staged_sign_in, staged_used_since_current_sign_in" +
		") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
	mysql: "INSERT INTO admin_console_secret_rotations (" +
		"created_at, updated_at, client_id, staged_secret_encrypted, started_at, " +
		"staged_last_used_at, staged_sign_in_verified_at, current_last_used_at, " +
		"current_sign_in_verified_at, current_used_since_staged_sign_in, staged_used_since_current_sign_in" +
		") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
	postgres: "INSERT INTO admin_console_secret_rotations (" +
		"created_at, updated_at, client_id, staged_secret_encrypted, started_at, " +
		"staged_last_used_at, staged_sign_in_verified_at, current_last_used_at, " +
		"current_sign_in_verified_at, current_used_since_staged_sign_in, staged_used_since_current_sign_in" +
		") VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING id",
	mssql: "INSERT INTO admin_console_secret_rotations (" +
		"created_at, updated_at, client_id, staged_secret_encrypted, started_at, " +
		"staged_last_used_at, staged_sign_in_verified_at, current_last_used_at, " +
		"current_sign_in_verified_at, current_used_since_staged_sign_in, staged_used_since_current_sign_in" +
		") OUTPUT INSERTED.id VALUES (@p1, @p2, @p3, @p4, @p5, @p6, @p7, @p8, @p9, @p10, @p11)",
}

var selectAdminConsoleSecretRotationByClientID = statement{
	sqlite:   "SELECT " + adminConsoleSecretRotationColumns.sqlite + " FROM admin_console_secret_rotations WHERE client_id = ?",
	mysql:    "SELECT " + adminConsoleSecretRotationColumns.mysql + " FROM admin_console_secret_rotations WHERE client_id = ?",
	postgres: "SELECT " + adminConsoleSecretRotationColumns.postgres + " FROM admin_console_secret_rotations WHERE client_id = $1",
	mssql:    "SELECT " + adminConsoleSecretRotationColumns.mssql + " FROM admin_console_secret_rotations WHERE client_id = @p1",
}

var selectAdminConsoleSecretRotationByClientIDForUpdate = statement{
	sqlite:   "SELECT " + adminConsoleSecretRotationColumns.sqlite + " FROM admin_console_secret_rotations WHERE client_id = ?",
	mysql:    "SELECT " + adminConsoleSecretRotationColumns.mysql + " FROM admin_console_secret_rotations WHERE client_id = ? FOR UPDATE",
	postgres: "SELECT " + adminConsoleSecretRotationColumns.postgres + " FROM admin_console_secret_rotations WHERE client_id = $1 FOR UPDATE",
	mssql:    "SELECT " + adminConsoleSecretRotationColumns.mssql + " FROM admin_console_secret_rotations WITH (UPDLOCK, ROWLOCK) WHERE client_id = @p1",
}

var selectAdminConsoleSecretRotationExistsByID = statement{
	sqlite:   "SELECT 1 FROM admin_console_secret_rotations WHERE id = ?",
	mysql:    "SELECT 1 FROM admin_console_secret_rotations WHERE id = ?",
	postgres: "SELECT 1 FROM admin_console_secret_rotations WHERE id = $1",
	mssql:    "SELECT 1 FROM admin_console_secret_rotations WHERE id = @p1",
}

var deleteAdminConsoleSecretRotationByClientID = statement{
	sqlite:   "DELETE FROM admin_console_secret_rotations WHERE client_id = ?",
	mysql:    "DELETE FROM admin_console_secret_rotations WHERE client_id = ?",
	postgres: "DELETE FROM admin_console_secret_rotations WHERE client_id = $1",
	mssql:    "DELETE FROM admin_console_secret_rotations WHERE client_id = @p1",
}

// Atomic usage updates for the four combinations of (usedStaged, verifiedFreshAdminSignIn).
// None of these statements touch staged_secret_encrypted, so they never race with the data-key
// re-encryption sweep.

var recordAdminConsoleSecretRotationCurrentUse = statement{
	sqlite: "UPDATE admin_console_secret_rotations SET updated_at = ?, current_last_used_at = ?, " +
		"current_used_since_staged_sign_in = CASE WHEN staged_sign_in_verified_at IS NOT NULL THEN 1 ELSE current_used_since_staged_sign_in END " +
		"WHERE id = ?",
	mysql: "UPDATE admin_console_secret_rotations SET updated_at = ?, current_last_used_at = ?, " +
		"current_used_since_staged_sign_in = CASE WHEN staged_sign_in_verified_at IS NOT NULL THEN 1 ELSE current_used_since_staged_sign_in END " +
		"WHERE id = ?",
	postgres: "UPDATE admin_console_secret_rotations SET updated_at = $1, current_last_used_at = $2, " +
		"current_used_since_staged_sign_in = CASE WHEN staged_sign_in_verified_at IS NOT NULL THEN true ELSE current_used_since_staged_sign_in END " +
		"WHERE id = $3",
	mssql: "UPDATE admin_console_secret_rotations SET updated_at = @p1, current_last_used_at = @p2, " +
		"current_used_since_staged_sign_in = CASE WHEN staged_sign_in_verified_at IS NOT NULL THEN 1 ELSE current_used_since_staged_sign_in END " +
		"WHERE id = @p3",
}

var recordAdminConsoleSecretRotationCurrentSignIn = statement{
	sqlite: "UPDATE admin_console_secret_rotations SET updated_at = ?, current_last_used_at = ?, " +
		"current_sign_in_verified_at = ?, staged_used_since_current_sign_in = 0, " +
		"current_used_since_staged_sign_in = CASE WHEN staged_sign_in_verified_at IS NOT NULL THEN 1 ELSE current_used_since_staged_sign_in END " +
		"WHERE id = ?",
	mysql: "UPDATE admin_console_secret_rotations SET updated_at = ?, current_last_used_at = ?, " +
		"current_sign_in_verified_at = ?, staged_used_since_current_sign_in = 0, " +
		"current_used_since_staged_sign_in = CASE WHEN staged_sign_in_verified_at IS NOT NULL THEN 1 ELSE current_used_since_staged_sign_in END " +
		"WHERE id = ?",
	postgres: "UPDATE admin_console_secret_rotations SET updated_at = $1, current_last_used_at = $2, " +
		"current_sign_in_verified_at = $3, staged_used_since_current_sign_in = false, " +
		"current_used_since_staged_sign_in = CASE WHEN staged_sign_in_verified_at IS NOT NULL THEN true ELSE current_used_since_staged_sign_in END " +
		"WHERE id = $4",
	mssql: "UPDATE admin_console_secret_rotations SET updated_at = @p1, current_last_used_at = @p2, " +
		"current_sign_in_verified_at = @p3, staged_used_since_current_sign_in = 0, " +
		"current_used_since_staged_sign_in = CASE WHEN staged_sign_in_verified_at IS NOT NULL THEN 1 ELSE current_used_since_staged_sign_in END " +
		"WHERE id = @p4",
}

var recordAdminConsoleSecretRotationStagedUse = statement{
	sqlite: "UPDATE admin_console_secret_rotations SET updated_at = ?, staged_last_used_at = ?, " +
		"staged_used_since_current_sign_in = 1 WHERE id = ?",
	mysql: "UPDATE admin_console_secret_rotations SET updated_at = ?, staged_last_used_at = ?, " +
		"staged_used_since_current_sign_in = 1 WHERE id = ?",
	postgres: "UPDATE admin_console_secret_rotations SET updated_at = $1, staged_last_used_at = $2, " +
		"staged_used_since_current_sign_in = true WHERE id = $3",
	mssql: "UPDATE admin_console_secret_rotations SET updated_at = @p1, staged_last_used_at = @p2, " +
		"staged_used_since_current_sign_in = 1 WHERE id = @p3",
}

var recordAdminConsoleSecretRotationStagedSignIn = statement{
	sqlite: "UPDATE admin_console_secret_rotations SET updated_at = ?, staged_last_used_at = ?, " +
		"staged_sign_in_verified_at = ?, current_used_since_staged_sign_in = 0, " +
		"staged_used_since_current_sign_in = 1 WHERE id = ?",
	mysql: "UPDATE admin_console_secret_rotations SET updated_at = ?, staged_last_used_at = ?, " +
		"staged_sign_in_verified_at = ?, current_used_since_staged_sign_in = 0, " +
		"staged_used_since_current_sign_in = 1 WHERE id = ?",
	postgres: "UPDATE admin_console_secret_rotations SET updated_at = $1, staged_last_used_at = $2, " +
		"staged_sign_in_verified_at = $3, current_used_since_staged_sign_in = false, " +
		"staged_used_since_current_sign_in = true WHERE id = $4",
	mssql: "UPDATE admin_console_secret_rotations SET updated_at = @p1, staged_last_used_at = @p2, " +
		"staged_sign_in_verified_at = @p3, current_used_since_staged_sign_in = 0, " +
		"staged_used_since_current_sign_in = 1 WHERE id = @p4",
}

func (d *Database) CreateAdminConsoleSecretRotation(ctx context.Context, tx *sql.Tx, rotation *record.AdminConsoleSecretRotation) error {
	if rotation == nil {
		return errs.New("can't create a nil admin console secret rotation")
	}
	if rotation.ClientID == 0 {
		return errs.New("can't create an admin console secret rotation with client_id 0")
	}
	if len(rotation.StagedSecretEncrypted) == 0 {
		return errs.New("can't create an admin console secret rotation with an empty staged secret")
	}

	now := time.Now().UTC()
	originalCreatedAt := rotation.CreatedAt
	originalUpdatedAt := rotation.UpdatedAt
	originalStartedAt := rotation.StartedAt
	rotation.CreatedAt = sql.NullTime{Time: now, Valid: true}
	rotation.UpdatedAt = sql.NullTime{Time: now, Valid: true}
	if rotation.StartedAt.IsZero() {
		rotation.StartedAt = now
	}

	id, err := d.insert(ctx, tx, insertAdminConsoleSecretRotation, "admin console secret rotation",
		rotation.CreatedAt, rotation.UpdatedAt, rotation.ClientID, rotation.StagedSecretEncrypted,
		rotation.StartedAt, rotation.StagedLastUsedAt, rotation.StagedSignInVerifiedAt,
		rotation.CurrentLastUsedAt, rotation.CurrentSignInVerifiedAt,
		rotation.CurrentUsedSinceStagedSignIn, rotation.StagedUsedSinceCurrentSignIn)
	if err != nil {
		rotation.CreatedAt = originalCreatedAt
		rotation.UpdatedAt = originalUpdatedAt
		rotation.StartedAt = originalStartedAt
		return err
	}

	rotation.ID = id
	return nil
}

func (d *Database) GetAdminConsoleSecretRotationByClientID(ctx context.Context, tx *sql.Tx, clientID int64) (*record.AdminConsoleSecretRotation, error) {
	if clientID == 0 {
		return nil, errs.New("can't get an admin console secret rotation with client_id 0")
	}
	return queryOne(ctx, d, tx, selectAdminConsoleSecretRotationByClientID.text(d.Dialect),
		[]any{clientID}, scanAdminConsoleSecretRotation, "admin console secret rotation")
}

func (d *Database) GetAdminConsoleSecretRotationByClientIDForUpdate(ctx context.Context, tx *sql.Tx, clientID int64) (*record.AdminConsoleSecretRotation, error) {
	if tx == nil {
		return nil, errs.New("locking an admin console secret rotation row requires a transaction")
	}
	if clientID == 0 {
		return nil, errs.New("can't lock an admin console secret rotation with client_id 0")
	}
	return queryOne(ctx, d, tx, selectAdminConsoleSecretRotationByClientIDForUpdate.text(d.Dialect),
		[]any{clientID}, scanAdminConsoleSecretRotation, "admin console secret rotation")
}

func (d *Database) DeleteAdminConsoleSecretRotationByClientID(ctx context.Context, tx *sql.Tx, clientID int64) error {
	if clientID == 0 {
		return errs.New("can't delete an admin console secret rotation with client_id 0")
	}
	_, err := d.ExecSQL(ctx, tx, deleteAdminConsoleSecretRotationByClientID.text(d.Dialect), clientID)
	if err != nil {
		return errs.Wrap(err, "unable to delete admin console secret rotation")
	}
	return nil
}

func (d *Database) RecordAdminConsoleSecretRotationUsage(ctx context.Context, tx *sql.Tx, rotationID int64,
	usedStaged bool, verifiedFreshAdminSignIn bool, at time.Time) (bool, error) {
	if rotationID == 0 {
		return false, errs.New("can't record admin console secret rotation usage with id 0")
	}
	ts := at.UTC()
	var (
		res sql.Result
		err error
	)
	switch {
	case usedStaged && verifiedFreshAdminSignIn:
		res, err = d.ExecSQL(ctx, tx, recordAdminConsoleSecretRotationStagedSignIn.text(d.Dialect), ts, ts, ts, rotationID)
	case usedStaged:
		res, err = d.ExecSQL(ctx, tx, recordAdminConsoleSecretRotationStagedUse.text(d.Dialect), ts, ts, rotationID)
	case verifiedFreshAdminSignIn:
		res, err = d.ExecSQL(ctx, tx, recordAdminConsoleSecretRotationCurrentSignIn.text(d.Dialect), ts, ts, ts, rotationID)
	default:
		res, err = d.ExecSQL(ctx, tx, recordAdminConsoleSecretRotationCurrentUse.text(d.Dialect), ts, ts, rotationID)
	}
	if err != nil {
		return false, errs.Wrap(err, "unable to record admin console secret rotation usage")
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, errs.Wrap(err, "unable to read affected rows for admin console secret rotation usage")
	}
	if affected > 0 {
		return true, nil
	}

	// MySQL reports rows CHANGED rather than MATCHED, so two concurrent requests stamping the
	// same microsecond write byte-identical values and answer zero rows affected even while the
	// rotation row is still active (see TouchBrowserSession). Confirm absence by primary key
	// before reporting that the rotation ended.
	rows, queryErr := d.QuerySQL(ctx, tx, selectAdminConsoleSecretRotationExistsByID.text(d.Dialect), rotationID)
	if queryErr != nil {
		return false, errs.Wrap(queryErr, "unable to confirm admin console secret rotation after usage update")
	}
	defer func() { _ = rows.Close() }()
	exists := rows.Next()
	if rowsErr := rows.Err(); rowsErr != nil {
		return false, errs.Wrap(rowsErr, "unable to read admin console secret rotation confirmation")
	}
	return exists, nil
}
