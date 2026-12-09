package record

import (
	"database/sql"
	"time"
)

// AdminConsoleSecretRotation holds the one pending staged rotation of admin-console-client's
// client secret (#1033). At most one row exists for admin-console-client (enforced by a unique
// index on client_id); it is created when a replacement secret is prepared and deleted when the
// rotation is completed or cancelled.
type AdminConsoleSecretRotation struct {
	ID                           int64        `db:"id" fieldtag:"pk"`
	CreatedAt                    sql.NullTime `db:"created_at" fieldtag:"dont-update"`
	UpdatedAt                    sql.NullTime `db:"updated_at"`
	ClientID                     int64        `db:"client_id"`
	StagedSecretEncrypted        []byte       `db:"staged_secret_encrypted"`
	StartedAt                    time.Time    `db:"started_at"`
	StagedLastUsedAt             sql.NullTime `db:"staged_last_used_at"`
	StagedSignInVerifiedAt       sql.NullTime `db:"staged_sign_in_verified_at"`
	CurrentLastUsedAt            sql.NullTime `db:"current_last_used_at"`
	CurrentSignInVerifiedAt      sql.NullTime `db:"current_sign_in_verified_at"`
	CurrentUsedSinceStagedSignIn bool         `db:"current_used_since_staged_sign_in"`
	StagedUsedSinceCurrentSignIn bool         `db:"staged_used_since_current_sign_in"`
}

// CanComplete reports whether the pending rotation has observed a fresh admin sign-in using the
// staged secret and no subsequent authentication using the current (old) secret.
func (r *AdminConsoleSecretRotation) CanComplete() bool {
	if r == nil {
		return false
	}
	return r.StagedSignInVerifiedAt.Valid && !r.CurrentUsedSinceStagedSignIn
}

// CanCancel reports whether discarding the staged secret is safe: either no instance has ever
// authenticated with the staged secret, or a fresh admin sign-in using the current (old) secret
// succeeded after the last authentication with the staged secret.
func (r *AdminConsoleSecretRotation) CanCancel() bool {
	if r == nil {
		return false
	}
	if !r.StagedLastUsedAt.Valid {
		return true
	}
	return r.CurrentSignInVerifiedAt.Valid && !r.StagedUsedSinceCurrentSignIn
}
