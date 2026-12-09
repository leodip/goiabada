// Package clientsecretrotation implements the staged rotation of admin-console-client's own
// client secret (#1033). It has no HTTP or CLI dependencies: it takes plain values, runs its
// writes inside RunInTransaction under admin-console-client's row lock, and emits audit events
// only after commit. No secret value, fingerprint or partial secret ever appears in its errors,
// outcomes or audit payloads.
package clientsecretrotation

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"fmt"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/clientauth"
	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
)

// ActorCommand names the CLI subcommand in audit event payloads, under the key `command`, matching
// recover and reencrypt.
const ActorCommand = "goiabada-authserver rotate-admin-console-secret"

// Database is the narrow persistence port required by the rotation operations.
type Database interface {
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
	GetClientByClientIdentifier(ctx context.Context, tx *sql.Tx, clientIdentifier string) (*record.Client, error)
	GetClientByIDForUpdate(ctx context.Context, tx *sql.Tx, clientID int64) (*record.Client, error)
	UpdateClient(ctx context.Context, tx *sql.Tx, client *record.Client) error
	CreateAdminConsoleSecretRotation(ctx context.Context, tx *sql.Tx, rotation *record.AdminConsoleSecretRotation) error
	GetAdminConsoleSecretRotationByClientID(ctx context.Context, tx *sql.Tx, clientID int64) (*record.AdminConsoleSecretRotation, error)
	GetAdminConsoleSecretRotationByClientIDForUpdate(ctx context.Context, tx *sql.Tx, clientID int64) (*record.AdminConsoleSecretRotation, error)
	DeleteAdminConsoleSecretRotationByClientID(ctx context.Context, tx *sql.Tx, clientID int64) error
}

// AuditLogger records committed rotation lifecycle events.
type AuditLogger interface {
	Log(ctx context.Context, auditEvent string, details map[string]interface{})
}

// RefusedError is an operator-actionable refusal (never carrying any secret value), as opposed to
// an unexpected database or cipher fault.
type RefusedError struct {
	Message string
}

func (e *RefusedError) Error() string { return e.Message }

func refused(format string, args ...any) error {
	return errs.WithStack(&RefusedError{Message: fmt.Sprintf(format, args...)})
}

// PrepareOutcome describes what Prepare did: either staged a new replacement secret, or found the
// exact same replacement secret already pending and resumed that rotation without overwriting its
// progress.
type PrepareOutcome struct {
	ClientID       int64
	AlreadyPending bool
	Rotation       *record.AdminConsoleSecretRotation
}

// StatusOutcome describes whether a rotation is pending for admin-console-client.
type StatusOutcome struct {
	ClientID int64
	Pending  bool
	Rotation *record.AdminConsoleSecretRotation
}

// CompleteOutcome describes a completed rotation.
type CompleteOutcome struct {
	ClientID int64
}

// CancelOutcome describes a cancelled rotation.
type CancelOutcome struct {
	ClientID int64
}

// Prepare stages replacementSecret as the one pending replacement secret for admin-console-client
// while keeping the current secret valid. Re-running Prepare with the same replacement secret is
// idempotent and preserves the pending rotation's timestamps and verification state; supplying a
// different replacement secret while a rotation is pending is refused.
func Prepare(ctx context.Context, database Database, auditLogger AuditLogger, dataCipher *encryption.DataCipher, replacementSecret string) (PrepareOutcome, error) {
	if dataCipher == nil {
		return PrepareOutcome{}, refused("a valid data encryption key (GOIABADA_AES_ENCRYPTION_KEY) is required to stage a replacement secret")
	}
	if err := clientauth.ValidateSecret(replacementSecret); err != nil {
		return PrepareOutcome{}, refused("invalid replacement secret: %s", err.Error())
	}

	clientID, err := lookupAdminConsoleClientID(ctx, database)
	if err != nil {
		return PrepareOutcome{}, err
	}

	var outcome PrepareOutcome
	err = database.RunInTransaction(ctx, func(tx *sql.Tx) error {
		outcome = PrepareOutcome{}

		client, txErr := database.GetClientByIDForUpdate(ctx, tx, clientID)
		if txErr != nil {
			return errs.Wrap(txErr, "unable to lock admin-console-client")
		}
		if client == nil {
			return refused("the database holds no %s client", builtin.AdminConsoleClientIdentifier)
		}
		if client.IsPublic || len(client.ClientSecretEncrypted) == 0 {
			return refused("%s is not configured as a confidential client with a stored secret", builtin.AdminConsoleClientIdentifier)
		}

		currentSecret, decErr := dataCipher.Decrypt(client.ClientSecretEncrypted)
		if decErr != nil {
			return refused("unable to decrypt %s's current client secret with the configured data encryption key(s); check GOIABADA_AES_ENCRYPTION_KEY before rotating", builtin.AdminConsoleClientIdentifier)
		}

		existing, rotErr := database.GetAdminConsoleSecretRotationByClientIDForUpdate(ctx, tx, client.ID)
		if rotErr != nil {
			return errs.Wrap(rotErr, "unable to read pending admin console client secret rotation")
		}

		if existing != nil {
			stagedSecret, stagedErr := dataCipher.Decrypt(existing.StagedSecretEncrypted)
			if stagedErr != nil {
				return refused("unable to decrypt the pending staged secret for %s with the configured data encryption key(s); check GOIABADA_AES_ENCRYPTION_KEY", builtin.AdminConsoleClientIdentifier)
			}
			if subtle.ConstantTimeCompare([]byte(stagedSecret), []byte(replacementSecret)) == 1 {
				outcome = PrepareOutcome{
					ClientID:       client.ID,
					AlreadyPending: true,
					Rotation:       existing,
				}
				return nil
			}
			return refused("an admin console client secret rotation is already pending for a different replacement secret (started at %s); complete or cancel it before starting another rotation",
				existing.StartedAt.UTC().Format(time.RFC3339))
		}

		if subtle.ConstantTimeCompare([]byte(currentSecret), []byte(replacementSecret)) == 1 {
			return refused("the replacement secret matches %s's current secret; supply a new secret to start a rotation",
				builtin.AdminConsoleClientIdentifier)
		}

		sealed, encErr := dataCipher.Encrypt(replacementSecret)
		if encErr != nil {
			return errs.Wrap(encErr, "unable to encrypt staged client secret")
		}

		rotation := &record.AdminConsoleSecretRotation{
			ClientID:              client.ID,
			StagedSecretEncrypted: sealed,
			StartedAt:             time.Now().UTC(),
		}
		if createErr := database.CreateAdminConsoleSecretRotation(ctx, tx, rotation); createErr != nil {
			return errs.Wrap(createErr, "unable to stage replacement client secret")
		}
		outcome = PrepareOutcome{
			ClientID:       client.ID,
			AlreadyPending: false,
			Rotation:       rotation,
		}
		return nil
	})
	if err != nil {
		return PrepareOutcome{}, err
	}

	if !outcome.AlreadyPending && auditLogger != nil {
		auditLogger.Log(ctx, audit.EventPreparedAdminConsoleClientSecretRotation, map[string]interface{}{
			"command":   ActorCommand,
			"client_id": outcome.ClientID,
		})
	}
	return outcome, nil
}

// Status reports whether a staged secret rotation is pending for admin-console-client.
func Status(ctx context.Context, database Database) (StatusOutcome, error) {
	clientID, err := lookupAdminConsoleClientID(ctx, database)
	if err != nil {
		return StatusOutcome{}, err
	}
	rotation, err := database.GetAdminConsoleSecretRotationByClientID(ctx, nil, clientID)
	if err != nil {
		return StatusOutcome{}, errs.Wrap(err, "unable to read admin console client secret rotation status")
	}
	return StatusOutcome{
		ClientID: clientID,
		Pending:  rotation != nil,
		Rotation: rotation,
	}, nil
}

// Complete promotes the staged secret to admin-console-client's active secret and retires the old
// secret. It refuses unless a fresh admin sign-in has succeeded with the staged secret and no
// console instance has authenticated with the current (old) secret since that sign-in.
func Complete(ctx context.Context, database Database, auditLogger AuditLogger, dataCipher *encryption.DataCipher) (CompleteOutcome, error) {
	if dataCipher == nil {
		return CompleteOutcome{}, refused("a valid data encryption key (GOIABADA_AES_ENCRYPTION_KEY) is required to complete the rotation")
	}

	clientID, err := lookupAdminConsoleClientID(ctx, database)
	if err != nil {
		return CompleteOutcome{}, err
	}

	var outcome CompleteOutcome
	err = database.RunInTransaction(ctx, func(tx *sql.Tx) error {
		outcome = CompleteOutcome{}

		client, txErr := database.GetClientByIDForUpdate(ctx, tx, clientID)
		if txErr != nil {
			return errs.Wrap(txErr, "unable to lock admin-console-client")
		}
		if client == nil {
			return refused("the database holds no %s client", builtin.AdminConsoleClientIdentifier)
		}
		if client.IsPublic {
			return refused("%s is configured as a public client and cannot complete a secret rotation", builtin.AdminConsoleClientIdentifier)
		}

		rotation, rotErr := database.GetAdminConsoleSecretRotationByClientIDForUpdate(ctx, tx, client.ID)
		if rotErr != nil {
			return errs.Wrap(rotErr, "unable to read pending admin console client secret rotation")
		}
		if rotation == nil {
			return refused("no admin console client secret rotation is pending")
		}

		if !rotation.StagedSignInVerifiedAt.Valid {
			return refused("cannot complete rotation: no fresh admin sign-in has succeeded with the staged secret yet; an existing browser session is not proof — update and restart every admin console instance, complete a fresh admin sign-in in a private browser window, and try again")
		}
		if rotation.CurrentUsedSinceStagedSignIn {
			lastUsed := "after the last fresh admin sign-in"
			if rotation.CurrentLastUsedAt.Valid {
				lastUsed = fmt.Sprintf("at %s, after the last fresh admin sign-in with the staged secret",
					rotation.CurrentLastUsedAt.Time.UTC().Format(time.RFC3339))
			}
			return refused("cannot complete rotation: an admin console instance authenticated with the current (old) secret %s; verify every admin console instance has switched to the new secret and restarted, complete a fresh admin sign-in again, and retry", lastUsed)
		}

		stagedSecret, decErr := dataCipher.Decrypt(rotation.StagedSecretEncrypted)
		if decErr != nil {
			return refused("unable to decrypt the pending staged secret with the configured data encryption key(s); check GOIABADA_AES_ENCRYPTION_KEY")
		}
		freshSealed, encErr := dataCipher.Encrypt(stagedSecret)
		if encErr != nil {
			return errs.Wrap(encErr, "unable to encrypt active client secret")
		}

		client.ClientSecretEncrypted = freshSealed
		if updErr := database.UpdateClient(ctx, tx, client); updErr != nil {
			return errs.Wrap(updErr, "unable to update admin-console-client secret")
		}
		if delErr := database.DeleteAdminConsoleSecretRotationByClientID(ctx, tx, client.ID); delErr != nil {
			return errs.Wrap(delErr, "unable to clear completed admin console client secret rotation")
		}
		outcome = CompleteOutcome{ClientID: client.ID}
		return nil
	})
	if err != nil {
		return CompleteOutcome{}, err
	}

	if auditLogger != nil {
		auditLogger.Log(ctx, audit.EventCompletedAdminConsoleClientSecretRotation, map[string]interface{}{
			"command":   ActorCommand,
			"client_id": outcome.ClientID,
		})
	}
	return outcome, nil
}

// Cancel discards the pending staged secret and keeps the current secret active. If any admin
// console instance has already authenticated with the staged secret, Cancel refuses until those
// instances move back to the old secret, a fresh admin sign-in succeeds with the current secret,
// and no instance authenticates with the staged secret afterwards.
func Cancel(ctx context.Context, database Database, auditLogger AuditLogger) (CancelOutcome, error) {
	clientID, err := lookupAdminConsoleClientID(ctx, database)
	if err != nil {
		return CancelOutcome{}, err
	}

	var outcome CancelOutcome
	err = database.RunInTransaction(ctx, func(tx *sql.Tx) error {
		outcome = CancelOutcome{}

		client, txErr := database.GetClientByIDForUpdate(ctx, tx, clientID)
		if txErr != nil {
			return errs.Wrap(txErr, "unable to lock admin-console-client")
		}
		if client == nil {
			return refused("the database holds no %s client", builtin.AdminConsoleClientIdentifier)
		}

		rotation, rotErr := database.GetAdminConsoleSecretRotationByClientIDForUpdate(ctx, tx, client.ID)
		if rotErr != nil {
			return errs.Wrap(rotErr, "unable to read pending admin console client secret rotation")
		}
		if rotation == nil {
			return refused("no admin console client secret rotation is pending")
		}

		if rotation.StagedLastUsedAt.Valid {
			if !rotation.CurrentSignInVerifiedAt.Valid {
				return refused("cannot cancel rotation: at least one admin console instance has used the staged secret (last used at %s); move every switched admin console instance back to the old secret, restart them, complete a fresh admin sign-in in a private browser window, and try again",
					rotation.StagedLastUsedAt.Time.UTC().Format(time.RFC3339))
			}
			if rotation.StagedUsedSinceCurrentSignIn {
				return refused("cannot cancel rotation: an admin console instance authenticated with the staged secret at %s, after the last fresh admin sign-in with the current (old) secret; make sure every admin console instance is back on the old secret and restarted, complete a fresh admin sign-in again, and retry",
					rotation.StagedLastUsedAt.Time.UTC().Format(time.RFC3339))
			}
		}

		if delErr := database.DeleteAdminConsoleSecretRotationByClientID(ctx, tx, client.ID); delErr != nil {
			return errs.Wrap(delErr, "unable to discard staged admin console client secret rotation")
		}
		outcome = CancelOutcome{ClientID: client.ID}
		return nil
	})
	if err != nil {
		return CancelOutcome{}, err
	}

	if auditLogger != nil {
		auditLogger.Log(ctx, audit.EventCancelledAdminConsoleClientSecretRotation, map[string]interface{}{
			"command":   ActorCommand,
			"client_id": outcome.ClientID,
		})
	}
	return outcome, nil
}

func lookupAdminConsoleClientID(ctx context.Context, database Database) (int64, error) {
	client, err := database.GetClientByClientIdentifier(ctx, nil, builtin.AdminConsoleClientIdentifier)
	if err != nil {
		return 0, errs.Wrap(err, "unable to read admin-console-client")
	}
	if client == nil {
		return 0, refused("the database holds no %s client", builtin.AdminConsoleClientIdentifier)
	}
	return client.ID, nil
}
