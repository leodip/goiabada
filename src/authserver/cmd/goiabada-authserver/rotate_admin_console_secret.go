package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"io"
	"log/slog"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/clientsecretrotation"
	"github.com/leodip/goiabada/authserver/internal/config"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/middleware"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
)

const rotateAdminConsoleUsage = `usage:
  goiabada-authserver rotate-admin-console-secret prepare (--from-config | --secret-stdin) [--db-* flags]
  goiabada-authserver rotate-admin-console-secret status [--db-* flags]
  goiabada-authserver rotate-admin-console-secret complete [--db-* flags]
  goiabada-authserver rotate-admin-console-secret cancel [--db-* flags]

rotate-admin-console-secret manages a staged rotation of admin-console-client's client secret
without locking administrators out:

  prepare   stage one replacement secret while keeping the current secret valid. Re-running
            prepare with the same replacement secret resumes the pending rotation; supplying a
            different secret while one is pending is refused.
              --from-config    read the replacement secret from GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET
              --secret-stdin   read the replacement secret from the first line of stdin
  status    report whether a rotation is pending, when each secret was last used, and whether
            completing or cancelling is currently allowed.
  complete  promote the staged secret to the only active secret and retire the old secret.
            Refused until a fresh administrator sign-in has succeeded with the staged secret
            and no console instance has authenticated with the old secret since.
  cancel    discard the staged secret and keep the current secret active. If any console
            instance has already used the staged secret, refused until those instances move back
            to the old secret and a fresh administrator sign-in succeeds with the old secret.

No secret value is ever printed to stdout, stderr, logs or audit events. A database whose schema
is not the one this binary carries is refused.

Connection details come from the GOIABADA_DB_* environment variables or the --db-* flags, given
before or after rotate-admin-console-secret. A flag after the command overrides the same flag
before it. Every other flag goes before rotate-admin-console-secret.

On MySQL, PostgreSQL and SQL Server, rotate-admin-console-secret reads --db-create and
GOIABADA_DB_CREATE as false, so a missing database is refused. SQLite follows its DSN.`

type rotateAdminConsoleSecretAction string

const (
	rotateActionPrepare  rotateAdminConsoleSecretAction = "prepare"
	rotateActionStatus   rotateAdminConsoleSecretAction = "status"
	rotateActionComplete rotateAdminConsoleSecretAction = "complete"
	rotateActionCancel   rotateAdminConsoleSecretAction = "cancel"
)

type rotateAdminConsoleSecretInvocation struct {
	database          config.DatabaseConfig
	action            rotateAdminConsoleSecretAction
	fromConfig        bool
	secretStdin       bool
	replacementSecret string
	help              bool
}

func parseRotateAdminConsoleSecretArgs(args []string, db config.DatabaseConfig) (rotateAdminConsoleSecretInvocation, error) {
	var inv rotateAdminConsoleSecretInvocation
	fs := flag.NewFlagSet("rotate-admin-console-secret", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	config.RegisterDatabaseFlags(fs, &db)
	fs.BoolVar(&inv.fromConfig, "from-config", false, "read replacement secret from GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET")
	fs.BoolVar(&inv.secretStdin, "secret-stdin", false, "read replacement secret from the first line of stdin")

	opts := flagWalkOptions{
		noValueSwitches: map[string]bool{
			"from-config":  true,
			"secret-stdin": true,
		},
		hideUnrecognizedFlags: true,
	}
	positionals, help, err := walkFlagTokensWithOptions(fs, "rotate-admin-console-secret",
		"only the --db-* flags and --from-config or --secret-stdin (with prepare) can follow rotate-admin-console-secret", args, opts)
	if err != nil {
		return rotateAdminConsoleSecretInvocation{}, err
	}
	if help {
		inv.database = db
		inv.help = true
		return inv, nil
	}
	if err := config.CheckDatabaseFlags(fs, &db); err != nil {
		return rotateAdminConsoleSecretInvocation{}, err
	}
	inv.database = db

	if len(positionals) == 0 {
		return rotateAdminConsoleSecretInvocation{}, errs.New("rotate-admin-console-secret requires an action: prepare, status, complete or cancel")
	}
	if len(positionals) > 1 {
		return rotateAdminConsoleSecretInvocation{}, errs.Errorf("unexpected extra argument at position %d after rotate-admin-console-secret", positionals[1].pos)
	}

	switch rotateAdminConsoleSecretAction(positionals[0].value) {
	case rotateActionPrepare:
		inv.action = rotateActionPrepare
		if inv.fromConfig && inv.secretStdin {
			return rotateAdminConsoleSecretInvocation{}, errs.New("--from-config and --secret-stdin cannot both be set")
		}
		if !inv.fromConfig && !inv.secretStdin {
			return rotateAdminConsoleSecretInvocation{}, errs.New("prepare requires either --from-config or --secret-stdin")
		}
	case rotateActionStatus, rotateActionComplete, rotateActionCancel:
		inv.action = rotateAdminConsoleSecretAction(positionals[0].value)
		if inv.fromConfig || inv.secretStdin {
			return rotateAdminConsoleSecretInvocation{}, errs.Errorf("--from-config and --secret-stdin are only valid with prepare, not %s", inv.action)
		}
	default:
		// Do not echo the unrecognized argument in case a secret was typed by mistake.
		return rotateAdminConsoleSecretInvocation{}, errs.Errorf("unrecognized action at position %d after rotate-admin-console-secret: expected prepare, status, complete or cancel", positionals[0].pos)
	}

	return inv, nil
}

func readRotateAdminConsoleSecretCommand(args []string, base config.DatabaseConfig, configuredSecret string, stdin io.Reader, stderr io.Writer) (rotateAdminConsoleSecretInvocation, bool) {
	inv, err := parseRotateAdminConsoleSecretArgs(args, base)
	if err != nil {
		outf(stderr, "%v\n\n%s\n", err, rotateAdminConsoleUsage)
		return rotateAdminConsoleSecretInvocation{}, false
	}
	if inv.help {
		return inv, true
	}
	if tlsErr := config.CheckDatabaseTLS(&inv.database); tlsErr != nil {
		outf(stderr, "%v\n", tlsErr)
		return rotateAdminConsoleSecretInvocation{}, false
	}
	if inv.action == rotateActionPrepare {
		if inv.secretStdin {
			secret, err := readSecretLine(stdin)
			if err != nil {
				outf(stderr, "%v\n", err)
				return rotateAdminConsoleSecretInvocation{}, false
			}
			inv.replacementSecret = secret
		} else if inv.fromConfig {
			if configuredSecret == "" {
				outf(stderr, "--from-config requires GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET to be set\n")
				return rotateAdminConsoleSecretInvocation{}, false
			}
			inv.replacementSecret = configuredSecret
		}
	}
	return inv, true
}

// readSecretLine reads the first line of r as the replacement client secret, without its line
// ending, and never echoes what was read.
func readSecretLine(r io.Reader) (string, error) {
	scanner := bufio.NewScanner(r)
	if !scanner.Scan() {
		if err := scanner.Err(); err != nil {
			return "", errs.Wrap(err, "unable to read the replacement secret from stdin")
		}
		return "", errs.New("--secret-stdin read nothing: provide the replacement secret on the first line of stdin")
	}
	if scanner.Text() == "" {
		return "", errs.New("--secret-stdin read an empty line: provide the replacement secret on the first line of stdin")
	}
	return scanner.Text(), nil
}

func runRotateAdminConsoleSecretCommand(inv rotateAdminConsoleSecretInvocation, open recoverDatabaseOpener,
	dataKey recoverDataKey, stdout, stderr io.Writer) int {
	if inv.help {
		outf(stdout, "%s\n", rotateAdminConsoleUsage)
		return migrateExitOK
	}

	needsCipher := inv.action == rotateActionPrepare || inv.action == rotateActionComplete
	if needsCipher && (dataKey.err != nil || dataKey.cipher == nil) {
		if dataKey.err != nil {
			outf(stderr, "refusing to rotate admin console client secret: %v\n", dataKey.err)
		} else {
			outf(stderr, "refusing to rotate admin console client secret: GOIABADA_AES_ENCRYPTION_KEY is required\n")
		}
		return migrateExitError
	}

	ctx := context.Background()
	if dialect, dialectErr := data.ParseDialect(inv.database.Type); dialectErr == nil && dialect != data.SQLite {
		slog.InfoContext(ctx, "rotate-admin-console-secret never creates a server database, so it must already exist",
			"setting", "GOIABADA_DB_CREATE", "configured", inv.database.Create)
	}
	inv.database.Create = false

	database, err := open(ctx, &inv.database, false)
	if err != nil {
		outf(stderr, "unable to open the database: %+v\n", err)
		return migrateExitError
	}
	defer func() { _ = database.Close() }()

	m, err := database.NewMigrator(ctx, nil)
	if err != nil {
		outf(stderr, "unable to prepare the migration runner: %+v\n", err)
		return migrateExitError
	}

	auditLogger := audit.NewLogger(database, middleware.NewAuditSwitches(database), middleware.ActingUser{})
	return runRotateAdminConsoleSecret(ctx, inv, database, m, auditLogger, dataKey.cipher, stdout, stderr)
}

var rotateAdminConsoleSecretSchemaWords = schemaWords{
	neverMigrated: "so it holds no admin-console-client",
	again:         "run rotate-admin-console-secret again",
	newerRelease:  "Run the rotate-admin-console-secret command of that release",
}

func runRotateAdminConsoleSecret(ctx context.Context, inv rotateAdminConsoleSecretInvocation,
	database clientsecretrotation.Database, m schemaVersionReader, auditLogger clientsecretrotation.AuditLogger,
	dataCipher *encryption.DataCipher, stdout, stderr io.Writer) int {

	if refusal := checkCommandSchema(ctx, m, rotateAdminConsoleSecretSchemaWords); refusal != "" {
		outf(stderr, "refusing to rotate admin console client secret: %s\n", refusal)
		return migrateExitError
	}

	switch inv.action {
	case rotateActionPrepare:
		outcome, err := clientsecretrotation.Prepare(ctx, database, auditLogger, dataCipher, inv.replacementSecret)
		if err != nil {
			return writeRotationError(stderr, err)
		}
		if outcome.AlreadyPending {
			outf(stdout, "an %s secret rotation is already pending for this replacement secret; resuming the existing rotation\n",
				builtin.AdminConsoleClientIdentifier)
		} else {
			outf(stdout, "staged replacement client secret for %s (the current secret remains valid until complete)\n",
				builtin.AdminConsoleClientIdentifier)
		}
		printRotationDetails(stdout, outcome.Rotation)
		return migrateExitOK

	case rotateActionStatus:
		outcome, err := clientsecretrotation.Status(ctx, database)
		if err != nil {
			return writeRotationError(stderr, err)
		}
		if !outcome.Pending {
			outf(stdout, "%s secret rotation: none pending\n", builtin.AdminConsoleClientIdentifier)
			return migrateExitOK
		}
		outf(stdout, "%s secret rotation: pending\n", builtin.AdminConsoleClientIdentifier)
		printRotationDetails(stdout, outcome.Rotation)
		return migrateExitOK

	case rotateActionComplete:
		if _, err := clientsecretrotation.Complete(ctx, database, auditLogger, dataCipher); err != nil {
			return writeRotationError(stderr, err)
		}
		outf(stdout, "completed %s secret rotation: the staged secret is now active and the previous secret has been retired\n",
			builtin.AdminConsoleClientIdentifier)
		return migrateExitOK

	case rotateActionCancel:
		if _, err := clientsecretrotation.Cancel(ctx, database, auditLogger); err != nil {
			return writeRotationError(stderr, err)
		}
		outf(stdout, "cancelled %s secret rotation: the staged secret has been discarded and the current secret remains active\n",
			builtin.AdminConsoleClientIdentifier)
		return migrateExitOK

	default:
		outf(stderr, "unsupported action\n")
		return migrateExitUsage
	}
}

func writeRotationError(stderr io.Writer, err error) int {
	var refusal *clientsecretrotation.RefusedError
	if errors.As(err, &refusal) {
		outf(stderr, "%s\n", refusal.Message)
		return migrateExitError
	}
	outf(stderr, "rotate-admin-console-secret failed: %+v\n", err)
	return migrateExitError
}

func printRotationDetails(stdout io.Writer, r *record.AdminConsoleSecretRotation) {
	if r == nil {
		return
	}
	outf(stdout, "  started at: %s\n", r.StartedAt.UTC().Format(time.RFC3339))
	if r.StagedLastUsedAt.Valid {
		outf(stdout, "  staged secret last used: %s\n", r.StagedLastUsedAt.Time.UTC().Format(time.RFC3339))
	} else {
		outf(stdout, "  staged secret last used: never\n")
	}
	if r.StagedSignInVerifiedAt.Valid {
		outf(stdout, "  fresh admin sign-in with staged secret: verified at %s\n", r.StagedSignInVerifiedAt.Time.UTC().Format(time.RFC3339))
	} else {
		outf(stdout, "  fresh admin sign-in with staged secret: not verified yet\n")
	}
	if r.CurrentLastUsedAt.Valid {
		outf(stdout, "  current secret last used: %s\n", r.CurrentLastUsedAt.Time.UTC().Format(time.RFC3339))
	} else {
		outf(stdout, "  current secret last used: never during this rotation\n")
	}
	if r.CurrentSignInVerifiedAt.Valid {
		outf(stdout, "  fresh admin sign-in with current secret: verified at %s\n", r.CurrentSignInVerifiedAt.Time.UTC().Format(time.RFC3339))
	} else {
		outf(stdout, "  fresh admin sign-in with current secret: not verified yet\n")
	}
	switch {
	case r.CanComplete():
		outf(stdout, "  ready to complete: yes (run 'rotate-admin-console-secret complete')\n")
	case !r.StagedSignInVerifiedAt.Valid:
		outf(stdout, "  ready to complete: no (update and restart every admin console instance, then verify a fresh admin sign-in)\n")
	default:
		outf(stdout, "  ready to complete: no (an instance authenticated with the current secret after the last fresh sign-in; ensure every instance restarted and verify a fresh admin sign-in again)\n")
	}
	switch {
	case r.CanCancel():
		outf(stdout, "  safe to cancel: yes (run 'rotate-admin-console-secret cancel')\n")
	case !r.CurrentSignInVerifiedAt.Valid:
		outf(stdout, "  safe to cancel: no (move every switched instance back to the old secret, restart them, and verify a fresh admin sign-in)\n")
	default:
		outf(stdout, "  safe to cancel: no (an instance authenticated with the staged secret after the last fresh sign-in with the old secret; ensure every instance is back on the old secret and verify sign-in again)\n")
	}
}
