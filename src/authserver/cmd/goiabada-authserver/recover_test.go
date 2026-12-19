package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data/sqlitedb/sqlitedbtest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/config"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/data/datafactory"
	"github.com/leodip/goiabada/authserver/internal/data/sqlitedb"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/recovery"
	"github.com/leodip/goiabada/authserver/internal/revocation"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/logging/logtest"
)

// recoverAuditRecorder is runRecover's audit logger in these tests: the events and payloads are
// the assertion, so they are captured rather than written to the database the way the running
// command does through audit.NewLogger. The back-channel sender logs each delivery from its own
// goroutine, so Log appends an event and its details together under mu; the tests read the fields
// once the command has returned, after every delivery finished.
type recoverAuditRecorder struct {
	mu      sync.Mutex
	events  []string
	details []map[string]interface{}
}

func (r *recoverAuditRecorder) Log(_ context.Context, auditEvent string, details map[string]interface{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, auditEvent)
	r.details = append(r.details, details)
}

// newRecoverDatabase gives each test its own SQLite file database at the head of the real
// migration set, holding the rows recovery touches: the settings row, the auth server resource
// with its manage permission, and one user. Those are the parts of the seed the command reads,
// written through the data tier the same way the seed writes them, so the command is observed
// against what it will run against in production (#498).
func newRecoverDatabase(t *testing.T) (*sqlitedb.Database, *record.Permission) {
	t.Helper()
	return newRecoverDatabaseAt(t, filepath.Join(t.TempDir(), "recover_test.db"))
}

// newRecoverDatabaseAt is newRecoverDatabase at the path the test names, for a test that hands the
// path to the command rather than the handle.
func newRecoverDatabaseAt(t *testing.T, path string) (*sqlitedb.Database, *record.Permission) {
	t.Helper()

	sqlitedbtest.WriteMigrated(t, path)
	db, err := sqlitedb.New(context.Background(), "file:"+path, false)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.DB.Close() })

	ctx := context.Background()
	settings := &record.Settings{
		AppName:                         "recover test",
		Issuer:                          "https://localhost:8080",
		PasswordPolicy:                  record.PasswordPolicyLow,
		AESEncryptionKeyLegacy:          []byte{},
		UserSessionIdleTimeoutInSeconds: 7200,
		UserSessionMaxLifetimeInSeconds: 86400,
	}
	resource := &record.Resource{
		ResourceIdentifier: builtin.AuthServerResourceIdentifier,
		Description:        "The authorization server",
	}
	manage := &record.Permission{
		PermissionIdentifier: builtin.ManagePermissionIdentifier,
		Description:          "Manage the authorization server via the admin console",
	}
	user := &record.User{
		Subject:      "recover-subject",
		Username:     "recover",
		Email:        "admin@example.com",
		Enabled:      true,
		PasswordHash: "not-a-bcrypt-hash",
	}
	require.NoError(t, db.RunInTransaction(ctx, func(tx *sql.Tx) error {
		if err := db.CreateInitialSettings(ctx, tx, settings); err != nil {
			return err
		}
		if err := db.CreateResource(ctx, tx, resource); err != nil {
			return err
		}
		manage.ResourceID = resource.ID
		if err := db.CreatePermission(ctx, tx, manage); err != nil {
			return err
		}
		if err := db.CreateKeyPair(ctx, tx, recoverTestKeyPair(t)); err != nil {
			return err
		}
		return db.CreateUser(ctx, tx, user)
	}))
	return db, manage
}

// enrollOTP gives the seeded user an authenticator, the state --remove-otp clears.
func enrollOTP(t *testing.T, db data.Database) {
	t.Helper()
	ctx := context.Background()
	user, err := db.GetUserByEmail(ctx, nil, "admin@example.com")
	require.NoError(t, err)
	user.OTPEnabled = true
	user.OTPSecretEncrypted = []byte("the-encrypted-seed")
	require.NoError(t, db.UpdateUser(ctx, nil, user))
}

// runRecoverOn runs one invocation against the database and its migrator, and answers the exit
// code with what the command printed on each stream.
func runRecoverOn(t *testing.T, db *sqlitedb.Database, audit *recoverAuditRecorder, inv recoverInvocation) (int, string, string) {
	t.Helper()
	m, err := db.NewMigrator(context.Background(), nil)
	require.NoError(t, err)
	var out, errOut bytes.Buffer
	code := runRecover(context.Background(), db, m, audit, inv, recoverTestDataKey(t), &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestParseRecoverArgs(t *testing.T) {
	t.Run("username is an alternative to email", func(t *testing.T) {
		inv, err := parseRecoverArgs([]string{"--username", "Ana23", "--remove-otp", "--remove-recovery-codes"}, config.DatabaseConfig{})
		require.NoError(t, err)
		assert.Equal(t, "Ana23", inv.username)
		assert.True(t, inv.removeRecoveryCodes && inv.removeOTP)
		for _, args := range [][]string{{"--username", "Ana23", "--email", "ana@example.org", "--remove-otp"}, {"--username", " ", "--grant-manage"}, {"--username", "Ana23"}} {
			_, err := parseRecoverArgs(args, config.DatabaseConfig{})
			require.Error(t, err)
		}
	})
	t.Run("reads the command's flags", func(t *testing.T) {
		inv, err := parseRecoverArgs([]string{
			"--email", "admin@example.com", "--grant-manage", "--remove-otp",
			"--password=alongenoughpassword",
		}, config.DatabaseConfig{Type: "sqlite"})
		require.NoError(t, err)
		assert.Equal(t, "admin@example.com", inv.email)
		assert.Equal(t, "alongenoughpassword", inv.password)
		assert.False(t, inv.passwordStdin)
		assert.True(t, inv.grantManage)
		assert.True(t, inv.removeOTP)
		assert.False(t, inv.help)
		assert.Equal(t, "sqlite", inv.database.Type)
	})

	t.Run("reads --password-stdin as an action", func(t *testing.T) {
		inv, err := parseRecoverArgs([]string{"--email", "admin@example.com", "--password-stdin"},
			config.DatabaseConfig{Type: "sqlite"})
		require.NoError(t, err)
		assert.True(t, inv.passwordStdin)
		assert.Empty(t, inv.password, "the password is read from stdin, not from the arguments")
	})

	// Each action is enough alone, so the no-action refusal never refuses one of them: given only
	// --remove-otp, the lost-authenticator recovery, or only --password, as a script types it
	// (#498 review round 10 F1).
	for _, tc := range []struct {
		name string
		args []string
		want recoverInvocation
	}{
		{"--grant-manage", []string{"--grant-manage"}, recoverInvocation{grantManage: true}},
		{"--remove-recovery-codes", []string{"--remove-recovery-codes"}, recoverInvocation{removeRecoveryCodes: true}},
		{"--remove-otp", []string{"--remove-otp"}, recoverInvocation{removeOTP: true}},
		{"--password <value>", []string{"--password", "alongenoughpassword"},
			recoverInvocation{password: "alongenoughpassword"}},
		{"--password=<value>", []string{"--password=alongenoughpassword"},
			recoverInvocation{password: "alongenoughpassword"}},
		{"--password <space>", []string{"--password", " "},
			recoverInvocation{password: " "}},
		{"--password=<tab>", []string{"--password=\t"},
			recoverInvocation{password: "\t"}},
		{"--password-stdin", []string{"--password-stdin"}, recoverInvocation{passwordStdin: true}},
	} {
		t.Run("an action alone is enough: "+tc.name, func(t *testing.T) {
			base := config.DatabaseConfig{Type: "sqlite"}
			inv, err := parseRecoverArgs(append([]string{"--email", "admin@example.com"}, tc.args...), base)
			require.NoError(t, err)
			tc.want.email = "admin@example.com"
			tc.want.database = base
			assert.Equal(t, tc.want, inv, "only that action's field is set")
		})
	}

	t.Run("an undefined flag names what recover accepts", func(t *testing.T) {
		_, err := parseRecoverArgs([]string{"--email", "a@example.com", "--grant"},
			config.DatabaseConfig{Type: "sqlite"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "--grant is not a flag recover accepts")
		assert.Contains(t, err.Error(),
			"--email, --username, --password, --password-stdin, --grant-manage, --remove-otp, --remove-recovery-codes, --disable-turnstile, --reset-sign-in-methods and --register-admin-console-uris")
	})

	t.Run("a positional argument is refused", func(t *testing.T) {
		_, err := parseRecoverArgs([]string{"admin@example.com"}, config.DatabaseConfig{Type: "sqlite"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "is not a flag recover takes as a positional argument")
	})

	t.Run("removal requires an identifier", func(t *testing.T) {
		for _, flagName := range []string{"--remove-otp", "--remove-recovery-codes"} {
			_, err := parseRecoverArgs([]string{flagName}, config.DatabaseConfig{Type: "sqlite"})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "--username or --email is required")
		}
	})

	// A run with no action is refused here, before anything is opened, rather than after the
	// database was opened and the user read (#498 review F10).
	t.Run("an action is required", func(t *testing.T) {
		_, err := parseRecoverArgs([]string{"--email", "admin@example.com"}, config.DatabaseConfig{Type: "sqlite"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "nothing to do")
		assert.Contains(t, err.Error(), "--grant-manage, --password-stdin, --password, --remove-otp or --remove-recovery-codes")
	})

	// An explicit empty --password, as `--password "$PW"` with PW unset gives, is refused whatever
	// else is asked: read as "no password", the other actions committed and the forgotten password
	// stayed in place while the command reported success (#498 review F2).
	for _, others := range [][]string{
		nil,
		{"--grant-manage"},
		{"--remove-otp"},
		{"--remove-recovery-codes"},
		{"--grant-manage", "--remove-otp"},
	} {
		for _, spelling := range [][]string{{"--password="}, {"--password", ""}} {
			args := append(append([]string{"--email", "admin@example.com"}, spelling...), others...)
			t.Run("an empty password is refused: "+strings.Join(args, " "), func(t *testing.T) {
				_, err := parseRecoverArgs(args, config.DatabaseConfig{Type: "sqlite"})
				require.Error(t, err)
				assert.Contains(t, err.Error(), "--password is empty")
			})
		}
	}

	// --disable-turnstile turns an instance-wide switch off, so it names no user: alone, it is
	// accepted without --email, and nobody's sessions end for it (#642 decision 11).
	t.Run("--disable-turnstile alone needs no email", func(t *testing.T) {
		base := config.DatabaseConfig{Type: "sqlite"}
		inv, err := parseRecoverArgs([]string{"--disable-turnstile"}, base)
		require.NoError(t, err)
		assert.Equal(t, recoverInvocation{disableTurnstile: true, database: base}, inv)
	})

	t.Run("--disable-turnstile combines with the user actions", func(t *testing.T) {
		base := config.DatabaseConfig{Type: "sqlite"}
		inv, err := parseRecoverArgs([]string{"--disable-turnstile", "--email", "admin@example.com",
			"--grant-manage", "--remove-otp"}, base)
		require.NoError(t, err)
		assert.Equal(t, recoverInvocation{
			email: "admin@example.com", grantManage: true, removeOTP: true, disableTurnstile: true,
			database: base,
		}, inv)
	})

	// A user named beside --disable-turnstile with nothing to do for them is refused, as --email
	// alone is: accepted, the recovery would end that user's sessions to flip an instance-wide
	// switch, which is what the flag needing no --email avoids (#642 decision 11).
	t.Run("--email with --disable-turnstile and no user action is refused", func(t *testing.T) {
		_, err := parseRecoverArgs([]string{"--email", "admin@example.com", "--disable-turnstile"},
			config.DatabaseConfig{Type: "sqlite"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "nothing to do for the user --email names")
		assert.Contains(t, err.Error(), "leave --email out")
	})

	t.Run("no action at all names every action", func(t *testing.T) {
		_, err := parseRecoverArgs(nil, config.DatabaseConfig{Type: "sqlite"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "nothing to do")
		assert.Contains(t, err.Error(), "--disable-turnstile")
		assert.Contains(t, err.Error(), "--reset-sign-in-methods")
		assert.Contains(t, err.Error(), "--grant-manage, --password-stdin, --password, --remove-otp or --remove-recovery-codes")
	})

	// --reset-sign-in-methods restores both sign-in method levels to defaults, so it names no user:
	// alone or with other userless actions it needs no --email and ends no sessions (#1110 decision 7).
	t.Run("--reset-sign-in-methods alone needs no email", func(t *testing.T) {
		base := config.DatabaseConfig{Type: "sqlite"}
		inv, err := parseRecoverArgs([]string{"--reset-sign-in-methods"}, base)
		require.NoError(t, err)
		assert.Equal(t, recoverInvocation{resetSignInMethods: true, database: base}, inv)
	})

	t.Run("--reset-sign-in-methods combines with other userless actions without email", func(t *testing.T) {
		base := config.DatabaseConfig{Type: "sqlite"}
		inv, err := parseRecoverArgs([]string{"--reset-sign-in-methods", "--disable-turnstile", "--register-admin-console-uris"}, base)
		require.NoError(t, err)
		assert.Equal(t, recoverInvocation{
			disableTurnstile:         true,
			resetSignInMethods:       true,
			registerAdminConsoleURIs: true,
			database:                 base,
		}, inv)
	})

	t.Run("--reset-sign-in-methods combines with the user actions", func(t *testing.T) {
		base := config.DatabaseConfig{Type: "sqlite"}
		inv, err := parseRecoverArgs([]string{"--reset-sign-in-methods", "--email", "admin@example.com", "--grant-manage"}, base)
		require.NoError(t, err)
		assert.Equal(t, recoverInvocation{
			email:              "admin@example.com",
			grantManage:        true,
			resetSignInMethods: true,
			database:           base,
		}, inv)
	})

	t.Run("--email with --reset-sign-in-methods and no user action is refused", func(t *testing.T) {
		_, err := parseRecoverArgs([]string{"--email", "admin@example.com", "--reset-sign-in-methods"},
			config.DatabaseConfig{Type: "sqlite"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "nothing to do for the user --email names")
		assert.Contains(t, err.Error(), "--reset-sign-in-methods")
		assert.Contains(t, err.Error(), "leave --email out")
	})

	// An --email given empty, as `--email "$ADDR"` with ADDR unset gives, is refused rather than
	// read as "no user": beside --disable-turnstile, the run would otherwise skip the user the
	// operator meant to recover and report success.
	for _, spelling := range [][]string{{"--email="}, {"--email", " "}} {
		args := append(append([]string{}, spelling...), "--disable-turnstile", "--grant-manage")
		t.Run("an empty email is refused: "+strings.Join(args, " "), func(t *testing.T) {
			_, err := parseRecoverArgs(args, config.DatabaseConfig{Type: "sqlite"})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "--email is empty")
		})
	}

	t.Run("the two password flags together are refused", func(t *testing.T) {
		_, err := parseRecoverArgs([]string{"--email", "admin@example.com", "--password-stdin",
			"--password", "alongenoughpassword"}, config.DatabaseConfig{Type: "sqlite"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "--password and --password-stdin both give the new password")
	})
}

// TestParseRecoverArgs_Help: help is answered before the email or an action is required, as
// `migrate --help` is (#498 review F10).
func TestParseRecoverArgs_Help(t *testing.T) {
	for _, args := range [][]string{{"-h"}, {"-help"}, {"--h"}, {"--help"}, {"--email", "a@example.com", "--help"}} {
		inv, err := parseRecoverArgs(args, migrateArgsBase())
		require.NoError(t, err, "%#v", args)
		assert.True(t, inv.help, "%#v", args)
	}
}

func TestRecoverCommand_HelpPrintsTheUsageAndOpensNothing(t *testing.T) {
	a := filepath.Join(t.TempDir(), "a.db")

	var stdout, stderr bytes.Buffer
	inv, ok := readRecoverCommand([]string{"--help", "--password-stdin"}, sqliteBase(a),
		strings.NewReader(""), &stderr)
	require.True(t, ok, "stderr: %s", stderr.String())
	code := runRecoverCommand(inv, datafactory.OpenDatabase, recoverDataKey{}, &stdout, &stderr)

	require.Equal(t, migrateExitOK, code)
	assert.Equal(t, recoverUsage+"\n", stdout.String())
	assert.Empty(t, stderr.String(), "help reads no password from stdin, and refuses nothing")
	assert.NoFileExists(t, a)
}

// TestRecoverCommand_RefusesAUsageMistakeBeforeOpeningAnything: a run with no action, or with an
// empty password, is refused with the usage and exit 2, and the database named is never created
// (#498 review F2 and F10).
func TestRecoverCommand_RefusesAUsageMistakeBeforeOpeningAnything(t *testing.T) {
	for _, args := range [][]string{
		{"--email", "admin@example.com"},
		{"--email", "admin@example.com", "--password=", "--grant-manage"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			a := filepath.Join(t.TempDir(), "a.db")

			var stderr bytes.Buffer
			_, ok := readRecoverCommand(args, sqliteBase(a), strings.NewReader(""), &stderr)

			require.False(t, ok)
			assert.Contains(t, stderr.String(), "\n\n"+recoverUsage+"\n")
			assert.NoFileExists(t, a)
		})
	}
}

// TestReadRecoverCommand_ReadsThePasswordFromStdin: --password-stdin takes the first line of
// stdin, without its line ending and with every other character kept, and refuses an empty line
// or none at all, as it refuses an empty --password (#498 review F4).
func TestReadRecoverCommand_ReadsThePasswordFromStdin(t *testing.T) {
	args := []string{"--email", "admin@example.com", "--password-stdin"}

	for _, tc := range []struct{ name, stdin, want string }{
		{"a line", "Aa$$1 23456!`x`\\\nthe next line is not read\n", "Aa$$1 23456!`x`\\"},
		{"a line ended by CRLF", "alongenoughpassword\r\n", "alongenoughpassword"},
		{"no line ending", "alongenoughpassword", "alongenoughpassword"},
		// Sign-in compares the password untrimmed, so a trimmed one could never be signed in with.
		{"spaces and tabs at either end", " \tLong Passw0rd!\t \n", " \tLong Passw0rd!\t "},
		{"spaces and tabs at either end, CRLF", " \tLong Passw0rd!\t \r\n", " \tLong Passw0rd!\t "},
		{"spaces and tabs alone", " \t \n", " \t "},
		{"spaces and tabs alone, CRLF", " \t \r\n", " \t "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			inv, ok := readRecoverCommand(args, config.DatabaseConfig{Type: "sqlite"},
				strings.NewReader(tc.stdin), &stderr)
			require.True(t, ok, "stderr: %s", stderr.String())
			assert.Equal(t, tc.want, inv.password)
		})
	}

	for _, tc := range []struct{ name, stdin, want string }{
		{"an empty line", "\nalongenoughpassword\n", "--password-stdin read an empty line"},
		{"nothing", "", "--password-stdin read nothing"},
	} {
		t.Run(tc.name+" is refused", func(t *testing.T) {
			a := filepath.Join(t.TempDir(), "a.db")
			var stderr bytes.Buffer
			_, ok := readRecoverCommand(args, sqliteBase(a), strings.NewReader(tc.stdin), &stderr)
			require.False(t, ok)
			assert.Contains(t, stderr.String(), tc.want)
			assert.NoFileExists(t, a)
		})
	}
}

// TestRecoverCommand_AFlagAfterRecoverChoosesTheDatabaseOpened: the base names file A, the flag
// after `recover` names file B, and B is the database the command recovers the user in. A is never
// created, which is how "not opened" is observed: SQLite creates the file on the first connection.
func TestRecoverCommand_AFlagAfterRecoverChoosesTheDatabaseOpened(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a.db"), filepath.Join(dir, "b.db")
	db, manage := newRecoverDatabaseAt(t, b)

	var stdout, stderr bytes.Buffer
	inv, ok := readRecoverCommand([]string{"--email", "admin@example.com", "--grant-manage",
		"--db-dsn=file:" + b}, sqliteBase(a), strings.NewReader(""), &stderr)
	require.True(t, ok, "stderr: %s", stderr.String())
	code := runRecoverCommand(inv, datafactory.OpenDatabase, recoverDataKey{}, &stdout, &stderr)

	require.Equal(t, migrateExitOK, code, "stderr: %s", stderr.String())
	assert.NoFileExists(t, a)
	user, err := db.GetUserByEmail(context.Background(), nil, "admin@example.com")
	require.NoError(t, err)
	grants, err := db.GetUserPermissionsByUserID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	require.Len(t, grants, 1, "the grant was written in the database the flag after recover named")
	assert.Equal(t, manage.ID, grants[0].PermissionID)
}

// TestRecoverCommand_NeverCreatesTheDatabase: on every server engine the opener is handed a
// configuration that does not create the database, whether the base asks to, as
// GOIABADA_DB_CREATE's default does, or a --db-create after recover does, so a mistyped name is
// refused as missing rather than created empty on the server (#498 review round 10 F2). The
// command says so in a record of its own, with what was configured, so the engine's record that
// creation is disabled is not read as the operator's setting (#498 review round 11 F2).
func TestRecoverCommand_NeverCreatesTheDatabase(t *testing.T) {
	for _, engine := range []string{"mysql", "postgres", "mssql"} {
		for _, tc := range []struct {
			name       string
			baseCreate bool
			args       []string
			configured bool
		}{
			{"the base creates", true, nil, true},
			{"the base creates and --db-create=true follows recover", true, []string{"--db-create=true"}, true},
			{"--db-create follows recover", false, []string{"--db-create"}, true},
			{"nothing creates", false, nil, false},
		} {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				logs := logtest.CaptureSlog(t)
				base := config.DatabaseConfig{Type: engine, Host: "localhost", Port: 5432,
					Name: "goiabada_typo", Create: tc.baseCreate}
				args := append([]string{"--email", "admin@example.com", "--grant-manage"}, tc.args...)

				var stdout, stderr bytes.Buffer
				inv, ok := readRecoverCommand(args, base, strings.NewReader(""), &stderr)
				require.True(t, ok, "stderr: %s", stderr.String())
				require.Equal(t, tc.configured, inv.database.Create)

				var opened []config.DatabaseConfig
				open := func(_ context.Context, c *config.DatabaseConfig, _ bool) (datafactory.Migratable, error) {
					opened = append(opened, *c)
					return nil, errors.New(`database "goiabada_typo" does not exist`)
				}
				code := runRecoverCommand(inv, open, recoverDataKey{}, &stdout, &stderr)

				require.Equal(t, migrateExitError, code)
				require.Len(t, opened, 1)
				assert.False(t, opened[0].Create, "the recovery asked the opener to create the database")
				assert.Equal(t, "goiabada_typo", opened[0].Name)
				assert.Contains(t, stderr.String(), `unable to open the database: database "goiabada_typo" does not exist`)
				assert.Empty(t, stdout.String())

				records := logs.Records()
				require.Len(t, records, 1, "logs: %s", logs.Text())
				assert.Equal(t, slog.LevelInfo, records[0].Level)
				assert.Equal(t, "recover never creates a server database, so it must already exist", records[0].Message)
				assert.Equal(t, "GOIABADA_DB_CREATE", records[0].Attrs["setting"])
				assert.Equal(t, tc.configured, records[0].Attrs["configured"])
			})
		}
	}
}

// TestRecoverCommand_SQLiteWritesNoCreationRecord: SQLite reads no GOIABADA_DB_CREATE, since its
// DSN decides whether a missing file is created, so the command's record about creation is the
// server engines' alone.
func TestRecoverCommand_SQLiteWritesNoCreationRecord(t *testing.T) {
	logs := logtest.CaptureSlog(t)
	base := sqliteBase(filepath.Join(t.TempDir(), "a.db"))
	base.Create = true

	var stdout, stderr bytes.Buffer
	inv, ok := readRecoverCommand([]string{"--email", "admin@example.com", "--grant-manage"}, base,
		strings.NewReader(""), &stderr)
	require.True(t, ok, "stderr: %s", stderr.String())
	open := func(_ context.Context, _ *config.DatabaseConfig, _ bool) (datafactory.Migratable, error) {
		return nil, errors.New("not opened")
	}
	code := runRecoverCommand(inv, open, recoverDataKey{}, &stdout, &stderr)

	require.Equal(t, migrateExitError, code)
	assert.Empty(t, logs.Records(), "logs: %s", logs.Text())
}

// TestRecoverUsage_NamesEveryDatabaseFlag: every flag config.RegisterDatabaseFlags registers can
// follow recover, so the usage, the only place they are spelled out, names each one, as migrate's
// does.
func TestRecoverUsage_NamesEveryDatabaseFlag(t *testing.T) {
	fs := flag.NewFlagSet("recover", flag.ContinueOnError)
	config.RegisterDatabaseFlags(fs, &config.DatabaseConfig{})
	var names []string
	fs.VisitAll(func(f *flag.Flag) { names = append(names, f.Name) })
	require.NotEmpty(t, names)
	for _, name := range names {
		named := regexp.MustCompile(`--` + regexp.QuoteMeta(name) + `([^-a-z]|$)`)
		assert.Truef(t, named.MatchString(recoverUsage), "the recover usage does not name --%s", name)
	}
}

func TestRecover_RefusesAnUnknownUser(t *testing.T) {
	db, _ := newRecoverDatabase(t)
	recorder := &recoverAuditRecorder{}

	code, _, stderr := runRecoverOn(t, db, recorder, recoverInvocation{
		email: "nobody@example.com", removeOTP: true,
	})

	assert.Equal(t, migrateExitError, code)
	assert.Contains(t, stderr, "refusing to recover: no user holds the address nobody@example.com")
	assert.Empty(t, recorder.events, "a refusal writes no audit event")
}

func TestRecover_RefusesADisabledUser(t *testing.T) {
	db, _ := newRecoverDatabase(t)
	recorder := &recoverAuditRecorder{}
	disabled := &record.User{
		Subject:      "disabled-subject",
		Username:     "disabled",
		Email:        "disabled@example.com",
		Enabled:      false,
		PasswordHash: "not-a-bcrypt-hash",
	}
	require.NoError(t, db.CreateUser(context.Background(), nil, disabled))

	code, _, stderr := runRecoverOn(t, db, recorder, recoverInvocation{
		email: "disabled@example.com", removeOTP: true,
	})

	assert.Equal(t, migrateExitError, code)
	assert.Contains(t, stderr, "is disabled; enable the user first")
	assert.Empty(t, recorder.events, "a refusal writes no audit event")
}

// TestRecover_FindsTheUserByATrimmedLowercasedAddress: the address is looked up as every write
// path stores one, so one typed with capitals or padding names the stored user.
func TestRecover_FindsTheUserByATrimmedLowercasedAddress(t *testing.T) {
	db, _ := newRecoverDatabase(t)
	recorder := &recoverAuditRecorder{}

	code, stdout, stderr := runRecoverOn(t, db, recorder, recoverInvocation{
		email: "  Admin@Example.COM \t", grantManage: true,
	})

	require.Equal(t, migrateExitOK, code, stderr)
	assert.Contains(t, stdout, "recovered admin@example.com")
}

// TestRecover_HoldsThePasswordToTheStoredPolicy: the policy is the one the settings row stores,
// not a default. "abcdefghij" passes the low policy's six characters and fails the high policy's
// mixed classes, so only the stored policy tells its two cases apart (#498 round 3 F2). A password
// made only of whitespace is held to the stored policy like any other, from --password and
// --password-stdin alike, and hashed as typed; only an empty password is refused before the policy
// (#719).
func TestRecover_HoldsThePasswordToTheStoredPolicy(t *testing.T) {
	t.Parallel()
	const policyRefusal = "the password is refused by the stored password policy"
	for _, tc := range []struct {
		name     string
		policy   record.PasswordPolicy
		password string
		stdin    string // when set, the password is read from it through --password-stdin
		accepted bool
		refusal  string
	}{
		{"a password every policy refuses", record.PasswordPolicyLow, "short", "", false, policyRefusal},
		{"the stored high policy refuses what the low one allows", record.PasswordPolicyHigh, "abcdefghij", "", false, policyRefusal},
		{"the stored low policy allows it", record.PasswordPolicyLow, "abcdefghij", "", true, ""},
		{"a space alone, under the none policy", record.PasswordPolicyNone, " ", "", true, ""},
		{"spaces and tabs alone from stdin, under the none policy", record.PasswordPolicyNone, " \t ", " \t \n", true, ""},
		{"15 spaces, under the nist policy", record.PasswordPolicyNist, "               ", "", true, ""},
		{"14 spaces refused by the nist policy", record.PasswordPolicyNist, "              ", "", false, policyRefusal},
		{"spaces and tabs refused by the low policy when too short", record.PasswordPolicyLow, " \t ", " \t \n", false, policyRefusal},
		{"spaces alone refused by the high policy", record.PasswordPolicyHigh, "          ", "", false, policyRefusal},
		{"spaces around a real password from stdin", record.PasswordPolicyLow, " \tabcdefghij\t ", " \tabcdefghij\t \n", true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			db, _ := newRecoverDatabase(t)
			ctx := context.Background()
			settings, err := db.GetSettingsByID(ctx, nil, 1)
			require.NoError(t, err)
			settings.PasswordPolicy = tc.policy
			require.NoError(t, db.UpdateSettings(ctx, nil, settings))
			recorder := &recoverAuditRecorder{}

			var readErr bytes.Buffer
			var inv recoverInvocation
			var ok bool
			if tc.stdin != "" {
				inv, ok = readRecoverCommand([]string{"--email", "admin@example.com", "--password-stdin"},
					config.DatabaseConfig{Type: "sqlite"}, strings.NewReader(tc.stdin), &readErr)
			} else {
				inv, ok = readRecoverCommand([]string{"--email", "admin@example.com", "--password", tc.password},
					config.DatabaseConfig{Type: "sqlite"}, strings.NewReader(""), &readErr)
			}
			require.True(t, ok, "stderr: %s", readErr.String())
			code, _, stderr := runRecoverOn(t, db, recorder, inv)

			after, err := db.GetUserByEmail(ctx, nil, "admin@example.com")
			require.NoError(t, err)
			if tc.accepted {
				assert.Equal(t, migrateExitOK, code, stderr)
				assert.True(t, passwordhash.Verify(after.PasswordHash, tc.password), "the new password verifies")
				assert.False(t, passwordhash.Verify(after.PasswordHash, ""), "an empty password does not verify")
				assert.Equal(t, int64(1), after.AuthStateGeneration)
				assert.Equal(t, []string{audit.EventUpdatedUserAuthentication, audit.EventRevokedUserAuthState},
					recorder.events)
				return
			}
			assert.Equal(t, migrateExitError, code)
			assert.Contains(t, stderr, tc.refusal)
			assert.Equal(t, "not-a-bcrypt-hash", after.PasswordHash, "the password is as it was")
			assert.Equal(t, int64(0), after.AuthStateGeneration, "the generation did not move")
			assert.Empty(t, recorder.events, "a refusal writes no audit event")
		})
	}
}

// TestRecover_RefusesASchemaThisBinaryDoesNotCarry: the server refuses to start on a database a
// newer release migrated or a migration left dirty, and the recovery, which writes credentials and
// a permission through this binary's data tier, refuses both too, writing nothing (#498 review F9).
// It refuses an older schema as well, rather than migrate it. Each refusal names the step that gets
// past it, none of them a command that refuses the same schema (#498 round 2 F4).
func TestRecover_RefusesASchemaThisBinaryDoesNotCarry(t *testing.T) {
	for _, tc := range []struct {
		name  string
		place func(t *testing.T, sqlDB *sql.DB, head int)
		want  string
	}{
		{"a newer schema", func(t *testing.T, sqlDB *sql.DB, head int) {
			_, err := sqlDB.Exec("UPDATE schema_migrations SET version = ?", head+1)
			require.NoError(t, err)
		}, "a newer release migrated it. Run the recover command of that release"},
		{"a dirty schema", func(t *testing.T, sqlDB *sql.DB, _ int) {
			_, err := sqlDB.Exec("UPDATE schema_migrations SET dirty = 1")
			require.NoError(t, err)
		}, "DIRTY: a migration did not finish. Repair the schema by hand as " +
			"https://goiabada.dev/troubleshooting/waiting-for-the-migration-lock-or-marked-dirty/ " +
			"describes, then run the recovery again"},
		{"an older schema", func(t *testing.T, sqlDB *sql.DB, head int) {
			_, err := sqlDB.Exec("UPDATE schema_migrations SET version = ?", head-1)
			require.NoError(t, err)
		}, "it is behind this release. Run `goiabada-authserver migrate to %d`, or start this " +
			"release's auth server once, then run the recovery again"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, _ := newRecoverDatabase(t)
			enrollOTP(t, db)
			m, err := db.NewMigrator(context.Background(), nil)
			require.NoError(t, err)
			tc.place(t, db.DB, m.Head())
			recorder := &recoverAuditRecorder{}

			code, _, stderr := runRecoverOn(t, db, recorder, recoverInvocation{
				email: "admin@example.com", grantManage: true, removeOTP: true,
			})

			assert.Equal(t, migrateExitError, code)
			assert.Contains(t, stderr, "refusing to recover: the database records schema version")
			want := tc.want
			if strings.Contains(want, "%d") {
				want = fmt.Sprintf(want, m.Head())
			}
			assert.Contains(t, stderr, want)
			assert.Empty(t, recorder.events)
			user, err := db.GetUserByEmail(context.Background(), nil, "admin@example.com")
			require.NoError(t, err)
			assert.True(t, user.OTPEnabled, "nothing was removed")
			assert.Zero(t, user.AuthStateGeneration, "the generation did not move")
			grants, err := db.GetUserPermissionsByUserID(context.Background(), nil, user.ID)
			require.NoError(t, err)
			assert.Empty(t, grants, "nothing was granted")
		})
	}

	t.Run("a database never migrated", func(t *testing.T) {
		db, err := sqlitedb.New(context.Background(), "file:"+filepath.Join(t.TempDir(), "empty.db"), false)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.DB.Close() })

		code, _, stderr := runRecoverOn(t, db, &recoverAuditRecorder{}, recoverInvocation{
			email: "admin@example.com", grantManage: true,
		})

		assert.Equal(t, migrateExitError, code)
		assert.Contains(t, stderr, "refusing to recover: the database records no schema version")
	})
}

func TestRecover_AppliesEachAskedActionInOneRevocation(t *testing.T) {
	db, manage := newRecoverDatabase(t)
	recorder := &recoverAuditRecorder{}
	ctx := context.Background()
	enrollOTP(t, db)

	code, stdout, stderr := runRecoverOn(t, db, recorder, recoverInvocation{
		email:       "admin@example.com",
		password:    "alongenoughpassword",
		grantManage: true,
		removeOTP:   true,
	})

	assert.Equal(t, migrateExitOK, code, stderr)
	assert.Contains(t, stdout, "recovered admin@example.com")
	assert.Contains(t, stdout, "password set")
	assert.Contains(t, stdout, "otp authenticator removed")
	assert.Contains(t, stdout, "granted")
	assert.Contains(t, stdout, "authentication generation 0 to 1")

	after, err := db.GetUserByEmail(ctx, nil, "admin@example.com")
	require.NoError(t, err)

	// The password was set: the new one verifies and the stored one no longer does.
	assert.True(t, passwordhash.Verify(after.PasswordHash, "alongenoughpassword"),
		"the new password verifies against the stored hash")
	assert.False(t, passwordhash.Verify(after.PasswordHash, "not-a-bcrypt-hash"),
		"the password the user had before the recovery no longer verifies")

	// The authenticator is gone, and the generation moved.
	assert.False(t, after.OTPEnabled, "the OTP authenticator was removed")
	assert.Equal(t, int64(1), after.AuthStateGeneration)

	// The permission is granted.
	grants, err := db.GetUserPermissionsByUserID(ctx, nil, after.ID)
	require.NoError(t, err)
	require.Len(t, grants, 1)
	assert.Equal(t, manage.ID, grants[0].PermissionID)

	// The audit trail: one record per thing done, in the Admin API's order, each naming the
	// command as the actor under one key (#498 review F6, F7 and F11).
	assert.Equal(t, []string{
		audit.EventUpdatedUserAuthentication,
		audit.EventDisabledOTP,
		audit.EventAddedUserPermission,
		audit.EventAdministrativePermissionChanged,
		audit.EventRevokedUserAuthState,
	}, recorder.events)
	assert.Equal(t, map[string]interface{}{"user_id": after.ID, "command": recovery.Actor}, recorder.details[0])
	assert.Equal(t, map[string]interface{}{"user_id": after.ID, "command": recovery.Actor}, recorder.details[1])
	assert.Equal(t, map[string]interface{}{
		"user_id": after.ID, "permission_id": manage.ID, "command": recovery.Actor,
	}, recorder.details[2])
	assert.Equal(t, map[string]interface{}{
		"change":                 "granted",
		"target_kind":            "user",
		"target_id":              after.ID,
		"user_id":                after.ID,
		"permission_identifiers": []string{"authserver:manage"},
		"command":                recovery.Actor,
	}, recorder.details[3])
	revoked := recorder.details[4]
	assert.Equal(t, revocation.ReasonRecoveryCommand, revoked["reason"])
	assert.Equal(t, recovery.Actor, revoked["command"])
	assert.Empty(t, revoked["logged_in_user"], "no token made the recovery")
	assert.Contains(t, revoked, "logged_in_user", "the key is present, empty, as at the sign-in sites")
	assert.Equal(t, after.ID, revoked["user_id"])
	assert.Equal(t, int64(0), revoked["old_generation"])
	assert.Equal(t, int64(1), revoked["new_generation"])
}

// TestRecover_ARemovalWithNothingEnrolledRecordsNoAuthenticationChange: --remove-otp on a user
// with no authenticator removes nothing, says so, and records neither a password set nor an
// authenticator removed, only the revocation every recovery makes (#498 review F7).
func TestRecover_ARemovalWithNothingEnrolledRecordsNoAuthenticationChange(t *testing.T) {
	db, _ := newRecoverDatabase(t)
	recorder := &recoverAuditRecorder{}

	code, stdout, stderr := runRecoverOn(t, db, recorder, recoverInvocation{
		email: "admin@example.com", removeOTP: true, removeRecoveryCodes: true,
	})
	require.Equal(t, migrateExitOK, code, stderr)
	assert.Contains(t, stdout, "no recovery codes to remove")
	assert.Contains(t, stdout, "no otp authenticator was enrolled, so nothing was removed")
	assert.NotContains(t, stdout, "password set")
	assert.Equal(t, []string{audit.EventRevokedUserAuthState}, recorder.events)
}

// TestRecover_ARemovalAloneRecordsTheAuthenticatorRemoved: a real removal with no password asked
// is recorded as disabled_otp, the event the Admin API and the account API write for it, and not
// as a password set (#498 review F7).
func TestRecover_ARemovalAloneRecordsTheAuthenticatorRemoved(t *testing.T) {
	db, _ := newRecoverDatabase(t)
	recorder := &recoverAuditRecorder{}
	enrollOTP(t, db)

	code, stdout, stderr := runRecoverOn(t, db, recorder, recoverInvocation{
		email: "admin@example.com", removeOTP: true,
	})

	require.Equal(t, migrateExitOK, code, stderr)
	assert.Contains(t, stdout, "otp authenticator removed")
	assert.Equal(t, []string{audit.EventDisabledOTP, audit.EventRevokedUserAuthState}, recorder.events)
	user, err := db.GetUserByEmail(context.Background(), nil, "admin@example.com")
	require.NoError(t, err)
	assert.False(t, user.OTPEnabled)
	assert.Equal(t, "not-a-bcrypt-hash", user.PasswordHash, "the password is untouched")
}

// TestRecover_AnotherActionLeavesTheAuthenticatorAlone: an authenticator is removed only when
// --remove-otp asks, however much else the recovery does.
func TestRecover_AnotherActionLeavesTheAuthenticatorAlone(t *testing.T) {
	db, _ := newRecoverDatabase(t)
	enrollOTP(t, db)

	ctx := context.Background()
	before, err := db.GetUserByEmail(ctx, nil, "admin@example.com")
	require.NoError(t, err)
	require.NoError(t, db.RunInTransaction(ctx, func(tx *sql.Tx) error {
		return db.ReplaceUserRecoveryCodes(ctx, tx, before.ID, []string{strings.Repeat("a", 64)})
	}))
	code, stdout, stderr := runRecoverOn(t, db, &recoverAuditRecorder{}, recoverInvocation{
		email: "admin@example.com", password: "alongenoughpassword", grantManage: true, removeRecoveryCodes: true,
	})

	require.Equal(t, migrateExitOK, code, stderr)
	assert.NotContains(t, stdout, "otp")
	assert.Contains(t, stdout, "recovery codes removed")
	user, err := db.GetUserByEmail(ctx, nil, "admin@example.com")
	require.NoError(t, err)
	assert.True(t, user.OTPEnabled, "the authenticator is still enrolled")
	assert.Equal(t, []byte("the-encrypted-seed"), user.OTPSecretEncrypted)
}

func TestRecover_ReportsManageAlreadyHeldAndGrantsNothing(t *testing.T) {
	db, manage := newRecoverDatabase(t)
	recorder := &recoverAuditRecorder{}
	ctx := context.Background()

	inv := recoverInvocation{email: "admin@example.com", grantManage: true}
	code, _, stderr := runRecoverOn(t, db, recorder, inv)
	require.Equal(t, migrateExitOK, code, stderr)

	recorder.events = nil
	code, stdout, stderr := runRecoverOn(t, db, recorder, inv)
	assert.Equal(t, migrateExitOK, code, stderr)
	assert.Contains(t, stdout, "was already held, so nothing was granted")

	user, err := db.GetUserByEmail(ctx, nil, "admin@example.com")
	require.NoError(t, err)
	grants, err := db.GetUserPermissionsByUserID(ctx, nil, user.ID)
	require.NoError(t, err)
	assert.Len(t, grants, 1, "the second run wrote no second grant")
	assert.Equal(t, manage.ID, grants[0].PermissionID)
	assert.Equal(t, []string{audit.EventRevokedUserAuthState}, recorder.events,
		"no permission event for a grant that did not happen")
}

// TestRecoverUsage_NamesDisableTurnstile: the usage spells the flag, on a line of its own as the
// user actions are, and says it needs no --email (#642 decision 11).
func TestRecoverUsage_NamesDisableTurnstile(t *testing.T) {
	assert.Regexp(t, `(?m)^  --disable-turnstile\s`, recoverUsage)
	assert.Contains(t, recoverUsage, "goiabada-authserver recover --disable-turnstile")
}

// TestRecoverUsage_NamesResetSignInMethods: the usage spells the flag on its own line and shows
// its userless form (#1110 decision 7).
func TestRecoverUsage_NamesResetSignInMethods(t *testing.T) {
	assert.Regexp(t, `(?m)^  --reset-sign-in-methods\s`, recoverUsage)
	assert.Contains(t, recoverUsage, "goiabada-authserver recover --reset-sign-in-methods")
}

// TestRecoverUsage_DescribesThePasswordRule: a new password is held to the stored password policy
// and only an empty password is refused; the usage no longer promises a whitespace refusal (#719).
func TestRecoverUsage_DescribesThePasswordRule(t *testing.T) {
	assert.Contains(t, recoverUsage, "A new password is held to the stored password policy, and one that is empty is refused.")
	assert.NotRegexp(t, `(?i)holds only\s+whitespace`, recoverUsage)
}

// turnTurnstileOn stores the challenge on with a site key and a sealed secret key, as a save on the
// console's Turnstile page leaves it.
func turnTurnstileOn(t *testing.T, db data.Database) {
	t.Helper()
	ctx := context.Background()
	settings, err := db.GetSettingsByID(ctx, nil, 1)
	require.NoError(t, err)
	settings.TurnstileEnabled = true
	settings.TurnstileSiteKey = "1x00000000000000000000AA"
	settings.TurnstileSecretKeyEncrypted = []byte("the-sealed-secret-key")
	require.NoError(t, db.UpdateSettings(ctx, nil, settings))
}

// TestRecover_DisableTurnstileAloneTouchesNoUser: with no --email, the command turns the challenge
// off, keeps both keys, records the change with the command as the actor, and leaves every user
// as it was: no generation advances and no revocation is recorded (#642 decision 11).
func TestRecover_DisableTurnstileAloneTouchesNoUser(t *testing.T) {
	db, _ := newRecoverDatabase(t)
	turnTurnstileOn(t, db)
	recorder := &recoverAuditRecorder{}
	ctx := context.Background()

	code, stdout, stderr := runRecoverOn(t, db, recorder, recoverInvocation{disableTurnstile: true})

	require.Equal(t, migrateExitOK, code, stderr)
	assert.Contains(t, stdout, "turnstile challenge turned off")
	assert.NotContains(t, stdout, "recovered", "no user was recovered")
	assert.NotContains(t, stdout, "sessions ended")

	settings, err := db.GetSettingsByID(ctx, nil, 1)
	require.NoError(t, err)
	assert.False(t, settings.TurnstileEnabled, "the challenge is off")
	assert.Equal(t, "1x00000000000000000000AA", settings.TurnstileSiteKey, "the site key is kept")
	assert.Equal(t, []byte("the-sealed-secret-key"), settings.TurnstileSecretKeyEncrypted,
		"the secret key is kept")

	user, err := db.GetUserByEmail(ctx, nil, "admin@example.com")
	require.NoError(t, err)
	assert.Equal(t, int64(0), user.AuthStateGeneration, "no user's sessions ended")

	assert.Equal(t, []string{audit.EventUpdatedTurnstileSettings}, recorder.events)
	assert.Equal(t, map[string]interface{}{
		"command": recovery.Actor,
		"old": map[string]interface{}{
			"turnstile_enabled":        true,
			"turnstile_site_key":       "1x00000000000000000000AA",
			"has_turnstile_secret_key": true,
		},
		"new": map[string]interface{}{
			"turnstile_enabled":        false,
			"turnstile_site_key":       "1x00000000000000000000AA",
			"has_turnstile_secret_key": true,
		},
	}, recorder.details[0])
}

// TestRecover_DisableTurnstileAlreadyOffWritesNothing: with the challenge already off, the command
// says so and records nothing, as a grant of a permission already held does.
func TestRecover_DisableTurnstileAlreadyOffWritesNothing(t *testing.T) {
	db, _ := newRecoverDatabase(t)
	recorder := &recoverAuditRecorder{}

	code, stdout, stderr := runRecoverOn(t, db, recorder, recoverInvocation{disableTurnstile: true})

	require.Equal(t, migrateExitOK, code, stderr)
	assert.Contains(t, stdout, "turnstile challenge was already off, so the turnstile setting was not changed")
	assert.NotContains(t, stdout, "nothing was changed")
	assert.Empty(t, recorder.events)
}

// TestRecover_DisableTurnstileWithAUserAction: one run turns the challenge off and recovers the
// user, recording both, the revocation last.
func TestRecover_DisableTurnstileWithAUserAction(t *testing.T) {
	db, manage := newRecoverDatabase(t)
	turnTurnstileOn(t, db)
	recorder := &recoverAuditRecorder{}
	ctx := context.Background()

	code, stdout, stderr := runRecoverOn(t, db, recorder, recoverInvocation{
		email: "admin@example.com", grantManage: true, disableTurnstile: true,
	})

	require.Equal(t, migrateExitOK, code, stderr)
	assert.Contains(t, stdout, "turnstile challenge turned off")
	assert.Contains(t, stdout, "recovered admin@example.com")
	assert.Contains(t, stdout, "authentication generation 0 to 1")

	settings, err := db.GetSettingsByID(ctx, nil, 1)
	require.NoError(t, err)
	assert.False(t, settings.TurnstileEnabled)
	user, err := db.GetUserByEmail(ctx, nil, "admin@example.com")
	require.NoError(t, err)
	grants, err := db.GetUserPermissionsByUserID(ctx, nil, user.ID)
	require.NoError(t, err)
	require.Len(t, grants, 1)
	assert.Equal(t, manage.ID, grants[0].PermissionID)

	assert.Equal(t, []string{
		audit.EventAddedUserPermission,
		audit.EventAdministrativePermissionChanged,
		audit.EventUpdatedTurnstileSettings,
		audit.EventRevokedUserAuthState,
	}, recorder.events)
	assert.Equal(t, recovery.Actor, recorder.details[2]["command"])
}

func setSignInMethodsOnRow(t *testing.T, db data.Database, level1, level2 string) {
	t.Helper()
	ctx := context.Background()
	settings, err := db.GetSettingsByID(ctx, nil, 1)
	require.NoError(t, err)
	settings.SignInMethodsLevel1 = level1
	settings.SignInMethodsLevel2 = level2
	require.NoError(t, db.UpdateSettings(ctx, nil, settings))
}

// TestRecover_ResetSignInMethodsAloneTouchesNoUser: with no --email, the command restores both
// defaults, repairs malformed values, keeps unrelated settings, records one audit event with
// actor_source recovery_command and old.invalid_levels on repair, and leaves users untouched
// (#1110 decisions 7 and 14).
func TestRecover_ResetSignInMethodsAloneTouchesNoUser(t *testing.T) {
	db, _ := newRecoverDatabase(t)
	turnTurnstileOn(t, db)
	setSignInMethodsOnRow(t, db, `not-json`, `["otp","bogus"]`)
	recorder := &recoverAuditRecorder{}
	ctx := context.Background()

	code, stdout, stderr := runRecoverOn(t, db, recorder, recoverInvocation{resetSignInMethods: true})

	require.Equal(t, migrateExitOK, code, stderr)
	assert.Contains(t, stdout, "sign-in methods restored to defaults")
	assert.NotContains(t, stdout, "recovered", "no user was recovered")
	assert.NotContains(t, stdout, "sessions ended")

	settings, err := db.GetSettingsByID(ctx, nil, 1)
	require.NoError(t, err)
	assert.Equal(t, `["pwd"]`, settings.SignInMethodsLevel1)
	assert.Equal(t, `["otp"]`, settings.SignInMethodsLevel2)
	assert.True(t, settings.TurnstileEnabled, "unrelated settings are preserved")
	assert.Equal(t, "1x00000000000000000000AA", settings.TurnstileSiteKey)

	user, err := db.GetUserByEmail(ctx, nil, "admin@example.com")
	require.NoError(t, err)
	assert.Equal(t, int64(0), user.AuthStateGeneration, "no user's sessions ended")

	require.Equal(t, []string{audit.EventUpdatedSignInMethodsSettings}, recorder.events)
	assert.Equal(t, map[string]interface{}{
		"actor_source": audit.SignInMethodsActorSourceRecoveryCommand,
		"command":      recovery.Actor,
		"old": map[string]interface{}{
			"level1":         []string{},
			"level2":         []string{"otp"},
			"invalid_levels": []int{1, 2},
		},
		"new": map[string]interface{}{
			"level1": []string{"pwd"},
			"level2": []string{"otp"},
		},
	}, recorder.details[0])
}

// TestRecover_ResetSignInMethodsAlreadyAtDefaultsWritesNothing: exact defaults and whitespace-only
// formatting variants both report already at defaults, write nothing and record no audit event
// (#1110 decision 7).
func TestRecover_ResetSignInMethodsAlreadyAtDefaultsWritesNothing(t *testing.T) {
	for _, tc := range []struct {
		name   string
		level1 string
		level2 string
	}{
		{"canonical defaults", `["pwd"]`, `["otp"]`},
		{"formatted defaults", " [ \"pwd\" ]\n", "  [ \"otp\" ] "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, _ := newRecoverDatabase(t)
			setSignInMethodsOnRow(t, db, tc.level1, tc.level2)
			recorder := &recoverAuditRecorder{}

			code, stdout, stderr := runRecoverOn(t, db, recorder, recoverInvocation{resetSignInMethods: true})

			require.Equal(t, migrateExitOK, code, stderr)
			assert.Contains(t, stdout, "sign-in methods were already at defaults, so the sign-in methods setting was not changed")
			assert.NotContains(t, stdout, "nothing was changed")
			assert.Empty(t, recorder.events)

			settings, err := db.GetSettingsByID(context.Background(), nil, 1)
			require.NoError(t, err)
			assert.Equal(t, tc.level1, settings.SignInMethodsLevel1, "formatting-only defaults are not rewritten")
			assert.Equal(t, tc.level2, settings.SignInMethodsLevel2, "formatting-only defaults are not rewritten")
		})
	}
}

// TestRecover_ResetSignInMethodsWithTurnstileAndUserAction: combines --reset-sign-in-methods,
// --disable-turnstile and a user action in one run (#1110 decision 7).
func TestRecover_ResetSignInMethodsWithTurnstileAndUserAction(t *testing.T) {
	db, manage := newRecoverDatabase(t)
	turnTurnstileOn(t, db)
	setSignInMethodsOnRow(t, db, `[]`, `["otp"]`)
	recorder := &recoverAuditRecorder{}
	ctx := context.Background()

	code, stdout, stderr := runRecoverOn(t, db, recorder, recoverInvocation{
		email: "admin@example.com", grantManage: true, disableTurnstile: true, resetSignInMethods: true,
	})

	require.Equal(t, migrateExitOK, code, stderr)
	assert.Contains(t, stdout, "turnstile challenge turned off")
	assert.Contains(t, stdout, "sign-in methods restored to defaults")
	assert.Contains(t, stdout, "recovered admin@example.com")

	settings, err := db.GetSettingsByID(ctx, nil, 1)
	require.NoError(t, err)
	assert.False(t, settings.TurnstileEnabled)
	assert.Equal(t, `["pwd"]`, settings.SignInMethodsLevel1)
	assert.Equal(t, `["otp"]`, settings.SignInMethodsLevel2)

	user, err := db.GetUserByEmail(ctx, nil, "admin@example.com")
	require.NoError(t, err)
	grants, err := db.GetUserPermissionsByUserID(ctx, nil, user.ID)
	require.NoError(t, err)
	require.Len(t, grants, 1)
	assert.Equal(t, manage.ID, grants[0].PermissionID)

	require.Equal(t, []string{
		audit.EventAddedUserPermission,
		audit.EventAdministrativePermissionChanged,
		audit.EventUpdatedTurnstileSettings,
		audit.EventUpdatedSignInMethodsSettings,
		audit.EventRevokedUserAuthState,
	}, recorder.events)
	assert.Equal(t, map[string]interface{}{
		"actor_source": audit.SignInMethodsActorSourceRecoveryCommand,
		"command":      recovery.Actor,
		"old": map[string]interface{}{
			"level1": []string{},
			"level2": []string{"otp"},
		},
		"new": map[string]interface{}{
			"level1": []string{"pwd"},
			"level2": []string{"otp"},
		},
	}, recorder.details[3])
}

// TestRecover_DatabasePasswordPrecedence verifies that --db-password keeps its precedence across
// both flag registrations (config.Load and parseRecoverArgs): environment survives both
// registrations, a flag before recover survives the second registration, a flag after recover
// overrides an earlier value (including to empty), and the last override wins without mutating
// the caller's loaded config.
func TestRecover_DatabasePasswordPrecedence(t *testing.T) {
	t.Setenv("GOIABADA_DB_PASSWORD", "env-db-pass")

	cases := []struct {
		name           string
		args           []string
		wantLoadedPass string
		wantFinalPass  string
	}{
		{
			name:           "env survives both registrations",
			args:           []string{"recover", "--email", "admin@example.com", "--grant-manage"},
			wantLoadedPass: "env-db-pass",
			wantFinalPass:  "env-db-pass",
		},
		{
			name:           "flag before recover overrides env and survives second registration",
			args:           []string{"--db-password=before-pass", "recover", "--email", "admin@example.com", "--grant-manage"},
			wantLoadedPass: "before-pass",
			wantFinalPass:  "before-pass",
		},
		{
			name:           "flag after recover overrides env",
			args:           []string{"recover", "--email", "admin@example.com", "--grant-manage", "--db-password=after-pass"},
			wantLoadedPass: "env-db-pass",
			wantFinalPass:  "after-pass",
		},
		{
			name:           "flag after recover overrides flag before recover",
			args:           []string{"--db-password=before-pass", "recover", "--db-password=after-pass", "--email", "admin@example.com", "--grant-manage"},
			wantLoadedPass: "before-pass",
			wantFinalPass:  "after-pass",
		},
		{
			name:           "last flag after recover wins",
			args:           []string{"--db-password=before-pass", "recover", "--db-password=mid-pass", "--email", "admin@example.com", "--grant-manage", "--db-password=last-pass"},
			wantLoadedPass: "before-pass",
			wantFinalPass:  "last-pass",
		},
		{
			name:           "explicit empty flag before recover clears env and survives second registration",
			args:           []string{"--db-password=", "recover", "--email", "admin@example.com", "--grant-manage"},
			wantLoadedPass: "",
			wantFinalPass:  "",
		},
		{
			name:           "explicit empty flag after recover clears earlier password",
			args:           []string{"--db-password=before-pass", "recover", "--db-password=", "--email", "admin@example.com", "--grant-manage"},
			wantLoadedPass: "before-pass",
			wantFinalPass:  "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := flag.NewFlagSet(t.Name(), flag.ContinueOnError)
			fs.SetOutput(io.Discard)
			cfg, err := config.Load(fs, tc.args)
			require.NoError(t, err)
			assert.Equal(t, tc.wantLoadedPass, cfg.Database.Password)

			cmdArgs, command, err := dispatch(cfg.Args)
			require.NoError(t, err)
			require.Equal(t, "recover", command)

			inv, err := parseRecoverArgs(cmdArgs, cfg.Database)
			require.NoError(t, err)
			assert.Equal(t, tc.wantFinalPass, inv.database.Password)
			assert.Equal(t, tc.wantLoadedPass, cfg.Database.Password, "parsing recover args must not mutate the caller's config")
		})
	}
}
