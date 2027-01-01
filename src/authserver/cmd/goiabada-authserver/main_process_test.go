package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data/sqlitedb/sqlitedbtest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/data/sqlitedb"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/core/buildinfo"
)

// runMainMarker, set in a child's environment, makes this test binary run the real main instead
// of the tests: the os/exec helper-process idiom.
const runMainMarker = "GOIABADA_TEST_RUN_MAIN"

// TestMain hands a marked child process to main before any test flag is parsed, so the child's
// command line is exactly the one the case gave it, parsed by config.Load on a fresh
// flag.CommandLine. Every other run is the test run.
func TestMain(m *testing.M) {
	if os.Getenv(runMainMarker) == "1" {
		os.Args = append([]string{"goiabada-authserver"}, os.Args[1:]...)
		// main does not return: it exits with the code run answers.
		main()
	}
	if path := os.Getenv(runHeldMigrateMarker); path != "" {
		os.Exit(runHeldMigrateChild(path))
	}
	os.Exit(m.Run())
}

// mainProcessBound is how long a child may run. Every case expects an exit within a second or
// two; a child that got past the refusal a case is written against could otherwise go on to serve,
// and the case would wait on it for as long as the tier allows.
const mainProcessBound = 30 * time.Second

// runMainProcess runs main in a fresh process with args, over an environment naming decoy as the
// database, and answers its exit code and stderr.
func runMainProcess(t *testing.T, decoy string, args ...string) (int, string) {
	t.Helper()
	return runMainProcessWith(t, decoy, nil, args...)
}

// runMainProcessWith is runMainProcess with env appended to the child's environment.
func runMainProcessWith(t *testing.T, decoy string, env []string, args ...string) (int, string) {
	t.Helper()
	return runMainProcessFeeding(t, decoy, env, "", args...)
}

// withCoverDir appends GOCOVERDIR to env when the parent test process has one set, so a test binary
// built with `go test -cover` that re-execs itself as main writes its coverage data instead of
// printing Go's "warning: GOCOVERDIR not set, no coverage data emitted" line to stderr. When
// GOCOVERDIR is unset it returns env unchanged.
func withCoverDir(env []string) []string {
	if dir := os.Getenv("GOCOVERDIR"); dir != "" {
		return append(env, "GOCOVERDIR="+dir)
	}
	return env
}

// runMainProcessFeeding is runMainProcessWith with stdin as the child's standard input.
func runMainProcessFeeding(t *testing.T, decoy string, env []string, stdin string, args ...string) (int, string) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), mainProcessBound)
	defer cancel()

	cmd := exec.CommandContext(ctx, os.Args[0], args...)
	cmd.Env = withCoverDir(append([]string{
		runMainMarker + "=1",
		"GOIABADA_DB_TYPE=sqlite",
		"GOIABADA_DB_DSN=file:" + decoy,
	}, env...))
	cmd.Stdin = strings.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr

	err := cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("main did not exit within %s\nstdout: %s\nstderr: %s", mainProcessBound, stdout.String(), stderr.String())
	}
	var exitErr *exec.ExitError
	switch {
	case err == nil:
		return 0, stderr.String()
	case errors.As(err, &exitErr):
		return exitErr.ExitCode(), stderr.String()
	default:
		t.Fatalf("running main: %v\nstdout: %s\nstderr: %s", err, stdout.String(), stderr.String())
		return -1, ""
	}
}

// recordedVersion reads back the schema version the SQLite file at path records.
func recordedVersion(t *testing.T, path string) int {
	t.Helper()

	db, err := sqlitedb.New(context.Background(), "file:"+path, false)
	require.NoError(t, err)
	defer func() { _ = db.DB.Close() }()

	m, err := db.NewMigrator(context.Background(), nil)
	require.NoError(t, err)
	version, dirty, err := m.Version(context.Background())
	require.NoError(t, err)
	require.False(t, dirty)
	return version
}

// TestMain_MigrateFindsItsFlagsWhereverTheyAre is R1 at the process: the real main, its real
// config.Load over a real command line, and a SQLite file stepped up from 000108 to the rollback
// floor 000109. These are the cases that fail if main stops dispatching on the loaded Args, or
// stops handing migrate the configuration its flags were parsed into; every function below it can
// be right while that wiring is wrong.
func TestMain_MigrateFindsItsFlagsWhereverTheyAre(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		args func(target, decoy string) []string
	}{
		{"flags before migrate", func(f, _ string) []string {
			return []string{"-db-dsn=file:" + f, "migrate", "to", "109"}
		}},
		{"flags after migrate", func(f, _ string) []string {
			return []string{"migrate", "to", "109", "-db-dsn=file:" + f}
		}},
		{"flags interleaved", func(f, _ string) []string {
			return []string{"migrate", "-db-dsn=file:" + f, "to", "109"}
		}},
		{"a flag after migrate overrides the same flag before it", func(f, d string) []string {
			return []string{"-db-dsn=file:" + d, "migrate", "-db-dsn=file:" + f, "to", "109"}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			target, decoy := filepath.Join(dir, "f.db"), filepath.Join(dir, "d.db")
			require.NoError(t, os.WriteFile(target, migratedBytesAt(t, 108), 0o600))

			code, stderr := runMainProcess(t, decoy, tc.args(target, decoy)...)

			require.Equal(t, migrateExitOK, code, "stderr: %s", stderr)
			assert.Equal(t, 109, recordedVersion(t, target))
			assert.NoFileExists(t, decoy)
		})
	}
}

// TestMain_RecoverRunsThroughTheRealMain is the recover branch at the process: the real main, its
// real config.Load over a real command line and stdin, and a SQLite file seeded with the user to
// recover. These fail if main stops dispatching `recover`, stops handing it the flags after it, or
// stops handing it its stdin; every function below it can be right while that wiring is wrong.
func TestMain_RecoverRunsThroughTheRealMain(t *testing.T) {
	t.Parallel()
	t.Run("a grant, the database named after recover", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		target, decoy := filepath.Join(dir, "f.db"), filepath.Join(dir, "d.db")
		db, manage := newRecoverDatabaseAt(t, target)

		code, stderr := runMainProcess(t, decoy, "recover", "--db-dsn=file:"+target,
			"--email", "admin@example.com", "--grant-manage")

		require.Equal(t, migrateExitOK, code, "stderr: %s", stderr)
		assert.NoFileExists(t, decoy)
		user, err := db.GetUserByEmail(context.Background(), nil, "admin@example.com")
		require.NoError(t, err)
		grants, err := db.GetUserPermissionsByUserID(context.Background(), nil, user.ID)
		require.NoError(t, err)
		require.Len(t, grants, 1)
		assert.Equal(t, manage.ID, grants[0].PermissionID)
		assert.Equal(t, int64(1), user.AuthStateGeneration, "the recovery advanced the generation")
	})

	// The lost-authenticator recovery, --remove-otp and nothing else (#498 review round 10 F1).
	t.Run("an authenticator removed, the one action", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		target, decoy := filepath.Join(dir, "f.db"), filepath.Join(dir, "d.db")
		db, _ := newRecoverDatabaseAt(t, target)
		enrollOTP(t, db)

		code, stderr := runMainProcess(t, decoy, "recover", "--db-dsn=file:"+target,
			"--email", "admin@example.com", "--remove-otp")

		require.Equal(t, migrateExitOK, code, "stderr: %s", stderr)
		user, err := db.GetUserByEmail(context.Background(), nil, "admin@example.com")
		require.NoError(t, err)
		assert.False(t, user.OTPEnabled, "the authenticator was removed")
		assert.Empty(t, user.OTPSecretEncrypted)
	})

	t.Run("a password read from stdin", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		target, decoy := filepath.Join(dir, "f.db"), filepath.Join(dir, "d.db")
		db, _ := newRecoverDatabaseAt(t, target)
		const password = "Aa$$1 23456!`x`"

		code, stderr := runMainProcessFeeding(t, decoy, nil, password+"\n", "-db-dsn=file:"+target,
			"recover", "--email", "admin@example.com", "--password-stdin")

		require.Equal(t, migrateExitOK, code, "stderr: %s", stderr)
		user, err := db.GetUserByEmail(context.Background(), nil, "admin@example.com")
		require.NoError(t, err)
		assert.True(t, passwordhash.Verify(user.PasswordHash, password),
			"the password set is the line typed, every character kept")
	})

	t.Run("an empty password from stdin opens nothing", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		target, decoy := filepath.Join(dir, "f.db"), filepath.Join(dir, "d.db")

		code, stderr := runMainProcessFeeding(t, decoy, nil, "\n", "recover", "--db-dsn=file:"+target,
			"--email", "admin@example.com", "--password-stdin", "--grant-manage")

		require.Equal(t, migrateExitUsage, code, "stderr: %s", stderr)
		assert.Equal(t, "--password-stdin read an empty line: give the new password as the first line of stdin\n", stderr)
		assert.NoFileExists(t, target)
		assert.NoFileExists(t, decoy)
	})
}

// TestMain_RefusesAStrayArgumentBeforeOpeningAnything: a typo used to start the server, which
// migrated the database up. Now it prints the one refusal and exits 2, and no database named
// anywhere on the command line or in the environment is created.
func TestMain_RefusesAStrayArgumentBeforeOpeningAnything(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	flagged, decoy := filepath.Join(dir, "g.db"), filepath.Join(dir, "d.db")

	code, stderr := runMainProcess(t, decoy, "-db-dsn=file:"+flagged, "migrat", "to", "44")

	require.Equal(t, migrateExitUsage, code)
	assert.Equal(t, `unknown command "migrat": run goiabada-authserver [flags] with no command `+
		`to start the server, goiabada-authserver [flags] migrate version, or `+
		`goiabada-authserver [flags] migrate to <version>, to manage the schema, `+
		`goiabada-authserver [flags] recover --email <address> | --username <name> | <a repair that names no user> [flags], `+
		`to restore sign-in or repair settings, goiabada-authserver [flags] reencrypt, to move every stored secret to the `+
		`current data key, goiabada-authserver [flags] rotate-admin-console-secret <prepare|status|complete|cancel>, `+
		`to rotate the admin console client secret, or goiabada-authserver healthcheck, alone, to check the running `+
		`server's health; the server's flags go before the command`+"\n", stderr)
	assert.NoFileExists(t, flagged)
	assert.NoFileExists(t, decoy)
}

func TestMain_RefusesAServerFlagAfterMigrateBeforeOpeningAnything(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	flagged, decoy := filepath.Join(dir, "g.db"), filepath.Join(dir, "d.db")

	code, stderr := runMainProcess(t, decoy, "-db-dsn=file:"+flagged, "migrate", "to", "44", "--authserver-log-level=debug")

	require.Equal(t, migrateExitUsage, code)
	assert.Contains(t, stderr, "--authserver-log-level is not a flag migrate accepts")
	assert.NoFileExists(t, flagged)
	assert.NoFileExists(t, decoy)
}

// TestMain_RefusesAMalformedVariableBeforeOpeningAnything is decisions 6 and 10 of #434 at the
// process: a numeric or boolean variable that does not parse stops main at the load, with the
// channel and code a malformed flag has, before the log handler exists and before anything is
// opened, and it does so under `migrate` too, whose schema work never reads the listen port.
//
// Two variables are malformed, so the one line naming both is what shows the refusal came from
// the whole load. The exit code alone proves little under `migrate version`, which would also exit
// on the decoy database; the exact stderr and the decoy never being created are what fail.
func TestMain_RefusesAMalformedVariableBeforeOpeningAnything(t *testing.T) {
	t.Parallel()
	const want = `malformed configuration: GOIABADA_AUTHSERVER_LISTEN_PORT_HTTP is "90 90", not an integer; ` +
		`GOIABADA_DB_CREATE is "yes", not a boolean (true or false)` + "\n"
	env := []string{
		"GOIABADA_AUTHSERVER_LISTEN_PORT_HTTP=90 90",
		"GOIABADA_DB_CREATE=yes",
		// Present, so a child that got past the load would go on to open the decoy.
		"GOIABADA_AES_ENCRYPTION_KEY=" + strings.Repeat("ab", 32),
	}

	cases := []struct {
		name string
		args []string
	}{
		{"the server", nil},
		{"migrate version", []string{"migrate", "version"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			decoy := filepath.Join(t.TempDir(), "d.db")

			code, stderr := runMainProcessWith(t, decoy, env, tc.args...)

			require.Equal(t, migrateExitUsage, code, "stderr: %s", stderr)
			assert.Equal(t, want, stderr)
			assert.NoFileExists(t, decoy)
		})
	}
}

// TestMain_RefusesAMalformedTrustedProxyListBeforeOpeningAnything: an entry that is neither an IP
// nor a CIDR used to be logged and skipped, and a list of nothing but typos then meant trusting any
// single hop. Now the server refuses to start (#425).
//
// The exit code alone proves nothing here: without the check the child still exits 1, later, at
// the data-encryption key this harness never sets. The variable's name in stderr does, because
// only this refusal writes it.
func TestMain_RefusesAMalformedTrustedProxyListBeforeOpeningAnything(t *testing.T) {
	t.Parallel()
	decoy := filepath.Join(t.TempDir(), "d.db")

	code, stderr := runMainProcess(t, decoy, "--authserver-trusted-proxies=not-an-ip,10.0.0.0/33")

	require.Equal(t, 1, code)
	assert.Contains(t, stderr, "the trusted proxy list is malformed, so the auth server cannot start")
	assert.Contains(t, stderr, "GOIABADA_AUTHSERVER_TRUSTED_PROXIES")
	// Unquoted: the text handler escapes the quotes the error puts around each entry.
	assert.Contains(t, stderr, "not-an-ip")
	assert.Contains(t, stderr, "10.0.0.0/33")
	assert.NoFileExists(t, decoy)
}

// TestMain_RefusesAMalformedPreviousSessionKeyAfterBootstrap is the wiring between the session-key
// rule core/sessionstore's table covers and the process: that main calls SessionKeys after
// bootstrap, which mints the keys on a fresh install, and stops on its refusal (#434). The child
// seeds its own database in single-step mode, so startup reaches the check, and sets the previous
// encryption key alone.
//
// The exit code alone proves nothing: a main that dropped the error or never called SessionKeys
// goes on to stop, 1 again, at the listener this harness disables. The refusal's text naming the
// missing half, which only the rule writes, and the listener refusal's absence are what fail. The
// seed's record is what shows the refusal came after bootstrap rather than before it.
func TestMain_RefusesAMalformedPreviousSessionKeyAfterBootstrap(t *testing.T) {
	t.Parallel()
	decoy := filepath.Join(t.TempDir(), "d.db")
	sqlitedbtest.WriteMigrated(t, decoy)

	code, stderr := runMainProcessWith(t, decoy, []string{
		"GOIABADA_AES_ENCRYPTION_KEY=" + strings.Repeat("ab", 32),
		"GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET=" + strings.Repeat("ef", 32),
		"GOIABADA_ADMIN_EMAIL=admin@example.com",
		"GOIABADA_ADMIN_PASSWORD=a-long-enough-password-for-the-seed",
		"GOIABADA_AUTHSERVER_SESSION_AUTHENTICATION_KEY=" + strings.Repeat("ab", 64),
		"GOIABADA_AUTHSERVER_SESSION_ENCRYPTION_KEY=" + strings.Repeat("cd", 32),
		"GOIABADA_AUTHSERVER_SESSION_ENCRYPTION_KEY_PREVIOUS=" + strings.Repeat("34", 32),
		// Neither listener, so a child that got past the refusal stops rather than serves.
		"GOIABADA_AUTHSERVER_LISTEN_PORT_HTTP=0",
	})

	require.Equal(t, 1, code, "stderr: %s", stderr)
	assert.Contains(t, stderr, "database seeded")
	assert.Contains(t, stderr, "the previous session key pair is incomplete or malformed, so the auth server cannot start")
	assert.NotContains(t, stderr, "bootstrap credentials are not configured")
	assert.Contains(t, stderr, "GOIABADA_AUTHSERVER_SESSION_AUTHENTICATION_KEY_PREVIOUS is required when GOIABADA_AUTHSERVER_SESSION_ENCRYPTION_KEY_PREVIOUS is set: both halves of the previous pair are needed to open a session sealed under it")
	assert.NotContains(t, stderr, "no listener is enabled")
}

// Startup must reach the stored-issuer warning, then continue to the listener check (#589).
func TestMain_ReportsAStoredIssuerTheRuleRefusesAndContinues(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "issuer.db")
	writeSeededDatabase(t, path)
	const baseURL = "https://auth.example.com"
	env := []string{
		"GOIABADA_AES_ENCRYPTION_KEY=" + strings.Repeat("ab", 32),
		"GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET=" + strings.Repeat("ef", 32),
		"GOIABADA_ADMIN_EMAIL=admin@example.com",
		"GOIABADA_ADMIN_PASSWORD=a-long-enough-password-for-the-seed",
		"GOIABADA_AUTHSERVER_SESSION_AUTHENTICATION_KEY=" + strings.Repeat("ab", 64),
		"GOIABADA_AUTHSERVER_SESSION_ENCRYPTION_KEY=" + strings.Repeat("cd", 32),
		"GOIABADA_AUTHSERVER_BASEURL=" + baseURL,
		"GOIABADA_AUTHSERVER_LISTEN_PORT_HTTP=0",
		"GOIABADA_AUTHSERVER_LOG_FORMAT=json",
	}

	ctx := context.Background()
	db, err := sqlitedb.New(ctx, "file:"+path, false)
	require.NoError(t, err)
	settings, err := db.GetSettingsByID(ctx, nil, 1)
	require.NoError(t, err)
	require.NotNil(t, settings)
	settings.Issuer = "goiabada"
	require.NoError(t, db.UpdateSettings(ctx, nil, settings))
	require.NoError(t, db.DB.Close())

	code, stderr := runMainProcessWith(t, path, env)
	require.Equal(t, 1, code, "stderr: %s", stderr)
	assert.Contains(t, stderr, "no listener is enabled", "the warning does not stop startup")
	var warnings []map[string]any
	for _, line := range strings.Split(stderr, "\n") {
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var record map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &record))
		if msg, _ := record["msg"].(string); strings.Contains(msg, "stored issuer") {
			warnings = append(warnings, record)
		}
	}
	require.Len(t, warnings, 1, "stderr: %s", stderr)
	assert.Equal(t, "WARN", warnings[0]["level"])
	assert.NotContains(t, warnings[0], "issuer")
	assert.Equal(t, baseURL, warnings[0]["auth_server_base_url"])
	assert.Contains(t, warnings[0]["msg"], "stored issuer")
	assert.Contains(t, warnings[0]["remedy"], "https URL")
	assert.Contains(t, warnings[0]["remedy"], "base URL")
}

// A valid configured base URL with a stored issuer holding a query starts, serves that stored
// issuer in its discovery document, and logs the stored-issuer Warn once without printing the
// query-bearing issuer in the logs (#713).
func TestMain_ServesAStoredIssuerWithAQueryAndWarnsOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "issuer-query.db")
	writeSeededDatabase(t, path)
	const (
		baseURL      = "https://auth.example.com"
		marker       = "inert-query-marker-713"
		storedIssuer = "https://auth.example.com?token=" + marker
		wantMsg      = "the stored issuer is neither a valid https URL with no query, fragment or user info nor the auth server's valid base URL, as RFC 8414, RFC 9207 and OpenID Connect Discovery require of an issuer; it is served unchanged until it is changed"
	)

	ctx := context.Background()
	db, err := sqlitedb.New(ctx, "file:"+path, false)
	require.NoError(t, err)
	settings, err := db.GetSettingsByID(ctx, nil, 1)
	require.NoError(t, err)
	require.NotNil(t, settings)
	settings.Issuer = storedIssuer
	require.NoError(t, db.UpdateSettings(ctx, nil, settings))
	require.NoError(t, db.DB.Close())

	port := freePort(t)
	runCtx, cancel := context.WithTimeout(ctx, mainProcessBound)
	defer cancel()

	child := startMainChild(t, runCtx, []string{
		"GOIABADA_DB_DSN=file:" + path,
		"GOIABADA_AES_ENCRYPTION_KEY=" + strings.Repeat("ab", 32),
		"GOIABADA_AUTHSERVER_BASEURL=" + baseURL,
		"GOIABADA_AUTHSERVER_TRUST_PROXY_HEADERS=true",
		"GOIABADA_AUTHSERVER_LISTEN_PORT_HTTP=" + strconv.Itoa(port),
	})

	discoveryURL := fmt.Sprintf("http://127.0.0.1:%d/.well-known/openid-configuration", port)
	status, _, body := getWhenUp(t, runCtx, discoveryURL)
	require.Equal(t, http.StatusOK, status, body)
	var doc map[string]any
	require.NoError(t, json.Unmarshal([]byte(body), &doc))
	assert.Equal(t, storedIssuer, doc["issuer"])

	require.NoError(t, child.cmd.Process.Signal(syscall.SIGTERM))
	code, records := child.wait(t, runCtx)
	require.Equalf(t, 0, code, "clean stop exits 0\n%s", dump(records))

	var warnings []map[string]any
	for _, record := range records {
		assert.NotContains(t, fmt.Sprintf("%+v", record), marker,
			"the query-bearing stored issuer must not appear in startup logs")
		if record["msg"] == wantMsg {
			warnings = append(warnings, record)
		}
	}
	require.Len(t, warnings, 1, "expected exactly one stored-issuer warning\n%s", dump(records))
	assert.Equal(t, "WARN", warnings[0]["level"])
	assert.NotContains(t, warnings[0], "issuer")
	assert.Equal(t, baseURL, warnings[0]["auth_server_base_url"])
	assert.Equal(t, wantMsg, warnings[0]["msg"])
}

// A base URL with a query is refused at configuration load before any database is opened (#713).
func TestMain_RefusesABaseURLWithAQueryBeforeOpeningAnything(t *testing.T) {
	t.Parallel()
	decoy := filepath.Join(t.TempDir(), "d.db")

	code, stderr := runMainProcessWith(t, decoy, []string{
		"GOIABADA_AUTHSERVER_BASEURL=https://auth.example.com?tenant=a",
		"GOIABADA_AES_ENCRYPTION_KEY=" + strings.Repeat("ab", 32),
	})

	require.Equal(t, migrateExitUsage, code, "stderr: %s", stderr)
	assert.Equal(t, "malformed configuration: GOIABADA_AUTHSERVER_BASEURL (--authserver-baseurl): "+
		`it has a query, remove the "?" and everything after it`+"\n", stderr)
	assert.NoFileExists(t, decoy)
}

// Startup warns once when admin-console-client lacks the configured console URL's callback or
// sign-out address (never on a first start, which registers both), writes nothing to the database,
// is silenced by running recover --register-admin-console-uris with the same configuration, and
// warns without a registration remedy when admin-console-client is absent (#738 decisions 9 and 13).
func TestMain_AdminConsoleURIsStartWarning(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "console-uris.db")
	sqlitedbtest.WriteMigrated(t, path)
	baseEnv := func(consoleURL string) []string {
		return []string{
			"GOIABADA_AES_ENCRYPTION_KEY=" + strings.Repeat("ab", 32),
			"GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET=" + strings.Repeat("ef", 32),
			"GOIABADA_ADMIN_EMAIL=admin@example.com",
			"GOIABADA_ADMIN_PASSWORD=a-long-enough-password-for-the-seed",
			"GOIABADA_AUTHSERVER_SESSION_AUTHENTICATION_KEY=" + strings.Repeat("ab", 64),
			"GOIABADA_AUTHSERVER_SESSION_ENCRYPTION_KEY=" + strings.Repeat("cd", 32),
			"GOIABADA_AUTHSERVER_BASEURL=https://auth.example.com",
			"GOIABADA_ADMINCONSOLE_BASEURL=" + consoleURL,
			"GOIABADA_AUTHSERVER_LISTEN_PORT_HTTP=0",
			"GOIABADA_AUTHSERVER_LOG_FORMAT=json",
		}
	}
	adminClientWarnings := func(t *testing.T, stderr string) []map[string]any {
		t.Helper()
		var warnings []map[string]any
		for _, line := range strings.Split(stderr, "\n") {
			if !strings.HasPrefix(line, "{") {
				continue
			}
			var rec map[string]any
			require.NoError(t, json.Unmarshal([]byte(line), &rec))
			if rec["level"] == "WARN" && rec["client_identifier"] == "admin-console-client" {
				warnings = append(warnings, rec)
			}
		}
		return warnings
	}

	// First start: bootstrap registers both addresses, so no warning is written.
	code, stderr := runMainProcessWith(t, path, baseEnv("https://admin-old.example.com"))
	require.Equal(t, 1, code, "stderr: %s", stderr)
	require.Contains(t, stderr, "database seeded")
	require.Contains(t, stderr, "no listener is enabled")
	assert.Empty(t, adminClientWarnings(t, stderr), "first start registers both addresses")

	// Restart with a changed console URL: one WARN naming both lists and the recover command;
	// startup continues and nothing is written to the database.
	newEnv := baseEnv("https://admin-new.example.com")
	code, stderr = runMainProcessWith(t, path, newEnv)
	require.Equal(t, 1, code, "stderr: %s", stderr)
	assert.Contains(t, stderr, "no listener is enabled", "the warning does not stop startup")
	warnings := adminClientWarnings(t, stderr)
	require.Len(t, warnings, 1, "stderr: %s", stderr)
	assert.Equal(t, "https://admin-new.example.com", warnings[0]["admin_console_base_url"])
	assert.Equal(t, []any{"redirect URIs", "sign-out redirect URIs", "account return URIs"}, warnings[0]["missing_lists"])
	remedy, _ := warnings[0]["remedy"].(string)
	assert.Contains(t, remedy, "goiabada-authserver recover --register-admin-console-uris")
	assert.Contains(t, remedy, "configuration")

	ctx := context.Background()
	db, err := sqlitedb.New(ctx, "file:"+path, false)
	require.NoError(t, err)
	client, err := db.GetClientByClientIdentifier(ctx, nil, "admin-console-client")
	require.NoError(t, err)
	require.NotNil(t, client)
	require.NoError(t, db.ClientLoadRedirectURIs(ctx, nil, client))
	require.NoError(t, db.ClientLoadPostLogoutRedirectURIs(ctx, nil, client))
	require.NoError(t, db.ClientLoadAccountReturnURIs(ctx, nil, client))
	require.Len(t, client.RedirectURIs, 1, "start wrote nothing to redirect URIs")
	assert.Equal(t, "https://admin-old.example.com/auth/callback", client.RedirectURIs[0].URI)
	require.Len(t, client.PostLogoutRedirectURIs, 1, "start wrote nothing to sign-out redirect URIs")
	assert.Equal(t, "https://admin-old.example.com", client.PostLogoutRedirectURIs[0].URI)
	require.Len(t, client.AccountReturnURIs, 1, "start wrote nothing to account return URIs")
	assert.Equal(t, "https://admin-old.example.com", client.AccountReturnURIs[0].URI)
	require.NoError(t, db.DB.Close())

	// Running recover --register-admin-console-uris with the same configuration silences the warning.
	code, stderr = runMainProcessWith(t, path, newEnv, "recover", "--register-admin-console-uris")
	require.Equal(t, 0, code, "stderr: %s", stderr)

	code, stderr = runMainProcessWith(t, path, newEnv)
	require.Equal(t, 1, code, "stderr: %s", stderr)
	assert.Contains(t, stderr, "no listener is enabled")
	assert.Empty(t, adminClientWarnings(t, stderr), "a successful recovery silences the startup warning")

	// Simulating an upgraded pre-#1277 database where admin-console-client has zero rows in
	// client_account_return_uris: startup seeds the configured console URL's Account return URI
	// before checking registered URIs, so no warning is logged and the URI is persisted (#1277).
	db, err = sqlitedb.New(ctx, "file:"+path, false)
	require.NoError(t, err)
	client, err = db.GetClientByClientIdentifier(ctx, nil, "admin-console-client")
	require.NoError(t, err)
	require.NotNil(t, client)
	_, err = db.DB.ExecContext(ctx, "DELETE FROM client_account_return_uris WHERE client_id = ?", client.ID)
	require.NoError(t, err)
	require.NoError(t, db.DB.Close())

	code, stderr = runMainProcessWith(t, path, newEnv)
	require.Equal(t, 1, code, "stderr: %s", stderr)
	assert.Contains(t, stderr, "no listener is enabled")
	assert.Empty(t, adminClientWarnings(t, stderr), "startup seeds the missing Account return URI before checking URIs")

	db, err = sqlitedb.New(ctx, "file:"+path, false)
	require.NoError(t, err)
	client, err = db.GetClientByClientIdentifier(ctx, nil, "admin-console-client")
	require.NoError(t, err)
	require.NotNil(t, client)
	require.NoError(t, db.ClientLoadAccountReturnURIs(ctx, nil, client))
	require.Len(t, client.AccountReturnURIs, 1)
	assert.Equal(t, "https://admin-new.example.com", client.AccountReturnURIs[0].URI)
	require.NoError(t, db.DB.Close())

	// When admin-console-client is absent, start writes one WARN naming it, with no registration remedy.
	db, err = sqlitedb.New(ctx, "file:"+path, false)
	require.NoError(t, err)
	client, err = db.GetClientByClientIdentifier(ctx, nil, "admin-console-client")
	require.NoError(t, err)
	require.NotNil(t, client)
	require.NoError(t, db.DeleteClient(ctx, nil, client.ID))
	require.NoError(t, db.DB.Close())

	code, stderr = runMainProcessWith(t, path, newEnv)
	require.Equal(t, 1, code, "stderr: %s", stderr)
	assert.Contains(t, stderr, "no listener is enabled", "an absent client does not stop startup")
	warnings = adminClientWarnings(t, stderr)
	require.Len(t, warnings, 1, "stderr: %s", stderr)
	assert.Contains(t, warnings[0]["msg"], "admin console client")
	assert.NotContains(t, warnings[0], "remedy")
	assert.NotContains(t, warnings[0], "missing_lists")
	rawWarning, err := json.Marshal(warnings[0])
	require.NoError(t, err)
	assert.NotContains(t, string(rawWarning), "recover")
	assert.NotContains(t, string(rawWarning), "--register-admin-console-uris")
}

// TestMain_RefusesATimeZoneItCannotLoadBeforeOpeningAnything is decisions 10 and 14 of #331 at
// the process: a TZ naming no zone, the name Local, which the time package accepts but which names
// no zone, and an absolute path to a zone file that does not load, with or without POSIX's leading
// colon, each stop main with one line on stderr and exit 2, the channel and code of a malformed
// variable, before the log handler exists and before anything is opened. Each used to give UTC in
// silence.
//
// The exit code alone proves little under `migrate version`, which would also exit on the decoy
// database; the exact stderr and the decoy never being created are what fail.
func TestMain_RefusesATimeZoneItCannotLoadBeforeOpeningAnything(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		tz   string
		want string
	}{
		{"a name that is no zone", "Mars/Olympus",
			`TZ is "Mars/Olympus", which names no time zone` + "\n"},
		{"Local", "Local",
			`TZ is "Local", which names no time zone` + "\n"},
		{"a name with the leading colon", ":Mars/Olympus",
			`TZ is ":Mars/Olympus", which names no time zone` + "\n"},
		{"an absolute path that does not exist", "/nonexistent/Asia/Kolkata",
			`TZ is "/nonexistent/Asia/Kolkata", a zone file that does not load: ` +
				`open /nonexistent/Asia/Kolkata: no such file or directory` + "\n"},
		{"an absolute path with the leading colon", ":/nonexistent/Asia/Kolkata",
			`TZ is ":/nonexistent/Asia/Kolkata", a zone file that does not load: ` +
				`open /nonexistent/Asia/Kolkata: no such file or directory` + "\n"},
	}
	for _, tc := range cases {
		for _, command := range []struct {
			name string
			args []string
		}{
			{"the server", nil},
			{"migrate version", []string{"migrate", "version"}},
		} {
			t.Run(tc.name+", "+command.name, func(t *testing.T) {
				t.Parallel()
				decoy := filepath.Join(t.TempDir(), "d.db")

				code, stderr := runMainProcessWith(t, decoy, []string{
					"TZ=" + tc.tz,
					// Present, so a child that got past the check would go on to open the decoy.
					"GOIABADA_AES_ENCRYPTION_KEY=" + strings.Repeat("ab", 32),
					"GOIABADA_AUTHSERVER_LISTEN_PORT_HTTP=0",
				}, command.args...)

				require.Equal(t, migrateExitUsage, code, "stderr: %s", stderr)
				assert.Equal(t, tc.want, stderr)
				assert.NoFileExists(t, decoy)
			})
		}
	}
}

// TestMain_HonorsATimeZoneFromTheFirstRecord: a zone name, the same name behind POSIX's leading
// colon, and an absolute path to a zone file all pass the check, and the first record the child
// writes already carries that zone's offset. Asia/Kolkata has had no daylight saving since 1945,
// so +05:30 holds whatever the date.
//
// The child stops, 1, at the data-encryption key this harness never sets, which is what shows it
// got past the check. On this host the zone database is present, so these cases hold with the
// re-resolution reverted too; what they pin is that every honored form stays honored.
func TestMain_HonorsATimeZoneFromTheFirstRecord(t *testing.T) {
	t.Parallel()
	for _, tz := range []string{
		"Asia/Kolkata",
		":Asia/Kolkata",
		"/usr/share/zoneinfo/Asia/Kolkata",
		":/usr/share/zoneinfo/Asia/Kolkata",
	} {
		t.Run(tz, func(t *testing.T) {
			t.Parallel()
			if strings.Contains(tz, "/usr/share/zoneinfo/") {
				require.FileExists(t, strings.TrimPrefix(tz, ":"), "the case reads the host's own zone file")
			}
			decoy := filepath.Join(t.TempDir(), "d.db")

			code, stderr := runMainProcessWith(t, decoy, []string{"TZ=" + tz})

			require.Equal(t, 1, code, "stderr: %s", stderr)
			assert.Contains(t, stderr, "the data encryption key is missing, malformed or the published sample key")
			first, _, _ := strings.Cut(stderr, "\n")
			assert.Contains(t, first, "+05:30 level=INFO msg=\"auth server started\"")
			assert.NoFileExists(t, decoy)
		})
	}
}

// TestMain_LeavesAnUnsetOrEmptyTimeZoneAsItWas: TZ unset reads the host's /etc/localtime and TZ
// empty means UTC, as they did before #331, so neither is refused. An empty TZ is the one form
// whose result is fixed whatever the host, and its first record is in UTC.
func TestMain_LeavesAnUnsetOrEmptyTimeZoneAsItWas(t *testing.T) {
	t.Parallel()
	t.Run("unset", func(t *testing.T) {
		t.Parallel()
		decoy := filepath.Join(t.TempDir(), "d.db")

		code, stderr := runMainProcessWith(t, decoy, nil)

		require.Equal(t, 1, code, "stderr: %s", stderr)
		assert.Contains(t, stderr, "the data encryption key is missing, malformed or the published sample key")
	})
	for _, tz := range []string{"", ":"} {
		t.Run("TZ="+tz, func(t *testing.T) {
			t.Parallel()
			decoy := filepath.Join(t.TempDir(), "d.db")

			code, stderr := runMainProcessWith(t, decoy, []string{"TZ=" + tz})

			require.Equal(t, 1, code, "stderr: %s", stderr)
			first, _, _ := strings.Cut(stderr, "\n")
			assert.Regexp(t, `^time=\S+Z level=INFO msg="auth server started"`, first)
		})
	}
}

// TestMain_TheBuildInformationRecordNamesTheVersion: Upgrade Goiabada's "Check the start" has the
// reader confirm the release actually running from the `version` attribute of the `build
// information` record, which is where a deployment pinned to a stale digest shows (#491). The
// record and its attribute are what that page names, so renaming either here fails rather than
// leaving the page pointing at a record no start writes.
func TestMain_TheBuildInformationRecordNamesTheVersion(t *testing.T) {
	t.Parallel()
	decoy := filepath.Join(t.TempDir(), "d.db")

	code, stderr := runMainProcess(t, decoy)

	require.Equal(t, 1, code, "stderr: %s", stderr)
	assert.Contains(t, stderr, `level=INFO msg="build information" version=`+buildinfo.Version+" ")
}
