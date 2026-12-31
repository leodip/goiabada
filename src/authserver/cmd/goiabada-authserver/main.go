// Command goiabada-authserver is the Goiabada auth server, and the tool that steps its schema.
//
//	goiabada-authserver [flags]                                     serve
//	goiabada-authserver [flags] migrate [--db-* flags] version      report the schema version
//	goiabada-authserver [flags] migrate [--db-* flags] to <version> step the schema to <version>
//	goiabada-authserver [flags] recover [--db-* flags] --email <address> | --username <name> | <a repair that names no user> [flags]
//	                                                       restore sign-in for one user or repair settings (#498)
//	goiabada-authserver [flags] reencrypt [--db-* flags]   move every stored secret to the current
//	                                                       data key (#492)
//	goiabada-authserver [flags] rotate-admin-console-secret <prepare|status|complete|cancel> [flags]
//	                                                       stage, check, finish or cancel an admin
//	                                                       console client secret rotation (#1033)
//	goiabada-authserver healthcheck                        check the running server's /health (#808)
//
// Flags before `migrate` are the server's, and only the --db-* ones among them reach `migrate`;
// after it, only the --db-* flags are accepted, as after `reencrypt`, and one given there overrides the same flag given
// before. `healthcheck` takes no flags or arguments, and reads its listener from the environment.
// Any other first argument is refused.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"
	_ "time/tzdata" // embeds the zone database localzone.Install resolves TZ against (#49, #331, #432)

	"log/slog"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/bootstrap"
	"github.com/leodip/goiabada/authserver/internal/config"
	"github.com/leodip/goiabada/authserver/internal/data/datafactory"
	"github.com/leodip/goiabada/authserver/internal/dpop"
	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/handlers"
	"github.com/leodip/goiabada/authserver/internal/middleware"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/server"
	"github.com/leodip/goiabada/authserver/internal/sessionbackend"
	"github.com/leodip/goiabada/authserver/internal/sessionkeys"
	"github.com/leodip/goiabada/core/baseurl"
	"github.com/leodip/goiabada/core/buildinfo"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/healthcheck"
	"github.com/leodip/goiabada/core/localzone"
	"github.com/leodip/goiabada/core/logging"
	"github.com/leodip/goiabada/core/routing"
	"github.com/leodip/goiabada/core/sessionstore"
)

func main() {
	os.Exit(run())
}

// run is the process from its start to its stop, and answers the code main exits with, so what it
// defers is done on every path out of it.
func run() int {
	// The health check is recognized before anything else, and does nothing else: it reads its
	// listener's variables and asks /health, so no other setting, TZ included, can fail it, and a
	// check every 10 seconds writes no startup records (#808 decisions 2 and 3).
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		return healthcheck.Run(healthcheckListeners, os.Args[2:], os.Stderr)
	}
	// Behind a flag or `--` it is refused here, as a word that names no command is: the command is
	// found by the flag parse alone, which reads no variable and no file, so a TZ, a malformed
	// setting or a log level the server cannot use does not answer for a misplaced command (#808
	// decision 3). A command line whose flags do not parse is left to the configuration's parse.
	if commandArgs, ok := config.CommandArgs(os.Args[1:]); ok {
		if _, _, err := dispatch(commandArgs); err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			return migrateExitUsage
		}
	}

	// TZ is resolved again before anything else, so the first record is already in the zone the
	// deployment chose. The zone database this binary embeds is reachable only from here: a
	// dependency fixes the local zone during package initialization, before it registers, so on a
	// host with no zone database TZ was ignored. A TZ that names no zone, or a zone file that does
	// not load, takes a malformed variable's channel and code, one line on stderr and exit 2 (#331).
	if err := localzone.Install(); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		return migrateExitUsage
	}

	// The configuration and the log handler come before the first record. The
	// level and the format are per-server settings, so anything written ahead of
	// the install goes out in a shape the deployment did not choose, and a value
	// the handler cannot read has to stop the server rather than be silently
	// replaced by a default (#320).
	//
	// A variable that does not parse stops the process here, before `migrate` is dispatched as
	// well: the variable is its flag's default, and a malformed flag already exits 2 at this very
	// parse. So the refusal takes the flag's channel and code, one line on stderr, since no log
	// handler exists yet, and exit 2 (#434).
	cfg, loadErr := config.Load(flag.CommandLine, os.Args[1:])
	if loadErr != nil {
		fmt.Fprintf(os.Stderr, "%v\n", loadErr)
		return migrateExitUsage
	}
	if err := logging.Install(cfg.AuthServer.LogLevel, cfg.AuthServer.LogFormat); err != nil {
		slog.Error("unable to install the log handler", "error", err)
		return 1
	}

	// The command is chosen from what the flag parse left, not from os.Args: the parse stops at
	// the first argument that is not a flag, so reading os.Args[1] took `-db-type=mysql migrate
	// to 44` for a server start and migrated a database up that the operator asked to step down
	// (#424). A refusal is the operator's typo rather than a server event, so it goes to stderr
	// as one line and nothing is opened.
	commandArgs, command, err := dispatch(cfg.Args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		return migrateExitUsage
	}
	// `migrate`, `recover`, `reencrypt` and `rotate-admin-console-secret` read their own arguments
	// here, for the same reason: what they refuse, their --db-* flags and the TLS settings checked
	// against them, is the operator's to retype, and goes to stderr with nothing before it (#502).
	var migration migrateInvocation
	if command == "migrate" {
		var ok bool
		if migration, ok = readMigrateCommand(commandArgs, cfg.Database, os.Stderr); !ok {
			return migrateExitUsage
		}
	}
	var recovery recoverInvocation
	if command == "recover" {
		var ok bool
		if recovery, ok = readRecoverCommand(commandArgs, cfg.Database, os.Stdin, os.Stderr); !ok {
			return migrateExitUsage
		}
		recovery.adminConsoleBaseURL = cfg.AdminConsole.BaseURL
	}
	var reencryption reencryptInvocation
	if command == "reencrypt" {
		var ok bool
		if reencryption, ok = readReencryptCommand(commandArgs, cfg.Database, os.Stderr); !ok {
			return migrateExitUsage
		}
	}
	var secretRotation rotateAdminConsoleSecretInvocation
	if command == "rotate-admin-console-secret" {
		var ok bool
		if secretRotation, ok = readRotateAdminConsoleSecretCommand(commandArgs, cfg.Database, cfg.AdminConsole.OAuthClientSecret, os.Stdin, os.Stderr); !ok {
			return migrateExitUsage
		}
	}

	slog.Info("auth server started")
	slog.Info("build information",
		"version", buildinfo.Version,
		"build_date", buildinfo.BuildDate,
		"git_commit", buildinfo.GitCommit)
	slog.Info("config loaded")

	// `migrate` and `recover` run here: after the configuration is loaded, because they need
	// GOIABADA_DB_* and the --db-* flags given before them, and before the data-encryption key
	// is validated, because a schema migration touches no encrypted value and neither does a
	// recovery, which writes a password hash, clears an OTP seed and grants a permission and
	// decrypts nothing, and the key would otherwise be a precondition for repairing a database
	// on a deployment that has not set one (#268, #498). Only the logout tokens a recovery sends
	// after its commit need the key, to decrypt the signing key, so the recovery is handed the key
	// as read, and an unusable one leaves those unsent rather than refusing the recovery (#784
	// decision 11). Their arguments are the ones dispatch
	// left after the command's word, and the database configuration was handed to each reader by
	// value, so the --db-* flags it parsed among them override a copy and the loaded
	// configuration stays what the process was started with (#424).
	if command == "migrate" {
		return runMigrateCommand(migration, os.Stdout, os.Stderr)
	}
	if command == "recover" {
		return runRecoverCommand(recovery, datafactory.OpenDatabase, readRecoverDataKey(cfg), os.Stdout, os.Stderr)
	}
	// `reencrypt` needs both data keys, read from the two variables the server reads;
	// `rotate-admin-console-secret` needs the current data key for `prepare` and `complete`. Each
	// refuses an unusable key before opening anything (#492 decision 3, #1033).
	if command == "reencrypt" {
		return runReencryptCommand(reencryption, datafactory.OpenDatabase, readReencryptDataKeys(cfg), os.Stdout, os.Stderr)
	}
	if command == "rotate-admin-console-secret" {
		return runRotateAdminConsoleSecretCommand(secretRotation, datafactory.OpenDatabase, readRecoverDataKey(cfg), os.Stdout, os.Stderr)
	}

	// The process owns the signals, from here to its exit, so a stop arriving while the server is
	// still starting is handled rather than ending the process mid-step (#390 decisions 8 and 9).
	// On SIGTERM, what a container runtime sends, or SIGINT, signalled is cancelled: during startup
	// the running step finishes and no new one starts, and once the server runs, Start drains the
	// listeners and stops the background worker before returning. Installed after `migrate` is
	// dispatched, which is no server start.
	signalled, stopListeningForSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopListeningForSignals()
	startupCtx, finishStartup := watchStartup(signalled)

	// A trusted-proxy entry that is neither an IP nor a CIDR stops the server whatever
	// TRUST_PROXY_HEADERS says. Skipping it would leave a list of typos empty, which the real-IP
	// middleware reads as trusting any single hop, and a typo in a list trust is off for today
	// would otherwise surface only on the day trust is switched on (#425). It is checked after
	// `migrate` for the reason the encryption key is: that command serves no request, and a
	// setting only the server reads is no precondition for repairing a schema.
	trustedProxies, proxyErr := cfg.AuthServer.TrustedProxyRanges()
	if proxyErr != nil {
		slog.Error("the trusted proxy list is malformed, so the auth server cannot start", "error", proxyErr)
		return 1
	}

	// Validate the data-encryption key EARLY and build the data cipher from it
	// before the database is opened: NewDatabase checks the keys against the stored
	// data, and the seed seals under the current one. The key is supplied from the
	// environment and never co-located with the ciphertext (issue #83).
	currentDataKey, previousDataKey, aesKeyErr := cfg.DataKeys()
	if aesKeyErr != nil {
		// One record where three used to be, for the same reason decision 6 collapses the
		// banners: the two lines after the failure were prose an operator had to read as a
		// unit, and a JSON deployment received them as three unrelated records with the
		// remedy in a message field nothing could query (#320).
		slog.Error("the data encryption key is missing, malformed or the published sample key, so the auth server cannot start: set GOIABADA_AES_ENCRYPTION_KEY, and back it up separately from the database because every encrypted secret and signing key is unrecoverable without it",
			"error", aesKeyErr,
			"generate_with", "openssl rand -hex 32")
		return 1
	}
	// One cipher for the process, built here and handed to every consumer rather than set as a
	// package-wide key each of them reads (#434). It holds the previous key too, when one is set,
	// so a server opens a secret sealed under either key and seals under the current one (#492
	// decision 2).
	dataCipher, dataCipherErr := encryption.NewDataCipherWithPrevious(currentDataKey, previousDataKey)
	if dataCipherErr != nil {
		slog.Error("unable to initialize the data cipher", "error", dataCipherErr)
		return 1
	}
	slog.Info("data encryption key validated")

	logConfiguration(cfg)

	dir, err := os.Getwd()
	if err != nil {
		slog.Error("unable to determine the working directory", "error", err)
		return 1
	}
	slog.Info("current working directory", "directory", dir)

	now := time.Now()
	slog.Info("process clock",
		"time_zone", now.Location().String(),
		"local_time", now,
		"utc_time", now.UTC())

	// startupCtx is the root of the startup sequence below, and a shutdown signal is what ends it.
	// Everything it reaches takes a context rather than opening one where it lands (#386), and
	// reads its end as a stop rather than a failure: a wait (connecting, creating the database,
	// the migration lock) is cancelled at once; a migration file already running runs to its end
	// and the next does not start, leaving the schema clean at the version it reached; the seed,
	// one transaction, completes if it is under way and does not start otherwise (#390 decision
	// 9). A step stopped that way answers an error matching context.Canceled, and the start then
	// exits 0, as it does after a drain.
	database, err := datafactory.NewDatabase(startupCtx, &cfg.Database,
		currentDataKey, previousDataKey, cfg.AuthServer.LogSQL)
	if err != nil {
		if stoppedDuringStartup(startupCtx, err) {
			return stopCleanly()
		}
		if errors.Is(err, datafactory.ErrDataKeyMismatch) {
			slog.Error("the data encryption key does not decrypt the stored data, so the auth server cannot start",
				"error", err,
				"remedy", "set GOIABADA_AES_ENCRYPTION_KEY to the last key the stored data was encrypted under, from your backup of it: "+
					"the key the database was set up with, or after a rotation the key it was rotated to; "+
					"if GOIABADA_AES_ENCRYPTION_KEY_PREVIOUS was removed before goiabada-authserver reencrypt exited 0, "+
					"put GOIABADA_AES_ENCRYPTION_KEY_PREVIOUS back, start, and run goiabada-authserver reencrypt")
			return 1
		}
		if errors.Is(err, datafactory.ErrNoCurrentSigningKey) {
			slog.Error("the database holds no current signing key, so the auth server cannot start",
				"error", err,
				"remedy", "restore the database from a backup taken before its signing keys changed: "+
					"the auth server signs every token with the current signing key, and does not create one "+
					"for a database already set up")
			return 1
		}
		slog.Error("unable to create the database connection", "error", err)
		return 1
	}
	slog.Info("created database connection")
	// Closed on every return from here once nothing uses it: on a startup path nothing has, and
	// after the server only when Start reports its requests, its handed-off work and its cleanup
	// worker all finished. On SQLite the close is what checkpoints the WAL into goiabada.db, so a
	// stopped server leaves the database in one file (#542). A stop whose work outlived its
	// timeouts leaves the database to the process exit instead: closing the pool under that work
	// would only turn its next query into an error a moment before the exit ends it, and SQLite
	// replays the WAL at the next start.
	closeOnReturn := true
	defer func() {
		if closeOnReturn {
			closeDatabase(database)
		}
	}()

	// An empty database is seeded here, in the mode the configuration selects, before the server
	// listens. A seed commits whole or not at all and the next start retries it (#386, #424), so a
	// signal keeps one from beginning and lets one under way commit. bootstrap owns the choice and
	// the records; main owns only what the process does next.
	outcome, err := bootstrap.Run(startupCtx, database, dataCipher, bootstrap.Config{
		SignInIdentifier: cfg.SignInIdentifier, EmailCollection: cfg.EmailCollection, AdminUsername: cfg.AdminUsername, AdminEmail: cfg.AdminEmail,
		AdminPassword:       cfg.AdminPassword,
		AppName:             cfg.AppName,
		AuthServerBaseURL:   cfg.AuthServer.BaseURL,
		AdminConsoleBaseURL: cfg.AdminConsole.BaseURL,
		OAuthClientSecret:   cfg.AdminConsole.OAuthClientSecret,
		BootstrapEnvOutFile: cfg.AuthServer.BootstrapEnvOutFile,
	})
	if err != nil {
		if stoppedDuringStartup(startupCtx, err) {
			return stopCleanly()
		}
		slog.Error("unable to bootstrap the database", "error", err)
		return 1
	}
	switch outcome {
	case bootstrap.Exit:
		// The legacy two-step seed ends the process whatever happens next, but a signal that
		// arrived while it ran is still a stop during startup, said as every other one is.
		if finishStartup() {
			return stopCleanly()
		}
		return 0
	case bootstrap.Refused:
		return 1
	}

	// Seed admin-console-client's Account return URI on upgraded deployments when the client has
	// zero Account return URIs, before checking whether all configured console URIs are registered
	// (#1277). A DB error logs a warning and lets startup continue unless a shutdown signal stopped
	// it.
	if stopped := seedAdminConsoleAccountReturnURIAtStartup(
		startupCtx,
		database,
		audit.NewLogger(database, middleware.NewAuditSwitches(database), middleware.ActingUser{}),
		cfg.AdminConsole.BaseURL,
	); stopped {
		return stopCleanly()
	}

	// The stored issuer is checked once, here, against the rule a save applies to a changed one.
	// A read that fails stops nothing: the check only reports, and the settings middleware answers
	// every request without settings with its own fault.
	if settings, settingsErr := database.GetSettingsByID(startupCtx, nil, 1); settingsErr != nil {
		slog.Warn("unable to read the settings, so the stored issuer is not checked", "error", settingsErr)
	} else if settings != nil {
		logStoredIssuer(settings.Issuer, cfg.AuthServer.BaseURL)
	}
	logInvalidEmailTemplates(startupCtx, database)
	logUnregisteredAdminConsoleURIs(startupCtx, database, cfg.AdminConsole.BaseURL)
	logPermissionRenames(startupCtx, database)

	// Validate and decode the session keys for normal operation, after the bootstrap check,
	// which mints them on a fresh install. previousKeys is nil unless an operator is rotating
	// the session keys: the store seals with the current pair and opens with the current pair
	// and then this one, so a rotation signs nobody out; the operator removes the two _PREVIOUS
	// variables once the maximum session lifetime has passed (#269, #270, #434).
	currentKeys, previousKeys, sessionKeysErr := cfg.AuthServer.SessionKeys()
	if sessionKeysErr != nil {
		logSessionKeysRefused(startupCtx, sessionKeysErr, cfg.AuthServer.BootstrapEnvOutFile)
		return 1
	}
	slog.Info("session keys validated")

	logBrandSafeMode(cfg.AuthServer.BrandSafeMode)

	slog.Info("cookie security derived from the base URL",
		"cookie_secure", cfg.AuthServer.IsCookieSecure())

	if previousKeys != nil {
		slog.Info("previous session keys configured: a session sealed under them still opens")
	}

	// The session lives in the database and the browser carries nothing but a sealed,
	// opaque identifier, about 140 characters in one cookie whatever a deployment
	// configures and whatever claims it mints: one version byte, a 24 byte nonce, 64
	// characters of identifier and a 16 byte tag, base64 encoded once. What it replaces
	// put the whole session in the cookie and split the ciphertext across up to fifty of
	// them, which is why this deployment's documentation had to tell operators to enlarge
	// their proxy buffers (#266, #270).
	//
	// The backend is scoped to this application's own rows at construction, so no code
	// path here can name an admin console session however it is composed.
	sessionStore, err := newSessionStore(
		sessionbackend.NewAuthServerBackend(database),
		sessionbackend.NewKeepSignedIn(database),
		sessionbackend.NewMaxLifetime(database),
		cfg.AuthServer.IsCookieSecure(),
		currentKeys,
		previousKeys,
	)
	if err != nil {
		slog.Error("unable to initialize the session store", "error", err)
		return 1
	}

	slog.Info("initialized server-side session store")

	// DPoP proofs at the token endpoint name the public base URL, never the internal one, and carry
	// nonces under keys derived from the current session authentication key and, while a rotation
	// is under way, the previous one: minted under the current key and accepted under either, so
	// instances on opposite sides of a rotation's swap accept each other's nonces (#42 decisions 6
	// and 7, #893). Each proof is recorded in the database, so it can be accepted at most once
	// across all instances sharing the database (decision 9).
	proofChecker, err := dpop.NewChecker(cfg.AuthServer.BaseURL)
	if err != nil {
		slog.Error("the auth server base URL cannot be used to check DPoP proofs", "error", err)
		return 1
	}
	tokenProofs := handlers.TokenProofs{Checker: proofChecker, Nonces: newTokenNonces(currentKeys, previousKeys), Replays: database}

	r := routing.New()
	s := server.NewServer(r, database, sessionStore, dataCipher, trustedProxies, cfg, tokenProofs)

	// A signal that arrived during the steps above that read no context, the session keys and the
	// store, is still a stop during startup: the server does not start. From here on a signal is
	// the running server's to say and to act on.
	if finishStartup() {
		return stopCleanly()
	}

	// The server just gets told when to stop. Start has drained whatever it started by the time it
	// returns, says whether all of it finished in time, and logs no error: this is the one record,
	// and the one exit, for all of them (#426).
	drained, err := s.Start(signalled)
	if !drained {
		closeOnReturn = false
		slog.Warn("work using the database outlived the shutdown, so the database is left to the process exit")
	}
	if err != nil {
		slog.Error("the auth server stopped on an error", "error", err)
		return 1
	}

	slog.Info("auth server stopped")
	return 0
}

// closeDatabase closes the database once the process is done with it. A close that fails stops
// nothing, since the process is ending; on SQLite it leaves the WAL beside the database, which the
// next start reads, so it is a warning.
func closeDatabase(database io.Closer) {
	if err := database.Close(); err != nil {
		slog.Warn("unable to close the database", "error", err)
	}
}

// watchStartup answers the context the startup steps run under, which ends when signalled does,
// and finish, which hands the signal over to the running server.
//
// The record saying the signal arrived is written when it arrives, with the running server's own
// message so both phases read alike in an aggregator, and the startup context ends only after it,
// so whatever a step says about its stop, such as where a migration stopped, follows it. finish
// reports whether the signal arrived during startup; when it did, the record has been written,
// and when it did not, nothing here will write it, so the running server's drain says it once.
func watchStartup(signalled context.Context) (startup context.Context, finish func() (stopped bool)) {
	startup, endStartup := context.WithCancel(context.Background())
	stopWatching := context.AfterFunc(signalled, func() {
		slog.InfoContext(signalled, "shutdown signal received")
		endStartup()
	})
	return startup, func() bool {
		if stopWatching() {
			endStartup()
			return false
		}
		<-startup.Done()
		return true
	}
}

// stoppedDuringStartup reports whether err is a startup step's answer to the shutdown signal
// rather than a failure: the signal arrived, and the step answered with the cancellation it
// caused. A step that failed for its own reason while the signal arrived is still a failure.
func stoppedDuringStartup(startup context.Context, err error) bool {
	return startup.Err() != nil && errors.Is(err, context.Canceled)
}

// stopCleanly ends a start the shutdown signal stopped: the running step finished and nothing new
// started, so the platform's request was carried out cleanly, and it answers exit code 0, as a
// drain does. Kubernetes restarts the container whatever the code, and Compose does not restart
// one it was told to stop (#390 decision 9).
func stopCleanly() int {
	slog.Info("auth server stopped")
	return 0
}

// sessionKeysPrevious and sessionKeysRequired are the auth server's two session-key pairs, by the
// variables a deployment sets them in.
var (
	sessionKeysPrevious = []string{
		"GOIABADA_AUTHSERVER_SESSION_AUTHENTICATION_KEY_PREVIOUS",
		"GOIABADA_AUTHSERVER_SESSION_ENCRYPTION_KEY_PREVIOUS",
	}
	sessionKeysRequired = []string{
		"GOIABADA_AUTHSERVER_SESSION_AUTHENTICATION_KEY",
		"GOIABADA_AUTHSERVER_SESSION_ENCRYPTION_KEY",
	}
)

// logConfiguration writes the configuration record every start carries. It names the rate limiter
// switch, which governs only the limits counted by an IP address: those counted by a user or an
// email apply either way, so off is the default #219 chose rather than a fault, and the record is
// Info whatever it says. Nothing else is said at startup about it beyond the two proxy-trust
// warnings, which fire only with the switch on (#503).
func logConfiguration(cfg *config.Config) {
	slog.Info("using configuration",
		"auth_server_base_url", cfg.AuthServer.BaseURL,
		"auth_server_internal_base_url", cfg.AuthServer.InternalBaseURL,
		"admin_console_base_url", redactURLWithAt(cfg.AdminConsole.BaseURL),
		"debug_api_requests", cfg.AuthServer.DebugAPIRequests,
		"rate_limiter_enabled", cfg.AuthServer.RateLimiterEnabled)
}

// logSessionKeysRefused reports the session keys the auth server stops on, by what is wrong with
// them, since the remedy differs. Every refusal went to the bootstrap record, which told an operator
// who had added one half of a previous pair, or who had never had a bootstrap file, to copy every
// credential out of one. The error names the variable in all three cases:
//   - a previous pair set in part or malformed is a rotation mistake, and the record says to set
//     both halves or neither;
//   - a current key, where the legacy two-step bootstrap wrote a file, is a credential not yet
//     carried over from it, and the bootstrap record says so;
//   - a current key anywhere else, the single-step mode the setup wizard configures, has no file
//     to copy from, and the record names the two variables and how to generate them.
func logSessionKeysRefused(ctx context.Context, err error, bootstrapFile string) {
	var previousErr *sessionstore.PreviousKeysError
	switch {
	case errors.As(err, &previousErr):
		slog.ErrorContext(ctx, "the previous session key pair is incomplete or malformed, so the auth server cannot start: set both of its variables, or neither once the rotation is done",
			"error", err,
			"previous", sessionKeysPrevious)
	case bootstrapFile != "":
		bootstrap.LogCredentialsNotConfigured(ctx, err, bootstrapFile)
	default:
		slog.ErrorContext(ctx, "the auth server session keys are missing or malformed, so the auth server cannot start",
			"error", err,
			"required", sessionKeysRequired,
			"generate_with", "openssl rand -hex 64 (authentication key), openssl rand -hex 32 (encryption key)")
	}
}

// healthcheckListeners names the auth server's listener variables, and the defaults its
// configuration gives them, for the healthcheck command.
var healthcheckListeners = healthcheck.Listeners{
	Command:          "goiabada-authserver",
	HTTPHost:         "GOIABADA_AUTHSERVER_LISTEN_HOST_HTTP",
	HTTPPort:         "GOIABADA_AUTHSERVER_LISTEN_PORT_HTTP",
	HTTPSHost:        "GOIABADA_AUTHSERVER_LISTEN_HOST_HTTPS",
	HTTPSPort:        "GOIABADA_AUTHSERVER_LISTEN_PORT_HTTPS",
	CertFile:         "GOIABADA_AUTHSERVER_CERTFILE",
	KeyFile:          "GOIABADA_AUTHSERVER_KEYFILE",
	DefaultHost:      config.DefaultListenHost,
	DefaultHTTPPort:  config.DefaultListenPortHTTP,
	DefaultHTTPSPort: config.DefaultListenPortHTTPS,
}

// dispatch chooses the command from the positional arguments the flag parse left: none serves,
// a first `migrate` hands the rest to the schema subcommand, a first `recover` to the one that
// restores sign-in for a user (#498), a first `reencrypt` to the one that moves every stored secret
// to the current data key (#492), and anything else is refused, before a database is opened.
// A typo such as `migrat to 44` used to start the server and migrate the database up, the
// opposite of what was asked (#424). `healthcheck` runs before the parse when it is the first
// argument, so it arrives here only behind a flag or `--`, and is refused for taking none (#808).
func dispatch(args []string) (rest []string, command string, err error) {
	if len(args) == 0 {
		return nil, "", nil
	}
	switch args[0] {
	case "migrate":
		return args[1:], "migrate", nil
	case "recover":
		return args[1:], "recover", nil
	case "reencrypt":
		return args[1:], "reencrypt", nil
	case "rotate-admin-console-secret":
		return args[1:], "rotate-admin-console-secret", nil
	case "healthcheck":
		return nil, "", healthcheck.ArgumentsRefused("goiabada-authserver")
	}
	return nil, "", errs.Errorf("unknown command %q: run goiabada-authserver [flags] with no "+
		"command to start the server, goiabada-authserver [flags] migrate version, or "+
		"goiabada-authserver [flags] migrate to <version>, to manage the schema, "+
		"goiabada-authserver [flags] recover --email <address> | --username <name> | <a repair that names no user> [flags], "+
		"to restore sign-in or repair settings, goiabada-authserver [flags] reencrypt, to move every stored secret to the "+
		"current data key, goiabada-authserver [flags] rotate-admin-console-secret <prepare|status|complete|cancel>, "+
		"to rotate the admin console client secret, or goiabada-authserver healthcheck, alone, to check the running server's "+
		"health; the server's flags go before the command", args[0])
}

// newSessionStore builds the auth server's browser session store over backend.
//
// A sign-in in progress keeps a cookie with an expiry, its row's flat 30 minutes, so a browser
// restart mid-sign-in keeps the steps already done. A signed-in session's cookie keeps one, set per
// save and per refresh from the row's own expires_at, only while keepSignedIn answers true for it:
// the Keep users signed in after the browser closes setting, and under Let each user choose the
// session's recorded answer. Otherwise it ends with the browser (#743 decisions 2 and 5). Each
// write or touch of a signed-in session also asks maxLifetime for that session's maximum lifetime
// (#1107 decision 9). The admin console's cookie always ends with the browser and supplies no
// maximum-lifetime rule, and the trade is argued in full in #266. A function of its own so the
// choice is pinned where it is made: the store's tests pin what each lifetime writes, and this
// package's pin which one this binary passes (#431).
//
// It is built with a ConditionalBackend, so the store can write a session on condition nothing
// wrote it since its request read it, which is what keeps a ceremony step from putting back a
// sign-in another tab has replaced (#579).
func newSessionStore(backend sessionstore.ConditionalBackend, keepSignedIn sessionstore.KeepSignedIn,
	maxLifetime sessionstore.MaxLifetime, secure bool,
	current sessionstore.KeyPair, previous *sessionstore.KeyPair) (*sessionstore.ConditionalStore, error) {
	store, err := sessionstore.NewServerSideStore(backend, sessionkeys.SessionIdentifier, secure,
		sessionstore.PersistentCookie(keepSignedIn).WithMaxLifetime(maxLifetime), current, previous)
	if err != nil {
		return nil, err
	}
	return sessionstore.NewConditionalStore(store, backend)
}

// newTokenNonces builds the token endpoint's DPoP nonces from the auth server's current session
// authentication key and, while a session key rotation is under way, its previous one: nonces are
// minted under the current key and accepted under either (#893). A function of its own so the
// previous-key wiring is pinned where main builds it, as newSessionStore's lifetime choice is.
func newTokenNonces(current sessionstore.KeyPair, previous *sessionstore.KeyPair) *dpop.Nonces {
	var previousAuthKey []byte
	if previous != nil {
		previousAuthKey = previous.AuthenticationKey
	}
	return dpop.NewNonces(current.AuthenticationKey, previousAuthKey)
}

// logStoredIssuer writes the record a start carries when the stored issuer is one the issuer rule
// refuses, and nothing otherwise. Such an issuer is still served, in tokens, in discovery and in
// iss, until the operator changes it: changing it makes every relying party that checks iss reject
// tokens until reconfigured and signs every administrator out of the admin console, so the operator
// picks the moment (#576 decision 4). The record is a Warn, as the plain-HTTP one is, since the
// server runs as it did and somebody should still change a setting. An issuer that may carry a
// secret (user info, a query, a fragment, or an unparseable value) is omitted from the log record
// (RFC 3986 section 3.2.1, #713 decision 12).
func logStoredIssuer(issuer, baseURL string) {
	if oidc.IssuerIsAcceptable(issuer, baseURL) {
		return
	}
	const remedy = "in the admin console's general settings, change the issuer to an https URL with no query, fragment or user info, or to the base URL, once the relying parties that check iss can be reconfigured with it"
	switch {
	case baseurl.SafeToPrint(issuer) && baseurl.SafeToPrint(baseURL):
		slog.Warn("the stored issuer is neither a valid https URL with no query, fragment or user info nor the auth server's valid base URL, as RFC 8414, RFC 9207 and OpenID Connect Discovery require of an issuer; it is served unchanged until it is changed",
			"issuer", issuer,
			"auth_server_base_url", baseURL,
			"remedy", remedy)
	case baseurl.SafeToPrint(baseURL):
		slog.Warn("the stored issuer is neither a valid https URL with no query, fragment or user info nor the auth server's valid base URL, as RFC 8414, RFC 9207 and OpenID Connect Discovery require of an issuer; it is served unchanged until it is changed",
			"auth_server_base_url", baseURL,
			"remedy", remedy)
	default:
		slog.Warn("the stored issuer is neither a valid https URL with no query, fragment or user info nor the auth server's valid base URL, as RFC 8414, RFC 9207 and OpenID Connect Discovery require of an issuer; it is served unchanged until it is changed",
			"remedy", remedy)
	}
}

// logBrandSafeMode writes the record a start carries while the brand safe mode switch is on, and
// nothing otherwise. Every page is then drawn without any brand's custom CSS, custom palette or
// uploaded font until the variable is unset and the server restarts, which an operator who turned it
// on to fix a brand must not forget (#816). The record is a Warn, as the stored issuer's is: the
// server runs, and somebody should still change a setting.
func logBrandSafeMode(enabled bool) {
	if !enabled {
		return
	}
	slog.Warn("brand safe mode is on, so every page is drawn without any brand's custom css, custom palette or uploaded font",
		"setting", "GOIABADA_AUTHSERVER_BRAND_SAFE_MODE",
		"remedy", "once the brand is fixed, unset the setting and restart the auth server")
}
