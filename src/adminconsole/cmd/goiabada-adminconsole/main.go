// Command goiabada-adminconsole is the Goiabada admin console: the web UI an administrator manages
// users, groups, clients, resources and settings with, and a user manages their own account with.
//
//	goiabada-adminconsole [flags]           start the admin console
//	goiabada-adminconsole healthcheck       check the running console's /health (#808)
//	goiabada-adminconsole check-authserver  make the console's settings call to the auth server once
//
// The flags take no command after them. `healthcheck` and `check-authserver` take no flags or
// arguments, reading what they need from the environment; any other word on the command line is
// refused with exit 2 before the console does anything else (#808 decisions 5 and 6).
//
// It is configured by GOIABADA_ environment variables, most with a flag over them. It keeps no
// database: everything it reads and writes goes through the auth server's admin and account APIs,
// and its browser sessions are stored on the auth server as ciphertext under the console's own
// session keys, which the auth server holds no key for (#266). A configuration it cannot use stops
// it before it serves anything: a malformed number or boolean, a malformed base URL, an internal CA
// file that cannot be read or holds no certificate, or a TZ that names no zone, with one line on
// stderr and exit 2;
// missing session keys, a missing client secret, a malformed trusted proxy list or a client secret
// the auth server refuses with one record and exit 1. It waits for the auth server to issue its
// token before it listens (#542).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata" // embeds the zone database localzone.Install resolves TZ against (#49, #331, #432)

	"github.com/leodip/goiabada/adminconsole/internal/config"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/publicsettings"
	"github.com/leodip/goiabada/adminconsole/internal/releasecheck"
	"github.com/leodip/goiabada/adminconsole/internal/server"
	"github.com/leodip/goiabada/adminconsole/internal/sessionbackend"
	"github.com/leodip/goiabada/adminconsole/internal/sessionkeys"
	"github.com/leodip/goiabada/adminconsole/internal/upstreammetrics"
	"github.com/leodip/goiabada/core/buildinfo"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/healthcheck"
	"github.com/leodip/goiabada/core/localzone"
	"github.com/leodip/goiabada/core/logging"
	"github.com/leodip/goiabada/core/metrics"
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
	// So is the check of the auth server, which reads only the auth server's two URLs and the
	// internal CA file, so an operator can run it beside a console that cannot start (#808
	// decision 6).
	if len(os.Args) > 1 && os.Args[1] == "check-authserver" {
		return checkAuthServer(os.Args[2:], os.Stdout, os.Stderr)
	}
	// A word the parse leaves names no command: the console used to ignore it, and every flag after
	// it, and start. It is refused here, with the channel and code of a bad flag, before anything
	// else: the words are found by the flag parse alone, which reads no variable and no file, so a
	// TZ, a malformed setting or an internal CA file that cannot be read does not answer for them,
	// and no key is read and the auth server is not called (#808 decisions 3, 5 and 6). A command
	// line whose flags do not parse is left to the configuration's parse.
	if commandArgs, ok := config.CommandArgs(os.Args[1:]); ok {
		if err := dispatch(commandArgs); err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			return 2
		}
	}

	// TZ is resolved again before anything else, so the first record is already in the zone the
	// deployment chose. The zone database this binary embeds is reachable only from here: a
	// dependency fixes the local zone during package initialization, before it registers, so on a
	// host with no zone database TZ was ignored. A TZ that names no zone, or a zone file that does
	// not load, takes a malformed variable's channel and code, one line on stderr and exit 2 (#331).
	if err := localzone.Install(); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		return 2
	}

	// The configuration and the log handler come before the first record. The
	// level and the format are per-server settings, so anything written ahead of
	// the install goes out in a shape the deployment did not choose, and a value
	// the handler cannot read has to stop the server rather than be silently
	// replaced by a default (#320).
	//
	// A numeric or boolean variable that does not parse, a base URL failing the base-URL rule
	// (#713), or an internal CA file Load cannot build a pool from (#525), stops the server here,
	// all of them named at once. It goes to stderr as one line and exits 2, which is what a bad
	// flag already gets from flag.CommandLine, because no log handler exists yet to write it
	// through (#434).
	//
	// It is loaded once, here, and handed on: the server and every handler receive the values
	// they use when they are built (#441).
	cfg, loadErr := config.Load(flag.CommandLine, os.Args[1:])
	if loadErr != nil {
		fmt.Fprintf(os.Stderr, "%v\n", loadErr)
		return 2
	}
	if err := logging.Install(cfg.AdminConsole.LogLevel, cfg.AdminConsole.LogFormat); err != nil {
		slog.Error("unable to install the log handler", "error", err)
		return 1
	}

	// A trusted-proxy entry that is neither an IP nor a CIDR stops the server whatever
	// TRUST_PROXY_HEADERS says. Skipping it would leave a list of typos empty, which the real-IP
	// middleware reads as trusting any single hop, and a typo in a list trust is off for today
	// would otherwise surface only on the day trust is switched on (#425).
	trustedProxies, proxyErr := cfg.AdminConsole.TrustedProxyRanges()
	if proxyErr != nil {
		slog.Error("the trusted proxy list is malformed, so the admin console cannot start", "error", proxyErr)
		return 1
	}

	// The root pool every call this process makes to the auth server verifies the peer's
	// certificate against: the system roots, plus the CA file the configuration names when
	// there is one. Load read it once, refusing above a file it cannot build a pool from, so an
	// internal URL a private CA signed verifies from the first call rather than the first page an
	// administrator happens to open (#525).
	internalRoots := cfg.AdminConsole.InternalRoots

	slog.Info("admin console started")
	slog.Info("build information",
		"version", buildinfo.Version,
		"build_date", buildinfo.BuildDate,
		"git_commit", buildinfo.GitCommit)
	slog.Info("config loaded")

	// Refuse a configuration carried over from a release where the client id and the issuer
	// were settings here. Both now come from the auth server that owns them, so a value left
	// behind is either ignored or points this module at a client the auth server never
	// provisioned (#285).
	if err := config.ValidateRemovedAdminConsoleVars(); err != nil {
		slog.Error("the configuration sets variables that were removed, so the admin console cannot start",
			"error", err)
		return 1
	}

	// Validate and decode the session keys EARLY - fail fast if missing or invalid.
	// previousKeys is nil unless an operator is rotating the session keys: the store seals
	// with the current pair and opens with the current pair and then this one, so a rotation
	// signs nobody out; the operator removes the two _PREVIOUS variables once the maximum
	// session lifetime has passed (#269, #270, #434).
	currentKeys, previousKeys, err := cfg.AdminConsole.SessionKeys()
	if err != nil {
		logSessionKeysNotConfigured(err)
		return 1
	}
	slog.Info("session keys validated")

	// Validate OAuth credentials EARLY - fail fast if missing
	// One block, keyed on the secret: the client id is no longer configuration, so the only
	// half of the credential a deployment supplies is the secret (#285). The only check, too:
	// Start used to repeat it with TrimSpace, so a secret of blanks passed here and stopped the
	// console there (#426).
	if strings.TrimSpace(cfg.AdminConsole.OAuthClientSecret) == "" {
		logBootstrapCredentialsNotConfigured()
		return 1
	}
	// The same rule the auth server applies to its Admin API's client authentication save, its
	// recovery action and its first start (#952, #1033). A secret that does not meet it once
	// signed no client out, but left a weak credential in place; catching it here names the
	// variable at startup instead of at the token endpoint.
	if secretErr := validateConfiguredClientSecret(cfg.AdminConsole.OAuthClientSecret); secretErr != nil {
		slog.Error("the configured admin console client secret does not meet the client secret rule, so the admin console cannot start",
			"error", secretErr,
			"remedy", "set GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET to the 60-character secret admin-console-client holds in the auth server's database; "+
				"if the stored secret predates this rule, stage a replacement with goiabada-authserver rotate-admin-console-secret prepare --secret-stdin, "+
				"set this variable to it, then run rotate-admin-console-secret complete after a fresh administrator sign-in")
		return 1
	}
	slog.Info("oauth credentials validated")

	slog.Info("using configuration",
		"auth_server_base_url", cfg.AuthServer.BaseURL,
		"auth_server_internal_base_url", cfg.AuthServer.InternalBaseURL,
		"admin_console_base_url", cfg.AdminConsole.BaseURL)

	dir, err := os.Getwd()
	if err != nil {
		slog.Error("unable to determine the current working directory", "error", err)
		return 1
	}
	slog.Info("current working directory", "directory", dir)

	// The admin console keeps the token response in its session, and session.Values is a
	// map[string]any, so gob has to be told the concrete type before it can decode one back.
	// This registration is live: handler_auth_callback.go writes the value and
	// internal/middleware reads it, both as sessionkeys.StoredTokenResponse, registered under the
	// name core/oauth.TokenResponse was registered under when the session stored it. That name and
	// the shape's field names are written into every session in flight, and an administrator whose
	// session cannot be decoded is signed out; sessionkeys' tests pin both, against a session
	// written before the shape existed and against the previous binary's read (#338, #482).
	sessionkeys.RegisterStoredTokenResponse()

	now := time.Now()
	slog.Info("process clock",
		"time_zone", now.Location().String(),
		"local_time", now,
		"utc_time", now.UTC())

	slog.Info("cookie security derived from the base URL",
		"cookie_secure", cfg.AdminConsole.IsCookieSecure())

	if previousKeys != nil {
		slog.Info("previous session keys configured: a session sealed under them still opens")
	}

	// The session lives in a row on the auth server's side of the wire and the browser
	// carries nothing but a signed, opaque identifier. This module keeps no database
	// connection of its own, deliberately, so it reaches that row through the auth
	// server's session endpoint with a client_credentials token carrying one narrow
	// permission.
	//
	// What crosses the wire is ciphertext encrypted with this module's own session keys,
	// so the auth server stores bytes it holds no key for: administrator tokens are the
	// highest value tokens in the deployment, and a dump of the auth server's database
	// yields none of them, which is the invariant it has today and this must not spend.
	//
	// What it replaces put the whole session, an entire token set included, in the cookie
	// and split the ciphertext across up to fifty of them (#266).
	//
	// The bearer is a client_credentials token from the one token client, cached by
	// SessionTokenSource; the backend asks it for one and knows nothing of the grant. The same
	// token client and HTTP client go to the server, for the sign-in's exchange, the refresh and
	// the JWKS fetch, so no second construction can drift from this one (#441).
	//
	// Every one of those clients records its calls to the auth server on the metrics registry, each
	// under its own target, through the one upstream recorder registered here; the settings cache
	// counts its lookups there too. The registry is served only when the metrics listener is enabled
	// (#400 decision 6).
	registry := metrics.NewRegistry()
	upstream := upstreammetrics.Register(registry)

	authServerBaseURL := cfg.AuthServer.GetEffectiveBaseURL()
	authServerHTTPClient := oauthclient.NewAuthServerHTTPClient(internalRoots)
	tokenClient := newTokenClient(cfg, authServerHTTPClient, upstream)
	tokenSource := oauthclient.NewSessionTokenSource(tokenClient)

	sessionStore, err := newSessionStore(
		sessionbackend.New(authServerBaseURL, tokenSource, internalRoots, upstream),
		cfg.AdminConsole.IsCookieSecure(),
		currentKeys,
		previousKeys,
	)
	if err != nil {
		slog.Error("unable to initialize the session store", "error", err)
		return 1
	}

	slog.Info("initialized server-side session store")

	// Initialize settings cache (fetches from authserver public API)
	// Prefer internal base URL for server-to-server communication
	settingsCache := publicsettings.NewCache(
		publicsettings.NewClient(cfg.AuthServer.GetEffectiveBaseURL(), internalRoots, upstream), publicsettings.DefaultTTL, registry)
	slog.Info("initialized settings cache with 30s TTL")

	// The process owns the signals, as the auth server's does; the console just gets told when to
	// stop. On SIGTERM (what a container runtime sends) or SIGINT, ctx is cancelled: a wait for the
	// auth server below ends, and Start drains the listeners before returning. Before #426 nothing
	// listened, and SIGTERM cut off every request in flight.
	ctx, stopListeningForSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopListeningForSignals()

	// The auth server has to accept this console's client before the console listens, because
	// every page needs the token asked for here. A console holding a secret the auth server's
	// database does not hold used to start, pass /health and answer every page with 500, so on
	// Kubernetes a rollout replaced working pods with it: a newly generated secrets file applied to
	// a running deployment did that at the next restart. Refused, the console stops, and its pod
	// never becomes ready, so a rollout waits with the earlier pods serving. An auth server not
	// answering yet, as on a first start, is waited for. The token is the session store's, cached,
	// so the first page uses it (#542).
	if err := awaitAuthServerAcceptsClient(ctx, tokenSource, authServerRetryDelay); err != nil {
		if ctx.Err() != nil {
			slog.Info("admin console stopped")
			return 0
		}
		logClientRefused(err)
		return 1
	}
	slog.Info("the auth server issued the admin console's token")

	releaseChecker := releasecheck.New(buildinfo.Version, cfg.AdminConsole.ReleaseCheckEnabled)

	r := routing.New()
	s := server.NewServer(r, sessionStore, settingsCache, trustedProxies, cfg, authServerHTTPClient, internalRoots, tokenClient, registry, upstream, releaseChecker)

	// Start logs none of its errors: this is the one record, and the one exit, for all of them.
	if err := s.Start(ctx); err != nil {
		slog.Error("the admin console stopped on an error", "error", err)
		return 1
	}

	slog.Info("admin console stopped")
	return 0
}

// healthcheckListeners names the admin console's listener variables, and the defaults its
// configuration gives them, for the healthcheck command.
var healthcheckListeners = healthcheck.Listeners{
	Command:          "goiabada-adminconsole",
	HTTPHost:         "GOIABADA_ADMINCONSOLE_LISTEN_HOST_HTTP",
	HTTPPort:         "GOIABADA_ADMINCONSOLE_LISTEN_PORT_HTTP",
	HTTPSHost:        "GOIABADA_ADMINCONSOLE_LISTEN_HOST_HTTPS",
	HTTPSPort:        "GOIABADA_ADMINCONSOLE_LISTEN_PORT_HTTPS",
	CertFile:         "GOIABADA_ADMINCONSOLE_CERTFILE",
	KeyFile:          "GOIABADA_ADMINCONSOLE_KEYFILE",
	DefaultHost:      config.DefaultListenHost,
	DefaultHTTPPort:  config.DefaultListenPortHTTP,
	DefaultHTTPSPort: config.DefaultListenPortHTTPS,
}

// dispatch refuses the positional arguments the flag parse leaves, since the console's flags take no
// command: none serves, and any word is refused, naming it and the commands there are, as the auth
// server refuses one since #424. `healthcheck` and `check-authserver` run before it when they are
// the first argument, so they arrive here only behind a flag or `--`, and are refused for taking
// none (#808 decisions 5 and 6).
func dispatch(args []string) error {
	if len(args) == 0 {
		return nil
	}
	switch args[0] {
	case "healthcheck":
		return healthcheck.ArgumentsRefused("goiabada-adminconsole")
	case "check-authserver":
		return checkAuthServerRefused()
	}
	return errs.Errorf("unknown command %q: run goiabada-adminconsole [flags], with no command, to "+
		"start the admin console, goiabada-adminconsole healthcheck, alone, to check the running "+
		"console's health, or goiabada-adminconsole check-authserver, alone, to check that the console "+
		"reaches the auth server", args[0])
}

// newTokenClient builds the console's one token client, which makes all three of its grants. The
// token URL is the effective auth server base URL joined through TokenEndpointURL, so a configured
// base URL ending in a slash still reaches /auth/token. The admin console is always the client the
// seeder provisions, so the identifier is the constant and only the secret is per deployment
// (#285, #441). Its grants are recorded by upstream (#400).
func newTokenClient(cfg *config.Config, httpClient *http.Client, upstream *upstreammetrics.Recorder) *oauthclient.TokenClient {
	return oauthclient.NewTokenClient(
		oauthclient.TokenEndpointURL(cfg.AuthServer.GetEffectiveBaseURL()),
		builtin.AdminConsoleClientIdentifier,
		cfg.AdminConsole.OAuthClientSecret,
		httpClient,
		upstream,
	)
}

// logSessionKeysNotConfigured reports session keys the console cannot use, which
// it needs before it can seal a cookie and therefore before it can serve anything.
//
// A previous pair set in part or malformed is a rotation mistake rather than a key
// the deployment lacks, so it gets a record of its own, naming the two _PREVIOUS
// variables to set both of or neither: this one's required list and generate_with
// pointed that operator at the current keys, which are fine.
//
// One record where three used to be, for the reason decision 6 collapses the
// banners: the failure, the two variables to set and the command that generates
// them are one instruction, and as three records a JSON deployment received them
// unrelated, with the remedy in a message field nothing could query. It is a
// function rather than three lines inside run so that the record has a seam to be
// asserted at (#320).
func logSessionKeysNotConfigured(err error) {
	var previousErr *sessionstore.PreviousKeysError
	if errors.As(err, &previousErr) {
		slog.Error("the previous session key pair is incomplete or malformed, so the admin console cannot start: set both of its variables, or neither once the rotation is done",
			"error", err,
			"previous", []string{
				"GOIABADA_ADMINCONSOLE_SESSION_AUTHENTICATION_KEY_PREVIOUS",
				"GOIABADA_ADMINCONSOLE_SESSION_ENCRYPTION_KEY_PREVIOUS",
			})
		return
	}
	slog.Error("the admin console session keys are missing or malformed, so the admin console cannot start",
		"error", err,
		"required", []string{
			"GOIABADA_ADMINCONSOLE_SESSION_AUTHENTICATION_KEY",
			"GOIABADA_ADMINCONSOLE_SESSION_ENCRYPTION_KEY",
		},
		"generate_with", "openssl rand -hex 64 (authentication key), openssl rand -hex 32 (encryption key)")
}

// logBootstrapCredentialsNotConfigured reports a deployment with no OAuth client
// secret, which is the credential the admin console authenticates to the auth
// server with and the one half of it a deployment supplies (#285).
//
// One record where a 13-line banner used to be. The names are listed rather than
// described, because the operator's next action is to set them (#320 decision 6).
func logBootstrapCredentialsNotConfigured() {
	slog.Error("bootstrap credentials are not configured, so the admin console cannot start: on a first deployment start the auth server first, which writes the bootstrap file and exits, then copy every credential into the two services' configuration and restart them",
		"required", []string{
			"GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET",
			"GOIABADA_ADMINCONSOLE_SESSION_AUTHENTICATION_KEY",
			"GOIABADA_ADMINCONSOLE_SESSION_ENCRYPTION_KEY",
		})
}

// newSessionStore builds the admin console's browser session store over backend.
//
// Its cookie carries no expiry, so the browser drops it when it closes and the handle to the
// deployment's most privileged session is not left sitting on the disk of a machine that can be
// stolen. Browser session restore can still bring such a cookie back, so this is real protection
// rather than a guarantee (#266). Whether a reopened browser then asks the administrator for a
// password is not this cookie's to decide: the console signs in through the auth server without
// prompt=login or max_age, so the auth server's cookie decides, which outlives the browser only
// as its Keep users signed in after the browser closes setting answers for that sign-in (#743).
// It also retired a defect: the store this replaced set a one year cookie expiry with no
// resolver, so a machine held a handle for a year for contents that stopped working in
// minutes.
//
// A function of its own so the choice is pinned where it is made: the store's tests pin what
// each lifetime writes, and this package's pin which one this binary passes (#431).
func newSessionStore(backend sessionstore.Backend, secure bool,
	current sessionstore.KeyPair, previous *sessionstore.KeyPair) (*sessionstore.ServerSideStore, error) {
	return sessionstore.NewServerSideStore(backend, sessionkeys.JWT, secure,
		sessionstore.BrowserSessionCookie, current, previous)
}
