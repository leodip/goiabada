// Package config loads and holds the auth server's configuration.
//
// It carries only what this process reads: its own settings, the database, the initial-admin and
// app-name values, the two data-encryption keys, and the two admin console values the auth server
// genuinely needs. The admin console's listener, logging, directory and session settings are not
// this binary's to load, and it registers no flags for them (#351).
package config

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"io"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/core/baseurl"
	"github.com/leodip/goiabada/core/dnslabel"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/httpmw"
	"github.com/leodip/goiabada/core/issuerlength"
	"github.com/leodip/goiabada/core/loopback"
	"github.com/leodip/goiabada/core/sessionstore"
)

type AuthServerConfig struct {
	BaseURL                  string
	InternalBaseURL          string
	ListenHostHTTPS          string
	ListenPortHTTPS          int
	ListenHostHTTP           string
	ListenPortHTTP           int
	TrustProxyHeaders        bool
	TrustedProxies           []string
	LogHTTPRequests          bool
	LogLevel                 string
	LogFormat                string
	CertFile                 string
	KeyFile                  string
	LogSQL                   bool
	DebugAPIRequests         bool
	BootstrapEnvOutFile      string
	SessionAuthenticationKey string
	SessionEncryptionKey     string
	// The previous pair is set only while an operator is rotating the session keys. Both
	// or neither: the store needs both halves to open anything sealed under the old pair.
	SessionAuthenticationKeyPrevious string
	SessionEncryptionKeyPrevious     string
	RateLimiterEnabled               bool
	// BrandSafeMode draws every page in safe mode, without what an administrator authors freely in a
	// brand: its custom CSS, a custom palette and an uploaded font (#816 decision 3). Off unless an
	// operator turns it on to get back into pages a brand made unusable.
	BrandSafeMode bool
	// The metrics listener: a listener of its own serving GET /metrics and nothing else, off
	// unless enabled, so no route the gateway publishes reaches it (#400 decision 3).
	MetricsEnabled             bool
	ListenHostMetrics          string
	ListenPortMetrics          int
	ProfilePictureMaxSizeBytes int64
	// SMTPEHLOName is the name the auth server introduces itself to the SMTP relay by: a domain or
	// an address literal, held to RFC 5321 by Load, or empty for the address of each connection's
	// own end (#718 decision 9).
	SMTPEHLOName string
}

// IsCookieSecure reports whether cookies should carry the Secure flag. It is
// derived from the public BaseURL: https deployments get Secure cookies
// automatically, while plain-http (dev) deployments stay non-secure so login
// works over http://localhost. There is intentionally no separate override
// setting; the base URL scheme is the single source of truth.
func (c *AuthServerConfig) IsCookieSecure() bool {
	return isHTTPSURL(c.BaseURL)
}

// TrustedProxyRanges parses TrustedProxies into the ranges the real-IP
// middleware walks. main refuses to start on the error, whatever
// TrustProxyHeaders says, because an entry that is neither an IP nor a CIDR is
// a restriction the operator asked for and cannot get (#425). The value can come
// from the variable or the flag, so the error names both.
func (c *AuthServerConfig) TrustedProxyRanges() ([]*net.IPNet, error) {
	ranges, err := httpmw.ParseTrustedProxies(c.TrustedProxies)
	if err != nil {
		return nil, errs.Wrap(err, "GOIABADA_AUTHSERVER_TRUSTED_PROXIES (--authserver-trusted-proxies)")
	}
	return ranges, nil
}

// isHTTPSURL reports whether a URL uses the https scheme (case-insensitive).
func isHTTPSURL(u string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(u)), "https://")
}

// AdminConsoleConfig is the peer's configuration as far as the auth server is concerned, which is
// two values rather than the whole of it. BaseURL is a peer endpoint: the auth server redirects
// `/` to it, allows its origin to load brand fonts, and registers its URIs on the admin console
// client. OAuthClientSecret is the one shared bootstrap
// secret -- goiabada-setup writes GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET into both services'
// environment blocks, the auth server seeds the admin console's client row with it, and the admin
// console authenticates with it. Neither is the peer's own listener, logging or session
// configuration, which this process has no business loading (#351).
//
// There is deliberately no IsCookieSecure here, unlike on AuthServerConfig: whether the admin
// console's cookies carry the Secure flag is decided in the admin console, by the admin console.
type AdminConsoleConfig struct {
	BaseURL           string
	OAuthClientSecret string
}

type DatabaseConfig struct {
	Type     string
	Username string
	Password string
	Host     string
	Port     int
	Name     string
	DSN      string
	Create   bool

	// The pool PostgreSQL, MySQL and SQL Server open the application database with. SQLite reads
	// none of it: its pool is one connection, whatever is set here (#394 decisions 5 and 6).
	//
	// MaxOpenConns is at least 1, because database/sql reads 0 as unlimited.
	MaxOpenConns int
	// MaxIdleConns is nil while neither GOIABADA_DB_MAX_IDLE_CONNS nor its flag sets it, and then
	// follows MaxOpenConns; read it through EffectiveMaxIdleConns. It is kept unresolved because
	// the `migrate` subcommand parses the --db-* flags again over a copy, and an open cap given
	// there must move an idle cap nobody set.
	MaxIdleConns *int
	// ConnMaxLifetime and ConnMaxIdleTime are 0 or more, 0 meaning no limit.
	ConnMaxLifetime time.Duration
	ConnMaxIdleTime time.Duration

	// How the connection to PostgreSQL, MySQL and SQL Server is protected; SQLite reads neither
	// (#502). TLSMode is GOIABADA_DB_TLS_MODE as configured, empty while neither the variable nor
	// its flag sets it, which is what the start's warning keys on; read the mode in effect through
	// EffectiveTLSMode. TLSCAFile names the PEM file whose authorities replace the system's roots,
	// and TLSRoots is those authorities, read once by the load; nil means the system's roots.
	//
	// TLSClientCertFile and TLSClientKeyFile name the certificate and key the connection presents,
	// and TLSClientCertificate is that pair read once by the load, nil presenting none. TLSServerName
	// is the host name GOIABADA_DB_TLS_SERVER_NAME wants verify-full to check the certificate against,
	// empty leaving the host dialed. All three cover every connection the engines open, the
	// maintenance ones included, beside the mode and the CA file (#546).
	TLSMode   string
	TLSCAFile string
	TLSRoots  *x509.CertPool

	TLSClientCertFile    string
	TLSClientKeyFile     string
	TLSClientCertificate *tls.Certificate
	TLSServerName        string
}

// EffectiveTLSMode is the mode the engines are given: the one set or, unset, prefer.
func (c *DatabaseConfig) EffectiveTLSMode() data.TLSMode {
	return data.TLSMode(c.TLSMode).OrPrefer()
}

// EffectiveMaxIdleConns is the idle cap the engines are given: the one set, or the open cap.
func (c *DatabaseConfig) EffectiveMaxIdleConns() int {
	if c.MaxIdleConns != nil {
		return *c.MaxIdleConns
	}
	return c.MaxOpenConns
}

const (
	// The pool's defaults (#394 decision 6). Four pods of 20, three replicas and a rolling
	// update's surge pod, are 80 connections, under a stock PostgreSQL's 97 usable with room for
	// `migrate`, a starting pod's maintenance connection and an operator's session.
	defaultMaxOpenConns    = 20
	defaultConnMaxLifetime = 30 * time.Minute
	defaultConnMaxIdleTime = 5 * time.Minute
)

// The listeners' defaults: a host's for a variable that is unset (an empty one turns the listener
// off), a port's for one unset or empty. The healthcheck command
// reads the same variables without loading the configuration, from these same defaults, so the
// listener it asks is the one the server listens on (#808).
const (
	DefaultListenHost      = "0.0.0.0"
	DefaultListenPortHTTP  = 9090
	DefaultListenPortHTTPS = 9443
)

type Config struct {
	AuthServer                                       AuthServerConfig
	AdminConsole                                     AdminConsoleConfig
	Database                                         DatabaseConfig
	SignInIdentifier, EmailCollection, AdminUsername string
	AdminEmail                                       string
	AdminPassword                                    string
	AppName                                          string
	// AESEncryptionKey is the hex-encoded (32-byte) key used to encrypt secrets
	// at rest in the database (client secrets, SMTP password, Turnstile secret
	// key, verification codes, OTP seeds, RSA signing keys). Only the auth server
	// uses it (the admin console has no database access). Supplied via
	// GOIABADA_AES_ENCRYPTION_KEY.
	AESEncryptionKey string
	// AESEncryptionKeyPrevious is the OPTIONAL previous data key, set only while
	// rotating GOIABADA_AES_ENCRYPTION_KEY. When present, the auth server opens
	// stored secrets under the current key and then this one, seals under the
	// current key alone, and warns at startup if the current signing key is still
	// under it. Run goiabada-authserver reencrypt to move every stored secret to
	// the current key, then remove it once reencrypt exits 0. Supplied via
	// GOIABADA_AES_ENCRYPTION_KEY_PREVIOUS.
	AESEncryptionKeyPrevious string

	// Args is what the flag parse left, in order. The parse stops at the first argument that is
	// not a flag, so the first of these selects the command and the rest belong to it; none means
	// the server runs (#424).
	Args []string
}

const (
	defaultAuthServerBaseURL   = "http://localhost:9090"
	defaultAdminConsoleBaseURL = "http://localhost:9091"
)

type baseURLFlags struct {
	authServerBaseURL         string
	authServerInternalBaseURL string
	adminConsoleBaseURL       string
}

func (u *baseURLFlags) applyVisited(fs *flag.FlagSet, c *Config) {
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "authserver-baseurl":
			c.AuthServer.BaseURL = u.authServerBaseURL
		case "authserver-internalbaseurl":
			c.AuthServer.InternalBaseURL = u.authServerInternalBaseURL
		case "adminconsole-baseurl":
			c.AdminConsole.BaseURL = u.adminConsoleBaseURL
		}
	})
}

// Load reads the configuration from the environment, registers a flag over each value that has
// one on fs, and parses args. Each caller passes its own set: main flag.CommandLine, whose
// ExitOnError keeps the usage text and exit 2 for a bad flag, and a test a ContinueOnError set of
// its own, which is also what lets it load twice in one process (#320).
//
// It answers a whole configuration or an error: the parse's, or one naming every numeric or
// boolean variable that is set and does not parse, any of the three base URLs
// (GOIABADA_AUTHSERVER_BASEURL, GOIABADA_ADMINCONSOLE_BASEURL and a non-empty
// GOIABADA_AUTHSERVER_INTERNALBASEURL) that fails the base-URL rule, a base URL longer than the
// issuer allows, or, for a server start, an admin console URL that is plain http off loopback.
// A flag given for the same setting does not rescue a malformed numeric or boolean variable,
// because the value the operator wrote is wrong whichever of the two wins, and a setting only the
// server reads is refused before `migrate`, `recover` and `reencrypt` as well, as its flag already
// is (#434, #713). The plain-http check on the admin console URL is the exception: a start refuses
// it, `migrate` does not since it never reads it, and `recover` checks it only when
// `--register-admin-console-uris` is given (#590, #738).
func Load(fs *flag.FlagSet, args []string) (*Config, error) {
	var malformed malformedValues
	authServerBaseURL := getEnv("GOIABADA_AUTHSERVER_BASEURL", defaultAuthServerBaseURL)

	c := &Config{
		AuthServer: AuthServerConfig{
			BaseURL:                          authServerBaseURL,
			InternalBaseURL:                  getEnv("GOIABADA_AUTHSERVER_INTERNALBASEURL", ""),
			ListenHostHTTPS:                  getEnv("GOIABADA_AUTHSERVER_LISTEN_HOST_HTTPS", DefaultListenHost),
			ListenPortHTTPS:                  getEnvAsInt("GOIABADA_AUTHSERVER_LISTEN_PORT_HTTPS", DefaultListenPortHTTPS, &malformed),
			ListenHostHTTP:                   getEnv("GOIABADA_AUTHSERVER_LISTEN_HOST_HTTP", DefaultListenHost),
			ListenPortHTTP:                   getEnvAsInt("GOIABADA_AUTHSERVER_LISTEN_PORT_HTTP", DefaultListenPortHTTP, &malformed),
			TrustProxyHeaders:                getEnvAsBool("GOIABADA_AUTHSERVER_TRUST_PROXY_HEADERS", &malformed),
			TrustedProxies:                   getEnvAsStringSlice("GOIABADA_AUTHSERVER_TRUSTED_PROXIES"),
			LogHTTPRequests:                  getEnvAsBool("GOIABADA_AUTHSERVER_LOG_HTTP_REQUESTS", &malformed),
			LogLevel:                         getEnv("GOIABADA_AUTHSERVER_LOG_LEVEL", "info"),
			LogFormat:                        getEnv("GOIABADA_AUTHSERVER_LOG_FORMAT", "text"),
			CertFile:                         getEnv("GOIABADA_AUTHSERVER_CERTFILE", ""),
			KeyFile:                          getEnv("GOIABADA_AUTHSERVER_KEYFILE", ""),
			LogSQL:                           getEnvAsBool("GOIABADA_AUTHSERVER_LOG_SQL", &malformed),
			DebugAPIRequests:                 getEnvAsBool("GOIABADA_AUTHSERVER_DEBUG_API_REQUESTS", &malformed),
			BootstrapEnvOutFile:              getEnv("GOIABADA_AUTHSERVER_BOOTSTRAP_ENV_OUTFILE", ""),
			SessionAuthenticationKey:         getEnv("GOIABADA_AUTHSERVER_SESSION_AUTHENTICATION_KEY", ""),
			SessionEncryptionKey:             getEnv("GOIABADA_AUTHSERVER_SESSION_ENCRYPTION_KEY", ""),
			SessionAuthenticationKeyPrevious: getEnv("GOIABADA_AUTHSERVER_SESSION_AUTHENTICATION_KEY_PREVIOUS", ""),
			SessionEncryptionKeyPrevious:     getEnv("GOIABADA_AUTHSERVER_SESSION_ENCRYPTION_KEY_PREVIOUS", ""),
			RateLimiterEnabled:               getEnvAsBool("GOIABADA_AUTHSERVER_RATELIMITER_ENABLED", &malformed),
			BrandSafeMode:                    getEnvAsBool("GOIABADA_AUTHSERVER_BRAND_SAFE_MODE", &malformed),
			MetricsEnabled:                   getEnvAsBool("GOIABADA_AUTHSERVER_METRICS_ENABLED", &malformed),
			ListenHostMetrics:                getEnv("GOIABADA_AUTHSERVER_LISTEN_HOST_METRICS", "0.0.0.0"),
			ListenPortMetrics:                getEnvAsInt("GOIABADA_AUTHSERVER_LISTEN_PORT_METRICS", 9190, &malformed),
			ProfilePictureMaxSizeBytes:       getEnvAsUploadSize("GOIABADA_PROFILE_PICTURE_MAX_SIZE_BYTES", defaultProfilePictureMaxSizeBytes, &malformed),
			SMTPEHLOName:                     getEnv("GOIABADA_AUTHSERVER_SMTP_EHLO_NAME", ""),
		},
		AdminConsole: AdminConsoleConfig{
			BaseURL:           getEnv("GOIABADA_ADMINCONSOLE_BASEURL", defaultAdminConsoleBaseURL),
			OAuthClientSecret: getEnv("GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET", ""),
		},
		Database: DatabaseConfig{
			Type:     getEnv("GOIABADA_DB_TYPE", "sqlite"),
			Username: getEnv("GOIABADA_DB_USERNAME", "root"),
			Password: getEnv("GOIABADA_DB_PASSWORD", ""),
			Host:     getEnv("GOIABADA_DB_HOST", "localhost"),
			Port:     getEnvAsInt("GOIABADA_DB_PORT", 3306, &malformed),
			Name:     getEnv("GOIABADA_DB_NAME", "goiabada"),
			DSN:      getEnv("GOIABADA_DB_DSN", "file::memory:?cache=shared"),
			Create:   getEnvAsBoolDefault("GOIABADA_DB_CREATE", true, &malformed),

			MaxOpenConns:    getEnvAsIntAtLeast("GOIABADA_DB_MAX_OPEN_CONNS", defaultMaxOpenConns, 1, &malformed),
			MaxIdleConns:    getEnvAsOptionalIntAtLeast("GOIABADA_DB_MAX_IDLE_CONNS", 0, &malformed),
			ConnMaxLifetime: getEnvAsDuration("GOIABADA_DB_CONN_MAX_LIFETIME", defaultConnMaxLifetime, &malformed),
			ConnMaxIdleTime: getEnvAsDuration("GOIABADA_DB_CONN_MAX_IDLE_TIME", defaultConnMaxIdleTime, &malformed),

			TLSMode:           getEnvAsTLSMode("GOIABADA_DB_TLS_MODE", &malformed),
			TLSCAFile:         getEnv("GOIABADA_DB_TLS_CA_FILE", ""),
			TLSClientCertFile: getEnv("GOIABADA_DB_TLS_CLIENT_CERT_FILE", ""),
			TLSClientKeyFile:  getEnv("GOIABADA_DB_TLS_CLIENT_KEY_FILE", ""),
			TLSServerName:     getEnv("GOIABADA_DB_TLS_SERVER_NAME", ""),
		},
		AdminEmail:               getEnv("GOIABADA_ADMIN_EMAIL", ""),
		AdminUsername:            getEnv("GOIABADA_ADMIN_USERNAME", ""),
		SignInIdentifier:         getEnv("GOIABADA_SIGN_IN_IDENTIFIER", "email"),
		EmailCollection:          getEnv("GOIABADA_EMAIL_COLLECTION", ""),
		AdminPassword:            getEnv("GOIABADA_ADMIN_PASSWORD", ""),
		AppName:                  getEnv("GOIABADA_APPNAME", "Goiabada"),
		AESEncryptionKey:         getEnv("GOIABADA_AES_ENCRYPTION_KEY", ""),
		AESEncryptionKeyPrevious: getEnv("GOIABADA_AES_ENCRYPTION_KEY_PREVIOUS", ""),
	}

	var authServerTrustedProxies string
	var baseURLs baseURLFlags
	registerFlags(fs, c, &authServerTrustedProxies, &baseURLs)

	// Under flag.CommandLine, built with ExitOnError, a bad flag has already exited by here; a set
	// built with ContinueOnError answers it, flag.ErrHelp for -h included.
	if err := fs.Parse(args); err != nil {
		return nil, errs.WithStack(err)
	}
	// Apply the fallback only after flags can override the environment.
	if c.SignInIdentifier == "email" && c.AdminEmail == "" {
		c.AdminEmail = "admin@example.com"
	}
	baseURLs.applyVisited(fs, c)
	c.Args = fs.Args()

	// The pool flags parse as the flag package reads an integer or a duration; their ranges, and
	// the one rule between two of them, are held here, in the same line as the variables' (#394).
	// So is the TLS mode's flag, and the CA file is read here, once, with libpq's variables
	// refused beside it (#502). Under `migrate`, `recover`, `reencrypt`, and
	// `rotate-admin-console-secret`, those two wait for the subcommand's own parse, which reads
	// the file of the configuration it runs with: a --db-* flag after the subcommand can change
	// the engine, the mode or the file they are checked against (#498, #1320).
	checkDatabaseFlags(fs, &c.Database, &malformed)

	// The three base URLs are held to core/baseurl's rule on the value the parse left, whichever
	// side supplied it, and before `migrate`, `recover`, `reencrypt` and
	// `rotate-admin-console-secret` as well: a trailing slash
	// doubles slashes on advertised endpoints, and a query, fragment or user info would otherwise
	// surface only after opening the database (#713). An empty internal base URL stays the default
	// meaning the public URL.
	checkBaseURL("GOIABADA_AUTHSERVER_BASEURL", "--authserver-baseurl", c.AuthServer.BaseURL, &malformed)
	if c.AuthServer.InternalBaseURL != "" {
		checkBaseURL("GOIABADA_AUTHSERVER_INTERNALBASEURL", "--authserver-internalbaseurl", c.AuthServer.InternalBaseURL, &malformed)
	}
	checkBaseURL("GOIABADA_ADMINCONSOLE_BASEURL", "--adminconsole-baseurl", c.AdminConsole.BaseURL, &malformed)

	if !defersServerOnlyChecks(c.Args) {
		checkDatabaseTLS(&c.Database, &malformed)

		// The first start registers the admin console's redirect URI and sign-out redirect URI
		// from its URL, and either one that is plain http off loopback receives nothing, so a
		// server started with one would lock its administrators out with nothing to say why. Refused
		// here, before the database is opened, so the refusal changes nothing and the line can
		// give the order of the move. `migrate`, `reencrypt`, and `rotate-admin-console-secret`
		// never read the console URL, and `recover` checks it only when
		// `--register-admin-console-uris` asks for it so other recovery actions never wait on it
		// (#590, #738, #1320).
		if loopback.IsPlainHTTPOff(c.AdminConsole.BaseURL) {
			malformed.addLine(baseURLSettingPrefix("GOIABADA_ADMINCONSOLE_BASEURL", "--adminconsole-baseurl", c.AdminConsole.BaseURL) +
				"plain http on a host other than 127.0.0.1, [::1] or localhost, where the admin console cannot sign in; " +
				"nothing was changed. Move the console to https in this order: serve the console over https and set " +
				"GOIABADA_ADMINCONSOLE_BASEURL to that URL on both servers; start this release; then run " +
				"goiabada-authserver recover --register-admin-console-uris")
		}
	}

	// The base URL is held to the issuer's length limit before anything is seeded, on the value
	// the parse left whichever side supplied it: the general settings save holds every issuer to
	// the limit, the stored one included, so a base URL past it would leave an installation whose
	// General settings can never be saved (#615).
	if issuerlength.Check(c.AuthServer.BaseURL) != nil {
		malformed.addLine(baseURLSettingPrefix("GOIABADA_AUTHSERVER_BASEURL", "--authserver-baseurl", c.AuthServer.BaseURL) +
			"longer than the issuer allows: at most " + strconv.Itoa(issuerlength.Max) + " characters")
	}

	// The EHLO name is held to RFC 5321 on the value the parse left, whichever side supplied it, and
	// before `migrate` as well, as every setting only the server reads: a name the relay cannot
	// parse would otherwise surface as a failed send, mid-request (#718 decision 9).
	checkSMTPEHLOName(c.AuthServer.SMTPEHLOName, &malformed)

	// Re-derive slice-valued config after flag parsing so a command-line flag
	// (comma-separated) overrides the environment value.
	c.AuthServer.TrustedProxies = splitCSV(authServerTrustedProxies)

	// Warn about removed settings still present in the environment so a
	// deployment relying on them notices they are now ignored. The Secure cookie
	// flag is derived from an https base URL (see IsCookieSecure).
	//
	// Only this process's own removed setting is named. GOIABADA_ADMINCONSOLE_SET_COOKIE_SECURE
	// is warned about by the admin console, whose cookies it was meant to affect, so an operator
	// hears about a setting from the binary it was for and this log stops carrying a line about
	// one it never honoured. Each binary warning about both would mean each carrying the other's
	// list of removed names, which is the coupling this split exists to remove (#351).
	for _, k := range deprecatedEnvVarsPresent("GOIABADA_AUTHSERVER_SET_COOKIE_SECURE") {
		// This is the one record in the tree the installed handler never sees: config.Load runs
		// before logging.Install, because the level and format it installs are read from this
		// very config. So it prints under Go's built-in handler, at its shape (#320).
		slog.Warn("a removed setting is present in the environment and is ignored, because the secure cookie flag is now derived from an https base url",
			"setting", k)
	}

	if err := malformed.err(); err != nil {
		return nil, err
	}
	return c, nil
}

// defersServerOnlyChecks reports whether args begins with one of the four database subcommands
// that parse their own --db-* flags (checking database TLS after that parse) and never require an
// HTTPS admin console base URL upfront (#1320).
func defersServerOnlyChecks(args []string) bool {
	if len(args) == 0 {
		return false
	}
	switch args[0] {
	case "migrate", "recover", "reencrypt", "rotate-admin-console-secret":
		return true
	default:
		return false
	}
}

// registerFlags registers every flag of the server's command line on fs, each writing into c and
// defaulting to the value c already holds, except the three base-URL flags, which bind to baseURLs
// with their static safe defaults so flag usage printed before validation never leaks an
// environment URL holding user info, a query or a fragment (#713 decision 12), the credential
// flags (adminconsole-oauth-client-secret, admin-password, and db-password via
// RegisterDatabaseFlags), whose display defaults stay empty so flag usage never prints configured
// secrets, and the trusted proxy list's into trustedProxies, as one comma-separated value. It is
// the one list of them, for Load and for CommandArgs, so the command CommandArgs finds is the one
// Load's parse leaves (#808 decision 3).
func registerFlags(fs *flag.FlagSet, c *Config, trustedProxies *string, baseURLs *baseURLFlags) {
	// Auth server
	fs.StringVar(&baseURLs.authServerBaseURL, "authserver-baseurl", defaultAuthServerBaseURL, "Goiabada auth server base URL")
	fs.StringVar(&baseURLs.authServerInternalBaseURL, "authserver-internalbaseurl", "", "Goiabada auth server internal base URL")
	fs.StringVar(&c.AuthServer.ListenHostHTTPS, "authserver-listen-host-https", c.AuthServer.ListenHostHTTPS, "Auth server https host")
	fs.IntVar(&c.AuthServer.ListenPortHTTPS, "authserver-listen-port-https", c.AuthServer.ListenPortHTTPS, "Auth server https port")
	fs.StringVar(&c.AuthServer.ListenHostHTTP, "authserver-listen-host-http", c.AuthServer.ListenHostHTTP, "Auth server http host")
	fs.IntVar(&c.AuthServer.ListenPortHTTP, "authserver-listen-port-http", c.AuthServer.ListenPortHTTP, "Auth server http port")
	fs.BoolVar(&c.AuthServer.TrustProxyHeaders, "authserver-trust-proxy-headers", c.AuthServer.TrustProxyHeaders, "Trust HTTP headers from reverse proxy in Auth server? (X-Forwarded-For, or X-Real-IP when it has no entry)")
	*trustedProxies = strings.Join(c.AuthServer.TrustedProxies, ",")
	fs.StringVar(trustedProxies, "authserver-trusted-proxies", *trustedProxies, "Comma-separated list of trusted reverse-proxy IPs/CIDRs used to resolve the real client IP from X-Forwarded-For (auth server)")
	fs.BoolVar(&c.AuthServer.LogHTTPRequests, "authserver-log-http-requests", c.AuthServer.LogHTTPRequests, "Log HTTP requests for auth server")
	fs.StringVar(&c.AuthServer.LogLevel, "authserver-log-level", c.AuthServer.LogLevel, "Lowest level of log record the auth server writes. Options: debug, info, warn, error")
	fs.StringVar(&c.AuthServer.LogFormat, "authserver-log-format", c.AuthServer.LogFormat, "Format the auth server writes log records in. Options: text, json")
	fs.StringVar(&c.AuthServer.CertFile, "authserver-certfile", c.AuthServer.CertFile, "Certificate file for HTTPS (auth server)")
	fs.StringVar(&c.AuthServer.KeyFile, "authserver-keyfile", c.AuthServer.KeyFile, "Key file for HTTPS (auth server)")
	fs.BoolVar(&c.AuthServer.LogSQL, "authserver-log-sql", c.AuthServer.LogSQL, "Log SQL queries for auth server")
	fs.BoolVar(&c.AuthServer.DebugAPIRequests, "authserver-debug-api-requests", c.AuthServer.DebugAPIRequests, "Enable debug logging for API requests on auth server")
	fs.StringVar(&c.AuthServer.BootstrapEnvOutFile, "authserver-bootstrap-env-outfile", c.AuthServer.BootstrapEnvOutFile, "If set, write initial admin console OAuth credentials to this file (0600) during DB seed")
	fs.BoolVar(&c.AuthServer.RateLimiterEnabled, "authserver-ratelimiter-enabled", c.AuthServer.RateLimiterEnabled, "Enable rate limiting for security-sensitive endpoints on auth server")
	fs.BoolVar(&c.AuthServer.BrandSafeMode, "authserver-brand-safe-mode", c.AuthServer.BrandSafeMode, "Draw every page in safe mode, without any brand's custom CSS, custom palette or uploaded font")
	fs.BoolVar(&c.AuthServer.MetricsEnabled, "authserver-metrics-enabled", c.AuthServer.MetricsEnabled, "Serve Prometheus metrics on the auth server's metrics listener")
	fs.StringVar(&c.AuthServer.ListenHostMetrics, "authserver-listen-host-metrics", c.AuthServer.ListenHostMetrics, "Auth server metrics host")
	fs.IntVar(&c.AuthServer.ListenPortMetrics, "authserver-listen-port-metrics", c.AuthServer.ListenPortMetrics, "Auth server metrics port")
	fs.StringVar(&c.AuthServer.SMTPEHLOName, "authserver-smtp-ehlo-name", c.AuthServer.SMTPEHLOName, "Name the auth server introduces itself to the SMTP server by: a domain, or an address literal such as [192.0.2.10]; empty is the address of its end of each connection")

	// Admin console: the two values this process reads, and nothing else. A flag the binary
	// cannot act on is a trap rather than a courtesy, because it reads as having configured
	// something -- so the admin console's other flags, -adminconsole-log-level among them, are not
	// registered here, and this binary now refuses them instead of ignoring them (#351).
	fs.StringVar(&baseURLs.adminConsoleBaseURL, "adminconsole-baseurl", defaultAdminConsoleBaseURL, "Goiabada admin console base URL")
	fs.Var(secretStringFlag{&c.AdminConsole.OAuthClientSecret}, "adminconsole-oauth-client-secret", "OAuth client_secret used by admin console (confidential client)")

	// Database
	RegisterDatabaseFlags(fs, &c.Database)

	// Initial setup
	fs.StringVar(&c.SignInIdentifier, "sign-in-identifier", c.SignInIdentifier, "Initial sign-in identifier (email, username or email_or_username)")
	fs.StringVar(&c.EmailCollection, "email-collection", c.EmailCollection, "Initial email requirement (required, optional or none)")
	fs.StringVar(&c.AdminUsername, "admin-username", c.AdminUsername, "First administrator's username")
	fs.StringVar(&c.AdminEmail, "admin-email", c.AdminEmail, "Default admin email")
	fs.Var(secretStringFlag{&c.AdminPassword}, "admin-password", "First administrator's password, required on first startup: at least 15 characters and at most 72 bytes")
	fs.StringVar(&c.AppName, "appname", c.AppName, "Default app name")
}

// CommandArgs answers what the server's flag parse leaves of args, the command and its arguments,
// without reading the environment or any file: the flags are registered as Load registers them,
// over zero values, on a silent set of their own. So main can refuse a command line before TZ is
// resolved or the configuration loaded, and no other setting can answer for it (#808 decisions 2
// and 3). A command line that does not parse answers false, and Load's own parse refuses it.
func CommandArgs(args []string) ([]string, bool) {
	fs := flag.NewFlagSet("goiabada-authserver", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var proxies string
	var baseURLs baseURLFlags
	registerFlags(fs, &Config{}, &proxies, &baseURLs)
	if err := fs.Parse(args); err != nil {
		return nil, false
	}
	return fs.Args(), true
}

// RegisterDatabaseFlags registers every --db-* flag on fs, each writing into c and
// defaulting to the value c already holds, except --db-password, whose display default stays
// empty so flag usage never prints a configured password while leaving c.Password intact until
// the flag is given.
//
// It is the one registration of those names. The server's parse registers them over the loaded
// configuration, and the `migrate`, `recover` and `reencrypt` subcommands register them again on a
// set of their own over a copy of it, so that the same flags given after the subcommand override
// the ones given before; a second hand-written list would let the two command lines drift apart
// (#424).
func RegisterDatabaseFlags(fs *flag.FlagSet, c *DatabaseConfig) {
	fs.StringVar(&c.Type, "db-type", c.Type, "Database type. Options: sqlite, mysql, postgres, mssql")
	fs.StringVar(&c.Username, "db-username", c.Username, "Database username")
	fs.Var(secretStringFlag{&c.Password}, "db-password", "Database password")
	fs.StringVar(&c.Host, "db-host", c.Host, "Database host")
	fs.IntVar(&c.Port, "db-port", c.Port, "Database port")
	fs.StringVar(&c.Name, "db-name", c.Name, "Database name")
	fs.StringVar(&c.DSN, "db-dsn", c.DSN, "Database DSN (only for sqlite)")
	fs.BoolVar(&c.Create, "db-create", c.Create, "Create the database if it does not exist (only for mysql, postgres, mssql)")
	fs.IntVar(&c.MaxOpenConns, "db-max-open-conns", c.MaxOpenConns, "Most connections open to the database at once, at least 1 (only for mysql, postgres, mssql)")
	fs.Var(optionalIntFlag{&c.MaxIdleConns}, "db-max-idle-conns", "Most idle connections kept open, from 0 to the max open connections; unset follows the max open connections (only for mysql, postgres, mssql)")
	fs.DurationVar(&c.ConnMaxLifetime, "db-conn-max-lifetime", c.ConnMaxLifetime, "Longest a connection is reused, such as 30m; 0 is no limit (only for mysql, postgres, mssql)")
	fs.DurationVar(&c.ConnMaxIdleTime, "db-conn-max-idle-time", c.ConnMaxIdleTime, "Longest a connection stays idle before it is closed, such as 5m; 0 is no limit (only for mysql, postgres, mssql)")
	fs.StringVar(&c.TLSMode, "db-tls-mode", c.TLSMode, "How the database connection is protected. Options: disable, prefer, require, verify-ca, verify-full; unset is prefer, which checks no certificate (only for mysql, postgres, mssql)")
	fs.StringVar(&c.TLSCAFile, "db-tls-ca-file", c.TLSCAFile, "PEM file of the authorities verify-ca and verify-full trust instead of the system's roots (only for mysql, postgres, mssql)")
	fs.StringVar(&c.TLSClientCertFile, "db-tls-client-cert-file", c.TLSClientCertFile, "PEM file of the client certificate require, verify-ca and verify-full present to the database, with --db-tls-client-key-file beside it (only for mysql, postgres)")
	fs.StringVar(&c.TLSClientKeyFile, "db-tls-client-key-file", c.TLSClientKeyFile, "PEM file of the client certificate's private key, beside --db-tls-client-cert-file (only for mysql, postgres)")
	fs.StringVar(&c.TLSServerName, "db-tls-server-name", c.TLSServerName, "Host name verify-full checks the database's certificate against when the address dialed is not the name certified (only for mysql, postgres, mssql)")
}

// secretStringFlag writes an explicit flag value into p while reporting an empty display default
// so flag usage printed for help or a parse error never prints a credential loaded from the
// environment or an earlier flag parse. Unlike StringVar with an empty default, registration does
// not overwrite *p, so a preloaded value survives when the flag is not given.
type secretStringFlag struct{ p *string }

func (secretStringFlag) String() string { return "" }

func (f secretStringFlag) Set(s string) error {
	*f.p = s
	return nil
}

// optionalIntFlag is a flag over an *int that stays nil until the flag is given, which is how the
// idle cap tells "not set, follow the open cap" from any number an operator can write. Set
// replaces the pointer rather than writing through it, so a copy of the configuration made
// before the parse, the base the `migrate` subcommand parses over, keeps its own value.
type optionalIntFlag struct{ p **int }

func (f optionalIntFlag) String() string {
	if f.p == nil || *f.p == nil {
		return ""
	}
	return strconv.Itoa(**f.p)
}

func (f optionalIntFlag) Set(s string) error {
	n, err := strconv.Atoi(s)
	if err != nil {
		return errs.New("parse error")
	}
	*f.p = &n
	return nil
}

// CheckDatabaseFlags refuses what the pool flags given on fs leave out of range and a malformed TLS
// mode given on fs, in the one malformed-configuration line Load answers with. The `migrate` and
// `recover` subcommands call it after their own parse of the --db-* flags, so a flag given after
// the subcommand is held to the rules one given before it is (#394 decision 5, #498, #502).
func CheckDatabaseFlags(fs *flag.FlagSet, c *DatabaseConfig) error {
	var malformed malformedValues
	checkDatabaseFlags(fs, c, &malformed)
	return malformed.err()
}

// CheckDatabaseTLS refuses a CA file, a client certificate pair and a host name override the
// connection cannot use, and on PostgreSQL libpq's TLS variables, in the one malformed-configuration
// line Load answers with, and reads the CA file into c.TLSRoots and the pair into
// c.TLSClientCertificate. Load leaves all of it to the `migrate` and `recover` subcommands, which
// call this once their --db-* flags are applied, so they are checked against the configuration
// they run with (#498, #502, #546).
func CheckDatabaseTLS(c *DatabaseConfig) error {
	var malformed malformedValues
	checkDatabaseTLS(c, &malformed)
	return malformed.err()
}

// checkDatabaseFlags records each pool flag given on fs whose value is out of range, then the one
// rule between two settings: the idle cap is at most the open cap, whichever of the variable and
// the flag supplied each. A variable's own range was checked as it was read, so it is not
// reported twice, and the rule between the two is skipped while either is out of its own range.
// The flags are checked in the order the settings are declared, which fs.Visit's lexical order is
// not.
func checkDatabaseFlags(fs *flag.FlagSet, c *DatabaseConfig, malformed *malformedValues) {
	given := map[string]string{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = f.Value.String() })

	if v, ok := given["db-max-open-conns"]; ok && c.MaxOpenConns < 1 {
		malformed.add("--db-max-open-conns", v, "at least 1")
	}
	if v, ok := given["db-max-idle-conns"]; ok && c.EffectiveMaxIdleConns() < 0 {
		malformed.add("--db-max-idle-conns", v, "at least 0")
	}
	if v, ok := given["db-conn-max-lifetime"]; ok && c.ConnMaxLifetime < 0 {
		malformed.add("--db-conn-max-lifetime", v, "at least 0")
	}
	if v, ok := given["db-conn-max-idle-time"]; ok && c.ConnMaxIdleTime < 0 {
		malformed.add("--db-conn-max-idle-time", v, "at least 0")
	}

	// Refused rather than lowered, which is what database/sql would do with it in silence.
	if idle := c.EffectiveMaxIdleConns(); c.MaxOpenConns >= 1 && idle >= 0 && idle > c.MaxOpenConns {
		malformed.add("GOIABADA_DB_MAX_IDLE_CONNS (--db-max-idle-conns)", strconv.Itoa(idle),
			"at most GOIABADA_DB_MAX_OPEN_CONNS (--db-max-open-conns), which is "+strconv.Itoa(c.MaxOpenConns))
	}

	if v, ok := given["db-tls-mode"]; ok && v != "" && !data.TLSMode(v).Known() {
		malformed.add("--db-tls-mode", v, tlsModeWant())
	}
}

// checkDatabaseTLS reads the CA file into c.TLSRoots and the client certificate pair into
// c.TLSClientCertificate, refusing either the connection cannot use, refuses a host name override
// beside any mode but verify-full, and refuses libpq's TLS variables on PostgreSQL. All depend on
// the engine, the mode and the file together, so they are checked once, against the configuration
// the command runs with (#502, #546).
func checkDatabaseTLS(c *DatabaseConfig, malformed *malformedValues) {
	readDatabaseTLSRoots(c, malformed)
	readDatabaseTLSClientCertificate(c, malformed)
	refuseTheServerNameTheModeCannotCheck(c, malformed)
	refuseLibpqTLSVariables(c, malformed)
}

// libpqTLSVariables are libpq's TLS variables, each with what to do instead, in the words of the
// refusal. The PostgreSQL connection's TLS is Goiabada's five TLS settings and nothing else, so
// none of these is read any more (#502 decision 5, #546).
var libpqTLSVariables = []struct{ name, instead string }{
	{"PGSSLMODE", "unset it and set GOIABADA_DB_TLS_MODE (--db-tls-mode) instead"},
	{"PGSSLROOTCERT", "unset it and set GOIABADA_DB_TLS_CA_FILE (--db-tls-ca-file) instead"},
	{"PGSSLCERT", "unset it and set GOIABADA_DB_TLS_CLIENT_CERT_FILE (--db-tls-client-cert-file) instead"},
	{"PGSSLKEY", "unset it and set GOIABADA_DB_TLS_CLIENT_KEY_FILE (--db-tls-client-key-file) instead"},
	{"PGSSLPASSWORD", libpqNoKeyPassphrase},
	{"PGSSLCERTMODE", "unset it; " + libpqTLSSettings},
	{"PGSSLSNI", "unset it; " + libpqTLSSettings},
	{"PGSSLNEGOTIATION", "unset it; " + libpqTLSSettings},
}

const (
	libpqTLSSettings = "GOIABADA_DB_TLS_MODE (--db-tls-mode), GOIABADA_DB_TLS_CA_FILE (--db-tls-ca-file), " +
		"GOIABADA_DB_TLS_CLIENT_CERT_FILE (--db-tls-client-cert-file), GOIABADA_DB_TLS_CLIENT_KEY_FILE " +
		"(--db-tls-client-key-file) and GOIABADA_DB_TLS_SERVER_NAME (--db-tls-server-name) decide the connection's TLS"
	// The pair is read as Go reads it, with no passphrase to decrypt the key with.
	libpqNoKeyPassphrase = "unset it; the auth server reads no passphrase for the client key, and " + libpqTLSSettings
)

// refuseLibpqTLSVariables stops a PostgreSQL start that has any of libpq's TLS variables set and
// non-empty, as pgx itself reads them, naming each and never its value, which for PGSSLPASSWORD is a
// secret. The connection no longer reads them, so an operator who set PGSSLMODE=verify-full, as
// Database once advised, is stopped rather than dropped to prefer in silence (#502 decision 5).
func refuseLibpqTLSVariables(c *DatabaseConfig, malformed *malformedValues) {
	if dialect, err := data.ParseDialect(c.Type); err != nil || dialect != data.Postgres {
		return
	}
	for _, v := range libpqTLSVariables {
		if os.Getenv(v.name) != "" {
			malformed.addLine(v.name + " is set, which the auth server no longer reads: " + v.instead)
		}
	}
}

// tlsModeWant is what a malformed mode is refused as not being.
func tlsModeWant() string {
	names := make([]string, 0, len(data.TLSModes()))
	for _, m := range data.TLSModes() {
		names = append(names, string(m))
	}
	return "one of " + strings.Join(names, ", ")
}

// getEnvAsTLSMode is GOIABADA_DB_TLS_MODE as written, empty while unset: one of the five modes
// or, recorded as malformed, anything else, spelled as it is with no case folding (#502).
func getEnvAsTLSMode(key string, malformed *malformedValues) string {
	value := getEnv(key, "")
	if value != "" && !data.TLSMode(value).Known() {
		malformed.add(key, value, tlsModeWant())
	}
	return value
}

// readDatabaseTLSRoots reads the CA file into c.TLSRoots, which is how the file is read once, at
// start, and refuses one the connection cannot use: beside a mode that checks no certificate, where
// it would read as a protection it is not, one that cannot be read, and one holding no PEM
// certificate (#502). SQLite has no connection to check, and reads no file. Neither does a mode
// that is itself malformed, which is refused already.
func readDatabaseTLSRoots(c *DatabaseConfig, malformed *malformedValues) {
	c.TLSRoots = nil
	if c.TLSCAFile == "" {
		return
	}
	if dialect, err := data.ParseDialect(c.Type); err != nil || dialect == data.SQLite {
		return
	}
	mode := c.EffectiveTLSMode()
	if !mode.Known() {
		return
	}

	const setting = "GOIABADA_DB_TLS_CA_FILE (--db-tls-ca-file) is "
	file := strconv.Quote(c.TLSCAFile)
	if !mode.ChecksCertificate() {
		described := string(mode)
		if c.TLSMode == "" {
			described = "unset, so prefer"
		}
		malformed.addLine(setting + file + " while GOIABADA_DB_TLS_MODE (--db-tls-mode) is " + described +
			", which checks no certificate: only verify-ca and verify-full read a CA file")
		return
	}

	pemBytes, err := os.ReadFile(c.TLSCAFile)
	if err != nil {
		// The cause alone: the path is quoted above, and the error repeats it unquoted.
		reason := err.Error()
		var pathErr *os.PathError
		if errors.As(err, &pathErr) {
			reason = pathErr.Err.Error()
		}
		malformed.addLine(setting + file + ", which cannot be read: " + reason)
		return
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pemBytes) {
		malformed.addLine(setting + file + ", which holds no PEM certificate")
		return
	}
	c.TLSRoots = roots
}

// readDatabaseTLSClientCertificate reads the certificate and key files into
// c.TLSClientCertificate, which is how the pair is read once, at start, and refuses one the
// connection cannot present (#546): half a pair, one on SQL Server, whose driver takes no client
// certificate, one beside a mode that may send no TLS, a half that cannot be read, a key encrypted
// with a passphrase, and two halves that do not pair. SQLite has no connection to carry one, and reads no file. Neither does a mode
// that is itself malformed, which is refused already.
func readDatabaseTLSClientCertificate(c *DatabaseConfig, malformed *malformedValues) {
	c.TLSClientCertificate = nil
	if c.TLSClientCertFile == "" && c.TLSClientKeyFile == "" {
		return
	}
	if c.TLSClientCertFile == "" || c.TLSClientKeyFile == "" {
		half, other := "GOIABADA_DB_TLS_CLIENT_CERT_FILE (--db-tls-client-cert-file)",
			"GOIABADA_DB_TLS_CLIENT_KEY_FILE (--db-tls-client-key-file)"
		named := c.TLSClientCertFile
		if named == "" {
			half, other = other, half
			named = c.TLSClientKeyFile
		}
		malformed.addLine(half + " is " + strconv.Quote(named) + " without " + other + ": name both or neither")
		return
	}
	dialect, err := data.ParseDialect(c.Type)
	if err != nil || dialect == data.SQLite {
		return
	}
	const certSetting = "GOIABADA_DB_TLS_CLIENT_CERT_FILE (--db-tls-client-cert-file) is "
	if dialect == data.MSSQL {
		malformed.addLine(certSetting + strconv.Quote(c.TLSClientCertFile) +
			" while GOIABADA_DB_TYPE (--db-type) is mssql, whose driver takes no client certificate")
		return
	}
	mode := c.EffectiveTLSMode()
	if !mode.Known() {
		return
	}
	if mode == data.TLSDisable || mode == data.TLSPrefer {
		sends := "sends no TLS"
		if mode == data.TLSPrefer {
			sends = "may send no TLS"
		}
		described := string(mode)
		if c.TLSMode == "" {
			described = "unset, so prefer"
		}
		malformed.addLine(certSetting + strconv.Quote(c.TLSClientCertFile) +
			" while GOIABADA_DB_TLS_MODE (--db-tls-mode) is " + described + ", which " + sends +
			": only require, verify-ca and verify-full carry a client certificate")
		return
	}
	certPEM, err := os.ReadFile(c.TLSClientCertFile)
	if err != nil {
		malformed.addLine(certSetting + strconv.Quote(c.TLSClientCertFile) + ", which cannot be read: " + cannotBeRead(err))
		return
	}
	keyPEM, err := os.ReadFile(c.TLSClientKeyFile)
	if err != nil {
		malformed.addLine("GOIABADA_DB_TLS_CLIENT_KEY_FILE (--db-tls-client-key-file) is " +
			strconv.Quote(c.TLSClientKeyFile) + ", which cannot be read: " + cannotBeRead(err))
		return
	}
	if keyIsEncrypted(keyPEM) {
		malformed.addLine("GOIABADA_DB_TLS_CLIENT_KEY_FILE (--db-tls-client-key-file) is " +
			strconv.Quote(c.TLSClientKeyFile) + ", which is encrypted with a passphrase the auth server cannot read: write a copy without one")
		return
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		malformed.addLine(certSetting + strconv.Quote(c.TLSClientCertFile) +
			" and GOIABADA_DB_TLS_CLIENT_KEY_FILE (--db-tls-client-key-file) is " + strconv.Quote(c.TLSClientKeyFile) +
			", which do not pair: " + err.Error())
		return
	}
	c.TLSClientCertificate = &pair
}

// keyIsEncrypted reports whether a key file holds an encrypted private key: PKCS #8's ENCRYPTED
// PRIVATE KEY block, or a legacy block whose Proc-Type header says ENCRYPTED. tls.X509KeyPair
// refuses either only as a key it cannot parse, which never names the passphrase the operator
// has to remove.
func keyIsEncrypted(keyPEM []byte) bool {
	for rest := keyPEM; ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			return false
		}
		if block.Type == "ENCRYPTED PRIVATE KEY" || strings.Contains(block.Headers["Proc-Type"], "ENCRYPTED") {
			return true
		}
	}
}

// refuseTheServerNameTheModeCannotCheck refuses a host name override beside any mode but
// verify-full, the only one that checks the certificate against it, so an override beside another
// cannot read as a check the mode does not give (#546). SQLite has no connection to check
// and reads none of it, and neither does a mode that is itself malformed, which is refused already.
func refuseTheServerNameTheModeCannotCheck(c *DatabaseConfig, malformed *malformedValues) {
	if c.TLSServerName == "" {
		return
	}
	if dialect, err := data.ParseDialect(c.Type); err != nil || dialect == data.SQLite {
		return
	}
	mode := c.EffectiveTLSMode()
	if !mode.Known() || mode == data.TLSVerifyFull {
		return
	}
	described := string(mode)
	if c.TLSMode == "" {
		described = "unset, so prefer"
	}
	malformed.addLine("GOIABADA_DB_TLS_SERVER_NAME (--db-tls-server-name) is " + strconv.Quote(c.TLSServerName) +
		" while GOIABADA_DB_TLS_MODE (--db-tls-mode) is " + described +
		", which does not read it: only verify-full checks the certificate against that name")
}

// cannotBeRead is os.ReadFile's error with the path stripped out of it, the path being quoted
// beside it in the refusal: the cause alone, as the CA file's refusal takes it.
func cannotBeRead(err error) string {
	reason := err.Error()
	var pathErr *os.PathError
	if errors.As(err, &pathErr) {
		reason = pathErr.Err.Error()
	}
	return reason
}

const smtpEHLONameSetting = "GOIABADA_AUTHSERVER_SMTP_EHLO_NAME (--authserver-smtp-ehlo-name) is "

// checkBaseURL records a malformed base URL on the configuration refusal line, quoting value only
// when baseurl.SafeToPrint answers true so credentials in user info, a query, a fragment or an
// unparseable value are never printed (#713 decision 12).
func checkBaseURL(envVar, flagName, value string, malformed *malformedValues) {
	err := baseurl.Check(value)
	if err == nil {
		return
	}
	if baseurl.SafeToPrint(value) {
		malformed.addLine(envVar + " (" + flagName + ") is " + strconv.Quote(value) + ": " + err.Error())
		return
	}
	malformed.addLine(envVar + " (" + flagName + "): " + err.Error())
}

// baseURLSettingPrefix begins a configuration refusal about a base URL setting, quoting value
// only when baseurl.SafeToPrint answers true so a second refusal about the same value (too long
// or plain http) cannot print what checkBaseURL withheld (#713 decision 12).
func baseURLSettingPrefix(envVar, flagName, value string) string {
	prefix := envVar + " (" + flagName + ") is "
	if baseurl.SafeToPrint(value) {
		return prefix + strconv.Quote(value) + ", "
	}
	return prefix
}

// checkSMTPEHLOName records a malformed EHLO name. Empty is the default and accepted. The rest is
// RFC 5321's: a Domain (section 4.1.2) under RFC 1123 section 2.1's label rules, or an address
// literal (section 4.1.3), `[IPv4]` or `[IPv6:address]` without a zone. A bare IP address and a
// general address literal each get a line of their own, the first saying how to write it.
func checkSMTPEHLOName(name string, malformed *malformedValues) {
	if name == "" || isEHLODomain(name) || isEHLOAddressLiteral(name) {
		return
	}
	if addr, err := netip.ParseAddr(name); err == nil {
		malformed.addLine(smtpEHLONameSetting + strconv.Quote(name) +
			", an IP address: write it in brackets, as " + addressLiteral(addr.WithZone("")))
		return
	}
	if inner, ok := bracketed(name); ok {
		// Grammatically a general literal tagged with the address's first group, but plainly an
		// IPv6 address whose tag was left out.
		if addr, err := netip.ParseAddr(inner); err == nil && addr.Is6() {
			malformed.addLine(smtpEHLONameSetting + strconv.Quote(name) +
				", an IPv6 address without its tag: write it as " + addressLiteral(addr.WithZone("")))
			return
		}
	}
	if isGeneralAddressLiteral(name) {
		malformed.addLine(smtpEHLONameSetting + strconv.Quote(name) +
			", a general address literal: no tag but IPv6 is registered, so write [192.0.2.10] or [IPv6:2001:db8::10]")
		return
	}
	malformed.addLine(smtpEHLONameSetting + strconv.Quote(name) +
		", not a domain such as mail.example.com or an address literal such as [192.0.2.10] or [IPv6:2001:db8::10]")
}

// addressLiteral writes addr as RFC 5321 section 4.1.3 does.
func addressLiteral(addr netip.Addr) string {
	if addr.Is4() {
		return "[" + addr.String() + "]"
	}
	return "[IPv6:" + addr.String() + "]"
}

// isEHLODomain reports whether name is an RFC 5321 section 4.1.2 Domain whose labels follow RFC
// 1123 section 2.1: at most 255 characters, each label valid under core/dnslabel.Check, and the
// last label not all digits, so no dotted IPv4 address reads as a domain. No trailing dot: the
// grammar has none.
func isEHLODomain(name string) bool {
	if len(name) > 255 {
		return false
	}
	labels := strings.Split(name, ".")
	for _, label := range labels {
		if dnslabel.Check(label) != nil {
			return false
		}
	}
	return strings.Trim(labels[len(labels)-1], "0123456789") != ""
}

func isLetDig(b byte) bool {
	return 'a' <= b && b <= 'z' || 'A' <= b && b <= 'Z' || '0' <= b && b <= '9'
}

// isEHLOAddressLiteral reports whether name is `[IPv4-address-literal]` or
// `[IPv6:IPv6-addr]`, the tag matched in any case as ABNF strings are, and the address holding no
// zone, which RFC 5321's grammar has no room for.
func isEHLOAddressLiteral(name string) bool {
	inner, ok := bracketed(name)
	if !ok {
		return false
	}
	if len(inner) > len("IPv6:") && strings.EqualFold(inner[:len("IPv6:")], "IPv6:") {
		return isRFC5321IPv6(inner[len("IPv6:"):])
	}
	return isRFC5321IPv4(inner)
}

// isRFC5321IPv4 is IPv4-address-literal: four Snum, each one to three digits from 0 to 255.
func isRFC5321IPv4(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, part := range parts {
		if len(part) < 1 || len(part) > 3 || strings.Trim(part, "0123456789") != "" {
			return false
		}
		if n, err := strconv.Atoi(part); err != nil || n > 255 {
			return false
		}
	}
	return true
}

// isRFC5321IPv6 is IPv6-addr: an IPv6 address netip reads, with no zone and not an IPv4 address,
// and in its compressed forms no more than six groups beside the "::", an IPv4 tail counting as
// two, which RFC 5321's IPv6-comp and IPv6v4-comp allow where RFC 4291 allows seven.
func isRFC5321IPv6(s string) bool {
	addr, err := netip.ParseAddr(s)
	if err != nil || !addr.Is6() || addr.Zone() != "" {
		return false
	}
	head, tail, compressed := strings.Cut(s, "::")
	if !compressed {
		return true
	}
	groups := 0
	for _, side := range []string{head, tail} {
		if side == "" {
			continue
		}
		for _, group := range strings.Split(side, ":") {
			if strings.Contains(group, ".") {
				groups += 2
			} else {
				groups++
			}
		}
	}
	return groups <= 6
}

// bracketed is name without the square brackets around it, and whether it had them.
func bracketed(name string) (string, bool) {
	inner, ok := strings.CutPrefix(name, "[")
	if !ok {
		return "", false
	}
	return strings.CutSuffix(inner, "]")
}

// isGeneralAddressLiteral reports whether name is RFC 5321 section 4.1.3's
// General-address-literal: `[tag:content]`, the tag an Ldh-str other than IPv6: letters, digits
// and hyphens ending in a letter or digit.
func isGeneralAddressLiteral(name string) bool {
	inner, ok := bracketed(name)
	if !ok {
		return false
	}
	tag, content, found := strings.Cut(inner, ":")
	if !found || content == "" || tag == "" || strings.EqualFold(tag, "IPv6") || tag[len(tag)-1] == '-' {
		return false
	}
	for i := 0; i < len(tag); i++ {
		if !isLetDig(tag[i]) && tag[i] != '-' {
			return false
		}
	}
	return true
}

// publishedSampleDataKeyHex is the AES data key this repository's hand-written Compose samples
// shipped until they were deleted for v1.7.0, so anyone who read a database, a backup or a
// replica of a deployment started from one could decrypt everything it sealed: the client secrets,
// the OTP seeds, the pending reset codes, the SMTP password and the RSA signing private keys
// included. It is refused as the current key (#501): an operator running it must rotate, not
// start. It stays accepted as the previous key, which is how the rotation the refusal points at
// moves a database off it.
const publishedSampleDataKeyHex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

// DataKeys decodes the data-encryption keys: the current one, which must be present,
// hex-encoded and exactly 32 bytes, and the previous one, nil unless a rotation is in progress
// and held to the same rule when it is. The key is supplied from the environment rather than
// co-located with the ciphertext it protects (#83). On a refusal both keys are nil, so no caller
// can go on with half a validated pair.
func (c *Config) DataKeys() (current, previous []byte, err error) {
	key := strings.TrimSpace(c.AESEncryptionKey)
	if key == "" {
		return nil, nil, errs.Errorf("GOIABADA_AES_ENCRYPTION_KEY is required. Generate with: openssl rand -hex 32")
	}
	if strings.EqualFold(key, publishedSampleDataKeyHex) {
		return nil, nil, errs.Errorf("GOIABADA_AES_ENCRYPTION_KEY is the sample key this repository published in its Compose files, so every column it sealed is readable by anyone. Generate a new one with: openssl rand -hex 32, then move the data off this key as https://goiabada.dev/deploy/rotate-secrets/#the-aes-key describes, keeping this one as GOIABADA_AES_ENCRYPTION_KEY_PREVIOUS")
	}
	current, err = hex.DecodeString(key)
	if err != nil {
		return nil, nil, errs.Errorf("GOIABADA_AES_ENCRYPTION_KEY must be hex-encoded (error: %w). Generate with: openssl rand -hex 32", err)
	}
	if len(current) != 32 {
		return nil, nil, errs.Errorf("GOIABADA_AES_ENCRYPTION_KEY must be 32 bytes (64 hex chars), got %d bytes. Generate with: openssl rand -hex 32", len(current))
	}

	// The previous key is optional (rotation only), but if present it must be a
	// valid 32-byte hex key too.
	if prev := strings.TrimSpace(c.AESEncryptionKeyPrevious); prev != "" {
		previous, err = hex.DecodeString(prev)
		if err != nil {
			return nil, nil, errs.Errorf("GOIABADA_AES_ENCRYPTION_KEY_PREVIOUS must be hex-encoded (error: %w)", err)
		}
		if len(previous) != 32 {
			return nil, nil, errs.Errorf("GOIABADA_AES_ENCRYPTION_KEY_PREVIOUS must be 32 bytes (64 hex chars), got %d bytes", len(previous))
		}
	}

	return current, previous, nil
}

func getEnv(key string, defaultVal string) string {
	if value, exists := os.LookupEnv(key); exists {
		return strings.TrimSpace(value)
	}
	return strings.TrimSpace(defaultVal)
}

// malformedValues collects every numeric or boolean variable Load could not parse, so one refusal
// names them all rather than costing the operator a restart per typo (#434).
type malformedValues []string

func (m *malformedValues) add(key, value, want string) {
	*m = append(*m, key+" is "+strconv.Quote(value)+", not "+want)
}

// addLine records a refusal that is not a value out of its form, written whole by the caller,
// who quotes any value in it.
func (m *malformedValues) addLine(refusal string) {
	*m = append(*m, refusal)
}

// err is the refusal: one line, whatever the values hold, because main writes it to stderr
// before any log handler exists and an operator reads it as the one reason the server stopped.
// The values are quoted, so not even a value carrying a newline can break it.
func (m *malformedValues) err() error {
	if len(*m) == 0 {
		return nil
	}
	return errs.Errorf("malformed configuration: %s", strings.Join(*m, "; "))
}

// getEnvAsInt answers the default when the variable is unset or empty after the trim, and the
// number when it parses. Anything else is recorded as malformed rather than read as the default:
// a mistyped port used to leave the server on the port it shipped with and say nothing (#434).
// Empty stays the default because the setup wizard writes
// GOIABADA_AUTHSERVER_LISTEN_PORT_HTTPS= to mean no https listener, and run-tests.sh exports
// GOIABADA_DB_PORT empty.
func getEnvAsInt(key string, defaultVal int, malformed *malformedValues) int {
	valueStr := getEnv(key, "")
	if valueStr == "" {
		return defaultVal
	}
	value, err := strconv.Atoi(valueStr)
	if err != nil {
		malformed.add(key, valueStr, "an integer")
		return defaultVal
	}
	return value
}

// getEnvAsIntAtLeast is getEnvAsInt for a setting with a lower bound: a value below it is recorded
// as malformed too.
func getEnvAsIntAtLeast(key string, defaultVal, least int, malformed *malformedValues) int {
	before := len(*malformed)
	value := getEnvAsInt(key, defaultVal, malformed)
	if len(*malformed) == before && value < least {
		malformed.add(key, getEnv(key, ""), "at least "+strconv.Itoa(least))
	}
	return value
}

// getEnvAsOptionalIntAtLeast is getEnvAsIntAtLeast for a setting whose absence means something of
// its own: nil when the variable is unset or empty.
func getEnvAsOptionalIntAtLeast(key string, least int, malformed *malformedValues) *int {
	if getEnv(key, "") == "" {
		return nil
	}
	value := getEnvAsIntAtLeast(key, 0, least, malformed)
	return &value
}

// getEnvAsDuration is getEnvAsInt's rule for a duration in Go's syntax, 0 or more: `30m`, `1h`,
// `90s`, or `0` for no limit. A bare number is refused, since it names no unit (#394 decision 5).
func getEnvAsDuration(key string, defaultVal time.Duration, malformed *malformedValues) time.Duration {
	valueStr := getEnv(key, "")
	if valueStr == "" {
		return defaultVal
	}
	value, err := time.ParseDuration(valueStr)
	if err != nil {
		malformed.add(key, valueStr, "a duration such as 30m, 1h or 90s")
		return defaultVal
	}
	if value < 0 {
		malformed.add(key, valueStr, "at least 0")
	}
	return value
}

// getEnvAsInt64 is getEnvAsInt for a 64-bit setting.
func getEnvAsInt64(key string, defaultVal int64, malformed *malformedValues) int64 {
	valueStr := getEnv(key, "")
	if valueStr == "" {
		return defaultVal
	}
	value, err := strconv.ParseInt(valueStr, 10, 64)
	if err != nil {
		malformed.add(key, valueStr, "an integer")
		return defaultVal
	}
	return value
}

const (
	// defaultProfilePictureMaxSizeBytes is GOIABADA_PROFILE_PICTURE_MAX_SIZE_BYTES unset: 3 MiB.
	// It is written here and nowhere else; the upload handlers and the request-body table use
	// the loaded value as it is (#435).
	defaultProfilePictureMaxSizeBytes = 3 * 1024 * 1024

	// MaxProfilePictureMaxSizeBytes is the largest GOIABADA_PROFILE_PICTURE_MAX_SIZE_BYTES Load
	// accepts. The server's request-body table adds a 64 KiB multipart allowance to the value,
	// and anything above this wrapped that sum negative, which the body limiter refuses with a
	// panic at startup rather than a sentence naming the variable. The server's tests hold its
	// allowance within the gap this leaves (#435).
	MaxProfilePictureMaxSizeBytes = math.MaxInt64 - 64<<10
)

// getEnvAsUploadSize is getEnvAsInt64 for the upload size, which must be positive and at most
// MaxProfilePictureMaxSizeBytes. A value outside that is recorded as malformed: a zero or negative
// size used to be read as the 3 MiB default with no message, so an operator who wrote 0 got 3 MiB
// (#435).
func getEnvAsUploadSize(key string, defaultVal int64, malformed *malformedValues) int64 {
	before := len(*malformed)
	value := getEnvAsInt64(key, defaultVal, malformed)
	if len(*malformed) > before {
		return value
	}
	switch {
	case value <= 0:
		malformed.add(key, getEnv(key, ""), "a positive integer")
	case value > MaxProfilePictureMaxSizeBytes:
		malformed.add(key, getEnv(key, ""), "at most "+strconv.FormatInt(MaxProfilePictureMaxSizeBytes, 10))
	}
	return value
}

// getEnvAsBool is getEnvAsBoolDefault for a setting whose default is false.
func getEnvAsBool(key string, malformed *malformedValues) bool {
	return getEnvAsBoolDefault(key, false, malformed)
}

// getEnvAsBoolDefault is getEnvAsInt's rule for a boolean with a caller-supplied default, for a
// setting whose default is true (#293): an operator writing yes used to get the default, silently
// (#434).
func getEnvAsBoolDefault(key string, defaultVal bool, malformed *malformedValues) bool {
	valueStr := getEnv(key, "")
	if valueStr == "" {
		return defaultVal
	}
	value, err := strconv.ParseBool(valueStr)
	if err != nil {
		malformed.add(key, valueStr, "a boolean (true or false)")
		return defaultVal
	}
	return value
}

func getEnvAsStringSlice(key string) []string {
	return splitCSV(getEnv(key, ""))
}

// deprecatedEnvVarsPresent returns the subset of the given env var names that
// are set in the environment. Used to warn operators about removed settings.
func deprecatedEnvVarsPresent(keys ...string) []string {
	var present []string
	for _, k := range keys {
		if _, ok := os.LookupEnv(k); ok {
			present = append(present, k)
		}
	}
	return present
}

// splitCSV splits a comma-separated string into trimmed, non-empty items.
func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// SessionKeys decodes the auth server's session keys through the one rule both
// applications share, sessionstore.ParseKeys, under this binary's variable names: the
// current pair, required, and the previous pair, nil unless a rotation is in progress.
func (c *AuthServerConfig) SessionKeys() (sessionstore.KeyPair, *sessionstore.KeyPair, error) {
	return sessionstore.ParseKeys(sessionstore.ConfiguredKeys{
		Authentication: sessionstore.ConfiguredKey{
			Name:  "GOIABADA_AUTHSERVER_SESSION_AUTHENTICATION_KEY",
			Value: c.SessionAuthenticationKey,
		},
		Encryption: sessionstore.ConfiguredKey{
			Name:  "GOIABADA_AUTHSERVER_SESSION_ENCRYPTION_KEY",
			Value: c.SessionEncryptionKey,
		},
		PreviousAuthentication: sessionstore.ConfiguredKey{
			Name:  "GOIABADA_AUTHSERVER_SESSION_AUTHENTICATION_KEY_PREVIOUS",
			Value: c.SessionAuthenticationKeyPrevious,
		},
		PreviousEncryption: sessionstore.ConfiguredKey{
			Name:  "GOIABADA_AUTHSERVER_SESSION_ENCRYPTION_KEY_PREVIOUS",
			Value: c.SessionEncryptionKeyPrevious,
		},
	})
}
