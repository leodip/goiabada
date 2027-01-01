// Package config loads and holds the admin console's configuration.
//
// It carries only what this process reads: its own settings, and the two auth server endpoints it
// talks to. The auth server's listener, logging, database, initial-admin and data-encryption
// settings are not this binary's to load, and it registers no flags for them (#351).
package config

import (
	"crypto/x509"
	"errors"
	"flag"
	"io"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/leodip/goiabada/core/baseurl"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/httpmw"
	"github.com/leodip/goiabada/core/sessionstore"
)

type AdminConsoleConfig struct {
	BaseURL                  string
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
	OAuthClientSecret        string
	SessionAuthenticationKey string
	SessionEncryptionKey     string
	// The previous pair is set only while an operator is rotating the session keys. Both
	// or neither: the store needs both halves to open anything sealed under the old pair.
	SessionAuthenticationKeyPrevious string
	SessionEncryptionKeyPrevious     string
	// The metrics listener: a listener of its own serving GET /metrics and nothing else, off
	// unless enabled, so no route the gateway publishes reaches it (#400 decision 3).
	MetricsEnabled    bool
	ListenHostMetrics string
	ListenPortMetrics int
	// InternalCAFile is the PEM file whose authorities the console appends to the system roots
	// before it verifies the auth server's certificate on an https internal URL, so a private CA
	// can sign that URL without the process's own roots being replaced. Empty, its calls verify
	// against the system roots alone (#525).
	InternalCAFile string
	// InternalRoots is the pool Load read InternalCAFile into: the system roots with the file's
	// authorities appended, which every client main and the route table build verifies the auth
	// server's certificate against. nil while InternalCAFile is unset, which is the system roots
	// alone (#525).
	InternalRoots *x509.CertPool
	// ReleaseCheckEnabled controls whether the console checks GitHub in the background for a newer
	// stable Goiabada release (#1050).
	ReleaseCheckEnabled bool
}

// IsCookieSecure reports whether cookies should carry the Secure flag. It is
// derived from the public BaseURL: https deployments get Secure cookies
// automatically, while plain-http (dev) deployments stay non-secure so login
// works over http://localhost. There is intentionally no separate override
// setting; the base URL scheme is the single source of truth.
func (c *AdminConsoleConfig) IsCookieSecure() bool {
	return isHTTPSURL(c.BaseURL)
}

// TrustedProxyRanges parses TrustedProxies into the ranges the real-IP
// middleware walks. main refuses to start on the error, whatever
// TrustProxyHeaders says, because an entry that is neither an IP nor a CIDR is
// a restriction the operator asked for and cannot get (#425). The value can come
// from the variable or the flag, so the error names both.
func (c *AdminConsoleConfig) TrustedProxyRanges() ([]*net.IPNet, error) {
	ranges, err := httpmw.ParseTrustedProxies(c.TrustedProxies)
	if err != nil {
		return nil, errs.Wrap(err, "GOIABADA_ADMINCONSOLE_TRUSTED_PROXIES (--adminconsole-trusted-proxies)")
	}
	return ranges, nil
}

// isHTTPSURL reports whether a URL uses the https scheme (case-insensitive).
func isHTTPSURL(u string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(u)), "https://")
}

// AuthServerConfig is the peer's configuration as far as the admin console is concerned, which is
// two endpoints rather than the whole of it. Both are peer endpoints: the admin console redirects
// the browser to BaseURL to authenticate, and calls the admin API at InternalBaseURL when one is
// set. Neither is the peer's own listener, logging, database or session configuration, which this
// process has no business loading (#351).
//
// There is deliberately no IsCookieSecure here, unlike on AdminConsoleConfig: whether the auth
// server's cookies carry the Secure flag is decided in the auth server, by the auth server.
type AuthServerConfig struct {
	BaseURL         string
	InternalBaseURL string
}

// GetEffectiveBaseURL returns the InternalBaseURL if set, otherwise returns BaseURL.
// Use InternalBaseURL for server-to-server communication to prefer internal network routes.
func (c *AuthServerConfig) GetEffectiveBaseURL() string {
	if ib := strings.TrimSpace(c.InternalBaseURL); ib != "" {
		return ib
	}
	return c.BaseURL
}

// The HTTP and HTTPS listeners' defaults: a host's for a variable that is unset (an empty one
// turns the listener off), a port's for one unset or empty. The healthcheck command
// reads the same variables without loading the configuration, from these same defaults, so the
// listener it asks is the one the console listens on (#808).
const (
	DefaultListenHost      = "0.0.0.0"
	DefaultListenPortHTTP  = 9091
	DefaultListenPortHTTPS = 9444
)

type Config struct {
	AdminConsole AdminConsoleConfig
	AuthServer   AuthServerConfig
}

const (
	defaultAuthServerBaseURL   = "http://localhost:9090"
	defaultAdminConsoleBaseURL = "http://localhost:9091"
)

type baseURLFlags struct {
	adminConsoleBaseURL       string
	authServerBaseURL         string
	authServerInternalBaseURL string
}

func (u *baseURLFlags) applyVisited(fs *flag.FlagSet, c *Config) {
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "adminconsole-baseurl":
			c.AdminConsole.BaseURL = u.adminConsoleBaseURL
		case "authserver-baseurl":
			c.AuthServer.BaseURL = u.authServerBaseURL
		case "authserver-internalbaseurl":
			c.AuthServer.InternalBaseURL = u.authServerInternalBaseURL
		}
	})
}

// secretStringFlag writes an explicit flag value into p while reporting an empty display default
// so flag usage printed for help or a parse error never prints a credential loaded from the
// environment. Unlike StringVar with an empty default, registration does not overwrite *p, so a
// preloaded value survives when the flag is not given.
type secretStringFlag struct{ p *string }

func (secretStringFlag) String() string { return "" }

func (f secretStringFlag) Set(s string) error {
	*f.p = s
	return nil
}

// Load reads the configuration from the environment, registers a flag over each value that has
// one on fs, and parses args. Each caller passes its own set: main flag.CommandLine, whose
// ExitOnError keeps the usage text and exit 2 for a bad flag, and a test a ContinueOnError set of
// its own, which is also what lets it load twice in one process (#320). main loads once and hands
// the result to the server, which hands each handler the values it uses, so nothing reads the
// configuration at request time (#441).
//
// It answers a whole configuration or an error: the parse's, or one naming every numeric or
// boolean variable that is set and does not parse, any of the three base URLs
// (GOIABADA_ADMINCONSOLE_BASEURL, GOIABADA_AUTHSERVER_BASEURL and a non-empty
// GOIABADA_AUTHSERVER_INTERNALBASEURL) that fails the base-URL rule (#713), and the internal CA
// file when it cannot be read or holds no certificate (#525). A flag given for the same setting
// does not rescue a malformed numeric or boolean variable: the value the operator wrote is wrong
// whichever of the two wins (#434).
func Load(fs *flag.FlagSet, args []string) (*Config, error) {
	var malformed malformedValues
	c := &Config{
		AdminConsole: AdminConsoleConfig{
			BaseURL:                          getEnv("GOIABADA_ADMINCONSOLE_BASEURL", defaultAdminConsoleBaseURL),
			ListenHostHTTPS:                  getEnv("GOIABADA_ADMINCONSOLE_LISTEN_HOST_HTTPS", DefaultListenHost),
			ListenPortHTTPS:                  getEnvAsInt("GOIABADA_ADMINCONSOLE_LISTEN_PORT_HTTPS", DefaultListenPortHTTPS, &malformed),
			ListenHostHTTP:                   getEnv("GOIABADA_ADMINCONSOLE_LISTEN_HOST_HTTP", DefaultListenHost),
			ListenPortHTTP:                   getEnvAsInt("GOIABADA_ADMINCONSOLE_LISTEN_PORT_HTTP", DefaultListenPortHTTP, &malformed),
			TrustProxyHeaders:                getEnvAsBool("GOIABADA_ADMINCONSOLE_TRUST_PROXY_HEADERS", &malformed),
			TrustedProxies:                   getEnvAsStringSlice("GOIABADA_ADMINCONSOLE_TRUSTED_PROXIES"),
			LogHTTPRequests:                  getEnvAsBool("GOIABADA_ADMINCONSOLE_LOG_HTTP_REQUESTS", &malformed),
			LogLevel:                         getEnv("GOIABADA_ADMINCONSOLE_LOG_LEVEL", "info"),
			LogFormat:                        getEnv("GOIABADA_ADMINCONSOLE_LOG_FORMAT", "text"),
			CertFile:                         getEnv("GOIABADA_ADMINCONSOLE_CERTFILE", ""),
			KeyFile:                          getEnv("GOIABADA_ADMINCONSOLE_KEYFILE", ""),
			OAuthClientSecret:                getEnv("GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET", ""),
			SessionAuthenticationKey:         getEnv("GOIABADA_ADMINCONSOLE_SESSION_AUTHENTICATION_KEY", ""),
			SessionEncryptionKey:             getEnv("GOIABADA_ADMINCONSOLE_SESSION_ENCRYPTION_KEY", ""),
			SessionAuthenticationKeyPrevious: getEnv("GOIABADA_ADMINCONSOLE_SESSION_AUTHENTICATION_KEY_PREVIOUS", ""),
			SessionEncryptionKeyPrevious:     getEnv("GOIABADA_ADMINCONSOLE_SESSION_ENCRYPTION_KEY_PREVIOUS", ""),
			MetricsEnabled:                   getEnvAsBool("GOIABADA_ADMINCONSOLE_METRICS_ENABLED", &malformed),
			ListenHostMetrics:                getEnv("GOIABADA_ADMINCONSOLE_LISTEN_HOST_METRICS", "0.0.0.0"),
			ListenPortMetrics:                getEnvAsInt("GOIABADA_ADMINCONSOLE_LISTEN_PORT_METRICS", 9191, &malformed),
			InternalCAFile:                   getEnv("GOIABADA_ADMINCONSOLE_INTERNAL_CA_FILE", ""),
			ReleaseCheckEnabled:              getEnvAsBoolDefault("GOIABADA_ADMINCONSOLE_RELEASE_CHECK_ENABLED", true, &malformed),
		},
		AuthServer: authServerFromEnv(),
	}

	var adminConsoleTrustedProxies string
	var baseURLs baseURLFlags
	registerFlags(fs, c, &adminConsoleTrustedProxies, &baseURLs)

	// Under flag.CommandLine, built with ExitOnError, a bad flag has already exited by here; a set
	// built with ContinueOnError answers it, flag.ErrHelp for -h included.
	if err := fs.Parse(args); err != nil {
		return nil, errs.WithStack(err)
	}
	baseURLs.applyVisited(fs, c)

	// Re-derive slice-valued config after flag parsing so a command-line flag
	// (comma-separated) overrides the environment value.
	c.AdminConsole.TrustedProxies = splitCSV(adminConsoleTrustedProxies)

	// The three base URLs are held to core/baseurl's rule on the value the parse left, whichever
	// side supplied it: a trailing slash doubles slashes on requests and callbacks, and a query,
	// fragment or user info cannot be part of a base URL (#713). An empty internal base URL stays
	// the default meaning the public URL.
	checkBaseURL("GOIABADA_ADMINCONSOLE_BASEURL", "--adminconsole-baseurl", c.AdminConsole.BaseURL, &malformed)
	checkAuthServerBaseURLs(&c.AuthServer, &malformed)

	// After the parse, because the flag can name the file too.
	readInternalRoots(&c.AdminConsole, &malformed)

	// Warn about removed settings still present in the environment so a
	// deployment relying on them notices they are now ignored. The Secure cookie
	// flag is derived from an https base URL (see IsCookieSecure).
	//
	// Only this process's own removed setting is named. GOIABADA_AUTHSERVER_SET_COOKIE_SECURE
	// is warned about by the auth server, whose cookies it was meant to affect, so an operator
	// hears about a setting from the binary it was for and this log stops carrying a line about
	// one it never honoured. Each binary warning about both would mean each carrying the other's
	// list of removed names, which is the coupling this split exists to remove (#351).
	for _, k := range deprecatedEnvVarsPresent("GOIABADA_ADMINCONSOLE_SET_COOKIE_SECURE") {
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

// registerFlags registers every flag of the console's command line on fs, each writing into c and
// defaulting to the value c already holds, except the three base-URL flags, which bind to baseURLs
// with their static safe defaults so flag usage printed before validation never leaks an
// environment URL holding user info, a query or a fragment (#713 decision 12), the OAuth client
// secret flag, whose display default stays empty so flag usage never prints a configured secret,
// and the trusted proxy list's into trustedProxies, as one comma-separated value. It is the one
// list of them, for Load and for CommandArgs, so the words CommandArgs finds are the ones Load's
// parse leaves (#808 decisions 3 and 5).
func registerFlags(fs *flag.FlagSet, c *Config, trustedProxies *string, baseURLs *baseURLFlags) {
	// Admin console
	fs.StringVar(&baseURLs.adminConsoleBaseURL, "adminconsole-baseurl", defaultAdminConsoleBaseURL, "Goiabada admin console base URL")
	fs.StringVar(&c.AdminConsole.ListenHostHTTPS, "adminconsole-listen-host-https", c.AdminConsole.ListenHostHTTPS, "Admin console https host")
	fs.IntVar(&c.AdminConsole.ListenPortHTTPS, "adminconsole-listen-port-https", c.AdminConsole.ListenPortHTTPS, "Admin console https port")
	fs.StringVar(&c.AdminConsole.ListenHostHTTP, "adminconsole-listen-host-http", c.AdminConsole.ListenHostHTTP, "Admin console http host")
	fs.IntVar(&c.AdminConsole.ListenPortHTTP, "adminconsole-listen-port-http", c.AdminConsole.ListenPortHTTP, "Admin console http port")
	fs.BoolVar(&c.AdminConsole.TrustProxyHeaders, "adminconsole-trust-proxy-headers", c.AdminConsole.TrustProxyHeaders, "Trust HTTP headers from reverse proxy in Admin console? (X-Forwarded-For, or X-Real-IP when it has no entry)")
	*trustedProxies = strings.Join(c.AdminConsole.TrustedProxies, ",")
	fs.StringVar(trustedProxies, "adminconsole-trusted-proxies", *trustedProxies, "Comma-separated list of trusted reverse-proxy IPs/CIDRs used to resolve the real client IP from X-Forwarded-For (admin console)")
	fs.BoolVar(&c.AdminConsole.LogHTTPRequests, "adminconsole-log-http-requests", c.AdminConsole.LogHTTPRequests, "Log HTTP requests for admin console")
	fs.StringVar(&c.AdminConsole.LogLevel, "adminconsole-log-level", c.AdminConsole.LogLevel, "Lowest level of log record the admin console writes. Options: debug, info, warn, error")
	fs.StringVar(&c.AdminConsole.LogFormat, "adminconsole-log-format", c.AdminConsole.LogFormat, "Format the admin console writes log records in. Options: text, json")
	fs.StringVar(&c.AdminConsole.CertFile, "adminconsole-certfile", c.AdminConsole.CertFile, "Certificate file for HTTPS (admin console)")
	fs.StringVar(&c.AdminConsole.KeyFile, "adminconsole-keyfile", c.AdminConsole.KeyFile, "Key file for HTTPS (admin console)")
	fs.StringVar(&c.AdminConsole.InternalCAFile, "adminconsole-internal-ca-file", c.AdminConsole.InternalCAFile, "PEM file of certificate authorities trusted on top of the system roots for the calls to the auth server (admin console)")
	fs.Var(secretStringFlag{&c.AdminConsole.OAuthClientSecret}, "adminconsole-oauth-client-secret", "OAuth client_secret used by admin console (confidential client)")
	fs.BoolVar(&c.AdminConsole.MetricsEnabled, "adminconsole-metrics-enabled", c.AdminConsole.MetricsEnabled, "Serve Prometheus metrics on the admin console's metrics listener")
	fs.StringVar(&c.AdminConsole.ListenHostMetrics, "adminconsole-listen-host-metrics", c.AdminConsole.ListenHostMetrics, "Admin console metrics host")
	fs.IntVar(&c.AdminConsole.ListenPortMetrics, "adminconsole-listen-port-metrics", c.AdminConsole.ListenPortMetrics, "Admin console metrics port")
	fs.BoolVar(&c.AdminConsole.ReleaseCheckEnabled, "adminconsole-release-check-enabled", c.AdminConsole.ReleaseCheckEnabled, "Check GitHub in the background for a newer Goiabada release")

	// Auth server: the two endpoints this process talks to, and nothing else. A flag the binary
	// cannot act on is a trap rather than a courtesy, because it reads as having configured
	// something -- so the auth server's other flags, -db-type and -admin-email among them, are not
	// registered here, and this binary now refuses them instead of ignoring them (#351).
	fs.StringVar(&baseURLs.authServerBaseURL, "authserver-baseurl", defaultAuthServerBaseURL, "Goiabada auth server base URL")
	fs.StringVar(&baseURLs.authServerInternalBaseURL, "authserver-internalbaseurl", "", "Goiabada auth server internal base URL")
}

// CommandArgs answers what the console's flag parse leaves of args, without reading the
// environment or any file: the flags are registered as Load registers them, over zero values, on a
// silent set of their own. So main can refuse a word before TZ is resolved or the configuration
// loaded, and no other setting can answer for it (#808 decisions 3, 5 and 6). A command line that
// does not parse answers false, and Load's own parse refuses it.
func CommandArgs(args []string) ([]string, bool) {
	fs := flag.NewFlagSet("goiabada-adminconsole", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var proxies string
	var baseURLs baseURLFlags
	registerFlags(fs, &Config{}, &proxies, &baseURLs)
	if err := fs.Parse(args); err != nil {
		return nil, false
	}
	return fs.Args(), true
}

// authServerFromEnv reads the auth server's two URLs from the environment, for Load and for
// LoadAuthServerCheck alike.
func authServerFromEnv() AuthServerConfig {
	return AuthServerConfig{
		BaseURL:         getEnv("GOIABADA_AUTHSERVER_BASEURL", defaultAuthServerBaseURL),
		InternalBaseURL: getEnv("GOIABADA_AUTHSERVER_INTERNALBASEURL", ""),
	}
}

// LoadAuthServerCheck reads what the check-authserver command needs, from the environment alone
// and by Load's own rules: the auth server's two URLs, and the internal CA file read into the pool
// the console's calls verify the auth server against, nil while the file is unset. Nothing else is
// read, so a setting the check does not use — including a malformed GOIABADA_ADMINCONSOLE_BASEURL —
// cannot fail it, and it needs no session key or client secret. A malformed auth server URL or a CA
// file it cannot build a pool from is refused with Load's own line (#808 decision 6, #713).
func LoadAuthServerCheck() (AuthServerConfig, *x509.CertPool, error) {
	var malformed malformedValues
	authServer := authServerFromEnv()
	checkAuthServerBaseURLs(&authServer, &malformed)
	console := AdminConsoleConfig{InternalCAFile: getEnv("GOIABADA_ADMINCONSOLE_INTERNAL_CA_FILE", "")}
	readInternalRoots(&console, &malformed)
	if err := malformed.err(); err != nil {
		return AuthServerConfig{}, nil, err
	}
	return authServer, console.InternalRoots, nil
}

// checkAuthServerBaseURLs holds GOIABADA_AUTHSERVER_BASEURL and a non-empty
// GOIABADA_AUTHSERVER_INTERNALBASEURL to core/baseurl's rule, shared by Load and
// LoadAuthServerCheck (#713).
func checkAuthServerBaseURLs(c *AuthServerConfig, malformed *malformedValues) {
	checkBaseURL("GOIABADA_AUTHSERVER_BASEURL", "--authserver-baseurl", c.BaseURL, malformed)
	if c.InternalBaseURL != "" {
		checkBaseURL("GOIABADA_AUTHSERVER_INTERNALBASEURL", "--authserver-internalbaseurl", c.InternalBaseURL, malformed)
	}
}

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

func getEnv(key string, defaultVal string) string {
	if value, exists := os.LookupEnv(key); exists {
		return strings.TrimSpace(value)
	}
	return strings.TrimSpace(defaultVal)
}

// malformedValues collects every numeric or boolean variable Load could not parse, every base URL
// failing core/baseurl's rule (#713), and the internal CA file when it cannot build a pool from it
// (#525), so one refusal names them all rather than costing the operator a restart per typo (#434).
type malformedValues []string

func (m *malformedValues) add(key, value, want string) {
	*m = append(*m, key+" is "+strconv.Quote(value)+", not "+want)
}

// addLine records a refusal that is not a value out of its form, written whole by the caller,
// who quotes any value in it.
func (m *malformedValues) addLine(refusal string) {
	*m = append(*m, refusal)
}

// readInternalRoots reads the internal CA file into c.InternalRoots, which is how the file is read
// once, at start, and refuses one it cannot build a pool from, as the auth server's database CA
// file is refused (#502): one that cannot be read, and one holding no PEM certificate. Each is a
// malformed value, so the console stops with one stderr line and exit 2, naming it beside every
// other malformed value rather than on the next start (#525).
//
// The file's authorities are appended to the system roots rather than put in their place, which is
// the difference from the auth server's database CA file: SSL_CERT_FILE and SSL_CERT_DIR are the
// way to replace the roots wholesale, and an operator naming one CA has asked to trust it beside
// the roots the process already had, not to stop trusting them.
func readInternalRoots(c *AdminConsoleConfig, malformed *malformedValues) {
	c.InternalRoots = nil
	if c.InternalCAFile == "" {
		return
	}

	const setting = "GOIABADA_ADMINCONSOLE_INTERNAL_CA_FILE (--adminconsole-internal-ca-file) is "
	file := strconv.Quote(c.InternalCAFile)
	pemBytes, err := os.ReadFile(c.InternalCAFile)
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
	roots, err := x509.SystemCertPool()
	if err != nil {
		// Quoted, because the error names a path from SSL_CERT_FILE or SSL_CERT_DIR, unquoted.
		malformed.addLine(setting + file + ", whose authorities join the system roots, which do not load: " + strconv.Quote(err.Error()))
		return
	}
	if !roots.AppendCertsFromPEM(pemBytes) {
		malformed.addLine(setting + file + ", which holds no PEM certificate")
		return
	}
	c.InternalRoots = roots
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
// GOIABADA_ADMINCONSOLE_LISTEN_PORT_HTTPS= to mean no https listener.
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

// getEnvAsBool is getEnvAsBoolDefault for a setting whose default is false.
func getEnvAsBool(key string, malformed *malformedValues) bool {
	return getEnvAsBoolDefault(key, false, malformed)
}

// getEnvAsBoolDefault is getEnvAsInt's rule for a boolean with a caller-supplied default, for a
// setting whose default is true (such as GOIABADA_ADMINCONSOLE_RELEASE_CHECK_ENABLED): unset or
// empty after trimming returns defaultVal, and anything strconv.ParseBool refuses is recorded as
// malformed (#434, #1050).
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

// The two admin console settings that stopped being configuration: the client id the admin
// console authenticates as, which is the constant the seeder writes and the migrations grant
// against, and the issuer, which the auth server stamps into the tokens the admin console
// validates (#285).
const (
	removedClientIDVar = "GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_ID"
	removedIssuerVar   = "GOIABADA_ADMINCONSOLE_ISSUER"
)

// ValidateRemovedAdminConsoleVars refuses startup when a deployment still carries either
// removed variable at a value the admin console can no longer honour (#285). It reads the
// raw environment because neither value is held in config any more.
//
// It refuses rather than warning, which is the deliberate difference from the removed-setting
// loop in Load: an operator can miss a log line in a running deployment, and what they would
// otherwise meet is a token failure naming a client they never configured. The client id is
// checked first, so an operator carrying both wrong values is told about the client id first.
//
// A client id present and equal to the constant starts silently, because that is what every
// deployment the setup wizard has ever produced sets. The issuer refuses whenever it is
// present at all: nothing in the tree ever sets it, so any value is a hand-written line.
func ValidateRemovedAdminConsoleVars() error {
	for _, k := range deprecatedEnvVarsPresent(removedClientIDVar, removedIssuerVar) {
		value := os.Getenv(k)
		switch k {
		case removedClientIDVar:
			if strings.TrimSpace(value) == builtin.AdminConsoleClientIdentifier {
				continue
			}
			return errs.Errorf("%s is set to %q but is no longer configuration: the admin console always authenticates as %q, the client the auth server seeds. Remove %s from the deployment's configuration",
				removedClientIDVar, value, builtin.AdminConsoleClientIdentifier, removedClientIDVar)
		case removedIssuerVar:
			return errs.Errorf("%s is set to %q but is no longer configuration: the admin console takes the issuer from the auth server that stamps it into tokens, so this value is never read. Remove %s from the deployment's configuration",
				removedIssuerVar, value, removedIssuerVar)
		}
	}
	return nil
}

// SessionKeys decodes the admin console's session keys through the one rule both
// applications share, sessionstore.ParseKeys, under this binary's variable names: the
// current pair, required, and the previous pair, nil unless a rotation is in progress.
func (c *AdminConsoleConfig) SessionKeys() (sessionstore.KeyPair, *sessionstore.KeyPair, error) {
	return sessionstore.ParseKeys(sessionstore.ConfiguredKeys{
		Authentication: sessionstore.ConfiguredKey{
			Name:  "GOIABADA_ADMINCONSOLE_SESSION_AUTHENTICATION_KEY",
			Value: c.SessionAuthenticationKey,
		},
		Encryption: sessionstore.ConfiguredKey{
			Name:  "GOIABADA_ADMINCONSOLE_SESSION_ENCRYPTION_KEY",
			Value: c.SessionEncryptionKey,
		},
		PreviousAuthentication: sessionstore.ConfiguredKey{
			Name:  "GOIABADA_ADMINCONSOLE_SESSION_AUTHENTICATION_KEY_PREVIOUS",
			Value: c.SessionAuthenticationKeyPrevious,
		},
		PreviousEncryption: sessionstore.ConfiguredKey{
			Name:  "GOIABADA_ADMINCONSOLE_SESSION_ENCRYPTION_KEY_PREVIOUS",
			Value: c.SessionEncryptionKeyPrevious,
		},
	})
}
