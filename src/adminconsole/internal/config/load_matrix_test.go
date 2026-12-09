package config

import (
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"log/slog"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/leodip/goiabada/core/logging/logtest"
)

// -----------------------------------------------------------------------------
// Seam 1: every live GOIABADA_* variable, its default, its environment value and
// the flag that beats it.
// -----------------------------------------------------------------------------
//
// This is stage 1's matrix, written against core/config's loadFrom and carried here unchanged
// except for its roster: 22 variables and 17 flags, the admin console's own 20 and the 2 auth
// server endpoints it talks to. The same assertions passing on both sides of the move is what
// makes it a lock on the behaviour rather than a description of it (#351).

// configVar is one live GOIABADA_* setting: its flag if it has one, what Load lands
// when nothing is set, and what it lands from the environment and from the command line.
//
// read takes the landed value off the configuration Load returned, which is what main hands to
// the server and the server to every handler, so the matrix reads what every consumer reads
// (#351, #441).
type configVar struct {
	env  string // the GOIABADA_* name
	flag string // the flag name, or "" when the variable has none
	def  any    // what Load lands with nothing set

	// envValue differs from the default, so no environment case can pass by the default
	// happening to agree. flagValue differs from envValue, so no flag case can pass by the
	// flag being ignored. A setting with only two values (every bool, and the log format)
	// therefore has flagValue equal to its default, and the case still discriminates,
	// because it is the environment that supplied the other value.
	envValue  string
	envWant   any
	flagValue string // ignored when flag is ""
	flagWant  any

	read func(*Config) any
}

// strVar is a row whose landed value is the string as supplied.
func strVar(name, flagName, def, fromEnv, fromFlag string, read func(*Config) any) configVar {
	return configVar{
		env: name, flag: flagName, def: def,
		envValue: fromEnv, envWant: fromEnv,
		flagValue: fromFlag, flagWant: fromFlag,
		read: read,
	}
}

// strVarNoFlag is strVar for a variable with no flag of its own.
func strVarNoFlag(name, def, fromEnv string, read func(*Config) any) configVar {
	return configVar{env: name, def: def, envValue: fromEnv, envWant: fromEnv, read: read}
}

func intVar(name, flagName string, def, fromEnv, fromFlag int, read func(*Config) any) configVar {
	return configVar{
		env: name, flag: flagName, def: def,
		envValue: strconv.Itoa(fromEnv), envWant: fromEnv,
		flagValue: strconv.Itoa(fromFlag), flagWant: fromFlag,
		read: read,
	}
}

func boolVar(name, flagName string, def, fromEnv, fromFlag bool, read func(*Config) any) configVar {
	return configVar{
		env: name, flag: flagName, def: def,
		envValue: strconv.FormatBool(fromEnv), envWant: fromEnv,
		flagValue: strconv.FormatBool(fromFlag), flagWant: fromFlag,
		read: read,
	}
}

// csvVar is a comma-separated row. Its default is a nil []string rather than an empty one,
// which is what splitCSV answers for an absent value and which reflect.DeepEqual tells apart.
func csvVar(name, flagName, fromEnv string, wantEnv []string, fromFlag string, wantFlag []string, read func(*Config) any) configVar {
	return configVar{
		env: name, flag: flagName, def: []string(nil),
		envValue: fromEnv, envWant: wantEnv,
		flagValue: fromFlag, flagWant: wantFlag,
		read: read,
	}
}

// configVariables is every live GOIABADA_* variable this process loads: the admin console's own
// 22 and the 2 auth server endpoints it talks to, of which 20 have a flag. The names Load
// mentions that are not live configuration are in nonLiveEnvVars.
var configVariables = []configVar{
	// Admin console
	strVar("GOIABADA_ADMINCONSOLE_BASEURL", "adminconsole-baseurl", "http://localhost:9091",
		"https://admin.env.example.com", "https://admin.flag.example.com",
		func(c *Config) any { return c.AdminConsole.BaseURL }),
	strVar("GOIABADA_ADMINCONSOLE_LISTEN_HOST_HTTPS", "adminconsole-listen-host-https", "0.0.0.0",
		"10.0.0.1", "10.0.0.2",
		func(c *Config) any { return c.AdminConsole.ListenHostHTTPS }),
	intVar("GOIABADA_ADMINCONSOLE_LISTEN_PORT_HTTPS", "adminconsole-listen-port-https", 9444,
		19444, 29444,
		func(c *Config) any { return c.AdminConsole.ListenPortHTTPS }),
	strVar("GOIABADA_ADMINCONSOLE_LISTEN_HOST_HTTP", "adminconsole-listen-host-http", "0.0.0.0",
		"10.0.1.1", "10.0.1.2",
		func(c *Config) any { return c.AdminConsole.ListenHostHTTP }),
	intVar("GOIABADA_ADMINCONSOLE_LISTEN_PORT_HTTP", "adminconsole-listen-port-http", 9091,
		19091, 29091,
		func(c *Config) any { return c.AdminConsole.ListenPortHTTP }),
	boolVar("GOIABADA_ADMINCONSOLE_TRUST_PROXY_HEADERS", "adminconsole-trust-proxy-headers", false,
		true, false,
		func(c *Config) any { return c.AdminConsole.TrustProxyHeaders }),
	csvVar("GOIABADA_ADMINCONSOLE_TRUSTED_PROXIES", "adminconsole-trusted-proxies",
		" 10.0.0.0/8 , 172.16.0.0/12 ", []string{"10.0.0.0/8", "172.16.0.0/12"},
		"192.168.0.1,, ,203.0.113.0/24", []string{"192.168.0.1", "203.0.113.0/24"},
		func(c *Config) any { return c.AdminConsole.TrustedProxies }),
	boolVar("GOIABADA_ADMINCONSOLE_LOG_HTTP_REQUESTS", "adminconsole-log-http-requests", false,
		true, false,
		func(c *Config) any { return c.AdminConsole.LogHTTPRequests }),
	strVar("GOIABADA_ADMINCONSOLE_LOG_LEVEL", "adminconsole-log-level", "info",
		"debug", "warn",
		func(c *Config) any { return c.AdminConsole.LogLevel }),
	strVar("GOIABADA_ADMINCONSOLE_LOG_FORMAT", "adminconsole-log-format", "text",
		"json", "text",
		func(c *Config) any { return c.AdminConsole.LogFormat }),
	strVar("GOIABADA_ADMINCONSOLE_CERTFILE", "adminconsole-certfile", "",
		"/env/admin-cert.pem", "/flag/admin-cert.pem",
		func(c *Config) any { return c.AdminConsole.CertFile }),
	strVar("GOIABADA_ADMINCONSOLE_KEYFILE", "adminconsole-keyfile", "",
		"/env/admin-key.pem", "/flag/admin-key.pem",
		func(c *Config) any { return c.AdminConsole.KeyFile }),
	strVar("GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET", "adminconsole-oauth-client-secret", "",
		"env-client-secret", "flag-client-secret",
		func(c *Config) any { return c.AdminConsole.OAuthClientSecret }),
	strVarNoFlag("GOIABADA_ADMINCONSOLE_SESSION_AUTHENTICATION_KEY", "", strings.Repeat("b1", 64),
		func(c *Config) any { return c.AdminConsole.SessionAuthenticationKey }),
	strVarNoFlag("GOIABADA_ADMINCONSOLE_SESSION_ENCRYPTION_KEY", "", strings.Repeat("b2", 32),
		func(c *Config) any { return c.AdminConsole.SessionEncryptionKey }),
	strVarNoFlag("GOIABADA_ADMINCONSOLE_SESSION_AUTHENTICATION_KEY_PREVIOUS", "", strings.Repeat("b3", 64),
		func(c *Config) any { return c.AdminConsole.SessionAuthenticationKeyPrevious }),
	strVarNoFlag("GOIABADA_ADMINCONSOLE_SESSION_ENCRYPTION_KEY_PREVIOUS", "", strings.Repeat("b4", 32),
		func(c *Config) any { return c.AdminConsole.SessionEncryptionKeyPrevious }),
	// The metrics listener, off unless enabled, on the host the other listeners default to and a
	// port of its own (#400 decision 3).
	boolVar("GOIABADA_ADMINCONSOLE_METRICS_ENABLED", "adminconsole-metrics-enabled", false,
		true, false,
		func(c *Config) any { return c.AdminConsole.MetricsEnabled }),
	strVar("GOIABADA_ADMINCONSOLE_LISTEN_HOST_METRICS", "adminconsole-listen-host-metrics", "0.0.0.0",
		"10.0.3.1", "10.0.3.2",
		func(c *Config) any { return c.AdminConsole.ListenHostMetrics }),
	intVar("GOIABADA_ADMINCONSOLE_LISTEN_PORT_METRICS", "adminconsole-listen-port-metrics", 9191,
		19191, 29191,
		func(c *Config) any { return c.AdminConsole.ListenPortMetrics }),
	// Load reads the file the setting names, and refuses one it cannot (#525), so both values
	// are real files: certificates and nothing else.
	strVar("GOIABADA_ADMINCONSOLE_INTERNAL_CA_FILE", "adminconsole-internal-ca-file", "",
		"testdata/internal-ca-env.pem", "testdata/internal-ca-flag.pem",
		func(c *Config) any { return c.AdminConsole.InternalCAFile }),
	// Background release check, on unless turned off (#1050 decision 2).
	boolVar("GOIABADA_ADMINCONSOLE_RELEASE_CHECK_ENABLED", "adminconsole-release-check-enabled", true,
		false, true,
		func(c *Config) any { return c.AdminConsole.ReleaseCheckEnabled }),

	// Auth server: the two endpoints this process talks to. The other 22 GOIABADA_AUTHSERVER_*
	// variables are the peer's own and are not loaded here, so they have no row -- and the drift
	// guard below checks that in both directions, against config.go.
	strVar("GOIABADA_AUTHSERVER_BASEURL", "authserver-baseurl", "http://localhost:9090",
		"https://auth.env.example.com", "https://auth.flag.example.com",
		func(c *Config) any { return c.AuthServer.BaseURL }),
	strVar("GOIABADA_AUTHSERVER_INTERNALBASEURL", "authserver-internalbaseurl", "",
		"http://auth-env.internal:9090", "http://auth-flag.internal:9090",
		func(c *Config) any { return c.AuthServer.InternalBaseURL }),
}

// nonLiveEnvVars are the GOIABADA_* names Load's file mentions that are not live
// configuration. They land on no field, so they have no row, and the drift guard carries them as
// named exceptions rather than as silence.
//
// The first is the removed cookie setting this binary warns about, because the Secure flag is
// derived from an https base URL (#293). The second is the auth server's, which this binary
// stopped warning about (#351) and now spells only in the comment saying so: the drift guard
// reads names wherever they appear in the source, so a name in prose needs an entry here just as
// one in a warning list does. What holds the warning itself to naming only the admin console's is
// TestLoad_WarnsAboutThisProcessesRemovedSettingOnly, not this list. The last two are the
// variables ValidateRemovedAdminConsoleVars refuses outright rather than loads (#285).
var nonLiveEnvVars = []string{
	"GOIABADA_ADMINCONSOLE_SET_COOKIE_SECURE",
	"GOIABADA_AUTHSERVER_SET_COOKIE_SECURE",
	"GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_ID",
	"GOIABADA_ADMINCONSOLE_ISSUER",
}

// loadMatrix drives Load with its own flag set and returns it beside the configuration, so a case
// can assert on what was registered as well as on what was landed. Every name in the roster is
// cleared first, so a developer's own environment cannot decide what a default case observes.
//
// A load error fails the case, so every row of the matrix also shows that the values it sets
// load without a refusal (#434).
func loadMatrix(t *testing.T, env map[string]string, args []string) (*flag.FlagSet, *Config) {
	t.Helper()

	fs, c, err := loadMatrixRefusing(t, env, args)
	if err != nil {
		t.Fatalf("Load() = %v, want no error", err)
	}
	if c == nil {
		t.Fatal("Load() answered neither a configuration nor an error")
	}
	return fs, c
}

// loadMatrixRefusing is loadMatrix answering the load's error rather than failing on it.
func loadMatrixRefusing(t *testing.T, env map[string]string, args []string) (*flag.FlagSet, *Config, error) {
	t.Helper()

	for _, v := range configVariables {
		unsetEnv(t, v.env)
	}
	for _, name := range nonLiveEnvVars {
		unsetEnv(t, name)
	}
	for key, value := range env {
		t.Setenv(key, value)
	}

	fs := flag.NewFlagSet(t.Name(), flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	c, err := Load(fs, args)
	return fs, c, err
}

// TestLoad_RefusesAMalformedVariable is decision 7 of #434 over the seven numeric and boolean
// variables this binary loads, each through Load rather than the helper alone, so a row
// fails if Load reads the variable any other way. Each case also gives a valid flag for the
// same setting, which must not rescue the variable: the value the operator wrote is wrong
// whichever of the two wins.
func TestLoad_RefusesAMalformedVariable(t *testing.T) {
	tests := []struct {
		env, value, flag, want string
	}{
		{"GOIABADA_ADMINCONSOLE_LISTEN_PORT_HTTPS", "9444a", "-adminconsole-listen-port-https=9444",
			`GOIABADA_ADMINCONSOLE_LISTEN_PORT_HTTPS is "9444a", not an integer`},
		{"GOIABADA_ADMINCONSOLE_LISTEN_PORT_HTTP", "http", "-adminconsole-listen-port-http=9091",
			`GOIABADA_ADMINCONSOLE_LISTEN_PORT_HTTP is "http", not an integer`},
		{"GOIABADA_ADMINCONSOLE_TRUST_PROXY_HEADERS", "yes", "-adminconsole-trust-proxy-headers=true",
			`GOIABADA_ADMINCONSOLE_TRUST_PROXY_HEADERS is "yes", not a boolean (true or false)`},
		{"GOIABADA_ADMINCONSOLE_LOG_HTTP_REQUESTS", "on", "-adminconsole-log-http-requests=true",
			`GOIABADA_ADMINCONSOLE_LOG_HTTP_REQUESTS is "on", not a boolean (true or false)`},
		{"GOIABADA_ADMINCONSOLE_METRICS_ENABLED", "1x", "-adminconsole-metrics-enabled=true",
			`GOIABADA_ADMINCONSOLE_METRICS_ENABLED is "1x", not a boolean (true or false)`},
		{"GOIABADA_ADMINCONSOLE_LISTEN_PORT_METRICS", "9191/tcp", "-adminconsole-listen-port-metrics=9191",
			`GOIABADA_ADMINCONSOLE_LISTEN_PORT_METRICS is "9191/tcp", not an integer`},
		{"GOIABADA_ADMINCONSOLE_RELEASE_CHECK_ENABLED", "no", "-adminconsole-release-check-enabled=true",
			`GOIABADA_ADMINCONSOLE_RELEASE_CHECK_ENABLED is "no", not a boolean (true or false)`},
	}
	for _, tt := range tests {
		t.Run(tt.env, func(t *testing.T) {
			_, c, err := loadMatrixRefusing(t, map[string]string{tt.env: tt.value}, []string{tt.flag})

			want := "malformed configuration: " + tt.want
			if err == nil || err.Error() != want {
				t.Errorf("Load() with %s=%q and %s = %v, want %q", tt.env, tt.value, tt.flag, err, want)
			}
			// A refused load answers no configuration, so main cannot start on one it was told is
			// wrong, and nothing downstream can read a half-checked value (#441).
			if c != nil {
				t.Errorf("Load() refused and still answered a configuration: %+v", c)
			}
		})
	}
}

// TestLoad_NamesEveryMalformedVariableInOneError is the row that pins "all at once". Keep it:
// a Load stopping at the first malformed variable passes every other case, and costs the
// operator one restart per typo. The error is one line, because main writes it to stderr as the
// one line an operator reads (#434).
func TestLoad_NamesEveryMalformedVariableInOneError(t *testing.T) {
	_, _, err := loadMatrixRefusing(t, map[string]string{
		"GOIABADA_ADMINCONSOLE_LISTEN_PORT_HTTP":    "90 91",
		"GOIABADA_ADMINCONSOLE_TRUST_PROXY_HEADERS": "yes",
	}, nil)

	want := `malformed configuration: GOIABADA_ADMINCONSOLE_LISTEN_PORT_HTTP is "90 91", not an integer; ` +
		`GOIABADA_ADMINCONSOLE_TRUST_PROXY_HEADERS is "yes", not a boolean (true or false)`
	if err == nil || err.Error() != want {
		t.Errorf("Load() = %v, want %q", err, want)
	}
}

// TestLoad_ReturnsTheParseError: under a ContinueOnError set the parse's refusal is answered rather
// than dropped, as the auth server's Load answers it, and -h keeps flag.ErrHelp, so a caller can
// tell a request for the usage text from a mistake. main passes flag.CommandLine, whose
// ExitOnError has already printed the usage and exited 2 by then (#441).
func TestLoad_ReturnsTheParseError(t *testing.T) {
	t.Run("a flag this binary does not register", func(t *testing.T) {
		_, c, err := loadMatrixRefusing(t, nil, []string{"-db-type=mysql"})
		if err == nil || !strings.Contains(err.Error(), "flag provided but not defined: -db-type") {
			t.Errorf("Load() = %v, want the parse's refusal of -db-type", err)
		}
		if c != nil {
			t.Errorf("Load() refused and still answered a configuration: %+v", c)
		}
	})
	t.Run("-h", func(t *testing.T) {
		_, _, err := loadMatrixRefusing(t, nil, []string{"-h"})
		if !errors.Is(err, flag.ErrHelp) {
			t.Errorf("Load() = %v, want flag.ErrHelp", err)
		}
	})
}

func TestLoad_Defaults(t *testing.T) {
	for _, v := range configVariables {
		t.Run(v.env, func(t *testing.T) {
			_, c := loadMatrix(t, nil, nil)

			if got := v.read(c); !reflect.DeepEqual(got, v.def) {
				t.Errorf("%s unset: got %#v, want the default %#v", v.env, got, v.def)
			}
		})
	}
	t.Run("GOIABADA_ADMINCONSOLE_RELEASE_CHECK_ENABLED blank takes default", func(t *testing.T) {
		_, c := loadMatrix(t, map[string]string{"GOIABADA_ADMINCONSOLE_RELEASE_CHECK_ENABLED": "   "}, nil)
		if !c.AdminConsole.ReleaseCheckEnabled {
			t.Errorf("GOIABADA_ADMINCONSOLE_RELEASE_CHECK_ENABLED=\"   \": got false, want true")
		}
	})
}

func TestLoad_FromTheEnvironment(t *testing.T) {
	for _, v := range configVariables {
		t.Run(v.env, func(t *testing.T) {
			_, c := loadMatrix(t, map[string]string{v.env: v.envValue}, nil)

			if got := v.read(c); !reflect.DeepEqual(got, v.envWant) {
				t.Errorf("%s=%q: got %#v, want %#v", v.env, v.envValue, got, v.envWant)
			}
		})
	}
}

func TestLoad_FlagBeatsTheEnvironment(t *testing.T) {
	for _, v := range configVariables {
		if v.flag == "" {
			continue
		}
		t.Run(v.flag, func(t *testing.T) {
			// The variable is set to a value the flag does not use, so a pass cannot come
			// from the environment having supplied the same answer.
			args := []string{"-" + v.flag + "=" + v.flagValue}
			_, c := loadMatrix(t, map[string]string{v.env: v.envValue}, args)

			if got := v.read(c); !reflect.DeepEqual(got, v.flagWant) {
				t.Errorf("%s=%q with %s: got %#v, want the flag's %#v",
					v.env, v.envValue, args[0], got, v.flagWant)
			}
		})
	}
}

// -----------------------------------------------------------------------------
// Seam 2: the registered flag set of this binary
// -----------------------------------------------------------------------------

// adminConsoleFlags is the 20 flags the admin console registers: its own 18, and the two auth
// server endpoints it talks to. 17 were what the split left (#351); the three metrics listener
// flags came after it (#400), the internal CA file's after #525, and the release check switch's
// after #1050. The template and static directory flags went with the directories (#819).
//
// It is written out rather than derived from configVariables, and that is the whole point. A
// derived expectation cannot fail when a flag is dropped from the table and from config.go
// together, which is exactly what an import change or a careless narrowing does. This list and
// refusedFlags are the only two places in this module that say what its command line is, and the
// narrowing is the one observable behaviour change this issue makes.
var adminConsoleFlags = []string{
	"adminconsole-baseurl",
	"adminconsole-certfile",
	"adminconsole-internal-ca-file",
	"adminconsole-keyfile",
	"adminconsole-listen-host-http",
	"adminconsole-listen-host-https",
	"adminconsole-listen-host-metrics",
	"adminconsole-listen-port-http",
	"adminconsole-listen-port-https",
	"adminconsole-listen-port-metrics",
	"adminconsole-log-format",
	"adminconsole-log-http-requests",
	"adminconsole-log-level",
	"adminconsole-metrics-enabled",
	"adminconsole-oauth-client-secret",
	"adminconsole-release-check-enabled",
	"adminconsole-trust-proxy-headers",
	"adminconsole-trusted-proxies",
	"authserver-baseurl",
	"authserver-internalbaseurl",
}

// flagsAddedAfterTheSplit are the admin console's flags that no binary registered before #351, so
// they are outside the partition TestFlagLists_AgreeWithTheTable counts.
var flagsAddedAfterTheSplit = []string{
	"adminconsole-listen-host-metrics",
	"adminconsole-listen-port-metrics",
	"adminconsole-metrics-enabled",
	"adminconsole-internal-ca-file",
	"adminconsole-release-check-enabled",
}

// flagsDroppedByBoth counts the flags both binaries registered before #351 and neither registers
// now: the template and static directory flags of the two servers, which went with the
// directories (#819). Counted rather than named: the exact flag set test already holds that this
// binary registers none of them.
const flagsDroppedByBoth = 4

// refusedFlags is the other half of the narrowing, named rather than merely absent: the 26
// settings this binary used to accept and ignore -- the auth server's own 15, the 8 database
// flags and the 3 initial-setup flags, none of which the admin console can act on, since it has
// no listener of the auth server's, no database access and seeds nothing. flag.CommandLine is
// built with ExitOnError, so `goiabada-adminconsole -db-type=mysql` now prints "flag provided but
// not defined" and exits 2 where it used to parse and change nothing.
//
// Asserting these by name is what makes the case fail for its stated reason. "Not in the expected
// set" would also pass if Load registered nothing at all.
var refusedFlags = []string{
	"admin-email",
	"admin-password",
	"appname",
	"authserver-bootstrap-env-outfile",
	"authserver-certfile",
	"authserver-debug-api-requests",
	"authserver-keyfile",
	"authserver-listen-host-http",
	"authserver-listen-host-https",
	"authserver-listen-port-http",
	"authserver-listen-port-https",
	"authserver-log-format",
	"authserver-log-http-requests",
	"authserver-log-level",
	"authserver-log-sql",
	"authserver-ratelimiter-enabled",
	"authserver-trust-proxy-headers",
	"authserver-trusted-proxies",
	"db-create",
	"db-dsn",
	"db-host",
	"db-name",
	"db-password",
	"db-port",
	"db-type",
	"db-username",
}

// TestLoad_RegistersExactlyTheAdminConsoleFlags holds what this binary's command line is, in
// both directions: a flag in the list that Load does not register, and a flag it registers
// that the list does not claim.
func TestLoad_RegistersExactlyTheAdminConsoleFlags(t *testing.T) {
	fs, _ := loadMatrix(t, nil, nil)

	registered := map[string]bool{}
	fs.VisitAll(func(f *flag.Flag) { registered[f.Name] = true })

	if len(registered) == 0 {
		t.Fatal("Load registered no flags at all, so this case checked nothing")
	}

	expected := map[string]bool{}
	for _, name := range adminConsoleFlags {
		expected[name] = true
	}

	for _, name := range adminConsoleFlags {
		if !registered[name] {
			t.Errorf("the admin console is meant to register %q and Load does not", name)
		}
	}
	for _, name := range sortedKeys(registered) {
		if !expected[name] {
			t.Errorf("Load registers %q, which is not one of the admin console's flags", name)
		}
	}
}

// TestFlagLists_AgreeWithTheTable holds the two literals and configVariables to each other, so
// neither can be edited alone. Without it the lists are a second roster nothing checks, and the
// drift guard below only ever sees the table.
func TestFlagLists_AgreeWithTheTable(t *testing.T) {
	inTable := map[string]bool{}
	for _, v := range configVariables {
		if v.flag != "" {
			inTable[v.flag] = true
		}
	}

	expected := map[string]bool{}
	for _, name := range adminConsoleFlags {
		if expected[name] {
			t.Errorf("adminConsoleFlags names %q twice", name)
		}
		expected[name] = true
		if !inTable[name] {
			t.Errorf("adminConsoleFlags names %q, which no row in configVariables claims", name)
		}
	}
	for _, name := range sortedKeys(inTable) {
		if !expected[name] {
			t.Errorf("a row in configVariables claims the flag %q, which adminConsoleFlags does not list", name)
		}
	}

	for _, name := range refusedFlags {
		if expected[name] {
			t.Errorf("%q is in both adminConsoleFlags and refusedFlags", name)
		}
	}

	// 45 flags were registered by both binaries before the split, and the admin console kept 17
	// of them. The two lists partition that surface, less the flags added since and the four
	// directory flags both binaries dropped (#819), so a flag that quietly left both is a flag
	// nobody decided about.
	for _, name := range flagsAddedAfterTheSplit {
		if !expected[name] {
			t.Errorf("flagsAddedAfterTheSplit names %q, which adminConsoleFlags does not list", name)
		}
	}
	if got := len(adminConsoleFlags) - len(flagsAddedAfterTheSplit) + len(refusedFlags) + flagsDroppedByBoth; got != 45 {
		t.Errorf("the two lists and the %d flags both binaries dropped cover %d of the flags both binaries registered before the split, want 45", flagsDroppedByBoth, got)
	}
}

// TestConfigVariables_EveryRowCanFail holds the table to the discipline its own cases depend
// on: a row whose environment value is its default, or whose flag value is its environment
// value, has a case that passes whatever Load does with it.
func TestConfigVariables_EveryRowCanFail(t *testing.T) {
	seenEnv := map[string]bool{}
	seenFlag := map[string]bool{}

	for _, v := range configVariables {
		t.Run(v.env, func(t *testing.T) {
			if seenEnv[v.env] {
				t.Errorf("%s has two rows", v.env)
			}
			seenEnv[v.env] = true

			if reflect.DeepEqual(v.envWant, v.def) {
				t.Errorf("%s: the environment value lands on the default %#v, so the environment case cannot fail",
					v.env, v.def)
			}
			if v.flag == "" {
				return
			}
			if seenFlag[v.flag] {
				t.Errorf("the flag %q has two rows", v.flag)
			}
			seenFlag[v.flag] = true

			if reflect.DeepEqual(v.flagWant, v.envWant) {
				t.Errorf("%s: the flag lands what the environment lands, %#v, so the flag case cannot fail",
					v.env, v.envWant)
			}
		})
	}
}

// -----------------------------------------------------------------------------
// The drift guard: the table is exhaustive rather than plausible
// -----------------------------------------------------------------------------

var envNameInSource = regexp.MustCompile(`GOIABADA_[A-Z0-9_]+`)

// TestConfigSource_EveryVariableAndFlagHasARow reads config.go and compares what Load
// actually names against the table, in both directions. A variable or a flag added with no
// row fails, and so does a row for one that is gone: without it the matrix locks whatever it
// happened to be written against, and a setting added later is simply not covered.
//
// It is a plain test reading one file in its own package rather than a guard in core/guard,
// which is the shape for a walk over the whole tree; this one never leaves the directory.
func TestConfigSource_EveryVariableAndFlagHasARow(t *testing.T) {
	source, err := os.ReadFile("config.go")
	if err != nil {
		t.Fatalf("reading config.go: %v", err)
	}

	t.Run("every GOIABADA_ name", func(t *testing.T) {
		roster := map[string]bool{}
		for _, v := range configVariables {
			roster[v.env] = true
		}
		for _, name := range nonLiveEnvVars {
			roster[name] = true
		}

		inSource := map[string]bool{}
		for _, name := range envNameInSource.FindAllString(string(source), -1) {
			inSource[name] = true
		}
		if len(inSource) == 0 {
			t.Fatal("found no GOIABADA_ names in config.go at all, so this guard checked nothing")
		}

		for _, name := range sortedKeys(inSource) {
			if !roster[name] {
				t.Errorf("config.go names %s, which has no row in configVariables and is not in nonLiveEnvVars", name)
			}
		}
		for _, name := range sortedKeys(roster) {
			if !inSource[name] {
				t.Errorf("%s has a row but config.go no longer names it", name)
			}
		}
	})

	t.Run("every flag", func(t *testing.T) {
		expected := map[string]bool{}
		for _, v := range configVariables {
			if v.flag != "" {
				expected[v.flag] = true
			}
		}

		inSource, unreadable, err := flagRegistrationsInSource("config.go", source)
		if err != nil {
			t.Fatalf("parsing config.go: %v", err)
		}
		for _, msg := range unreadable {
			t.Errorf("unreadable flag registration: %s", msg)
		}
		if len(inSource) == 0 {
			t.Fatal("found no flag registrations in config.go at all, so this guard checked nothing")
		}

		for _, name := range sortedKeys(inSource) {
			if !expected[name] {
				t.Errorf("config.go registers the flag %q, which no row in configVariables claims", name)
			}
		}
		for _, name := range sortedKeys(expected) {
			if !inSource[name] {
				t.Errorf("a row claims the flag %q, which config.go no longer registers", name)
			}
		}
	})
}

// flagRegistrationsInSource parses a Go source file and collects the flag name
// registered by every fs.Var or typed fs.*Var call. Any registration call whose
// flag name cannot be read as a string literal, or any non-*Var flag.FlagSet
// registration call, is reported in unreadable with its source position so a
// form the census cannot read fails loudly instead of passing silently.
func flagRegistrationsInSource(filename string, src []byte) (map[string]bool, []string, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filename, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, nil, err
	}

	names := map[string]bool{}
	var unreadable []string
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		recv, ok := sel.X.(*ast.Ident)
		if !ok || recv.Name != "fs" {
			return true
		}

		pos := fset.Position(call.Pos())
		switch sel.Sel.Name {
		case "Var",
			"BoolVar",
			"DurationVar",
			"Float64Var",
			"IntVar",
			"Int64Var",
			"StringVar",
			"TextVar",
			"UintVar",
			"Uint64Var":
			if len(call.Args) < 2 {
				unreadable = append(unreadable, fmt.Sprintf("%s: fs.%s call has fewer than 2 arguments", pos, sel.Sel.Name))
				return true
			}
			lit, isLit := call.Args[1].(*ast.BasicLit)
			if !isLit || lit.Kind != token.STRING {
				unreadable = append(unreadable, fmt.Sprintf("%s: fs.%s flag name is not a string literal", pos, sel.Sel.Name))
				return true
			}
			name, unquoteErr := strconv.Unquote(lit.Value)
			if unquoteErr != nil {
				unreadable = append(unreadable, fmt.Sprintf("%s: fs.%s flag name %s cannot be unquoted: %v", pos, sel.Sel.Name, lit.Value, unquoteErr))
				return true
			}
			names[name] = true
		case "Bool",
			"BoolFunc",
			"Duration",
			"Float64",
			"Func",
			"Int",
			"Int64",
			"String",
			"Uint",
			"Uint64":
			unreadable = append(unreadable, fmt.Sprintf("%s: fs.%s is not read by the flag census; use fs.Var or a typed fs.*Var call", pos, sel.Sel.Name))
		}
		return true
	})

	return names, unreadable, nil
}

func TestFlagRegistrationsInSource(t *testing.T) {
	t.Run("reads single-line and wrapped fs.*Var calls and ignores comments", func(t *testing.T) {
		src := []byte(`package config

import "flag"

func register(fs *flag.FlagSet, s *string, v flag.Value) {
	fs.StringVar(s, "inline-string", "", "usage")
	fs.StringVar(
		s,
		"wrapped-string",
		"",
		"usage",
	)
	fs.Var(v,
		"wrapped-var",
		"usage",
	)
	// fs.StringVar(s, "commented-out", "", "usage")
}
`)
		got, unreadable, err := flagRegistrationsInSource("fixture.go", src)
		if err != nil {
			t.Fatalf("unexpected parse error: %v", err)
		}
		if len(unreadable) != 0 {
			t.Fatalf("unexpected unreadable registrations: %v", unreadable)
		}
		want := map[string]bool{
			"inline-string":  true,
			"wrapped-string": true,
			"wrapped-var":    true,
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %v, want %v", sortedKeys(got), sortedKeys(want))
		}
	})

	t.Run("reports registrations whose name cannot be read", func(t *testing.T) {
		src := []byte(`package config

import "flag"

func register(fs *flag.FlagSet, s *string, v flag.Value, name string) {
	fs.StringVar(s, name, "", "usage")
	fs.Var(v, "prefix-"+name, "usage")
	fs.String("non-var-registration", "", "usage")
}
`)
		got, unreadable, err := flagRegistrationsInSource("fixture.go", src)
		if err != nil {
			t.Fatalf("unexpected parse error: %v", err)
		}
		if len(got) != 0 {
			t.Fatalf("expected no readable flag names, got %v", sortedKeys(got))
		}
		if len(unreadable) != 3 {
			t.Fatalf("got %d unreadable registrations (%v), want 3", len(unreadable), unreadable)
		}
	})
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// TestLoad_WarnsAboutThisProcessesRemovedSettingOnly is decision 4 of #351: each process warns
// about its own removed settings. Both binaries used to warn about both removed cookie variables,
// so the admin console's log carried a line about a setting whose cookies it never wrote.
//
// Both variables are set, so the case cannot pass by the auth server's simply being absent, and
// the record naming it would be a failure rather than a silence.
func TestLoad_WarnsAboutThisProcessesRemovedSettingOnly(t *testing.T) {
	capture := logtest.CaptureSlog(t)

	loadMatrix(t, map[string]string{
		"GOIABADA_ADMINCONSOLE_SET_COOKIE_SECURE": "true",
		"GOIABADA_AUTHSERVER_SET_COOKIE_SECURE":   "true",
	}, nil)

	records := capture.Records()
	if len(records) != 1 {
		t.Fatalf("got %d records, want exactly one: %v", len(records), capture.Text())
	}
	if records[0].Level != slog.LevelWarn {
		t.Errorf("the record is at %v, want warn: a removed setting an operator still sets is a handled configuration problem", records[0].Level)
	}
	if got := records[0].Attrs["setting"]; got != "GOIABADA_ADMINCONSOLE_SET_COOKIE_SECURE" {
		t.Errorf(`setting = %v, want "GOIABADA_ADMINCONSOLE_SET_COOKIE_SECURE"`, got)
	}
	if strings.Contains(capture.Text(), "GOIABADA_AUTHSERVER_SET_COOKIE_SECURE") {
		t.Errorf("the admin console named the auth server's removed setting, which is the auth server's to warn about: %s", capture.Text())
	}
}

// TestLoad_SaysNothingWhenNoRemovedSettingIsSet is the quiet half. Without it the case above
// passes for a Load that warns unconditionally.
func TestLoad_SaysNothingWhenNoRemovedSettingIsSet(t *testing.T) {
	capture := logtest.CaptureSlog(t)

	loadMatrix(t, nil, nil)

	if records := capture.Records(); len(records) != 0 {
		t.Errorf("got %d records loading a clean environment, want none: %v", len(records), capture.Text())
	}
}

// TestLoad_TrustProxyHeadersHelpNamesTheHeadersRead: the switch's help named True-Client-IP,
// which the real-IP middleware never reads, a header a CDN can pass through from the client
// untouched. It names what is read, X-Forwarded-For, and X-Real-IP after it, read only when
// X-Forwarded-For has no entry (#727, #950).
func TestLoad_TrustProxyHeadersHelpNamesTheHeadersRead(t *testing.T) {
	fs, _ := loadMatrix(t, nil, nil)

	f := fs.Lookup("adminconsole-trust-proxy-headers")
	if f == nil {
		t.Fatal("adminconsole-trust-proxy-headers is not registered")
	}
	if strings.Contains(f.Usage, "True-Client-IP") {
		t.Errorf("help %q names True-Client-IP, which is not read", f.Usage)
	}
	xff := strings.Index(f.Usage, "X-Forwarded-For")
	xRealIP := strings.Index(f.Usage, "X-Real-IP")
	if xff < 0 || xRealIP < 0 || xff > xRealIP {
		t.Errorf("help %q does not name X-Forwarded-For, then X-Real-IP", f.Usage)
	}
}
