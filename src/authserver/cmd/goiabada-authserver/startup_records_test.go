package main

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/config"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/leodip/goiabada/core/sessionstore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// previousKeysRefusal is the refusal ParseKeys answers a previous pair set in part with, made by
// the rule itself rather than built here, so the record is chosen for the type main will receive.
func previousKeysRefusal(t *testing.T) error {
	t.Helper()
	_, _, err := sessionstore.ParseKeys(sessionstore.ConfiguredKeys{
		Authentication: sessionstore.ConfiguredKey{Name: "GOIABADA_AUTHSERVER_SESSION_AUTHENTICATION_KEY", Value: strings.Repeat("ab", 64)},
		Encryption:     sessionstore.ConfiguredKey{Name: "GOIABADA_AUTHSERVER_SESSION_ENCRYPTION_KEY", Value: strings.Repeat("cd", 32)},
		// The authentication half is named and left empty, as an operator who added only the
		// encryption half leaves it.
		PreviousAuthentication: sessionstore.ConfiguredKey{Name: "GOIABADA_AUTHSERVER_SESSION_AUTHENTICATION_KEY_PREVIOUS"},
		PreviousEncryption:     sessionstore.ConfiguredKey{Name: "GOIABADA_AUTHSERVER_SESSION_ENCRYPTION_KEY_PREVIOUS", Value: strings.Repeat("34", 32)},
	})
	var previousErr *sessionstore.PreviousKeysError
	require.ErrorAs(t, err, &previousErr, "ParseKeys answered %v, not a refusal of the previous pair", err)
	return err
}

// A previous pair set in part is a rotation mistake, whatever the bootstrap mode: the record says to
// set both halves or neither and names them. It went to the bootstrap record, which told the
// operator to copy every credential out of a bootstrap file, one that a deployment made with the
// setup wizard does not have.
func TestLogSessionKeysRefused_APreviousPairIsARotationMistake(t *testing.T) {
	for _, bootstrapFile := range []string{"", "/bootstrap/bootstrap.env"} {
		t.Run("bootstrap file "+bootstrapFile, func(t *testing.T) {
			logs := logtest.CaptureSlog(t)

			logSessionKeysRefused(context.Background(), previousKeysRefusal(t), bootstrapFile)

			records := logs.Records()
			require.Len(t, records, 1)
			assert.Equal(t, slog.LevelError, records[0].Level, "the server cannot start and somebody has to act")
			assert.Contains(t, records[0].Message, "previous session key pair")
			assert.NotContains(t, records[0].Message, "bootstrap")
			assert.Equal(t, []string{
				"GOIABADA_AUTHSERVER_SESSION_AUTHENTICATION_KEY_PREVIOUS",
				"GOIABADA_AUTHSERVER_SESSION_ENCRYPTION_KEY_PREVIOUS",
			}, records[0].Attrs["previous"])
			assert.NotContains(t, records[0].Attrs, "bootstrap_file")
			logged, _ := records[0].Attrs["error"].(error)
			require.Error(t, logged, "the refusal rides as the error itself")
			assert.Contains(t, logged.Error(), "GOIABADA_AUTHSERVER_SESSION_AUTHENTICATION_KEY_PREVIOUS is required when",
				"which half is missing is the refusal's own text")
		})
	}
}

// A current key refused where the legacy two-step bootstrap wrote a file is a credential not yet
// carried over from it, which is the case the bootstrap record was written for.
func TestLogSessionKeysRefused_ACurrentKeyWithABootstrapFileIsTheBootstrapRecord(t *testing.T) {
	logs := logtest.CaptureSlog(t)

	logSessionKeysRefused(context.Background(), errs.New("GOIABADA_AUTHSERVER_SESSION_AUTHENTICATION_KEY is required"), "/bootstrap/bootstrap.env")

	records := logs.Records()
	require.Len(t, records, 1)
	assert.Contains(t, records[0].Message, "bootstrap credentials are not configured")
	assert.Equal(t, "/bootstrap/bootstrap.env", records[0].Attrs["bootstrap_file"])
}

// A current key refused with no bootstrap file, the single-step mode the setup wizard configures,
// has no file to copy from: the record names the two variables and how to generate them.
func TestLogSessionKeysRefused_ACurrentKeyWithNoBootstrapFileNamesTheVariables(t *testing.T) {
	logs := logtest.CaptureSlog(t)

	logSessionKeysRefused(context.Background(), errs.New("GOIABADA_AUTHSERVER_SESSION_ENCRYPTION_KEY must be 32 bytes"), "")

	records := logs.Records()
	require.Len(t, records, 1)
	assert.Equal(t, slog.LevelError, records[0].Level, "the server cannot start and somebody has to act")
	assert.Equal(t, "the auth server session keys are missing or malformed, so the auth server cannot start", records[0].Message)
	assert.Equal(t, []string{
		"GOIABADA_AUTHSERVER_SESSION_AUTHENTICATION_KEY",
		"GOIABADA_AUTHSERVER_SESSION_ENCRYPTION_KEY",
	}, records[0].Attrs["required"])
	assert.Contains(t, records[0].Attrs["generate_with"], "openssl rand -hex 64")
	assert.NotContains(t, records[0].Attrs, "bootstrap_file")
	logged, _ := records[0].Attrs["error"].(error)
	require.Error(t, logged)
	assert.Contains(t, logged.Error(), "must be 32 bytes")
}

// The configuration record says whether the rate limiter switch is on, since the limits counted
// by an IP address are the ones it can leave off and nothing else at startup says so (#503). It
// is Info either way: off is the default #219 chose, not a fault, and a Warn on every default
// install would teach operators to ignore warnings.
func TestLogConfiguration_NamesTheRateLimiterSwitch(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("switch %v", enabled), func(t *testing.T) {
			logs := logtest.CaptureSlog(t)
			cfg := &config.Config{}
			cfg.AuthServer.BaseURL = "https://auth.example.com"
			cfg.AuthServer.InternalBaseURL = "http://authserver:9090"
			cfg.AdminConsole.BaseURL = "https://admin.example.com"
			cfg.AuthServer.DebugAPIRequests = true
			cfg.AuthServer.RateLimiterEnabled = enabled

			logConfiguration(cfg)

			records := logs.Records()
			require.Len(t, records, 1, "the switch rides on the configuration record, with no record of its own")
			assert.Equal(t, slog.LevelInfo, records[0].Level)
			assert.Equal(t, "using configuration", records[0].Message)
			assert.Equal(t, map[string]any{
				"auth_server_base_url":          "https://auth.example.com",
				"auth_server_internal_base_url": "http://authserver:9090",
				"admin_console_base_url":        "https://admin.example.com",
				"debug_api_requests":            true,
				"rate_limiter_enabled":          enabled,
			}, records[0].Attrs)
		})
	}
}

// A misconfigured admin console base URL containing "@" (such as embedded user info, RFC 3986
// section 3.2.1) is redacted in the startup configuration summary so credentials never reach the
// INFO log either.
func TestLogConfiguration_RedactsAdminConsoleURLContainingAt(t *testing.T) {
	const placeholderSecret = "placeholder-console-secret"
	for _, tc := range []struct {
		name    string
		baseURL string
	}{
		{"userinfo password", "https://admin:" + placeholderSecret + "@admin.example.com"},
		{"unparseable with password", "https://admin:" + placeholderSecret + "@bad host:xyz/\x7f"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := logtest.CaptureSlog(t)
			cfg := &config.Config{}
			cfg.AuthServer.BaseURL = "https://auth.example.com"
			cfg.AuthServer.InternalBaseURL = "http://authserver:9090"
			cfg.AdminConsole.BaseURL = tc.baseURL
			cfg.AuthServer.DebugAPIRequests = false
			cfg.AuthServer.RateLimiterEnabled = true

			logConfiguration(cfg)

			records := logs.Records()
			require.Len(t, records, 1)
			assert.Equal(t, slog.LevelInfo, records[0].Level)
			assert.Equal(t, "using configuration", records[0].Message)
			assert.Equal(t, map[string]any{
				"auth_server_base_url":          "https://auth.example.com",
				"auth_server_internal_base_url": "http://authserver:9090",
				"admin_console_base_url":        "[redacted]",
				"debug_api_requests":            false,
				"rate_limiter_enabled":          true,
			}, records[0].Attrs)
			text := logs.Text()
			assert.NotContains(t, text, placeholderSecret)
			assert.NotContains(t, text, "admin.example.com")
			assert.NotContains(t, text, "@")
		})
	}
}

// A stored issuer the issuer rule refuses goes on being served, in tokens, in discovery and in
// iss, until the operator changes it, so the start says so once, as a Warn naming the remedy
// (#576 decision 4, #713). The issuer attribute is included only when baseurl.SafeToPrint
// confirms the stored value can hold no secret (RFC 3986 section 3.2.1, decision 12): values with
// user info, a query, a fragment or that do not parse safely are omitted from the log record. It
// is not an Error: nothing is broken that was not before, and the auth server runs as it did.
func TestLogStoredIssuer_AnIssuerTheRuleRefusesIsReportedOnce(t *testing.T) {
	const wantMsg = "the stored issuer is neither a valid https URL with no query, fragment or user info nor the auth server's valid base URL, as RFC 8414, RFC 9207 and OpenID Connect Discovery require of an issuer; it is served unchanged until it is changed"
	const marker = "inert-secret-marker-713"

	cases := []struct {
		name        string
		stored      string
		baseURL     string
		wantIssuer  bool
		wantBaseURL bool
	}{
		{"plain name", "goiabada-" + marker, "https://auth.example.com", false, true},
		{"http URL other than base URL", "http://auth.example.com", "https://auth.example.com", true, true},
		// Upgrade case: base URL lost its trailing slash, so a stored http issuer ending in "/"
		// no longer equals the base URL and is now reported (#713).
		{"http issuer ending in a trailing slash after base URL dropped its slash", "http://localhost:9090/", "http://localhost:9090", true, true},
		{"https URL with a query", "https://auth.example.com?token=" + marker, "https://auth.example.com", false, true},
		{"https URL with a fragment", "https://auth.example.com#" + marker, "https://auth.example.com", false, true},
		{"https URL with user info", "https://user:" + marker + "@auth.example.com", "https://auth.example.com", false, true},
		{"missing host", "https://:443", "https://auth.example.com", true, true},
		{"non-URI brackets in path", "https://issuer.example/[" + marker + "]", "https://auth.example.com", false, true},
		{"raw non-ASCII path", "https://auth.example.com/café-" + marker, "https://auth.example.com", false, true},
		{"percent-encoded reg-name host", "https://%61uth.example/" + marker, "https://auth.example.com", false, true},
		{"IPvFuture literal", "https://[v1.x]/" + marker, "https://auth.example.com", false, true},
		{"issuer equal to base URL with a query", "http://localhost:9090?token=" + marker, "http://localhost:9090?token=" + marker, false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			logs := logtest.CaptureSlog(t)

			logStoredIssuer(c.stored, c.baseURL)

			records := logs.Records()
			require.Len(t, records, 1)
			assert.Equal(t, slog.LevelWarn, records[0].Level)
			assert.Equal(t, wantMsg, records[0].Message)
			if c.wantIssuer {
				assert.Equal(t, c.stored, records[0].Attrs["issuer"])
			} else {
				assert.NotContains(t, records[0].Attrs, "issuer")
				assert.NotContains(t, fmt.Sprintf("%+v", records[0]), marker,
					"the complete log record must not contain an unsafe stored issuer")
			}
			if c.wantBaseURL {
				assert.Equal(t, c.baseURL, records[0].Attrs["auth_server_base_url"])
			} else {
				assert.NotContains(t, records[0].Attrs, "auth_server_base_url")
			}
			assert.Contains(t, records[0].Attrs["remedy"], "https URL",
				"the record says what the issuer may be changed to")
			assert.Contains(t, records[0].Attrs["remedy"], "base URL")
		})
	}
}

// An issuer the rule accepts — a valid https URL with no query, fragment or user info (including
// one ending in a trailing slash), or exactly the valid base URL in http or https — starts with no
// record about it, so a deployment that needs no change hears nothing.
func TestLogStoredIssuer_AnIssuerTheRuleAcceptsIsNotReported(t *testing.T) {
	for _, c := range []struct{ name, issuer, baseURL string }{
		{"https base URL", "https://auth.example.com", "https://auth.example.com"},
		{"https with path", "https://id.example.org/tenant-a", "https://auth.example.com"},
		// Upgrade case: base URL lost its trailing slash, and a stored https issuer ending in "/"
		// stays valid and is not reported (#713 decision 2).
		{"https ending in a trailing slash after base URL dropped its slash", "https://auth.example.com/", "https://auth.example.com"},
		{"https path ending in a trailing slash", "https://auth.example.com/tenant/", "https://auth.example.com"},
		{"http equal to base URL", "http://localhost:9090", "http://localhost:9090"},
	} {
		t.Run(c.name, func(t *testing.T) {
			logs := logtest.CaptureSlog(t)

			logStoredIssuer(c.issuer, c.baseURL)

			assert.Empty(t, logs.Records())
		})
	}
}

// Safe mode by the environment variable lasts until it is unset and the server restarts, so a start
// with it on says so, as a Warn naming the variable: an operator must not forget it (#816). A start
// with it off writes nothing about it.
func TestLogBrandSafeMode_TheSwitchOnIsReportedOnce(t *testing.T) {
	logs := logtest.CaptureSlog(t)

	logBrandSafeMode(true)

	records := logs.Records()
	require.Len(t, records, 1)
	assert.Equal(t, slog.LevelWarn, records[0].Level)
	assert.Contains(t, records[0].Message, "safe mode")
	assert.Equal(t, "GOIABADA_AUTHSERVER_BRAND_SAFE_MODE", records[0].Attrs["setting"])

	logs = logtest.CaptureSlog(t)
	logBrandSafeMode(false)
	assert.Empty(t, logs.Records())
}
