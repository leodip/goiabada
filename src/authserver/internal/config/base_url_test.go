package config

// The three base URLs (GOIABADA_AUTHSERVER_BASEURL, GOIABADA_ADMINCONSOLE_BASEURL and a
// non-empty GOIABADA_AUTHSERVER_INTERNALBASEURL) are held to core/baseurl's rule before anything
// is opened, from variable or flag and before migrate, recover and reencrypt, with decision 12's
// rule on quoting the value applied to every line about it (#713). The auth server's base URL is
// also held to the issuer's length limit before anything is seeded (#615), so an installation can
// never hold an issuer its own General settings page refuses on every save.
//
// It reads the environment and the flags and nothing else.

import (
	"bytes"
	"flag"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/leodip/goiabada/core/inputvalidation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// baseURLOf is an https URL exactly n characters long, padding the host label the way a long one
// is long, so a case can name the boundary it holds: the issuer limit is met at 60 and passed
// at 61.
func baseURLOf(n int) string {
	return "https://auth." + strings.Repeat("a", n-len("https://auth.")-len(".example.com")) + ".example.com"
}

func TestLoad_ABaseURLLongerThanTheIssuerAllowsIsRefused(t *testing.T) {
	// A non-ASCII astral host of 60 UTF-16 code units no longer loads because RFC 3986 URIs are
	// ASCII; both it and an astral path of 61 units are refused as invalid URLs, and neither line
	// quotes the unparseable value (decision 12).
	astral := "https://auth." + strings.Repeat("a", 60-len("https://auth.")-len(".example.com")-4) +
		"\U0001F600\U0001F600.example.com"
	require.Equal(t, 60, inputvalidation.TextLength(astral))
	require.Len(t, astral, 64)
	astralPast := "https://auth.example.com/" + strings.Repeat("a", 34) + "\U0001F600"
	require.Equal(t, 61, inputvalidation.TextLength(astralPast))
	require.Equal(t, 60, utf8.RuneCountInString(astralPast))
	require.Len(t, astralPast, 63)

	// Decision 12: when a second refusal about the same value (too long) shares the line with a
	// refusal that withheld the value (user info, query, fragment, or invalid URI), the length
	// refusal withholds the value too. When the value is safe to print (trailing slash), both
	// quote it.
	longWithUserInfo := "https://user:supersecretpassword12345678901234567890@auth.example.com"
	require.Greater(t, inputvalidation.TextLength(longWithUserInfo), 60)
	longWithQuery := "https://auth.example.com?token=" + strings.Repeat("s", 40)
	require.Greater(t, inputvalidation.TextLength(longWithQuery), 60)
	longWithFragment := "https://auth.example.com#" + strings.Repeat("s", 40)
	require.Greater(t, inputvalidation.TextLength(longWithFragment), 60)
	longWithTrailingSlash := baseURLOf(60) + "/"
	require.Equal(t, 61, inputvalidation.TextLength(longWithTrailingSlash))

	tests := []struct {
		name  string
		value string   // GOIABADA_AUTHSERVER_BASEURL, always set, so the cases run on a known base
		args  []string // the flags Load parses over it
		want  string   // the refusal, or "" for a load
	}{
		{
			name:  "one character past the limit, from the variable",
			value: baseURLOf(61),
			want: `malformed configuration: GOIABADA_AUTHSERVER_BASEURL (--authserver-baseurl) is "` + baseURLOf(61) +
				`", longer than the issuer allows: at most 60 characters`,
		},
		{
			name:  "one past the limit, from the flag, which the variable does not rescue",
			value: "https://env.example.com",
			args:  []string{"-authserver-baseurl=" + baseURLOf(62)},
			want: `malformed configuration: GOIABADA_AUTHSERVER_BASEURL (--authserver-baseurl) is "` + baseURLOf(62) +
				`", longer than the issuer allows: at most 60 characters`,
		},
		{
			name:  "refused before migrate as well",
			value: baseURLOf(61),
			args:  []string{"migrate", "to"},
			want: `malformed configuration: GOIABADA_AUTHSERVER_BASEURL (--authserver-baseurl) is "` + baseURLOf(61) +
				`", longer than the issuer allows: at most 60 characters`,
		},
		{
			name:  "refused before recover as well",
			value: baseURLOf(61),
			args:  []string{"recover", "--email", "admin@example.com"},
			want: `malformed configuration: GOIABADA_AUTHSERVER_BASEURL (--authserver-baseurl) is "` + baseURLOf(61) +
				`", longer than the issuer allows: at most 60 characters`,
		},
		{
			name:  "refused before reencrypt as well",
			value: baseURLOf(61),
			args:  []string{"reencrypt"},
			want: `malformed configuration: GOIABADA_AUTHSERVER_BASEURL (--authserver-baseurl) is "` + baseURLOf(61) +
				`", longer than the issuer allows: at most 60 characters`,
		},
		{
			name:  "the limit itself loads as a valid URI",
			value: baseURLOf(60),
			want:  "",
		},
		{
			name:  "sixty code units with astral host is refused as not a valid URI, value withheld",
			value: astral,
			want:  `malformed configuration: GOIABADA_AUTHSERVER_BASEURL (--authserver-baseurl): it is not a valid http or https URL`,
		},
		{
			name:  "sixty-one code units with astral path is refused by both checks, value withheld from both",
			value: astralPast,
			want: `malformed configuration: GOIABADA_AUTHSERVER_BASEURL (--authserver-baseurl): it is not a valid http or https URL; ` +
				`GOIABADA_AUTHSERVER_BASEURL (--authserver-baseurl) is longer than the issuer allows: at most 60 characters`,
		},
		{
			name:  "too long with user info withholds the value from both refusals",
			value: longWithUserInfo,
			want: `malformed configuration: GOIABADA_AUTHSERVER_BASEURL (--authserver-baseurl): it has user info, remove the user info before "@"; ` +
				`GOIABADA_AUTHSERVER_BASEURL (--authserver-baseurl) is longer than the issuer allows: at most 60 characters`,
		},
		{
			name:  "too long with query withholds the value from both refusals",
			value: longWithQuery,
			want: `malformed configuration: GOIABADA_AUTHSERVER_BASEURL (--authserver-baseurl): it has a query, remove the "?" and everything after it; ` +
				`GOIABADA_AUTHSERVER_BASEURL (--authserver-baseurl) is longer than the issuer allows: at most 60 characters`,
		},
		{
			name:  "too long with fragment withholds the value from both refusals",
			value: longWithFragment,
			want: `malformed configuration: GOIABADA_AUTHSERVER_BASEURL (--authserver-baseurl): it has a fragment, remove the "#" and everything after it; ` +
				`GOIABADA_AUTHSERVER_BASEURL (--authserver-baseurl) is longer than the issuer allows: at most 60 characters`,
		},
		{
			name:  "too long with trailing slash quotes the safe value in both refusals",
			value: longWithTrailingSlash,
			want: `malformed configuration: GOIABADA_AUTHSERVER_BASEURL (--authserver-baseurl) is "` + longWithTrailingSlash +
				`": it ends in a trailing slash, remove the trailing "/"; ` +
				`GOIABADA_AUTHSERVER_BASEURL (--authserver-baseurl) is "` + longWithTrailingSlash +
				`", longer than the issuer allows: at most 60 characters`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, c, err := loadMatrixRefusing(t, map[string]string{"GOIABADA_AUTHSERVER_BASEURL": tt.value}, tt.args)

			if tt.want == "" {
				require.NoError(t, err)
				require.NotNil(t, c, "a load answers a configuration")
				assert.Equal(t, tt.value, c.AuthServer.BaseURL)
				return
			}
			require.Error(t, err)
			assert.Equal(t, tt.want, err.Error())
			assert.Nil(t, c, "a refusal answers no configuration")
			assert.NotContains(t, err.Error(), "\n", "the refusal is one line on stderr")
		})
	}
}

func TestLoad_TheThreeBaseURLsAreHeldToTheBaseURLRule(t *testing.T) {
	type baseURLSetting struct {
		name     string
		envVar   string
		flagName string
		read     func(*Config) string
		optional bool
	}

	settings := []baseURLSetting{
		{
			name:     "authserver base URL",
			envVar:   "GOIABADA_AUTHSERVER_BASEURL",
			flagName: "--authserver-baseurl",
			read:     func(c *Config) string { return c.AuthServer.BaseURL },
		},
		{
			name:     "authserver internal base URL",
			envVar:   "GOIABADA_AUTHSERVER_INTERNALBASEURL",
			flagName: "--authserver-internalbaseurl",
			read:     func(c *Config) string { return c.AuthServer.InternalBaseURL },
			optional: true,
		},
		{
			name:     "admin console base URL",
			envVar:   "GOIABADA_ADMINCONSOLE_BASEURL",
			flagName: "--adminconsole-baseurl",
			read:     func(c *Config) string { return c.AdminConsole.BaseURL },
		},
	}

	for _, s := range settings {
		t.Run(s.name, func(t *testing.T) {
			prefix := "malformed configuration: " + s.envVar + " (" + s.flagName + ")"
			flagArg := "-" + strings.TrimPrefix(s.flagName, "--") + "="

			accepted := []struct {
				name  string
				value string
				args  []string
			}{
				{name: "https root", value: "https://auth.example.com"},
				{name: "https with path", value: "https://auth.example.com/tenant"},
				{name: "encoded trailing slash", value: "https://auth.example.com/tenant%2F"},
				{name: "mixed-case scheme", value: "HtTpS://auth.example.com"},
				{name: "bracketed IPv6 loopback", value: "http://[::1]:9090"},
				{name: "bracketed IPv6 public", value: "https://[2001:db8::1]:8443"},
				{name: "underscore host", value: "https://auth_server:9090"},
				{name: "valid flag rescues bad env var", value: "https://auth.example.com/tenant",
					args: []string{flagArg + "https://auth.example.com/tenant"}},
			}
			if s.optional {
				accepted = append(accepted, struct {
					name  string
					value string
					args  []string
				}{name: "empty internal URL is accepted", value: ""})
			}

			for _, tc := range accepted {
				t.Run("accepts/"+tc.name, func(t *testing.T) {
					envVal := tc.value
					if len(tc.args) > 0 {
						envVal = "https://auth.example.com/"
					}
					_, c, err := loadMatrixRefusing(t, map[string]string{s.envVar: envVal}, tc.args)
					require.NoError(t, err)
					require.NotNil(t, c)
					assert.Equal(t, tc.value, s.read(c))
				})
			}

			refused := []struct {
				name  string
				env   string
				args  []string
				want  string
				avoid string // secret text that must never appear in the line
			}{
				{
					name: "lone trailing slash from env",
					env:  "https://auth.example.com/",
					want: prefix + ` is "https://auth.example.com/": it ends in a trailing slash, remove the trailing "/"`,
				},
				{
					name: "path trailing slash from env",
					env:  "https://auth.example.com/tenant/",
					want: prefix + ` is "https://auth.example.com/tenant/": it ends in a trailing slash, remove the trailing "/"`,
				},
				{
					name: "trailing slash from flag overrides valid env",
					env:  "https://auth.example.com",
					args: []string{flagArg + "https://auth.example.com/tenant/"},
					want: prefix + ` is "https://auth.example.com/tenant/": it ends in a trailing slash, remove the trailing "/"`,
				},
				{
					name:  "query from env withholds value",
					env:   "https://auth.example.com?token=secret",
					want:  prefix + `: it has a query, remove the "?" and everything after it`,
					avoid: "secret",
				},
				{
					name: "trailing question mark from env withholds value",
					env:  "https://auth.example.com?",
					want: prefix + `: it has a query, remove the "?" and everything after it`,
				},
				{
					name:  "query from flag withholds value",
					env:   "https://auth.example.com",
					args:  []string{flagArg + "https://auth.example.com?token=flagsecret"},
					want:  prefix + `: it has a query, remove the "?" and everything after it`,
					avoid: "flagsecret",
				},
				{
					name:  "fragment from env withholds value",
					env:   "https://auth.example.com#token=secret",
					want:  prefix + `: it has a fragment, remove the "#" and everything after it`,
					avoid: "secret",
				},
				{
					name: "trailing hash from env withholds value",
					env:  "https://auth.example.com#",
					want: prefix + `: it has a fragment, remove the "#" and everything after it`,
				},
				{
					name:  "fragment from flag withholds value",
					env:   "https://auth.example.com",
					args:  []string{flagArg + "https://auth.example.com#fragsecret"},
					want:  prefix + `: it has a fragment, remove the "#" and everything after it`,
					avoid: "fragsecret",
				},
				{
					name:  "user info from env withholds value",
					env:   "https://user:s3cr3t@auth.example.com",
					want:  prefix + `: it has user info, remove the user info before "@"`,
					avoid: "s3cr3t",
				},
				{
					name:  "user info from flag withholds value",
					env:   "https://auth.example.com",
					args:  []string{flagArg + "https://user:flags3cr3t@auth.example.com"},
					want:  prefix + `: it has user info, remove the user info before "@"`,
					avoid: "flags3cr3t",
				},
				{
					name: "wrong scheme quotes safe value",
					env:  "ftp://auth.example.com",
					want: prefix + ` is "ftp://auth.example.com": its scheme must be http or https`,
				},
				{
					name:  "wrong scheme with user info withholds value",
					env:   "postgres://user:dbsecret@db.example.com/goiabada",
					want:  prefix + `: its scheme must be http or https`,
					avoid: "dbsecret",
				},
				{
					name: "missing host quotes safe value",
					env:  "https://",
					want: prefix + ` is "https://": it has no host`,
				},
				{
					name: "percent-encoded host refused by Go parser withholds value",
					env:  "https://%61uth.example",
					want: prefix + `: it is not a valid http or https URL`,
				},
				{
					name: "IPvFuture literal refused by Go parser withholds value",
					env:  "https://[v1.x]",
					want: prefix + `: it is not a valid http or https URL`,
				},
				{
					name: "non-URI brackets in path withholds value",
					env:  "https://auth.example.com/[x]",
					want: prefix + `: it is not a valid http or https URL`,
				},
				{
					name: "refused before migrate",
					env:  "https://auth.example.com/",
					args: []string{"migrate", "version"},
					want: prefix + ` is "https://auth.example.com/": it ends in a trailing slash, remove the trailing "/"`,
				},
				{
					name: "refused before recover",
					env:  "https://auth.example.com/",
					args: []string{"recover", "--email", "admin@example.com"},
					want: prefix + ` is "https://auth.example.com/": it ends in a trailing slash, remove the trailing "/"`,
				},
				{
					name: "refused before reencrypt",
					env:  "https://auth.example.com/",
					args: []string{"reencrypt"},
					want: prefix + ` is "https://auth.example.com/": it ends in a trailing slash, remove the trailing "/"`,
				},
			}
			if !s.optional {
				refused = append(refused, struct {
					name  string
					env   string
					args  []string
					want  string
					avoid string
				}{
					name: "empty value is refused",
					env:  "",
					want: prefix + `: it is empty, set an http or https URL`,
				})
			}

			for _, tc := range refused {
				t.Run("refuses/"+tc.name, func(t *testing.T) {
					_, c, err := loadMatrixRefusing(t, map[string]string{s.envVar: tc.env}, tc.args)
					require.Error(t, err)
					assert.Equal(t, tc.want, err.Error())
					assert.Nil(t, c, "a refusal answers no configuration")
					assert.NotContains(t, err.Error(), "\n", "the refusal is one line on stderr")
					if tc.avoid != "" {
						assert.NotContains(t, err.Error(), tc.avoid)
					}
				})
			}
		})
	}
}

// Decision 12: on a flag parse error, FlagSet prints usage with every flag's display default
// before Load reaches checkBaseURL. The three base-URL flags must therefore carry safe static
// display defaults rather than the environment values, so a marker in a query, fragment or user
// info never reaches the usage output (#713).
func TestLoad_FlagUsageDoesNotPrintBaseURLsFromTheEnvironment(t *testing.T) {
	const (
		authMarker     = "marker-auth-query-713"
		internalMarker = "marker-internal-query-713"
		consoleMarker  = "marker-console-query-713"
	)
	t.Setenv("GOIABADA_AUTHSERVER_BASEURL", "https://auth.example.com?token="+authMarker)
	t.Setenv("GOIABADA_AUTHSERVER_INTERNALBASEURL", "https://internal.example.com?token="+internalMarker)
	t.Setenv("GOIABADA_ADMINCONSOLE_BASEURL", "https://admin.example.com?token="+consoleMarker)

	var buf bytes.Buffer
	fs := flag.NewFlagSet("goiabada-authserver", flag.ContinueOnError)
	fs.SetOutput(&buf)

	c, err := Load(fs, []string{"-not-a-real-flag"})
	require.Error(t, err)
	assert.Nil(t, c)
	output := buf.String()
	assert.Contains(t, output, "Usage of goiabada-authserver:")
	assert.Contains(t, output, "-authserver-baseurl")
	assert.Contains(t, output, "-authserver-internalbaseurl")
	assert.Contains(t, output, "-adminconsole-baseurl")
	assert.NotContains(t, output, authMarker)
	assert.NotContains(t, output, internalMarker)
	assert.NotContains(t, output, consoleMarker)
}
