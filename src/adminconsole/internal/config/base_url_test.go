package config

// The three base URLs (GOIABADA_ADMINCONSOLE_BASEURL, GOIABADA_AUTHSERVER_BASEURL and a
// non-empty GOIABADA_AUTHSERVER_INTERNALBASEURL) are held to core/baseurl's rule on the value the
// parse left, from variable or flag, with decision 12's rule on quoting the value (#713).
//
// It reads the environment and the flags and nothing else.

import (
	"bytes"
	"flag"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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
			name:     "admin console base URL",
			envVar:   "GOIABADA_ADMINCONSOLE_BASEURL",
			flagName: "--adminconsole-baseurl",
			read:     func(c *Config) string { return c.AdminConsole.BaseURL },
		},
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
				accepted = append(accepted,
					struct {
						name  string
						value string
						args  []string
					}{name: "empty internal URL is accepted", value: ""},
					struct {
						name  string
						value string
						args  []string
					}{name: "empty flag rescues bad internal env var", value: "", args: []string{flagArg}},
				)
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

func TestLoad_NamesMalformedBaseURLBesideOtherMalformedValues(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "absent.pem")
	_, c, err := loadMatrixRefusing(t, map[string]string{
		"GOIABADA_ADMINCONSOLE_LISTEN_PORT_HTTP": "90 91",
		"GOIABADA_ADMINCONSOLE_BASEURL":          "https://admin.example.com/",
		"GOIABADA_AUTHSERVER_BASEURL":            "https://user:s3cr3t@auth.example.com",
		"GOIABADA_ADMINCONSOLE_INTERNAL_CA_FILE": missing,
	}, nil)

	want := `malformed configuration: GOIABADA_ADMINCONSOLE_LISTEN_PORT_HTTP is "90 91", not an integer; ` +
		`GOIABADA_ADMINCONSOLE_BASEURL (--adminconsole-baseurl) is "https://admin.example.com/": it ends in a trailing slash, remove the trailing "/"; ` +
		`GOIABADA_AUTHSERVER_BASEURL (--authserver-baseurl): it has user info, remove the user info before "@"; ` +
		`GOIABADA_ADMINCONSOLE_INTERNAL_CA_FILE (--adminconsole-internal-ca-file) is "` + missing + `", which cannot be read: no such file or directory`
	require.Error(t, err)
	assert.Equal(t, want, err.Error())
	assert.Nil(t, c)
	assert.NotContains(t, err.Error(), "s3cr3t")
}

// Decision 12: on a flag parse error, FlagSet prints usage with every flag's display default
// before Load reaches checkBaseURL. The three base-URL flags must therefore carry safe static
// display defaults rather than the environment values, so a marker in a query, fragment or user
// info never reaches the usage output (#713).
func TestLoad_FlagUsageDoesNotPrintBaseURLsFromTheEnvironment(t *testing.T) {
	const (
		consoleMarker  = "marker-console-query-713"
		authMarker     = "marker-auth-query-713"
		internalMarker = "marker-internal-query-713"
	)
	t.Setenv("GOIABADA_ADMINCONSOLE_BASEURL", "https://admin.example.com?token="+consoleMarker)
	t.Setenv("GOIABADA_AUTHSERVER_BASEURL", "https://auth.example.com?token="+authMarker)
	t.Setenv("GOIABADA_AUTHSERVER_INTERNALBASEURL", "https://internal.example.com?token="+internalMarker)

	var buf bytes.Buffer
	fs := flag.NewFlagSet("goiabada-adminconsole", flag.ContinueOnError)
	fs.SetOutput(&buf)

	c, err := Load(fs, []string{"-not-a-real-flag"})
	require.Error(t, err)
	assert.Nil(t, c)
	output := buf.String()
	assert.Contains(t, output, "Usage of goiabada-adminconsole:")
	assert.Contains(t, output, "-adminconsole-baseurl")
	assert.Contains(t, output, "-authserver-baseurl")
	assert.Contains(t, output, "-authserver-internalbaseurl")
	assert.NotContains(t, output, consoleMarker)
	assert.NotContains(t, output, authMarker)
	assert.NotContains(t, output, internalMarker)
}
