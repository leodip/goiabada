package config

import (
	"bytes"
	"flag"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Flag usage printed on help or a parse error renders every non-empty flag default to stderr, so
// credential flags must keep empty display defaults rather than the values loaded from the
// environment.
func TestLoad_FlagUsageDoesNotPrintCredentialsFromTheEnvironment(t *testing.T) {
	const (
		oauthSecretMarker   = "synthetic-authserver-oauth-secret-marker"
		dbPasswordMarker    = "synthetic-authserver-db-password-marker"
		adminPasswordMarker = "synthetic-authserver-admin-password-marker"
	)
	t.Setenv("GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET", oauthSecretMarker)
	t.Setenv("GOIABADA_DB_PASSWORD", dbPasswordMarker)
	t.Setenv("GOIABADA_ADMIN_PASSWORD", adminPasswordMarker)

	cases := []struct {
		name     string
		args     []string
		wantHelp bool
	}{
		{name: "help flag", args: []string{"-h"}, wantHelp: true},
		{name: "unknown flag", args: []string{"-not-a-real-flag"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			fs := flag.NewFlagSet("goiabada-authserver", flag.ContinueOnError)
			fs.SetOutput(&buf)

			c, err := Load(fs, tc.args)
			require.Error(t, err)
			if tc.wantHelp {
				require.ErrorIs(t, err, flag.ErrHelp)
			} else {
				require.NotErrorIs(t, err, flag.ErrHelp)
			}
			assert.Nil(t, c)

			output := buf.String()
			assert.Contains(t, output, "Usage of goiabada-authserver:")
			assert.Contains(t, output, "-adminconsole-oauth-client-secret")
			assert.Contains(t, output, "-db-password")
			assert.Contains(t, output, "-admin-password")
			assert.NotContains(t, output, oauthSecretMarker)
			assert.NotContains(t, output, dbPasswordMarker)
			assert.NotContains(t, output, adminPasswordMarker)
		})
	}
}

func TestLoad_CredentialFlagPrecedence(t *testing.T) {
	cases := []struct {
		name              string
		env               map[string]string
		args              []string
		wantOAuthSecret   string
		wantDBPassword    string
		wantAdminPassword string
	}{
		{
			name: "environment only",
			env: map[string]string{
				"GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET": "env-oauth-secret",
				"GOIABADA_DB_PASSWORD":                      "env-db-pass",
				"GOIABADA_ADMIN_PASSWORD":                   "env-admin-pass",
			},
			wantOAuthSecret:   "env-oauth-secret",
			wantDBPassword:    "env-db-pass",
			wantAdminPassword: "env-admin-pass",
		},
		{
			name: "explicit flags override environment",
			env: map[string]string{
				"GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET": "env-oauth-secret",
				"GOIABADA_DB_PASSWORD":                      "env-db-pass",
				"GOIABADA_ADMIN_PASSWORD":                   "env-admin-pass",
			},
			args: []string{
				"-adminconsole-oauth-client-secret=flag-oauth-secret",
				"-db-password=flag-db-pass",
				"-admin-password=flag-admin-pass",
			},
			wantOAuthSecret:   "flag-oauth-secret",
			wantDBPassword:    "flag-db-pass",
			wantAdminPassword: "flag-admin-pass",
		},
		{
			name: "explicit empty flags clear environment",
			env: map[string]string{
				"GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET": "env-oauth-secret",
				"GOIABADA_DB_PASSWORD":                      "env-db-pass",
				"GOIABADA_ADMIN_PASSWORD":                   "env-admin-pass",
			},
			args: []string{
				"-adminconsole-oauth-client-secret=",
				"-db-password=",
				"-admin-password=",
			},
			wantOAuthSecret:   "",
			wantDBPassword:    "",
			wantAdminPassword: "",
		},
		{
			name: "last repeated flag wins",
			env: map[string]string{
				"GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET": "env-oauth-secret",
				"GOIABADA_DB_PASSWORD":                      "env-db-pass",
				"GOIABADA_ADMIN_PASSWORD":                   "env-admin-pass",
			},
			args: []string{
				"-adminconsole-oauth-client-secret=first-oauth",
				"-adminconsole-oauth-client-secret=second-oauth",
				"-db-password=first-db",
				"-db-password=second-db",
				"-admin-password=first-admin",
				"-admin-password=second-admin",
			},
			wantOAuthSecret:   "second-oauth",
			wantDBPassword:    "second-db",
			wantAdminPassword: "second-admin",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, c := loadMatrix(t, tc.env, tc.args)
			assert.Equal(t, tc.wantOAuthSecret, c.AdminConsole.OAuthClientSecret)
			assert.Equal(t, tc.wantDBPassword, c.Database.Password)
			assert.Equal(t, tc.wantAdminPassword, c.AdminPassword)
		})
	}
}

func TestRegisterDatabaseFlags_PreservesPasswordWithoutPrintingIt(t *testing.T) {
	const dbPasswordMarker = "synthetic-registered-db-password-marker"
	local := DatabaseConfig{Password: dbPasswordMarker}

	var buf bytes.Buffer
	fs := flag.NewFlagSet(t.Name(), flag.ContinueOnError)
	fs.SetOutput(&buf)
	RegisterDatabaseFlags(fs, &local)

	f := fs.Lookup("db-password")
	require.NotNil(t, f)
	assert.Empty(t, f.DefValue, "db-password must register an empty display default")
	assert.Equal(t, dbPasswordMarker, local.Password, "registration must preserve the configured password")

	fs.PrintDefaults()
	output := buf.String()
	assert.Contains(t, output, "-db-password")
	assert.NotContains(t, output, dbPasswordMarker)

	require.NoError(t, fs.Set("db-password", "override-db-password"))
	assert.Equal(t, "override-db-password", local.Password)

	require.NoError(t, fs.Set("db-password", ""))
	assert.Empty(t, local.Password)
}
