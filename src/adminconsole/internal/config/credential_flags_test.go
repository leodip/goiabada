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
	const oauthSecretMarker = "synthetic-adminconsole-oauth-secret-marker"
	t.Setenv("GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET", oauthSecretMarker)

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
			fs := flag.NewFlagSet("goiabada-adminconsole", flag.ContinueOnError)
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
			assert.Contains(t, output, "Usage of goiabada-adminconsole:")
			assert.Contains(t, output, "-adminconsole-oauth-client-secret")
			assert.NotContains(t, output, oauthSecretMarker)
		})
	}
}

func TestLoad_CredentialFlagPrecedence(t *testing.T) {
	cases := []struct {
		name            string
		env             map[string]string
		args            []string
		wantOAuthSecret string
	}{
		{
			name: "environment only",
			env: map[string]string{
				"GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET": "env-oauth-secret",
			},
			wantOAuthSecret: "env-oauth-secret",
		},
		{
			name: "explicit flag overrides environment",
			env: map[string]string{
				"GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET": "env-oauth-secret",
			},
			args:            []string{"-adminconsole-oauth-client-secret=flag-oauth-secret"},
			wantOAuthSecret: "flag-oauth-secret",
		},
		{
			name: "explicit empty flag clears environment",
			env: map[string]string{
				"GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET": "env-oauth-secret",
			},
			args:            []string{"-adminconsole-oauth-client-secret="},
			wantOAuthSecret: "",
		},
		{
			name: "last repeated flag wins",
			env: map[string]string{
				"GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET": "env-oauth-secret",
			},
			args: []string{
				"-adminconsole-oauth-client-secret=first-oauth",
				"-adminconsole-oauth-client-secret=second-oauth",
			},
			wantOAuthSecret: "second-oauth",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, c := loadMatrix(t, tc.env, tc.args)
			assert.Equal(t, tc.wantOAuthSecret, c.AdminConsole.OAuthClientSecret)
		})
	}
}
