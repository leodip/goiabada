package main

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestValidateConfiguredClientSecret(t *testing.T) {
	t.Parallel()

	require.NoError(t, validateConfiguredClientSecret(strings.Repeat("s", 60)))
	require.NoError(t, validateConfiguredClientSecret(strings.Repeat("s", 64)))

	for name, secret := range map[string]string{
		"empty":             "",
		"short":             strings.Repeat("s", 59),
		"invalid character": strings.Repeat("s", 59) + " ",
		"too long":          strings.Repeat("s", 256),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := validateConfiguredClientSecret(secret)
			require.Error(t, err)
			require.Contains(t, err.Error(), "GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET")
			if secret != "" {
				require.NotContains(t, err.Error(), secret)
			}
		})
	}
}
