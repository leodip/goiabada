package clientsecret_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/core/clientsecret"
)

func TestValidateSecret(t *testing.T) {
	t.Parallel()

	t.Run("accepts secrets at length boundaries and across the full allowed alphabet", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name   string
			secret string
		}{
			{"60 chars (minimum)", strings.Repeat("a", clientsecret.MinLength)},
			{"255 chars (maximum)", strings.Repeat("Z", clientsecret.MaxLength)},
			{"all allowed character classes", "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_."},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				require.NoError(t, clientsecret.ValidateSecret(tc.secret))
			})
		}
	})

	t.Run("refuses secrets outside the length bounds", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name   string
			secret string
		}{
			{"empty", ""},
			{"59 chars (one below minimum)", strings.Repeat("a", clientsecret.MinLength-1)},
			{"256 chars (one above maximum)", strings.Repeat("a", clientsecret.MaxLength+1)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				err := clientsecret.ValidateSecret(tc.secret)
				require.Error(t, err)
			})
		}
	})

	t.Run("refuses characters outside the allowed alphabet", func(t *testing.T) {
		t.Parallel()
		prefix := strings.Repeat("a", clientsecret.MinLength-1)
		for _, tc := range []struct {
			name string
			bad  string
		}{
			{"space", " "},
			{"at sign", "@"},
			{"exclamation", "!"},
			{"slash", "/"},
			{"plus", "+"},
			{"equals", "="},
			{"newline", "\n"},
			{"non-ASCII letter", "é"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				err := clientsecret.ValidateSecret(prefix + tc.bad)
				require.Error(t, err)
				assert.NotContains(t, err.Error(), prefix)
			})
		}
	})
}
