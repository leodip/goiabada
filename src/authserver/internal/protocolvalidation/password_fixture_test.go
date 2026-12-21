package protocolvalidation

import (
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
)

// hashTestPassword hashes a fixture user's password with bcrypt at bcrypt.MinCost
// so tests exercise real bcrypt verification without paying default-cost work for
// seeded fixtures. Handler-produced password hashes stay at full production cost.
func hashTestPassword(t testing.TB, password string) string {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	require.NoError(t, err)
	return string(hash)
}
