package datatests

import (
	"context"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/data/datafactory"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/require"
)

// Use one isolated database for both directions so we can prove refused
// migrations leave the same rows and version usable for the next attempt.
func TestMigration116_Identifiers(t *testing.T) {
	t.Parallel()
	h := newIsolatedDB(t)
	ctx := context.Background()
	migrate := func(version int) error {
		return h.Migrator.MigrateWithPreflight(ctx, version, datafactory.MigrationPreflight(h.DB))
	}
	require.NoError(t, migrate(115))
	ana := seedUser(t, h, userSeed{Enabled: true, Username: "Ana23"})
	seedUser(t, h, userSeed{Enabled: true, Username: "ana23"})
	seedUserConsent(t, h, ana, seedClient(t, h, "app"), "openid")
	require.ErrorContains(t, migrate(116), "colliding usernames")
	mustExec(t, h.SQL, "UPDATE users SET username = '' WHERE username = 'ana23'")
	require.NoError(t, migrate(116))
	user, err := h.DB.GetUserByUsername(ctx, nil, "ANA23")
	require.NoError(t, err)
	require.NotNil(t, user)
	require.Equal(t, ana, user.ID)
	require.Equal(t, "Ana23", user.Username)
	user.Email = ""
	require.NoError(t, h.DB.SetUserEmail(ctx, nil, user))
	second := &record.User{Subject: "second", Username: "aNa23"}
	require.ErrorIs(t, h.DB.CreateUser(ctx, nil, second), data.ErrUniqueViolation)
	second.Username = "Other"
	require.NoError(t, h.DB.CreateUser(ctx, nil, second))
	found, err := h.DB.GetUserByID(ctx, nil, second.ID)
	require.NoError(t, err)
	require.Empty(t, found.Email)
	counts, err := h.DB.CountIdentifiers(ctx, nil)
	require.NoError(t, err)
	require.Equal(t, &record.IdentifierCounts{MissingEmail: 1, MissingUsername: 1, Emails: 1}, counts)
	require.ErrorContains(t, migrate(115), "before downgrading")
	require.NoError(t, h.DB.DeleteUser(ctx, nil, second.ID))
	user.Email = "ana@example.org"
	require.NoError(t, h.DB.SetUserEmail(ctx, nil, user))
	require.NoError(t, migrate(115))
	var count int
	require.NoError(t, h.SQL.QueryRowContext(ctx, "SELECT COUNT(*) FROM user_consents").Scan(&count))
	require.Equal(t, 1, count)
	require.NoError(t, h.SQL.QueryRowContext(ctx, "SELECT COUNT(*) FROM users WHERE username = ''").Scan(&count))
	require.Equal(t, 1, count)
}
