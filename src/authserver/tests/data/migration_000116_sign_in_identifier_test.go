package datatests

import (
	"context"
	"database/sql"
	"testing"
	"time"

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
	seedSettings(t, h)
	ana := seedUser(t, h, userSeed{Enabled: true, Username: "Ana23"})
	seedUser(t, h, userSeed{Enabled: true, Username: "ana23"})
	seedUser(t, h, userSeed{Enabled: true, Username: "bad name!"})
	seedUserConsent(t, h, ana, seedClient(t, h, "app"), "openid")
	err := migrate(116)
	require.ErrorContains(t, err, "colliding usernames")
	require.ErrorContains(t, err, "invalid or inconsistently folded username")
	mustExec(t, h.SQL, "UPDATE users SET username = '' WHERE username = 'ana23'")
	require.ErrorContains(t, migrate(116), "invalid or inconsistently folded username")
	mustExec(t, h.SQL, "DELETE FROM users WHERE username = 'bad name!'")
	require.NoError(t, migrate(116))
	// Carry a set through 117 before using the current users projection.
	hashes := recoveryCodeHashes(1)
	require.NoError(t, h.DB.RunInTransaction(ctx, func(tx *sql.Tx) error {
		return h.DB.ReplaceUserRecoveryCodes(ctx, tx, ana, hashes)
	}))
	require.NoError(t, migrate(117))
	used, err := h.DB.TryUseUserRecoveryCode(ctx, nil, ana, hashes[0])
	require.NoError(t, err)
	require.True(t, used)
	user, err := h.DB.GetUserByUsername(ctx, nil, "ANA23")
	require.NoError(t, err)
	require.NotNil(t, user)
	require.Equal(t, ana, user.ID)
	require.Zero(t, user.RecoveryCodeConsecutiveFailures)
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
	mustExec(t, h.SQL, "UPDATE users SET pending_email = 'pending@example.org' WHERE username = 'Ana23'")
	require.NoError(t, h.DB.CreatePreRegistration(ctx, nil, &record.PreRegistration{
		Email:                     "prereg@example.org",
		VerificationCodeEncrypted: []byte("enc"),
		VerificationCodeHash:      "prereg-hash-116",
		VerificationCodeIssuedAt:  sql.NullTime{Time: time.Now().UTC(), Valid: true},
	}))
	counts, err = h.DB.CountIdentifiers(ctx, nil)
	require.NoError(t, err)
	require.Equal(t, &record.IdentifierCounts{MissingEmail: 1, MissingUsername: 1, Emails: 1, Pending: 1, Registrations: 1}, counts)
	require.ErrorContains(t, migrate(115), "before downgrading")
	require.NoError(t, h.DB.DeleteUser(ctx, nil, second.ID))
	user.Email = "ana@example.org"
	require.NoError(t, h.DB.SetUserEmail(ctx, nil, user))
	mustExec(t, h.SQL, "UPDATE settings SET sign_in_identifier = 'username'")
	require.ErrorContains(t, migrate(115), "before downgrading")
	mustExec(t, h.SQL, "UPDATE settings SET sign_in_identifier = 'email', email_collection = 'required'")
	require.NoError(t, migrate(115))
	var count int
	require.NoError(t, h.SQL.QueryRowContext(ctx, "SELECT COUNT(*) FROM user_consents").Scan(&count))
	require.Equal(t, 1, count)
	require.NoError(t, h.SQL.QueryRowContext(ctx, "SELECT COUNT(*) FROM users WHERE username = ''").Scan(&count))
	require.Equal(t, 1, count)
}
