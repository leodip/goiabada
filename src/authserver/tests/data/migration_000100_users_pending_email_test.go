package datatests

import (
	"context"
	"database/sql"
	"fmt"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Migration 000100 (#947 decision 3) adds users.pending_email on all four engines: the new email
// address a signed-in user asked to move to, waiting for a verification code to confirm it. This
// holds the migration to its contract against an isolated database of the configured dialect:
//
//   - the column is absent at 000099, so what is found afterwards is what 000100 added;
//   - it is nullable with no default, carries the same type and collation as each engine's own
//     users.email column (TEXT on SQLite, 254 characters on the other three, case-sensitive), and
//     carries no index and no unique constraint (two accounts may have the same address pending);
//   - a users row that predates it reads NULL in pending_email and keeps its email unchanged;
//   - the down migration drops pending_email and nothing else (decision 13), and re-applying is
//     clean.
//
// Run per dialect via: ./run-tests.sh --type data --db <sqlite|mysql|postgres|mssql>
//
//	--run TestMigration000100_UsersPendingEmail
func TestMigration000100_UsersPendingEmail(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newIsolatedDB(t)

	require.NoError(t, h.Migrator.Migrate(ctx, 99), "migrate to 99")
	before := usersColumns000100(t, h)
	assert.NotContains(t, before, "pending_email", "users.pending_email must not exist at 000099")

	const existingEmail = "before100@example.com"
	userID := seedUser(t, h, userSeed{Enabled: true, Email: existingEmail})

	require.NoError(t, h.Migrator.Migrate(ctx, 100), "apply 000100")
	assertPendingEmailShape000100(t, h, "after apply")
	assert.ElementsMatch(t, append(append([]string{}, before...), "pending_email"), usersColumns000100(t, h),
		"000100 must add the one column and no other")
	assertPendingEmailNullAndEmailIntact000100(t, h, userID, existingEmail, "after apply")

	// Two rows may hold the same pending address (decision 3: not unique, no index).
	secondID := seedUser(t, h, userSeed{Enabled: true, Email: "second100@example.com"})
	const sharedPending = "shared-pending@example.com"
	for _, id := range []int64{userID, secondID} {
		_, err := h.SQL.ExecContext(ctx,
			fmt.Sprintf("UPDATE users SET pending_email = %s WHERE id = %d", seedBindAt(1), id),
			sharedPending)
		require.NoErrorf(t, err, "two rows may hold the same pending_email (user %d)", id)
	}

	require.NoError(t, h.Migrator.Migrate(ctx, 99), "roll back 000100")
	assert.Equal(t, before, usersColumns000100(t, h), "the down migration must drop pending_email and nothing else")

	var emailAfterDown string
	require.NoError(t, h.SQL.QueryRowContext(ctx, fmt.Sprintf("SELECT email FROM users WHERE id = %d", userID)).Scan(&emailAfterDown))
	assert.Equal(t, existingEmail, emailAfterDown, "rolling back 000100 must leave existing email untouched")

	require.NoError(t, h.Migrator.Migrate(ctx, 100), "re-apply 000100")
	assertPendingEmailShape000100(t, h, "after down then up")
	assertPendingEmailNullAndEmailIntact000100(t, h, userID, existingEmail, "after down then up")
}

func usersColumns000100(t *testing.T, h *isolatedDB) []string {
	t.Helper()
	shape := dumpTable(t, h, "users")
	names := make([]string, 0, len(shape.Columns))
	for _, c := range shape.Columns {
		names = append(names, c.Name)
	}
	return names
}

func assertPendingEmailNullAndEmailIntact000100(t *testing.T, h *isolatedDB, userID int64, wantEmail string, when string) {
	t.Helper()
	var email string
	var pending sql.NullString
	q := fmt.Sprintf("SELECT email, pending_email FROM users WHERE id = %d", userID)
	require.NoErrorf(t, h.SQL.QueryRow(q).Scan(&email, &pending), "read email and pending_email %s", when)
	assert.Equalf(t, wantEmail, email, "existing email must be unchanged %s", when)
	assert.Falsef(t, pending.Valid, "a users row that predates pending_email must read NULL %s", when)
}

func assertPendingEmailShape000100(t *testing.T, h *isolatedDB, when string) {
	t.Helper()
	columnType := map[data.Dialect]string{
		data.MySQL: "varchar(254)", data.Postgres: "character varying(254)", data.MSSQL: "nvarchar(254)", data.SQLite: "TEXT",
	}
	collation := map[data.Dialect]string{
		data.MySQL: "utf8mb4_0900_as_cs", data.Postgres: "default",
		data.MSSQL: "Latin1_General_100_CS_AS_KS_WS_SC_UTF8", data.SQLite: "BINARY",
	}
	engine := dbType()

	table := dumpTable(t, h, "users")
	emailCol := table.column(t, "email")
	c := table.column(t, "pending_email")

	assert.Equalf(t, columnType[engine], c.Type, "pending_email matches the engine's email type %s", when)
	assert.Equalf(t, emailCol.Type, c.Type, "pending_email matches users.email type %s", when)
	assert.Equalf(t, collation[engine], c.Collation, "pending_email compares case-sensitively %s", when)
	assert.Equalf(t, emailCol.Collation, c.Collation, "pending_email matches users.email collation %s", when)
	assert.Truef(t, c.Nullable, "pending_email is nullable %s", when)
	assert.Falsef(t, c.HasDefault, "pending_email has no default %s", when)

	for _, idx := range table.Indexes {
		for _, col := range idx.Columns {
			assert.NotEqualf(t, "pending_email", col, "pending_email must carry no index %s (found %s)", when, idx.Name)
		}
	}
}
