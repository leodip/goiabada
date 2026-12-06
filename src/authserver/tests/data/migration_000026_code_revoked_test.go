package datatests

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestMigration000026_CodeRevoked exercises the migration that introduces the
// termination marker (#129). It runs against an ISOLATED database of the configured
// dialect (see migration_testdb_helper_test.go).
//
// The properties, in the order they appear below:
//
//  1. Absent at 000025, so the column found afterwards is the one 000026 added.
//  2. Declared NOT NULL with a default of false. A DEFAULT of true here would mark
//     every authorization code in the table as revoked at deployment, refusing every
//     redemption and every refresh in flight, and it would pass every behavioural
//     test in the suite because the ORM always writes the column explicitly and so
//     never exercises the default.
//  3. A codes row that predates the column reads revoked = false afterwards. This is
//     property 2 proved on the engine rather than in the DDL, and it is what keeps
//     authorizations already in flight working across the deployment.
//
// Run per dialect via: ./run-tests.sh --type data --db <sqlite|mysql|postgres|mssql>
//
//	--run TestMigration000026_CodeRevoked
func TestMigration000026_CodeRevoked(t *testing.T) {
	t.Parallel()

	h := newIsolatedDB(t)

	require.NoError(t, h.Migrator.Migrate(context.Background(), 25), "migrate to 000025")

	// 1. Absent before the migration.
	exists, _, _ := codeRevokedShape000026(t, h)
	assert.False(t, exists, "codes.revoked must not exist at 000025")

	// Seed a client, user, and code at 000025 with SQL naming only the columns 000025
	// carries: the Go models follow the head schema, so ORM inserts would target columns
	// that do not exist yet.
	codeID := seedPreMigration000026Code(t, h)

	require.NoError(t, h.Migrator.Migrate(context.Background(), 26), "apply 000026")

	// 2. NOT NULL, defaulting to false.
	assertCodeRevokedShape000026(t, h)

	// 3. A row that predates the column lands at false.
	assert.False(t, readCodeRevoked000026(t, h, codeID),
		"a codes row that predates the column must land revoked = false")
}

// seedPreMigration000026Code inserts a client, a user, and a codes row at the 000025
// schema through SQL and returns the code's id. Values are bound through seedBinds so
// timestamps and booleans work across all four dialects without engine-specific literals.
func seedPreMigration000026Code(t *testing.T, h *isolatedDB) int64 {
	t.Helper()
	random := fake.LetterN(6)

	clientID := seedClient(t, h, "mig26_client_"+random)
	userID := seedUser(t, h, userSeed{Enabled: true, Username: "mig26_" + random})

	// code_challenge and code_challenge_method are populated because SQLite declares
	// them NOT NULL until 000039; authenticated_at is non-zero because MySQL rejects
	// a zero time.Time.
	codeHash := "mig26_hash_" + random
	cols := []string{
		"code_hash", "client_id", "code_challenge", "code_challenge_method",
		"scope", "state", "nonce", "redirect_uri", "user_id",
		"ip_address", "user_agent", "response_mode", "authenticated_at",
		"session_identifier", "acr_level", "auth_methods", "used",
	}
	values := []any{
		codeHash, clientID, "mig26_challenge_" + random, "S256",
		"openid profile", "mig26_state_" + random, "mig26_nonce_" + random,
		"https://example.com/callback", userID,
		"192.168.1.1", "migration test", "query", time.Now().UTC().Truncate(time.Microsecond),
		"mig26_session_" + random, "1", "pwd", false,
	}
	insert := "INSERT INTO codes (" + strings.Join(cols, ", ") + ") VALUES (" + seedBinds(len(values)) + ")"
	_, err := h.SQL.ExecContext(context.Background(), insert, values...)
	require.NoError(t, err, "seed pre-migration code")

	var id int64
	require.NoError(t, h.SQL.QueryRowContext(context.Background(),
		"SELECT id FROM codes WHERE code_hash = "+seedBindAt(1), codeHash).Scan(&id),
		"read back seeded code id")
	return id
}

func readCodeRevoked000026(t *testing.T, h *isolatedDB, codeID int64) bool {
	t.Helper()
	var revoked bool
	q := fmt.Sprintf("SELECT revoked FROM codes WHERE id = %d", codeID)
	require.NoError(t, h.SQL.QueryRow(q).Scan(&revoked), "read codes.revoked")
	return revoked
}

func assertCodeRevokedShape000026(t *testing.T, h *isolatedDB) {
	t.Helper()
	exists, notNull, def := codeRevokedShape000026(t, h)
	require.True(t, exists, "codes.revoked must exist")
	assert.True(t, notNull, "codes.revoked must be NOT NULL")
	assert.Equalf(t, "0", def,
		"codes.revoked must default to false, got %q", def)
}

// codeRevokedShape000026 reports whether codes.revoked exists, whether it is NOT NULL,
// and its default expression normalised to "0" for false. It follows
// generationColumnShape000024, with two differences: absence is a result rather than a
// scan error, since this test asserts absence at 000025, and the default is a boolean,
// which PostgreSQL reports as `false` where the other three report `0`. Both spellings
// normalise to "0" so one expectation covers every engine.
func codeRevokedShape000026(t *testing.T, h *isolatedDB) (bool, bool, string) {
	t.Helper()

	const table, col = "codes", "revoked"
	var q string
	switch dbType() {
	case data.MySQL:
		q = fmt.Sprintf(`SELECT IS_NULLABLE, COLUMN_DEFAULT FROM information_schema.columns
			WHERE table_schema = DATABASE() AND table_name = '%s' AND column_name = '%s'`, table, col)
	case data.Postgres:
		q = fmt.Sprintf(`SELECT is_nullable, column_default FROM information_schema.columns
			WHERE table_name = '%s' AND column_name = '%s'`, table, col)
	case data.MSSQL:
		q = fmt.Sprintf(`SELECT CAST(c.is_nullable AS VARCHAR(1)), dc.definition
			FROM sys.columns c
			LEFT JOIN sys.default_constraints dc
			  ON dc.parent_object_id = c.object_id AND dc.parent_column_id = c.column_id
			WHERE c.object_id = OBJECT_ID('dbo.%s') AND c.name = '%s'`, table, col)
	default: // sqlite
		q = fmt.Sprintf(`SELECT CAST("notnull" AS TEXT), dflt_value
			FROM pragma_table_info('%s') WHERE name = '%s'`, table, col)
	}

	var nullFlag, def sql.NullString
	err := h.SQL.QueryRow(q).Scan(&nullFlag, &def)
	if err == sql.ErrNoRows {
		return false, false, ""
	}
	require.NoErrorf(t, err, "column metadata: %s.%s", table, col)

	var notNull bool
	switch dbType() {
	case data.MySQL, data.Postgres:
		notNull = strings.EqualFold(nullFlag.String, "NO")
	case data.MSSQL:
		notNull = nullFlag.String == "0"
	default: // sqlite
		notNull = nullFlag.String == "1"
	}

	// Defaults come back variously as `0`, `'0'`, `((0))` and `false`.
	normalised := strings.Trim(strings.TrimSpace(def.String), "()' ")
	if strings.EqualFold(normalised, "false") {
		normalised = "0"
	}
	return true, notNull, normalised
}
