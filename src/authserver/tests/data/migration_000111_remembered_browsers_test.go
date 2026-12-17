package datatests

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/data/schemadump"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The two versions migration 000111 sits between: 000110 (#1168) adds the policy columns and
// 000111 (#1169) adds remembered-browser storage and the session association column.
const (
	beforeRememberedBrowsers000111 = 110
	rememberedBrowsers000111       = 111
)

// TestMigration000111_RememberedBrowsers exercises migration 000111 (#1169 decision 3) on a
// populated database across upgrade, downgrade, and re-upgrade on every engine:
//
//  1. Before 000111 (at 000110), remembered_browsers does not exist and user_sessions carries no
//     remembered_browser_management_id column. Pre-existing users, sessions, and unrelated rows
//     (a group) are seeded there.
//  2. After 000111, remembered_browsers exists with its eleven columns, case-sensitive collations,
//     cascading FK to users(id), and four indexes; user_sessions gains only the nullable
//     remembered_browser_management_id column with no FK; pre-existing sessions read NULL and
//     unrelated data is untouched.
//  3. After writing a remembered_browsers row and associating the pre-existing session with it,
//     stepping down to 000110 drops remembered_browsers and user_sessions.remembered_browser_management_id
//     while preserving the pre-existing session and unrelated data.
//  4. Stepping back up to 000111 rebuilds the exact table and column shape cleanly with existing
//     sessions still intact (NULL association) and ready for new writes.
//
// Run per dialect via: ./run-tests.sh --type data --db <sqlite|mysql|postgres|mssql>
//
//	--run TestMigration000111_RememberedBrowsers
func TestMigration000111_RememberedBrowsers(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newIsolatedDB(t)

	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeRememberedBrowsers000111),
		"migrate to 000110 on %s", dbType())

	beforeTables := listTables(t, h)
	assert.NotContains(t, beforeTables, "remembered_browsers",
		"remembered_browsers must not exist at 000110")
	beforeSessions := dumpTable(t, h, "user_sessions")
	_, hasAssocBefore := schemadump.TableShape(beforeSessions).Column("remembered_browser_management_id")
	require.Falsef(t, hasAssocBefore, "user_sessions.remembered_browser_management_id must not exist at 000110 on %s", dbType())

	// Seed a populated database at 000110: a user, an existing session, and an unrelated group.
	userID := seedUser(t, h, userSeed{Enabled: true})
	existingSessionID, existingSessionIdent := insertSessionAt000110(t, h, userID)
	groupIdentifier := "grp_" + fake.LetterN(8)
	groupID := seedGroup(t, h, groupIdentifier, "preserved across 000111 down/up")

	// Upgrade to 000111.
	require.NoErrorf(t, h.Migrator.Migrate(ctx, rememberedBrowsers000111),
		"apply 000111 on %s", dbType())

	afterUpTables := listTables(t, h)
	assert.ElementsMatch(t, append(slices.Clone(beforeTables), "remembered_browsers"), afterUpTables,
		"000111 must add remembered_browsers and change no other table list")
	assertRememberedBrowsersShape000111(t, h)
	assertUserSessionRememberedBrowserColumnShape000111(t, h, beforeSessions)

	// Pre-existing session has NULL association and unrelated group is untouched.
	var assoc sql.NullString
	require.NoError(t, h.SQL.QueryRowContext(ctx,
		fmt.Sprintf("SELECT remembered_browser_management_id FROM user_sessions WHERE id = %d", existingSessionID)).Scan(&assoc))
	assert.False(t, assoc.Valid, "pre-existing session must start with NULL remembered_browser_management_id")
	assertGroupIntact000111(t, h, groupID, groupIdentifier)

	// Write a remembered browser and bind the existing session before rolling back.
	now := time.Date(2026, 5, 10, 12, 0, 0, 123_456_000, time.UTC)
	secret := rememberedbrowser.MintSecret()
	mgmtID := "0123456789abcdef0123456789abcdef"
	entry := &record.RememberedBrowser{
		UserID:              userID,
		ManagementID:        mgmtID,
		BrowserName:         "Firefox 128",
		BrowserOS:           "Linux",
		CreatedAt:           now,
		ExpiresAt:           now.Add(30 * 24 * time.Hour),
		AuthStateGeneration: 1,
		Level2Generation:    2,
	}
	require.NoError(t, h.DB.CreateRememberedBrowser(ctx, nil, entry, secret.Digest()))
	require.NoError(t, h.DB.RunInTransaction(ctx, func(tx *sql.Tx) error {
		matched, setErr := h.DB.SetUserSessionRememberedBrowserManagementID(ctx, tx, existingSessionID, userID, mgmtID)
		require.NoError(t, setErr)
		require.True(t, matched)
		return nil
	}))

	// Downgrade to 000110: remembered_browsers and user_sessions.remembered_browser_management_id
	// are removed while the pre-existing session and unrelated group remain intact.
	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeRememberedBrowsers000111),
		"roll back 000111 to 000110 on %s", dbType())

	afterDownTables := listTables(t, h)
	assert.ElementsMatch(t, beforeTables, afterDownTables,
		"rolling back 000111 must remove remembered_browsers and touch no other table")
	_, hasAssocAfterDown := schemadump.TableShape(dumpTable(t, h, "user_sessions")).Column("remembered_browser_management_id")
	assert.Falsef(t, hasAssocAfterDown, "rolling back 000111 must drop user_sessions.remembered_browser_management_id on %s", dbType())

	var gotSessionIdent string
	require.NoError(t, h.SQL.QueryRowContext(ctx,
		fmt.Sprintf("SELECT session_identifier FROM user_sessions WHERE id = %d", existingSessionID)).Scan(&gotSessionIdent))
	assert.Equal(t, existingSessionIdent, gotSessionIdent, "rolling back 000111 must preserve existing user sessions")
	assertGroupIntact000111(t, h, groupID, groupIdentifier)

	// Re-upgrade to 000111: clean shape, preserved session starts NULL again, new writes succeed.
	require.NoErrorf(t, h.Migrator.Migrate(ctx, rememberedBrowsers000111),
		"re-apply 000111 on %s", dbType())
	assertRememberedBrowsersShape000111(t, h)
	assertUserSessionRememberedBrowserColumnShape000111(t, h, beforeSessions)

	loadedSession, err := h.DB.GetUserSessionByID(ctx, nil, existingSessionID)
	require.NoError(t, err)
	require.NotNil(t, loadedSession)
	assert.Equal(t, existingSessionIdent, loadedSession.SessionIdentifier)
	assert.False(t, loadedSession.RememberedBrowserManagementID.Valid,
		"re-upgraded existing session must have NULL remembered_browser_management_id")
	assertGroupIntact000111(t, h, groupID, groupIdentifier)

	recreated := &record.RememberedBrowser{
		UserID:              userID,
		ManagementID:        mgmtID,
		BrowserName:         "Chrome 130",
		BrowserOS:           "macOS",
		CreatedAt:           now,
		ExpiresAt:           now.Add(14 * 24 * time.Hour),
		AuthStateGeneration: 1,
		Level2Generation:    2,
	}
	require.NoError(t, h.DB.CreateRememberedBrowser(ctx, nil, recreated, secret.Digest()))
	assert.NotZero(t, recreated.ID)
}

func assertRememberedBrowsersShape000111(t *testing.T, h *isolatedDB) {
	t.Helper()

	stringCollation := map[data.Dialect]string{
		data.MySQL:    "utf8mb4_0900_as_cs",
		data.MSSQL:    "Latin1_General_100_CS_AS_KS_WS_SC_UTF8",
		data.Postgres: "default",
		data.SQLite:   "BINARY",
	}
	mgmtIDType := map[data.Dialect]string{
		data.MySQL: "varchar(32)", data.Postgres: "character varying(32)", data.MSSQL: "nvarchar(32)", data.SQLite: "TEXT",
	}
	secretHashType := map[data.Dialect]string{
		data.MySQL: "varchar(64)", data.Postgres: "character varying(64)", data.MSSQL: "nvarchar(64)", data.SQLite: "TEXT",
	}
	browserNameType := map[data.Dialect]string{
		data.MySQL: "varchar(256)", data.Postgres: "character varying(256)", data.MSSQL: "nvarchar(256)", data.SQLite: "TEXT",
	}
	browserOSType := map[data.Dialect]string{
		data.MySQL: "varchar(64)", data.Postgres: "character varying(64)", data.MSSQL: "nvarchar(64)", data.SQLite: "TEXT",
	}
	timestampType := map[data.Dialect]string{
		data.MySQL: "datetime(6)", data.Postgres: "timestamp(6) without time zone", data.MSSQL: "datetime2(6)", data.SQLite: "DATETIME",
	}
	engine := dbType()

	shape := dumpTable(t, h, "remembered_browsers")
	assert.Len(t, shape.Columns, 11, "remembered_browsers has exactly eleven columns")

	if engine != data.SQLite {
		// SQLite pragma_table_info reports notnull=0 for INTEGER PRIMARY KEY AUTOINCREMENT.
		assert.False(t, shape.column(t, "id").Nullable)
	}
	assert.False(t, shape.column(t, "user_id").Nullable)

	mgmtID := shape.column(t, "management_id")
	assert.Equal(t, mgmtIDType[engine], mgmtID.Type)
	assert.False(t, mgmtID.Nullable)
	assert.Equal(t, stringCollation[engine], mgmtID.Collation)

	secretHash := shape.column(t, "secret_hash")
	assert.Equal(t, secretHashType[engine], secretHash.Type)
	assert.False(t, secretHash.Nullable)
	assert.Equal(t, stringCollation[engine], secretHash.Collation)

	browserName := shape.column(t, "browser_name")
	assert.Equal(t, browserNameType[engine], browserName.Type)
	assert.False(t, browserName.Nullable)
	assert.Equal(t, stringCollation[engine], browserName.Collation)

	browserOS := shape.column(t, "browser_os")
	assert.Equal(t, browserOSType[engine], browserOS.Type)
	assert.False(t, browserOS.Nullable)
	assert.Equal(t, stringCollation[engine], browserOS.Collation)

	createdAt := shape.column(t, "created_at")
	assert.Equal(t, timestampType[engine], createdAt.Type)
	assert.False(t, createdAt.Nullable)

	lastUsedAt := shape.column(t, "last_used_at")
	assert.Equal(t, timestampType[engine], lastUsedAt.Type)
	assert.True(t, lastUsedAt.Nullable)

	expiresAt := shape.column(t, "expires_at")
	assert.Equal(t, timestampType[engine], expiresAt.Type)
	assert.False(t, expiresAt.Nullable)

	assert.False(t, shape.column(t, "auth_state_generation").Nullable)
	assert.False(t, shape.column(t, "otp_config_generation").Nullable)

	require.Len(t, shape.ForeignKeys, 1, "remembered_browsers has one FK to users(id)")
	assert.Equal(t, "user_id", shape.ForeignKeys[0].Column)
	assert.Equal(t, "users", shape.ForeignKeys[0].RefTable)
	assert.Equal(t, "id", shape.ForeignKeys[0].RefColumn)
	assert.Equal(t, "CASCADE", shape.ForeignKeys[0].OnDelete)

	secretIdx := describeIndex(t, h, "remembered_browsers", "idx_remembered_browsers_secret_hash")
	assert.True(t, secretIdx.Exists)
	assert.True(t, secretIdx.Unique)
	assert.Equal(t, []string{"secret_hash"}, secretIdx.Columns)

	mgmtIdx := describeIndex(t, h, "remembered_browsers", "idx_remembered_browsers_management_id")
	assert.True(t, mgmtIdx.Exists)
	assert.True(t, mgmtIdx.Unique)
	assert.Equal(t, []string{"management_id"}, mgmtIdx.Columns)

	ownerIdx := describeIndex(t, h, "remembered_browsers", "idx_remembered_browsers_user_id_created_at_id")
	assert.True(t, ownerIdx.Exists)
	assert.False(t, ownerIdx.Unique)
	assert.Equal(t, []string{"user_id", "created_at", "id"}, ownerIdx.Columns)

	expiryIdx := describeIndex(t, h, "remembered_browsers", "idx_remembered_browsers_expires_at")
	assert.True(t, expiryIdx.Exists)
	assert.False(t, expiryIdx.Unique)
	assert.Equal(t, []string{"expires_at"}, expiryIdx.Columns)
}

func assertUserSessionRememberedBrowserColumnShape000111(t *testing.T, h *isolatedDB, before tableShape) {
	t.Helper()

	stringCollation := map[data.Dialect]string{
		data.MySQL:    "utf8mb4_0900_as_cs",
		data.MSSQL:    "Latin1_General_100_CS_AS_KS_WS_SC_UTF8",
		data.Postgres: "default",
		data.SQLite:   "BINARY",
	}
	colType := map[data.Dialect]string{
		data.MySQL: "varchar(32)", data.Postgres: "character varying(32)", data.MSSQL: "nvarchar(32)", data.SQLite: "TEXT",
	}
	engine := dbType()

	after := schemadump.TableShape(dumpTable(t, h, "user_sessions"))
	col, ok := after.Column("remembered_browser_management_id")
	require.Truef(t, ok, "user_sessions.remembered_browser_management_id must exist at 000111 on %s", engine)
	assert.Equal(t, colType[engine], col.Type)
	assert.True(t, col.Nullable, "remembered_browser_management_id must be NULLABLE")
	assert.Equal(t, stringCollation[engine], col.Collation)

	withoutAdded := after
	withoutAdded.Columns = slices.DeleteFunc(slices.Clone(after.Columns),
		func(c schemadump.ColumnShape) bool { return c.Name == "remembered_browser_management_id" })
	assert.Equalf(t, schemadump.TableShape(before), withoutAdded,
		"000111 must add only remembered_browser_management_id to user_sessions (no FK, no other change) on %s", engine)
}

func insertSessionAt000110(t *testing.T, h *isolatedDB, userID int64) (int64, string) {
	t.Helper()
	const ts = "'2026-01-01 00:00:00'"
	identifier := fake.UUID()
	_, err := h.SQL.Exec(fmt.Sprintf(`INSERT INTO user_sessions
		(session_identifier, started, last_accessed, auth_methods, acr_level, auth_time, password_auth_time,
		 ip_address, device_name, device_type, device_os, user_agent, device_id, user_id)
		VALUES ('%s', %s, %s, 'pwd', 'urn:goiabada:level1', %s, %s, '127.0.0.1', 'Firefox 128', 'Desktop', 'Linux', '', '', %d)`,
		identifier, ts, ts, ts, ts, userID))
	require.NoErrorf(t, err, "seed pre-000111 user session on %s", dbType())

	var id int64
	require.NoError(t, h.SQL.QueryRow(
		fmt.Sprintf("SELECT id FROM user_sessions WHERE session_identifier = '%s'", identifier)).Scan(&id))
	return id, identifier
}

func assertGroupIntact000111(t *testing.T, h *isolatedDB, groupID int64, wantIdentifier string) {
	t.Helper()
	var gotIdentifier string
	require.NoError(t, h.SQL.QueryRow(
		fmt.Sprintf("SELECT group_identifier FROM %s WHERE id = %d", groupsTable(), groupID)).Scan(&gotIdentifier))
	assert.Equal(t, wantIdentifier, gotIdentifier)
}
