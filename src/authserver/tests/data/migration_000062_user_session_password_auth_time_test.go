package datatests

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data/migrator"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The two versions migration 000062 sits between.
const (
	beforePasswordAuthTime000062 = 61
	passwordAuthTime000062       = 62
)

// TestMigration000062_UserSessionPasswordAuthTime exercises the migration that gives a session the
// time its password was entered, against a REAL engine of the configured dialect (#542 review). A
// stored session's password time can't be recovered, so the migration ends every session first.
//
// The properties:
//
//  1. Every session stored before it is gone, and the clients each one authorized with it; every
//     code not yet redeemed is revoked, so redeeming one is refused before it is consumed, and a
//     redeemed one is left as it was.
//  2. user_sessions.password_auth_time exists, NOT NULL, and a session written at head round-trips it.
//  3. Rolling back 000062 before walking to head keeps the session written since, and the
//     re-applied 000062 on the way to head ends it as well. That the down restores the catalog
//     shape is held by TestMigrationChain_EveryDownRestoresTheCatalog.
//  4. A session inserted as the previous release inserts one, naming no password_auth_time, is
//     refused once 000062 has run, rather than stored with a time nobody entered: during a rolling
//     upgrade that release goes on serving while this one migrates, and its sign-ins fail until it
//     stops. The migration itself never fails on a row that release wrote, which is why the server
//     engines add the column with a default they drop at once and delete the sessions last.
//
// Run per dialect via: ./run-tests.sh --type data --db <sqlite|mysql|postgres|mssql>
//
//	--run TestMigration000062_UserSessionPasswordAuthTime
func TestMigration000062_UserSessionPasswordAuthTime(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newIsolatedDB(t)

	// Migrate straight to 000061 and seed via SQL rather than walking to head and rolling back
	// (#510): the roll back for property 3 then steps 000062 -> 000061 before walking to head.
	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforePasswordAuthTime000062), "migrate to 000061 on %s", dbType())
	_, exists := columnNames000046(dumpTable(t, h, "user_sessions"))["password_auth_time"]
	require.Falsef(t, exists, "user_sessions.password_auth_time must not exist at 000061 on %s", dbType())

	userID := seedUser(t, h, userSeed{Enabled: true})
	clientID := seedClient(t, h, "m62_"+fake.LetterN(6))

	for range 2 {
		sessionID := seedSession000055(t, h, userID)
		seedUserSessionClient(t, h, sessionID, clientID)
	}
	pendingID := seedCode000062(t, h, clientID, userID, false)
	redeemedID := seedCode000062(t, h, clientID, userID, true)

	// 1.
	require.NoErrorf(t, h.Migrator.Migrate(ctx, passwordAuthTime000062), "apply 000062 on %s", dbType())
	assert.Zerof(t, count000062(t, h, "user_sessions"), "1. every stored session is ended on %s", dbType())
	assert.Zerof(t, count000062(t, h, "user_session_clients"), "1. and the clients each one authorized on %s", dbType())
	assert.Truef(t, codeRevoked000062(t, h, pendingID), "1. a code not yet redeemed is revoked on %s", dbType())
	assert.Falsef(t, codeRevoked000062(t, h, redeemedID), "1. a redeemed code is left as it was on %s", dbType())

	// 2.
	column := dumpTable(t, h, "user_sessions").column(t, "password_auth_time")
	assert.Falsef(t, column.Nullable, "user_sessions.password_auth_time must be NOT NULL on %s", dbType())
	// 4.
	const ts = "'2026-01-01 00:00:00'"
	_, err := h.SQL.Exec(fmt.Sprintf(`INSERT INTO user_sessions
		(session_identifier, started, last_accessed, auth_methods, acr_level, auth_time,
		 ip_address, device_name, device_type, device_os, user_agent, user_id)
		VALUES ('%s', %s, %s, 'pwd', 'urn:goiabada:level1', %s, '127.0.0.1', 'device', 'Desktop', 'Linux', '', %d)`,
		fake.UUID(), ts, ts, ts, userID))
	require.Errorf(t, err, "4. a session naming no password_auth_time is refused on %s", dbType())
	assert.Zerof(t, count000062(t, h, "user_sessions"), "4. and nothing is stored on %s", dbType())

	// 3. Roll back 000062 before walking to head: the down keeps a session written at 000062.
	_, err = h.SQL.Exec(fmt.Sprintf(`INSERT INTO user_sessions
		(session_identifier, started, last_accessed, auth_methods, acr_level, auth_time, password_auth_time,
		 ip_address, device_name, device_type, device_os, user_agent, user_id)
		VALUES ('%s', %s, %s, 'pwd', 'urn:goiabada:level1', %s, %s, '127.0.0.1', 'device', 'Desktop', 'Linux', '', %d)`,
		fake.UUID(), ts, ts, ts, ts, userID))
	require.NoErrorf(t, err, "seed a session at 000062 on %s", dbType())

	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforePasswordAuthTime000062), "roll back 000062 on %s", dbType())
	assert.Equalf(t, 1, count000062(t, h, "user_sessions"), "3. the down keeps the session written since on %s", dbType())

	// The ORM writes every column the record carries, so it writes at head: at 000062 a column a later
	// migration adds is not there yet, 000063's device_id among them. Up also re-applies 000062.
	if upErr := h.Migrator.Up(ctx); upErr != nil && !errors.Is(upErr, migrator.ErrNoChange) {
		require.NoError(t, upErr, "migrate to head for the round trip")
	}
	assert.Zerof(t, count000062(t, h, "user_sessions"), "the re-applied up ends the kept session as well on %s", dbType())

	now := time.Now().UTC().Truncate(time.Microsecond)
	written := &record.UserSession{
		SessionIdentifier: fake.UUID(), Started: now, LastAccessed: now, AuthTime: now, PasswordAuthTime: now.Add(-time.Minute),
		AuthMethods: "pwd otp", ACRLevel: record.ACRLevel2Mandatory, IPAddress: "192.0.2.1", UserID: userID,
	}
	require.NoError(t, h.DB.CreateUserSession(ctx, nil, written))
	read, err := h.DB.GetUserSessionByID(ctx, nil, written.ID)
	require.NoError(t, err)
	assert.Truef(t, read.PasswordAuthTime.Equal(written.PasswordAuthTime), "2. the password's instant round-trips on %s", dbType())
}

func seedCode000062(t *testing.T, h *isolatedDB, clientID, userID int64, used bool) int64 {
	t.Helper()
	codeHash := "m62_hash_" + fake.UUID()
	cols := []string{
		"code_hash", "client_id", "code_challenge", "code_challenge_method",
		"scope", "state", "nonce", "redirect_uri", "user_id",
		"ip_address", "user_agent", "response_mode", "authenticated_at",
		"session_identifier", "acr_level", "auth_methods", "used",
	}
	values := []any{
		codeHash, clientID, "m62_challenge", "S256",
		"openid", "m62_state", "m62_nonce",
		"https://example.com/callback", userID,
		"192.0.2.1", "migration test", "query", time.Now().UTC().Truncate(time.Microsecond),
		fake.UUID(), record.ACRLevel2Mandatory, "pwd otp", used,
	}
	insert := "INSERT INTO codes (" + strings.Join(cols, ", ") + ") VALUES (" + seedBinds(len(values)) + ")"
	_, err := h.SQL.ExecContext(context.Background(), insert, values...)
	require.NoError(t, err, "seed code at 000061")

	var id int64
	require.NoError(t, h.SQL.QueryRowContext(context.Background(),
		"SELECT id FROM codes WHERE code_hash = "+seedBindAt(1), codeHash).Scan(&id),
		"read back seeded code id")
	return id
}

func count000062(t *testing.T, h *isolatedDB, table string) int {
	t.Helper()
	var n int
	require.NoErrorf(t, h.SQL.QueryRow(fmt.Sprintf("SELECT COUNT(*) FROM %s", table)).Scan(&n), "count %s on %s", table, dbType())
	return n
}

func codeRevoked000062(t *testing.T, h *isolatedDB, codeID int64) bool {
	t.Helper()
	var revoked bool
	require.NoErrorf(t, h.SQL.QueryRow(fmt.Sprintf("SELECT revoked FROM codes WHERE id = %d", codeID)).Scan(&revoked),
		"read code %d on %s", codeID, dbType())
	return revoked
}
