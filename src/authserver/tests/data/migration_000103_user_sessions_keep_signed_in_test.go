package datatests

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/data/schemadump"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The two versions migration 000103 sits between. Literals: nothing in production code names this
// number.
const (
	beforeUserSessionsKeepSignedIn000103 = 102
	userSessionsKeepSignedIn000103       = 103
)

// TestMigration000103_UserSessionsKeepSignedIn exercises the migration that stores each password
// entry's Keep me signed in answer on user_sessions (#1107 decision 3), against a REAL engine of
// the configured dialect.
//
// The properties:
//
//  1. user_sessions.keep_signed_in does not exist at 000102; at 000103 it is the only thing about
//     user_sessions that moved: NOT NULL, defaulting to false, with the type this engine's file
//     spells, and a named default constraint on SQL Server so the down can drop it.
//  2. A session that predates 000103 reads false: its earlier answer lives inside the encrypted
//     browser session where a migration cannot read it.
//  3. A session inserted as the previous release inserts one during a rolling upgrade, naming no
//     keep_signed_in, is stored with false rather than refused.
//  4. Rolling back 000103 before walking to head keeps the sessions, drops the column, and a
//     session that had keep_signed_in = true returns as false once 000103 applies again.
//  5. At head keep_signed_in round-trips both true and false through CreateUserSession, every
//     whole-row reader and UpdateUserSession.
//
// Run per dialect via: ./run-tests.sh --type data --db <sqlite|mysql|postgres|mssql>
//
//	--run TestMigration000103_UserSessionsKeepSignedIn
func TestMigration000103_UserSessionsKeepSignedIn(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newIsolatedDB(t)

	// 1. Migrate straight to 000102 and seed a user and an existing session via SQL.
	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeUserSessionsKeepSignedIn000103),
		"migrate to 000102 on %s", dbType())
	before := dumpTable(t, h, "user_sessions")
	_, exists := schemadump.TableShape(before).Column("keep_signed_in")
	require.Falsef(t, exists, "user_sessions.keep_signed_in must not exist at 000102 on %s", dbType())

	userID := seedUser(t, h, userSeed{Enabled: true})
	existingIdentifier := insertSessionWithoutKeepSignedIn000103(t, h, userID)

	require.NoErrorf(t, h.Migrator.Migrate(ctx, userSessionsKeepSignedIn000103),
		"apply 000103 on %s", dbType())
	assertUserSessionKeepSignedInShape000103(t, h, before)

	// 2. An existing session stored before 000103 reads false.
	assert.Falsef(t, keepSignedInOf000103(t, h, existingIdentifier),
		"2. a session stored before 000103 reads keep_signed_in = false on %s", dbType())

	// 3. A session inserted as the previous release inserts one during a rolling upgrade gets false.
	previousReleaseIdentifier := insertSessionWithoutKeepSignedIn000103(t, h, userID)
	assert.Falsef(t, keepSignedInOf000103(t, h, previousReleaseIdentifier),
		"3. a session inserted without keep_signed_in defaults to false on %s", dbType())

	// 4. Write true at 000103, roll back 000103 -> 000102, and walk to head: the down keeps the
	// sessions and re-applying 000103 leaves them false again.
	_, err := h.SQL.ExecContext(ctx,
		fmt.Sprintf("UPDATE user_sessions SET keep_signed_in = %s WHERE session_identifier = %s",
			sqlBool000080(true), seedBindAt(1)),
		existingIdentifier)
	require.NoErrorf(t, err, "set keep_signed_in = true at 000103 on %s", dbType())
	require.Truef(t, keepSignedInOf000103(t, h, existingIdentifier),
		"keep_signed_in = true stored at 000103 on %s", dbType())

	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeUserSessionsKeepSignedIn000103),
		"roll back 000103 on %s", dbType())
	assert.Equalf(t, 2, count000062(t, h, "user_sessions"),
		"4. the down keeps the sessions on %s", dbType())
	_, exists = schemadump.TableShape(dumpTable(t, h, "user_sessions")).Column("keep_signed_in")
	assert.Falsef(t, exists, "4. the down drops user_sessions.keep_signed_in on %s", dbType())

	migrateToHead000063(t, h)
	assert.Falsef(t, keepSignedInOf000103(t, h, existingIdentifier),
		"4. re-applying 000103 restores false for existing rows on %s", dbType())

	// 5. At head, keep_signed_in round-trips both true and false through CreateUserSession,
	// every whole-row reader and UpdateUserSession.
	client := &record.Client{
		ClientIdentifier: "m000103_" + fake.LetterN(8),
		DefaultACRLevel:  record.ACRLevel1,
		Enabled:          true,
	}
	require.NoError(t, h.DB.CreateClient(ctx, nil, client))

	now := time.Now().UTC().Truncate(time.Microsecond)
	kept := &record.UserSession{
		SessionIdentifier: fake.UUID(),
		Started:           now,
		LastAccessed:      now,
		AuthMethods:       "pwd",
		ACRLevel:          record.ACRLevel1,
		AuthTime:          now,
		PasswordAuthTime:  now,
		KeepSignedIn:      true,
		IPAddress:         "192.0.2.1",
		UserID:            userID,
	}
	regular := &record.UserSession{
		SessionIdentifier: fake.UUID(),
		Started:           now,
		LastAccessed:      now,
		AuthMethods:       "pwd",
		ACRLevel:          record.ACRLevel1,
		AuthTime:          now,
		PasswordAuthTime:  now,
		KeepSignedIn:      false,
		IPAddress:         "192.0.2.2",
		UserID:            userID,
	}
	require.NoError(t, h.DB.CreateUserSession(ctx, nil, kept))
	require.NoError(t, h.DB.CreateUserSession(ctx, nil, regular))
	for _, s := range []*record.UserSession{kept, regular} {
		require.NoError(t, h.DB.CreateUserSessionClient(ctx, nil, &record.UserSessionClient{
			UserSessionID: s.ID, ClientID: client.ID, Started: now, LastAccessed: now,
		}))
	}

	want := map[int64]bool{kept.ID: true, regular.ID: false}
	for id, w := range want {
		byID, readErr := h.DB.GetUserSessionByID(ctx, nil, id)
		require.NoError(t, readErr)
		require.NotNil(t, byID)
		assert.Equalf(t, w, byID.KeepSignedIn, "GetUserSessionByID(%d) on %s", id, dbType())

		byIdent, readErr := h.DB.GetUserSessionBySessionIdentifier(ctx, nil, byID.SessionIdentifier)
		require.NoError(t, readErr)
		require.NotNil(t, byIdent)
		assert.Equalf(t, w, byIdent.KeepSignedIn, "GetUserSessionBySessionIdentifier(%q) on %s", byID.SessionIdentifier, dbType())
	}

	byUser, err := h.DB.GetUserSessionsByUserID(ctx, nil, userID)
	require.NoError(t, err)
	seenByUser := 0
	for _, s := range byUser {
		if w, ok := want[s.ID]; ok {
			seenByUser++
			assert.Equalf(t, w, s.KeepSignedIn, "GetUserSessionsByUserID(%d) on %s", s.ID, dbType())
		}
	}
	assert.Equal(t, 2, seenByUser)

	byClient, total, err := h.DB.GetUserSessionsByClientIDPaginated(ctx, nil, client.ID, 1, 10)
	require.NoError(t, err)
	assert.Equal(t, 2, total)
	require.Len(t, byClient, 2)
	for _, s := range byClient {
		assert.Equalf(t, want[s.ID], s.KeepSignedIn, "GetUserSessionsByClientIDPaginated(%d) on %s", s.ID, dbType())
	}

	// UpdateUserSession writes keep_signed_in in both directions.
	kept.KeepSignedIn = false
	require.NoError(t, h.DB.UpdateUserSession(ctx, nil, kept))
	gotKept, err := h.DB.GetUserSessionByID(ctx, nil, kept.ID)
	require.NoError(t, err)
	assert.Falsef(t, gotKept.KeepSignedIn, "UpdateUserSession flips true -> false on %s", dbType())

	regular.KeepSignedIn = true
	require.NoError(t, h.DB.UpdateUserSession(ctx, nil, regular))
	gotRegular, err := h.DB.GetUserSessionByID(ctx, nil, regular.ID)
	require.NoError(t, err)
	assert.Truef(t, gotRegular.KeepSignedIn, "UpdateUserSession flips false -> true on %s", dbType())
}

func assertUserSessionKeepSignedInShape000103(t *testing.T, h *isolatedDB, before tableShape) {
	t.Helper()
	after := schemadump.TableShape(dumpTable(t, h, "user_sessions"))

	column, ok := after.Column("keep_signed_in")
	require.Truef(t, ok, "user_sessions.keep_signed_in must exist at 000103 on %s", dbType())
	assert.Falsef(t, column.Nullable, "user_sessions.keep_signed_in must be NOT NULL on %s", dbType())
	assert.Truef(t, column.HasDefault, "user_sessions.keep_signed_in must carry a default on %s", dbType())
	assert.Equalf(t, keepSignedInType000103(), column.Type, "user_sessions.keep_signed_in type on %s", dbType())
	if dbType() == data.MSSQL {
		assert.Equal(t, "df_user_sessions_keep_signed_in", column.DefaultName,
			"the default constraint is named, so the down can drop it")
	}

	withoutAdded := after
	withoutAdded.Columns = slices.DeleteFunc(slices.Clone(after.Columns),
		func(c schemadump.ColumnShape) bool { return c.Name == "keep_signed_in" })
	assert.Equalf(t, schemadump.TableShape(before), withoutAdded,
		"000103 must add the one column and touch nothing else of user_sessions on %s", dbType())
}

func keepSignedInType000103() string {
	switch dbType() {
	case data.MySQL:
		return "tinyint(1)"
	case data.Postgres:
		return "boolean"
	case data.MSSQL:
		return "bit"
	default:
		return "BOOLEAN"
	}
}

func insertSessionWithoutKeepSignedIn000103(t *testing.T, h *isolatedDB, userID int64) string {
	t.Helper()
	const ts = "'2026-01-01 00:00:00'"
	identifier := fake.UUID()
	_, err := h.SQL.Exec(fmt.Sprintf(`INSERT INTO user_sessions
		(session_identifier, started, last_accessed, auth_methods, acr_level, auth_time, password_auth_time,
		 ip_address, device_name, device_type, device_os, user_agent, device_id, user_id)
		VALUES ('%s', %s, %s, 'pwd', 'urn:goiabada:level1', %s, %s, '127.0.0.1', 'device', 'Desktop', 'Linux', '', '', %d)`,
		identifier, ts, ts, ts, ts, userID))
	require.NoErrorf(t, err, "insert a session without keep_signed_in on %s", dbType())
	return identifier
}

func keepSignedInOf000103(t *testing.T, h *isolatedDB, identifier string) bool {
	t.Helper()
	var keep bool
	q := fmt.Sprintf("SELECT keep_signed_in FROM user_sessions WHERE session_identifier = '%s'", identifier)
	require.NoErrorf(t, h.SQL.QueryRow(q).Scan(&keep), "read keep_signed_in of session %s on %s", identifier, dbType())
	return keep
}
