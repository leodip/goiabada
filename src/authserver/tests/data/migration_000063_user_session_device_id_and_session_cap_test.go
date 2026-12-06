package datatests

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/data/migrator"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The two versions migration 000063 sits between.
const (
	beforeDeviceIDAndSessionCap000063 = 62
	deviceIDAndSessionCap000063       = 63
)

// deviceID000063 is a device identifier as it is stored: the SHA-256 of a cookie value, in hex. This
// one is the digest of the empty string, written out so the fixture is 64 characters by
// construction rather than by a call this test shares with the code.
const deviceID000063 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// TestMigration000063_UserSessionDeviceIDAndSessionCap exercises the migration that stores a
// session's device identifier and the per-user session cap (#564 decision 11), against a REAL engine
// of the configured dialect.
//
// The properties:
//
//  1. Neither column exists at 000062; at 000063 both are NOT NULL with a default, declared as this
//     engine's file spells them.
//  2. Existing rows take the defaults: a session stored before the upgrade has an empty device
//     identifier, which matches nothing, and an existing settings row has a cap of 20, the same as a
//     new installation (decision 5).
//  3. A session inserted as the previous release inserts one during a rolling upgrade, naming no
//     device_id, is stored with an empty identifier rather than refused.
//  4. Rolling back 000063 before walking to head keeps the sessions and settings rows, and the
//     values dropped with the columns read the defaults once 000063 applies again on the way to
//     head. That the down restores the catalog shape is held by
//     TestMigrationChain_EveryDownRestoresTheCatalog.
//  5. At head both round-trip through the data layer: a 64-character identifier, and caps of 0
//     (no limit) and 1000 (the bound), each stored as written rather than replaced by the default.
//
// Run per dialect via: ./run-tests.sh --type data --db <sqlite|mysql|postgres|mssql>
//
//	--run TestMigration000063_UserSessionDeviceIDAndSessionCap
func TestMigration000063_UserSessionDeviceIDAndSessionCap(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newIsolatedDB(t)

	// 1. Migrate straight to 000062 and seed via SQL rather than walking to head and rolling back
	// (#510): the roll back for property 4 then steps 000063 -> 000062 before walking to head.
	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeDeviceIDAndSessionCap000063), "migrate to 000062 on %s", dbType())
	assertColumnsAbsent000063(t, h)

	userID := seedUser(t, h, userSeed{Enabled: true})
	settingsID := seedSettings(t, h)
	storedIdentifier := insertSessionWithoutDeviceID000063(t, h, userID)

	require.NoErrorf(t, h.Migrator.Migrate(ctx, deviceIDAndSessionCap000063), "apply 000063 on %s", dbType())
	assertColumns000063(t, h)

	// 2.
	assert.Emptyf(t, deviceIDOf000063(t, h, storedIdentifier),
		"2. a session stored before the upgrade has an empty device identifier on %s", dbType())
	assert.Equalf(t, 20, sessionCapOf000063(t, h, settingsID),
		"2. an existing installation's cap is 20, as a new one's is, on %s", dbType())

	// 3.
	previousRelease := insertSessionWithoutDeviceID000063(t, h, userID)
	assert.Emptyf(t, deviceIDOf000063(t, h, previousRelease),
		"3. a session the previous release inserts is stored with an empty device identifier on %s", dbType())

	// 4. Write non-default values at 000063 and roll back 000063 -> 000062 before walking to head:
	// the down keeps the rows, and the dropped values return as defaults when Up re-applies 000063.
	_, err := h.SQL.ExecContext(ctx,
		fmt.Sprintf("UPDATE user_sessions SET device_id = %s WHERE session_identifier = %s", seedBindAt(1), seedBindAt(2)),
		deviceID000063, storedIdentifier)
	require.NoError(t, err)
	_, err = h.SQL.ExecContext(ctx,
		fmt.Sprintf("UPDATE settings SET max_user_sessions_per_user = 7 WHERE id = %d", settingsID))
	require.NoError(t, err)

	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeDeviceIDAndSessionCap000063), "roll back 000063 on %s", dbType())
	assert.Equalf(t, 2, count000062(t, h, "user_sessions"), "4. the down keeps the sessions on %s", dbType())
	assert.Equalf(t, 1, count000062(t, h, "settings"), "4. and the settings row on %s", dbType())

	// 5. Walk to head once: re-applies 000063 and lets the ORM round-trip both columns.
	migrateToHead000063(t, h)
	assert.Emptyf(t, deviceIDOf000063(t, h, storedIdentifier),
		"4. the identifier dropped with the column reads empty once it is back on %s", dbType())
	assert.Equalf(t, 20, sessionCapOf000063(t, h, settingsID),
		"4. the cap dropped with the column reads 20 once it is back on %s", dbType())

	written := session000063(userID, deviceID000063)
	require.NoError(t, h.DB.CreateUserSession(ctx, nil, written))
	read, err := h.DB.GetUserSessionByID(ctx, nil, written.ID)
	require.NoError(t, err)
	require.NotNil(t, read)
	assert.Equalf(t, deviceID000063, read.DeviceID, "5. the device identifier round-trips on %s", dbType())

	settings, err := h.DB.GetSettingsByID(ctx, nil, settingsID)
	require.NoError(t, err)
	require.NotNil(t, settings)
	for _, sessionCap := range []int{0, 1000} {
		settings.MaxUserSessionsPerUser = sessionCap
		require.NoError(t, h.DB.UpdateSettings(ctx, nil, settings))
		readSettings, err := h.DB.GetSettingsByID(ctx, nil, settings.ID)
		require.NoError(t, err)
		require.NotNil(t, readSettings)
		assert.Equalf(t, sessionCap, readSettings.MaxUserSessionsPerUser, "5. a cap of %d round-trips on %s", sessionCap, dbType())
	}
}

func migrateToHead000063(t *testing.T, h *isolatedDB) {
	t.Helper()
	if err := h.Migrator.Up(context.Background()); err != nil && !errors.Is(err, migrator.ErrNoChange) {
		require.NoErrorf(t, err, "migrate to head on %s", dbType())
	}
}

func settings000063(sessionCap int) *record.Settings {
	return &record.Settings{
		AppName:                         "Migration 000063",
		Issuer:                          "https://m63.test",
		PasswordPolicy:                  record.PasswordPolicyLow,
		TokenExpirationInSeconds:        300,
		UserSessionIdleTimeoutInSeconds: 7200,
		UserSessionMaxLifetimeInSeconds: 86400,
		MaxUserSessionsPerUser:          sessionCap,
		AESEncryptionKeyLegacy:          []byte{},
		SMTPPasswordEncrypted:           []byte{},
	}
}

func session000063(userID int64, deviceID string) *record.UserSession {
	now := time.Now().UTC().Truncate(time.Microsecond)
	return &record.UserSession{
		SessionIdentifier: fake.UUID(), Started: now, LastAccessed: now, AuthTime: now, PasswordAuthTime: now,
		AuthMethods: "pwd", ACRLevel: record.ACRLevel1, IPAddress: "192.0.2.1", DeviceID: deviceID, UserID: userID,
	}
}

// assertColumns000063 holds the declared shape of both columns: present, NOT NULL, defaulted, and the
// type this engine's migration file spells. The type is compared per dialect because the four files
// deliberately differ.
func assertColumns000063(t *testing.T, h *isolatedDB) {
	t.Helper()

	deviceID := dumpTable(t, h, "user_sessions").column(t, "device_id")
	assert.Falsef(t, deviceID.Nullable, "user_sessions.device_id must be NOT NULL on %s", dbType())
	assert.Truef(t, deviceID.HasDefault, "user_sessions.device_id must carry a default on %s", dbType())
	assert.Equalf(t, deviceIDType000063(), deviceID.Type, "user_sessions.device_id's type on %s", dbType())

	sessionCap := dumpTable(t, h, "settings").column(t, "max_user_sessions_per_user")
	assert.Falsef(t, sessionCap.Nullable, "settings.max_user_sessions_per_user must be NOT NULL on %s", dbType())
	assert.Truef(t, sessionCap.HasDefault, "settings.max_user_sessions_per_user must carry a default on %s", dbType())
	assert.Equalf(t, sessionCapType000063(), sessionCap.Type, "settings.max_user_sessions_per_user's type on %s", dbType())
}

func assertColumnsAbsent000063(t *testing.T, h *isolatedDB) {
	t.Helper()
	_, exists := columnNames000046(dumpTable(t, h, "user_sessions"))["device_id"]
	assert.Falsef(t, exists, "user_sessions.device_id must not exist at 000062 on %s", dbType())
	_, exists = columnNames000046(dumpTable(t, h, "settings"))["max_user_sessions_per_user"]
	assert.Falsef(t, exists, "settings.max_user_sessions_per_user must not exist at 000062 on %s", dbType())
}

// deviceIDType000063 and sessionCapType000063 are the types each engine's 000063 file declares,
// written out rather than derived so that editing one file and forgetting the others fails here.
// 64 characters is a SHA-256 in hex.
func deviceIDType000063() string {
	switch dbType() {
	case data.MySQL:
		return "varchar(64)"
	case data.Postgres:
		return "character varying(64)"
	case data.MSSQL:
		return "nvarchar(64)"
	default:
		return "TEXT"
	}
}

func sessionCapType000063() string {
	switch dbType() {
	case data.MySQL, data.MSSQL:
		return "int"
	case data.Postgres:
		return "integer"
	default:
		return "INTEGER"
	}
}

// insertSessionWithoutDeviceID000063 inserts a session naming every column the previous release
// writes and not device_id, with raw SQL: the Go model always names the column, so only a
// hand-written statement can stand in for that release's insert.
func insertSessionWithoutDeviceID000063(t *testing.T, h *isolatedDB, userID int64) string {
	t.Helper()
	const ts = "'2026-01-01 00:00:00'"
	identifier := fake.UUID()
	_, err := h.SQL.Exec(fmt.Sprintf(`INSERT INTO user_sessions
		(session_identifier, started, last_accessed, auth_methods, acr_level, auth_time, password_auth_time,
		 ip_address, device_name, device_type, device_os, user_agent, user_id)
		VALUES ('%s', %s, %s, 'pwd', 'urn:goiabada:level1', %s, %s, '127.0.0.1', 'device', 'Desktop', 'Linux', '', %d)`,
		identifier, ts, ts, ts, ts, userID))
	require.NoErrorf(t, err, "insert a session naming no device_id on %s", dbType())
	return identifier
}

func deviceIDOf000063(t *testing.T, h *isolatedDB, identifier string) string {
	t.Helper()
	var deviceID string
	q := fmt.Sprintf("SELECT device_id FROM user_sessions WHERE session_identifier = '%s'", identifier)
	require.NoErrorf(t, h.SQL.QueryRow(q).Scan(&deviceID), "read the device_id of session %s on %s", identifier, dbType())
	return deviceID
}

func sessionCapOf000063(t *testing.T, h *isolatedDB, settingsID int64) int {
	t.Helper()
	var sessionCap int
	q := fmt.Sprintf("SELECT max_user_sessions_per_user FROM settings WHERE id = %d", settingsID)
	require.NoErrorf(t, h.SQL.QueryRow(q).Scan(&sessionCap), "read the session cap on %s", dbType())
	return sessionCap
}
