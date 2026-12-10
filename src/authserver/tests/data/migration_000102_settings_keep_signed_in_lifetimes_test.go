package datatests

import (
	"context"
	"fmt"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The two versions migration 000102 sits between. Literals, as for 000081: nothing in production
// code names this number.
const (
	beforeKeepSignedInLifetimes000102 = 101
	keepSignedInLifetimes000102       = 102
)

// TestMigration000102_SettingsKeepSignedInLifetimes exercises the migration that stores the kept
// session idle timeout and maximum lifetime on the settings row (#1107 decision 4), against a REAL
// engine of the configured dialect.
//
// The properties:
//
//  1. settings.keep_signed_in_idle_timeout_in_seconds and settings.keep_signed_in_max_lifetime_in_seconds
//     do not exist at 000101; at 000102 both are NOT NULL with a default, declared as this engine's
//     file spells them.
//  2. An existing settings row takes its own idle timeout and maximum lifetime, not the seed's
//     defaults, so an upgrade changes nothing for existing deployments.
//  3. A settings save the previous release makes during a rolling upgrade, naming neither column,
//     leaves both as stored.
//  4. Rolling back 000102 before walking to head keeps the settings row, and the dropped values
//     return equal to the row's regular lifetimes once 000102 applies again on the way to head.
//     That the down restores the catalog shape is held by TestMigrationChain_EveryDownRestoresTheCatalog.
//
// Run per dialect via: ./run-tests.sh --type data --db <sqlite|mysql|postgres|mssql>
//
//	--run TestMigration000102_SettingsKeepSignedInLifetimes
func TestMigration000102_SettingsKeepSignedInLifetimes(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newIsolatedDB(t)

	// 1. Migrate straight to 000101 and seed a row with custom regular lifetimes (distinct from
	// both the regular defaults 7200/86400 and the kept defaults 604800/2592000) so the backfill
	// must copy the row's own values.
	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeKeepSignedInLifetimes000102), "migrate to 000101 on %s", dbType())
	assertColumnsAbsent000102(t, h)
	settingsID := seedSettings(t, h)
	_, err := h.SQL.Exec(fmt.Sprintf(
		"UPDATE settings SET user_session_idle_timeout_in_seconds = 1800, user_session_max_lifetime_in_seconds = 14400 WHERE id = %d",
		settingsID))
	require.NoErrorf(t, err, "set custom regular lifetimes before 000102 on %s", dbType())

	require.NoErrorf(t, h.Migrator.Migrate(ctx, keepSignedInLifetimes000102), "apply 000102 on %s", dbType())
	assertColumns000102(t, h)

	// 2. An upgraded row takes its own regular lifetimes.
	idle, maxLife := keptLifetimesOf000102(t, h, settingsID)
	assert.Equalf(t, 1800, idle, "2. an existing row takes its own idle timeout on %s", dbType())
	assert.Equalf(t, 14400, maxLife, "2. an existing row takes its own maximum lifetime on %s", dbType())

	// 3. A rolling-upgrade save naming neither column leaves both as stored.
	_, err = h.SQL.Exec(fmt.Sprintf(
		"UPDATE settings SET keep_signed_in_idle_timeout_in_seconds = 604800, keep_signed_in_max_lifetime_in_seconds = 2592000 WHERE id = %d",
		settingsID))
	require.NoErrorf(t, err, "store kept lifetimes on %s", dbType())
	_, err = h.SQL.Exec(fmt.Sprintf("UPDATE settings SET app_name = 'Previous release' WHERE id = %d", settingsID))
	require.NoErrorf(t, err, "save settings as the previous release does on %s", dbType())
	idle, maxLife = keptLifetimesOf000102(t, h, settingsID)
	assert.Equalf(t, 604800, idle, "3. a save naming no kept idle timeout leaves it as stored on %s", dbType())
	assert.Equalf(t, 2592000, maxLife, "3. a save naming no kept max lifetime leaves it as stored on %s", dbType())

	// 4. Roll back 000102 -> 000101 before walking to head: the down keeps the settings row, and
	// re-applying 000102 copies the row's regular lifetimes again.
	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeKeepSignedInLifetimes000102), "roll back 000102 on %s", dbType())
	assert.Equalf(t, 1, count000062(t, h, "settings"), "4. the down keeps the settings row on %s", dbType())
	assertColumnsAbsent000102(t, h)

	migrateToHead000063(t, h)
	idle, maxLife = keptLifetimesOf000102(t, h, settingsID)
	assert.Equalf(t, 1800, idle, "4. re-applying 000102 copies the regular idle timeout again on %s", dbType())
	assert.Equalf(t, 14400, maxLife, "4. re-applying 000102 copies the regular maximum lifetime again on %s", dbType())

	// 5. At head both columns round-trip through the data layer.
	stored, err := h.DB.GetSettingsByID(ctx, nil, settingsID)
	require.NoError(t, err)
	require.NotNil(t, stored)
	assert.Equal(t, 1800, stored.KeepSignedInIdleTimeoutInSeconds)
	assert.Equal(t, 14400, stored.KeepSignedInMaxLifetimeInSeconds)

	stored.KeepSignedInIdleTimeoutInSeconds = 604800
	stored.KeepSignedInMaxLifetimeInSeconds = 2592000
	require.NoError(t, h.DB.UpdateSettings(ctx, nil, stored))

	read, err := h.DB.GetSettingsByID(ctx, nil, settingsID)
	require.NoError(t, err)
	require.NotNil(t, read)
	assert.Equalf(t, 604800, read.KeepSignedInIdleTimeoutInSeconds, "5. kept idle timeout round-trips on %s", dbType())
	assert.Equalf(t, 2592000, read.KeepSignedInMaxLifetimeInSeconds, "5. kept max lifetime round-trips on %s", dbType())
}

func assertColumns000102(t *testing.T, h *isolatedDB) {
	t.Helper()
	table := dumpTable(t, h, "settings")
	for _, colName := range []string{"keep_signed_in_idle_timeout_in_seconds", "keep_signed_in_max_lifetime_in_seconds"} {
		col := table.column(t, colName)
		assert.Falsef(t, col.Nullable, "settings.%s must be NOT NULL on %s", colName, dbType())
		assert.Truef(t, col.HasDefault, "settings.%s must carry a default on %s", colName, dbType())
		assert.Equalf(t, keptLifetimeType000102(), col.Type, "settings.%s's type on %s", colName, dbType())
	}
}

func assertColumnsAbsent000102(t *testing.T, h *isolatedDB) {
	t.Helper()
	cols := columnNames000046(dumpTable(t, h, "settings"))
	for _, colName := range []string{"keep_signed_in_idle_timeout_in_seconds", "keep_signed_in_max_lifetime_in_seconds"} {
		_, exists := cols[colName]
		assert.Falsef(t, exists, "settings.%s must not exist at 000101 on %s", colName, dbType())
	}
}

func keptLifetimeType000102() string {
	switch dbType() {
	case data.MySQL, data.MSSQL:
		return "int"
	case data.Postgres:
		return "integer"
	default:
		return "INTEGER"
	}
}

func keptLifetimesOf000102(t *testing.T, h *isolatedDB, settingsID int64) (int, int) {
	t.Helper()
	var idle, maxLife int
	q := fmt.Sprintf("SELECT keep_signed_in_idle_timeout_in_seconds, keep_signed_in_max_lifetime_in_seconds FROM settings WHERE id = %d", settingsID)
	require.NoErrorf(t, h.SQL.QueryRow(q).Scan(&idle, &maxLife), "read kept lifetimes on %s", dbType())
	return idle, maxLife
}
