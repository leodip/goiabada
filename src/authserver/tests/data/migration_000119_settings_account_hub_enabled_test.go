package datatests

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data/schemadump"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	beforeAccountHub000119 = 118
	accountHub000119       = 119
)

// TestMigration000119_SettingsAccountHubEnabled verifies migration 000119 across all four engines:
// column absent at 000118, added NOT NULL DEFAULT true at 000119, pre-existing rows backfill true,
// old-writer updates preserve stored false, down/up rollback works cleanly, and head CRUD round-trips.
func TestMigration000119_SettingsAccountHubEnabled(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newIsolatedDB(t)

	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeAccountHub000119),
		"migrate to 000118 on %s", dbType())
	beforeSettings := dumpTable(t, h, "settings")
	_, exists := columnNames000046(beforeSettings)["account_hub_enabled"]
	assert.Falsef(t, exists, "settings.account_hub_enabled must not exist at 000118 on %s", dbType())

	settingsID := seedSettings(t, h)
	_, err := h.SQL.Exec(fmt.Sprintf("UPDATE settings SET app_name = 'Hub Upgraded' WHERE id = %d", settingsID))
	require.NoErrorf(t, err, "set marker app_name before 000119 on %s", dbType())

	require.NoErrorf(t, h.Migrator.Migrate(ctx, accountHub000119),
		"apply 000119 on %s", dbType())

	afterSettings := schemadump.TableShape(dumpTable(t, h, "settings"))
	col, ok := afterSettings.Column("account_hub_enabled")
	require.Truef(t, ok, "settings.account_hub_enabled must exist on %s", dbType())
	assert.Falsef(t, col.Nullable, "settings.account_hub_enabled must be NOT NULL on %s", dbType())
	assert.Truef(t, col.HasDefault, "settings.account_hub_enabled must carry a default on %s", dbType())
	assert.Equalf(t, boolType000110(), col.Type, "settings.account_hub_enabled type on %s", dbType())

	withoutAdded := afterSettings
	withoutAdded.Columns = slices.DeleteFunc(slices.Clone(afterSettings.Columns), func(c schemadump.ColumnShape) bool {
		return c.Name == "account_hub_enabled"
	})
	assert.Equalf(t, schemadump.TableShape(beforeSettings), withoutAdded,
		"000119 must add only account_hub_enabled to settings on %s", dbType())

	assert.Truef(t, readAccountHubEnabled000119(t, h, settingsID),
		"upgraded settings row defaults account_hub_enabled to true on %s", dbType())

	// Old-writer insert defaults to true; old-writer update preserves stored false.
	oldSettingsID := seedSettings(t, h)
	assert.Truef(t, readAccountHubEnabled000119(t, h, oldSettingsID),
		"old settings insert defaults account_hub_enabled to true on %s", dbType())

	_, err = h.SQL.Exec(fmt.Sprintf("UPDATE settings SET account_hub_enabled = %s WHERE id = %d",
		boolLiteral000110(false), settingsID))
	require.NoError(t, err)
	_, err = h.SQL.Exec(fmt.Sprintf("UPDATE settings SET app_name = 'Old Writer Preserved' WHERE id = %d", settingsID))
	require.NoError(t, err)
	assert.Falsef(t, readAccountHubEnabled000119(t, h, settingsID),
		"old settings update preserves account_hub_enabled=false on %s", dbType())

	// Roll back to 000118 and re-apply 000119.
	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeAccountHub000119),
		"roll back 000119 to 000118 on %s", dbType())
	_, exists = columnNames000046(dumpTable(t, h, "settings"))["account_hub_enabled"]
	assert.Falsef(t, exists, "settings.account_hub_enabled must be dropped after rollback on %s", dbType())

	require.NoErrorf(t, h.Migrator.Migrate(ctx, accountHub000119),
		"re-apply 000119 on %s", dbType())
	assert.Truef(t, readAccountHubEnabled000119(t, h, settingsID),
		"re-applied 000119 restores default true on %s", dbType())

	// At head, round-trip true/false via UpdateSettings and CreateSettings.
	migrateToHead000063(t, h)

	stored, err := h.DB.GetSettingsByID(ctx, nil, settingsID)
	require.NoError(t, err)
	require.NotNil(t, stored)
	assert.True(t, stored.AccountHubEnabled)

	for _, want := range []bool{false, true} {
		stored.AccountHubEnabled = want
		require.NoError(t, h.DB.UpdateSettings(ctx, nil, stored))
		read, readErr := h.DB.GetSettingsByID(ctx, nil, settingsID)
		require.NoError(t, readErr)
		assert.Equal(t, want, read.AccountHubEnabled)
	}

	created := &record.Settings{
		AppName:                "Hub Disabled Created",
		Issuer:                 "https://hub-created.test",
		AESEncryptionKeyLegacy: []byte{},
		AccountHubEnabled:      false,
	}
	require.NoError(t, h.DB.CreateSettings(ctx, nil, created))
	readCreated, err := h.DB.GetSettingsByID(ctx, nil, created.ID)
	require.NoError(t, err)
	assert.False(t, readCreated.AccountHubEnabled)
}

func readAccountHubEnabled000119(t *testing.T, h *isolatedDB, settingsID int64) bool {
	t.Helper()
	var enabled bool
	require.NoErrorf(t, h.SQL.QueryRow(fmt.Sprintf("SELECT account_hub_enabled FROM settings WHERE id = %d", settingsID)).Scan(&enabled),
		"read settings.account_hub_enabled on %s", dbType())
	return enabled
}
