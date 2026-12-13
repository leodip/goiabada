package datatests

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/data/schemadump"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The two versions migration 000110 sits between. Literals: nothing in production code names this
// number.
const (
	beforeRememberBrowserPolicy000110 = 109
	rememberBrowserPolicy000110       = 110
)

// TestMigration000110_RememberBrowserPolicy exercises the migration that stores the deployment's
// remembered-browser policy on settings and each client's opt-in on clients (#1168 decision 2),
// against a REAL engine of the configured dialect.
//
// The properties:
//
//  1. settings.remember_browser_enabled, settings.remember_browser_lifetime_days, and
//     clients.allow_remembered_browser do not exist at 000109; at 000110 they are added as
//     NOT NULL with defaults true, 30, and false respectively, and nothing else on either table
//     moves.
//  2. Populated rows that predate the migration backfill to enabled=true, lifetime_days=30 on
//     settings, and allow_remembered_browser=false on every existing client, including the admin
//     console.
//  3. Rolling-upgrade writers omitting the new columns stay safe: an old settings insert defaults
//     to true/30, an old client insert defaults to false, and old updates naming none of the new
//     columns preserve stored nondefault values.
//  4. Stepping down to 000109 removes only the three columns while preserving unrelated rows and
//     columns; re-applying 000110 restores defaults (true/30 on settings, false on every existing
//     client including previously opted-in ones) while preserving unrelated columns.
//  5. At head, nondefault values (including a zero lifetime, proving no database range constraint
//     blocks low-level writers) round-trip through CreateSettings, UpdateSettings, CreateClient,
//     and UpdateClient.
//
// Run per dialect via: ./run-tests.sh --type data --db <sqlite|mysql|postgres|mssql>
//
//	--run TestMigration000110_RememberBrowserPolicy
func TestMigration000110_RememberBrowserPolicy(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newIsolatedDB(t)

	// 1. Migrate to 000109 from empty and confirm all three columns are absent.
	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeRememberBrowserPolicy000110),
		"migrate to 000109 on %s", dbType())
	beforeSettings := dumpTable(t, h, "settings")
	beforeClients := dumpTable(t, h, "clients")
	assertColumnsAbsent000110(t, h)

	// Seed populated rows directly via SQL at 000109 (#510): settings, the admin console client,
	// an ordinary confidential client, and a public client.
	random := fake.LetterN(6)
	settingsID := seedSettings(t, h)
	_, err := h.SQL.Exec(fmt.Sprintf("UPDATE settings SET app_name = 'Upgraded App' WHERE id = %d", settingsID))
	require.NoErrorf(t, err, "set marker app_name before 000110 on %s", dbType())

	consoleID := seedClient(t, h, builtin.AdminConsoleClientIdentifier)
	confID := seedClient(t, h, "ordinary_conf_"+random)
	pubID := seedClient(t, h, "ordinary_pub_"+random)
	_, err = h.SQL.Exec(fmt.Sprintf("UPDATE clients SET is_public = %s, description = 'Public App' WHERE id = %d",
		boolLiteral000110(true), pubID))
	require.NoErrorf(t, err, "mark public client before 000110 on %s", dbType())

	// 2. Apply 000110 and verify schema shape and backfilled values.
	require.NoErrorf(t, h.Migrator.Migrate(ctx, rememberBrowserPolicy000110),
		"apply 000110 on %s", dbType())
	assertShape000110(t, h, beforeSettings, beforeClients)

	enabled, lifetimeDays := readSettingsRememberBrowser000110(t, h, settingsID)
	assert.Truef(t, enabled, "2. upgraded settings row defaults remember_browser_enabled to true on %s", dbType())
	assert.Equalf(t, 30, lifetimeDays, "2. upgraded settings row defaults remember_browser_lifetime_days to 30 on %s", dbType())

	for _, tc := range []struct {
		name string
		id   int64
	}{
		{"admin console client", consoleID},
		{"ordinary confidential client", confID},
		{"ordinary public client", pubID},
	} {
		assert.Falsef(t, readClientAllowRememberedBrowser000110(t, h, tc.id),
			"2. upgraded %s must start with allow_remembered_browser=false on %s", tc.name, dbType())
	}

	// 3. Old writers omitting the new columns: inserts take the safe defaults, updates preserve
	// stored nondefault values.
	oldSettingsID := seedSettings(t, h)
	oldEnabled, oldDays := readSettingsRememberBrowser000110(t, h, oldSettingsID)
	assert.Truef(t, oldEnabled, "3. old settings insert defaults remember_browser_enabled to true on %s", dbType())
	assert.Equalf(t, 30, oldDays, "3. old settings insert defaults remember_browser_lifetime_days to 30 on %s", dbType())

	oldClientID := seedClient(t, h, "old_writer_"+random)
	assert.Falsef(t, readClientAllowRememberedBrowser000110(t, h, oldClientID),
		"3. old client insert defaults allow_remembered_browser to false on %s", dbType())

	_, err = h.SQL.Exec(fmt.Sprintf(
		"UPDATE settings SET remember_browser_enabled = %s, remember_browser_lifetime_days = 14 WHERE id = %d",
		boolLiteral000110(false), settingsID))
	require.NoErrorf(t, err, "store nondefault settings policy on %s", dbType())
	_, err = h.SQL.Exec(fmt.Sprintf("UPDATE settings SET app_name = 'Old Writer Update' WHERE id = %d", settingsID))
	require.NoErrorf(t, err, "run old settings update omitting new columns on %s", dbType())
	enabled, lifetimeDays = readSettingsRememberBrowser000110(t, h, settingsID)
	assert.Falsef(t, enabled, "3. old settings update preserves remember_browser_enabled on %s", dbType())
	assert.Equalf(t, 14, lifetimeDays, "3. old settings update preserves remember_browser_lifetime_days on %s", dbType())

	_, err = h.SQL.Exec(fmt.Sprintf(
		"UPDATE clients SET allow_remembered_browser = %s WHERE id = %d",
		boolLiteral000110(true), consoleID))
	require.NoErrorf(t, err, "opt console client in before old update on %s", dbType())
	_, err = h.SQL.Exec(fmt.Sprintf(
		"UPDATE clients SET description = 'Console Updated By Old Writer' WHERE id = %d", consoleID))
	require.NoErrorf(t, err, "run old client update omitting allow_remembered_browser on %s", dbType())
	assert.Truef(t, readClientAllowRememberedBrowser000110(t, h, consoleID),
		"3. old client update preserves allow_remembered_browser on %s", dbType())

	// 4. Down to 000109 removes only the three columns and preserves unrelated rows/columns;
	// re-applying 000110 resets policy choices to defaults while keeping unrelated data.
	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeRememberBrowserPolicy000110),
		"roll back 000110 to 000109 on %s", dbType())
	assertColumnsAbsent000110(t, h)

	var appName, consoleDesc, pubDesc string
	require.NoError(t, h.SQL.QueryRow(fmt.Sprintf("SELECT app_name FROM settings WHERE id = %d", settingsID)).Scan(&appName))
	assert.Equal(t, "Old Writer Update", appName)
	require.NoError(t, h.SQL.QueryRow(fmt.Sprintf("SELECT description FROM clients WHERE id = %d", consoleID)).Scan(&consoleDesc))
	assert.Equal(t, "Console Updated By Old Writer", consoleDesc)
	require.NoError(t, h.SQL.QueryRow(fmt.Sprintf("SELECT description FROM clients WHERE id = %d", pubID)).Scan(&pubDesc))
	assert.Equal(t, "Public App", pubDesc)

	require.NoErrorf(t, h.Migrator.Migrate(ctx, rememberBrowserPolicy000110),
		"re-apply 000110 on %s", dbType())
	assertShape000110(t, h, beforeSettings, beforeClients)

	enabled, lifetimeDays = readSettingsRememberBrowser000110(t, h, settingsID)
	assert.Truef(t, enabled, "4. re-upgrade resets settings remember_browser_enabled to true on %s", dbType())
	assert.Equalf(t, 30, lifetimeDays, "4. re-upgrade resets settings remember_browser_lifetime_days to 30 on %s", dbType())
	for _, id := range []int64{consoleID, confID, pubID, oldClientID} {
		assert.Falsef(t, readClientAllowRememberedBrowser000110(t, h, id),
			"4. re-upgrade resets client %d allow_remembered_browser to false on %s", id, dbType())
	}
	require.NoError(t, h.SQL.QueryRow(fmt.Sprintf("SELECT app_name FROM settings WHERE id = %d", settingsID)).Scan(&appName))
	assert.Equal(t, "Old Writer Update", appName)
	require.NoError(t, h.SQL.QueryRow(fmt.Sprintf("SELECT description FROM clients WHERE id = %d", consoleID)).Scan(&consoleDesc))
	assert.Equal(t, "Console Updated By Old Writer", consoleDesc)

	// 5. At head, nondefault values round-trip through the data layer (settings and clients),
	// including a zero lifetime so low-level writers are never blocked by a DB range constraint.
	migrateToHead000063(t, h)

	storedSettings, err := h.DB.GetSettingsByID(ctx, nil, settingsID)
	require.NoError(t, err)
	require.NotNil(t, storedSettings)
	assert.True(t, storedSettings.RememberBrowserEnabled)
	assert.Equal(t, 30, storedSettings.RememberBrowserLifetimeDays)

	for _, tc := range []struct {
		enabled bool
		days    int
	}{
		{false, 14},
		{false, 0},
		{true, 90},
	} {
		storedSettings.RememberBrowserEnabled = tc.enabled
		storedSettings.RememberBrowserLifetimeDays = tc.days
		require.NoErrorf(t, h.DB.UpdateSettings(ctx, nil, storedSettings),
			"5. update settings (%v, %d) on %s", tc.enabled, tc.days, dbType())

		read, readErr := h.DB.GetSettingsByID(ctx, nil, settingsID)
		require.NoError(t, readErr)
		require.NotNil(t, read)
		assert.Equalf(t, tc.enabled, read.RememberBrowserEnabled, "5. remember_browser_enabled round-trips on %s", dbType())
		assert.Equalf(t, tc.days, read.RememberBrowserLifetimeDays, "5. remember_browser_lifetime_days round-trips on %s", dbType())
	}

	createdSettings := &record.Settings{
		AppName:                     "Created Nondefault",
		Issuer:                      "https://created.test",
		AESEncryptionKeyLegacy:      []byte{},
		RememberBrowserEnabled:      false,
		RememberBrowserLifetimeDays: 7,
	}
	require.NoError(t, h.DB.CreateSettings(ctx, nil, createdSettings))
	readCreatedSettings, err := h.DB.GetSettingsByID(ctx, nil, createdSettings.ID)
	require.NoError(t, err)
	require.NotNil(t, readCreatedSettings)
	assert.False(t, readCreatedSettings.RememberBrowserEnabled)
	assert.Equal(t, 7, readCreatedSettings.RememberBrowserLifetimeDays)

	createdClient := &record.Client{
		ClientIdentifier:                        "created_allow_" + random,
		Enabled:                                 true,
		AuthorizationCodeEnabled:                true,
		DefaultACRLevel:                         record.ACRLevel2Optional,
		IncludeOpenIDConnectClaimsInAccessToken: record.ThreeStateSettingDefault.String(),
		IncludeOpenIDConnectClaimsInIDToken:     record.ThreeStateSettingDefault.String(),
		AllowRememberedBrowser:                  true,
	}
	require.NoError(t, h.DB.CreateClient(ctx, nil, createdClient))
	readClient, err := h.DB.GetClientByID(ctx, nil, createdClient.ID)
	require.NoError(t, err)
	require.NotNil(t, readClient)
	assert.Truef(t, readClient.AllowRememberedBrowser, "5. CreateClient writes allow_remembered_browser=true on %s", dbType())

	readClient.AllowRememberedBrowser = false
	require.NoError(t, h.DB.UpdateClient(ctx, nil, readClient))
	readAfterFalse, err := h.DB.GetClientByID(ctx, nil, createdClient.ID)
	require.NoError(t, err)
	assert.Falsef(t, readAfterFalse.AllowRememberedBrowser, "5. UpdateClient writes allow_remembered_browser=false on %s", dbType())

	readAfterFalse.AllowRememberedBrowser = true
	require.NoError(t, h.DB.UpdateClient(ctx, nil, readAfterFalse))
	readAfterTrue, err := h.DB.GetClientByClientIdentifier(ctx, nil, createdClient.ClientIdentifier)
	require.NoError(t, err)
	assert.Truef(t, readAfterTrue.AllowRememberedBrowser, "5. UpdateClient writes allow_remembered_browser=true on %s", dbType())
}

func assertColumnsAbsent000110(t *testing.T, h *isolatedDB) {
	t.Helper()
	settingsCols := columnNames000046(dumpTable(t, h, "settings"))
	for _, colName := range []string{"remember_browser_enabled", "remember_browser_lifetime_days"} {
		_, exists := settingsCols[colName]
		assert.Falsef(t, exists, "settings.%s must not exist at 000109 on %s", colName, dbType())
	}
	clientCols := columnNames000046(dumpTable(t, h, "clients"))
	_, exists := clientCols["allow_remembered_browser"]
	assert.Falsef(t, exists, "clients.allow_remembered_browser must not exist at 000109 on %s", dbType())
}

func assertShape000110(t *testing.T, h *isolatedDB, beforeSettings, beforeClients tableShape) {
	t.Helper()

	afterSettings := schemadump.TableShape(dumpTable(t, h, "settings"))
	enabledCol, ok := afterSettings.Column("remember_browser_enabled")
	require.Truef(t, ok, "settings.remember_browser_enabled must exist on %s", dbType())
	assert.Falsef(t, enabledCol.Nullable, "settings.remember_browser_enabled must be NOT NULL on %s", dbType())
	assert.Truef(t, enabledCol.HasDefault, "settings.remember_browser_enabled must carry a default on %s", dbType())
	assert.Equalf(t, boolType000110(), enabledCol.Type, "settings.remember_browser_enabled type on %s", dbType())

	daysCol, ok := afterSettings.Column("remember_browser_lifetime_days")
	require.Truef(t, ok, "settings.remember_browser_lifetime_days must exist on %s", dbType())
	assert.Falsef(t, daysCol.Nullable, "settings.remember_browser_lifetime_days must be NOT NULL on %s", dbType())
	assert.Truef(t, daysCol.HasDefault, "settings.remember_browser_lifetime_days must carry a default on %s", dbType())
	assert.Equalf(t, intType000110(), daysCol.Type, "settings.remember_browser_lifetime_days type on %s", dbType())

	settingsWithoutAdded := afterSettings
	settingsWithoutAdded.Columns = slices.DeleteFunc(slices.Clone(afterSettings.Columns), func(c schemadump.ColumnShape) bool {
		return c.Name == "remember_browser_enabled" || c.Name == "remember_browser_lifetime_days"
	})
	assert.Equalf(t, schemadump.TableShape(beforeSettings), settingsWithoutAdded,
		"000110 must add only the two columns to settings on %s", dbType())

	afterClients := schemadump.TableShape(dumpTable(t, h, "clients"))
	allowCol, ok := afterClients.Column("allow_remembered_browser")
	require.Truef(t, ok, "clients.allow_remembered_browser must exist on %s", dbType())
	assert.Falsef(t, allowCol.Nullable, "clients.allow_remembered_browser must be NOT NULL on %s", dbType())
	assert.Truef(t, allowCol.HasDefault, "clients.allow_remembered_browser must carry a default on %s", dbType())
	assert.Equalf(t, boolType000110(), allowCol.Type, "clients.allow_remembered_browser type on %s", dbType())

	clientsWithoutAdded := afterClients
	clientsWithoutAdded.Columns = slices.DeleteFunc(slices.Clone(afterClients.Columns), func(c schemadump.ColumnShape) bool {
		return c.Name == "allow_remembered_browser"
	})
	assert.Equalf(t, schemadump.TableShape(beforeClients), clientsWithoutAdded,
		"000110 must add only allow_remembered_browser to clients on %s", dbType())
}

func boolType000110() string {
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

func intType000110() string {
	switch dbType() {
	case data.MySQL, data.MSSQL:
		return "int"
	case data.Postgres:
		return "integer"
	default:
		return "INTEGER"
	}
}

func boolLiteral000110(b bool) string {
	if dbType() == data.Postgres {
		return fmt.Sprint(b)
	}
	if b {
		return "1"
	}
	return "0"
}

func readSettingsRememberBrowser000110(t *testing.T, h *isolatedDB, settingsID int64) (bool, int) {
	t.Helper()
	var enabled bool
	var days int
	q := fmt.Sprintf("SELECT remember_browser_enabled, remember_browser_lifetime_days FROM settings WHERE id = %d", settingsID)
	require.NoErrorf(t, h.SQL.QueryRow(q).Scan(&enabled, &days), "read settings remember-browser columns on %s", dbType())
	return enabled, days
}

func readClientAllowRememberedBrowser000110(t *testing.T, h *isolatedDB, clientID int64) bool {
	t.Helper()
	var allow bool
	q := fmt.Sprintf("SELECT allow_remembered_browser FROM clients WHERE id = %d", clientID)
	require.NoErrorf(t, h.SQL.QueryRow(q).Scan(&allow), "read clients.allow_remembered_browser on %s", dbType())
	return allow
}
