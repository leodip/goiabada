package datatests

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/data/schemadump"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	beforeSignInMethodsPolicy000114 = 113
	signInMethodsPolicy000114       = 114
)

// TestMigration000114_SignInMethodsPolicy exercises migration 000114 across all four engines:
//
//  1. settings.sign_in_methods_level_1 and settings.sign_in_methods_level_2 do not exist at 000113;
//     at 000114 both are added as NOT NULL unbounded text columns defaulting to `["pwd"]` and
//     `["otp"]`, and nothing else on settings changes.
//  2. Populated rows that predate 000114 backfill to `["pwd"]` and `["otp"]`.
//  3. Old writers omitting the new columns stay safe: inserts take defaults and updates preserve
//     stored nondefault/raw values byte for byte.
//  4. Stepping down to 000113 drops only those two columns while preserving unrelated data;
//     re-applying 000114 restores defaults while keeping unrelated columns intact.
//  5. At head, ordered lists and arbitrary/malformed bytes round-trip through CreateSettings and
//     UpdateSettings, and an unrelated settings-section save under AcquireSettingsRow preserves
//     both columns byte for byte.
func TestMigration000114_SignInMethodsPolicy(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newIsolatedDB(t)

	// 1. Migrate to 000113 from empty and confirm both columns are absent.
	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeSignInMethodsPolicy000114),
		"migrate to 000113 on %s", dbType())
	beforeSettings := dumpTable(t, h, "settings")
	assertColumnsAbsent000114(t, h)

	settingsID := seedSettings(t, h)
	_, err := h.SQL.Exec(fmt.Sprintf("UPDATE settings SET app_name = 'Upgraded App' WHERE id = %d", settingsID))
	require.NoErrorf(t, err, "set marker app_name before 000114 on %s", dbType())

	// 2. Apply 000114 and verify schema shape and backfilled defaults.
	require.NoErrorf(t, h.Migrator.Migrate(ctx, signInMethodsPolicy000114),
		"apply 000114 on %s", dbType())
	assertShape000114(t, h, beforeSettings)

	level1, level2 := readSettingsSignInMethods000114(t, h, settingsID)
	assert.Equalf(t, `["pwd"]`, level1, "2. upgraded settings row backfills sign_in_methods_level_1 on %s", dbType())
	assert.Equalf(t, `["otp"]`, level2, "2. upgraded settings row backfills sign_in_methods_level_2 on %s", dbType())

	// 3. Old writers omitting the new columns: inserts take defaults and updates preserve bytes.
	oldSettingsID := seedSettings(t, h)
	oldL1, oldL2 := readSettingsSignInMethods000114(t, h, oldSettingsID)
	assert.Equalf(t, `["pwd"]`, oldL1, "3. old settings insert defaults sign_in_methods_level_1 on %s", dbType())
	assert.Equalf(t, `["otp"]`, oldL2, "3. old settings insert defaults sign_in_methods_level_2 on %s", dbType())

	customRawL1 := ` [ "passkey" , "pwd" ] `
	customRawL2 := `not-json-preserve-me`
	_, err = h.SQL.Exec(fmt.Sprintf(
		"UPDATE settings SET sign_in_methods_level_1 = '%s', sign_in_methods_level_2 = '%s' WHERE id = %d",
		customRawL1, customRawL2, settingsID))
	require.NoErrorf(t, err, "store nondefault sign-in methods bytes on %s", dbType())

	_, err = h.SQL.Exec(fmt.Sprintf("UPDATE settings SET app_name = 'Old Writer Update' WHERE id = %d", settingsID))
	require.NoErrorf(t, err, "run old settings update omitting new columns on %s", dbType())

	level1, level2 = readSettingsSignInMethods000114(t, h, settingsID)
	assert.Equalf(t, customRawL1, level1, "3. old settings update preserves sign_in_methods_level_1 byte for byte on %s", dbType())
	assert.Equalf(t, customRawL2, level2, "3. old settings update preserves sign_in_methods_level_2 byte for byte on %s", dbType())

	// 4. Down to 000113 drops only the two columns while preserving unrelated data; re-up restores defaults.
	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeSignInMethodsPolicy000114),
		"roll back 000114 to 000113 on %s", dbType())
	assertColumnsAbsent000114(t, h)

	var appName string
	require.NoError(t, h.SQL.QueryRow(fmt.Sprintf("SELECT app_name FROM settings WHERE id = %d", settingsID)).Scan(&appName))
	assert.Equal(t, "Old Writer Update", appName)

	require.NoErrorf(t, h.Migrator.Migrate(ctx, signInMethodsPolicy000114),
		"re-apply 000114 on %s", dbType())
	assertShape000114(t, h, beforeSettings)

	level1, level2 = readSettingsSignInMethods000114(t, h, settingsID)
	assert.Equalf(t, `["pwd"]`, level1, "4. re-upgrade resets sign_in_methods_level_1 to default on %s", dbType())
	assert.Equalf(t, `["otp"]`, level2, "4. re-upgrade resets sign_in_methods_level_2 to default on %s", dbType())
	require.NoError(t, h.SQL.QueryRow(fmt.Sprintf("SELECT app_name FROM settings WHERE id = %d", settingsID)).Scan(&appName))
	assert.Equal(t, "Old Writer Update", appName)

	// 5. At head, ordered lists and raw/malformed values round-trip through whole-row persistence,
	// and an unrelated locked settings-section save preserves both columns byte for byte.
	migrateToHead000063(t, h)

	stored, err := h.DB.GetSettingsByID(ctx, nil, settingsID)
	require.NoError(t, err)
	require.NotNil(t, stored)
	assert.Equal(t, `["pwd"]`, stored.SignInMethodsLevel1)
	assert.Equal(t, `["otp"]`, stored.SignInMethodsLevel2)

	for _, tc := range []struct {
		l1 string
		l2 string
	}{
		{`["passkey","pwd"]`, `["webauthn","otp"]`},
		{` [ "pwd" , "unknown" ] `, `not valid json`},
		{`[]`, `[]`},
		{`["pwd"]`, `["otp"]`},
	} {
		stored.SignInMethodsLevel1 = tc.l1
		stored.SignInMethodsLevel2 = tc.l2
		require.NoErrorf(t, h.DB.UpdateSettings(ctx, nil, stored),
			"5. update settings (%q, %q) on %s", tc.l1, tc.l2, dbType())

		read, readErr := h.DB.GetSettingsByID(ctx, nil, settingsID)
		require.NoError(t, readErr)
		require.NotNil(t, read)
		assert.Equalf(t, tc.l1, read.SignInMethodsLevel1, "5. sign_in_methods_level_1 round-trips byte for byte on %s", dbType())
		assert.Equalf(t, tc.l2, read.SignInMethodsLevel2, "5. sign_in_methods_level_2 round-trips byte for byte on %s", dbType())
	}

	// Store intentionally formatted + malformed bytes, then perform an unrelated locked section save.
	stored.SignInMethodsLevel1 = " [ \"pwd\" ] "
	stored.SignInMethodsLevel2 = "malformed-untouched"
	require.NoError(t, h.DB.UpdateSettings(ctx, nil, stored))

	require.NoError(t, h.DB.RunInTransaction(ctx, func(tx *sql.Tx) error {
		if acquireErr := h.DB.AcquireSettingsRow(ctx, tx, settingsID); acquireErr != nil {
			return acquireErr
		}
		locked, getErr := h.DB.GetSettingsByID(ctx, tx, settingsID)
		if getErr != nil {
			return getErr
		}
		locked.AppName = "Unrelated Section Save"
		return h.DB.UpdateSettings(ctx, tx, locked)
	}))

	afterUnrelated, err := h.DB.GetSettingsByID(ctx, nil, settingsID)
	require.NoError(t, err)
	require.NotNil(t, afterUnrelated)
	assert.Equal(t, "Unrelated Section Save", afterUnrelated.AppName)
	assert.Equalf(t, " [ \"pwd\" ] ", afterUnrelated.SignInMethodsLevel1,
		"5. unrelated section save preserves sign_in_methods_level_1 byte for byte on %s", dbType())
	assert.Equalf(t, "malformed-untouched", afterUnrelated.SignInMethodsLevel2,
		"5. unrelated section save preserves sign_in_methods_level_2 byte for byte on %s", dbType())

	created := &record.Settings{
		AppName:                "Created Ordered",
		Issuer:                 "https://created-methods.test",
		AESEncryptionKeyLegacy: []byte{},
		SignInMethodsLevel1:    `["passkey","pwd"]`,
		SignInMethodsLevel2:    `["otp","webauthn"]`,
	}
	require.NoError(t, h.DB.CreateSettings(ctx, nil, created))
	readCreated, err := h.DB.GetSettingsByID(ctx, nil, created.ID)
	require.NoError(t, err)
	require.NotNil(t, readCreated)
	assert.Equal(t, `["passkey","pwd"]`, readCreated.SignInMethodsLevel1)
	assert.Equal(t, `["otp","webauthn"]`, readCreated.SignInMethodsLevel2)
}

func assertColumnsAbsent000114(t *testing.T, h *isolatedDB) {
	t.Helper()
	settingsCols := columnNames000046(dumpTable(t, h, "settings"))
	for _, colName := range []string{"sign_in_methods_level_1", "sign_in_methods_level_2"} {
		_, exists := settingsCols[colName]
		assert.Falsef(t, exists, "settings.%s must not exist at 000113 on %s", colName, dbType())
	}
}

func assertShape000114(t *testing.T, h *isolatedDB, beforeSettings tableShape) {
	t.Helper()

	afterSettings := schemadump.TableShape(dumpTable(t, h, "settings"))
	for _, colName := range []string{"sign_in_methods_level_1", "sign_in_methods_level_2"} {
		col, ok := afterSettings.Column(colName)
		require.Truef(t, ok, "settings.%s must exist on %s", colName, dbType())
		assert.Falsef(t, col.Nullable, "settings.%s must be NOT NULL on %s", colName, dbType())
		assert.Truef(t, col.HasDefault, "settings.%s must carry a default on %s", colName, dbType())
		assert.Equalf(t, unboundedTextType000114(), col.Type, "settings.%s type on %s", colName, dbType())
	}

	settingsWithoutAdded := afterSettings
	settingsWithoutAdded.Columns = slices.DeleteFunc(slices.Clone(afterSettings.Columns), func(c schemadump.ColumnShape) bool {
		return c.Name == "sign_in_methods_level_1" || c.Name == "sign_in_methods_level_2"
	})
	assert.Equalf(t, schemadump.TableShape(beforeSettings), settingsWithoutAdded,
		"000114 must add only the two sign_in_methods columns to settings on %s", dbType())
}

func unboundedTextType000114() string {
	switch dbType() {
	case data.MySQL:
		return "longtext"
	case data.Postgres:
		return "text"
	case data.MSSQL:
		return "nvarchar(max)"
	default:
		return "TEXT"
	}
}

func readSettingsSignInMethods000114(t *testing.T, h *isolatedDB, settingsID int64) (string, string) {
	t.Helper()
	var l1, l2 string
	q := fmt.Sprintf("SELECT sign_in_methods_level_1, sign_in_methods_level_2 FROM settings WHERE id = %d", settingsID)
	require.NoErrorf(t, h.SQL.QueryRow(q).Scan(&l1, &l2), "read settings sign_in_methods columns on %s", dbType())
	return l1, l2
}
