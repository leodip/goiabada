package datatests

import (
	"context"
	"fmt"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/data/migrator"
	"github.com/leodip/goiabada/authserver/internal/data/schemadump"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	beforeNewUserDefaults000109 = 108
	newUserDefaults000109       = 109

	oldManageSettingsDescription000109 = "Manage system settings, except email and audit logging, and signing keys"
	newManageSettingsDescription000109 = "Manage system settings and signing keys, except email, audit logging and new-user defaults"
)

// TestMigration000109_NewUserDefaults holds migration 000109 (#1122 decisions 1 and 3) on all four
// engines:
//
//   - new_user_default_roles and new_user_default_groups do not exist at 000108;
//   - migrating from 000108 to 000109 adds only those two tables, with id, created_at, updated_at,
//     settings_id (NOT NULL), role_id/group_id (NOT NULL), unique (settings_id, role_id) and
//     (settings_id, group_id), non-unique indexes on each join column, and ON DELETE CASCADE
//     foreign keys on both parents;
//   - existing users, roles, groups and grants survive untouched and both new tables start empty;
//   - the stock authserver:manage-settings description is updated to the new wording while other
//     authserver permissions and a lookalike manage-settings permission on another resource stay
//     untouched;
//   - duplicate pairs are refused by the unique indexes, deleting a role cascades only its own
//     default link without touching other default roles or groups, and deleting a group cascades
//     only its own default link without touching other default groups or roles;
//   - stepping back to 000108 is refused with MissingDownError without changing the recorded version
//     or data.
func TestMigration000109_NewUserDefaults(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newIsolatedDB(t)

	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeNewUserDefaults000109),
		"migrate to %06d on %s", beforeNewUserDefaults000109, dbType())

	beforeTables := listTables(t, h)
	assert.NotContains(t, beforeTables, "new_user_default_roles",
		"new_user_default_roles must not exist at 000108 on %s", dbType())
	assert.NotContains(t, beforeTables, "new_user_default_groups",
		"new_user_default_groups must not exist at 000108 on %s", dbType())

	// Seed pre-upgrade state at 000108: settings, authserver resource with stock manage-settings
	// and another built-in permission, a lookalike manage-settings on another resource, users,
	// roles, groups and existing grants.
	settingsID := seedSettings(t, h)
	authResID := seedResource(t, h, builtin.AuthServerResourceIdentifier, "Authorization server (system-level)")
	manageSettingsPermID := seedPermission(t, h, authResID, builtin.ManageSettingsPermissionIdentifier, oldManageSettingsDescription000109)
	managePermID := seedPermission(t, h, authResID, builtin.ManagePermissionIdentifier, "Full administration, including administrators and administrative permissions")

	otherResID := seedResource(t, h, "m000109-other", "Migration 000109 other resource")
	otherManageSettingsID := seedPermission(t, h, otherResID, builtin.ManageSettingsPermissionIdentifier, oldManageSettingsDescription000109)

	roleA := insertRoleDefaults000104(t, h, "m000109-role-a")
	roleB := insertRoleDefaults000104(t, h, "m000109-role-b")
	groupA := seedGroup(t, h, "m000109-grp-a", "Group A")
	groupB := seedGroup(t, h, "m000109-grp-b", "Group B")
	userID := seedUser(t, h, userSeed{Enabled: true})

	execJoinInsert000104(t, h, "users_permissions", "user_id", "permission_id", userID, manageSettingsPermID)
	execJoinInsert000104(t, h, "users_roles", "user_id", "role_id", userID, roleA)
	execJoinInsert000104(t, h, "users_groups", "user_id", "group_id", userID, groupA)

	// Apply 000109.
	require.NoErrorf(t, h.Migrator.Migrate(ctx, newUserDefaults000109),
		"apply %06d on %s", newUserDefaults000109, dbType())

	expectedTables := append(append([]string{}, beforeTables...), "new_user_default_roles", "new_user_default_groups")
	assert.ElementsMatchf(t, expectedTables, listTables(t, h),
		"000109 must add new_user_default_roles and new_user_default_groups and no other table on %s", dbType())
	assertRowCount000104(t, h, "new_user_default_roles", 0)
	assertRowCount000104(t, h, "new_user_default_groups", 0)

	// Existing rows and grants survive untouched.
	assertRowCount000104(t, h, "users_permissions", 1)
	assertRowCount000104(t, h, "users_roles", 1)
	assertRowCount000104(t, h, "users_groups", 1)

	// Stock manage-settings wording on authserver is replaced; other permissions and lookalike
	// on another resource keep theirs.
	assertPermissionDescription000109(t, h, manageSettingsPermID, newManageSettingsDescription000109)
	assertPermissionDescription000109(t, h, managePermID, "Full administration, including administrators and administrative permissions")
	assertPermissionDescription000109(t, h, otherManageSettingsID, oldManageSettingsDescription000109)

	assertNewUserDefaultJoinShape000109(t, h, "new_user_default_roles", "role_id", "roles")
	assertNewUserDefaultJoinShape000109(t, h, "new_user_default_groups", "group_id", "groups")

	// Insert defaults across both roles and both groups, then verify uniqueness.
	execJoinInsert000104(t, h, "new_user_default_roles", "settings_id", "role_id", settingsID, roleA)
	execJoinInsert000104(t, h, "new_user_default_roles", "settings_id", "role_id", settingsID, roleB)
	execJoinInsert000104(t, h, "new_user_default_groups", "settings_id", "group_id", settingsID, groupA)
	execJoinInsert000104(t, h, "new_user_default_groups", "settings_id", "group_id", settingsID, groupB)
	assertRowCount000104(t, h, "new_user_default_roles", 2)
	assertRowCount000104(t, h, "new_user_default_groups", 2)

	_, dupRoleErr := h.SQL.ExecContext(ctx, fmt.Sprintf(
		"INSERT INTO new_user_default_roles (settings_id, role_id) VALUES (%d, %d)", settingsID, roleA))
	assertUniqueRefusal(t, dupRoleErr, "new_user_default_roles.settings_id, new_user_default_roles.role_id",
		"idx_new_user_default_roles_settings_id_role_id", "duplicate new_user_default_roles pair must be refused")

	_, dupGroupErr := h.SQL.ExecContext(ctx, fmt.Sprintf(
		"INSERT INTO new_user_default_groups (settings_id, group_id) VALUES (%d, %d)", settingsID, groupA))
	assertUniqueRefusal(t, dupGroupErr, "new_user_default_groups.settings_id, new_user_default_groups.group_id",
		"idx_new_user_default_groups_settings_id_group_id", "duplicate new_user_default_groups pair must be refused")

	// Stepping back to 000108 is refused (no .down.sql at or below the new rollback floor)
	// and leaves version and data untouched.
	downErr := h.Migrator.Migrate(ctx, beforeNewUserDefaults000109)
	var missingDown migrator.MissingDownError
	require.ErrorAsf(t, downErr, &missingDown,
		"rolling back from 000109 to 000108 must fail with MissingDownError on %s", dbType())
	assert.Equal(t, newUserDefaults000109, missingDown.Version)

	version, dirty, err := h.Migrator.Version(ctx)
	require.NoError(t, err)
	assert.Equal(t, newUserDefaults000109, version)
	assert.False(t, dirty)
	assertRowCount000104(t, h, "new_user_default_roles", 2)
	assertRowCount000104(t, h, "new_user_default_groups", 2)

	// Deleting roleA cascades only roleA's default link; roleB and both default groups survive.
	_, err = h.SQL.ExecContext(ctx, "DELETE FROM roles WHERE id = "+seedBindAt(1), roleA)
	require.NoError(t, err, "delete roleA")
	assertRowCount000104(t, h, "new_user_default_roles", 1)
	assertRowCount000104(t, h, "new_user_default_groups", 2)

	var remainingRoleID int64
	require.NoError(t, h.SQL.QueryRowContext(ctx,
		"SELECT role_id FROM new_user_default_roles WHERE settings_id = "+seedBindAt(1), settingsID).Scan(&remainingRoleID))
	assert.Equal(t, roleB, remainingRoleID, "roleB default link must survive roleA deletion")

	// Deleting groupA cascades only groupA's default link; groupB and roleB's default link survive.
	_, err = h.SQL.ExecContext(ctx, "DELETE FROM "+quotedGroupsTable000108()+" WHERE id = "+seedBindAt(1), groupA)
	require.NoError(t, err, "delete groupA")
	assertRowCount000104(t, h, "new_user_default_groups", 1)
	assertRowCount000104(t, h, "new_user_default_roles", 1)

	var remainingGroupID int64
	require.NoError(t, h.SQL.QueryRowContext(ctx,
		"SELECT group_id FROM new_user_default_groups WHERE settings_id = "+seedBindAt(1), settingsID).Scan(&remainingGroupID))
	assert.Equal(t, groupB, remainingGroupID, "groupB default link must survive groupA deletion")

	// Deleting settings cascades remaining default links without deleting the role or group.
	_, err = h.SQL.ExecContext(ctx, "DELETE FROM settings WHERE id = "+seedBindAt(1), settingsID)
	require.NoError(t, err, "delete settings row")
	assertRowCount000104(t, h, "new_user_default_roles", 0)
	assertRowCount000104(t, h, "new_user_default_groups", 0)

	var survivingRoleB, survivingGroupB int
	require.NoError(t, h.SQL.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM roles WHERE id = "+seedBindAt(1), roleB).Scan(&survivingRoleB))
	assert.Equal(t, 1, survivingRoleB)
	require.NoError(t, h.SQL.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM "+quotedGroupsTable000108()+" WHERE id = "+seedBindAt(1), groupB).Scan(&survivingGroupB))
	assert.Equal(t, 1, survivingGroupB)
}

// TestMigration000109_KeepsCustomManageSettingsDescription holds 000109's exact-match predicate on
// all four engines: operator-edited descriptions (including a case-only change) are preserved.
func TestMigration000109_KeepsCustomManageSettingsDescription(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		description string
	}{
		{"custom wording", "Custom settings administration scope"},
		{"case difference", "manage system settings, except email and audit logging, and signing keys"},
		{"trailing word", oldManageSettingsDescription000109 + " (edited)"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			h := newIsolatedDB(t)

			require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeNewUserDefaults000109),
				"migrate to %06d on %s", beforeNewUserDefaults000109, dbType())

			authResID := seedResource(t, h, builtin.AuthServerResourceIdentifier, "Authorization server (system-level)")
			permID := seedPermission(t, h, authResID, builtin.ManageSettingsPermissionIdentifier, tc.description)

			require.NoErrorf(t, h.Migrator.Migrate(ctx, newUserDefaults000109),
				"apply %06d on %s", newUserDefaults000109, dbType())

			assertPermissionDescription000109(t, h, permID, tc.description)
		})
	}
}

// TestMigration000109_AnEmptyDatabase holds 000109 to a fresh database with no authserver resource
// yet (before bootstrap runs): it creates both tables and does not fail on the permission UPDATE.
func TestMigration000109_AnEmptyDatabase(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newIsolatedDB(t)

	require.NoErrorf(t, h.Migrator.Migrate(ctx, newUserDefaults000109),
		"migrate an empty database through 000109 on %s", dbType())
	assertRowCount000104(t, h, "new_user_default_roles", 0)
	assertRowCount000104(t, h, "new_user_default_groups", 0)
}

func assertPermissionDescription000109(t *testing.T, h *isolatedDB, permID int64, want string) {
	t.Helper()
	var got string
	require.NoError(t, h.SQL.QueryRowContext(context.Background(),
		"SELECT description FROM permissions WHERE id = "+seedBindAt(1), permID).Scan(&got))
	assert.Equalf(t, want, got, "permission %d description on %s", permID, dbType())
}

func assertNewUserDefaultJoinShape000109(t *testing.T, h *isolatedDB, table, targetCol, refTable string) {
	t.Helper()
	engine := dbType()

	idType := map[data.Dialect]string{
		data.MySQL: "bigint unsigned", data.Postgres: "bigint", data.MSSQL: "bigint", data.SQLite: "INTEGER",
	}[engine]
	timestampType := map[data.Dialect]string{
		data.MySQL: "datetime(6)", data.Postgres: "timestamp(6) without time zone", data.MSSQL: "datetime2(6)", data.SQLite: "DATETIME",
	}[engine]

	shape := dumpTable(t, h, table)
	assert.Len(t, shape.Columns, 5, "%s has id, created_at, updated_at, settings_id, %s on %s", table, targetCol, engine)

	idCol := shape.column(t, "id")
	assert.Equal(t, idType, idCol.Type)
	assert.True(t, idCol.Generated)

	for _, colName := range []string{"created_at", "updated_at"} {
		col := shape.column(t, colName)
		assert.Equal(t, timestampType, col.Type, "%s.%s type on %s", table, colName, engine)
		assert.True(t, col.Nullable, "%s.%s is nullable on %s", table, colName, engine)
	}

	for _, colName := range []string{"settings_id", targetCol} {
		col := shape.column(t, colName)
		assert.Equal(t, idType, col.Type, "%s.%s type on %s", table, colName, engine)
		assert.False(t, col.Nullable, "%s.%s is NOT NULL on %s", table, colName, engine)
	}

	assert.Len(t, shape.ForeignKeys, 2, "%s carries two foreign keys on %s", table, engine)
	assert.Equal(t,
		foreignKeyShape{Column: "settings_id", RefTable: "settings", RefColumn: "id", OnDelete: "CASCADE"},
		shape.foreignKey(t, "settings_id"),
		"%s.settings_id foreign key on %s", table, engine)
	assert.Equal(t,
		foreignKeyShape{Column: targetCol, RefTable: refTable, RefColumn: "id", OnDelete: "CASCADE"},
		shape.foreignKey(t, targetCol),
		"%s.%s foreign key on %s", table, targetCol, engine)

	pairIdxName := fmt.Sprintf("idx_%s_settings_id_%s", table, targetCol)
	pairIdx := shape.index(pairIdxName)
	require.Truef(t, pairIdx.Exists, "%s must exist on %s", pairIdxName, engine)
	assert.True(t, pairIdx.Unique)
	assert.Equal(t, []string{"settings_id", targetCol}, pairIdx.Columns)
	assert.NotEqual(t, schemadump.OriginPrimaryKey, pairIdx.Origin)

	settingsIdxName := fmt.Sprintf("idx_%s_settings_id", table)
	settingsIdx := shape.index(settingsIdxName)
	require.Truef(t, settingsIdx.Exists, "%s must exist on %s", settingsIdxName, engine)
	assert.False(t, settingsIdx.Unique)
	assert.Equal(t, []string{"settings_id"}, settingsIdx.Columns)

	targetIdxName := fmt.Sprintf("idx_%s_%s", table, targetCol)
	targetIdx := shape.index(targetIdxName)
	require.Truef(t, targetIdx.Exists, "%s must exist on %s", targetIdxName, engine)
	assert.False(t, targetIdx.Unique)
	assert.Equal(t, []string{targetCol}, targetIdx.Columns)
}
