package datatests

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/inputvalidation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	beforePermissionRenames000105 = 104
	permissionRenames000105       = 105
	finerAdmin000106              = 106
)

var originalAuthServerPermissions000106 = []string{
	"manage-account",
	"manage",
	"admin-read",
	"manage-users",
	"manage-clients",
	"manage-settings",
	"browser-sessions",
}

// TestMigration000105_PermissionRenamesTable holds migration 000105 to creating the
// permission_renames table on all four engines (#1126 decisions 16 and 17):
//
//   - absent at 000104, present and empty at 000105, and no other table is added;
//   - columns: id, permission_id (NOT NULL, no FK), old_permission_identifier and
//     new_permission_identifier (40 wide, NOT NULL, case-sensitive), renamed_at (microsecond
//     datetime, NOT NULL);
//   - non-unique index idx_permission_renames_old_permission_identifier on old_permission_identifier;
//   - deleting a permission row leaves its permission_renames row intact.
func TestMigration000105_PermissionRenamesTable(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newIsolatedDB(t)

	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforePermissionRenames000105),
		"migrate to %06d on %s", beforePermissionRenames000105, dbType())
	beforeTables := listTables(t, h)
	assert.NotContains(t, beforeTables, "permission_renames",
		"permission_renames must not exist at 000104 on %s", dbType())

	require.NoErrorf(t, h.Migrator.Migrate(ctx, permissionRenames000105),
		"apply %06d on %s", permissionRenames000105, dbType())

	assert.ElementsMatchf(t, append(append([]string{}, beforeTables...), "permission_renames"), listTables(t, h),
		"000105 must add permission_renames and no other table on %s", dbType())
	assertRowCount000106(t, h, "permission_renames", 0)

	assertPermissionRenamesShape000105(t, h)

	// Deleting the permission row leaves its rename record behind (permission_id is no FK).
	resID := seedResource(t, h, "m000105-res", "Resource")
	permID := seedPermission(t, h, resID, "read-users-custom", "Custom")
	_, err := h.SQL.ExecContext(ctx,
		"INSERT INTO permission_renames (permission_id, old_permission_identifier, new_permission_identifier, renamed_at) "+
			"VALUES ("+seedBinds(4)+")",
		permID, "read-users", "read-users-custom", time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC))
	require.NoError(t, err, "insert permission_renames row")

	_, err = h.SQL.ExecContext(ctx, "DELETE FROM permissions WHERE id = "+seedBindAt(1), permID)
	require.NoError(t, err, "deleting the permission must not be blocked by permission_renames")
	assertRowCount000106(t, h, "permission_renames", 1)
}

func assertPermissionRenamesShape000105(t *testing.T, h *isolatedDB) {
	t.Helper()

	stringCollation := map[data.Dialect]string{
		data.MySQL:    "utf8mb4_0900_as_cs",
		data.MSSQL:    "Latin1_General_100_CS_AS_KS_WS_SC_UTF8",
		data.Postgres: "default",
		data.SQLite:   "BINARY",
	}
	identifierType := map[data.Dialect]string{
		data.MySQL:    "varchar(40)",
		data.Postgres: "character varying(40)",
		data.MSSQL:    "nvarchar(40)",
		data.SQLite:   "TEXT",
	}
	timestampType := map[data.Dialect]string{
		data.MySQL:    "datetime(6)",
		data.Postgres: "timestamp(6) without time zone",
		data.MSSQL:    "datetime2(6)",
		data.SQLite:   "DATETIME",
	}
	engine := dbType()
	shape := dumpTable(t, h, "permission_renames")

	assert.Len(t, shape.Columns, 5, "permission_renames has five columns on %s", engine)

	idCol := shape.column(t, "id")
	assert.True(t, idCol.Generated, "id is generated on %s", engine)

	permIDCol := shape.column(t, "permission_id")
	assert.False(t, permIDCol.Nullable, "permission_id is NOT NULL on %s", engine)

	for _, colName := range []string{"old_permission_identifier", "new_permission_identifier"} {
		col := shape.column(t, colName)
		assert.Equal(t, identifierType[engine], col.Type, "%s type on %s", colName, engine)
		assert.False(t, col.Nullable, "%s is NOT NULL on %s", colName, engine)
		assert.Equal(t, stringCollation[engine], col.Collation, "%s collation on %s", colName, engine)
	}

	renamedAtCol := shape.column(t, "renamed_at")
	assert.Equal(t, timestampType[engine], renamedAtCol.Type, "renamed_at type on %s", engine)
	assert.False(t, renamedAtCol.Nullable, "renamed_at is NOT NULL on %s", engine)

	assert.Empty(t, shape.ForeignKeys, "permission_renames carries no foreign key on %s", engine)

	idx := shape.index("idx_permission_renames_old_permission_identifier")
	require.Truef(t, idx.Exists, "idx_permission_renames_old_permission_identifier must exist on %s", engine)
	assert.Falsef(t, idx.Unique, "idx_permission_renames_old_permission_identifier is non-unique on %s", engine)
	assert.Equal(t, []string{"old_permission_identifier"}, idx.Columns)

	// Confirm the table rejects a NULL renamed_at.
	_, err := h.SQL.ExecContext(context.Background(),
		"INSERT INTO permission_renames (permission_id, old_permission_identifier, new_permission_identifier, renamed_at) "+
			"VALUES (1, 'read-users', 'read-users-custom', NULL)")
	require.Error(t, err, "renamed_at must refuse NULL on %s", engine)
}

// TestMigration000106_NoAuthServerResourceWritesNothing verifies that a database with no
// authserver resource (such as a brand-new installation before bootstrap.Run seeds it) receives no
// rows from 000106 (#1126).
func TestMigration000106_NoAuthServerResourceWritesNothing(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newIsolatedDB(t)

	require.NoError(t, h.Migrator.Migrate(ctx, permissionRenames000105))
	otherResID := seedResource(t, h, "other-api", "Other API")
	seedPermission(t, h, otherResID, "read-users", "Other read users")
	seedParkedRequest000106(t, h, "m106-no-authserver-handle")

	require.NoError(t, h.Migrator.Migrate(ctx, finerAdmin000106))

	assertRowCount000106(t, h, "permission_renames", 0)
	assertRowCount000106(t, h, "permissions", 1)
	assertRowCount000106(t, h, "roles", 0)
	assertRowCount000106(t, h, "roles_permissions", 0)
	assertRowCount000106(t, h, "parked_requests", 1)
}

// TestMigration000106_AddsPermissionsAndStandardRolesAndSkipsTakenRoles exercises 000106 when no
// authserver permission collides: it adds the eleven built-ins with their descriptions, adds the
// free standard roles with both token switches off and their one permission each, leaves a
// pre-existing role with a taken standard identifier untouched (never merging a permission into
// it, #1126 decision 9), and keeps parked requests untouched when nothing was renamed.
func TestMigration000106_AddsPermissionsAndStandardRolesAndSkipsTakenRoles(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newIsolatedDB(t)

	require.NoError(t, h.Migrator.Migrate(ctx, permissionRenames000105))
	authServerID := seedOriginalAuthServer000106(t, h)

	// Pre-existing role taking the authserver-administrator identifier with a non-admin permission,
	// both token switches on, and a user holding it. 000106 must leave it completely untouched.
	customResID := seedResource(t, h, "app-api", "App API")
	customPermID := seedPermission(t, h, customResID, "view", "View app")
	takenRoleID := seedRole000106(t, h, "authserver-administrator", "Operator's own role", true, true)
	execJoinInsert000104(t, h, "roles_permissions", "role_id", "permission_id", takenRoleID, customPermID)
	holderUserID := seedUser(t, h, userSeed{Enabled: true})
	execJoinInsert000104(t, h, "users_roles", "user_id", "role_id", holderUserID, takenRoleID)

	// Parked request must survive because nothing was renamed.
	seedParkedRequest000106(t, h, "m106-no-rename-parked")

	require.NoError(t, h.Migrator.Migrate(ctx, finerAdmin000106))

	// Check what 000106 itself wrote to roles at its own schema before advancing to head:
	// current data-layer role reads project columns added after 000106 (such as visible_to_all_clients).
	rolesAt106 := readAllRoles000106(t, h)
	require.Len(t, rolesAt106, len(standardAdministratorRoles))
	takenAt106, ok := rolesAt106["authserver-administrator"]
	require.True(t, ok, "taken role must exist at 000106")
	assert.Equal(t, takenRoleID, takenAt106.id)
	assert.Equal(t, "Operator's own role", takenAt106.description)
	assert.True(t, takenAt106.includeInIDToken)
	assert.True(t, takenAt106.includeInAccessToken)
	for ident, expected := range standardAdministratorRoles {
		if ident == "authserver-administrator" {
			continue
		}
		role, exists := rolesAt106[ident]
		require.Truef(t, exists, "standard role %q must exist at 000106 on %s", ident, dbType())
		assert.Equal(t, expected.description, role.description)
		assert.False(t, role.includeInIDToken)
		assert.False(t, role.includeInAccessToken)
	}

	migrateToHead000063(t, h)

	// All 18 built-in permissions exist with the exact shared descriptions at head (after
	// 000106, 000109, 000112 and 000121).
	perms, err := h.DB.GetPermissionsByResourceID(ctx, nil, authServerID)
	require.NoError(t, err)
	descriptions := make(map[string]string, len(perms))
	permByID := make(map[int64]record.Permission, len(perms))
	for _, p := range perms {
		descriptions[p.PermissionIdentifier] = p.Description
		permByID[p.ID] = p
	}
	assert.Equalf(t, authServerPermissionDescriptions, descriptions,
		"migrating through 000106 to head must end with the shared built-in descriptions on %s", dbType())

	// Pre-existing role received no administrative permission and kept its holder.
	takenPerms, err := h.DB.GetRolePermissionsByRoleID(ctx, nil, takenRoleID)
	require.NoError(t, err)
	require.Len(t, takenPerms, 1, "taken role must keep only its own permission and gain nothing")
	assert.Equal(t, customPermID, takenPerms[0].PermissionID)

	userRoles, err := h.DB.GetUserRolesByUserID(ctx, nil, holderUserID)
	require.NoError(t, err)
	require.Len(t, userRoles, 1)
	assert.Equal(t, takenRoleID, userRoles[0].RoleID)

	// The other four standard roles hold their one permission each.
	for ident, expected := range standardAdministratorRoles {
		if ident == "authserver-administrator" {
			continue
		}
		role := rolesAt106[ident]
		rps, rpErr := h.DB.GetRolePermissionsByRoleID(ctx, nil, role.id)
		require.NoError(t, rpErr)
		require.Len(t, rps, 1)
		perm, found := permByID[rps[0].PermissionID]
		require.True(t, found)
		assert.Equal(t, expected.permission, perm.PermissionIdentifier)
	}

	// No renames recorded, and the parked request stayed.
	renames, err := h.DB.GetAllPermissionRenames(ctx, nil)
	require.NoError(t, err)
	assert.Empty(t, renames)
	assertRowCount000106(t, h, "parked_requests", 1)
}

// TestMigration000106_RenamesCollidingPermissionsAndClearsArtifacts exercises renaming operator
// permissions on authserver (primary <name>-custom and <name>-custom-<id> candidates), preserving
// every grant (user, group, client, role), leaving other resources and other-case names alone,
// recording each rename in UTC, reading through the data layer (and surviving permission deletion),
// clearing matching refresh tokens, unredeemed codes, consents and parked requests while keeping
// non-matching scopes, redeemed codes and browser sessions (#1126 decisions 12, 14, 16, 17).
func TestMigration000106_RenamesCollidingPermissionsAndClearsArtifacts(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newIsolatedDB(t)

	require.NoError(t, h.Migrator.Migrate(ctx, permissionRenames000105))
	authServerID := seedOriginalAuthServer000106(t, h)

	// Operator's colliding permissions on authserver:
	// 1. read-users -> read-users-custom (candidate 1 is free)
	opReadUsersID := seedPermission(t, h, authServerID, "read-users", "Operator read users")
	// 2. read-clients, with read-clients-custom already taken -> read-clients-custom-<id>
	opReadClientsID := seedPermission(t, h, authServerID, "read-clients", "Operator read clients")
	takenCustomID := seedPermission(t, h, authServerID, "read-clients-custom", "Already taken custom")
	// 3. Case-variant on authserver: must NOT be renamed (case-sensitive comparison).
	upperReadUsersID := seedPermission(t, h, authServerID, "Read-Users", "Mixed case on authserver")
	// 4. Same name on another resource: must NOT be renamed.
	otherResID := seedResource(t, h, "other", "Other resource")
	otherReadUsersID := seedPermission(t, h, otherResID, "read-users", "Other read users")

	// Grants of opReadUsersID across all four holder shapes: user, group, client, role.
	directUserID := seedUser(t, h, userSeed{Enabled: true})
	groupUserID := seedUser(t, h, userSeed{Enabled: true})
	roleUserID := seedUser(t, h, userSeed{Enabled: true})
	groupID := seedGroup(t, h, "m106-grp", "Group")
	clientID := seedClient(t, h, "m106-client")
	customRoleID := seedRole000106(t, h, "m106-role", "Custom role", false, false)

	seedUserPermission(t, h, directUserID, opReadUsersID)
	seedGroupPermission(t, h, groupID, opReadUsersID)
	_, err := h.SQL.ExecContext(ctx, fmt.Sprintf(
		"INSERT INTO users_groups (user_id, group_id) VALUES (%d, %d)", groupUserID, groupID))
	require.NoError(t, err)
	seedClientPermission(t, h, clientID, opReadUsersID)
	execJoinInsert000104(t, h, "roles_permissions", "role_id", "permission_id", customRoleID, opReadUsersID)
	execJoinInsert000104(t, h, "users_roles", "user_id", "role_id", roleUserID, customRoleID)

	// Artifacts to clear or keep.
	client2ID := seedClient(t, h, "m106-client-2")
	client3ID := seedClient(t, h, "m106-client-3")
	client4ID := seedClient(t, h, "m106-client-4")

	// Refresh tokens:
	rtGoneAlone := seedRefreshToken000106(t, h, directUserID, clientID, "authserver:read-users")
	rtGoneMiddle := seedRefreshToken000106(t, h, directUserID, clientID, "openid authserver:read-users profile")
	rtGoneLast := seedRefreshToken000106(t, h, directUserID, clientID, "openid authserver:read-clients")
	rtKeepCustom := seedRefreshToken000106(t, h, directUserID, clientID, "openid authserver:read-users-custom")
	rtKeepOther := seedRefreshToken000106(t, h, directUserID, clientID, "openid other:read-users")
	rtKeepCase := seedRefreshToken000106(t, h, directUserID, clientID, "openid authserver:READ-USERS")
	rtKeepUnrelated := seedRefreshToken000106(t, h, directUserID, clientID, "openid profile")

	// Authorization codes:
	codeGoneUnused := seedCode000106(t, h, directUserID, clientID, "openid authserver:read-users", false)
	codeKeepRedeemed := seedCode000106(t, h, directUserID, clientID, "openid authserver:read-users", true)
	codeKeepCustom := seedCode000106(t, h, directUserID, clientID, "authserver:read-users-custom", false)
	codeKeepOther := seedCode000106(t, h, directUserID, clientID, "other:read-users", false)
	codeKeepCase := seedCode000106(t, h, directUserID, clientID, "authserver:READ-USERS", false)

	// User consents (unique on user_id, client_id):
	consentGone := seedUserConsent(t, h, directUserID, clientID, "openid authserver:read-users profile")
	consentKeepCustom := seedUserConsent(t, h, directUserID, client2ID, "openid authserver:read-users-custom")
	consentKeepOther := seedUserConsent(t, h, directUserID, client3ID, "openid other:read-users")
	consentKeepCase := seedUserConsent(t, h, directUserID, client4ID, "openid authserver:READ-USERS")

	// Parked requests (all deleted when any rename occurred) and browser session (kept).
	seedParkedRequest000106(t, h, "m106-parked-1")
	seedParkedRequest000106(t, h, "m106-parked-2")
	browserSessionHash := seedBrowserSession000106(t, h, "m106-bs-hash")

	before := time.Now().UTC()
	require.NoError(t, h.Migrator.Migrate(ctx, finerAdmin000106))
	after := time.Now().UTC()

	// Verify the five standard roles at 000106's own schema before advancing to head.
	rolesAt106 := readAllRoles000106(t, h)
	for ident, wantRole := range standardAdministratorRoles {
		role, exists := rolesAt106[ident]
		require.Truef(t, exists, "standard role %s must be created at 000106 on %s", ident, dbType())
		assert.Equal(t, wantRole.description, role.description)
		assert.False(t, role.includeInIDToken)
		assert.False(t, role.includeInAccessToken)
	}

	migrateToHead000063(t, h)

	// 1. Renamed operator rows kept their IDs and descriptions, got their new names.
	wantReadClientsNew := fmt.Sprintf("read-clients-custom-%d", opReadClientsID)
	renamedReadUsers, err := h.DB.GetPermissionByID(ctx, nil, opReadUsersID)
	require.NoError(t, err)
	require.NotNil(t, renamedReadUsers)
	assert.Equal(t, "read-users-custom", renamedReadUsers.PermissionIdentifier)
	assert.Equal(t, "Operator read users", renamedReadUsers.Description)

	renamedReadClients, err := h.DB.GetPermissionByID(ctx, nil, opReadClientsID)
	require.NoError(t, err)
	require.NotNil(t, renamedReadClients)
	assert.Equal(t, wantReadClientsNew, renamedReadClients.PermissionIdentifier)
	assert.Equal(t, "Operator read clients", renamedReadClients.Description)

	// Untouched permissions kept their exact identifiers.
	for id, wantIdent := range map[int64]string{
		takenCustomID:    "read-clients-custom",
		upperReadUsersID: "Read-Users",
		otherReadUsersID: "read-users",
	} {
		p, pErr := h.DB.GetPermissionByID(ctx, nil, id)
		require.NoError(t, pErr)
		require.NotNil(t, p)
		assert.Equal(t, wantIdent, p.PermissionIdentifier)
	}

	// 2. Every holder of opReadUsersID now holds authserver:read-users-custom and NOT authserver:read-users.
	for label, userID := range map[string]int64{
		"direct user": directUserID,
		"group user":  groupUserID,
		"role user":   roleUserID,
	} {
		scopes, sErr := h.DB.GetUserPermissionScopes(ctx, nil, userID)
		require.NoError(t, sErr)
		assert.Equalf(t, []string{"authserver:read-users-custom"}, scopes, "%s scopes on %s", label, dbType())
	}
	clientScopes, err := h.DB.GetClientPermissionScopes(ctx, nil, clientID)
	require.NoError(t, err)
	assert.Equal(t, []string{"authserver:read-users-custom"}, clientScopes)

	// 3. New built-in permissions exist with the exact shared descriptions at head (after
	// 000106, 000109, 000112 and 000121).
	authPerms, err := h.DB.GetPermissionsByResourceID(ctx, nil, authServerID)
	require.NoError(t, err)
	authPermDesc := make(map[string]string, len(authPerms))
	for _, p := range authPerms {
		authPermDesc[p.PermissionIdentifier] = p.Description
	}
	for ident, wantDesc := range authServerPermissionDescriptions {
		assert.Equalf(t, wantDesc, authPermDesc[ident], "built-in permission %s on %s", ident, dbType())
	}

	// 4. Clearing: matching tokens, unredeemed codes, consents and all parked requests are gone;
	// non-matching scopes, redeemed codes and browser sessions survive.
	for _, jti := range []string{rtGoneAlone, rtGoneMiddle, rtGoneLast} {
		rt, rErr := h.DB.GetRefreshTokenByJTI(ctx, nil, jti)
		require.NoError(t, rErr)
		assert.Nilf(t, rt, "refresh token %s carrying renamed scope must be deleted on %s", jti, dbType())
	}
	for _, jti := range []string{rtKeepCustom, rtKeepOther, rtKeepCase, rtKeepUnrelated} {
		rt, rErr := h.DB.GetRefreshTokenByJTI(ctx, nil, jti)
		require.NoError(t, rErr)
		assert.NotNilf(t, rt, "refresh token %s must be kept on %s", jti, dbType())
	}

	assertCodeExists000106(t, h, codeGoneUnused, false)
	assertCodeExists000106(t, h, codeKeepRedeemed, true)
	assertCodeExists000106(t, h, codeKeepCustom, true)
	assertCodeExists000106(t, h, codeKeepOther, true)
	assertCodeExists000106(t, h, codeKeepCase, true)

	cGone, err := h.DB.GetUserConsentByID(ctx, nil, consentGone)
	require.NoError(t, err)
	assert.Nil(t, cGone, "consent carrying renamed scope must be deleted")
	for _, cid := range []int64{consentKeepCustom, consentKeepOther, consentKeepCase} {
		cKeep, cErr := h.DB.GetUserConsentByID(ctx, nil, cid)
		require.NoError(t, cErr)
		assert.NotNilf(t, cKeep, "consent %d must be kept on %s", cid, dbType())
	}

	assertRowCount000106(t, h, "parked_requests", 0)
	var bsCount int
	require.NoError(t, h.SQL.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM browser_sessions WHERE session_id_hash = "+seedBindAt(1), browserSessionHash).Scan(&bsCount))
	assert.Equal(t, 1, bsCount, "browser sessions must be left untouched on %s", dbType())

	// 5. Rename records written in UTC and readable through the data layer.
	renames, err := h.DB.GetAllPermissionRenames(ctx, nil)
	require.NoError(t, err)
	require.Len(t, renames, 2)

	byOld := make(map[string]record.PermissionRename, len(renames))
	for _, rn := range renames {
		byOld[rn.OldPermissionIdentifier] = rn
		assert.Equal(t, time.UTC, rn.RenamedAt.Location(), "renamed_at must be in UTC on %s", dbType())
		assert.Falsef(t, rn.RenamedAt.Before(before.Add(-time.Minute)),
			"renamed_at %v precedes migration %v by more than a minute on %s", rn.RenamedAt, before, dbType())
		assert.Falsef(t, rn.RenamedAt.After(after.Add(time.Minute)),
			"renamed_at %v follows migration %v by more than a minute on %s", rn.RenamedAt, after, dbType())
	}
	assert.Equal(t, opReadUsersID, byOld["read-users"].PermissionID)
	assert.Equal(t, "read-users-custom", byOld["read-users"].NewPermissionIdentifier)
	assert.Equal(t, opReadClientsID, byOld["read-clients"].PermissionID)
	assert.Equal(t, wantReadClientsNew, byOld["read-clients"].NewPermissionIdentifier)

	// Data-layer lookup by old identifiers: exact case-sensitive match, no trailing-space folding.
	matched, err := h.DB.GetPermissionRenamesByOldIdentifiers(ctx, nil, []string{"read-users", "read-settings"})
	require.NoError(t, err)
	require.Len(t, matched, 1)
	assert.Equal(t, byOld["read-users"], matched[0])

	empty, err := h.DB.GetPermissionRenamesByOldIdentifiers(ctx, nil, nil)
	require.NoError(t, err)
	assert.Empty(t, empty)

	for label, nonMatch := range map[string]string{
		"wrong case":     "READ-USERS",
		"trailing space": "read-users ",
	} {
		got, mErr := h.DB.GetPermissionRenamesByOldIdentifiers(ctx, nil, []string{nonMatch})
		require.NoError(t, mErr)
		assert.Emptyf(t, got, "%s must not match read-users on %s", label, dbType())
	}

	// Deleting the renamed permission row leaves its rename record readable through the data layer.
	require.NoError(t, h.DB.DeletePermission(ctx, nil, opReadUsersID))
	afterDelete, err := h.DB.GetPermissionRenamesByOldIdentifiers(ctx, nil, []string{"read-users"})
	require.NoError(t, err)
	require.Len(t, afterDelete, 1)
	assert.Equal(t, opReadUsersID, afterDelete[0].PermissionID)
}

// TestMigration000106_RenameFallbacks holds #1126 decision 12's exceptional fallbacks on all four
// engines: shortening only the original name to fit 38 characters with a 9-digit row id, trimming
// a trailing hyphen when the cut lands on one (17-digit row id on manage-legal-documents), and
// falling back to the first free custom-<row id base 36>-<counter base 36> from 1.
func TestMigration000106_RenameFallbacks(t *testing.T) {
	t.Parallel()

	validator := inputvalidation.NewIdentifierValidator()

	cases := []struct {
		name               string
		permID             int64
		taken              []string
		takenFallbackCount int
		wantName           string
	}{
		{
			name:     "9-digit id shortens original name to fit 38 characters",
			permID:   123456789,
			taken:    []string{"manage-legal-documents-custom"},
			wantName: "manage-legal-document-custom-123456789",
		},
		{
			name:     "17-digit id trims trailing hyphen after shortening",
			permID:   10000000000000000,
			taken:    []string{"manage-legal-documents-custom"},
			wantName: "manage-legal-custom-10000000000000000",
		},
		{
			name:   "base-36 fallback counter 1 when both candidates are taken",
			permID: 123456789, // 123456789 in base 36 is "21i3v9"
			taken: []string{
				"manage-legal-documents-custom",
				"manage-legal-document-custom-123456789",
			},
			wantName: "custom-21i3v9-1",
		},
		{
			name:   "base-36 fallback advances to first free counter",
			permID: 123456789,
			taken: []string{
				"manage-legal-documents-custom",
				"manage-legal-document-custom-123456789",
				"custom-21i3v9-1",
				"custom-21i3v9-2",
			},
			wantName: "custom-21i3v9-3",
		},
		{
			name:   "base-36 fallback past 1001 taken counters does not hit recursion limits",
			permID: 123456789,
			taken: []string{
				"manage-legal-documents-custom",
				"manage-legal-document-custom-123456789",
			},
			takenFallbackCount: 1001,
			wantName:           "custom-21i3v9-ru", // 1002 in base 36
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := context.Background()
			h := newIsolatedDB(t)
			require.NoError(t, h.Migrator.Migrate(ctx, permissionRenames000105))
			authServerID := seedOriginalAuthServer000106(t, h)

			taken := append([]string(nil), tc.taken...)
			if tc.takenFallbackCount > 0 {
				prefix := "custom-" + strconv.FormatInt(tc.permID, 36) + "-"
				for i := 1; i <= tc.takenFallbackCount; i++ {
					taken = append(taken, prefix+strconv.FormatInt(int64(i), 36))
				}
			}
			seedPermissionsBatch000106(t, h, authServerID, taken)
			seedPermissionWithExplicitID000106(t, h, tc.permID, authServerID, "manage-legal-documents", "Operator legal docs")

			require.NoError(t, h.Migrator.Migrate(ctx, finerAdmin000106))
			version, dirty, verErr := h.Migrator.Version(ctx)
			require.NoError(t, verErr)
			assert.Equal(t, finerAdmin000106, version)
			assert.False(t, dirty, "000106 must leave a clean version on %s", dbType())
			migrateToHead000063(t, h)

			perm, err := h.DB.GetPermissionByID(ctx, nil, tc.permID)
			require.NoError(t, err)
			require.NotNil(t, perm)
			assert.Equalf(t, tc.wantName, perm.PermissionIdentifier, "renamed identifier on %s", dbType())
			assert.LessOrEqual(t, len(perm.PermissionIdentifier), 38)
			assert.NotContains(t, perm.PermissionIdentifier, "--")
			require.NoError(t, validator.Validate(perm.PermissionIdentifier, true),
				"fallback name %q must pass IdentifierValidator", perm.PermissionIdentifier)

			renames, err := h.DB.GetPermissionRenamesByOldIdentifiers(ctx, nil, []string{"manage-legal-documents"})
			require.NoError(t, err)
			require.Len(t, renames, 1)
			assert.Equal(t, tc.permID, renames[0].PermissionID)
			assert.Equal(t, tc.wantName, renames[0].NewPermissionIdentifier)
		})
	}
}

// TestMigration000106_LateFailureRollsBackWholeAndRecovers holds #1126 decisions 17 and 26 and
// #1319 on all four engines: a failure injected at 000106's last data statement (INSERT into
// roles_permissions), before its explicit COMMIT where it has one, leaves every table 000106 owns
// exactly as it was at 000105 — verified through the migrator's own connection pool including a
// transaction begun and ended there, so an uncommitted transaction left on a pooled MySQL
// connection would show — leaves schema_migrations clean at 000105 on PostgreSQL (where the
// runner wraps the whole step in one transaction) and dirty at 000106 on the other engines, and
// succeeds on retry after the trigger is removed (directly on PostgreSQL; after Force to 000105
// on the others).
func TestMigration000106_LateFailureRollsBackWholeAndRecovers(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newIsolatedDB(t)

	require.NoError(t, h.Migrator.Migrate(ctx, permissionRenames000105))
	authServerID := seedOriginalAuthServer000106(t, h)
	opReadUsersID := seedPermission(t, h, authServerID, "read-users", "Operator read users")

	userID := seedUser(t, h, userSeed{Enabled: true})
	clientID := seedClient(t, h, "m106-late-client")
	seedRefreshToken000106(t, h, userID, clientID, "authserver:read-users")
	seedCode000106(t, h, userID, clientID, "authserver:read-users", false)
	seedUserConsent(t, h, userID, clientID, "authserver:read-users")
	seedParkedRequest000106(t, h, "m106-late-parked")

	// Pin the pool to one connection so that if the migrator failed to discard the failed
	// unwrapped connection (decision 26), the reads and transaction below are guaranteed to borrow
	// that exact connection.
	h.SQL.SetMaxOpenConns(1)
	h.SQL.SetMaxIdleConns(1)

	installFailRolesPermissionsTrigger000106(t, h)

	err := h.Migrator.Migrate(ctx, finerAdmin000106)
	require.Error(t, err, "injected trigger on roles_permissions must fail 000106 on %s", dbType())
	assert.Containsf(t, strings.ToLower(err.Error()), "injected m000106 failure",
		"failure must come from the injected trigger on the last data statement on %s: %v", dbType(), err)

	// Begin and commit a transaction on the migrator's own pool: on MySQL, an un-discarded
	// connection with an open transaction would either expose half-done writes here or commit them
	// when a new transaction starts.
	tx, txErr := h.SQL.BeginTx(ctx, nil)
	require.NoError(t, txErr, "begin check transaction on the migrator's pool")
	var one int
	require.NoError(t, tx.QueryRowContext(ctx, "SELECT 1").Scan(&one))
	require.NoError(t, tx.Commit(), "commit check transaction on the migrator's pool")

	// Every table 000106 owns must be exactly as it was at 000105.
	assertRowCount000106(t, h, "permission_renames", 0)
	assertRowCount000106(t, h, "permissions", len(originalAuthServerPermissions000106)+1)
	var permIdent string
	require.NoError(t, h.SQL.QueryRowContext(ctx,
		"SELECT permission_identifier FROM permissions WHERE id = "+seedBindAt(1), opReadUsersID).Scan(&permIdent))
	assert.Equal(t, "read-users", permIdent, "operator's read-users must not be renamed after rollback")
	assertRowCount000106(t, h, "refresh_tokens", 1)
	assertRowCount000106(t, h, "codes", 1)
	assertRowCount000106(t, h, "user_consents", 1)
	assertRowCount000106(t, h, "parked_requests", 1)
	assertRowCount000106(t, h, "roles", 0)
	assertRowCount000106(t, h, "roles_permissions", 0)

	// PostgreSQL rolls back the whole step cleanly to 000105; the other engines mark 000106 dirty.
	version, dirty, verErr := h.Migrator.Version(ctx)
	require.NoError(t, verErr)
	if dbType() == data.Postgres {
		assert.Equal(t, permissionRenames000105, version)
		assert.False(t, dirty, "failed 000106 must leave schema_migrations clean at 000105 on PostgreSQL")
	} else {
		assert.Equal(t, finerAdmin000106, version)
		assert.True(t, dirty, "failed 000106 must leave schema_migrations dirty")
	}

	// Remove the injected object and retry to 000106 (no Force needed on PostgreSQL).
	removeFailRolesPermissionsTrigger000106(t, h)
	if dbType() != data.Postgres {
		require.NoError(t, h.Migrator.Force(ctx, permissionRenames000105))
	}
	require.NoError(t, h.Migrator.Migrate(ctx, finerAdmin000106))

	version, dirty, verErr = h.Migrator.Version(ctx)
	require.NoError(t, verErr)
	assert.Equal(t, finerAdmin000106, version)
	assert.False(t, dirty)

	assertRowCount000106(t, h, "permission_renames", 1)
	assertRowCount000106(t, h, "permissions", len(authServerPermissionDescriptions)+1)
	assertRowCount000106(t, h, "refresh_tokens", 0)
	assertRowCount000106(t, h, "codes", 0)
	assertRowCount000106(t, h, "user_consents", 0)
	assertRowCount000106(t, h, "parked_requests", 0)
	assertRowCount000106(t, h, "roles", len(standardAdministratorRoles))
	assertRowCount000106(t, h, "roles_permissions", len(standardAdministratorRoles))
}

// TestMigration000106_PostgresVersionWriteFailureRollsBackWholeAndRecovers holds #1319 on
// PostgreSQL: when every statement in 000106 succeeds and only the clean schema_migrations insert
// fails, the runner's outer transaction rolls back all of 000106's data changes alongside the
// version write (catching any accidentally retained COMMIT inside 000106), leaving schema_migrations
// clean at 000105 so retrying after removing the fault succeeds without Force.
func TestMigration000106_PostgresVersionWriteFailureRollsBackWholeAndRecovers(t *testing.T) {
	t.Parallel()

	if dbType() != data.Postgres {
		t.Skipf("atomic file+version transaction is PostgreSQL-specific (skipped on %s)", dbType())
	}

	ctx := context.Background()
	h := newIsolatedDB(t)

	require.NoError(t, h.Migrator.Migrate(ctx, permissionRenames000105))
	authServerID := seedOriginalAuthServer000106(t, h)
	opReadUsersID := seedPermission(t, h, authServerID, "read-users", "Operator read users")

	userID := seedUser(t, h, userSeed{Enabled: true})
	clientID := seedClient(t, h, "m106-verfail-client")
	seedRefreshToken000106(t, h, userID, clientID, "authserver:read-users")
	seedCode000106(t, h, userID, clientID, "authserver:read-users", false)
	seedUserConsent(t, h, userID, clientID, "authserver:read-users")
	seedParkedRequest000106(t, h, "m106-verfail-parked")

	_, err := h.SQL.ExecContext(ctx, `
		CREATE OR REPLACE FUNCTION reject_schema_migrations_000106() RETURNS trigger AS $$
		BEGIN
			IF NEW.version = 106 THEN
				RAISE EXCEPTION 'injected schema_migrations 000106 failure';
			END IF;
			RETURN NEW;
		END;
		$$ LANGUAGE plpgsql;
		CREATE TRIGGER reject_schema_migrations_000106_trigger
			BEFORE INSERT ON schema_migrations
			FOR EACH ROW EXECUTE FUNCTION reject_schema_migrations_000106();
	`)
	require.NoError(t, err)

	err = h.Migrator.Migrate(ctx, finerAdmin000106)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "injected schema_migrations 000106 failure")

	// Every table 000106 owns must have rolled back to its 000105 state, proving 000106 did not
	// commit early before the runner recorded version 000106.
	assertRowCount000106(t, h, "permission_renames", 0)
	assertRowCount000106(t, h, "permissions", len(originalAuthServerPermissions000106)+1)
	var permIdent string
	require.NoError(t, h.SQL.QueryRowContext(ctx,
		"SELECT permission_identifier FROM permissions WHERE id = "+seedBindAt(1), opReadUsersID).Scan(&permIdent))
	assert.Equal(t, "read-users", permIdent, "operator's read-users must roll back when version insert fails")
	assertRowCount000106(t, h, "refresh_tokens", 1)
	assertRowCount000106(t, h, "codes", 1)
	assertRowCount000106(t, h, "user_consents", 1)
	assertRowCount000106(t, h, "parked_requests", 1)
	assertRowCount000106(t, h, "roles", 0)
	assertRowCount000106(t, h, "roles_permissions", 0)

	version, dirty, verErr := h.Migrator.Version(ctx)
	require.NoError(t, verErr)
	assert.Equal(t, permissionRenames000105, version)
	assert.False(t, dirty)

	_, err = h.SQL.ExecContext(ctx, `
		DROP TRIGGER reject_schema_migrations_000106_trigger ON schema_migrations;
		DROP FUNCTION reject_schema_migrations_000106();
	`)
	require.NoError(t, err)

	require.NoError(t, h.Migrator.Migrate(ctx, finerAdmin000106))
	version, dirty, verErr = h.Migrator.Version(ctx)
	require.NoError(t, verErr)
	assert.Equal(t, finerAdmin000106, version)
	assert.False(t, dirty)

	assertRowCount000106(t, h, "permission_renames", 1)
	assertRowCount000106(t, h, "permissions", len(authServerPermissionDescriptions)+1)
	assertRowCount000106(t, h, "refresh_tokens", 0)
	assertRowCount000106(t, h, "codes", 0)
	assertRowCount000106(t, h, "user_consents", 0)
	assertRowCount000106(t, h, "parked_requests", 0)
	assertRowCount000106(t, h, "roles", len(standardAdministratorRoles))
	assertRowCount000106(t, h, "roles_permissions", len(standardAdministratorRoles))
}

func seedOriginalAuthServer000106(t *testing.T, h *isolatedDB) int64 {
	t.Helper()
	resID := seedResource(t, h, builtin.AuthServerResourceIdentifier, "Authentication Server")
	for _, ident := range originalAuthServerPermissions000106 {
		seedPermission(t, h, resID, ident, authServerPermissionDescriptions[ident])
	}
	return resID
}

func seedRole000106(t *testing.T, h *isolatedDB, identifier, description string, inID, inAccess bool) int64 {
	t.Helper()
	_, err := h.SQL.ExecContext(context.Background(),
		"INSERT INTO roles (role_identifier, description, include_in_id_token, include_in_access_token) VALUES ("+seedBinds(4)+")",
		identifier, description, inID, inAccess)
	require.NoErrorf(t, err, "seed role %s on %s", identifier, dbType())
	return seedIDByIdentifier(t, h, "roles", "role_identifier", identifier)
}

type roleRow000106 struct {
	id                   int64
	identifier           string
	description          string
	includeInIDToken     bool
	includeInAccessToken bool
}

// readAllRoles000106 projects only the columns roles carried at schema 000106 so historical 000106
// assertions stay valid at 000106's own schema even after later migrations add columns to roles.
func readAllRoles000106(t *testing.T, h *isolatedDB) map[string]roleRow000106 {
	t.Helper()
	rows, err := h.SQL.QueryContext(context.Background(),
		"SELECT id, role_identifier, description, include_in_id_token, include_in_access_token FROM roles")
	require.NoErrorf(t, err, "read roles at 000106 on %s", dbType())
	defer func() { _ = rows.Close() }()

	result := map[string]roleRow000106{}
	for rows.Next() {
		var r roleRow000106
		require.NoError(t, rows.Scan(&r.id, &r.identifier, &r.description, &r.includeInIDToken, &r.includeInAccessToken))
		result[r.identifier] = r
	}
	require.NoError(t, rows.Err())
	return result
}

func seedPermissionsBatch000106(t *testing.T, h *isolatedDB, resourceID int64, identifiers []string) {
	t.Helper()
	if len(identifiers) == 0 {
		return
	}
	ctx := context.Background()
	tx, err := h.SQL.BeginTx(ctx, nil)
	require.NoError(t, err)
	const batchSize = 250
	for start := 0; start < len(identifiers); start += batchSize {
		end := start + batchSize
		if end > len(identifiers) {
			end = len(identifiers)
		}
		var b strings.Builder
		b.WriteString("INSERT INTO permissions (permission_identifier, description, resource_id) VALUES ")
		for i, ident := range identifiers[start:end] {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, "('%s','Taken name',%d)", ident, resourceID)
		}
		_, execErr := tx.ExecContext(ctx, b.String())
		require.NoErrorf(t, execErr, "seed permissions batch on %s", dbType())
	}
	require.NoError(t, tx.Commit())
}

func seedPermissionWithExplicitID000106(t *testing.T, h *isolatedDB, id, resourceID int64, identifier, description string) {
	t.Helper()
	ctx := context.Background()
	if dbType() == data.MSSQL {
		_, err := h.SQL.ExecContext(ctx,
			"SET IDENTITY_INSERT [permissions] ON; "+
				"INSERT INTO [permissions] ([id], [permission_identifier], [description], [resource_id]) VALUES (@p1, @p2, @p3, @p4); "+
				"SET IDENTITY_INSERT [permissions] OFF;",
			id, identifier, description, resourceID)
		require.NoErrorf(t, err, "seed permission id=%d on mssql", id)
		return
	}
	_, err := h.SQL.ExecContext(ctx,
		"INSERT INTO permissions (id, permission_identifier, description, resource_id) VALUES ("+seedBinds(4)+")",
		id, identifier, description, resourceID)
	require.NoErrorf(t, err, "seed permission id=%d on %s", id, dbType())
}

func seedRefreshToken000106(t *testing.T, h *isolatedDB, userID, clientID int64, scope string) string {
	t.Helper()
	jti := fake.UUID()
	_, err := h.SQL.ExecContext(context.Background(),
		"INSERT INTO refresh_tokens (user_id, client_id, refresh_token_jti, previous_refresh_token_jti, first_refresh_token_jti, "+
			"session_identifier, refresh_token_type, scope, revoked) VALUES ("+seedBinds(9)+")",
		userID, clientID, jti, "", jti, "", "Offline", scope, false)
	require.NoErrorf(t, err, "seed refresh token with scope %q on %s", scope, dbType())
	return jti
}

func seedCode000106(t *testing.T, h *isolatedDB, userID, clientID int64, scope string, used bool) string {
	t.Helper()
	codeHash := "m106_code_" + fake.UUID()
	_, err := h.SQL.ExecContext(context.Background(),
		"INSERT INTO codes (code_hash, client_id, scope, state, nonce, redirect_uri, user_id, ip_address, user_agent, "+
			"response_mode, authenticated_at, session_identifier, acr_level, auth_methods, used) VALUES ("+seedBinds(15)+")",
		codeHash, clientID, scope, "state", "nonce", "https://example.com/cb", userID, "192.0.2.1", "probe",
		"query", time.Now().UTC().Truncate(time.Second), "session", "urn:goiabada:level1", "pwd", used)
	require.NoErrorf(t, err, "seed code with scope %q on %s", scope, dbType())
	return codeHash
}

func seedParkedRequest000106(t *testing.T, h *isolatedDB, handleHash string) {
	t.Helper()
	_, err := h.SQL.ExecContext(context.Background(),
		"INSERT INTO parked_requests (endpoint, handle_hash, request_form, expires_at) VALUES ("+seedBinds(4)+")",
		"/auth/authorize", handleHash, "scope=openid", time.Now().UTC().Add(5*time.Minute).Truncate(time.Second))
	require.NoErrorf(t, err, "seed parked request on %s", dbType())
}

func seedBrowserSession000106(t *testing.T, h *isolatedDB, sessionHash string) string {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	_, err := h.SQL.ExecContext(context.Background(),
		"INSERT INTO browser_sessions (owner, session_id_hash, data, last_accessed, expires_at) VALUES ("+seedBinds(5)+")",
		"authserver", sessionHash, "{}", now, now.Add(time.Hour))
	require.NoErrorf(t, err, "seed browser session on %s", dbType())
	return sessionHash
}

func assertCodeExists000106(t *testing.T, h *isolatedDB, codeHash string, want bool) {
	t.Helper()
	var count int
	require.NoError(t, h.SQL.QueryRowContext(context.Background(),
		"SELECT COUNT(*) FROM codes WHERE code_hash = "+seedBindAt(1), codeHash).Scan(&count))
	if want {
		assert.Equalf(t, 1, count, "code %s must be kept on %s", codeHash, dbType())
	} else {
		assert.Equalf(t, 0, count, "code %s must be deleted on %s", codeHash, dbType())
	}
}

func assertRowCount000106(t *testing.T, h *isolatedDB, table string, want int) {
	t.Helper()
	var count int
	require.NoErrorf(t, h.SQL.QueryRowContext(context.Background(), "SELECT COUNT(*) FROM "+table).Scan(&count),
		"count rows in %s on %s", table, dbType())
	assert.Equalf(t, want, count, "row count in %s on %s", table, dbType())
}

func installFailRolesPermissionsTrigger000106(t *testing.T, h *isolatedDB) {
	t.Helper()
	switch dbType() {
	case data.SQLite:
		mustExec(t, h.SQL, `CREATE TRIGGER trg_fail_m000106 BEFORE INSERT ON roles_permissions
			BEGIN SELECT RAISE(ABORT, 'injected m000106 failure'); END;`)
	case data.MySQL:
		mustExec(t, h.SQL, `CREATE TRIGGER trg_fail_m000106 BEFORE INSERT ON roles_permissions
			FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'injected m000106 failure'`)
	case data.Postgres:
		mustExec(t, h.SQL, `CREATE FUNCTION fn_fail_m000106() RETURNS TRIGGER AS $$
			BEGIN RAISE EXCEPTION 'injected m000106 failure'; END;
			$$ LANGUAGE plpgsql;
			CREATE TRIGGER trg_fail_m000106 BEFORE INSERT ON roles_permissions
			FOR EACH ROW EXECUTE FUNCTION fn_fail_m000106();`)
	case data.MSSQL:
		mustExec(t, h.SQL, `CREATE TRIGGER [trg_fail_m000106] ON [roles_permissions] AFTER INSERT AS
			BEGIN THROW 51000, 'injected m000106 failure', 1; END;`)
	}
}

func removeFailRolesPermissionsTrigger000106(t *testing.T, h *isolatedDB) {
	t.Helper()
	switch dbType() {
	case data.SQLite:
		mustExec(t, h.SQL, "DROP TRIGGER trg_fail_m000106")
	case data.MySQL:
		mustExec(t, h.SQL, "DROP TRIGGER trg_fail_m000106")
	case data.Postgres:
		mustExec(t, h.SQL, "DROP TRIGGER trg_fail_m000106 ON roles_permissions; DROP FUNCTION fn_fail_m000106();")
	case data.MSSQL:
		mustExec(t, h.SQL, "DROP TRIGGER [trg_fail_m000106]")
	}
}
