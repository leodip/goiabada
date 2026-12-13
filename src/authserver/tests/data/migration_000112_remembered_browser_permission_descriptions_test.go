package datatests

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	beforeRememberedBrowserDescriptions000112 = 111
	rememberedBrowserDescriptions000112       = 112

	oldReadUsersDescription000112    = "Read users, groups, memberships, attributes, sessions and consents"
	newReadUsersDescription000112    = "Read users, groups, memberships, attributes, sessions, remembered browsers and consents"
	oldSupportUsersDescription000112 = "Find users, set new passwords, remove two-factor, end sessions, and enable and disable users"
	newSupportUsersDescription000112 = "Find, enable or disable users, set passwords, remove two-factor, end sessions and forget browsers"
)

// TestMigration000112_UpdatesStockDescriptionsAndNoOpRollback holds migration 000112
// (#1170 decision 14) on all four engines:
//
//   - updates read-users and support-users on the built-in authserver resource when their
//     description matches the exact stock text from 000106, advancing updated_at on changed rows;
//   - leaves other built-in authserver permissions, lookalike permissions on another resource,
//     permission IDs/identifiers, and all user/group/client/role grants untouched (including exact
//     unchanged updated_at on untouched rows);
//   - stepping down to 000111 is an intentional no-op that records version 111 while keeping the
//     updated wording and exact updated_at values intact;
//   - re-migrating from 000111 back up to 000112 is a safe no-op leaving updated_at untouched.
func TestMigration000112_UpdatesStockDescriptionsAndNoOpRollback(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newIsolatedDB(t)

	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeRememberedBrowserDescriptions000112),
		"migrate to %06d on %s", beforeRememberedBrowserDescriptions000112, dbType())

	beforeTables := listTables(t, h)
	baselineUpdatedAt := time.Date(2025, time.January, 15, 10, 20, 30, 0, time.UTC)

	authResID := seedResource(t, h, builtin.AuthServerResourceIdentifier, "Authorization server (system-level)")
	readUsersPermID := seedPermissionWithUpdatedAt000112(t, h, authResID,
		builtin.ReadUsersPermissionIdentifier, oldReadUsersDescription000112, baselineUpdatedAt)
	supportUsersPermID := seedPermissionWithUpdatedAt000112(t, h, authResID,
		builtin.SupportUsersPermissionIdentifier, oldSupportUsersDescription000112, baselineUpdatedAt)
	managePermID := seedPermissionWithUpdatedAt000112(t, h, authResID,
		builtin.ManagePermissionIdentifier, "Full administration, including administrators and administrative permissions", baselineUpdatedAt)

	otherResID := seedResource(t, h, "m000112-other", "Migration 000112 other resource")
	otherReadUsersPermID := seedPermissionWithUpdatedAt000112(t, h, otherResID,
		builtin.ReadUsersPermissionIdentifier, oldReadUsersDescription000112, baselineUpdatedAt)
	otherSupportUsersPermID := seedPermissionWithUpdatedAt000112(t, h, otherResID,
		builtin.SupportUsersPermissionIdentifier, oldSupportUsersDescription000112, baselineUpdatedAt)

	// Seed grants on both updated permissions across users, groups, clients, and roles.
	userID := seedUser(t, h, userSeed{Enabled: true})
	groupID := seedGroup(t, h, "m000112-group", "Migration 000112 Group")
	clientID := seedClient(t, h, "m000112-client")
	roleID := insertRoleDefaults000104(t, h, "m000112-role")
	seedUserPermission(t, h, userID, readUsersPermID)
	seedGroupPermission(t, h, groupID, supportUsersPermID)
	seedClientPermission(t, h, clientID, readUsersPermID)
	execJoinInsert000104(t, h, "roles_permissions", "role_id", "permission_id", roleID, supportUsersPermID)

	// Apply 000112.
	require.NoErrorf(t, h.Migrator.Migrate(ctx, rememberedBrowserDescriptions000112),
		"apply %06d on %s", rememberedBrowserDescriptions000112, dbType())

	assert.ElementsMatchf(t, beforeTables, listTables(t, h),
		"000112 is data-only and must not add or remove tables on %s", dbType())

	// Both stock authserver permissions updated, preserving IDs and identifiers, advancing updated_at.
	gotRead := readPermission000112(t, h, readUsersPermID)
	assert.Equal(t, builtin.ReadUsersPermissionIdentifier, gotRead.PermissionIdentifier)
	assert.Equal(t, newReadUsersDescription000112, gotRead.Description)
	require.Truef(t, gotRead.UpdatedAt.Valid, "updated read-users updated_at must be non-null on %s", dbType())
	assert.Truef(t, gotRead.UpdatedAt.Time.UTC().After(baselineUpdatedAt),
		"updated read-users updated_at %v must advance past baseline %v on %s", gotRead.UpdatedAt.Time, baselineUpdatedAt, dbType())

	gotSupport := readPermission000112(t, h, supportUsersPermID)
	assert.Equal(t, builtin.SupportUsersPermissionIdentifier, gotSupport.PermissionIdentifier)
	assert.Equal(t, newSupportUsersDescription000112, gotSupport.Description)
	require.Truef(t, gotSupport.UpdatedAt.Valid, "updated support-users updated_at must be non-null on %s", dbType())
	assert.Truef(t, gotSupport.UpdatedAt.Time.UTC().After(baselineUpdatedAt),
		"updated support-users updated_at %v must advance past baseline %v on %s", gotSupport.UpdatedAt.Time, baselineUpdatedAt, dbType())

	// Untouched authserver permission and lookalikes on another resource keep both description and updated_at.
	for _, untouched := range []struct {
		name string
		id   int64
		desc string
	}{
		{"authserver:manage", managePermID, "Full administration, including administrators and administrative permissions"},
		{"other:read-users", otherReadUsersPermID, oldReadUsersDescription000112},
		{"other:support-users", otherSupportUsersPermID, oldSupportUsersDescription000112},
	} {
		p := readPermission000112(t, h, untouched.id)
		assert.Equalf(t, untouched.desc, p.Description, "%s description on %s", untouched.name, dbType())
		require.Truef(t, p.UpdatedAt.Valid, "%s updated_at must remain set on %s", untouched.name, dbType())
		assert.Truef(t, p.UpdatedAt.Time.UTC().Equal(baselineUpdatedAt),
			"%s updated_at must stay %v, got %v on %s", untouched.name, baselineUpdatedAt, p.UpdatedAt.Time.UTC(), dbType())
	}

	// Grants remain untouched.
	assertRowCount000104(t, h, "users_permissions", 1)
	assertRowCount000104(t, h, "groups_permissions", 1)
	assertRowCount000104(t, h, "clients_permissions", 1)
	assertRowCount000104(t, h, "roles_permissions", 1)

	// Intentional no-op downgrade to 000111: succeeds cleanly and keeps updated wording and timestamps.
	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeRememberedBrowserDescriptions000112),
		"step down from %06d to %06d on %s", rememberedBrowserDescriptions000112, beforeRememberedBrowserDescriptions000112, dbType())

	version, dirty, err := h.Migrator.Version(ctx)
	require.NoError(t, err)
	assert.Equal(t, beforeRememberedBrowserDescriptions000112, version)
	assert.False(t, dirty)

	afterDownRead := readPermission000112(t, h, readUsersPermID)
	assert.Equal(t, newReadUsersDescription000112, afterDownRead.Description)
	assert.True(t, afterDownRead.UpdatedAt.Time.UTC().Equal(gotRead.UpdatedAt.Time.UTC()),
		"no-op down must not alter read-users updated_at")

	afterDownSupport := readPermission000112(t, h, supportUsersPermID)
	assert.Equal(t, newSupportUsersDescription000112, afterDownSupport.Description)
	assert.True(t, afterDownSupport.UpdatedAt.Time.UTC().Equal(gotSupport.UpdatedAt.Time.UTC()),
		"no-op down must not alter support-users updated_at")

	// Safe reapplication back up to 000112: succeeds and leaves descriptions and updated_at untouched.
	require.NoErrorf(t, h.Migrator.Migrate(ctx, rememberedBrowserDescriptions000112),
		"reapply %06d on %s", rememberedBrowserDescriptions000112, dbType())

	version, dirty, err = h.Migrator.Version(ctx)
	require.NoError(t, err)
	assert.Equal(t, rememberedBrowserDescriptions000112, version)
	assert.False(t, dirty)

	afterReapplyRead := readPermission000112(t, h, readUsersPermID)
	assert.Equal(t, newReadUsersDescription000112, afterReapplyRead.Description)
	assert.True(t, afterReapplyRead.UpdatedAt.Time.UTC().Equal(gotRead.UpdatedAt.Time.UTC()),
		"reapplying 000112 must not rewrite already-updated read-users updated_at")

	afterReapplySupport := readPermission000112(t, h, supportUsersPermID)
	assert.Equal(t, newSupportUsersDescription000112, afterReapplySupport.Description)
	assert.True(t, afterReapplySupport.UpdatedAt.Time.UTC().Equal(gotSupport.UpdatedAt.Time.UTC()),
		"reapplying 000112 must not rewrite already-updated support-users updated_at")
}

// TestMigration000112_KeepsCustomDescriptions holds 000112's exact-match predicate on all four
// engines: custom wording, case-only edits, and trailing-space edits on read-users and
// support-users are preserved with their original updated_at untouched.
func TestMigration000112_KeepsCustomDescriptions(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		identifier  string
		description string
	}{
		{"read-users custom wording", builtin.ReadUsersPermissionIdentifier, "Custom user read description"},
		{"read-users case difference", builtin.ReadUsersPermissionIdentifier, "read users, groups, memberships, attributes, sessions and consents"},
		{"read-users trailing space", builtin.ReadUsersPermissionIdentifier, oldReadUsersDescription000112 + " "},
		{"read-users embedded soft hyphen", builtin.ReadUsersPermissionIdentifier, "Read users, groups, memberships, attributes, ses\u00adsions and consents"},
		{"support-users custom wording", builtin.SupportUsersPermissionIdentifier, "Custom helpdesk support description"},
		{"support-users case difference", builtin.SupportUsersPermissionIdentifier, "find users, set new passwords, remove two-factor, end sessions, and enable and disable users"},
		{"support-users trailing space", builtin.SupportUsersPermissionIdentifier, oldSupportUsersDescription000112 + " "},
		{"support-users embedded soft hyphen", builtin.SupportUsersPermissionIdentifier, "Find users, set new pass\u00adwords, remove two-factor, end sessions, and enable and disable users"},
	}

	baselineUpdatedAt := time.Date(2025, time.February, 20, 8, 15, 0, 0, time.UTC)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			h := newIsolatedDB(t)

			require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeRememberedBrowserDescriptions000112),
				"migrate to %06d on %s", beforeRememberedBrowserDescriptions000112, dbType())

			authResID := seedResource(t, h, builtin.AuthServerResourceIdentifier, "Authorization server (system-level)")
			permID := seedPermissionWithUpdatedAt000112(t, h, authResID, tc.identifier, tc.description, baselineUpdatedAt)

			require.NoErrorf(t, h.Migrator.Migrate(ctx, rememberedBrowserDescriptions000112),
				"apply %06d on %s", rememberedBrowserDescriptions000112, dbType())

			got := readPermission000112(t, h, permID)
			assert.Equalf(t, tc.description, got.Description, "custom %s description must be preserved on %s", tc.identifier, dbType())
			require.Truef(t, got.UpdatedAt.Valid, "preserved %s updated_at must stay valid on %s", tc.identifier, dbType())
			assert.Truef(t, got.UpdatedAt.Time.UTC().Equal(baselineUpdatedAt),
				"preserved %s updated_at must stay %v, got %v on %s", tc.identifier, baselineUpdatedAt, got.UpdatedAt.Time.UTC(), dbType())
		})
	}
}

// TestMigration000112_AnEmptyDatabase holds 000112 to a fresh database with no authserver resource
// yet (before bootstrap runs): upgrading and stepping down both succeed without error.
func TestMigration000112_AnEmptyDatabase(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newIsolatedDB(t)

	require.NoErrorf(t, h.Migrator.Migrate(ctx, rememberedBrowserDescriptions000112),
		"migrate an empty database through %06d on %s", rememberedBrowserDescriptions000112, dbType())
	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeRememberedBrowserDescriptions000112),
		"step down an empty database to %06d on %s", beforeRememberedBrowserDescriptions000112, dbType())
	require.NoErrorf(t, h.Migrator.Migrate(ctx, rememberedBrowserDescriptions000112),
		"reapply %06d on an empty database on %s", rememberedBrowserDescriptions000112, dbType())
}

func seedPermissionWithUpdatedAt000112(t *testing.T, h *isolatedDB, resourceID int64, identifier, description string, updatedAt time.Time) int64 {
	t.Helper()
	permID := seedPermission(t, h, resourceID, identifier, description)
	_, err := h.SQL.ExecContext(context.Background(),
		"UPDATE permissions SET updated_at = "+seedBindAt(1)+" WHERE id = "+seedBindAt(2),
		sql.NullTime{Time: updatedAt.UTC(), Valid: true}, permID)
	require.NoErrorf(t, err, "pin updated_at for permission %s on %s", identifier, dbType())
	return permID
}

func readPermission000112(t *testing.T, h *isolatedDB, permID int64) *record.Permission {
	t.Helper()
	perm, err := h.DB.GetPermissionByID(context.Background(), nil, permID)
	require.NoError(t, err)
	require.NotNil(t, perm)
	return perm
}
