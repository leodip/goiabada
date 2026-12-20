package datatests

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	beforeSupportUsersRecoveryCodesDescription000121 = 120
	supportUsersRecoveryCodesDescription000121       = 121

	oldSupportUsersDescription000121 = "Find, enable or disable users, set passwords, remove two-factor, end sessions and forget browsers"
	newSupportUsersDescription000121 = "Find, enable, disable users, set passwords, remove two-factor, recovery codes, sessions and browsers"
)

// TestMigration000121_UpdatesStockDescriptionAndNoOpRollback holds migration 000121 (#1272) on
// all four engines:
//
//   - updates support-users on the built-in authserver resource when its description matches the
//     exact stock text from 000112, advancing updated_at on the changed row;
//   - leaves another built-in authserver permission carrying the same 000112 description text and
//     a lookalike support-users permission on another resource untouched (both description and
//     exact updated_at), verifying the permission_identifier and resource_id predicates;
//   - stepping down to 000120 is an intentional no-op that records version 120 while keeping the
//     updated wording and exact updated_at intact;
//   - re-migrating from 000120 back up to 000121 is a safe no-op leaving updated_at untouched.
func TestMigration000121_UpdatesStockDescriptionAndNoOpRollback(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newIsolatedDB(t)

	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeSupportUsersRecoveryCodesDescription000121),
		"migrate to %06d on %s", beforeSupportUsersRecoveryCodesDescription000121, dbType())

	beforeTables := listTables(t, h)
	baselineUpdatedAt := time.Date(2025, time.March, 10, 14, 30, 0, 0, time.UTC)

	authResID := seedResource(t, h, builtin.AuthServerResourceIdentifier, "Authorization server (system-level)")
	supportUsersPermID := seedPermissionWithUpdatedAt000112(t, h, authResID,
		builtin.SupportUsersPermissionIdentifier, oldSupportUsersDescription000121, baselineUpdatedAt)
	// Seed another authserver permission with the exact 000112 support-users wording so a dropped
	// permission_identifier predicate would mistakenly rewrite it.
	managePermID := seedPermissionWithUpdatedAt000112(t, h, authResID,
		builtin.ManagePermissionIdentifier, oldSupportUsersDescription000121, baselineUpdatedAt)

	otherResID := seedResource(t, h, "m000121-other", "Migration 000121 other resource")
	otherSupportUsersPermID := seedPermissionWithUpdatedAt000112(t, h, otherResID,
		builtin.SupportUsersPermissionIdentifier, oldSupportUsersDescription000121, baselineUpdatedAt)

	// Apply 000121.
	require.NoErrorf(t, h.Migrator.Migrate(ctx, supportUsersRecoveryCodesDescription000121),
		"apply %06d on %s", supportUsersRecoveryCodesDescription000121, dbType())

	assert.ElementsMatchf(t, beforeTables, listTables(t, h),
		"000121 is data-only and must not add or remove tables on %s", dbType())

	gotSupport := readPermission000112(t, h, supportUsersPermID)
	assert.Equal(t, builtin.SupportUsersPermissionIdentifier, gotSupport.PermissionIdentifier)
	assert.Equal(t, newSupportUsersDescription000121, gotSupport.Description)
	require.Truef(t, gotSupport.UpdatedAt.Valid, "updated support-users updated_at must be non-null on %s", dbType())
	assert.Truef(t, gotSupport.UpdatedAt.Time.UTC().After(baselineUpdatedAt),
		"updated support-users updated_at %v must advance past baseline %v on %s", gotSupport.UpdatedAt.Time, baselineUpdatedAt, dbType())

	for _, untouched := range []struct {
		name string
		id   int64
	}{
		{"authserver:manage", managePermID},
		{"other:support-users", otherSupportUsersPermID},
	} {
		p := readPermission000112(t, h, untouched.id)
		assert.Equalf(t, oldSupportUsersDescription000121, p.Description, "%s description on %s", untouched.name, dbType())
		require.Truef(t, p.UpdatedAt.Valid, "%s updated_at must remain set on %s", untouched.name, dbType())
		assert.Truef(t, p.UpdatedAt.Time.UTC().Equal(baselineUpdatedAt),
			"%s updated_at must stay %v, got %v on %s", untouched.name, baselineUpdatedAt, p.UpdatedAt.Time.UTC(), dbType())
	}

	// Intentional no-op downgrade to 000120: succeeds cleanly and keeps updated wording and timestamp.
	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeSupportUsersRecoveryCodesDescription000121),
		"step down from %06d to %06d on %s", supportUsersRecoveryCodesDescription000121, beforeSupportUsersRecoveryCodesDescription000121, dbType())

	version, dirty, err := h.Migrator.Version(ctx)
	require.NoError(t, err)
	assert.Equal(t, beforeSupportUsersRecoveryCodesDescription000121, version)
	assert.False(t, dirty)

	afterDown := readPermission000112(t, h, supportUsersPermID)
	assert.Equal(t, newSupportUsersDescription000121, afterDown.Description)
	assert.True(t, afterDown.UpdatedAt.Time.UTC().Equal(gotSupport.UpdatedAt.Time.UTC()),
		"no-op down must not alter support-users updated_at")

	// Safe reapplication back up to 000121: succeeds and leaves description and updated_at untouched.
	require.NoErrorf(t, h.Migrator.Migrate(ctx, supportUsersRecoveryCodesDescription000121),
		"reapply %06d on %s", supportUsersRecoveryCodesDescription000121, dbType())

	version, dirty, err = h.Migrator.Version(ctx)
	require.NoError(t, err)
	assert.Equal(t, supportUsersRecoveryCodesDescription000121, version)
	assert.False(t, dirty)

	afterReapply := readPermission000112(t, h, supportUsersPermID)
	assert.Equal(t, newSupportUsersDescription000121, afterReapply.Description)
	assert.True(t, afterReapply.UpdatedAt.Time.UTC().Equal(gotSupport.UpdatedAt.Time.UTC()),
		"reapplying 000121 must not rewrite already-updated support-users updated_at")
}

// TestMigration000121_KeepsCustomDescriptions holds 000121's exact-match predicate on all four
// engines: custom wording, case-only edits, trailing-space edits, and embedded default-ignorable
// code points (U+00AD) on support-users are preserved with their original updated_at untouched.
// All cases run serially against one isolated database to avoid paying four full 0->120
// migrations per engine.
func TestMigration000121_KeepsCustomDescriptions(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newIsolatedDB(t)

	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeSupportUsersRecoveryCodesDescription000121),
		"migrate to %06d on %s", beforeSupportUsersRecoveryCodesDescription000121, dbType())

	baselineUpdatedAt := time.Date(2025, time.March, 20, 8, 15, 0, 0, time.UTC)
	authResID := seedResource(t, h, builtin.AuthServerResourceIdentifier, "Authorization server (system-level)")
	permID := seedPermissionWithUpdatedAt000112(t, h, authResID,
		builtin.SupportUsersPermissionIdentifier, "placeholder", baselineUpdatedAt)

	cases := []struct {
		name        string
		description string
	}{
		{"custom wording", "Custom helpdesk support description"},
		{"case difference", "find, enable or disable users, set passwords, remove two-factor, end sessions and forget browsers"},
		{"trailing space", oldSupportUsersDescription000121 + " "},
		{"embedded soft hyphen", "Find, enable or disable users, set pass\u00adwords, remove two-factor, end sessions and forget browsers"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := h.SQL.ExecContext(ctx,
				"UPDATE permissions SET description = "+seedBindAt(1)+", updated_at = "+seedBindAt(2)+" WHERE id = "+seedBindAt(3),
				tc.description, sql.NullTime{Time: baselineUpdatedAt.UTC(), Valid: true}, permID)
			require.NoErrorf(t, err, "set custom support-users description on %s", dbType())

			require.NoErrorf(t, h.Migrator.Migrate(ctx, supportUsersRecoveryCodesDescription000121),
				"apply %06d on %s", supportUsersRecoveryCodesDescription000121, dbType())

			got := readPermission000112(t, h, permID)
			assert.Equalf(t, tc.description, got.Description, "custom support-users description must be preserved on %s", dbType())
			require.Truef(t, got.UpdatedAt.Valid, "preserved support-users updated_at must stay valid on %s", dbType())
			assert.Truef(t, got.UpdatedAt.Time.UTC().Equal(baselineUpdatedAt),
				"preserved support-users updated_at must stay %v, got %v on %s", baselineUpdatedAt, got.UpdatedAt.Time.UTC(), dbType())

			require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeSupportUsersRecoveryCodesDescription000121),
				"step down to %06d before next case on %s", beforeSupportUsersRecoveryCodesDescription000121, dbType())
		})
	}
}
