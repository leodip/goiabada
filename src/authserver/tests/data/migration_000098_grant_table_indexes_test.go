package datatests

import (
	"context"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The two versions migration 000098 sits between on all four engines.
const (
	beforeGrantTableIndexes000098 = 97
	grantTableIndexes000098       = 98
)

// grantTableIndex000098 describes one of the eight single-column non-unique indexes on the four
// grant tables (#944 decision 6, D1): created on SQLite, PostgreSQL and SQL Server, and renamed
// in place from InnoDB's inline foreign-key index name on MySQL so all four engines share the
// same index names.
type grantTableIndex000098 struct {
	table       string
	column      string
	name        string
	mysqlBefore string
}

var grantTableIndexes000098List = []grantTableIndex000098{
	{"users_permissions", "user_id", "idx_users_permissions_user_id", "fk_users_permissions_user"},
	{"users_permissions", "permission_id", "idx_users_permissions_permission_id", "fk_users_permissions_permission"},
	{"users_groups", "user_id", "idx_users_groups_user_id", "fk_users_groups_user"},
	{"users_groups", "group_id", "idx_users_groups_group_id", "fk_users_groups_group"},
	{"groups_permissions", "group_id", "idx_groups_permissions_group_id", "fk_groups_permissions_group"},
	{"groups_permissions", "permission_id", "idx_groups_permissions_permission_id", "fk_groups_permissions_permission"},
	{"clients_permissions", "client_id", "idx_clients_permissions_client_id", "fk_clients_permissions_client"},
	{"clients_permissions", "permission_id", "idx_clients_permissions_permission_id", "fk_clients_permissions_permission"},
}

// TestMigration000098_GrantTableIndexes exercises the migration that indexes both columns of the
// four grant tables (users_permissions, users_groups, groups_permissions, clients_permissions)
// under matching idx_<table>_<column> names on all four engines (#944 decision 6, D1).
//
// Run per dialect via: ./run-tests.sh --type data --db <sqlite|mysql|postgres|mssql>
//
//	--run TestMigration000098_GrantTableIndexes
func TestMigration000098_GrantTableIndexes(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newIsolatedDB(t)

	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeGrantTableIndexes000098),
		"migrate to %06d on %s", beforeGrantTableIndexes000098, dbType())

	// Polarity control for the uniqueness check below: idx_refresh_token_jti is UNIQUE on every
	// engine, so reading it as unique confirms the non-unique assertions below are not passing
	// because a catalog flag is read backwards.
	control := describeIndex(t, h, "refresh_tokens", "idx_refresh_token_jti")
	require.True(t, control.Exists, "control index idx_refresh_token_jti must exist below 000098")
	require.True(t, control.Unique,
		"idx_refresh_token_jti is UNIQUE on every engine; reading it as non-unique means the uniqueness flag is being read backwards")

	for _, ix := range grantTableIndexes000098List {
		before := describeIndex(t, h, ix.table, ix.name)
		require.Falsef(t, before.Exists,
			"%s.%s must not exist below 000098 on %s", ix.table, ix.name, dbType())
		if isMySQL000098() {
			oldShape := describeIndex(t, h, ix.table, ix.mysqlBefore)
			require.Truef(t, oldShape.Exists,
				"MySQL must carry %s.%s below 000098 before renaming it to %s",
				ix.table, ix.mysqlBefore, ix.name)
		}
	}

	require.NoErrorf(t, h.Migrator.Migrate(ctx, grantTableIndexes000098), "apply 000098 on %s", dbType())
	assertGrantTableIndexes000098(t, h, "after apply")

	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeGrantTableIndexes000098),
		"roll back 000098 to %06d on %s", beforeGrantTableIndexes000098, dbType())
	for _, ix := range grantTableIndexes000098List {
		assert.Falsef(t, describeIndex(t, h, ix.table, ix.name).Exists,
			"%s.%s must be gone after rolling back 000098 on %s", ix.table, ix.name, dbType())
		if isMySQL000098() {
			restored := describeIndex(t, h, ix.table, ix.mysqlBefore)
			assert.Truef(t, restored.Exists,
				"rolling back 000098 on MySQL must restore %s.%s", ix.table, ix.mysqlBefore)
			assert.Equalf(t, []string{ix.column}, restored.Columns,
				"restored %s.%s must cover %s", ix.table, ix.mysqlBefore, ix.column)
			assert.Falsef(t, restored.Unique,
				"restored %s.%s must remain non-unique", ix.table, ix.mysqlBefore)
			fk := dumpTable(t, h, ix.table).foreignKey(t, ix.column)
			assert.NotEmptyf(t, fk.RefTable,
				"the foreign key on %s.%s must survive rolling back 000098", ix.table, ix.column)
		}
	}

	require.NoErrorf(t, h.Migrator.Migrate(ctx, grantTableIndexes000098), "re-apply 000098 on %s", dbType())
	assertGrantTableIndexes000098(t, h, "after down/up round trip")
}

func assertGrantTableIndexes000098(t *testing.T, h *isolatedDB, phase string) {
	t.Helper()

	for _, ix := range grantTableIndexes000098List {
		shape := describeIndex(t, h, ix.table, ix.name)
		require.Truef(t, shape.Exists, "[%s] %s.%s is missing on %s", phase, ix.table, ix.name, dbType())
		assert.Equalf(t, []string{ix.column}, shape.Columns,
			"[%s] %s.%s must cover exactly %s on %s", phase, ix.table, ix.name, ix.column, dbType())
		assert.Falsef(t, shape.Unique,
			"[%s] %s.%s must not be unique on %s", phase, ix.table, ix.name, dbType())

		if isMySQL000098() {
			assert.Falsef(t, describeIndex(t, h, ix.table, ix.mysqlBefore).Exists,
				"[%s] %s.%s must be renamed away on MySQL rather than left beside %s",
				phase, ix.table, ix.mysqlBefore, ix.name)
		}

		fk := dumpTable(t, h, ix.table).foreignKey(t, ix.column)
		assert.NotEmptyf(t, fk.RefTable,
			"[%s] the foreign key on %s.%s must remain intact on %s", phase, ix.table, ix.column, dbType())
	}
}

func isMySQL000098() bool {
	return dbType() == data.MySQL
}
