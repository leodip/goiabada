package permissions

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/data/mocks"
)

// The seventeen are pinned once, in core/builtin's TestAdministrativePermissionIdentifiers; the two
// administrative rows here keep the resource:permission parsing covered.
func TestIsAdministrativeScope_AnAuthServerAdministrativePermissionAndNothingElse(t *testing.T) {
	for _, scope := range []string{"authserver:manage", "authserver:support-users"} {
		assert.True(t, IsAdministrativeScope(scope), scope)
	}
	for _, scope := range []string{
		"authserver:manage-account",
		"authserver:custom-report",
		"other:manage",
		"other:admin-read",
		"other:read-users",
		"manage",
		"authserver",
		"authserver:",
		":manage",
		"Authserver:manage",
		"authserver:Manage",
		"authserver:manage ",
		" authserver:manage",
		"authserver:manage authserver:admin-read",
		"authserver:manage:x",
		"openid",
		"",
	} {
		assert.False(t, IsAdministrativeScope(scope), "%q", scope)
	}
}

// Every administrative scope names a built-in authserver permission, so the set cannot name a row
// the seed never writes.
func TestIsAdministrativeScope_EveryOneIsBuiltIn(t *testing.T) {
	builtIn := builtin.AuthServerPermissionIdentifiers()
	count := 0
	for _, identifier := range builtIn {
		if IsAdministrativeScope(builtin.AuthServerResourceIdentifier + ":" + identifier) {
			count++
		}
	}
	assert.Equal(t, 17, count)
}

// authServerRows is the authserver resource's permissions as the seed writes them, plus a custom
// one an operator added, each at an id unrelated to its position.
func authServerRows() []record.Permission {
	return []record.Permission{
		{ID: 41, PermissionIdentifier: "manage-account", ResourceID: 3},
		{ID: 42, PermissionIdentifier: "manage", ResourceID: 3},
		{ID: 43, PermissionIdentifier: "admin-read", ResourceID: 3},
		{ID: 44, PermissionIdentifier: "manage-users", ResourceID: 3},
		{ID: 45, PermissionIdentifier: "manage-clients", ResourceID: 3},
		{ID: 46, PermissionIdentifier: "manage-settings", ResourceID: 3},
		{ID: 47, PermissionIdentifier: "browser-sessions", ResourceID: 3},
		{ID: 48, PermissionIdentifier: "read-users", ResourceID: 3},
		{ID: 49, PermissionIdentifier: "read-clients", ResourceID: 3},
		{ID: 50, PermissionIdentifier: "read-settings", ResourceID: 3},
		{ID: 51, PermissionIdentifier: "read-audit-log", ResourceID: 3},
		{ID: 52, PermissionIdentifier: "support-users", ResourceID: 3},
		{ID: 53, PermissionIdentifier: "grant-permissions", ResourceID: 3},
		{ID: 54, PermissionIdentifier: "manage-branding", ResourceID: 3},
		{ID: 55, PermissionIdentifier: "manage-legal-documents", ResourceID: 3},
		{ID: 56, PermissionIdentifier: "manage-resources", ResourceID: 3},
		{ID: 57, PermissionIdentifier: "manage-keys", ResourceID: 3},
		{ID: 58, PermissionIdentifier: "manage-roles", ResourceID: 3},
		{ID: 59, PermissionIdentifier: "custom-report", ResourceID: 3},
	}
}

func TestAdministrativePermissions_MapsEachAdministrativeRowToItsScope(t *testing.T) {
	database := datamocks.NewDatabase(t)
	tx := &sql.Tx{}
	database.On("GetResourceByResourceIdentifier", mock.Anything, tx, "authserver").
		Return(&record.Resource{ID: 3, ResourceIdentifier: "authserver"}, nil).Once()
	database.On("GetPermissionsByResourceID", mock.Anything, tx, int64(3)).Return(authServerRows(), nil).Once()

	administrative, err := AdministrativePermissions(context.Background(), database, tx)

	require.NoError(t, err)
	assert.Equal(t, map[int64]string{
		42: "authserver:manage",
		43: "authserver:admin-read",
		44: "authserver:manage-users",
		45: "authserver:manage-clients",
		46: "authserver:manage-settings",
		47: "authserver:browser-sessions",
		48: "authserver:read-users",
		49: "authserver:read-clients",
		50: "authserver:read-settings",
		51: "authserver:read-audit-log",
		52: "authserver:support-users",
		53: "authserver:grant-permissions",
		54: "authserver:manage-branding",
		55: "authserver:manage-legal-documents",
		56: "authserver:manage-resources",
		57: "authserver:manage-keys",
		58: "authserver:manage-roles",
	}, administrative)
}

// A nil transaction reads outside any, as every caller outside a transaction passes.
func TestAdministrativePermissions_ReadsOutsideAnyTransactionOnNil(t *testing.T) {
	database := datamocks.NewDatabase(t)
	database.On("GetResourceByResourceIdentifier", mock.Anything, (*sql.Tx)(nil), "authserver").
		Return(&record.Resource{ID: 3, ResourceIdentifier: "authserver"}, nil).Once()
	database.On("GetPermissionsByResourceID", mock.Anything, (*sql.Tx)(nil), int64(3)).
		Return(slices.Clone(authServerRows()[:2]), nil).Once()

	administrative, err := AdministrativePermissions(context.Background(), database, nil)

	require.NoError(t, err)
	assert.Equal(t, map[int64]string{42: "authserver:manage"}, administrative)
}

func TestAdministrativePermissions_AMissingResourceIsAnError(t *testing.T) {
	database := datamocks.NewDatabase(t)
	database.On("GetResourceByResourceIdentifier", mock.Anything, (*sql.Tx)(nil), "authserver").Return(nil, nil).Once()

	administrative, err := AdministrativePermissions(context.Background(), database, nil)

	require.Error(t, err)
	assert.Nil(t, administrative)
}

func TestAdministrativePermissions_ReadFailuresAreErrors(t *testing.T) {
	t.Run("resource", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		cause := errors.New("resource read failed")
		database.On("GetResourceByResourceIdentifier", mock.Anything, (*sql.Tx)(nil), "authserver").Return(nil, cause).Once()

		administrative, err := AdministrativePermissions(context.Background(), database, nil)

		require.ErrorIs(t, err, cause)
		assert.Nil(t, administrative)
	})
	t.Run("permissions", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		cause := errors.New("permissions read failed")
		database.On("GetResourceByResourceIdentifier", mock.Anything, (*sql.Tx)(nil), "authserver").
			Return(&record.Resource{ID: 3, ResourceIdentifier: "authserver"}, nil).Once()
		database.On("GetPermissionsByResourceID", mock.Anything, (*sql.Tx)(nil), int64(3)).Return(nil, cause).Once()

		administrative, err := AdministrativePermissions(context.Background(), database, nil)

		require.ErrorIs(t, err, cause)
		assert.Nil(t, administrative)
	})
}
