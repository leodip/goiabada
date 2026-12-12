package datatests

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewUserDefaults_CRUDAndRead(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := migratedIsolatedDB(t)
	settingsID := seedSettings(t, h)

	createRole := func(identifier string) *record.Role {
		t.Helper()
		r := &record.Role{
			RoleIdentifier:      identifier,
			Description:         "Role " + identifier,
			VisibleToAllClients: true,
		}
		require.NoError(t, h.DB.CreateRole(ctx, nil, r))
		return r
	}
	createGroup := func(identifier string) *record.Group {
		t.Helper()
		g := &record.Group{
			GroupIdentifier: identifier,
			Description:     "Group " + identifier,
		}
		require.NoError(t, h.DB.CreateGroup(ctx, nil, g))
		return g
	}

	roleZ := createRole("z-role-" + fake.UUID()[:8])
	roleA := createRole("a-role-" + fake.UUID()[:8])
	roleUnselected := createRole("m-role-" + fake.UUID()[:8])
	groupZ := createGroup("z-group-" + fake.UUID()[:8])
	groupA := createGroup("a-group-" + fake.UUID()[:8])
	groupUnselected := createGroup("m-group-" + fake.UUID()[:8])

	t.Run("starts empty", func(t *testing.T) {
		got, err := h.DB.GetNewUserDefaults(ctx, nil, settingsID)
		require.NoError(t, err)
		assert.NotNil(t, got.Roles)
		assert.NotNil(t, got.Groups)
		assert.Empty(t, got.Roles)
		assert.Empty(t, got.Groups)
	})

	t.Run("zero parent ids are refused", func(t *testing.T) {
		require.Error(t, h.DB.CreateNewUserDefaultRole(ctx, nil, &record.NewUserDefaultRole{RoleID: roleA.ID}))
		require.Error(t, h.DB.CreateNewUserDefaultRole(ctx, nil, &record.NewUserDefaultRole{SettingsID: settingsID}))
		require.Error(t, h.DB.CreateNewUserDefaultGroup(ctx, nil, &record.NewUserDefaultGroup{GroupID: groupA.ID}))
		require.Error(t, h.DB.CreateNewUserDefaultGroup(ctx, nil, &record.NewUserDefaultGroup{SettingsID: settingsID}))
	})

	// Insert in reverse identifier order to verify deterministic identifier-ascending sorting.
	linkRoleZ := &record.NewUserDefaultRole{SettingsID: settingsID, RoleID: roleZ.ID}
	linkRoleA := &record.NewUserDefaultRole{SettingsID: settingsID, RoleID: roleA.ID}
	linkGroupZ := &record.NewUserDefaultGroup{SettingsID: settingsID, GroupID: groupZ.ID}
	linkGroupA := &record.NewUserDefaultGroup{SettingsID: settingsID, GroupID: groupA.ID}

	require.NoError(t, h.DB.CreateNewUserDefaultRole(ctx, nil, linkRoleZ))
	require.NoError(t, h.DB.CreateNewUserDefaultRole(ctx, nil, linkRoleA))
	require.NoError(t, h.DB.CreateNewUserDefaultGroup(ctx, nil, linkGroupZ))
	require.NoError(t, h.DB.CreateNewUserDefaultGroup(ctx, nil, linkGroupA))

	assert.NotZero(t, linkRoleZ.ID)
	assert.True(t, linkRoleZ.CreatedAt.Valid)
	assert.True(t, linkRoleZ.UpdatedAt.Valid)
	assert.NotZero(t, linkGroupZ.ID)
	assert.True(t, linkGroupZ.CreatedAt.Valid)
	assert.True(t, linkGroupZ.UpdatedAt.Valid)

	t.Run("link lookups and coherent sorted read exclude unselected targets", func(t *testing.T) {
		roleLinks, err := h.DB.GetNewUserDefaultRolesBySettingsID(ctx, nil, settingsID)
		require.NoError(t, err)
		require.Len(t, roleLinks, 2)
		assert.Equal(t, []int64{linkRoleZ.ID, linkRoleA.ID}, []int64{roleLinks[0].ID, roleLinks[1].ID})

		groupLinks, err := h.DB.GetNewUserDefaultGroupsBySettingsID(ctx, nil, settingsID)
		require.NoError(t, err)
		require.Len(t, groupLinks, 2)
		assert.Equal(t, []int64{linkGroupZ.ID, linkGroupA.ID}, []int64{groupLinks[0].ID, groupLinks[1].ID})

		got, err := h.DB.GetNewUserDefaults(ctx, nil, settingsID)
		require.NoError(t, err)
		assert.Equal(t, []record.NewUserDefaultRoleItem{
			{ID: roleA.ID, RoleIdentifier: roleA.RoleIdentifier},
			{ID: roleZ.ID, RoleIdentifier: roleZ.RoleIdentifier},
		}, got.Roles)
		assert.Equal(t, []record.NewUserDefaultGroupItem{
			{ID: groupA.ID, GroupIdentifier: groupA.GroupIdentifier},
			{ID: groupZ.ID, GroupIdentifier: groupZ.GroupIdentifier},
		}, got.Groups)

		_ = roleUnselected
		_ = groupUnselected
	})

	t.Run("duplicate links return ErrUniqueViolation and restore timestamps", func(t *testing.T) {
		origCreated := sql.NullTime{Time: time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC), Valid: true}
		origUpdated := sql.NullTime{Time: time.Date(2020, 1, 2, 3, 4, 6, 0, time.UTC), Valid: true}

		dupRole := &record.NewUserDefaultRole{
			SettingsID: settingsID,
			RoleID:     roleA.ID,
			CreatedAt:  origCreated,
			UpdatedAt:  origUpdated,
		}
		err := h.DB.CreateNewUserDefaultRole(ctx, nil, dupRole)
		require.ErrorIs(t, err, data.ErrUniqueViolation)
		assert.Equal(t, origCreated, dupRole.CreatedAt)
		assert.Equal(t, origUpdated, dupRole.UpdatedAt)
		assert.Zero(t, dupRole.ID)

		dupGroup := &record.NewUserDefaultGroup{
			SettingsID: settingsID,
			GroupID:    groupA.ID,
			CreatedAt:  origCreated,
			UpdatedAt:  origUpdated,
		}
		err = h.DB.CreateNewUserDefaultGroup(ctx, nil, dupGroup)
		require.ErrorIs(t, err, data.ErrUniqueViolation)
		assert.Equal(t, origCreated, dupGroup.CreatedAt)
		assert.Equal(t, origUpdated, dupGroup.UpdatedAt)
		assert.Zero(t, dupGroup.ID)
	})

	t.Run("renames retain identity and updated identifiers appear on read", func(t *testing.T) {
		roleZ.RoleIdentifier = "0-renamed-role-" + fake.UUID()[:8]
		require.NoError(t, h.DB.UpdateRole(ctx, nil, roleZ))
		groupZ.GroupIdentifier = "0-renamed-group-" + fake.UUID()[:8]
		require.NoError(t, h.DB.UpdateGroup(ctx, nil, groupZ))

		got, err := h.DB.GetNewUserDefaults(ctx, nil, settingsID)
		require.NoError(t, err)
		assert.Equal(t, []record.NewUserDefaultRoleItem{
			{ID: roleZ.ID, RoleIdentifier: roleZ.RoleIdentifier},
			{ID: roleA.ID, RoleIdentifier: roleA.RoleIdentifier},
		}, got.Roles)
		assert.Equal(t, []record.NewUserDefaultGroupItem{
			{ID: groupZ.ID, GroupIdentifier: groupZ.GroupIdentifier},
			{ID: groupA.ID, GroupIdentifier: groupA.GroupIdentifier},
		}, got.Groups)
	})

	t.Run("deleting a link removes only the link and leaves the target intact", func(t *testing.T) {
		require.NoError(t, h.DB.DeleteNewUserDefaultRole(ctx, nil, linkRoleA.ID))
		require.NoError(t, h.DB.DeleteNewUserDefaultGroup(ctx, nil, linkGroupA.ID))

		got, err := h.DB.GetNewUserDefaults(ctx, nil, settingsID)
		require.NoError(t, err)
		assert.Equal(t, []record.NewUserDefaultRoleItem{
			{ID: roleZ.ID, RoleIdentifier: roleZ.RoleIdentifier},
		}, got.Roles)
		assert.Equal(t, []record.NewUserDefaultGroupItem{
			{ID: groupZ.ID, GroupIdentifier: groupZ.GroupIdentifier},
		}, got.Groups)

		survivingRole, err := h.DB.GetRoleByID(ctx, nil, roleA.ID)
		require.NoError(t, err)
		assert.NotNil(t, survivingRole)
		survivingGroup, err := h.DB.GetGroupByID(ctx, nil, groupA.ID)
		require.NoError(t, err)
		assert.NotNil(t, survivingGroup)
	})

	t.Run("reads inside a transaction see uncommitted writes", func(t *testing.T) {
		var sawInsideTx record.NewUserDefaults
		err := h.DB.RunInTransaction(ctx, func(tx *sql.Tx) error {
			if err := h.DB.CreateNewUserDefaultRole(ctx, tx, &record.NewUserDefaultRole{
				SettingsID: settingsID,
				RoleID:     roleUnselected.ID,
			}); err != nil {
				return err
			}
			var readErr error
			sawInsideTx, readErr = h.DB.GetNewUserDefaults(ctx, tx, settingsID)
			return readErr
		})
		require.NoError(t, err)
		assert.Len(t, sawInsideTx.Roles, 2)
		assert.Equal(t, []record.NewUserDefaultRoleItem{
			{ID: roleZ.ID, RoleIdentifier: roleZ.RoleIdentifier},
			{ID: roleUnselected.ID, RoleIdentifier: roleUnselected.RoleIdentifier},
		}, sawInsideTx.Roles)
	})
}

func TestNewUserDefaults_InDefaultsChecks(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := migratedIsolatedDB(t)
	settingsID := seedSettings(t, h)

	createRole := func(identifier string) *record.Role {
		t.Helper()
		r := &record.Role{
			RoleIdentifier:      identifier,
			Description:         "Role " + identifier,
			VisibleToAllClients: true,
		}
		require.NoError(t, h.DB.CreateRole(ctx, nil, r))
		return r
	}
	createGroup := func(identifier string) *record.Group {
		t.Helper()
		g := &record.Group{
			GroupIdentifier: identifier,
			Description:     "Group " + identifier,
		}
		require.NoError(t, h.DB.CreateGroup(ctx, nil, g))
		return g
	}

	directDefaultRole := createRole("direct-default-" + fake.UUID()[:8])
	indirectDefaultRole := createRole("indirect-default-" + fake.UUID()[:8])
	otherGroupRole := createRole("other-group-role-" + fake.UUID()[:8])
	unrelatedRole := createRole("unrelated-role-" + fake.UUID()[:8])

	defaultGroup := createGroup("default-group-" + fake.UUID()[:8])
	ordinaryGroup := createGroup("ordinary-group-" + fake.UUID()[:8])

	defaultRoleLink := &record.NewUserDefaultRole{SettingsID: settingsID, RoleID: directDefaultRole.ID}
	require.NoError(t, h.DB.CreateNewUserDefaultRole(ctx, nil, defaultRoleLink))
	defaultGroupLink := &record.NewUserDefaultGroup{SettingsID: settingsID, GroupID: defaultGroup.ID}
	require.NoError(t, h.DB.CreateNewUserDefaultGroup(ctx, nil, defaultGroupLink))

	indirectGroupRole := &record.GroupRole{GroupID: defaultGroup.ID, RoleID: indirectDefaultRole.ID}
	require.NoError(t, h.DB.CreateGroupRole(ctx, nil, indirectGroupRole))
	require.NoError(t, h.DB.CreateGroupRole(ctx, nil, &record.GroupRole{GroupID: ordinaryGroup.ID, RoleID: otherGroupRole.ID}))

	t.Run("detects selected groups and direct or indirect default roles", func(t *testing.T) {
		inDefaults, err := h.DB.IsGroupInNewUserDefaults(ctx, nil, defaultGroup.ID)
		require.NoError(t, err)
		assert.True(t, inDefaults)

		inDefaults, err = h.DB.IsGroupInNewUserDefaults(ctx, nil, ordinaryGroup.ID)
		require.NoError(t, err)
		assert.False(t, inDefaults)

		inDefaults, err = h.DB.IsRoleInNewUserDefaults(ctx, nil, directDefaultRole.ID)
		require.NoError(t, err)
		assert.True(t, inDefaults)

		inDefaults, err = h.DB.IsRoleInNewUserDefaults(ctx, nil, indirectDefaultRole.ID)
		require.NoError(t, err)
		assert.True(t, inDefaults)

		inDefaults, err = h.DB.IsRoleInNewUserDefaults(ctx, nil, otherGroupRole.ID)
		require.NoError(t, err)
		assert.False(t, inDefaults)

		inDefaults, err = h.DB.IsRoleInNewUserDefaults(ctx, nil, unrelatedRole.ID)
		require.NoError(t, err)
		assert.False(t, inDefaults)
	})

	t.Run("former defaults are no longer reported once removed from defaults or group", func(t *testing.T) {
		require.NoError(t, h.DB.DeleteNewUserDefaultRole(ctx, nil, defaultRoleLink.ID))
		inDefaults, err := h.DB.IsRoleInNewUserDefaults(ctx, nil, directDefaultRole.ID)
		require.NoError(t, err)
		assert.False(t, inDefaults)

		require.NoError(t, h.DB.DeleteGroupRole(ctx, nil, indirectGroupRole.ID))
		inDefaults, err = h.DB.IsRoleInNewUserDefaults(ctx, nil, indirectDefaultRole.ID)
		require.NoError(t, err)
		assert.False(t, inDefaults)

		// Re-attach the role to the default group, then remove the group from defaults.
		reattached := &record.GroupRole{GroupID: defaultGroup.ID, RoleID: indirectDefaultRole.ID}
		require.NoError(t, h.DB.CreateGroupRole(ctx, nil, reattached))
		inDefaults, err = h.DB.IsRoleInNewUserDefaults(ctx, nil, indirectDefaultRole.ID)
		require.NoError(t, err)
		assert.True(t, inDefaults)

		require.NoError(t, h.DB.DeleteNewUserDefaultGroup(ctx, nil, defaultGroupLink.ID))
		inDefaults, err = h.DB.IsGroupInNewUserDefaults(ctx, nil, defaultGroup.ID)
		require.NoError(t, err)
		assert.False(t, inDefaults)

		inDefaults, err = h.DB.IsRoleInNewUserDefaults(ctx, nil, indirectDefaultRole.ID)
		require.NoError(t, err)
		assert.False(t, inDefaults)
	})

	t.Run("reads inside a transaction see uncommitted links", func(t *testing.T) {
		var sawRole, sawGroup, sawIndirect bool
		err := h.DB.RunInTransaction(ctx, func(tx *sql.Tx) error {
			if err := h.DB.CreateNewUserDefaultRole(ctx, tx, &record.NewUserDefaultRole{
				SettingsID: settingsID,
				RoleID:     unrelatedRole.ID,
			}); err != nil {
				return err
			}
			if err := h.DB.CreateNewUserDefaultGroup(ctx, tx, &record.NewUserDefaultGroup{
				SettingsID: settingsID,
				GroupID:    ordinaryGroup.ID,
			}); err != nil {
				return err
			}
			var checkErr error
			if sawRole, checkErr = h.DB.IsRoleInNewUserDefaults(ctx, tx, unrelatedRole.ID); checkErr != nil {
				return checkErr
			}
			if sawGroup, checkErr = h.DB.IsGroupInNewUserDefaults(ctx, tx, ordinaryGroup.ID); checkErr != nil {
				return checkErr
			}
			if sawIndirect, checkErr = h.DB.IsRoleInNewUserDefaults(ctx, tx, otherGroupRole.ID); checkErr != nil {
				return checkErr
			}
			return nil
		})
		require.NoError(t, err)
		assert.True(t, sawRole)
		assert.True(t, sawGroup)
		assert.True(t, sawIndirect)
	})
}
