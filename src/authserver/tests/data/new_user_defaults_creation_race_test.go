package datatests

import (
	"context"
	"database/sql"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/usercreation"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestApplyNewUserDefaults exercises ApplyNewUserDefaults directly on every engine: nil tx and
// zero user id refusals, empty defaults inserting no rows, and populated defaults writing direct
// roles and group memberships sorted by identifier while excluding roles inherited through groups
// (#1122 decisions 4, 5 and 6).
func TestApplyNewUserDefaults(t *testing.T) {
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

	userEmpty := createTestUserOn(t, h.DB)

	t.Run("requires a transaction and non-zero user id", func(t *testing.T) {
		_, err := h.DB.ApplyNewUserDefaults(ctx, nil, userEmpty.ID)
		require.Error(t, err)

		tx, err := h.DB.BeginTransaction(ctx)
		require.NoError(t, err)
		defer func() { _ = h.DB.RollbackTransaction(ctx, tx) }()
		_, err = h.DB.ApplyNewUserDefaults(ctx, tx, 0)
		require.Error(t, err)
	})

	t.Run("empty defaults insert no links and return empty non-nil slices", func(t *testing.T) {
		var applied record.NewUserDefaults
		err := h.DB.RunInTransaction(ctx, func(tx *sql.Tx) error {
			var applyErr error
			applied, applyErr = h.DB.ApplyNewUserDefaults(ctx, tx, userEmpty.ID)
			return applyErr
		})
		require.NoError(t, err)
		assert.NotNil(t, applied.Roles)
		assert.NotNil(t, applied.Groups)
		assert.Empty(t, applied.Roles)
		assert.Empty(t, applied.Groups)

		userRoles, err := h.DB.GetUserRolesByUserID(ctx, nil, userEmpty.ID)
		require.NoError(t, err)
		assert.Empty(t, userRoles)
		userGroups, err := h.DB.GetUserGroupsByUserID(ctx, nil, userEmpty.ID)
		require.NoError(t, err)
		assert.Empty(t, userGroups)
	})

	roleZ := createRole("z-default-" + fake.UUID()[:8])
	roleA := createRole("a-default-" + fake.UUID()[:8])
	roleInherited := createRole("inherited-through-group-" + fake.UUID()[:8])
	roleUnselected := createRole("unselected-role-" + fake.UUID()[:8])

	groupZ := createGroup("z-group-" + fake.UUID()[:8])
	groupA := createGroup("a-group-" + fake.UUID()[:8])
	groupUnselected := createGroup("unselected-group-" + fake.UUID()[:8])

	require.NoError(t, h.DB.CreateGroupRole(ctx, nil, &record.GroupRole{GroupID: groupA.ID, RoleID: roleInherited.ID}))
	require.NoError(t, h.DB.CreateNewUserDefaultRole(ctx, nil, &record.NewUserDefaultRole{SettingsID: settingsID, RoleID: roleZ.ID}))
	require.NoError(t, h.DB.CreateNewUserDefaultRole(ctx, nil, &record.NewUserDefaultRole{SettingsID: settingsID, RoleID: roleA.ID}))
	require.NoError(t, h.DB.CreateNewUserDefaultGroup(ctx, nil, &record.NewUserDefaultGroup{SettingsID: settingsID, GroupID: groupZ.ID}))
	require.NoError(t, h.DB.CreateNewUserDefaultGroup(ctx, nil, &record.NewUserDefaultGroup{SettingsID: settingsID, GroupID: groupA.ID}))
	_ = roleUnselected
	_ = groupUnselected

	t.Run("inserts direct defaults sorted by identifier and excludes inherited and unselected targets", func(t *testing.T) {
		user := createTestUserOn(t, h.DB)

		var applied record.NewUserDefaults
		err := h.DB.RunInTransaction(ctx, func(tx *sql.Tx) error {
			var applyErr error
			applied, applyErr = h.DB.ApplyNewUserDefaults(ctx, tx, user.ID)
			return applyErr
		})
		require.NoError(t, err)
		assert.Equal(t, []record.NewUserDefaultRoleItem{
			{ID: roleA.ID, RoleIdentifier: roleA.RoleIdentifier},
			{ID: roleZ.ID, RoleIdentifier: roleZ.RoleIdentifier},
		}, applied.Roles)
		assert.Equal(t, []record.NewUserDefaultGroupItem{
			{ID: groupA.ID, GroupIdentifier: groupA.GroupIdentifier},
			{ID: groupZ.ID, GroupIdentifier: groupZ.GroupIdentifier},
		}, applied.Groups)

		userRoles, err := h.DB.GetUserRolesByUserID(ctx, nil, user.ID)
		require.NoError(t, err)
		roleIDs := make([]int64, len(userRoles))
		for i, ur := range userRoles {
			roleIDs[i] = ur.RoleID
		}
		assert.ElementsMatch(t, []int64{roleA.ID, roleZ.ID}, roleIDs)

		userGroups, err := h.DB.GetUserGroupsByUserID(ctx, nil, user.ID)
		require.NoError(t, err)
		groupIDs := make([]int64, len(userGroups))
		for i, ug := range userGroups {
			groupIDs[i] = ug.GroupID
		}
		assert.ElementsMatch(t, []int64{groupA.ID, groupZ.ID}, groupIDs)
	})
}

// ensureCreationFixtures ensures db has a settings row and the built-in authserver resource with
// both manage and manage-account permissions, returning the settings row id.
func ensureCreationFixtures(t *testing.T, db data.Database) int64 {
	t.Helper()
	ctx := context.Background()

	settings, err := db.GetSettingsByID(ctx, nil, 1)
	require.NoError(t, err)
	if settings == nil {
		settings = &record.Settings{
			AppName:                "TestApp",
			Issuer:                 "https://test.example.com",
			PasswordPolicy:         record.PasswordPolicyMedium,
			AESEncryptionKeyLegacy: []byte{},
		}
		require.NoError(t, db.CreateSettings(ctx, nil, settings))
	}

	resource, err := db.GetResourceByResourceIdentifier(ctx, nil, builtin.AuthServerResourceIdentifier)
	require.NoError(t, err)
	if resource == nil {
		resource = &record.Resource{
			ResourceIdentifier: builtin.AuthServerResourceIdentifier,
			Description:        "Authorization server (system-level)",
		}
		require.NoError(t, db.CreateResource(ctx, nil, resource))
	}

	perms, err := db.GetPermissionsByResourceID(ctx, nil, resource.ID)
	require.NoError(t, err)
	have := make(map[string]bool, len(perms))
	for _, p := range perms {
		have[p.PermissionIdentifier] = true
	}
	for _, ident := range []string{builtin.ManagePermissionIdentifier, builtin.ManageAccountPermissionIdentifier} {
		if !have[ident] {
			require.NoError(t, db.CreatePermission(ctx, nil, &record.Permission{
				PermissionIdentifier: ident,
				Description:          ident,
				ResourceID:           resource.ID,
			}))
		}
	}

	return settings.ID
}

// parkedAfterApplyDefaults parks usercreation.Creator inside its transaction after applying
// defaults and before committing, while still holding AcquireManagePermissionRowForShare.
type parkedAfterApplyDefaults struct {
	data.Database
	b *barrier
}

func (d *parkedAfterApplyDefaults) ApplyNewUserDefaults(ctx context.Context, tx *sql.Tx, userID int64) (record.NewUserDefaults, error) {
	applied, err := d.Database.ApplyNewUserDefaults(ctx, tx, userID)
	if err == nil && tx != nil {
		d.b.arriveBefore(tx)
	}
	return applied, err
}

func newDefaultRole(t *testing.T, db data.Database, settingsID int64, prefix string) *record.Role {
	t.Helper()
	ctx := context.Background()
	role := &record.Role{
		RoleIdentifier:      prefix + "-" + fake.UUID()[:8],
		Description:         "Role " + prefix,
		VisibleToAllClients: true,
	}
	require.NoError(t, db.CreateRole(ctx, nil, role))
	t.Cleanup(func() { _ = db.DeleteRole(context.Background(), nil, role.ID) })
	require.NoError(t, db.CreateNewUserDefaultRole(ctx, nil, &record.NewUserDefaultRole{
		SettingsID: settingsID,
		RoleID:     role.ID,
	}))
	return role
}

func newDefaultGroup(t *testing.T, db data.Database, settingsID int64, prefix string) *record.Group {
	t.Helper()
	ctx := context.Background()
	group := &record.Group{
		GroupIdentifier: prefix + "-" + fake.UUID()[:8],
		Description:     "Group " + prefix,
	}
	require.NoError(t, db.CreateGroup(ctx, nil, group))
	t.Cleanup(func() { _ = db.DeleteGroup(context.Background(), nil, group.ID) })
	require.NoError(t, db.CreateNewUserDefaultGroup(ctx, nil, &record.NewUserDefaultGroup{
		SettingsID: settingsID,
		GroupID:    group.ID,
	}))
	return group
}

func deleteRoleUnderLock(ctx context.Context, db data.Database, roleID int64) error {
	return db.RunInTransaction(ctx, func(tx *sql.Tx) error {
		if _, err := db.AcquireManagePermissionRow(ctx, tx); err != nil {
			return err
		}
		return db.DeleteRole(ctx, tx, roleID)
	})
}

func deleteGroupUnderLock(ctx context.Context, db data.Database, groupID int64) error {
	return db.RunInTransaction(ctx, func(tx *sql.Tx) error {
		if _, err := db.AcquireManagePermissionRow(ctx, tx); err != nil {
			return err
		}
		return db.DeleteGroup(ctx, tx, groupID)
	})
}

// TestCreateUser_RacesRoleDeletion exercises both orders of account creation against deleting a
// selected default role on all four engines: sequential on every engine (including SQLite) and
// overlapping on MySQL, PostgreSQL and SQL Server (#1122 decision 5).
func TestCreateUser_RacesRoleDeletion(t *testing.T) {
	runCreateUserRacesRoleDeletion(t, database, func(t *testing.T) data.Database {
		skipWhereRemovalsCannotOverlap(t)
		return secondDatabase(t)
	})
}

// TestCreateUser_RacesGroupDeletion exercises both orders of account creation against deleting a
// selected default group on all four engines (#1122 decision 5).
func TestCreateUser_RacesGroupDeletion(t *testing.T) {
	runCreateUserRacesGroupDeletion(t, database, func(t *testing.T) data.Database {
		skipWhereRemovalsCannotOverlap(t)
		return secondDatabase(t)
	})
}

// TestCreateUser_RacesDeletion_RCSI runs the concurrent role and group deletion races on SQL
// Server with READ_COMMITTED_SNAPSHOT on. Skips on other engines.
func TestCreateUser_RacesDeletion_RCSI(t *testing.T) {
	f := rcsiDatabase(t)
	t.Run("role deletion", func(t *testing.T) {
		runCreateUserRacesRoleDeletion(t, f.primary, func(t *testing.T) data.Database { return f.secondary })
	})
	t.Run("group deletion", func(t *testing.T) {
		runCreateUserRacesGroupDeletion(t, f.primary, func(t *testing.T) data.Database { return f.secondary })
	})
}

func runCreateUserRacesRoleDeletion(t *testing.T, db data.Database, second func(t *testing.T) data.Database) {
	t.Run("sequential: creation first grants live role before cascade", func(t *testing.T) {
		ctx := context.Background()
		settingsID := ensureCreationFixtures(t, db)
		doomed := newDefaultRole(t, db, settingsID, "doomed-role")
		surviving := newDefaultRole(t, db, settingsID, "surviving-role")

		created, err := usercreation.New(db).CreateUser(ctx, &usercreation.Input{
			Email: "create-first-role-" + fake.UUID()[:8] + "@example.com",
		})
		require.NoError(t, err)
		require.NotNil(t, created)
		t.Cleanup(func() { _ = db.DeleteUser(context.Background(), nil, created.User.ID) })

		assert.Contains(t, created.Defaults.Roles, record.NewUserDefaultRoleItem{
			ID: doomed.ID, RoleIdentifier: doomed.RoleIdentifier,
		})
		assert.Contains(t, created.Defaults.Roles, record.NewUserDefaultRoleItem{
			ID: surviving.ID, RoleIdentifier: surviving.RoleIdentifier,
		})

		beforeDelete, err := db.GetUserRoleByUserIDAndRoleID(ctx, nil, created.User.ID, doomed.ID)
		require.NoError(t, err)
		require.NotNil(t, beforeDelete, "doomed role was granted before deletion")

		require.NoError(t, deleteRoleUnderLock(ctx, db, doomed.ID))

		afterDelete, err := db.GetUserRoleByUserIDAndRoleID(ctx, nil, created.User.ID, doomed.ID)
		require.NoError(t, err)
		assert.Nil(t, afterDelete, "cascade removed the deleted role from users_roles")
		kept, err := db.GetUserRoleByUserIDAndRoleID(ctx, nil, created.User.ID, surviving.ID)
		require.NoError(t, err)
		assert.NotNil(t, kept, "surviving default role remains")
		defaultsAfter, err := db.GetNewUserDefaults(ctx, nil, settingsID)
		require.NoError(t, err)
		assert.NotContains(t, defaultsAfter.Roles, record.NewUserDefaultRoleItem{
			ID: doomed.ID, RoleIdentifier: doomed.RoleIdentifier,
		})
	})

	t.Run("sequential: deletion first omits role cleanly", func(t *testing.T) {
		ctx := context.Background()
		settingsID := ensureCreationFixtures(t, db)
		doomed := newDefaultRole(t, db, settingsID, "doomed-role")
		surviving := newDefaultRole(t, db, settingsID, "surviving-role")

		require.NoError(t, deleteRoleUnderLock(ctx, db, doomed.ID))

		created, err := usercreation.New(db).CreateUser(ctx, &usercreation.Input{
			Email: "delete-first-role-" + fake.UUID()[:8] + "@example.com",
		})
		require.NoError(t, err)
		require.NotNil(t, created)
		t.Cleanup(func() { _ = db.DeleteUser(context.Background(), nil, created.User.ID) })

		assert.NotContains(t, created.Defaults.Roles, record.NewUserDefaultRoleItem{
			ID: doomed.ID, RoleIdentifier: doomed.RoleIdentifier,
		})
		assert.Contains(t, created.Defaults.Roles, record.NewUserDefaultRoleItem{
			ID: surviving.ID, RoleIdentifier: surviving.RoleIdentifier,
		})

		dangling, err := db.GetUserRoleByUserIDAndRoleID(ctx, nil, created.User.ID, doomed.ID)
		require.NoError(t, err)
		assert.Nil(t, dangling, "no dangling users_roles link")
		kept, err := db.GetUserRoleByUserIDAndRoleID(ctx, nil, created.User.ID, surviving.ID)
		require.NoError(t, err)
		assert.NotNil(t, kept)
	})

	t.Run("concurrent: creation holds shared lock while role deletion waits", func(t *testing.T) {
		other := second(t)
		ctx := context.Background()
		settingsID := ensureCreationFixtures(t, db)
		doomed := newDefaultRole(t, db, settingsID, "race-role")
		surviving := newDefaultRole(t, db, settingsID, "surviving-role")

		parked := newBarrier(t, "user creation holding the shared administrators' lock")
		type createOutcome struct {
			result *usercreation.Result
			err    error
		}
		createDone := make(chan createOutcome, 1)
		go func() {
			res, err := usercreation.New(&parkedAfterApplyDefaults{Database: db, b: parked}).CreateUser(ctx, &usercreation.Input{
				Email: "concurrent-create-first-role-" + fake.UUID()[:8] + "@example.com",
			})
			createDone <- createOutcome{res, err}
		}()

		holder := parked.awaitParked(t)
		deletion := goBlocked(t, "role deletion waiting for creation's shared lock", holder, func(reached func()) error {
			reached()
			return deleteRoleUnderLock(ctx, other, doomed.ID)
		})
		deletion.requireBlocked(t)
		deletion.requireStillWaiting(t)

		parked.releaseParked()
		outcome := awaitWorker(t, "user creation", createDone)
		require.NoError(t, outcome.err)
		require.NotNil(t, outcome.result)
		t.Cleanup(func() { _ = db.DeleteUser(context.Background(), nil, outcome.result.User.ID) })

		assert.Contains(t, outcome.result.Defaults.Roles, record.NewUserDefaultRoleItem{
			ID: doomed.ID, RoleIdentifier: doomed.RoleIdentifier,
		}, "creation committed before deletion, so it granted the live role")
		assert.Contains(t, outcome.result.Defaults.Roles, record.NewUserDefaultRoleItem{
			ID: surviving.ID, RoleIdentifier: surviving.RoleIdentifier,
		})

		require.NoError(t, deletion.await(t), "role deletion succeeds once creation releases the shared lock")

		dangling, err := db.GetUserRoleByUserIDAndRoleID(ctx, nil, outcome.result.User.ID, doomed.ID)
		require.NoError(t, err)
		assert.Nil(t, dangling, "cascade removed the deleted role from users_roles")
		kept, err := db.GetUserRoleByUserIDAndRoleID(ctx, nil, outcome.result.User.ID, surviving.ID)
		require.NoError(t, err)
		assert.NotNil(t, kept)
	})

	t.Run("concurrent: role deletion holds exclusive lock while creation waits and omits it", func(t *testing.T) {
		other := second(t)
		ctx := context.Background()
		settingsID := ensureCreationFixtures(t, db)
		doomed := newDefaultRole(t, db, settingsID, "race-role")
		surviving := newDefaultRole(t, db, settingsID, "surviving-role")

		tx, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		defer func() { _ = db.RollbackTransaction(ctx, tx) }()
		_, err = db.AcquireManagePermissionRow(ctx, tx)
		require.NoError(t, err)
		require.NoError(t, db.DeleteRole(ctx, tx, doomed.ID))

		type createOutcome struct {
			result *usercreation.Result
			err    error
		}
		creation := goBlocked(t, "user creation waiting for role deletion's exclusive lock", tx, func(reached func()) createOutcome {
			reached()
			res, createErr := usercreation.New(other).CreateUser(ctx, &usercreation.Input{
				Email: "concurrent-delete-first-role-" + fake.UUID()[:8] + "@example.com",
			})
			return createOutcome{res, createErr}
		})
		creation.requireBlocked(t)
		creation.requireStillWaiting(t)

		require.NoError(t, db.CommitTransaction(ctx, tx))
		outcome := creation.await(t)
		require.NoError(t, outcome.err, "creation always succeeds after a concurrent deletion commits")
		require.NotNil(t, outcome.result)
		t.Cleanup(func() { _ = db.DeleteUser(context.Background(), nil, outcome.result.User.ID) })

		assert.NotContains(t, outcome.result.Defaults.Roles, record.NewUserDefaultRoleItem{
			ID: doomed.ID, RoleIdentifier: doomed.RoleIdentifier,
		}, "creation waited for deletion and omitted the deleted role")
		assert.Contains(t, outcome.result.Defaults.Roles, record.NewUserDefaultRoleItem{
			ID: surviving.ID, RoleIdentifier: surviving.RoleIdentifier,
		})

		dangling, err := db.GetUserRoleByUserIDAndRoleID(ctx, nil, outcome.result.User.ID, doomed.ID)
		require.NoError(t, err)
		assert.Nil(t, dangling, "no dangling users_roles link")
		kept, err := db.GetUserRoleByUserIDAndRoleID(ctx, nil, outcome.result.User.ID, surviving.ID)
		require.NoError(t, err)
		assert.NotNil(t, kept)
	})
}

func runCreateUserRacesGroupDeletion(t *testing.T, db data.Database, second func(t *testing.T) data.Database) {
	t.Run("sequential: creation first grants live group before cascade", func(t *testing.T) {
		ctx := context.Background()
		settingsID := ensureCreationFixtures(t, db)
		doomed := newDefaultGroup(t, db, settingsID, "doomed-group")
		surviving := newDefaultGroup(t, db, settingsID, "surviving-group")

		created, err := usercreation.New(db).CreateUser(ctx, &usercreation.Input{
			Email: "create-first-group-" + fake.UUID()[:8] + "@example.com",
		})
		require.NoError(t, err)
		require.NotNil(t, created)
		t.Cleanup(func() { _ = db.DeleteUser(context.Background(), nil, created.User.ID) })

		assert.Contains(t, created.Defaults.Groups, record.NewUserDefaultGroupItem{
			ID: doomed.ID, GroupIdentifier: doomed.GroupIdentifier,
		})
		assert.Contains(t, created.Defaults.Groups, record.NewUserDefaultGroupItem{
			ID: surviving.ID, GroupIdentifier: surviving.GroupIdentifier,
		})

		beforeDelete, err := db.GetUserGroupByUserIDAndGroupID(ctx, nil, created.User.ID, doomed.ID)
		require.NoError(t, err)
		require.NotNil(t, beforeDelete, "doomed group was granted before deletion")

		require.NoError(t, deleteGroupUnderLock(ctx, db, doomed.ID))

		afterDelete, err := db.GetUserGroupByUserIDAndGroupID(ctx, nil, created.User.ID, doomed.ID)
		require.NoError(t, err)
		assert.Nil(t, afterDelete, "cascade removed the deleted group from users_groups")
		kept, err := db.GetUserGroupByUserIDAndGroupID(ctx, nil, created.User.ID, surviving.ID)
		require.NoError(t, err)
		assert.NotNil(t, kept, "surviving default group remains")
	})

	t.Run("sequential: deletion first omits group cleanly", func(t *testing.T) {
		ctx := context.Background()
		settingsID := ensureCreationFixtures(t, db)
		doomed := newDefaultGroup(t, db, settingsID, "doomed-group")
		surviving := newDefaultGroup(t, db, settingsID, "surviving-group")

		require.NoError(t, deleteGroupUnderLock(ctx, db, doomed.ID))

		created, err := usercreation.New(db).CreateUser(ctx, &usercreation.Input{
			Email: "delete-first-group-" + fake.UUID()[:8] + "@example.com",
		})
		require.NoError(t, err)
		require.NotNil(t, created)
		t.Cleanup(func() { _ = db.DeleteUser(context.Background(), nil, created.User.ID) })

		assert.NotContains(t, created.Defaults.Groups, record.NewUserDefaultGroupItem{
			ID: doomed.ID, GroupIdentifier: doomed.GroupIdentifier,
		})
		assert.Contains(t, created.Defaults.Groups, record.NewUserDefaultGroupItem{
			ID: surviving.ID, GroupIdentifier: surviving.GroupIdentifier,
		})

		dangling, err := db.GetUserGroupByUserIDAndGroupID(ctx, nil, created.User.ID, doomed.ID)
		require.NoError(t, err)
		assert.Nil(t, dangling, "no dangling users_groups link")
		kept, err := db.GetUserGroupByUserIDAndGroupID(ctx, nil, created.User.ID, surviving.ID)
		require.NoError(t, err)
		assert.NotNil(t, kept)
	})

	t.Run("concurrent: creation holds shared lock while group deletion waits", func(t *testing.T) {
		other := second(t)
		ctx := context.Background()
		settingsID := ensureCreationFixtures(t, db)
		doomed := newDefaultGroup(t, db, settingsID, "race-group")
		surviving := newDefaultGroup(t, db, settingsID, "surviving-group")

		parked := newBarrier(t, "user creation holding the shared administrators' lock")
		type createOutcome struct {
			result *usercreation.Result
			err    error
		}
		createDone := make(chan createOutcome, 1)
		go func() {
			res, err := usercreation.New(&parkedAfterApplyDefaults{Database: db, b: parked}).CreateUser(ctx, &usercreation.Input{
				Email: "concurrent-create-first-group-" + fake.UUID()[:8] + "@example.com",
			})
			createDone <- createOutcome{res, err}
		}()

		holder := parked.awaitParked(t)
		deletion := goBlocked(t, "group deletion waiting for creation's shared lock", holder, func(reached func()) error {
			reached()
			return deleteGroupUnderLock(ctx, other, doomed.ID)
		})
		deletion.requireBlocked(t)
		deletion.requireStillWaiting(t)

		parked.releaseParked()
		outcome := awaitWorker(t, "user creation", createDone)
		require.NoError(t, outcome.err)
		require.NotNil(t, outcome.result)
		t.Cleanup(func() { _ = db.DeleteUser(context.Background(), nil, outcome.result.User.ID) })

		assert.Contains(t, outcome.result.Defaults.Groups, record.NewUserDefaultGroupItem{
			ID: doomed.ID, GroupIdentifier: doomed.GroupIdentifier,
		}, "creation committed before deletion, so it granted the live group")
		assert.Contains(t, outcome.result.Defaults.Groups, record.NewUserDefaultGroupItem{
			ID: surviving.ID, GroupIdentifier: surviving.GroupIdentifier,
		})

		require.NoError(t, deletion.await(t), "group deletion succeeds once creation releases the shared lock")

		dangling, err := db.GetUserGroupByUserIDAndGroupID(ctx, nil, outcome.result.User.ID, doomed.ID)
		require.NoError(t, err)
		assert.Nil(t, dangling, "cascade removed the deleted group from users_groups")
		kept, err := db.GetUserGroupByUserIDAndGroupID(ctx, nil, outcome.result.User.ID, surviving.ID)
		require.NoError(t, err)
		assert.NotNil(t, kept)
	})

	t.Run("concurrent: group deletion holds exclusive lock while creation waits and omits it", func(t *testing.T) {
		other := second(t)
		ctx := context.Background()
		settingsID := ensureCreationFixtures(t, db)
		doomed := newDefaultGroup(t, db, settingsID, "race-group")
		surviving := newDefaultGroup(t, db, settingsID, "surviving-group")

		tx, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		defer func() { _ = db.RollbackTransaction(ctx, tx) }()
		_, err = db.AcquireManagePermissionRow(ctx, tx)
		require.NoError(t, err)
		require.NoError(t, db.DeleteGroup(ctx, tx, doomed.ID))

		type createOutcome struct {
			result *usercreation.Result
			err    error
		}
		creation := goBlocked(t, "user creation waiting for group deletion's exclusive lock", tx, func(reached func()) createOutcome {
			reached()
			res, createErr := usercreation.New(other).CreateUser(ctx, &usercreation.Input{
				Email: "concurrent-delete-first-group-" + fake.UUID()[:8] + "@example.com",
			})
			return createOutcome{res, createErr}
		})
		creation.requireBlocked(t)
		creation.requireStillWaiting(t)

		require.NoError(t, db.CommitTransaction(ctx, tx))
		outcome := creation.await(t)
		require.NoError(t, outcome.err, "creation always succeeds after a concurrent deletion commits")
		require.NotNil(t, outcome.result)
		t.Cleanup(func() { _ = db.DeleteUser(context.Background(), nil, outcome.result.User.ID) })

		assert.NotContains(t, outcome.result.Defaults.Groups, record.NewUserDefaultGroupItem{
			ID: doomed.ID, GroupIdentifier: doomed.GroupIdentifier,
		}, "creation waited for deletion and omitted the deleted group")
		assert.Contains(t, outcome.result.Defaults.Groups, record.NewUserDefaultGroupItem{
			ID: surviving.ID, GroupIdentifier: surviving.GroupIdentifier,
		})

		dangling, err := db.GetUserGroupByUserIDAndGroupID(ctx, nil, outcome.result.User.ID, doomed.ID)
		require.NoError(t, err)
		assert.Nil(t, dangling, "no dangling users_groups link")
		kept, err := db.GetUserGroupByUserIDAndGroupID(ctx, nil, outcome.result.User.ID, surviving.ID)
		require.NoError(t, err)
		assert.NotNil(t, kept)
	})
}
