package datatests

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func createTestRole(t *testing.T) *record.Role {
	t.Helper()
	role := &record.Role{
		RoleIdentifier:       "test_role_" + fake.LetterN(8),
		Description:          "Test Role Description",
		IncludeInIDToken:     true,
		IncludeInAccessToken: true,
		VisibleToAllClients:  true,
	}
	require.NoError(t, database.CreateRole(context.Background(), nil, role))
	return role
}

func grantToRole(t *testing.T, db data.Database, roleID, permissionID int64) *record.RolePermission {
	t.Helper()
	rp := &record.RolePermission{RoleID: roleID, PermissionID: permissionID}
	require.NoError(t, db.CreateRolePermission(context.Background(), nil, rp))
	return rp
}

func giveRoleToUser(t *testing.T, db data.Database, userID, roleID int64) *record.UserRole {
	t.Helper()
	ur := &record.UserRole{UserID: userID, RoleID: roleID}
	require.NoError(t, db.CreateUserRole(context.Background(), nil, ur))
	return ur
}

func giveRoleToClient(t *testing.T, db data.Database, clientID, roleID int64) *record.ClientRole {
	t.Helper()
	cr := &record.ClientRole{ClientID: clientID, RoleID: roleID}
	require.NoError(t, db.CreateClientRole(context.Background(), nil, cr))
	return cr
}

func giveRoleToGroup(t *testing.T, db data.Database, groupID, roleID int64) *record.GroupRole {
	t.Helper()
	gr := &record.GroupRole{GroupID: groupID, RoleID: roleID}
	require.NoError(t, db.CreateGroupRole(context.Background(), nil, gr))
	return gr
}

func makeRoleVisibleToClient(t *testing.T, db data.Database, roleID, clientID int64) *record.RoleVisibleClient {
	t.Helper()
	rvc := &record.RoleVisibleClient{RoleID: roleID, ClientID: clientID}
	require.NoError(t, db.CreateRoleVisibleClient(context.Background(), nil, rvc))
	return rvc
}

func TestCreateRole(t *testing.T) {
	ctx := context.Background()
	role := &record.Role{
		RoleIdentifier:       "test_role_" + fake.LetterN(8),
		Description:          "Test Role",
		IncludeInIDToken:     true,
		IncludeInAccessToken: false,
		VisibleToAllClients:  true,
	}

	require.NoError(t, database.CreateRole(ctx, nil, role))
	assert.NotZero(t, role.ID)
	assert.True(t, role.CreatedAt.Valid && !role.CreatedAt.Time.IsZero())
	assert.True(t, role.UpdatedAt.Valid && !role.UpdatedAt.Time.IsZero())

	got, err := database.GetRoleByID(ctx, nil, role.ID)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, role.RoleIdentifier, got.RoleIdentifier)
	assert.Equal(t, role.Description, got.Description)
	assert.Equal(t, role.IncludeInIDToken, got.IncludeInIDToken)
	assert.Equal(t, role.IncludeInAccessToken, got.IncludeInAccessToken)
	assert.True(t, got.VisibleToAllClients, "visible_to_all_clients = true must round-trip")

	// Explicit false persists across every single-row and multi-row role read.
	restricted := &record.Role{
		RoleIdentifier:       "test_role_" + fake.LetterN(8),
		Description:          "Restricted Role",
		IncludeInIDToken:     false,
		IncludeInAccessToken: true,
		VisibleToAllClients:  false,
	}
	require.NoError(t, database.CreateRole(ctx, nil, restricted))
	gotRestricted, err := database.GetRoleByID(ctx, nil, restricted.ID)
	require.NoError(t, err)
	require.NotNil(t, gotRestricted)
	assert.False(t, gotRestricted.VisibleToAllClients, "explicit visible_to_all_clients = false must persist")

	byIdent, err := database.GetRoleByRoleIdentifier(ctx, nil, restricted.RoleIdentifier)
	require.NoError(t, err)
	require.NotNil(t, byIdent)
	assert.False(t, byIdent.VisibleToAllClients, "GetRoleByRoleIdentifier must read visible_to_all_clients")

	byIDs, err := database.GetRolesByIDs(ctx, nil, []int64{role.ID, restricted.ID})
	require.NoError(t, err)
	require.Len(t, byIDs, 2)
	visByID := map[int64]bool{}
	for _, r := range byIDs {
		visByID[r.ID] = r.VisibleToAllClients
	}
	assert.True(t, visByID[role.ID])
	assert.False(t, visByID[restricted.ID])

	// Duplicate identifier must surface ErrUniqueViolation on every engine.
	dup := &record.Role{
		RoleIdentifier:       role.RoleIdentifier,
		Description:          "Duplicate",
		IncludeInIDToken:     true,
		IncludeInAccessToken: true,
		VisibleToAllClients:  true,
	}
	err = database.CreateRole(ctx, nil, dup)
	require.Error(t, err)
	require.ErrorIs(t, err, data.ErrUniqueViolation)
}

func TestUpdateRole(t *testing.T) {
	ctx := context.Background()
	role := createTestRole(t)
	other := createTestRole(t)

	role.RoleIdentifier = "updated_role_" + fake.LetterN(8)
	role.Description = "Updated Description"
	role.IncludeInIDToken = false
	role.IncludeInAccessToken = false
	role.VisibleToAllClients = false

	time.Sleep(timestampTick)

	require.NoError(t, database.UpdateRole(ctx, nil, role))

	got, err := database.GetRoleByID(ctx, nil, role.ID)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, role.RoleIdentifier, got.RoleIdentifier)
	assert.Equal(t, role.Description, got.Description)
	assert.False(t, got.IncludeInIDToken)
	assert.False(t, got.IncludeInAccessToken)
	assert.False(t, got.VisibleToAllClients)
	assert.True(t, got.UpdatedAt.Time.After(got.CreatedAt.Time))

	role.VisibleToAllClients = true
	require.NoError(t, database.UpdateRole(ctx, nil, role))
	got, err = database.GetRoleByID(ctx, nil, role.ID)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.True(t, got.VisibleToAllClients)

	// Updating onto another role's identifier surfaces ErrUniqueViolation.
	role.RoleIdentifier = other.RoleIdentifier
	err = database.UpdateRole(ctx, nil, role)
	require.Error(t, err)
	require.ErrorIs(t, err, data.ErrUniqueViolation)

	// Zero ID is refused.
	require.Error(t, database.UpdateRole(ctx, nil, &record.Role{}))
}

func TestGetRoleByRoleIdentifierIsCaseSensitive(t *testing.T) {
	ctx := context.Background()
	lower := "case_role_" + strings.ToLower(fake.LetterN(6))
	upper := strings.ToUpper(lower)

	lowerRole := &record.Role{RoleIdentifier: lower, Description: "lowercase", IncludeInIDToken: true, IncludeInAccessToken: true}
	require.NoError(t, database.CreateRole(ctx, nil, lowerRole))

	upperRole := &record.Role{RoleIdentifier: upper, Description: "uppercase", IncludeInIDToken: true, IncludeInAccessToken: true}
	require.NoError(t, database.CreateRole(ctx, nil, upperRole))

	for _, tc := range []struct {
		name   string
		lookup string
		wantID int64
	}{
		{"lowercase resolves lowercase role", lower, lowerRole.ID},
		{"uppercase resolves uppercase role", upper, upperRole.ID},
		{"mis-cased resolves nothing", "Case_Role_" + strings.ToUpper(lower[10:]), 0},
		{"trailing space resolves nothing", lower + " ", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := database.GetRoleByRoleIdentifier(ctx, nil, tc.lookup)
			require.NoError(t, err)
			if tc.wantID == 0 {
				assert.Nil(t, got)
				return
			}
			require.NotNil(t, got)
			assert.Equal(t, tc.wantID, got.ID)
		})
	}
}

func TestGetRolesByIDsAndGetAllRoles(t *testing.T) {
	ctx := context.Background()
	role1 := createTestRole(t)
	role2 := createTestRole(t)

	empty, err := database.GetRolesByIDs(ctx, nil, nil)
	require.NoError(t, err)
	assert.Empty(t, empty)

	byIDs, err := database.GetRolesByIDs(ctx, nil, []int64{role1.ID, role2.ID, 999999999})
	require.NoError(t, err)
	require.Len(t, byIDs, 2)
	assert.ElementsMatch(t, []int64{role1.ID, role2.ID}, []int64{byIDs[0].ID, byIDs[1].ID})

	all, err := database.GetAllRoles(ctx, nil)
	require.NoError(t, err)
	found1, found2 := false, false
	for _, r := range all {
		if r.ID == role1.ID {
			found1 = true
		}
		if r.ID == role2.ID {
			found2 = true
		}
	}
	assert.True(t, found1, "role1 must appear in GetAllRoles")
	assert.True(t, found2, "role2 must appear in GetAllRoles")
}

func TestDeleteRole_CascadesAllDependentRows(t *testing.T) {
	ctx := context.Background()
	role := createTestRole(t)
	otherRole := createTestRole(t)
	resource := createTestResource(t)
	permission := createTestPermission(t, resource)
	user := createTestUser(t)
	client := createTestClient(t)
	group := createTestGroup(t)

	rolePerm := grantToRole(t, database, role.ID, permission.ID)
	userRole := giveRoleToUser(t, database, user.ID, role.ID)
	clientRole := giveRoleToClient(t, database, client.ID, role.ID)
	groupRole := giveRoleToGroup(t, database, group.ID, role.ID)
	roleVisible := makeRoleVisibleToClient(t, database, role.ID, client.ID)
	otherVisible := makeRoleVisibleToClient(t, database, otherRole.ID, client.ID)

	require.NoError(t, database.DeleteRole(ctx, nil, role.ID))

	deletedRole, err := database.GetRoleByID(ctx, nil, role.ID)
	require.NoError(t, err)
	assert.Nil(t, deletedRole, "role must be gone")

	deletedRP, err := database.GetRolePermissionByID(ctx, nil, rolePerm.ID)
	require.NoError(t, err)
	assert.Nil(t, deletedRP, "roles_permissions must cascade from roles")

	deletedUR, err := database.GetUserRoleByID(ctx, nil, userRole.ID)
	require.NoError(t, err)
	assert.Nil(t, deletedUR, "users_roles must cascade from roles")

	deletedCR, err := database.GetClientRoleByID(ctx, nil, clientRole.ID)
	require.NoError(t, err)
	assert.Nil(t, deletedCR, "clients_roles must cascade from roles")

	deletedGR, err := database.GetGroupRoleByID(ctx, nil, groupRole.ID)
	require.NoError(t, err)
	assert.Nil(t, deletedGR, "groups_roles must cascade from roles")

	deletedRV, err := database.GetRoleVisibleClientByID(ctx, nil, roleVisible.ID)
	require.NoError(t, err)
	assert.Nil(t, deletedRV, "roles_visible_clients must cascade from roles")

	survivingOtherRV, err := database.GetRoleVisibleClientByID(ctx, nil, otherVisible.ID)
	require.NoError(t, err)
	assert.NotNil(t, survivingOtherRV, "deleting a role must leave other roles' visibility rows intact")

	// Independent parents must survive.
	survivingPerm, err := database.GetPermissionByID(ctx, nil, permission.ID)
	require.NoError(t, err)
	assert.NotNil(t, survivingPerm, "deleting a role must not delete its permissions")
	survivingUser, err := database.GetUserByID(ctx, nil, user.ID)
	require.NoError(t, err)
	assert.NotNil(t, survivingUser, "deleting a role must not delete its users")
	survivingClient, err := database.GetClientByID(ctx, nil, client.ID)
	require.NoError(t, err)
	assert.NotNil(t, survivingClient, "deleting a role must not delete its clients")
	survivingGroup, err := database.GetGroupByID(ctx, nil, group.ID)
	require.NoError(t, err)
	assert.NotNil(t, survivingGroup, "deleting a role must not delete its groups")

	// Deleting a missing role is a no-op.
	require.NoError(t, database.DeleteRole(ctx, nil, 999999999))
}

func TestRoleLoadPermissionsAndRolesLoadPermissions(t *testing.T) {
	ctx := context.Background()
	resource := createTestResource(t)
	permA := createTestPermission(t, resource)
	permB := createTestPermission(t, resource)

	roleA := createTestRole(t)
	roleB := createTestRole(t)
	roleEmpty := createTestRole(t)

	grantToRole(t, database, roleA.ID, permA.ID)
	grantToRole(t, database, roleA.ID, permB.ID)
	grantToRole(t, database, roleB.ID, permB.ID)

	require.NoError(t, database.RoleLoadPermissions(ctx, nil, roleA))
	require.Len(t, roleA.Permissions, 2)
	assert.ElementsMatch(t, []int64{permA.ID, permB.ID}, []int64{roleA.Permissions[0].ID, roleA.Permissions[1].ID})

	require.NoError(t, database.RoleLoadPermissions(ctx, nil, nil))

	roles := []record.Role{*roleA, *roleB, *roleEmpty}
	roles[0].Permissions = nil
	require.NoError(t, database.RolesLoadPermissions(ctx, nil, roles))
	assert.Len(t, roles[0].Permissions, 2)
	require.Len(t, roles[1].Permissions, 1)
	assert.Equal(t, permB.ID, roles[1].Permissions[0].ID)
	assert.Empty(t, roles[2].Permissions)
}

func TestRoleJoinTables_CRUDAndUniqueViolations(t *testing.T) {
	ctx := context.Background()
	role := createTestRole(t)
	otherRole := createTestRole(t)
	resource := createTestResource(t)
	perm := createTestPermission(t, resource)
	user := createTestUser(t)
	client := createTestClient(t)
	group := createTestGroup(t)

	t.Run("roles_permissions", func(t *testing.T) {
		require.Error(t, database.CreateRolePermission(ctx, nil, &record.RolePermission{PermissionID: perm.ID}))
		require.Error(t, database.CreateRolePermission(ctx, nil, &record.RolePermission{RoleID: role.ID}))

		rp := grantToRole(t, database, role.ID, perm.ID)
		assert.NotZero(t, rp.ID)

		byID, err := database.GetRolePermissionByID(ctx, nil, rp.ID)
		require.NoError(t, err)
		require.NotNil(t, byID)
		assert.Equal(t, role.ID, byID.RoleID)
		assert.Equal(t, perm.ID, byID.PermissionID)

		byPair, err := database.GetRolePermissionByRoleIDAndPermissionID(ctx, nil, role.ID, perm.ID)
		require.NoError(t, err)
		require.NotNil(t, byPair)
		assert.Equal(t, rp.ID, byPair.ID)

		byRole, err := database.GetRolePermissionsByRoleID(ctx, nil, role.ID)
		require.NoError(t, err)
		require.Len(t, byRole, 1)
		assert.Equal(t, rp.ID, byRole[0].ID)

		byRoles, err := database.GetRolePermissionsByRoleIDs(ctx, nil, []int64{role.ID, otherRole.ID})
		require.NoError(t, err)
		require.Len(t, byRoles, 1)

		empty, err := database.GetRolePermissionsByRoleIDs(ctx, nil, nil)
		require.NoError(t, err)
		assert.Empty(t, empty)

		dupErr := database.CreateRolePermission(ctx, nil, &record.RolePermission{RoleID: role.ID, PermissionID: perm.ID})
		require.Error(t, dupErr)
		require.ErrorIs(t, dupErr, data.ErrUniqueViolation)

		require.NoError(t, database.DeleteRolePermission(ctx, nil, rp.ID))
		gone, err := database.GetRolePermissionByID(ctx, nil, rp.ID)
		require.NoError(t, err)
		assert.Nil(t, gone)
	})

	t.Run("users_roles", func(t *testing.T) {
		require.Error(t, database.CreateUserRole(ctx, nil, &record.UserRole{RoleID: role.ID}))
		require.Error(t, database.CreateUserRole(ctx, nil, &record.UserRole{UserID: user.ID}))

		ur := giveRoleToUser(t, database, user.ID, role.ID)
		assert.NotZero(t, ur.ID)

		byID, err := database.GetUserRoleByID(ctx, nil, ur.ID)
		require.NoError(t, err)
		require.NotNil(t, byID)
		assert.Equal(t, user.ID, byID.UserID)
		assert.Equal(t, role.ID, byID.RoleID)

		byPair, err := database.GetUserRoleByUserIDAndRoleID(ctx, nil, user.ID, role.ID)
		require.NoError(t, err)
		require.NotNil(t, byPair)
		assert.Equal(t, ur.ID, byPair.ID)

		byUser, err := database.GetUserRolesByUserID(ctx, nil, user.ID)
		require.NoError(t, err)
		require.Len(t, byUser, 1)
		assert.Equal(t, ur.ID, byUser[0].ID)

		byUsers, err := database.GetUserRolesByUserIDs(ctx, nil, []int64{user.ID})
		require.NoError(t, err)
		require.Len(t, byUsers, 1)

		empty, err := database.GetUserRolesByUserIDs(ctx, nil, nil)
		require.NoError(t, err)
		assert.Empty(t, empty)

		dupErr := database.CreateUserRole(ctx, nil, &record.UserRole{UserID: user.ID, RoleID: role.ID})
		require.Error(t, dupErr)
		require.ErrorIs(t, dupErr, data.ErrUniqueViolation)

		require.NoError(t, database.DeleteUserRole(ctx, nil, ur.ID))
		gone, err := database.GetUserRoleByID(ctx, nil, ur.ID)
		require.NoError(t, err)
		assert.Nil(t, gone)
	})

	t.Run("clients_roles", func(t *testing.T) {
		require.Error(t, database.CreateClientRole(ctx, nil, &record.ClientRole{RoleID: role.ID}))
		require.Error(t, database.CreateClientRole(ctx, nil, &record.ClientRole{ClientID: client.ID}))

		cr := giveRoleToClient(t, database, client.ID, role.ID)
		assert.NotZero(t, cr.ID)

		byID, err := database.GetClientRoleByID(ctx, nil, cr.ID)
		require.NoError(t, err)
		require.NotNil(t, byID)
		assert.Equal(t, client.ID, byID.ClientID)
		assert.Equal(t, role.ID, byID.RoleID)

		byPair, err := database.GetClientRoleByClientIDAndRoleID(ctx, nil, client.ID, role.ID)
		require.NoError(t, err)
		require.NotNil(t, byPair)
		assert.Equal(t, cr.ID, byPair.ID)

		byClient, err := database.GetClientRolesByClientID(ctx, nil, client.ID)
		require.NoError(t, err)
		require.Len(t, byClient, 1)
		assert.Equal(t, cr.ID, byClient[0].ID)

		byClients, err := database.GetClientRolesByClientIDs(ctx, nil, []int64{client.ID})
		require.NoError(t, err)
		require.Len(t, byClients, 1)

		empty, err := database.GetClientRolesByClientIDs(ctx, nil, nil)
		require.NoError(t, err)
		assert.Empty(t, empty)

		dupErr := database.CreateClientRole(ctx, nil, &record.ClientRole{ClientID: client.ID, RoleID: role.ID})
		require.Error(t, dupErr)
		require.ErrorIs(t, dupErr, data.ErrUniqueViolation)

		require.NoError(t, database.DeleteClientRole(ctx, nil, cr.ID))
		gone, err := database.GetClientRoleByID(ctx, nil, cr.ID)
		require.NoError(t, err)
		assert.Nil(t, gone)
	})

	t.Run("groups_roles", func(t *testing.T) {
		require.Error(t, database.CreateGroupRole(ctx, nil, &record.GroupRole{RoleID: role.ID}))
		require.Error(t, database.CreateGroupRole(ctx, nil, &record.GroupRole{GroupID: group.ID}))

		gr := giveRoleToGroup(t, database, group.ID, role.ID)
		assert.NotZero(t, gr.ID)

		byID, err := database.GetGroupRoleByID(ctx, nil, gr.ID)
		require.NoError(t, err)
		require.NotNil(t, byID)
		assert.Equal(t, group.ID, byID.GroupID)
		assert.Equal(t, role.ID, byID.RoleID)

		byPair, err := database.GetGroupRoleByGroupIDAndRoleID(ctx, nil, group.ID, role.ID)
		require.NoError(t, err)
		require.NotNil(t, byPair)
		assert.Equal(t, gr.ID, byPair.ID)

		byGroup, err := database.GetGroupRolesByGroupID(ctx, nil, group.ID)
		require.NoError(t, err)
		require.Len(t, byGroup, 1)
		assert.Equal(t, gr.ID, byGroup[0].ID)

		byGroups, err := database.GetGroupRolesByGroupIDs(ctx, nil, []int64{group.ID})
		require.NoError(t, err)
		require.Len(t, byGroups, 1)

		empty, err := database.GetGroupRolesByGroupIDs(ctx, nil, nil)
		require.NoError(t, err)
		assert.Empty(t, empty)

		dupErr := database.CreateGroupRole(ctx, nil, &record.GroupRole{GroupID: group.ID, RoleID: role.ID})
		require.Error(t, dupErr)
		require.ErrorIs(t, dupErr, data.ErrUniqueViolation)

		require.NoError(t, database.DeleteGroupRole(ctx, nil, gr.ID))
		gone, err := database.GetGroupRoleByID(ctx, nil, gr.ID)
		require.NoError(t, err)
		assert.Nil(t, gone)
	})

	t.Run("roles_visible_clients", func(t *testing.T) {
		require.Error(t, database.CreateRoleVisibleClient(ctx, nil, &record.RoleVisibleClient{ClientID: client.ID}))
		require.Error(t, database.CreateRoleVisibleClient(ctx, nil, &record.RoleVisibleClient{RoleID: role.ID}))

		client2 := createTestClient(t)
		client3 := createTestClient(t)
		unaskedRole := createTestRole(t)

		// Add in non-ascending client_id order (client3, client) to verify stable id order.
		rvc1 := makeRoleVisibleToClient(t, database, role.ID, client3.ID)
		rvc2 := makeRoleVisibleToClient(t, database, role.ID, client.ID)
		rvcOther := makeRoleVisibleToClient(t, database, otherRole.ID, client.ID)
		makeRoleVisibleToClient(t, database, unaskedRole.ID, client2.ID)
		assert.NotZero(t, rvc1.ID)
		assert.True(t, rvc1.CreatedAt.Valid, "created_at is stamped")

		// Visibility links do not create client role holder assignments.
		clientRoles, err := database.GetClientRolesByClientID(ctx, nil, client3.ID)
		require.NoError(t, err)
		assert.Empty(t, clientRoles, "roles_visible_clients must stay independent of clients_roles")

		byID, err := database.GetRoleVisibleClientByID(ctx, nil, rvc1.ID)
		require.NoError(t, err)
		require.NotNil(t, byID)
		assert.Equal(t, role.ID, byID.RoleID)
		assert.Equal(t, client3.ID, byID.ClientID)

		byPair, err := database.GetRoleVisibleClientByRoleIDAndClientID(ctx, nil, role.ID, client3.ID)
		require.NoError(t, err)
		require.NotNil(t, byPair)
		assert.Equal(t, rvc1.ID, byPair.ID)

		byRole, err := database.GetRoleVisibleClientsByRoleID(ctx, nil, role.ID)
		require.NoError(t, err)
		require.Len(t, byRole, 2)
		assert.Equal(t, []int64{rvc1.ID, rvc2.ID}, []int64{byRole[0].ID, byRole[1].ID})

		byRoles, err := database.GetRoleVisibleClientsByRoleIDs(ctx, nil, []int64{role.ID, otherRole.ID, role.ID, 999999999})
		require.NoError(t, err)
		require.Len(t, byRoles, 3, "only the named roles' visibility links, deduplicated, excluding unaskedRole")
		assert.Equal(t, []int64{rvc1.ID, rvc2.ID, rvcOther.ID}, []int64{byRoles[0].ID, byRoles[1].ID, byRoles[2].ID})

		// Empty input issues no statement (cancelled context would fail if it reached the driver).
		empty, err := database.GetRoleVisibleClientsByRoleIDs(cancelled(), nil, nil)
		require.NoError(t, err)
		assert.Empty(t, empty)
		empty, err = database.GetRoleVisibleClientsByRoleIDs(cancelled(), nil, []int64{})
		require.NoError(t, err)
		assert.Empty(t, empty)

		byClient, err := database.GetRoleVisibleClientsByClientID(ctx, nil, client.ID)
		require.NoError(t, err)
		require.Len(t, byClient, 2)
		assert.Equal(t, []int64{rvc2.ID, rvcOther.ID}, []int64{byClient[0].ID, byClient[1].ID})

		dupErr := database.CreateRoleVisibleClient(ctx, nil, &record.RoleVisibleClient{RoleID: role.ID, ClientID: client3.ID})
		require.Error(t, dupErr)
		require.ErrorIs(t, dupErr, data.ErrUniqueViolation)

		require.NoError(t, database.DeleteRoleVisibleClient(ctx, nil, rvc1.ID))
		gone, err := database.GetRoleVisibleClientByID(ctx, nil, rvc1.ID)
		require.NoError(t, err)
		assert.Nil(t, gone)
	})

	t.Run("deleting a client removes it from visibility lists and leaves an emptied restricted role restricted", func(t *testing.T) {
		sharedRestricted := &record.Role{
			RoleIdentifier:       "vis_shared_" + fake.LetterN(8),
			Description:          "Two chosen clients",
			IncludeInIDToken:     true,
			IncludeInAccessToken: true,
			VisibleToAllClients:  false,
		}
		require.NoError(t, database.CreateRole(ctx, nil, sharedRestricted))

		soleRestricted := &record.Role{
			RoleIdentifier:       "vis_sole_" + fake.LetterN(8),
			Description:          "One chosen client",
			IncludeInIDToken:     true,
			IncludeInAccessToken: true,
			VisibleToAllClients:  false,
		}
		require.NoError(t, database.CreateRole(ctx, nil, soleRestricted))

		deletedClient := createTestClient(t)
		keptClient := createTestClient(t)

		makeRoleVisibleToClient(t, database, sharedRestricted.ID, deletedClient.ID)
		keptLink := makeRoleVisibleToClient(t, database, sharedRestricted.ID, keptClient.ID)
		makeRoleVisibleToClient(t, database, soleRestricted.ID, deletedClient.ID)

		require.NoError(t, database.DeleteClient(ctx, nil, deletedClient.ID))

		sharedLinks, err := database.GetRoleVisibleClientsByRoleID(ctx, nil, sharedRestricted.ID)
		require.NoError(t, err)
		require.Len(t, sharedLinks, 1)
		assert.Equal(t, keptLink.ID, sharedLinks[0].ID)

		soleLinks, err := database.GetRoleVisibleClientsByRoleID(ctx, nil, soleRestricted.ID)
		require.NoError(t, err)
		assert.Empty(t, soleLinks, "sole restricted role has an empty visibility list after its client is deleted")

		deletedLinks, err := database.GetRoleVisibleClientsByClientID(ctx, nil, deletedClient.ID)
		require.NoError(t, err)
		assert.Empty(t, deletedLinks)

		for _, id := range []int64{sharedRestricted.ID, soleRestricted.ID} {
			gotRole, rErr := database.GetRoleByID(ctx, nil, id)
			require.NoError(t, rErr)
			require.NotNil(t, gotRole, "deleting a client must not delete the role")
			assert.False(t, gotRole.VisibleToAllClients, "deleting a client must keep restricted role restricted")
		}

		// Reusing the deleted client's identifier on a new client does not inherit the deleted visibility.
		reusedClient := &record.Client{ClientIdentifier: deletedClient.ClientIdentifier, Enabled: true}
		require.NoError(t, database.CreateClient(ctx, nil, reusedClient))
		reusedLinks, err := database.GetRoleVisibleClientsByClientID(ctx, nil, reusedClient.ID)
		require.NoError(t, err)
		assert.Empty(t, reusedLinks, "a new client reusing a deleted identifier must not inherit visibility rows")
	})
}

func TestRoleHoldersAndPermissionRolesPaginated(t *testing.T) {
	ctx := context.Background()

	t.Run("GetRolesByPermissionIDPaginated", func(t *testing.T) {
		resource := createTestResource(t)
		perm := createTestPermission(t, resource)
		otherPerm := createTestPermission(t, resource)

		roleA := &record.Role{RoleIdentifier: "a_role_" + fake.LetterN(6), IncludeInIDToken: true, IncludeInAccessToken: true}
		roleB := &record.Role{RoleIdentifier: "b_role_" + fake.LetterN(6), IncludeInIDToken: true, IncludeInAccessToken: true}
		roleC := &record.Role{RoleIdentifier: "c_role_" + fake.LetterN(6), IncludeInIDToken: true, IncludeInAccessToken: true}
		roleOther := &record.Role{RoleIdentifier: "d_role_" + fake.LetterN(6), IncludeInIDToken: true, IncludeInAccessToken: true}
		for _, r := range []*record.Role{roleC, roleA, roleB, roleOther} {
			require.NoError(t, database.CreateRole(ctx, nil, r))
		}
		grantToRole(t, database, roleA.ID, perm.ID)
		grantToRole(t, database, roleB.ID, perm.ID)
		grantToRole(t, database, roleC.ID, perm.ID)
		grantToRole(t, database, roleOther.ID, otherPerm.ID)

		p1, total, err := database.GetRolesByPermissionIDPaginated(ctx, nil, perm.ID, 1, 2)
		require.NoError(t, err)
		assert.Equal(t, 3, total)
		require.Len(t, p1, 2)
		assert.Equal(t, []int64{roleA.ID, roleB.ID}, []int64{p1[0].ID, p1[1].ID})

		p2, total, err := database.GetRolesByPermissionIDPaginated(ctx, nil, perm.ID, 2, 2)
		require.NoError(t, err)
		assert.Equal(t, 3, total)
		require.Len(t, p2, 1)
		assert.Equal(t, roleC.ID, p2[0].ID)

		_, _, err = database.GetRolesByPermissionIDPaginated(ctx, nil, 0, 1, 10)
		require.Error(t, err)
	})

	t.Run("GetRoleUsersPaginated", func(t *testing.T) {
		role := createTestRole(t)
		otherRole := createTestRole(t)
		userA := createUserWithGivenName(t, "Alpha_"+fake.LetterN(6))
		userB := createUserWithGivenName(t, "Beta_"+fake.LetterN(6))
		userC := createUserWithGivenName(t, "Gamma_"+fake.LetterN(6))
		userOther := createUserWithGivenName(t, "Delta_"+fake.LetterN(6))

		giveRoleToUser(t, database, userC.ID, role.ID)
		giveRoleToUser(t, database, userA.ID, role.ID)
		giveRoleToUser(t, database, userB.ID, role.ID)
		giveRoleToUser(t, database, userOther.ID, otherRole.ID)

		// A user who holds the role only through a group is NOT a direct user holder.
		group := createTestGroup(t)
		giveRoleToGroup(t, database, group.ID, role.ID)
		indirectUser := createUserWithGivenName(t, "AAIndirect_"+fake.LetterN(6))
		joinGroup(t, database, indirectUser.ID, group.ID)

		p1, total, err := database.GetRoleUsersPaginated(ctx, nil, role.ID, 1, 2)
		require.NoError(t, err)
		assert.Equal(t, 3, total)
		require.Len(t, p1, 2)
		assert.Equal(t, []int64{userA.ID, userB.ID}, []int64{p1[0].ID, p1[1].ID})

		p2, total, err := database.GetRoleUsersPaginated(ctx, nil, role.ID, 2, 2)
		require.NoError(t, err)
		assert.Equal(t, 3, total)
		require.Len(t, p2, 1)
		assert.Equal(t, userC.ID, p2[0].ID)

		_, _, err = database.GetRoleUsersPaginated(ctx, nil, 0, 1, 10)
		require.Error(t, err)
	})

	t.Run("GetRoleGroupsPaginated", func(t *testing.T) {
		role := createTestRole(t)
		otherRole := createTestRole(t)
		groupA := &record.Group{GroupIdentifier: "a_grp_" + fake.LetterN(6)}
		groupB := &record.Group{GroupIdentifier: "b_grp_" + fake.LetterN(6)}
		groupC := &record.Group{GroupIdentifier: "c_grp_" + fake.LetterN(6)}
		groupOther := &record.Group{GroupIdentifier: "d_grp_" + fake.LetterN(6)}
		for _, g := range []*record.Group{groupC, groupA, groupB, groupOther} {
			require.NoError(t, database.CreateGroup(ctx, nil, g))
		}
		giveRoleToGroup(t, database, groupA.ID, role.ID)
		giveRoleToGroup(t, database, groupB.ID, role.ID)
		giveRoleToGroup(t, database, groupC.ID, role.ID)
		giveRoleToGroup(t, database, groupOther.ID, otherRole.ID)

		p1, total, err := database.GetRoleGroupsPaginated(ctx, nil, role.ID, 1, 2)
		require.NoError(t, err)
		assert.Equal(t, 3, total)
		require.Len(t, p1, 2)
		assert.Equal(t, []int64{groupA.ID, groupB.ID}, []int64{p1[0].ID, p1[1].ID})

		p2, total, err := database.GetRoleGroupsPaginated(ctx, nil, role.ID, 2, 2)
		require.NoError(t, err)
		assert.Equal(t, 3, total)
		require.Len(t, p2, 1)
		assert.Equal(t, groupC.ID, p2[0].ID)

		_, _, err = database.GetRoleGroupsPaginated(ctx, nil, 0, 1, 10)
		require.Error(t, err)
	})

	t.Run("GetRoleClientsPaginated", func(t *testing.T) {
		role := createTestRole(t)
		otherRole := createTestRole(t)
		clientA := &record.Client{ClientIdentifier: "a_cli_" + fake.LetterN(6), Enabled: true}
		clientB := &record.Client{ClientIdentifier: "b_cli_" + fake.LetterN(6), Enabled: true}
		clientC := &record.Client{ClientIdentifier: "c_cli_" + fake.LetterN(6), Enabled: true}
		clientOther := &record.Client{ClientIdentifier: "d_cli_" + fake.LetterN(6), Enabled: true}
		for _, c := range []*record.Client{clientC, clientA, clientB, clientOther} {
			require.NoError(t, database.CreateClient(ctx, nil, c))
		}
		giveRoleToClient(t, database, clientA.ID, role.ID)
		giveRoleToClient(t, database, clientB.ID, role.ID)
		giveRoleToClient(t, database, clientC.ID, role.ID)
		giveRoleToClient(t, database, clientOther.ID, otherRole.ID)

		p1, total, err := database.GetRoleClientsPaginated(ctx, nil, role.ID, 1, 2)
		require.NoError(t, err)
		assert.Equal(t, 3, total)
		require.Len(t, p1, 2)
		assert.Equal(t, []int64{clientA.ID, clientB.ID}, []int64{p1[0].ID, p1[1].ID})

		p2, total, err := database.GetRoleClientsPaginated(ctx, nil, role.ID, 2, 2)
		require.NoError(t, err)
		assert.Equal(t, 3, total)
		require.Len(t, p2, 1)
		assert.Equal(t, clientC.ID, p2[0].ID)

		_, _, err = database.GetRoleClientsPaginated(ctx, nil, 0, 1, 10)
		require.Error(t, err)
	})

	t.Run("paginated direct holder reads enlist in the caller transaction", func(t *testing.T) {
		tx := beginTx(t)
		role := &record.Role{RoleIdentifier: "tx_role_" + fake.LetterN(8), IncludeInIDToken: true, IncludeInAccessToken: true}
		require.NoError(t, database.CreateRole(ctx, tx, role))
		resource := &record.Resource{ResourceIdentifier: "tx_res_" + fake.LetterN(8)}
		require.NoError(t, database.CreateResource(ctx, tx, resource))
		perm := &record.Permission{ResourceID: resource.ID, PermissionIdentifier: "tx_perm_" + fake.LetterN(6)}
		require.NoError(t, database.CreatePermission(ctx, tx, perm))
		require.NoError(t, database.CreateRolePermission(ctx, tx, &record.RolePermission{RoleID: role.ID, PermissionID: perm.ID}))

		user := &record.User{Enabled: true, Subject: fake.UUID(), Email: fake.Email(), GivenName: "TxUser"}
		require.NoError(t, database.CreateUser(ctx, tx, user))
		require.NoError(t, database.CreateUserRole(ctx, tx, &record.UserRole{UserID: user.ID, RoleID: role.ID}))

		group := &record.Group{GroupIdentifier: "tx_grp_" + fake.LetterN(8)}
		require.NoError(t, database.CreateGroup(ctx, tx, group))
		require.NoError(t, database.CreateGroupRole(ctx, tx, &record.GroupRole{GroupID: group.ID, RoleID: role.ID}))

		client := &record.Client{ClientIdentifier: "tx_cli_" + fake.LetterN(8), Enabled: true}
		require.NoError(t, database.CreateClient(ctx, tx, client))
		require.NoError(t, database.CreateClientRole(ctx, tx, &record.ClientRole{ClientID: client.ID, RoleID: role.ID}))

		roles, total, err := database.GetRolesByPermissionIDPaginated(ctx, tx, perm.ID, 1, 10)
		require.NoError(t, err)
		assert.Equal(t, 1, total)
		require.Len(t, roles, 1)
		assert.Equal(t, role.ID, roles[0].ID)

		users, total, err := database.GetRoleUsersPaginated(ctx, tx, role.ID, 1, 10)
		require.NoError(t, err)
		assert.Equal(t, 1, total)
		require.Len(t, users, 1)
		assert.Equal(t, user.ID, users[0].ID)

		groups, total, err := database.GetRoleGroupsPaginated(ctx, tx, role.ID, 1, 10)
		require.NoError(t, err)
		assert.Equal(t, 1, total)
		require.Len(t, groups, 1)
		assert.Equal(t, group.ID, groups[0].ID)

		clients, total, err := database.GetRoleClientsPaginated(ctx, tx, role.ID, 1, 10)
		require.NoError(t, err)
		assert.Equal(t, 1, total)
		require.Len(t, clients, 1)
		assert.Equal(t, client.ID, clients[0].ID)

		require.NoError(t, database.RollbackTransaction(ctx, tx))
	})
}

func TestCountRoleHoldersAndCountHoldersPerRole(t *testing.T) {
	ctx := context.Background()
	roleA := createTestRole(t)
	roleEmpty := createTestRole(t)

	u1 := createTestUser(t)
	u2 := createTestUser(t)
	g1 := createTestGroup(t)
	c1 := createTestClient(t)
	c2 := createTestClient(t)
	c3 := createTestClient(t)

	giveRoleToUser(t, database, u1.ID, roleA.ID)
	giveRoleToUser(t, database, u2.ID, roleA.ID)
	giveRoleToGroup(t, database, g1.ID, roleA.ID)
	giveRoleToClient(t, database, c1.ID, roleA.ID)
	giveRoleToClient(t, database, c2.ID, roleA.ID)
	giveRoleToClient(t, database, c3.ID, roleA.ID)

	// A user inside g1 does NOT increase direct UserCount.
	indirectUser := createTestUser(t)
	joinGroup(t, database, indirectUser.ID, g1.ID)

	countsA, err := database.CountRoleHolders(ctx, nil, roleA.ID)
	require.NoError(t, err)
	assert.Equal(t, record.RoleHolderCounts{UserCount: 2, GroupCount: 1, ClientCount: 3}, countsA)

	countsEmpty, err := database.CountRoleHolders(ctx, nil, roleEmpty.ID)
	require.NoError(t, err)
	assert.Equal(t, record.RoleHolderCounts{}, countsEmpty)

	perRole, err := database.CountHoldersPerRole(ctx, nil)
	require.NoError(t, err)
	assert.Equal(t, record.RoleHolderCounts{UserCount: 2, GroupCount: 1, ClientCount: 3}, perRole[roleA.ID])
	_, hasEmpty := perRole[roleEmpty.ID]
	assert.False(t, hasEmpty, "a role with no direct holder must be absent from CountHoldersPerRole")

	// Sees uncommitted writes in a transaction.
	u3 := createTestUser(t)
	tx := beginTx(t)
	require.NoError(t, database.CreateUserRole(ctx, tx, &record.UserRole{UserID: u3.ID, RoleID: roleA.ID}))
	txCounts, err := database.CountRoleHolders(ctx, tx, roleA.ID)
	require.NoError(t, err)
	assert.Equal(t, record.RoleHolderCounts{UserCount: 3, GroupCount: 1, ClientCount: 3}, txCounts)
	require.NoError(t, database.RollbackTransaction(ctx, tx))

	_, err = database.CountRoleHolders(ctx, nil, 0)
	require.Error(t, err)
	_, err = database.CountRoleHolders(cancelled(), nil, roleA.ID)
	require.Error(t, err)
	require.ErrorIs(t, err, context.Canceled)
}

func TestGetRoleReach(t *testing.T) {
	ctx := context.Background()
	role := createTestRole(t)
	otherRole := createTestRole(t)

	directUser := newHolder(t, database, true)
	groupOnlyUser := newHolder(t, database, true)
	disabledDirectUser := newHolder(t, database, false)
	disabledGroupUser := newHolder(t, database, false)
	multiRouteUser := newHolder(t, database, true)
	unrelatedUser := newHolder(t, database, true)

	groupA := createTestGroup(t)
	groupB := createTestGroup(t)
	unrelatedGroup := createTestGroup(t)

	giveRoleToGroup(t, database, groupA.ID, role.ID)
	giveRoleToGroup(t, database, groupB.ID, role.ID)
	giveRoleToGroup(t, database, unrelatedGroup.ID, otherRole.ID)

	giveRoleToUser(t, database, directUser.ID, role.ID)
	giveRoleToUser(t, database, disabledDirectUser.ID, role.ID)
	giveRoleToUser(t, database, multiRouteUser.ID, role.ID)
	giveRoleToUser(t, database, unrelatedUser.ID, otherRole.ID)

	joinGroup(t, database, groupOnlyUser.ID, groupA.ID)
	joinGroup(t, database, disabledGroupUser.ID, groupB.ID)
	joinGroup(t, database, multiRouteUser.ID, groupA.ID)
	joinGroup(t, database, multiRouteUser.ID, groupB.ID)
	joinGroup(t, database, unrelatedUser.ID, unrelatedGroup.ID)

	clientA := createTestClient(t)
	clientB := createTestClient(t)
	groupOnlyClient := createTestClient(t)
	publicGroupClient := createTestClient(t)
	publicGroupClient.IsPublic = true
	publicGroupClient.ClientCredentialsEnabled = false
	require.NoError(t, database.UpdateClient(ctx, nil, publicGroupClient))
	disabledGroupClient := createTestClient(t)
	disabledGroupClient.Enabled = false
	disabledGroupClient.ClientCredentialsEnabled = false
	require.NoError(t, database.UpdateClient(ctx, nil, disabledGroupClient))
	multiRouteClient := createTestClient(t)
	unrelatedClient := createTestClient(t)
	unrelatedGroupClient := createTestClient(t)

	giveRoleToClient(t, database, clientB.ID, role.ID)
	giveRoleToClient(t, database, clientA.ID, role.ID)
	giveRoleToClient(t, database, multiRouteClient.ID, role.ID)
	giveRoleToClient(t, database, unrelatedClient.ID, otherRole.ID)

	require.NoError(t, database.CreateClientGroup(ctx, nil, &record.ClientGroup{ClientID: groupOnlyClient.ID, GroupID: groupA.ID}))
	require.NoError(t, database.CreateClientGroup(ctx, nil, &record.ClientGroup{ClientID: publicGroupClient.ID, GroupID: groupB.ID}))
	require.NoError(t, database.CreateClientGroup(ctx, nil, &record.ClientGroup{ClientID: disabledGroupClient.ID, GroupID: groupB.ID}))
	require.NoError(t, database.CreateClientGroup(ctx, nil, &record.ClientGroup{ClientID: multiRouteClient.ID, GroupID: groupA.ID}))
	require.NoError(t, database.CreateClientGroup(ctx, nil, &record.ClientGroup{ClientID: multiRouteClient.ID, GroupID: groupB.ID}))
	require.NoError(t, database.CreateClientGroup(ctx, nil, &record.ClientGroup{ClientID: unrelatedGroupClient.ID, GroupID: unrelatedGroup.ID}))

	wantUserIDs := []int64{
		directUser.ID,
		groupOnlyUser.ID,
		disabledDirectUser.ID,
		disabledGroupUser.ID,
		multiRouteUser.ID,
	}
	slices.Sort(wantUserIDs)
	wantClientIDs := []int64{
		clientA.ID,
		clientB.ID,
		groupOnlyClient.ID,
		publicGroupClient.ID,
		disabledGroupClient.ID,
		multiRouteClient.ID,
	}
	slices.Sort(wantClientIDs)

	reach, err := database.GetRoleReach(ctx, nil, role.ID)
	require.NoError(t, err)
	assert.Equal(t, wantUserIDs, reach.UserIDs, "reached users must include direct, group, and disabled users, deduplicated and sorted ascending by id")
	assert.Equal(t, wantClientIDs, reach.ClientIDs, "reached clients must include direct, group, public, and disabled clients, deduplicated and sorted ascending by id")

	// Group membership alone never increases direct client holder counts or adds a client to the
	// direct holders list (#1120 decision 4).
	counts, err := database.CountRoleHolders(ctx, nil, role.ID)
	require.NoError(t, err)
	assert.Equal(t, record.RoleHolderCounts{UserCount: 3, GroupCount: 2, ClientCount: 3}, counts)
	directClients, totalDirectClients, err := database.GetRoleClientsPaginated(ctx, nil, role.ID, 1, 20)
	require.NoError(t, err)
	assert.Equal(t, 3, totalDirectClients)
	gotDirectClientIDs := make([]int64, len(directClients))
	for i, c := range directClients {
		gotDirectClientIDs[i] = c.ID
	}
	assert.ElementsMatch(t, []int64{clientA.ID, clientB.ID, multiRouteClient.ID}, gotDirectClientIDs)

	t.Run("role with no holders has empty reach", func(t *testing.T) {
		bare := createTestRole(t)
		got, err := database.GetRoleReach(ctx, nil, bare.ID)
		require.NoError(t, err)
		assert.Empty(t, got.UserIDs)
		assert.Empty(t, got.ClientIDs)
	})

	t.Run("on a transaction, reach sees uncommitted additions and removals", func(t *testing.T) {
		extraUser := newHolder(t, database, true)
		extraClient := createTestClient(t)
		tx := beginTx(t)
		require.NoError(t, database.CreateUserGroup(ctx, tx, &record.UserGroup{UserID: extraUser.ID, GroupID: groupA.ID}))
		// Remove groupOnlyUser from groupA in tx so they leave the reach.
		ug, err := database.GetUserGroupByUserIDAndGroupID(ctx, tx, groupOnlyUser.ID, groupA.ID)
		require.NoError(t, err)
		require.NotNil(t, ug)
		require.NoError(t, database.DeleteUserGroup(ctx, tx, ug.ID))

		// Add extraClient to groupA and remove groupOnlyClient from groupA in tx.
		require.NoError(t, database.CreateClientGroup(ctx, tx, &record.ClientGroup{ClientID: extraClient.ID, GroupID: groupA.ID}))
		cg, err := database.GetClientGroupByClientIDAndGroupID(ctx, tx, groupOnlyClient.ID, groupA.ID)
		require.NoError(t, err)
		require.NotNil(t, cg)
		require.NoError(t, database.DeleteClientGroup(ctx, tx, cg.ID))

		got, err := database.GetRoleReach(ctx, tx, role.ID)
		require.NoError(t, err)
		wantTxUsers := []int64{
			directUser.ID,
			disabledDirectUser.ID,
			disabledGroupUser.ID,
			multiRouteUser.ID,
			extraUser.ID,
		}
		slices.Sort(wantTxUsers)
		wantTxClients := []int64{
			clientA.ID,
			clientB.ID,
			publicGroupClient.ID,
			disabledGroupClient.ID,
			multiRouteClient.ID,
			extraClient.ID,
		}
		slices.Sort(wantTxClients)
		assert.Equal(t, wantTxUsers, got.UserIDs)
		assert.Equal(t, wantTxClients, got.ClientIDs)

		require.NoError(t, database.RollbackTransaction(ctx, tx))
	})

	t.Run("invalid inputs and cancelled context are refused", func(t *testing.T) {
		_, err := database.GetRoleReach(ctx, nil, 0)
		require.Error(t, err)
		_, err = database.GetRoleReach(ctx, nil, -1)
		require.Error(t, err)
		_, err = database.GetRoleReach(cancelled(), nil, role.ID)
		require.Error(t, err)
		require.ErrorIs(t, err, context.Canceled)
	})
}
