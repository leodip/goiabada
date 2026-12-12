package datatests

import (
	"context"
	"math"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetUserEffectivePermissionsPaginated(t *testing.T) {
	ctx := context.Background()

	prefix := "uep_" + strings.ToLower(fake.LetterN(5))
	resourceA := &record.Resource{ResourceIdentifier: prefix + "_alpha", Description: "Alpha API"}
	require.NoError(t, database.CreateResource(ctx, nil, resourceA))
	resourceB := &record.Resource{ResourceIdentifier: prefix + "_beta", Description: "Beta API"}
	require.NoError(t, database.CreateResource(ctx, nil, resourceB))

	// Permissions on resourceA and resourceB, including the same permission identifier on both.
	permAllRoutes := &record.Permission{ResourceID: resourceA.ID, PermissionIdentifier: "a_all_routes", Description: "Held every way"}
	require.NoError(t, database.CreatePermission(ctx, nil, permAllRoutes))
	permDirectOnly := &record.Permission{ResourceID: resourceA.ID, PermissionIdentifier: "b_shared", Description: "Direct on alpha"}
	require.NoError(t, database.CreatePermission(ctx, nil, permDirectOnly))
	permRoleOnly := &record.Permission{ResourceID: resourceA.ID, PermissionIdentifier: "c_role_only", Description: "Via role"}
	require.NoError(t, database.CreatePermission(ctx, nil, permRoleOnly))
	permSameOnB := &record.Permission{ResourceID: resourceB.ID, PermissionIdentifier: "b_shared", Description: "Group on beta"}
	require.NoError(t, database.CreatePermission(ctx, nil, permSameOnB))
	permGroupRoleOnly := &record.Permission{ResourceID: resourceB.ID, PermissionIdentifier: "z_group_role", Description: "Via group role"}
	require.NoError(t, database.CreatePermission(ctx, nil, permGroupRoleOnly))
	permUnheld := &record.Permission{ResourceID: resourceB.ID, PermissionIdentifier: "zz_unheld", Description: "Another user only"}
	require.NoError(t, database.CreatePermission(ctx, nil, permUnheld))

	roleA := &record.Role{RoleIdentifier: prefix + "_role_a", Description: "Role A"}
	require.NoError(t, database.CreateRole(ctx, nil, roleA))
	roleB := &record.Role{RoleIdentifier: prefix + "_role_b", Description: "Role B"}
	require.NoError(t, database.CreateRole(ctx, nil, roleB))
	roleShared := &record.Role{RoleIdentifier: prefix + "_role_shared", Description: "Shared role"}
	require.NoError(t, database.CreateRole(ctx, nil, roleShared))

	grantToRole(t, database, roleA.ID, permAllRoutes.ID)
	grantToRole(t, database, roleA.ID, permRoleOnly.ID)
	grantToRole(t, database, roleB.ID, permAllRoutes.ID)
	grantToRole(t, database, roleShared.ID, permAllRoutes.ID)
	grantToRole(t, database, roleShared.ID, permGroupRoleOnly.ID)

	groupA := &record.Group{GroupIdentifier: prefix + "_group_a", Description: "Group A"}
	require.NoError(t, database.CreateGroup(ctx, nil, groupA))
	groupB := &record.Group{GroupIdentifier: prefix + "_group_b", Description: "Group B"}
	require.NoError(t, database.CreateGroup(ctx, nil, groupB))

	grantToGroup(t, database, groupA.ID, permAllRoutes.ID)
	grantToGroup(t, database, groupA.ID, permSameOnB.ID)
	giveRoleToGroup(t, database, groupA.ID, roleShared.ID)

	grantToGroup(t, database, groupB.ID, permAllRoutes.ID)
	giveRoleToGroup(t, database, groupB.ID, roleShared.ID)

	user := newHolder(t, database, true)
	// Direct grants (insert permAllRoutes twice to prove duplicate rows do not duplicate the direct route).
	grantToUser(t, database, user.ID, permAllRoutes.ID)
	grantToUser(t, database, user.ID, permAllRoutes.ID)
	grantToUser(t, database, user.ID, permDirectOnly.ID)
	// Direct roles (roleShared is held both directly AND through groupA and groupB).
	giveRoleToUser(t, database, user.ID, roleA.ID)
	giveRoleToUser(t, database, user.ID, roleB.ID)
	giveRoleToUser(t, database, user.ID, roleShared.ID)
	// Groups.
	joinGroup(t, database, user.ID, groupA.ID)
	joinGroup(t, database, user.ID, groupB.ID)

	// Unrelated user's grants must never appear.
	otherRole := createTestRole(t)
	grantToRole(t, database, otherRole.ID, permUnheld.ID)
	otherGroup := createTestGroup(t)
	grantToGroup(t, database, otherGroup.ID, permUnheld.ID)
	giveRoleToGroup(t, database, otherGroup.ID, otherRole.ID)
	otherUser := newHolder(t, database, true)
	grantToUser(t, database, otherUser.ID, permUnheld.ID)
	giveRoleToUser(t, database, otherUser.ID, otherRole.ID)
	joinGroup(t, database, otherUser.ID, otherGroup.ID)

	wantAllRoutes := []record.PermissionRoute{
		{Kind: record.PermissionRouteKindDirect},
		{Kind: record.PermissionRouteKindRole, RoleID: roleA.ID, RoleIdentifier: roleA.RoleIdentifier},
		{Kind: record.PermissionRouteKindRole, RoleID: roleB.ID, RoleIdentifier: roleB.RoleIdentifier},
		{Kind: record.PermissionRouteKindRole, RoleID: roleShared.ID, RoleIdentifier: roleShared.RoleIdentifier},
		{Kind: record.PermissionRouteKindGroup, GroupID: groupA.ID, GroupIdentifier: groupA.GroupIdentifier},
		{Kind: record.PermissionRouteKindGroup, GroupID: groupB.ID, GroupIdentifier: groupB.GroupIdentifier},
		{Kind: record.PermissionRouteKindGroupRole, RoleID: roleShared.ID, RoleIdentifier: roleShared.RoleIdentifier, GroupID: groupA.ID, GroupIdentifier: groupA.GroupIdentifier},
		{Kind: record.PermissionRouteKindGroupRole, RoleID: roleShared.ID, RoleIdentifier: roleShared.RoleIdentifier, GroupID: groupB.ID, GroupIdentifier: groupB.GroupIdentifier},
	}

	wantAll := []record.EffectivePermission{
		{
			ID:                   permAllRoutes.ID,
			PermissionIdentifier: permAllRoutes.PermissionIdentifier,
			Description:          permAllRoutes.Description,
			ResourceID:           resourceA.ID,
			ResourceIdentifier:   resourceA.ResourceIdentifier,
			Routes:               wantAllRoutes,
		},
		{
			ID:                   permDirectOnly.ID,
			PermissionIdentifier: permDirectOnly.PermissionIdentifier,
			Description:          permDirectOnly.Description,
			ResourceID:           resourceA.ID,
			ResourceIdentifier:   resourceA.ResourceIdentifier,
			Routes:               []record.PermissionRoute{{Kind: record.PermissionRouteKindDirect}},
		},
		{
			ID:                   permRoleOnly.ID,
			PermissionIdentifier: permRoleOnly.PermissionIdentifier,
			Description:          permRoleOnly.Description,
			ResourceID:           resourceA.ID,
			ResourceIdentifier:   resourceA.ResourceIdentifier,
			Routes: []record.PermissionRoute{
				{Kind: record.PermissionRouteKindRole, RoleID: roleA.ID, RoleIdentifier: roleA.RoleIdentifier},
			},
		},
		{
			ID:                   permSameOnB.ID,
			PermissionIdentifier: permSameOnB.PermissionIdentifier,
			Description:          permSameOnB.Description,
			ResourceID:           resourceB.ID,
			ResourceIdentifier:   resourceB.ResourceIdentifier,
			Routes: []record.PermissionRoute{
				{Kind: record.PermissionRouteKindGroup, GroupID: groupA.ID, GroupIdentifier: groupA.GroupIdentifier},
			},
		},
		{
			ID:                   permGroupRoleOnly.ID,
			PermissionIdentifier: permGroupRoleOnly.PermissionIdentifier,
			Description:          permGroupRoleOnly.Description,
			ResourceID:           resourceB.ID,
			ResourceIdentifier:   resourceB.ResourceIdentifier,
			Routes: []record.PermissionRoute{
				{Kind: record.PermissionRouteKindRole, RoleID: roleShared.ID, RoleIdentifier: roleShared.RoleIdentifier},
				{Kind: record.PermissionRouteKindGroupRole, RoleID: roleShared.ID, RoleIdentifier: roleShared.RoleIdentifier, GroupID: groupA.ID, GroupIdentifier: groupA.GroupIdentifier},
				{Kind: record.PermissionRouteKindGroupRole, RoleID: roleShared.ID, RoleIdentifier: roleShared.RoleIdentifier, GroupID: groupB.ID, GroupIdentifier: groupB.GroupIdentifier},
			},
		},
	}

	t.Run("returns all distinct permissions with every route in stable order", func(t *testing.T) {
		got, total, err := database.GetUserEffectivePermissionsPaginated(ctx, nil, user.ID, 1, 10)
		require.NoError(t, err)
		assert.Equal(t, 5, total)
		assert.Equal(t, wantAll, got)
	})

	t.Run("cuts pages by distinct permission without slicing routes", func(t *testing.T) {
		page1, total1, err := database.GetUserEffectivePermissionsPaginated(ctx, nil, user.ID, 1, 2)
		require.NoError(t, err)
		assert.Equal(t, 5, total1)
		assert.Equal(t, wantAll[0:2], page1)

		page2, total2, err := database.GetUserEffectivePermissionsPaginated(ctx, nil, user.ID, 2, 2)
		require.NoError(t, err)
		assert.Equal(t, 5, total2)
		assert.Equal(t, wantAll[2:4], page2)

		page3, total3, err := database.GetUserEffectivePermissionsPaginated(ctx, nil, user.ID, 3, 2)
		require.NoError(t, err)
		assert.Equal(t, 5, total3)
		assert.Equal(t, wantAll[4:5], page3)

		pastEnd, totalPast, err := database.GetUserEffectivePermissionsPaginated(ctx, nil, user.ID, 4, 2)
		require.NoError(t, err)
		assert.Equal(t, 5, totalPast)
		assert.Empty(t, pastEnd)

		hugePage, totalHuge, err := database.GetUserEffectivePermissionsPaginated(ctx, nil, user.ID, math.MaxInt, 2)
		require.NoError(t, err)
		assert.Equal(t, 5, totalHuge)
		assert.Empty(t, hugePage)
	})

	t.Run("user with no permissions gets empty slice and zero total", func(t *testing.T) {
		bare := newHolder(t, database, true)
		got, total, err := database.GetUserEffectivePermissionsPaginated(ctx, nil, bare.ID, 1, 10)
		require.NoError(t, err)
		assert.Equal(t, 0, total)
		assert.Empty(t, got)
	})

	t.Run("identifiers differing only in case stay distinct", func(t *testing.T) {
		lowerResName := "case_uep_res_" + strings.ToLower(fake.LetterN(6))
		upperResName := strings.ToUpper(lowerResName)
		lowerPermName := "read_" + strings.ToLower(fake.LetterN(6))
		upperPermName := strings.ToUpper(lowerPermName)

		lowerRes := &record.Resource{ResourceIdentifier: lowerResName, Description: "lower"}
		require.NoError(t, database.CreateResource(ctx, nil, lowerRes))
		upperRes := &record.Resource{ResourceIdentifier: upperResName, Description: "upper"}
		require.NoError(t, database.CreateResource(ctx, nil, upperRes))

		p1 := &record.Permission{ResourceID: lowerRes.ID, PermissionIdentifier: lowerPermName}
		require.NoError(t, database.CreatePermission(ctx, nil, p1))
		p2 := &record.Permission{ResourceID: lowerRes.ID, PermissionIdentifier: upperPermName}
		require.NoError(t, database.CreatePermission(ctx, nil, p2))
		p3 := &record.Permission{ResourceID: upperRes.ID, PermissionIdentifier: lowerPermName}
		require.NoError(t, database.CreatePermission(ctx, nil, p3))

		caseUser := newHolder(t, database, true)
		grantToUser(t, database, caseUser.ID, p1.ID)
		grantToUser(t, database, caseUser.ID, p2.ID)
		grantToUser(t, database, caseUser.ID, p3.ID)

		got, total, err := database.GetUserEffectivePermissionsPaginated(ctx, nil, caseUser.ID, 1, 10)
		require.NoError(t, err)
		assert.Equal(t, 3, total)
		require.Len(t, got, 3)
		ids := []int64{got[0].ID, got[1].ID, got[2].ID}
		assert.ElementsMatch(t, []int64{p1.ID, p2.ID, p3.ID}, ids)
	})

	t.Run("on a transaction, sees uncommitted removals", func(t *testing.T) {
		tx := beginTx(t)
		urRow, err := database.GetUserRoleByUserIDAndRoleID(ctx, tx, user.ID, roleA.ID)
		require.NoError(t, err)
		require.NotNil(t, urRow)
		require.NoError(t, database.DeleteUserRole(ctx, tx, urRow.ID))

		got, total, err := database.GetUserEffectivePermissionsPaginated(ctx, tx, user.ID, 1, 10)
		require.NoError(t, err)
		assert.Equal(t, 4, total)
		for _, p := range got {
			assert.NotEqual(t, permRoleOnly.ID, p.ID)
			if p.ID == permAllRoutes.ID {
				for _, rt := range p.Routes {
					assert.NotEqual(t, roleA.ID, rt.RoleID)
				}
			}
		}
		require.NoError(t, database.RollbackTransaction(ctx, tx))
	})

	t.Run("invalid inputs and cancelled context are refused", func(t *testing.T) {
		_, _, err := database.GetUserEffectivePermissionsPaginated(ctx, nil, 0, 1, 10)
		require.Error(t, err)

		_, _, err = database.GetUserEffectivePermissionsPaginated(ctx, nil, -1, 1, 10)
		require.Error(t, err)

		_, _, err = database.GetUserEffectivePermissionsPaginated(cancelled(), nil, user.ID, 1, 10)
		require.Error(t, err)
		assert.ErrorIs(t, err, context.Canceled)
	})
}
