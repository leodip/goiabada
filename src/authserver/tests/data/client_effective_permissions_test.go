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

func TestGetClientEffectivePermissionsPaginated(t *testing.T) {
	ctx := context.Background()

	prefix := "cep_" + strings.ToLower(fake.LetterN(5))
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
	permUnheld := &record.Permission{ResourceID: resourceB.ID, PermissionIdentifier: "zz_unheld", Description: "Another client only"}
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

	client := createTestClient(t)
	// Direct grants (insert permAllRoutes twice to prove duplicate rows do not duplicate the direct route).
	grantToClient(t, client.ID, permAllRoutes.ID)
	grantToClient(t, client.ID, permAllRoutes.ID)
	grantToClient(t, client.ID, permDirectOnly.ID)
	// Direct roles (roleShared is held both directly AND through groupA and groupB).
	giveRoleToClient(t, database, client.ID, roleA.ID)
	giveRoleToClient(t, database, client.ID, roleB.ID)
	giveRoleToClient(t, database, client.ID, roleShared.ID)
	// Groups.
	addClientToGroup(t, database, client.ID, groupA.ID)
	addClientToGroup(t, database, client.ID, groupB.ID)

	// Unrelated client's grants must never appear.
	otherRole := createTestRole(t)
	grantToRole(t, database, otherRole.ID, permUnheld.ID)
	otherGroup := createTestGroup(t)
	grantToGroup(t, database, otherGroup.ID, permUnheld.ID)
	giveRoleToGroup(t, database, otherGroup.ID, otherRole.ID)
	otherClient := createTestClient(t)
	grantToClient(t, otherClient.ID, permUnheld.ID)
	giveRoleToClient(t, database, otherClient.ID, otherRole.ID)
	addClientToGroup(t, database, otherClient.ID, otherGroup.ID)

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
		got, total, err := database.GetClientEffectivePermissionsPaginated(ctx, nil, client.ID, 1, 10)
		require.NoError(t, err)
		assert.Equal(t, 5, total)
		assert.Equal(t, wantAll, got)
	})

	t.Run("cuts pages by distinct permission without slicing routes", func(t *testing.T) {
		page1, total1, err := database.GetClientEffectivePermissionsPaginated(ctx, nil, client.ID, 1, 2)
		require.NoError(t, err)
		assert.Equal(t, 5, total1)
		assert.Equal(t, wantAll[0:2], page1)

		page2, total2, err := database.GetClientEffectivePermissionsPaginated(ctx, nil, client.ID, 2, 2)
		require.NoError(t, err)
		assert.Equal(t, 5, total2)
		assert.Equal(t, wantAll[2:4], page2)

		page3, total3, err := database.GetClientEffectivePermissionsPaginated(ctx, nil, client.ID, 3, 2)
		require.NoError(t, err)
		assert.Equal(t, 5, total3)
		assert.Equal(t, wantAll[4:5], page3)

		pastEnd, totalPast, err := database.GetClientEffectivePermissionsPaginated(ctx, nil, client.ID, 4, 2)
		require.NoError(t, err)
		assert.Equal(t, 5, totalPast)
		assert.Empty(t, pastEnd)

		hugePage, totalHuge, err := database.GetClientEffectivePermissionsPaginated(ctx, nil, client.ID, math.MaxInt, 2)
		require.NoError(t, err)
		assert.Equal(t, 5, totalHuge)
		assert.Empty(t, hugePage)
	})

	t.Run("client with no permissions gets empty slice and zero total", func(t *testing.T) {
		bare := createTestClient(t)
		emptyGroup := createTestGroup(t)
		addClientToGroup(t, database, bare.ID, emptyGroup.ID)
		got, total, err := database.GetClientEffectivePermissionsPaginated(ctx, nil, bare.ID, 1, 10)
		require.NoError(t, err)
		assert.Equal(t, 0, total)
		assert.Empty(t, got)
	})

	t.Run("identifiers differing only in case stay distinct", func(t *testing.T) {
		lowerResName := "case_cep_res_" + strings.ToLower(fake.LetterN(6))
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

		caseClient := createTestClient(t)
		grantToClient(t, caseClient.ID, p1.ID)
		grantToClient(t, caseClient.ID, p2.ID)
		grantToClient(t, caseClient.ID, p3.ID)

		got, total, err := database.GetClientEffectivePermissionsPaginated(ctx, nil, caseClient.ID, 1, 10)
		require.NoError(t, err)
		assert.Equal(t, 3, total)
		require.Len(t, got, 3)
		ids := []int64{got[0].ID, got[1].ID, got[2].ID}
		assert.ElementsMatch(t, []int64{p1.ID, p2.ID, p3.ID}, ids)
	})

	t.Run("on a transaction, sees uncommitted removals", func(t *testing.T) {
		tx := beginTx(t)
		crRow, err := database.GetClientRoleByClientIDAndRoleID(ctx, tx, client.ID, roleA.ID)
		require.NoError(t, err)
		require.NotNil(t, crRow)
		require.NoError(t, database.DeleteClientRole(ctx, tx, crRow.ID))

		got, total, err := database.GetClientEffectivePermissionsPaginated(ctx, tx, client.ID, 1, 10)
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
		_, _, err := database.GetClientEffectivePermissionsPaginated(ctx, nil, 0, 1, 10)
		require.Error(t, err)

		_, _, err = database.GetClientEffectivePermissionsPaginated(ctx, nil, -1, 1, 10)
		require.Error(t, err)

		_, _, err = database.GetClientEffectivePermissionsPaginated(cancelled(), nil, client.ID, 1, 10)
		require.Error(t, err)
		assert.ErrorIs(t, err, context.Canceled)
	})
}
