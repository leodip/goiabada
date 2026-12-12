package datatests

import (
	"context"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func grantToClient(t *testing.T, clientID, permissionID int64) {
	t.Helper()
	require.NoError(t, database.CreateClientPermission(context.Background(), nil, &record.ClientPermission{
		ClientID:     clientID,
		PermissionID: permissionID,
	}))
}

// GetClientPermissionScopes reads the distinct permission scopes (resource:permission) a client
// holds across all resources, directly, through any of its roles, or through any of its groups
// (the groups' own permissions or the groups' roles), in one indexed read (#969 decision 5, #1116
// decision 7, #1120 decision 3). Tested on all four engines with resources and clients of the
// test's own so shared rows cannot reach the result.
func TestGetClientPermissionScopes(t *testing.T) {
	ctx := context.Background()
	resourceA := createTestResource(t)
	resourceB := createTestResource(t)

	directPerm := createTestPermission(t, resourceA)
	groupPerm := createTestPermission(t, resourceA)
	rolePerm := createTestPermission(t, resourceA)
	groupRolePerm := createTestPermission(t, resourceA)
	allRoutesPerm := createTestPermission(t, resourceA)
	otherGroupPerm := createTestPermission(t, resourceA)
	unheldPerm := createTestPermission(t, resourceA)

	// A permission with the same permission identifier on a second resource is its own scope.
	sameNameOnB := createTestPermission(t, resourceB)
	sameNameOnB.PermissionIdentifier = directPerm.PermissionIdentifier
	require.NoError(t, database.UpdatePermission(ctx, nil, sameNameOnB))
	groupPermOnB := createTestPermission(t, resourceB)
	rolePermOnB := createTestPermission(t, resourceB)
	groupRolePermOnB := createTestPermission(t, resourceB)

	directRole := createTestRole(t)
	grantToRole(t, database, directRole.ID, rolePerm.ID)
	grantToRole(t, database, directRole.ID, allRoutesPerm.ID)
	grantToRole(t, database, directRole.ID, rolePermOnB.ID)

	secondDirectRole := createTestRole(t)
	grantToRole(t, database, secondDirectRole.ID, allRoutesPerm.ID)

	groupRole := createTestRole(t)
	grantToRole(t, database, groupRole.ID, groupRolePerm.ID)
	grantToRole(t, database, groupRole.ID, allRoutesPerm.ID)
	grantToRole(t, database, groupRole.ID, groupRolePermOnB.ID)

	groupA := createTestGroup(t)
	grantToGroup(t, database, groupA.ID, groupPerm.ID)
	grantToGroup(t, database, groupA.ID, allRoutesPerm.ID)
	grantToGroup(t, database, groupA.ID, groupPermOnB.ID)
	giveRoleToGroup(t, database, groupA.ID, groupRole.ID)

	groupB := createTestGroup(t)
	grantToGroup(t, database, groupB.ID, allRoutesPerm.ID)
	grantToGroup(t, database, groupB.ID, otherGroupPerm.ID)

	client := createTestClient(t)
	grantToClient(t, client.ID, directPerm.ID)
	grantToClient(t, client.ID, directPerm.ID) // duplicate row must appear once
	grantToClient(t, client.ID, allRoutesPerm.ID)
	grantToClient(t, client.ID, sameNameOnB.ID)
	giveRoleToClient(t, database, client.ID, directRole.ID)
	giveRoleToClient(t, database, client.ID, secondDirectRole.ID)
	addClientToGroup(t, database, client.ID, groupA.ID)
	addClientToGroup(t, database, client.ID, groupB.ID)

	// Another client's direct, group, direct-role and group-role permissions must never appear.
	otherRole := createTestRole(t)
	grantToRole(t, database, otherRole.ID, unheldPerm.ID)
	otherGroup := createTestGroup(t)
	grantToGroup(t, database, otherGroup.ID, unheldPerm.ID)
	giveRoleToGroup(t, database, otherGroup.ID, otherRole.ID)
	otherClient := createTestClient(t)
	grantToClient(t, otherClient.ID, unheldPerm.ID)
	giveRoleToClient(t, database, otherClient.ID, otherRole.ID)
	addClientToGroup(t, database, otherClient.ID, otherGroup.ID)

	got, err := database.GetClientPermissionScopes(ctx, nil, client.ID)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{
		resourceA.ResourceIdentifier + ":" + directPerm.PermissionIdentifier,
		resourceA.ResourceIdentifier + ":" + groupPerm.PermissionIdentifier,
		resourceA.ResourceIdentifier + ":" + rolePerm.PermissionIdentifier,
		resourceA.ResourceIdentifier + ":" + groupRolePerm.PermissionIdentifier,
		resourceA.ResourceIdentifier + ":" + allRoutesPerm.PermissionIdentifier,
		resourceA.ResourceIdentifier + ":" + otherGroupPerm.PermissionIdentifier,
		resourceB.ResourceIdentifier + ":" + sameNameOnB.PermissionIdentifier,
		resourceB.ResourceIdentifier + ":" + groupPermOnB.PermissionIdentifier,
		resourceB.ResourceIdentifier + ":" + rolePermOnB.PermissionIdentifier,
		resourceB.ResourceIdentifier + ":" + groupRolePermOnB.PermissionIdentifier,
	}, got, "direct, group, direct-role and group-role client permissions across all resources, each once; other clients excluded")

	t.Run("a client with no permissions gets an empty list", func(t *testing.T) {
		bare := createTestClient(t)
		emptyGroup := createTestGroup(t)
		addClientToGroup(t, database, bare.ID, emptyGroup.ID)
		got, err := database.GetClientPermissionScopes(ctx, nil, bare.ID)
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("identifiers differing only in case are told apart", func(t *testing.T) {
		lowerResName := "case_client_res_" + strings.ToLower(fake.LetterN(6))
		upperResName := strings.ToUpper(lowerResName)
		lowerPermName := "read_" + strings.ToLower(fake.LetterN(6))
		upperPermName := strings.ToUpper(lowerPermName)

		lowerRes := &record.Resource{ResourceIdentifier: lowerResName, Description: "lowercase"}
		require.NoError(t, database.CreateResource(ctx, nil, lowerRes))
		upperRes := &record.Resource{ResourceIdentifier: upperResName, Description: "uppercase"}
		require.NoError(t, database.CreateResource(ctx, nil, upperRes))

		lowerResLowerPerm := &record.Permission{ResourceID: lowerRes.ID, PermissionIdentifier: lowerPermName, Description: "lower/lower"}
		require.NoError(t, database.CreatePermission(ctx, nil, lowerResLowerPerm))
		lowerResUpperPerm := &record.Permission{ResourceID: lowerRes.ID, PermissionIdentifier: upperPermName, Description: "lower/upper"}
		require.NoError(t, database.CreatePermission(ctx, nil, lowerResUpperPerm))
		upperResLowerPerm := &record.Permission{ResourceID: upperRes.ID, PermissionIdentifier: lowerPermName, Description: "upper/lower"}
		require.NoError(t, database.CreatePermission(ctx, nil, upperResLowerPerm))
		upperResUpperPerm := &record.Permission{ResourceID: upperRes.ID, PermissionIdentifier: upperPermName, Description: "upper/upper"}
		require.NoError(t, database.CreatePermission(ctx, nil, upperResUpperPerm))

		caseRole := createTestRole(t)
		grantToRole(t, database, caseRole.ID, upperResLowerPerm.ID)

		caseGroupRole := createTestRole(t)
		grantToRole(t, database, caseGroupRole.ID, upperResUpperPerm.ID)

		caseGroup := createTestGroup(t)
		grantToGroup(t, database, caseGroup.ID, lowerResUpperPerm.ID)
		giveRoleToGroup(t, database, caseGroup.ID, caseGroupRole.ID)

		caseClient := createTestClient(t)
		grantToClient(t, caseClient.ID, lowerResLowerPerm.ID)
		giveRoleToClient(t, database, caseClient.ID, caseRole.ID)
		addClientToGroup(t, database, caseClient.ID, caseGroup.ID)

		got, err := database.GetClientPermissionScopes(ctx, nil, caseClient.ID)
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{
			lowerResName + ":" + lowerPermName,
			lowerResName + ":" + upperPermName,
			upperResName + ":" + lowerPermName,
			upperResName + ":" + upperPermName,
		}, got, "UNION must not fold identifiers that differ only in case")
	})

	t.Run("on a transaction, the read sees the transaction's own removals", func(t *testing.T) {
		tx := beginTx(t)

		// Remove every direct grant (including the duplicate directPerm copy and direct allRoutesPerm).
		rows, err := database.GetClientPermissionsByClientID(ctx, tx, client.ID)
		require.NoError(t, err)
		for _, row := range rows {
			require.NoError(t, database.DeleteClientPermission(ctx, tx, row.ID))
		}

		// Remove directRole from client: rolePerm and rolePermOnB are gone.
		crRow, err := database.GetClientRoleByClientIDAndRoleID(ctx, tx, client.ID, directRole.ID)
		require.NoError(t, err)
		require.NotNil(t, crRow)
		require.NoError(t, database.DeleteClientRole(ctx, tx, crRow.ID))

		// Remove allRoutesPerm from secondDirectRole.
		rpRow, err := database.GetRolePermissionByRoleIDAndPermissionID(ctx, tx, secondDirectRole.ID, allRoutesPerm.ID)
		require.NoError(t, err)
		require.NotNil(t, rpRow)
		require.NoError(t, database.DeleteRolePermission(ctx, tx, rpRow.ID))

		// Remove groupPerm and groupPermOnB from groupA.
		for _, permID := range []int64{groupPerm.ID, groupPermOnB.ID} {
			gpRow, gpErr := database.GetGroupPermissionByGroupIDAndPermissionID(ctx, tx, groupA.ID, permID)
			require.NoError(t, gpErr)
			require.NotNil(t, gpRow)
			require.NoError(t, database.DeleteGroupPermission(ctx, tx, gpRow.ID))
		}

		// Remove client from groupB: otherGroupPerm is gone, allRoutesPerm still held via groupA and groupRole.
		cgRow, err := database.GetClientGroupByClientIDAndGroupID(ctx, tx, client.ID, groupB.ID)
		require.NoError(t, err)
		require.NotNil(t, cgRow)
		require.NoError(t, database.DeleteClientGroup(ctx, tx, cgRow.ID))

		got, err := database.GetClientPermissionScopes(ctx, tx, client.ID)
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{
			resourceA.ResourceIdentifier + ":" + groupRolePerm.PermissionIdentifier,
			resourceA.ResourceIdentifier + ":" + allRoutesPerm.PermissionIdentifier,
			resourceB.ResourceIdentifier + ":" + groupRolePermOnB.PermissionIdentifier,
		}, got)

		// Remove groupRole from groupA: groupRolePerm and groupRolePermOnB are gone, allRoutesPerm stays via groupA's own grant.
		grRow, err := database.GetGroupRoleByGroupIDAndRoleID(ctx, tx, groupA.ID, groupRole.ID)
		require.NoError(t, err)
		require.NotNil(t, grRow)
		require.NoError(t, database.DeleteGroupRole(ctx, tx, grRow.ID))

		got, err = database.GetClientPermissionScopes(ctx, tx, client.ID)
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{
			resourceA.ResourceIdentifier + ":" + allRoutesPerm.PermissionIdentifier,
		}, got)

		// Deleting the last group holding allRoutesPerm removes it completely.
		require.NoError(t, database.DeleteGroup(ctx, tx, groupA.ID))
		got, err = database.GetClientPermissionScopes(ctx, tx, client.ID)
		require.NoError(t, err)
		assert.Empty(t, got)

		require.NoError(t, database.RollbackTransaction(ctx, tx))
	})

	t.Run("invalid inputs and cancelled context are refused", func(t *testing.T) {
		_, err := database.GetClientPermissionScopes(ctx, nil, 0)
		require.Error(t, err)

		_, err = database.GetClientPermissionScopes(ctx, nil, -1)
		require.Error(t, err)

		_, err = database.GetClientPermissionScopes(cancelled(), nil, client.ID)
		require.Error(t, err)
		assert.ErrorIs(t, err, context.Canceled)
	})
}
