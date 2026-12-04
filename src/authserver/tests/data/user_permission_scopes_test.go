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

// GetUserPermissionScopes reads the distinct permission scopes (resource:permission) a user holds
// across all resources, directly or through any of their groups, in one indexed read (#969
// decision 5). Tested on all four engines with resources and users of the test's own so shared
// rows cannot reach the result.
func TestGetUserPermissionScopes(t *testing.T) {
	ctx := context.Background()
	resourceA := createTestResource(t)
	resourceB := createTestResource(t)

	directPerm := createTestPermission(t, resourceA)
	groupPerm := createTestPermission(t, resourceA)
	bothPerm := createTestPermission(t, resourceA)
	otherGroupPerm := createTestPermission(t, resourceA)
	unheldPerm := createTestPermission(t, resourceA)

	// A permission with the same permission identifier on a second resource is its own scope.
	sameNameOnB := createTestPermission(t, resourceB)
	sameNameOnB.PermissionIdentifier = directPerm.PermissionIdentifier
	require.NoError(t, database.UpdatePermission(ctx, nil, sameNameOnB))
	groupPermOnB := createTestPermission(t, resourceB)

	groupA := createTestGroup(t)
	grantToGroup(t, database, groupA.ID, groupPerm.ID)
	grantToGroup(t, database, groupA.ID, bothPerm.ID)
	grantToGroup(t, database, groupA.ID, groupPermOnB.ID)

	groupB := createTestGroup(t)
	grantToGroup(t, database, groupB.ID, bothPerm.ID)
	grantToGroup(t, database, groupB.ID, otherGroupPerm.ID)

	user := newHolder(t, database, true)
	grantToUser(t, database, user.ID, directPerm.ID)
	grantToUser(t, database, user.ID, bothPerm.ID)
	grantToUser(t, database, user.ID, sameNameOnB.ID)
	joinGroup(t, database, user.ID, groupA.ID)
	joinGroup(t, database, user.ID, groupB.ID)

	// Another user's direct and group permissions must never appear.
	otherGroup := createTestGroup(t)
	grantToGroup(t, database, otherGroup.ID, unheldPerm.ID)
	otherUser := newHolder(t, database, true)
	grantToUser(t, database, otherUser.ID, unheldPerm.ID)
	joinGroup(t, database, otherUser.ID, otherGroup.ID)

	got, err := database.GetUserPermissionScopes(ctx, nil, user.ID)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{
		resourceA.ResourceIdentifier + ":" + directPerm.PermissionIdentifier,
		resourceA.ResourceIdentifier + ":" + groupPerm.PermissionIdentifier,
		resourceA.ResourceIdentifier + ":" + bothPerm.PermissionIdentifier,
		resourceA.ResourceIdentifier + ":" + otherGroupPerm.PermissionIdentifier,
		resourceB.ResourceIdentifier + ":" + sameNameOnB.PermissionIdentifier,
		resourceB.ResourceIdentifier + ":" + groupPermOnB.PermissionIdentifier,
	}, got, "direct and group permissions across all resources, each once; other users excluded")

	t.Run("a user with no permissions gets an empty list", func(t *testing.T) {
		bare := newHolder(t, database, true)
		got, err := database.GetUserPermissionScopes(ctx, nil, bare.ID)
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("identifiers differing only in case are told apart", func(t *testing.T) {
		lowerResName := "case_user_res_" + strings.ToLower(fake.LetterN(6))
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

		caseGroup := createTestGroup(t)
		grantToGroup(t, database, caseGroup.ID, lowerResUpperPerm.ID)
		grantToGroup(t, database, caseGroup.ID, upperResLowerPerm.ID)

		caseUser := newHolder(t, database, true)
		grantToUser(t, database, caseUser.ID, lowerResLowerPerm.ID)
		joinGroup(t, database, caseUser.ID, caseGroup.ID)

		got, err := database.GetUserPermissionScopes(ctx, nil, caseUser.ID)
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{
			lowerResName + ":" + lowerPermName,
			lowerResName + ":" + upperPermName,
			upperResName + ":" + lowerPermName,
		}, got, "UNION must not fold identifiers that differ only in case")
	})

	t.Run("on a transaction, the read sees the transaction's own removals", func(t *testing.T) {
		tx := beginTx(t)

		// Remove the direct-only permissions on both resources.
		for _, permID := range []int64{directPerm.ID, sameNameOnB.ID} {
			row, err := database.GetUserPermissionByUserIDAndPermissionID(ctx, tx, user.ID, permID)
			require.NoError(t, err)
			require.NotNil(t, row)
			require.NoError(t, database.DeleteUserPermission(ctx, tx, row.ID))
		}

		// Remove the direct copy of bothPerm: still held via groupA and groupB.
		bothDirectRow, err := database.GetUserPermissionByUserIDAndPermissionID(ctx, tx, user.ID, bothPerm.ID)
		require.NoError(t, err)
		require.NotNil(t, bothDirectRow)
		require.NoError(t, database.DeleteUserPermission(ctx, tx, bothDirectRow.ID))

		// Remove groupPerm and groupPermOnB from groupA.
		for _, permID := range []int64{groupPerm.ID, groupPermOnB.ID} {
			gpRow, gpErr := database.GetGroupPermissionByGroupIDAndPermissionID(ctx, tx, groupA.ID, permID)
			require.NoError(t, gpErr)
			require.NotNil(t, gpRow)
			require.NoError(t, database.DeleteGroupPermission(ctx, tx, gpRow.ID))
		}

		// Remove user from groupB: otherGroupPerm is gone, bothPerm still held via groupA.
		ugRow, err := database.GetUserGroupByUserIDAndGroupID(ctx, tx, user.ID, groupB.ID)
		require.NoError(t, err)
		require.NotNil(t, ugRow)
		require.NoError(t, database.DeleteUserGroup(ctx, tx, ugRow.ID))

		got, err := database.GetUserPermissionScopes(ctx, tx, user.ID)
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{
			resourceA.ResourceIdentifier + ":" + bothPerm.PermissionIdentifier,
		}, got)

		// Deleting the last group holding bothPerm removes it completely.
		require.NoError(t, database.DeleteGroup(ctx, tx, groupA.ID))
		got, err = database.GetUserPermissionScopes(ctx, tx, user.ID)
		require.NoError(t, err)
		assert.Empty(t, got)

		require.NoError(t, database.RollbackTransaction(ctx, tx))
	})

	t.Run("invalid inputs and cancelled context are refused", func(t *testing.T) {
		_, err := database.GetUserPermissionScopes(ctx, nil, 0)
		require.Error(t, err)

		_, err = database.GetUserPermissionScopes(ctx, nil, -1)
		require.Error(t, err)

		_, err = database.GetUserPermissionScopes(cancelled(), nil, user.ID)
		require.Error(t, err)
		assert.ErrorIs(t, err, context.Canceled)
	})
}
