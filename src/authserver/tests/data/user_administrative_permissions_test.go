package datatests

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// GetUserPermissionIdentifiersForResource reads the distinct permission identifiers a user holds
// on one resource, directly or through any of their groups, in one indexed read (#944 decision 1).
// Tested on all four engines with a resource of the test's own so shared rows cannot reach the
// result.
func TestGetUserPermissionIdentifiersForResource(t *testing.T) {
	ctx := context.Background()
	targetResource := createTestResource(t)
	otherResource := createTestResource(t)

	directPerm := createTestPermission(t, targetResource)
	groupPerm := createTestPermission(t, targetResource)
	bothPerm := createTestPermission(t, targetResource)
	otherGroupPerm := createTestPermission(t, targetResource)
	unheldPerm := createTestPermission(t, targetResource)

	// A permission with the same identifier on another resource must never leak into the answer.
	sameNameOnOther := createTestPermission(t, otherResource)
	sameNameOnOther.PermissionIdentifier = unheldPerm.PermissionIdentifier
	require.NoError(t, database.UpdatePermission(ctx, nil, sameNameOnOther))

	groupA := createTestGroup(t)
	grantToGroup(t, database, groupA.ID, groupPerm.ID)
	grantToGroup(t, database, groupA.ID, bothPerm.ID)

	groupB := createTestGroup(t)
	grantToGroup(t, database, groupB.ID, bothPerm.ID)
	grantToGroup(t, database, groupB.ID, otherGroupPerm.ID)

	user := newHolder(t, database, true)
	grantToUser(t, database, user.ID, directPerm.ID)
	grantToUser(t, database, user.ID, bothPerm.ID)
	grantToUser(t, database, user.ID, sameNameOnOther.ID)
	joinGroup(t, database, user.ID, groupA.ID)
	joinGroup(t, database, user.ID, groupB.ID)

	// Another user's permissions on the same resource must never appear.
	otherUser := newHolder(t, database, true)
	grantToUser(t, database, otherUser.ID, unheldPerm.ID)

	got, err := database.GetUserPermissionIdentifiersForResource(ctx, nil, user.ID, targetResource.ResourceIdentifier)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{
		directPerm.PermissionIdentifier,
		groupPerm.PermissionIdentifier,
		bothPerm.PermissionIdentifier,
		otherGroupPerm.PermissionIdentifier,
	}, got, "direct and group permissions on the target resource, each once; other resources and other users excluded")

	t.Run("a user with no permissions on the resource gets an empty list", func(t *testing.T) {
		bare := newHolder(t, database, true)
		got, err := database.GetUserPermissionIdentifiersForResource(ctx, nil, bare.ID, targetResource.ResourceIdentifier)
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("an engine's trailing-space match on the resource identifier is dropped", func(t *testing.T) {
		got, err := database.GetUserPermissionIdentifiersForResource(ctx, nil, user.ID, targetResource.ResourceIdentifier+" ")
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("on a transaction, the read sees the transaction's own removals", func(t *testing.T) {
		tx := beginTx(t)

		// Remove the direct-only permission.
		directRow, err := database.GetUserPermissionByUserIDAndPermissionID(ctx, tx, user.ID, directPerm.ID)
		require.NoError(t, err)
		require.NotNil(t, directRow)
		require.NoError(t, database.DeleteUserPermission(ctx, tx, directRow.ID))

		// Remove the direct copy of bothPerm: still held via groupA and groupB.
		bothDirectRow, err := database.GetUserPermissionByUserIDAndPermissionID(ctx, tx, user.ID, bothPerm.ID)
		require.NoError(t, err)
		require.NotNil(t, bothDirectRow)
		require.NoError(t, database.DeleteUserPermission(ctx, tx, bothDirectRow.ID))

		// Remove groupPerm from groupA.
		gpRow, err := database.GetGroupPermissionByGroupIDAndPermissionID(ctx, tx, groupA.ID, groupPerm.ID)
		require.NoError(t, err)
		require.NotNil(t, gpRow)
		require.NoError(t, database.DeleteGroupPermission(ctx, tx, gpRow.ID))

		// Remove user from groupB: otherGroupPerm is gone, bothPerm still held via groupA.
		ugRow, err := database.GetUserGroupByUserIDAndGroupID(ctx, tx, user.ID, groupB.ID)
		require.NoError(t, err)
		require.NotNil(t, ugRow)
		require.NoError(t, database.DeleteUserGroup(ctx, tx, ugRow.ID))

		got, err := database.GetUserPermissionIdentifiersForResource(ctx, tx, user.ID, targetResource.ResourceIdentifier)
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{bothPerm.PermissionIdentifier}, got)

		// Deleting the last group holding bothPerm removes it completely.
		require.NoError(t, database.DeleteGroup(ctx, tx, groupA.ID))
		got, err = database.GetUserPermissionIdentifiersForResource(ctx, tx, user.ID, targetResource.ResourceIdentifier)
		require.NoError(t, err)
		assert.Empty(t, got)

		require.NoError(t, database.RollbackTransaction(ctx, tx))
	})

	t.Run("invalid inputs and cancelled context are refused", func(t *testing.T) {
		_, err := database.GetUserPermissionIdentifiersForResource(ctx, nil, 0, targetResource.ResourceIdentifier)
		require.Error(t, err)

		_, err = database.GetUserPermissionIdentifiersForResource(ctx, nil, user.ID, "")
		require.Error(t, err)

		_, err = database.GetUserPermissionIdentifiersForResource(cancelled(), nil, user.ID, targetResource.ResourceIdentifier)
		require.Error(t, err)
		assert.ErrorIs(t, err, context.Canceled)
	})
}
