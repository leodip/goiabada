package datatests

import (
	"context"
	"testing"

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

// GetClientPermissionIdentifiersForResource reads the distinct permission identifiers a client
// holds on one resource in one indexed read (#944 decision 1). Tested on all four engines with a
// resource of the test's own so shared rows cannot reach the result.
func TestGetClientPermissionIdentifiersForResource(t *testing.T) {
	ctx := context.Background()
	targetResource := createTestResource(t)
	otherResource := createTestResource(t)

	heldPermA := createTestPermission(t, targetResource)
	heldPermB := createTestPermission(t, targetResource)
	unheldPerm := createTestPermission(t, targetResource)

	// A permission with the same identifier on another resource must never leak into the answer.
	sameNameOnOther := createTestPermission(t, otherResource)
	sameNameOnOther.PermissionIdentifier = unheldPerm.PermissionIdentifier
	require.NoError(t, database.UpdatePermission(ctx, nil, sameNameOnOther))

	client := createTestClient(t)
	grantToClient(t, client.ID, heldPermA.ID)
	grantToClient(t, client.ID, heldPermB.ID)
	grantToClient(t, client.ID, sameNameOnOther.ID)

	// Another client's permissions on the same resource must never appear.
	otherClient := createTestClient(t)
	grantToClient(t, otherClient.ID, unheldPerm.ID)

	got, err := database.GetClientPermissionIdentifiersForResource(ctx, nil, client.ID, targetResource.ResourceIdentifier)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{
		heldPermA.PermissionIdentifier,
		heldPermB.PermissionIdentifier,
	}, got, "client permissions on the target resource, each once; other resources and other clients excluded")

	t.Run("a client with no permissions on the resource gets an empty list", func(t *testing.T) {
		bare := createTestClient(t)
		got, err := database.GetClientPermissionIdentifiersForResource(ctx, nil, bare.ID, targetResource.ResourceIdentifier)
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("an engine's trailing-space match on the resource identifier is dropped", func(t *testing.T) {
		got, err := database.GetClientPermissionIdentifiersForResource(ctx, nil, client.ID, targetResource.ResourceIdentifier+" ")
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("on a transaction, the read sees the transaction's own removals", func(t *testing.T) {
		tx := beginTx(t)

		rowA, err := database.GetClientPermissionByClientIDAndPermissionID(ctx, tx, client.ID, heldPermA.ID)
		require.NoError(t, err)
		require.NotNil(t, rowA)
		require.NoError(t, database.DeleteClientPermission(ctx, tx, rowA.ID))

		got, err := database.GetClientPermissionIdentifiersForResource(ctx, tx, client.ID, targetResource.ResourceIdentifier)
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{heldPermB.PermissionIdentifier}, got)

		rowB, err := database.GetClientPermissionByClientIDAndPermissionID(ctx, tx, client.ID, heldPermB.ID)
		require.NoError(t, err)
		require.NotNil(t, rowB)
		require.NoError(t, database.DeleteClientPermission(ctx, tx, rowB.ID))

		got, err = database.GetClientPermissionIdentifiersForResource(ctx, tx, client.ID, targetResource.ResourceIdentifier)
		require.NoError(t, err)
		assert.Empty(t, got)

		require.NoError(t, database.RollbackTransaction(ctx, tx))
	})

	t.Run("invalid inputs and cancelled context are refused", func(t *testing.T) {
		_, err := database.GetClientPermissionIdentifiersForResource(ctx, nil, 0, targetResource.ResourceIdentifier)
		require.Error(t, err)

		_, err = database.GetClientPermissionIdentifiersForResource(ctx, nil, client.ID, "")
		require.Error(t, err)

		_, err = database.GetClientPermissionIdentifiersForResource(cancelled(), nil, client.ID, targetResource.ResourceIdentifier)
		require.Error(t, err)
		assert.ErrorIs(t, err, context.Canceled)
	})
}
