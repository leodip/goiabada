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
// holds across all resources in one indexed read (#969 decision 5). Tested on all four engines
// with resources and clients of the test's own so shared rows cannot reach the result.
func TestGetClientPermissionScopes(t *testing.T) {
	ctx := context.Background()
	resourceA := createTestResource(t)
	resourceB := createTestResource(t)

	heldPermA := createTestPermission(t, resourceA)
	heldPermB := createTestPermission(t, resourceA)
	unheldPerm := createTestPermission(t, resourceA)

	// A permission with the same permission identifier on a second resource is its own scope.
	sameNameOnB := createTestPermission(t, resourceB)
	sameNameOnB.PermissionIdentifier = heldPermA.PermissionIdentifier
	require.NoError(t, database.UpdatePermission(ctx, nil, sameNameOnB))

	client := createTestClient(t)
	grantToClient(t, client.ID, heldPermA.ID)
	grantToClient(t, client.ID, heldPermA.ID) // duplicate row must appear once
	grantToClient(t, client.ID, heldPermB.ID)
	grantToClient(t, client.ID, sameNameOnB.ID)

	// Another client's permissions must never appear.
	otherClient := createTestClient(t)
	grantToClient(t, otherClient.ID, unheldPerm.ID)

	got, err := database.GetClientPermissionScopes(ctx, nil, client.ID)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{
		resourceA.ResourceIdentifier + ":" + heldPermA.PermissionIdentifier,
		resourceA.ResourceIdentifier + ":" + heldPermB.PermissionIdentifier,
		resourceB.ResourceIdentifier + ":" + sameNameOnB.PermissionIdentifier,
	}, got, "client permissions across all resources, each once; other clients excluded")

	t.Run("a client with no permissions gets an empty list", func(t *testing.T) {
		bare := createTestClient(t)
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

		caseClient := createTestClient(t)
		grantToClient(t, caseClient.ID, lowerResLowerPerm.ID)
		grantToClient(t, caseClient.ID, lowerResUpperPerm.ID)
		grantToClient(t, caseClient.ID, upperResLowerPerm.ID)

		got, err := database.GetClientPermissionScopes(ctx, nil, caseClient.ID)
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{
			lowerResName + ":" + lowerPermName,
			lowerResName + ":" + upperPermName,
			upperResName + ":" + lowerPermName,
		}, got, "DISTINCT must not fold identifiers that differ only in case")
	})

	t.Run("on a transaction, the read sees the transaction's own removals", func(t *testing.T) {
		tx := beginTx(t)

		// Delete both duplicate rows of heldPermA and the row of sameNameOnB.
		rows, err := database.GetClientPermissionsByClientID(ctx, tx, client.ID)
		require.NoError(t, err)
		for _, row := range rows {
			if row.PermissionID == heldPermA.ID || row.PermissionID == sameNameOnB.ID {
				require.NoError(t, database.DeleteClientPermission(ctx, tx, row.ID))
			}
		}

		got, err := database.GetClientPermissionScopes(ctx, tx, client.ID)
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{
			resourceA.ResourceIdentifier + ":" + heldPermB.PermissionIdentifier,
		}, got)

		rowB, err := database.GetClientPermissionByClientIDAndPermissionID(ctx, tx, client.ID, heldPermB.ID)
		require.NoError(t, err)
		require.NotNil(t, rowB)
		require.NoError(t, database.DeleteClientPermission(ctx, tx, rowB.ID))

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
