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

func addClientToGroup(t *testing.T, db data.Database, clientID, groupID int64) *record.ClientGroup {
	t.Helper()
	cg := &record.ClientGroup{ClientID: clientID, GroupID: groupID}
	require.NoError(t, db.CreateClientGroup(context.Background(), nil, cg))
	return cg
}

func TestClientGroup_CreateLookupAndDelete(t *testing.T) {
	ctx := context.Background()

	client1 := createTestClient(t)
	client2 := createTestClient(t)
	clientWithoutGroups := createTestClient(t)
	unaskedClient := createTestClient(t)

	group1 := createTestGroup(t)
	group2 := createTestGroup(t)
	group3 := createTestGroup(t)

	t.Run("zero parent ids are refused", func(t *testing.T) {
		require.Error(t, database.CreateClientGroup(ctx, nil, &record.ClientGroup{GroupID: group1.ID}))
		require.Error(t, database.CreateClientGroup(ctx, nil, &record.ClientGroup{ClientID: client1.ID}))
	})

	// Add in non-ascending group_id order (group2 then group1) to verify stable id order.
	cg1 := addClientToGroup(t, database, client1.ID, group2.ID)
	cg2 := addClientToGroup(t, database, client1.ID, group1.ID)
	cgOtherClient := addClientToGroup(t, database, client2.ID, group1.ID)
	addClientToGroup(t, database, unaskedClient.ID, group3.ID)

	assert.NotZero(t, cg1.ID)
	assert.True(t, cg1.CreatedAt.Valid, "created_at is stamped")
	assert.True(t, cg1.UpdatedAt.Valid, "updated_at is stamped")

	t.Run("lookups return exact memberships and ignore unasked clients", func(t *testing.T) {
		byID, err := database.GetClientGroupByID(ctx, nil, cg1.ID)
		require.NoError(t, err)
		require.NotNil(t, byID)
		assert.Equal(t, client1.ID, byID.ClientID)
		assert.Equal(t, group2.ID, byID.GroupID)

		byPair, err := database.GetClientGroupByClientIDAndGroupID(ctx, nil, client1.ID, group2.ID)
		require.NoError(t, err)
		require.NotNil(t, byPair)
		assert.Equal(t, cg1.ID, byPair.ID)

		absentPair, err := database.GetClientGroupByClientIDAndGroupID(ctx, nil, client1.ID, group3.ID)
		require.NoError(t, err)
		assert.Nil(t, absentPair)

		byClient, err := database.GetClientGroupsByClientID(ctx, nil, client1.ID)
		require.NoError(t, err)
		require.Len(t, byClient, 2)
		assert.Equal(t, []int64{cg1.ID, cg2.ID}, []int64{byClient[0].ID, byClient[1].ID})

		emptyClient, err := database.GetClientGroupsByClientID(ctx, nil, clientWithoutGroups.ID)
		require.NoError(t, err)
		assert.Empty(t, emptyClient)

		byClients, err := database.GetClientGroupsByClientIDs(ctx, nil, []int64{client1.ID, client2.ID, client1.ID, 999999999})
		require.NoError(t, err)
		require.Len(t, byClients, 3, "only the named clients' memberships, deduplicated, excluding unaskedClient")
		assert.Equal(t, []int64{cg1.ID, cg2.ID, cgOtherClient.ID}, []int64{byClients[0].ID, byClients[1].ID, byClients[2].ID})

		// Empty input issues no statement (cancelled context would fail if it reached the driver).
		empty, err := database.GetClientGroupsByClientIDs(cancelled(), nil, nil)
		require.NoError(t, err)
		assert.Empty(t, empty)
		empty, err = database.GetClientGroupsByClientIDs(cancelled(), nil, []int64{})
		require.NoError(t, err)
		assert.Empty(t, empty)
	})

	t.Run("duplicate pair returns ErrUniqueViolation and restores timestamps", func(t *testing.T) {
		origCreated := sql.NullTime{Time: time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC), Valid: true}
		origUpdated := sql.NullTime{Time: time.Date(2020, 1, 2, 3, 4, 6, 0, time.UTC), Valid: true}
		dup := &record.ClientGroup{
			ClientID:  client1.ID,
			GroupID:   group2.ID,
			CreatedAt: origCreated,
			UpdatedAt: origUpdated,
		}
		err := database.CreateClientGroup(ctx, nil, dup)
		require.Error(t, err)
		require.ErrorIs(t, err, data.ErrUniqueViolation)
		assert.Zero(t, dup.ID)
		assert.Equal(t, origCreated, dup.CreatedAt)
		assert.Equal(t, origUpdated, dup.UpdatedAt)
	})

	t.Run("delete removes only the named row and tolerates unknown id", func(t *testing.T) {
		require.NoError(t, database.DeleteClientGroup(ctx, nil, cg1.ID))

		gone, err := database.GetClientGroupByID(ctx, nil, cg1.ID)
		require.NoError(t, err)
		assert.Nil(t, gone)

		gonePair, err := database.GetClientGroupByClientIDAndGroupID(ctx, nil, client1.ID, group2.ID)
		require.NoError(t, err)
		assert.Nil(t, gonePair)

		surviving, err := database.GetClientGroupByID(ctx, nil, cg2.ID)
		require.NoError(t, err)
		assert.NotNil(t, surviving)

		require.NoError(t, database.DeleteClientGroup(ctx, nil, 999999999))
	})

	t.Run("transactional create and rollback leave no committed row", func(t *testing.T) {
		tx := beginTx(t)
		txMembership := &record.ClientGroup{ClientID: clientWithoutGroups.ID, GroupID: group3.ID}
		require.NoError(t, database.CreateClientGroup(ctx, tx, txMembership))

		inTx, err := database.GetClientGroupByClientIDAndGroupID(ctx, tx, clientWithoutGroups.ID, group3.ID)
		require.NoError(t, err)
		require.NotNil(t, inTx)
		assert.Equal(t, txMembership.ID, inTx.ID)

		require.NoError(t, database.RollbackTransaction(ctx, tx))

		afterRollback, err := database.GetClientGroupByClientIDAndGroupID(ctx, nil, clientWithoutGroups.ID, group3.ID)
		require.NoError(t, err)
		assert.Nil(t, afterRollback)
	})
}

func TestGroupClientMembers_CountAndPagination(t *testing.T) {
	ctx := context.Background()

	t.Run("counts stay independent of user memberships", func(t *testing.T) {
		groupWithBoth := createTestGroup(t)
		groupUsersOnly := createTestGroup(t)
		groupEmpty := createTestGroup(t)
		unaskedGroup := createTestGroup(t)

		userA := createTestUser(t)
		userB := createTestUser(t)
		createTestUserGroupWithUserAndGroup(t, userA.ID, groupWithBoth.ID)
		createTestUserGroupWithUserAndGroup(t, userB.ID, groupUsersOnly.ID)

		// Before adding clients, client count is 0 while user count is 1.
		clientCount, err := database.CountGroupClientMembers(ctx, nil, groupWithBoth.ID)
		require.NoError(t, err)
		assert.Zero(t, clientCount)

		clientA := createTestClient(t)
		clientB := createTestClient(t)
		addClientToGroup(t, database, clientA.ID, groupWithBoth.ID)
		addClientToGroup(t, database, clientB.ID, groupWithBoth.ID)
		addClientToGroup(t, database, clientA.ID, unaskedGroup.ID)

		clientCount, err = database.CountGroupClientMembers(ctx, nil, groupWithBoth.ID)
		require.NoError(t, err)
		assert.Equal(t, 2, clientCount)

		userCount, err := database.CountGroupMembers(ctx, nil, groupWithBoth.ID)
		require.NoError(t, err)
		assert.Equal(t, 1, userCount, "adding clients must not change user member count")

		usersOnlyClientCount, err := database.CountGroupClientMembers(ctx, nil, groupUsersOnly.ID)
		require.NoError(t, err)
		assert.Zero(t, usersOnlyClientCount)

		// Invalid group IDs are refused.
		for _, badID := range []int64{0, -1} {
			_, err = database.CountGroupClientMembers(ctx, nil, badID)
			require.Error(t, err, "group id %d must be rejected", badID)
		}

		// Batch count returns only the named groups that have client members.
		counts, err := database.CountGroupClientMembersByGroupIDs(ctx, nil,
			[]int64{groupWithBoth.ID, groupUsersOnly.ID, groupEmpty.ID, groupWithBoth.ID, 999999999})
		require.NoError(t, err)
		assert.Equal(t, map[int64]int{groupWithBoth.ID: 2}, counts)

		// Empty input issues no statement.
		emptyCounts, err := database.CountGroupClientMembersByGroupIDs(cancelled(), nil, nil)
		require.NoError(t, err)
		assert.Empty(t, emptyCounts)
		emptyCounts, err = database.CountGroupClientMembersByGroupIDs(cancelled(), nil, []int64{})
		require.NoError(t, err)
		assert.Empty(t, emptyCounts)
	})

	t.Run("pagination orders by client_identifier ascending and ignores users and other groups", func(t *testing.T) {
		group := createTestGroup(t)
		otherGroup := createTestGroup(t)
		suffix := fake.LetterN(6)

		// User in the same group must not appear in or count toward client pagination.
		user := createTestUser(t)
		createTestUserGroupWithUserAndGroup(t, user.ID, group.ID)

		clientC := &record.Client{ClientIdentifier: "ccc_grp_" + suffix, Enabled: true}
		clientA := &record.Client{ClientIdentifier: "aaa_grp_" + suffix, Enabled: true}
		clientB := &record.Client{ClientIdentifier: "bbb_grp_" + suffix, Enabled: true}
		clientOther := &record.Client{ClientIdentifier: "aaa_other_" + suffix, Enabled: true}
		for _, c := range []*record.Client{clientC, clientA, clientB, clientOther} {
			require.NoError(t, database.CreateClient(ctx, nil, c))
		}
		// Insert out of identifier order.
		addClientToGroup(t, database, clientC.ID, group.ID)
		addClientToGroup(t, database, clientA.ID, group.ID)
		addClientToGroup(t, database, clientB.ID, group.ID)
		addClientToGroup(t, database, clientOther.ID, otherGroup.ID)

		page1, total, err := database.GetGroupClientMembersPaginated(ctx, nil, group.ID, 1, 2)
		require.NoError(t, err)
		assert.Equal(t, 3, total)
		require.Len(t, page1, 2)
		assert.Equal(t, []int64{clientA.ID, clientB.ID}, []int64{page1[0].ID, page1[1].ID})

		page2, total, err := database.GetGroupClientMembersPaginated(ctx, nil, group.ID, 2, 2)
		require.NoError(t, err)
		assert.Equal(t, 3, total)
		require.Len(t, page2, 1)
		assert.Equal(t, clientC.ID, page2[0].ID)

		pastEnd, total, err := database.GetGroupClientMembersPaginated(ctx, nil, group.ID, 99, 2)
		require.NoError(t, err)
		assert.Equal(t, 3, total)
		assert.Empty(t, pastEnd)

		clamped, total, err := database.GetGroupClientMembersPaginated(ctx, nil, group.ID, 0, 0)
		require.NoError(t, err)
		assert.Equal(t, 3, total)
		assert.Len(t, clamped, 3)

		// Empty group returns empty slice and zero total.
		emptyGroup := createTestGroup(t)
		emptyPage, emptyTotal, err := database.GetGroupClientMembersPaginated(ctx, nil, emptyGroup.ID, 1, 10)
		require.NoError(t, err)
		assert.Zero(t, emptyTotal)
		assert.Empty(t, emptyPage)

		// Invalid group IDs are refused.
		for _, badID := range []int64{0, -1} {
			_, _, err = database.GetGroupClientMembersPaginated(ctx, nil, badID, 1, 10)
			require.Error(t, err, "group id %d must be rejected", badID)
		}

		// Cancelled context is refused without running the count query.
		cancelledClients, cancelledTotal, err := database.GetGroupClientMembersPaginated(cancelled(), nil, group.ID, 1, 10)
		require.Error(t, err)
		require.ErrorIs(t, err, context.Canceled)
		assert.Empty(t, cancelledClients)
		assert.Zero(t, cancelledTotal)
	})

	t.Run("paged read and counts enlist in the caller's transaction", func(t *testing.T) {
		tx := beginTx(t)

		group := &record.Group{
			GroupIdentifier: "tx_client_grp_" + fake.LetterN(8),
			Description:     "Transaction pass-through group",
		}
		require.NoError(t, database.CreateGroup(ctx, tx, group))

		client := &record.Client{
			ClientIdentifier: "tx_client_" + fake.LetterN(8),
			Enabled:          true,
		}
		require.NoError(t, database.CreateClient(ctx, tx, client))

		cg := &record.ClientGroup{ClientID: client.ID, GroupID: group.ID}
		require.NoError(t, database.CreateClientGroup(ctx, tx, cg))

		members, total, err := database.GetGroupClientMembersPaginated(ctx, tx, group.ID, 1, 10)
		require.NoError(t, err)
		require.Len(t, members, 1)
		assert.Equal(t, client.ID, members[0].ID)
		assert.Equal(t, 1, total, "the count query must run on the caller's transaction")

		count, err := database.CountGroupClientMembers(ctx, tx, group.ID)
		require.NoError(t, err)
		assert.Equal(t, 1, count)

		batchCounts, err := database.CountGroupClientMembersByGroupIDs(ctx, tx, []int64{group.ID})
		require.NoError(t, err)
		assert.Equal(t, map[int64]int{group.ID: 1}, batchCounts)

		require.NoError(t, database.RollbackTransaction(ctx, tx))
	})
}

func TestDeleteGroup_CascadesClientGroupsAndKeepsClients(t *testing.T) {
	ctx := context.Background()

	deletedGroup := createTestGroup(t)
	keptGroup := createTestGroup(t)
	client := createTestClient(t)

	removedMembership := addClientToGroup(t, database, client.ID, deletedGroup.ID)
	keptMembership := addClientToGroup(t, database, client.ID, keptGroup.ID)

	require.NoError(t, database.DeleteGroup(ctx, nil, deletedGroup.ID))

	gone, err := database.GetClientGroupByID(ctx, nil, removedMembership.ID)
	require.NoError(t, err)
	assert.Nil(t, gone, "clients_groups must cascade from groups")

	surviving, err := database.GetClientGroupByID(ctx, nil, keptMembership.ID)
	require.NoError(t, err)
	assert.NotNil(t, surviving, "deleting one group must not remove another group's client membership")

	survivingClient, err := database.GetClientByID(ctx, nil, client.ID)
	require.NoError(t, err)
	assert.NotNil(t, survivingClient, "deleting a group must not delete its member client")
}
