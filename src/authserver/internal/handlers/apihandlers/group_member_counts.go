package apihandlers

import (
	"context"
	"database/sql"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
)

// groupMemberCounter is what countGroupMembers needs: the user and client counts every full group
// response carries (#425 decision 4, #1120 decision 7).
type groupMemberCounter interface {
	CountGroupMembers(ctx context.Context, tx *sql.Tx, groupID int64) (int, error)
	CountGroupClientMembersByGroupIDs(ctx context.Context, tx *sql.Tx, groupIDs []int64) (map[int64]int, error)
}

// groupMemberCounterTx is what countGroupMembersTx needs to count both user and client members of
// one group on a transaction, under the administrators' lock, for group-target audit events
// (#1120 decision 15).
type groupMemberCounterTx interface {
	CountGroupMembers(ctx context.Context, tx *sql.Tx, groupID int64) (int, error)
	CountGroupClientMembers(ctx context.Context, tx *sql.Tx, groupID int64) (int, error)
}

// countGroupMembers counts the user members and client members of every group given, or answers
// the first count that failed and counts no further group.
//
// It is the one spelling of the member counts on this surface. Four of the six sites it replaced
// swallowed a failed count and published 0, which renders a group as empty when the server never
// learned how many members it has; the other two answered 500. A page never shows a number the
// server did not compute, so every caller answers 500 on the error (#425 decision 4, #1120
// decision 7).
func countGroupMembers(ctx context.Context, database groupMemberCounter, groups []record.Group) (userCounts, clientCounts map[int64]int, err error) {
	userCounts = make(map[int64]int, len(groups))
	clientCounts = make(map[int64]int, len(groups))
	if len(groups) == 0 {
		return userCounts, clientCounts, nil
	}

	groupIDs := make([]int64, len(groups))
	for i, group := range groups {
		count, countErr := database.CountGroupMembers(ctx, nil, group.ID)
		if countErr != nil {
			return nil, nil, errs.Wrapf(countErr, "unable to count the members of group %d", group.ID)
		}
		userCounts[group.ID] = count
		groupIDs[i] = group.ID
	}

	rawClientCounts, err := database.CountGroupClientMembersByGroupIDs(ctx, nil, firstOccurrences(groupIDs))
	if err != nil {
		return nil, nil, errs.Wrap(err, "unable to count the client members of groups")
	}
	for _, group := range groups {
		clientCounts[group.ID] = rawClientCounts[group.ID]
	}

	return userCounts, clientCounts, nil
}

// countGroupMembersTx counts both user and client members of groupID on tx, for group-target
// administrative_permission_changed audit records collected under the administrators' lock
// (#1120 decision 15).
func countGroupMembersTx(ctx context.Context, database groupMemberCounterTx, tx *sql.Tx, groupID int64) (userCount, clientCount int, err error) {
	userCount, err = database.CountGroupMembers(ctx, tx, groupID)
	if err != nil {
		return 0, 0, errs.Wrapf(err, "unable to count the members of group %d", groupID)
	}
	clientCount, err = database.CountGroupClientMembers(ctx, tx, groupID)
	if err != nil {
		return 0, 0, errs.Wrapf(err, "unable to count the client members of group %d", groupID)
	}
	return userCount, clientCount, nil
}
