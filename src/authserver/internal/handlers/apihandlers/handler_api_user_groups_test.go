package apihandlers

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// Seam 4 of #425 for the user's groups: both endpoints swallowed a failed count and published 0.
// requireCountFailureAnswered500 is handler_api_groups_test.go's.

// loadGroupsOnto answers UserLoadGroups by setting the user's groups, as commondb does.
func loadGroupsOnto(groups ...record.Group) func(mock.Arguments) {
	return func(args mock.Arguments) {
		args.Get(2).(*record.User).Groups = groups
	}
}

// usergroups/get-count.
func TestHandleUserGroupsGet_AFailedCountAnswers500(t *testing.T) {
	database := datamocks.NewDatabase(t)
	database.On("GetUserByID", mock.Anything, mock.Anything, int64(42)).
		Return(&record.User{ID: 42, Subject: "sub-42"}, nil).Once()
	database.On("UserLoadGroups", mock.Anything, mock.Anything, mock.Anything).
		Run(loadGroupsOnto(record.Group{ID: 5, GroupIdentifier: "admins"})).Return(nil).Once()
	database.On("CountGroupMembers", mock.Anything, mock.Anything, int64(5)).Return(0, errCountFailed).Once()

	capture := logtest.CaptureSlog(t)
	rr := httptest.NewRecorder()
	HandleUserGroupsGet(database).ServeHTTP(rr, apiIDRequest("/api/v1/admin/users/42/groups", "42"))

	requireCountFailureAnswered500(t, rr, capture, 5)
	require.Equal(t, int64(42), capture.Records()[0].Attrs["user_id"])
}

// usergroups/put-count: the membership is committed and audited before the response is counted,
// so the 500 answers a request whose effect stands. What the case pins is that the response does
// not then claim the group has no members.
func TestHandleUserGroupsPut_AFailedCountAnswers500(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	database.On("GetUserByID", mock.Anything, mock.Anything, int64(42)).
		Return(&record.User{ID: 42, Subject: "sub-42"}, nil).Once()
	database.On("GetGroupsByIDs", mock.Anything, mock.Anything, []int64{5}).
		Return([]record.Group{{ID: 5, GroupIdentifier: "admins"}}, nil).Once()
	// The user holds no group before the request and the one it names after it.
	datamocks.ExpectRunInTransaction(database, userGroupsTx)
	expectAdministratorsLock(database, userGroupsTx)
	database.On("GetUserGroupsByUserID", mock.Anything, userGroupsTx, int64(42)).Return([]record.UserGroup{}, nil).Once()
	database.On("CreateUserGroup", mock.Anything, userGroupsTx, mock.Anything).Return(nil).Once()
	expectChangedGroupsHoldNothing(database, 5)
	auditLogger.On("Log", mock.Anything, audit.EventUserAddedToGroup, mock.Anything).Return().Once()
	database.On("UserLoadGroups", mock.Anything, mock.Anything, mock.Anything).
		Run(loadGroupsOnto(record.Group{ID: 5, GroupIdentifier: "admins"})).Return(nil).Once()
	database.On("CountGroupMembers", mock.Anything, mock.Anything, int64(5)).Return(0, errCountFailed).Once()

	body, err := json.Marshal(api.UpdateUserGroupsRequest{GroupIDs: []int64{5}, ExpectedGroupIDs: []int64{}})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/users/42/groups", bytes.NewReader(body))
	req.SetPathValue("id", "42")
	req = setTokenContextWithClaims(req, map[string]interface{}{"scope": "authserver:manage", "sub": "the-calling-client"})

	capture := logtest.CaptureSlog(t)
	rr := httptest.NewRecorder()
	HandleUserGroupsPut(database, auditLogger).ServeHTTP(rr, req)

	requireCountFailureAnswered500(t, rr, capture, 5)
	require.Equal(t, int64(42), capture.Records()[0].Attrs["user_id"])
}

// Seam 6 for PUT /users/{id}/groups, the one list save no issue named: validate, one transaction,
// answer, as the three permission saves in grant_list_saves_test.go, over users_groups and with
// one audit event per membership added and removed (#428).

// userGroupsTx is the transaction the stub hands the save's body. Not nil: a write expected on it
// cannot be matched by one made outside the transaction.
var userGroupsTx = &sql.Tx{}

const userGroupsOwnerID = int64(42)

// membershipRow is a stored users_groups row.
type membershipRow struct {
	id      int64
	groupID int64
}

// serveUserGroupsSave runs the save on a PUT carrying the wanted and loaded group ids.
func serveUserGroupsSave(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, wanted, expected []int64) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(map[string]any{"groupIds": wanted, "expectedGroupIds": expected})
	require.NoError(t, err)
	return serveUserGroupsBody(database, auditLogger, string(body))
}

// serveUserGroupsBody runs the save on a PUT carrying body as written, as an authserver:manage
// caller, whom the grant ceiling reads nothing to admit (#402).
func serveUserGroupsBody(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/users/42/groups", strings.NewReader(body))
	req.SetPathValue("id", "42")
	req = setTokenContextWithClaims(req, map[string]interface{}{"scope": "authserver:manage", "sub": "the-calling-client"})
	rr := httptest.NewRecorder()
	HandleUserGroupsPut(database, auditLogger).ServeHTTP(rr, req)
	return rr
}

// expectUserAndGroups registers the reads the save makes before the transaction: the user, and the
// one lookup of the wanted groups, which every one of them answers.
func expectUserAndGroups(database *datamocks.Database, wanted ...int64) {
	database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), userGroupsOwnerID).
		Return(&record.User{ID: userGroupsOwnerID, Subject: "sub-42"}, nil).Once()
	if len(wanted) == 0 {
		return
	}
	groups := make([]record.Group, 0, len(wanted))
	for _, id := range wanted {
		groups = append(groups, record.Group{ID: id, GroupIdentifier: "g"})
	}
	database.On("GetGroupsByIDs", mock.Anything, (*sql.Tx)(nil), wanted).Return(groups, nil).Once()
}

// expectStoredMemberships registers the read of the stored memberships on the save's transaction.
func expectStoredMemberships(database *datamocks.Database, rows ...membershipRow) {
	stored := make([]record.UserGroup, 0, len(rows))
	for _, r := range rows {
		stored = append(stored, record.UserGroup{ID: r.id, UserID: userGroupsOwnerID, GroupID: r.groupID})
	}
	database.On("GetUserGroupsByUserID", mock.Anything, userGroupsTx, userGroupsOwnerID).Return(stored, nil).Once()
}

// expectChangedGroupsHoldNothing registers the save's reads, on its transaction, of what the groups
// it adds and then those it removes hold, for the administrative_permission_changed records it
// owes (#402). The groups hold no grant or role at all, so the administrative set is not read.
func expectChangedGroupsHoldNothing(database *datamocks.Database, groupIDs ...int64) {
	database.On("GetGroupPermissionsByGroupIDs", mock.Anything, userGroupsTx, groupIDs).
		Return([]record.GroupPermission{}, nil).Once()
	database.On("GetGroupRolesByGroupIDs", mock.Anything, userGroupsTx, groupIDs).
		Return([]record.GroupRole{}, nil).Once()
}

// expectRemovedGroupsGiveNoOneManage registers the last-administrator guard's reads, on the save's
// transaction, of what the groups it removes hold: none of them gives manage, so the guard counts
// nothing (#402 decision 11).
func expectRemovedGroupsGiveNoOneManage(database *datamocks.Database, groupIDs ...int64) {
	database.On("GetGroupPermissionsByGroupIDs", mock.Anything, userGroupsTx, groupIDs).
		Return([]record.GroupPermission{}, nil).Once()
	database.On("GetGroupRolesByGroupIDs", mock.Anything, userGroupsTx, groupIDs).
		Return([]record.GroupRole{}, nil).Once()
}

// expectReload registers the reload the answer is built from, after the commit. It finds no groups,
// so no member count follows.
func expectReload(database *datamocks.Database, order *[]string) {
	database.On("UserLoadGroups", mock.Anything, (*sql.Tx)(nil), mock.Anything).
		Run(func(args mock.Arguments) {
			loadGroupsOnto()(args)
			if order != nil {
				*order = append(*order, "reload")
			}
		}).Return(nil).Once()
}

// recordMembershipAudits accepts every Log call and collects them as event and group id, checking
// each names the user and the caller.
func recordMembershipAudits(t *testing.T, auditLogger *handlersmocks.AuditLogger, order *[]string) *[]auditRecord {
	records := &[]auditRecord{}
	auditLogger.On("Log", mock.Anything, mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) {
			details := args.Get(2).(map[string]interface{})
			assert.Equal(t, userGroupsOwnerID, details["user_id"])
			assert.Contains(t, details, "logged_in_user")
			*records = append(*records, audited(args.String(1), details["group_id"].(int64)))
			if order != nil {
				*order = append(*order, "audit")
			}
		}).Return()
	return records
}

// The save is one transaction: the stored memberships are read on the transaction the writes use,
// compared with the set the caller loaded, and replaced by exactly replaceSet's plan, deletes then
// inserts, on that transaction. One audit event per membership added and removed follows the
// commit, and the answer's reload follows those (#428).
func TestHandleUserGroupsPut_SavesTheExactPlanInOneTransaction(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	expectUserAndGroups(database, 4, 6)
	var order []string
	stub := datamocks.ExpectRunInTransaction(database, userGroupsTx, func(edge string) { order = append(order, edge) })
	expectAdministratorsLock(database, userGroupsTx)
	expectStoredMemberships(database, membershipRow{id: 21, groupID: 3}, membershipRow{id: 22, groupID: 4})
	expectRemovedGroupsGiveNoOneManage(database, 3)
	var deleted []int64
	database.On("DeleteUserGroup", mock.Anything, userGroupsTx, mock.Anything).
		Run(func(args mock.Arguments) {
			deleted = append(deleted, args.Get(2).(int64))
			order = append(order, "delete")
		}).Return(nil).Once()
	var added []int64
	database.On("CreateUserGroup", mock.Anything, userGroupsTx, mock.Anything).
		Run(func(args mock.Arguments) {
			ug := args.Get(2).(*record.UserGroup)
			assert.Equal(t, userGroupsOwnerID, ug.UserID)
			added = append(added, ug.GroupID)
			order = append(order, "insert")
		}).Return(nil).Once()
	expectChangedGroupsHoldNothing(database, 6, 3)
	records := recordMembershipAudits(t, auditLogger, &order)
	expectReload(database, &order)

	rr := serveUserGroupsSave(t, database, auditLogger, []int64{4, 6}, []int64{3, 4})

	assert.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	require.NoError(t, stub.BodyErr)
	assert.Equal(t, []int64{21}, deleted, "the removed membership's row, and nothing kept")
	assert.Equal(t, []int64{6}, added, "the new membership, and nothing already stored")
	assert.Equal(t, []auditRecord{audited(audit.EventUserAddedToGroup, 6), audited(audit.EventUserRemovedFromGroup, 3)}, *records)
	assert.Equal(t, []string{"begin", "delete", "insert", "commit", "audit", "audit", "reload"}, order)
	database.AssertExpectations(t)
}

// A historical duplicate membership row (such as rows left by older deployments before the
// administrators' lock, or seeded directly; concurrent Admin API saves serialize under
// AcquireManagePermissionRow) is deleted in both copies when it is removed, and audited as one
// removal. An extra copy of a membership that is kept is deleted as a repair and audited as nothing
// (#428, #1135).
func TestHandleUserGroupsPut_AStoredDuplicateIsRemovedWithItsOriginal(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	expectUserAndGroups(database, 4)
	datamocks.ExpectRunInTransaction(database, userGroupsTx)
	expectAdministratorsLock(database, userGroupsTx)
	expectStoredMemberships(database,
		membershipRow{id: 21, groupID: 3}, membershipRow{id: 22, groupID: 3},
		membershipRow{id: 23, groupID: 4}, membershipRow{id: 24, groupID: 4},
	)
	expectRemovedGroupsGiveNoOneManage(database, 3)
	var deleted []int64
	database.On("DeleteUserGroup", mock.Anything, userGroupsTx, mock.Anything).
		Run(func(args mock.Arguments) { deleted = append(deleted, args.Get(2).(int64)) }).
		Return(nil).Times(3)
	expectChangedGroupsHoldNothing(database, 3)
	records := recordMembershipAudits(t, auditLogger, nil)
	expectReload(database, nil)

	rr := serveUserGroupsSave(t, database, auditLogger, []int64{4}, []int64{3, 4})

	assert.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	assert.Equal(t, []int64{21, 22, 24}, deleted, "both copies of the removed membership, and the extra copy of the kept one")
	assert.Equal(t, []auditRecord{audited(audit.EventUserRemovedFromGroup, 3)}, *records, "one removal, and nothing for the repair")
	database.AssertExpectations(t)
	assertNotAttemptedOnClientDatabase(t, database, "CreateUserGroup")
}

// A failure part way through commits nothing: the body hands the driver's error to the helper,
// which is when the real one rolls back, and the answer is one 500 with nothing audited and no
// reload. Written autocommitted, as this save was, the membership removed before the failure
// stayed removed, and audited, under the 500 (#428).
func TestHandleUserGroupsPut_AFailedWriteCommitsNothing(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	expectUserAndGroups(database, 6)
	stub := datamocks.ExpectRunInTransaction(database, userGroupsTx)
	expectAdministratorsLock(database, userGroupsTx)
	expectStoredMemberships(database, membershipRow{id: 21, groupID: 3})
	expectRemovedGroupsGiveNoOneManage(database, 3)
	database.On("DeleteUserGroup", mock.Anything, userGroupsTx, int64(21)).Return(nil).Once()
	diskFull := errors.New("the disk is full")
	database.On("CreateUserGroup", mock.Anything, userGroupsTx, mock.Anything).Return(diskFull).Once()

	rr := serveUserGroupsSave(t, database, auditLogger, []int64{6}, []int64{3})

	assert.Equal(t, http.StatusInternalServerError, rr.Code)
	assert.Equal(t, 1, strings.Count(rr.Body.String(), "INTERNAL_SERVER_ERROR"), "exactly one error response")
	require.ErrorIs(t, stub.BodyErr, diskFull, "the body hands the driver's error to the helper, which rolls back")
	assert.Contains(t, stub.BodyErr.Error(), "database error adding the user to group 6")
	database.AssertExpectations(t)
	assertNotAttemptedOnClientDatabase(t, database, "UserLoadGroups")
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}

// The stored memberships failing to read inside the transaction is one 500 under its own message,
// with no write and no audit. A save removing the one stored membership, with the read's error
// ignored, would find nothing to delete and answer 200 with the user still in the group; and with
// both lists empty it would answer 200 over a read that never happened (#428).
func TestHandleUserGroupsPut_AFailedLoadIsAnsweredAsALoadFailure(t *testing.T) {
	variants := []struct {
		name     string
		expected []int64
	}{
		{name: "a save removing the one stored membership", expected: []int64{3}},
		{name: "the loaded list and the wanted list are both empty", expected: []int64{}},
	}

	for _, variant := range variants {
		t.Run(variant.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			expectUserAndGroups(database)
			stub := datamocks.ExpectRunInTransaction(database, userGroupsTx)
			expectAdministratorsLock(database, userGroupsTx)
			loadErr := errors.New("the read failed")
			database.On("GetUserGroupsByUserID", mock.Anything, userGroupsTx, userGroupsOwnerID).Return(nil, loadErr).Once()

			rr := serveUserGroupsSave(t, database, auditLogger, []int64{}, variant.expected)

			assert.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
			assert.Equal(t, 1, strings.Count(rr.Body.String(), "INTERNAL_SERVER_ERROR"), "exactly one error response")
			require.ErrorIs(t, stub.BodyErr, loadErr)
			assert.Contains(t, stub.BodyErr.Error(), "user groups before update")
			database.AssertExpectations(t)
			assertNotAttemptedOnClientDatabase(t, database, "CreateUserGroup", "DeleteUserGroup", "UserLoadGroups")
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// A body aborted as a deadlock victim on its first attempt and rerun by the helper answers once
// and audits once: the plan is recomputed from a fresh read on each attempt, and the events are
// emitted from the attempt that committed, after it did (#301, #428).
func TestHandleUserGroupsPut_ARerunAttemptAnswersAndAuditsOnce(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	expectUserAndGroups(database, 6)

	deadlock := errors.New("Error 1213: Deadlock found when trying to get lock")
	attempts := 0
	database.EXPECT().RunInTransaction(mock.Anything, mock.Anything).RunAndReturn(func(_ context.Context, fn func(tx *sql.Tx) error) error {
		for {
			attempts++
			err := fn(userGroupsTx)
			if err == nil {
				return nil
			}
			require.ErrorIs(t, err, deadlock,
				"the body must hand the driver's error back in the chain, or the helper cannot tell a deadlock from a fault")
			require.Less(t, attempts, 3, "the second attempt was scripted to succeed")
		}
	}).Once()

	// Both attempts take the administrators' lock, read the memberships afresh, find that group 3
	// gives no one manage, and remove it.
	database.On("AcquireManagePermissionRow", mock.Anything, userGroupsTx).Return(permManage, nil).Twice()
	database.On("GetUserGroupsByUserID", mock.Anything, userGroupsTx, userGroupsOwnerID).
		Return([]record.UserGroup{{ID: 21, UserID: userGroupsOwnerID, GroupID: 3}}, nil).Twice()
	database.On("GetGroupPermissionsByGroupIDs", mock.Anything, userGroupsTx, []int64{3}).
		Return([]record.GroupPermission{}, nil).Twice()
	database.On("GetGroupRolesByGroupIDs", mock.Anything, userGroupsTx, []int64{3}).
		Return([]record.GroupRole{}, nil).Twice()
	database.On("DeleteUserGroup", mock.Anything, userGroupsTx, int64(21)).Return(nil).Twice()
	// The first insert is the deadlock victim; the second lands.
	database.On("CreateUserGroup", mock.Anything, userGroupsTx, mock.Anything).Return(deadlock).Once()
	database.On("CreateUserGroup", mock.Anything, userGroupsTx, mock.Anything).Return(nil).Once()
	// Read by the attempt that reached its end, and so once.
	expectChangedGroupsHoldNothing(database, 6, 3)
	records := recordMembershipAudits(t, auditLogger, nil)
	expectReload(database, nil)

	rr := serveUserGroupsSave(t, database, auditLogger, []int64{6}, []int64{3})

	assert.Equal(t, 2, attempts)
	assert.Equal(t, http.StatusOK, rr.Code)
	assert.NotContains(t, rr.Body.String(), "INTERNAL_SERVER_ERROR")
	assert.Equal(t, []auditRecord{audited(audit.EventUserAddedToGroup, 6), audited(audit.EventUserRemovedFromGroup, 3)}, *records, "one event per change, not one per attempt")
	database.AssertExpectations(t)
}

// The helper giving up, a deadlock on every attempt, is one 500 and no audit event.
func TestHandleUserGroupsPut_AnExhaustedRetryIsOneFiveHundred(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	expectUserAndGroups(database, 6)
	datamocks.ExpectRunInTransactionRefused(database, errors.New("transaction aborted as a deadlock victim on all 3 attempts"))

	rr := serveUserGroupsSave(t, database, auditLogger, []int64{6}, []int64{})

	assert.Equal(t, http.StatusInternalServerError, rr.Code)
	assert.Equal(t, 1, strings.Count(rr.Body.String(), "INTERNAL_SERVER_ERROR"), "exactly one error response")
	database.AssertExpectations(t)
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}

// A loaded set that differs from the memberships read on the transaction is a save from an
// outdated page: 409 CONCURRENT_UPDATE, nothing written and nothing audited, where applying the
// whole set would silently put the user back into a group another administrator had just removed
// them from (#428).
func TestHandleUserGroupsPut_AnOutdatedLoadedListIsRefused(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	expectUserAndGroups(database, 3, 4, 6)
	stub := datamocks.ExpectRunInTransaction(database, userGroupsTx)
	expectAdministratorsLock(database, userGroupsTx)
	// Group 3 was removed by another save after this caller loaded {3, 4}.
	expectStoredMemberships(database, membershipRow{id: 22, groupID: 4})

	rr := serveUserGroupsSave(t, database, auditLogger, []int64{3, 4, 6}, []int64{3, 4})

	assert.Equal(t, http.StatusConflict, rr.Code)
	code, _ := decodeErrorEnvelope(t, rr)
	assert.Equal(t, "CONCURRENT_UPDATE", code)
	require.ErrorIs(t, stub.BodyErr, errListChanged, "the body refuses, so the helper rolls back")
	database.AssertExpectations(t)
	assertNotAttemptedOnClientDatabase(t, database, "CreateUserGroup", "DeleteUserGroup", "UserLoadGroups")
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}

// A loaded set equal to the stored memberships as a set proceeds: in another order and with a
// repeat, and [] against no stored memberships, which is a page that loaded none and not a missing
// field (#428).
func TestHandleUserGroupsPut_ALoadedListEqualAsASetProceeds(t *testing.T) {
	variants := []struct {
		name     string
		stored   []membershipRow
		expected []int64
		// changed is the groups the save adds, then those it removes.
		changed []int64
		// removed is the groups it removes, which the last-administrator guard reads.
		removed []int64
	}{
		{name: "another order and a repeat", stored: []membershipRow{{id: 21, groupID: 3}, {id: 22, groupID: 4}}, expected: []int64{4, 3, 4}, changed: []int64{6, 3, 4}, removed: []int64{3, 4}},
		{name: "an empty loaded list against no stored memberships", stored: nil, expected: []int64{}, changed: []int64{6}},
	}

	for _, variant := range variants {
		t.Run(variant.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			expectUserAndGroups(database, 6)
			datamocks.ExpectRunInTransaction(database, userGroupsTx)
			expectAdministratorsLock(database, userGroupsTx)
			expectStoredMemberships(database, variant.stored...)
			if len(variant.removed) > 0 {
				expectRemovedGroupsGiveNoOneManage(database, variant.removed...)
			}
			for _, row := range variant.stored {
				database.On("DeleteUserGroup", mock.Anything, userGroupsTx, row.id).Return(nil).Once()
			}
			database.On("CreateUserGroup", mock.Anything, userGroupsTx, mock.Anything).Return(nil).Once()
			expectChangedGroupsHoldNothing(database, variant.changed...)
			recordMembershipAudits(t, auditLogger, nil)
			expectReload(database, nil)

			rr := serveUserGroupsSave(t, database, auditLogger, []int64{6}, variant.expected)

			assert.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			database.AssertExpectations(t)
		})
	}
}

// Every refusal is decided before the transaction opens, so a refused save writes nothing: the
// strict mock carries the reads each refusal needs and nothing else, and reaching RunInTransaction
// fails the case. The loaded set is required and read from the body before any query (#428); the
// array bound is #373's; a group that does not exist is refused as before.
func TestHandleUserGroupsPut_ARefusedSaveNeverOpensTheTransaction(t *testing.T) {
	tooMany := make([]int64, maxGroupIDsPerRequest+1)
	for i := range tooMany {
		tooMany[i] = int64(i + 1)
	}
	tooManyBody, err := json.Marshal(map[string]any{"groupIds": tooMany, "expectedGroupIds": []int64{}})
	require.NoError(t, err)

	variants := []struct {
		name            string
		body            string
		readsUser       bool
		missing         bool
		wantCode        string
		wantDescription string
	}{
		{
			name:            "the loaded list is absent",
			body:            `{"groupIds":[6]}`,
			wantCode:        "VALIDATION_ERROR",
			wantDescription: "expectedGroupIds is required",
		},
		{
			name:            "the loaded list is null",
			body:            `{"groupIds":[6],"expectedGroupIds":null}`,
			wantCode:        "VALIDATION_ERROR",
			wantDescription: "expectedGroupIds is required",
		},
		{
			name:            "more group ids than one request may name",
			body:            string(tooManyBody),
			wantCode:        i18n.ErrCodeUserGroupsTooMany,
			wantDescription: "Too many group ids",
		},
		{
			name:      "a group that does not exist",
			body:      `{"groupIds":[6],"expectedGroupIds":[]}`,
			readsUser: true,
			missing:   true,
			wantCode:  i18n.ErrCodeUserGroupsNotFound,
		},
	}

	for _, variant := range variants {
		t.Run(variant.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			if variant.readsUser {
				database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), userGroupsOwnerID).
					Return(&record.User{ID: userGroupsOwnerID}, nil).Once()
			}
			if variant.missing {
				database.On("GetGroupsByIDs", mock.Anything, (*sql.Tx)(nil), []int64{6}).Return([]record.Group{}, nil).Once()
			}

			rr := serveUserGroupsBody(database, auditLogger, variant.body)

			assert.Equal(t, http.StatusBadRequest, rr.Code)
			code, description := decodeErrorEnvelope(t, rr)
			assert.Equal(t, variant.wantCode, code)
			assert.Contains(t, description, variant.wantDescription)
			database.AssertExpectations(t)
			assertNotAttemptedOnClientDatabase(t, database, "RunInTransaction")
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// A repeated id in the request is looked up once, added once and audited once, like the three
// permission saves. The lookup answers each group once, so the repeat used to be refused as a
// group that does not exist (#428).
func TestHandleUserGroupsPut_ARepeatedIDIsAddedOnce(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	expectUserAndGroups(database, 6)
	datamocks.ExpectRunInTransaction(database, userGroupsTx)
	expectAdministratorsLock(database, userGroupsTx)
	expectStoredMemberships(database)
	database.On("CreateUserGroup", mock.Anything, userGroupsTx, mock.Anything).Return(nil).Once()
	expectChangedGroupsHoldNothing(database, 6)
	records := recordMembershipAudits(t, auditLogger, nil)
	expectReload(database, nil)

	rr := serveUserGroupsSave(t, database, auditLogger, []int64{6, 6}, []int64{})

	assert.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	assert.Equal(t, []auditRecord{audited(audit.EventUserAddedToGroup, 6)}, *records)
	database.AssertExpectations(t)
}
