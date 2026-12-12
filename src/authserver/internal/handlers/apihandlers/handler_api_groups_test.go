package apihandlers

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// Seam 4 of #425 for the member counts. Four endpoints swallowed a failed CountGroupMembers and
// published 0, which renders a group as empty when the server never learned how many members it
// has. Each now answers the one 500 through countGroupMembers (decision 4), and every case here
// asserts the same three things: the 500 envelope, no group in the body, and one record naming
// the group whose count failed.

// errCountFailed stands in for the database refusing the count.
var errCountFailed = errs.New("the member count query failed")

// requireCountFailureAnswered500 asserts what every count failure on this surface owes: the one
// 500 envelope, with nothing of the groups in it, and one Error record carrying the failure and
// the group it was counting.
func requireCountFailureAnswered500(t *testing.T, rr *httptest.ResponseRecorder, capture *logtest.SlogCapture, groupID int64) {
	t.Helper()

	require.Equal(t, http.StatusInternalServerError, rr.Code)

	var body map[string]any
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
	assert.Equal(t, "INTERNAL_SERVER_ERROR", body["error_code"])
	assert.NotContains(t, body, "groups", "a failed count publishes no group list")
	assert.NotContains(t, body, "group", "a failed count publishes no group")

	records := capture.Records()
	require.Len(t, records, 1)
	assert.Equal(t, slog.LevelError, records[0].Level)
	logged := fmt.Sprint(records[0].Attrs["error"])
	assert.Contains(t, logged, errCountFailed.Error())
	assert.Contains(t, logged, fmt.Sprintf("unable to count the members of group %d", groupID))
}

func TestCountGroupMembers_CountsEveryGroup(t *testing.T) {
	database := datamocks.NewDatabase(t)
	database.On("CountGroupMembers", mock.Anything, mock.Anything, int64(5)).Return(2, nil).Once()
	database.On("CountGroupMembers", mock.Anything, mock.Anything, int64(6)).Return(0, nil).Once()
	database.On("CountGroupClientMembersByGroupIDs", mock.Anything, mock.Anything, []int64{5, 6}).Return(map[int64]int{5: 3}, nil).Once()

	counts, clientCounts, err := countGroupMembers(context.Background(), database, []record.Group{{ID: 5}, {ID: 6}})

	require.NoError(t, err)
	assert.Equal(t, map[int64]int{5: 2, 6: 0}, counts)
	assert.Equal(t, map[int64]int{5: 3, 6: 0}, clientCounts)
}

// The first failure ends the walk: no count is returned for any group, so a caller cannot publish
// the ones that succeeded beside a 0 for the one that did not, and the group after it is never
// asked.
func TestCountGroupMembers_StopsAtTheFirstFailureAndNamesTheGroup(t *testing.T) {
	database := datamocks.NewDatabase(t)
	database.On("CountGroupMembers", mock.Anything, mock.Anything, int64(5)).Return(2, nil).Once()
	database.On("CountGroupMembers", mock.Anything, mock.Anything, int64(6)).Return(0, errCountFailed).Once()

	counts, clientCounts, err := countGroupMembers(context.Background(), database, []record.Group{{ID: 5}, {ID: 6}, {ID: 7}})

	require.ErrorIs(t, err, errCountFailed)
	assert.Contains(t, err.Error(), "unable to count the members of group 6")
	assert.Nil(t, counts)
	assert.Nil(t, clientCounts)
	database.AssertNotCalled(t, "CountGroupMembers", mock.Anything, mock.Anything, int64(7))
	database.AssertNotCalled(t, "CountGroupClientMembersByGroupIDs", mock.Anything, mock.Anything, mock.Anything)
}

func TestCountGroupMembers_FailingClientCountReturnsNilMaps(t *testing.T) {
	database := datamocks.NewDatabase(t)
	database.On("CountGroupMembers", mock.Anything, mock.Anything, int64(5)).Return(2, nil).Once()
	database.On("CountGroupClientMembersByGroupIDs", mock.Anything, mock.Anything, []int64{5}).Return((map[int64]int)(nil), errCountFailed).Once()

	counts, clientCounts, err := countGroupMembers(context.Background(), database, []record.Group{{ID: 5}})

	require.ErrorIs(t, err, errCountFailed)
	assert.Nil(t, counts)
	assert.Nil(t, clientCounts)
}

func TestCountGroupMembers_NoGroupsIsAnEmptyMap(t *testing.T) {
	database := datamocks.NewDatabase(t)

	counts, clientCounts, err := countGroupMembers(context.Background(), database, nil)

	require.NoError(t, err)
	assert.Empty(t, counts)
	assert.Empty(t, clientCounts)
}

// groups/list-count: the list used to render the failed group with 0 members.
func TestHandleGroupsGet_AFailedCountAnswers500(t *testing.T) {
	database := datamocks.NewDatabase(t)
	database.On("GetAllGroups", mock.Anything, mock.Anything).
		Return([]record.Group{{ID: 5, GroupIdentifier: "admins"}, {ID: 6, GroupIdentifier: "staff"}}, nil).Once()
	database.On("CountGroupMembers", mock.Anything, mock.Anything, int64(5)).Return(2, nil).Once()
	database.On("CountGroupMembers", mock.Anything, mock.Anything, int64(6)).Return(0, errCountFailed).Once()

	capture := logtest.CaptureSlog(t)
	rr := httptest.NewRecorder()
	HandleGroupsGet(database).ServeHTTP(rr, apiRequestCarryingID("/api/v1/admin/groups"))

	requireCountFailureAnswered500(t, rr, capture, 6)
}

// The accept arm beside it: every count reaches its own group in the body.
func TestHandleGroupsGet_PublishesEachGroupsOwnCount(t *testing.T) {
	database := datamocks.NewDatabase(t)
	database.On("GetAllGroups", mock.Anything, mock.Anything).
		Return([]record.Group{{ID: 5, GroupIdentifier: "admins"}, {ID: 6, GroupIdentifier: "staff"}}, nil).Once()
	database.On("CountGroupMembers", mock.Anything, mock.Anything, int64(5)).Return(2, nil).Once()
	database.On("CountGroupMembers", mock.Anything, mock.Anything, int64(6)).Return(7, nil).Once()
	database.On("CountGroupClientMembersByGroupIDs", mock.Anything, mock.Anything, []int64{5, 6}).Return(map[int64]int{5: 3, 6: 0}, nil).Once()
	database.On("GetGroupPermissionsByGroupIDs", mock.Anything, mock.Anything, []int64{5, 6}).Return(([]record.GroupPermission)(nil), nil).Once()
	database.On("GetGroupRolesByGroupIDs", mock.Anything, mock.Anything, []int64{5, 6}).Return(([]record.GroupRole)(nil), nil).Once()

	rr := httptest.NewRecorder()
	HandleGroupsGet(database).ServeHTTP(rr, apiRequestCarryingID("/api/v1/admin/groups"))

	require.Equal(t, http.StatusOK, rr.Code)
	var body struct {
		Groups []struct {
			ID                         int64 `json:"id"`
			MemberCount                int   `json:"memberCount"`
			ClientMemberCount          int   `json:"clientMemberCount"`
			EligibleForNewUserDefaults bool  `json:"eligibleForNewUserDefaults"`
		} `json:"groups"`
	}
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
	require.Len(t, body.Groups, 2)
	assert.Equal(t, 2, body.Groups[0].MemberCount)
	assert.Equal(t, 3, body.Groups[0].ClientMemberCount)
	assert.True(t, body.Groups[0].EligibleForNewUserDefaults)
	assert.Equal(t, 7, body.Groups[1].MemberCount)
	assert.Equal(t, 0, body.Groups[1].ClientMemberCount)
	assert.True(t, body.Groups[1].EligibleForNewUserDefaults)
}

// groups/get-count already answered 500; it now does so through the same helper.
func TestHandleGroupGet_AFailedCountAnswers500(t *testing.T) {
	database := datamocks.NewDatabase(t)
	database.On("GetGroupByID", mock.Anything, mock.Anything, int64(5)).
		Return(&record.Group{ID: 5, GroupIdentifier: "admins"}, nil).Once()
	database.On("CountGroupMembers", mock.Anything, mock.Anything, int64(5)).Return(0, errCountFailed).Once()

	capture := logtest.CaptureSlog(t)
	rr := httptest.NewRecorder()
	HandleGroupGet(database).ServeHTTP(rr, apiIDRequest("/api/v1/admin/groups/5", "5"))

	requireCountFailureAnswered500(t, rr, capture, 5)
}

func TestHandleGroupsGet_IncludesCallerCanInBatch(t *testing.T) {
	groups := []record.Group{
		{ID: 5, GroupIdentifier: "staff"},
		{ID: 6, GroupIdentifier: "direct-admins"},
		{ID: 7, GroupIdentifier: "role-admins"},
		{ID: 8, GroupIdentifier: "ordinary-role-group"},
	}
	groupIDs := []int64{5, 6, 7, 8}

	stubBatchPolicy := func(database *datamocks.Database) {
		database.On("GetAllGroups", mock.Anything, mock.Anything).Return(groups, nil).Once()
		database.On("CountGroupMembers", mock.Anything, mock.Anything, int64(5)).Return(2, nil).Once()
		database.On("CountGroupMembers", mock.Anything, mock.Anything, int64(6)).Return(1, nil).Once()
		database.On("CountGroupMembers", mock.Anything, mock.Anything, int64(7)).Return(1, nil).Once()
		database.On("CountGroupMembers", mock.Anything, mock.Anything, int64(8)).Return(0, nil).Once()
		database.On("CountGroupClientMembersByGroupIDs", mock.Anything, mock.Anything, groupIDs).Return(map[int64]int{5: 2}, nil).Once()
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, mock.Anything, groupIDs).Return([]record.GroupPermission{
			{GroupID: 5, PermissionID: 500},
			{GroupID: 6, PermissionID: 501},
		}, nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, mock.Anything, groupIDs).Return([]record.GroupRole{
			{GroupID: 7, RoleID: 99},
			{GroupID: 8, RoleID: 100},
		}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, mock.Anything, []int64{99, 100}).Return([]record.RolePermission{
			{RoleID: 99, PermissionID: 502},
			{RoleID: 100, PermissionID: 500},
			{RoleID: 100, PermissionID: 777},
		}, nil).Once()
		database.On("GetResourceByResourceIdentifier", mock.Anything, mock.Anything, "authserver").Return(&record.Resource{
			ID:                 1,
			ResourceIdentifier: "authserver",
		}, nil).Once()
		database.On("GetPermissionsByResourceID", mock.Anything, mock.Anything, int64(1)).Return([]record.Permission{
			{ID: 500, ResourceID: 1, PermissionIdentifier: "manage-account"},
			{ID: 501, ResourceID: 1, PermissionIdentifier: "read-settings"},
			{ID: 502, ResourceID: 1, PermissionIdentifier: "manage-roles"},
		}, nil).Once()
	}

	t.Run("partial admin evaluates direct and role administrative permissions, client members and eligibility in batch", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		stubBatchPolicy(database)

		req := setTokenContextWithClaims(apiRequestCarryingID("/api/v1/admin/groups"), map[string]interface{}{
			"scope": "authserver:grant-permissions",
		})
		rr := httptest.NewRecorder()
		HandleGroupsGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code)
		var body struct {
			Groups []struct {
				ID        int64 `json:"id"`
				CallerCan *struct {
					Change         bool `json:"change"`
					ChangeHoldings bool `json:"changeHoldings"`
					Delete         bool `json:"delete"`
				} `json:"callerCan"`
				EligibleForNewUserDefaults *bool `json:"eligibleForNewUserDefaults"`
			} `json:"groups"`
		}
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
		require.Len(t, body.Groups, 4)
		for i := range body.Groups {
			require.NotNil(t, body.Groups[i].CallerCan)
			require.NotNil(t, body.Groups[i].EligibleForNewUserDefaults)
		}
		assert.True(t, body.Groups[0].CallerCan.Change, "ordinary group with clients stays changeable for user moves")
		assert.False(t, body.Groups[0].CallerCan.ChangeHoldings, "ordinary group with clients requires manage-clients to change holdings")
		assert.False(t, body.Groups[0].CallerCan.Delete, "grant-permissions cannot delete a group")
		assert.True(t, *body.Groups[0].EligibleForNewUserDefaults, "ordinary group with client members and manage-account stays eligible")

		assert.False(t, body.Groups[1].CallerCan.Change, "group with direct administrative permission should not be changeable")
		assert.False(t, body.Groups[1].CallerCan.ChangeHoldings)
		assert.False(t, body.Groups[1].CallerCan.Delete)
		assert.False(t, *body.Groups[1].EligibleForNewUserDefaults, "group with direct administrative permission should not be eligible")

		assert.False(t, body.Groups[2].CallerCan.Change, "group with administrative role should not be changeable")
		assert.False(t, body.Groups[2].CallerCan.ChangeHoldings)
		assert.False(t, body.Groups[2].CallerCan.Delete)
		assert.False(t, *body.Groups[2].EligibleForNewUserDefaults, "group with administrative role should not be eligible")

		assert.True(t, body.Groups[3].CallerCan.Change, "group with ordinary role should be changeable")
		assert.True(t, body.Groups[3].CallerCan.ChangeHoldings, "group without client members allows grant-permissions to change holdings")
		assert.False(t, body.Groups[3].CallerCan.Delete, "grant-permissions cannot delete a group")
		assert.True(t, *body.Groups[3].EligibleForNewUserDefaults, "group with ordinary role should be eligible")

		database.AssertNotCalled(t, "GetGroupPermissionsByGroupID", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "GetGroupRolesByGroupID", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "GetRolePermissionsByRoleID", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("manage caller gets callerCan true for every group while classifying eligibility in batch", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		stubBatchPolicy(database)

		req := setTokenContextWithClaims(apiRequestCarryingID("/api/v1/admin/groups"), map[string]interface{}{
			"scope": manageScope,
		})
		rr := httptest.NewRecorder()
		HandleGroupsGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code)
		var body struct {
			Groups []struct {
				ID        int64 `json:"id"`
				CallerCan *struct {
					Change         bool `json:"change"`
					ChangeHoldings bool `json:"changeHoldings"`
					Delete         bool `json:"delete"`
				} `json:"callerCan"`
				EligibleForNewUserDefaults *bool `json:"eligibleForNewUserDefaults"`
			} `json:"groups"`
		}
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
		require.Len(t, body.Groups, 4)
		for _, g := range body.Groups {
			require.NotNil(t, g.CallerCan)
			require.NotNil(t, g.EligibleForNewUserDefaults)
			assert.True(t, g.CallerCan.Change)
			assert.True(t, g.CallerCan.ChangeHoldings)
			assert.True(t, g.CallerCan.Delete)
		}
		assert.True(t, *body.Groups[0].EligibleForNewUserDefaults, "ordinary group with client members stays eligible")
		assert.False(t, *body.Groups[1].EligibleForNewUserDefaults, "directly administrative group is ineligible even for manage")
		assert.False(t, *body.Groups[2].EligibleForNewUserDefaults, "indirectly administrative group is ineligible even for manage")
		assert.True(t, *body.Groups[3].EligibleForNewUserDefaults, "ordinary group with ordinary role stays eligible")

		database.AssertNotCalled(t, "GetGroupPermissionsByGroupID", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "GetGroupRolesByGroupID", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "GetRolePermissionsByRoleID", mock.Anything, mock.Anything, mock.Anything)
	})

	for _, scope := range []string{"authserver:grant-permissions", manageScope} {
		t.Run("policy read failure returns 500 for "+scope, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			database.On("GetAllGroups", mock.Anything, mock.Anything).Return(groups, nil).Once()
			database.On("CountGroupMembers", mock.Anything, mock.Anything, int64(5)).Return(2, nil).Once()
			database.On("CountGroupMembers", mock.Anything, mock.Anything, int64(6)).Return(1, nil).Once()
			database.On("CountGroupMembers", mock.Anything, mock.Anything, int64(7)).Return(1, nil).Once()
			database.On("CountGroupMembers", mock.Anything, mock.Anything, int64(8)).Return(0, nil).Once()
			database.On("CountGroupClientMembersByGroupIDs", mock.Anything, mock.Anything, groupIDs).Return(map[int64]int{}, nil).Once()
			database.On("GetGroupPermissionsByGroupIDs", mock.Anything, mock.Anything, groupIDs).Return(([]record.GroupPermission)(nil), errs.New("db down")).Once()

			req := setTokenContextWithClaims(apiRequestCarryingID("/api/v1/admin/groups"), map[string]interface{}{
				"scope": scope,
			})
			rr := httptest.NewRecorder()
			HandleGroupsGet(database).ServeHTTP(rr, req)

			assert.Equal(t, http.StatusInternalServerError, rr.Code)
		})
	}
}
