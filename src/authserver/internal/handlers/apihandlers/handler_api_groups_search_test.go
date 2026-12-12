package apihandlers

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// Annotated group search publishes both memberCount and clientMemberCount for every group on the
// returned page through the shared countGroupMembers helper, keeping each count paired with its
// group alongside hasPermission, ordering and pagination (#1120 decision 7).
func TestHandleGroupsSearchGet_PublishesEachGroupsUserAndClientCounts(t *testing.T) {
	t.Parallel()

	database := datamocks.NewDatabase(t)
	database.On("GetPermissionByID", mock.Anything, (*sql.Tx)(nil), int64(42)).
		Return(&record.Permission{ID: 42, PermissionIdentifier: "read-orders"}, nil).Once()
	database.On("GetAllGroupsPaginated", mock.Anything, (*sql.Tx)(nil), 2, 3).
		Return([]record.Group{
			{ID: 5, GroupIdentifier: "alpha-mixed", Description: "Users and clients"},
			{ID: 6, GroupIdentifier: "beta-users", Description: "Users only"},
			{ID: 7, GroupIdentifier: "gamma-clients", Description: "Clients only"},
		}, 9, nil).Once()
	database.On("GetGroupPermissionsByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{5, 6, 7}).
		Return([]record.GroupPermission{
			{GroupID: 5, PermissionID: 42},
			{GroupID: 7, PermissionID: 42},
		}, nil).Once()
	database.On("CountGroupMembers", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(4, nil).Once()
	database.On("CountGroupMembers", mock.Anything, (*sql.Tx)(nil), int64(6)).Return(2, nil).Once()
	database.On("CountGroupMembers", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(0, nil).Once()
	database.On("CountGroupClientMembersByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{5, 6, 7}).
		Return(map[int64]int{5: 3, 7: 5}, nil).Once()

	rr := httptest.NewRecorder()
	HandleGroupsSearchGet(database).ServeHTTP(rr, apiRequestCarryingID("/api/v1/admin/groups/search?annotatePermissionId=42&page=2&size=3"))

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	var body struct {
		Groups []struct {
			ID                int64  `json:"id"`
			GroupIdentifier   string `json:"groupIdentifier"`
			MemberCount       int    `json:"memberCount"`
			ClientMemberCount int    `json:"clientMemberCount"`
			HasPermission     bool   `json:"hasPermission"`
		} `json:"groups"`
		Total int `json:"total"`
		Page  int `json:"page"`
		Size  int `json:"size"`
	}
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
	assert.Equal(t, 9, body.Total)
	assert.Equal(t, 2, body.Page)
	assert.Equal(t, 3, body.Size)
	require.Len(t, body.Groups, 3)

	assert.Equal(t, int64(5), body.Groups[0].ID)
	assert.Equal(t, "alpha-mixed", body.Groups[0].GroupIdentifier)
	assert.Equal(t, 4, body.Groups[0].MemberCount)
	assert.Equal(t, 3, body.Groups[0].ClientMemberCount)
	assert.True(t, body.Groups[0].HasPermission)

	assert.Equal(t, int64(6), body.Groups[1].ID)
	assert.Equal(t, "beta-users", body.Groups[1].GroupIdentifier)
	assert.Equal(t, 2, body.Groups[1].MemberCount)
	assert.Equal(t, 0, body.Groups[1].ClientMemberCount)
	assert.False(t, body.Groups[1].HasPermission)

	assert.Equal(t, int64(7), body.Groups[2].ID)
	assert.Equal(t, "gamma-clients", body.Groups[2].GroupIdentifier)
	assert.Equal(t, 0, body.Groups[2].MemberCount)
	assert.Equal(t, 5, body.Groups[2].ClientMemberCount)
	assert.True(t, body.Groups[2].HasPermission)
	database.AssertExpectations(t)
}

// Failing either the user count or the client count on annotated group search answers 500 without
// publishing a partial page (#425 decision 4, #1120 decision 7).
func TestHandleGroupsSearchGet_AFailedCountAnswers500(t *testing.T) {
	t.Run("failed user member count answers 500 without partial page", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetPermissionByID", mock.Anything, (*sql.Tx)(nil), int64(42)).
			Return(&record.Permission{ID: 42}, nil).Once()
		database.On("GetAllGroupsPaginated", mock.Anything, (*sql.Tx)(nil), 1, 10).
			Return([]record.Group{{ID: 5, GroupIdentifier: "alpha"}, {ID: 6, GroupIdentifier: "beta"}}, 2, nil).Once()
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{5, 6}).
			Return(([]record.GroupPermission)(nil), nil).Once()
		database.On("CountGroupMembers", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(2, nil).Once()
		database.On("CountGroupMembers", mock.Anything, (*sql.Tx)(nil), int64(6)).Return(0, errCountFailed).Once()

		capture := logtest.CaptureSlog(t)
		rr := httptest.NewRecorder()
		HandleGroupsSearchGet(database).ServeHTTP(rr, apiRequestCarryingID("/api/v1/admin/groups/search?annotatePermissionId=42"))

		requireCountFailureAnswered500(t, rr, capture, 6)
		database.AssertNotCalled(t, "CountGroupClientMembersByGroupIDs", mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})

	t.Run("failed client member count answers 500 without partial page", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetPermissionByID", mock.Anything, (*sql.Tx)(nil), int64(42)).
			Return(&record.Permission{ID: 42}, nil).Once()
		database.On("GetAllGroupsPaginated", mock.Anything, (*sql.Tx)(nil), 1, 10).
			Return([]record.Group{{ID: 5, GroupIdentifier: "alpha"}, {ID: 6, GroupIdentifier: "beta"}}, 2, nil).Once()
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{5, 6}).
			Return(([]record.GroupPermission)(nil), nil).Once()
		database.On("CountGroupMembers", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(2, nil).Once()
		database.On("CountGroupMembers", mock.Anything, (*sql.Tx)(nil), int64(6)).Return(1, nil).Once()
		database.On("CountGroupClientMembersByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{5, 6}).
			Return((map[int64]int)(nil), errCountFailed).Once()

		capture := logtest.CaptureSlog(t)
		rr := httptest.NewRecorder()
		HandleGroupsSearchGet(database).ServeHTTP(rr, apiRequestCarryingID("/api/v1/admin/groups/search?annotatePermissionId=42"))

		require.Equal(t, http.StatusInternalServerError, rr.Code)
		var body map[string]any
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
		assert.Equal(t, "INTERNAL_SERVER_ERROR", body["error_code"])
		assert.NotContains(t, body, "groups")
		records := capture.Records()
		require.Len(t, records, 1)
		assert.Contains(t, fmt.Sprint(records[0].Attrs["error"]), errCountFailed.Error())
		database.AssertExpectations(t)
	})

	t.Run("empty page skips count queries", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetPermissionByID", mock.Anything, (*sql.Tx)(nil), int64(42)).
			Return(&record.Permission{ID: 42}, nil).Once()
		database.On("GetAllGroupsPaginated", mock.Anything, (*sql.Tx)(nil), 1, 10).
			Return([]record.Group{}, 0, nil).Once()

		rr := httptest.NewRecorder()
		HandleGroupsSearchGet(database).ServeHTTP(rr, apiRequestCarryingID("/api/v1/admin/groups/search?annotatePermissionId=42"))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		database.AssertNotCalled(t, "CountGroupMembers", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "CountGroupClientMembersByGroupIDs", mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})
}
