package apihandlers

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// sessionOwners is the client endpoint's half of decision 9 of #373: the console rendered this
// page by reading a user back per row, up to 50 HTTP round trips, and the owners now ride along
// with the sessions. The claims are that the array is normalized, that its order is something a
// wire-bytes case can write down, and that it is one query however many rows there are -- so
// they are asserted here, on the helper, rather than restated at the handler.

func ownerRequest(scope string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/clients/7/sessions", nil)
	return setTokenContextWithClaims(req, map[string]interface{}{"scope": scope})
}

func ownerSession(id int64, userID int64) api.UserSessionDetailResponse {
	return api.UserSessionDetailResponse{
		UserSessionResponse: api.UserSessionResponse{ID: id, UserID: userID},
	}
}

// Decision 10's normalization, at the source: three rows, two people, and the query asks for two
// ids. A helper collecting one id per session would ask for three and answer three records, so
// the page would print one person twice.
func TestSessionOwners_AreNormalizedAndFetchedInOneQuery(t *testing.T) {
	database := datamocks.NewDatabase(t)

	var asked []int64
	database.On("GetUsersByIDs", mock.Anything, (*sql.Tx)(nil), mock.Anything).
		Run(func(args mock.Arguments) { asked = args.Get(2).([]int64) }).
		Return(map[int64]record.User{
			7: {ID: 7, Email: "jane@example.com", GivenName: "Jane"},
			9: {ID: 9, Email: "sam@example.com", GivenName: "Sam"},
		}, nil).
		Once()

	owners, err := sessionOwners(ownerRequest(manageScope), database, []api.UserSessionDetailResponse{
		ownerSession(1, 7), ownerSession(2, 9), ownerSession(3, 7),
	})
	require.NoError(t, err)

	assert.Equal(t, []int64{7, 9}, asked, "one id per person, not one per session")
	require.Len(t, owners, 2)
	database.AssertExpectations(t)
}

// The order is the order the sessions first name each id, and not the order GetUsersByIDs
// answers in: that method returns a map, whose iteration order Go randomizes per run, so a
// helper walking it would produce a different array on every request and nothing could pin the
// bytes.
func TestSessionOwners_FollowTheOrderTheSessionsFirstNameThem(t *testing.T) {
	database := datamocks.NewDatabase(t)
	database.On("GetUsersByIDs", mock.Anything, (*sql.Tx)(nil), mock.Anything).
		Return(map[int64]record.User{
			7:  {ID: 7, GivenName: "Jane"},
			9:  {ID: 9, GivenName: "Sam"},
			11: {ID: 11, GivenName: "Alex"},
		}, nil).
		Once()

	owners, err := sessionOwners(ownerRequest(manageScope), database, []api.UserSessionDetailResponse{
		ownerSession(1, 11), ownerSession(2, 7), ownerSession(3, 11), ownerSession(4, 9),
	})
	require.NoError(t, err)

	require.Len(t, owners, 3)
	assert.Equal(t, []int64{11, 7, 9}, []int64{owners[0].ID, owners[1].ID, owners[2].ID})
}

// An empty page asks nothing and answers an empty array rather than a nil one, which is what
// keeps "users":[] out of being "users":null against a schema that declares a required,
// non-nullable array.
func TestSessionOwners_AnEmptyPageAsksNothingAndIsNeverNil(t *testing.T) {
	database := datamocks.NewDatabase(t)

	owners, err := sessionOwners(ownerRequest(manageScope), database, []api.UserSessionDetailResponse{})
	require.NoError(t, err)
	require.NotNil(t, owners)
	assert.Empty(t, owners)

	marshalled, err := json.Marshal(owners)
	require.NoError(t, err)
	assert.Equal(t, "[]", string(marshalled))

	database.AssertNotCalled(t, "GetUsersByIDs", mock.Anything, mock.Anything, mock.Anything)
}

// A session naming a user with no row is a broken row: user_sessions.user_id is a non-null
// foreign key. Answering 200 with that owner silently missing would render a blank name and
// email beside a live session and hide it, so the request fails instead -- the same choice
// loadSessionClients makes for a client id with no row.
func TestSessionOwners_AUserWithNoRowIsRefused(t *testing.T) {
	database := datamocks.NewDatabase(t)
	database.On("GetUsersByIDs", mock.Anything, (*sql.Tx)(nil), mock.Anything).
		Return(map[int64]record.User{7: {ID: 7}}, nil).Once()

	owners, err := sessionOwners(ownerRequest(manageScope), database, []api.UserSessionDetailResponse{
		ownerSession(1, 7), ownerSession(2, 9),
	})
	require.Error(t, err)
	assert.Nil(t, owners)
	assert.Contains(t, err.Error(), "user with id 9 not found")
}

func TestSessionOwners_ADatabaseFailureIsAnError(t *testing.T) {
	database := datamocks.NewDatabase(t)
	database.On("GetUsersByIDs", mock.Anything, (*sql.Tx)(nil), mock.Anything).
		Return(map[int64]record.User(nil), errs.New("the database is down")).Once()

	owners, err := sessionOwners(ownerRequest(manageScope), database, []api.UserSessionDetailResponse{ownerSession(1, 7)})
	require.Error(t, err)
	assert.Nil(t, owners, "an error must not be answered with an empty list the caller would publish")
}

// The whole envelope, off the handler, which is the one place the two arrays are seen together.
// The page reads a session's owner out of users by userId, so the pairing is the contract and
// not the arrays' lengths.
func TestHandleClientSessionsGet_AnswersTheSessionsWithTheirOwners(t *testing.T) {
	database := datamocks.NewDatabase(t)

	sessions := []record.UserSession{liveSession(1, "sid-one", 5), liveSession(2, "sid-two", 5)}

	database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Client{ID: 7}, nil).Once()
	database.On("GetUserSessionsByClientIDPaginated", mock.Anything, (*sql.Tx)(nil), int64(7), 1, 50).
		Return(sessions, len(sessions), nil).Once()
	expectSessionListReads(database, sessions)
	expectSessionOwnerRead(database, record.User{
		ID: 42, Email: "jane@example.com", GivenName: "Jane", FamilyName: "Doe",
	})

	req := sessionListRequest("/api/v1/admin/clients/7/sessions", "", map[string]interface{}{"scope": manageScope})
	req.SetPathValue("id", "7")

	rr := httptest.NewRecorder()
	HandleClientSessionsGet(database).ServeHTTP(rr, req)

	require.Equal(t, http.StatusOK, rr.Code)

	var out api.GetClientSessionsResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &out))

	require.Len(t, out.Sessions, 2)
	require.Len(t, out.Users, 1, "both sessions belong to one person, who appears once")
	assert.Equal(t, api.SessionOwnerResponse{
		ID: 42, Email: "jane@example.com", GivenName: "Jane", FamilyName: "Doe",
		CallerCan: api.UserCallerCanResponse{Change: true},
	}, out.Users[0])
	for _, session := range out.Sessions {
		assert.Equal(t, out.Users[0].ID, session.UserID)
	}
	database.AssertExpectations(t)
}

// #1127 decision 28: GET /api/v1/admin/clients/{id}/sessions reports each owner's callerCan.change
// judged together in one batch for callers without authserver:manage, and reads nothing extra for
// an authserver:manage caller.
func TestHandleClientSessionsGet_OwnerCallerCanChange(t *testing.T) {
	t.Run("authserver:manage gets change true for every owner and reads nothing extra", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		sessions := []record.UserSession{liveSession(1, "sid-1", 5), liveSession(2, "sid-2", 5)}
		sessions[0].UserID = 10
		sessions[1].UserID = 20

		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Client{ID: 7}, nil).Once()
		database.On("GetUserSessionsByClientIDPaginated", mock.Anything, (*sql.Tx)(nil), int64(7), 1, 50).
			Return(sessions, len(sessions), nil).Once()
		expectSessionListReads(database, sessions)
		expectSessionOwnerRead(database,
			record.User{ID: 10, Email: "plain@example.com"},
			record.User{ID: 20, Email: "admin@example.com"},
		)

		req := sessionListRequest("/api/v1/admin/clients/7/sessions", "", map[string]interface{}{"scope": manageScope})
		req.SetPathValue("id", "7")

		rr := httptest.NewRecorder()
		HandleClientSessionsGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

		var raw struct {
			Users []struct {
				ID        int64 `json:"id"`
				CallerCan struct {
					Change bool `json:"change"`
				} `json:"callerCan"`
			} `json:"users"`
		}
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &raw))
		require.Len(t, raw.Users, 2)
		assert.True(t, raw.Users[0].CallerCan.Change)
		assert.True(t, raw.Users[1].CallerCan.Change)

		database.AssertNotCalled(t, "GetUserPermissionsByUserIDs", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "GetUserRolesByUserIDs", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "GetUserGroupsByUserIDs", mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})

	t.Run("non-manage caller judges all owners of the page together across direct, role, group, and group-role grants", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		// 5 owners:
		// 10: ordinary user (only ordinary permission 500) -> change: true
		// 11: direct admin permission 101 -> change: false
		// 12: direct role 201 holding admin permission 101 -> change: false
		// 13: group 301 holding direct admin permission 101 -> change: false
		// 14: group 302 holding role 202 with admin permission 101 -> change: false
		sessions := []record.UserSession{
			liveSession(1, "s1", 5),
			liveSession(2, "s2", 5),
			liveSession(3, "s3", 5),
			liveSession(4, "s4", 5),
			liveSession(5, "s5", 5),
		}
		for i, uid := range []int64{10, 11, 12, 13, 14} {
			sessions[i].UserID = uid
		}

		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Client{ID: 7}, nil).Once()
		database.On("GetUserSessionsByClientIDPaginated", mock.Anything, (*sql.Tx)(nil), int64(7), 1, 50).
			Return(sessions, len(sessions), nil).Once()
		expectSessionListReads(database, sessions)
		expectSessionOwnerRead(database,
			record.User{ID: 10, Email: "plain@example.com"},
			record.User{ID: 11, Email: "direct-admin@example.com"},
			record.User{ID: 12, Email: "role-admin@example.com"},
			record.User{ID: 13, Email: "group-admin@example.com"},
			record.User{ID: 14, Email: "group-role-admin@example.com"},
		)

		database.On("GetUserPermissionsByUserIDs", mock.Anything, (*sql.Tx)(nil), []int64{10, 11, 12, 13, 14}).
			Return([]record.UserPermission{
				{UserID: 10, PermissionID: 500},
				{UserID: 11, PermissionID: 101},
			}, nil).Once()
		database.On("GetUserRolesByUserIDs", mock.Anything, (*sql.Tx)(nil), []int64{10, 11, 12, 13, 14}).
			Return([]record.UserRole{
				{UserID: 12, RoleID: 201},
			}, nil).Once()
		database.On("GetUserGroupsByUserIDs", mock.Anything, (*sql.Tx)(nil), []int64{10, 11, 12, 13, 14}).
			Return([]record.UserGroup{
				{UserID: 13, GroupID: 301},
				{UserID: 14, GroupID: 302},
			}, nil).Once()
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{301, 302}).
			Return([]record.GroupPermission{
				{GroupID: 301, PermissionID: 101},
			}, nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{301, 302}).
			Return([]record.GroupRole{
				{GroupID: 302, RoleID: 202},
			}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{201, 202}).
			Return([]record.RolePermission{
				{RoleID: 201, PermissionID: 101},
				{RoleID: 202, PermissionID: 101},
			}, nil).Once()
		database.On("GetResourceByResourceIdentifier", mock.Anything, (*sql.Tx)(nil), "authserver").
			Return(&record.Resource{ID: 1, ResourceIdentifier: "authserver"}, nil).Once()
		database.On("GetPermissionsByResourceID", mock.Anything, (*sql.Tx)(nil), int64(1)).
			Return([]record.Permission{
				{ID: 101, ResourceID: 1, PermissionIdentifier: "support-users"},
			}, nil).Once()

		req := sessionListRequest("/api/v1/admin/clients/7/sessions", "", map[string]interface{}{"scope": "authserver:read-clients authserver:support-users"})
		req.SetPathValue("id", "7")

		rr := httptest.NewRecorder()
		HandleClientSessionsGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

		var raw struct {
			Users []struct {
				ID        int64 `json:"id"`
				CallerCan struct {
					Change bool `json:"change"`
				} `json:"callerCan"`
			} `json:"users"`
		}
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &raw))
		require.Len(t, raw.Users, 5)

		got := make(map[int64]bool, len(raw.Users))
		for _, u := range raw.Users {
			got[u.ID] = u.CallerCan.Change
		}
		assert.Equal(t, map[int64]bool{
			10: true,
			11: false,
			12: false,
			13: false,
			14: false,
		}, got)
		database.AssertExpectations(t)
	})

	t.Run("non-manage caller skips administrative permission lookup when no owner holds any permission", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		sessions := []record.UserSession{liveSession(1, "s1", 5)}
		sessions[0].UserID = 10

		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Client{ID: 7}, nil).Once()
		database.On("GetUserSessionsByClientIDPaginated", mock.Anything, (*sql.Tx)(nil), int64(7), 1, 50).
			Return(sessions, len(sessions), nil).Once()
		expectSessionListReads(database, sessions)
		expectSessionOwnerRead(database, record.User{ID: 10, Email: "plain@example.com"})
		database.On("GetUserPermissionsByUserIDs", mock.Anything, (*sql.Tx)(nil), []int64{10}).Return([]record.UserPermission{}, nil).Once()
		database.On("GetUserRolesByUserIDs", mock.Anything, (*sql.Tx)(nil), []int64{10}).Return([]record.UserRole{}, nil).Once()
		database.On("GetUserGroupsByUserIDs", mock.Anything, (*sql.Tx)(nil), []int64{10}).Return([]record.UserGroup{}, nil).Once()

		req := sessionListRequest("/api/v1/admin/clients/7/sessions", "", map[string]interface{}{"scope": "authserver:manage-clients"})
		req.SetPathValue("id", "7")

		rr := httptest.NewRecorder()
		HandleClientSessionsGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

		var raw struct {
			Users []struct {
				ID        int64 `json:"id"`
				CallerCan struct {
					Change bool `json:"change"`
				} `json:"callerCan"`
			} `json:"users"`
		}
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &raw))
		require.Len(t, raw.Users, 1)
		assert.True(t, raw.Users[0].CallerCan.Change)
		database.AssertNotCalled(t, "GetResourceByResourceIdentifier", mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})
}
