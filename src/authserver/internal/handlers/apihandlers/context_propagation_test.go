package apihandlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/requestid"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// Seam 4 of #386 for the admin API handlers, and thin for the reason section 5 gives: the
// executor's behaviour belongs to the data tier and the retry loop to the scripted driver. All a
// handler can show is that the context it handed to its port was the REQUEST's.
//
// the request id is on this request's context and on no other, so a handler that passed
// context.Background() matches nothing and the strict mock reports an unexpected call.

const apiPropagatedRequestID = "goiabada/req-api-propagation-1"

func apiRequestCarryingID(target string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, target, nil)
	return req.WithContext(requestid.NewContext(req.Context(), apiPropagatedRequestID))
}

func theAPIRequestsContext() interface{} {
	return mock.MatchedBy(func(ctx context.Context) bool {
		return requestid.FromContext(ctx) == apiPropagatedRequestID
	})
}

// The accept arm: the paged search is issued on behalf of the request that asked for it, which is
// also the read most worth cancelling, since it is the one an operator can make arbitrarily
// expensive from the query string.
func TestHandleUsersSearchGet_SearchesUnderTheRequestsContext(t *testing.T) {
	database := datamocks.NewDatabase(t)

	database.On("SearchUsersPaginated", theAPIRequestsContext(), mock.Anything, "ada", 1, 10).
		Return([]record.User{{ID: 1, Subject: "sub-1", Email: "ada@example.com"}}, 1, nil).Once()

	rr := httptest.NewRecorder()
	HandleUsersSearchGet(database).ServeHTTP(rr, apiRequestCarryingID("/api/v1/admin/users/search?query=ada"))

	require.Equal(t, http.StatusOK, rr.Code)
	database.AssertExpectations(t)
}

// The reject arm: two annotations that cannot be combined are refused after the search but before
// either annotation read, so neither annotating port is reached at all.
func TestHandleUsersSearchGet_ConflictingAnnotationsReachNoAnnotationPort(t *testing.T) {
	database := datamocks.NewDatabase(t)

	database.On("SearchUsersPaginated", theAPIRequestsContext(), mock.Anything, "ada", 1, 10).
		Return([]record.User{{ID: 1, Subject: "sub-1"}}, 1, nil).Once()

	rr := httptest.NewRecorder()
	HandleUsersSearchGet(database).ServeHTTP(rr,
		apiRequestCarryingID("/api/v1/admin/users/search?query=ada&annotateGroupMembership=1&annotatePermissionId=2"))

	require.Equal(t, http.StatusBadRequest, rr.Code)
	database.AssertNotCalled(t, "GetUserGroupsByUserIDs", mock.Anything, mock.Anything, mock.Anything)
	database.AssertNotCalled(t, "GetUserPermissionsByUserIDs", mock.Anything, mock.Anything, mock.Anything)
}

// Stage 6 adds the session half. The admin API's session pages are the widest reads in this
// package: one user's sessions, one client's sessions, each hydrating every client behind them,
// and each of them now issued on behalf of the request that asked.

// apiSessionsRequest is apiRequestCarryingID plus the id path value and the settings the
// session handlers read, which is everything HandleUserSessionsGet needs before its first query.
func apiSessionsRequest(userID string) *http.Request {
	req := apiRequestCarryingID("/api/v1/admin/users/" + userID + "/sessions")
	req.SetPathValue("id", userID)
	ctx := reqctx.WithSettings(req.Context(), &record.Settings{
		UserSessionIdleTimeoutInSeconds: 3600,
		UserSessionMaxLifetimeInSeconds: 86400,
	})
	return req.WithContext(ctx)
}

// The accept arm: all three reads -- the user, its sessions, and the clients those sessions
// authorized -- carry the request's own context, including the loader, which reaches the database
// a second time inside commondb.
func TestHandleUserSessionsGet_ReadsSessionsUnderTheRequestsContext(t *testing.T) {
	database := datamocks.NewDatabase(t)

	database.On("GetUserByID", theAPIRequestsContext(), mock.Anything, int64(7)).
		Return(&record.User{ID: 7, Subject: "sub-7"}, nil).Once()
	database.On("GetUserSessionsByUserID", theAPIRequestsContext(), mock.Anything, int64(7)).
		Return([]record.UserSession{}, nil).Once()
	database.On("UserSessionsLoadClients", theAPIRequestsContext(), mock.Anything, mock.Anything).
		Return(nil).Once()

	rr := httptest.NewRecorder()
	HandleUserSessionsGet(database).ServeHTTP(rr, apiSessionsRequest("7"))

	require.Equal(t, http.StatusOK, rr.Code)
	database.AssertExpectations(t)
}

// The reject arm: an id that is not a number is refused before the first query, so no session
// port is reached at all and there is no context to get wrong.
func TestHandleUserSessionsGet_MalformedIDReachesNoSessionPort(t *testing.T) {
	database := datamocks.NewDatabase(t)

	rr := httptest.NewRecorder()
	HandleUserSessionsGet(database).ServeHTTP(rr, apiSessionsRequest("not-a-number"))

	require.Equal(t, http.StatusBadRequest, rr.Code)
	database.AssertNotCalled(t, "GetUserSessionsByUserID", mock.Anything, mock.Anything, mock.Anything)
	database.AssertNotCalled(t, "UserSessionsLoadClients", mock.Anything, mock.Anything, mock.Anything)
}

// Stage 7 adds the client, resource and permission half. The admin API's client pages are the
// widest reads in this package after the session ones: every client on the install, each hydrated
// with its redirect URIs and its web origins through two loaders that reach the database again
// inside commondb.

// apiClientRequest is apiRequestCarryingID plus the id path value the single-client handlers
// read, which is everything HandleClientGet needs before its first query.
func apiClientRequest(clientID string) *http.Request {
	req := apiRequestCarryingID("/api/v1/admin/clients/" + clientID)
	req.SetPathValue("id", clientID)
	return req
}

// The accept arm: all three reads -- the client list and both loaders -- carry the request's own
// context. The loaders matter more than the list here, because each reaches the database a second
// time inside commondb and is the shape that would keep compiling with a context.Background()
// under it.
func TestHandleClientsGet_ListsClientsUnderTheRequestsContext(t *testing.T) {
	database := datamocks.NewDatabase(t)

	database.On("GetAllClients", theAPIRequestsContext(), mock.Anything).
		Return([]record.Client{{ID: 3, ClientIdentifier: "portal"}}, nil).Once()
	database.On("ClientLoadRedirectURIs", theAPIRequestsContext(), mock.Anything, mock.Anything).
		Return(nil).Once()
	database.On("ClientLoadPostLogoutRedirectURIs", theAPIRequestsContext(), mock.Anything, mock.Anything).
		Return(nil).Once()
	database.On("ClientLoadAccountReturnURIs", theAPIRequestsContext(), mock.Anything, mock.Anything).
		Return(nil).Once()
	database.On("ClientLoadWebOrigins", theAPIRequestsContext(), mock.Anything, mock.Anything).
		Return(nil).Once()

	rr := httptest.NewRecorder()
	HandleClientsGet(database).ServeHTTP(rr, apiRequestCarryingID("/api/v1/admin/clients"))

	require.Equal(t, http.StatusOK, rr.Code)
	database.AssertExpectations(t)
}

// The reject arm: an id that is not a number is refused before the first query, so neither the
// client read nor either loader is reached and there is no context to get wrong.
func TestHandleClientGet_MalformedIDReachesNoClientPort(t *testing.T) {
	database := datamocks.NewDatabase(t)

	rr := httptest.NewRecorder()
	HandleClientGet(database).ServeHTTP(rr, apiClientRequest("not-a-number"))

	require.Equal(t, http.StatusBadRequest, rr.Code)
	database.AssertNotCalled(t, "GetClientByID", mock.Anything, mock.Anything, mock.Anything)
	database.AssertNotCalled(t, "ClientLoadRedirectURIs", mock.Anything, mock.Anything, mock.Anything)
	database.AssertNotCalled(t, "ClientLoadPostLogoutRedirectURIs", mock.Anything, mock.Anything, mock.Anything)
	database.AssertNotCalled(t, "ClientLoadAccountReturnURIs", mock.Anything, mock.Anything, mock.Anything)
	database.AssertNotCalled(t, "ClientLoadWebOrigins", mock.Anything, mock.Anything, mock.Anything)
}

// apiResourcePermissionsRequest carries the resourceId parameter the permission listing reads.
func apiResourcePermissionsRequest(resourceID string) *http.Request {
	req := apiRequestCarryingID("/api/v1/admin/resources/" + resourceID + "/permissions")
	req.SetPathValue("resourceId", resourceID)
	return req
}

// The accept arm for the permission half: the listing and the resource hydration that follows it
// are both issued on behalf of the request that asked.
func TestHandlePermissionsByResourceGet_ReadsPermissionsUnderTheRequestsContext(t *testing.T) {
	database := datamocks.NewDatabase(t)

	database.On("GetPermissionsByResourceID", theAPIRequestsContext(), mock.Anything, int64(4)).
		Return([]record.Permission{{ID: 11, PermissionIdentifier: "read", ResourceID: 4}}, nil).Once()
	database.On("PermissionsLoadResources", theAPIRequestsContext(), mock.Anything, mock.Anything).
		Return(nil).Once()

	rr := httptest.NewRecorder()
	HandlePermissionsByResourceGet(database).ServeHTTP(rr, apiResourcePermissionsRequest("4"))

	require.Equal(t, http.StatusOK, rr.Code)
	database.AssertExpectations(t)
}

// The reject arm: a resource id that is not a number is refused before the listing, so neither
// permission port is reached.
func TestHandlePermissionsByResourceGet_MalformedResourceIDReachesNoPermissionPort(t *testing.T) {
	database := datamocks.NewDatabase(t)

	rr := httptest.NewRecorder()
	HandlePermissionsByResourceGet(database).ServeHTTP(rr, apiResourcePermissionsRequest("not-a-number"))

	require.Equal(t, http.StatusBadRequest, rr.Code)
	database.AssertNotCalled(t, "GetPermissionsByResourceID", mock.Anything, mock.Anything, mock.Anything)
	database.AssertNotCalled(t, "PermissionsLoadResources", mock.Anything, mock.Anything, mock.Anything)
}
