package adminclienthandlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/oauth"
)

// clientSessionsAPIClient answers the two reads this page performs: the client, and its
// sessions with their owners. GetUserByID is answered too, and counted rather than served, so
// the per-session user read this page used to make is absent by assertion and not merely by
// nobody having written a stub for it.
type clientSessionsAPIClient struct {
	client      *api.ClientResponse
	sessions    []api.UserSessionDetailResponse
	sessionsErr error
	users       []api.SessionOwnerResponse

	userReads int
	// deleted records the sessions the row buttons deleted, so a case can say which one went and
	// a case expecting none can say so by asserting the slice is empty.
	deleted []int64
}

func (c *clientSessionsAPIClient) GetClientByID(_ context.Context, accessToken string, clientID int64) (*api.ClientResponse, error) {
	return c.client, nil
}

func (c *clientSessionsAPIClient) GetClientSessionsByClientID(_ context.Context, accessToken string, clientID int64,
	page, size int) (*api.GetClientSessionsResponse, error) {
	if c.sessionsErr != nil {
		return nil, c.sessionsErr
	}
	return &api.GetClientSessionsResponse{Sessions: c.sessions, Users: c.users}, nil
}

func (c *clientSessionsAPIClient) DeleteUserSessionByID(_ context.Context, accessToken string, sessionID int64) error {
	c.deleted = append(c.deleted, sessionID)
	return nil
}

func (c *clientSessionsAPIClient) GetUserByID(_ context.Context, accessToken string, userID int64) (*api.UserResponse, error) {
	c.userReads++
	return nil, nil
}

// The third of the three session pages, and the third hand-written SessionInfo literal, so the
// copy is pinned here for the same reason it is pinned on the other two (#281 decision 6).
func TestHandleUserSessionsGet_BindsTheRawUserAgent(t *testing.T) {
	const header = `goiabada-d2-second-device`

	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper,
		"/layouts/menu_layout.html", "/admin_clients_usersessions.html").Maybe()

	apiClient := &clientSessionsAPIClient{
		client: &api.ClientResponse{ID: 3, ClientIdentifier: "web-app"},
		users:  []api.SessionOwnerResponse{{ID: 7, Email: "someone@example.com"}},
		sessions: []api.UserSessionDetailResponse{
			{ID: 1, UserID: 7, DeviceName: "goiabada-d2-second-device", DeviceType: "unknown", UserAgent: header},
		},
	}

	req := handlertest.Request(http.MethodGet, "/admin/clients/3/user-sessions",
		handlertest.WithAccessToken(),
		handlertest.WithPathValue("clientId", "3"),
	)

	HandleUserSessionsGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

	bind := handlertest.Bind(t, httpHelper)

	sessions, ok := bind["sessions"].([]SessionInfo)
	require.True(t, ok, "the bind carries no []SessionInfo")
	require.Len(t, sessions, 1)
	assert.Equal(t, header, sessions[0].UserAgent)
}

// The third of the three session pages, whose SessionInfo is its own because its rows also name
// the session's user, so the two instants the page formats are pinned here for the reason they
// are pinned on the other two (#373, #440).
func TestHandleUserSessionsGet_BindsTheSessionInstants(t *testing.T) {
	started := time.Date(2026, 9, 14, 21, 3, 0, 0, time.UTC)
	lastAccessed := time.Date(2026, 9, 17, 8, 45, 0, 0, time.UTC)

	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper,
		"/layouts/menu_layout.html", "/admin_clients_usersessions.html").Maybe()

	apiClient := &clientSessionsAPIClient{
		client: &api.ClientResponse{ID: 3, ClientIdentifier: "web-app"},
		users:  []api.SessionOwnerResponse{{ID: 7, Email: "someone@example.com"}},
		sessions: []api.UserSessionDetailResponse{
			{ID: 1, UserID: 7, Started: &started, LastAccessed: &lastAccessed},
		},
	}

	req := handlertest.Request(http.MethodGet, "/admin/clients/3/user-sessions",
		handlertest.WithAccessToken(),
		handlertest.WithPathValue("clientId", "3"),
	)

	HandleUserSessionsGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

	sessions, ok := handlertest.Bind(t, httpHelper)["sessions"].([]SessionInfo)
	require.True(t, ok, "the bind carries no []SessionInfo")
	require.Len(t, sessions, 1)
	require.NotNil(t, sessions[0].Started)
	require.NotNil(t, sessions[0].LastAccessed)
	assert.Equal(t, started, *sessions[0].Started)
	assert.Equal(t, lastAccessed, *sessions[0].LastAccessed)
}

// The client page's twin of the admin user page's case, and written separately for the reason
// every case in this trio is: this is the second of the two recomputations #373 deleted, and one
// of them left behind would be invisible to the other's test.
func TestHandleUserSessionsGet_BindsIsCurrentFromTheResponse(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_clients_usersessions.html").Maybe()

	apiClient := &clientSessionsAPIClient{
		client: &api.ClientResponse{ID: 3},
		users:  []api.SessionOwnerResponse{{ID: 7}},
		sessions: []api.UserSessionDetailResponse{
			{UserSessionResponse: api.UserSessionResponse{ID: 1, SessionIdentifier: "sid-one"}, KeptSignedIn: true},
			{UserSessionResponse: api.UserSessionResponse{ID: 2, SessionIdentifier: "sid-two"}, IsCurrent: true},
		},
	}

	req := handlertest.Request(http.MethodGet, "/admin/clients/3/user-sessions",
		handlertest.WithAccessToken(),
		handlertest.WithPathValue("clientId", "3"),
	)

	HandleUserSessionsGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

	sessions, ok := handlertest.Bind(t, httpHelper)["sessions"].([]SessionInfo)
	require.True(t, ok, "the bind carries no []SessionInfo")
	require.Len(t, sessions, 2)

	assert.Equal(t, int64(2), sessions[0].UserSessionID)
	assert.True(t, sessions[0].IsCurrent)
	assert.False(t, sessions[0].KeptSignedIn)
	assert.False(t, sessions[1].IsCurrent)
	assert.True(t, sessions[1].KeptSignedIn)
}

// The owner columns come from the envelope's users array, and no user is read back one at a
// time. This page fetched a user per session before #373 decision 9, up to 50 HTTP round trips
// to fill the two columns below, so the read count is asserted rather than the columns alone:
// filling them correctly while still making the calls would be the same page it was.
func TestHandleUserSessionsGet_FillsTheOwnerColumnsFromTheEnvelope(t *testing.T) {
	for _, tc := range []struct {
		name            string
		settings        *api.PublicSettingsResponse
		wantFirstLabel  string
		wantSecondLabel string
	}{
		{
			name:            "email mode",
			settings:        &api.PublicSettingsResponse{AppName: "Goiabada", SignInIdentifier: "email", EmailCollection: "required"},
			wantFirstLabel:  "yamada@example.com",
			wantSecondLabel: "jane@example.com",
		},
		{
			name:            "username mode",
			settings:        &api.PublicSettingsResponse{AppName: "Goiabada", SignInIdentifier: "username", EmailCollection: "optional"},
			wantFirstLabel:  "YamadaTaro",
			wantSecondLabel: "JaneDoe",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_clients_usersessions.html").Maybe()

			apiClient := &clientSessionsAPIClient{
				client: &api.ClientResponse{ID: 3},
				sessions: []api.UserSessionDetailResponse{
					{UserSessionResponse: api.UserSessionResponse{ID: 1, UserID: 7}},
					{UserSessionResponse: api.UserSessionResponse{ID: 2, UserID: 9}},
				},
				users: []api.SessionOwnerResponse{
					{ID: 7, Email: "jane@example.com", Username: "JaneDoe", GivenName: "Jane", MiddleName: "Q", FamilyName: "Doe"},
					{ID: 9, Email: "yamada@example.com", Username: "YamadaTaro", GivenName: "太郎", FamilyName: "山田"},
				},
			}

			req := handlertest.Request(http.MethodGet, "/admin/clients/3/user-sessions",
				handlertest.WithAccessToken(),
				handlertest.WithSettings(tc.settings),
				handlertest.WithPathValue("clientId", "3"),
			)

			HandleUserSessionsGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

			sessions, ok := handlertest.Bind(t, httpHelper)["sessions"].([]SessionInfo)
			require.True(t, ok, "the bind carries no []SessionInfo")
			require.Len(t, sessions, 2)

			// Sorted by session id, descending, so session 2 is first.
			assert.Equal(t, int64(9), sessions[0].UserID)
			assert.Equal(t, tc.wantFirstLabel, sessions[0].UserEmail)
			// core/personname writes the name: in kanji family name first, with no space (#662).
			assert.Equal(t, "山田太郎", sessions[0].UserFullName)
			assert.Equal(t, int64(7), sessions[1].UserID)
			assert.Equal(t, tc.wantSecondLabel, sessions[1].UserEmail)
			assert.Equal(t, "Jane Q Doe", sessions[1].UserFullName)

			assert.Zero(t, apiClient.userReads,
				"the page read a user back one at a time, which is the round trip the users array replaced")
		})
	}
}

// Two sessions of the same person, which is what the normalized array looks like from this end:
// one record answers both rows. A page indexing users by position rather than by id would put
// the wrong name on the second row, or none.
func TestHandleUserSessionsGet_OneOwnerAnswersEveryRowOfTheirs(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_clients_usersessions.html").Maybe()

	apiClient := &clientSessionsAPIClient{
		client: &api.ClientResponse{ID: 3},
		sessions: []api.UserSessionDetailResponse{
			{UserSessionResponse: api.UserSessionResponse{ID: 1, UserID: 7}},
			{UserSessionResponse: api.UserSessionResponse{ID: 2, UserID: 7}},
		},
		users: []api.SessionOwnerResponse{{ID: 7, Email: "jane@example.com", GivenName: "Jane"}},
	}

	req := handlertest.Request(http.MethodGet, "/admin/clients/3/user-sessions",
		handlertest.WithAccessToken(),
		handlertest.WithPathValue("clientId", "3"),
	)

	HandleUserSessionsGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

	sessions, ok := handlertest.Bind(t, httpHelper)["sessions"].([]SessionInfo)
	require.True(t, ok, "the bind carries no []SessionInfo")
	require.Len(t, sessions, 2)
	for _, session := range sessions {
		assert.Equal(t, "jane@example.com", session.UserEmail)
		assert.Equal(t, "Jane", session.UserFullName)
	}
}

// A session whose owner is not in the array leaves the two cells empty and renders the rest of
// the row. The auth server refuses to build such a response, so this is the console being told
// something it did not expect rather than a case the endpoint produces; the page showing the
// device and the timestamps with a blank name beats the page not showing at all.
func TestHandleUserSessionsGet_AnAbsentOwnerLeavesTheColumnsEmpty(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_clients_usersessions.html").Maybe()

	apiClient := &clientSessionsAPIClient{
		client: &api.ClientResponse{ID: 3},
		sessions: []api.UserSessionDetailResponse{
			{UserSessionResponse: api.UserSessionResponse{ID: 1, UserID: 7, DeviceName: "Firefox"}},
		},
		users: []api.SessionOwnerResponse{},
	}

	req := handlertest.Request(http.MethodGet, "/admin/clients/3/user-sessions",
		handlertest.WithAccessToken(),
		handlertest.WithPathValue("clientId", "3"),
	)

	HandleUserSessionsGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

	sessions, ok := handlertest.Bind(t, httpHelper)["sessions"].([]SessionInfo)
	require.True(t, ok, "the bind carries no []SessionInfo")
	require.Len(t, sessions, 1)
	assert.Empty(t, sessions[0].UserEmail)
	assert.Empty(t, sessions[0].UserFullName)
	assert.Equal(t, "Firefox", sessions[0].DeviceName)
}

// The third of the three delete handlers, and the third hand-written comparison, so the trio is
// symmetric here for the reason it is symmetric on the page cases above. This one lists other
// people's sessions, and the administrator's own is among them whenever they hold a session on
// the client they are looking at (#373).
func TestHandleUserSessionsPost_TheAnswerFollowsIsCurrentOnTheRow(t *testing.T) {
	const deleting = 5

	testCases := []struct {
		name string
		// sid, when set, is the claim on the console's own verified ID token, the one token it decodes
		// now (#427), and the one a handler reading a claim would have left. Without it the
		// request carries the bearer alone and no parsed token at all.
		sid         string
		sessions    []api.UserSessionDetailResponse
		wantCurrent bool
	}{
		{
			name: "the row being deleted is the caller's own",
			sessions: []api.UserSessionDetailResponse{
				{UserSessionResponse: api.UserSessionResponse{ID: deleting}, IsCurrent: true},
				{UserSessionResponse: api.UserSessionResponse{ID: 6}},
			},
			wantCurrent: true,
		},
		{
			name: "another row is the caller's own",
			sessions: []api.UserSessionDetailResponse{
				{UserSessionResponse: api.UserSessionResponse{ID: deleting}},
				{UserSessionResponse: api.UserSessionResponse{ID: 6}, IsCurrent: true},
			},
		},
		{
			name: "no row is the caller's own, which is what a client credentials token produces",
			sessions: []api.UserSessionDetailResponse{
				{UserSessionResponse: api.UserSessionResponse{ID: deleting}},
				{UserSessionResponse: api.UserSessionResponse{ID: 6}},
			},
		},
		{
			name: "the row's identifier matches the console's own claim and the field says no",
			sid:  "sid-one",
			sessions: []api.UserSessionDetailResponse{
				{UserSessionResponse: api.UserSessionResponse{ID: deleting, SessionIdentifier: "sid-one"}},
			},
		},
		{
			name: "the field says yes and the console's own claim names another session",
			sid:  "sid-elsewhere",
			sessions: []api.UserSessionDetailResponse{
				{UserSessionResponse: api.UserSessionResponse{ID: deleting, SessionIdentifier: "sid-one"},
					IsCurrent: true},
			},
			wantCurrent: true,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.ExpectEncodeJSON(httpHelper).Once()

			apiClient := &clientSessionsAPIClient{
				client:   &api.ClientResponse{ID: 3},
				sessions: testCase.sessions,
			}

			opts := []handlertest.Option{
				handlertest.WithPathValue("clientId", "3"),
				handlertest.WithBody(strings.NewReader(`{"userSessionId": 5}`)),
			}
			if testCase.sid == "" {
				opts = append(opts, handlertest.WithAccessToken())
			} else {
				opts = append(opts, handlertest.WithJWTInfo(oauthclient.JWTInfo{
					TokenResponse: oauth.TokenResponse{AccessToken: handlertest.AccessToken},
					IDToken:       &oauth.JWTToken{Claims: jwt.MapClaims{"sid": testCase.sid}},
				}))
			}

			req := handlertest.Request(http.MethodPost, "/admin/clients/3/user-sessions", opts...)

			HandleUserSessionsPost(httpHelper, apiClient, nil, "").
				ServeHTTP(httptest.NewRecorder(), req)

			answer := handlertest.Encoded(t, httpHelper)
			assert.Equal(t, true, answer["Success"])

			if testCase.wantCurrent {
				assert.Equal(t, true, answer["IsCurrentSession"],
					"the browser has to be sent through the logout flow")
				assert.Empty(t, apiClient.deleted,
					"the logout flow ends the session; deleting it here would end it twice")
				return
			}
			assert.NotContains(t, answer, "IsCurrentSession",
				"a row that is not the caller's own is deleted in place")
			assert.Equal(t, []int64{deleting}, apiClient.deleted)
		})
	}
}

// The list read is what the answer above turns on, so a list this handler cannot read is answered
// rather than swallowed. It swallowed the failure until #373, because the read was made only to
// compare against a claim rather than to decide the answer.
func TestHandleUserSessionsPost_AListTheAPICannotReadStopsTheDelete(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	var captured error
	httpHelper.On("JSONError", mock.Anything, mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) {
			captured, _ = args.Get(2).(error)
		}).Return().Once()

	apiClient := &clientSessionsAPIClient{
		client: &api.ClientResponse{ID: 3},
		sessionsErr: &apiclient.APIError{
			Code: "INTERNAL_SERVER_ERROR", Message: "the database is on fire",
			StatusCode: http.StatusInternalServerError,
		},
	}

	req := handlertest.Request(http.MethodPost, "/admin/clients/3/user-sessions",
		handlertest.WithAccessToken(),
		handlertest.WithPathValue("clientId", "3"),
		handlertest.WithBody(strings.NewReader(`{"userSessionId": 5}`)),
	)

	HandleUserSessionsPost(httpHelper, apiClient, nil, "").ServeHTTP(httptest.NewRecorder(), req)

	httpHelper.AssertExpectations(t)
	require.Error(t, captured, "the handler answered nothing")
	assert.Empty(t, apiClient.deleted, "nothing may be deleted on an answer the handler cannot make")
}
