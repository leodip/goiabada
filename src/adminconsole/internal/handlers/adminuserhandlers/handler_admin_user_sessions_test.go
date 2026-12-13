package adminuserhandlers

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
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/oauth"
)

// userSessionsAPIClient answers the two reads this page performs and the delete its row buttons
// perform, and nothing else. Deletes are recorded rather than counted, so a case can say which
// session was deleted and a case expecting none can say so by asserting the slice is empty.
type userSessionsAPIClient struct {
	user        *api.UserResponse
	sessions    []api.UserSessionDetailResponse
	sessionsErr error

	browsers    []api.RememberedBrowserResponse
	browsersErr error

	forgetErr    error
	forgetAllErr error

	deleted      []int64
	forgotten    []string
	forgotUserID []int64
	forgotAllIDs []int64
}

func (c *userSessionsAPIClient) GetUser(_ context.Context, accessToken string, userID int64) (*api.GetUserResponse, error) {
	if c.user == nil {
		return nil, nil
	}
	return &api.GetUserResponse{User: *c.user, CallerCan: api.UserCallerCanResponse{Change: true}}, nil
}

func (c *userSessionsAPIClient) GetUserByID(_ context.Context, accessToken string, userID int64) (*api.UserResponse, error) {
	return c.user, nil
}

func (c *userSessionsAPIClient) GetUserSessionsByUserID(_ context.Context, accessToken string,
	userID int64) ([]api.UserSessionDetailResponse, error) {
	return c.sessions, c.sessionsErr
}

func (c *userSessionsAPIClient) DeleteUserSessionByID(_ context.Context, accessToken string, sessionID int64) error {
	c.deleted = append(c.deleted, sessionID)
	return nil
}

func (c *userSessionsAPIClient) GetUserRememberedBrowsersByUserID(_ context.Context, accessToken string, userID int64) ([]api.RememberedBrowserResponse, error) {
	return c.browsers, c.browsersErr
}

func (c *userSessionsAPIClient) ForgetUserRememberedBrowser(_ context.Context, accessToken string, userID int64, managementID string) error {
	c.forgotUserID = append(c.forgotUserID, userID)
	c.forgotten = append(c.forgotten, managementID)
	return c.forgetErr
}

func (c *userSessionsAPIClient) ForgetAllUserRememberedBrowsers(_ context.Context, accessToken string, userID int64) error {
	c.forgotAllIDs = append(c.forgotAllIDs, userID)
	return c.forgetAllErr
}

// The admin-side twin of the account page's case. The mapping is render.SessionInfos,
// shared with the account page and tested there (#440); this case pins that this page's rows still
// come through it. A guard added at one call site and absent from its sibling is exactly the shape
// a change like this ships with (#281 decision 6).
func TestHandleSessionsGet_BindsTheRawUserAgent(t *testing.T) {
	const header = `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/605.1.15`

	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_users_sessions.html").Maybe()

	apiClient := &userSessionsAPIClient{
		user: &api.UserResponse{ID: 7},
		sessions: []api.UserSessionDetailResponse{
			{ID: 1, DeviceName: "Safari 17", DeviceType: "Desktop", DeviceOS: "macOS", UserAgent: header},
		},
	}

	req := handlertest.Request(http.MethodGet, "/admin/users/7/sessions",
		handlertest.WithAccessToken(),
		handlertest.WithPathValue("userId", "7"),
	)

	HandleSessionsGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

	bind := handlertest.Bind(t, httpHelper)

	sessions, ok := bind["sessions"].([]render.SessionInfo)
	require.True(t, ok, "the bind carries no []SessionInfo")
	require.Len(t, sessions, 1)
	assert.Equal(t, header, sessions[0].UserAgent)
}

// The admin-side twin of the account page's instants case, for the same reason the user-agent case
// is written on every session page: an instant dropped on the way to the bind is invisible to
// every render case (#373).
func TestHandleSessionsGet_BindsTheSessionInstants(t *testing.T) {
	started := time.Date(2026, 9, 14, 21, 3, 0, 0, time.UTC)
	lastAccessed := time.Date(2026, 9, 17, 8, 45, 0, 0, time.UTC)

	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_users_sessions.html").Maybe()

	apiClient := &userSessionsAPIClient{
		user: &api.UserResponse{ID: 7},
		sessions: []api.UserSessionDetailResponse{
			{ID: 1, Started: &started, LastAccessed: &lastAccessed},
		},
	}

	req := handlertest.Request(http.MethodGet, "/admin/users/7/sessions",
		handlertest.WithAccessToken(),
		handlertest.WithPathValue("userId", "7"),
	)

	HandleSessionsGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

	sessions, ok := handlertest.Bind(t, httpHelper)["sessions"].([]render.SessionInfo)
	require.True(t, ok, "the bind carries no []SessionInfo")
	require.Len(t, sessions, 1)
	require.NotNil(t, sessions[0].Started)
	require.NotNil(t, sessions[0].LastAccessed)
	assert.Equal(t, started, *sessions[0].Started)
	assert.Equal(t, lastAccessed, *sessions[0].LastAccessed)
}

// The two admin pages used to compute IsCurrent themselves, comparing each row's
// sessionIdentifier against the sid the console lifted off its own access token onto the request
// context. The auth server reads that same claim now, so the page must believe the response and
// nothing else: a page still recomputing would answer false here, because this request carries no
// session identifier on its context at all (#373 decision 1).
func TestHandleSessionsGet_BindsIsCurrentFromTheResponse(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_users_sessions.html").Maybe()

	apiClient := &userSessionsAPIClient{
		user: &api.UserResponse{ID: 7},
		sessions: []api.UserSessionDetailResponse{
			{UserSessionResponse: api.UserSessionResponse{ID: 1, SessionIdentifier: "sid-one"}},
			{UserSessionResponse: api.UserSessionResponse{ID: 2, SessionIdentifier: "sid-two"}, IsCurrent: true},
		},
	}

	req := handlertest.Request(http.MethodGet, "/admin/users/7/sessions",
		handlertest.WithAccessToken(),
		handlertest.WithPathValue("userId", "7"),
	)

	HandleSessionsGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

	sessions, ok := handlertest.Bind(t, httpHelper)["sessions"].([]render.SessionInfo)
	require.True(t, ok, "the bind carries no []SessionInfo")
	require.Len(t, sessions, 2)

	// Sorted by id descending, so the current one is first.
	assert.Equal(t, int64(2), sessions[0].UserSessionID)
	assert.True(t, sessions[0].IsCurrent)
	assert.False(t, sessions[1].IsCurrent)
}

// The admin-side twin of the account page's case, written here for the reason every case in this
// trio is written three times: the comparison is made by hand in three files, and a case in two of
// them cannot see the third going wrong. An administrator viewing their own user row can delete
// their own session from this page, which is the outcome the answer below turns on (#373).
func TestHandleSessionsPost_TheAnswerFollowsIsCurrentOnTheRow(t *testing.T) {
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

			apiClient := &userSessionsAPIClient{
				user:     &api.UserResponse{ID: 7},
				sessions: testCase.sessions,
			}

			opts := []handlertest.Option{
				handlertest.WithPathValue("userId", "7"),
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

			req := handlertest.Request(http.MethodPost, "/admin/users/7/sessions", opts...)

			HandleSessionsPost(httpHelper, apiClient, nil, "").ServeHTTP(httptest.NewRecorder(), req)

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
func TestHandleSessionsPost_AListTheAPICannotReadStopsTheDelete(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	var captured error
	httpHelper.On("JSONError", mock.Anything, mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) {
			captured, _ = args.Get(2).(error)
		}).Return().Once()

	apiClient := &userSessionsAPIClient{
		user: &api.UserResponse{ID: 7},
		sessionsErr: &apiclient.APIError{
			Code: "INTERNAL_SERVER_ERROR", Message: "the database is on fire",
			StatusCode: http.StatusInternalServerError,
		},
	}

	req := handlertest.Request(http.MethodPost, "/admin/users/7/sessions",
		handlertest.WithAccessToken(),
		handlertest.WithPathValue("userId", "7"),
		handlertest.WithBody(strings.NewReader(`{"userSessionId": 5}`)),
	)

	HandleSessionsPost(httpHelper, apiClient, nil, "").ServeHTTP(httptest.NewRecorder(), req)

	httpHelper.AssertExpectations(t)
	require.Error(t, captured, "the handler answered nothing")
	assert.Empty(t, apiClient.deleted, "nothing may be deleted on an answer the handler cannot make")
}

func TestHandleSessionsGet_RememberedBrowsersAndIndependentFailures(t *testing.T) {
	created := time.Date(2026, 9, 16, 10, 0, 0, 0, time.UTC)
	expires := time.Date(2026, 10, 16, 10, 0, 0, 0, time.UTC)

	t.Run("binds active remembered browsers", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_users_sessions.html").Once()

		apiClient := &userSessionsAPIClient{
			user:     &api.UserResponse{ID: 7},
			sessions: []api.UserSessionDetailResponse{{ID: 1}},
			browsers: []api.RememberedBrowserResponse{
				{ManagementID: "0123456789abcdef0123456789abcdef", BrowserName: "Chrome 131", BrowserOS: "macOS", CreatedAt: created, ExpiresAt: expires},
			},
		}

		req := handlertest.Request(http.MethodGet, "/admin/users/7/sessions",
			handlertest.WithAccessToken(), handlertest.WithPathValue("userId", "7"))
		HandleSessionsGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, false, bind["rememberedBrowsersLoadError"])
		browsers, ok := bind["rememberedBrowsers"].([]render.RememberedBrowserInfo)
		require.True(t, ok)
		require.Len(t, browsers, 1)
		assert.Equal(t, "0123456789abcdef0123456789abcdef", browsers[0].ManagementID)
	})

	t.Run("transient browser-list failure keeps live sessions available", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_users_sessions.html").Once()

		apiClient := &userSessionsAPIClient{
			user:        &api.UserResponse{ID: 7},
			sessions:    []api.UserSessionDetailResponse{{ID: 4}},
			browsersErr: &apiclient.APIError{Code: "INTERNAL_SERVER_ERROR", Message: "boom", StatusCode: http.StatusInternalServerError},
		}

		req := handlertest.Request(http.MethodGet, "/admin/users/7/sessions",
			handlertest.WithAccessToken(), handlertest.WithPathValue("userId", "7"))
		HandleSessionsGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, true, bind["rememberedBrowsersLoadError"])
		sessions, ok := bind["sessions"].([]render.SessionInfo)
		require.True(t, ok)
		require.Len(t, sessions, 1)
		assert.Equal(t, int64(4), sessions[0].UserSessionID)
	})

	t.Run("authentication, authorization and not-found route through the page classifier", func(t *testing.T) {
		cases := []struct {
			name         string
			err          error
			wantRedirect string
			wantNotFound bool
		}{
			{"401 invalid token", &apiclient.APIError{Code: "INVALID_TOKEN", StatusCode: http.StatusUnauthorized}, "/auth/session-ended", false},
			{"403 insufficient scope", &apiclient.APIError{Code: "INSUFFICIENT_SCOPE", StatusCode: http.StatusForbidden}, "/unauthorized", false},
			{"403 manage scope required", &apiclient.APIError{Code: "MANAGE_SCOPE_REQUIRED", StatusCode: http.StatusForbidden}, "/unauthorized", false},
			{"404 not found", &apiclient.APIError{Code: "NOT_FOUND", StatusCode: http.StatusNotFound}, "", true},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				httpHelper := handlersmocks.NewHTTPHelper(t)
				handlertest.RefuseInternalServerError(t, httpHelper)
				if tc.wantNotFound {
					httpHelper.On("NotFound", mock.Anything, mock.Anything).Return().Once()
				}
				apiClient := &userSessionsAPIClient{
					user:        &api.UserResponse{ID: 7},
					sessions:    []api.UserSessionDetailResponse{{ID: 1}},
					browsersErr: tc.err,
				}
				rec := httptest.NewRecorder()
				req := handlertest.Request(http.MethodGet, "/admin/users/7/sessions",
					handlertest.WithAccessToken(), handlertest.WithPathValue("userId", "7"))
				HandleSessionsGet(httpHelper, apiClient).ServeHTTP(rec, req)

				httpHelper.AssertExpectations(t)
				if tc.wantRedirect != "" {
					assert.Equal(t, http.StatusFound, rec.Code)
					assert.True(t, strings.HasPrefix(rec.Header().Get("Location"), tc.wantRedirect), "got %q", rec.Header().Get("Location"))
				}
			})
		}
	})
}

func TestHandleSessionsForgetRememberedBrowserPost(t *testing.T) {
	const validID = "0123456789abcdef0123456789abcdef"

	t.Run("valid userId and canonical managementId forgets via Admin API", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.ExpectEncodeJSON(httpHelper).Once()
		apiClient := &userSessionsAPIClient{}

		req := handlertest.Request(http.MethodPost, "/admin/users/7/sessions/remembered-browsers/forget",
			handlertest.WithAccessToken(),
			handlertest.WithPathValue("userId", "7"),
			handlertest.WithBody(strings.NewReader(`{"managementId":"`+validID+`"}`)),
		)
		HandleSessionsForgetRememberedBrowserPost(httpHelper, apiClient, nil, "").ServeHTTP(httptest.NewRecorder(), req)

		assert.Equal(t, []int64{7}, apiClient.forgotUserID)
		assert.Equal(t, []string{validID}, apiClient.forgotten)
		assert.Equal(t, true, handlertest.Encoded(t, httpHelper)["Success"])
	})

	t.Run("invalid userId returns 404 before calling API", func(t *testing.T) {
		for _, raw := range []string{"", "abc", "0", "-5"} {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			var captured error
			httpHelper.On("JSONError", mock.Anything, mock.Anything, mock.Anything).
				Run(func(args mock.Arguments) { captured, _ = args.Get(2).(error) }).Return().Once()
			apiClient := &userSessionsAPIClient{}

			opts := []handlertest.Option{
				handlertest.WithAccessToken(),
				handlertest.WithBody(strings.NewReader(`{"managementId":"` + validID + `"}`)),
			}
			if raw != "" {
				opts = append(opts, handlertest.WithPathValue("userId", raw))
			}
			req := handlertest.Request(http.MethodPost, "/admin/users/x/sessions/remembered-browsers/forget", opts...)
			HandleSessionsForgetRememberedBrowserPost(httpHelper, apiClient, nil, "").ServeHTTP(httptest.NewRecorder(), req)

			assert.Empty(t, apiClient.forgotten)
			var detail *oauth.ErrorDetail
			require.ErrorAs(t, captured, &detail)
			assert.Equal(t, http.StatusNotFound, detail.HTTPStatus())
		}
	})

	t.Run("malformed managementId returns 400 before calling API", func(t *testing.T) {
		for _, body := range []string{`not-json`, `{}`, `{"managementId":"../forget-all"}`, `{"managementId":"0123456789ABCDEF0123456789ABCDEF"}`} {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			var captured error
			httpHelper.On("JSONError", mock.Anything, mock.Anything, mock.Anything).
				Run(func(args mock.Arguments) { captured, _ = args.Get(2).(error) }).Return().Once()
			apiClient := &userSessionsAPIClient{}

			req := handlertest.Request(http.MethodPost, "/admin/users/7/sessions/remembered-browsers/forget",
				handlertest.WithAccessToken(),
				handlertest.WithPathValue("userId", "7"),
				handlertest.WithBody(strings.NewReader(body)),
			)
			HandleSessionsForgetRememberedBrowserPost(httpHelper, apiClient, nil, "").ServeHTTP(httptest.NewRecorder(), req)

			assert.Empty(t, apiClient.forgotten)
			var detail *oauth.ErrorDetail
			require.ErrorAs(t, captured, &detail)
			assert.Equal(t, http.StatusBadRequest, detail.HTTPStatus())
		}
	})

	t.Run("API ceiling refusal routes through HandleAPIErrorJSON", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		var captured error
		httpHelper.On("JSONError", mock.Anything, mock.Anything, mock.Anything).
			Run(func(args mock.Arguments) { captured, _ = args.Get(2).(error) }).Return().Once()
		apiClient := &userSessionsAPIClient{
			forgetErr: &apiclient.APIError{Code: "MANAGE_SCOPE_REQUIRED", StatusCode: http.StatusForbidden},
		}

		req := handlertest.Request(http.MethodPost, "/admin/users/7/sessions/remembered-browsers/forget",
			handlertest.WithAccessToken(),
			handlertest.WithPathValue("userId", "7"),
			handlertest.WithBody(strings.NewReader(`{"managementId":"`+validID+`"}`)),
		)
		HandleSessionsForgetRememberedBrowserPost(httpHelper, apiClient, nil, "").ServeHTTP(httptest.NewRecorder(), req)

		var detail *oauth.ErrorDetail
		require.ErrorAs(t, captured, &detail)
		assert.Equal(t, "manage_scope_required", detail.Code())
		assert.Equal(t, http.StatusForbidden, detail.HTTPStatus())
	})
}

func TestHandleSessionsForgetAllRememberedBrowsersPost(t *testing.T) {
	t.Run("valid userId forgets all via Admin API", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.ExpectEncodeJSON(httpHelper).Once()
		apiClient := &userSessionsAPIClient{}

		req := handlertest.Request(http.MethodPost, "/admin/users/7/sessions/remembered-browsers/forget-all",
			handlertest.WithAccessToken(),
			handlertest.WithPathValue("userId", "7"),
		)
		HandleSessionsForgetAllRememberedBrowsersPost(httpHelper, apiClient, nil, "").ServeHTTP(httptest.NewRecorder(), req)

		assert.Equal(t, []int64{7}, apiClient.forgotAllIDs)
		assert.Equal(t, true, handlertest.Encoded(t, httpHelper)["Success"])
	})

	t.Run("invalid userId returns 404 before calling API", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		var captured error
		httpHelper.On("JSONError", mock.Anything, mock.Anything, mock.Anything).
			Run(func(args mock.Arguments) { captured, _ = args.Get(2).(error) }).Return().Once()
		apiClient := &userSessionsAPIClient{}

		req := handlertest.Request(http.MethodPost, "/admin/users/0/sessions/remembered-browsers/forget-all",
			handlertest.WithAccessToken(),
			handlertest.WithPathValue("userId", "0"),
		)
		HandleSessionsForgetAllRememberedBrowsersPost(httpHelper, apiClient, nil, "").ServeHTTP(httptest.NewRecorder(), req)

		assert.Empty(t, apiClient.forgotAllIDs)
		var detail *oauth.ErrorDetail
		require.ErrorAs(t, captured, &detail)
		assert.Equal(t, http.StatusNotFound, detail.HTTPStatus())
	})

	t.Run("API not-found routes through HandleAPIErrorJSON", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		var captured error
		httpHelper.On("JSONError", mock.Anything, mock.Anything, mock.Anything).
			Run(func(args mock.Arguments) { captured, _ = args.Get(2).(error) }).Return().Once()
		apiClient := &userSessionsAPIClient{
			forgetAllErr: &apiclient.APIError{Code: "NOT_FOUND", StatusCode: http.StatusNotFound},
		}

		req := handlertest.Request(http.MethodPost, "/admin/users/7/sessions/remembered-browsers/forget-all",
			handlertest.WithAccessToken(),
			handlertest.WithPathValue("userId", "7"),
		)
		HandleSessionsForgetAllRememberedBrowsersPost(httpHelper, apiClient, nil, "").ServeHTTP(httptest.NewRecorder(), req)

		var detail *oauth.ErrorDetail
		require.ErrorAs(t, captured, &detail)
		assert.Equal(t, "not_found", detail.Code())
		assert.Equal(t, http.StatusNotFound, detail.HTTPStatus())
	})
}
