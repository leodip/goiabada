package accounthandlers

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

// accountSessionsAPIClient answers the read this page performs and the delete its row buttons
// perform, which is the whole of accountSessionsAPI. Deletes are recorded rather than counted, so a
// case can say which session was deleted and a case expecting none can say so by asserting the
// slice is empty.
type accountSessionsAPIClient struct {
	sessions    []api.UserSessionDetailResponse
	sessionsErr error

	browsers    []api.RememberedBrowserResponse
	browsersErr error

	forgetErr    error
	forgetAllErr error

	deleted      []int64
	forgotten    []string
	forgotAllNum int
}

func (c *accountSessionsAPIClient) GetAccountSessions(_ context.Context, accessToken string) ([]api.UserSessionDetailResponse, error) {
	return c.sessions, c.sessionsErr
}

func (c *accountSessionsAPIClient) DeleteAccountSession(_ context.Context, accessToken string, sessionID int64) error {
	c.deleted = append(c.deleted, sessionID)
	return nil
}

func (c *accountSessionsAPIClient) GetAccountRememberedBrowsers(_ context.Context, accessToken string) ([]api.RememberedBrowserResponse, error) {
	return c.browsers, c.browsersErr
}

func (c *accountSessionsAPIClient) ForgetAccountRememberedBrowser(_ context.Context, accessToken string, managementID string) error {
	c.forgotten = append(c.forgotten, managementID)
	return c.forgetErr
}

func (c *accountSessionsAPIClient) ForgetAllAccountRememberedBrowsers(_ context.Context, accessToken string) error {
	c.forgotAllNum++
	return c.forgetAllErr
}

// The Device cell's tooltip is the raw header, and this handler is the hop that has to put it on
// the view type. renderintegration proves the template renders a UserAgent it is handed; it is
// handed a bind the test wrote, so deleting the copy here would leave that case green with every
// tooltip empty (#281 decision 6).
func TestHandleSessionsGet_BindsTheRawUserAgent(t *testing.T) {
	const header = `Mozilla/5.0 (X11; Linux x86_64) Chrome/120.0.0.0`

	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/account_user_sessions.html").Maybe()

	apiClient := &accountSessionsAPIClient{
		sessions: []api.UserSessionDetailResponse{
			{ID: 1, DeviceName: "Chrome 120", DeviceType: "Desktop", DeviceOS: "Linux", UserAgent: header},
			// A legacy row: the labels the old parser left behind, and no header at all.
			{ID: 2, DeviceName: "Chrome 119.0.0.0", DeviceType: "Desktop", DeviceOS: "Linux x86_64"},
		},
	}

	req := handlertest.Request(http.MethodGet, "/account/sessions", handlertest.WithAccessToken())

	HandleSessionsGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

	bind := handlertest.Bind(t, httpHelper)

	sessions, ok := bind["sessions"].([]render.SessionInfo)
	require.True(t, ok, "the bind carries no []SessionInfo")
	require.Len(t, sessions, 2)

	// Sorted by id descending, so the legacy row comes first.
	assert.Equal(t, int64(2), sessions[0].UserSessionID)
	assert.Empty(t, sessions[0].UserAgent, "a legacy row has no header to show")

	assert.Equal(t, int64(1), sessions[1].UserSessionID)
	assert.Equal(t, header, sessions[1].UserAgent)
}

// The page formats the two timestamps itself now, which it can only do if the handler hands it the
// instants. renderintegration renders a bind the test wrote, so without this case a handler that
// dropped the copy would leave both cells empty on a live page with every render case still green
// (#373).
func TestHandleSessionsGet_BindsTheSessionInstants(t *testing.T) {
	started := time.Date(2026, 9, 14, 21, 3, 0, 0, time.UTC)
	lastAccessed := time.Date(2026, 9, 17, 8, 45, 0, 0, time.UTC)

	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/account_user_sessions.html").Maybe()

	apiClient := &accountSessionsAPIClient{
		sessions: []api.UserSessionDetailResponse{
			{ID: 1, Started: &started, LastAccessed: &lastAccessed},
		},
	}

	req := handlertest.Request(http.MethodGet, "/account/sessions", handlertest.WithAccessToken())

	HandleSessionsGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

	sessions, ok := handlertest.Bind(t, httpHelper)["sessions"].([]render.SessionInfo)
	require.True(t, ok, "the bind carries no []SessionInfo")
	require.Len(t, sessions, 1)
	require.NotNil(t, sessions[0].Started)
	require.NotNil(t, sessions[0].LastAccessed)
	assert.Equal(t, started, *sessions[0].Started)
	assert.Equal(t, lastAccessed, *sessions[0].LastAccessed)
}

// This page always believed the field; the other two do now. Written here as well so the trio is
// symmetric: the mapping is shared with the admin user page since #440 but the client page keeps
// its own, and a case in two of them cannot see the third going wrong (#373 decision 1).
func TestHandleSessionsGet_BindsIsCurrentFromTheResponse(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/account_user_sessions.html").Maybe()

	apiClient := &accountSessionsAPIClient{
		sessions: []api.UserSessionDetailResponse{
			{UserSessionResponse: api.UserSessionResponse{ID: 1, SessionIdentifier: "sid-one"}},
			{UserSessionResponse: api.UserSessionResponse{ID: 2, SessionIdentifier: "sid-two"}, IsCurrent: true},
		},
	}

	req := handlertest.Request(http.MethodGet, "/account/sessions", handlertest.WithAccessToken())

	HandleSessionsGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

	sessions, ok := handlertest.Bind(t, httpHelper)["sessions"].([]render.SessionInfo)
	require.True(t, ok, "the bind carries no []SessionInfo")
	require.Len(t, sessions, 2)

	assert.Equal(t, int64(2), sessions[0].UserSessionID)
	assert.True(t, sessions[0].IsCurrent)
	assert.False(t, sessions[1].IsCurrent)
}

// Deleting a session from one of the three session pages has two outcomes, and the handler picks
// between them by deciding whether the row being deleted is the caller's own: another session is
// deleted through the API and the row goes, while the caller's own session cannot simply be
// deleted behind their back -- the browser is sent through the logout flow, which is the only
// path that ends a session at the auth server and clears the console's cookie together.
//
// Each of the three handlers used to decide it by lifting the sid claim off the console's own
// access token and comparing it against every row's sessionIdentifier. The auth server publishes
// isCurrent on every row now, computed from the sid of the very token the console forwards, so
// there is one place left that decides it and these cases pin that this handler believes the
// field. Two rows do that on their own: a row whose identifier matches the console's claim is not
// current unless the field says so, and a row the field marks current is current even when the
// claim names another. A handler that went back to reading the claim answers both backwards
// (#373).
func TestHandleSessionsEndSessionPost_TheAnswerFollowsIsCurrentOnTheRow(t *testing.T) {
	const deleting = 5

	testCases := []struct {
		name string
		// sid, when set, is the claim on the console's own verified ID token, the one token it decodes
		// now (#427), and the one a handler reading a claim would have left. Without it the
		// request carries the bearer alone and no parsed token at all, which is what
		// WithAccessToken builds and what a handler reading the claim would find nothing in.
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
			name: "no row is the caller's own, which is what a token carrying no sid produces",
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

			apiClient := &accountSessionsAPIClient{sessions: testCase.sessions}

			opts := []handlertest.Option{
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

			req := handlertest.Request(http.MethodPost, "/account/sessions", opts...)

			HandleSessionsEndSessionPost(httpHelper, apiClient).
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
// rather than swallowed. Deleting without it would destroy the caller's own session while telling
// the browser it had deleted somebody else's: no logout, and a console holding a session the auth
// server has already forgotten. It swallowed the failure until #373, because the read was made
// only to compare against a claim rather than to decide the answer.
func TestHandleSessionsEndSessionPost_AListTheAPICannotReadStopsTheDelete(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	var captured error
	httpHelper.On("JSONError", mock.Anything, mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) {
			captured, _ = args.Get(2).(error)
		}).Return().Once()

	apiClient := &accountSessionsAPIClient{
		sessionsErr: &apiclient.APIError{
			Code: "INTERNAL_SERVER_ERROR", Message: "the database is on fire",
			StatusCode: http.StatusInternalServerError,
		},
	}

	req := handlertest.Request(http.MethodPost, "/account/sessions",
		handlertest.WithAccessToken(),
		handlertest.WithBody(strings.NewReader(`{"userSessionId": 5}`)),
	)

	HandleSessionsEndSessionPost(httpHelper, apiClient).
		ServeHTTP(httptest.NewRecorder(), req)

	httpHelper.AssertExpectations(t)
	require.Error(t, captured, "the handler answered nothing")
	assert.Empty(t, apiClient.deleted, "nothing may be deleted on an answer the handler cannot make")
}

func TestHandleSessionsGet_RememberedBrowsersAndIndependentFailures(t *testing.T) {
	created := time.Date(2026, 9, 16, 10, 0, 0, 0, time.UTC)
	lastUsed := time.Date(2026, 9, 17, 11, 30, 0, 0, time.UTC)
	expires := time.Date(2026, 10, 16, 10, 0, 0, 0, time.UTC)

	t.Run("binds active remembered browsers in API order", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/account_user_sessions.html").Once()

		apiClient := &accountSessionsAPIClient{
			sessions: []api.UserSessionDetailResponse{{ID: 1}},
			browsers: []api.RememberedBrowserResponse{
				{ManagementID: "0123456789abcdef0123456789abcdef", BrowserName: "Chrome 131", BrowserOS: "macOS", CreatedAt: created, LastUsedAt: &lastUsed, ExpiresAt: expires},
				{ManagementID: "fedcba9876543210fedcba9876543210", BrowserName: "Firefox 132", BrowserOS: "Linux", CreatedAt: created, LastUsedAt: nil, ExpiresAt: expires},
			},
		}

		req := handlertest.Request(http.MethodGet, "/account/sessions", handlertest.WithAccessToken())
		HandleSessionsGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, false, bind["rememberedBrowsersLoadError"])
		browsers, ok := bind["rememberedBrowsers"].([]render.RememberedBrowserInfo)
		require.True(t, ok)
		require.Len(t, browsers, 2)
		assert.Equal(t, "0123456789abcdef0123456789abcdef", browsers[0].ManagementID)
		assert.NotNil(t, browsers[0].LastUsedAt)
		assert.Nil(t, browsers[1].LastUsedAt)
	})

	t.Run("transient browser-list failure keeps live sessions available", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/account_user_sessions.html").Once()

		apiClient := &accountSessionsAPIClient{
			sessions:    []api.UserSessionDetailResponse{{ID: 9}},
			browsersErr: &apiclient.APIError{Code: "INTERNAL_SERVER_ERROR", Message: "boom", StatusCode: http.StatusInternalServerError},
		}

		req := handlertest.Request(http.MethodGet, "/account/sessions", handlertest.WithAccessToken())
		HandleSessionsGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, true, bind["rememberedBrowsersLoadError"])
		sessions, ok := bind["sessions"].([]render.SessionInfo)
		require.True(t, ok)
		require.Len(t, sessions, 1)
		assert.Equal(t, int64(9), sessions[0].UserSessionID)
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
			{"404 not found", &apiclient.APIError{Code: "NOT_FOUND", StatusCode: http.StatusNotFound}, "", true},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				httpHelper := handlersmocks.NewHTTPHelper(t)
				handlertest.RefuseInternalServerError(t, httpHelper)
				if tc.wantNotFound {
					httpHelper.On("NotFound", mock.Anything, mock.Anything).Return().Once()
				}
				apiClient := &accountSessionsAPIClient{
					sessions:    []api.UserSessionDetailResponse{{ID: 1}},
					browsersErr: tc.err,
				}
				rec := httptest.NewRecorder()
				req := handlertest.Request(http.MethodGet, "/account/sessions", handlertest.WithAccessToken())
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

	t.Run("valid canonical managementId forgets via Account API", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.ExpectEncodeJSON(httpHelper).Once()
		apiClient := &accountSessionsAPIClient{}

		req := handlertest.Request(http.MethodPost, "/account/sessions/remembered-browsers/forget",
			handlertest.WithAccessToken(),
			handlertest.WithBody(strings.NewReader(`{"managementId":"`+validID+`"}`)),
		)
		HandleSessionsForgetRememberedBrowserPost(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

		assert.Equal(t, []string{validID}, apiClient.forgotten)
		assert.Equal(t, true, handlertest.Encoded(t, httpHelper)["Success"])
	})

	t.Run("malformed inputs rejected with 400 before calling API", func(t *testing.T) {
		badBodies := []string{
			`not-json`,
			`{}`,
			`{"managementId":""}`,
			`{"managementId":"forget-all"}`,
			`{"managementId":"../forget-all"}`,
			`{"managementId":"0123456789ABCDEF0123456789ABCDEF"}`,
			`{"managementId":"0123456789abcdef0123456789abcde"}`,
			`{"managementId":123}`,
		}
		for _, body := range badBodies {
			t.Run(body, func(t *testing.T) {
				httpHelper := handlersmocks.NewHTTPHelper(t)
				var captured error
				httpHelper.On("JSONError", mock.Anything, mock.Anything, mock.Anything).
					Run(func(args mock.Arguments) { captured, _ = args.Get(2).(error) }).Return().Once()
				apiClient := &accountSessionsAPIClient{}

				req := handlertest.Request(http.MethodPost, "/account/sessions/remembered-browsers/forget",
					handlertest.WithAccessToken(),
					handlertest.WithBody(strings.NewReader(body)),
				)
				HandleSessionsForgetRememberedBrowserPost(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

				assert.Empty(t, apiClient.forgotten, "malformed input must not call API")
				var detail *oauth.ErrorDetail
				require.ErrorAs(t, captured, &detail)
				assert.Equal(t, http.StatusBadRequest, detail.HTTPStatus())
			})
		}
	})

	t.Run("API refusals route through HandleAPIErrorJSON", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		var captured error
		httpHelper.On("JSONError", mock.Anything, mock.Anything, mock.Anything).
			Run(func(args mock.Arguments) { captured, _ = args.Get(2).(error) }).Return().Once()
		apiClient := &accountSessionsAPIClient{
			forgetErr: &apiclient.APIError{Code: "INVALID_TOKEN", StatusCode: http.StatusUnauthorized},
		}

		req := handlertest.Request(http.MethodPost, "/account/sessions/remembered-browsers/forget",
			handlertest.WithAccessToken(),
			handlertest.WithBody(strings.NewReader(`{"managementId":"`+validID+`"}`)),
		)
		HandleSessionsForgetRememberedBrowserPost(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

		var detail *oauth.ErrorDetail
		require.ErrorAs(t, captured, &detail)
		assert.Equal(t, "session_ended", detail.Code())
		assert.Equal(t, http.StatusForbidden, detail.HTTPStatus())
	})
}

func TestHandleSessionsForgetAllRememberedBrowsersPost(t *testing.T) {
	t.Run("succeeds without body", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.ExpectEncodeJSON(httpHelper).Once()
		apiClient := &accountSessionsAPIClient{}

		req := handlertest.Request(http.MethodPost, "/account/sessions/remembered-browsers/forget-all",
			handlertest.WithAccessToken(),
		)
		HandleSessionsForgetAllRememberedBrowsersPost(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

		assert.Equal(t, 1, apiClient.forgotAllNum)
		assert.Equal(t, true, handlertest.Encoded(t, httpHelper)["Success"])
	})

	t.Run("API scope refusal routes through HandleAPIErrorJSON", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		var captured error
		httpHelper.On("JSONError", mock.Anything, mock.Anything, mock.Anything).
			Run(func(args mock.Arguments) { captured, _ = args.Get(2).(error) }).Return().Once()
		apiClient := &accountSessionsAPIClient{
			forgetAllErr: &apiclient.APIError{Code: "INSUFFICIENT_SCOPE", StatusCode: http.StatusForbidden},
		}

		req := handlertest.Request(http.MethodPost, "/account/sessions/remembered-browsers/forget-all",
			handlertest.WithAccessToken(),
		)
		HandleSessionsForgetAllRememberedBrowsersPost(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

		var detail *oauth.ErrorDetail
		require.ErrorAs(t, captured, &detail)
		assert.Equal(t, "insufficient_scope", detail.Code())
		assert.Equal(t, http.StatusForbidden, detail.HTTPStatus())
	})
}
