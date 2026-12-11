package handlers

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/adminconsole/internal/sessionkeys"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/leodip/goiabada/core/sessionstore"
	"github.com/leodip/goiabada/core/sessionstore/mocks"
	"github.com/leodip/goiabada/core/sessionstore/sessiontest"
)

// Seam 6 of #427, the half after the API-error helpers: the route an admin API 401 that ends the
// session sends the browser to, and the home page that says why. Both run over the production
// ServerSideStore on an in-memory backend, and every assertion about the session is read back
// through the store's own Get with the cookie a browser would hold, because the notice's whole
// contract is what the *next* request sees: TakeFlash edits the session in memory only, and a
// handler that forgot to save would pass any test that read the same object back.

// indexAuthServerBaseURL is the auth server base URL the home page is built with here. It is not
// the configuration's default, http://localhost:9090, so a page reading anything but the value it
// was given cannot pass (#441).
const indexAuthServerBaseURL = "https://auth.example.test"

// newMemoryStore is the production store over an in-memory backend.
func newMemoryStore(t *testing.T) *sessionstore.ServerSideStore {
	t.Helper()
	sessionkeys.RegisterStoredTokenResponse()
	store, err := sessionstore.NewServerSideStore(sessiontest.NewMemoryBackend(), sessionkeys.JWT, false, sessionstore.BrowserSessionCookie,
		sessionstore.KeyPair{
			AuthenticationKey: []byte("12345678901234567890123456789012"),
			EncryptionKey:     []byte("abcdefghijklmnopqrstuvwxyz123456"),
		}, nil)
	require.NoError(t, err)
	return store
}

// mockedSessionStore answers Get and Save from mock, which a test programs to fail, and the
// cookie's name from the production store. It implements HandleSessionEndedGet's port directly.
type mockedSessionStore struct {
	mock    *sessionstoremocks.Store
	cookies *sessionstore.ServerSideStore
}

func (s mockedSessionStore) Get(r *http.Request, name string) (*sessionstore.Session, error) {
	return s.mock.Get(r, name)
}

func (s mockedSessionStore) Save(r *http.Request, w http.ResponseWriter, sess *sessionstore.Session) error {
	return s.mock.Save(r, w, sess)
}

func (s mockedSessionStore) CookieName(logicalName string) string {
	return s.cookies.CookieName(logicalName)
}

// seedSession stores values as a browser's session and returns the cookies that name it.
func seedSession(t *testing.T, store sessionstore.Store, values map[string]any) []*http.Cookie {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	sess, err := store.Get(req, builtin.AdminConsoleSessionName)
	require.NoError(t, err)
	for k, v := range values {
		sess.Values[k] = v
	}
	w := httptest.NewRecorder()
	require.NoError(t, store.Save(req, w, sess))
	cookies := w.Result().Cookies()
	require.NotEmpty(t, cookies)
	return cookies
}

// sessionEndedNotice is the values /auth/session-ended leaves for the home page: its notice.
func sessionEndedNotice() map[string]any {
	sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
	sess.SetFlash("/", flashSessionEnded, "true")
	return sess.Values
}

// readSession loads the session the cookies name, as the browser's next request would.
func readSession(t *testing.T, store sessionstore.Store, cookies []*http.Cookie) *sessionstore.Session {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	sess, err := store.Get(req, builtin.AdminConsoleSessionName)
	require.NoError(t, err)
	return sess
}

// withCookies adds cookies to req and returns it.
func withCookies(req *http.Request, cookies []*http.Cookie) *http.Request {
	for _, c := range cookies {
		req.AddCookie(c)
	}
	return req
}

// signedInValues is what a signed-in session holds, plus one value that is not a token, which is
// how the tests tell "the tokens were cleared" from "the session was destroyed".
func signedInValues() map[string]any {
	return map[string]any{
		sessionkeys.JWT:          sessionkeys.StoreTokenResponse(oauth.TokenResponse{AccessToken: "the-access-token", IDToken: "the-id-token"}),
		sessionkeys.JWTExpiresAt: int64(1_900_000_000),
		"somethingElse":          "kept",
	}
}

func TestHandleSessionEndedGet_ClearsTheTokensAndLeavesTheNoticeForTheNextRequest(t *testing.T) {
	store := newMemoryStore(t)
	logs := logtest.CaptureSlog(t)
	cookies := seedSession(t, store, signedInValues())

	httpHelper := handlersmocks.NewHTTPHelper(t)
	w := httptest.NewRecorder()
	HandleSessionEndedGet(httpHelper, store).ServeHTTP(w,
		withCookies(handlertest.Request(http.MethodGet, "/auth/session-ended"), cookies))

	assert.Equal(t, http.StatusFound, w.Code)
	assert.Equal(t, "/", w.Header().Get("Location"),
		"the home page, which requires no sign-in, so nothing can loop with the auth server")

	sess := readSession(t, store, cookies)
	assert.NotContains(t, sess.Values, sessionkeys.JWT)
	assert.NotContains(t, sess.Values, sessionkeys.JWTExpiresAt,
		"the expiry goes with the token, or the next sign-in inherits a stale one")
	assert.Equal(t, "kept", sess.Values["somethingElse"],
		"only the tokens go: the session survives to carry the notice")
	_, noticed := sess.TakeFlash("/", flashSessionEnded)
	assert.True(t, noticed, "the notice was saved for the home page's request")

	records := logs.Records()
	require.Len(t, records, 1)
	assert.Equal(t, slog.LevelWarn, records[0].Level, "a refusal met and handled; nobody has to act")
	assert.Equal(t, "the admin api refused the access token, signing the session out", records[0].Message)
}

func TestHandleSessionEndedGet_AnswersTheErrorPageWhenTheSessionCannotBeReadOrSaved(t *testing.T) {
	testCases := []struct {
		name    string
		getErr  error
		saveErr error
	}{
		{name: "the session cannot be read", getErr: errs.New("the store is down")},
		{name: "the session cannot be saved", saveErr: errs.New("the store refused the write")},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			store := sessionstoremocks.NewStore(t)
			// The ID is what the store gives a session it loaded from a row, which a
			// Get that succeeds always did; without it the cookieless early return (#620)
			// would answer before the Save this case exists to refuse.
			store.On("Get", mock.Anything, builtin.AdminConsoleSessionName).
				Return(&sessionstore.Session{ID: "the-stored-session", Values: signedInValues()}, testCase.getErr)
			if testCase.getErr == nil {
				store.On("Save", mock.Anything, mock.Anything, mock.Anything).Return(testCase.saveErr)
			}
			httpHelper := handlersmocks.NewHTTPHelper(t)
			httpHelper.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).Return().Once()

			w := httptest.NewRecorder()
			HandleSessionEndedGet(httpHelper, mockedSessionStore{store, newMemoryStore(t)}).ServeHTTP(w,
				handlertest.Request(http.MethodGet, "/auth/session-ended"))

			httpHelper.AssertExpectations(t)
			assert.Empty(t, w.Header().Get("Location"), "no redirect after the error page")
		})
	}
}

// serveIndex answers one home page request with cookies, and returns the bind it rendered with.
func serveIndex(t *testing.T, store sessionstore.Store, cookies []*http.Cookie) map[string]interface{} {
	t.Helper()
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.ExpectRender(httpHelper, "/layouts/no_menu_layout.html", "/index.html").Once()
	HandleIndexGet(nil, httpHelper, store, indexAuthServerBaseURL).ServeHTTP(httptest.NewRecorder(),
		withCookies(handlertest.Request(http.MethodGet, "/"), cookies))
	return handlertest.Bind(t, httpHelper)
}

// The home page is mounted outside RequiresScope, so it reads the token set itself: a signed-in
// administrator is greeted by the email the ID token carries and offered the logout link, and a
// visitor without a token set is anonymous rather than a fault. The real AuthHelper decides, so a
// token set the reader lost on the way would read as anonymous here.
func TestHandleIndexGet_ReadsTheSignedInAdministratorFromTheTokenSet(t *testing.T) {
	store := sessionstoremocks.NewStore(t)
	store.On("Get", mock.Anything, builtin.AdminConsoleSessionName).
		Return(&sessionstore.Session{Values: map[string]any{}}, nil)
	authHelper := oauthclient.NewAuthHelper(nil, "", "", reqctx.SafeModeFrom)

	serve := func(opts ...handlertest.Option) map[string]interface{} {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.ExpectRender(httpHelper, "/layouts/no_menu_layout.html", "/index.html").Once()
		HandleIndexGet(authHelper, httpHelper, store, indexAuthServerBaseURL).ServeHTTP(httptest.NewRecorder(),
			handlertest.Request(http.MethodGet, "/", opts...))
		return handlertest.Bind(t, httpHelper)
	}

	signedIn := serve(handlertest.WithJWTInfo(oauthclient.JWTInfo{
		IDToken: &oauth.JWTToken{Claims: jwt.MapClaims{"email": "admin@example.com"}},
	}))
	assert.Equal(t, true, signedIn["IsAuthenticated"])
	assert.Equal(t, "admin@example.com", signedIn["LoggedInUser"])
	assert.Equal(t, "/auth/logout", signedIn["LogoutLink"])

	anonymous := serve()
	assert.Equal(t, false, anonymous["IsAuthenticated"])
	assert.Contains(t, anonymous, "LoggedInUser")
	assert.Empty(t, anonymous["LoggedInUser"])
	assert.Contains(t, anonymous, "LogoutLink")
	assert.Empty(t, anonymous["LogoutLink"])

	// The page links to the auth server's public base URL it was built with, signed in or not.
	for name, bind := range map[string]map[string]interface{}{"signed in": signedIn, "anonymous": anonymous} {
		assert.Equal(t, "https://auth.example.test", bind["AuthServerBaseURL"], name)
	}
}

// The notice is shown once: the second request replays the first one's cookie through a real
// store, which is the only way to see that the taken flash was saved (plan review round 1,
// finding 4).
func TestHandleIndexGet_ShowsTheSessionEndedNoticeOnce(t *testing.T) {
	store := newMemoryStore(t)
	cookies := seedSession(t, store, sessionEndedNotice())

	assert.Equal(t, true, serveIndex(t, store, cookies)["SessionEnded"], "the first visit shows the notice")
	assert.Equal(t, false, serveIndex(t, store, cookies)["SessionEnded"], "the next visit does not")
}

func TestHandleIndexGet_NoNoticeWithoutTheFlash(t *testing.T) {
	store := newMemoryStore(t)

	assert.Equal(t, false, serveIndex(t, store, nil)["SessionEnded"], "a visitor with no session")
	cookies := seedSession(t, store, signedInValues())
	assert.Equal(t, false, serveIndex(t, store, cookies)["SessionEnded"], "a session with no notice")
}

// The home page saves only when it took a notice: an anonymous visit writes nothing, which the mock
// store proves by failing on a Save nobody expected.
func TestHandleIndexGet_SavesOnlyWhenItTookTheNotice(t *testing.T) {
	store := sessionstoremocks.NewStore(t)
	store.On("Get", mock.Anything, builtin.AdminConsoleSessionName).
		Return(&sessionstore.Session{Values: map[string]any{}}, nil)

	assert.Equal(t, false, serveIndex(t, store, nil)["SessionEnded"])
}

func TestHandleIndexGet_AnswersTheErrorPageWhenTheSessionCannotBeReadOrSaved(t *testing.T) {
	testCases := []struct {
		name    string
		getErr  error
		saveErr error
	}{
		{name: "the session cannot be read", getErr: errs.New("the store is down")},
		{name: "the taken notice cannot be saved", saveErr: errs.New("the store refused the write")},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			store := sessionstoremocks.NewStore(t)
			store.On("Get", mock.Anything, builtin.AdminConsoleSessionName).
				Return(&sessionstore.Session{Values: sessionEndedNotice()}, testCase.getErr)
			if testCase.getErr == nil {
				store.On("Save", mock.Anything, mock.Anything, mock.Anything).Return(testCase.saveErr)
			}
			httpHelper := handlersmocks.NewHTTPHelper(t)
			httpHelper.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).Return().Once()

			HandleIndexGet(nil, httpHelper, store, indexAuthServerBaseURL).ServeHTTP(httptest.NewRecorder(),
				handlertest.Request(http.MethodGet, "/"))

			httpHelper.AssertExpectations(t)
		})
	}
}

// A session that holds no tokens any more, as a refused refresh leaves it, reaches the route from a
// page script told its sign-in ended. It gets the notice, and logs nothing: the middleware that
// signed it out logged why, and the admin API refused nothing here.
func TestHandleSessionEndedGet_ASessionWithoutTokensGetsTheNoticeAndLogsNothing(t *testing.T) {
	store := newMemoryStore(t)
	logs := logtest.CaptureSlog(t)
	cookies := seedSession(t, store, map[string]any{"somethingElse": "kept"})

	w := httptest.NewRecorder()
	HandleSessionEndedGet(handlersmocks.NewHTTPHelper(t), store).ServeHTTP(w,
		withCookies(handlertest.Request(http.MethodGet, "/auth/session-ended"), cookies))

	assert.Equal(t, http.StatusFound, w.Code)
	assert.Equal(t, "/", w.Header().Get("Location"))
	_, noticed := readSession(t, store, cookies).TakeFlash("/", flashSessionEnded)
	assert.True(t, noticed, "the notice was saved for the home page's request")
	assert.Empty(t, logs.Records())
}

// A session whose row is gone, as when it expired while a page stayed open, has no row to carry the
// notice, and a save would create one (#620). Its cookie says there was a sign-in to end, so the
// notice goes home in the home page's query, and nothing is written. The row is gone here because
// the store serving the route has the same keys as the one that wrote the cookie but an empty
// backend. A visit with no cookie at all is told nothing.
func TestHandleSessionEndedGet_SendsTheNoticeInTheQueryWhenTheSessionsRowIsGone(t *testing.T) {
	cookies := seedSession(t, newMemoryStore(t), signedInValues())
	store := newMemoryStore(t)

	w := httptest.NewRecorder()
	HandleSessionEndedGet(handlersmocks.NewHTTPHelper(t), store).ServeHTTP(w,
		withCookies(handlertest.Request(http.MethodGet, "/auth/session-ended"), cookies))

	assert.Equal(t, http.StatusFound, w.Code)
	assert.Equal(t, "/?session-ended", w.Header().Get("Location"))
	assert.Empty(t, w.Result().Cookies(), "nothing is written")
	assert.Empty(t, readSession(t, store, cookies).ID, "the route created no row")

	t.Run("a visit with no cookie is told nothing", func(t *testing.T) {
		w := httptest.NewRecorder()
		HandleSessionEndedGet(handlersmocks.NewHTTPHelper(t), store).ServeHTTP(w,
			handlertest.Request(http.MethodGet, "/auth/session-ended"))

		assert.Equal(t, http.StatusFound, w.Code)
		assert.Equal(t, "/", w.Header().Get("Location"))
		assert.Empty(t, w.Result().Cookies())
	})
}

// The query's notice is shown to a visitor who is not signed in, and not to a signed-in one, whom
// it would tell their sign-in had ended: anyone can link to it.
func TestHandleIndexGet_ShowsTheQuerysNoticeOnlyToAVisitorNotSignedIn(t *testing.T) {
	store := sessionstoremocks.NewStore(t)
	store.On("Get", mock.Anything, builtin.AdminConsoleSessionName).
		Return(&sessionstore.Session{Values: map[string]any{}}, nil)
	authHelper := oauthclient.NewAuthHelper(nil, "", "", reqctx.SafeModeFrom)
	serve := func(target string, opts ...handlertest.Option) any {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.ExpectRender(httpHelper, "/layouts/no_menu_layout.html", "/index.html").Once()
		HandleIndexGet(authHelper, httpHelper, store, indexAuthServerBaseURL).ServeHTTP(httptest.NewRecorder(),
			handlertest.Request(http.MethodGet, target, opts...))
		return handlertest.Bind(t, httpHelper)["SessionEnded"]
	}

	assert.Equal(t, true, serve("/?session-ended"), "a visitor not signed in")
	assert.Equal(t, false, serve("/?session-ended", handlertest.WithJWTInfo(oauthclient.JWTInfo{
		IDToken: &oauth.JWTToken{Claims: jwt.MapClaims{"email": "admin@example.com"}},
	})), "a signed-in administrator")
	assert.Equal(t, false, serve("/"), "no query")
}

// #427 decision 18: the page RequiresScope sends a signed-in administrator without the scope to is a
// 403, since a 401 owes a WWW-Authenticate challenge the console does not have.
// #1127 decision 19: the page accepts return_to only when it is a bounded path inside the console.
func TestHandleUnauthorizedGet_Answers403(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.ExpectRender(httpHelper, "/layouts/no_menu_layout.html", "/unauthorized.html").Once()

	HandleUnauthorizedGet(httpHelper).ServeHTTP(httptest.NewRecorder(),
		handlertest.Request(http.MethodGet, "/unauthorized?return_to=%2Fadmin%2Fusers%2F7%2Fauthentication"))

	bind := handlertest.Bind(t, httpHelper)
	assert.Equal(t, http.StatusForbidden, bind["_httpStatus"])
	assert.Equal(t, "/admin/users/7/authentication", bind["returnTo"])
}

func TestHandleUnauthorizedGet_RejectsNonConsoleAndOverlongReturnPaths(t *testing.T) {
	longPath := "/admin/users?" + string(make([]byte, 600))
	for _, tc := range []struct {
		name     string
		returnTo string
	}{
		{"external https URL", "https://evil.example/admin"},
		{"protocol-relative URL", "//evil.example/admin"},
		{"backslash URL", `/\evil.example/admin`},
		{"auth logout path", "/auth/logout"},
		{"unauthorized loop path", "/unauthorized"},
		{"path traversal", "/admin/../evil"},
		{"overlong console path", longPath},
	} {
		t.Run(tc.name, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.ExpectRender(httpHelper, "/layouts/no_menu_layout.html", "/unauthorized.html").Once()

			req := handlertest.Request(http.MethodGet, "/unauthorized")
			q := req.URL.Query()
			q.Set("return_to", tc.returnTo)
			req.URL.RawQuery = q.Encode()
			HandleUnauthorizedGet(httpHelper).ServeHTTP(httptest.NewRecorder(), req)

			bind := handlertest.Bind(t, httpHelper)
			assert.Equal(t, http.StatusForbidden, bind["_httpStatus"])
			assert.Empty(t, bind["returnTo"])
		})
	}
}

// #1127 decision 20: after a refused token, /auth/session-ended keeps the console page the person
// was on so the next sign-in from the home page returns there (and rejects foreign or overlong paths).
func TestHandleSessionEndedGet_KeepsConsoleReturnPathForHomeSignIn(t *testing.T) {
	t.Run("admin page return_to survives home-page reloads while notice shows once", func(t *testing.T) {
		store := newMemoryStore(t)
		cookies := seedSession(t, store, signedInValues())

		w := httptest.NewRecorder()
		HandleSessionEndedGet(handlersmocks.NewHTTPHelper(t), store).ServeHTTP(w,
			withCookies(handlertest.Request(http.MethodGet, "/auth/session-ended?return_to=%2Fadmin%2Fusers%2F7%2Fdetails%3Fpage%3D2"), cookies))
		require.Equal(t, http.StatusFound, w.Code)
		assert.Equal(t, "/", w.Header().Get("Location"))

		first := serveIndex(t, store, cookies)
		assert.Equal(t, true, first["SessionEnded"])
		assert.Equal(t, "/admin/users/7/details?page=2", first["AdminLink"])
		assert.Equal(t, "/account/profile", first["AccountLink"])

		second := serveIndex(t, store, cookies)
		assert.Equal(t, false, second["SessionEnded"])
		assert.Equal(t, "/admin/users/7/details?page=2", second["AdminLink"])
		assert.Equal(t, "/account/profile", second["AccountLink"])
	})

	t.Run("account page return_to drives AccountLink once", func(t *testing.T) {
		store := newMemoryStore(t)
		cookies := seedSession(t, store, signedInValues())

		w := httptest.NewRecorder()
		HandleSessionEndedGet(handlersmocks.NewHTTPHelper(t), store).ServeHTTP(w,
			withCookies(handlertest.Request(http.MethodGet, "/auth/session-ended?return_to=%2Faccount%2Femail"), cookies))
		require.Equal(t, http.StatusFound, w.Code)

		first := serveIndex(t, store, cookies)
		assert.Equal(t, "/account/email", first["AccountLink"])
		assert.Equal(t, "/admin", first["AdminLink"])
	})

	t.Run("foreign return_to is ignored", func(t *testing.T) {
		store := newMemoryStore(t)
		cookies := seedSession(t, store, signedInValues())

		w := httptest.NewRecorder()
		HandleSessionEndedGet(handlersmocks.NewHTTPHelper(t), store).ServeHTTP(w,
			withCookies(handlertest.Request(http.MethodGet, "/auth/session-ended?return_to=https%3A%2F%2Fevil.example%2Fadmin"), cookies))
		require.Equal(t, http.StatusFound, w.Code)

		first := serveIndex(t, store, cookies)
		assert.Equal(t, true, first["SessionEnded"])
		assert.Equal(t, "/admin", first["AdminLink"])
		assert.Equal(t, "/account/profile", first["AccountLink"])
	})
}

// #411: the state change on this route clears nothing for a navigation the browser reports as
// beginning on another site, the same evidence the origin check reads first on the unsafe
// methods. It is sent home rather than refused: the API-error helpers' 302 carries the initiator
// of the navigation it answers, so an administrator who followed another site's link to a console
// page whose token had ended arrives here cross-site, and a 403 would dead-end them on every try.
func TestHandleSessionEndedGet_SendsANavigationTheBrowserReportsCrossSiteHomeAndClearsNothing(t *testing.T) {
	testCases := []struct {
		name string
		site string
	}{
		{"cross-site", "cross-site"},
		{"a sibling subdomain, which the origin check also refuses for a POST", "same-site"},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			store := newMemoryStore(t)
			logs := logtest.CaptureSlog(t)
			cookies := seedSession(t, store, signedInValues())

			req := withCookies(handlertest.Request(http.MethodGet, "/auth/session-ended"), cookies)
			req.Header.Set("Sec-Fetch-Site", testCase.site)

			w := httptest.NewRecorder()
			HandleSessionEndedGet(handlersmocks.NewHTTPHelper(t), store).ServeHTTP(w, req)

			assert.Equal(t, http.StatusFound, w.Code, "sent on, not dead-ended on a 403")
			assert.Equal(t, "/", w.Header().Get("Location"),
				"the home page, which calls no admin API, so nothing can loop")
			assert.NotContains(t, w.Body.String(), i18n.T(context.Background(), "error.csrf_refused"),
				"not the origin check's refusal")
			assert.Empty(t, w.Result().Cookies(), "nothing is written to the session")

			sess := readSession(t, store, cookies)
			assert.Contains(t, sess.Values, sessionkeys.JWT,
				"the stored tokens survive: the navigation signed nobody out")
			assert.Contains(t, sess.Values, sessionkeys.JWTExpiresAt)
			assert.Equal(t, "kept", sess.Values["somethingElse"])
			_, noticed := sess.TakeFlash("/", flashSessionEnded)
			assert.False(t, noticed, "no notice, since nothing happened")

			records := logs.Records()
			require.Len(t, records, 1)
			assert.Equal(t, slog.LevelWarn, records[0].Level, "a refused request")
			assert.Equal(t, "a navigation from another site reached the session-ended route, sending it home without signing out",
				records[0].Message)
			assert.Equal(t, testCase.site, records[0].Attrs["sec_fetch_site"],
				"which evidence decided it, as the origin check records its own refusals")
		})
	}
}

// The navigations this console itself initiates are all allowed through: the API-error helpers'
// 302 and the page scripts' window.location both begin on this origin, the address bar reports
// none, and a browser predating fetch metadata reports nothing at all.
func TestHandleSessionEndedGet_StillSignsOutTheNavigationsThisConsoleInitiates(t *testing.T) {
	testCases := []struct {
		name string
		site string
	}{
		{"a browser reporting same-origin", "same-origin"},
		{"the address bar, which reports none", "none"},
		{"a browser predating fetch metadata, which reports nothing", ""},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			store := newMemoryStore(t)
			cookies := seedSession(t, store, signedInValues())

			req := withCookies(handlertest.Request(http.MethodGet, "/auth/session-ended"), cookies)
			if testCase.site != "" {
				req.Header.Set("Sec-Fetch-Site", testCase.site)
			}

			w := httptest.NewRecorder()
			HandleSessionEndedGet(handlersmocks.NewHTTPHelper(t), store).ServeHTTP(w, req)

			assert.Equal(t, http.StatusFound, w.Code)
			assert.Equal(t, "/", w.Header().Get("Location"))

			sess := readSession(t, store, cookies)
			assert.NotContains(t, sess.Values, sessionkeys.JWT)
			_, noticed := sess.TakeFlash("/", flashSessionEnded)
			assert.True(t, noticed, "the notice was saved for the home page's request")
		})
	}
}
