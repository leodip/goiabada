package handlers

import (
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
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/identity"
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

// mockedSessionStore answers GetFresh and Save from mock, which a test programs to fail, and the
// cookie's name from the production store. It implements HandleSessionEndedGet's port directly.
type mockedSessionStore struct {
	mock    *sessionstoremocks.Store
	cookies *sessionstore.ServerSideStore
}

func (s mockedSessionStore) GetFresh(r *http.Request, name string) (*sessionstore.Session, error) {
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
				Return(&sessionstore.Session{ID: "the-stored-session", Values: map[string]any{}}, testCase.getErr)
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
func serveIndex(t *testing.T, store sessionstore.Store, cookies []*http.Cookie, opts ...handlertest.Option) map[string]interface{} {
	t.Helper()
	authHelper := oauthclient.NewAuthHelper(nil, "", "", reqctx.SafeModeFrom)
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.ExpectRender(httpHelper, "/layouts/no_menu_layout.html", "/index.html").Once()
	HandleIndexGet(authHelper, httpHelper, store, indexAuthServerBaseURL).ServeHTTP(httptest.NewRecorder(),
		withCookies(handlertest.Request(http.MethodGet, "/", opts...), cookies))
	return handlertest.Bind(t, httpHelper)
}

// The home page is mounted outside RequiresScope, so it reads the token set itself: a signed-in
// administrator is greeted by the name the ID token carries and offered the logout link, and a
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
		IDToken: &oauth.JWTToken{Claims: jwt.MapClaims{"email": "admin@example.com", "name": "Admin User"}},
	}))
	assert.Equal(t, true, signedIn["IsAuthenticated"])
	assert.Equal(t, "admin@example.com", signedIn["LoggedInUser"])
	assert.Equal(t, "/auth/logout", signedIn["LogoutLink"])

	// HandleIndexGet passes the request's settings context to render.SignedInName.
	byUsername := serve(
		handlertest.WithSettings(&api.PublicSettingsResponse{SignInIdentifier: identity.Username}),
		handlertest.WithJWTInfo(oauthclient.JWTInfo{
			IDToken: &oauth.JWTToken{Claims: jwt.MapClaims{"preferred_username": "Ana23", "name": "Ana", "email": "admin@example.com"}},
		}),
	)
	assert.Equal(t, "Ana23", byUsername["LoggedInUser"])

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

func TestHandleIndexGet_ConsumesAStaleNoticeWithoutShowingItAfterSignIn(t *testing.T) {
	store := newMemoryStore(t)
	cookies := seedSession(t, store, sessionEndedNotice())

	bind := serveIndex(t, store, cookies, handlertest.WithJWTInfo(oauthclient.JWTInfo{
		IDToken: &oauth.JWTToken{Claims: jwt.MapClaims{"email": "admin@example.com"}},
	}))
	assert.Equal(t, true, bind["IsAuthenticated"])
	assert.Equal(t, false, bind["SessionEnded"])
	_, present := readSession(t, store, cookies).TakeFlash("/", flashSessionEnded)
	assert.False(t, present, "the stale notice was consumed")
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
	serve := func(target string, opts ...handlertest.Option) map[string]interface{} {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.ExpectRender(httpHelper, "/layouts/no_menu_layout.html", "/index.html").Once()
		HandleIndexGet(authHelper, httpHelper, store, indexAuthServerBaseURL).ServeHTTP(httptest.NewRecorder(),
			handlertest.Request(http.MethodGet, target, opts...))
		return handlertest.Bind(t, httpHelper)
	}

	assert.Equal(t, true, serve("/?session-ended")["SessionEnded"], "a visitor not signed in")
	assert.Equal(t, false, serve("/?session-ended", handlertest.WithJWTInfo(oauthclient.JWTInfo{
		IDToken: &oauth.JWTToken{Claims: jwt.MapClaims{"email": "admin@example.com"}},
	}))["SessionEnded"], "a signed-in administrator")
	assert.Equal(t, false, serve("/")["SessionEnded"], "no query")

	reload := serve("/?session-ended=seen&return_to=%2Faccount%2Femail")
	assert.Equal(t, false, reload["SessionEnded"])
	assert.Equal(t, "/account/email", reload["AccountLink"])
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
		cookies := seedSession(t, store, map[string]any{})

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
		cookies := seedSession(t, store, map[string]any{})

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
		cookies := seedSession(t, store, map[string]any{})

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

func TestHandleSessionEndedGet_LeavesSignedInSessionsAlone(t *testing.T) {
	for _, site := range []string{"same-origin", "same-site", "cross-site", "none", ""} {
		t.Run(site, func(t *testing.T) {
			store := newMemoryStore(t)
			cookies := seedSession(t, store, signedInValues())
			req := withCookies(handlertest.Request(http.MethodGet, "/auth/session-ended?return_to=%2Fadmin"), cookies)
			if site != "" {
				req.Header.Set("Sec-Fetch-Site", site)
			}
			w := httptest.NewRecorder()
			HandleSessionEndedGet(handlersmocks.NewHTTPHelper(t), store).ServeHTTP(w, req)
			assert.Equal(t, http.StatusFound, w.Code)
			assert.Equal(t, "/", w.Header().Get("Location"))
			assert.Empty(t, w.Result().Cookies())
			assert.Equal(t, signedInValues(), readSession(t, store, cookies).Values)
		})
	}
}
