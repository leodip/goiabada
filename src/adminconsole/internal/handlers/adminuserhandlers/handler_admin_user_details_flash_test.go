package adminuserhandlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/sessionkeys"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/sessionstore"
	"github.com/leodip/goiabada/core/sessionstore/sessiontest"
)

// The user details page is the one handler in the tree that reads two flash keys behind a
// single save guard, `if savedSuccessfully || userCreated`, and that guard is a caller's
// decision the flash primitives cannot see: turned into `&&` it still compiles, still
// renders, and still shows the right notice on the request that flashed it -- but the
// consumption of a lone key is never saved, so that notice then shows on every reload for
// the rest of the session (#269).
//
// Two keys also make the argument order of SetFlash observable in a second way: a handler
// that reads the wrong key of the two binds a notice the user did not earn.

// flashStubAPIClient answers the one call the details GET makes.
type flashStubAPIClient struct {
}

func (flashStubAPIClient) GetUser(_ context.Context, accessToken string, id int64) (*api.GetUserResponse, error) {
	return &api.GetUserResponse{
		User:      api.UserResponse{ID: id, Email: "someone@example.com"},
		CallerCan: api.UserCallerCanResponse{Change: true},
	}, nil
}

// The rest of the ports flashStubAPIClient is passed to, which no test here reaches.

func (flashStubAPIClient) UpdateUserEnabled(context.Context, string, int64, bool) (*api.UserResponse, error) {
	panic("unexpected call to UpdateUserEnabled")
}

// newFlashTestStore is a real store over an in-memory backend, because a flash is only
// interesting once it has crossed a save and a load.
func newFlashTestStore() *sessionstore.ServerSideStore {
	store, err := sessionstore.NewServerSideStore(
		sessiontest.NewMemoryBackend(),
		sessionkeys.JWT,
		false,
		sessionstore.BrowserSessionCookie,
		sessionstore.KeyPair{
			AuthenticationKey: []byte("12345678901234567890123456789012"),
			EncryptionKey:     []byte("abcdefghijklmnopqrstuvwxyz123456"),
		},
		nil,
	)
	if err != nil {
		// The keys are literals above and the derivation cannot fail on them, so this is
		// unreachable. Panicking rather than dropping it keeps it that way.
		panic(err)
	}
	return store
}

// detailsPath is the page detailsRequest asks for.
const detailsPath = "/admin/users/7/details"

// detailsRequest builds the GET the handler expects: the userId path value the route would have
// bound, and the access token it reads out of the request context.
func detailsRequest() *http.Request {
	return handlertest.Request(http.MethodGet, detailsPath,
		handlertest.WithAccessToken(), handlertest.WithPathValue("userId", "7"))
}

// flashInSession puts the named flashes for the page at pagePath into a stored session and
// returns the cookie that names it, which is what the handler that redirected there would have
// left the browser.
func flashInSession(t *testing.T, store *sessionstore.ServerSideStore, pagePath string, keys ...string) *http.Cookie {
	t.Helper()

	req := httptest.NewRequest(http.MethodGet, "/admin/users", nil)
	rec := httptest.NewRecorder()

	sess, err := store.Get(req, builtin.AdminConsoleSessionName)
	require.NoError(t, err)
	for _, key := range keys {
		sess.SetFlash(pagePath, key, "true")
	}
	require.NoError(t, store.Save(req, rec, sess))

	cookies := rec.Result().Cookies()
	require.Len(t, cookies, 1)
	return cookies[0]
}

// renderDetails runs the GET once against the given cookie and returns what it bound.
func renderDetails(t *testing.T, store *sessionstore.ServerSideStore,
	cookie *http.Cookie) (map[string]interface{}, *httptest.ResponseRecorder) {

	t.Helper()

	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_users_details.html").Once()

	req := detailsRequest()
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()

	HandleDetailsGet(httpHelper, store, flashStubAPIClient{}).ServeHTTP(rec, req)

	bind := handlertest.Bind(t, httpHelper)
	return bind, rec
}

func TestHandleDetailsGet_TheThreeNoticesAreIndependentAndEachShowsOnce(t *testing.T) {
	testCases := []struct {
		name        string
		flashes     []string
		wantSaved   bool
		wantCreated bool
		wantNotSent bool
	}{
		{
			name: "neither key set",
		},
		{
			name:      "only savedSuccessfully",
			flashes:   []string{"savedSuccessfully"},
			wantSaved: true,
		},
		{
			name:        "only userCreated",
			flashes:     []string{"userCreated"},
			wantCreated: true,
		},
		{
			name:        "both keys",
			flashes:     []string{"savedSuccessfully", "userCreated"},
			wantSaved:   true,
			wantCreated: true,
		},
		{
			// The setup email warning is a third key behind the same guard (#725).
			name:        "only setupEmailNotSent",
			flashes:     []string{"setupEmailNotSent"},
			wantNotSent: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			store := newFlashTestStore()

			var cookie *http.Cookie
			if len(tc.flashes) > 0 {
				cookie = flashInSession(t, store, detailsPath, tc.flashes...)
			}

			bind, rec := renderDetails(t, store, cookie)
			assert.Equal(t, tc.wantSaved, bind["savedSuccessfully"])
			assert.Equal(t, tc.wantCreated, bind["userCreated"])
			assert.Equal(t, tc.wantNotSent, bind["setupEmailNotSent"])

			if cookie == nil {
				return
			}

			// The reload. Whichever notices showed must be gone, and gone because the
			// request above saved its consumption: a save guard that misses a lone key
			// leaves that key showing forever.
			next := cookie
			if saved := rec.Result().Cookies(); len(saved) > 0 {
				next = saved[0]
			}
			reloaded, _ := renderDetails(t, store, next)
			assert.Equal(t, false, reloaded["savedSuccessfully"], "on reload")
			assert.Equal(t, false, reloaded["userCreated"], "on reload")
			assert.Equal(t, false, reloaded["setupEmailNotSent"], "on reload")
		})
	}
}

// Every tab of the browser shares the session, so the page another tab loads between a save and
// its redirect must leave the saving tab's notice for the page it was set for: neither shown here
// nor taken from that page. The other pages are another user's details, whose saved and created
// notices this page reads under the same keys, and a page of another kind.
func TestHandleDetailsGet_LeavesAnotherPagesNoticesForThatPage(t *testing.T) {
	for _, other := range []string{"/admin/users/8/details", "/account/profile"} {
		t.Run(other, func(t *testing.T) {
			store := newFlashTestStore()
			cookie := flashInSession(t, store, other, "savedSuccessfully", "userCreated")

			bind, rec := renderDetails(t, store, cookie)
			assert.Equal(t, false, bind["savedSuccessfully"])
			assert.Equal(t, false, bind["userCreated"])
			assert.Empty(t, rec.Result().Cookies(), "nothing was taken, so nothing is saved")

			req := httptest.NewRequest(http.MethodGet, other, nil)
			req.AddCookie(cookie)
			sess, err := store.Get(req, builtin.AdminConsoleSessionName)
			require.NoError(t, err)
			for _, key := range []string{"savedSuccessfully", "userCreated"} {
				_, kept := sess.TakeFlash(other, key)
				assert.True(t, kept, "the %s notice is still there for %s", key, other)
			}
		})
	}
}
