package ceremony

import (
	"context"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/sessionkeys"
	"github.com/leodip/goiabada/core/sessionstore"
	"github.com/leodip/goiabada/core/sessionstore/sessiontest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// GetAuthContext reads the ceremony the request names, through RequestedID's one rule: the URL's
// parameter on a GET, the form's field on a POST. Each case varies one thing from a request that is
// answered with the ceremony the browser holds, and names what refuses it: ErrCeremonyNotHeld while
// the browser holds a ceremony the request does not name, and ErrNoAuthContext while it holds none,
// whatever the request names.
func TestGetAuthContext(t *testing.T) {
	const otherID = "543210ZyXwVuTsRqPoNmLkJiHgFeDcBa"

	testCases := []struct {
		name    string
		method  string
		stored  string
		inQuery string
		inForm  string
		accept  bool
	}{
		{name: "a GET naming the held ceremony in the URL", method: http.MethodGet,
			stored: ceremonyA, inQuery: ceremonyA, accept: true},
		{name: "a POST naming the held ceremony in the body", method: http.MethodPost,
			stored: ceremonyA, inForm: ceremonyA, accept: true},
		{name: "a POST naming it in the body and in the URL", method: http.MethodPost,
			stored: ceremonyA, inQuery: ceremonyA, inForm: ceremonyA, accept: true},
		{name: "a GET naming no ceremony", method: http.MethodGet, stored: ceremonyA},
		{name: "a GET naming another ceremony", method: http.MethodGet, stored: ceremonyA, inQuery: otherID},
		{name: "a GET naming a prefix of the held ceremony", method: http.MethodGet,
			stored: ceremonyA, inQuery: ceremonyA[:len(ceremonyA)-1]},
		{name: "a GET naming the held ceremony and more", method: http.MethodGet,
			stored: ceremonyA, inQuery: ceremonyA + "x"},
		{name: "a POST naming no ceremony", method: http.MethodPost, stored: ceremonyA},
		{name: "a POST naming another ceremony in the body", method: http.MethodPost,
			stored: ceremonyA, inForm: otherID},
		// The query can never satisfy a POST: a page's own URL carries the id it was loaded with,
		// and a stale form posting to it is judged by the id its body holds.
		{name: "a POST naming the held ceremony in the URL alone", method: http.MethodPost,
			stored: ceremonyA, inQuery: ceremonyA},
		{name: "a POST whose URL names the held ceremony and whose body names another",
			method: http.MethodPost, stored: ceremonyA, inQuery: ceremonyA, inForm: otherID},
		// A context a binary from before #79 wrote carries no id, and "" is never matched against "".
		{name: "a held context naming no ceremony against a GET naming none", method: http.MethodGet},
		{name: "a held context naming no ceremony against a POST naming none", method: http.MethodPost},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ceremonyStore, store, _ := newRealStore(t)
			cookies := seedBrowserSession(t, store, map[string]any{
				sessionkeys.AuthContexts: heldJSON(t, NewAuthContext(Request{CeremonyID: tc.stored, ClientID: "test-client"})),
			})

			result, err := ceremonyStore.GetAuthContext(namingRequest(tc.method, cookies, tc.inQuery, tc.inForm))

			if tc.accept {
				require.NoError(t, err)
				assert.Equal(t, tc.stored, result.Request().CeremonyID)
				assert.Equal(t, "test-client", result.Request().ClientID)
				return
			}
			require.ErrorIs(t, err, ErrCeremonyNotHeld)
			require.NotErrorIs(t, err, ErrNoAuthContext,
				"a browser holding a ceremony the request does not name is not one holding none")
			assert.Nil(t, result)
		})
	}

	t.Run("NoAuthContext, whatever the request names", func(t *testing.T) {
		for _, req := range map[string]func(cookies []*http.Cookie) *http.Request{
			"naming a ceremony in the URL": func(c []*http.Cookie) *http.Request {
				return namingRequest(http.MethodGet, c, ceremonyA, "")
			},
			"naming a ceremony in the body": func(c []*http.Cookie) *http.Request {
				return namingRequest(http.MethodPost, c, "", ceremonyA)
			},
			"naming none": func(c []*http.Cookie) *http.Request {
				return namingRequest(http.MethodGet, c, "", "")
			},
		} {
			ceremonyStore, store, _ := newRealStore(t)
			cookies := seedBrowserSession(t, store, map[string]any{"unrelated": "value"})

			result, err := ceremonyStore.GetAuthContext(req(cookies))

			require.ErrorIs(t, err, ErrNoAuthContext)
			assert.Nil(t, result)
			requireSessionDecoded(t, store, browserRequest(cookies))
		}
	})

	t.Run("SessionError", func(t *testing.T) {
		ceremonyStore, store, backend := newRealStore(t)
		cookies := seedBrowserSession(t, store, map[string]any{
			sessionkeys.AuthContexts: heldJSON(t, NewAuthContext(Request{CeremonyID: ceremonyA})),
		})
		backend.failLoad = true

		result, err := ceremonyStore.GetAuthContext(namingRequest(http.MethodGet, cookies, ceremonyA, ""))

		require.ErrorIs(t, err, errLoadRefused)
		assert.Nil(t, result)
	})

	t.Run("UnmarshalError", func(t *testing.T) {
		ceremonyStore, store, _ := newRealStore(t)
		cookies := seedBrowserSession(t, store, map[string]any{sessionkeys.AuthContexts: "invalid json"})

		result, err := ceremonyStore.GetAuthContext(namingRequest(http.MethodGet, cookies, ceremonyA, ""))

		require.Error(t, err)
		require.NotErrorIs(t, err, ErrNoAuthContext, "a context that is there but will not decode is not an absent one")
		require.NotErrorIs(t, err, ErrCeremonyNotHeld, "nor one holding another ceremony")
		assert.Nil(t, result)
	})
}

// LatestAuthContext reads the ceremony the browser most recently wrote, whatever the request names,
// which while a browser holds one ceremony is the one it holds.
func TestLatestAuthContext(t *testing.T) {
	t.Run("the held ceremony, whatever the request names", func(t *testing.T) {
		for name, req := range map[string]func(cookies []*http.Cookie) *http.Request{
			"naming it":   func(c []*http.Cookie) *http.Request { return namingRequest(http.MethodGet, c, ceremonyA, "") },
			"naming none": func(c []*http.Cookie) *http.Request { return namingRequest(http.MethodGet, c, "", "") },
			"naming another": func(c []*http.Cookie) *http.Request {
				return namingRequest(http.MethodPost, c, "", ceremonyB)
			},
		} {
			t.Run(name, func(t *testing.T) {
				ceremonyStore, store, _ := newRealStore(t)
				cookies := seedBrowserSession(t, store, map[string]any{
					sessionkeys.AuthContexts: heldJSON(t, NewAuthContext(Request{CeremonyID: ceremonyA, ClientID: "client-a"})),
				})

				result, err := ceremonyStore.LatestAuthContext(req(cookies))

				require.NoError(t, err)
				assert.Equal(t, ceremonyA, result.Request().CeremonyID)
				assert.Equal(t, "client-a", result.Request().ClientID)
			})
		}
	})

	t.Run("NoAuthContext", func(t *testing.T) {
		ceremonyStore, store, _ := newRealStore(t)
		cookies := seedBrowserSession(t, store, map[string]any{"unrelated": "value"})

		result, err := ceremonyStore.LatestAuthContext(browserRequest(cookies))

		require.ErrorIs(t, err, ErrNoAuthContext)
		assert.Nil(t, result)
		requireSessionDecoded(t, store, browserRequest(cookies))
	})

	t.Run("SessionError", func(t *testing.T) {
		ceremonyStore, store, backend := newRealStore(t)
		cookies := seedBrowserSession(t, store, map[string]any{
			sessionkeys.AuthContexts: heldJSON(t, NewAuthContext(Request{CeremonyID: ceremonyA})),
		})
		backend.failLoad = true

		result, err := ceremonyStore.LatestAuthContext(browserRequest(cookies))

		require.ErrorIs(t, err, errLoadRefused)
		assert.Nil(t, result)
	})

	t.Run("UnmarshalError", func(t *testing.T) {
		ceremonyStore, store, _ := newRealStore(t)
		cookies := seedBrowserSession(t, store, map[string]any{sessionkeys.AuthContexts: "invalid json"})

		result, err := ceremonyStore.LatestAuthContext(browserRequest(cookies))

		require.Error(t, err)
		require.NotErrorIs(t, err, ErrNoAuthContext)
		assert.Nil(t, result)
	})
}

// namingRequest is a browser's request carrying cookies and naming a ceremony as a step's request
// would: in the URL when inQuery is set, and on a POST in the body when inForm is set. Anything left
// empty is absent from the request.
func namingRequest(method string, cookies []*http.Cookie, inQuery string, inForm string) *http.Request {
	target := realStoreBaseURL + "/auth/otp"
	if inQuery != "" {
		target += "?" + url.Values{QueryParameter: {inQuery}}.Encode()
	}
	var req *http.Request
	if method == http.MethodPost {
		form := url.Values{}
		if inForm != "" {
			form.Set(IDField, inForm)
		}
		req = httptest.NewRequest(method, target, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		req = httptest.NewRequest(method, target, nil)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	return req
}

// ceremonyA and ceremonyB are two sign-ins of one browser the conditional writes are decided
// between: A the one a step loaded, B the one another tab's /auth/authorize added beside it.
const ceremonyA, ceremonyB = "ceremony-a", "ceremony-b"

// userA is the user a rotation here is for: the one whose password or code the step rotating has
// just accepted.
const userA int64 = 1

// addCeremony is another tab's /auth/authorize in the browser cookies name, adding the ceremony
// ceremonyId beside the ones the browser holds.
func addCeremony(t *testing.T, ceremonyStore *Store, cookies []*http.Cookie, ceremonyID string) {
	t.Helper()
	ac := NewAuthContext(Request{CeremonyID: ceremonyID, ClientID: "client-" + ceremonyID})
	ac.AuthState = AuthStateRequiresLevel1
	require.NoError(t, ceremonyStore.AddAuthContext(httptest.NewRecorder(), browserRequest(cookies), ac))
}

// pushOut has five other tabs of the browser start a sign-in each, which is what pushes out one the
// browser holds, A here, when nothing has written A since (#246 decision 2). It answers the five ids.
func pushOut(t *testing.T, ceremonyStore *Store, cookies []*http.Cookie) []string {
	t.Helper()
	newer := []string{"newer-1", "newer-2", "newer-3", "newer-4", "newer-5"}
	for _, id := range newer {
		addCeremony(t, ceremonyStore, cookies, id)
	}
	return newer
}

// heldIDs is the ceremonies the browser session cookies name holds, least recently written first,
// read through the store's own reads: the latest one, and whether each candidate is held.
func heldIDs(t *testing.T, ceremonyStore *Store, cookies []*http.Cookie, candidates ...string) []string {
	t.Helper()
	var held []string
	for _, id := range candidates {
		_, err := ceremonyStore.GetAuthContext(namingRequest(http.MethodGet, cookies, id, ""))
		if err == nil {
			held = append(held, id)
			continue
		}
		require.True(t, errors.Is(err, ErrCeremonyNotHeld) || errors.Is(err, ErrNoAuthContext), "%v", err)
	}
	return held
}

// loadedStep seeds ceremony A as /auth/authorize stores it and loads it on a step's request,
// which is what every step does before it saves or clears.
func loadedStep(t *testing.T, ceremonyStore *Store) ([]*http.Cookie, *http.Request, *AuthContext) {
	t.Helper()
	seedReq := browserRequest(nil)
	seedRR := httptest.NewRecorder()
	ac := NewAuthContext(Request{CeremonyID: ceremonyA, ClientID: "client-a"})
	ac.AuthState = AuthStateRequiresLevel1
	require.NoError(t, ceremonyStore.AddAuthContext(seedRR, seedReq, ac))
	cookies := seedRR.Result().Cookies()
	require.Len(t, cookies, 1)

	stepReq := namingRequest(http.MethodGet, cookies, ceremonyA, "")
	loaded, err := ceremonyStore.GetAuthContext(stepReq)
	require.NoError(t, err)
	require.Equal(t, ceremonyA, loaded.Request().CeremonyID)
	return cookies, stepReq, loaded
}

// SaveAuthContext is every step's save after /auth/authorize, and it lands only while the browser
// session still holds the ceremony the step loaded (#579). Each case loads ceremony A as a step's
// request would, lets another request of the same browser write in between, and then has the step
// save: what the save answers, and what the session then holds, is the whole of the rule.
func TestSaveAuthContext(t *testing.T) {
	t.Run("LandsWhileTheSessionHoldsItsCeremony", func(t *testing.T) {
		ceremonyStore, _, _ := newRealStore(t)
		cookies, stepReq, loaded := loadedStep(t, ceremonyStore)
		rr := httptest.NewRecorder()

		loaded.AuthState = AuthStateLevel1Password
		require.NoError(t, ceremonyStore.SaveAuthContext(rr, stepReq, loaded))

		stored, err := ceremonyStore.LatestAuthContext(browserRequest(cookies))
		require.NoError(t, err)
		assert.Equal(t, ceremonyA, stored.Request().CeremonyID)
		assert.Equal(t, AuthStateLevel1Password, stored.AuthState)
	})

	t.Run("AnotherCeremonyAddedInBetweenIsKept", func(t *testing.T) {
		// The issue's interleaving: tab A's step has loaded ceremony A, tab B's /auth/authorize
		// adds ceremony B, and tab A's step saves. Both sign-ins carry on (#246).
		ceremonyStore, _, _ := newRealStore(t)
		cookies, stepReq, loaded := loadedStep(t, ceremonyStore)

		addCeremony(t, ceremonyStore, cookies, ceremonyB)

		loaded.AuthState = AuthStateLevel1Password
		require.NoError(t, ceremonyStore.SaveAuthContext(httptest.NewRecorder(), stepReq, loaded))

		savedA, err := ceremonyStore.GetAuthContext(namingRequest(http.MethodGet, cookies, ceremonyA, ""))
		require.NoError(t, err)
		assert.Equal(t, AuthStateLevel1Password, savedA.AuthState, "tab A's save landed")
		storedB, err := ceremonyStore.GetAuthContext(namingRequest(http.MethodGet, cookies, ceremonyB, ""))
		require.NoError(t, err, "the ceremony added meanwhile is kept")
		assert.Equal(t, "client-ceremony-b", storedB.Request().ClientID)
		assert.Equal(t, AuthStateRequiresLevel1, storedB.AuthState, "and tab A's state did not land on it")
	})

	t.Run("ACeremonyPushedOutInBetweenIsNotPutBack", func(t *testing.T) {
		// Five newer sign-ins pushed ceremony A out while its step ran.
		ceremonyStore, _, _ := newRealStore(t)
		cookies, stepReq, loaded := loadedStep(t, ceremonyStore)
		newer := pushOut(t, ceremonyStore, cookies)

		rr := httptest.NewRecorder()
		loaded.AuthState = AuthStateLevel1Password
		err := ceremonyStore.SaveAuthContext(rr, stepReq, loaded)

		require.ErrorIs(t, err, ErrCeremonyReplaced)
		assert.Empty(t, rr.Result().Cookies(), "a step that wrote nothing tells the browser nothing")
		assert.Equal(t, newer, heldIDs(t, ceremonyStore, cookies, append([]string{ceremonyA}, newer...)...),
			"the five newer ceremonies are what the browser session keeps")
	})

	t.Run("NoCeremonyLeftInBetweenIsNotPutBack", func(t *testing.T) {
		ceremonyStore, store, _ := newRealStore(t)
		cookies, stepReq, loaded := loadedStep(t, ceremonyStore)

		// Another request of this browser ended the ceremony, keeping the session.
		other := browserRequest(cookies)
		sess, err := store.Get(other, realStoreSessionName)
		require.NoError(t, err)
		delete(sess.Values, sessionkeys.AuthContexts)
		require.NoError(t, store.Save(other, httptest.NewRecorder(), sess))

		rr := httptest.NewRecorder()
		err = ceremonyStore.SaveAuthContext(rr, stepReq, loaded)

		require.ErrorIs(t, err, ErrCeremonyReplaced)
		assert.Empty(t, rr.Result().Cookies())
		_, err = ceremonyStore.LatestAuthContext(browserRequest(cookies))
		require.ErrorIs(t, err, ErrNoAuthContext, "the ended ceremony stays ended")
		requireSessionDecoded(t, store, browserRequest(cookies))
	})

	t.Run("ASessionGoneInBetweenIsNotRecreated", func(t *testing.T) {
		ceremonyStore, store, backend := newRealStore(t)
		cookies, stepReq, loaded := loadedStep(t, ceremonyStore)

		// Signed out in another tab, rotated away by another request, or expired.
		require.NoError(t, backend.Delete(context.Background(), sessionIdentifier(t, store, cookies[0])))

		rr := httptest.NewRecorder()
		err := ceremonyStore.SaveAuthContext(rr, stepReq, loaded)

		require.ErrorIs(t, err, ErrCeremonyReplaced)
		assert.Empty(t, rr.Result().Cookies())
		_, err = backend.Load(context.Background(), sessionIdentifier(t, store, cookies[0]))
		require.ErrorIs(t, err, sessionstore.ErrNotFound, "the request's own copy is not put back")
	})

	t.Run("AnUnrelatedWriteInBetweenIsKept", func(t *testing.T) {
		// Only the ceremony decides ownership: a write of another value to the same session is not
		// a replaced ceremony, and the step's save applies its change over it rather than putting
		// back the copy it loaded.
		ceremonyStore, store, _ := newRealStore(t)
		cookies, stepReq, loaded := loadedStep(t, ceremonyStore)

		other := browserRequest(cookies)
		sess, err := store.Get(other, realStoreSessionName)
		require.NoError(t, err)
		sess.Values["unrelated"] = "written meanwhile"
		require.NoError(t, store.Save(other, httptest.NewRecorder(), sess))

		loaded.AuthState = AuthStateLevel1Password
		require.NoError(t, ceremonyStore.SaveAuthContext(httptest.NewRecorder(), stepReq, loaded))

		stored, err := store.Get(browserRequest(cookies), realStoreSessionName)
		require.NoError(t, err)
		assert.Equal(t, "written meanwhile", stored.Values["unrelated"])
		authContext, err := ceremonyStore.LatestAuthContext(browserRequest(cookies))
		require.NoError(t, err)
		assert.Equal(t, AuthStateLevel1Password, authContext.AuthState)
	})

	t.Run("TheRequestSeesWhatItStored", func(t *testing.T) {
		// A later read in the same request reads the session as stored, the step's change on the
		// fresh values, not the copy the request began with.
		ceremonyStore, store, _ := newRealStore(t)
		cookies, stepReq, loaded := loadedStep(t, ceremonyStore)

		other := browserRequest(cookies)
		sess, err := store.Get(other, realStoreSessionName)
		require.NoError(t, err)
		sess.Values["unrelated"] = "written meanwhile"
		require.NoError(t, store.Save(other, httptest.NewRecorder(), sess))

		loaded.AuthState = AuthStateLevel1Password
		require.NoError(t, ceremonyStore.SaveAuthContext(httptest.NewRecorder(), stepReq, loaded))

		same, err := store.Get(stepReq, realStoreSessionName)
		require.NoError(t, err)
		assert.Equal(t, "written meanwhile", same.Values["unrelated"])
		authContext, err := ceremonyStore.GetAuthContext(stepReq)
		require.NoError(t, err)
		assert.Equal(t, AuthStateLevel1Password, authContext.AuthState)
	})

	t.Run("ASessionNeverStoredHoldsNoCeremony", func(t *testing.T) {
		ceremonyStore, _, _ := newRealStore(t)
		rr := httptest.NewRecorder()

		err := ceremonyStore.SaveAuthContext(rr, browserRequest(nil), NewAuthContext(Request{CeremonyID: ceremonyA}))

		require.ErrorIs(t, err, ErrCeremonyReplaced, "only /auth/authorize starts a ceremony")
		assert.Empty(t, rr.Result().Cookies(), "no row is created for it, and no cookie names one")
	})

	t.Run("AStoredContextNamingNoCeremonyIsNotOwned", func(t *testing.T) {
		// A context from before #79 carries no ceremony id, and "" is never matched against "",
		// as idMatches refuses it for the same reason.
		ceremonyStore, store, _ := newRealStore(t)
		cookies := seedBrowserSession(t, store, map[string]any{
			sessionkeys.AuthContexts: heldJSON(t, NewAuthContext(Request{ClientID: "test-client"})),
		})
		stepReq := browserRequest(cookies)
		loaded, err := ceremonyStore.LatestAuthContext(stepReq)
		require.NoError(t, err)

		loaded.AuthState = AuthStateLevel1Password
		err = ceremonyStore.SaveAuthContext(httptest.NewRecorder(), stepReq, loaded)

		require.ErrorIs(t, err, ErrCeremonyReplaced)
	})

	t.Run("SessionError", func(t *testing.T) {
		ceremonyStore, store, backend := newRealStore(t)
		cookies := seedBrowserSession(t, store, map[string]any{"unrelated": "value"})
		backend.failLoad = true
		rr := httptest.NewRecorder()

		err := ceremonyStore.SaveAuthContext(rr, browserRequest(cookies), NewAuthContext(Request{CeremonyID: ceremonyA}))

		require.ErrorIs(t, err, errLoadRefused)
		assert.Empty(t, rr.Result().Cookies(), "a session that could not be read is not written")
	})

	t.Run("AFreshReadThatFailsIsNotReplaced", func(t *testing.T) {
		// A backend fault on the step's own fresh read is a fault, the 500 a failed save answers,
		// and not a ceremony the browser replaced.
		ceremonyStore, _, backend := newRealStore(t)
		_, stepReq, loaded := loadedStep(t, ceremonyStore)
		backend.failLoad = true
		rr := httptest.NewRecorder()

		err := ceremonyStore.SaveAuthContext(rr, stepReq, loaded)

		require.ErrorIs(t, err, errLoadRefused)
		require.NotErrorIs(t, err, ErrCeremonyReplaced)
		assert.Empty(t, rr.Result().Cookies())
	})

	t.Run("AContextThatCannotBeEncodedIsNotWritten", func(t *testing.T) {
		ceremonyStore, _, backend := newRealStore(t)
		_, stepReq, loaded := loadedStep(t, ceremonyStore)
		loaded.AuthenticatedAt = unencodableInstant()
		created := backend.created
		rr := httptest.NewRecorder()

		err := ceremonyStore.SaveAuthContext(rr, stepReq, loaded)

		require.Error(t, err)
		require.NotErrorIs(t, err, ErrCeremonyReplaced)
		assert.Empty(t, rr.Result().Cookies())
		assert.Equal(t, created, backend.created)
	})
}

// unencodableInstant is an instant encoding/json refuses, a year past 9999, which is the one way an
// AuthContext fails to encode.
func unencodableInstant() *time.Time {
	instant := time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	return &instant
}

// AddAuthContext is /auth/authorize's save, which starts a ceremony beside the ones the browser
// session holds (#246).
func TestAddAuthContext(t *testing.T) {
	t.Run("StartsACeremonyInABrowserWithNoSession", func(t *testing.T) {
		ceremonyStore, _, _ := newRealStore(t)
		rr := httptest.NewRecorder()

		err := ceremonyStore.AddAuthContext(rr, browserRequest(nil), NewAuthContext(Request{CeremonyID: "c", ClientID: "test-client"}))
		require.NoError(t, err)

		result, err := ceremonyStore.LatestAuthContext(replayThroughJar(t, rr.Result(), nil))
		require.NoError(t, err)
		assert.Equal(t, "test-client", result.Request().ClientID)
	})

	t.Run("KeepsTheCeremoniesTheSessionHolds", func(t *testing.T) {
		ceremonyStore, store, _ := newRealStore(t)
		cookies := seedBrowserSession(t, store, map[string]any{
			sessionkeys.AuthContexts: heldJSON(t, NewAuthContext(Request{CeremonyID: "older", ClientID: "client-a"})),
			"unrelated":              "value",
		})

		err := ceremonyStore.AddAuthContext(httptest.NewRecorder(), browserRequest(cookies),
			NewAuthContext(Request{CeremonyID: "newer", ClientID: "client-b"}))
		require.NoError(t, err)

		result, err := ceremonyStore.LatestAuthContext(browserRequest(cookies))
		require.NoError(t, err)
		assert.Equal(t, "newer", result.Request().CeremonyID)
		assert.Equal(t, "client-b", result.Request().ClientID)
		older, err := ceremonyStore.GetAuthContext(namingRequest(http.MethodGet, cookies, "older", ""))
		require.NoError(t, err, "the ceremony the session held is still held")
		assert.Equal(t, "client-a", older.Request().ClientID)
		sess, err := store.Get(browserRequest(cookies), realStoreSessionName)
		require.NoError(t, err)
		assert.Equal(t, "value", sess.Values["unrelated"], "the session's other values are kept")
	})

	t.Run("ASixthPushesOutTheLeastRecentlyWritten", func(t *testing.T) {
		ceremonyStore, _, _ := newRealStore(t)
		cookies, _, _ := loadedStep(t, ceremonyStore)
		all := []string{ceremonyA, "c2", "c3", "c4", "c5", "c6", "c7"}

		for _, id := range all[1:5] {
			addCeremony(t, ceremonyStore, cookies, id)
		}
		assert.Equal(t, all[:5], heldIDs(t, ceremonyStore, cookies, all...), "a browser holds five")

		addCeremony(t, ceremonyStore, cookies, "c6")
		assert.Equal(t, all[1:6], heldIDs(t, ceremonyStore, cookies, all...), "the sixth pushes out the first")

		addCeremony(t, ceremonyStore, cookies, "c7")
		assert.Equal(t, all[2:7], heldIDs(t, ceremonyStore, cookies, all...), "and the seventh the next")
	})

	t.Run("ASaveMakesItsCeremonyTheMostRecent", func(t *testing.T) {
		// Ceremony A started first but moved last, so the sixth pushes out the second instead.
		ceremonyStore, _, _ := newRealStore(t)
		cookies, stepReq, loaded := loadedStep(t, ceremonyStore)
		all := []string{ceremonyA, "c2", "c3", "c4", "c5", "c6"}
		for _, id := range all[1:5] {
			addCeremony(t, ceremonyStore, cookies, id)
		}

		loaded.AuthState = AuthStateLevel1Password
		require.NoError(t, ceremonyStore.SaveAuthContext(httptest.NewRecorder(), stepReq, loaded))
		latest, err := ceremonyStore.LatestAuthContext(browserRequest(cookies))
		require.NoError(t, err)
		assert.Equal(t, ceremonyA, latest.Request().CeremonyID, "the save made ceremony A the most recently written")

		addCeremony(t, ceremonyStore, cookies, "c6")

		assert.Equal(t, []string{ceremonyA, "c3", "c4", "c5", "c6"}, heldIDs(t, ceremonyStore, cookies, all...))
		latest, err = ceremonyStore.LatestAuthContext(browserRequest(cookies))
		require.NoError(t, err)
		assert.Equal(t, "c6", latest.Request().CeremonyID)
	})

	t.Run("ASessionGoneInBetweenStartsAFreshOne", func(t *testing.T) {
		// Signed out in another tab, or expired, after the request loaded its session: the new
		// ceremony is stored as in a browser holding none, and nothing of the gone session is put back.
		ceremonyStore, store, backend := newRealStore(t)
		cookies := seedBrowserSession(t, store, map[string]any{
			sessionkeys.AuthContexts:      heldJSON(t, NewAuthContext(Request{CeremonyID: "older"})),
			sessionkeys.SessionIdentifier: "signed-out-user-session",
		})
		req := browserRequest(cookies)
		_, err := store.Get(req, realStoreSessionName)
		require.NoError(t, err)
		oldID := sessionIdentifier(t, store, cookies[0])
		require.NoError(t, backend.Delete(context.Background(), oldID))

		rr := httptest.NewRecorder()
		require.NoError(t, ceremonyStore.AddAuthContext(rr, req, NewAuthContext(Request{CeremonyID: "newer", ClientID: "client-b"})))

		fresh := rr.Result().Cookies()
		require.Len(t, fresh, 1)
		assert.NotEqual(t, oldID, sessionIdentifier(t, store, fresh[0]))
		assert.Equal(t, []string{"newer"}, heldIDs(t, ceremonyStore, fresh, "older", "newer"))
		sess, err := store.Get(browserRequest(fresh), realStoreSessionName)
		require.NoError(t, err)
		assert.Nil(t, sess.Values[sessionkeys.SessionIdentifier], "the gone session's values are not put back")
		_, err = backend.Load(context.Background(), oldID)
		require.ErrorIs(t, err, sessionstore.ErrNotFound)
	})

	t.Run("AStepWriteBetweenItsReadAndItsWriteIsKept", func(t *testing.T) {
		// The add is applied to a fresh read and written on condition, so a step of ceremony A that
		// saves between the add's read and its write is kept, as the add itself is.
		backend := &lastAttemptBackend{MemoryBackend: sessiontest.NewMemoryBackend()}
		ceremonyStore, _ := storeOver(t, backend)
		cookies, stepReq, loaded := loadedStep(t, ceremonyStore)
		addReq := browserRequest(cookies)

		backend.beforeConditional = func(string) {
			if backend.comparisons != 1 {
				return
			}
			loaded.AuthState = AuthStateLevel1Password
			require.NoError(t, ceremonyStore.SaveAuthContext(httptest.NewRecorder(), stepReq, loaded))
		}
		added := NewAuthContext(Request{CeremonyID: ceremonyB})
		added.AuthState = AuthStateRequiresLevel1
		require.NoError(t, ceremonyStore.AddAuthContext(httptest.NewRecorder(), addReq, added))

		savedA, err := ceremonyStore.GetAuthContext(namingRequest(http.MethodGet, cookies, ceremonyA, ""))
		require.NoError(t, err)
		assert.Equal(t, AuthStateLevel1Password, savedA.AuthState, "the step's save is not written over")
		latest, err := ceremonyStore.LatestAuthContext(browserRequest(cookies))
		require.NoError(t, err)
		assert.Equal(t, ceremonyB, latest.Request().CeremonyID, "and the add landed after it")
	})

	t.Run("SaveError", func(t *testing.T) {
		ceremonyStore, _, backend := newRealStore(t)
		backend.failCreate = true
		rr := httptest.NewRecorder()

		err := ceremonyStore.AddAuthContext(rr, browserRequest(nil), NewAuthContext(Request{ClientID: "test-client"}))

		require.ErrorIs(t, err, errCreateRefused)
		assert.Empty(t, rr.Result().Cookies(), "no cookie names a row that was never written")
	})

	t.Run("AHeldListThatDoesNotDecodeIsAFault", func(t *testing.T) {
		ceremonyStore, store, _ := newRealStore(t)
		cookies := seedBrowserSession(t, store, map[string]any{sessionkeys.AuthContexts: "invalid json"})
		rr := httptest.NewRecorder()

		err := ceremonyStore.AddAuthContext(rr, browserRequest(cookies), NewAuthContext(Request{CeremonyID: "newer"}))

		require.Error(t, err)
		assert.Empty(t, rr.Result().Cookies())
	})

	t.Run("SessionError", func(t *testing.T) {
		ceremonyStore, store, backend := newRealStore(t)
		cookies := seedBrowserSession(t, store, map[string]any{
			sessionkeys.AuthContexts: heldJSON(t, NewAuthContext(Request{CeremonyID: "older"})),
		})
		backend.failLoad = true
		created := backend.created
		rr := httptest.NewRecorder()

		err := ceremonyStore.AddAuthContext(rr, browserRequest(cookies), NewAuthContext(Request{CeremonyID: "newer"}))

		require.ErrorIs(t, err, errLoadRefused)
		assert.Empty(t, rr.Result().Cookies())
		assert.Equal(t, created, backend.created)
	})

	t.Run("AContextThatCannotBeEncodedIsNotWritten", func(t *testing.T) {
		ceremonyStore, _, backend := newRealStore(t)
		rr := httptest.NewRecorder()

		unencodable := NewAuthContext(Request{CeremonyID: "c"})
		unencodable.AuthenticatedAt = unencodableInstant()
		err := ceremonyStore.AddAuthContext(rr, browserRequest(nil), unencodable)

		require.Error(t, err)
		assert.Empty(t, rr.Result().Cookies())
		assert.Zero(t, backend.created)
	})
}

// The fixtures below back every case in this file, each of which drives a real store over an
// in-memory backend and reads the result back as the browser's next request would. The
// RealStore* subtests of TestClearAuthContext are the ones about the wire: a store's in-memory
// state says nothing about it, which is how seven handlers came to clear the auth context after
// committing the client response, where the header is never sent (#141).
//
// There is no mock store here since #431. Store's port names Regenerate, which the
// generated sessionstore mock does not have, and RegenerateSession's only test used to be the
// no-op a mock produced. A failure is reached through armableBackend instead.
//
// A ServerSideStore over an in-memory backend since #266. Which half of a clear these cases
// observe changed with it, and the change is worth having: under the cookie store the Set-Cookie
// was the only way a deletion reached anything, so a dropped header meant a retained auth
// context. Now the row is written whether or not the header ships, and the ordering matters for
// what the browser is told rather than for what the server believes. See
// RealStoreClearAfterCommitIsDropped, which is where that difference is pinned.
const (
	realStoreSessionName = "test-session"
	realStoreBaseURL     = "https://as.example.com"
	// Where a refused ceremony sends the client, and the commit these cases order against.
	clientRefusalURL = "https://example.com/callback?error=access_denied"
)

// errLoadRefused and errCreateRefused are what armableBackend answers when armed, so a case can
// tell its own failure from any other with errors.Is through the store's wrapping.
var (
	errLoadRefused   = errors.New("the backend refused the read")
	errCreateRefused = errors.New("the backend refused the write")
	errUpdateRefused = errors.New("the backend refused the update")
)

// armableBackend is the in-memory backend with the two operations Store reaches through the
// store made to fail on demand, once a session has been seeded. It is the admin console's
// callback pattern (#427): the shared MemoryBackend injects nothing, and a test that needs one
// failure wraps it in a type of its own.
type armableBackend struct {
	*sessiontest.MemoryBackend
	failLoad   bool
	failCreate bool
	failUpdate bool

	// created counts the rows written, so a case can say no row was created for a browser that
	// held none.
	created int
}

func (b *armableBackend) Load(ctx context.Context, id string) (*sessionstore.Record, error) {
	if b.failLoad {
		return nil, errLoadRefused
	}
	return b.MemoryBackend.Load(ctx, id)
}

func (b *armableBackend) Create(ctx context.Context, id string, data []byte, authenticated bool) (time.Time, error) {
	if b.failCreate {
		return time.Time{}, errCreateRefused
	}
	b.created++
	return b.MemoryBackend.Create(ctx, id, data, authenticated)
}

func (b *armableBackend) Update(ctx context.Context, id string, data []byte, authenticated bool) (time.Time, error) {
	if b.failUpdate {
		return time.Time{}, errUpdateRefused
	}
	return b.MemoryBackend.Update(ctx, id, data, authenticated)
}

func (b *armableBackend) UpdateIfUnchanged(ctx context.Context, id string, expected, data []byte, authenticated bool) (time.Time, error) {
	if b.failUpdate {
		return time.Time{}, errUpdateRefused
	}
	return b.MemoryBackend.UpdateIfUnchanged(ctx, id, expected, data, authenticated)
}

// newRealStore returns the Store, the session store behind it and the backend behind that. The
// store is returned because requireSessionDecoded needs to read a replayed session directly, which
// is the only way to tell a valid cleared session from an unreadable one; the backend so a case can
// arm a failure.
func newRealStore(t *testing.T) (*Store, *sessionstore.ServerSideStore, *armableBackend) {
	t.Helper()
	authKey := []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	encKey := []byte("0123456789abcdef0123456789abcdef")
	backend := &armableBackend{MemoryBackend: sessiontest.NewMemoryBackend()}
	store, err := sessionstore.NewServerSideStore(backend,
		sessionkeys.SessionIdentifier, false, sessionstore.PersistentCookie(sessiontest.KeepEverySignedInSession),
		sessionstore.KeyPair{AuthenticationKey: authKey, EncryptionKey: encKey}, nil)
	if err != nil {
		// The keys are literals above and the derivation cannot fail on them, so this is
		// unreachable. Panicking rather than dropping it keeps it that way.
		panic(err)
	}
	conditional, err := sessionstore.NewConditionalStore(store, backend)
	require.NoError(t, err)

	return NewStore(conditional, realStoreSessionName), store, backend
}

// seedBrowserSession stores values as a browser's session and returns the cookies that name it.
func seedBrowserSession(t *testing.T, store *sessionstore.ServerSideStore, values map[string]any) []*http.Cookie {
	t.Helper()
	req := browserRequest(nil)
	sess, err := store.Get(req, realStoreSessionName)
	require.NoError(t, err)
	for k, v := range values {
		sess.Values[k] = v
	}
	rr := httptest.NewRecorder()
	require.NoError(t, store.Save(req, rr, sess))
	cookies := rr.Result().Cookies()
	require.Len(t, cookies, 1)
	return cookies
}

// browserRequest is a fresh request carrying cookies, as the browser's next request would. A fresh
// one each time, because the store memoises a session on the request it loaded it for.
func browserRequest(cookies []*http.Cookie) *http.Request {
	req := httptest.NewRequest(http.MethodGet, realStoreBaseURL+"/auth/issue", nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	return req
}

// heldJSON is the sign-ins a browser session holds as Store stores them, least recently written
// first.
func heldJSON(t *testing.T, authContexts ...*AuthContext) string {
	t.Helper()
	if len(authContexts) == 0 {
		return "[]"
	}
	held := make([]AuthContext, len(authContexts))
	for i, ac := range authContexts {
		held[i] = *ac
	}
	values := map[string]any{}
	require.NoError(t, putHeld(values, held))
	return values[sessionkeys.AuthContexts].(string)
}

// sessionIdentifier is the identifier a cookie names, which the store alone can read: comparing
// cookie values proves nothing, since every seal draws a fresh nonce.
func sessionIdentifier(t *testing.T, store *sessionstore.ServerSideStore, cookie *http.Cookie) string {
	t.Helper()
	id, err := store.OpenCookie(realStoreSessionName, cookie.Value)
	require.NoError(t, err)
	return id
}

// requireSessionDecoded proves the session the browser holds on req decoded successfully, and must
// accompany every assertion that the auth context is absent.
//
// The store answers a load failure with a fresh empty session: a cookie that will not decode, a
// cookie naming no row, stored data that will not decode. GetAuthContext finds no auth context in
// that session and reports ErrNoAuthContext, which is the same error a genuine clear produces. So
// ErrNoAuthContext alone cannot distinguish "the clear reached the browser and it decoded" from
// "the clearing write reached the browser corrupt", and a regression that emitted malformed
// clearing state would leave the absence cases green. IsNew is false only when the whole load
// succeeded, so it separates the two (#141).
func requireSessionDecoded(t *testing.T, store *sessionstore.ServerSideStore, req *http.Request) {
	t.Helper()
	sess, err := store.Get(req, realStoreSessionName)
	require.NoError(t, err)
	require.False(t, sess.IsNew,
		"the replayed session did not decode, so an absent auth context proves nothing about the clear")
}

// replayThroughJar pushes a committed response through a real net/http/cookiejar and returns a
// fresh request carrying whatever the browser would then hold. extra is what the browser already
// held beforehand, applied first so the response's own Set-Cookie headers land on top of it, as a
// browser would apply them. This is the only view that answers "what does the browser hold", which
// is the question sess.Values cannot answer.
func replayThroughJar(t *testing.T, res *http.Response, extra []*http.Cookie) *http.Request {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(realStoreBaseURL + "/auth/issue")
	if err != nil {
		t.Fatal(err)
	}
	jar.SetCookies(u, extra)
	jar.SetCookies(u, res.Cookies())

	next := httptest.NewRequest(http.MethodGet, realStoreBaseURL+"/auth/issue", nil)
	for _, c := range jar.Cookies(u) {
		next.AddCookie(c)
	}
	return next
}

// multiChunkAuthContext returns a context whose encoded form spans more than one cookie chunk, so
// every case also covers the stale higher chunks that a one-chunk clearing write leaves behind.
// largeAuthContext is a context far bigger than anything the ceremony normally carries: 400
// scope entries, several kilobytes once encoded. Under the store this replaced it spilled across
// several cookies, which is what the RealStore cases used to be built around. It stays large for
// the opposite reason now: one cookie whatever the payload is the property #266 exists to
// establish, and a fixture that fits comfortably would not test it.
func largeAuthContext() *AuthContext {
	long := ""
	for i := 0; i < 400; i++ {
		long += "scope" + string(rune('a'+i%26)) + ":permission "
	}
	ac := NewAuthContext(Request{
		CeremonyID:  "large-ceremony",
		ClientID:    "test-client",
		RedirectURI: "https://example.com/callback",
		State:       "test-state",
	})
	ac.AuthState = AuthStateReadyToIssueCode
	ac.UserID = 123
	ac.Scope = long
	return ac
}

// ClearAuthContext is a step's clear, which ends the ceremony only while the browser session still
// holds it (#579). The cases mirror TestSaveAuthContext's: the step loads ceremony A, another
// request of the same browser writes in between, and the step clears.
func TestClearAuthContext(t *testing.T) {
	t.Run("ClearsTheCeremonyTheSessionHolds", func(t *testing.T) {
		ceremonyStore, store, _ := newRealStore(t)
		cookies, stepReq, _ := loadedStep(t, ceremonyStore)

		err := ceremonyStore.ClearAuthContext(httptest.NewRecorder(), stepReq, ceremonyA)
		require.NoError(t, err)

		// The row the browser's cookie names is the one the clear emptied.
		_, err = ceremonyStore.LatestAuthContext(browserRequest(cookies))
		require.ErrorIs(t, err, ErrNoAuthContext)
		requireSessionDecoded(t, store, browserRequest(cookies))
	})

	t.Run("AnotherCeremonyAddedInBetweenIsNotCleared", func(t *testing.T) {
		// The issue's interleaving at an error answer or at issuance: tab A's step has loaded
		// ceremony A, tab B's /auth/authorize adds ceremony B, and tab A's step ends its own alone.
		ceremonyStore, _, _ := newRealStore(t)
		cookies, stepReq, _ := loadedStep(t, ceremonyStore)
		addCeremony(t, ceremonyStore, cookies, ceremonyB)

		require.NoError(t, ceremonyStore.ClearAuthContext(httptest.NewRecorder(), stepReq, ceremonyA))

		assert.Equal(t, []string{ceremonyB}, heldIDs(t, ceremonyStore, cookies, ceremonyA, ceremonyB))
		stored, err := ceremonyStore.LatestAuthContext(browserRequest(cookies))
		require.NoError(t, err)
		assert.Equal(t, "client-ceremony-b", stored.Request().ClientID)
	})

	t.Run("ACeremonyPushedOutInBetweenWritesNothing", func(t *testing.T) {
		ceremonyStore, _, _ := newRealStore(t)
		cookies, stepReq, _ := loadedStep(t, ceremonyStore)
		newer := pushOut(t, ceremonyStore, cookies)

		rr := httptest.NewRecorder()
		err := ceremonyStore.ClearAuthContext(rr, stepReq, ceremonyA)

		require.ErrorIs(t, err, ErrCeremonyReplaced)
		assert.Empty(t, rr.Result().Cookies(), "a clear that wrote nothing tells the browser nothing")
		assert.Equal(t, newer, heldIDs(t, ceremonyStore, cookies, newer...))
	})

	t.Run("NoCeremonyLeftInBetweenWritesNothing", func(t *testing.T) {
		ceremonyStore, store, _ := newRealStore(t)
		cookies, stepReq, _ := loadedStep(t, ceremonyStore)

		other := browserRequest(cookies)
		sess, err := store.Get(other, realStoreSessionName)
		require.NoError(t, err)
		delete(sess.Values, sessionkeys.AuthContexts)
		sess.Values["unrelated"] = "written meanwhile"
		require.NoError(t, store.Save(other, httptest.NewRecorder(), sess))

		rr := httptest.NewRecorder()
		err = ceremonyStore.ClearAuthContext(rr, stepReq, ceremonyA)

		require.ErrorIs(t, err, ErrCeremonyReplaced)
		assert.Empty(t, rr.Result().Cookies())
		stored, err := store.Get(browserRequest(cookies), realStoreSessionName)
		require.NoError(t, err)
		assert.Equal(t, "written meanwhile", stored.Values["unrelated"])
	})

	t.Run("ASessionGoneInBetweenIsNotRecreated", func(t *testing.T) {
		ceremonyStore, store, backend := newRealStore(t)
		cookies, stepReq, _ := loadedStep(t, ceremonyStore)
		createdBefore := backend.created

		require.NoError(t, backend.Delete(context.Background(), sessionIdentifier(t, store, cookies[0])))

		rr := httptest.NewRecorder()
		err := ceremonyStore.ClearAuthContext(rr, stepReq, ceremonyA)

		require.ErrorIs(t, err, ErrCeremonyReplaced)
		assert.Empty(t, rr.Result().Cookies())
		assert.Equal(t, createdBefore, backend.created, "no row is written in place of the one that is gone")
		_, err = backend.Load(context.Background(), sessionIdentifier(t, store, cookies[0]))
		require.ErrorIs(t, err, sessionstore.ErrNotFound)
	})

	t.Run("ASessionNeverStoredWritesNothing", func(t *testing.T) {
		// A browser that holds no session holds no ceremony, so there is nothing of this step's to
		// clear and nothing is created to clear it in.
		ceremonyStore, _, backend := newRealStore(t)
		rr := httptest.NewRecorder()

		err := ceremonyStore.ClearAuthContext(rr, browserRequest(nil), ceremonyA)

		require.ErrorIs(t, err, ErrCeremonyReplaced)
		assert.Empty(t, rr.Result().Cookies(), "no cookie names a session")
		assert.Zero(t, backend.created, "no row is created")
	})

	t.Run("AnUnrelatedWriteInBetweenIsKept", func(t *testing.T) {
		ceremonyStore, store, _ := newRealStore(t)
		cookies, stepReq, _ := loadedStep(t, ceremonyStore)

		other := browserRequest(cookies)
		sess, err := store.Get(other, realStoreSessionName)
		require.NoError(t, err)
		sess.Values["unrelated"] = "written meanwhile"
		require.NoError(t, store.Save(other, httptest.NewRecorder(), sess))

		require.NoError(t, ceremonyStore.ClearAuthContext(httptest.NewRecorder(), stepReq, ceremonyA))

		stored, err := store.Get(browserRequest(cookies), realStoreSessionName)
		require.NoError(t, err)
		assert.Equal(t, "written meanwhile", stored.Values["unrelated"])
		_, err = ceremonyStore.LatestAuthContext(browserRequest(cookies))
		require.ErrorIs(t, err, ErrNoAuthContext)
	})

	t.Run("SessionError", func(t *testing.T) {
		ceremonyStore, store, backend := newRealStore(t)
		cookies := seedBrowserSession(t, store, map[string]any{
			sessionkeys.AuthContexts: heldJSON(t, NewAuthContext(Request{CeremonyID: ceremonyA, ClientID: "test-client"})),
		})
		backend.failLoad = true
		rr := httptest.NewRecorder()

		err := ceremonyStore.ClearAuthContext(rr, browserRequest(cookies), ceremonyA)

		require.ErrorIs(t, err, errLoadRefused)
		require.NotErrorIs(t, err, ErrCeremonyReplaced)
		assert.Empty(t, rr.Result().Cookies())
	})

	t.Run("SaveError", func(t *testing.T) {
		// A write the backend refuses is a fault, the 500 a failed clear answers, and not a
		// ceremony the browser replaced.
		ceremonyStore, _, backend := newRealStore(t)
		_, stepReq, _ := loadedStep(t, ceremonyStore)
		backend.failUpdate = true
		rr := httptest.NewRecorder()

		err := ceremonyStore.ClearAuthContext(rr, stepReq, ceremonyA)

		require.ErrorIs(t, err, errUpdateRefused)
		require.NotErrorIs(t, err, ErrCeremonyReplaced)
		assert.Empty(t, rr.Result().Cookies())
	})

	t.Run("RealStoreClearBeforeCommitReachesBrowser", func(t *testing.T) {
		ceremonyStore, store, _ := newRealStore(t)

		seedReq := httptest.NewRequest(http.MethodGet, realStoreBaseURL+"/auth/issue", nil)
		seedRR := httptest.NewRecorder()
		err := ceremonyStore.AddAuthContext(seedRR, seedReq, largeAuthContext())
		require.NoError(t, err)

		seedRes := seedRR.Result()
		// Exactly one cookie, for a context of several kilobytes. That is the whole of #266 in
		// one assertion, and it is the inverse of what this line used to say: the store this
		// replaced answered the same fixture with a master cookie plus at least two chunks.
		assert.Len(t, seedRes.Cookies(), 1)

		browserReq := replayThroughJar(t, seedRes, nil)

		rr := httptest.NewRecorder()
		err = ceremonyStore.ClearAuthContext(rr, browserReq, largeAuthContext().Request().CeremonyID)
		require.NoError(t, err)
		http.Redirect(rr, browserReq, clientRefusalURL, http.StatusFound)

		res := rr.Result()
		// A response carrying no cookies at all would satisfy the jar assertion below for entirely
		// the wrong reason, so pin that the clear did write something.
		assert.NotEmpty(t, res.Cookies())

		replayed := replayThroughJar(t, res, seedRes.Cookies())
		_, err = ceremonyStore.LatestAuthContext(replayed)
		require.ErrorIs(t, err, ErrNoAuthContext)
		requireSessionDecoded(t, store, replayed)
	})

	t.Run("RealStoreClearAfterCommitIsDropped", func(t *testing.T) {
		// This case asserts the defect, and it is expected to keep passing once the handler sites
		// are reordered, because it drives the Store directly and no handler. It is what makes
		// the other three cases mean something: delete it as obsolete and nothing is left recording
		// why the ordering is load-bearing rather than a matter of style (#141).
		//
		// What the dropped response costs changed with #266, and this is the only place it is
		// recorded. Under the cookie store the Set-Cookie was the entire clear, so a committed
		// response meant the browser kept a working auth context. The clear now writes a row
		// first, and that write lands whether or not the header ships, so the context is gone
		// server-side even here. The ordering still matters, for the cookie rather than for the
		// context, and the failure it causes is now a user losing a ceremony rather than a
		// refused ceremony staying usable, which is the safe direction to fail in.
		ceremonyStore, store, _ := newRealStore(t)

		seedReq := httptest.NewRequest(http.MethodGet, realStoreBaseURL+"/auth/issue", nil)
		seedRR := httptest.NewRecorder()
		err := ceremonyStore.AddAuthContext(seedRR, seedReq, largeAuthContext())
		require.NoError(t, err)

		seedRes := seedRR.Result()
		browserReq := replayThroughJar(t, seedRes, nil)

		rr := httptest.NewRecorder()
		http.Redirect(rr, browserReq, clientRefusalURL, http.StatusFound)
		err = ceremonyStore.ClearAuthContext(rr, browserReq, largeAuthContext().Request().CeremonyID)
		require.NoError(t, err)

		res := rr.Result()
		// The clear succeeded and its Set-Cookie header is in the live header map, but the
		// response was committed before it was written, so it does not reach the wire.
		assert.Empty(t, res.Cookies())

		// The browser therefore still holds the cookie it was seeded with. It names the row the
		// clear emptied, so the auth context is gone anyway.
		replayed := replayThroughJar(t, res, seedRes.Cookies())
		_, err = ceremonyStore.LatestAuthContext(replayed)
		require.ErrorIs(t, err, ErrNoAuthContext)
		// And the session still loads, which is what separates "the clear landed" from "the
		// browser is holding something unreadable".
		requireSessionDecoded(t, store, replayed)
	})
}

// RegenerateSession is what the auth server's handlers call at a privilege change. It drives the real
// store and reads the outcome back through the cookies a browser would hold (#266, #431). Since #579
// it rotates only while the browser session still holds the ceremony the step loaded, building the
// new row from the session as it is stored now, and the cases after the first three are about that:
// the step loads ceremony A, another request of the same browser writes in between, and the step
// rotates.
func TestRegenerateSession(t *testing.T) {
	t.Run("Rotates", func(t *testing.T) {
		ceremonyStore, store, _ := newRealStore(t)
		cookies, stepReq, _ := loadedStep(t, ceremonyStore)
		rr := httptest.NewRecorder()

		require.NoError(t, ceremonyStore.RegenerateSession(rr, stepReq, ceremonyA, userA))

		rotated := rr.Result().Cookies()
		require.Len(t, rotated, 1, "the browser is told the new identifier, once")
		assert.NotEqual(t, sessionIdentifier(t, store, cookies[0]), sessionIdentifier(t, store, rotated[0]),
			"the new cookie names a different identifier")

		authContext, err := ceremonyStore.LatestAuthContext(browserRequest(rotated))
		require.NoError(t, err, "the session's contents survive the rotation")
		assert.Equal(t, ceremonyA, authContext.Request().CeremonyID)
		assert.Equal(t, "client-a", authContext.Request().ClientID)

		old, err := store.Get(browserRequest(cookies), realStoreSessionName)
		require.NoError(t, err)
		assert.True(t, old.IsNew, "the identifier the browser brought names nothing any more")
	})

	t.Run("LoadFails", func(t *testing.T) {
		ceremonyStore, _, backend := newRealStore(t)
		_, stepReq, _ := loadedStep(t, ceremonyStore)
		backend.failLoad = true
		rr := httptest.NewRecorder()

		err := ceremonyStore.RegenerateSession(rr, stepReq, ceremonyA, userA)

		require.ErrorIs(t, err, errLoadRefused)
		require.NotErrorIs(t, err, ErrCeremonyReplaced, "a backend fault is not a ceremony the browser replaced")
		assert.Empty(t, rr.Result().Cookies(), "no cookie is written")
	})

	t.Run("CreateFails", func(t *testing.T) {
		ceremonyStore, _, backend := newRealStore(t)
		cookies, stepReq, _ := loadedStep(t, ceremonyStore)
		backend.failCreate = true
		rr := httptest.NewRecorder()

		err := ceremonyStore.RegenerateSession(rr, stepReq, ceremonyA, userA)

		require.ErrorIs(t, err, errCreateRefused)
		assert.Empty(t, rr.Result().Cookies(), "no cookie is written")

		backend.failCreate = false
		authContext, err := ceremonyStore.LatestAuthContext(browserRequest(cookies))
		require.NoError(t, err, "the old session is intact: nothing was deleted before the new row existed")
		assert.Equal(t, ceremonyA, authContext.Request().CeremonyID)
	})

	t.Run("AnotherCeremonyAddedInBetweenGoesWithIt", func(t *testing.T) {
		// The issue's interleaving at a rotation: tab A's password step has loaded ceremony A, tab
		// B's /auth/authorize adds ceremony B, and tab A rotates. The new row is built from the
		// session as it is stored now, so it carries both, and B's next step finds it.
		ceremonyStore, _, _ := newRealStore(t)
		cookies, stepReq, _ := loadedStep(t, ceremonyStore)
		addCeremony(t, ceremonyStore, cookies, ceremonyB)

		rr := httptest.NewRecorder()
		require.NoError(t, ceremonyStore.RegenerateSession(rr, stepReq, ceremonyA, userA))

		rotated := rr.Result().Cookies()
		require.Len(t, rotated, 1)
		assert.Equal(t, []string{ceremonyA, ceremonyB}, heldIDs(t, ceremonyStore, rotated, ceremonyA, ceremonyB))
		latest, err := ceremonyStore.LatestAuthContext(browserRequest(rotated))
		require.NoError(t, err)
		assert.Equal(t, ceremonyB, latest.Request().CeremonyID, "a rotation writes no ceremony, so it moves none")
	})

	t.Run("ACeremonyPushedOutInBetweenIsNotPutBack", func(t *testing.T) {
		// A rotation from the request's own copy would write ceremony A under the new identifier
		// and delete the row holding the five newer ones.
		ceremonyStore, _, backend := newRealStore(t)
		cookies, stepReq, _ := loadedStep(t, ceremonyStore)
		newer := pushOut(t, ceremonyStore, cookies)
		created := backend.created

		rr := httptest.NewRecorder()
		err := ceremonyStore.RegenerateSession(rr, stepReq, ceremonyA, userA)

		require.ErrorIs(t, err, ErrCeremonyReplaced)
		assert.Empty(t, rr.Result().Cookies(), "a step that rotated nothing tells the browser nothing")
		assert.Equal(t, created, backend.created, "no row is written under a new identifier")
		assert.Equal(t, newer, heldIDs(t, ceremonyStore, cookies, append([]string{ceremonyA}, newer...)...),
			"the browser's identifier still names its session, with the newer ceremonies")
	})

	t.Run("NoCeremonyLeftInBetweenIsNotPutBack", func(t *testing.T) {
		ceremonyStore, store, _ := newRealStore(t)
		cookies, stepReq, _ := loadedStep(t, ceremonyStore)

		other := browserRequest(cookies)
		sess, err := store.Get(other, realStoreSessionName)
		require.NoError(t, err)
		delete(sess.Values, sessionkeys.AuthContexts)
		require.NoError(t, store.Save(other, httptest.NewRecorder(), sess))

		rr := httptest.NewRecorder()
		err = ceremonyStore.RegenerateSession(rr, stepReq, ceremonyA, userA)

		require.ErrorIs(t, err, ErrCeremonyReplaced)
		assert.Empty(t, rr.Result().Cookies())
		_, err = ceremonyStore.LatestAuthContext(browserRequest(cookies))
		require.ErrorIs(t, err, ErrNoAuthContext, "the ended ceremony stays ended")
		requireSessionDecoded(t, store, browserRequest(cookies))
	})

	t.Run("ASessionGoneInBetweenIsNotRecreated", func(t *testing.T) {
		// Signed out in another tab, rotated away by another request of this browser, or expired.
		// A rotation used to re-create the session from the request's own copy under a new name,
		// which is what would let a stalled step end a newer ceremony that had passed its own
		// rotation meanwhile (#579 decision 3).
		ceremonyStore, store, backend := newRealStore(t)
		cookies, stepReq, _ := loadedStep(t, ceremonyStore)
		require.NoError(t, backend.Delete(context.Background(), sessionIdentifier(t, store, cookies[0])))
		created := backend.created

		rr := httptest.NewRecorder()
		err := ceremonyStore.RegenerateSession(rr, stepReq, ceremonyA, userA)

		require.ErrorIs(t, err, ErrCeremonyReplaced)
		assert.Empty(t, rr.Result().Cookies())
		assert.Equal(t, created, backend.created, "the request's own copy is not put back under a new name")
	})

	t.Run("ASessionNeverStoredHoldsNoCeremony", func(t *testing.T) {
		ceremonyStore, _, backend := newRealStore(t)
		rr := httptest.NewRecorder()

		err := ceremonyStore.RegenerateSession(rr, browserRequest(nil), ceremonyA, userA)

		require.ErrorIs(t, err, ErrCeremonyReplaced)
		assert.Empty(t, rr.Result().Cookies())
		assert.Zero(t, backend.created, "no row is created for a ceremony the browser does not hold")
	})

	t.Run("AnUnrelatedWriteInBetweenIsKept", func(t *testing.T) {
		// The new row is built from the session as it is stored now, not from the copy the request
		// began with, so a value another request wrote meanwhile goes with it.
		ceremonyStore, store, _ := newRealStore(t)
		cookies, stepReq, _ := loadedStep(t, ceremonyStore)

		other := browserRequest(cookies)
		sess, err := store.Get(other, realStoreSessionName)
		require.NoError(t, err)
		sess.Values["unrelated"] = "written meanwhile"
		require.NoError(t, store.Save(other, httptest.NewRecorder(), sess))

		rr := httptest.NewRecorder()
		require.NoError(t, ceremonyStore.RegenerateSession(rr, stepReq, ceremonyA, userA))

		rotated := rr.Result().Cookies()
		require.Len(t, rotated, 1)
		stored, err := store.Get(browserRequest(rotated), realStoreSessionName)
		require.NoError(t, err)
		assert.Equal(t, "written meanwhile", stored.Values["unrelated"])

		// The request's own session is the rotated one, so the step's save after it lands there.
		authContext, err := ceremonyStore.GetAuthContext(stepReq)
		require.NoError(t, err)
		authContext.AuthState = AuthStateLevel1PasswordCompleted
		require.NoError(t, ceremonyStore.SaveAuthContext(httptest.NewRecorder(), stepReq, authContext))
		saved, err := ceremonyStore.LatestAuthContext(browserRequest(rotated))
		require.NoError(t, err)
		assert.Equal(t, AuthStateLevel1PasswordCompleted, saved.AuthState)
	})

	t.Run("SessionError", func(t *testing.T) {
		ceremonyStore, store, backend := newRealStore(t)
		cookies := seedBrowserSession(t, store, map[string]any{
			sessionkeys.AuthContexts: heldJSON(t, NewAuthContext(Request{CeremonyID: ceremonyA})),
		})
		backend.failLoad = true
		created := backend.created
		rr := httptest.NewRecorder()

		err := ceremonyStore.RegenerateSession(rr, browserRequest(cookies), ceremonyA, userA)

		require.ErrorIs(t, err, errLoadRefused)
		require.NotErrorIs(t, err, ErrCeremonyReplaced)
		assert.Empty(t, rr.Result().Cookies())
		assert.Equal(t, created, backend.created)
	})
}

// ConfirmCeremony is /auth/completed's create arm asking, before it ends or creates anything, whether
// the browser session still holds its ceremony (#579 decision 4). It reads the session afresh and
// writes nothing either way.
func TestConfirmCeremony(t *testing.T) {
	t.Run("AnswersNilWhileTheSessionHoldsItsCeremony", func(t *testing.T) {
		ceremonyStore, store, backend := newRealStore(t)
		cookies, stepReq, _ := loadedStep(t, ceremonyStore)
		stored, err := backend.Load(context.Background(), sessionIdentifier(t, store, cookies[0]))
		require.NoError(t, err)
		before := append([]byte(nil), stored.Data...)
		created := backend.created
		rr := httptest.NewRecorder()

		require.NoError(t, ceremonyStore.ConfirmCeremony(rr, stepReq, ceremonyA))

		assert.Empty(t, rr.Result().Cookies(), "a confirmation writes nothing")
		assert.Equal(t, created, backend.created)
		after, err := backend.Load(context.Background(), sessionIdentifier(t, store, cookies[0]))
		require.NoError(t, err)
		assert.Equal(t, before, after.Data, "the stored session is untouched")
	})

	t.Run("AnotherCeremonyAddedInBetween", func(t *testing.T) {
		ceremonyStore, _, _ := newRealStore(t)
		cookies, stepReq, _ := loadedStep(t, ceremonyStore)
		addCeremony(t, ceremonyStore, cookies, ceremonyB)
		rr := httptest.NewRecorder()

		require.NoError(t, ceremonyStore.ConfirmCeremony(rr, stepReq, ceremonyA))
		assert.Empty(t, rr.Result().Cookies())
	})

	t.Run("ACeremonyPushedOutInBetween", func(t *testing.T) {
		// Read afresh: the request's own copy still holds ceremony A.
		ceremonyStore, _, _ := newRealStore(t)
		cookies, stepReq, _ := loadedStep(t, ceremonyStore)
		newer := pushOut(t, ceremonyStore, cookies)
		rr := httptest.NewRecorder()

		err := ceremonyStore.ConfirmCeremony(rr, stepReq, ceremonyA)

		require.ErrorIs(t, err, ErrCeremonyReplaced)
		assert.Empty(t, rr.Result().Cookies())
		assert.Equal(t, newer, heldIDs(t, ceremonyStore, cookies, newer...))
	})

	t.Run("ASessionGoneInBetween", func(t *testing.T) {
		ceremonyStore, store, backend := newRealStore(t)
		cookies, stepReq, _ := loadedStep(t, ceremonyStore)
		require.NoError(t, backend.Delete(context.Background(), sessionIdentifier(t, store, cookies[0])))
		rr := httptest.NewRecorder()

		err := ceremonyStore.ConfirmCeremony(rr, stepReq, ceremonyA)

		require.ErrorIs(t, err, ErrCeremonyReplaced)
		assert.Empty(t, rr.Result().Cookies())
	})

	t.Run("ASessionNeverStoredHoldsNoCeremony", func(t *testing.T) {
		ceremonyStore, _, backend := newRealStore(t)
		rr := httptest.NewRecorder()

		err := ceremonyStore.ConfirmCeremony(rr, browserRequest(nil), ceremonyA)

		require.ErrorIs(t, err, ErrCeremonyReplaced)
		assert.Empty(t, rr.Result().Cookies())
		assert.Zero(t, backend.created)
	})

	t.Run("AFreshReadThatFailsIsNotReplaced", func(t *testing.T) {
		ceremonyStore, _, backend := newRealStore(t)
		_, stepReq, _ := loadedStep(t, ceremonyStore)
		backend.failLoad = true

		err := ceremonyStore.ConfirmCeremony(httptest.NewRecorder(), stepReq, ceremonyA)

		require.ErrorIs(t, err, errLoadRefused)
		require.NotErrorIs(t, err, ErrCeremonyReplaced)
	})

	t.Run("SessionError", func(t *testing.T) {
		ceremonyStore, store, backend := newRealStore(t)
		cookies := seedBrowserSession(t, store, map[string]any{
			sessionkeys.AuthContexts: heldJSON(t, NewAuthContext(Request{CeremonyID: ceremonyA})),
		})
		backend.failLoad = true
		rr := httptest.NewRecorder()

		err := ceremonyStore.ConfirmCeremony(rr, browserRequest(cookies), ceremonyA)

		require.ErrorIs(t, err, errLoadRefused)
		require.NotErrorIs(t, err, ErrCeremonyReplaced)
		assert.Empty(t, rr.Result().Cookies())
	})
}

// lastAttemptBackend is the in-memory backend with a turn for the test before every conditional
// comparison, which is where another request of the browser can land between a step's fresh read
// and its write. It records the rows it creates, so a case can say every losing rotation's row is
// gone.
type lastAttemptBackend struct {
	*sessiontest.MemoryBackend
	beforeConditional func(id string)
	comparisons       int
	createdIDs        []string
}

func (b *lastAttemptBackend) Create(ctx context.Context, id string, data []byte, authenticated bool) (time.Time, error) {
	b.createdIDs = append(b.createdIDs, id)
	return b.MemoryBackend.Create(ctx, id, data, authenticated)
}

func (b *lastAttemptBackend) UpdateIfUnchanged(ctx context.Context, id string, expected, data []byte, authenticated bool) (time.Time, error) {
	b.comparisons++
	b.beforeConditional(id)
	return b.MemoryBackend.UpdateIfUnchanged(ctx, id, expected, data, authenticated)
}

func (b *lastAttemptBackend) DeleteIfUnchanged(ctx context.Context, id string, expected []byte) error {
	b.comparisons++
	b.beforeConditional(id)
	return b.MemoryBackend.DeleteIfUnchanged(ctx, id, expected)
}

// storeOver is the Store as the auth server builds it, over backend.
func storeOver(t *testing.T, backend sessionstore.ConditionalBackend) (*Store, *sessionstore.ServerSideStore) {
	t.Helper()
	store, err := sessionstore.NewServerSideStore(backend, sessionkeys.SessionIdentifier, false,
		sessionstore.PersistentCookie(sessiontest.KeepEverySignedInSession), sessionstore.KeyPair{
			AuthenticationKey: []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
			EncryptionKey:     []byte("0123456789abcdef0123456789abcdef"),
		}, nil)
	require.NoError(t, err)
	conditional, err := sessionstore.NewConditionalStore(store, backend)
	require.NoError(t, err)
	return NewStore(conditional, realStoreSessionName), store
}

// A step's save, clear and rotation answer a replaced ceremony the same whichever comparison the
// replacement wins: here the first two lose to unrelated writes of the same browser and the third
// to another ceremony, to none, or to the row's removal. The answer is ErrCeremonyReplaced, not the
// fault that losing every attempt to unrelated writes is, so the step answers the "no longer
// active" page and sends nothing to the client (#579 decision 2).
func TestStepWrites_ReplacedAtTheLastAttemptAnswerReplaced(t *testing.T) {
	const lastAttempt = 3
	for _, operation := range []string{"save", "clear", "rotate"} {
		for _, replacement := range []string{"another ceremony", "no ceremony", "the row removed"} {
			t.Run(operation+" finding "+replacement, func(t *testing.T) {
				backend := &lastAttemptBackend{MemoryBackend: sessiontest.NewMemoryBackend()}
				ceremonyStore, store := storeOver(t, backend)
				cookies, stepReq, loaded := loadedStep(t, ceremonyStore)
				oldID := sessionIdentifier(t, store, cookies[0])

				backend.beforeConditional = func(id string) {
					if backend.comparisons == lastAttempt && replacement == "the row removed" {
						require.NoError(t, backend.Delete(context.Background(), id))
						return
					}
					other := browserRequest(cookies)
					sess, getErr := store.Get(other, realStoreSessionName)
					require.NoError(t, getErr)
					switch {
					case backend.comparisons < lastAttempt:
						sess.Values["unrelated"] = backend.comparisons
					case replacement == "another ceremony":
						otherCeremony := NewAuthContext(Request{CeremonyID: ceremonyB})
						otherCeremony.AuthState = AuthStateRequiresLevel1
						sess.Values[sessionkeys.AuthContexts] = heldJSON(t, otherCeremony)
					default:
						delete(sess.Values, sessionkeys.AuthContexts)
					}
					require.NoError(t, store.Save(other, httptest.NewRecorder(), sess))
				}

				rr := httptest.NewRecorder()
				var err error
				switch operation {
				case "save":
					loaded.AuthState = AuthStateLevel1Password
					err = ceremonyStore.SaveAuthContext(rr, stepReq, loaded)
				case "clear":
					err = ceremonyStore.ClearAuthContext(rr, stepReq, ceremonyA)
				case "rotate":
					err = ceremonyStore.RegenerateSession(rr, stepReq, ceremonyA, userA)
				}

				require.ErrorIs(t, err, ErrCeremonyReplaced)
				assert.Equal(t, lastAttempt, backend.comparisons)
				assert.Empty(t, rr.Result().Cookies(), "a step that wrote nothing tells the browser nothing")
				for _, id := range backend.createdIDs[1:] {
					_, loadErr := backend.Load(context.Background(), id)
					require.ErrorIs(t, loadErr, sessionstore.ErrNotFound, "every losing rotation's row is removed")
				}
				switch replacement {
				case "the row removed":
					_, loadErr := backend.Load(context.Background(), oldID)
					require.ErrorIs(t, loadErr, sessionstore.ErrNotFound, "a gone session is not put back")
				case "another ceremony":
					stored, loadErr := ceremonyStore.LatestAuthContext(browserRequest(cookies))
					require.NoError(t, loadErr)
					assert.Equal(t, ceremonyB, stored.Request().CeremonyID, "the newer ceremony is what the browser session keeps")
				default:
					_, loadErr := ceremonyStore.LatestAuthContext(browserRequest(cookies))
					require.ErrorIs(t, loadErr, ErrNoAuthContext)
					requireSessionDecoded(t, store, browserRequest(cookies))
				}
			})
		}
	}
}

// TakeRecoveryCodes takes the set of recovery codes off the ceremony as the browser session stores it
// now, in one conditional write, and answers the set that write took (#257 decision 14). Each case
// stores ceremony A holding a set, and has one or two requests that loaded it take the set: what the
// take answers, and what the session then holds, is the whole of the rule.
func TestTakeRecoveryCodes(t *testing.T) {
	set := []string{"7kq2-m9xh-4trw-b3np-j6vd-egac", "0123-4567-89ab-cdef-ghjk-mnpq"}

	// holdingSet stores ceremony A, at the codes step, holding the set, with ceremony B written after
	// it, and answers the cookies and a request of ceremony A's step that has loaded it.
	holdingSet := func(t *testing.T, ceremonyStore *Store) ([]*http.Cookie, *http.Request) {
		t.Helper()
		seedRR := httptest.NewRecorder()
		ac := NewAuthContext(Request{CeremonyID: ceremonyA, ClientID: "client-a"})
		ac.UserID = userA
		ac.AuthState = AuthStateLevel2RecoveryCodes
		ac.AuthMethods = "pwd otp"
		ac.RecoveryCodes = set
		require.NoError(t, ceremonyStore.AddAuthContext(seedRR, browserRequest(nil), ac))
		cookies := seedRR.Result().Cookies()
		require.Len(t, cookies, 1)
		addCeremony(t, ceremonyStore, cookies, ceremonyB)

		stepReq := namingRequest(http.MethodGet, cookies, ceremonyA, "")
		loaded, err := ceremonyStore.GetAuthContext(stepReq)
		require.NoError(t, err)
		require.Equal(t, set, loaded.RecoveryCodes)
		return cookies, stepReq
	}

	t.Run("TakesTheSetAndChangesNothingElse", func(t *testing.T) {
		ceremonyStore, _, _ := newRealStore(t)
		cookies, stepReq := holdingSet(t, ceremonyStore)

		rr := httptest.NewRecorder()
		taken, err := ceremonyStore.TakeRecoveryCodes(rr, stepReq, ceremonyA)

		require.NoError(t, err)
		assert.Equal(t, set, taken)
		assert.NotEmpty(t, rr.Result().Cookies(), "the write names the session, as a step's save does")
		stored, err := ceremonyStore.LatestAuthContext(browserRequest(cookies))
		require.NoError(t, err)
		assert.Equal(t, ceremonyA, stored.Request().CeremonyID, "the ceremony becomes the most recently written")
		assert.Empty(t, stored.RecoveryCodes)
		assert.Equal(t, AuthStateLevel2RecoveryCodes, stored.AuthState)
		assert.Equal(t, "pwd otp", stored.AuthMethods)
		assert.Equal(t, userA, stored.UserID)
		storedB, err := ceremonyStore.GetAuthContext(namingRequest(http.MethodGet, cookies, ceremonyB, ""))
		require.NoError(t, err, "the other ceremony is kept")
		assert.Equal(t, "client-ceremony-b", storedB.Request().ClientID)
	})

	t.Run("ASecondRequestThatLoadedTheSetTakesNone", func(t *testing.T) {
		// Two loads of the page read ceremony A while it held the set; the first one's take lands.
		ceremonyStore, _, _ := newRealStore(t)
		cookies, firstReq := holdingSet(t, ceremonyStore)
		secondReq := namingRequest(http.MethodGet, cookies, ceremonyA, "")
		loaded, err := ceremonyStore.GetAuthContext(secondReq)
		require.NoError(t, err)
		require.Equal(t, set, loaded.RecoveryCodes, "the second request loaded the set too")

		first, err := ceremonyStore.TakeRecoveryCodes(httptest.NewRecorder(), firstReq, ceremonyA)
		require.NoError(t, err)
		require.Equal(t, set, first)

		rr := httptest.NewRecorder()
		second, err := ceremonyStore.TakeRecoveryCodes(rr, secondReq, ceremonyA)

		require.NoError(t, err)
		assert.Empty(t, second, "the set is taken once")
		assert.Empty(t, rr.Result().Cookies(), "a take that took nothing writes nothing")
	})

	t.Run("ACeremonyNoLongerHeldIsReplaced", func(t *testing.T) {
		ceremonyStore, _, _ := newRealStore(t)
		cookies, stepReq := holdingSet(t, ceremonyStore)
		require.NoError(t, ceremonyStore.ClearAuthContext(httptest.NewRecorder(), browserRequest(cookies), ceremonyA))

		rr := httptest.NewRecorder()
		taken, err := ceremonyStore.TakeRecoveryCodes(rr, stepReq, ceremonyA)

		require.ErrorIs(t, err, ErrCeremonyReplaced)
		assert.Empty(t, taken)
		assert.Empty(t, rr.Result().Cookies())
	})

	t.Run("ASessionGoneIsReplacedAndNotRecreated", func(t *testing.T) {
		ceremonyStore, store, backend := newRealStore(t)
		cookies, stepReq := holdingSet(t, ceremonyStore)
		id := sessionIdentifier(t, store, cookies[0])
		require.NoError(t, backend.Delete(context.Background(), id))

		rr := httptest.NewRecorder()
		taken, err := ceremonyStore.TakeRecoveryCodes(rr, stepReq, ceremonyA)

		require.ErrorIs(t, err, ErrCeremonyReplaced)
		assert.Empty(t, taken)
		assert.Empty(t, rr.Result().Cookies())
		_, err = backend.Load(context.Background(), id)
		require.ErrorIs(t, err, sessionstore.ErrNotFound)
	})
}

// RegenerateSessionAndBind is /auth/completed's create arm's rotation, which binds the user session
// the arm has just committed to the browser session (#266), only while the browser session still
// holds the ceremony completing (#579 decision 4). Each case loads ceremony A as the step's request
// would, as RegenerateSession's do.
func TestRegenerateSessionAndBind(t *testing.T) {
	const userSessionIdentifier = "the-new-user-session"

	t.Run("RotatesAndWritesTheUserSession", func(t *testing.T) {
		// The sign-in's one cookie names a new identifier whose session carries the user session and
		// what the browser held before, and the cookie the browser arrived with names nothing.
		ceremonyStore, store, _ := newRealStore(t)
		cookies, stepReq, _ := loadedStep(t, ceremonyStore)
		rr := httptest.NewRecorder()

		require.NoError(t, ceremonyStore.RegenerateSessionAndBind(rr, stepReq, ceremonyA, userA, userSessionIdentifier, KeepSignedIn{}))

		rotated := rr.Result().Cookies()
		require.Len(t, rotated, 1,
			"the identifier is in the session before it is rotated, so the sign-in reaches the browser as one Set-Cookie")
		assert.NotEqual(t, sessionIdentifier(t, store, cookies[0]), sessionIdentifier(t, store, rotated[0]),
			"the sign-in's cookie names a new browser session identifier")

		sess, err := store.Get(browserRequest(rotated), realStoreSessionName)
		require.NoError(t, err)
		assert.Equal(t, userSessionIdentifier, sess.Values[sessionkeys.SessionIdentifier])
		authContext, err := ceremonyStore.LatestAuthContext(browserRequest(rotated))
		require.NoError(t, err, "the rotation keeps what the session held")
		assert.Equal(t, ceremonyA, authContext.Request().CeremonyID)

		old, err := store.Get(browserRequest(cookies), realStoreSessionName)
		require.NoError(t, err)
		assert.True(t, old.IsNew, "the pre-sign-in cookie names nothing any more")
	})

	t.Run("LoadFails", func(t *testing.T) {
		ceremonyStore, _, backend := newRealStore(t)
		_, stepReq, _ := loadedStep(t, ceremonyStore)
		backend.failLoad = true
		rr := httptest.NewRecorder()

		err := ceremonyStore.RegenerateSessionAndBind(rr, stepReq, ceremonyA, userA, userSessionIdentifier, KeepSignedIn{})

		require.ErrorIs(t, err, errLoadRefused)
		require.NotErrorIs(t, err, ErrCeremonyReplaced, "a backend fault is not a ceremony the browser replaced")
		assert.Empty(t, rr.Result().Cookies(), "no cookie is written")
	})

	t.Run("TheRequestsOwnReadFails", func(t *testing.T) {
		// A request that has not read its session yet reads it first, and a lookup that fails is
		// returned as a fault, not as a session holding nothing.
		ceremonyStore, _, backend := newRealStore(t)
		cookies, _, _ := loadedStep(t, ceremonyStore)
		backend.failLoad = true
		rr := httptest.NewRecorder()

		err := ceremonyStore.RegenerateSessionAndBind(rr, browserRequest(cookies), ceremonyA, userA, userSessionIdentifier, KeepSignedIn{})

		require.ErrorIs(t, err, errLoadRefused)
		require.NotErrorIs(t, err, ErrCeremonyReplaced)
		assert.Empty(t, rr.Result().Cookies(), "no cookie is written")
	})

	t.Run("CreateFails", func(t *testing.T) {
		ceremonyStore, _, backend := newRealStore(t)
		cookies, stepReq, _ := loadedStep(t, ceremonyStore)
		backend.failCreate = true
		rr := httptest.NewRecorder()

		err := ceremonyStore.RegenerateSessionAndBind(rr, stepReq, ceremonyA, userA, userSessionIdentifier, KeepSignedIn{})

		require.ErrorIs(t, err, errCreateRefused)
		require.NotErrorIs(t, err, ErrCeremonyReplaced)
		assert.Empty(t, rr.Result().Cookies(), "no cookie names a session the ceremony abandons")

		backend.failCreate = false
		authContext, err := ceremonyStore.LatestAuthContext(browserRequest(cookies))
		require.NoError(t, err, "the old session is intact: nothing was deleted before the new row existed")
		assert.Equal(t, ceremonyA, authContext.Request().CeremonyID)
	})

	t.Run("AnotherCeremonyAddedInBetweenGoesWithIt", func(t *testing.T) {
		ceremonyStore, store, _ := newRealStore(t)
		cookies, stepReq, _ := loadedStep(t, ceremonyStore)
		addCeremony(t, ceremonyStore, cookies, ceremonyB)

		rr := httptest.NewRecorder()
		require.NoError(t, ceremonyStore.RegenerateSessionAndBind(rr, stepReq, ceremonyA, userA, userSessionIdentifier, KeepSignedIn{}))

		rotated := rr.Result().Cookies()
		require.Len(t, rotated, 1)
		assert.Equal(t, []string{ceremonyA, ceremonyB}, heldIDs(t, ceremonyStore, rotated, ceremonyA, ceremonyB))
		sess, err := store.Get(browserRequest(rotated), realStoreSessionName)
		require.NoError(t, err)
		assert.Equal(t, userSessionIdentifier, sess.Values[sessionkeys.SessionIdentifier])
	})

	t.Run("ACeremonyPushedOutInBetweenIsNotPutBack", func(t *testing.T) {
		// The condition is asked of the session as it is stored now, not of the step's own copy:
		// five newer sign-ins pushed ceremony A out after tab A's /auth/completed loaded it.
		ceremonyStore, store, backend := newRealStore(t)
		cookies, stepReq, _ := loadedStep(t, ceremonyStore)
		newer := pushOut(t, ceremonyStore, cookies)
		created := backend.created

		rr := httptest.NewRecorder()
		err := ceremonyStore.RegenerateSessionAndBind(rr, stepReq, ceremonyA, userA, userSessionIdentifier, KeepSignedIn{})

		require.ErrorIs(t, err, ErrCeremonyReplaced)
		assert.Empty(t, rr.Result().Cookies(), "a step that rotated nothing tells the browser nothing")
		assert.Equal(t, created, backend.created, "no row is written under a new identifier")
		assert.Equal(t, newer, heldIDs(t, ceremonyStore, cookies, newer...), "the browser's identifier still names its session")
		sess, err := store.Get(browserRequest(cookies), realStoreSessionName)
		require.NoError(t, err)
		assert.Nil(t, sess.Values[sessionkeys.SessionIdentifier], "no pointer to the abandoned user session is written")
	})

	t.Run("ASessionGoneInBetweenIsNotRecreated", func(t *testing.T) {
		ceremonyStore, store, backend := newRealStore(t)
		cookies, stepReq, _ := loadedStep(t, ceremonyStore)
		require.NoError(t, backend.Delete(context.Background(), sessionIdentifier(t, store, cookies[0])))
		created := backend.created

		rr := httptest.NewRecorder()
		err := ceremonyStore.RegenerateSessionAndBind(rr, stepReq, ceremonyA, userA, userSessionIdentifier, KeepSignedIn{})

		require.ErrorIs(t, err, ErrCeremonyReplaced, "a gone session is a ceremony the browser no longer holds")
		assert.Empty(t, rr.Result().Cookies())
		assert.Equal(t, created, backend.created, "the request's own copy is not put back under a new name")
	})

	t.Run("AnEmptyCeremonyIdIsNeverHeld", func(t *testing.T) {
		// A rotation that bound the user session to whatever the browser session holds is the write
		// #579 removes, one caller passing no ceremony away.
		ceremonyStore, store, backend := newRealStore(t)
		cookies := seedBrowserSession(t, store, map[string]any{
			sessionkeys.AuthContexts: heldJSON(t, NewAuthContext(Request{CeremonyID: ""})),
		})
		created := backend.created

		rr := httptest.NewRecorder()
		err := ceremonyStore.RegenerateSessionAndBind(rr, browserRequest(cookies), "", userA, userSessionIdentifier, KeepSignedIn{})

		require.ErrorIs(t, err, ErrCeremonyReplaced)
		assert.Empty(t, rr.Result().Cookies())
		assert.Equal(t, created, backend.created)
	})
}

// Another user typed their password in this browser and walked away at the enrolment of an
// authenticator, whose key their ceremony holds. Then this user signs in. Every rotation of this
// user's sign-in, the password's and the code's and the create arm's bind, removes that ceremony,
// which would otherwise ride along into this user's session and let whoever used the browser next
// enrol a key they had scanned and be signed in as the other user (#246). The rest stays as it was
// written.
func TestRotations_KeepNoOtherUsersCeremony(t *testing.T) {
	abandoned := NewAuthContext(Request{CeremonyID: "abandoned", ClientID: "client-x"})
	abandoned.UserID = 2
	abandoned.Level1AuthCompleted = true
	abandoned.AuthState = AuthStateLevel2OTP
	abandoned.OTPKeyURL = "otpauth://totp/Goiabada:other@example.com?secret=JBSWY3DPEHPK3PXP"

	anonymous := NewAuthContext(Request{CeremonyID: "anonymous", ClientID: "client-y"})
	anonymous.AuthState = AuthStateLevel1Password

	ownOtherTab := NewAuthContext(Request{CeremonyID: "own-other-tab", ClientID: "client-z"})
	ownOtherTab.UserID = userA
	ownOtherTab.AuthState = AuthStateRequiresConsent

	rotating := NewAuthContext(Request{CeremonyID: ceremonyA, ClientID: "client-a"})
	rotating.AuthState = AuthStateLevel1Password

	rotations := map[string]func(*Store, http.ResponseWriter, *http.Request) error{
		"RegenerateSession": func(s *Store, w http.ResponseWriter, r *http.Request) error {
			return s.RegenerateSession(w, r, ceremonyA, userA)
		},
		"RegenerateSessionAndBind": func(s *Store, w http.ResponseWriter, r *http.Request) error {
			return s.RegenerateSessionAndBind(w, r, ceremonyA, userA, "the-new-user-session", KeepSignedIn{})
		},
	}
	for name, rotate := range rotations {
		t.Run(name, func(t *testing.T) {
			ceremonyStore, store, _ := newRealStore(t)
			cookies := seedBrowserSession(t, store, map[string]any{
				sessionkeys.AuthContexts: heldJSON(t, abandoned, anonymous, ownOtherTab, rotating),
			})
			rr := httptest.NewRecorder()

			require.NoError(t, rotate(ceremonyStore, rr, browserRequest(cookies)))

			rotated := rr.Result().Cookies()
			require.Len(t, rotated, 1)
			_, err := ceremonyStore.GetAuthContext(namingRequest(http.MethodGet, rotated, abandoned.Request().CeremonyID, ""))
			require.ErrorIs(t, err, ErrCeremonyNotHeld, "the other user's sign-in is no longer active")
			sess, err := store.Get(browserRequest(rotated), realStoreSessionName)
			require.NoError(t, err)
			held, err := heldIn(sess.Values)
			require.NoError(t, err)
			assert.Equal(t, []AuthContext{*anonymous, *ownOtherTab, *rotating}, held,
				"a ceremony naming no user and this user's own are kept as written, in order")
		})
	}
}

// holds is the condition every write of this ceremony to the browser session is made on (#579).
func TestHolds(t *testing.T) {
	stored := func(t *testing.T, ceremonyID string) map[string]any {
		return map[string]any{sessionkeys.AuthContexts: heldJSON(t, NewAuthContext(Request{CeremonyID: ceremonyID}))}
	}

	require.NoError(t, holds(ceremonyA)(stored(t, ceremonyA)))
	require.ErrorIs(t, holds(ceremonyA)(stored(t, ceremonyB)), ErrCeremonyReplaced)
	require.NoError(t, holds(ceremonyA)(map[string]any{sessionkeys.AuthContexts: heldJSON(t,
		NewAuthContext(Request{CeremonyID: ceremonyB}), NewAuthContext(Request{CeremonyID: ceremonyA}),
		NewAuthContext(Request{CeremonyID: "c"}))}),
		"held among others")
	require.ErrorIs(t, holds(ceremonyA)(map[string]any{"unrelated": "value"}), ErrCeremonyReplaced)
	require.ErrorIs(t, holds(ceremonyA)(map[string]any{}), ErrCeremonyReplaced)
	require.ErrorIs(t, holds("")(stored(t, "")), ErrCeremonyReplaced, "an empty ceremony id is never held")

	err := holds(ceremonyA)(map[string]any{sessionkeys.AuthContexts: "not json"})
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrCeremonyReplaced, "a context that does not decode is a fault, not a replacement")
}

// heldRotation is the change every rotation makes to what a fresh read of the browser session found:
// the condition holds asks, and the removal of every other ceremony held for a user other than the
// one the rotation is for (#246).
func TestHeldRotation(t *testing.T) {
	const anotherUser int64 = 2
	ceremonyFor := func(id string, userID int64, level1Completed bool) *AuthContext {
		ac := NewAuthContext(Request{CeremonyID: id})
		ac.UserID = userID
		ac.Level1AuthCompleted = level1Completed
		return ac
	}
	rotated := func(t *testing.T, held ...*AuthContext) ([]string, error) {
		t.Helper()
		values := map[string]any{sessionkeys.AuthContexts: heldJSON(t, held...)}
		if err := heldRotation(ceremonyA, userA)(values); err != nil {
			return nil, err
		}
		ceremonies, err := heldIn(values)
		require.NoError(t, err)
		ids := []string{}
		for _, c := range ceremonies {
			ids = append(ids, c.Request().CeremonyID)
		}
		return ids, nil
	}

	testCases := []struct {
		name string
		held []*AuthContext
		want []string
	}{
		{
			name: "another user's ceremony is removed",
			held: []*AuthContext{ceremonyFor("other", anotherUser, true),
				NewAuthContext(Request{CeremonyID: ceremonyA})},
			want: []string{ceremonyA},
		},
		{
			name: "a ceremony naming no user is kept",
			held: []*AuthContext{NewAuthContext(Request{CeremonyID: "anonymous"}),
				NewAuthContext(Request{CeremonyID: ceremonyA})},
			want: []string{"anonymous", ceremonyA},
		},
		{
			name: "the user's own are kept",
			held: []*AuthContext{NewAuthContext(Request{CeremonyID: ceremonyA}),
				ceremonyFor("own", userA, false)},
			want: []string{ceremonyA, "own"},
		},
		{
			name: "the ceremony rotating is kept whoever it names",
			held: []*AuthContext{ceremonyFor(ceremonyA, anotherUser, false)},
			want: []string{ceremonyA},
		},
		{
			name: "what is kept keeps the order it was written in",
			held: []*AuthContext{ceremonyFor("own", userA, false), ceremonyFor("other", anotherUser, false),
				NewAuthContext(Request{CeremonyID: ceremonyA}), NewAuthContext(Request{CeremonyID: "anonymous"})},
			want: []string{"own", ceremonyA, "anonymous"},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := rotated(t, tc.held...)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	t.Run("a ceremony not held removes nothing", func(t *testing.T) {
		values := map[string]any{sessionkeys.AuthContexts: heldJSON(t, ceremonyFor("other", anotherUser, false))}
		before := values[sessionkeys.AuthContexts]

		require.ErrorIs(t, heldRotation(ceremonyA, userA)(values), ErrCeremonyReplaced)
		assert.Equal(t, before, values[sessionkeys.AuthContexts])
	})

	t.Run("the retired key is removed", func(t *testing.T) {
		values := map[string]any{
			sessionkeys.AuthContexts:       heldJSON(t, NewAuthContext(Request{CeremonyID: ceremonyA})),
			sessionkeys.RetiredAuthContext: "a sign-in as the binary before #246 stored it",
		}

		require.NoError(t, heldRotation(ceremonyA, userA)(values))
		assert.NotContains(t, values, sessionkeys.RetiredAuthContext)
	})

	t.Run("a list that does not decode is a fault", func(t *testing.T) {
		err := heldRotation(ceremonyA, userA)(map[string]any{sessionkeys.AuthContexts: "not json"})
		require.Error(t, err)
		require.NotErrorIs(t, err, ErrCeremonyReplaced)
	})
}

func TestUILocales(t *testing.T) {
	tests := []struct {
		name        string
		authContext *AuthContext
		want        []string
	}{
		{
			name:        "StoredTags",
			authContext: NewAuthContext(Request{UILocales: []string{"pt-BR", "es"}}),
			want:        []string{"pt-BR", "es"},
		},
		{
			name: "MissingContext",
		},
		{
			name:        "EmptyTags",
			authContext: NewAuthContext(Request{UILocales: []string{}}),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ceremonyStore, store, _ := newRealStore(t)
			values := map[string]any{"unrelated": "value"}
			if tt.authContext != nil {
				values[sessionkeys.AuthContexts] = heldJSON(t, tt.authContext)
			}
			cookies := seedBrowserSession(t, store, values)

			assert.Equal(t, tt.want, ceremonyStore.UILocales(browserRequest(cookies)))
		})
	}

	t.Run("the ceremony the URL names", func(t *testing.T) {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			t.Run(method, func(t *testing.T) {
				ceremonyStore, store, _ := newRealStore(t)
				cookies := seedBrowserSession(t, store, map[string]any{
					sessionkeys.AuthContexts: heldJSON(t, NewAuthContext(Request{CeremonyID: ceremonyA, UILocales: []string{"pt-BR"}})),
				})
				// A step's form posts to the URL its page was loaded with, and its body is the step's
				// own: the locale middleware runs ahead of the handler and never reads it.
				req := namingRequest(method, cookies, ceremonyA, ceremonyB)

				assert.Equal(t, []string{"pt-BR"}, ceremonyStore.UILocales(req))
				assert.Nil(t, req.PostForm, "the language is read from the URL, and the body is left unread")
			})
		}
	})
}

// SignInUserID reads the user id of the ceremony the page belongs to, for page-language resolution
// once the sign-in has identified a user (#631 decision 5): the URL-named ceremony first, falling
// back to the latest ceremony when the URL names none it holds, leaving any POST body unread, and
// answering 0 when the ceremony has no user yet, no ceremony is held, or the session cannot be read.
func TestSignInUserID(t *testing.T) {
	ceremonyWithUser := func(id string, userID int64) *AuthContext {
		ac := NewAuthContext(Request{CeremonyID: id})
		ac.UserID = userID
		return ac
	}
	t.Run("named ceremony, fallback to latest, and zero when unidentified or absent", func(t *testing.T) {
		ceremonyStore, store, _ := newRealStore(t)
		cookies := seedBrowserSession(t, store, map[string]any{
			sessionkeys.AuthContexts: heldJSON(t,
				ceremonyWithUser(ceremonyA, 42),
				ceremonyWithUser(ceremonyB, 99),
			),
		})

		assert.Equal(t, int64(42), ceremonyStore.SignInUserID(namingRequest(http.MethodGet, cookies, ceremonyA, "")))
		assert.Equal(t, int64(99), ceremonyStore.SignInUserID(namingRequest(http.MethodGet, cookies, ceremonyB, "")))
		assert.Equal(t, int64(99), ceremonyStore.SignInUserID(namingRequest(http.MethodGet, cookies, "", "")),
			"no ceremony named falls back to the latest")
		assert.Equal(t, int64(99), ceremonyStore.SignInUserID(namingRequest(http.MethodGet, cookies, "never-started", "")),
			"an unheld ceremony falls back to the latest")

		postReq := namingRequest(http.MethodPost, cookies, ceremonyA, ceremonyB)
		assert.Equal(t, int64(42), ceremonyStore.SignInUserID(postReq))
		assert.Nil(t, postReq.PostForm, "SignInUserID reads the URL and leaves the POST body unread")
	})

	t.Run("zero before a user is identified", func(t *testing.T) {
		ceremonyStore, store, _ := newRealStore(t)
		cookies := seedBrowserSession(t, store, map[string]any{
			sessionkeys.AuthContexts: heldJSON(t, ceremonyWithUser(ceremonyA, 0)),
		})

		assert.Zero(t, ceremonyStore.SignInUserID(namingRequest(http.MethodGet, cookies, ceremonyA, "")))
	})

	t.Run("zero when no ceremony is held or the session fails to load", func(t *testing.T) {
		ceremonyStore, store, backend := newRealStore(t)
		cookies := seedBrowserSession(t, store, map[string]any{"unrelated": "value"})

		assert.Zero(t, ceremonyStore.SignInUserID(browserRequest(cookies)))

		withUser := seedBrowserSession(t, store, map[string]any{
			sessionkeys.AuthContexts: heldJSON(t, ceremonyWithUser(ceremonyA, 42)),
		})
		backend.failLoad = true
		assert.Zero(t, ceremonyStore.SignInUserID(namingRequest(http.MethodGet, withUser, ceremonyA, "")))
	})
}

// A browser holds several sign-ins side by side, and every reader reads the one the request names:
// a step, the language of its page, and, when the request names none it holds, the one the browser
// most recently wrote (#246).
func TestSeveralCeremoniesHeld(t *testing.T) {
	// twoHeld has the browser start ceremony A and then ceremony B, each with its own language.
	twoHeld := func(t *testing.T) (*Store, []*http.Cookie) {
		t.Helper()
		ceremonyStore, _, _ := newRealStore(t)
		rr := httptest.NewRecorder()
		require.NoError(t, ceremonyStore.AddAuthContext(rr, browserRequest(nil),
			NewAuthContext(Request{CeremonyID: ceremonyA, ClientID: "client-a", UILocales: []string{"pt-BR"}})))
		cookies := rr.Result().Cookies()
		require.Len(t, cookies, 1)
		require.NoError(t, ceremonyStore.AddAuthContext(httptest.NewRecorder(), browserRequest(cookies),
			NewAuthContext(Request{CeremonyID: ceremonyB, ClientID: "client-b", UILocales: []string{"en"}})))
		return ceremonyStore, cookies
	}

	t.Run("each step reads the ceremony it names", func(t *testing.T) {
		ceremonyStore, cookies := twoHeld(t)
		for id, client := range map[string]string{ceremonyA: "client-a", ceremonyB: "client-b"} {
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				req := namingRequest(method, cookies, id, "")
				if method == http.MethodPost {
					req = namingRequest(method, cookies, "", id)
				}
				result, err := ceremonyStore.GetAuthContext(req)
				require.NoError(t, err)
				assert.Equal(t, client, result.Request().ClientID, "%s naming %s", method, id)
			}
		}

		_, err := ceremonyStore.GetAuthContext(namingRequest(http.MethodGet, cookies, "never-started", ""))
		require.ErrorIs(t, err, ErrCeremonyNotHeld)
	})

	t.Run("the latest is the one most recently written", func(t *testing.T) {
		ceremonyStore, cookies := twoHeld(t)
		latest, err := ceremonyStore.LatestAuthContext(browserRequest(cookies))
		require.NoError(t, err)
		assert.Equal(t, ceremonyB, latest.Request().CeremonyID, "the later add")

		stepReq := namingRequest(http.MethodGet, cookies, ceremonyA, "")
		loaded, err := ceremonyStore.GetAuthContext(stepReq)
		require.NoError(t, err)
		require.NoError(t, ceremonyStore.SaveAuthContext(httptest.NewRecorder(), stepReq, loaded))

		latest, err = ceremonyStore.LatestAuthContext(browserRequest(cookies))
		require.NoError(t, err)
		assert.Equal(t, ceremonyA, latest.Request().CeremonyID, "a save moves its ceremony to the most recent")
	})

	t.Run("the language is the named ceremony's, else the latest's", func(t *testing.T) {
		ceremonyStore, cookies := twoHeld(t)
		assert.Equal(t, []string{"pt-BR"}, ceremonyStore.UILocales(namingRequest(http.MethodGet, cookies, ceremonyA, "")))
		assert.Equal(t, []string{"en"}, ceremonyStore.UILocales(namingRequest(http.MethodGet, cookies, ceremonyB, "")))
		assert.Equal(t, []string{"en"}, ceremonyStore.UILocales(namingRequest(http.MethodGet, cookies, "", "")),
			"no ceremony named: the most recently written")
		assert.Equal(t, []string{"en"}, ceremonyStore.UILocales(namingRequest(http.MethodGet, cookies, "never-started", "")),
			"a ceremony not held: the most recently written")
	})
}

// The key a browser's one sign-in was held under before #246 is never read, and the first write
// the store makes to a session removes it (#246 decision 3).
func TestTheRetiredKey(t *testing.T) {
	retired := func(t *testing.T) *AuthContext {
		return NewAuthContext(Request{CeremonyID: ceremonyA, ClientID: "client-a", UILocales: []string{"pt-BR"}})
	}
	// retiredJSON is a sign-in as the binary before #246 stored it: one context, not a list.
	retiredJSON := func(t *testing.T) string {
		return encodeWireAuthContext(t, *retired(t))
	}

	t.Run("is not read", func(t *testing.T) {
		ceremonyStore, store, _ := newRealStore(t)
		cookies := seedBrowserSession(t, store, map[string]any{sessionkeys.RetiredAuthContext: retiredJSON(t)})

		_, err := ceremonyStore.GetAuthContext(namingRequest(http.MethodGet, cookies, ceremonyA, ""))
		require.ErrorIs(t, err, ErrNoAuthContext, "a sign-in in progress at the upgrade is not held")
		_, err = ceremonyStore.LatestAuthContext(browserRequest(cookies))
		require.ErrorIs(t, err, ErrNoAuthContext)
		assert.Nil(t, ceremonyStore.UILocales(namingRequest(http.MethodGet, cookies, ceremonyA, "")))
		err = ceremonyStore.ConfirmCeremony(httptest.NewRecorder(), browserRequest(cookies), ceremonyA)
		require.ErrorIs(t, err, ErrCeremonyReplaced)
	})

	writes := map[string]func(t *testing.T, ceremonyStore *Store, cookies []*http.Cookie) []*http.Cookie{
		"an add": func(t *testing.T, ceremonyStore *Store, cookies []*http.Cookie) []*http.Cookie {
			addCeremony(t, ceremonyStore, cookies, ceremonyB)
			return cookies
		},
		"a save": func(t *testing.T, ceremonyStore *Store, cookies []*http.Cookie) []*http.Cookie {
			stepReq := namingRequest(http.MethodGet, cookies, ceremonyB, "")
			loaded, err := ceremonyStore.GetAuthContext(stepReq)
			require.NoError(t, err)
			require.NoError(t, ceremonyStore.SaveAuthContext(httptest.NewRecorder(), stepReq, loaded))
			return cookies
		},
		"a clear": func(t *testing.T, ceremonyStore *Store, cookies []*http.Cookie) []*http.Cookie {
			require.NoError(t, ceremonyStore.ClearAuthContext(httptest.NewRecorder(), browserRequest(cookies), ceremonyB))
			return cookies
		},
		"a rotation": func(t *testing.T, ceremonyStore *Store, cookies []*http.Cookie) []*http.Cookie {
			rr := httptest.NewRecorder()
			require.NoError(t, ceremonyStore.RegenerateSession(rr, browserRequest(cookies), ceremonyB, userA))
			return rr.Result().Cookies()
		},
		"a rotation that binds": func(t *testing.T, ceremonyStore *Store, cookies []*http.Cookie) []*http.Cookie {
			rr := httptest.NewRecorder()
			require.NoError(t, ceremonyStore.RegenerateSessionAndBind(rr, browserRequest(cookies), ceremonyB, userA, "user-session", KeepSignedIn{}))
			return rr.Result().Cookies()
		},
	}
	for name, write := range writes {
		t.Run("is removed by "+name, func(t *testing.T) {
			ceremonyStore, store, _ := newRealStore(t)
			cookies := seedBrowserSession(t, store, map[string]any{
				sessionkeys.RetiredAuthContext: retiredJSON(t),
				sessionkeys.AuthContexts:       heldJSON(t, NewAuthContext(Request{CeremonyID: ceremonyB})),
				"unrelated":                    "value",
			})

			after := write(t, ceremonyStore, cookies)

			sess, err := store.Get(browserRequest(after), realStoreSessionName)
			require.NoError(t, err)
			require.False(t, sess.IsNew)
			assert.NotContains(t, sess.Values, sessionkeys.RetiredAuthContext)
			assert.Equal(t, "value", sess.Values["unrelated"])
		})
	}

	t.Run("is removed by an add to a session holding nothing else", func(t *testing.T) {
		ceremonyStore, store, _ := newRealStore(t)
		cookies := seedBrowserSession(t, store, map[string]any{sessionkeys.RetiredAuthContext: retiredJSON(t)})

		addCeremony(t, ceremonyStore, cookies, ceremonyB)

		sess, err := store.Get(browserRequest(cookies), realStoreSessionName)
		require.NoError(t, err)
		assert.NotContains(t, sess.Values, sessionkeys.RetiredAuthContext)
		assert.Equal(t, []string{ceremonyB}, heldIDs(t, ceremonyStore, cookies, ceremonyA, ceremonyB))
	})
}
