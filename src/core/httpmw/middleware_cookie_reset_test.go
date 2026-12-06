package httpmw

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/leodip/goiabada/core/sessionstore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCookieReset(t *testing.T) {
	const testSessionName = "test-session"
	keyPair := sessionstore.KeyPair{
		AuthenticationKey: []byte("12345678901234567890123456789012"),
		EncryptionKey:     []byte("abcdefghijklmnopqrstuvwxyz123456"),
	}

	newStoreWithBackend := func(t *testing.T, backend sessionstore.Backend) *sessionstore.ServerSideStore {
		t.Helper()
		store, err := sessionstore.NewServerSideStore(
			backend, "SessionIdentifier", false, sessionstore.BrowserSessionCookie, keyPair, nil)
		require.NoError(t, err)
		return store
	}

	saveSeedCookie := func(t *testing.T, store *sessionstore.ServerSideStore, key, value string) *http.Cookie {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		w := httptest.NewRecorder()
		sess, err := store.Get(req, testSessionName)
		require.NoError(t, err)
		sess.Values[key] = value
		require.NoError(t, store.Save(req, w, sess))
		cookies := w.Result().Cookies()
		require.Len(t, cookies, 1)
		return cookies[0]
	}

	t.Run("Primes the per-request session cache before the handler runs", func(t *testing.T) {
		backend := newMemoryBackend()
		store := newStoreWithBackend(t, backend)
		cookie := saveSeedCookie(t, store, "greeting", "hello")

		var loadsBeforeHandlerGet int
		var loadedValue any
		var handlerGetErr error
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			loadsBeforeHandlerGet = backend.loads
			sess, err := store.Get(r, testSessionName)
			handlerGetErr = err
			if err == nil {
				loadedValue = sess.Values["greeting"]
			}
			w.WriteHeader(http.StatusOK)
		})

		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()

		CookieReset(store, testSessionName)(handler).ServeHTTP(rr, req)

		require.NoError(t, handlerGetErr)
		assert.Equal(t, http.StatusOK, rr.Code)
		assert.Equal(t, 1, loadsBeforeHandlerGet, "CookieReset must load the session before next runs")
		assert.Equal(t, 1, backend.loads, "downstream Get must be served from the per-request cache")
		assert.Equal(t, "hello", loadedValue)
		assert.Empty(t, rr.Result().Cookies())
	})

	// A store error reaches the handler rather than the browser. There is no decode-error
	// case any more: the store answers an undecodable cookie with a fresh session and a
	// nil error, so the only error this middleware can see is a storage failure, and
	// clearing the cookie for one would sign every visitor out for the duration of a
	// database interruption. The middlewares downstream answer it as 500 with the cause
	// logged, and they are answered from the same memoised pair this Get installed
	// (decision 11, #270).
	t.Run("A storage error is passed along, with no cookie and no redirect", func(t *testing.T) {
		backend := newMemoryBackend()
		store := newStoreWithBackend(t, backend)
		cookie := saveSeedCookie(t, store, "greeting", "hello")
		storageErr := errors.New("the database is unreachable")
		backend.loadErr = storageErr

		reached := false
		var downstreamErr error
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reached = true
			_, downstreamErr = store.Get(r, testSessionName)
			w.WriteHeader(http.StatusOK)
		})

		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()

		CookieReset(store, testSessionName)(handler).ServeHTTP(rr, req)

		assert.True(t, reached, "the request continues down the chain")
		assert.Equal(t, http.StatusOK, rr.Code)
		assert.Empty(t, rr.Result().Cookies())
		require.ErrorIs(t, downstreamErr, storageErr)
		assert.Equal(t, 1, backend.loads, "downstream Get must reuse the memoised storage failure")
	})

	t.Run("A store without stale cookie names skips the sweep and still primes the session", func(t *testing.T) {
		var gotNames []string
		store := &plainSessionStore{
			get: func(_ *http.Request, name string) (*sessionstore.Session, error) {
				gotNames = append(gotNames, name)
				return &sessionstore.Session{}, nil
			},
		}

		reached := false
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reached = true
			w.WriteHeader(http.StatusOK)
		})

		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.AddCookie(&http.Cookie{Name: testSessionName + "-chunk-0", Value: "leftover"})
		rr := httptest.NewRecorder()

		CookieReset(store, testSessionName)(handler).ServeHTTP(rr, req)

		assert.True(t, reached)
		assert.Equal(t, http.StatusOK, rr.Code)
		assert.Equal(t, []string{testSessionName}, gotNames)
		assert.Empty(t, rr.Result().Cookies())
	})
}

// TestCookieReset_StaleCookies covers the half of this middleware that exists
// because of #266: a browser arriving with the chunked cookie store's leftovers has to be
// told to drop them, here, because nothing else ever will again.
//
// Over a real ServerSideStore rather than the mock the cases above use. The names, the
// attributes and the decision about which names are safe to delete all come from the
// store, and a mock cannot get any of them wrong in an interesting way.
func TestCookieReset_StaleCookies(t *testing.T) {
	const sessionName = "authserver"

	newStore := func(secure bool) *sessionstore.ServerSideStore {
		store, err := sessionstore.NewServerSideStore(
			newNoRowsBackend(), "SessionIdentifier", secure, sessionstore.BrowserSessionCookie,
			sessionstore.KeyPair{
				AuthenticationKey: []byte("12345678901234567890123456789012"),
				EncryptionKey:     []byte("abcdefghijklmnopqrstuvwxyz123456"),
			},
			nil)
		require.NoError(t, err)
		return store
	}

	run := func(t *testing.T, store *sessionstore.ServerSideStore, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest("GET", "/auth/authorize", nil)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rr := httptest.NewRecorder()
		reached := false
		CookieReset(store, sessionName)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			reached = true
		})).ServeHTTP(rr, req)
		assert.True(t, reached, "the request must still reach the handler")
		return rr
	}

	t.Run("Deletes only the chunk cookies the request actually carries", func(t *testing.T) {
		rr := run(t, newStore(false),
			&http.Cookie{Name: sessionName + "-chunk-0", Value: "leftover"},
			&http.Cookie{Name: sessionName + "-chunk-3", Value: "leftover"})

		names := deletedCookieNames(t, rr)
		assert.ElementsMatch(t, []string{sessionName + "-chunk-0", sessionName + "-chunk-3"}, names,
			"a deletion is emitted for each leftover present, and for no name that is absent")

		for _, c := range rr.Result().Cookies() {
			assert.Equal(t, -1, c.MaxAge)
			assert.Equal(t, "/", c.Path, "a deletion on the wrong path deletes nothing")
		}
	})

	t.Run("Writes nothing when the browser carries no leftovers", func(t *testing.T) {
		// This is what makes the purge first-contact rather than per-request: the browser
		// drops them on the first response and never sends them again, so every request
		// after that must be free of Set-Cookie.
		rr := run(t, newStore(false))
		assert.Empty(t, rr.Result().Cookies())
	})

	t.Run("On https the bare name is a leftover and the prefixed one is the live cookie", func(t *testing.T) {
		store := newStore(true)
		rr := run(t, store,
			&http.Cookie{Name: sessionName, Value: "the old master cookie"},
			&http.Cookie{Name: "__Host-" + sessionName, Value: "not decodable, but live"})

		names := deletedCookieNames(t, rr)
		assert.Contains(t, names, sessionName)
		assert.NotContains(t, names, "__Host-"+sessionName,
			"the prefixed cookie is this store's own and must never be purged as a leftover")

		for _, c := range rr.Result().Cookies() {
			assert.True(t, c.Secure, "a __Host- deployment's deletions are Secure like its cookies")
		}
	})

	t.Run("On plain http the bare name is the live cookie and is left alone", func(t *testing.T) {
		// The inverse of the case above, and the reason StaleCookieNames is a function on
		// the store rather than a constant list: deleting the bare name here would delete
		// the session the very same response is writing.
		rr := run(t, newStore(false), &http.Cookie{Name: sessionName, Value: "not decodable, but live"})
		assert.NotContains(t, deletedCookieNames(t, rr), sessionName)
	})
}

// deletedCookieNames reads through Result(), never the live header map: a middleware that
// commits its status with WriteHeader is exactly where the two disagree.
func deletedCookieNames(t *testing.T, rr *httptest.ResponseRecorder) []string {
	t.Helper()
	var names []string
	for _, c := range rr.Result().Cookies() {
		names = append(names, c.Name)
	}
	return names
}

// noRowsBackend answers "there is no such session" to everything, which is all these cases
// need: none of them reaches storage on purpose.
type noRowsBackend struct{}

func newNoRowsBackend() sessionstore.Backend { return noRowsBackend{} }

func (noRowsBackend) Load(context.Context, string) (*sessionstore.Record, error) {
	return nil, sessionstore.ErrNotFound
}

func (noRowsBackend) Create(context.Context, string, []byte, bool) (time.Time, error) {
	return time.Now().UTC().Add(time.Hour), nil
}

func (noRowsBackend) Update(context.Context, string, []byte, bool) (time.Time, error) {
	return time.Time{}, sessionstore.ErrNotFound
}

func (noRowsBackend) Touch(context.Context, string, bool) (time.Time, error) {
	return time.Time{}, sessionstore.ErrNotFound
}

func (noRowsBackend) Delete(context.Context, string) error { return nil }

type memoryBackend struct {
	rows    map[string]*sessionstore.Record
	loads   int
	loadErr error
}

func newMemoryBackend() *memoryBackend {
	return &memoryBackend{rows: map[string]*sessionstore.Record{}}
}

func (b *memoryBackend) Load(_ context.Context, id string) (*sessionstore.Record, error) {
	b.loads++
	if b.loadErr != nil {
		return nil, b.loadErr
	}
	rec, ok := b.rows[id]
	if !ok {
		return nil, sessionstore.ErrNotFound
	}
	return rec, nil
}

func (b *memoryBackend) Create(_ context.Context, id string, data []byte, _ bool) (time.Time, error) {
	now := time.Now().UTC()
	exp := now.Add(time.Hour)
	b.rows[id] = &sessionstore.Record{
		Data:         append([]byte(nil), data...),
		LastAccessed: now,
		ExpiresAt:    exp,
	}
	return exp, nil
}

func (b *memoryBackend) Update(context.Context, string, []byte, bool) (time.Time, error) {
	return time.Time{}, sessionstore.ErrNotFound
}

func (b *memoryBackend) Touch(context.Context, string, bool) (time.Time, error) {
	return time.Time{}, sessionstore.ErrNotFound
}

func (b *memoryBackend) Delete(context.Context, string) error { return nil }

// plainSessionStore implements only sessionstore.Store (and not cookieNamer) to exercise the
// no-leftovers branch in deleteStaleCookies without a mock framework.
type plainSessionStore struct {
	get func(*http.Request, string) (*sessionstore.Session, error)
}

func (s *plainSessionStore) Get(r *http.Request, name string) (*sessionstore.Session, error) {
	return s.get(r, name)
}

func (*plainSessionStore) Save(*http.Request, http.ResponseWriter, *sessionstore.Session) error {
	return nil
}
