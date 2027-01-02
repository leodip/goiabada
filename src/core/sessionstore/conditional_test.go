package sessionstore

import (
	"bytes"
	"context"
	"crypto/cipher"
	"encoding/gob"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The fake's conditional pair: Update and Delete on condition that the stored contents are the
// ones expected, after beforeConditional has had its turn (#579).

var _ ConditionalBackend = (*fakeBackend)(nil)

func (f *fakeBackend) UpdateIfUnchanged(ctx context.Context, id string, expected, data []byte, authenticated bool) (time.Time, error) {
	f.conditionalUpdates++
	if f.beforeConditional != nil {
		f.beforeConditional(id)
	}
	if f.conditionalUpdateErr != nil {
		return time.Time{}, f.conditionalUpdateErr
	}
	record, ok := f.rows[id]
	if !ok || !bytes.Equal(record.Data, expected) {
		return time.Time{}, ErrChanged
	}
	f.lastData = data
	f.lastAuthenticated = authenticated
	expiresAt := f.writeExpiry(ctx, authenticated)
	record.Data = data
	record.ExpiresAt = expiresAt
	return expiresAt, nil
}

func (f *fakeBackend) DeleteIfUnchanged(ctx context.Context, id string, expected []byte) error {
	f.conditionalDeletes++
	if f.beforeConditional != nil {
		f.beforeConditional(id)
	}
	if f.conditionalDeleteErr != nil {
		return f.conditionalDeleteErr
	}
	record, ok := f.rows[id]
	if !ok || !bytes.Equal(record.Data, expected) {
		return ErrChanged
	}
	delete(f.rows, id)
	return nil
}

func newConditionalTestStore(backend ConditionalBackend) *ConditionalStore {
	store, err := NewConditionalStore(newTestStore(backend, false), backend)
	if err != nil {
		panic(err)
	}
	return store
}

// storedValues opens the row id names, the way a later request would read it.
func storedValues(t *testing.T, store *ConditionalStore, backend *fakeBackend, id string) map[string]any {
	t.Helper()

	record, ok := backend.rows[id]
	require.True(t, ok, "no row for %s", id)
	plaintext, err := store.openWithEither(func(sl *sealer) cipher.AEAD { return sl.data }, storeTestName, string(record.Data))
	require.NoError(t, err)
	var values map[string]any
	require.NoError(t, gob.NewDecoder(bytes.NewReader(plaintext)).Decode(&values))
	return values
}

// loadedRequest is the request whose step is under test: it carries the browser's cookie and has
// read its session through Get, so the request's cache holds the copy it began with.
func loadedRequest(t *testing.T, store *ConditionalStore, cookie *http.Cookie) (*http.Request, *Session) {
	t.Helper()

	req := requestWith(cookie)
	session, err := store.Get(req, storeTestName)
	require.NoError(t, err)
	require.NotEmpty(t, session.ID)
	return req, session
}

// anotherRequestWrites is another request of the same browser saving its own change, the whole
// copy it read, as every save does.
func anotherRequestWrites(t *testing.T, store *ConditionalStore, cookie *http.Cookie, key string, value any) {
	t.Helper()

	req := requestWith(cookie)
	session, err := store.Get(req, storeTestName)
	require.NoError(t, err)
	session.Values[key] = value
	require.NoError(t, store.Save(req, httptest.NewRecorder(), session))
}

func set(key string, value any) func(map[string]any) error {
	return func(values map[string]any) error {
		values[key] = value
		return nil
	}
}

// --- ChangeAndSave ----------------------------------------------------------------------------

// The change lands on what is stored now, not on the copy the request read: the other request's
// write survives, and the request's own session then holds what was stored.
func TestConditionalStore_ChangeAndSaveAppliesTheChangeToTheFreshValues(t *testing.T) {
	backend := newFakeBackend()
	store := newConditionalTestStore(backend)
	cookie := saveNew(t, store.ServerSideStore, map[string]any{"ceremony": "A"})
	id := decodeCookieID(t, store.ServerSideStore, cookie)

	req, session := loadedRequest(t, store, cookie)
	anotherRequestWrites(t, store, cookie, "ceremony", "B")

	w := httptest.NewRecorder()
	require.NoError(t, store.ChangeAndSave(req, w, session, set("locale", "pt-BR")))

	want := map[string]any{"ceremony": "B", "locale": "pt-BR"}
	assert.Equal(t, want, storedValues(t, store, backend, id))
	assert.Equal(t, want, session.Values, "the request's session holds what was stored")
	assert.Equal(t, id, session.ID)

	cookies := w.Result().Cookies()
	require.Len(t, cookies, 1, "a conditional save names the session as a save does")
	assert.Equal(t, id, decodeCookieID(t, store.ServerSideStore, cookies[0]))

	// The request's cache holds the same session, so a later read in the request sees it too.
	again, err := store.Get(req, storeTestName)
	require.NoError(t, err)
	assert.Equal(t, want, again.Values)
}

// The change sees the fresh values, which is what lets a caller refuse on them, and a refusal
// is returned as it is and writes nothing at all.
func TestConditionalStore_ChangeAndSaveRefusedWritesNothing(t *testing.T) {
	backend := newFakeBackend()
	store := newConditionalTestStore(backend)
	cookie := saveNew(t, store.ServerSideStore, map[string]any{"ceremony": "A"})
	id := decodeCookieID(t, store.ServerSideStore, cookie)

	req, session := loadedRequest(t, store, cookie)
	anotherRequestWrites(t, store, cookie, "ceremony", "B")
	storedBefore := append([]byte(nil), backend.rows[id].Data...)

	replaced := errors.New("the ceremony was replaced")
	var seen any
	w := httptest.NewRecorder()
	err := store.ChangeAndSave(req, w, session, func(values map[string]any) error {
		seen = values["ceremony"]
		return replaced
	})

	require.ErrorIs(t, err, replaced)
	assert.Equal(t, "B", seen, "the change is handed the values stored now")
	assert.Equal(t, 0, backend.conditionalUpdates)
	assert.Equal(t, storedBefore, backend.rows[id].Data)
	assert.Empty(t, w.Result().Cookies())
	assert.Equal(t, map[string]any{"ceremony": "A"}, session.Values, "a refused write leaves the request's session")
}

// A row gone since the request read it stays gone: nothing is created, no cookie is set, and
// the answer is ErrNotFound, which a caller reads as its session no longer being there.
func TestConditionalStore_ChangeAndSaveOfAGoneRowAnswersNotFound(t *testing.T) {
	backend := newFakeBackend()
	store := newConditionalTestStore(backend)
	cookie := saveNew(t, store.ServerSideStore, map[string]any{"ceremony": "A"})
	id := decodeCookieID(t, store.ServerSideStore, cookie)

	req, session := loadedRequest(t, store, cookie)
	delete(backend.rows, id)
	creates := backend.creates

	called := false
	w := httptest.NewRecorder()
	err := store.ChangeAndSave(req, w, session, func(map[string]any) error {
		called = true
		return nil
	})

	require.ErrorIs(t, err, ErrNotFound)
	assert.False(t, called, "there is nothing to apply the change to")
	assert.Equal(t, creates, backend.creates)
	assert.Empty(t, backend.rows)
	assert.Empty(t, w.Result().Cookies())
}

// A write that loses reads again and applies the change to what won, so neither is lost.
func TestConditionalStore_ChangeAndSaveThatLosesOnceTriesAgain(t *testing.T) {
	backend := newFakeBackend()
	store := newConditionalTestStore(backend)
	cookie := saveNew(t, store.ServerSideStore, map[string]any{"ceremony": "A"})
	id := decodeCookieID(t, store.ServerSideStore, cookie)

	req, session := loadedRequest(t, store, cookie)
	loads := backend.loads
	backend.beforeConditional = func(string) {
		backend.beforeConditional = nil
		anotherRequestWrites(t, store, cookie, "marker", "set meanwhile")
	}

	w := httptest.NewRecorder()
	require.NoError(t, store.ChangeAndSave(req, w, session, set("locale", "pt-BR")))

	want := map[string]any{"ceremony": "A", "marker": "set meanwhile", "locale": "pt-BR"}
	assert.Equal(t, want, storedValues(t, store, backend, id))
	assert.Equal(t, want, session.Values)
	assert.Equal(t, 2, backend.conditionalUpdates)
	assert.Equal(t, 3, backend.loads-loads, "two fresh reads, and the other request's own")
	assert.Len(t, w.Result().Cookies(), 1)
}

// The retry is bounded: ten attempts, then the failure, with nothing of this request's written
// and no cookie.
func TestConditionalStore_ChangeAndSaveGivesUpAfterTenAttempts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := time.Now()
		backend := newFakeBackend()
		store := newConditionalTestStore(backend)
		cookie := saveNew(t, store.ServerSideStore, map[string]any{"ceremony": "A"})
		id := decodeCookieID(t, store.ServerSideStore, cookie)

		req, session := loadedRequest(t, store, cookie)
		writes := 0
		backend.beforeConditional = func(string) {
			writes++
			anotherRequestWrites(t, store, cookie, "counter", writes)
		}

		w := httptest.NewRecorder()
		err := store.ChangeAndSave(req, w, session, set("locale", "pt-BR"))

		require.ErrorIs(t, err, ErrChanged)
		assert.Equal(t, 10, backend.conditionalUpdates)
		assert.NotContains(t, storedValues(t, store, backend, id), "locale")
		assert.Empty(t, w.Result().Cookies())

		// Nine pauses, the longest allowed 25 ms more after each loss.
		waited := time.Since(started)
		assert.Positive(t, waited)
		assert.Less(t, waited, 1125*time.Millisecond)
	})
}

// A caller that leaves while the write waits to try again ends it there, in the middle of its pause,
// with nothing written and no cookie.
func TestConditionalStore_AWriteWaitingToTryAgainStopsWithItsCaller(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		backend := newFakeBackend()
		store := newConditionalTestStore(backend)
		cookie := saveNew(t, store.ServerSideStore, map[string]any{"ceremony": "A"})
		id := decodeCookieID(t, store.ServerSideStore, cookie)

		req, session := loadedRequest(t, store, cookie)
		writes := 0
		backend.beforeConditional = func(string) {
			writes++
			anotherRequestWrites(t, store, cookie, "counter", writes)
		}

		// Only the pauses take time here, so the caller leaves during one of them: the nine together
		// are far longer than this.
		const patience = time.Millisecond
		ctx, cancel := context.WithTimeout(req.Context(), patience)
		defer cancel()
		started := time.Now()
		w := httptest.NewRecorder()
		err := store.ChangeAndSave(req.WithContext(ctx), w, session, set("locale", "pt-BR"))

		require.ErrorIs(t, err, context.DeadlineExceeded)
		assert.Equal(t, patience, time.Since(started), "it does not wait its pause out")
		assert.Less(t, backend.conditionalUpdates, 10)
		assert.NotContains(t, storedValues(t, store, backend, id), "locale")
		assert.Empty(t, w.Result().Cookies())
	})
}

// A caller that has already left gets no further attempt, however short the pause drawn.
func TestPauseAfterLosses_ACallerAlreadyGone(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, pauseAfterLosses(ctx, 1), context.Canceled)
	require.NoError(t, pauseAfterLosses(ctx, 0), "nothing precedes the first attempt")
}

// losesLastTo is the interleaving the bound must not misread: unrelated writes win every comparison
// but the last, and then last wins that one. The change refuses any session not holding
// ceremony A, as a ceremony's writes do.
type losesLastTo struct {
	name string
	last func(t *testing.T, store *ConditionalStore, backend *fakeBackend, cookie *http.Cookie, id string)
	want error
}

var errNotCeremonyA = errors.New("the session no longer holds ceremony A")

func onlyWhileCeremonyA(key string, value any) func(map[string]any) error {
	return func(values map[string]any) error {
		if values["ceremony"] != "A" {
			return errNotCeremonyA
		}
		values[key] = value
		return nil
	}
}

var lastLosses = []losesLastTo{
	{"the row removed", func(_ *testing.T, _ *ConditionalStore, backend *fakeBackend, _ *http.Cookie, id string) {
		delete(backend.rows, id)
	}, ErrNotFound},
	{"a write the change refuses", func(t *testing.T, store *ConditionalStore, _ *fakeBackend, cookie *http.Cookie, _ string) {
		anotherRequestWrites(t, store, cookie, "ceremony", "B")
	}, errNotCeremonyA},
}

// What won the last comparison is answered as it would be had it won the first: a row removed is
// ErrNotFound and a write the change refuses is the change's refusal, not the bounded loss to
// unrelated writes, which the ceremony store would answer as a fault rather than as a replaced
// ceremony (#579).
func TestConditionalStore_ChangeAndSaveThatLosesLastAnswersWhatWon(t *testing.T) {
	for _, tc := range lastLosses {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				backend := newFakeBackend()
				store := newConditionalTestStore(backend)
				cookie := saveNew(t, store.ServerSideStore, map[string]any{"ceremony": "A"})
				id := decodeCookieID(t, store.ServerSideStore, cookie)

				req, session := loadedRequest(t, store, cookie)
				attempt := 0
				backend.beforeConditional = func(string) {
					attempt++
					if attempt == conditionalAttempts {
						tc.last(t, store, backend, cookie, id)
						return
					}
					anotherRequestWrites(t, store, cookie, "counter", attempt)
				}

				w := httptest.NewRecorder()
				err := store.ChangeAndSave(req, w, session, onlyWhileCeremonyA("locale", "pt-BR"))

				require.ErrorIs(t, err, tc.want)
				require.NotErrorIs(t, err, ErrChanged)
				assert.Equal(t, conditionalAttempts, backend.conditionalUpdates)
				if _, stored := backend.rows[id]; stored {
					assert.NotContains(t, storedValues(t, store, backend, id), "locale")
				}
				assert.Empty(t, w.Result().Cookies())
			})
		})
	}
}

// Several tabs of one browser signing in at the same moment write one session, each write making the
// others' comparisons lose. A write that loses to each step of four other tabs lands all the same.
func TestConditionalStore_AWriteThatLosesToOtherTabsSigningInLands(t *testing.T) {
	const otherTabsWrites = 8
	for name, change := range map[string]func(*ConditionalStore, http.ResponseWriter, *http.Request, *Session) error{
		"save": func(store *ConditionalStore, w http.ResponseWriter, r *http.Request, session *Session) error {
			return store.ChangeAndSave(r, w, session, set("locale", "pt-BR"))
		},
		"rotation": func(store *ConditionalStore, w http.ResponseWriter, r *http.Request, session *Session) error {
			return store.ChangeAndRegenerate(w, r, session, set("locale", "pt-BR"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				backend := newFakeBackend()
				store := newConditionalTestStore(backend)
				cookie := saveNew(t, store.ServerSideStore, map[string]any{"ceremony": "A"})

				req, session := loadedRequest(t, store, cookie)
				writes := 0
				backend.beforeConditional = func(string) {
					if writes < otherTabsWrites {
						writes++
						anotherRequestWrites(t, store, cookie, "counter", writes)
					}
				}

				require.NoError(t, change(store, httptest.NewRecorder(), req, session))
				stored := storedValues(t, store, backend, session.ID)
				assert.Equal(t, "pt-BR", stored["locale"])
				assert.EqualValues(t, otherTabsWrites, stored["counter"], "the other tabs' writes are kept")
			})
		})
	}
}

func TestConditionalStore_ChangeAndSaveFailureIsReturnedAndSetsNoCookie(t *testing.T) {
	backend := newFakeBackend()
	store := newConditionalTestStore(backend)
	cookie := saveNew(t, store.ServerSideStore, map[string]any{"ceremony": "A"})

	t.Run("fresh read", func(t *testing.T) {
		req, session := loadedRequest(t, store, cookie)
		cause := errors.New("the database is unreachable")
		backend.loadErr = cause
		defer func() { backend.loadErr = nil }()

		w := httptest.NewRecorder()
		err := store.ChangeAndSave(req, w, session, set("locale", "pt-BR"))

		require.ErrorIs(t, err, cause)
		require.NotErrorIs(t, err, ErrNotFound)
		assert.Empty(t, w.Result().Cookies())
	})

	t.Run("conditional write", func(t *testing.T) {
		req, session := loadedRequest(t, store, cookie)
		cause := errors.New("the database is unreachable")
		backend.conditionalUpdateErr = cause
		defer func() { backend.conditionalUpdateErr = nil }()
		updates := backend.conditionalUpdates

		w := httptest.NewRecorder()
		err := store.ChangeAndSave(req, w, session, set("locale", "pt-BR"))

		require.ErrorIs(t, err, cause)
		assert.Equal(t, 1, backend.conditionalUpdates-updates, "a failure is not a lost race, and is not retried")
		assert.Empty(t, w.Result().Cookies())
	})

	t.Run("first create", func(t *testing.T) {
		backend := newFakeBackend()
		store := newConditionalTestStore(backend)
		req := httptest.NewRequest("GET", "/", nil)
		session, err := store.Get(req, storeTestName)
		require.NoError(t, err)
		session.Values["unsaved"] = "kept"
		cause := errors.New("the database is unreachable")
		backend.createErr = cause

		w := httptest.NewRecorder()
		err = store.ChangeAndSave(req, w, session, set("marker", "set"))

		require.ErrorIs(t, err, cause)
		assert.Equal(t, 1, backend.creates, "a storage failure is not retried")
		assert.Empty(t, backend.rows)
		assert.Empty(t, w.Result().Cookies())
		assert.Empty(t, session.ID)
		assert.True(t, session.IsNew)
		assert.Equal(t, map[string]any{"unsaved": "kept"}, session.Values)
	})
}

// A session never stored has no row anyone could have written in between, so the change is
// applied to an empty session and the row created, as a first save creates one. Only the change
// is written: whatever else the request put in its copy is not this write's.
func TestConditionalStore_ChangeAndSaveOfANeverStoredSessionCreatesIt(t *testing.T) {
	backend := newFakeBackend()
	store := newConditionalTestStore(backend)

	req := httptest.NewRequest("GET", "/", nil)
	session, err := store.Get(req, storeTestName)
	require.NoError(t, err)
	session.Values["unsaved"] = "not this write's"

	w := httptest.NewRecorder()
	require.NoError(t, store.ChangeAndSave(req, w, session, set("marker", "set")))

	cookies := w.Result().Cookies()
	require.Len(t, cookies, 1)
	id := decodeCookieID(t, store.ServerSideStore, cookies[0])
	assert.Equal(t, map[string]any{"marker": "set"}, storedValues(t, store, backend, id))
	assert.Equal(t, id, session.ID)
	assert.False(t, session.IsNew)
	assert.Equal(t, map[string]any{"marker": "set"}, session.Values)
}

// Which lifetime the row gets follows the values written, not the copy the request read.
func TestConditionalStore_ChangeAndSaveIsAuthenticatedByTheValuesItWrites(t *testing.T) {
	backend := newFakeBackend()
	store := newConditionalTestStore(backend)
	cookie := saveNew(t, store.ServerSideStore, map[string]any{"ceremony": "A"})

	req, session := loadedRequest(t, store, cookie)
	anotherRequestWrites(t, store, cookie, "SessionIdentifier", "the user's session")

	require.NoError(t, store.ChangeAndSave(req, httptest.NewRecorder(), session, set("locale", "pt-BR")))
	assert.True(t, backend.lastAuthenticated)
}

// --- ChangeAndRegenerate ----------------------------------------------------------------------

func TestConditionalStore_ChangeAndRegenerateMovesTheFreshValuesToANewIdentifier(t *testing.T) {
	backend := newFakeBackend()
	store := newConditionalTestStore(backend)
	cookie := saveNew(t, store.ServerSideStore, map[string]any{"ceremony": "A"})
	oldID := decodeCookieID(t, store.ServerSideStore, cookie)

	req, session := loadedRequest(t, store, cookie)
	anotherRequestWrites(t, store, cookie, "marker", "set meanwhile")

	w := httptest.NewRecorder()
	require.NoError(t, store.ChangeAndRegenerate(w, req, session, set("state", "password verified")))

	cookies := w.Result().Cookies()
	require.Len(t, cookies, 1)
	newID := decodeCookieID(t, store.ServerSideStore, cookies[0])
	assert.NotEqual(t, oldID, newID)
	assert.NotContains(t, backend.rows, oldID)
	assert.Len(t, backend.rows, 1)

	want := map[string]any{"ceremony": "A", "marker": "set meanwhile", "state": "password verified"}
	assert.Equal(t, want, storedValues(t, store, backend, newID))
	assert.Equal(t, want, session.Values)
	assert.Equal(t, newID, session.ID)
	assert.False(t, session.IsNew)
}

// A request that rotates twice, as a sign-in does when the session it rotated for turns out to be
// gone, tells the browser one identifier, the last, and leaves the answer's other cookies alone.
func TestConditionalStore_TwoRotationsInOneAnswerSetOneCookie(t *testing.T) {
	backend := newFakeBackend()
	store := newConditionalTestStore(backend)
	req, session := loadedRequest(t, store, saveNew(t, store.ServerSideStore, map[string]any{"ceremony": "A"}))

	w := httptest.NewRecorder()
	http.SetCookie(w, &http.Cookie{Name: "another", Value: "kept"})
	require.NoError(t, store.ChangeAndRegenerate(w, req, session, set("step", 1)))
	require.NoError(t, store.ChangeAndRegenerate(w, req, session, set("step", 2)))

	cookies := w.Result().Cookies()
	require.Len(t, cookies, 2)
	assert.Equal(t, "another", cookies[0].Name)
	assert.Equal(t, session.ID, decodeCookieID(t, store.ServerSideStore, cookies[1]))
	assert.Equal(t, map[string]any{"ceremony": "A", "step": 2}, storedValues(t, store, backend, session.ID))
}

// The old row written between the fresh read and its removal: it is kept, the new row built from
// the stale read is removed, and the attempt repeated from a fresh read.
func TestConditionalStore_ChangeAndRegenerateThatLosesRemovesItsNewRowAndTriesAgain(t *testing.T) {
	backend := newFakeBackend()
	store := newConditionalTestStore(backend)
	cookie := saveNew(t, store.ServerSideStore, map[string]any{"ceremony": "A"})
	oldID := decodeCookieID(t, store.ServerSideStore, cookie)

	req, session := loadedRequest(t, store, cookie)
	var firstNewRows []string
	backend.beforeConditional = func(id string) {
		backend.beforeConditional = nil
		require.Equal(t, oldID, id, "the conditional removal is of the old row")
		for rowID := range backend.rows {
			if rowID != oldID {
				firstNewRows = append(firstNewRows, rowID)
			}
		}
		anotherRequestWrites(t, store, cookie, "ceremony", "B")
	}

	w := httptest.NewRecorder()
	require.NoError(t, store.ChangeAndRegenerate(w, req, session, set("state", "password verified")))

	require.Len(t, firstNewRows, 1, "the first attempt had written its new row before the removal")
	assert.NotContains(t, backend.rows, firstNewRows[0], "the losing attempt's new row is removed")
	assert.NotContains(t, backend.rows, oldID)
	require.Len(t, backend.rows, 1)

	cookies := w.Result().Cookies()
	require.Len(t, cookies, 1, "one cookie, for the attempt that won")
	newID := decodeCookieID(t, store.ServerSideStore, cookies[0])
	assert.Equal(t, map[string]any{"ceremony": "B", "state": "password verified"}, storedValues(t, store, backend, newID))
	assert.Equal(t, 2, backend.conditionalDeletes)
}

// A row gone since the request read it is not re-created under a new identifier: that is what
// would put a stale session back after another request rotated it away.
func TestConditionalStore_ChangeAndRegenerateOfAGoneRowAnswersNotFound(t *testing.T) {
	backend := newFakeBackend()
	store := newConditionalTestStore(backend)
	cookie := saveNew(t, store.ServerSideStore, map[string]any{"ceremony": "A"})
	oldID := decodeCookieID(t, store.ServerSideStore, cookie)

	req, session := loadedRequest(t, store, cookie)
	delete(backend.rows, oldID)
	creates := backend.creates

	w := httptest.NewRecorder()
	err := store.ChangeAndRegenerate(w, req, session, set("state", "password verified"))

	require.ErrorIs(t, err, ErrNotFound)
	assert.Equal(t, creates, backend.creates)
	assert.Empty(t, backend.rows)
	assert.Empty(t, w.Result().Cookies())
	assert.Equal(t, oldID, session.ID)
}

func TestConditionalStore_ChangeAndRegenerateRefusedCreatesNothing(t *testing.T) {
	backend := newFakeBackend()
	store := newConditionalTestStore(backend)
	cookie := saveNew(t, store.ServerSideStore, map[string]any{"ceremony": "A"})
	oldID := decodeCookieID(t, store.ServerSideStore, cookie)

	req, session := loadedRequest(t, store, cookie)
	creates := backend.creates
	replaced := errors.New("the ceremony was replaced")

	w := httptest.NewRecorder()
	err := store.ChangeAndRegenerate(w, req, session, func(map[string]any) error { return replaced })

	require.ErrorIs(t, err, replaced)
	assert.Equal(t, creates, backend.creates)
	assert.Contains(t, backend.rows, oldID)
	assert.Len(t, backend.rows, 1)
	assert.Empty(t, w.Result().Cookies())
}

// Losing ten times gives up with the old row as the other request left it, no new row
// standing, and no cookie.
func TestConditionalStore_ChangeAndRegenerateGivesUpAfterTenAttempts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := time.Now()
		backend := newFakeBackend()
		store := newConditionalTestStore(backend)
		cookie := saveNew(t, store.ServerSideStore, map[string]any{"ceremony": "A"})
		oldID := decodeCookieID(t, store.ServerSideStore, cookie)

		req, session := loadedRequest(t, store, cookie)
		writes := 0
		backend.beforeConditional = func(string) {
			writes++
			anotherRequestWrites(t, store, cookie, "counter", writes)
		}

		w := httptest.NewRecorder()
		err := store.ChangeAndRegenerate(w, req, session, set("state", "password verified"))

		require.ErrorIs(t, err, ErrChanged)
		assert.Equal(t, 10, backend.conditionalDeletes)
		require.Len(t, backend.rows, 1)
		assert.Equal(t, map[string]any{"ceremony": "A", "counter": 10}, storedValues(t, store, backend, oldID))
		assert.Empty(t, w.Result().Cookies())
		assert.Equal(t, oldID, session.ID)

		// Nine pauses, the longest allowed 25 ms more after each loss.
		waited := time.Since(started)
		assert.Positive(t, waited)
		assert.Less(t, waited, 1125*time.Millisecond)
	})
}

// The rotation's twin of ChangeAndSaveThatLosesLastAnswersWhatWon: the last losing attempt's new
// row is removed as every losing one is, and then what won is answered.
func TestConditionalStore_ChangeAndRegenerateThatLosesLastAnswersWhatWon(t *testing.T) {
	for _, tc := range lastLosses {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				backend := newFakeBackend()
				store := newConditionalTestStore(backend)
				cookie := saveNew(t, store.ServerSideStore, map[string]any{"ceremony": "A"})
				oldID := decodeCookieID(t, store.ServerSideStore, cookie)

				req, session := loadedRequest(t, store, cookie)
				attempt := 0
				backend.beforeConditional = func(string) {
					attempt++
					if attempt == conditionalAttempts {
						tc.last(t, store, backend, cookie, oldID)
						return
					}
					anotherRequestWrites(t, store, cookie, "counter", attempt)
				}

				w := httptest.NewRecorder()
				err := store.ChangeAndRegenerate(w, req, session, onlyWhileCeremonyA("state", "password verified"))

				require.ErrorIs(t, err, tc.want)
				require.NotErrorIs(t, err, ErrChanged)
				assert.Equal(t, conditionalAttempts, backend.conditionalDeletes)
				for rowID := range backend.rows {
					assert.Equal(t, oldID, rowID, "every losing attempt's new row is removed")
				}
				assert.Empty(t, w.Result().Cookies())
				assert.Equal(t, oldID, session.ID)
			})
		})
	}
}

// The order a rotation rests on (#266) holds for the conditional one: a failure before the
// cookie emits no header at all.
func TestConditionalStore_ChangeAndRegenerateFailureEmitsNoCookie(t *testing.T) {
	t.Run("new row", func(t *testing.T) {
		backend := newFakeBackend()
		store := newConditionalTestStore(backend)
		cookie := saveNew(t, store.ServerSideStore, map[string]any{"ceremony": "A"})
		oldID := decodeCookieID(t, store.ServerSideStore, cookie)

		req, session := loadedRequest(t, store, cookie)
		cause := errors.New("the database is unreachable")
		backend.createErr = cause

		w := httptest.NewRecorder()
		err := store.ChangeAndRegenerate(w, req, session, set("state", "password verified"))

		require.ErrorIs(t, err, cause)
		assert.Empty(t, w.Result().Cookies())
		assert.Contains(t, backend.rows, oldID)
		assert.Equal(t, 0, backend.conditionalDeletes)
	})

	t.Run("conditional removal", func(t *testing.T) {
		backend := newFakeBackend()
		store := newConditionalTestStore(backend)
		cookie := saveNew(t, store.ServerSideStore, map[string]any{"ceremony": "A"})

		req, session := loadedRequest(t, store, cookie)
		cause := errors.New("the database is unreachable")
		backend.conditionalDeleteErr = cause

		w := httptest.NewRecorder()
		err := store.ChangeAndRegenerate(w, req, session, set("state", "password verified"))

		require.ErrorIs(t, err, cause)
		assert.Empty(t, w.Result().Cookies())
		assert.Equal(t, 1, backend.conditionalDeletes, "a failure is not a lost race, and is not retried")
	})

	t.Run("removal of the losing attempt's new row", func(t *testing.T) {
		backend := newFakeBackend()
		store := newConditionalTestStore(backend)
		cookie := saveNew(t, store.ServerSideStore, map[string]any{"ceremony": "A"})

		req, session := loadedRequest(t, store, cookie)
		cause := errors.New("the database is unreachable")
		backend.beforeConditional = func(string) {
			backend.beforeConditional = nil
			anotherRequestWrites(t, store, cookie, "ceremony", "B")
			backend.deleteErr = cause
		}

		w := httptest.NewRecorder()
		err := store.ChangeAndRegenerate(w, req, session, set("state", "password verified"))

		require.ErrorIs(t, err, cause)
		assert.Empty(t, w.Result().Cookies())
		assert.Equal(t, 1, backend.conditionalDeletes)
	})
}

// A session never stored is rotated as Regenerate rotates one: created, with nothing to remove.
func TestConditionalStore_ChangeAndRegenerateOfANeverStoredSessionCreatesWithoutRemoving(t *testing.T) {
	backend := newFakeBackend()
	store := newConditionalTestStore(backend)

	req := httptest.NewRequest("GET", "/", nil)
	session, err := store.Get(req, storeTestName)
	require.NoError(t, err)

	w := httptest.NewRecorder()
	require.NoError(t, store.ChangeAndRegenerate(w, req, session, set("state", "password verified")))

	assert.Equal(t, 1, backend.creates)
	assert.Equal(t, 0, backend.conditionalDeletes)
	cookies := w.Result().Cookies()
	require.Len(t, cookies, 1)
	id := decodeCookieID(t, store.ServerSideStore, cookies[0])
	assert.Equal(t, map[string]any{"state": "password verified"}, storedValues(t, store, backend, id))
}

// The conditional writes and the store's own must read and write the same rows, so a backend
// other than the store's is refused when the store is built, not at the first write.
func TestNewConditionalStore_RefusesABackendOtherThanTheStores(t *testing.T) {
	store := newTestStore(newFakeBackend(), false)

	conditional, err := NewConditionalStore(store, newFakeBackend())

	require.Error(t, err)
	assert.Nil(t, conditional)
}
