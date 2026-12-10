package sessionstore

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The shared session store's optional MaxLifetime rule (#1107 decision 9): when supplied, the
// store asks it with the request's context and a signed-in session's opened values on create,
// update, conditional update and touch, and hands the answer to its backend with the write. With
// no rule, or for a sign-in in progress, the backend receives none and behaves as before.

func maxLifetimeTestStore(t *testing.T, lifetime CookieLifetime) (*ConditionalStore, *fakeBackend) {
	t.Helper()
	backend := newFakeBackend()
	backend.expiresAt = keepTestNow.Add(keepTestRowLifetime)
	store, err := NewServerSideStore(backend, "SessionIdentifier", false, lifetime, storeTestPair(), nil)
	require.NoError(t, err)
	store.now = func() time.Time { return keepTestNow }
	conditional, err := NewConditionalStore(store, backend)
	require.NoError(t, err)
	return conditional, backend
}

// Every write and touch of a signed-in session asks the MaxLifetime rule with the request's
// context and the values being written (or refreshed), and hands the answer to the backend.
func TestServerSideStore_MaxLifetimeRuleIsAskedAndHandedToBackendOnEverySignedInWrite(t *testing.T) {
	type ctxMarker struct{}
	const wantLifetime = 30 * 24 * time.Hour

	newTracked := func(t *testing.T) (*ConditionalStore, *fakeBackend, *int, *any, *map[string]any) {
		t.Helper()
		var calls int
		var gotMarker any
		var gotValues map[string]any
		rule := func(ctx context.Context, values map[string]any) (time.Duration, error) {
			calls++
			gotMarker = ctx.Value(ctxMarker{})
			gotValues = values
			return wantLifetime, nil
		}
		store, backend := maxLifetimeTestStore(t, PersistentCookie(keepEverySignedInSession).WithMaxLifetime(rule))
		return store, backend, &calls, &gotMarker, &gotValues
	}

	markedRequest := func(cookie *http.Cookie, label string) *http.Request {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		if cookie != nil {
			req.AddCookie(cookie)
		}
		return req.WithContext(context.WithValue(req.Context(), ctxMarker{}, label))
	}

	t.Run("save create", func(t *testing.T) {
		store, backend, calls, gotMarker, gotValues := newTracked(t)
		req := markedRequest(nil, "save-create")
		session, err := store.Get(req, storeTestName)
		require.NoError(t, err)
		session.Values["SessionIdentifier"] = "sess-create"

		require.NoError(t, store.Save(req, httptest.NewRecorder(), session))

		assert.Equal(t, 1, *calls)
		assert.Equal(t, "save-create", *gotMarker)
		assert.Equal(t, "sess-create", (*gotValues)["SessionIdentifier"])
		assert.True(t, backend.lastMaxLifetimeOK)
		assert.Equal(t, wantLifetime, backend.lastMaxLifetime)
	})

	t.Run("save update", func(t *testing.T) {
		store, backend, calls, gotMarker, gotValues := newTracked(t)
		cookie := saveNew(t, store.ServerSideStore, map[string]any{"SessionIdentifier": "sess-update"})
		*calls, *gotMarker, *gotValues = 0, nil, nil
		backend.lastMaxLifetime, backend.lastMaxLifetimeOK = 0, false

		req := markedRequest(cookie, "save-update")
		session, err := store.Get(req, storeTestName)
		require.NoError(t, err)
		session.Values["extra"] = "v"

		require.NoError(t, store.Save(req, httptest.NewRecorder(), session))

		assert.Equal(t, 1, *calls)
		assert.Equal(t, "save-update", *gotMarker)
		assert.Equal(t, "sess-update", (*gotValues)["SessionIdentifier"])
		assert.True(t, backend.lastMaxLifetimeOK)
		assert.Equal(t, wantLifetime, backend.lastMaxLifetime)
	})

	t.Run("regenerate", func(t *testing.T) {
		store, backend, calls, gotMarker, gotValues := newTracked(t)
		req := markedRequest(nil, "regenerate")
		session, err := store.Get(req, storeTestName)
		require.NoError(t, err)
		session.Values["SessionIdentifier"] = "sess-regen"

		require.NoError(t, store.Regenerate(httptest.NewRecorder(), req, session))

		assert.Equal(t, 1, *calls)
		assert.Equal(t, "regenerate", *gotMarker)
		assert.Equal(t, "sess-regen", (*gotValues)["SessionIdentifier"])
		assert.True(t, backend.lastMaxLifetimeOK)
		assert.Equal(t, wantLifetime, backend.lastMaxLifetime)
	})

	t.Run("conditional create", func(t *testing.T) {
		store, backend, calls, gotMarker, gotValues := newTracked(t)
		req := markedRequest(nil, "conditional-create")
		session, err := store.Get(req, storeTestName)
		require.NoError(t, err)

		require.NoError(t, store.ChangeAndSave(req, httptest.NewRecorder(), session, func(v map[string]any) error {
			v["SessionIdentifier"] = "sess-cond-create"
			return nil
		}))

		assert.Equal(t, 1, *calls)
		assert.Equal(t, "conditional-create", *gotMarker)
		assert.Equal(t, "sess-cond-create", (*gotValues)["SessionIdentifier"])
		assert.True(t, backend.lastMaxLifetimeOK)
		assert.Equal(t, wantLifetime, backend.lastMaxLifetime)
	})

	t.Run("conditional update sees values after change", func(t *testing.T) {
		store, backend, calls, gotMarker, gotValues := newTracked(t)
		cookie := saveNew(t, store.ServerSideStore, map[string]any{"SessionIdentifier": "sess-before"})
		*calls, *gotMarker, *gotValues = 0, nil, nil
		backend.lastMaxLifetime, backend.lastMaxLifetimeOK = 0, false

		req := markedRequest(cookie, "conditional-update")
		session, err := store.Get(req, storeTestName)
		require.NoError(t, err)

		require.NoError(t, store.ChangeAndSave(req, httptest.NewRecorder(), session, func(v map[string]any) error {
			v["SessionIdentifier"] = "sess-after"
			return nil
		}))

		assert.Equal(t, 1, *calls)
		assert.Equal(t, "conditional-update", *gotMarker)
		assert.Equal(t, "sess-after", (*gotValues)["SessionIdentifier"])
		assert.True(t, backend.lastMaxLifetimeOK)
		assert.Equal(t, wantLifetime, backend.lastMaxLifetime)
	})

	t.Run("conditional rotation sees newly bound session", func(t *testing.T) {
		store, backend, calls, gotMarker, gotValues := newTracked(t)
		cookie := saveNew(t, store.ServerSideStore, map[string]any{"ceremony": "in-progress"})
		*calls, *gotMarker, *gotValues = 0, nil, nil
		backend.lastMaxLifetime, backend.lastMaxLifetimeOK = 0, false

		req := markedRequest(cookie, "conditional-rotate")
		session, err := store.Get(req, storeTestName)
		require.NoError(t, err)

		require.NoError(t, store.ChangeAndRegenerate(httptest.NewRecorder(), req, session, func(v map[string]any) error {
			v["SessionIdentifier"] = "sess-bound"
			return nil
		}))

		assert.Equal(t, 1, *calls)
		assert.Equal(t, "conditional-rotate", *gotMarker)
		assert.Equal(t, "sess-bound", (*gotValues)["SessionIdentifier"])
		assert.True(t, backend.lastMaxLifetimeOK)
		assert.Equal(t, wantLifetime, backend.lastMaxLifetime)
	})

	t.Run("touch on stale refresh", func(t *testing.T) {
		store, backend, calls, gotMarker, gotValues := newTracked(t)
		cookie := saveNew(t, store.ServerSideStore, map[string]any{"SessionIdentifier": "sess-touch"})
		id := decodeCookieID(t, store.ServerSideStore, cookie)
		backend.rows[id].LastAccessed = keepTestNow.Add(-time.Minute)
		*calls, *gotMarker, *gotValues = 0, nil, nil
		backend.lastMaxLifetime, backend.lastMaxLifetimeOK = 0, false

		req := markedRequest(cookie, "refresh-touch")
		_, _ = readSession(t, store.ServerSideStore, req, true)

		assert.Equal(t, 1, *calls)
		assert.Equal(t, "refresh-touch", *gotMarker)
		assert.Equal(t, "sess-touch", (*gotValues)["SessionIdentifier"])
		assert.Equal(t, 1, backend.touches)
		assert.True(t, backend.lastMaxLifetimeOK)
		assert.Equal(t, wantLifetime, backend.lastMaxLifetime)
	})
}

// A sign-in in progress holds no signed-in session yet: the MaxLifetime rule is never asked on any
// write or touch, and the backend receives no override.
func TestServerSideStore_MaxLifetimeRuleIsNotAskedForSignInInProgress(t *testing.T) {
	asked := 0
	rule := func(context.Context, map[string]any) (time.Duration, error) {
		asked++
		return 30 * 24 * time.Hour, nil
	}
	store, backend := maxLifetimeTestStore(t, PersistentCookie(keepEverySignedInSession).WithMaxLifetime(rule))

	writeEveryWay(t, store, map[string]any{"ceremony": "in-progress"})
	assert.Zero(t, asked)
	assert.False(t, backend.lastMaxLifetimeOK)

	cookie := saveNew(t, store.ServerSideStore, map[string]any{"ceremony": "stale"})
	id := decodeCookieID(t, store.ServerSideStore, cookie)
	backend.rows[id].LastAccessed = keepTestNow.Add(-time.Minute)
	_, _ = readSession(t, store.ServerSideStore, requestWith(cookie), true)

	assert.Zero(t, asked)
	assert.Equal(t, 1, backend.touches)
	assert.False(t, backend.lastMaxLifetimeOK)
}

// With no MaxLifetime rule, as on the admin console or a store built without one, no maximum
// lifetime is attached to any write or touch and the store behaves as before.
func TestServerSideStore_WithNoMaxLifetimeRuleBackendReceivesNone(t *testing.T) {
	for name, lifetime := range map[string]CookieLifetime{
		"browser session cookie":  BrowserSessionCookie,
		"persistent without rule": PersistentCookie(keepEverySignedInSession),
	} {
		t.Run(name, func(t *testing.T) {
			store, backend := maxLifetimeTestStore(t, lifetime)
			writeEveryWay(t, store, signedInValues())
			assert.False(t, backend.lastMaxLifetimeOK)

			cookie := saveNew(t, store.ServerSideStore, signedInValues())
			id := decodeCookieID(t, store.ServerSideStore, cookie)
			backend.rows[id].LastAccessed = keepTestNow.Add(-time.Minute)
			_, _ = readSession(t, store.ServerSideStore, requestWith(cookie), true)

			assert.Equal(t, 1, backend.touches)
			assert.False(t, backend.lastMaxLifetimeOK)
		})
	}
}

// When the MaxLifetime rule fails, the write or touch fails with that cause, nothing reaches the
// backend, and no cookie is emitted.
func TestServerSideStore_MaxLifetimeRuleErrorFailsWriteWithoutCallingBackendOrSettingCookie(t *testing.T) {
	cause := errors.New("user session unreadable")
	failRule := false
	rule := func(context.Context, map[string]any) (time.Duration, error) {
		if failRule {
			return 0, cause
		}
		return 24 * time.Hour, nil
	}

	t.Run("save create", func(t *testing.T) {
		failRule = true
		store, backend := maxLifetimeTestStore(t, PersistentCookie(keepEverySignedInSession).WithMaxLifetime(rule))
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		w := httptest.NewRecorder()
		session, err := store.Get(req, storeTestName)
		require.NoError(t, err)
		session.Values["SessionIdentifier"] = "sess-1"

		err = store.Save(req, w, session)

		require.ErrorIs(t, err, cause)
		assert.Zero(t, backend.creates)
		assert.Empty(t, w.Result().Header.Values("Set-Cookie"))
	})

	t.Run("save update", func(t *testing.T) {
		failRule = false
		store, backend := maxLifetimeTestStore(t, PersistentCookie(keepEverySignedInSession).WithMaxLifetime(rule))
		cookie := saveNew(t, store.ServerSideStore, signedInValues())
		failRule = true

		req := requestWith(cookie)
		w := httptest.NewRecorder()
		session, err := store.Get(req, storeTestName)
		require.NoError(t, err)

		err = store.Save(req, w, session)

		require.ErrorIs(t, err, cause)
		assert.Zero(t, backend.updates)
		assert.Empty(t, w.Result().Header.Values("Set-Cookie"))
	})

	t.Run("regenerate", func(t *testing.T) {
		failRule = false
		store, backend := maxLifetimeTestStore(t, PersistentCookie(keepEverySignedInSession).WithMaxLifetime(rule))
		cookie := saveNew(t, store.ServerSideStore, signedInValues())
		createsBefore := backend.creates
		failRule = true

		req := requestWith(cookie)
		w := httptest.NewRecorder()
		session, err := store.Get(req, storeTestName)
		require.NoError(t, err)

		err = store.Regenerate(w, req, session)

		require.ErrorIs(t, err, cause)
		assert.Equal(t, createsBefore, backend.creates)
		assert.Zero(t, backend.deletes)
		assert.Empty(t, w.Result().Header.Values("Set-Cookie"))
	})

	t.Run("conditional update", func(t *testing.T) {
		failRule = false
		store, backend := maxLifetimeTestStore(t, PersistentCookie(keepEverySignedInSession).WithMaxLifetime(rule))
		cookie := saveNew(t, store.ServerSideStore, signedInValues())
		failRule = true

		req := requestWith(cookie)
		w := httptest.NewRecorder()
		session, err := store.Get(req, storeTestName)
		require.NoError(t, err)

		err = store.ChangeAndSave(req, w, session, func(v map[string]any) error {
			v["changed"] = true
			return nil
		})

		require.ErrorIs(t, err, cause)
		assert.Zero(t, backend.conditionalUpdates)
		assert.Empty(t, w.Result().Header.Values("Set-Cookie"))
	})

	t.Run("conditional rotation", func(t *testing.T) {
		failRule = false
		store, backend := maxLifetimeTestStore(t, PersistentCookie(keepEverySignedInSession).WithMaxLifetime(rule))
		cookie := saveNew(t, store.ServerSideStore, signedInValues())
		createsBefore := backend.creates
		failRule = true

		req := requestWith(cookie)
		w := httptest.NewRecorder()
		session, err := store.Get(req, storeTestName)
		require.NoError(t, err)

		err = store.ChangeAndRegenerate(w, req, session, func(v map[string]any) error {
			v["SessionIdentifier"] = "sess-new"
			return nil
		})

		require.ErrorIs(t, err, cause)
		assert.Equal(t, createsBefore, backend.creates)
		assert.Zero(t, backend.conditionalDeletes)
		assert.Empty(t, w.Result().Header.Values("Set-Cookie"))
	})

	t.Run("touch on stale refresh", func(t *testing.T) {
		failRule = false
		store, backend := maxLifetimeTestStore(t, PersistentCookie(keepEverySignedInSession).WithMaxLifetime(rule))
		cookie := saveNew(t, store.ServerSideStore, signedInValues())
		id := decodeCookieID(t, store.ServerSideStore, cookie)
		backend.rows[id].LastAccessed = keepTestNow.Add(-time.Minute)
		failRule = true

		req := requestWith(cookie)
		var getErr error
		w := httptest.NewRecorder()
		Refreshing(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			_, getErr = store.Get(r, storeTestName)
		})).ServeHTTP(w, req)

		require.ErrorIs(t, getErr, cause)
		assert.Zero(t, backend.touches)
		assert.Empty(t, w.Result().Header.Values("Set-Cookie"))
	})
}

// When a read does not touch (row still fresh within TouchThreshold, or a persistent store outside
// Refreshing), the MaxLifetime rule is not asked.
func TestServerSideStore_MaxLifetimeRuleIsNotAskedWhenTouchIsSkipped(t *testing.T) {
	asked := 0
	rule := func(context.Context, map[string]any) (time.Duration, error) {
		asked++
		return 24 * time.Hour, nil
	}
	store, backend := maxLifetimeTestStore(t, PersistentCookie(keepEverySignedInSession).WithMaxLifetime(rule))
	cookie := saveNew(t, store.ServerSideStore, signedInValues())
	id := decodeCookieID(t, store.ServerSideStore, cookie)
	asked = 0

	t.Run("fresh row within TouchThreshold", func(t *testing.T) {
		backend.rows[id].LastAccessed = keepTestNow.Add(-TouchThreshold)
		_, _ = readSession(t, store.ServerSideStore, requestWith(cookie), true)
		assert.Zero(t, asked)
		assert.Zero(t, backend.touches)
	})

	t.Run("stale row outside Refreshing", func(t *testing.T) {
		backend.rows[id].LastAccessed = keepTestNow.Add(-time.Minute)
		_, _ = readSession(t, store.ServerSideStore, requestWith(cookie), false)
		assert.Zero(t, asked)
		assert.Zero(t, backend.touches)
	})
}

// A signed-in session whose MaxLifetime rule gives a row living past 400 days keeps its uncapped
// row expiry while its kept cookie asks for at most 400 days (34,560,000 seconds) on create,
// update, conditional update, conditional rotation and refresh (#1107 decisions 2 and 9).
func TestServerSideStore_SignedInRowLivingPast400DaysFromMaxLifetimeRuleGets400DayCookie(t *testing.T) {
	const (
		thirtyDays      = 30 * 24 * time.Hour
		fiveHundredDays = 500 * 24 * time.Hour
		fourHundredSec  = 34560000
	)

	for name, tc := range map[string]struct {
		maxLifetime time.Duration
		wantMaxAge  int
	}{
		"30 days within cap":          {maxLifetime: thirtyDays, wantMaxAge: 2592000},
		"500 days capped at 400 days": {maxLifetime: fiveHundredDays, wantMaxAge: fourHundredSec},
	} {
		t.Run(name, func(t *testing.T) {
			rule := func(context.Context, map[string]any) (time.Duration, error) {
				return tc.maxLifetime, nil
			}
			store, backend := maxLifetimeTestStore(t, PersistentCookie(keepEverySignedInSession).WithMaxLifetime(rule))
			backend.expiryFromContext = keepTestNow.Add
			wantRowExpiry := keepTestNow.Add(tc.maxLifetime)

			// Create via Save.
			created := saveNew(t, store.ServerSideStore, signedInValues())
			id := decodeCookieID(t, store.ServerSideStore, created)
			assert.Equal(t, tc.wantMaxAge, created.MaxAge, "create cookie Max-Age")
			assert.Equal(t, wantRowExpiry, backend.rows[id].ExpiresAt, "create row expiry stays uncapped")

			// Update via Save.
			req := requestWith(created)
			session, err := store.Get(req, storeTestName)
			require.NoError(t, err)
			w := httptest.NewRecorder()
			require.NoError(t, store.Save(req, w, session))
			_, updatedCookie := theSessionCookie(t, store, w)
			assert.Equal(t, tc.wantMaxAge, updatedCookie.MaxAge, "update cookie Max-Age")
			assert.Equal(t, wantRowExpiry, backend.rows[id].ExpiresAt, "update row expiry stays uncapped")

			// Conditional update via ChangeAndSave.
			req = requestWith(updatedCookie)
			session, err = store.Get(req, storeTestName)
			require.NoError(t, err)
			w = httptest.NewRecorder()
			require.NoError(t, store.ChangeAndSave(req, w, session, func(v map[string]any) error {
				v["updated"] = true
				return nil
			}))
			_, condCookie := theSessionCookie(t, store, w)
			assert.Equal(t, tc.wantMaxAge, condCookie.MaxAge, "conditional update cookie Max-Age")
			assert.Equal(t, wantRowExpiry, backend.rows[id].ExpiresAt, "conditional update row expiry stays uncapped")

			// Refresh / touch on stale row.
			backend.rows[id].LastAccessed = keepTestNow.Add(-time.Minute)
			_, refreshed := readSession(t, store.ServerSideStore, requestWith(condCookie), true)
			require.Len(t, refreshed, 1)
			assert.Equal(t, tc.wantMaxAge, refreshed[0].MaxAge, "refresh cookie Max-Age")
			assert.Equal(t, wantRowExpiry, backend.rows[id].ExpiresAt, "refresh row expiry stays uncapped")

			// Conditional rotation via ChangeAndRegenerate.
			req = requestWith(refreshed[0])
			session, err = store.Get(req, storeTestName)
			require.NoError(t, err)
			w = httptest.NewRecorder()
			require.NoError(t, store.ChangeAndRegenerate(w, req, session, func(v map[string]any) error {
				v["rotated"] = true
				return nil
			}))
			_, rotatedCookie := theSessionCookie(t, store, w)
			rotatedID := decodeCookieID(t, store.ServerSideStore, rotatedCookie)
			assert.Equal(t, tc.wantMaxAge, rotatedCookie.MaxAge, "rotated cookie Max-Age")
			assert.Equal(t, wantRowExpiry, backend.rows[rotatedID].ExpiresAt, "rotated row expiry stays uncapped")
		})
	}
}
