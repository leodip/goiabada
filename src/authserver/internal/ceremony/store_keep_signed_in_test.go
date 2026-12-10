package ceremony

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/sessionkeys"
	"github.com/leodip/goiabada/core/sessionstore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// /auth/completed records the answer the password page's Keep me signed in box was given in the
// browser session, where the auth server's Keep users signed in rule reads it on every cookie write
// (#743 decisions 2 and 5): true ticked, false unticked, and no key at all when the password was
// entered with no box.

// signedInStep is a browser session holding ceremony A beside the answer an earlier sign-in of the
// browser recorded (none when earlier is zero), and a step's request of ceremony A that has read it.
func signedInStep(t *testing.T, ceremonyStore *Store, store *sessionstore.ServerSideStore,
	earlier KeepSignedIn) ([]*http.Cookie, *http.Request) {

	t.Helper()
	ac := NewAuthContext(Request{CeremonyID: ceremonyA, ClientID: "client-a"})
	ac.UserID = userA
	ac.AuthState = AuthStateAuthenticationCompleted
	values := map[string]any{
		sessionkeys.AuthContexts:      heldJSON(t, ac),
		sessionkeys.SessionIdentifier: "the-earlier-user-session",
	}
	if earlier.NeverOutlives {
		values[sessionkeys.NeverKeepSignedIn] = true
	} else if earlier.Answer != nil {
		values[sessionkeys.KeepSignedIn] = *earlier.Answer
	}
	cookies := seedBrowserSession(t, store, values)

	stepReq := namingRequest(http.MethodGet, cookies, ceremonyA, "")
	loaded, err := ceremonyStore.GetAuthContext(stepReq)
	require.NoError(t, err)
	require.Equal(t, ceremonyA, loaded.Request().CeremonyID)
	return cookies, stepReq
}

// storedValues is the browser session the cookies name, as the store holds it.
func storedValues(t *testing.T, store *sessionstore.ServerSideStore, cookies []*http.Cookie) map[string]any {
	t.Helper()
	sess, err := store.Get(browserRequest(cookies), realStoreSessionName)
	require.NoError(t, err)
	require.False(t, sess.IsNew, "the cookies name a stored session")
	return sess.Values
}

// assertKeepSignedIn holds values to the record want: NeverKeepSignedIn set with no KeepSignedIn
// when want.NeverOutlives is true, or no NeverKeepSignedIn beside the bool under
// sessionkeys.KeepSignedIn (or no key at all for a nil Answer).
func assertKeepSignedIn(t *testing.T, want KeepSignedIn, values map[string]any) {
	t.Helper()
	if want.NeverOutlives {
		assert.Equal(t, true, values[sessionkeys.NeverKeepSignedIn], "never-outlives mark is recorded")
		assert.NotContains(t, values, sessionkeys.KeepSignedIn, "never-outlives leaves no KeepSignedIn answer")
		return
	}
	assert.NotContains(t, values, sessionkeys.NeverKeepSignedIn, "never-outlives mark is cleared")
	if want.Answer == nil {
		assert.NotContains(t, values, sessionkeys.KeepSignedIn, "a password entered with no box leaves no answer")
		return
	}
	assert.Equal(t, *want.Answer, values[sessionkeys.KeepSignedIn])
}

// keepSignedInCases is every answer/mark recorded over every answer/mark an earlier sign-in left.
func keepSignedInCases() []struct {
	name            string
	earlier, answer KeepSignedIn
} {
	ticked, unticked := true, false
	answers := []struct {
		name   string
		answer KeepSignedIn
	}{
		{"ticked", KeepSignedIn{Answer: &ticked}},
		{"unticked", KeepSignedIn{Answer: &unticked}},
		{"no box", KeepSignedIn{}},
		{"never-outlives", KeepSignedIn{NeverOutlives: true}},
	}

	var cases []struct {
		name            string
		earlier, answer KeepSignedIn
	}
	for _, earlier := range answers {
		for _, answer := range answers {
			cases = append(cases, struct {
				name            string
				earlier, answer KeepSignedIn
			}{answer.name + " over " + earlier.name, earlier.answer, answer.answer})
		}
	}
	return cases
}

// The create arm's rotation records the answer in the same write that binds the user session, so
// the sign-in reaches the browser as one Set-Cookie that already follows it.
func TestRegenerateSessionAndBind_RecordsTheKeepMeSignedInAnswer(t *testing.T) {
	for _, tc := range keepSignedInCases() {
		t.Run(tc.name, func(t *testing.T) {
			ceremonyStore, store, _ := newRealStore(t)
			_, stepReq := signedInStep(t, ceremonyStore, store, tc.earlier)
			rr := httptest.NewRecorder()

			require.NoError(t, ceremonyStore.RegenerateSessionAndBind(rr, stepReq, ceremonyA, userA,
				"the-new-user-session", tc.answer))

			rotated := rr.Result().Cookies()
			require.Len(t, rotated, 1, "one Set-Cookie")
			values := storedValues(t, store, rotated)
			assert.Equal(t, "the-new-user-session", values[sessionkeys.SessionIdentifier])
			assertKeepSignedIn(t, tc.answer, values)
		})
	}
}

// A refused rotation records nothing: the answer an earlier sign-in left stays as it was.
func TestRegenerateSessionAndBind_ARefusedRotationRecordsNoAnswer(t *testing.T) {
	ticked, unticked := true, false
	ceremonyStore, store, _ := newRealStore(t)
	cookies, stepReq := signedInStep(t, ceremonyStore, store, KeepSignedIn{Answer: &ticked})
	rr := httptest.NewRecorder()

	err := ceremonyStore.RegenerateSessionAndBind(rr, stepReq, ceremonyB, userA, "the-new-user-session",
		KeepSignedIn{Answer: &unticked})

	require.ErrorIs(t, err, ErrCeremonyReplaced)
	assert.Empty(t, rr.Result().Cookies())
	assertKeepSignedIn(t, KeepSignedIn{Answer: &ticked}, storedValues(t, store, cookies))
}

// The reuse arm's write records the answer in the browser session as it is stored now, keeping its
// identifier, the user session it names and the ceremonies it holds.
func TestRecordKeepSignedIn_RecordsTheAnswer(t *testing.T) {
	for _, tc := range keepSignedInCases() {
		t.Run(tc.name, func(t *testing.T) {
			ceremonyStore, store, _ := newRealStore(t)
			cookies, stepReq := signedInStep(t, ceremonyStore, store, tc.earlier)
			rr := httptest.NewRecorder()

			require.NoError(t, ceremonyStore.RecordKeepSignedIn(rr, stepReq, ceremonyA, tc.answer))

			written := rr.Result().Cookies()
			require.Len(t, written, 1, "the write sends the cookie, which follows the answer")
			assert.Equal(t, sessionIdentifier(t, store, cookies[0]), sessionIdentifier(t, store, written[0]),
				"the identifier is not rotated")
			values := storedValues(t, store, cookies)
			assertKeepSignedIn(t, tc.answer, values)
			assert.Equal(t, "the-earlier-user-session", values[sessionkeys.SessionIdentifier])
			held, err := ceremonyStore.HeldAuthContext(browserRequest(cookies), ceremonyA)
			require.NoError(t, err, "the ceremony is still held")
			assert.Equal(t, AuthStateAuthenticationCompleted, held.AuthState)
		})
	}
}

// The write lands only while the browser session still holds the ceremony, as every step's write
// does (#579): a ceremony the browser no longer holds, or a session gone, records nothing.
func TestRecordKeepSignedIn_LandsOnlyWhileTheSessionHoldsItsCeremony(t *testing.T) {
	ticked, unticked := true, false

	t.Run("AnotherCeremony", func(t *testing.T) {
		ceremonyStore, store, _ := newRealStore(t)
		cookies, stepReq := signedInStep(t, ceremonyStore, store, KeepSignedIn{Answer: &ticked})
		rr := httptest.NewRecorder()

		err := ceremonyStore.RecordKeepSignedIn(rr, stepReq, ceremonyB, KeepSignedIn{Answer: &unticked})

		require.ErrorIs(t, err, ErrCeremonyReplaced)
		assert.Empty(t, rr.Result().Cookies())
		assertKeepSignedIn(t, KeepSignedIn{Answer: &ticked}, storedValues(t, store, cookies))
	})

	t.Run("TheSessionIsGone", func(t *testing.T) {
		ceremonyStore, store, backend := newRealStore(t)
		cookies, stepReq := signedInStep(t, ceremonyStore, store, KeepSignedIn{Answer: &ticked})
		require.NoError(t, backend.Delete(context.Background(), sessionIdentifier(t, store, cookies[0])))
		rr := httptest.NewRecorder()

		err := ceremonyStore.RecordKeepSignedIn(rr, stepReq, ceremonyA, KeepSignedIn{Answer: &unticked})

		require.ErrorIs(t, err, ErrCeremonyReplaced)
		assert.Empty(t, rr.Result().Cookies())
	})
}

// stampedStep is signedInStep with ceremony A having verified its password at passwordAt (none when
// nil), and the browser session holding an earlier sign-in's answer/mark stamped earlierAt (no
// stamp when empty).
func stampedStep(t *testing.T, ceremonyStore *Store, store *sessionstore.ServerSideStore,
	passwordAt *time.Time, earlier KeepSignedIn, earlierAt string) ([]*http.Cookie, *http.Request) {

	t.Helper()
	ac := NewAuthContext(Request{CeremonyID: ceremonyA, ClientID: "client-a"})
	ac.UserID = userA
	ac.AuthState = AuthStateAuthenticationCompleted
	ac.PasswordVerifiedAt = passwordAt
	values := map[string]any{
		sessionkeys.AuthContexts:      heldJSON(t, ac),
		sessionkeys.SessionIdentifier: "the-earlier-user-session",
	}
	if earlier.NeverOutlives {
		values[sessionkeys.NeverKeepSignedIn] = true
	} else if earlier.Answer != nil {
		values[sessionkeys.KeepSignedIn] = *earlier.Answer
	}
	if earlierAt != "" {
		values[sessionkeys.KeepSignedInPasswordAt] = earlierAt
	}
	cookies := seedBrowserSession(t, store, values)
	return cookies, namingRequest(http.MethodGet, cookies, ceremonyA, "")
}

// The reuse arm's write stamps the answer with the instant its ceremony verified the password, and
// leaves the answer or never-outlives mark of a later password entry as it is, writing nothing and
// sending no cookie, so an older completion reaching the browser session after a newer one cannot
// replace the newer record (#743 decision 2, #1107 decision 7). A record of the same or an earlier
// entry, or with no stamp, is replaced.
func TestRecordKeepSignedIn_LeavesTheAnswerOfALaterPasswordEntry(t *testing.T) {
	ticked, unticked := true, false
	passwordAt := time.Date(2026, 11, 3, 10, 0, 0, 500, time.UTC)
	const passwordStamp = "2026-11-03T10:00:00.0000005Z"

	for _, tc := range []struct {
		name       string
		passwordAt *time.Time
		earlier    KeepSignedIn
		earlierAt  string
		replaced   bool
	}{
		{"a later unticked answer", &passwordAt, KeepSignedIn{Answer: &unticked}, "2026-11-03T10:00:00.000000501Z", false},
		{"a later entry with no box", &passwordAt, KeepSignedIn{}, "2026-11-03T10:01:00Z", false},
		{"a later never-outlives mark", &passwordAt, KeepSignedIn{NeverOutlives: true}, "2026-11-03T10:01:00Z", false},
		{"a stamped answer, the ceremony having no password instant", nil, KeepSignedIn{Answer: &unticked}, "2026-11-03T09:00:00Z", false},
		{"the same entry's answer", &passwordAt, KeepSignedIn{Answer: &unticked}, passwordStamp, true},
		{"an earlier answer", &passwordAt, KeepSignedIn{Answer: &unticked}, "2026-11-03T09:59:59.9999Z", true},
		{"an earlier never-outlives mark", &passwordAt, KeepSignedIn{NeverOutlives: true}, "2026-11-03T09:59:59.9999Z", true},
		{"an answer with no stamp", &passwordAt, KeepSignedIn{Answer: &unticked}, "", true},
		{"an answer whose stamp does not read", &passwordAt, KeepSignedIn{Answer: &unticked}, "yesterday", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ceremonyStore, store, _ := newRealStore(t)
			cookies, stepReq := stampedStep(t, ceremonyStore, store, tc.passwordAt, tc.earlier, tc.earlierAt)
			rr := httptest.NewRecorder()

			require.NoError(t, ceremonyStore.RecordKeepSignedIn(rr, stepReq, ceremonyA, KeepSignedIn{Answer: &ticked}))

			values := storedValues(t, store, cookies)
			if !tc.replaced {
				assert.Empty(t, rr.Result().Cookies(), "nothing is written")
				assertKeepSignedIn(t, tc.earlier, values)
				assert.Equal(t, tc.earlierAt, values[sessionkeys.KeepSignedInPasswordAt])
				return
			}
			require.Len(t, rr.Result().Cookies(), 1)
			assertKeepSignedIn(t, KeepSignedIn{Answer: &ticked}, values)
			assert.Equal(t, passwordStamp, values[sessionkeys.KeepSignedInPasswordAt])
		})
	}
}

// The create arm's rotation binds a session started from its ceremony's password entry, so it records
// that entry's answer and stamp whatever answer the browser session held, and leaves no stamp when
// the ceremony has no password instant.
func TestRegenerateSessionAndBind_StampsTheAnswerWithItsPasswordEntry(t *testing.T) {
	ticked, unticked := true, false
	passwordAt := time.Date(2026, 11, 3, 10, 0, 0, 0, time.UTC)

	t.Run("OverALaterStamp", func(t *testing.T) {
		ceremonyStore, store, _ := newRealStore(t)
		_, stepReq := stampedStep(t, ceremonyStore, store, &passwordAt, KeepSignedIn{Answer: &unticked}, "2026-11-03T11:00:00Z")
		rr := httptest.NewRecorder()

		require.NoError(t, ceremonyStore.RegenerateSessionAndBind(rr, stepReq, ceremonyA, userA,
			"the-new-user-session", KeepSignedIn{Answer: &ticked}))

		rotated := rr.Result().Cookies()
		require.Len(t, rotated, 1)
		values := storedValues(t, store, rotated)
		assertKeepSignedIn(t, KeepSignedIn{Answer: &ticked}, values)
		assert.Equal(t, "2026-11-03T10:00:00Z", values[sessionkeys.KeepSignedInPasswordAt])
	})

	t.Run("NoPasswordInstant", func(t *testing.T) {
		ceremonyStore, store, _ := newRealStore(t)
		_, stepReq := stampedStep(t, ceremonyStore, store, nil, KeepSignedIn{Answer: &unticked}, "2026-11-03T11:00:00Z")
		rr := httptest.NewRecorder()

		require.NoError(t, ceremonyStore.RegenerateSessionAndBind(rr, stepReq, ceremonyA, userA,
			"the-new-user-session", KeepSignedIn{}))

		rotated := rr.Result().Cookies()
		require.Len(t, rotated, 1)
		values := storedValues(t, store, rotated)
		assertKeepSignedIn(t, KeepSignedIn{}, values)
		assert.NotContains(t, values, sessionkeys.KeepSignedInPasswordAt)
	})
}
