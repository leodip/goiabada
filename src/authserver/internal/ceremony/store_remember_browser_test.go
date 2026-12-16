package ceremony

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/core/sessionstore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testOpaqueSkipRef(t *testing.T, mgmtID string) OpaqueSkipReference {
	t.Helper()
	ref, err := NewOpaqueSkipReference(map[string]any{
		"user_id":               userA,
		"management_id":         mgmtID,
		"auth_state_generation": 3,
		"otp_config_generation": 2,
	})
	require.NoError(t, err)
	require.True(t, ref.IsPresent())
	return ref
}

func seedParticipatingCeremony(t *testing.T, ceremonyStore *Store, now time.Time) ([]*http.Cookie, *AuthContext) {
	t.Helper()
	user := &record.User{ID: userA, AuthStateGeneration: 3, OTPConfigGeneration: 2}
	ac := NewAuthContext(Request{
		CeremonyID:             ceremonyA,
		ClientID:               "client-a",
		RequestedScope:         "openid profile",
		RememberBrowserMaxDays: 30,
	})
	ac.Scope = "openid profile"
	ac.RecordLevel1Verified(signinmethods.IDPassword, user, now)
	ac.AuthState = AuthStateRequiresLevel2

	seedRR := httptest.NewRecorder()
	require.NoError(t, ceremonyStore.AddAuthContext(seedRR, browserRequest(nil), ac))
	cookies := seedRR.Result().Cookies()
	require.Len(t, cookies, 1)
	addCeremony(t, ceremonyStore, cookies, ceremonyB)

	loaded, err := ceremonyStore.GetAuthContext(namingRequest(http.MethodGet, cookies, ceremonyA, ""))
	require.NoError(t, err)
	return cookies, loaded
}

func assertCeremonyBIntact(t *testing.T, ceremonyStore *Store, cookies []*http.Cookie) {
	t.Helper()
	storedB, err := ceremonyStore.GetAuthContext(namingRequest(http.MethodGet, cookies, ceremonyB, ""))
	require.NoError(t, err, "unrelated tab ceremony B must stay intact")
	assert.Equal(t, "client-ceremony-b", storedB.Request().ClientID)
}

func TestSaveAuthContextIfExpected(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

	t.Run("ChecksAbsenceOnFirstCreationAndAdvancesRevision", func(t *testing.T) {
		ceremonyStore, _, _ := newRealStore(t)
		cookies, loaded := seedParticipatingCeremony(t, ceremonyStore, now)

		expected, ok := loaded.RememberBrowserExpectation()
		require.True(t, ok)
		assert.Equal(t, AuthStateRequiresLevel2, expected.Stage)
		assert.Equal(t, RememberBrowserWorkNone, expected.Kind)
		assert.Empty(t, expected.Key)
		require.NotEmpty(t, expected.Revision)

		skip, ok := NewRememberBrowserSkip(testOpaqueSkipRef(t, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"))
		require.True(t, ok)
		loaded.AuthState = AuthStateAuthenticationCompleted
		loaded.RememberBrowserSkip = skip

		rr := httptest.NewRecorder()
		require.NoError(t, ceremonyStore.SaveAuthContextIfExpected(rr, namingRequest(http.MethodGet, cookies, ceremonyA, ""), expected, loaded))
		assert.NotEmpty(t, rr.Result().Cookies())
		assert.NotEqual(t, expected.Revision, loaded.RememberBrowserRevision, "transition advances revision")

		stored, err := ceremonyStore.GetAuthContext(namingRequest(http.MethodGet, cookies, ceremonyA, ""))
		require.NoError(t, err)
		assert.Equal(t, AuthStateAuthenticationCompleted, stored.AuthState)
		assert.Equal(t, loaded.RememberBrowserRevision, stored.RememberBrowserRevision)
		require.NotNil(t, stored.RememberBrowserSkip)
		assert.Equal(t, skip.AttemptID, stored.RememberBrowserSkip.AttemptID)
		assertCeremonyBIntact(t, ceremonyStore, cookies)

		// A stale second selection expecting RememberBrowserWorkNone is refused.
		staleRR := httptest.NewRecorder()
		err = ceremonyStore.SaveAuthContextIfExpected(staleRR, namingRequest(http.MethodGet, cookies, ceremonyA, ""), expected, loaded)
		require.ErrorIs(t, err, ErrCeremonyReplaced)
		assert.Empty(t, staleRR.Result().Cookies())
	})

	t.Run("RejectsMismatchOnEachPreconditionFieldAndLegacyEmptyRevision", func(t *testing.T) {
		ceremonyStore, _, _ := newRealStore(t)
		cookies, loaded := seedParticipatingCeremony(t, ceremonyStore, now)

		// Move to OTP with an active offer so every precondition dimension has a non-empty value.
		exp0, ok := loaded.RememberBrowserExpectation()
		require.True(t, ok)
		loaded.AuthState = AuthStateLevel2OTP
		loaded.RememberBrowserOffer = &RememberBrowserOffer{OfferID: "offer-1", DisplayedDays: 14}
		require.NoError(t, ceremonyStore.SaveAuthContextIfExpected(httptest.NewRecorder(), namingRequest(http.MethodGet, cookies, ceremonyA, ""), exp0, loaded))

		validExp, ok := loaded.RememberBrowserExpectation()
		require.True(t, ok)
		require.Equal(t, RememberBrowserWorkOffer, validExp.Kind)
		require.Equal(t, "offer-1", validExp.Key)

		cases := []struct {
			name   string
			mutate func(*RememberBrowserExpectation)
		}{
			{"wrong ceremony ID", func(e *RememberBrowserExpectation) { e.CeremonyID = ceremonyB }},
			{"wrong stage", func(e *RememberBrowserExpectation) { e.Stage = AuthStateRequiresLevel2 }},
			{"wrong kind", func(e *RememberBrowserExpectation) { e.Kind = RememberBrowserWorkNone; e.Key = "" }},
			{"wrong key", func(e *RememberBrowserExpectation) { e.Key = "offer-other" }},
			{"wrong revision", func(e *RememberBrowserExpectation) { e.Revision = "stale-rev" }},
			{"empty revision", func(e *RememberBrowserExpectation) { e.Revision = "" }},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				exp := validExp
				tc.mutate(&exp)
				next := *loaded
				next.RememberBrowserOffer = &RememberBrowserOffer{OfferID: "offer-2", DisplayedDays: 14}

				rr := httptest.NewRecorder()
				err := ceremonyStore.SaveAuthContextIfExpected(rr, namingRequest(http.MethodGet, cookies, ceremonyA, ""), exp, &next)
				require.ErrorIs(t, err, ErrCeremonyReplaced)
				assert.Empty(t, rr.Result().Cookies())
				assert.Equal(t, validExp.Revision, next.RememberBrowserRevision, "refused write leaves caller revision untouched")
			})
		}

		stored, err := ceremonyStore.GetAuthContext(namingRequest(http.MethodGet, cookies, ceremonyA, ""))
		require.NoError(t, err)
		require.NotNil(t, stored.RememberBrowserOffer)
		assert.Equal(t, "offer-1", stored.RememberBrowserOffer.OfferID)
		assert.Equal(t, validExp.Revision, stored.RememberBrowserRevision)
	})

	t.Run("RejectsStaleSaveEvenAfterStageReturnsToEarlierValueAfterStay", func(t *testing.T) {
		ceremonyStore, _, _ := newRealStore(t)
		cookies, loaded := seedParticipatingCeremony(t, ceremonyStore, now)

		// Move to level2_otp -> offer -> accepted opt-in at authentication_completed.
		exp0, ok := loaded.RememberBrowserExpectation()
		require.True(t, ok)
		loaded.AuthState = AuthStateLevel2OTP
		loaded.RememberBrowserOffer = &RememberBrowserOffer{OfferID: "offer-stay", DisplayedDays: 14}
		require.NoError(t, ceremonyStore.SaveAuthContextIfExpected(httptest.NewRecorder(), namingRequest(http.MethodGet, cookies, ceremonyA, ""), exp0, loaded))

		expOTP, ok := loaded.RememberBrowserExpectation()
		require.True(t, ok)
		optIn, ok := loaded.NewRememberBrowserOptIn(14, RememberBrowserProofKindPasswordAndExistingTOTP, now.Add(time.Minute))
		require.True(t, ok)
		loaded.RecordOTPVerified(now.Add(time.Minute), 2, false)
		loaded.RememberBrowserOptIn = optIn
		require.NoError(t, ceremonyStore.SaveAuthContextIfExpected(httptest.NewRecorder(), namingRequest(http.MethodPost, cookies, ceremonyA, ""), expOTP, loaded))

		// Snapshot expectation BEFORE Stay pause (stage = authentication_completed, kind = opt_in, key = offer-stay).
		preStayExp, ok := loaded.RememberBrowserExpectation()
		require.True(t, ok)
		require.Equal(t, AuthStateAuthenticationCompleted, preStayExp.Stage)

		// Pause for Stay -> requires_keep_signed_in.
		loaded.AuthState = AuthStateRequiresKeepSignedIn
		require.NoError(t, ceremonyStore.SaveAuthContextIfExpected(httptest.NewRecorder(), namingRequest(http.MethodGet, cookies, ceremonyA, ""), preStayExp, loaded))

		// Answer Stay -> stage RETURNS to authentication_completed with same kind and key, NEW revision!
		stayExp, ok := loaded.RememberBrowserExpectation()
		require.True(t, ok)
		require.Equal(t, AuthStateRequiresKeepSignedIn, stayExp.Stage)
		loaded.RecordKeepSignedInAnswer(true)
		require.NoError(t, ceremonyStore.SaveAuthContextIfExpected(httptest.NewRecorder(), namingRequest(http.MethodPost, cookies, ceremonyA, ""), stayExp, loaded))

		postStayExp, ok := loaded.RememberBrowserExpectation()
		require.True(t, ok)
		assert.Equal(t, preStayExp.Stage, postStayExp.Stage)
		assert.Equal(t, preStayExp.Kind, postStayExp.Kind)
		assert.Equal(t, preStayExp.Key, postStayExp.Key)
		assert.NotEqual(t, preStayExp.Revision, postStayExp.Revision)

		// A stale pre-Stay request trying to pause or consume with preStayExp MUST be rejected!
		staleNext := *loaded
		staleNext.AuthState = AuthStateRequiresKeepSignedIn
		err := ceremonyStore.SaveAuthContextIfExpected(httptest.NewRecorder(), namingRequest(http.MethodGet, cookies, ceremonyA, ""), preStayExp, &staleNext)
		require.ErrorIs(t, err, ErrCeremonyReplaced)

		_, err = ceremonyStore.ConsumeRememberedBrowserWork(httptest.NewRecorder(), namingRequest(http.MethodGet, cookies, ceremonyA, ""), preStayExp)
		require.ErrorIs(t, err, ErrCeremonyReplaced)

		// Stale Stay POST trying to re-apply answer MUST also be rejected!
		err = ceremonyStore.SaveAuthContextIfExpected(httptest.NewRecorder(), namingRequest(http.MethodPost, cookies, ceremonyA, ""), stayExp, &staleNext)
		require.ErrorIs(t, err, ErrCeremonyReplaced)

		// Post-Stay completion succeeds once!
		consumed, err := ceremonyStore.ConsumeRememberedBrowserWork(httptest.NewRecorder(), namingRequest(http.MethodGet, cookies, ceremonyA, ""), postStayExp)
		require.NoError(t, err)
		assert.Equal(t, RememberBrowserWorkOptIn, consumed.Kind)
		require.NotNil(t, consumed.OptIn)
		assert.Equal(t, "offer-stay", consumed.OptIn.OfferID)
	})

	t.Run("RestartClearsAttemptKeepsRequestAndBlocksPreRestartWritesEvenAfterSameEntryReselected", func(t *testing.T) {
		ceremonyStore, _, _ := newRealStore(t)
		cookies, attempt1 := seedParticipatingCeremony(t, ceremonyStore, now)
		sameEntryRef := testOpaqueSkipRef(t, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")

		expSel1, ok := attempt1.RememberBrowserExpectation()
		require.True(t, ok)
		skip1, ok := NewRememberBrowserSkip(sameEntryRef)
		require.True(t, ok)
		attempt1.AuthState = AuthStateAuthenticationCompleted
		attempt1.RememberBrowserSkip = skip1
		require.NoError(t, ceremonyStore.SaveAuthContextIfExpected(httptest.NewRecorder(), namingRequest(http.MethodGet, cookies, ceremonyA, ""), expSel1, attempt1))

		staleAttempt1Exp, ok := attempt1.RememberBrowserExpectation()
		require.True(t, ok)

		// Restart attempt 1 conditionally.
		restarted := *attempt1
		restarted.Restart()
		require.NoError(t, ceremonyStore.SaveAuthContextIfExpected(httptest.NewRecorder(), namingRequest(http.MethodGet, cookies, ceremonyA, ""), staleAttempt1Exp, &restarted))

		storedAfterRestart, err := ceremonyStore.GetAuthContext(namingRequest(http.MethodGet, cookies, ceremonyA, ""))
		require.NoError(t, err)
		assert.Equal(t, AuthStateRequiresLevel1, storedAfterRestart.AuthState)
		assert.Equal(t, attempt1.Request(), storedAfterRestart.Request(), "Restart keeps immutable request")
		assert.Empty(t, storedAfterRestart.RememberBrowserRevision)
		assert.Nil(t, storedAfterRestart.RememberBrowserSkip)
		assert.Nil(t, storedAfterRestart.Level1AuthStateGeneration)
		assert.Nil(t, storedAfterRestart.Level1Level2Generation)

		// Second attempt verifies password and selects the EXACT SAME remembered-browser entry.
		user := &record.User{ID: userA, AuthStateGeneration: 3, OTPConfigGeneration: 2}
		storedAfterRestart.RecordLevel1Verified(signinmethods.IDPassword, user, now.Add(2*time.Minute))
		storedAfterRestart.AuthState = AuthStateRequiresLevel2
		require.NoError(t, ceremonyStore.SaveAuthContext(httptest.NewRecorder(), namingRequest(http.MethodPost, cookies, ceremonyA, ""), storedAfterRestart))

		expSel2, ok := storedAfterRestart.RememberBrowserExpectation()
		require.True(t, ok)
		skip2, ok := NewRememberBrowserSkip(sameEntryRef)
		require.True(t, ok)
		require.NotEqual(t, skip1.AttemptID, skip2.AttemptID)
		storedAfterRestart.AuthState = AuthStateAuthenticationCompleted
		storedAfterRestart.RememberBrowserSkip = skip2
		require.NoError(t, ceremonyStore.SaveAuthContextIfExpected(httptest.NewRecorder(), namingRequest(http.MethodGet, cookies, ceremonyA, ""), expSel2, storedAfterRestart))

		// Stale attempt 1 cannot consume or overwrite attempt 2 even though stage and entry match!
		_, err = ceremonyStore.ConsumeRememberedBrowserWork(httptest.NewRecorder(), namingRequest(http.MethodGet, cookies, ceremonyA, ""), staleAttempt1Exp)
		require.ErrorIs(t, err, ErrCeremonyReplaced)

		staleRestart := *attempt1
		staleRestart.Restart()
		err = ceremonyStore.SaveAuthContextIfExpected(httptest.NewRecorder(), namingRequest(http.MethodGet, cookies, ceremonyA, ""), staleAttempt1Exp, &staleRestart)
		require.ErrorIs(t, err, ErrCeremonyReplaced)

		// Attempt 2 itself consumes cleanly.
		attempt2Exp, ok := storedAfterRestart.RememberBrowserExpectation()
		require.True(t, ok)
		consumed, err := ceremonyStore.ConsumeRememberedBrowserWork(httptest.NewRecorder(), namingRequest(http.MethodGet, cookies, ceremonyA, ""), attempt2Exp)
		require.NoError(t, err)
		require.NotNil(t, consumed.Skip)
		assert.Equal(t, skip2.AttemptID, consumed.Skip.AttemptID)
		assertCeremonyBIntact(t, ceremonyStore, cookies)
	})

	t.Run("GoneSessionReturnsReplacedWithoutRecreating", func(t *testing.T) {
		ceremonyStore, store, backend := newRealStore(t)
		cookies, loaded := seedParticipatingCeremony(t, ceremonyStore, now)
		exp, ok := loaded.RememberBrowserExpectation()
		require.True(t, ok)

		id := sessionIdentifier(t, store, cookies[0])
		require.NoError(t, backend.Delete(context.Background(), id))

		loaded.AuthState = AuthStateLevel2OTP
		rr := httptest.NewRecorder()
		err := ceremonyStore.SaveAuthContextIfExpected(rr, namingRequest(http.MethodGet, cookies, ceremonyA, ""), exp, loaded)
		require.ErrorIs(t, err, ErrCeremonyReplaced)
		assert.Empty(t, rr.Result().Cookies())
		_, err = backend.Load(context.Background(), id)
		require.ErrorIs(t, err, sessionstore.ErrNotFound)
	})

	t.Run("OrdinarySameCeremonySaveRemainsUnchanged", func(t *testing.T) {
		ceremonyStore, _, _ := newRealStore(t)
		cookies, stepReq1, loaded1 := loadedStep(t, ceremonyStore)
		stepReq2 := namingRequest(http.MethodPost, cookies, "", ceremonyA)
		loaded2, err := ceremonyStore.GetAuthContext(stepReq2)
		require.NoError(t, err)

		loaded1.AuthState = AuthStateRequiresConsent
		loaded2.AuthState = AuthStateReadyToIssueCode
		require.NoError(t, ceremonyStore.SaveAuthContext(httptest.NewRecorder(), stepReq1, loaded1))
		require.NoError(t, ceremonyStore.SaveAuthContext(httptest.NewRecorder(), stepReq2, loaded2))

		stored, err := ceremonyStore.GetAuthContext(namingRequest(http.MethodGet, cookies, ceremonyA, ""))
		require.NoError(t, err)
		assert.Equal(t, AuthStateReadyToIssueCode, stored.AuthState)
	})
}

func TestConsumeRememberedBrowserWork_SingleWinnerAndVersionedAdvanceOrFallback(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

	prepareOptIn := func(t *testing.T, ceremonyStore *Store) ([]*http.Cookie, *AuthContext, RememberBrowserExpectation) {
		t.Helper()
		cookies, ac := seedParticipatingCeremony(t, ceremonyStore, now)
		exp0, ok := ac.RememberBrowserExpectation()
		require.True(t, ok)
		ac.AuthState = AuthStateLevel2OTP
		ac.RememberBrowserOffer = &RememberBrowserOffer{OfferID: "offer-race", DisplayedDays: 14}
		require.NoError(t, ceremonyStore.SaveAuthContextIfExpected(httptest.NewRecorder(), namingRequest(http.MethodGet, cookies, ceremonyA, ""), exp0, ac))

		expOTP, ok := ac.RememberBrowserExpectation()
		require.True(t, ok)
		optIn, ok := ac.NewRememberBrowserOptIn(14, RememberBrowserProofKindPasswordAndExistingTOTP, now.Add(time.Minute))
		require.True(t, ok)
		ac.RecordOTPVerified(now.Add(time.Minute), 2, false)
		ac.RememberBrowserOptIn = optIn
		require.NoError(t, ceremonyStore.SaveAuthContextIfExpected(httptest.NewRecorder(), namingRequest(http.MethodPost, cookies, ceremonyA, ""), expOTP, ac))

		expComp, ok := ac.RememberBrowserExpectation()
		require.True(t, ok)
		return cookies, ac, expComp
	}

	prepareSkip := func(t *testing.T, ceremonyStore *Store) ([]*http.Cookie, *AuthContext, RememberBrowserExpectation) {
		t.Helper()
		cookies, ac := seedParticipatingCeremony(t, ceremonyStore, now)
		exp0, ok := ac.RememberBrowserExpectation()
		require.True(t, ok)
		skip, ok := NewRememberBrowserSkip(testOpaqueSkipRef(t, "cccccccccccccccccccccccccccccccc"))
		require.True(t, ok)
		ac.AuthState = AuthStateAuthenticationCompleted
		ac.RememberBrowserSkip = skip
		require.NoError(t, ceremonyStore.SaveAuthContextIfExpected(httptest.NewRecorder(), namingRequest(http.MethodGet, cookies, ceremonyA, ""), exp0, ac))

		expComp, ok := ac.RememberBrowserExpectation()
		require.True(t, ok)
		return cookies, ac, expComp
	}

	for _, kind := range []struct {
		name    string
		prepare func(*testing.T, *Store) ([]*http.Cookie, *AuthContext, RememberBrowserExpectation)
		want    RememberBrowserWorkKind
	}{
		{"ConcurrentOptInDoubleCompletion", prepareOptIn, RememberBrowserWorkOptIn},
		{"ConcurrentSkipDoubleCompletion", prepareSkip, RememberBrowserWorkSkip},
	} {
		t.Run(kind.name, func(t *testing.T) {
			ceremonyStore, _, _ := newRealStore(t)
			cookies, loaded, expComp := kind.prepare(t, ceremonyStore)

			const racers = 8
			start := make(chan struct{})
			type outcome struct {
				consumed ConsumedRememberedBrowserWork
				err      error
			}
			outcomes := make([]outcome, racers)
			var wg sync.WaitGroup
			wg.Add(racers)
			for i := range racers {
				go func(idx int) {
					defer wg.Done()
					<-start
					req := namingRequest(http.MethodGet, cookies, ceremonyA, "")
					consumed, err := ceremonyStore.ConsumeRememberedBrowserWork(httptest.NewRecorder(), req, expComp)
					outcomes[idx] = outcome{consumed: consumed, err: err}
				}(i)
			}
			close(start)
			wg.Wait()

			var winner *ConsumedRememberedBrowserWork
			winners := 0
			for _, o := range outcomes {
				if o.err == nil {
					winners++
					c := o.consumed
					winner = &c
					continue
				}
				require.ErrorIs(t, o.err, ErrCeremonyReplaced)
			}
			require.Equal(t, 1, winners, "exactly one concurrent completion may consume pending work")
			require.NotNil(t, winner)
			assert.Equal(t, kind.want, winner.Kind)
			assert.NotEmpty(t, winner.NextRevision)
			assert.NotEqual(t, expComp.Revision, winner.NextRevision)

			// Stored ceremony is now spent with pending work cleared.
			stored, err := ceremonyStore.GetAuthContext(namingRequest(http.MethodGet, cookies, ceremonyA, ""))
			require.NoError(t, err)
			assert.True(t, stored.RememberBrowserSpent)
			assert.Nil(t, stored.RememberBrowserOffer)
			assert.Nil(t, stored.RememberBrowserOptIn)
			assert.Nil(t, stored.RememberBrowserSkip)
			assert.Equal(t, winner.NextRevision, stored.RememberBrowserRevision)
			assertCeremonyBIntact(t, ceremonyStore, cookies)

			// A loser cannot restore pending work, advance, or fall back using the pre-consume expectation.
			loserRestore := *loaded
			loserRestore.AuthState = AuthStateReadyToIssueCode
			err = ceremonyStore.SaveAuthContextIfExpected(httptest.NewRecorder(), namingRequest(http.MethodGet, cookies, ceremonyA, ""), expComp, &loserRestore)
			require.ErrorIs(t, err, ErrCeremonyReplaced)

			// Only the winner (holding NextRevision and RememberBrowserWorkSpent) can advance or fall back!
			winnerAC := *loaded
			winnerAC.ApplyConsumedRememberedBrowserWork(*winner)
			winnerPrecond, ok := winnerAC.RememberBrowserExpectation()
			require.True(t, ok)
			assert.Equal(t, RememberBrowserWorkSpent, winnerPrecond.Kind)
			assert.Empty(t, winnerPrecond.Key)
			assert.Equal(t, winner.NextRevision, winnerPrecond.Revision)

			if kind.want == RememberBrowserWorkSkip {
				// Fallback to ordinary level 2 after a failed skip matches authflow.fallbackFailedSkip:
				// clears spent/skip fields, marks RememberBrowserSkipAttempted, and advances revision.
				winnerAC.ClearRememberedBrowserMethod()
				winnerAC.RememberBrowserSkip = nil
				winnerAC.RememberBrowserBoundSkip = nil
				winnerAC.RememberBrowserSpent = false
				winnerAC.RememberBrowserSkipAttempted = true
				winnerAC.AuthState = AuthStateRequiresLevel2
			} else {
				// Advance out of completion to code issuance.
				winnerAC.AuthState = AuthStateReadyToIssueCode
			}
			require.NoError(t, ceremonyStore.SaveAuthContextIfExpected(httptest.NewRecorder(), namingRequest(http.MethodGet, cookies, ceremonyA, ""), winnerPrecond, &winnerAC))
			assert.NotEqual(t, winner.NextRevision, winnerAC.RememberBrowserRevision)

			reloadedAfter, err := ceremonyStore.GetAuthContext(namingRequest(http.MethodGet, cookies, ceremonyA, ""))
			require.NoError(t, err)
			assert.Equal(t, winnerAC.RememberBrowserRevision, reloadedAfter.RememberBrowserRevision)
			if kind.want == RememberBrowserWorkSkip {
				assert.Equal(t, AuthStateRequiresLevel2, reloadedAfter.AuthState)
				assert.False(t, reloadedAfter.RememberBrowserSpent)
				assert.True(t, reloadedAfter.RememberBrowserSkipAttempted)
				assert.Nil(t, reloadedAfter.RememberBrowserSkip)
				assert.Nil(t, reloadedAfter.RememberBrowserBoundSkip)
			} else {
				assert.Equal(t, AuthStateReadyToIssueCode, reloadedAfter.AuthState)
				assert.True(t, reloadedAfter.RememberBrowserSpent)
			}
		})
	}

	t.Run("RaceBetweenConsumeAndRestartHasExactlyOneWinnerAndNoStaleRestoration", func(t *testing.T) {
		ceremonyStore, _, _ := newRealStore(t)
		cookies, loaded, expComp := prepareOptIn(t, ceremonyStore)

		start := make(chan struct{})
		var consumeErr, restartErr error
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, consumeErr = ceremonyStore.ConsumeRememberedBrowserWork(httptest.NewRecorder(), namingRequest(http.MethodGet, cookies, ceremonyA, ""), expComp)
		}()
		go func() {
			defer wg.Done()
			<-start
			restarted := *loaded
			restarted.Restart()
			restartErr = ceremonyStore.SaveAuthContextIfExpected(httptest.NewRecorder(), namingRequest(http.MethodGet, cookies, ceremonyA, ""), expComp, &restarted)
		}()
		close(start)
		wg.Wait()

		consumeWon := consumeErr == nil
		restartWon := restartErr == nil
		assert.NotEqual(t, consumeWon, restartWon, "exactly one of consume or restart must win")
		if consumeWon {
			require.ErrorIs(t, restartErr, ErrCeremonyReplaced)
		} else {
			require.ErrorIs(t, consumeErr, ErrCeremonyReplaced)
		}
		assertCeremonyBIntact(t, ceremonyStore, cookies)
	})
}
