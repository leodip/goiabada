package authflow

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/authserver/internal/sessionkeys"
	"github.com/leodip/goiabada/core/sessionstore"
	"github.com/leodip/goiabada/core/sessionstore/sessiontest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func newRealCeremonyStoreForAuthflow(t *testing.T) *ceremony.Store {
	t.Helper()
	backend := sessiontest.NewMemoryBackend()
	base, err := sessionstore.NewServerSideStore(backend, sessionkeys.SessionIdentifier, false,
		sessionstore.CookieLifetime{}, sessionstore.KeyPair{
			AuthenticationKey: []byte("12345678901234567890123456789012"),
			EncryptionKey:     []byte("abcdefghijklmnopqrstuvwxyz123456"),
		}, nil)
	require.NoError(t, err)
	cond, err := sessionstore.NewConditionalStore(base, backend)
	require.NoError(t, err)
	return ceremony.NewStore(cond, sessionkeys.AuthServerSessionName)
}

func ceremonyRequestWithCookies(cookies []*http.Cookie, ceremonyID string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony="+ceremonyID, nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	return req
}

// TestRememberedBrowserTransitions_RejectStaleSelectionStayAndRestartSaves proves that authflow
// operations route participating ceremonies through SaveAuthContextIfExpected against a real
// ceremony.Store so stale selection, Stay signed in, and restart saves cannot overwrite newer
// transitions or restore consumed/restarted work (#1172 decision 4).
func TestRememberedBrowserTransitions_RejectStaleSelectionStayAndRestartSaves(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	user := &record.User{
		ID:                  42,
		Enabled:             true,
		OTPEnabled:          true,
		AuthStateGeneration: 3,
		OTPConfigGeneration: 2,
	}
	client := &record.Client{
		ID:                       7,
		ClientIdentifier:         "my-app",
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		DefaultACRLevel:          record.ACRLevel2Optional,
		AllowRememberedBrowser:   true,
	}

	t.Run("StaleStaySubmissionRejectedAfterWinningAnswerReturnedToCompletion", func(t *testing.T) {
		store := newRealCeremonyStoreForAuthflow(t)

		req := ceremony.Request{
			CeremonyID:             "cer-stay-race",
			ClientID:               client.ClientIdentifier,
			RequestedScope:         "openid",
			RememberBrowserMaxDays: 30,
		}
		req.SetTargetACRLevel(record.ACRLevel2Optional)
		ac := ceremony.NewAuthContext(req)
		ac.RecordPasswordVerified(user, now.Add(-2*time.Minute), nil)
		ac.AuthState = ceremony.AuthStateLevel2OTP
		ac.RememberBrowserOffer = &ceremony.RememberBrowserOffer{OfferID: "offer-1", DisplayedDays: 14}
		optIn, ok := ac.NewRememberBrowserOptIn(14, ceremony.RememberBrowserProofKindPasswordAndExistingTOTP, now.Add(-time.Minute))
		require.True(t, ok)
		ac.RecordOTPVerified(now.Add(-time.Minute), 2, false)
		ac.RememberBrowserOptIn = optIn
		ac.AuthState = ceremony.AuthStateRequiresKeepSignedIn

		seedRR := httptest.NewRecorder()
		require.NoError(t, store.AddAuthContext(seedRR, httptest.NewRequest(http.MethodGet, "/auth/authorize", nil), ac))
		cookies := seedRR.Result().Cookies()

		loaded1, err := store.GetAuthContext(ceremonyRequestWithCookies(cookies, "cer-stay-race"))
		require.NoError(t, err)
		loaded2, err := store.GetAuthContext(ceremonyRequestWithCookies(cookies, "cer-stay-race"))
		require.NoError(t, err)

		db := datamocks.NewDatabase(t)
		db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Twice()

		op := NewKeepSignedInSubmission(db, &spyCompletionSessions{}, noopAuditLogger{}).WithNow(func() time.Time { return now })

		browser1 := &orderBrowser{store: store, w: httptest.NewRecorder(), r: ceremonyRequestWithCookies(cookies, "cer-stay-race")}
		res1, err := op.Run(context.Background(), browser1, &record.Settings{}, loaded1, "", []string{"yes"})
		require.NoError(t, err)
		require.NoError(t, res1.SaveErr)
		assert.Equal(t, "/auth/completed", res1.NextStep)

		// Second concurrent Stay submission loaded the pre-answer revision and must be rejected as replaced.
		browser2 := &orderBrowser{store: store, w: httptest.NewRecorder(), r: ceremonyRequestWithCookies(cookies, "cer-stay-race")}
		res2, err := op.Run(context.Background(), browser2, &record.Settings{}, loaded2, "", []string{"no"})
		require.NoError(t, err)
		require.ErrorIs(t, res2.SaveErr, ceremony.ErrCeremonyReplaced)

		// Stored ceremony retains winner's Yes answer and pending opt-in.
		stored, err := store.GetAuthContext(ceremonyRequestWithCookies(cookies, "cer-stay-race"))
		require.NoError(t, err)
		require.NotNil(t, stored.KeepSignedIn)
		assert.True(t, *stored.KeepSignedIn)
		require.NotNil(t, stored.RememberBrowserOptIn)
		assert.Equal(t, "offer-1", stored.RememberBrowserOptIn.OfferID)
	})

	t.Run("StaleStepProofRestartCannotOverwriteConsumedAttempt", func(t *testing.T) {
		store := newRealCeremonyStoreForAuthflow(t)

		req := ceremony.Request{
			CeremonyID:             "cer-restart-race",
			ClientID:               client.ClientIdentifier,
			RequestedScope:         "openid",
			RememberBrowserMaxDays: 30,
		}
		req.SetTargetACRLevel(record.ACRLevel2Optional)
		ac := ceremony.NewAuthContext(req)
		ac.RecordPasswordVerified(user, now.Add(-31*time.Minute), nil)
		ac.AuthState = ceremony.AuthStateLevel2OTP
		ac.RememberBrowserOffer = &ceremony.RememberBrowserOffer{OfferID: "offer-2", DisplayedDays: 14}
		optIn, ok := ac.NewRememberBrowserOptIn(14, ceremony.RememberBrowserProofKindPasswordAndExistingTOTP, now.Add(-30*time.Minute))
		require.True(t, ok)
		ac.RecordOTPVerified(now.Add(-30*time.Minute), 2, false)
		ac.RememberBrowserOptIn = optIn

		seedRR := httptest.NewRecorder()
		require.NoError(t, store.AddAuthContext(seedRR, httptest.NewRequest(http.MethodGet, "/auth/authorize", nil), ac))
		cookies := seedRR.Result().Cookies()

		staleLoaded, err := store.GetAuthContext(ceremonyRequestWithCookies(cookies, "cer-restart-race"))
		require.NoError(t, err)
		exp, ok := staleLoaded.RememberBrowserExpectation()
		require.True(t, ok)

		// Winning completion consumes the pending opt-in first.
		consumed, err := store.ConsumeRememberedBrowserWork(httptest.NewRecorder(), ceremonyRequestWithCookies(cookies, "cer-restart-race"), exp)
		require.NoError(t, err)
		require.Equal(t, ceremony.RememberBrowserWorkOptIn, consumed.Kind)

		// Stale KeepSignedInPrompt sees expired password and attempts restart from staleLoaded.
		db := datamocks.NewDatabase(t)
		db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()

		browser := &orderBrowser{store: store, w: httptest.NewRecorder(), r: ceremonyRequestWithCookies(cookies, "cer-restart-race")}
		op := NewKeepSignedInPrompt(db, &spyCompletionSessions{}, noopAuditLogger{}).WithNow(func() time.Time { return now })
		res, err := op.Run(context.Background(), browser, &record.Settings{}, staleLoaded, "")
		require.NoError(t, err)
		assert.Equal(t, "/auth/level1", res.NextStep)
		require.ErrorIs(t, res.SaveErr, ceremony.ErrCeremonyReplaced)

		// Consumed spent state remains intact in browser storage.
		stored, err := store.GetAuthContext(ceremonyRequestWithCookies(cookies, "cer-restart-race"))
		require.NoError(t, err)
		assert.True(t, stored.RememberBrowserSpent)
		assert.Equal(t, consumed.NextRevision, stored.RememberBrowserRevision)
	})

	t.Run("StaleLevel2SelectionRejectedAfterConcurrentAdvance", func(t *testing.T) {
		store := newRealCeremonyStoreForAuthflow(t)

		req := ceremony.Request{
			CeremonyID:             "cer-sel-race",
			ClientID:               client.ClientIdentifier,
			RequestedScope:         "openid",
			RememberBrowserMaxDays: 30,
		}
		req.SetTargetACRLevel(record.ACRLevel2Optional)
		ac := ceremony.NewAuthContext(req)
		ac.RecordPasswordVerified(user, now.Add(-2*time.Minute), nil)
		ac.AuthState = ceremony.AuthStateRequiresLevel2

		seedRR := httptest.NewRecorder()
		require.NoError(t, store.AddAuthContext(seedRR, httptest.NewRequest(http.MethodGet, "/auth/authorize", nil), ac))
		cookies := seedRR.Result().Cookies()

		loaded1, err := store.GetAuthContext(ceremonyRequestWithCookies(cookies, "cer-sel-race"))
		require.NoError(t, err)
		loaded2, err := store.GetAuthContext(ceremonyRequestWithCookies(cookies, "cer-sel-race"))
		require.NoError(t, err)

		db := datamocks.NewDatabase(t)
		db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Twice()
		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), client.ClientIdentifier).Return(client, nil).Twice()

		op := NewLevel2Selection(db, &spyCompletionSessions{}, noopAuditLogger{}, rememberbrowser.ClosedSignInPolicy(false)).WithNow(func() time.Time { return now })

		res1, err := op.Run(context.Background(), &orderBrowser{store: store, w: httptest.NewRecorder(), r: ceremonyRequestWithCookies(cookies, "cer-sel-race")}, &record.Settings{}, loaded1, "")
		require.NoError(t, err)
		require.NoError(t, res1.SaveErr)
		assert.Equal(t, "/auth/otp", res1.NextStep)

		res2, err := op.Run(context.Background(), &orderBrowser{store: store, w: httptest.NewRecorder(), r: ceremonyRequestWithCookies(cookies, "cer-sel-race")}, &record.Settings{}, loaded2, "")
		require.NoError(t, err)
		require.ErrorIs(t, res2.SaveErr, ceremony.ErrCeremonyReplaced)
	})
}
