package authflow

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/legaldocuments"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/authserver/internal/sessionkeys"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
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
		Level2Generation:    2,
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
		ac.RecordLevel1Verified(signinmethods.IDPassword, user, now.Add(-2*time.Minute))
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
		res1, err := op.Run(context.Background(), browser1, &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`}, loaded1, "", []string{"yes"})
		require.NoError(t, err)
		require.NoError(t, res1.SaveErr)
		assert.Equal(t, "/auth/completed", res1.NextStep)

		// Second concurrent Stay submission loaded the pre-answer revision and must be rejected as replaced.
		browser2 := &orderBrowser{store: store, w: httptest.NewRecorder(), r: ceremonyRequestWithCookies(cookies, "cer-stay-race")}
		res2, err := op.Run(context.Background(), browser2, &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`}, loaded2, "", []string{"no"})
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
		ac.RecordLevel1Verified(signinmethods.IDPassword, user, now.Add(-31*time.Minute))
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
		res, err := op.Run(context.Background(), browser, &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`}, staleLoaded, "")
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
		ac.RecordLevel1Verified(signinmethods.IDPassword, user, now.Add(-2*time.Minute))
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

		op := NewLevel2Selection(db, &spyCompletionSessions{}, noopAuditLogger{}, rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))).WithNow(func() time.Time { return now })

		res1, err := op.Run(context.Background(), &orderBrowser{store: store, w: httptest.NewRecorder(), r: ceremonyRequestWithCookies(cookies, "cer-sel-race")}, &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`}, loaded1, "")
		require.NoError(t, err)
		require.NoError(t, res1.SaveErr)
		assert.Equal(t, "/auth/otp", res1.NextStep)

		res2, err := op.Run(context.Background(), &orderBrowser{store: store, w: httptest.NewRecorder(), r: ceremonyRequestWithCookies(cookies, "cer-sel-race")}, &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`}, loaded2, "")
		require.NoError(t, err)
		require.ErrorIs(t, res2.SaveErr, ceremony.ErrCeremonyReplaced)
	})
}

type stubValidSessions struct{}

func (stubValidSessions) HasValidUserSession(*record.UserSession, int, int, *int64) bool {
	return true
}

type stubScopeFilter struct{}

func (stubScopeFilter) FilterOutScopesWhereUserIsNotAuthorized(_ context.Context, scope string, _ *record.User) (string, error) {
	return scope, nil
}

type stubLegalOwed struct {
	owed []legaldocuments.InEffect
}

func (s stubLegalOwed) Owed(_ context.Context, _ *record.Client, _ int64) ([]legaldocuments.InEffect, error) {
	return s.owed, nil
}

// TestRememberedBrowserTransitions_DelayedConsentAndLegalSavesCannotRestoreRestart verifies that
// participating consent and legal acceptance saves (including automatic advancement) use
// saveStepTransition so a delayed request cannot overwrite a conditional restart, while keeping
// unrelated ceremonies and ordinary #579 ceremonies intact (#1172 decision 4).
func TestRememberedBrowserTransitions_DelayedConsentAndLegalSavesCannotRestoreRestart(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	pwdAt := now.Add(-2 * time.Minute)
	user := &record.User{
		ID:                  42,
		Enabled:             true,
		OTPEnabled:          true,
		AuthStateGeneration: 3,
		Level2Generation:    2,
	}
	client := &record.Client{
		ID:                       7,
		ClientIdentifier:         "my-app",
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		DefaultACRLevel:          record.ACRLevel2Optional,
		AllowRememberedBrowser:   true,
		ConsentRequired:          true,
		RememberConsent:          true,
	}
	settings := &record.Settings{
		ID:                              1,
		UserSessionIdleTimeoutInSeconds: 3600,
		UserSessionMaxLifetimeInSeconds: 86400,
		SignInMethodsLevel1:             `["pwd"]`,
		SignInMethodsLevel2:             `["otp"]`,
	}
	boundSess := &record.UserSession{
		ID:                            91,
		SessionIdentifier:             "sess-bound-skip-91",
		UserID:                        user.ID,
		Started:                       pwdAt,
		LastAccessed:                  now.Add(-time.Minute),
		AuthTime:                      pwdAt,
		Level1AuthTime:                pwdAt,
		ACRLevel:                      record.ACRLevel2Optional,
		AuthMethods:                   "pwd " + oidc.AMRRememberedBrowser,
		AuthStateGeneration:           user.AuthStateGeneration,
		Level2Generation:              user.Level2Generation,
		RememberedBrowserManagementID: sql.NullString{String: "0123456789abcdef0123456789abcdef", Valid: true},
	}

	seedBoundSkipAndRestart := func(t *testing.T, initialStage ceremony.AuthState) (*ceremony.Store, []*http.Cookie, *ceremony.AuthContext) {
		t.Helper()
		store := newRealCeremonyStoreForAuthflow(t)

		// Unrelated ceremony B in the same browser session must stay intact.
		otherReq := ceremony.Request{
			CeremonyID:     "cer-unrelated-b",
			ClientID:       "other-app",
			RequestedScope: "openid",
		}
		otherAC := ceremony.NewAuthContext(otherReq)
		otherAC.AuthState = ceremony.AuthStateLevel1Password

		req := ceremony.Request{
			CeremonyID:             "cer-bound-skip",
			ClientID:               client.ClientIdentifier,
			ResponseType:           "code",
			RequestedScope:         "openid profile",
			RememberBrowserMaxDays: 30,
		}
		req.SetTargetACRLevel(record.ACRLevel2Optional)
		ac := ceremony.NewAuthContext(req)
		ac.Scope = "openid profile"
		ac.RecordLevel1Verified(signinmethods.IDPassword, user, pwdAt)
		ac.AuthMethods = boundSess.AuthMethods
		ac.ACRLevel = record.ACRLevel2Optional
		authAt := pwdAt
		ac.AuthenticatedAt = &authAt
		otpGen := user.Level2Generation
		ac.Level2Generation = &otpGen
		ac.RememberBrowserSpent = true
		boundSkip, ok := ac.NewRememberBrowserBoundSkip(boundSess)
		require.True(t, ok)
		ac.RememberBrowserBoundSkip = boundSkip
		ac.AuthState = initialStage

		rr1 := httptest.NewRecorder()
		require.NoError(t, store.AddAuthContext(rr1, httptest.NewRequest(http.MethodGet, "/auth/authorize", nil), otherAC))
		cookies := rr1.Result().Cookies()

		rr2 := httptest.NewRecorder()
		require.NoError(t, store.AddAuthContext(rr2, ceremonyRequestWithCookies(cookies, "cer-bound-skip"), ac))
		if next := rr2.Result().Cookies(); len(next) > 0 {
			cookies = next
		}

		// Two copies loaded while the ceremony is at initialStage (requires_consent or requires_legal_acceptance).
		delayedCopy, err := store.GetAuthContext(ceremonyRequestWithCookies(cookies, "cer-bound-skip"))
		require.NoError(t, err)
		winningCopy, err := store.GetAuthContext(ceremonyRequestWithCookies(cookies, "cer-bound-skip"))
		require.NoError(t, err)

		// Winning copy advances to ready_to_issue_code and then restarts conditionally (e.g. late permission loss at issuance).
		expAdvance, ok := winningCopy.RememberBrowserExpectation()
		require.True(t, ok)
		winningCopy.AuthState = ceremony.AuthStateReadyToIssueCode
		require.NoError(t, store.SaveAuthContextIfExpected(httptest.NewRecorder(), ceremonyRequestWithCookies(cookies, "cer-bound-skip"), expAdvance, winningCopy))

		expRestart, ok := winningCopy.RememberBrowserExpectation()
		require.True(t, ok)
		winningCopy.Restart()
		require.NoError(t, store.SaveAuthContextIfExpected(httptest.NewRecorder(), ceremonyRequestWithCookies(cookies, "cer-bound-skip"), expRestart, winningCopy))

		return store, cookies, delayedCopy
	}

	assertRestartAndOtherCeremonyIntact := func(t *testing.T, store *ceremony.Store, cookies []*http.Cookie) {
		t.Helper()
		stored, err := store.GetAuthContext(ceremonyRequestWithCookies(cookies, "cer-bound-skip"))
		require.NoError(t, err)
		assert.Equal(t, ceremony.AuthStateRequiresLevel1, stored.AuthState, "restarted ceremony must remain at requires_level_1")
		assert.False(t, stored.Level1AuthCompleted)
		assert.False(t, stored.RememberBrowserSpent)
		assert.Nil(t, stored.RememberBrowserBoundSkip)
		assert.Empty(t, stored.RememberBrowserRevision)

		other, err := store.GetAuthContext(ceremonyRequestWithCookies(cookies, "cer-unrelated-b"))
		require.NoError(t, err)
		assert.Equal(t, ceremony.AuthStateLevel1Password, other.AuthState, "unrelated ceremony must stay intact")
	}

	t.Run("ConsentPrompt automatic advancement rejects delayed save after restart", func(t *testing.T) {
		store, cookies, delayed := seedBoundSkipAndRestart(t, ceremony.AuthStateRequiresConsent)

		db := datamocks.NewDatabase(t)
		db.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), boundSess.SessionIdentifier).Return(boundSess, nil).Once()
		db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), client.ClientIdentifier).Return(client, nil).Once()
		// Existing consent covers all requested scopes -> ConsentPrompt auto-advances to /auth/issue.
		db.On("GetConsentByUserIDAndClientID", mock.Anything, (*sql.Tx)(nil), user.ID, client.ID).Return(&record.UserConsent{
			ID:       10,
			UserID:   user.ID,
			ClientID: client.ID,
			Scope:    "openid profile",
		}, nil).Once()

		op := NewConsentPrompt(db, stubValidSessions{}, noopAuditLogger{})
		res, err := op.Run(context.Background(), &orderBrowser{store: store, w: httptest.NewRecorder(), r: ceremonyRequestWithCookies(cookies, "cer-bound-skip")}, settings, delayed, boundSess.SessionIdentifier)
		require.NoError(t, err)
		assert.Equal(t, "/auth/issue", res.NextStep)
		require.ErrorIs(t, res.SaveErr, ceremony.ErrCeremonyReplaced)
		assertRestartAndOtherCeremonyIntact(t, store, cookies)
	})

	t.Run("ConsentSubmission rejects delayed save after restart", func(t *testing.T) {
		store, cookies, delayed := seedBoundSkipAndRestart(t, ceremony.AuthStateRequiresConsent)

		db := datamocks.NewDatabase(t)
		db.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), boundSess.SessionIdentifier).Return(boundSess, nil).Once()
		db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), client.ClientIdentifier).Return(client, nil).Once()
		tx := new(sql.Tx)
		datamocks.ExpectRunInTransaction(db, tx)
		db.On("GetConsentByUserIDAndClientID", mock.Anything, tx, user.ID, client.ID).Return(nil, nil).Once()
		db.On("CreateUserConsent", mock.Anything, tx, mock.AnythingOfType("*record.UserConsent")).Return(nil).Once()

		op := NewConsentSubmission(db, stubValidSessions{}, stubScopeFilter{}, noopAuditLogger{})
		body := url.Values{
			"btnSubmit": {"submit"},
			"consent0":  {"on"},
			"consent1":  {"on"},
		}
		res, err := op.Run(context.Background(), &orderBrowser{store: store, w: httptest.NewRecorder(), r: ceremonyRequestWithCookies(cookies, "cer-bound-skip")}, settings, delayed, boundSess.SessionIdentifier, body)
		require.NoError(t, err)
		assert.Equal(t, "/auth/issue", res.NextStep)
		require.ErrorIs(t, res.SaveErr, ceremony.ErrCeremonyReplaced)
		assertRestartAndOtherCeremonyIntact(t, store, cookies)
	})

	t.Run("LegalAcceptance Prompt automatic advancement rejects delayed save after restart", func(t *testing.T) {
		store, cookies, delayed := seedBoundSkipAndRestart(t, ceremony.AuthStateRequiresLegalAcceptance)

		noConsentClient := *client
		noConsentClient.ConsentRequired = false

		db := datamocks.NewDatabase(t)
		db.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), boundSess.SessionIdentifier).Return(boundSess, nil).Once()
		db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), client.ClientIdentifier).Return(&noConsentClient, nil).Once()

		op := NewLegalAcceptance(db, stubValidSessions{}, stubScopeFilter{}, noopAuditLogger{}, stubLegalOwed{owed: nil})
		res, err := op.Prompt(context.Background(), &orderBrowser{store: store, w: httptest.NewRecorder(), r: ceremonyRequestWithCookies(cookies, "cer-bound-skip")}, settings, delayed, boundSess.SessionIdentifier)
		require.NoError(t, err)
		assert.Equal(t, "/auth/issue", res.NextStep)
		require.ErrorIs(t, res.SaveErr, ceremony.ErrCeremonyReplaced)
		assertRestartAndOtherCeremonyIntact(t, store, cookies)
	})

	t.Run("LegalAcceptance Submit rejects delayed save after restart", func(t *testing.T) {
		store, cookies, delayed := seedBoundSkipAndRestart(t, ceremony.AuthStateRequiresLegalAcceptance)

		owedDoc := legaldocuments.InEffect{
			Document: record.LegalDocument{ID: 1, ShortName: "tos"},
			Current:  record.LegalDocumentVersion{ID: 11, VersionNumber: 1, Title: "Terms"},
		}
		db := datamocks.NewDatabase(t)
		db.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), boundSess.SessionIdentifier).Return(boundSess, nil).Once()
		db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), client.ClientIdentifier).Return(client, nil).Once()
		tx := new(sql.Tx)
		datamocks.ExpectRunInTransaction(db, tx)
		db.On("GetLegalDocumentAcceptancesByUserID", mock.Anything, tx, user.ID).Return([]record.LegalDocumentAcceptance(nil), nil).Once()
		db.On("CreateLegalDocumentAcceptance", mock.Anything, tx, mock.AnythingOfType("*record.LegalDocumentAcceptance")).Return(nil).Once()

		op := NewLegalAcceptance(db, stubValidSessions{}, stubScopeFilter{}, noopAuditLogger{}, stubLegalOwed{owed: []legaldocuments.InEffect{owedDoc}})
		body := url.Values{
			"btnAccept":     {"accept"},
			"shownVersion":  {"11"},
			"legalDocument": {"11"},
		}
		res, err := op.Submit(context.Background(), &orderBrowser{store: store, w: httptest.NewRecorder(), r: ceremonyRequestWithCookies(cookies, "cer-bound-skip")}, settings, delayed, boundSess.SessionIdentifier, body)
		require.NoError(t, err)
		assert.Equal(t, "/auth/consent", res.NextStep)
		require.ErrorIs(t, res.SaveErr, ceremony.ErrCeremonyReplaced)
		assertRestartAndOtherCeremonyIntact(t, store, cookies)
	})

	t.Run("ordinary non-participating consent save preserves #579 last-writer-wins behavior", func(t *testing.T) {
		store := newRealCeremonyStoreForAuthflow(t)
		req := ceremony.Request{
			CeremonyID:     "cer-ordinary-579",
			ClientID:       client.ClientIdentifier,
			ResponseType:   "code",
			RequestedScope: "openid",
		}
		ac := ceremony.NewAuthContext(req)
		ac.Scope = "openid"
		ac.UserID = user.ID
		ac.AuthStateGeneration = user.AuthStateGeneration
		ac.AuthState = ceremony.AuthStateRequiresConsent
		require.False(t, ac.HasRememberedBrowserState())

		rr := httptest.NewRecorder()
		require.NoError(t, store.AddAuthContext(rr, httptest.NewRequest(http.MethodGet, "/auth/authorize", nil), ac))
		cookies := rr.Result().Cookies()

		copy1, err := store.GetAuthContext(ceremonyRequestWithCookies(cookies, "cer-ordinary-579"))
		require.NoError(t, err)
		copy2, err := store.GetAuthContext(ceremonyRequestWithCookies(cookies, "cer-ordinary-579"))
		require.NoError(t, err)

		db := datamocks.NewDatabase(t)
		db.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), boundSess.SessionIdentifier).Return(boundSess, nil).Twice()
		db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Twice()
		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), client.ClientIdentifier).Return(client, nil).Twice()
		db.On("GetConsentByUserIDAndClientID", mock.Anything, (*sql.Tx)(nil), user.ID, client.ID).Return(&record.UserConsent{
			ID:       10,
			UserID:   user.ID,
			ClientID: client.ID,
			Scope:    "openid",
		}, nil).Twice()

		op := NewConsentPrompt(db, stubValidSessions{}, noopAuditLogger{})
		res1, err := op.Run(context.Background(), &orderBrowser{store: store, w: httptest.NewRecorder(), r: ceremonyRequestWithCookies(cookies, "cer-ordinary-579")}, settings, copy1, boundSess.SessionIdentifier)
		require.NoError(t, err)
		require.NoError(t, res1.SaveErr)
		res2, err := op.Run(context.Background(), &orderBrowser{store: store, w: httptest.NewRecorder(), r: ceremonyRequestWithCookies(cookies, "cer-ordinary-579")}, settings, copy2, boundSess.SessionIdentifier)
		require.NoError(t, err)
		require.NoError(t, res2.SaveErr, "ordinary non-participating ceremony preserves #579 last-writer-wins SaveAuthContext")
	})
}
