package authflow

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/authproof"
	"github.com/leodip/goiabada/authserver/internal/backchannel"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/legaldocuments"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/authserver/internal/usersession"
)

type spyAccountCeremonyBrowser struct{}

func (b *spyAccountCeremonyBrowser) AddAuthContext(*ceremony.AuthContext) error {
	return nil
}

type stubSessionValidity struct {
	valid bool
}

func (s stubSessionValidity) HasValidUserSession(us *record.UserSession, _, _ int, _ *int64) bool {
	return s.valid && us != nil
}

type spyAccountAuditLogger struct {
	events []struct {
		name    string
		details map[string]interface{}
	}
}

func (s *spyAccountAuditLogger) Log(_ context.Context, event string, details map[string]interface{}) {
	cp := make(map[string]interface{}, len(details))
	for k, v := range details {
		cp[k] = v
	}
	s.events = append(s.events, struct {
		name    string
		details map[string]interface{}
	}{name: event, details: cp})
}

type spyStepBrowser struct {
	cleared string
}

func (b *spyStepBrowser) SaveAuthContext(*ceremony.AuthContext) error {
	return nil
}
func (b *spyStepBrowser) SaveAuthContextIfExpected(_ ceremony.RememberBrowserExpectation, ac *ceremony.AuthContext) error {
	return b.SaveAuthContext(ac)
}
func (b *spyStepBrowser) ClearAuthContext(id string) error {
	b.cleared = id
	return nil
}
func (b *spyStepBrowser) ReadRememberedBrowserCookie() (rememberedbrowser.Secret, bool) {
	return rememberedbrowser.Secret{}, false
}

type spyInternalCompletionBrowser struct {
	spyStepBrowser
	recordKeepCalled bool
}

func (b *spyInternalCompletionBrowser) ConfirmCeremony(string) error { return nil }
func (b *spyInternalCompletionBrowser) RegenerateSession(string, int64) error {
	return nil
}
func (b *spyInternalCompletionBrowser) RegenerateSessionAndBind(string, int64, string, ceremony.KeepSignedIn) error {
	return nil
}
func (b *spyInternalCompletionBrowser) RecordKeepSignedIn(string, ceremony.KeepSignedIn) error {
	b.recordKeepCalled = true
	return nil
}
func (b *spyInternalCompletionBrowser) Device() usersession.Device {
	return usersession.Device{Identifier: "dev-1", Name: "Browser", Type: "desktop", OS: "Linux"}
}
func (b *spyInternalCompletionBrowser) WriteDeviceCookie(string, int) {}
func (b *spyInternalCompletionBrowser) ConsumeRememberedBrowserWork(ceremony.RememberBrowserExpectation) (ceremony.ConsumedRememberedBrowserWork, error) {
	return ceremony.ConsumedRememberedBrowserWork{}, nil
}
func (b *spyInternalCompletionBrowser) PublishRememberedBrowserOptIn(context.Context, int64, rememberedbrowser.OptInResult, bool, error) (bool, error) {
	return false, nil
}

type spyAccountCompletionSessions struct {
	valid         bool
	boundClientID int64
	boundReplace  bool
	boundAuth     usersession.Authentication
	bindCalled    bool
	startedClient int64
	startCalled   bool
	returnedSess  *record.UserSession
}

func (s *spyAccountCompletionSessions) HasValidUserSession(us *record.UserSession, _, _ int, _ *int64) bool {
	return s.valid && us != nil
}
func (s *spyAccountCompletionSessions) AuthenticationIsStale(context.Context, string, usersession.Authentication) (bool, error) {
	return false, nil
}
func (s *spyAccountCompletionSessions) BindUserSession(_ context.Context, _ string, clientID int64, auth usersession.Authentication, replace bool, _ *int64, _ string) (*record.UserSession, error) {
	s.bindCalled = true
	s.boundClientID = clientID
	s.boundReplace = replace
	s.boundAuth = auth
	return s.returnedSess, nil
}
func (s *spyAccountCompletionSessions) BindUserSessionWithOptIn(context.Context, string, int64, usersession.Authentication, bool, *int64, string, *usersession.RememberedBrowserOptIn) (*record.UserSession, rememberedbrowser.OptInResult, error) {
	return nil, rememberedbrowser.OptInResult{}, nil
}
func (s *spyAccountCompletionSessions) BindUserSessionWithSkip(context.Context, string, int64, usersession.Authentication, bool, *int64, string, *usersession.RememberedBrowserSkip) (*record.UserSession, rememberedbrowser.NewSkipResult, error) {
	return nil, rememberedbrowser.NewSkipResult{}, nil
}
func (s *spyAccountCompletionSessions) BindUserSessionWithReuse(context.Context, string, int64, usersession.Authentication, string, *usersession.RememberedBrowserReuse) (*record.UserSession, error) {
	return nil, nil
}
func (s *spyAccountCompletionSessions) StartNewUserSession(_ context.Context, clientID int64, auth usersession.Authentication, authGen int64, _ *int64, _ usersession.Device, _ string, _ *record.UserSession, _ *record.Settings) (*record.UserSession, []usersession.Removal, error) {
	s.startCalled = true
	s.startedClient = clientID
	s.boundAuth = auth
	if s.returnedSess != nil {
		return s.returnedSess, nil, nil
	}
	return &record.UserSession{
		ID:                  55,
		SessionIdentifier:   "new-sess-1",
		UserID:              auth.UserID,
		AuthTime:            *auth.AuthTime,
		AuthStateGeneration: authGen,
		ACRLevel:            auth.ACRLevel,
		AuthMethods:         auth.AuthMethods,
	}, nil, nil
}
func (s *spyAccountCompletionSessions) StartNewUserSessionWithOptIn(context.Context, int64, usersession.Authentication, int64, *int64, usersession.Device, string, *record.UserSession, *record.Settings, *usersession.RememberedBrowserOptIn) (*record.UserSession, []usersession.Removal, rememberedbrowser.OptInResult, error) {
	return nil, nil, rememberedbrowser.OptInResult{}, nil
}
func (s *spyAccountCompletionSessions) StartNewUserSessionWithSkip(context.Context, int64, usersession.Authentication, int64, *int64, usersession.Device, string, *record.UserSession, *record.Settings, *usersession.RememberedBrowserSkip) (*record.UserSession, []usersession.Removal, rememberedbrowser.NewSkipResult, error) {
	return nil, nil, rememberedbrowser.NewSkipResult{}, nil
}
func (s *spyAccountCompletionSessions) AbandonUserSession(context.Context, *record.UserSession, error) error {
	return nil
}

type noopAccountLogoutTokens struct{}

func (noopAccountLogoutTokens) Send(context.Context, string, []backchannel.Delivery) {}

type panicLegalDocuments struct {
	t *testing.T
}

func (p panicLegalDocuments) Owed(context.Context, *record.Client, int64) ([]legaldocuments.InEffect, error) {
	p.t.Fatalf("legal documents must be skipped for internal account ceremonies")
	return nil, nil
}

type panicScopeFilter struct {
	t *testing.T
}

func (p panicScopeFilter) FilterOutScopesWhereUserIsNotAuthorized(context.Context, string, *record.User) (string, error) {
	p.t.Fatalf("scope filtering / consent / issue must be skipped for internal account ceremonies")
	return "", nil
}

func TestAccountCeremonyStart_FreshnessRoutingAndACRFloor(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	settings := &record.Settings{
		UserSessionIdleTimeoutInSeconds: 3600,
		UserSessionMaxLifetimeInSeconds: 86400,
	}

	makeSession := func(acr record.ACRLevel, methods string, authTime time.Time) *record.UserSession {
		return &record.UserSession{
			ID:                  10,
			SessionIdentifier:   "sess-1",
			UserID:              42,
			ACRLevel:            acr,
			AuthMethods:         methods,
			AuthTime:            authTime,
			AuthStateGeneration: 2,
			User:                record.User{ID: 42, Subject: "sub-42", Enabled: true},
		}
	}

	t.Run("stale level2_optional pwd otp session (10m old) routes to password prompt (P1)", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		sess := makeSession(record.ACRLevel2Optional, "pwd otp", now.Add(-10*time.Minute))
		db.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), "sess-1").Return(sess, nil).Once()
		db.On("UserSessionLoadUser", mock.Anything, (*sql.Tx)(nil), sess).Return(nil).Once()

		browser := &spyAccountCeremonyBrowser{}
		starter := NewAccountCeremony(db, stubSessionValidity{valid: true})
		res, err := starter.Start(context.Background(), browser, settings, "sess-1", AccountCeremonyInput{
			ClientID:          "mobile-app",
			ExpectedSubject:   "sub-42",
			AccountReturnPath: "/account/password?signed_in_again=1",
			Freshness:         authproof.RecentAuthResult{Satisfied: false, Recent: false, Strong: true},
		})
		require.NoError(t, err)
		assert.Equal(t, "/auth/level1", res.NextStep)
		assert.Equal(t, ceremony.AuthStateRequiresLevel1, res.AuthContext.AuthState)
		assert.True(t, res.AuthContext.Request().RequireFreshAuth)
		assert.Equal(t, 0, res.AuthContext.Request().RememberBrowserMaxDays)
		assert.Equal(t, string(record.ACRLevel2Optional), res.AuthContext.Request().TargetACRLevel)
	})

	t.Run("stale password-only user session routes to password prompt (P1)", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		sess := makeSession(record.ACRLevel2Optional, "pwd", now.Add(-10*time.Minute))
		db.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), "sess-1").Return(sess, nil).Once()
		db.On("UserSessionLoadUser", mock.Anything, (*sql.Tx)(nil), sess).Return(nil).Once()

		browser := &spyAccountCeremonyBrowser{}
		starter := NewAccountCeremony(db, stubSessionValidity{valid: true})
		res, err := starter.Start(context.Background(), browser, settings, "sess-1", AccountCeremonyInput{
			AccountReturnPath: "/account/email?signed_in_again=1",
			Freshness:         authproof.RecentAuthResult{Satisfied: false, Recent: false, Strong: true},
		})
		require.NoError(t, err)
		assert.Equal(t, "/auth/level1", res.NextStep)
		assert.Equal(t, ceremony.AuthStateRequiresLevel1, res.AuthContext.AuthState)
		assert.True(t, res.AuthContext.Request().RequireFreshAuth)
	})

	t.Run("recent remembered_browser session adopts live session to force genuine second factor", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		sess := makeSession(record.ACRLevel2Mandatory, ceremony.CanonicalRememberedBrowserMethods, now.Add(-2*time.Minute))
		db.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), "sess-1").Return(sess, nil).Once()
		db.On("UserSessionLoadUser", mock.Anything, (*sql.Tx)(nil), sess).Return(nil).Once()

		browser := &spyAccountCeremonyBrowser{}
		starter := NewAccountCeremony(db, stubSessionValidity{valid: true})
		res, err := starter.Start(context.Background(), browser, settings, "sess-1", AccountCeremonyInput{
			AccountReturnPath: "/account/sessions?signed_in_again=1",
			Freshness:         authproof.RecentAuthResult{Satisfied: false, Recent: true, Strong: true, RememberedBrowser: true},
		})
		require.NoError(t, err)
		assert.Equal(t, "/auth/level1completed", res.NextStep)
		assert.Equal(t, ceremony.AuthStateLevel1ExistingSession, res.AuthContext.AuthState)
		assert.False(t, res.AuthContext.Request().RequireFreshAuth)
		assert.Equal(t, string(record.ACRLevel2Mandatory), res.AuthContext.Request().TargetACRLevel, "level2_mandatory floor must never drop")
		assert.Equal(t, 0, res.AuthContext.Request().RememberBrowserMaxDays)
	})

	t.Run("Delete Account always starts at level 1 even 5s after fresh sign-in", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		sess := makeSession(record.ACRLevel2Optional, "pwd otp", now.Add(-5*time.Second))
		db.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), "sess-1").Return(sess, nil).Once()
		db.On("UserSessionLoadUser", mock.Anything, (*sql.Tx)(nil), sess).Return(nil).Once()

		browser := &spyAccountCeremonyBrowser{}
		starter := NewAccountCeremony(db, stubSessionValidity{valid: true})
		res, err := starter.Start(context.Background(), browser, settings, "sess-1", AccountCeremonyInput{
			AccountReturnPath: "/account/delete?signed_in_again=1",
			AccountFlowID:     "delete-flow-abc",
			Freshness:         authproof.RecentAuthResult{Satisfied: true, Recent: true, Strong: true},
		})
		require.NoError(t, err)
		assert.Equal(t, "/auth/level1", res.NextStep)
		assert.Equal(t, ceremony.AuthStateRequiresLevel1, res.AuthContext.AuthState)
		assert.True(t, res.AuthContext.Request().RequireFreshAuth)
		assert.Equal(t, "delete-flow-abc", res.AuthContext.Request().AccountFlowID)
	})

	t.Run("recent level2_mandatory session with mismatched ExpectedSubject starts fresh at level 1 without raising ACR floor", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		sess := makeSession(record.ACRLevel2Mandatory, "pwd otp", now.Add(-1*time.Minute))
		db.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), "sess-1").Return(sess, nil).Once()
		db.On("UserSessionLoadUser", mock.Anything, (*sql.Tx)(nil), sess).Return(nil).Once()

		browser := &spyAccountCeremonyBrowser{}
		starter := NewAccountCeremony(db, stubSessionValidity{valid: true})
		res, err := starter.Start(context.Background(), browser, settings, "sess-1", AccountCeremonyInput{
			ClientID:          "mobile-app",
			ExpectedSubject:   "different-sub",
			AccountReturnPath: "/account/password?signed_in_again=1",
			RequireFreshAuth:  false,
			Freshness:         authproof.RecentAuthResult{Satisfied: false, Recent: true, Strong: true},
		})
		require.NoError(t, err)
		assert.Equal(t, "/auth/level1", res.NextStep)
		assert.Equal(t, ceremony.AuthStateRequiresLevel1, res.AuthContext.AuthState)
		assert.True(t, res.AuthContext.Request().RequireFreshAuth)
		assert.Equal(t, string(record.ACRLevel2Optional), res.AuthContext.Request().TargetACRLevel)
	})

	t.Run("recent level2_mandatory session of disabled user starts fresh at level 1 without raising ACR floor", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		sess := makeSession(record.ACRLevel2Mandatory, "pwd otp", now.Add(-1*time.Minute))
		sess.User.Enabled = false
		db.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), "sess-1").Return(sess, nil).Once()
		db.On("UserSessionLoadUser", mock.Anything, (*sql.Tx)(nil), sess).Return(nil).Once()

		browser := &spyAccountCeremonyBrowser{}
		starter := NewAccountCeremony(db, stubSessionValidity{valid: true})
		res, err := starter.Start(context.Background(), browser, settings, "sess-1", AccountCeremonyInput{
			ClientID:          "mobile-app",
			ExpectedSubject:   "sub-42",
			AccountReturnPath: "/account/password?signed_in_again=1",
			RequireFreshAuth:  false,
			Freshness:         authproof.RecentAuthResult{Satisfied: false, Recent: true, Strong: true},
		})
		require.NoError(t, err)
		assert.Equal(t, "/auth/level1", res.NextStep)
		assert.Equal(t, ceremony.AuthStateRequiresLevel1, res.AuthContext.AuthState)
		assert.True(t, res.AuthContext.Request().RequireFreshAuth)
		assert.Equal(t, string(record.ACRLevel2Optional), res.AuthContext.Request().TargetACRLevel)
	})

	t.Run("non-local AccountReturnPath is refused", func(t *testing.T) {
		starter := NewAccountCeremony(datamocks.NewDatabase(t), stubSessionValidity{})
		_, err := starter.Start(context.Background(), &spyAccountCeremonyBrowser{}, settings, "", AccountCeremonyInput{
			AccountReturnPath: "https://evil.example/account/password",
		})
		require.Error(t, err)
	})
}

// TestDirectHub_EveryStepHandlesNilClientWithoutPanic verifies P2 + P10:
// direct Hub ceremonies have ClientID == "" (nil client) and run through every step cleanly.
func TestDirectHub_EveryStepHandlesNilClientWithoutPanic(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	settings := &record.Settings{
		Issuer:                          "https://auth.example.com",
		UserSessionIdleTimeoutInSeconds: 3600,
		UserSessionMaxLifetimeInSeconds: 86400,
		KeepSignedIn:                    record.KeepSignedInAsk,
		SignInMethodsLevel1:             `["pwd"]`,
		SignInMethodsLevel2:             `["otp"]`,
	}
	user := &record.User{
		ID:                  42,
		Subject:             "sub-42",
		Enabled:             true,
		OTPEnabled:          true,
		AuthStateGeneration: 2,
		Level2Generation:    5,
	}
	rbPolicy := rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))

	newHubContext := func(state ceremony.AuthState) *ceremony.AuthContext {
		ac := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID:             "hub-ceremony-1",
			ClientID:               "",
			TargetACRLevel:         string(record.ACRLevel2Optional),
			RememberBrowserMaxDays: 0,
			AccountReturnPath:      "/account/password?signed_in_again=1",
			RequireFreshAuth:       true,
		})
		ac.AuthState = state
		ac.UserID = 42
		ac.AuthStateGeneration = 2
		return ac
	}

	t.Run("Level1Selection with nil client", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		browser := &spyStepBrowser{}
		op := NewLevel1Selection(db, signinmethods.Default())
		res, err := op.Run(context.Background(), browser, settings, newHubContext(ceremony.AuthStateRequiresLevel1))
		require.NoError(t, err)
		assert.Equal(t, "/auth/pwd", res.NextStep)
	})

	t.Run("PasswordPrompt with nil client returns empty display info", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		op := NewPasswordPrompt(db)
		res, err := op.Run(context.Background(), &spyStepBrowser{}, settings, newHubContext(ceremony.AuthStateLevel1Password))
		require.NoError(t, err)
		require.NotNil(t, res.Display)
		assert.False(t, res.Display.ShowSection)
	})

	t.Run("Level1Completion with nil client forces genuine factor on remembered_browser", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		adoptedAt := now.Add(-1 * time.Minute)
		sess := &record.UserSession{
			ID:                  10,
			SessionIdentifier:   "sess-1",
			UserID:              42,
			AuthMethods:         ceremony.CanonicalRememberedBrowserMethods,
			ACRLevel:            record.ACRLevel2Optional,
			AuthTime:            adoptedAt,
			AuthStateGeneration: 2,
		}
		db.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), "sess-1").Return(sess, nil).Once()
		db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(user, nil).Once()

		ac := newHubContext(ceremony.AuthStateLevel1ExistingSession)
		ac.AuthMethods = ceremony.CanonicalRememberedBrowserMethods
		ac.AdoptedSessionAuthTime = &adoptedAt
		ac.Level1AuthCompleted = false

		browser := &spyStepBrowser{}
		op := NewLevel1Completion(db, stubSessionValidity{valid: true}, &spyAccountAuditLogger{}, rbPolicy).WithNow(func() time.Time { return now })
		res, err := op.Run(context.Background(), browser, settings, ac, "sess-1")
		require.NoError(t, err)
		assert.Equal(t, "/auth/level2", res.NextStep, "remembered_browser must never satisfy internal account step-up")
		assert.Equal(t, ceremony.AuthStateRequiresLevel2, ac.AuthState)
	})

	t.Run("Level2Selection with nil client routes to OTP without panic", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(user, nil).Once()
		ac := newHubContext(ceremony.AuthStateRequiresLevel2)
		ac.Level1AuthCompleted = true
		ac.AuthMethods = "pwd"
		ac.Level1VerifiedAt = &now

		browser := &spyStepBrowser{}
		op := NewLevel2Selection(db, stubSessionValidity{valid: true}, &spyAccountAuditLogger{}, rbPolicy).WithNow(func() time.Time { return now })
		res, err := op.Run(context.Background(), browser, settings, ac, "")
		require.NoError(t, err)
		assert.Equal(t, "/auth/otp", res.NextStep)
	})

	t.Run("OTPPrompt with nil client renders form without panic and suppresses remember-browser offer", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(user, nil).Once()
		db.On("CountUnusedUserRecoveryCodes", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(3, nil).Once()
		ac := newHubContext(ceremony.AuthStateLevel2OTP)
		ac.Level1AuthCompleted = true
		ac.AuthMethods = "pwd"
		ac.Level1VerifiedAt = &now

		browser := &spyStepBrowser{}
		op := NewOTPPrompt(db, stubSessionValidity{valid: true}, &spyAccountAuditLogger{}, nil, rbPolicy).WithNow(func() time.Time { return now })
		res, err := op.Run(context.Background(), browser, settings, ac, "")
		require.NoError(t, err)
		require.NotNil(t, res.Display)
		assert.False(t, res.Display.ShowSection)
		assert.Nil(t, res.RememberBrowserOffer, "internal ceremony must not offer remember-this-browser")
	})

	t.Run("RecoveryCodePrompt with nil client renders form without panic", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(user, nil).Once()
		ac := newHubContext(ceremony.AuthStateLevel2RecoveryCode)
		ac.Level1AuthCompleted = true
		ac.AuthMethods = "pwd"
		ac.Level1VerifiedAt = &now

		browser := &spyStepBrowser{}
		op := NewRecoveryCodePrompt(db, stubSessionValidity{valid: true}, &spyAccountAuditLogger{}).WithNow(func() time.Time { return now })
		res, err := op.Run(context.Background(), browser, settings, ac, "")
		require.NoError(t, err)
		require.NotNil(t, res.Display)
		assert.False(t, res.Display.ShowSection)
	})

	t.Run("Completion direct Hub reuse arm: clientID=0, replace=false, no keep-signed-in/legal/consent, no client_id in audit (P4, P7, P10, P11)", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		existingSess := &record.UserSession{
			ID:                  10,
			SessionIdentifier:   "sess-1",
			UserID:              42,
			AuthMethods:         "pwd otp",
			ACRLevel:            record.ACRLevel2Mandatory,
			AuthTime:            now.Add(-15 * time.Minute),
			KeepSignedIn:        true,
			AuthStateGeneration: 2,
			User:                *user,
		}
		db.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), "sess-1").Return(existingSess, nil).Once()
		db.On("UserSessionLoadUser", mock.Anything, (*sql.Tx)(nil), existingSess).Return(nil).Once()
		db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(user, nil).Once()

		freshAt := now.Add(-5 * time.Second)
		gen := int64(5)
		ac := newHubContext(ceremony.AuthStateAuthenticationCompleted)
		ac.Level1AuthCompleted = true
		ac.AuthMethods = "pwd otp"
		ac.Level1VerifiedAt = &freshAt
		ac.AuthenticatedAt = &freshAt
		ac.Level2Generation = &gen
		ac.Level2EvidenceGeneration = &gen

		sessions := &spyAccountCompletionSessions{
			valid: true,
			returnedSess: &record.UserSession{
				ID:                  10,
				SessionIdentifier:   "sess-1",
				UserID:              42,
				AuthTime:            freshAt,
				AuthStateGeneration: 2,
				KeepSignedIn:        true,
			},
		}
		auditor := &spyAccountAuditLogger{}
		browser := &spyInternalCompletionBrowser{}
		comp := NewCompletion(db, sessions, auditor, panicScopeFilter{t}, panicLegalDocuments{t}, noopAccountLogoutTokens{}, rbPolicy).WithNow(func() time.Time { return now })

		res, err := comp.Run(context.Background(), browser, settings, ac, "sess-1", "127.0.0.1")
		require.NoError(t, err)
		assert.Equal(t, "/account/password?signed_in_again=1", res.AccountReturnPath)
		assert.Equal(t, "hub-ceremony-1", browser.cleared)
		assert.True(t, sessions.bindCalled)
		assert.Equal(t, int64(0), sessions.boundClientID, "must bind with clientID 0")
		assert.False(t, sessions.boundReplace, "must preserve keep_signed_in without replaceAuthentication")
		require.NotNil(t, sessions.boundAuth.Level1AuthTime)
		assert.False(t, browser.recordKeepCalled, "must never call RecordKeepSignedIn on internal reuse")
		require.Len(t, auditor.events, 1)
		assert.Equal(t, audit.EventBumpedUserSession, auditor.events[0].name)
		_, hasClientID := auditor.events[0].details["client_id"]
		assert.False(t, hasClientID, "direct Hub audit must omit client_id rather than writing 0 (P11)")
	})

	t.Run("Completion direct Hub create arm (no session): clientID=0, skips legal/consent, omits client_id in audit (P10, P11)", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		db.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), "").Return(nil, nil).Once()
		db.On("UserSessionLoadUser", mock.Anything, (*sql.Tx)(nil), (*record.UserSession)(nil)).Return(nil).Once()
		db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(user, nil).Once()
		db.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(42)).Return([]string{}, nil).Once()

		freshAt := now.Add(-5 * time.Second)
		gen := int64(5)
		ac := newHubContext(ceremony.AuthStateAuthenticationCompleted)
		ac.Level1AuthCompleted = true
		ac.AuthMethods = "pwd otp"
		ac.Level1VerifiedAt = &freshAt
		ac.AuthenticatedAt = &freshAt
		ac.Level2Generation = &gen
		ac.Level2EvidenceGeneration = &gen

		sessions := &spyAccountCompletionSessions{valid: false}
		auditor := &spyAccountAuditLogger{}
		browser := &spyInternalCompletionBrowser{}
		comp := NewCompletion(db, sessions, auditor, panicScopeFilter{t}, panicLegalDocuments{t}, noopAccountLogoutTokens{}, rbPolicy).WithNow(func() time.Time { return now })

		res, err := comp.Run(context.Background(), browser, settings, ac, "", "127.0.0.1")
		require.NoError(t, err)
		assert.Equal(t, "/account/password?signed_in_again=1", res.AccountReturnPath)
		assert.True(t, sessions.startCalled)
		assert.Equal(t, int64(0), sessions.startedClient)
		require.Len(t, auditor.events, 1)
		assert.Equal(t, audit.EventStartedNewUserSession, auditor.events[0].name)
		_, hasClientID := auditor.events[0].details["client_id"]
		assert.False(t, hasClientID, "direct Hub audit must omit client_id rather than writing 0")
	})

	t.Run("Completion direct Hub create arm over foreign session omits client_id in cross_user_session_replaced (P10, P11)", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		tx := new(sql.Tx)
		foreignSess := &record.UserSession{
			ID:                20,
			SessionIdentifier: "foreign-sess",
			UserID:            99,
			User:              record.User{ID: 99, Subject: "sub-99", Enabled: true},
		}
		db.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), "foreign-sess").Return(foreignSess, nil).Once()
		db.On("UserSessionLoadUser", mock.Anything, (*sql.Tx)(nil), foreignSess).Return(nil).Once()
		db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(user, nil).Once()
		db.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(42)).Return([]string{}, nil).Once()
		datamocks.ExpectRunInTransaction(db, tx)
		db.On("RevokeCodesBySessionIdentifier", mock.Anything, tx, "foreign-sess").Return(int64(0), nil).Once()
		db.On("GetRefreshTokensBySessionIdentifier", mock.Anything, tx, "foreign-sess").Return([]*record.RefreshToken{}, nil).Once()
		db.On("DeleteUserSession", mock.Anything, tx, int64(20)).Return(nil).Once()

		freshAt := now.Add(-5 * time.Second)
		gen := int64(5)
		ac := newHubContext(ceremony.AuthStateAuthenticationCompleted)
		ac.Level1AuthCompleted = true
		ac.AuthMethods = "pwd otp"
		ac.Level1VerifiedAt = &freshAt
		ac.AuthenticatedAt = &freshAt
		ac.Level2Generation = &gen
		ac.Level2EvidenceGeneration = &gen

		sessions := &spyAccountCompletionSessions{valid: false}
		auditor := &spyAccountAuditLogger{}
		browser := &spyInternalCompletionBrowser{}
		comp := NewCompletion(db, sessions, auditor, panicScopeFilter{t}, panicLegalDocuments{t}, noopAccountLogoutTokens{}, rbPolicy).WithNow(func() time.Time { return now })

		res, err := comp.Run(context.Background(), browser, settings, ac, "foreign-sess", "127.0.0.1")
		require.NoError(t, err)
		assert.Equal(t, "/account/password?signed_in_again=1", res.AccountReturnPath)
		assert.True(t, sessions.startCalled)
		assert.Equal(t, int64(0), sessions.startedClient)
		foundCrossUser := false
		for _, ev := range auditor.events {
			if ev.name == audit.EventCrossUserSessionReplaced {
				foundCrossUser = true
				_, hasClientID := ev.details["client_id"]
				assert.False(t, hasClientID, "direct Hub handover audit must omit client_id")
			}
		}
		assert.True(t, foundCrossUser)
	})
}

func TestCompletion_InternalAccountGuardsAndDeletionProof(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	settings := &record.Settings{
		Issuer:                          "https://auth.example.com",
		UserSessionIdleTimeoutInSeconds: 3600,
		UserSessionMaxLifetimeInSeconds: 86400,
		SignInMethodsLevel1:             `["pwd"]`,
		SignInMethodsLevel2:             `["otp"]`,
	}
	client := &record.Client{ID: 7, ClientIdentifier: "mobile-app", Enabled: true, AuthorizationCodeEnabled: true}
	user := &record.User{ID: 42, Subject: "sub-42", Enabled: true, AuthStateGeneration: 3}
	rbPolicy := rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))

	t.Run("RequireFreshAuth with no credential entered restarts at level 1 (P1)", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		existing := &record.UserSession{ID: 10, SessionIdentifier: "sess-1", UserID: 42, AuthTime: now.Add(-10 * time.Minute), User: *user}
		db.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), "sess-1").Return(existing, nil).Once()
		db.On("UserSessionLoadUser", mock.Anything, (*sql.Tx)(nil), existing).Return(nil).Once()
		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), "mobile-app").Return(client, nil).Once()

		ac := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID:        "c-1",
			ClientID:          "mobile-app",
			TargetACRLevel:    string(record.ACRLevel2Optional),
			AccountReturnPath: "/account/password?signed_in_again=1",
			RequireFreshAuth:  true,
		})
		ac.AuthState = ceremony.AuthStateAuthenticationCompleted
		ac.UserID = 42
		ac.AuthenticatedAt = nil // NO credential entered in this ceremony

		sessions := &spyAccountCompletionSessions{valid: true}
		browser := &spyInternalCompletionBrowser{}
		comp := NewCompletion(db, sessions, &spyAccountAuditLogger{}, panicScopeFilter{t}, panicLegalDocuments{t}, noopAccountLogoutTokens{}, rbPolicy).WithNow(func() time.Time { return now })

		res, err := comp.Run(context.Background(), browser, settings, ac, "sess-1", "127.0.0.1")
		require.NoError(t, err)
		assert.Equal(t, "/auth/level1", res.NextStep)
		assert.Empty(t, res.AccountReturnPath)
		assert.False(t, sessions.bindCalled)
	})

	t.Run("Delete Account with AuthenticatedAt set but Level1AuthCompleted false restarts at level 1 without minting proof or binding", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		existing := &record.UserSession{
			ID:                  10,
			SessionIdentifier:   "sess-1",
			UserID:              42,
			AuthMethods:         "pwd otp",
			ACRLevel:            record.ACRLevel2Optional,
			AuthTime:            now.Add(-2 * time.Minute),
			AuthStateGeneration: 3,
			User:                *user,
		}
		db.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), "sess-1").Return(existing, nil).Once()
		db.On("UserSessionLoadUser", mock.Anything, (*sql.Tx)(nil), existing).Return(nil).Once()
		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), "mobile-app").Return(client, nil).Once()

		freshAt := now.Add(-2 * time.Second)
		ac := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID:        "c-del-no-l1",
			ClientID:          "mobile-app",
			IDTokenHintSub:    "sub-42",
			TargetACRLevel:    string(record.ACRLevel2Optional),
			AccountReturnPath: "/account/delete?flow=del-1&signed_in_again=1",
			RequireFreshAuth:  true,
			AccountFlowID:     "del-1",
		})
		ac.AuthState = ceremony.AuthStateAuthenticationCompleted
		ac.UserID = 42
		ac.AuthStateGeneration = 3
		ac.Level1AuthCompleted = false
		ac.AuthenticatedAt = &freshAt

		sessions := &spyAccountCompletionSessions{valid: true}
		browser := &spyInternalCompletionBrowser{}
		comp := NewCompletion(db, sessions, &spyAccountAuditLogger{}, panicScopeFilter{t}, panicLegalDocuments{t}, noopAccountLogoutTokens{}, rbPolicy).WithNow(func() time.Time { return now })

		res, err := comp.Run(context.Background(), browser, settings, ac, "sess-1", "127.0.0.1")
		require.NoError(t, err)
		assert.Equal(t, "/auth/level1", res.NextStep)
		assert.Empty(t, res.AccountReturnPath)
		assert.Nil(t, res.AccountDeletionProof)
		assert.False(t, sessions.bindCalled)
		assert.False(t, sessions.startCalled)
	})

	t.Run("client-launched Delete Account binds with clientID=0, audits referring client_id=7, and mints AccountDeletionProof (P4, P11)", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		existing := &record.UserSession{
			ID:                  10,
			SessionIdentifier:   "sess-1",
			UserID:              42,
			AuthMethods:         "pwd",
			ACRLevel:            record.ACRLevel2Optional,
			AuthTime:            now.Add(-5 * time.Second),
			AuthStateGeneration: 3,
			User:                *user,
		}
		db.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), "sess-1").Return(existing, nil).Once()
		db.On("UserSessionLoadUser", mock.Anything, (*sql.Tx)(nil), existing).Return(nil).Once()
		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), "mobile-app").Return(client, nil).Once()
		db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(user, nil).Once()

		freshAt := now.Add(-2 * time.Second)
		ac := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID:        "c-del",
			ClientID:          "mobile-app",
			IDTokenHintSub:    "sub-42",
			TargetACRLevel:    string(record.ACRLevel2Optional),
			AccountReturnPath: "/account/delete?flow=del-1&signed_in_again=1",
			RequireFreshAuth:  true,
			AccountFlowID:     "del-1",
		})
		ac.AuthState = ceremony.AuthStateAuthenticationCompleted
		ac.UserID = 42
		ac.AuthStateGeneration = 3
		ac.Level1AuthCompleted = true
		ac.AuthMethods = "pwd"
		ac.Level1VerifiedAt = &freshAt
		ac.AuthenticatedAt = &freshAt

		sessions := &spyAccountCompletionSessions{
			valid: true,
			returnedSess: &record.UserSession{
				ID:                  10,
				SessionIdentifier:   "sess-1",
				UserID:              42,
				AuthTime:            freshAt,
				AuthStateGeneration: 3,
			},
		}
		auditor := &spyAccountAuditLogger{}
		browser := &spyInternalCompletionBrowser{}
		comp := NewCompletion(db, sessions, auditor, panicScopeFilter{t}, panicLegalDocuments{t}, noopAccountLogoutTokens{}, rbPolicy).WithNow(func() time.Time { return now })

		res, err := comp.Run(context.Background(), browser, settings, ac, "sess-1", "127.0.0.1")
		require.NoError(t, err)
		assert.Equal(t, "/account/delete?flow=del-1&signed_in_again=1", res.AccountReturnPath)
		assert.Equal(t, int64(0), sessions.boundClientID, "client-launched internal ceremony binds with clientID 0")
		require.NotNil(t, res.AccountDeletionProof)
		assert.Equal(t, "del-1", res.AccountDeletionProof.FlowID)
		assert.Equal(t, int64(42), res.AccountDeletionProof.UserID)
		assert.Equal(t, "sess-1", res.AccountDeletionProof.SessionIdentifier)
		assert.Equal(t, int64(3), res.AccountDeletionProof.AuthStateGeneration)
		assert.Equal(t, freshAt.UTC(), res.AccountDeletionProof.VerifiedAt)

		require.Len(t, auditor.events, 1)
		assert.Equal(t, audit.EventBumpedUserSession, auditor.events[0].name)
		assert.Equal(t, int64(7), auditor.events[0].details["client_id"], "client-launched card audit records referring client_id (P11)")
	})

	t.Run("ExpectedSubject mismatch rejects wrong user with login_required without binding", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		db.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), "").Return(nil, nil).Once()
		db.On("UserSessionLoadUser", mock.Anything, (*sql.Tx)(nil), (*record.UserSession)(nil)).Return(nil).Once()
		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), "mobile-app").Return(client, nil).Once()
		db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(user, nil).Once()

		freshAt := now.Add(-2 * time.Second)
		ac := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID:        "c-mismatch",
			ClientID:          "mobile-app",
			IDTokenHintSub:    "expected-other-sub",
			TargetACRLevel:    string(record.ACRLevel2Optional),
			AccountReturnPath: "/account/password?signed_in_again=1",
			RequireFreshAuth:  true,
		})
		ac.AuthState = ceremony.AuthStateAuthenticationCompleted
		ac.UserID = 42
		ac.AuthStateGeneration = 3
		ac.Level1AuthCompleted = true
		ac.AuthMethods = "pwd"
		ac.Level1VerifiedAt = &freshAt
		ac.AuthenticatedAt = &freshAt

		sessions := &spyAccountCompletionSessions{valid: false}
		browser := &spyInternalCompletionBrowser{}
		comp := NewCompletion(db, sessions, &spyAccountAuditLogger{}, panicScopeFilter{t}, panicLegalDocuments{t}, noopAccountLogoutTokens{}, rbPolicy).WithNow(func() time.Time { return now })

		res, err := comp.Run(context.Background(), browser, settings, ac, "", "127.0.0.1")
		require.NoError(t, err)
		require.NotNil(t, res.ClientError)
		assert.Equal(t, oidc.ErrorLoginRequired, res.ClientError.Code)
		assert.False(t, sessions.bindCalled)
		assert.False(t, sessions.startCalled)
		assert.Equal(t, "c-mismatch", browser.cleared)
	})
}
