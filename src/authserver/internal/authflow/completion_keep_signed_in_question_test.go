package authflow

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/legaldocuments"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/usersession"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

type spyCompletionSessions struct {
	valid          bool
	bindCalled     bool
	startCalled    bool
	boundSession   *record.UserSession
	startedSession *record.UserSession
}

func (s *spyCompletionSessions) HasValidUserSession(*record.UserSession, int, int, *int64) bool {
	return s.valid
}

func (s *spyCompletionSessions) AuthenticationIsStale(context.Context, string, usersession.Authentication) (bool, error) {
	return false, nil
}

func (s *spyCompletionSessions) BindUserSession(context.Context, string, int64, usersession.Authentication, bool, *int64, string) (*record.UserSession, error) {
	s.bindCalled = true
	return s.boundSession, nil
}

func (s *spyCompletionSessions) BindUserSessionWithOptIn(context.Context, string, int64, usersession.Authentication, bool, *int64, string, *usersession.RememberedBrowserOptIn) (*record.UserSession, rememberedbrowser.OptInResult, error) {
	s.bindCalled = true
	return s.boundSession, rememberedbrowser.OptInResult{}, nil
}

func (s *spyCompletionSessions) BindUserSessionWithSkip(context.Context, string, int64, usersession.Authentication, bool, *int64, string, *usersession.RememberedBrowserSkip) (*record.UserSession, rememberedbrowser.NewSkipResult, error) {
	s.bindCalled = true
	return s.boundSession, rememberedbrowser.NewSkipResult{}, nil
}

func (s *spyCompletionSessions) BindUserSessionWithReuse(context.Context, string, int64, usersession.Authentication, string, *usersession.RememberedBrowserReuse) (*record.UserSession, error) {
	s.bindCalled = true
	return s.boundSession, nil
}

func (s *spyCompletionSessions) StartNewUserSession(context.Context, int64, usersession.Authentication, int64, *int64, usersession.Device, string, *record.UserSession, *record.Settings) (*record.UserSession, []usersession.Removal, error) {
	s.startCalled = true
	return s.startedSession, nil, nil
}

func (s *spyCompletionSessions) StartNewUserSessionWithOptIn(context.Context, int64, usersession.Authentication, int64, *int64, usersession.Device, string, *record.UserSession, *record.Settings, *usersession.RememberedBrowserOptIn) (*record.UserSession, []usersession.Removal, rememberedbrowser.OptInResult, error) {
	s.startCalled = true
	return s.startedSession, nil, rememberedbrowser.OptInResult{}, nil
}

func (s *spyCompletionSessions) StartNewUserSessionWithSkip(context.Context, int64, usersession.Authentication, int64, *int64, usersession.Device, string, *record.UserSession, *record.Settings, *usersession.RememberedBrowserSkip) (*record.UserSession, []usersession.Removal, rememberedbrowser.NewSkipResult, error) {
	s.startCalled = true
	return s.startedSession, nil, rememberedbrowser.NewSkipResult{}, nil
}

func (s *spyCompletionSessions) AbandonUserSession(context.Context, *record.UserSession, error) error {
	return nil
}

type spyCompletionBrowser struct {
	saved        *ceremony.AuthContext
	saveErr      error
	confirmed    bool
	rotated      bool
	bound        bool
	recordedKeep bool
	wroteDevice  bool
}

func (b *spyCompletionBrowser) SaveAuthContext(ac *ceremony.AuthContext) error {
	copied := *ac
	b.saved = &copied
	return b.saveErr
}
func (b *spyCompletionBrowser) SaveAuthContextIfExpected(_ ceremony.RememberBrowserExpectation, ac *ceremony.AuthContext) error {
	copied := *ac
	b.saved = &copied
	return b.saveErr
}
func (b *spyCompletionBrowser) ConsumeRememberedBrowserWork(ceremony.RememberBrowserExpectation) (ceremony.ConsumedRememberedBrowserWork, error) {
	return ceremony.ConsumedRememberedBrowserWork{}, ceremony.ErrCeremonyReplaced
}
func (b *spyCompletionBrowser) ClearAuthContext(string) error { return nil }
func (b *spyCompletionBrowser) RegenerateSession(string, int64) error {
	b.rotated = true
	return nil
}
func (b *spyCompletionBrowser) ConfirmCeremony(string) error { b.confirmed = true; return nil }
func (b *spyCompletionBrowser) RegenerateSessionAndBind(string, int64, string, ceremony.KeepSignedIn) error {
	b.bound = true
	return nil
}
func (b *spyCompletionBrowser) RecordKeepSignedIn(string, ceremony.KeepSignedIn) error {
	b.recordedKeep = true
	return nil
}
func (b *spyCompletionBrowser) Device() usersession.Device {
	return usersession.Device{Identifier: "dev-1"}
}
func (b *spyCompletionBrowser) WriteDeviceCookie(string, int) {
	b.wroteDevice = true
}
func (*spyCompletionBrowser) ReadRememberedBrowserCookie() (rememberedbrowser.Secret, bool) {
	return rememberedbrowser.Secret{}, false
}
func (*spyCompletionBrowser) PublishRememberedBrowserOptIn(context.Context, int64, rememberedbrowser.OptInResult, bool, error) (bool, error) {
	return false, nil
}

type owedLegalDocs struct {
	called bool
	owed   []legaldocuments.InEffect
}

func (o *owedLegalDocs) Owed(context.Context, *record.Client, int64) ([]legaldocuments.InEffect, error) {
	o.called = true
	return o.owed, nil
}

func TestCompletion_PausesForKeepSignedInQuestionBeforeBindingOrLegalOrConsent(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	pwdAt := now.Add(-2 * time.Minute)
	otpGen := int64(1)

	for _, tc := range []struct {
		name          string
		existingSess  *record.UserSession
		sessionValid  bool
		consentReq    bool
		legalDocsOwed bool
		synthetic     bool
	}{
		{
			name: "another level 1 proof also owes the question", synthetic: true,
		}, {
			name:          "create arm with consent and legal documents owed pauses before binding",
			consentReq:    true,
			legalDocsOwed: true,
		},
		{
			name: "reuse arm (prompt=login over own valid session) pauses before binding",
			existingSess: &record.UserSession{
				ID:                55,
				SessionIdentifier: "sess-1",
				UserID:            10,
				ACRLevel:          record.ACRLevel1,
				AuthMethods:       "pwd",
				AuthTime:          now.Add(-time.Hour),
			},
			sessionValid: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := datamocks.NewDatabase(t)
			boundSess := &record.UserSession{
				ID:                99,
				SessionIdentifier: "unexpected-bound-sess",
				UserID:            10,
				ACRLevel:          record.ACRLevel1,
				AuthMethods:       "pwd",
				AuthTime:          now,
			}
			sessions := &spyCompletionSessions{
				valid:          tc.sessionValid,
				boundSession:   boundSess,
				startedSession: boundSess,
			}
			browser := &spyCompletionBrowser{}
			legal := &owedLegalDocs{}
			if tc.legalDocsOwed {
				legal.owed = []legaldocuments.InEffect{{Document: record.LegalDocument{ID: 1, ShortName: "terms"}}}
			}

			ac := ceremony.NewAuthContext(ceremony.Request{
				CeremonyID:     "cer-ask-1",
				ClientID:       "client-1",
				RequestedScope: "openid",
			})
			ac.AuthState = ceremony.AuthStateAuthenticationCompleted
			ac.UserID = 10
			ac.Scope = "openid"
			ac.AuthMethods = "pwd"
			ac.Level1AuthCompleted = true
			ac.AuthenticatedAt = &pwdAt
			ac.Level1VerifiedAt = &pwdAt
			ac.AuthStateGeneration = 3
			ac.Level2Generation = &otpGen
			ac.KeepSignedIn = nil

			sid := ""
			if tc.existingSess != nil {
				sid = tc.existingSess.SessionIdentifier
			}
			db.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), sid).Return(tc.existingSess, nil).Once()
			db.On("UserSessionLoadUser", mock.Anything, (*sql.Tx)(nil), tc.existingSess).Return(nil).Once()
			db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), "client-1").Return(&record.Client{
				ID:                       1,
				ClientIdentifier:         "client-1",
				DefaultACRLevel:          record.ACRLevel1,
				ConsentRequired:          tc.consentReq,
				AuthorizationCodeEnabled: true,
			}, nil).Once()
			db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(10)).Return(&record.User{
				ID:                  10,
				Subject:             "sub-10",
				Enabled:             true,
				AuthStateGeneration: 3,
			}, nil).Once()
			db.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(10)).Return([]string{
				builtin.AuthServerResourceIdentifier + ":" + builtin.ManageAccountPermissionIdentifier,
			}, nil).Once()

			op := NewCompletion(db, sessions, noopAuditLogger{}, passThroughScopes{}, legal, noopLogoutSender{}, rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))).
				WithNow(func() time.Time { return now })
			settings := &record.Settings{
				SignInMethodsLevel1:              `["pwd"]`,
				SignInMethodsLevel2:              `["otp"]`,
				KeepSignedIn:                     record.KeepSignedInAsk,
				UserSessionIdleTimeoutInSeconds:  7200,
				UserSessionMaxLifetimeInSeconds:  86400,
				KeepSignedInIdleTimeoutInSeconds: 604800,
				KeepSignedInMaxLifetimeInSeconds: 2592000,
			}

			if tc.synthetic {
				op.WithRegistry(activePolicyMultiMethodRegistry(t))
				settings.SignInMethodsLevel1 = `["passkey"]`
				ac.RecordLevel1Verified("passkey", &record.User{ID: 10, AuthStateGeneration: 3, Level2Generation: otpGen}, pwdAt)
				ac.AuthState = ceremony.AuthStateAuthenticationCompleted
			}
			result, err := op.Run(context.Background(), browser, settings, ac, sid, "198.51.100.1")
			require.NoError(t, err)
			assert.Equal(t, "/auth/keep-signed-in", result.NextStep)
			require.NoError(t, result.SaveErr)
			assert.Nil(t, result.ClientError)
			assert.False(t, result.Stale)
			assert.False(t, result.Replaced)

			require.NotNil(t, browser.saved)
			assert.Equal(t, ceremony.AuthState("requires_keep_signed_in"), browser.saved.AuthState)
			assert.Nil(t, browser.saved.KeepSignedIn)

			assert.False(t, sessions.startCalled, "must not start a user session before asking")
			assert.False(t, sessions.bindCalled, "must not bind a reused session before asking")
			assert.False(t, browser.confirmed, "must not confirm for bind before asking")
			assert.False(t, browser.rotated, "must not rotate browser session before asking")
			assert.False(t, browser.bound, "must not bind browser session before asking")
			assert.False(t, browser.recordedKeep, "must not record keepSignedIn before asking")
			assert.False(t, browser.wroteDevice, "must not set device cookie before asking")
			assert.False(t, legal.called, "must pause before legal acceptance")
		})
	}
}

func TestCompletion_SkipsKeepSignedInQuestionWhenAnyConditionFails(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	pwdAt := now.Add(-2 * time.Minute)
	otpGen := int64(1)
	yes, no := true, false

	for _, tc := range []struct {
		name           string
		mode           record.KeepSignedIn
		level1         bool
		existingAnswer *bool
		scopes         []string
		existingSess   *record.UserSession
		sessionValid   bool
	}{
		{
			name:   "mode is always",
			mode:   record.KeepSignedInAlways,
			level1: true,
			scopes: nil,
		},
		{
			name:   "mode is never",
			mode:   record.KeepSignedInNever,
			level1: true,
			scopes: nil,
		},
		{
			name:           "already answered true (older ceremony or returned from question)",
			mode:           record.KeepSignedInAsk,
			level1:         true,
			existingAnswer: &yes,
			scopes:         nil,
		},
		{
			name:           "already answered false (older ceremony or returned from question)",
			mode:           record.KeepSignedInAsk,
			level1:         true,
			existingAnswer: &no,
			scopes:         nil,
		},
		{
			name:   "administrator skips question under ask",
			mode:   record.KeepSignedInAsk,
			level1: true,
			scopes: []string{builtin.AuthServerResourceIdentifier + ":" + builtin.AdminReadPermissionIdentifier},
		},
		{
			name:   "session-backed OTP step-up without fresh password skips question",
			mode:   record.KeepSignedInAsk,
			level1: false,
			existingSess: &record.UserSession{
				ID:                55,
				SessionIdentifier: "sess-sso",
				UserID:            10,
				ACRLevel:          record.ACRLevel1,
				AuthMethods:       "pwd",
				AuthTime:          now.Add(-time.Hour),
			},
			sessionValid: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := datamocks.NewDatabase(t)
			boundSess := &record.UserSession{
				ID:                99,
				SessionIdentifier: "bound-sess",
				UserID:            10,
				ACRLevel:          record.ACRLevel1,
				AuthMethods:       "pwd",
				AuthTime:          now,
			}
			sessions := &spyCompletionSessions{
				valid:          tc.sessionValid,
				boundSession:   boundSess,
				startedSession: boundSess,
			}
			browser := &spyCompletionBrowser{}

			ac := ceremony.NewAuthContext(ceremony.Request{
				CeremonyID:     "cer-skip",
				ClientID:       "client-1",
				RequestedScope: "openid",
			})
			ac.AuthState = ceremony.AuthStateAuthenticationCompleted
			ac.UserID = 10
			ac.Scope = "openid"
			ac.AuthMethods = "pwd"
			ac.Level1AuthCompleted = tc.level1
			ac.AuthStateGeneration = 3
			ac.Level2Generation = &otpGen
			ac.KeepSignedIn = tc.existingAnswer
			if tc.level1 {
				ac.AuthenticatedAt = &pwdAt
				ac.Level1VerifiedAt = &pwdAt
			} else {
				ac.AuthenticatedAt = &pwdAt
			}

			sid := ""
			if tc.existingSess != nil {
				sid = tc.existingSess.SessionIdentifier
			}
			db.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), sid).Return(tc.existingSess, nil).Once()
			db.On("UserSessionLoadUser", mock.Anything, (*sql.Tx)(nil), tc.existingSess).Return(nil).Once()
			db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), "client-1").Return(&record.Client{
				ID:                       1,
				ClientIdentifier:         "client-1",
				DefaultACRLevel:          record.ACRLevel1,
				AuthorizationCodeEnabled: true,
			}, nil).Once()
			db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(10)).Return(&record.User{
				ID:                  10,
				Subject:             "sub-10",
				Enabled:             true,
				AuthStateGeneration: 3,
			}, nil).Once()
			if tc.level1 {
				db.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(10)).Return(tc.scopes, nil).Once()
			}

			op := NewCompletion(db, sessions, noopAuditLogger{}, passThroughScopes{}, noLegalDocuments{}, noopLogoutSender{}, rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))).
				WithNow(func() time.Time { return now })
			settings := &record.Settings{
				SignInMethodsLevel1:              `["pwd"]`,
				SignInMethodsLevel2:              `["otp"]`,
				KeepSignedIn:                     tc.mode,
				UserSessionIdleTimeoutInSeconds:  7200,
				UserSessionMaxLifetimeInSeconds:  86400,
				KeepSignedInIdleTimeoutInSeconds: 604800,
				KeepSignedInMaxLifetimeInSeconds: 2592000,
			}

			result, err := op.Run(context.Background(), browser, settings, ac, sid, "198.51.100.1")
			require.NoError(t, err)
			assert.Equal(t, "/auth/issue", result.NextStep)
			if tc.level1 {
				assert.True(t, sessions.startCalled, "should proceed to session creation")
			} else {
				assert.True(t, sessions.bindCalled, "should proceed to session reuse")
				db.AssertNotCalled(t, "GetUserPermissionScopes", mock.Anything, mock.Anything, mock.Anything)
			}
		})
	}
}

func TestCompletion_PermissionLookupFailureAheadOfKeepSignedInQuestionReturnsError(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	pwdAt := now.Add(-2 * time.Minute)
	cause := errors.New("db offline")

	db := datamocks.NewDatabase(t)
	sessions := &spyCompletionSessions{}
	browser := &spyCompletionBrowser{}

	ac := ceremony.NewAuthContext(ceremony.Request{
		CeremonyID:     "cer-err",
		ClientID:       "client-1",
		RequestedScope: "openid",
	})
	ac.AuthState = ceremony.AuthStateAuthenticationCompleted
	ac.UserID = 10
	ac.Scope = "openid"
	ac.AuthMethods = "pwd"
	ac.Level1AuthCompleted = true
	ac.AuthenticatedAt = &pwdAt
	ac.Level1VerifiedAt = &pwdAt
	ac.AuthStateGeneration = 3
	ac.KeepSignedIn = nil

	db.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), "").Return(nil, nil).Once()
	db.On("UserSessionLoadUser", mock.Anything, (*sql.Tx)(nil), (*record.UserSession)(nil)).Return(nil).Once()
	db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), "client-1").Return(&record.Client{
		ID:                       1,
		ClientIdentifier:         "client-1",
		DefaultACRLevel:          record.ACRLevel1,
		AuthorizationCodeEnabled: true,
	}, nil).Once()
	db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(10)).Return(&record.User{
		ID:                  10,
		Subject:             "sub-10",
		Enabled:             true,
		AuthStateGeneration: 3,
	}, nil).Once()
	db.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(10)).Return(nil, cause).Once()

	op := NewCompletion(db, sessions, noopAuditLogger{}, passThroughScopes{}, noLegalDocuments{}, noopLogoutSender{}, rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))).
		WithNow(func() time.Time { return now })
	settings := &record.Settings{
		SignInMethodsLevel1:              `["pwd"]`,
		SignInMethodsLevel2:              `["otp"]`,
		KeepSignedIn:                     record.KeepSignedInAsk,
		UserSessionIdleTimeoutInSeconds:  7200,
		UserSessionMaxLifetimeInSeconds:  86400,
		KeepSignedInIdleTimeoutInSeconds: 604800,
		KeepSignedInMaxLifetimeInSeconds: 2592000,
	}

	_, err := op.Run(context.Background(), browser, settings, ac, "", "198.51.100.1")
	require.ErrorIs(t, err, cause)
	assert.Nil(t, browser.saved)
	assert.False(t, sessions.startCalled)
	assert.False(t, sessions.bindCalled)
}

func TestCompletion_RefusalsAndRestartsRunAheadOfKeepSignedInQuestion(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	pwdAt := now.Add(-2 * time.Minute)
	expiredAt := now.Add(-31 * time.Minute)

	for _, tc := range []struct {
		name           string
		user           *record.User
		hintSub        string
		pwdAt          time.Time
		wantNextStep   string
		wantClientCode string
	}{
		{
			name:           "disabled user answers access_denied before asking",
			user:           &record.User{ID: 10, Subject: "sub-10", Enabled: false, AuthStateGeneration: 3},
			pwdAt:          pwdAt,
			wantClientCode: "access_denied",
		},
		{
			name:           "hint mismatch answers login_required before asking",
			user:           &record.User{ID: 10, Subject: "sub-10", Enabled: true, AuthStateGeneration: 3},
			hintSub:        "sub-other",
			pwdAt:          pwdAt,
			wantClientCode: "login_required",
		},
		{
			name:         "moved generation restarts before asking",
			user:         &record.User{ID: 10, Subject: "sub-10", Enabled: true, AuthStateGeneration: 4},
			pwdAt:        pwdAt,
			wantNextStep: "/auth/level1",
		},
		{
			name:         "expired password restarts before asking",
			user:         &record.User{ID: 10, Subject: "sub-10", Enabled: true, AuthStateGeneration: 3},
			pwdAt:        expiredAt,
			wantNextStep: "/auth/level1",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := datamocks.NewDatabase(t)
			sessions := &spyCompletionSessions{}
			browser := &spyCompletionBrowser{}

			ac := ceremony.NewAuthContext(ceremony.Request{
				CeremonyID:     "cer-pre",
				ClientID:       "client-1",
				RequestedScope: "openid",
				IDTokenHintSub: tc.hintSub,
			})
			ac.AuthState = ceremony.AuthStateAuthenticationCompleted
			ac.UserID = 10
			ac.Scope = "openid"
			ac.AuthMethods = "pwd"
			ac.Level1AuthCompleted = true
			ac.AuthenticatedAt = &tc.pwdAt
			ac.Level1VerifiedAt = &tc.pwdAt
			ac.AuthStateGeneration = 3
			ac.KeepSignedIn = nil

			db.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), "").Return(nil, nil).Once()
			db.On("UserSessionLoadUser", mock.Anything, (*sql.Tx)(nil), (*record.UserSession)(nil)).Return(nil).Once()
			db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), "client-1").Return(&record.Client{
				ID:                       1,
				ClientIdentifier:         "client-1",
				DefaultACRLevel:          record.ACRLevel1,
				AuthorizationCodeEnabled: true,
			}, nil).Once()
			db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(10)).Return(tc.user, nil).Once()

			op := NewCompletion(db, sessions, noopAuditLogger{}, passThroughScopes{}, noLegalDocuments{}, noopLogoutSender{}, rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))).
				WithNow(func() time.Time { return now })
			settings := &record.Settings{
				SignInMethodsLevel1:              `["pwd"]`,
				SignInMethodsLevel2:              `["otp"]`,
				KeepSignedIn:                     record.KeepSignedInAsk,
				UserSessionIdleTimeoutInSeconds:  7200,
				UserSessionMaxLifetimeInSeconds:  86400,
				KeepSignedInIdleTimeoutInSeconds: 604800,
				KeepSignedInMaxLifetimeInSeconds: 2592000,
			}

			result, err := op.Run(context.Background(), browser, settings, ac, "", "198.51.100.1")
			require.NoError(t, err)
			if tc.wantClientCode != "" {
				require.NotNil(t, result.ClientError)
				assert.Equal(t, tc.wantClientCode, result.ClientError.Code)
			} else {
				assert.Equal(t, tc.wantNextStep, result.NextStep)
			}
			db.AssertNotCalled(t, "GetUserPermissionScopes", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

type noopAuditLogger struct{}

func (noopAuditLogger) Log(context.Context, string, map[string]interface{}) {}

var _ = http.MethodGet
var _ = httptest.NewRecorder
