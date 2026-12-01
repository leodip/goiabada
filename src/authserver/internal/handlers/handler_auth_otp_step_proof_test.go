package handlers

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/otp"
	"github.com/leodip/goiabada/authserver/internal/otp/otptest"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

const (
	otpProofSessionID  = "otp-proof-session-id"
	otpProofRedirect   = "https://app.example.com/callback"
	otpProofState      = "otp-proof-state"
	otpProofGeneration = int64(5)
)

type otpProofFixture struct {
	pageRenderer       *handlersmocks.PageRenderer
	ceremonyStore      *handlersmocks.CeremonyStore
	userSessionManager *handlersmocks.UserSessionManager
	database           *datamocks.Database
	otpSecretGenerator *handlersmocks.OTPSecretGenerator
	auditLogger        *handlersmocks.AuditLogger
	credentialFailures *credentialFailureSpy
	authContext        *ceremony.AuthContext
	settings           *record.Settings
}

func newOTPProofFixture(t *testing.T, level1AuthCompleted bool, keyURL string) *otpProofFixture {
	t.Helper()

	ac := &ceremony.AuthContext{
		AuthState:           ceremony.AuthStateLevel2OTP,
		CeremonyID:          testCeremonyID,
		UserID:              1,
		ClientID:            "test-client",
		RedirectURI:         otpProofRedirect,
		ResponseType:        "code",
		ResponseMode:        "query",
		State:               otpProofState,
		RequestedScope:      "openid profile",
		Scope:               "openid",
		Level1AuthCompleted: level1AuthCompleted,
		AuthStateGeneration: otpProofGeneration,
		OTPKeyURL:           keyURL,
	}
	if level1AuthCompleted {
		ac.PasswordVerifiedAt = recentPasswordVerifiedAt()
	}
	store := handlersmocks.NewCeremonyStore(t)
	store.On("GetAuthContext", mock.Anything).Return(ac, nil)

	return &otpProofFixture{
		pageRenderer:       handlersmocks.NewPageRenderer(t),
		ceremonyStore:      store,
		userSessionManager: handlersmocks.NewUserSessionManager(t),
		database:           datamocks.NewDatabase(t),
		otpSecretGenerator: handlersmocks.NewOTPSecretGenerator(t),
		auditLogger:        handlersmocks.NewAuditLogger(t),
		credentialFailures: &credentialFailureSpy{},
		authContext:        ac,
		settings: &record.Settings{
			AppName:                         "TestApp",
			UserSessionIdleTimeoutInSeconds: 3600,
			UserSessionMaxLifetimeInSeconds: 86400,
		},
	}
}

func (f *otpProofFixture) getHandler() http.HandlerFunc {
	return buildAuthOTPGet(authOTPGetDeps{
		pageRenderer:       f.pageRenderer,
		ceremonyStore:      f.ceremonyStore,
		userSessionManager: f.userSessionManager,
		database:           f.database,
		otpSecretGenerator: f.otpSecretGenerator,
		auditLogger:        f.auditLogger,
	})
}

func (f *otpProofFixture) postHandler() http.HandlerFunc {
	return buildAuthOTPPost(authOTPPostDeps{
		pageRenderer:       f.pageRenderer,
		ceremonyStore:      f.ceremonyStore,
		userSessionManager: f.userSessionManager,
		database:           f.database,
		auditLogger:        f.auditLogger,
		credentialFailures: f.credentialFailures,
	})
}

func (f *otpProofFixture) getRequest(sessionID string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/auth/otp?ceremony="+testCeremonyID, nil)
	ctx := reqctx.WithSettings(req.Context(), f.settings)
	if sessionID != "" {
		ctx = reqctx.WithSessionIdentifier(ctx, sessionID)
	}
	return req.WithContext(ctx)
}

func (f *otpProofFixture) postCodeRequest(sessionID, code string) *http.Request {
	form := url.Values{}
	form.Set(ceremony.IDField, testCeremonyID)
	form.Set("otp", code)
	req := httptest.NewRequest(http.MethodPost, "/auth/otp", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ctx := reqctx.WithSettings(req.Context(), f.settings)
	if sessionID != "" {
		ctx = reqctx.WithSessionIdentifier(ctx, sessionID)
	}
	return req.WithContext(ctx)
}

func (f *otpProofFixture) postRecoveryCodeRequest(sessionID, code string) *http.Request {
	form := url.Values{}
	form.Set(ceremony.IDField, testCeremonyID)
	form.Set(recoveryCodeField, code)
	req := httptest.NewRequest(http.MethodPost, "/auth/otp", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ctx := reqctx.WithSettings(req.Context(), f.settings)
	if sessionID != "" {
		ctx = reqctx.WithSessionIdentifier(ctx, sessionID)
	}
	return req.WithContext(ctx)
}

func (f *otpProofFixture) armValidSession(userID int64) *record.UserSession {
	sess := &record.UserSession{
		ID:                42,
		SessionIdentifier: otpProofSessionID,
		UserID:            userID,
	}
	f.database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, otpProofSessionID).
		Return(sess, nil).Once()
	f.userSessionManager.On("HasValidUserSession", sess,
		f.settings.UserSessionIdleTimeoutInSeconds, f.settings.UserSessionMaxLifetimeInSeconds,
		f.authContext.RequestedMaxAge()).Return(true).Once()
	return sess
}

func (f *otpProofFixture) armAdminClientWithRedirect() *record.Client {
	client := &record.Client{
		ID:               10,
		ClientIdentifier: "test-client",
		Enabled:          true,
		CreatedViaDCR:    false,
	}
	f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
		Return(client, nil).Once()
	f.database.On("GetRedirectURIsByClientID", mock.Anything, mock.Anything, int64(10)).
		Return([]record.RedirectURI{{URI: otpProofRedirect}}, nil).Once()
	return client
}

func (f *otpProofFixture) assertNothingVerifiedOrWritten(t *testing.T) {
	t.Helper()
	assert.Empty(t, f.credentialFailures.requests, "no credential failure may be recorded on a proof refusal")
	f.database.AssertNotCalled(t, "TryConsumeEnrolledUserOTPStep", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	f.database.AssertNotCalled(t, "TryConsumeUserOTPStep", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	f.database.AssertNotCalled(t, "IncrementUserOTPConsecutiveFailures", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	f.database.AssertNotCalled(t, "TryUseUserRecoveryCode", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	f.database.AssertNotCalled(t, "UserRecoveryCodeExists", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	f.database.AssertNotCalled(t, "UpdateUser", mock.Anything, mock.Anything, mock.Anything)
	f.database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
	f.otpSecretGenerator.AssertNotCalled(t, "GenerateKeyURL", mock.Anything, mock.Anything)
	f.ceremonyStore.AssertNotCalled(t, "RegenerateSession", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
}

func assertRestartedAuthContext(t *testing.T, ac *ceremony.AuthContext) {
	t.Helper()
	require.NotNil(t, ac)
	assert.Equal(t, ceremony.AuthStateRequiresLevel1, ac.AuthState)
	assert.Equal(t, int64(0), ac.UserID)
	assert.False(t, ac.Level1AuthCompleted)
	assert.Equal(t, int64(0), ac.AuthStateGeneration)
	assert.Empty(t, ac.OTPKeyURL)
	assert.Nil(t, ac.PasswordVerifiedAt)
	assert.Equal(t, "openid profile", ac.RequestedScope, "RequestedScope stays intact")
	assert.Equal(t, "openid profile", ac.Scope, "Scope is restored from RequestedScope")
	assert.Equal(t, "test-client", ac.ClientID, "request fields stay intact")
}

// expectSaveRestartedAuthContext expects SaveAuthContext once and asserts the restarted fields at
// the moment the store receives the AuthContext rather than after ServeHTTP returns, matching the
// real store's value copy at save time.
func expectSaveRestartedAuthContext(t *testing.T, store *handlersmocks.CeremonyStore,
	extra ...func(t *testing.T, ac *ceremony.AuthContext)) {
	t.Helper()
	store.On("SaveAuthContext", mock.Anything, mock.Anything, mock.AnythingOfType("*ceremony.AuthContext")).
		Run(func(args mock.Arguments) {
			ac := args.Get(2).(*ceremony.AuthContext)
			assertRestartedAuthContext(t, ac)
			for _, fn := range extra {
				fn(t, ac)
			}
		}).
		Return(nil).Once()
}

func assertProofRestartWarning(t *testing.T, logs *logtest.SlogCapture, wantReason string, wantUserID int64) {
	t.Helper()
	records := logs.Records()
	require.Len(t, records, 1, "one warning record per proof restart")
	assert.Equal(t, slog.LevelWarn, records[0].Level)
	assert.Equal(t, wantReason, records[0].Attrs["reason"])
	assert.Equal(t, wantUserID, records[0].Attrs["user_id"])
	_, hasEmail := records[0].Attrs["email"]
	_, hasName := records[0].Attrs["name"]
	assert.False(t, hasEmail, "warning must name user by id only, never email")
	assert.False(t, hasName, "warning must name user by id only, never name")
}

func assertAccessDeniedDisabledRedirect(t *testing.T, rr *httptest.ResponseRecorder, expectedStatus int) {
	t.Helper()
	require.Equal(t, expectedStatus, rr.Code)
	loc, err := url.Parse(rr.Header().Get("Location"))
	require.NoError(t, err)
	assert.Equal(t, "app.example.com", loc.Host)
	assert.Equal(t, "/callback", loc.Path)
	assert.Equal(t, "access_denied", loc.Query().Get("error"))
	assert.Equal(t, "The user account is disabled.", loc.Query().Get("error_description"))
	assert.Equal(t, otpProofState, loc.Query().Get("state"))
}

// GET /auth/otp checks the sign-in's proof first: a session-backed sign-in whose session is gone,
// foreign or expired restarts at /auth/level1 (302) before loading the user or drawing a setup key.
func TestHandleAuthOTPGet_SessionBackedProofFailureRestartsFromPassword(t *testing.T) {
	cases := []struct {
		name       string
		sessionID  string
		maxAge     string
		wantReason string
		setup      func(f *otpProofFixture)
	}{
		{
			name:       "session identifier absent",
			sessionID:  "",
			wantReason: "session_gone",
			setup:      func(f *otpProofFixture) {},
		},
		{
			name:       "session row gone",
			sessionID:  otpProofSessionID,
			wantReason: "session_gone",
			setup: func(f *otpProofFixture) {
				f.database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, otpProofSessionID).
					Return(nil, nil).Once()
			},
		},
		{
			name:       "session belongs to another user",
			sessionID:  otpProofSessionID,
			wantReason: "session_foreign",
			setup: func(f *otpProofFixture) {
				f.database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, otpProofSessionID).
					Return(&record.UserSession{ID: 42, SessionIdentifier: otpProofSessionID, UserID: 999}, nil).Once()
			},
		},
		{
			name:       "session expired or outside max_age",
			sessionID:  otpProofSessionID,
			maxAge:     "60",
			wantReason: "session_expired",
			setup: func(f *otpProofFixture) {
				sess := &record.UserSession{ID: 42, SessionIdentifier: otpProofSessionID, UserID: 1}
				f.database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, otpProofSessionID).
					Return(sess, nil).Once()
				maxAge60 := int64(60)
				f.userSessionManager.On("HasValidUserSession", sess,
					f.settings.UserSessionIdleTimeoutInSeconds, f.settings.UserSessionMaxLifetimeInSeconds,
					&maxAge60).Return(false).Once()
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logs := logtest.CaptureSlog(t)
			f := newOTPProofFixture(t, false, "")
			f.authContext.MaxAge = tc.maxAge
			tc.setup(f)

			expectSaveRestartedAuthContext(t, f.ceremonyStore)

			req := f.getRequest(tc.sessionID)
			rr := httptest.NewRecorder()
			f.getHandler().ServeHTTP(rr, req)

			assert.Equal(t, http.StatusFound, rr.Code)
			assert.Equal(t, testBaseURL+"/auth/level1?ceremony="+testCeremonyID, rr.Header().Get("Location"))
			assertProofRestartWarning(t, logs, tc.wantReason, 1)
			f.database.AssertNotCalled(t, "GetUserByID", mock.Anything, mock.Anything, mock.Anything)
			f.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
			f.pageRenderer.AssertNotCalled(t, "RenderTemplate", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
			f.assertNothingVerifiedOrWritten(t)
			f.userSessionManager.AssertExpectations(t)
			f.database.AssertExpectations(t)
			f.ceremonyStore.AssertExpectations(t)
		})
	}
}

func TestHandleAuthOTPGet_SessionReadErrorAnswers500(t *testing.T) {
	f := newOTPProofFixture(t, false, "")
	f.database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, otpProofSessionID).
		Return(nil, assert.AnError).Once()

	req := f.getRequest(otpProofSessionID)
	rr := httptest.NewRecorder()
	f.pageRenderer.On("InternalServerError", rr, req, isTheError(assert.AnError)).Return().Once()

	f.getHandler().ServeHTTP(rr, req)

	f.database.AssertNotCalled(t, "GetUserByID", mock.Anything, mock.Anything, mock.Anything)
	f.ceremonyStore.AssertNotCalled(t, "SaveAuthContext", mock.Anything, mock.Anything, mock.Anything)
	f.pageRenderer.AssertExpectations(t)
}

func TestHandleAuthOTPGet_GenerationMovedRestartsFromPassword(t *testing.T) {
	for _, tc := range []struct {
		name                string
		level1AuthCompleted bool
		sessionID           string
	}{
		{name: "session-backed", level1AuthCompleted: false, sessionID: otpProofSessionID},
		{name: "password-backed", level1AuthCompleted: true, sessionID: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := logtest.CaptureSlog(t)
			f := newOTPProofFixture(t, tc.level1AuthCompleted, "")
			if !tc.level1AuthCompleted {
				f.armValidSession(1)
			}
			f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
				ID:                  1,
				Email:               "alice@example.com",
				Enabled:             true,
				AuthStateGeneration: otpProofGeneration + 1,
			}, nil).Once()

			expectSaveRestartedAuthContext(t, f.ceremonyStore)

			req := f.getRequest(tc.sessionID)
			rr := httptest.NewRecorder()
			f.getHandler().ServeHTTP(rr, req)

			assert.Equal(t, http.StatusFound, rr.Code)
			assert.Equal(t, testBaseURL+"/auth/level1?ceremony="+testCeremonyID, rr.Header().Get("Location"))
			assertProofRestartWarning(t, logs, "generation_moved", 1)
			f.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
			f.pageRenderer.AssertNotCalled(t, "RenderTemplate", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
			f.assertNothingVerifiedOrWritten(t)
		})
	}
}

func TestHandleAuthOTPGet_DisabledAccountAnsweredThroughResponder(t *testing.T) {
	for _, tc := range []struct {
		name                string
		level1AuthCompleted bool
		sessionID           string
		withheld            bool
	}{
		{name: "password-backed, emitted to admin client", level1AuthCompleted: true, sessionID: "", withheld: false},
		{name: "password-backed, withheld for DCR client", level1AuthCompleted: true, sessionID: "", withheld: true},
		{name: "session-backed, emitted to admin client", level1AuthCompleted: false, sessionID: otpProofSessionID, withheld: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newOTPProofFixture(t, tc.level1AuthCompleted, "")
			if !tc.level1AuthCompleted {
				f.armValidSession(1)
			}
			f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
				ID:                  1,
				Enabled:             false,
				AuthStateGeneration: otpProofGeneration + 1, // disabled outranks moved generation
			}, nil).Once()

			var order []string
			f.auditLogger.On("Log", mock.Anything, audit.EventUserDisabled, map[string]interface{}{
				"user_id": int64(1),
			}).Run(func(mock.Arguments) { order = append(order, "audit") }).Return().Once()
			f.ceremonyStore.On("ClearAuthContext", mock.Anything, mock.Anything, testCeremonyID).
				Run(func(mock.Arguments) { order = append(order, "clear") }).Return(nil).Once()

			req := f.getRequest(tc.sessionID)
			rr := httptest.NewRecorder()

			if tc.withheld {
				f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
					Return(&record.Client{ID: 10, ClientIdentifier: "test-client", Enabled: true, CreatedViaDCR: true}, nil).Once()
				f.pageRenderer.On("RenderTemplate", rr, req, "/layouts/no_menu_layout.html",
					"/auth_redirect_blocked.html", mock.Anything).Return(nil).Once()
			} else {
				f.armAdminClientWithRedirect()
			}

			f.getHandler().ServeHTTP(rr, req)

			assert.Equal(t, []string{"audit", "clear"}, order)
			if tc.withheld {
				assert.Empty(t, rr.Header().Get("Location"))
				f.pageRenderer.AssertExpectations(t)
			} else {
				assertAccessDeniedDisabledRedirect(t, rr, http.StatusFound)
			}
			f.assertNothingVerifiedOrWritten(t)
			f.auditLogger.AssertExpectations(t)
			f.ceremonyStore.AssertExpectations(t)
		})
	}
}

func TestHandleAuthOTPGet_ProofStandingRendersForm(t *testing.T) {
	for _, tc := range []struct {
		name                string
		level1AuthCompleted bool
		sessionID           string
	}{
		{name: "session-backed with valid session", level1AuthCompleted: false, sessionID: otpProofSessionID},
		{name: "password-backed with no session", level1AuthCompleted: true, sessionID: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newOTPProofFixture(t, tc.level1AuthCompleted, "")
			if !tc.level1AuthCompleted {
				f.armValidSession(1)
			}
			f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
				ID:                  1,
				Enabled:             true,
				OTPEnabled:          true,
				AuthStateGeneration: otpProofGeneration,
			}, nil).Once()
			f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
				Return(&record.Client{ClientIdentifier: "test-client"}, nil).Once()
			f.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()

			req := f.getRequest(tc.sessionID)
			rr := httptest.NewRecorder()
			f.pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/auth_otp.html", mock.Anything).
				Return(nil).Once()

			f.getHandler().ServeHTTP(rr, req)

			if tc.level1AuthCompleted {
				f.database.AssertNotCalled(t, "GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, mock.Anything)
			}
			f.pageRenderer.AssertExpectations(t)
			f.ceremonyStore.AssertExpectations(t)
		})
	}
}

func wrongOTPCodeForSecret(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	for _, candidate := range []string{"000000", "111111", "222222"} {
		if _, match := otp.MatchStep(candidate, secret, at); match == otp.NoMatch {
			return candidate
		}
	}
	t.Fatal("could not find a six-digit code that the secret refuses")
	return ""
}

// POST /auth/otp (both code and recovery-code submissions) checks the sign-in's proof first,
// before using the submitted code: on a restart (303) a right code is not accepted, a wrong code
// records no failure anywhere, and nothing is verified.
func TestHandleAuthOTPPost_ProofFailureRestartsWithoutUsingSubmission(t *testing.T) {
	secret := otpTestMintedSecret(t)
	now := time.Now().UTC()
	rightCode := otptest.Code(t, secret, now)
	wrongCode := wrongOTPCodeForSecret(t, secret, now)

	submissions := []struct {
		name   string
		keyURL string
		reqFn  func(f *otpProofFixture, sessionID string) *http.Request
	}{
		{
			name:   "right enrolled code",
			keyURL: "",
			reqFn:  func(f *otpProofFixture, sid string) *http.Request { return f.postCodeRequest(sid, rightCode) },
		},
		{
			name:   "wrong enrolled code",
			keyURL: "",
			reqFn:  func(f *otpProofFixture, sid string) *http.Request { return f.postCodeRequest(sid, wrongCode) },
		},
		{
			name:   "right setup code",
			keyURL: otpTestKeyURL(secret),
			reqFn:  func(f *otpProofFixture, sid string) *http.Request { return f.postCodeRequest(sid, rightCode) },
		},
		{
			name:   "recovery code",
			keyURL: "",
			reqFn: func(f *otpProofFixture, sid string) *http.Request {
				return f.postRecoveryCodeRequest(sid, recoveryCodeTyped)
			},
		},
	}

	failures := []struct {
		name                string
		level1AuthCompleted bool
		sessionID           string
		wantReason          string
		setup               func(f *otpProofFixture)
	}{
		{
			name:                "session-backed, session gone",
			level1AuthCompleted: false,
			sessionID:           "",
			wantReason:          "session_gone",
			setup:               func(f *otpProofFixture) {},
		},
		{
			name:                "session-backed, session foreign",
			level1AuthCompleted: false,
			sessionID:           otpProofSessionID,
			wantReason:          "session_foreign",
			setup: func(f *otpProofFixture) {
				f.database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, otpProofSessionID).
					Return(&record.UserSession{ID: 42, SessionIdentifier: otpProofSessionID, UserID: 999}, nil).Once()
			},
		},
		{
			name:                "session-backed, session expired",
			level1AuthCompleted: false,
			sessionID:           otpProofSessionID,
			wantReason:          "session_expired",
			setup: func(f *otpProofFixture) {
				sess := &record.UserSession{ID: 42, SessionIdentifier: otpProofSessionID, UserID: 1}
				f.database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, otpProofSessionID).
					Return(sess, nil).Once()
				f.userSessionManager.On("HasValidUserSession", sess,
					f.settings.UserSessionIdleTimeoutInSeconds, f.settings.UserSessionMaxLifetimeInSeconds,
					(*int64)(nil)).Return(false).Once()
			},
		},
		{
			name:                "session-backed, generation moved",
			level1AuthCompleted: false,
			sessionID:           otpProofSessionID,
			wantReason:          "generation_moved",
			setup: func(f *otpProofFixture) {
				f.armValidSession(1)
				f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
					ID:                  1,
					Enabled:             true,
					OTPEnabled:          f.authContext.OTPKeyURL == "",
					OTPSecretEncrypted:  encryptOTPForTest(t, secret),
					AuthStateGeneration: otpProofGeneration + 1,
				}, nil).Once()
			},
		},
		{
			name:                "password-backed, generation moved",
			level1AuthCompleted: true,
			sessionID:           "",
			wantReason:          "generation_moved",
			setup: func(f *otpProofFixture) {
				f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
					ID:                  1,
					Enabled:             true,
					OTPEnabled:          f.authContext.OTPKeyURL == "",
					OTPSecretEncrypted:  encryptOTPForTest(t, secret),
					AuthStateGeneration: otpProofGeneration + 1,
				}, nil).Once()
			},
		},
	}

	for _, sub := range submissions {
		for _, fail := range failures {
			t.Run(sub.name+"/"+fail.name, func(t *testing.T) {
				logs := logtest.CaptureSlog(t)
				f := newOTPProofFixture(t, fail.level1AuthCompleted, sub.keyURL)
				fail.setup(f)

				expectSaveRestartedAuthContext(t, f.ceremonyStore)

				req := sub.reqFn(f, fail.sessionID)
				rr := httptest.NewRecorder()
				f.postHandler().ServeHTTP(rr, req)

				assert.Equal(t, http.StatusSeeOther, rr.Code, "a form restart redirects with 303")
				assert.Equal(t, testBaseURL+"/auth/level1?ceremony="+testCeremonyID, rr.Header().Get("Location"))
				assert.Nil(t, req.PostForm, "submitted credential fields must not be extracted before proof stands")
				assertProofRestartWarning(t, logs, fail.wantReason, 1)
				f.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
				f.assertNothingVerifiedOrWritten(t)
				f.ceremonyStore.AssertExpectations(t)
			})
		}
	}
}

func TestHandleAuthOTPPost_DisabledAccountAnsweredThroughResponder(t *testing.T) {
	secret := otpTestMintedSecret(t)
	rightCode := otptest.Code(t, secret, time.Now())

	for _, tc := range []struct {
		name     string
		recovery bool
		withheld bool
		dcr      bool
	}{
		{name: "code submission, emitted to admin client", recovery: false, withheld: false},
		{name: "code submission, withheld for DCR client", recovery: false, withheld: true, dcr: true},
		{name: "code submission, withheld for unregistered redirect URI", recovery: false, withheld: true, dcr: false},
		{name: "recovery code submission, emitted to admin client", recovery: true, withheld: false},
		{name: "recovery code submission, withheld for DCR client", recovery: true, withheld: true, dcr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newOTPProofFixture(t, true, "")
			f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
				ID:                  1,
				Enabled:             false,
				OTPEnabled:          true,
				OTPSecretEncrypted:  encryptOTPForTest(t, secret),
				AuthStateGeneration: otpProofGeneration,
			}, nil).Once()

			var order []string
			f.auditLogger.On("Log", mock.Anything, audit.EventUserDisabled, map[string]interface{}{
				"user_id": int64(1),
			}).Run(func(mock.Arguments) { order = append(order, "audit") }).Return().Once()
			f.ceremonyStore.On("ClearAuthContext", mock.Anything, mock.Anything, testCeremonyID).
				Run(func(mock.Arguments) { order = append(order, "clear") }).Return(nil).Once()

			var req *http.Request
			if tc.recovery {
				req = f.postRecoveryCodeRequest("", recoveryCodeTyped)
			} else {
				req = f.postCodeRequest("", rightCode)
			}
			rr := httptest.NewRecorder()

			if tc.withheld {
				if tc.dcr {
					f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
						Return(&record.Client{ID: 10, ClientIdentifier: "test-client", Enabled: true, CreatedViaDCR: true}, nil).Once()
				} else {
					f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
						Return(&record.Client{ID: 10, ClientIdentifier: "test-client", Enabled: true, CreatedViaDCR: false}, nil).Once()
					f.database.On("GetRedirectURIsByClientID", mock.Anything, mock.Anything, int64(10)).
						Return([]record.RedirectURI{{URI: "https://other.example.com/cb"}}, nil).Once()
				}
				f.pageRenderer.On("RenderTemplate", rr, req, "/layouts/no_menu_layout.html",
					"/auth_redirect_blocked.html", mock.Anything).Return(nil).Once()
			} else {
				f.armAdminClientWithRedirect()
			}

			f.postHandler().ServeHTTP(rr, req)

			assert.Equal(t, []string{"audit", "clear"}, order)
			assert.Nil(t, req.PostForm, "submitted credential fields must not be extracted for a disabled account")
			if tc.withheld {
				assert.Empty(t, rr.Header().Get("Location"))
				f.pageRenderer.AssertExpectations(t)
			} else {
				// ClientErrorResponder uses 302 (GET-like redirect) or 303? Verify redirectStatus: POST uses 303!
				assertAccessDeniedDisabledRedirect(t, rr, http.StatusSeeOther)
			}
			f.assertNothingVerifiedOrWritten(t)
			f.auditLogger.AssertExpectations(t)
			f.ceremonyStore.AssertExpectations(t)
		})
	}
}

func TestHandleAuthOTPPost_UserMissingAnswers500(t *testing.T) {
	for _, tc := range []struct {
		name     string
		recovery bool
	}{
		{name: "code submission", recovery: false},
		{name: "recovery code submission", recovery: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newOTPProofFixture(t, true, "")
			f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(nil, nil).Once()

			var req *http.Request
			if tc.recovery {
				req = f.postRecoveryCodeRequest("", recoveryCodeTyped)
			} else {
				req = f.postCodeRequest("", "123456")
			}
			rr := httptest.NewRecorder()
			f.pageRenderer.On("InternalServerError", rr, req, isTheMessage("user not found")).Return().Once()

			f.postHandler().ServeHTTP(rr, req)

			assert.Nil(t, req.PostForm, "submitted credential fields must not be extracted when user lookup fails")
			f.assertNothingVerifiedOrWritten(t)
			f.pageRenderer.AssertExpectations(t)
		})
	}
}

func TestHandleAuthOTPPost_SessionBackedProofStandingAcceptsCode(t *testing.T) {
	secret := otpTestMintedSecret(t)
	rightCode := otptest.Code(t, secret, time.Now())

	f := newOTPProofFixture(t, false, "")
	f.armValidSession(1)
	f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
		ID:                  1,
		Enabled:             true,
		OTPEnabled:          true,
		OTPSecretEncrypted:  encryptOTPForTest(t, secret),
		AuthStateGeneration: otpProofGeneration,
		OTPConfigGeneration: 3,
	}, nil).Once()
	f.database.On("TryConsumeEnrolledUserOTPStep", mock.Anything, mock.Anything, int64(1), mock.Anything, int64(3)).
		Return(true, nil).Once()
	f.auditLogger.On("Log", mock.Anything, audit.EventAuthSuccessOTP, map[string]interface{}{"user_id": int64(1)}).
		Return().Once()
	f.ceremonyStore.On("RegenerateSession", mock.Anything, mock.Anything, testCeremonyID, int64(1)).Return(nil).Once()
	f.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
		return ac.AuthState == ceremony.AuthStateAuthenticationCompleted
	})).Return(nil).Once()

	req := f.postCodeRequest(otpProofSessionID, rightCode)
	rr := httptest.NewRecorder()
	f.postHandler().ServeHTTP(rr, req)

	assert.Equal(t, http.StatusSeeOther, rr.Code)
	assert.Equal(t, testBaseURL+"/auth/completed?ceremony="+testCeremonyID, rr.Header().Get("Location"))
	f.ceremonyStore.AssertExpectations(t)
	f.auditLogger.AssertExpectations(t)
}
