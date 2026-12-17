package handlers

import (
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
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
)

const (
	preCompletionSessionID  = "pre-completion-session-id"
	preCompletionGeneration = int64(7)
)

type preCompletionProofFixture struct {
	pageRenderer       *handlersmocks.PageRenderer
	ceremonyStore      *handlersmocks.CeremonyStore
	userSessionManager *handlersmocks.UserSessionManager
	database           *datamocks.Database
	auditLogger        *handlersmocks.AuditLogger
	authContext        *ceremony.AuthContext
	settings           *record.Settings
	now                func() time.Time
}

func newPreCompletionProofFixture(t *testing.T, state ceremony.AuthState, level1AuthCompleted bool, adjust ...func(*ceremony.Request)) *preCompletionProofFixture {
	t.Helper()

	req := ceremony.Request{
		CeremonyID:     testCeremonyID,
		ClientID:       "test-client",
		RedirectURI:    otpProofRedirect,
		ResponseType:   "code",
		ResponseMode:   "query",
		State:          otpProofState,
		RequestedScope: "openid profile",
	}
	for _, fn := range adjust {
		fn(&req)
	}
	ac := ceremony.NewAuthContext(req)
	ac.AuthState = state
	ac.UserID = 1
	ac.Scope = "openid"
	ac.Level1AuthCompleted = level1AuthCompleted
	ac.AuthStateGeneration = preCompletionGeneration
	if level1AuthCompleted {
		ac.AuthMethods = "pwd"
		ac.Level1VerifiedAt = recentPasswordVerifiedAt()
	}
	if state == ceremony.AuthStateLevel2RecoveryCodes {
		ac.AuthMethods = "pwd otp"
		ac.RecoveryCodes = append([]string(nil), setupRecoveryCodes...)
	}

	store := handlersmocks.NewCeremonyStore(t)
	store.On("GetAuthContext", mock.Anything).Return(ac, nil)

	return &preCompletionProofFixture{
		pageRenderer:       handlersmocks.NewPageRenderer(t),
		ceremonyStore:      store,
		userSessionManager: handlersmocks.NewUserSessionManager(t),
		database:           datamocks.NewDatabase(t),
		auditLogger:        handlersmocks.NewAuditLogger(t),
		authContext:        ac,
		settings: &record.Settings{
			SignInMethodsLevel1:             `["pwd"]`,
			SignInMethodsLevel2:             `["otp"]`,
			AppName:                         "TestApp",
			UserSessionIdleTimeoutInSeconds: 3600,
			UserSessionMaxLifetimeInSeconds: 86400,
		},
	}
}

func (f *preCompletionProofFixture) level1CompletedHandler() http.HandlerFunc {
	return buildAuthLevel1CompletedGet(authLevel1CompletedGetDeps{
		pageRenderer:       f.pageRenderer,
		ceremonyStore:      f.ceremonyStore,
		userSessionManager: f.userSessionManager,
		database:           f.database,
		auditLogger:        f.auditLogger,
		now:                f.now,
	})
}

func (f *preCompletionProofFixture) level2Handler() http.HandlerFunc {
	return buildAuthLevel2Get(authLevel2GetDeps{
		pageRenderer:       f.pageRenderer,
		ceremonyStore:      f.ceremonyStore,
		userSessionManager: f.userSessionManager,
		database:           f.database,
		auditLogger:        f.auditLogger,
		now:                f.now,
	})
}

func (f *preCompletionProofFixture) recoveryCodesGetHandler() http.HandlerFunc {
	return buildAuthRecoveryCodesGet(authRecoveryCodesGetDeps{
		pageRenderer:       f.pageRenderer,
		ceremonyStore:      f.ceremonyStore,
		userSessionManager: f.userSessionManager,
		database:           f.database,
		auditLogger:        f.auditLogger,
		now:                f.now,
	})
}

func (f *preCompletionProofFixture) recoveryCodesPostHandler() http.HandlerFunc {
	return buildAuthRecoveryCodesPost(authRecoveryCodesPostDeps{
		pageRenderer:       f.pageRenderer,
		ceremonyStore:      f.ceremonyStore,
		userSessionManager: f.userSessionManager,
		database:           f.database,
		auditLogger:        f.auditLogger,
		now:                f.now,
	})
}

func (f *preCompletionProofFixture) keepSignedInGetHandler() http.HandlerFunc {
	return buildAuthKeepSignedInGet(authKeepSignedInDeps{
		pageRenderer:       f.pageRenderer,
		ceremonyStore:      f.ceremonyStore,
		userSessionManager: f.userSessionManager,
		database:           f.database,
		auditLogger:        f.auditLogger,
		now:                f.now,
	})
}

func (f *preCompletionProofFixture) keepSignedInPostHandler() http.HandlerFunc {
	return buildAuthKeepSignedInPost(authKeepSignedInDeps{
		pageRenderer:       f.pageRenderer,
		ceremonyStore:      f.ceremonyStore,
		userSessionManager: f.userSessionManager,
		database:           f.database,
		auditLogger:        f.auditLogger,
		now:                f.now,
	})
}

func (f *preCompletionProofFixture) getRequest(path, sessionID string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, path+"?ceremony="+testCeremonyID, nil)
	ctx := reqctx.WithSettings(req.Context(), f.settings)
	if sessionID != "" {
		ctx = reqctx.WithSessionIdentifier(ctx, sessionID)
	}
	return req.WithContext(ctx)
}

func (f *preCompletionProofFixture) postRecoveryCodesRequest(sessionID string) *http.Request {
	form := url.Values{}
	form.Set(ceremony.IDField, testCeremonyID)
	req := httptest.NewRequest(http.MethodPost, "/auth/recovery-codes", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ctx := reqctx.WithSettings(req.Context(), f.settings)
	if sessionID != "" {
		ctx = reqctx.WithSessionIdentifier(ctx, sessionID)
	}
	return req.WithContext(ctx)
}

func (f *preCompletionProofFixture) postKeepSignedInRequest(sessionID string, answer string) *http.Request {
	form := url.Values{}
	form.Set(ceremony.IDField, testCeremonyID)
	if answer != "" {
		form.Set("answer", answer)
	}
	req := httptest.NewRequest(http.MethodPost, "/auth/keep-signed-in", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ctx := reqctx.WithSettings(req.Context(), f.settings)
	if sessionID != "" {
		ctx = reqctx.WithSessionIdentifier(ctx, sessionID)
	}
	return req.WithContext(ctx)
}

func (f *preCompletionProofFixture) armValidSession(userID int64, acrLevel record.ACRLevel) *record.UserSession {
	sess := &record.UserSession{
		AuthMethods:       "pwd",
		ID:                42,
		SessionIdentifier: preCompletionSessionID,
		UserID:            userID,
		ACRLevel:          acrLevel,
	}
	f.database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, preCompletionSessionID).
		Return(sess, nil).Once()
	f.userSessionManager.On("HasValidUserSession", sess,
		f.settings.UserSessionIdleTimeoutInSeconds, f.settings.UserSessionMaxLifetimeInSeconds,
		f.authContext.RequestedMaxAge()).Return(true).Once()
	return sess
}

func (f *preCompletionProofFixture) armAdminClientWithRedirect() {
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
}

type preCompletionStepSpec struct {
	name           string
	sessionState   ceremony.AuthState
	passwordState  ceremony.AuthState
	expectedStatus int
	handler        func(f *preCompletionProofFixture) http.HandlerFunc
	request        func(f *preCompletionProofFixture, sessionID string) *http.Request
	assertClean    func(t *testing.T, f *preCompletionProofFixture)
}

func preCompletionSteps() []preCompletionStepSpec {
	return []preCompletionStepSpec{
		{
			name:           "GET /auth/level1completed",
			sessionState:   ceremony.AuthStateLevel1ExistingSession,
			passwordState:  ceremony.AuthStateLevel1Completed,
			expectedStatus: http.StatusFound,
			handler:        func(f *preCompletionProofFixture) http.HandlerFunc { return f.level1CompletedHandler() },
			request: func(f *preCompletionProofFixture, sessionID string) *http.Request {
				return f.getRequest("/auth/level1completed", sessionID)
			},
			assertClean: func(t *testing.T, f *preCompletionProofFixture) {
				f.database.AssertNotCalled(t, "UpdateUserSession", mock.Anything, mock.Anything, mock.Anything)
			},
		},
		{
			name:           "GET /auth/level2",
			sessionState:   ceremony.AuthStateRequiresLevel2,
			passwordState:  ceremony.AuthStateRequiresLevel2,
			expectedStatus: http.StatusFound,
			handler:        func(f *preCompletionProofFixture) http.HandlerFunc { return f.level2Handler() },
			request: func(f *preCompletionProofFixture, sessionID string) *http.Request {
				return f.getRequest("/auth/level2", sessionID)
			},
			assertClean: func(t *testing.T, f *preCompletionProofFixture) {
				assert.Nil(t, f.authContext.Level2Generation)
			},
		},
		{
			name:           "GET /auth/recovery-codes",
			sessionState:   ceremony.AuthStateLevel2RecoveryCodes,
			passwordState:  ceremony.AuthStateLevel2RecoveryCodes,
			expectedStatus: http.StatusFound,
			handler:        func(f *preCompletionProofFixture) http.HandlerFunc { return f.recoveryCodesGetHandler() },
			request: func(f *preCompletionProofFixture, sessionID string) *http.Request {
				return f.getRequest("/auth/recovery-codes", sessionID)
			},
			assertClean: func(t *testing.T, f *preCompletionProofFixture) {
				f.ceremonyStore.AssertNotCalled(t, "TakeRecoveryCodes", mock.Anything, mock.Anything, mock.Anything)
				f.pageRenderer.AssertNotCalled(t, "RenderTemplate", mock.Anything, mock.Anything,
					"/layouts/auth_layout.html", "/auth_recovery_codes.html", mock.Anything)
			},
		},
		{
			name:           "POST /auth/recovery-codes",
			sessionState:   ceremony.AuthStateLevel2RecoveryCodes,
			passwordState:  ceremony.AuthStateLevel2RecoveryCodes,
			expectedStatus: http.StatusSeeOther,
			handler:        func(f *preCompletionProofFixture) http.HandlerFunc { return f.recoveryCodesPostHandler() },
			request: func(f *preCompletionProofFixture, sessionID string) *http.Request {
				return f.postRecoveryCodesRequest(sessionID)
			},
			assertClean: func(t *testing.T, f *preCompletionProofFixture) {
				f.ceremonyStore.AssertNotCalled(t, "TakeRecoveryCodes", mock.Anything, mock.Anything, mock.Anything)
			},
		},
		{
			name:           "GET /auth/keep-signed-in",
			sessionState:   ceremony.AuthStateRequiresKeepSignedIn,
			passwordState:  ceremony.AuthStateRequiresKeepSignedIn,
			expectedStatus: http.StatusFound,
			handler:        func(f *preCompletionProofFixture) http.HandlerFunc { return f.keepSignedInGetHandler() },
			request: func(f *preCompletionProofFixture, sessionID string) *http.Request {
				return f.getRequest("/auth/keep-signed-in", sessionID)
			},
			assertClean: func(t *testing.T, f *preCompletionProofFixture) {
				f.pageRenderer.AssertNotCalled(t, "RenderTemplate", mock.Anything, mock.Anything,
					"/layouts/auth_layout.html", "/auth_keep_signed_in.html", mock.Anything)
			},
		},
		{
			name:           "POST /auth/keep-signed-in",
			sessionState:   ceremony.AuthStateRequiresKeepSignedIn,
			passwordState:  ceremony.AuthStateRequiresKeepSignedIn,
			expectedStatus: http.StatusSeeOther,
			handler:        func(f *preCompletionProofFixture) http.HandlerFunc { return f.keepSignedInPostHandler() },
			request: func(f *preCompletionProofFixture, sessionID string) *http.Request {
				return f.postKeepSignedInRequest(sessionID, "yes")
			},
			assertClean: func(t *testing.T, f *preCompletionProofFixture) {
				assert.Nil(t, f.authContext.KeepSignedIn)
				f.pageRenderer.AssertNotCalled(t, "RenderTemplate", mock.Anything, mock.Anything,
					"/layouts/auth_layout.html", "/auth_keep_signed_in.html", mock.Anything)
			},
		},
	}
}

// Each of /auth/level1completed, /auth/level2, GET /auth/recovery-codes, and POST
// /auth/recovery-codes checks a session-backed sign-in's session first: when gone, foreign or
// expired (including max_age), it restarts from the password (302 on GET, 303 on POST) with a
// warning naming the reason and user_id only, before reading the user or acting on the step.
func TestPreCompletionSteps_SessionBackedProofFailureRestartsFromPassword(t *testing.T) {
	sessionCases := []struct {
		name       string
		sessionID  string
		maxAge     string
		wantReason string
		setup      func(f *preCompletionProofFixture)
	}{
		{
			name:       "session identifier absent",
			sessionID:  "",
			wantReason: "session_gone",
			setup:      func(f *preCompletionProofFixture) {},
		},
		{
			name:       "session row gone",
			sessionID:  preCompletionSessionID,
			wantReason: "session_gone",
			setup: func(f *preCompletionProofFixture) {
				f.database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, preCompletionSessionID).
					Return(nil, nil).Once()
			},
		},
		{
			name:       "session belongs to another user",
			sessionID:  preCompletionSessionID,
			wantReason: "session_foreign",
			setup: func(f *preCompletionProofFixture) {
				f.database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, preCompletionSessionID).
					Return(&record.UserSession{ID: 42, SessionIdentifier: preCompletionSessionID, UserID: 999}, nil).Once()
			},
		},
		{
			name:       "session expired or outside max_age",
			sessionID:  preCompletionSessionID,
			maxAge:     "60",
			wantReason: "session_expired",
			setup: func(f *preCompletionProofFixture) {
				sess := &record.UserSession{ID: 42, SessionIdentifier: preCompletionSessionID, UserID: 1}
				f.database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, preCompletionSessionID).
					Return(sess, nil).Once()
				maxAge60 := int64(60)
				f.userSessionManager.On("HasValidUserSession", sess,
					f.settings.UserSessionIdleTimeoutInSeconds, f.settings.UserSessionMaxLifetimeInSeconds,
					&maxAge60).Return(false).Once()
			},
		},
	}

	for _, step := range preCompletionSteps() {
		for _, tc := range sessionCases {
			t.Run(step.name+"/"+tc.name, func(t *testing.T) {
				logs := logtest.CaptureSlog(t)
				f := newPreCompletionProofFixture(t, step.sessionState, false, func(r *ceremony.Request) {
					r.MaxAge = tc.maxAge
				})
				tc.setup(f)

				expectSaveRestartedAuthContext(t, f.ceremonyStore, func(t *testing.T, ac *ceremony.AuthContext) {
					assert.Empty(t, ac.RecoveryCodes, "restarting clears any held recovery codes")
				})

				req := step.request(f, tc.sessionID)
				rr := httptest.NewRecorder()
				step.handler(f).ServeHTTP(rr, req)

				assert.Equal(t, step.expectedStatus, rr.Code)
				assert.Equal(t, testBaseURL+"/auth/level1?ceremony="+testCeremonyID, rr.Header().Get("Location"))
				assertProofRestartWarning(t, logs, tc.wantReason, 1)
				f.database.AssertNotCalled(t, "GetUserByID", mock.Anything, mock.Anything, mock.Anything)
				f.database.AssertNotCalled(t, "GetClientByClientIdentifier", mock.Anything, mock.Anything, mock.Anything)
				f.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
				step.assertClean(t, f)
				f.userSessionManager.AssertExpectations(t)
				f.database.AssertExpectations(t)
				f.ceremonyStore.AssertExpectations(t)
			})
		}
	}
}

// A moved authentication generation restarts both session-backed and password-backed sign-ins at
// every pre-completion step, with 302 on GET and 303 on POST, and no audit event.
func TestPreCompletionSteps_GenerationMovedRestartsFromPassword(t *testing.T) {
	for _, step := range preCompletionSteps() {
		for _, mode := range []struct {
			name                string
			level1AuthCompleted bool
			sessionID           string
			state               ceremony.AuthState
		}{
			{name: "session-backed", level1AuthCompleted: false, sessionID: preCompletionSessionID, state: step.sessionState},
			{name: "password-backed", level1AuthCompleted: true, sessionID: "", state: step.passwordState},
		} {
			t.Run(step.name+"/"+mode.name, func(t *testing.T) {
				logs := logtest.CaptureSlog(t)
				f := newPreCompletionProofFixture(t, mode.state, mode.level1AuthCompleted)
				if !mode.level1AuthCompleted {
					f.armValidSession(1, record.ACRLevel1)
				}
				f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
					ID:                  1,
					Email:               "alice@example.com",
					Enabled:             true,
					AuthStateGeneration: preCompletionGeneration + 1,
				}, nil).Once()

				expectSaveRestartedAuthContext(t, f.ceremonyStore, func(t *testing.T, ac *ceremony.AuthContext) {
					assert.Empty(t, ac.RecoveryCodes)
				})

				req := step.request(f, mode.sessionID)
				rr := httptest.NewRecorder()
				step.handler(f).ServeHTTP(rr, req)

				assert.Equal(t, step.expectedStatus, rr.Code)
				assert.Equal(t, testBaseURL+"/auth/level1?ceremony="+testCeremonyID, rr.Header().Get("Location"))
				assertProofRestartWarning(t, logs, "generation_moved", 1)
				if mode.level1AuthCompleted {
					f.database.AssertNotCalled(t, "GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, mock.Anything)
				}
				f.database.AssertNotCalled(t, "GetClientByClientIdentifier", mock.Anything, mock.Anything, mock.Anything)
				f.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
				step.assertClean(t, f)
				f.ceremonyStore.AssertExpectations(t)
			})
		}
	}
}

// A disabled account at every pre-completion step audits user_disabled, clears the ceremony, and
// answers access_denied ("The user account is disabled.") through ClientErrorResponder: emitted to
// an admin client and withheld (refusal page) for a self-registered client. Disabled outranks a
// moved generation.
func TestPreCompletionSteps_DisabledAccountAnsweredThroughResponder(t *testing.T) {
	for _, step := range preCompletionSteps() {
		for _, tc := range []struct {
			name                string
			level1AuthCompleted bool
			sessionID           string
			state               ceremony.AuthState
			withheld            bool
		}{
			{name: "password-backed, emitted to admin client", level1AuthCompleted: true, sessionID: "", state: step.passwordState, withheld: false},
			{name: "password-backed, withheld for DCR client", level1AuthCompleted: true, sessionID: "", state: step.passwordState, withheld: true},
			{name: "session-backed, emitted to admin client", level1AuthCompleted: false, sessionID: preCompletionSessionID, state: step.sessionState, withheld: false},
		} {
			t.Run(step.name+"/"+tc.name, func(t *testing.T) {
				f := newPreCompletionProofFixture(t, tc.state, tc.level1AuthCompleted)
				if !tc.level1AuthCompleted {
					f.armValidSession(1, record.ACRLevel1)
				}
				f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
					ID:                  1,
					Enabled:             false,
					AuthStateGeneration: preCompletionGeneration + 1, // disabled outranks moved generation
				}, nil).Once()

				var order []string
				f.auditLogger.On("Log", mock.Anything, audit.EventUserDisabled, map[string]interface{}{
					"user_id": int64(1),
				}).Run(func(mock.Arguments) { order = append(order, "audit") }).Return().Once()
				f.ceremonyStore.On("ClearAuthContext", mock.Anything, mock.Anything, testCeremonyID).
					Run(func(mock.Arguments) { order = append(order, "clear") }).Return(nil).Once()

				req := step.request(f, tc.sessionID)
				rr := httptest.NewRecorder()
				if tc.withheld {
					f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
						Return(&record.Client{ID: 10, ClientIdentifier: "test-client", Enabled: true, CreatedViaDCR: true}, nil).Once()
					f.pageRenderer.On("RenderTemplate", rr, req, "/layouts/no_menu_layout.html",
						"/auth_redirect_blocked.html", mock.Anything).Return(nil).Once()
				} else {
					f.armAdminClientWithRedirect()
				}

				step.handler(f).ServeHTTP(rr, req)

				assert.Equal(t, []string{"audit", "clear"}, order)
				if tc.withheld {
					assert.Empty(t, rr.Header().Get("Location"))
					f.pageRenderer.AssertExpectations(t)
				} else {
					assertAccessDeniedDisabledRedirect(t, rr, step.expectedStatus)
				}
				f.ceremonyStore.AssertNotCalled(t, "SaveAuthContext", mock.Anything, mock.Anything, mock.Anything)
				step.assertClean(t, f)
				f.auditLogger.AssertExpectations(t)
				f.ceremonyStore.AssertExpectations(t)
			})
		}
	}
}

// A missing user row, a failed user read, or a failed session read answers 500 and writes nothing.
func TestPreCompletionSteps_UserMissingOrReadErrorAnswers500(t *testing.T) {
	for _, step := range preCompletionSteps() {
		t.Run(step.name+"/user gone", func(t *testing.T) {
			f := newPreCompletionProofFixture(t, step.passwordState, true)
			f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(nil, nil).Once()

			req := step.request(f, "")
			rr := httptest.NewRecorder()
			f.pageRenderer.On("InternalServerError", rr, req, mock.MatchedBy(func(err error) bool {
				return err.Error() == "user not found"
			})).Return().Once()

			step.handler(f).ServeHTTP(rr, req)

			f.ceremonyStore.AssertNotCalled(t, "SaveAuthContext", mock.Anything, mock.Anything, mock.Anything)
			f.ceremonyStore.AssertNotCalled(t, "ClearAuthContext", mock.Anything, mock.Anything, mock.Anything)
			step.assertClean(t, f)
			f.pageRenderer.AssertExpectations(t)
		})

		t.Run(step.name+"/session read error", func(t *testing.T) {
			f := newPreCompletionProofFixture(t, step.sessionState, false)
			f.database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, preCompletionSessionID).
				Return(nil, assert.AnError).Once()

			req := step.request(f, preCompletionSessionID)
			rr := httptest.NewRecorder()
			f.pageRenderer.On("InternalServerError", rr, req, isTheError(assert.AnError)).Return().Once()

			step.handler(f).ServeHTTP(rr, req)

			f.database.AssertNotCalled(t, "GetUserByID", mock.Anything, mock.Anything, mock.Anything)
			f.ceremonyStore.AssertNotCalled(t, "SaveAuthContext", mock.Anything, mock.Anything, mock.Anything)
			step.assertClean(t, f)
			f.pageRenderer.AssertExpectations(t)
		})

		t.Run(step.name+"/user read error", func(t *testing.T) {
			f := newPreCompletionProofFixture(t, step.passwordState, true)
			f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(nil, assert.AnError).Once()

			req := step.request(f, "")
			rr := httptest.NewRecorder()
			f.pageRenderer.On("InternalServerError", rr, req, isTheError(assert.AnError)).Return().Once()

			step.handler(f).ServeHTTP(rr, req)

			f.ceremonyStore.AssertNotCalled(t, "SaveAuthContext", mock.Anything, mock.Anything, mock.Anything)
			step.assertClean(t, f)
			f.pageRenderer.AssertExpectations(t)
		})
	}
}

// /auth/level1completed checks the sign-in's proof BEFORE delivering a parked authorization error
// (RFC 9700 section 4.11.2): a moved generation or gone session restarts from the password without
// delivering the parked error, and a disabled account answers access_denied instead of the parked
// error.
func TestHandleAuthLevel1CompletedGet_ChecksProofBeforeParkedError(t *testing.T) {
	withParked := func(r *ceremony.Request) {
		r.DeferredErrorCode = "invalid_scope"
		r.DeferredErrorDescription = "Invalid scope format: 'bogus'."
	}

	t.Run("password-backed parked error with moved generation restarts instead of delivering", func(t *testing.T) {
		logs := logtest.CaptureSlog(t)
		f := newPreCompletionProofFixture(t, ceremony.AuthStateLevel1Completed, true, withParked)
		f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
			ID:                  1,
			Enabled:             true,
			AuthStateGeneration: preCompletionGeneration + 1,
		}, nil).Once()

		expectSaveRestartedAuthContext(t, f.ceremonyStore, func(t *testing.T, ac *ceremony.AuthContext) {
			assert.Equal(t, "invalid_scope", ac.Request().DeferredErrorCode, "parked error is a request field and stays parked")
		})

		req := f.getRequest("/auth/level1completed", "")
		rr := httptest.NewRecorder()
		f.level1CompletedHandler().ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/level1?ceremony="+testCeremonyID, rr.Header().Get("Location"))
		assertProofRestartWarning(t, logs, "generation_moved", 1)
		f.ceremonyStore.AssertNotCalled(t, "ClearAuthContext", mock.Anything, mock.Anything, mock.Anything)
		f.database.AssertNotCalled(t, "GetClientByClientIdentifier", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("password-backed parked error with disabled account answers access_denied instead of parked error", func(t *testing.T) {
		f := newPreCompletionProofFixture(t, ceremony.AuthStateLevel1Completed, true, withParked)
		f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
			ID:                  1,
			Enabled:             false,
			AuthStateGeneration: preCompletionGeneration,
		}, nil).Once()
		f.auditLogger.On("Log", mock.Anything, audit.EventUserDisabled, map[string]interface{}{
			"user_id": int64(1),
		}).Return().Once()
		f.ceremonyStore.On("ClearAuthContext", mock.Anything, mock.Anything, testCeremonyID).Return(nil).Once()
		f.armAdminClientWithRedirect()

		req := f.getRequest("/auth/level1completed", "")
		rr := httptest.NewRecorder()
		f.level1CompletedHandler().ServeHTTP(rr, req)

		assertAccessDeniedDisabledRedirect(t, rr, http.StatusFound)
		f.auditLogger.AssertExpectations(t)
		f.ceremonyStore.AssertExpectations(t)
	})

	t.Run("session-backed parked error with gone session restarts instead of delivering", func(t *testing.T) {
		logs := logtest.CaptureSlog(t)
		f := newPreCompletionProofFixture(t, ceremony.AuthStateLevel1ExistingSession, false, withParked)

		expectSaveRestartedAuthContext(t, f.ceremonyStore)

		req := f.getRequest("/auth/level1completed", "")
		rr := httptest.NewRecorder()
		f.level1CompletedHandler().ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/level1?ceremony="+testCeremonyID, rr.Header().Get("Location"))
		assertProofRestartWarning(t, logs, "session_gone", 1)
		f.ceremonyStore.AssertNotCalled(t, "ClearAuthContext", mock.Anything, mock.Anything, mock.Anything)
		f.database.AssertNotCalled(t, "GetUserByID", mock.Anything, mock.Anything, mock.Anything)
	})
}

// Proof standing lets each pre-completion step proceed normally, for both session-backed and
// password-backed sign-ins.
func TestPreCompletionSteps_ProofStandingProceeds(t *testing.T) {
	for _, mode := range []struct {
		name                string
		level1AuthCompleted bool
		sessionID           string
	}{
		{name: "session-backed", level1AuthCompleted: false, sessionID: preCompletionSessionID},
		{name: "password-backed", level1AuthCompleted: true, sessionID: ""},
	} {
		t.Run("GET /auth/level1completed/"+mode.name, func(t *testing.T) {
			state := ceremony.AuthStateLevel1ExistingSession
			if mode.level1AuthCompleted {
				state = ceremony.AuthStateLevel1Completed
			}
			f := newPreCompletionProofFixture(t, state, mode.level1AuthCompleted)
			if !mode.level1AuthCompleted {
				f.armValidSession(1, record.ACRLevel1)
			}
			f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
				ID:                  1,
				Enabled:             true,
				AuthStateGeneration: preCompletionGeneration,
			}, nil).Once()
			f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
				Return(&record.Client{ID: 10, ClientIdentifier: "test-client", DefaultACRLevel: record.ACRLevel2Mandatory}, nil).Once()
			f.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
				return ac.AuthState == ceremony.AuthStateRequiresLevel2
			})).Return(nil).Once()

			req := f.getRequest("/auth/level1completed", mode.sessionID)
			rr := httptest.NewRecorder()
			f.level1CompletedHandler().ServeHTTP(rr, req)

			assert.Equal(t, http.StatusFound, rr.Code)
			assert.Equal(t, testBaseURL+"/auth/level2?ceremony="+testCeremonyID, rr.Header().Get("Location"))
			if mode.level1AuthCompleted {
				f.database.AssertNotCalled(t, "GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, mock.Anything)
			}
		})

		t.Run("GET /auth/level2/"+mode.name, func(t *testing.T) {
			f := newPreCompletionProofFixture(t, ceremony.AuthStateRequiresLevel2, mode.level1AuthCompleted)
			if !mode.level1AuthCompleted {
				f.armValidSession(1, record.ACRLevel1)
			}
			f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
				ID:                  1,
				Enabled:             true,
				OTPEnabled:          true,
				Level2Generation:    3,
				AuthStateGeneration: preCompletionGeneration,
			}, nil).Once()
			f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
				Return(&record.Client{ID: 10, ClientIdentifier: "test-client", DefaultACRLevel: record.ACRLevel2Optional}, nil).Once()
			f.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
				return ac.AuthState == ceremony.AuthStateLevel2OTP &&
					ac.Level2Generation != nil && *ac.Level2Generation == 3
			})).Return(nil).Once()

			req := f.getRequest("/auth/level2", mode.sessionID)
			rr := httptest.NewRecorder()
			f.level2Handler().ServeHTTP(rr, req)

			assert.Equal(t, http.StatusFound, rr.Code)
			assert.Equal(t, testBaseURL+"/auth/otp?ceremony="+testCeremonyID, rr.Header().Get("Location"))
		})

		t.Run("GET /auth/recovery-codes/"+mode.name, func(t *testing.T) {
			f := newPreCompletionProofFixture(t, ceremony.AuthStateLevel2RecoveryCodes, mode.level1AuthCompleted)
			if !mode.level1AuthCompleted {
				f.armValidSession(1, record.ACRLevel1)
			}
			f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
				ID:                  1,
				Enabled:             true,
				AuthStateGeneration: preCompletionGeneration,
			}, nil).Once()
			f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
				Return(&record.Client{ClientIdentifier: "test-client"}, nil).Once()
			f.ceremonyStore.On("TakeRecoveryCodes", mock.Anything, mock.Anything, testCeremonyID).
				Return(setupRecoveryCodes, nil).Once()
			req := f.getRequest("/auth/recovery-codes", mode.sessionID)
			rr := httptest.NewRecorder()
			f.pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/auth_recovery_codes.html",
				mock.MatchedBy(func(bind map[string]interface{}) bool {
					return assert.Equal(t, setupRecoveryCodes, bind["recoveryCodes"])
				})).Return(nil).Once()

			f.recoveryCodesGetHandler().ServeHTTP(rr, req)

			f.pageRenderer.AssertExpectations(t)
			f.ceremonyStore.AssertExpectations(t)
		})

		t.Run("POST /auth/recovery-codes/"+mode.name, func(t *testing.T) {
			f := newPreCompletionProofFixture(t, ceremony.AuthStateLevel2RecoveryCodes, mode.level1AuthCompleted)
			if !mode.level1AuthCompleted {
				f.armValidSession(1, record.ACRLevel1)
			}
			f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
				ID:                  1,
				Enabled:             true,
				AuthStateGeneration: preCompletionGeneration,
			}, nil).Once()
			f.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
				return ac.AuthState == ceremony.AuthStateAuthenticationCompleted && len(ac.RecoveryCodes) == 0
			})).Return(nil).Once()

			req := f.postRecoveryCodesRequest(mode.sessionID)
			rr := httptest.NewRecorder()
			f.recoveryCodesPostHandler().ServeHTTP(rr, req)

			assert.Equal(t, http.StatusSeeOther, rr.Code)
			assert.Equal(t, testBaseURL+"/auth/completed?ceremony="+testCeremonyID, rr.Header().Get("Location"))
		})
	}
}
