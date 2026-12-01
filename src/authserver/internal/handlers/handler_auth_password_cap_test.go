package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"testing/fstest"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/legaldocuments"
	"github.com/leodip/goiabada/authserver/internal/otp"
	"github.com/leodip/goiabada/authserver/internal/otp/otptest"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

type completedCapFixture struct {
	pageRenderer       *handlersmocks.PageRenderer
	ceremonyStore      *handlersmocks.CeremonyStore
	userSessionManager *handlersmocks.UserSessionManager
	database           *datamocks.Database
	auditLogger        *handlersmocks.AuditLogger
	permissionChecker  *handlersmocks.PermissionChecker
	now                func() time.Time
}

func newCompletedCapFixture(t *testing.T, ac *ceremony.AuthContext) *completedCapFixture {
	t.Helper()
	store := handlersmocks.NewCeremonyStore(t)
	store.On("GetAuthContext", mock.Anything).Return(ac, nil)
	return &completedCapFixture{
		pageRenderer:       handlersmocks.NewPageRenderer(t),
		ceremonyStore:      store,
		userSessionManager: handlersmocks.NewUserSessionManager(t),
		database:           datamocks.NewDatabase(t),
		auditLogger:        handlersmocks.NewAuditLogger(t),
		permissionChecker:  handlersmocks.NewPermissionChecker(t),
	}
}

func (f *completedCapFixture) handler() http.HandlerFunc {
	return buildAuthCompletedGet(authCompletedGetDeps{
		pageRenderer:       f.pageRenderer,
		ceremonyStore:      f.ceremonyStore,
		userSessionManager: f.userSessionManager,
		database:           f.database,
		templateFS:         fstest.MapFS{},
		auditLogger:        f.auditLogger,
		permissionChecker:  f.permissionChecker,
		now:                f.now,
	})
}

func (f *completedCapFixture) request(sessionID string) *http.Request {
	req := withSessionSettings(httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony="+testCeremonyID, nil))
	if sessionID != "" {
		req = req.WithContext(reqctx.WithSessionIdentifier(req.Context(), sessionID))
	}
	return req
}

// Password-backed sign-ins before /auth/completed has recorded them in a session are capped at 30
// minutes from PasswordVerifiedAt (#945 decisions 5 and 6). Every pre-completion step and
// /auth/completed itself restarts from the password once that time is more than 30 minutes old,
// leaving submissions unused and writing nothing for the user.
func TestPasswordCap_ExpiredPasswordRestartsAtPreCompletionStepsAndCompleted(t *testing.T) {
	expiredAt := time.Now().UTC().Add(-30*time.Minute - time.Second)
	enabledUser := func() *record.User {
		return &record.User{
			ID:                  1,
			Subject:             "user-sub-1",
			Email:               "user@example.com",
			Enabled:             true,
			AuthStateGeneration: preCompletionGeneration,
			OTPEnabled:          true,
			OTPConfigGeneration: 2,
		}
	}

	t.Run("pre-completion steps through checkStepProof", func(t *testing.T) {
		for _, step := range preCompletionSteps() {
			t.Run(step.name, func(t *testing.T) {
				f := newPreCompletionProofFixture(t, step.passwordState, true)
				f.authContext.PasswordVerifiedAt = &expiredAt
				f.authContext.AuthenticatedAt = &expiredAt
				if step.passwordState == ceremony.AuthStateLevel1PasswordCompleted {
					f.authContext.DeferredErrorCode = "invalid_scope"
					f.authContext.DeferredErrorDescription = "bad scope"
				}
				f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(enabledUser(), nil).Once()

				var saved *ceremony.AuthContext
				f.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.AnythingOfType("*ceremony.AuthContext")).
					Run(func(args mock.Arguments) { saved = args.Get(2).(*ceremony.AuthContext) }).
					Return(nil).Once()

				logs := logtest.CaptureSlog(t)
				rr := httptest.NewRecorder()
				step.handler(f).ServeHTTP(rr, step.request(f, ""))

				require.Equal(t, step.expectedStatus, rr.Code)
				assert.Equal(t, testBaseURL+"/auth/level1?ceremony="+testCeremonyID, rr.Header().Get("Location"))
				assertRestartedAuthContext(t, saved)
				assert.Nil(t, saved.PasswordVerifiedAt)
				assertProofRestartWarning(t, logs, "password_expired", 1)
				f.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
				step.assertClean(t, f)
			})
		}
	})

	t.Run("GET /auth/otp", func(t *testing.T) {
		f := newOTPProofFixture(t, true, "")
		f.authContext.AuthStateGeneration = preCompletionGeneration
		f.authContext.PasswordVerifiedAt = &expiredAt
		f.authContext.AuthenticatedAt = &expiredAt
		f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(enabledUser(), nil).Once()

		var saved *ceremony.AuthContext
		f.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.AnythingOfType("*ceremony.AuthContext")).
			Run(func(args mock.Arguments) { saved = args.Get(2).(*ceremony.AuthContext) }).
			Return(nil).Once()

		logs := logtest.CaptureSlog(t)
		rr := httptest.NewRecorder()
		f.getHandler().ServeHTTP(rr, f.getRequest(""))

		require.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/level1?ceremony="+testCeremonyID, rr.Header().Get("Location"))
		assertRestartedAuthContext(t, saved)
		assert.Nil(t, saved.PasswordVerifiedAt)
		assertProofRestartWarning(t, logs, "password_expired", 1)
		f.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		f.assertNothingVerifiedOrWritten(t)
	})

	t.Run("POST /auth/otp with code", func(t *testing.T) {
		f := newOTPProofFixture(t, true, "")
		f.authContext.AuthStateGeneration = preCompletionGeneration
		f.authContext.PasswordVerifiedAt = &expiredAt
		f.authContext.AuthenticatedAt = &expiredAt
		f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(enabledUser(), nil).Once()

		var saved *ceremony.AuthContext
		f.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.AnythingOfType("*ceremony.AuthContext")).
			Run(func(args mock.Arguments) { saved = args.Get(2).(*ceremony.AuthContext) }).
			Return(nil).Once()

		logs := logtest.CaptureSlog(t)
		rr := httptest.NewRecorder()
		f.postHandler().ServeHTTP(rr, f.postCodeRequest("", "123456"))

		require.Equal(t, http.StatusSeeOther, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/level1?ceremony="+testCeremonyID, rr.Header().Get("Location"))
		assertRestartedAuthContext(t, saved)
		assert.Nil(t, saved.PasswordVerifiedAt)
		assertProofRestartWarning(t, logs, "password_expired", 1)
		f.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		f.assertNothingVerifiedOrWritten(t)
	})

	t.Run("POST /auth/otp with recovery code", func(t *testing.T) {
		f := newOTPProofFixture(t, true, "")
		f.authContext.AuthStateGeneration = preCompletionGeneration
		f.authContext.PasswordVerifiedAt = &expiredAt
		f.authContext.AuthenticatedAt = &expiredAt
		f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(enabledUser(), nil).Once()

		var saved *ceremony.AuthContext
		f.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.AnythingOfType("*ceremony.AuthContext")).
			Run(func(args mock.Arguments) { saved = args.Get(2).(*ceremony.AuthContext) }).
			Return(nil).Once()

		logs := logtest.CaptureSlog(t)
		rr := httptest.NewRecorder()
		f.postHandler().ServeHTTP(rr, f.postRecoveryCodeRequest("", "ABCD-EFGH"))

		require.Equal(t, http.StatusSeeOther, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/level1?ceremony="+testCeremonyID, rr.Header().Get("Location"))
		assertRestartedAuthContext(t, saved)
		assert.Nil(t, saved.PasswordVerifiedAt)
		assertProofRestartWarning(t, logs, "password_expired", 1)
		f.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		f.assertNothingVerifiedOrWritten(t)
	})

	t.Run("GET /auth/completed create arm with no session", func(t *testing.T) {
		ac := &ceremony.AuthContext{
			CeremonyID:          testCeremonyID,
			AuthState:           ceremony.AuthStateAuthenticationCompleted,
			ClientID:            "test-client",
			RedirectURI:         otpProofRedirect,
			ResponseType:        "code",
			ResponseMode:        "query",
			RequestedScope:      "openid profile",
			Scope:               "openid",
			UserID:              1,
			AuthMethods:         "pwd",
			AuthStateGeneration: preCompletionGeneration,
			Level1AuthCompleted: true,
			AuthenticatedAt:     &expiredAt,
			PasswordVerifiedAt:  &expiredAt,
		}
		f := newCompletedCapFixture(t, ac)
		f.database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "").Return(nil, nil).Once()
		f.database.On("UserSessionLoadUser", mock.Anything, mock.Anything, (*record.UserSession)(nil)).Return(nil).Once()
		f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(&record.Client{
			ID:                       10,
			ClientIdentifier:         "test-client",
			DefaultACRLevel:          record.ACRLevel1,
			AuthorizationCodeEnabled: true,
		}, nil).Once()
		f.userSessionManager.On("HasValidUserSession", (*record.UserSession)(nil),
			testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, (*int64)(nil)).Return(false).Once()
		f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(enabledUser(), nil).Once()

		var saved *ceremony.AuthContext
		f.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.AnythingOfType("*ceremony.AuthContext")).
			Run(func(args mock.Arguments) { saved = args.Get(2).(*ceremony.AuthContext) }).
			Return(nil).Once()

		logs := logtest.CaptureSlog(t)
		rr := httptest.NewRecorder()
		f.handler().ServeHTTP(rr, f.request(""))

		require.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/level1?ceremony="+testCeremonyID, rr.Header().Get("Location"))
		assertRestartedAuthContext(t, saved)
		assert.Nil(t, saved.PasswordVerifiedAt)
		assertProofRestartWarning(t, logs, "password_expired", 1)
		f.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		f.userSessionManager.AssertNotCalled(t, "StartNewUserSession",
			mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		f.userSessionManager.AssertNotCalled(t, "BindUserSession",
			mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("GET /auth/completed reuse arm for prompt=login over own valid session", func(t *testing.T) {
		ac := &ceremony.AuthContext{
			CeremonyID:          testCeremonyID,
			AuthState:           ceremony.AuthStateAuthenticationCompleted,
			ClientID:            "test-client",
			RedirectURI:         otpProofRedirect,
			ResponseType:        "code",
			ResponseMode:        "query",
			Prompt:              "login",
			RequestedScope:      "openid profile",
			Scope:               "openid",
			UserID:              1,
			AuthMethods:         "pwd",
			AuthStateGeneration: preCompletionGeneration,
			Level1AuthCompleted: true,
			AuthenticatedAt:     &expiredAt,
			PasswordVerifiedAt:  &expiredAt,
		}
		f := newCompletedCapFixture(t, ac)
		ownSession := &record.UserSession{
			ID:                55,
			SessionIdentifier: completedSessionIdentifier,
			UserID:            1,
			ACRLevel:          record.ACRLevel1,
			AuthMethods:       "pwd",
		}
		f.database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, completedSessionIdentifier).
			Return(ownSession, nil).Once()
		f.database.On("UserSessionLoadUser", mock.Anything, mock.Anything, ownSession).Return(nil).Once()
		f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(&record.Client{
			ID:                       10,
			ClientIdentifier:         "test-client",
			DefaultACRLevel:          record.ACRLevel1,
			AuthorizationCodeEnabled: true,
		}, nil).Once()
		f.userSessionManager.On("HasValidUserSession", ownSession,
			testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, (*int64)(nil)).Return(true).Once()
		f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(enabledUser(), nil).Once()

		var saved *ceremony.AuthContext
		f.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.AnythingOfType("*ceremony.AuthContext")).
			Run(func(args mock.Arguments) { saved = args.Get(2).(*ceremony.AuthContext) }).
			Return(nil).Once()

		logs := logtest.CaptureSlog(t)
		rr := httptest.NewRecorder()
		f.handler().ServeHTTP(rr, f.request(completedSessionIdentifier))

		require.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/level1?ceremony="+testCeremonyID, rr.Header().Get("Location"))
		assertRestartedAuthContext(t, saved)
		assertProofRestartWarning(t, logs, "password_expired", 1)
		f.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		f.userSessionManager.AssertNotCalled(t, "BindUserSession",
			mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		f.ceremonyStore.AssertNotCalled(t, "RegenerateSession", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})
}

// A password-backed ceremony carrying no password time (nil or zero, such as one in flight across
// the upgrade) fails closed and starts over from the password (#945 decisions 5 and 6).
func TestPasswordCap_MissingOrZeroPasswordTimeRestarts(t *testing.T) {
	zeroTime := time.Time{}
	cases := []struct {
		name               string
		passwordVerifiedAt *time.Time
	}{
		{name: "nil password time", passwordVerifiedAt: nil},
		{name: "zero password time", passwordVerifiedAt: &zeroTime},
	}

	for _, tc := range cases {
		t.Run(tc.name+" at GET /auth/otp", func(t *testing.T) {
			f := newOTPProofFixture(t, true, "")
			f.authContext.PasswordVerifiedAt = tc.passwordVerifiedAt
			f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
				ID:                  1,
				Enabled:             true,
				AuthStateGeneration: otpProofGeneration,
				OTPEnabled:          true,
			}, nil).Once()

			var saved *ceremony.AuthContext
			f.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.AnythingOfType("*ceremony.AuthContext")).
				Run(func(args mock.Arguments) { saved = args.Get(2).(*ceremony.AuthContext) }).
				Return(nil).Once()

			logs := logtest.CaptureSlog(t)
			rr := httptest.NewRecorder()
			f.getHandler().ServeHTTP(rr, f.getRequest(""))

			require.Equal(t, http.StatusFound, rr.Code)
			assert.Equal(t, testBaseURL+"/auth/level1?ceremony="+testCeremonyID, rr.Header().Get("Location"))
			assertRestartedAuthContext(t, saved)
			assertProofRestartWarning(t, logs, "password_expired", 1)
			f.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
			f.assertNothingVerifiedOrWritten(t)
		})

		t.Run(tc.name+" at GET /auth/completed", func(t *testing.T) {
			recent := time.Now().UTC().Add(-time.Minute)
			ac := &ceremony.AuthContext{
				CeremonyID:          testCeremonyID,
				AuthState:           ceremony.AuthStateAuthenticationCompleted,
				ClientID:            "test-client",
				RedirectURI:         otpProofRedirect,
				ResponseType:        "code",
				ResponseMode:        "query",
				RequestedScope:      "openid profile",
				Scope:               "openid",
				UserID:              1,
				AuthMethods:         "pwd",
				AuthStateGeneration: otpProofGeneration,
				Level1AuthCompleted: true,
				AuthenticatedAt:     &recent,
				PasswordVerifiedAt:  tc.passwordVerifiedAt,
			}
			f := newCompletedCapFixture(t, ac)
			f.database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "").Return(nil, nil).Once()
			f.database.On("UserSessionLoadUser", mock.Anything, mock.Anything, (*record.UserSession)(nil)).Return(nil).Once()
			f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(&record.Client{
				ID:                       10,
				ClientIdentifier:         "test-client",
				DefaultACRLevel:          record.ACRLevel1,
				AuthorizationCodeEnabled: true,
			}, nil).Once()
			f.userSessionManager.On("HasValidUserSession", (*record.UserSession)(nil),
				testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, (*int64)(nil)).Return(false).Once()
			f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
				ID:                  1,
				Enabled:             true,
				AuthStateGeneration: otpProofGeneration,
			}, nil).Once()

			var saved *ceremony.AuthContext
			f.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.AnythingOfType("*ceremony.AuthContext")).
				Run(func(args mock.Arguments) { saved = args.Get(2).(*ceremony.AuthContext) }).
				Return(nil).Once()

			logs := logtest.CaptureSlog(t)
			rr := httptest.NewRecorder()
			f.handler().ServeHTTP(rr, f.request(""))

			require.Equal(t, http.StatusFound, rr.Code)
			assert.Equal(t, testBaseURL+"/auth/level1?ceremony="+testCeremonyID, rr.Header().Get("Location"))
			assertRestartedAuthContext(t, saved)
			assertProofRestartWarning(t, logs, "password_expired", 1)
			f.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
			f.userSessionManager.AssertNotCalled(t, "StartNewUserSession",
				mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// The cap's exact 30-minute boundary (#945 decisions 5 and 6): a password exactly 30 minutes old
// still stands, and one a moment older starts over, both through checkStepProof and at
// /auth/completed.
func TestPasswordCap_ExactBoundary(t *testing.T) {
	passwordAt := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	exactThirty := passwordAt.Add(30 * time.Minute)
	justPastThirty := exactThirty.Add(time.Nanosecond)

	t.Run("GET /auth/otp at exactly 30 minutes stands", func(t *testing.T) {
		f := newOTPProofFixture(t, true, "")
		f.authContext.PasswordVerifiedAt = &passwordAt
		f.authContext.AuthenticatedAt = &passwordAt
		f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
			ID:                  1,
			Enabled:             true,
			AuthStateGeneration: otpProofGeneration,
			OTPEnabled:          true,
		}, nil).Once()
		f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(&record.Client{
			ID:               10,
			ClientIdentifier: "test-client",
			Description:      "Test Client",
		}, nil).Once()
		f.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.AnythingOfType("*ceremony.AuthContext")).
			Return(nil).Once()
		f.pageRenderer.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/auth_layout.html",
			"/auth_otp.html", mock.Anything).Return(nil).Once()

		h := buildAuthOTPGet(authOTPGetDeps{
			pageRenderer:       f.pageRenderer,
			ceremonyStore:      f.ceremonyStore,
			userSessionManager: f.userSessionManager,
			database:           f.database,
			otpSecretGenerator: f.otpSecretGenerator,
			auditLogger:        f.auditLogger,
			now:                func() time.Time { return exactThirty },
		})
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, f.getRequest(""))

		assert.Equal(t, http.StatusOK, rr.Code)
	})

	t.Run("GET /auth/otp a moment past 30 minutes starts over", func(t *testing.T) {
		f := newOTPProofFixture(t, true, "")
		f.authContext.PasswordVerifiedAt = &passwordAt
		f.authContext.AuthenticatedAt = &passwordAt
		f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
			ID:                  1,
			Enabled:             true,
			AuthStateGeneration: otpProofGeneration,
			OTPEnabled:          true,
		}, nil).Once()
		var saved *ceremony.AuthContext
		f.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.AnythingOfType("*ceremony.AuthContext")).
			Run(func(args mock.Arguments) { saved = args.Get(2).(*ceremony.AuthContext) }).
			Return(nil).Once()

		h := buildAuthOTPGet(authOTPGetDeps{
			pageRenderer:       f.pageRenderer,
			ceremonyStore:      f.ceremonyStore,
			userSessionManager: f.userSessionManager,
			database:           f.database,
			otpSecretGenerator: f.otpSecretGenerator,
			auditLogger:        f.auditLogger,
			now:                func() time.Time { return justPastThirty },
		})
		logs := logtest.CaptureSlog(t)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, f.getRequest(""))

		require.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/level1?ceremony="+testCeremonyID, rr.Header().Get("Location"))
		assertRestartedAuthContext(t, saved)
		assertProofRestartWarning(t, logs, "password_expired", 1)
		f.assertNothingVerifiedOrWritten(t)
	})

	t.Run("GET /auth/completed at exactly 30 minutes stands", func(t *testing.T) {
		ac := &ceremony.AuthContext{
			CeremonyID:          testCeremonyID,
			AuthState:           ceremony.AuthStateAuthenticationCompleted,
			ClientID:            "test-client",
			RedirectURI:         otpProofRedirect,
			ResponseType:        "code",
			ResponseMode:        "query",
			RequestedScope:      "openid",
			Scope:               "openid",
			UserID:              1,
			AuthMethods:         "pwd",
			AuthStateGeneration: otpProofGeneration,
			Level1AuthCompleted: true,
			AuthenticatedAt:     &passwordAt,
			PasswordVerifiedAt:  &passwordAt,
		}
		f := newCompletedCapFixture(t, ac)
		f.now = func() time.Time { return exactThirty }
		f.database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "").Return(nil, nil).Once()
		f.database.On("UserSessionLoadUser", mock.Anything, mock.Anything, (*record.UserSession)(nil)).Return(nil).Once()
		f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(&record.Client{
			ID:                       10,
			ClientIdentifier:         "test-client",
			DefaultACRLevel:          record.ACRLevel1,
			AuthorizationCodeEnabled: true,
		}, nil).Once()
		f.userSessionManager.On("HasValidUserSession", (*record.UserSession)(nil),
			testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, (*int64)(nil)).Return(false).Once()
		user := &record.User{ID: 1, Enabled: true, AuthStateGeneration: otpProofGeneration}
		f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil).Once()
		f.ceremonyStore.On("ConfirmCeremony", mock.Anything, mock.Anything, testCeremonyID).Return(nil).Once()
		newSess := &record.UserSession{
			ID:                99,
			SessionIdentifier: "brand-new-session",
			UserID:            1,
			ACRLevel:          record.ACRLevel1,
			AuthMethods:       "pwd",
			AuthTime:          passwordAt,
		}
		f.userSessionManager.On("StartNewUserSession", mock.Anything, int64(10), mock.Anything,
			otpProofGeneration, (*int64)(nil), mock.Anything, mock.Anything, (*record.UserSession)(nil), mock.Anything).
			Return(newSess, nil, nil).Once()
		f.ceremonyStore.On("RegenerateSessionAndBind", mock.Anything, mock.Anything, testCeremonyID, int64(1),
			"brand-new-session", (*bool)(nil)).Return(nil).Once()
		f.auditLogger.On("Log", mock.Anything, audit.EventStartedNewUserSession, mock.Anything).Once()
		f.permissionChecker.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, "openid", user).
			Return("openid", nil).Once()
		f.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.MatchedBy(func(saved *ceremony.AuthContext) bool {
			return saved.AuthState == ceremony.AuthStateReadyToIssueCode
		})).Return(nil).Once()

		rr := httptest.NewRecorder()
		f.handler().ServeHTTP(rr, f.request(""))

		require.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/issue?ceremony="+testCeremonyID, rr.Header().Get("Location"))
	})

	t.Run("GET /auth/completed a moment past 30 minutes starts over", func(t *testing.T) {
		ac := &ceremony.AuthContext{
			CeremonyID:          testCeremonyID,
			AuthState:           ceremony.AuthStateAuthenticationCompleted,
			ClientID:            "test-client",
			RedirectURI:         otpProofRedirect,
			ResponseType:        "code",
			ResponseMode:        "query",
			RequestedScope:      "openid profile",
			Scope:               "openid",
			UserID:              1,
			AuthMethods:         "pwd",
			AuthStateGeneration: otpProofGeneration,
			Level1AuthCompleted: true,
			AuthenticatedAt:     &passwordAt,
			PasswordVerifiedAt:  &passwordAt,
		}
		f := newCompletedCapFixture(t, ac)
		f.now = func() time.Time { return justPastThirty }
		f.database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "").Return(nil, nil).Once()
		f.database.On("UserSessionLoadUser", mock.Anything, mock.Anything, (*record.UserSession)(nil)).Return(nil).Once()
		f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(&record.Client{
			ID:                       10,
			ClientIdentifier:         "test-client",
			DefaultACRLevel:          record.ACRLevel1,
			AuthorizationCodeEnabled: true,
		}, nil).Once()
		f.userSessionManager.On("HasValidUserSession", (*record.UserSession)(nil),
			testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, (*int64)(nil)).Return(false).Once()
		f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
			ID:                  1,
			Enabled:             true,
			AuthStateGeneration: otpProofGeneration,
		}, nil).Once()
		var saved *ceremony.AuthContext
		f.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.AnythingOfType("*ceremony.AuthContext")).
			Run(func(args mock.Arguments) { saved = args.Get(2).(*ceremony.AuthContext) }).
			Return(nil).Once()

		logs := logtest.CaptureSlog(t)
		rr := httptest.NewRecorder()
		f.handler().ServeHTTP(rr, f.request(""))

		require.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/level1?ceremony="+testCeremonyID, rr.Header().Get("Location"))
		assertRestartedAuthContext(t, saved)
		assertProofRestartWarning(t, logs, "password_expired", 1)
		f.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		f.userSessionManager.AssertNotCalled(t, "StartNewUserSession",
			mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})
}

// An accepted one-time code does not move PasswordVerifiedAt (#945 decision 5): a password entered
// at t0 stays at t0 after POST /auth/otp accepts a code at t0+20m, and reaching /auth/completed at
// t0+30m+1s (only 10m1s after the code) still starts over from the password.
func TestPasswordCap_AcceptedCodeDoesNotMovePasswordTime(t *testing.T) {
	passwordAt := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	otpAt := passwordAt.Add(20 * time.Minute)
	completedAt := passwordAt.Add(30*time.Minute + time.Second)

	keyURL, err := otp.NewKeyGenerator().GenerateKeyURL("user@example.com", "TestApp")
	require.NoError(t, err)
	secret, err := otp.SecretFromKeyURL(keyURL)
	require.NoError(t, err)
	encSecret, err := testDataCipher.Encrypt(secret)
	require.NoError(t, err)

	f := newOTPProofFixture(t, true, "")
	f.authContext.PasswordVerifiedAt = &passwordAt
	f.authContext.AuthenticatedAt = &passwordAt
	user := &record.User{
		ID:                  1,
		Email:               "user@example.com",
		Enabled:             true,
		AuthStateGeneration: otpProofGeneration,
		OTPEnabled:          true,
		OTPSecretEncrypted:  encSecret,
		OTPConfigGeneration: 3,
	}
	f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil).Once()
	f.database.On("TryConsumeEnrolledUserOTPStep", mock.Anything, mock.Anything, int64(1), mock.AnythingOfType("int64"), int64(3)).
		Return(true, nil).Once()
	f.auditLogger.On("Log", mock.Anything, audit.EventAuthSuccessOTP, map[string]interface{}{"user_id": int64(1)}).Once()
	f.ceremonyStore.On("RegenerateSession", mock.Anything, mock.Anything, testCeremonyID, int64(1)).Return(nil).Once()

	var saved *ceremony.AuthContext
	f.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.AnythingOfType("*ceremony.AuthContext")).
		Run(func(args mock.Arguments) { saved = args.Get(2).(*ceremony.AuthContext) }).
		Return(nil).Once()

	postHandler := buildAuthOTPPost(authOTPPostDeps{
		pageRenderer:       f.pageRenderer,
		ceremonyStore:      f.ceremonyStore,
		userSessionManager: f.userSessionManager,
		database:           f.database,
		auditLogger:        f.auditLogger,
		credentialFailures: f.credentialFailures,
		now:                func() time.Time { return otpAt },
	})
	code := otptest.Code(t, secret, otpAt)
	rr := httptest.NewRecorder()
	postHandler.ServeHTTP(rr, f.postCodeRequest("", code))

	require.Equal(t, http.StatusSeeOther, rr.Code)
	assert.Equal(t, testBaseURL+"/auth/completed?ceremony="+testCeremonyID, rr.Header().Get("Location"))
	require.NotNil(t, saved)
	require.NotNil(t, saved.PasswordVerifiedAt)
	assert.True(t, passwordAt.Equal(*saved.PasswordVerifiedAt), "accepted code must not move PasswordVerifiedAt")
	require.NotNil(t, saved.AuthenticatedAt)
	assert.True(t, otpAt.Equal(*saved.AuthenticatedAt), "AuthenticatedAt moves to the code's instant")

	// Reaching /auth/completed 10m1s after the code (30m1s after the password) still restarts.
	cf := newCompletedCapFixture(t, saved)
	cf.now = func() time.Time { return completedAt }
	cf.database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "").Return(nil, nil).Once()
	cf.database.On("UserSessionLoadUser", mock.Anything, mock.Anything, (*record.UserSession)(nil)).Return(nil).Once()
	cf.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(&record.Client{
		ID:                       10,
		ClientIdentifier:         "test-client",
		DefaultACRLevel:          record.ACRLevel2Mandatory,
		AuthorizationCodeEnabled: true,
	}, nil).Once()
	cf.userSessionManager.On("HasValidUserSession", (*record.UserSession)(nil),
		testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, (*int64)(nil)).Return(false).Once()
	cf.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil).Once()
	var restarted *ceremony.AuthContext
	cf.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.AnythingOfType("*ceremony.AuthContext")).
		Run(func(args mock.Arguments) { restarted = args.Get(2).(*ceremony.AuthContext) }).
		Return(nil).Once()

	logs := logtest.CaptureSlog(t)
	rrCompleted := httptest.NewRecorder()
	cf.handler().ServeHTTP(rrCompleted, cf.request(""))

	require.Equal(t, http.StatusFound, rrCompleted.Code)
	assert.Equal(t, testBaseURL+"/auth/level1?ceremony="+testCeremonyID, rrCompleted.Header().Get("Location"))
	assertRestartedAuthContext(t, restarted)
	assertProofRestartWarning(t, logs, "password_expired", 1)
	cf.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	cf.userSessionManager.AssertNotCalled(t, "StartNewUserSession",
		mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
}

// Precedence of the cap in the shared rule (#945 decision 2): user exists (500) -> account enabled
// (access_denied) -> generation moved -> password cap.
func TestPasswordCap_PrecedenceInRule(t *testing.T) {
	expiredAt := time.Now().UTC().Add(-45 * time.Minute)

	t.Run("disabled account with expired password answers access_denied", func(t *testing.T) {
		f := newOTPProofFixture(t, true, "")
		f.authContext.PasswordVerifiedAt = &expiredAt
		f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
			ID:                  1,
			Enabled:             false,
			AuthStateGeneration: otpProofGeneration,
		}, nil).Once()
		f.armAdminClientWithRedirect()
		f.auditLogger.On("Log", mock.Anything, audit.EventUserDisabled, map[string]interface{}{"user_id": int64(1)}).Once()
		f.ceremonyStore.On("ClearAuthContext", mock.Anything, mock.Anything, testCeremonyID).Return(nil).Once()

		rr := httptest.NewRecorder()
		f.getHandler().ServeHTTP(rr, f.getRequest(""))

		assertAccessDeniedDisabledRedirect(t, rr, http.StatusFound)
	})

	t.Run("moved generation with expired password restarts with generation_moved", func(t *testing.T) {
		f := newOTPProofFixture(t, true, "")
		f.authContext.PasswordVerifiedAt = &expiredAt
		f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
			ID:                  1,
			Enabled:             true,
			AuthStateGeneration: otpProofGeneration + 1,
		}, nil).Once()
		f.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.AnythingOfType("*ceremony.AuthContext")).
			Return(nil).Once()

		logs := logtest.CaptureSlog(t)
		rr := httptest.NewRecorder()
		f.getHandler().ServeHTTP(rr, f.getRequest(""))

		require.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/level1?ceremony="+testCeremonyID, rr.Header().Get("Location"))
		assertProofRestartWarning(t, logs, "generation_moved", 1)
	})
}

// A sign-in that took an existing session (!Level1AuthCompleted) relies on that session's own
// timeouts and is not capped by the 30-minute password cap (#945 decision 5).
func TestPasswordCap_SessionBackedSignInIsNotCapped(t *testing.T) {
	oldAdopted := time.Now().UTC().Add(-2 * time.Hour)

	t.Run("GET /auth/otp with valid owned session stands", func(t *testing.T) {
		f := newOTPProofFixture(t, false, "")
		f.authContext.PasswordVerifiedAt = nil
		f.authContext.AdoptedSessionAuthTime = &oldAdopted
		f.armValidSession(1)
		f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
			ID:                  1,
			Enabled:             true,
			AuthStateGeneration: otpProofGeneration,
			OTPEnabled:          true,
		}, nil).Once()
		f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(&record.Client{
			ID:               10,
			ClientIdentifier: "test-client",
			Description:      "Test Client",
		}, nil).Once()
		f.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.AnythingOfType("*ceremony.AuthContext")).
			Return(nil).Once()
		f.pageRenderer.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/auth_layout.html",
			"/auth_otp.html", mock.Anything).Return(nil).Once()

		rr := httptest.NewRecorder()
		f.getHandler().ServeHTTP(rr, f.getRequest(otpProofSessionID))

		assert.Equal(t, http.StatusOK, rr.Code)
	})

	t.Run("GET /auth/completed with valid owned session stands", func(t *testing.T) {
		ac := &ceremony.AuthContext{
			CeremonyID:             testCeremonyID,
			AuthState:              ceremony.AuthStateAuthenticationCompleted,
			ClientID:               "test-client",
			RedirectURI:            otpProofRedirect,
			ResponseType:           "code",
			ResponseMode:           "query",
			RequestedScope:         "openid",
			Scope:                  "openid",
			UserID:                 1,
			AuthMethods:            "pwd",
			AuthStateGeneration:    otpProofGeneration,
			Level1AuthCompleted:    false,
			PasswordVerifiedAt:     nil,
			AdoptedSessionAuthTime: &oldAdopted,
		}
		f := newCompletedCapFixture(t, ac)
		sess := &record.UserSession{
			ID:                42,
			SessionIdentifier: completedSessionIdentifier,
			UserID:            1,
			ACRLevel:          record.ACRLevel1,
			AuthMethods:       "pwd",
			AuthTime:          oldAdopted,
		}
		f.database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, completedSessionIdentifier).
			Return(sess, nil).Once()
		f.database.On("UserSessionLoadUser", mock.Anything, mock.Anything, sess).Return(nil).Once()
		f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(&record.Client{
			ID:                       10,
			ClientIdentifier:         "test-client",
			DefaultACRLevel:          record.ACRLevel1,
			AuthorizationCodeEnabled: true,
		}, nil).Once()
		f.userSessionManager.On("HasValidUserSession", sess,
			testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, (*int64)(nil)).Return(true).Once()
		user := &record.User{ID: 1, Enabled: true, AuthStateGeneration: otpProofGeneration}
		f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil).Once()
		f.userSessionManager.On("BindUserSession", mock.Anything, completedSessionIdentifier, int64(10),
			mock.Anything, false, mock.Anything).Return(sess, nil).Once()
		f.auditLogger.On("Log", mock.Anything, audit.EventBumpedUserSession, mock.Anything).Once()
		f.permissionChecker.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, "openid", user).
			Return("openid", nil).Once()
		f.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.MatchedBy(func(saved *ceremony.AuthContext) bool {
			return saved.AuthState == ceremony.AuthStateReadyToIssueCode
		})).Return(nil).Once()

		rr := httptest.NewRecorder()
		f.handler().ServeHTTP(rr, f.request(completedSessionIdentifier))

		require.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/issue?ceremony="+testCeremonyID, rr.Header().Get("Location"))
	})
}

// Once a sign-in is recorded in a session (/auth/completed has bound it), the session's own limits
// apply and the 30-minute password cap no longer does, including on legal acceptance and consent
// (#945 decision 5).
func TestPasswordCap_RecordedInSessionIsNotCapped(t *testing.T) {
	oldPasswordAt := time.Now().UTC().Add(-2 * time.Hour)

	newBoundFixture := func(t *testing.T, state ceremony.AuthState, passwordAt *time.Time) *postCompletionProofFixture {
		t.Helper()
		ac := &ceremony.AuthContext{
			AuthState:           state,
			CeremonyID:          testCeremonyID,
			UserID:              1,
			ClientID:            "test-client",
			RedirectURI:         otpProofRedirect,
			ResponseType:        "code",
			ResponseMode:        "query",
			State:               otpProofState,
			RequestedScope:      "openid profile",
			Scope:               "openid profile",
			Level1AuthCompleted: true,
			AuthStateGeneration: postCompletionGeneration,
			PasswordVerifiedAt:  passwordAt,
		}
		store := handlersmocks.NewCeremonyStore(t)
		store.On("GetAuthContext", mock.Anything).Return(ac, nil)
		return &postCompletionProofFixture{
			pageRenderer:       handlersmocks.NewPageRenderer(t),
			ceremonyStore:      store,
			userSessionManager: handlersmocks.NewUserSessionManager(t),
			database:           datamocks.NewDatabase(t),
			auditLogger:        handlersmocks.NewAuditLogger(t),
			permissionChecker:  handlersmocks.NewPermissionChecker(t),
			legalDocuments: &owedRead{
				owed: []legaldocuments.InEffect{{
					Document: record.LegalDocument{ID: 3, ShortName: "terms", Kind: record.LegalDocumentKindMustAccept},
					Current:  record.LegalDocumentVersion{ID: 31, LegalDocumentID: 3, VersionNumber: 1, Title: "Terms"},
				}},
			},
			settings: &record.Settings{
				AppName:                         "TestApp",
				UserSessionIdleTimeoutInSeconds: 3600,
				UserSessionMaxLifetimeInSeconds: 86400,
			},
		}
	}

	t.Run("GET /auth/legal-acceptance stands past 30 minutes", func(t *testing.T) {
		f := newBoundFixture(t, ceremony.AuthStateRequiresLegalAcceptance, &oldPasswordAt)
		f.armValidSessionWithoutMaxAge(1)
		f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
			ID:                  1,
			Enabled:             true,
			AuthStateGeneration: postCompletionGeneration,
		}, nil).Once()
		f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(&record.Client{
			ID:               10,
			ClientIdentifier: "test-client",
			Description:      "Test Client",
		}, nil).Once()
		f.pageRenderer.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/auth_layout.html",
			"/legal_acceptance.html", mock.Anything).Return(nil).Once()

		rr := httptest.NewRecorder()
		f.legalAcceptanceGetHandler().ServeHTTP(rr, f.getRequest("/auth/legal-acceptance", postCompletionSessionID))

		assert.Equal(t, http.StatusOK, rr.Code)
	})

	t.Run("GET /auth/consent stands past 30 minutes", func(t *testing.T) {
		f := newBoundFixture(t, ceremony.AuthStateRequiresConsent, &oldPasswordAt)
		f.armValidSessionWithoutMaxAge(1)
		f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
			ID:                  1,
			Enabled:             true,
			AuthStateGeneration: postCompletionGeneration,
		}, nil).Once()
		f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(&record.Client{
			ID:               10,
			ClientIdentifier: "test-client",
			Description:      "Test Client",
			ConsentRequired:  true,
		}, nil).Once()
		f.database.On("GetConsentByUserIDAndClientID", mock.Anything, mock.Anything, int64(1), int64(10)).
			Return(nil, nil).Once()
		f.pageRenderer.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/auth_layout.html",
			"/consent.html", mock.Anything).Return(nil).Once()

		rr := httptest.NewRecorder()
		f.consentGetHandler().ServeHTTP(rr, f.getRequest("/auth/consent", postCompletionSessionID))

		assert.Equal(t, http.StatusOK, rr.Code)
	})

	t.Run("GET /auth/consent stands with nil password time", func(t *testing.T) {
		f := newBoundFixture(t, ceremony.AuthStateRequiresConsent, nil)
		f.armValidSessionWithoutMaxAge(1)
		f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
			ID:                  1,
			Enabled:             true,
			AuthStateGeneration: postCompletionGeneration,
		}, nil).Once()
		f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(&record.Client{
			ID:               10,
			ClientIdentifier: "test-client",
			Description:      "Test Client",
			ConsentRequired:  true,
		}, nil).Once()
		f.database.On("GetConsentByUserIDAndClientID", mock.Anything, mock.Anything, int64(1), int64(10)).
			Return(nil, nil).Once()
		f.pageRenderer.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/auth_layout.html",
			"/consent.html", mock.Anything).Return(nil).Once()

		rr := httptest.NewRecorder()
		f.consentGetHandler().ServeHTTP(rr, f.getRequest("/auth/consent", postCompletionSessionID))

		assert.Equal(t, http.StatusOK, rr.Code)
	})

	t.Run("POST /auth/legal-acceptance stands past 30 minutes", func(t *testing.T) {
		f := newBoundFixture(t, ceremony.AuthStateRequiresLegalAcceptance, &oldPasswordAt)
		f.armValidSessionWithoutMaxAge(1)
		user := &record.User{
			ID:                  1,
			Enabled:             true,
			AuthStateGeneration: postCompletionGeneration,
		}
		f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil).Once()
		f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(&record.Client{
			ID:               10,
			ClientIdentifier: "test-client",
		}, nil).Once()
		f.legalDocuments = &owedRead{owed: []legaldocuments.InEffect{}}
		f.permissionChecker.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, "openid profile", user).
			Return("openid profile", nil).Once()
		f.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.MatchedBy(func(saved *ceremony.AuthContext) bool {
			return saved.AuthState == ceremony.AuthStateReadyToIssueCode
		})).Return(nil).Once()

		form := url.Values{"btnAccept": {"accept"}}
		rr := httptest.NewRecorder()
		f.legalAcceptancePostHandler().ServeHTTP(rr, f.postRequest("/auth/legal-acceptance", form, postCompletionSessionID))

		require.Equal(t, http.StatusSeeOther, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/issue?ceremony="+testCeremonyID, rr.Header().Get("Location"))
	})
}

// A browser that no longer holds the sign-in (for example because the browser session timed out)
// is answered by the ceremony boundary before the cap ever runs, exactly as today (#945 decision 5).
func TestPasswordCap_BrowserNoLongerHoldingSignInAnsweredAsToday(t *testing.T) {
	t.Run("no ceremonies in browser redirects to account page", func(t *testing.T) {
		store := handlersmocks.NewCeremonyStore(t)
		store.On("GetAuthContext", mock.Anything).Return(nil, ceremony.ErrNoAuthContext).Once()
		db := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		h := buildAuthOTPGet(authOTPGetDeps{
			pageRenderer:       handlersmocks.NewPageRenderer(t),
			ceremonyStore:      store,
			userSessionManager: handlersmocks.NewUserSessionManager(t),
			database:           db,
			otpSecretGenerator: handlersmocks.NewOTPSecretGenerator(t),
			auditLogger:        auditLogger,
		})

		req := withSessionSettings(httptest.NewRequest(http.MethodGet, "/auth/otp?ceremony="+testCeremonyID, nil))
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)

		require.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testAdminConsoleBaseURL+"/account/profile", rr.Header().Get("Location"))
		db.AssertNotCalled(t, "GetUserByID", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("ceremony not held renders no longer active 400", func(t *testing.T) {
		store := handlersmocks.NewCeremonyStore(t)
		store.On("GetAuthContext", mock.Anything).Return(nil, ceremony.ErrCeremonyNotHeld).Once()
		store.On("LatestAuthContext", mock.Anything).Return(&ceremony.AuthContext{
			CeremonyID: "other-ceremony",
			ClientID:   "other-client",
			AuthState:  ceremony.AuthStateLevel1Password,
		}, nil).Once()
		db := datamocks.NewDatabase(t)
		pageRenderer := handlersmocks.NewPageRenderer(t)
		pageRenderer.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/no_menu_layout.html",
			"/auth_error.html", mock.MatchedBy(func(bind map[string]interface{}) bool {
				return bind["_httpStatus"] == http.StatusBadRequest
			})).Return(nil).Once()
		auditLogger := handlersmocks.NewAuditLogger(t)
		auditLogger.On("Log", mock.Anything, audit.EventAuthCeremonyMismatch, mock.Anything).Once()

		h := buildAuthOTPGet(authOTPGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      store,
			userSessionManager: handlersmocks.NewUserSessionManager(t),
			database:           db,
			otpSecretGenerator: handlersmocks.NewOTPSecretGenerator(t),
			auditLogger:        auditLogger,
		})

		req := withSessionSettings(httptest.NewRequest(http.MethodGet, "/auth/otp?ceremony="+testCeremonyID, nil))
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)

		db.AssertNotCalled(t, "GetUserByID", mock.Anything, mock.Anything, mock.Anything)
	})
}
