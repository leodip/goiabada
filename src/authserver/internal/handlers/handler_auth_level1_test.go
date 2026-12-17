package handlers

import (
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestHandleAuthLevel1Get(t *testing.T) {
	t.Run("Error when getting GetAuthContext", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)

		auditLogger := handlersmocks.NewAuditLogger(t)
		handler := buildAuthLevel1Get(authLevel1GetDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			auditLogger:   auditLogger,
		})

		req, err := http.NewRequest("GET", "/auth/level1?ceremony="+testCeremonyID, nil)
		require.NoError(t, err)

		req = withSessionSettings(req)

		rr := httptest.NewRecorder()

		expectedError := &oauth.ErrorDetail{} // You may want to customize this error
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(nil, expectedError)

		pageRenderer.On("InternalServerError", rr, req, mock.MatchedBy(func(err error) bool {
			return errors.Is(err, expectedError)
		})).Return()

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
	})

	t.Run("Unexpected AuthState", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)

		auditLogger := handlersmocks.NewAuditLogger(t)
		handler := buildAuthLevel1Get(authLevel1GetDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			auditLogger:   auditLogger,
		})

		req, err := http.NewRequest("GET", "/auth/level1?ceremony="+testCeremonyID, nil)
		require.NoError(t, err)

		req = withSessionSettings(req)

		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
		})
		authContext.AuthState = ceremony.AuthStateReadyToIssueCode // This is an unexpected state
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		expectAuthStateMismatch(t, pageRenderer, rr, req)

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
	})

	t.Run("Successful flow", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)

		auditLogger := handlersmocks.NewAuditLogger(t)
		handler := buildAuthLevel1Get(authLevel1GetDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			auditLogger:   auditLogger,
		})

		req, err := http.NewRequest("GET", "/auth/level1?ceremony="+testCeremonyID, nil)
		require.NoError(t, err)

		req = withSessionSettings(req)

		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
		})
		authContext.AuthState = ceremony.AuthStateRequiresLevel1
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateLevel1Password
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/pwd?ceremony="+testCeremonyID, rr.Header().Get("Location"))

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
	})

	t.Run("Custom registry drives chosen state and path", func(t *testing.T) {
		reg, regErr := signinmethods.NewRegistry(
			signinmethods.Method{
				Protocol: signinmethods.Protocol{
					ID:          "passkey",
					FactorKinds: signinmethods.FactorPossession | signinmethods.FactorInherence,
					AMRValues:   []string{"hwk"},
				},
				Flow: signinmethods.Flow{
					AllowedLevels: signinmethods.Level1,
					Step:          signinmethods.Step{State: "level1_passkey", Path: "/auth/passkey"},
				},
			},
			signinmethods.Method{
				Protocol: signinmethods.Protocol{
					ID:          signinmethods.IDOTP,
					FactorKinds: signinmethods.FactorPossession,
					AMRValues:   []string{"otp"},
				},
				Flow: signinmethods.Flow{
					AllowedLevels: signinmethods.Level2,
					Held:          func(u *record.User) bool { return u != nil && u.OTPEnabled },
					Step:          signinmethods.Step{State: "level2_otp", Path: "/auth/otp"},
					SetupStep:     signinmethods.Step{State: "level2_otp", Path: "/auth/otp"},
				},
			},
		)
		require.NoError(t, regErr)

		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		handler := buildAuthLevel1Get(authLevel1GetDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			auditLogger:   auditLogger,
			registry:      reg,
		})

		req, err := http.NewRequest("GET", "/auth/level1?ceremony="+testCeremonyID, nil)
		require.NoError(t, err)
		req = withSettings(req, &record.Settings{
			SignInMethodsLevel1: `["passkey"]`,
			SignInMethodsLevel2: `["otp"]`,
		})
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{CeremonyID: testCeremonyID})
		authContext.AuthState = ceremony.AuthStateRequiresLevel1
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)
		ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthState("level1_passkey")
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/passkey?ceremony="+testCeremonyID, rr.Header().Get("Location"))
		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
	})

	t.Run("Empty level 1 registry answers 500 and saves nothing", func(t *testing.T) {
		reg, regErr := signinmethods.NewRegistryWithDefaults(signinmethods.LevelPolicy{})
		require.NoError(t, regErr)

		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		handler := buildAuthLevel1Get(authLevel1GetDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			auditLogger:   auditLogger,
			registry:      reg,
		})

		req, err := http.NewRequest("GET", "/auth/level1?ceremony="+testCeremonyID, nil)
		require.NoError(t, err)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{CeremonyID: testCeremonyID})
		authContext.AuthState = ceremony.AuthStateRequiresLevel1
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)
		pageRenderer.On("InternalServerError", rr, req, mock.Anything).Return()

		handler.ServeHTTP(rr, req)

		ceremonyStore.AssertNotCalled(t, "SaveAuthContext", mock.Anything, mock.Anything, mock.Anything)
		assert.Empty(t, rr.Header().Get("Location"))
		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
	})
}

func TestHandleAuthLevel1CompletedGet(t *testing.T) {
	t.Run("Error when getting GetAuthContext", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)

		auditLogger := handlersmocks.NewAuditLogger(t)
		handler := buildAuthLevel1CompletedGet(authLevel1CompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			auditLogger:        auditLogger,
		})

		req, err := http.NewRequest("GET", "/auth/level1/completed?ceremony="+testCeremonyID, nil)
		require.NoError(t, err)

		req = withSessionSettings(req)

		rr := httptest.NewRecorder()

		ceremonyStore.On("GetAuthContext", mock.Anything).Return(nil, assert.AnError)

		pageRenderer.On("InternalServerError", rr, req, mock.MatchedBy(func(err error) bool {
			return errors.Is(err, assert.AnError)
		})).Return()

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
	})

	t.Run("Unexpected AuthState", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)

		auditLogger := handlersmocks.NewAuditLogger(t)
		handler := buildAuthLevel1CompletedGet(authLevel1CompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			auditLogger:        auditLogger,
		})

		req, err := http.NewRequest("GET", "/auth/level1/completed?ceremony="+testCeremonyID, nil)
		require.NoError(t, err)

		req = withSessionSettings(req)

		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
		})
		authContext.AuthState = ceremony.AuthStateReadyToIssueCode
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		// 400 like the other ten gates. This one answered InternalServerError, a 500 with a
		// stack, until #436 routed it through requireAuthState (#248 part 1). The strict mock
		// refuses that call now, so a gate drifting back fails here.
		expectAuthStateMismatch(t, pageRenderer, rr, req)

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
	})

	t.Run("Successful flow, redirect to level2", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)

		auditLogger := handlersmocks.NewAuditLogger(t)
		handler := buildAuthLevel1CompletedGet(authLevel1CompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			auditLogger:        auditLogger,
		})

		req, err := http.NewRequest("GET", "/auth/level1/completed?ceremony="+testCeremonyID, nil)
		require.NoError(t, err)

		req = withSessionSettings(req)

		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateLevel1ExistingSession
		authContext.UserID = 1
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		sessionIdentifier := "test-session"
		ctx := reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier)
		req = req.WithContext(ctx)

		userSession := &record.UserSession{
			AuthMethods: "pwd otp",
			ID:          1,
			UserID:      1,
			ACRLevel:    record.ACRLevel1,
		}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(userSession, nil)
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{ID: 1, Enabled: true}, nil)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "test-client",
			DefaultACRLevel:  record.ACRLevel2Optional,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		userSessionManager.On("HasValidUserSession", userSession, testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, mock.AnythingOfType("*int64")).Return(true)

		ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateRequiresLevel2
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/level2?ceremony="+testCeremonyID, rr.Header().Get("Location"))

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
		database.AssertExpectations(t)
	})

	// The step-up rule refuses to judge a session level it does not know, and this hop answers 500
	// where prompt=none answers interaction_required: each caller decides (#437).
	t.Run("an unknown session level answers 500 and saves nothing", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)

		auditLogger := handlersmocks.NewAuditLogger(t)
		handler := buildAuthLevel1CompletedGet(authLevel1CompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			auditLogger:        auditLogger,
		})

		req, err := http.NewRequest("GET", "/auth/level1/completed?ceremony="+testCeremonyID, nil)
		require.NoError(t, err)
		req = withSessionSettings(req)
		req = req.WithContext(reqctx.WithSessionIdentifier(req.Context(), "test-session"))
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateLevel1ExistingSession
		authContext.UserID = 1
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		userSession := &record.UserSession{ID: 1, UserID: 1, ACRLevel: "urn:goiabada:pwd"}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "test-session").Return(userSession, nil)
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{ID: 1, Enabled: true}, nil)
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(
			&record.Client{ID: 1, ClientIdentifier: "test-client", DefaultACRLevel: record.ACRLevel1}, nil)
		userSessionManager.On("HasValidUserSession", userSession, testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, mock.AnythingOfType("*int64")).Return(true)
		pageRenderer.On("InternalServerError", rr, req, mock.MatchedBy(func(err error) bool {
			return strings.Contains(err.Error(), "invalid ACR level urn:goiabada:pwd")
		})).Once()

		handler.ServeHTTP(rr, req)

		ceremonyStore.AssertNotCalled(t, "SaveAuthContext", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("Successful flow, redirect to completed", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)

		auditLogger := handlersmocks.NewAuditLogger(t)
		handler := buildAuthLevel1CompletedGet(authLevel1CompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			auditLogger:        auditLogger,
		})

		req, err := http.NewRequest("GET", "/auth/level1/completed?ceremony="+testCeremonyID, nil)
		require.NoError(t, err)

		req = withSessionSettings(req)

		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateLevel1ExistingSession
		authContext.UserID = 1
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		sessionIdentifier := "test-session"
		ctx := reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier)
		req = req.WithContext(ctx)

		userSession := &record.UserSession{
			AuthMethods: "pwd otp",
			ID:          1,
			UserID:      1,
			ACRLevel:    record.ACRLevel1,
		}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(userSession, nil)
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{ID: 1, Enabled: true}, nil)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "test-client",
			DefaultACRLevel:  record.ACRLevel1,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		userSessionManager.On("HasValidUserSession", userSession, testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, mock.AnythingOfType("*int64")).Return(true)

		ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateAuthenticationCompleted
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/completed?ceremony="+testCeremonyID, rr.Header().Get("Location"))

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
		database.AssertExpectations(t)
	})

	t.Run("No session, auth completed", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)

		auditLogger := handlersmocks.NewAuditLogger(t)
		handler := buildAuthLevel1CompletedGet(authLevel1CompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			auditLogger:        auditLogger,
		})

		req, _ := http.NewRequest("GET", "/auth/level1/completed?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateLevel1Completed
		authContext.AuthMethods = "pwd"
		authContext.Level1AuthCompleted = true
		authContext.Level1VerifiedAt = recentPasswordVerifiedAt()
		authContext.UserID = 1
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{ID: 1, Enabled: true}, nil)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "test-client",
			DefaultACRLevel:  record.ACRLevel1,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateAuthenticationCompleted
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/completed?ceremony="+testCeremonyID, rr.Header().Get("Location"))

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
		database.AssertExpectations(t)
	})

	t.Run("Standalone multi-factor first method completes level 2 mandatory without step-up", func(t *testing.T) {
		reg, regErr := signinmethods.NewRegistry(
			signinmethods.Method{
				Protocol: signinmethods.Protocol{
					ID:                    "passkey",
					FactorKinds:           signinmethods.FactorPossession | signinmethods.FactorInherence,
					StandaloneMultiFactor: true,
					AMRValues:             []string{"hwk", "user"},
				},
				Flow: signinmethods.Flow{
					AllowedLevels: signinmethods.Level1,
					Step:          signinmethods.Step{State: "level1_passkey", Path: "/auth/passkey"},
				},
			},
			signinmethods.Method{
				Protocol: signinmethods.Protocol{
					ID:          signinmethods.IDOTP,
					FactorKinds: signinmethods.FactorPossession,
					AMRValues:   []string{"otp"},
				},
				Flow: signinmethods.Flow{
					AllowedLevels: signinmethods.Level2,
					Held:          func(u *record.User) bool { return u != nil && u.OTPEnabled },
					Step:          signinmethods.Step{State: "level2_otp", Path: "/auth/otp"},
					SetupStep:     signinmethods.Step{State: "level2_otp", Path: "/auth/otp"},
				},
			},
		)
		require.NoError(t, regErr)

		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		handler := buildAuthLevel1CompletedGet(authLevel1CompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			auditLogger:        auditLogger,
			registry:           reg,
		})

		req, _ := http.NewRequest("GET", "/auth/level1/completed?ceremony="+testCeremonyID, nil)
		req = withSettings(req, &record.Settings{
			SignInMethodsLevel1: `["passkey"]`,
			SignInMethodsLevel2: `["otp"]`,
		})
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateLevel1Completed
		authContext.Level1AuthCompleted = true
		authContext.Level1VerifiedAt = recentPasswordVerifiedAt()
		authContext.AuthMethods = "passkey"
		authContext.UserID = 1
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{ID: 1, Enabled: true}, nil)
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(&record.Client{
			ID:               1,
			ClientIdentifier: "test-client",
			DefaultACRLevel:  record.ACRLevel2Mandatory,
		}, nil)
		ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateAuthenticationCompleted
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/completed?ceremony="+testCeremonyID, rr.Header().Get("Location"))
		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
	})

	// The user's authenticator changed since this session last answered the level 2 question,
	// so the session's snapshot is behind the user's counter and a step-up is owed. Nothing is
	// written: NewDatabase(t) fails on an unregistered call, and the explicit AssertNotCalled
	// below says so in its own words, because that deletion is the whole of part 1.1 (#242).
	t.Run("OTP config generation has moved since the session answered", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)

		auditLogger := handlersmocks.NewAuditLogger(t)
		handler := buildAuthLevel1CompletedGet(authLevel1CompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			auditLogger:        auditLogger,
		})

		req, _ := http.NewRequest("GET", "/auth/level1/completed?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateLevel1ExistingSession
		authContext.UserID = 1
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		sessionIdentifier := "test-session"
		ctx := reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier)
		req = req.WithContext(ctx)

		// The session answered against generation 0 and the user has since moved to 1.
		userSession := &record.UserSession{
			AuthMethods:      "pwd otp",
			ID:               1,
			UserID:           1,
			ACRLevel:         record.ACRLevel2Optional,
			Level2Generation: 0,
		}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(userSession, nil)
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
			ID:               1,
			Enabled:          true,
			Level2Generation: 1,
		}, nil)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "test-client",
			DefaultACRLevel:  record.ACRLevel2Optional,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		userSessionManager.On("HasValidUserSession", userSession, testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, mock.AnythingOfType("*int64")).Return(true)

		ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateRequiresLevel2
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/level2?ceremony="+testCeremonyID, rr.Header().Get("Location"))

		// Part 1.1. The handler used to clear a boolean here and commit it, so a visitor who
		// closed the browser at the OTP form had already spent the re-prompt and the next
		// ceremony let them through on a password alone. Deciding to ask must write nothing:
		// the obligation is discharged at /auth/completed, once a ceremony has answered it.
		database.AssertNotCalled(t, "UpdateUserSession", mock.Anything, mock.Anything, mock.Anything)
		assert.EqualValues(t, 0, userSession.Level2Generation,
			"the session's snapshot must not move in memory either")

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
		database.AssertExpectations(t)
	})

	t.Run("ACR level transitions", func(t *testing.T) {
		tests := []struct {
			name             string
			sessionACRLevel  record.ACRLevel
			targetACRLevel   record.ACRLevel
			otpConfigChanged bool
			// userHasNoAuthenticator is a user who removed their authenticator, or had it removed,
			// after the session reached its level. Every other row's user has one.
			userHasNoAuthenticator bool
			expectedRedirect       string
		}{
			{
				name:             "ACRLevel1 to ACRLevel1",
				sessionACRLevel:  record.ACRLevel1,
				targetACRLevel:   record.ACRLevel1,
				expectedRedirect: "/auth/completed",
			},
			{
				name:             "ACRLevel1 to ACRLevel2Optional",
				sessionACRLevel:  record.ACRLevel1,
				targetACRLevel:   record.ACRLevel2Optional,
				expectedRedirect: "/auth/level2",
			},
			{
				name:             "ACRLevel1 to ACRLevel2Mandatory",
				sessionACRLevel:  record.ACRLevel1,
				targetACRLevel:   record.ACRLevel2Mandatory,
				expectedRedirect: "/auth/level2",
			},
			{
				name:             "ACRLevel2Optional to ACRLevel1",
				sessionACRLevel:  record.ACRLevel2Optional,
				targetACRLevel:   record.ACRLevel1,
				expectedRedirect: "/auth/completed",
			},
			{
				name:             "ACRLevel2Optional to ACRLevel2Optional (no change)",
				sessionACRLevel:  record.ACRLevel2Optional,
				targetACRLevel:   record.ACRLevel2Optional,
				expectedRedirect: "/auth/completed",
			},
			{
				name:             "ACRLevel2Optional to ACRLevel2Optional (otp config generation moved)",
				sessionACRLevel:  record.ACRLevel2Optional,
				targetACRLevel:   record.ACRLevel2Optional,
				otpConfigChanged: true,
				expectedRedirect: "/auth/level2",
			},
			{
				name:             "ACRLevel2Optional to ACRLevel2Mandatory",
				sessionACRLevel:  record.ACRLevel2Optional,
				targetACRLevel:   record.ACRLevel2Mandatory,
				expectedRedirect: "/auth/level2",
			},
			{
				name:             "ACRLevel2Mandatory to ACRLevel1",
				sessionACRLevel:  record.ACRLevel2Mandatory,
				targetACRLevel:   record.ACRLevel1,
				expectedRedirect: "/auth/completed",
			},
			{
				name:             "ACRLevel2Mandatory to ACRLevel2Optional",
				sessionACRLevel:  record.ACRLevel2Mandatory,
				targetACRLevel:   record.ACRLevel2Optional,
				expectedRedirect: "/auth/completed",
			},
			{
				name:             "ACRLevel2Mandatory to ACRLevel2Mandatory",
				sessionACRLevel:  record.ACRLevel2Mandatory,
				targetACRLevel:   record.ACRLevel2Mandatory,
				expectedRedirect: "/auth/completed",
			},
			{
				name:             "ACRLevel2Mandatory to ACRLevel2Mandatory (otp config generation moved)",
				sessionACRLevel:  record.ACRLevel2Mandatory,
				targetACRLevel:   record.ACRLevel2Mandatory,
				otpConfigChanged: true,
				expectedRedirect: "/auth/level2",
			},
			// The authenticator was removed, and a level 2 optional sign-in has answered the moved
			// generation since by skipping the code. Level 3 still asks the user to set one up.
			{
				name:                   "ACRLevel2Mandatory to ACRLevel2Mandatory (authenticator removed, generation answered)",
				sessionACRLevel:        record.ACRLevel2Mandatory,
				targetACRLevel:         record.ACRLevel2Mandatory,
				userHasNoAuthenticator: true,
				expectedRedirect:       "/auth/level2",
			},
			{
				name:                   "ACRLevel2Mandatory to ACRLevel2Optional (authenticator removed, generation answered)",
				sessionACRLevel:        record.ACRLevel2Mandatory,
				targetACRLevel:         record.ACRLevel2Optional,
				userHasNoAuthenticator: true,
				expectedRedirect:       "/auth/completed",
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				pageRenderer := handlersmocks.NewPageRenderer(t)
				ceremonyStore := handlersmocks.NewCeremonyStore(t)
				userSessionManager := handlersmocks.NewUserSessionManager(t)
				database := datamocks.NewDatabase(t)

				auditLogger := handlersmocks.NewAuditLogger(t)
				handler := buildAuthLevel1CompletedGet(authLevel1CompletedGetDeps{
					pageRenderer:       pageRenderer,
					ceremonyStore:      ceremonyStore,
					userSessionManager: userSessionManager,
					database:           database,
					auditLogger:        auditLogger,
				})

				req, _ := http.NewRequest("GET", "/auth/level1/completed?ceremony="+testCeremonyID, nil)
				req = withSessionSettings(req)
				rr := httptest.NewRecorder()

				// The SSO shortcut, the one ceremony that reuses the session's level: it verified
				// nothing itself. A ceremony that verified the password is decided without the
				// session, which the next test pins (#537).
				authContext := ceremony.NewAuthContext(ceremony.Request{
					CeremonyID: testCeremonyID,
					ClientID:   "test-client",
				})
				authContext.AuthState = ceremony.AuthStateLevel1ExistingSession
				authContext.UserID = 1
				ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

				sessionIdentifier := "test-session"
				ctx := reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier)
				req = req.WithContext(ctx)

				// A moved counter is the session's snapshot sitting behind the user's, which is what
				// the handler compares (#242).
				userGeneration := int64(0)
				if tt.otpConfigChanged {
					userGeneration = 1
				}
				userSession := &record.UserSession{
					AuthMethods:      "pwd otp",
					ID:               1,
					UserID:           1,
					ACRLevel:         tt.sessionACRLevel,
					Level2Generation: 0,
				}
				database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(userSession, nil)
				database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
					ID:               1,
					Enabled:          true,
					OTPEnabled:       !tt.userHasNoAuthenticator,
					Level2Generation: userGeneration,
				}, nil)

				client := &record.Client{
					ID:               1,
					ClientIdentifier: "test-client",
					DefaultACRLevel:  tt.targetACRLevel,
				}
				database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

				userSessionManager.On("HasValidUserSession", userSession, testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, mock.AnythingOfType("*int64")).Return(true)

				expectedAuthState := ceremony.AuthStateAuthenticationCompleted
				if tt.expectedRedirect == "/auth/level2" {
					expectedAuthState = ceremony.AuthStateRequiresLevel2
				}

				ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
					return ac.AuthState == expectedAuthState
				})).Return(nil)

				handler.ServeHTTP(rr, req)

				assert.Equal(t, http.StatusFound, rr.Code)
				assert.Equal(t, testBaseURL+tt.expectedRedirect+"?ceremony="+testCeremonyID, rr.Header().Get("Location"))

				// Every row, not only the moved ones: this handler writes nothing at all now,
				// which is what stops an abandoned ceremony spending its re-prompt (#242).
				database.AssertNotCalled(t, "UpdateUserSession", mock.Anything, mock.Anything, mock.Anything)

				pageRenderer.AssertExpectations(t)
				ceremonyStore.AssertExpectations(t)
				userSessionManager.AssertExpectations(t)
				database.AssertExpectations(t)
			})
		}
	})

	// A ceremony that verified the password itself is a new authentication: prompt=login over the
	// user's own valid session, an id_token_hint naming someone else, a restart. The session counts
	// for nothing towards its level, whatever level it reached and however recently, so it owes every
	// factor its target needs, exactly as a sign-in with no session does (OIDC Core 1.0 section
	// 3.1.2.3, #537). Until #537 the session's code counted, and the token said level 3 beside amr
	// ["pwd"]. The session is not even asked whether it is valid.
	t.Run("A ceremony that verified the password counts no session (#537)", func(t *testing.T) {
		levels := []record.ACRLevel{record.ACRLevel1, record.ACRLevel2Optional, record.ACRLevel2Mandatory}
		for _, targetACRLevel := range levels {
			expectedRedirect := "/auth/level2"
			expectedAuthState := ceremony.AuthStateRequiresLevel2
			if targetACRLevel == record.ACRLevel1 {
				expectedRedirect = "/auth/completed"
				expectedAuthState = ceremony.AuthStateAuthenticationCompleted
			}
			t.Run("target "+string(targetACRLevel), func(t *testing.T) {
				pageRenderer := handlersmocks.NewPageRenderer(t)
				ceremonyStore := handlersmocks.NewCeremonyStore(t)
				// No expectation: asking whether the session is valid fails the test.
				userSessionManager := handlersmocks.NewUserSessionManager(t)
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				handler := buildAuthLevel1CompletedGet(authLevel1CompletedGetDeps{
					pageRenderer:       pageRenderer,
					ceremonyStore:      ceremonyStore,
					userSessionManager: userSessionManager,
					database:           database,
					auditLogger:        auditLogger,
				})

				req, _ := http.NewRequest("GET", "/auth/level1/completed?ceremony="+testCeremonyID, nil)
				req = withSessionSettings(req)
				rr := httptest.NewRecorder()

				authContext := ceremony.NewAuthContext(ceremony.Request{
					CeremonyID: testCeremonyID,
					ClientID:   "test-client",
				})
				authContext.AuthState = ceremony.AuthStateLevel1Completed
				authContext.AuthMethods = "pwd"
				authContext.Level1AuthCompleted = true
				authContext.Level1VerifiedAt = recentPasswordVerifiedAt()
				authContext.UserID = 1
				ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)
				req = req.WithContext(reqctx.WithSessionIdentifier(req.Context(), "test-session"))

				// A session cookie is present in the browser, but a password-backed ceremony does
				// not even load or ask about it.
				database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).
					Return(&record.User{ID: 1, Enabled: true, OTPEnabled: true, Level2Generation: 3}, nil)
				database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
					Return(&record.Client{ID: 1, ClientIdentifier: "test-client", DefaultACRLevel: targetACRLevel}, nil)

				ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
					return ac.AuthState == expectedAuthState
				})).Return(nil)

				handler.ServeHTTP(rr, req)

				assert.Equal(t, http.StatusFound, rr.Code)
				assert.Equal(t, testBaseURL+expectedRedirect+"?ceremony="+testCeremonyID, rr.Header().Get("Location"))
				database.AssertNotCalled(t, "GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, mock.Anything)
				database.AssertNotCalled(t, "UpdateUserSession", mock.Anything, mock.Anything, mock.Anything)
			})
		}
	})
}

// Seam 2, delivery. An authorization error that /auth/authorize refused to hand a logged-out
// browser is carried across the login ceremony on the auth context and delivered here, once level 1
// credentials have been verified. That is what makes the deferral in #213 an answer to RFC 9700
// 4.11.2 rather than a way of dropping errors on the floor: the client still receives the error
// response OIDC Core 3.1.2.2 with 3.1.2.6 says it MUST receive, just later.
func TestHandleAuthLevel1CompletedGet_DeliversADeferredError(t *testing.T) {

	newParkedContext := func(state ceremony.AuthState, adjust ...func(*ceremony.Request)) *ceremony.AuthContext {
		req := ceremony.Request{
			CeremonyID:               testCeremonyID,
			ClientID:                 "test-client",
			RedirectURI:              "https://legit.example/cb",
			ResponseType:             "code",
			State:                    "abc123",
			DeferredErrorCode:        "invalid_scope",
			DeferredErrorDescription: "Invalid scope format: 'bogus'.",
		}
		for _, fn := range adjust {
			fn(&req)
		}
		ac := ceremony.NewAuthContext(req)
		ac.AuthState = state
		ac.Level1AuthCompleted = state == ceremony.AuthStateLevel1Completed
		if ac.Level1AuthCompleted {
			ac.AuthMethods = "pwd"
		}
		ac.Level1VerifiedAt = recentPasswordVerifiedAt()
		ac.UserID = 1
		return ac
	}

	// Both states the gate above admits. A parked error can only arrive on
	// AuthStateLevel1Completed today, because the existing-session shortcut is reached
	// only with a valid session and that request was answered at /auth/authorize, but the delivery
	// does not turn on which one it is once the sign-in's proof stands, so a later change to the
	// shortcut must not silently strand a parked error.
	for _, state := range []ceremony.AuthState{
		ceremony.AuthStateLevel1Completed,
		ceremony.AuthStateLevel1ExistingSession,
	} {
		t.Run("answers the client on "+string(state), func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			ceremonyStore := handlersmocks.NewCeremonyStore(t)
			userSessionManager := handlersmocks.NewUserSessionManager(t)
			database := datamocks.NewDatabase(t)

			auditLogger := handlersmocks.NewAuditLogger(t)
			handler := buildAuthLevel1CompletedGet(authLevel1CompletedGetDeps{
				pageRenderer:       pageRenderer,
				ceremonyStore:      ceremonyStore,
				userSessionManager: userSessionManager,
				database:           database,
				auditLogger:        auditLogger,
			})

			req := httptest.NewRequest("GET", "/auth/level1completed?ceremony="+testCeremonyID, nil)
			req = withSessionSettings(req)
			rr := httptest.NewRecorder()

			ceremonyStore.On("GetAuthContext", mock.Anything).Return(newParkedContext(state), nil)
			if state == ceremony.AuthStateLevel1ExistingSession {
				req = req.WithContext(reqctx.WithSessionIdentifier(req.Context(), "sess-1"))
				sess := &record.UserSession{ID: 1, SessionIdentifier: "sess-1", UserID: 1}
				database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "sess-1").Return(sess, nil)
				userSessionManager.On("HasValidUserSession", sess, testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, mock.Anything).Return(true)
			}
			database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{ID: 1, Enabled: true}, nil)

			// The clear goes first, and it has to reach the browser: ClearAuthContext persists the
			// deletion through a Set-Cookie on w, and the answer commits the response, so a clear
			// afterwards would leave the browser holding a context it could replay (#141).
			const clearedContextCookie = "cleared-auth-context"
			ceremonyStore.On("ClearAuthContext", rr, req, testCeremonyID).Run(func(args mock.Arguments) {
				args.Get(0).(http.ResponseWriter).Header().Set("Set-Cookie", clearedContextCookie)
			}).Return(nil)

			database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(
				&record.Client{ID: 1, ClientIdentifier: "test-client"}, nil)
			stubRegisteredRedirectURI(database, "https://legit.example/cb")

			handler.ServeHTTP(rr, req)

			assert.Equal(t, http.StatusFound, rr.Code)
			location := rr.Header().Get("Location")
			assert.Contains(t, location, "https://legit.example/cb?")
			assert.Contains(t, location, "error=invalid_scope")
			assert.Contains(t, location, "state=abc123")
			assert.Equal(t, clearedContextCookie, rr.Result().Header.Get("Set-Cookie"),
				"the auth context must be cleared before the client response is committed")

			pageRenderer.AssertExpectations(t)
			ceremonyStore.AssertExpectations(t)
			database.AssertExpectations(t)
		})
	}

	// The one context that carries a malformed max_age: /auth/authorize parked its refusal for an
	// anonymous browser. It is delivered before anything reads max_age or the session, which is why
	// RequestedMaxAge reading such a value as 0 is never what answers this ceremony (#243).
	t.Run("a parked max_age refusal is delivered without asking about a session", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)

		auditLogger := handlersmocks.NewAuditLogger(t)
		handler := buildAuthLevel1CompletedGet(authLevel1CompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			auditLogger:        auditLogger,
		})

		req := withSessionSettings(httptest.NewRequest("GET", "/auth/level1completed?ceremony="+testCeremonyID, nil))
		rr := httptest.NewRecorder()

		parked := newParkedContext(ceremony.AuthStateLevel1Completed, func(r *ceremony.Request) {
			r.MaxAge = "abc"
			r.DeferredErrorCode = "invalid_request"
			r.DeferredErrorDescription = "The max_age parameter must be a non-negative integer."
		})
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(parked, nil)
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{ID: 1, Enabled: true}, nil)
		ceremonyStore.On("ClearAuthContext", rr, req, testCeremonyID).Return(nil)
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(
			&record.Client{ID: 1, ClientIdentifier: "test-client"}, nil)
		stubRegisteredRedirectURI(database, "https://legit.example/cb")

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		location, err := url.Parse(rr.Header().Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, "legit.example", location.Host)
		assert.Equal(t, "invalid_request", location.Query().Get("error"))
		assert.Equal(t, parked.Request().DeferredErrorDescription, location.Query().Get("error_description"))
		userSessionManager.AssertNotCalled(t, "HasValidUserSession", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("a failing clear still answers the client, with server_error", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)

		auditLogger := handlersmocks.NewAuditLogger(t)
		handler := buildAuthLevel1CompletedGet(authLevel1CompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			auditLogger:        auditLogger,
		})

		req := httptest.NewRequest("GET", "/auth/level1completed?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		ceremonyStore.On("GetAuthContext", mock.Anything).Return(
			newParkedContext(ceremony.AuthStateLevel1Completed), nil)
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{ID: 1, Enabled: true}, nil)
		ceremonyStore.On("ClearAuthContext", rr, req, testCeremonyID).Return(assert.AnError)
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(
			&record.Client{ID: 1, ClientIdentifier: "test-client"}, nil)
		stubRegisteredRedirectURI(database, "https://legit.example/cb")

		handler.ServeHTTP(rr, req)

		// The client's redirect URI was validated upstream, so it is owed an error response even
		// when this server cannot tidy up after itself, and RFC 6749 4.1.2.1 mints server_error for
		// exactly this condition (#141). This delivery point gets that behaviour by going through
		// answerClientAfterStepClear rather than by re-implementing it from memory, which is the whole
		// reason that helper was extracted.
		location := rr.Header().Get("Location")
		assert.Contains(t, location, "error=server_error")
		assert.NotContains(t, location, "invalid_scope")

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
	})

	t.Run("an unusable form_post template answers 500", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)

		// Deliberately malformed, an unclosed action, so template.ParseFS fails. form_post is the
		// only response mode whose arm can fail after the redirect URI has been validated, and it
		// is also what proves templateFS is genuinely wired through to this handler: with nil
		// passed here instead, this case would 500 for the wrong reason and the parameter could be
		// removed without a test noticing.
		templateFS := fstest.MapFS{
			"form_post.html": {Data: []byte(`<form action="{{ .redirectURI`)},
		}
		auditLogger := handlersmocks.NewAuditLogger(t)
		handler := buildAuthLevel1CompletedGet(authLevel1CompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			templateFS:         templateFS,
			auditLogger:        auditLogger,
		})

		req := httptest.NewRequest("GET", "/auth/level1completed?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		authContext := newParkedContext(ceremony.AuthStateLevel1Completed, func(r *ceremony.Request) {
			r.ResponseMode = "form_post"
		})
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{ID: 1, Enabled: true}, nil)
		ceremonyStore.On("ClearAuthContext", rr, req, testCeremonyID).Return(nil)
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(
			&record.Client{ID: 1, ClientIdentifier: "test-client"}, nil)
		stubRegisteredRedirectURI(database, "https://legit.example/cb")
		pageRenderer.On("InternalServerError", rr, req, mock.MatchedBy(func(err error) bool {
			return strings.Contains(err.Error(), "unable to parse template")
		})).Return()

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
	})

	t.Run("a self-registered client gets the refusal page, not the redirect", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)

		auditLogger := handlersmocks.NewAuditLogger(t)
		handler := buildAuthLevel1CompletedGet(authLevel1CompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			auditLogger:        auditLogger,
		})

		req := httptest.NewRequest("GET", "/auth/level1completed?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		ceremonyStore.On("GetAuthContext", mock.Anything).Return(
			newParkedContext(ceremony.AuthStateLevel1Completed), nil)
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{ID: 1, Enabled: true}, nil)
		ceremonyStore.On("ClearAuthContext", rr, req, testCeremonyID).Return(nil)
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(
			&record.Client{ID: 1, ClientIdentifier: "test-client", CreatedViaDCR: true}, nil)
		pageRenderer.On("RenderTemplate", rr, req, "/layouts/no_menu_layout.html",
			"/auth_redirect_blocked.html", mock.Anything).Return(nil)

		handler.ServeHTTP(rr, req)

		// Unreachable in practice, because /auth/authorize renders the interstitial for this client
		// without deferring anything (decision 8). It is asserted because the delivery point loads
		// the client's provenance for itself, so the guard has to hold here too or a future change
		// to that routing would turn this into an open redirect (#108).
		assert.Empty(t, rr.Header().Get("Location"))

		pageRenderer.AssertExpectations(t)
	})

	t.Run("no parked error leaves today's step-up decision alone", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)

		auditLogger := handlersmocks.NewAuditLogger(t)
		handler := buildAuthLevel1CompletedGet(authLevel1CompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			auditLogger:        auditLogger,
		})

		req := httptest.NewRequest("GET", "/auth/level1completed?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		req = req.WithContext(reqctx.WithSessionIdentifier(req.Context(), "sess-1"))
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateLevel1Completed
		authContext.AuthMethods = "pwd"
		authContext.Level1AuthCompleted = true
		authContext.Level1VerifiedAt = recentPasswordVerifiedAt()
		authContext.UserID = 1
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{ID: 1, Enabled: true}, nil)
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(
			&record.Client{ID: 1, ClientIdentifier: "test-client", DefaultACRLevel: record.ACRLevel1}, nil)
		ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateAuthenticationCompleted
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		// The sentinel is DeferredErrorCode != "", so a context written by an older binary, where
		// the field is absent and unmarshals to "", reads as "no parked error" and this handler
		// behaves exactly as it did before #213.
		assert.Equal(t, testBaseURL+"/auth/completed?ceremony="+testCeremonyID, rr.Header().Get("Location"))

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
	})
}

// Each read /auth/level1completed makes before its decision answers 500 when it fails, carrying the
// read's own error, and stops there: no later read, no save, no redirect. The reads come in order:
// the session, the user, then the client.
func TestHandleAuthLevel1CompletedGet_AFailedReadAnswers500AndSavesNothing(t *testing.T) {
	readFailure := errors.New("read failed")
	session := &record.UserSession{ID: 7, SessionIdentifier: "sess-1", UserID: 1}

	for _, tc := range []struct {
		name    string
		arm     func(database *datamocks.Database, userSessionManager *handlersmocks.UserSessionManager)
		wantErr func(err error) bool
		notRead func(t *testing.T, database *datamocks.Database, userSessionManager *handlersmocks.UserSessionManager)
	}{
		{
			name: "the session",
			arm: func(database *datamocks.Database, _ *handlersmocks.UserSessionManager) {
				database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), "sess-1").Return(nil, readFailure).Once()
			},
			wantErr: func(err error) bool { return errors.Is(err, readFailure) },
			notRead: func(t *testing.T, database *datamocks.Database, userSessionManager *handlersmocks.UserSessionManager) {
				userSessionManager.AssertNotCalled(t, "HasValidUserSession", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
				database.AssertNotCalled(t, "GetUserByID", mock.Anything, mock.Anything, mock.Anything)
				database.AssertNotCalled(t, "GetClientByClientIdentifier", mock.Anything, mock.Anything, mock.Anything)
			},
		},
		{
			name: "the user",
			arm: func(database *datamocks.Database, userSessionManager *handlersmocks.UserSessionManager) {
				database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), "sess-1").Return(session, nil).Once()
				userSessionManager.On("HasValidUserSession", session, testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, mock.Anything).Return(true).Once()
				database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(1)).Return(nil, readFailure).Once()
			},
			wantErr: func(err error) bool { return errors.Is(err, readFailure) },
			notRead: func(t *testing.T, database *datamocks.Database, _ *handlersmocks.UserSessionManager) {
				database.AssertNotCalled(t, "GetClientByClientIdentifier", mock.Anything, mock.Anything, mock.Anything)
			},
		},
		{
			name: "a user not found",
			arm: func(database *datamocks.Database, userSessionManager *handlersmocks.UserSessionManager) {
				database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), "sess-1").Return(session, nil).Once()
				userSessionManager.On("HasValidUserSession", session, testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, mock.Anything).Return(true).Once()
				database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(1)).Return(nil, nil).Once()
			},
			wantErr: func(err error) bool { return err.Error() == "user not found" },
			notRead: func(t *testing.T, database *datamocks.Database, _ *handlersmocks.UserSessionManager) {
				database.AssertNotCalled(t, "GetClientByClientIdentifier", mock.Anything, mock.Anything, mock.Anything)
			},
		},
		{
			name: "the client",
			arm: func(database *datamocks.Database, userSessionManager *handlersmocks.UserSessionManager) {
				database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), "sess-1").Return(session, nil).Once()
				userSessionManager.On("HasValidUserSession", session, testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, mock.Anything).Return(true).Once()
				database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(1)).Return(&record.User{ID: 1, Enabled: true}, nil).Once()
				database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), "test-client").Return(nil, readFailure).Once()
			},
			wantErr: func(err error) bool { return errors.Is(err, readFailure) },
			notRead: func(t *testing.T, _ *datamocks.Database, _ *handlersmocks.UserSessionManager) {},
		},
		{
			name: "a client not found",
			arm: func(database *datamocks.Database, userSessionManager *handlersmocks.UserSessionManager) {
				database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), "sess-1").Return(session, nil).Once()
				userSessionManager.On("HasValidUserSession", session, testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, mock.Anything).Return(true).Once()
				database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(1)).Return(&record.User{ID: 1, Enabled: true}, nil).Once()
				database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), "test-client").Return(nil, nil).Once()
			},
			wantErr: func(err error) bool { return err.Error() == "client not found" },
			notRead: func(t *testing.T, _ *datamocks.Database, _ *handlersmocks.UserSessionManager) {},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			ceremonyStore := handlersmocks.NewCeremonyStore(t)
			userSessionManager := handlersmocks.NewUserSessionManager(t)
			database := datamocks.NewDatabase(t)
			handler := buildAuthLevel1CompletedGet(authLevel1CompletedGetDeps{
				pageRenderer:       pageRenderer,
				ceremonyStore:      ceremonyStore,
				userSessionManager: userSessionManager,
				database:           database,
				auditLogger:        handlersmocks.NewAuditLogger(t),
			})

			req := withSessionSettings(httptest.NewRequest(http.MethodGet, "/auth/level1completed?ceremony="+testCeremonyID, nil))
			req = req.WithContext(reqctx.WithSessionIdentifier(req.Context(), "sess-1"))
			rr := httptest.NewRecorder()
			authContext := ceremony.NewAuthContext(ceremony.Request{
				CeremonyID: testCeremonyID,
				ClientID:   "test-client",
			})
			authContext.AuthState = ceremony.AuthStateLevel1ExistingSession
			authContext.UserID = 1
			ceremonyStore.On("GetAuthContext", req).Return(authContext, nil)
			tc.arm(database, userSessionManager)
			pageRenderer.On("InternalServerError", rr, req, mock.MatchedBy(tc.wantErr)).Return().Once()

			handler.ServeHTTP(rr, req)

			pageRenderer.AssertExpectations(t)
			database.AssertExpectations(t)
			userSessionManager.AssertExpectations(t)
			tc.notRead(t, database, userSessionManager)
			ceremonyStore.AssertNotCalled(t, "SaveAuthContext", mock.Anything, mock.Anything, mock.Anything)
			assert.Empty(t, rr.Header().Get("Location"))
		})
	}
}
