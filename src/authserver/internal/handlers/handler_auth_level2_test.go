package handlers

import (
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/handlers/mocks"
)

func TestHandleAuthLevel2Get(t *testing.T) {
	t.Run("Error when getting GetAuthContext", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)

		auditLogger := handlersmocks.NewAuditLogger(t)
		handler := buildAuthLevel2Get(authLevel2GetDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		req, _ := http.NewRequest("GET", "/auth/level2?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		expectedError := &oauth.ErrorDetail{}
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
		database := datamocks.NewDatabase(t)

		auditLogger := handlersmocks.NewAuditLogger(t)
		handler := buildAuthLevel2Get(authLevel2GetDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		req, _ := http.NewRequest("GET", "/auth/level2?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
		})
		authContext.AuthState = ceremony.AuthStateReadyToIssueCode
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		expectAuthStateMismatch(t, pageRenderer, rr, req)

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
	})

	t.Run("Client not found", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)

		auditLogger := handlersmocks.NewAuditLogger(t)
		handler := buildAuthLevel2Get(authLevel2GetDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		req, _ := http.NewRequest("GET", "/auth/level2?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateRequiresLevel2
		authContext.UserID = 1
		authContext.AuthMethods = "pwd"
		authContext.Level1AuthCompleted = true
		authContext.Level1VerifiedAt = recentPasswordVerifiedAt()
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
			ID:      1,
			Enabled: true,
		}, nil)
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(nil, nil)

		pageRenderer.On("InternalServerError", rr, req, mock.MatchedBy(func(err error) bool {
			return err.Error() == "client not found"
		})).Return()

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
	})

	t.Run("ACRLevel2Optional with OTP enabled", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)

		auditLogger := handlersmocks.NewAuditLogger(t)
		handler := buildAuthLevel2Get(authLevel2GetDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		req, _ := http.NewRequest("GET", "/auth/level2?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateRequiresLevel2
		authContext.UserID = 1
		authContext.AuthMethods = "pwd"
		authContext.Level1AuthCompleted = true
		authContext.Level1VerifiedAt = recentPasswordVerifiedAt()
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "test-client",
			DefaultACRLevel:  record.ACRLevel2Optional,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		user := &record.User{
			ID:               1,
			Enabled:          true,
			OTPEnabled:       true,
			Level2Generation: 4,
		}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateLevel2OTP &&
				ac.Level2Generation != nil && *ac.Level2Generation == 4
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/otp?ceremony="+testCeremonyID, rr.Header().Get("Location"))

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
	})

	t.Run("ACRLevel2Optional with locked-out OTP still selects OTP", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		handler := buildAuthLevel2Get(authLevel2GetDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		req, _ := http.NewRequest("GET", "/auth/level2?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateRequiresLevel2
		authContext.UserID = 1
		authContext.AuthMethods = "pwd"
		authContext.Level1AuthCompleted = true
		authContext.Level1VerifiedAt = recentPasswordVerifiedAt()
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(&record.Client{
			ID:               1,
			ClientIdentifier: "test-client",
			DefaultACRLevel:  record.ACRLevel2Optional,
		}, nil)
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
			ID:                     1,
			Enabled:                true,
			OTPEnabled:             true,
			OTPConsecutiveFailures: record.OTPConsecutiveFailureLimit,
			Level2Generation:       4,
		}, nil)
		ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateLevel2OTP &&
				ac.Level2Generation != nil && *ac.Level2Generation == 4
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/otp?ceremony="+testCeremonyID, rr.Header().Get("Location"))
		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
	})

	t.Run("Custom registry drives held level 2 selection and mandatory setup", func(t *testing.T) {
		reg, regErr := signinmethods.NewRegistry(
			signinmethods.Method{
				Protocol: signinmethods.Protocol{
					ID:          signinmethods.IDPassword,
					FactorKinds: signinmethods.FactorKnowledge,
					AMRValues:   []string{"pwd"},
				},
				Flow: signinmethods.Flow{
					AllowedLevels: signinmethods.Level1,
					Step:          signinmethods.Step{State: "level1_password", Path: "/auth/pwd"},
				},
			},
			signinmethods.Method{
				Protocol: signinmethods.Protocol{
					ID:          "webauthn",
					FactorKinds: signinmethods.FactorPossession,
					AMRValues:   []string{"hwk"},
				},
				Flow: signinmethods.Flow{
					AllowedLevels:      signinmethods.Level2,
					RequiresEnrollment: true,
					Held:               func(u *record.User) bool { return u != nil && u.Username == "has-key" },
					Step:               signinmethods.Step{State: "level2_webauthn", Path: "/auth/webauthn"},
					SetupStep:          signinmethods.Step{State: "level2_webauthn_setup", Path: "/auth/webauthn/setup"},
				},
			},
		)
		require.NoError(t, regErr)

		for _, tc := range []struct {
			name      string
			target    record.ACRLevel
			username  string
			wantState ceremony.AuthState
			wantPath  string
		}{
			{"held optional selects verify step", record.ACRLevel2Optional, "has-key", "level2_webauthn", "/auth/webauthn"},
			{"unheld mandatory selects setup step", record.ACRLevel2Mandatory, "", "level2_webauthn_setup", "/auth/webauthn/setup"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				pageRenderer := handlersmocks.NewPageRenderer(t)
				ceremonyStore := handlersmocks.NewCeremonyStore(t)
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				handler := buildAuthLevel2Get(authLevel2GetDeps{
					pageRenderer:  pageRenderer,
					ceremonyStore: ceremonyStore,
					database:      database,
					auditLogger:   auditLogger,
					registry:      reg,
				})

				req, _ := http.NewRequest("GET", "/auth/level2?ceremony="+testCeremonyID, nil)
				req = withSettings(req, &record.Settings{
					SignInMethodsLevel1: `["pwd"]`,
					SignInMethodsLevel2: `["webauthn"]`,
				})
				rr := httptest.NewRecorder()

				authContext := ceremony.NewAuthContext(ceremony.Request{
					CeremonyID: testCeremonyID,
					ClientID:   "test-client",
				})
				authContext.AuthState = ceremony.AuthStateRequiresLevel2
				authContext.UserID = 1
				authContext.AuthMethods = "pwd"
				authContext.Level1AuthCompleted = true
				authContext.Level1VerifiedAt = recentPasswordVerifiedAt()
				ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)
				database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(&record.Client{
					ID:               1,
					ClientIdentifier: "test-client",
					DefaultACRLevel:  tc.target,
				}, nil)
				database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
					ID:               1,
					Enabled:          true,
					Username:         tc.username,
					Level2Generation: 2,
				}, nil)
				ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
					return ac.AuthState == tc.wantState &&
						ac.Level2Generation != nil && *ac.Level2Generation == 2
				})).Return(nil)

				handler.ServeHTTP(rr, req)

				assert.Equal(t, http.StatusFound, rr.Code)
				assert.Equal(t, testBaseURL+tc.wantPath+"?ceremony="+testCeremonyID, rr.Header().Get("Location"))
				pageRenderer.AssertExpectations(t)
				ceremonyStore.AssertExpectations(t)
				database.AssertExpectations(t)
			})
		}
	})

	t.Run("ACRLevel2Optional with OTP disabled", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)

		auditLogger := handlersmocks.NewAuditLogger(t)
		handler := buildAuthLevel2Get(authLevel2GetDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		req, _ := http.NewRequest("GET", "/auth/level2?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateRequiresLevel2
		authContext.UserID = 1
		authContext.AuthMethods = "pwd"
		authContext.Level1AuthCompleted = true
		authContext.Level1VerifiedAt = recentPasswordVerifiedAt()
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "test-client",
			DefaultACRLevel:  record.ACRLevel2Optional,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		user := &record.User{
			ID:               1,
			Enabled:          true,
			OTPEnabled:       false,
			Level2Generation: 4,
		}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		// **The skip arm captures too**, and that is the case worth pinning: a user who has
		// removed their authenticator answers the level 2 question by having nothing to
		// answer with, so this ceremony must discharge the obligation. Without the capture
		// here every session of such a user stays permanently behind and prompt=none
		// answers interaction_required for the rest of each session's life (#242 decision 3).
		ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateAuthenticationCompleted &&
				ac.Level2Generation != nil && *ac.Level2Generation == 4
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/completed?ceremony="+testCeremonyID, rr.Header().Get("Location"))

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
	})

	t.Run("ACRLevel2Mandatory", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)

		auditLogger := handlersmocks.NewAuditLogger(t)
		handler := buildAuthLevel2Get(authLevel2GetDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		req, _ := http.NewRequest("GET", "/auth/level2?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateRequiresLevel2
		authContext.UserID = 1
		authContext.AuthMethods = "pwd"
		authContext.Level1AuthCompleted = true
		authContext.Level1VerifiedAt = recentPasswordVerifiedAt()
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "test-client",
			DefaultACRLevel:  record.ACRLevel2Mandatory,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		user := &record.User{
			ID:               1,
			Enabled:          true,
			Level2Generation: 4,
		}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateLevel2OTP &&
				ac.Level2Generation != nil && *ac.Level2Generation == 4
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/otp?ceremony="+testCeremonyID, rr.Header().Get("Location"))

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
	})

	// Part 4. GetUserByID answers (nil, nil) for a row that is not there, so a user deleted
	// mid-ceremony used to reach `if user.OTPEnabled` and panic with a nil pointer
	// dereference, logged at status 0 (#203) because the panic escapes before the status is
	// written. Every sibling ceremony handler already checks this; this one did not, and
	// "every handler except one" is the kind of gap that regresses (#242 decision 5).
	t.Run("User not found", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)

		auditLogger := handlersmocks.NewAuditLogger(t)
		handler := buildAuthLevel2Get(authLevel2GetDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		req, _ := http.NewRequest("GET", "/auth/level2?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateRequiresLevel2
		authContext.UserID = 1
		authContext.AuthMethods = "pwd"
		authContext.Level1AuthCompleted = true
		authContext.Level1VerifiedAt = recentPasswordVerifiedAt()
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(nil, nil)

		pageRenderer.On("InternalServerError", rr, req, mock.MatchedBy(func(err error) bool {
			return err.Error() == "user not found"
		})).Return()

		handler.ServeHTTP(rr, req)

		// Nothing is saved and nothing is redirected: the ceremony stops here. NewCeremonyStore(t)
		// fails on an unregistered SaveAuthContext, and this says so in its own words.
		ceremonyStore.AssertNotCalled(t, "SaveAuthContext", mock.Anything, mock.Anything, mock.Anything)
		assert.Empty(t, rr.Header().Get("Location"))

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
	})

	t.Run("Invalid ACRLevel", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)

		auditLogger := handlersmocks.NewAuditLogger(t)
		handler := buildAuthLevel2Get(authLevel2GetDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		req, _ := http.NewRequest("GET", "/auth/level2?ceremony="+testCeremonyID, nil)
		req = withSessionSettings(req)
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateRequiresLevel2
		authContext.UserID = 1
		authContext.AuthMethods = "pwd"
		authContext.Level1AuthCompleted = true
		authContext.Level1VerifiedAt = recentPasswordVerifiedAt()
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "test-client",
			DefaultACRLevel:  record.ACRLevel1,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		user := &record.User{
			ID:      1,
			Enabled: true,
		}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		pageRenderer.On("InternalServerError", rr, req, mock.MatchedBy(func(err error) bool {
			return err.Error() == "invalid targetAcrLevel: urn:goiabada:level1"
		})).Return()

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
	})
}

// A failed read of the user or of the client answers 500 carrying the read's own error, and the
// ceremony is not saved: the client is not read after a failed user read, and nothing is redirected.
func TestHandleAuthLevel2Get_AFailedReadAnswers500AndSavesNothing(t *testing.T) {
	readFailure := errors.New("read failed")

	for _, tc := range []struct {
		name string
		arm  func(database *datamocks.Database)
	}{
		{"the user", func(database *datamocks.Database) {
			database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(1)).Return(nil, readFailure).Once()
		}},
		{"the client", func(database *datamocks.Database) {
			database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(1)).Return(
				&record.User{ID: 1, Enabled: true}, nil).Once()
			database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), "test-client").Return(nil, readFailure).Once()
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			ceremonyStore := handlersmocks.NewCeremonyStore(t)
			database := datamocks.NewDatabase(t)
			handler := buildAuthLevel2Get(authLevel2GetDeps{
				pageRenderer:  pageRenderer,
				ceremonyStore: ceremonyStore,
				database:      database,
				auditLogger:   handlersmocks.NewAuditLogger(t),
			})

			req := withSessionSettings(httptest.NewRequest(http.MethodGet, "/auth/level2?ceremony="+testCeremonyID, nil))
			rr := httptest.NewRecorder()
			authContext := ceremony.NewAuthContext(ceremony.Request{
				CeremonyID: testCeremonyID,
				ClientID:   "test-client",
			})
			authContext.AuthState = ceremony.AuthStateRequiresLevel2
			authContext.UserID = 1
			authContext.AuthMethods = "pwd"
			authContext.Level1AuthCompleted = true
			authContext.Level1VerifiedAt = recentPasswordVerifiedAt()
			ceremonyStore.On("GetAuthContext", req).Return(authContext, nil)
			tc.arm(database)
			pageRenderer.On("InternalServerError", rr, req, mock.MatchedBy(func(err error) bool {
				return errors.Is(err, readFailure)
			})).Return().Once()

			handler.ServeHTTP(rr, req)

			pageRenderer.AssertExpectations(t)
			database.AssertExpectations(t)
			ceremonyStore.AssertNotCalled(t, "SaveAuthContext", mock.Anything, mock.Anything, mock.Anything)
			assert.Nil(t, authContext.Level2Generation, "no generation is captured from a user never read")
			assert.Empty(t, rr.Header().Get("Location"))
		})
	}
}

// When an SSO ceremony adopted a marked session before the user removed their authenticator, and
// /auth/level2 then skips OTP for an optional target because the user has no authenticator now,
// the ceremony must strip remembered_browser so the marker never lingers into completion/issuance.
func TestHandleAuthLevel2Get_UnenrolledOptionalSkipStripsRememberedBrowserMarker(t *testing.T) {
	pageRenderer := handlersmocks.NewPageRenderer(t)
	ceremonyStore := handlersmocks.NewCeremonyStore(t)
	database := datamocks.NewDatabase(t)
	userSessionManager := handlersmocks.NewUserSessionManager(t)
	handler := buildAuthLevel2Get(authLevel2GetDeps{
		pageRenderer:       pageRenderer,
		ceremonyStore:      ceremonyStore,
		database:           database,
		userSessionManager: userSessionManager,
		auditLogger:        handlersmocks.NewAuditLogger(t),
	})

	sess := &record.UserSession{
		ID:                  15,
		SessionIdentifier:   "lowered-sess",
		UserID:              1,
		ACRLevel:            record.ACRLevel2Optional,
		AuthMethods:         "pwd",
		AuthStateGeneration: 3,
		Level2Generation:    1,
	}
	authContext := ceremony.NewAuthContext(ceremony.Request{
		CeremonyID:     testCeremonyID,
		ClientID:       "test-client",
		TargetACRLevel: record.ACRLevel2Optional.String(),
	})
	authContext.UserID = 1
	authContext.AuthMethods = "pwd remembered_browser"
	authContext.AuthStateGeneration = 3
	authContext.AuthState = ceremony.AuthStateRequiresLevel2

	req := withSessionSettings(httptest.NewRequest(http.MethodGet, "/auth/level2?ceremony="+testCeremonyID, nil))
	req = req.WithContext(reqctx.WithSessionIdentifier(req.Context(), "lowered-sess"))
	rr := httptest.NewRecorder()

	ceremonyStore.On("GetAuthContext", req).Return(authContext, nil).Once()
	database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), "lowered-sess").Return(sess, nil).Once()
	userSessionManager.On("HasValidUserSession", sess, mock.Anything, mock.Anything, (*int64)(nil)).Return(true).Once()
	database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(1)).Return(&record.User{
		ID:                  1,
		Enabled:             true,
		OTPEnabled:          false,
		AuthStateGeneration: 3,
		Level2Generation:    2,
	}, nil).Once()
	database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), "test-client").Return(&record.Client{
		ClientIdentifier: "test-client",
		DefaultACRLevel:  record.ACRLevel2Optional,
	}, nil).Once()
	ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
		return ac.AuthState == ceremony.AuthStateAuthenticationCompleted &&
			ac.AuthMethods == "pwd" &&
			ac.Level2Generation != nil && *ac.Level2Generation == 2
	})).Return(nil).Once()

	handler.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Contains(t, rr.Header().Get("Location"), "/auth/completed")
	ceremonyStore.AssertExpectations(t)
}

func TestHandleAuthLevel2_ChoicesSetupPickerAndRefusals(t *testing.T) {
	pwd, ok := signinmethods.Default().Method(signinmethods.IDPassword)
	require.True(t, ok)
	otp, ok := signinmethods.Default().Method(signinmethods.IDOTP)
	require.True(t, ok)
	recoveryCode, ok := signinmethods.Default().Method(signinmethods.IDRecoveryCode)
	require.True(t, ok)
	securityKey := signinmethods.Method{
		Protocol: signinmethods.Protocol{
			ID:          "security_key",
			FactorKinds: signinmethods.FactorPossession,
			AMRValues:   []string{"hwk"},
		},
		Flow: signinmethods.Flow{
			ChoiceLabel:        "auth.otp.method",
			AllowedLevels:      signinmethods.Level2,
			RequiresEnrollment: true,
			Held:               func(u *record.User) bool { return u != nil && u.EmailVerified },
			Step:               signinmethods.Step{State: "level2_key", Path: "/auth/key"},
			SetupStep:          signinmethods.Step{State: "level2_key_setup", Path: "/auth/key/setup"},
		},
	}
	reg, err := signinmethods.NewRegistry(pwd, securityKey, otp, recoveryCode)
	require.NoError(t, err)

	settings := &record.Settings{
		SignInMethodsLevel1: `["pwd"]`,
		SignInMethodsLevel2: `["security_key","otp"]`,
	}

	newAuthContext := func(state ceremony.AuthState) *ceremony.AuthContext {
		ac := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		ac.AuthState = state
		ac.UserID = 1
		ac.AuthMethods = "pwd"
		ac.Level1AuthCompleted = true
		ac.Level1VerifiedAt = recentPasswordVerifiedAt()
		return ac
	}

	for _, tc := range []struct {
		name    string
		methods []string
	}{
		{"empty body method ignores query parameter", nil},
		{"duplicate body method", []string{signinmethods.IDRecoveryCode, signinmethods.IDOTP}},
		{"unknown method", []string{"unknown"}},
		{"ineligible method", []string{"security_key"}},
	} {
		t.Run("POST refusal/"+tc.name, func(t *testing.T) {
			ceremonyStore := handlersmocks.NewCeremonyStore(t)
			database := datamocks.NewDatabase(t)
			handler := buildAuthLevel2Get(authLevel2GetDeps{
				pageRenderer:  stateMismatchPageRenderer(),
				ceremonyStore: ceremonyStore,
				database:      database,
				auditLogger:   handlersmocks.NewAuditLogger(t),
				registry:      reg,
			})

			form := url.Values{ceremony.IDField: {testCeremonyID}}
			if tc.methods != nil {
				form["method"] = tc.methods
			}
			req := httptest.NewRequest(http.MethodPost, "/auth/level2?method=recovery_code", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req = withSettings(req, settings)
			rr := httptest.NewRecorder()

			authContext := newAuthContext(ceremony.AuthStateLevel2OTP)
			ceremonyStore.On("GetAuthContext", req).Return(authContext, nil).Once()
			database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(1)).Return(&record.User{
				ID:               1,
				Enabled:          true,
				OTPEnabled:       true,
				EmailVerified:    false,
				Level2Generation: 4,
			}, nil).Once()
			database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), "test-client").Return(&record.Client{
				ID:               1,
				ClientIdentifier: "test-client",
				DefaultACRLevel:  record.ACRLevel2Mandatory,
			}, nil).Once()

			handler.ServeHTTP(rr, req)

			assert.Equal(t, http.StatusBadRequest, rr.Code)
			body := rr.Body.String()
			assert.Contains(t, body, i18n.T(req.Context(), "auth_error.state_mismatch.title"))
			assert.Contains(t, body, i18n.T(req.Context(), "auth_error.state_mismatch.message"))
			assert.Equal(t, ceremony.AuthStateLevel2OTP, authContext.AuthState)
			assert.Empty(t, rr.Header().Get("Location"))
			ceremonyStore.AssertNotCalled(t, "SaveAuthContext", mock.Anything, mock.Anything, mock.Anything)
			database.AssertNotCalled(t, "CountUnusedUserRecoveryCodes", mock.Anything, mock.Anything, mock.Anything)
			ceremonyStore.AssertExpectations(t)
			database.AssertExpectations(t)
		})
	}

	t.Run("GET renders setup picker in configured order for unenrolled mandatory user", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		handler := buildAuthLevel2Get(authLevel2GetDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   handlersmocks.NewAuditLogger(t),
			registry:      reg,
		})

		req := withSettings(httptest.NewRequest(http.MethodGet, "/auth/level2?ceremony="+testCeremonyID, nil), settings)
		rr := httptest.NewRecorder()

		authContext := newAuthContext(ceremony.AuthStateRequiresLevel2)
		ceremonyStore.On("GetAuthContext", req).Return(authContext, nil).Once()
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(1)).Return(&record.User{
			ID:               1,
			Enabled:          true,
			OTPEnabled:       false,
			EmailVerified:    false,
			Level2Generation: 4,
		}, nil).Once()
		database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), "test-client").Return(&record.Client{
			ID:               1,
			ClientIdentifier: "test-client",
			DefaultACRLevel:  record.ACRLevel2Mandatory,
		}, nil).Once()

		var renderedChoices []signinmethods.Level2Selection
		pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/auth_level2.html",
			mock.MatchedBy(func(bind map[string]interface{}) bool {
				choices, ok := bind["choices"].([]signinmethods.Level2Selection)
				if !ok {
					return false
				}
				renderedChoices = choices
				return bind["ceremonyId"] == testCeremonyID
			})).Return(nil).Once()

		handler.ServeHTTP(rr, req)

		require.Len(t, renderedChoices, 2)
		assert.Equal(t, "security_key", renderedChoices[0].Method.ID())
		assert.Equal(t, signinmethods.Level2Setup, renderedChoices[0].Outcome)
		assert.Equal(t, "level2_key_setup", renderedChoices[0].Step.State)
		assert.Equal(t, signinmethods.IDOTP, renderedChoices[1].Method.ID())
		assert.Equal(t, signinmethods.Level2Setup, renderedChoices[1].Outcome)
		assert.Equal(t, ceremony.AuthStateRequiresLevel2, authContext.AuthState)
		assert.Empty(t, rr.Header().Get("Location"))
		ceremonyStore.AssertNotCalled(t, "SaveAuthContext", mock.Anything, mock.Anything, mock.Anything)
		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
	})

	t.Run("POST from distinct SetupStep state switches to otp with 303", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		handler := buildAuthLevel2Get(authLevel2GetDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   handlersmocks.NewAuditLogger(t),
			registry:      reg,
		})

		form := url.Values{
			ceremony.IDField: {testCeremonyID},
			"method":         {signinmethods.IDOTP},
		}
		req := httptest.NewRequest(http.MethodPost, "/auth/level2", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req = withSettings(req, settings)
		rr := httptest.NewRecorder()

		authContext := newAuthContext(ceremony.AuthState("level2_key_setup"))
		ceremonyStore.On("GetAuthContext", req).Return(authContext, nil).Once()
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(1)).Return(&record.User{
			ID:               1,
			Enabled:          true,
			OTPEnabled:       false,
			EmailVerified:    false,
			Level2Generation: 4,
		}, nil).Once()
		database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), "test-client").Return(&record.Client{
			ID:               1,
			ClientIdentifier: "test-client",
			DefaultACRLevel:  record.ACRLevel2Mandatory,
		}, nil).Once()
		ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateLevel2OTP &&
				ac.Level2Generation != nil && *ac.Level2Generation == 4
		})).Return(nil).Once()

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusSeeOther, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/otp?ceremony="+testCeremonyID, rr.Header().Get("Location"))
		assert.Equal(t, ceremony.AuthStateLevel2OTP, authContext.AuthState)
		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
	})
}
