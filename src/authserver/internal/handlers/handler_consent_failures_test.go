package handlers

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/stretchr/testify/mock"
)

// One row per read or write of the consent screen's render failing: each is the 500 carrying that
// step's error, and nothing after it is reached, since only the steps before the fault are stubbed
// and the mocks refuse any other call.
func TestHandleConsentGet_Failures(t *testing.T) {
	boom := errors.New("boom")

	testCases := []struct {
		name    string
		stub    func(database *datamocks.Database, pageRenderer *handlersmocks.PageRenderer, ceremonyStore *handlersmocks.CeremonyStore)
		wantErr string
	}{
		{
			name: "the user read fails",
			stub: func(database *datamocks.Database, _ *handlersmocks.PageRenderer, _ *handlersmocks.CeremonyStore) {
				database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(nil, boom)
			},
			wantErr: "boom",
		},
		{
			name: "the client read fails",
			stub: func(database *datamocks.Database, _ *handlersmocks.PageRenderer, _ *handlersmocks.CeremonyStore) {
				database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{ID: 1, Enabled: true}, nil)
				database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(nil, boom)
			},
			wantErr: "boom",
		},
		{
			name: "the consent read fails",
			stub: func(database *datamocks.Database, _ *handlersmocks.PageRenderer, _ *handlersmocks.CeremonyStore) {
				database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{ID: 1, Enabled: true}, nil)
				database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
					Return(&record.Client{ID: 1, ClientIdentifier: "test-client"}, nil)
				database.On("GetConsentByUserIDAndClientID", mock.Anything, mock.Anything, int64(1), int64(1)).Return(nil, boom)
			},
			wantErr: "boom",
		},
		{
			name: "the render fails",
			stub: func(database *datamocks.Database, pageRenderer *handlersmocks.PageRenderer, _ *handlersmocks.CeremonyStore) {
				database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{ID: 1, Enabled: true}, nil)
				database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
					Return(&record.Client{ID: 1, ClientIdentifier: "test-client"}, nil)
				database.On("GetConsentByUserIDAndClientID", mock.Anything, mock.Anything, int64(1), int64(1)).Return(nil, nil)
				pageRenderer.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/auth_layout.html", "/consent.html", mock.Anything).
					Return(boom)
			},
			wantErr: "boom",
		},
		{
			name: "the save before issuance fails",
			stub: func(database *datamocks.Database, _ *handlersmocks.PageRenderer, ceremonyStore *handlersmocks.CeremonyStore) {
				database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{ID: 1, Enabled: true}, nil)
				database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
					Return(&record.Client{ID: 1, ClientIdentifier: "test-client"}, nil)
				database.On("GetConsentByUserIDAndClientID", mock.Anything, mock.Anything, int64(1), int64(1)).
					Return(&record.UserConsent{ID: 1, UserID: 1, ClientID: 1, Scope: "openid"}, nil)
				ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.Anything).Return(boom)
			},
			wantErr: "boom",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			ceremonyStore := handlersmocks.NewCeremonyStore(t)
			userSessionManager := handlersmocks.NewUserSessionManager(t)
			database := datamocks.NewDatabase(t)

			auditLogger := handlersmocks.NewAuditLogger(t)
			handler := buildConsentGet(consentGetDeps{
				pageRenderer:       pageRenderer,
				ceremonyStore:      ceremonyStore,
				userSessionManager: userSessionManager,
				database:           database,
				auditLogger:        auditLogger,
			})

			req, _ := http.NewRequest("GET", "/auth/consent?ceremony="+testCeremonyID, nil)
			req = withSettings(req, &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`})
			req = req.WithContext(reqctx.WithSessionIdentifier(req.Context(), "consent-session"))
			rr := httptest.NewRecorder()

			authContext := ceremony.NewAuthContext(ceremony.Request{
				CeremonyID: testCeremonyID,
				ClientID:   "test-client",
			})
			authContext.AuthState = ceremony.AuthStateRequiresConsent
			authContext.UserID = 1
			authContext.Scope = "openid"
			ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)
			sess := &record.UserSession{ID: 1, SessionIdentifier: "consent-session", UserID: 1}
			database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "consent-session").
				Return(sess, nil).Once()
			userSessionManager.On("HasValidUserSession", sess, mock.Anything, mock.Anything, (*int64)(nil)).
				Return(true).Once()
			tc.stub(database, pageRenderer, ceremonyStore)
			pageRenderer.On("InternalServerError", rr, req, mock.MatchedBy(func(err error) bool {
				return err.Error() == tc.wantErr
			})).Return().Once()

			handler.ServeHTTP(rr, req)

			pageRenderer.AssertExpectations(t)
			ceremonyStore.AssertExpectations(t)
			database.AssertExpectations(t)
			userSessionManager.AssertExpectations(t)
		})
	}
}

// One row per read or write of a granted consent failing, in the order the grant makes them: each
// is the 500 carrying that step's error, and nothing after it is reached -- no consent written, no
// audit event, no save -- since the mocks refuse any call not stubbed. The filter's own failure is
// "The filter failing closed records nothing" in handler_consent_test.go.
func TestHandleConsentPost_GrantFailures(t *testing.T) {
	boom := errors.New("boom")
	client := &record.Client{ID: 1, ClientIdentifier: "test-client"}
	user := &record.User{ID: 1, Enabled: true}

	testCases := []struct {
		name    string
		stub    func(database *datamocks.Database, permissionChecker *handlersmocks.PermissionChecker, ceremonyStore *handlersmocks.CeremonyStore)
		wantErr string
	}{
		{
			name: "the user read fails",
			stub: func(database *datamocks.Database, _ *handlersmocks.PermissionChecker, _ *handlersmocks.CeremonyStore) {
				database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(nil, boom)
			},
			wantErr: "boom",
		},
		{
			name: "the user is gone",
			stub: func(database *datamocks.Database, _ *handlersmocks.PermissionChecker, _ *handlersmocks.CeremonyStore) {
				database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(nil, nil)
			},
			wantErr: "user not found",
		},
		{
			name: "the client read fails",
			stub: func(database *datamocks.Database, _ *handlersmocks.PermissionChecker, _ *handlersmocks.CeremonyStore) {
				database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)
				database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(nil, boom)
			},
			wantErr: "boom",
		},
		{
			name: "the client is gone",
			stub: func(database *datamocks.Database, _ *handlersmocks.PermissionChecker, _ *handlersmocks.CeremonyStore) {
				database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)
				database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(nil, nil)
			},
			wantErr: "client not found",
		},
		{
			name: "the consent read fails",
			stub: func(database *datamocks.Database, permissionChecker *handlersmocks.PermissionChecker, _ *handlersmocks.CeremonyStore) {
				database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)
				database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)
				stubUserHoldsEveryScope(permissionChecker)
				datamocks.ExpectRunInTransaction(database, consentSaveTx)
				database.On("GetConsentByUserIDAndClientID", mock.Anything, consentSaveTx, int64(1), int64(1)).Return(nil, boom)
			},
			wantErr: "boom",
		},
		{
			name: "the consent write fails",
			stub: func(database *datamocks.Database, permissionChecker *handlersmocks.PermissionChecker, _ *handlersmocks.CeremonyStore) {
				database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)
				database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)
				stubUserHoldsEveryScope(permissionChecker)
				datamocks.ExpectRunInTransaction(database, consentSaveTx)
				database.On("GetConsentByUserIDAndClientID", mock.Anything, consentSaveTx, int64(1), int64(1)).Return(nil, nil)
				database.On("CreateUserConsent", mock.Anything, consentSaveTx, mock.Anything).Return(boom)
			},
			wantErr: "boom",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			ceremonyStore := handlersmocks.NewCeremonyStore(t)
			userSessionManager := handlersmocks.NewUserSessionManager(t)
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			permissionChecker := handlersmocks.NewPermissionChecker(t)

			handler := buildConsentPost(consentPostDeps{
				pageRenderer:       pageRenderer,
				ceremonyStore:      ceremonyStore,
				userSessionManager: userSessionManager,
				database:           database,
				auditLogger:        auditLogger,
				permissionChecker:  permissionChecker,
			})

			form := url.Values{}
			form.Add("btnSubmit", "submit")
			form.Add(ceremony.IDField, testCeremonyID)
			form.Add("consent0", "on")
			req, _ := http.NewRequest("POST", "/auth/consent", strings.NewReader(form.Encode()))
			req = withSettings(req, &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`})
			req = req.WithContext(reqctx.WithSessionIdentifier(req.Context(), "consent-session"))
			req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
			rr := httptest.NewRecorder()

			authContext := ceremony.NewAuthContext(ceremony.Request{
				CeremonyID: testCeremonyID,
				ClientID:   "test-client",
			})
			authContext.AuthState = ceremony.AuthStateRequiresConsent
			authContext.UserID = 1
			authContext.Scope = "openid profile"
			ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)
			sess := &record.UserSession{ID: 1, SessionIdentifier: "consent-session", UserID: 1}
			database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "consent-session").
				Return(sess, nil).Once()
			userSessionManager.On("HasValidUserSession", sess, mock.Anything, mock.Anything, (*int64)(nil)).
				Return(true).Once()
			tc.stub(database, permissionChecker, ceremonyStore)
			pageRenderer.On("InternalServerError", rr, req, mock.MatchedBy(func(err error) bool {
				return err.Error() == tc.wantErr
			})).Return().Once()

			handler.ServeHTTP(rr, req)

			pageRenderer.AssertExpectations(t)
			ceremonyStore.AssertExpectations(t)
			database.AssertExpectations(t)
			auditLogger.AssertExpectations(t)
			permissionChecker.AssertExpectations(t)
			userSessionManager.AssertExpectations(t)
		})
	}

	// The save after a recorded consent is the last write; its failure is the 500 after the audit
	// event, since the consent row is already committed.
	t.Run("the save before issuance fails", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)

		handler := buildConsentPost(consentPostDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
		})

		form := url.Values{}
		form.Add("btnSubmit", "submit")
		form.Add(ceremony.IDField, testCeremonyID)
		form.Add("consent0", "on")
		req, _ := http.NewRequest("POST", "/auth/consent", strings.NewReader(form.Encode()))
		req = withSettings(req, &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`})
		req = req.WithContext(reqctx.WithSessionIdentifier(req.Context(), "consent-session"))
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateRequiresConsent
		authContext.UserID = 1
		authContext.Scope = "openid profile"
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)
		sess := &record.UserSession{ID: 1, SessionIdentifier: "consent-session", UserID: 1}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "consent-session").
			Return(sess, nil).Once()
		userSessionManager.On("HasValidUserSession", sess, mock.Anything, mock.Anything, (*int64)(nil)).
			Return(true).Once()
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)
		stubUserHoldsEveryScope(permissionChecker)
		datamocks.ExpectRunInTransaction(database, consentSaveTx)
		database.On("GetConsentByUserIDAndClientID", mock.Anything, consentSaveTx, int64(1), int64(1)).Return(nil, nil)
		database.On("CreateUserConsent", mock.Anything, consentSaveTx, mock.Anything).Return(nil)
		auditLogger.On("Log", mock.Anything, mock.Anything, mock.Anything).Return()
		ceremonyStore.On("SaveAuthContext", rr, req, mock.Anything).Return(boom)
		pageRenderer.On("InternalServerError", rr, req, boom).Return().Once()

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
	})
}
