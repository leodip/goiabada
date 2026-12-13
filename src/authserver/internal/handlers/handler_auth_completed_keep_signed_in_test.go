package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/usersession"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
)

// /auth/completed resolves the password entry's Keep me signed in answer against the deployment's
// current mode and records the result in the browser session when the ceremony entered the
// password, on either arm, so the session's cookie follows it from then on; outside Ask any carried
// answer is discarded and no browser answer is stored, and a single sign-on that entered no
// password leaves the answer the session holds (#743 decisions 2 and 5, #1167).

const (
	testKeepSignedInIdleTimeoutInSeconds = 604800
	testKeepSignedInMaxLifetimeInSeconds = 2592000
)

func sessionSettingsWithMode(mode record.KeepSignedIn) *record.Settings {
	settings := *testSessionSettings
	settings.KeepSignedIn = mode
	settings.KeepSignedInIdleTimeoutInSeconds = testKeepSignedInIdleTimeoutInSeconds
	settings.KeepSignedInMaxLifetimeInSeconds = testKeepSignedInMaxLifetimeInSeconds
	return &settings
}

type keepSignedInBindingCase struct {
	name            string
	mode            record.KeepSignedIn
	answer          *bool
	wantKeep        ceremony.KeepSignedIn
	wantSessionKeep bool
}

// keepSignedInBindingCases covers Ask answers and outside-Ask modes (both with no answer and with a
// carried Yes that must be discarded).
func keepSignedInBindingCases() []keepSignedInBindingCase {
	ticked, unticked := true, false
	return []keepSignedInBindingCase{
		{
			name:            "ticked under ask",
			mode:            record.KeepSignedInAsk,
			answer:          &ticked,
			wantKeep:        ceremony.KeepSignedIn{Answer: &ticked},
			wantSessionKeep: true,
		},
		{
			name:            "unticked under ask",
			mode:            record.KeepSignedInAsk,
			answer:          &unticked,
			wantKeep:        ceremony.KeepSignedIn{Answer: &unticked},
			wantSessionKeep: false,
		},
		{
			name:            "no answer under always",
			mode:            record.KeepSignedInAlways,
			answer:          nil,
			wantKeep:        ceremony.KeepSignedIn{},
			wantSessionKeep: false,
		},
		{
			name:            "no answer under never",
			mode:            record.KeepSignedInNever,
			answer:          nil,
			wantKeep:        ceremony.KeepSignedIn{},
			wantSessionKeep: false,
		},
		{
			name:            "carried yes under always is discarded",
			mode:            record.KeepSignedInAlways,
			answer:          &ticked,
			wantKeep:        ceremony.KeepSignedIn{},
			wantSessionKeep: false,
		},
		{
			name:            "carried yes under never is discarded",
			mode:            record.KeepSignedInNever,
			answer:          &ticked,
			wantKeep:        ceremony.KeepSignedIn{},
			wantSessionKeep: false,
		},
	}
}

// reuseArmCompletion arms a ceremony completing over the browser's own valid level 1 session, at a
// level 1 client asking no consent, up to the bind and the audit record. With passwordEntered the
// ceremony verified the password (prompt=login), so the bind replaces the session's authentication;
// without it, it is a single sign-on. The bind raises nothing, so nothing is rotated.
func reuseArmCompletion(t *testing.T, mode record.KeepSignedIn, passwordEntered bool, answer *bool,
	wantSessionKeep bool) (http.Handler, *handlersmocks.CeremonyStore, *handlersmocks.PageRenderer,
	*httptest.ResponseRecorder, *http.Request) {

	t.Helper()
	pageRenderer := handlersmocks.NewPageRenderer(t)
	ceremonyStore := handlersmocks.NewCeremonyStore(t)
	userSessionManager := handlersmocks.NewUserSessionManager(t)
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	permissionChecker := handlersmocks.NewPermissionChecker(t)

	handler := buildAuthCompletedGet(authCompletedGetDeps{
		pageRenderer:       pageRenderer,
		ceremonyStore:      ceremonyStore,
		userSessionManager: userSessionManager,
		database:           database,
		templateFS:         fstest.MapFS{},
		auditLogger:        auditLogger,
		permissionChecker:  permissionChecker,
	})

	req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
	req = withSettings(req, sessionSettingsWithMode(mode))
	sessionIdentifier := "test-session"
	req = req.WithContext(reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier))
	rr := httptest.NewRecorder()

	sessionAuthTime := time.Now().UTC().Add(-time.Hour)
	authContext := ceremony.NewAuthContext(ceremony.Request{
		CeremonyID: testCeremonyID,
		ClientID:   "test-client",
	})
	authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
	authContext.UserID = 1
	authContext.Scope = "openid"
	authContext.AuthMethods = "pwd"
	authContext.KeepSignedIn = answer
	if passwordEntered {
		pwdAuthTime := time.Now().UTC().Add(-time.Minute)
		authContext.AuthenticatedAt = &pwdAuthTime
		authContext.PasswordVerifiedAt = &pwdAuthTime
		authContext.Level1AuthCompleted = true
	}
	ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

	userSession := &record.UserSession{ID: 1, UserID: 1, ACRLevel: record.ACRLevel1, AuthMethods: "pwd",
		AuthTime: sessionAuthTime}
	database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(userSession, nil)
	database.On("UserSessionLoadUser", mock.Anything, mock.Anything, userSession).Return(nil)
	client := &record.Client{ID: 1, ClientIdentifier: "test-client", DefaultACRLevel: record.ACRLevel1,
		AuthorizationCodeEnabled: true}
	database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)
	userSessionManager.On("HasValidUserSession", userSession, testIdleTimeoutInSeconds, testMaxLifetimeInSeconds,
		mock.AnythingOfType("*int64")).Return(true)
	if passwordEntered && wantSessionKeep {
		userSessionManager.On("HasValidUserSession", userSession, testKeepSignedInIdleTimeoutInSeconds,
			testKeepSignedInMaxLifetimeInSeconds, mock.AnythingOfType("*int64")).Return(true)
	}
	userSessionManager.On("BindUserSession", mock.Anything, sessionIdentifier, int64(1),
		mock.MatchedBy(func(a usersession.Authentication) bool { return a.KeepSignedIn == wantSessionKeep }),
		passwordEntered, (*int64)(nil), "").Return(userSession, nil).Once()
	auditLogger.On("Log", mock.Anything, audit.EventBumpedUserSession, mock.Anything).Return()
	user := &record.User{ID: 1, Enabled: true}
	database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)
	if passwordEntered {
		database.On("GetUserPermissionScopes", mock.Anything, mock.Anything, int64(1)).Return(nil, nil).Once()
	}
	permissionChecker.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, "openid", user).
		Return("openid", nil).Maybe()

	return handler, ceremonyStore, pageRenderer, rr, req
}

// A ceremony that entered the password over the browser's own session (prompt=login) records its
// resolved persistence policy once the bind has landed and before the ceremony moves on, so the
// save that sends it on writes the cookie the current policy asks for. Outside Ask, any carried
// answer is discarded and removes an answer an earlier sign-in recorded.
func TestHandleAuthCompletedGet_TheReuseArmRecordsTheAnswerOfAPasswordEntered(t *testing.T) {
	for _, tc := range keepSignedInBindingCases() {
		t.Run(tc.name, func(t *testing.T) {
			handler, ceremonyStore, _, rr, req := reuseArmCompletion(t, tc.mode, true, tc.answer, tc.wantSessionKeep)

			var steps []string
			ceremonyStore.On("RecordKeepSignedIn", rr, req, testCeremonyID, tc.wantKeep).Return(nil).Once().
				Run(func(mock.Arguments) { steps = append(steps, "record") })
			ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
				return ac.AuthState == ceremony.AuthStateReadyToIssueCode
			})).Return(nil).Once().Run(func(mock.Arguments) { steps = append(steps, "save") })

			handler.ServeHTTP(rr, req)

			assert.Equal(t, http.StatusFound, rr.Code)
			assert.Equal(t, testBaseURL+"/auth/issue?ceremony="+testCeremonyID, rr.Header().Get("Location"))
			assert.Equal(t, []string{"record", "save"}, steps, "the answer is recorded before the ceremony moves on")
			ceremonyStore.AssertExpectations(t)
		})
	}
}

// A single sign-on entered no password, so the browser session keeps the answer it holds.
func TestHandleAuthCompletedGet_ASingleSignOnRecordsNoAnswer(t *testing.T) {
	for _, tc := range keepSignedInBindingCases() {
		t.Run(tc.name, func(t *testing.T) {
			handler, ceremonyStore, _, rr, req := reuseArmCompletion(t, tc.mode, false, tc.answer, false)
			ceremonyStore.On("SaveAuthContext", rr, req, mock.Anything).Return(nil).Once()

			handler.ServeHTTP(rr, req)

			assert.Equal(t, http.StatusFound, rr.Code)
			ceremonyStore.AssertNotCalled(t, "RecordKeepSignedIn", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
			ceremonyStore.AssertExpectations(t)
		})
	}
}

// The record lands only while the browser session still holds the ceremony; one it no longer holds
// is answered as every step of a replaced ceremony is, and the ceremony is not moved on.
func TestHandleAuthCompletedGet_ARecordFindingTheCeremonyReplacedAnswersNoLongerActive(t *testing.T) {
	ticked := true
	handler, ceremonyStore, pageRenderer, rr, req := reuseArmCompletion(t, record.KeepSignedInAsk, true, &ticked, true)
	ceremonyStore.On("RecordKeepSignedIn", rr, req, testCeremonyID, ceremony.KeepSignedIn{Answer: &ticked}).Return(ceremony.ErrCeremonyReplaced).Once()
	expectCeremonyNoLongerActive(t, pageRenderer, rr, req)

	handler.ServeHTTP(rr, req)

	ceremonyStore.AssertNotCalled(t, "SaveAuthContext", mock.Anything, mock.Anything, mock.Anything)
	pageRenderer.AssertExpectations(t)
}

// The create arm records the resolved persistence policy in the rotation that binds the new
// session, so the sign-in's one cookie already follows it.
func TestHandleAuthCompletedGet_TheCreateArmRecordsTheAnswerAsItBinds(t *testing.T) {
	for _, tc := range keepSignedInBindingCases() {
		t.Run(tc.name, func(t *testing.T) {
			ceremonyStore := handlersmocks.NewCeremonyStore(t)
			userSessionManager := handlersmocks.NewUserSessionManager(t)
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			permissionChecker := handlersmocks.NewPermissionChecker(t)

			handler := buildAuthCompletedGet(authCompletedGetDeps{
				pageRenderer:       handlersmocks.NewPageRenderer(t),
				ceremonyStore:      ceremonyStore,
				userSessionManager: userSessionManager,
				database:           database,
				templateFS:         fstest.MapFS{},
				auditLogger:        auditLogger,
				permissionChecker:  permissionChecker,
			})

			settings := sessionSettingsWithMode(tc.mode)
			req, _ := http.NewRequest("GET", "/auth/completed?ceremony="+testCeremonyID, nil)
			req = withSettings(req, settings)
			sessionIdentifier := "pre-sign-in-session"
			req = req.WithContext(reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier))
			rr := httptest.NewRecorder()

			pwdAuthTime := time.Now().UTC().Add(-time.Minute)
			authContext := ceremony.NewAuthContext(ceremony.Request{
				CeremonyID: testCeremonyID,
				ClientID:   "test-client",
			})
			authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
			authContext.UserID = 1
			authContext.Scope = "openid"
			authContext.AuthMethods = "pwd"
			authContext.AuthenticatedAt = &pwdAuthTime
			authContext.PasswordVerifiedAt = &pwdAuthTime
			authContext.Level1AuthCompleted = true
			authContext.KeepSignedIn = tc.answer
			ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)
			database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(nil, nil)
			database.On("UserSessionLoadUser", mock.Anything, mock.Anything, (*record.UserSession)(nil)).Return(nil)
			client := &record.Client{ID: 1, ClientIdentifier: "test-client", DefaultACRLevel: record.ACRLevel1,
				AuthorizationCodeEnabled: true}
			database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)
			userSessionManager.On("HasValidUserSession", (*record.UserSession)(nil), testIdleTimeoutInSeconds,
				testMaxLifetimeInSeconds, mock.AnythingOfType("*int64")).Return(false)
			newSession := &record.UserSession{ID: 2, SessionIdentifier: "new-session-of-user-1", UserID: 1,
				ACRLevel: record.ACRLevel1, AuthTime: pwdAuthTime, KeepSignedIn: tc.wantSessionKeep}
			userSessionManager.On("StartNewUserSession", mock.Anything, int64(1),
				mock.MatchedBy(func(a usersession.Authentication) bool { return a.KeepSignedIn == tc.wantSessionKeep }),
				mock.Anything, mock.Anything, mock.Anything, "", (*record.UserSession)(nil), settings).
				Return(newSession, nil, nil).Once()
			expectCeremonyConfirmed(ceremonyStore, rr, req)
			ceremonyStore.On("RegenerateSessionAndBind", rr, req, testCeremonyID, int64(1), "new-session-of-user-1",
				tc.wantKeep).Return(nil).Once()
			auditLogger.On("Log", mock.Anything, audit.EventStartedNewUserSession, mock.Anything).Return()
			user := &record.User{ID: 1, Enabled: true}
			database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)
			database.On("GetUserPermissionScopes", mock.Anything, mock.Anything, int64(1)).Return(nil, nil).Once()
			permissionChecker.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, "openid", user).Return("openid", nil)
			ceremonyStore.On("SaveAuthContext", rr, req, mock.Anything).Return(nil).Once()

			handler.ServeHTTP(rr, req)

			assert.Equal(t, http.StatusFound, rr.Code)
			assert.Equal(t, testBaseURL+"/auth/issue?ceremony="+testCeremonyID, rr.Header().Get("Location"))
			ceremonyStore.AssertNotCalled(t, "RecordKeepSignedIn", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
			ceremonyStore.AssertExpectations(t)
		})
	}
}
