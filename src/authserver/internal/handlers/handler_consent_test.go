package handlers

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/authflow"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// consentSaveTx is the transaction userconsent.Record runs the save in. The consent's read and its
// write are matched on it rather than on mock.Anything, so a statement moved back outside the
// transaction fails the case that names it (#249).
var consentSaveTx = &sql.Tx{}

// stubUserHoldsEveryScope makes the live permission re-check on the consent submission a
// pass-through, for the cases whose subject is something other than the filter.
//
// It returns the selection it was handed rather than a fixed string, so a case that changes what
// it ticks keeps asserting against its own selection instead of one the stub invented. The cases
// that never reach the approval branch are given a bare mock with no expectation at all, which is
// what says the filter is not consulted on a cancel, a stale ceremony or a rejected body (#241).
func stubUserHoldsEveryScope(permissionChecker *handlersmocks.PermissionChecker) {
	permissionChecker.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, mock.Anything, mock.Anything).
		Return(func(_ context.Context, scope string, user *record.User) string { return scope }, nil)
}

const consentTestSessionID = "consent-test-session-id"

// stubValidConsentSession wires a valid bound user session for userID (checked without max_age)
// and attaches its session identifier to req, so existing consent tests exercise what happens once
// the post-completion step-proof session check passes (#945).
func stubValidConsentSession(
	req *http.Request,
	database *datamocks.Database,
	userSessionManager *handlersmocks.UserSessionManager,
	userID int64,
) *http.Request {
	sess := &record.UserSession{ID: 1, SessionIdentifier: consentTestSessionID, UserID: userID}
	database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, consentTestSessionID).
		Return(sess, nil).Once()
	userSessionManager.On("HasValidUserSession", sess, mock.Anything, mock.Anything, (*int64)(nil)).
		Return(true).Once()
	return req.WithContext(reqctx.WithSessionIdentifier(req.Context(), consentTestSessionID))
}

// stubValidConsentProof wires both the valid bound user session and an enabled user for userID.
func stubValidConsentProof(
	req *http.Request,
	database *datamocks.Database,
	userSessionManager *handlersmocks.UserSessionManager,
	userID int64,
) *http.Request {
	req = stubValidConsentSession(req, database, userSessionManager, userID)
	database.On("GetUserByID", mock.Anything, mock.Anything, userID).
		Return(&record.User{ID: userID, Enabled: true}, nil).Once()
	return req
}

func TestHandleConsentGet(t *testing.T) {
	t.Run("Error when getting AuthContext", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)

		auditLogger := handlersmocks.NewAuditLogger(t)
		handler := buildConsentGet(consentGetDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		req, _ := http.NewRequest("GET", "/auth/consent?ceremony="+testCeremonyID, nil)
		req = withSettings(req, &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`})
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
		handler := buildConsentGet(consentGetDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		req, _ := http.NewRequest("GET", "/auth/consent?ceremony="+testCeremonyID, nil)
		req = withSettings(req, &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`})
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

	t.Run("User not found", func(t *testing.T) {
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
		req = stubValidConsentSession(req, database, userSessionManager, 1)
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
		})
		authContext.AuthState = ceremony.AuthStateRequiresConsent
		authContext.UserID = 1
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(nil, nil)

		pageRenderer.On("InternalServerError", rr, req, mock.MatchedBy(func(err error) bool {
			return err.Error() == "user not found"
		})).Return()

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
	})

	t.Run("Client not found", func(t *testing.T) {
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
		req = stubValidConsentSession(req, database, userSessionManager, 1)
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateRequiresConsent
		authContext.UserID = 1
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		user := &record.User{ID: 1, Enabled: true}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(nil, nil)

		pageRenderer.On("InternalServerError", rr, req, mock.MatchedBy(func(err error) bool {
			return err.Error() == "client not found"
		})).Return()

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
	})

	t.Run("Successful consent page rendering", func(t *testing.T) {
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
		req = stubValidConsentSession(req, database, userSessionManager, 1)
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateRequiresConsent
		authContext.UserID = 1
		authContext.Scope = "openid profile email"
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		user := &record.User{ID: 1, Enabled: true}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "test-client",
			Description:      "Test Client",
			WebsiteURL:       "https://example.com",
			ShowLogo:         true,
			ShowDescription:  true,
			ShowWebsiteURL:   true,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		database.On("GetConsentByUserIDAndClientID", mock.Anything, mock.Anything, int64(1), int64(1)).Return(nil, nil)

		database.On("ClientHasLogo", mock.Anything, mock.Anything, int64(1)).Return(true, nil)

		pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/consent.html", mock.MatchedBy(func(data map[string]interface{}) bool {
			scopes, ok := data["scopes"].([]authflow.ScopeInfo)
			return ok && len(scopes) == 3 &&
				data["showClientSection"] == true &&
				data["clientName"] == "test-client" &&
				// An administrator created this client, so nothing on the page is
				// self-asserted and the unverified notice must stay off (#108).
				data["clientNameUnverified"] == false &&
				data["clientDescription"] == "Test Client" &&
				data["clientLogoUrl"] == "/client/logo/test-client" &&
				data["clientWebsiteUrl"] == "https://example.com" &&
				data["hasLogo"] == true
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
	})

	t.Run("Fully consented scopes, redirect to issue", func(t *testing.T) {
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
		req = stubValidConsentSession(req, database, userSessionManager, 1)
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateRequiresConsent
		authContext.UserID = 1
		authContext.Scope = "openid profile"
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		user := &record.User{ID: 1, Enabled: true}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "test-client",
			Description:      "Test Client",
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		consent := &record.UserConsent{
			UserID:   1,
			ClientID: 1,
			Scope:    "openid profile",
		}
		database.On("GetConsentByUserIDAndClientID", mock.Anything, mock.Anything, int64(1), int64(1)).Return(consent, nil)

		ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateReadyToIssueCode
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/issue?ceremony="+testCeremonyID, rr.Header().Get("Location"))

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
	})

	t.Run("a ceremony replaced before the save answers no longer active", func(t *testing.T) {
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
		req = stubValidConsentSession(req, database, userSessionManager, 1)
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateRequiresConsent
		authContext.UserID = 1
		authContext.Scope = "openid profile"
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{ID: 1, Enabled: true}, nil)
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(
			&record.Client{ID: 1, ClientIdentifier: "test-client", Description: "Test Client"}, nil)
		database.On("GetConsentByUserIDAndClientID", mock.Anything, mock.Anything, int64(1), int64(1)).Return(
			&record.UserConsent{UserID: 1, ClientID: 1, Scope: "openid profile"}, nil)
		expectStepSaveReplaced(t, ceremonyStore, pageRenderer, rr, req)

		handler.ServeHTTP(rr, req)

		assertAnsweredNoLongerActive(t, rr)
		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
	})

	t.Run("Partial consent, render consent page", func(t *testing.T) {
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
		req = stubValidConsentSession(req, database, userSessionManager, 1)
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateRequiresConsent
		authContext.UserID = 1
		authContext.Scope = "openid profile email"
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		user := &record.User{ID: 1, Enabled: true}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "test-client",
			Description:      "Test Client",
			ShowDescription:  true,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		consent := &record.UserConsent{
			UserID:   1,
			ClientID: 1,
			Scope:    "openid profile",
		}
		database.On("GetConsentByUserIDAndClientID", mock.Anything, mock.Anything, int64(1), int64(1)).Return(consent, nil)

		pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/consent.html", mock.MatchedBy(func(data map[string]interface{}) bool {
			scopes, ok := data["scopes"].([]authflow.ScopeInfo)
			return ok && len(scopes) == 3 &&
				data["showClientSection"] == true &&
				data["clientName"] == "test-client" &&
				// An administrator created this client, so nothing on the page is
				// self-asserted and the unverified notice must stay off (#108).
				data["clientNameUnverified"] == false &&
				data["clientDescription"] == "Test Client" &&
				data["hasLogo"] == false &&
				scopes[0].AlreadyConsented && scopes[1].AlreadyConsented && !scopes[2].AlreadyConsented
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
	})

	// The rendered form has to name the ceremony it was rendered for, or every submission of it
	// is refused by HandleConsentPost. Asserted as an equality rather than as "not empty",
	// because the value has to be THIS ceremony's (#79 seam 4).
	t.Run("The render names the ceremony", func(t *testing.T) {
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
		req = stubValidConsentSession(req, database, userSessionManager, 1)
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateRequiresConsent
		authContext.UserID = 1
		authContext.Scope = "openid profile email"
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{ID: 1, Enabled: true}, nil)
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
			Return(&record.Client{ID: 1, ClientIdentifier: "test-client"}, nil)
		database.On("GetConsentByUserIDAndClientID", mock.Anything, mock.Anything, int64(1), int64(1)).Return(nil, nil)

		var rendered map[string]interface{}
		pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/consent.html",
			mock.MatchedBy(func(data map[string]interface{}) bool {
				rendered = data
				return true
			})).Return(nil)

		handler.ServeHTTP(rr, req)

		if assert.NotNil(t, rendered) {
			assert.Equal(t, testCeremonyID, rendered["ceremonyId"])
		}

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
	})
}

func TestHandleConsentPost(t *testing.T) {
	t.Run("Error when getting AuthContext", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		permissionChecker := handlersmocks.NewPermissionChecker(t)

		handler := buildConsentPost(consentPostDeps{
			pageRenderer:      pageRenderer,
			ceremonyStore:     ceremonyStore,
			database:          database,
			auditLogger:       auditLogger,
			permissionChecker: permissionChecker,
		})

		req, _ := http.NewRequest("POST", "/auth/consent", nil)
		req = withSettings(req, &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`})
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

		permissionChecker := handlersmocks.NewPermissionChecker(t)

		handler := buildConsentPost(consentPostDeps{
			pageRenderer:      pageRenderer,
			ceremonyStore:     ceremonyStore,
			database:          database,
			auditLogger:       auditLogger,
			permissionChecker: permissionChecker,
		})

		// The ceremony matches, so the state check is what answers. Without an id in the body the
		// submission would be refused one gate earlier and this case would stop proving anything.
		form := url.Values{}
		form.Add(ceremony.IDField, testCeremonyID)
		req, _ := http.NewRequest("POST", "/auth/consent", strings.NewReader(form.Encode()))
		req = withSettings(req, &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`})
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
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

	// A form left open in another tab, submitted after a second /auth/authorize replaced the
	// ceremony it was rendered for. Every one of these is the mismatch page at 400, and in none of
	// them is the auth context touched: the ceremony that is actually current is still the user's
	// to finish in its own tab (#79 decision 5).
	t.Run("Stale ceremony", func(t *testing.T) {
		staleCases := []struct {
			name string
			// stored is the id the browser's current auth context holds.
			stored string
			// submitted is what the stale page posts; the empty string means the field is absent.
			submitted string
			// inQuery puts submitted in the URL query instead of the body.
			inQuery   bool
			authState ceremony.AuthState
			btn       string
		}{
			{
				// The defect's own shape: the consent screen of the request that was replaced.
				name: "a different ceremony's id", stored: testCeremonyID,
				submitted: "another-ceremony-0123456789abcde",
				authState: ceremony.AuthStateRequiresConsent, btn: "btnSubmit",
			},
			{
				// A hand-built body, or a template that lost the hidden input.
				name: "no ceremony field at all", stored: testCeremonyID,
				submitted: "", authState: ceremony.AuthStateRequiresConsent, btn: "btnSubmit",
			},
			{
				// The upgrade case: an auth context written before this change carries no id, so
				// the ceremony is refused once and the user starts again. Refused rather than
				// matched against an empty submission, which is the fail-closed direction.
				name: "an auth context from before the ceremony id existed", stored: "",
				submitted: "", authState: ceremony.AuthStateRequiresConsent, btn: "btnSubmit",
			},
			{
				// The id has to come from the body. This form posts to action="", so reading it
				// with r.FormValue would let /auth/consent?ceremonyId=... supply an id the
				// submission never carried, and a page rendered for no ceremony at all would
				// pass the gate (#79).
				name: "the current id in the query alone", stored: testCeremonyID,
				submitted: testCeremonyID, inQuery: true,
				authState: ceremony.AuthStateRequiresConsent, btn: "btnSubmit",
			},
			{
				// The check runs before the btnSubmit/btnCancel dispatch, so a stale CANCEL
				// cannot clear the live ceremony's auth context. ClearAuthContext has no
				// expectation here, so the mock fails the test if it is called at all.
				name: "a stale cancel", stored: testCeremonyID,
				submitted: "another-ceremony-0123456789abcde",
				authState: ceremony.AuthStateRequiresConsent, btn: "btnCancel",
			},
			{
				// The check runs before the AuthState check too, so the replaced ceremony's
				// state produces the 400 mismatch page rather than a 500 naming an internal
				// invariant, which is what the user would have met without this ordering.
				name: "a replaced ceremony that has moved on", stored: testCeremonyID,
				submitted: "another-ceremony-0123456789abcde",
				authState: ceremony.AuthStateLevel1Password, btn: "btnSubmit",
			},
		}

		for _, tc := range staleCases {
			t.Run(tc.name, func(t *testing.T) {
				pageRenderer := handlersmocks.NewPageRenderer(t)
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				permissionChecker := handlersmocks.NewPermissionChecker(t)

				buildHandler := func(ceremonyStore CeremonyStore) http.Handler {
					return buildConsentPost(consentPostDeps{
						pageRenderer:      pageRenderer,
						ceremonyStore:     ceremonyStore,
						database:          database,
						auditLogger:       auditLogger,
						permissionChecker: permissionChecker,
					})
				}

				form := url.Values{}
				if tc.btn == "btnSubmit" {
					form.Add("btnSubmit", "submit")
					form.Add("consent0", "[on]")
				} else {
					form.Add("btnCancel", "cancel")
				}
				target := "/auth/consent"
				if tc.submitted != "" {
					if tc.inQuery {
						target += "?" + url.Values{ceremony.IDField: {tc.submitted}}.Encode()
					} else {
						form.Add(ceremony.IDField, tc.submitted)
					}
				}
				req, _ := http.NewRequest("POST", target, strings.NewReader(form.Encode()))
				req = withSettings(req, &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`})
				req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
				rr := httptest.NewRecorder()

				authContext := ceremony.NewAuthContext(ceremony.Request{
					CeremonyID:   tc.stored,
					ClientID:     "test-client",
					ResponseMode: "query",
					RedirectURI:  "https://example.com/callback",
					State:        "test-state",
				})
				authContext.AuthState = tc.authState
				authContext.UserID = 1
				authContext.Scope = "openid profile email"
				ceremonyStore, cookies := holdingCeremony(t, authContext)
				req = withCookies(req, cookies)
				expectCeremonyMismatchOf(t, pageRenderer, auditLogger, rr, req, authContext)

				buildHandler(ceremonyStore).ServeHTTP(rr, req)

				// Nothing was cleared, nothing was saved and no consent was written: the mocks
				// have no expectation for any of it, and database is empty besides.
				assert.Empty(t, rr.Header().Get("Location"))

				pageRenderer.AssertExpectations(t)
				assertStillHeld(t, ceremonyStore, cookies, authContext)
				database.AssertExpectations(t)
				auditLogger.AssertExpectations(t)
			})
		}
	})

	t.Run("User cancels consent", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com/callback")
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
		form.Add("btnCancel", "cancel")
		form.Add(ceremony.IDField, testCeremonyID)
		req, _ := http.NewRequest("POST", "/auth/consent", strings.NewReader(form.Encode()))
		req = withSettings(req, &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`})
		req = stubValidConsentProof(req, database, userSessionManager, 1)
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID:   testCeremonyID,
			ResponseMode: "query",
			RedirectURI:  "https://example.com/callback",
			State:        "test-state",
		})
		authContext.AuthState = ceremony.AuthStateRequiresConsent
		authContext.UserID = 1
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)
		stubClientProvenanceLookup(database)

		// The clear has to reach the browser, so it must happen before the response is
		// committed. rr.Header() is the live map the handler and this stub share, so it shows
		// the sentinel under either ordering; rr.Result() reads the snapshot taken when the
		// status line was written, which is the only unit-tier view that tells them apart.
		const clearedContextCookie = "cleared-auth-context"
		ceremonyStore.On("ClearAuthContext", rr, req, testCeremonyID).Run(func(args mock.Arguments) {
			args.Get(0).(http.ResponseWriter).Header().Set("Set-Cookie", clearedContextCookie)
		}).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusSeeOther, rr.Code)
		assert.Contains(t, rr.Header().Get("Location"), "https://example.com/callback?error=access_denied")

		assert.Equal(t, clearedContextCookie, rr.Result().Header.Get("Set-Cookie"),
			"the auth context must be cleared before the client response is committed")

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
	})

	t.Run("User cancels consent, failing clear - server_error to the client", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com/callback")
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
		form.Add("btnCancel", "cancel")
		form.Add(ceremony.IDField, testCeremonyID)
		req, _ := http.NewRequest("POST", "/auth/consent", strings.NewReader(form.Encode()))
		req = withSettings(req, &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`})
		req = stubValidConsentProof(req, database, userSessionManager, 1)
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID:   testCeremonyID,
			ResponseMode: "query",
			RedirectURI:  "https://example.com/callback",
			State:        "test-state",
		})
		authContext.AuthState = ceremony.AuthStateRequiresConsent
		authContext.UserID = 1
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)
		stubClientProvenanceLookup(database)

		// A failed clear writes no cookie, so the browser keeps the auth context whatever the
		// handler does next. The client is still owed its error response, and server_error is
		// the code RFC 6749 4.1.2.1 mints for a fault that cannot travel as a 500.
		ceremonyStore.On("ClearAuthContext", rr, req, testCeremonyID).Return(errors.New("the session store is unreachable"))

		handler.ServeHTTP(rr, req)

		// pageRenderer has no InternalServerError expectation, so the mock fails the test if the
		// handler answers with a bare 500 instead of redirecting the client.
		assert.Equal(t, http.StatusSeeOther, rr.Code)
		location := rr.Result().Header.Get("Location")
		assert.Contains(t, location, "error=server_error")
		assert.Contains(t, location, "error_description=Internal+server+error")
		assert.NotContains(t, location, "access_denied")

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
	})

	t.Run("User cancels consent, failing clear and an unusable form_post template - last-resort 500", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com/callback")
		auditLogger := handlersmocks.NewAuditLogger(t)

		// Deliberately malformed, an unclosed action, so template.ParseFS fails and
		// redirToClientWithError returns "unable to parse template" instead of committing.
		// form_post is the only response mode whose arm can fail after the redirect URI has
		// been validated, so it is how this branch is reached at all.
		templateFS := fstest.MapFS{
			"form_post.html": {Data: []byte(`<form action="{{ .redirectURI`)},
		}

		permissionChecker := handlersmocks.NewPermissionChecker(t)

		handler := buildConsentPost(consentPostDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			templateFS:         templateFS,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
		})

		form := url.Values{}
		form.Add("btnCancel", "cancel")
		form.Add(ceremony.IDField, testCeremonyID)
		req, _ := http.NewRequest("POST", "/auth/consent", strings.NewReader(form.Encode()))
		req = withSettings(req, &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`})
		req = stubValidConsentProof(req, database, userSessionManager, 1)
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID:   testCeremonyID,
			ResponseMode: "form_post",
			RedirectURI:  "https://example.com/callback",
			State:        "test-state",
		})
		authContext.AuthState = ceremony.AuthStateRequiresConsent
		authContext.UserID = 1
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)
		stubClientProvenanceLookup(database)

		ceremonyStore.On("ClearAuthContext", rr, req, testCeremonyID).Return(errors.New("the session store is unreachable"))

		// The clear failed and the server_error response the client is owed cannot be built
		// either, so there is nowhere left to send it and the 500 is the last resort. Without
		// this expectation the handler would answer nothing at all.
		pageRenderer.On("InternalServerError", rr, req, mock.MatchedBy(func(err error) bool {
			return strings.Contains(err.Error(), "unable to parse template")
		})).Once()

		handler.ServeHTTP(rr, req)

		// Nothing reached the client: the form_post arm fails before it writes, and the 500 is
		// the mock's, so no redirect is committed.
		assert.Empty(t, rr.Result().Header.Get("Location"))

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
	})

	t.Run("User cancels consent, unusable form_post template - 500 when the refusal itself cannot be sent", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com/callback")
		auditLogger := handlersmocks.NewAuditLogger(t)

		templateFS := fstest.MapFS{
			"form_post.html": {Data: []byte(`<form action="{{ .redirectURI`)},
		}

		permissionChecker := handlersmocks.NewPermissionChecker(t)

		handler := buildConsentPost(consentPostDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			templateFS:         templateFS,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
		})

		form := url.Values{}
		form.Add("btnCancel", "cancel")
		form.Add(ceremony.IDField, testCeremonyID)
		req, _ := http.NewRequest("POST", "/auth/consent", strings.NewReader(form.Encode()))
		req = withSettings(req, &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`})
		req = stubValidConsentProof(req, database, userSessionManager, 1)
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID:   testCeremonyID,
			ResponseMode: "form_post",
			RedirectURI:  "https://example.com/callback",
			State:        "test-state",
		})
		authContext.AuthState = ceremony.AuthStateRequiresConsent
		authContext.UserID = 1
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)
		stubClientProvenanceLookup(database)

		// The other half of the same family: here the clear succeeds and it is the ordinary
		// refusal that cannot be committed. This is the site's second and pre-existing 500,
		// pinned separately so a future edit cannot delete either copy unnoticed.
		ceremonyStore.On("ClearAuthContext", rr, req, testCeremonyID).Return(nil)

		pageRenderer.On("InternalServerError", rr, req, mock.MatchedBy(func(err error) bool {
			return strings.Contains(err.Error(), "unable to parse template")
		})).Once()

		handler.ServeHTTP(rr, req)

		assert.Empty(t, rr.Result().Header.Get("Location"))

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
	})

	t.Run("User provides consent", func(t *testing.T) {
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

		stubUserHoldsEveryScope(permissionChecker)

		form := url.Values{}
		form.Add("btnSubmit", "submit")
		form.Add(ceremony.IDField, testCeremonyID)
		form.Add("consent0", "openid")
		form.Add("consent1", "profile")
		req, _ := http.NewRequest("POST", "/auth/consent", strings.NewReader(form.Encode()))
		req = withSettings(req, &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`})
		req = stubValidConsentSession(req, database, userSessionManager, 1)
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateRequiresConsent
		authContext.UserID = 1
		authContext.Scope = "openid profile email"
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "test-client",
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		user := &record.User{ID: 1, Enabled: true}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		datamocks.ExpectRunInTransaction(database, consentSaveTx)
		database.On("GetConsentByUserIDAndClientID", mock.Anything, consentSaveTx, int64(1), int64(1)).Return(nil, nil)

		database.On("CreateUserConsent", mock.Anything, consentSaveTx, mock.MatchedBy(func(consent *record.UserConsent) bool {
			return consent.UserID == 1 && consent.ClientID == 1 && consent.Scope == "openid profile"
		})).Return(nil)

		auditLogger.On("Log", mock.Anything, audit.EventSavedConsent, mock.Anything).Return()

		ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateReadyToIssueCode && ac.ConsentedScope == "openid profile"
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusSeeOther, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/issue?ceremony="+testCeremonyID, rr.Header().Get("Location"))

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	t.Run("a ceremony replaced before the save answers no longer active", func(t *testing.T) {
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

		stubUserHoldsEveryScope(permissionChecker)

		form := url.Values{}
		form.Add("btnSubmit", "submit")
		form.Add(ceremony.IDField, testCeremonyID)
		form.Add("consent0", "openid")
		form.Add("consent1", "profile")
		req, _ := http.NewRequest("POST", "/auth/consent", strings.NewReader(form.Encode()))
		req = withSettings(req, &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`})
		req = stubValidConsentSession(req, database, userSessionManager, 1)
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateRequiresConsent
		authContext.UserID = 1
		authContext.Scope = "openid profile email"
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(
			&record.Client{ID: 1, ClientIdentifier: "test-client"}, nil)
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{ID: 1, Enabled: true}, nil)

		// The consent is the user's, given before the save, and stands as the stored consent
		// stands whatever the browser then holds.
		datamocks.ExpectRunInTransaction(database, consentSaveTx)
		database.On("GetConsentByUserIDAndClientID", mock.Anything, consentSaveTx, int64(1), int64(1)).Return(nil, nil)
		database.On("CreateUserConsent", mock.Anything, consentSaveTx, mock.Anything).Return(nil)
		auditLogger.On("Log", mock.Anything, audit.EventSavedConsent, mock.Anything).Return().Once()

		expectStepSaveReplaced(t, ceremonyStore, pageRenderer, rr, req)

		handler.ServeHTTP(rr, req)

		assertAnsweredNoLongerActive(t, rr)
		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	t.Run("Partial consent given", func(t *testing.T) {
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

		stubUserHoldsEveryScope(permissionChecker)

		form := url.Values{}
		form.Add("btnSubmit", "submit")
		form.Add(ceremony.IDField, testCeremonyID)
		form.Add("consent0", "openid")
		form.Add("consent1", "profile")
		req, _ := http.NewRequest("POST", "/auth/consent", strings.NewReader(form.Encode()))
		req = withSettings(req, &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`})
		req = stubValidConsentSession(req, database, userSessionManager, 1)
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateRequiresConsent
		authContext.UserID = 1
		authContext.Scope = "openid profile email"
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "test-client",
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		user := &record.User{ID: 1, Enabled: true}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		existingConsent := &record.UserConsent{
			ID:       1,
			UserID:   1,
			ClientID: 1,
			Scope:    "openid",
		}
		datamocks.ExpectRunInTransaction(database, consentSaveTx)
		database.On("GetConsentByUserIDAndClientID", mock.Anything, consentSaveTx, int64(1), int64(1)).Return(existingConsent, nil)

		database.On("UpdateUserConsent", mock.Anything, consentSaveTx, mock.MatchedBy(func(consent *record.UserConsent) bool {
			return consent.UserID == 1 && consent.ClientID == 1 && consent.Scope == "openid profile"
		})).Return(nil)

		auditLogger.On("Log", mock.Anything, audit.EventSavedConsent, mock.Anything).Return()

		ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateReadyToIssueCode && ac.ConsentedScope == "openid profile"
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusSeeOther, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/issue?ceremony="+testCeremonyID, rr.Header().Get("Location"))

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	// The consent record is filtered against the permissions the user holds NOW, not the ones the
	// screen was rendered from. The row grants nothing on its own, but it suppresses the consent
	// screen on later ceremonies, so a scope the user no longer holds must never be written into
	// it (#241 decision 3).
	t.Run("A ticked scope the user no longer holds is not recorded", func(t *testing.T) {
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
		form.Add("consent0", "openid")
		form.Add("consent1", "backend:read")
		form.Add("consent2", "backend:write")
		req, _ := http.NewRequest("POST", "/auth/consent", strings.NewReader(form.Encode()))
		req = withSettings(req, &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`})
		req = stubValidConsentSession(req, database, userSessionManager, 1)
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateRequiresConsent
		authContext.UserID = 1
		authContext.Scope = "openid backend:read backend:write"
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		client := &record.Client{ID: 1, ClientIdentifier: "test-client"}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		user := &record.User{ID: 1, Enabled: true}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		// The whole ticked selection is what the filter is asked about, and backend:write is what
		// it takes away. Matched exactly rather than with mock.Anything, so a future edit that
		// filters something other than the selection fails here rather than passing.
		permissionChecker.On("FilterOutScopesWhereUserIsNotAuthorized",
			mock.Anything, "openid backend:read backend:write", user).Return("openid backend:read", nil)

		datamocks.ExpectRunInTransaction(database, consentSaveTx)
		database.On("GetConsentByUserIDAndClientID", mock.Anything, consentSaveTx, int64(1), int64(1)).Return(nil, nil)

		var persisted *record.UserConsent
		database.On("CreateUserConsent", mock.Anything, consentSaveTx, mock.MatchedBy(func(consent *record.UserConsent) bool {
			persisted = consent
			return true
		})).Return(nil)

		auditLogger.On("Log", mock.Anything, audit.EventSavedConsent, mock.Anything).Return()

		var saved *ceremony.AuthContext
		ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			saved = ac
			return true
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusSeeOther, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/issue?ceremony="+testCeremonyID, rr.Header().Get("Location"))

		if assert.NotNil(t, persisted) {
			assert.Equal(t, "openid backend:read", persisted.Scope,
				"a permission the user no longer holds must not reach the consent record")
		}
		if assert.NotNil(t, saved) {
			assert.Equal(t, "openid backend:read", saved.ConsentedScope,
				"the ceremony carries the filtered grant forward, not the ticked one")
		}

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	// The filter's own failure, which is a third outcome and not either empty case. It fails CLOSED
	// and nothing observed that until the final review: treating the error as "keep the submitted
	// selection" left the whole authserver internal tier green, which is the mutation that survived.
	//
	// It matters because the empty string is this seam's REFUSAL signal, so a filter that errors and
	// a filter that removed everything return the same value. Reading err first is the only thing
	// keeping them apart, and a fail-open would write a consent row naming permissions the user does
	// not hold, which is precisely the row #241 decision 3 added the filter to prevent.
	//
	// No expectation is registered for the consent read, either consent write, the audit or the
	// context save, so a call reaching any of them fails the case. That absence IS the assertion.
	t.Run("The filter failing closed records nothing", func(t *testing.T) {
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
		form.Add("consent0", "openid")
		form.Add("consent1", "backend:read")
		req, _ := http.NewRequest("POST", "/auth/consent", strings.NewReader(form.Encode()))
		req = withSettings(req, &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`})
		req = stubValidConsentSession(req, database, userSessionManager, 1)
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateRequiresConsent
		authContext.UserID = 1
		authContext.Scope = "openid backend:read"
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		client := &record.Client{ID: 1, ClientIdentifier: "test-client"}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		user := &record.User{ID: 1, Enabled: true}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		permissionChecker.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, "openid backend:read", user).
			Return("", errors.New("permission filter sentinel"))

		pageRenderer.On("InternalServerError", rr, req, mock.MatchedBy(func(err error) bool {
			return err != nil && strings.Contains(err.Error(), "permission filter sentinel")
		})).Return()

		handler.ServeHTTP(rr, req)

		assert.Empty(t, rr.Header().Get("Location"),
			"a filter that could not answer must not send the ceremony on to /auth/issue")

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		permissionChecker.AssertExpectations(t)
	})

	// The second empty case, and the reason there are two. "No consent given" above answers a user
	// who ticked nothing, which is a choice they made; this answers a selection an administrator
	// emptied, which is not. Both are access_denied and the descriptions are what tell them apart.
	t.Run("A selection the filter empties is refused, and says so differently", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com/callback")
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
		form.Add("consent0", "backend:read")
		req, _ := http.NewRequest("POST", "/auth/consent", strings.NewReader(form.Encode()))
		req = withSettings(req, &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`})
		req = stubValidConsentSession(req, database, userSessionManager, 1)
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID:   testCeremonyID,
			ClientID:     "test-client",
			ResponseMode: "query",
			RedirectURI:  "https://example.com/callback",
			State:        "test-state",
		})
		authContext.AuthState = ceremony.AuthStateRequiresConsent
		authContext.UserID = 1
		authContext.Scope = "backend:read"
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		client := &record.Client{ID: 1, ClientIdentifier: "test-client"}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		user := &record.User{ID: 1, Enabled: true}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		permissionChecker.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, "backend:read", user).
			Return("", nil)

		// The clear has to land on the wire before the redirect commits, so the sentinel is the
		// same one the two older refusals use (#141).
		const clearedContextCookie = "cleared-auth-context"
		ceremonyStore.On("ClearAuthContext", rr, req, testCeremonyID).Run(func(args mock.Arguments) {
			args.Get(0).(http.ResponseWriter).Header().Set("Set-Cookie", clearedContextCookie)
		}).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusSeeOther, rr.Code)

		location, err := url.Parse(rr.Header().Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, "access_denied", location.Query().Get("error"))
		assert.Equal(t, "The user is not authorized to access any of the requested scopes",
			location.Query().Get("error_description"),
			"an emptied selection is /auth/completed's condition arriving later, and takes its wording")

		assert.Equal(t, clearedContextCookie, rr.Result().Header.Get("Set-Cookie"),
			"the auth context must be cleared before the client response is committed")

		// No consent row is read and none is written, which the mock enforces by having no
		// expectation for either call.
		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	// #903 decision 2: when an administrator removes every permission the user ticked on the
	// consent screen and leaves offline_access alone, the submission is refused with the same
	// "nothing left" answer and warning log, and no consent is read or written.
	t.Run("A selection the filter reduces to offline_access alone is refused with a warning log", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com/callback")
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)
		logs := logtest.CaptureSlog(t)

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
		form.Add("consent1", "on")
		req, _ := http.NewRequest("POST", "/auth/consent", strings.NewReader(form.Encode()))
		req = withSettings(req, &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`})
		req = stubValidConsentSession(req, database, userSessionManager, 1)
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID:   testCeremonyID,
			ClientID:     "test-client",
			ResponseMode: "query",
			RedirectURI:  "https://example.com/callback",
			State:        "test-state",
		})
		authContext.AuthState = ceremony.AuthStateRequiresConsent
		authContext.UserID = 1
		authContext.Scope = "offline_access backend:read"
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		client := &record.Client{ID: 1, ClientIdentifier: "test-client"}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		user := &record.User{ID: 1, Enabled: true}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		permissionChecker.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, "offline_access backend:read", user).
			Return("offline_access", nil)

		const clearedContextCookie = "cleared-auth-context"
		ceremonyStore.On("ClearAuthContext", rr, req, testCeremonyID).Run(func(args mock.Arguments) {
			args.Get(0).(http.ResponseWriter).Header().Set("Set-Cookie", clearedContextCookie)
		}).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusSeeOther, rr.Code)

		location, err := url.Parse(rr.Header().Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, "access_denied", location.Query().Get("error"))
		assert.Equal(t, "The user is not authorized to access any of the requested scopes",
			location.Query().Get("error_description"))
		assert.Equal(t, "test-state", location.Query().Get("state"))

		assert.Equal(t, clearedContextCookie, rr.Result().Header.Get("Set-Cookie"),
			"the auth context must be cleared before the client response is committed")

		warning, ok := warningSaying(t, logs, "the consented selection holds no permission the user still has, so no consent is recorded")
		if ok {
			assert.EqualValues(t, 1, warning.Attrs["user_id"])
			assert.Equal(t, "test-client", warning.Attrs["client_identifier"])
		}

		// No consent row is read and none is written, and no audit event is recorded.
		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		permissionChecker.AssertExpectations(t)
	})

	// #903 decision 3: approving with only offline_access ticked is the user's choice, answered as
	// a declined consent before reading the user's permissions, with no warning log and no consent
	// read or written.
	t.Run("Approving with only offline_access ticked is refused as declined before reading permissions", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com/callback")
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)
		logs := logtest.CaptureSlog(t)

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
		req = stubValidConsentProof(req, database, userSessionManager, 1)
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID:   testCeremonyID,
			ClientID:     "test-client",
			ResponseMode: "query",
			RedirectURI:  "https://example.com/callback",
			State:        "test-state",
		})
		authContext.AuthState = ceremony.AuthStateRequiresConsent
		authContext.UserID = 1
		authContext.Scope = "offline_access openid"
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)
		stubClientProvenanceLookup(database)

		const clearedContextCookie = "cleared-auth-context"
		ceremonyStore.On("ClearAuthContext", rr, req, testCeremonyID).Run(func(args mock.Arguments) {
			args.Get(0).(http.ResponseWriter).Header().Set("Set-Cookie", clearedContextCookie)
		}).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusSeeOther, rr.Code)

		location, err := url.Parse(rr.Header().Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, "access_denied", location.Query().Get("error"))
		assert.Equal(t, "The user did not provide consent", location.Query().Get("error_description"))
		assert.Equal(t, "test-state", location.Query().Get("state"))

		assert.Equal(t, clearedContextCookie, rr.Result().Header.Get("Set-Cookie"),
			"the auth context must be cleared before the client response is committed")

		noRecordSays(t, logs, "the consented selection holds no permission")

		// No permission filter, no consent read/write, and no audit event.
		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		permissionChecker.AssertExpectations(t)
	})

	// #907 / #903 decision 9: for an implicit response type that asks for an ID token, unticking
	// openid and approving the remaining scopes is answered as a declined consent before reading
	// permissions, with no warning log, no consent saved and no audit event.
	for _, responseType := range []string{"id_token", "id_token token", "token id_token"} {
		t.Run("Implicit "+responseType+" with openid unticked is refused as declined before reading permissions", func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			ceremonyStore := handlersmocks.NewCeremonyStore(t)
			userSessionManager := handlersmocks.NewUserSessionManager(t)
			database := datamocks.NewDatabase(t)
			stubRegisteredRedirectURI(database, "https://example.com/callback")
			auditLogger := handlersmocks.NewAuditLogger(t)
			permissionChecker := handlersmocks.NewPermissionChecker(t)
			logs := logtest.CaptureSlog(t)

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
			form.Add("consent1", "on") // profile ticked; consent0 (openid) left unticked
			req, _ := http.NewRequest("POST", "/auth/consent", strings.NewReader(form.Encode()))
			req = withSettings(req, &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`})
			req = stubValidConsentProof(req, database, userSessionManager, 1)
			req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
			rr := httptest.NewRecorder()

			authContext := ceremony.NewAuthContext(ceremony.Request{
				CeremonyID:   testCeremonyID,
				ClientID:     "test-client",
				ResponseType: responseType,
				ResponseMode: "fragment",
				RedirectURI:  "https://example.com/callback",
				State:        "test-state",
			})
			authContext.AuthState = ceremony.AuthStateRequiresConsent
			authContext.UserID = 1
			authContext.Scope = "openid profile"
			ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)
			stubClientProvenanceLookup(database)

			const clearedContextCookie = "cleared-auth-context"
			ceremonyStore.On("ClearAuthContext", rr, req, testCeremonyID).Run(func(args mock.Arguments) {
				args.Get(0).(http.ResponseWriter).Header().Set("Set-Cookie", clearedContextCookie)
			}).Return(nil)

			handler.ServeHTTP(rr, req)

			assert.Equal(t, http.StatusSeeOther, rr.Code)

			location, err := url.Parse(rr.Header().Get("Location"))
			require.NoError(t, err)
			assert.Empty(t, location.RawQuery, "an implicit error travels in the fragment")
			fragmentParams, err := url.ParseQuery(location.Fragment)
			require.NoError(t, err)
			assert.Equal(t, "access_denied", fragmentParams.Get("error"))
			assert.Equal(t, "The user did not provide consent", fragmentParams.Get("error_description"))
			assert.Equal(t, "test-state", fragmentParams.Get("state"))
			assert.Empty(t, fragmentParams.Get("id_token"))
			assert.Empty(t, fragmentParams.Get("access_token"))

			assert.Equal(t, clearedContextCookie, rr.Result().Header.Get("Set-Cookie"),
				"the auth context must be cleared before the client response is committed")

			noRecordSays(t, logs, "the consented selection holds no permission")

			// No permission filter, no consent read/write, and no audit event.
			pageRenderer.AssertExpectations(t)
			ceremonyStore.AssertExpectations(t)
			database.AssertExpectations(t)
			auditLogger.AssertExpectations(t)
			permissionChecker.AssertExpectations(t)
		})
	}

	// #907 / #903 decision 9: response_type=token asks for no ID token, so unticking openid stays
	// allowed and saves consent for the remaining scopes.
	t.Run("Implicit token with openid unticked saves consent and continues to issuance", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)
		stubUserHoldsEveryScope(permissionChecker)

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
		form.Add("consent1", "on") // profile ticked; consent0 (openid) left unticked
		req, _ := http.NewRequest("POST", "/auth/consent", strings.NewReader(form.Encode()))
		req = withSettings(req, &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`})
		req = stubValidConsentSession(req, database, userSessionManager, 1)
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID:   testCeremonyID,
			ClientID:     "test-client",
			ResponseType: "token",
			ResponseMode: "fragment",
			RedirectURI:  "https://example.com/callback",
			State:        "test-state",
		})
		authContext.AuthState = ceremony.AuthStateRequiresConsent
		authContext.UserID = 1
		authContext.Scope = "openid profile"
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		client := &record.Client{ID: 1, ClientIdentifier: "test-client"}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)
		user := &record.User{ID: 1, Enabled: true}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		datamocks.ExpectRunInTransaction(database, consentSaveTx)
		database.On("GetConsentByUserIDAndClientID", mock.Anything, consentSaveTx, int64(1), int64(1)).Return(nil, nil)
		database.On("CreateUserConsent", mock.Anything, consentSaveTx, mock.MatchedBy(func(c *record.UserConsent) bool {
			return c.UserID == 1 && c.ClientID == 1 && c.Scope == "profile"
		})).Run(func(args mock.Arguments) {
			args.Get(2).(*record.UserConsent).ID = 77
		}).Return(nil)

		auditLogger.On("Log", mock.Anything, audit.EventSavedConsent, map[string]interface{}{
			"user_id":    int64(1),
			"client_id":  int64(1),
			"consent_id": int64(77),
		}).Return()

		ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateReadyToIssueCode && ac.ConsentedScope == "profile"
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusSeeOther, rr.Code)
		assertStepLocation(t, rr.Header().Get("Location"), "/auth/issue")
		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		permissionChecker.AssertExpectations(t)
	})

	// The refusal above answers the client by redirect, so it has the same two failure modes every
	// other refusal in this file pins: the clear can fail, and the response can fail to be
	// produced. The "User cancels consent" and "No consent given" blocks each run that triple; the
	// refusal #241 added landed with none of it, and three mutations against the whole authserver
	// internal tier survived to prove it: server_error swapped for access_denied in the fallback,
	// and each of the two 500s deleted.
	t.Run("A selection the filter empties, failing clear - server_error to the client", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com/callback")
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
		form.Add("consent0", "backend:read")
		req, _ := http.NewRequest("POST", "/auth/consent", strings.NewReader(form.Encode()))
		req = withSettings(req, &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`})
		req = stubValidConsentSession(req, database, userSessionManager, 1)
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID:   testCeremonyID,
			ClientID:     "test-client",
			ResponseMode: "query",
			RedirectURI:  "https://example.com/callback",
			State:        "test-state",
		})
		authContext.AuthState = ceremony.AuthStateRequiresConsent
		authContext.UserID = 1
		authContext.Scope = "backend:read"
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		client := &record.Client{ID: 1, ClientIdentifier: "test-client"}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		user := &record.User{ID: 1, Enabled: true}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		permissionChecker.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, "backend:read", user).
			Return("", nil)

		// A failed clear writes no cookie, so the browser keeps the auth context whatever happens
		// next. The client is still owed its error response, and server_error is what RFC 6749
		// 4.1.2.1 mints for a fault that cannot travel as a 500.
		ceremonyStore.On("ClearAuthContext", rr, req, testCeremonyID).
			Return(errors.New("the session store is unreachable"))

		handler.ServeHTTP(rr, req)

		// No InternalServerError expectation, so a bare 500 fails the mock rather than passing
		// silently the way it would if the client were simply left unanswered.
		assert.Equal(t, http.StatusSeeOther, rr.Code)
		location := rr.Result().Header.Get("Location")
		assert.Contains(t, location, "error=server_error")
		assert.Contains(t, location, "error_description=Internal+server+error")
		assert.NotContains(t, location, "access_denied",
			"the ordinary refusal's code must not stand in for one the server could not complete")

		// Still no consent row read and none written: a failed clear does not turn the refusal
		// into a grant. The mock enforces it by having no expectation for either call.
		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	t.Run("A selection the filter empties, failing clear and an unusable form_post template - last-resort 500", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com/callback")
		auditLogger := handlersmocks.NewAuditLogger(t)

		// Deliberately malformed, an unclosed action, so template.ParseFS fails and
		// redirToClientWithError returns "unable to parse template" instead of committing.
		// form_post is the only response mode whose arm can fail after the redirect URI has been
		// validated, so it is how this branch is reached at all.
		templateFS := fstest.MapFS{
			"form_post.html": {Data: []byte(`<form action="{{ .redirectURI`)},
		}

		permissionChecker := handlersmocks.NewPermissionChecker(t)

		handler := buildConsentPost(consentPostDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			templateFS:         templateFS,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
		})

		form := url.Values{}
		form.Add("btnSubmit", "submit")
		form.Add(ceremony.IDField, testCeremonyID)
		form.Add("consent0", "backend:read")
		req, _ := http.NewRequest("POST", "/auth/consent", strings.NewReader(form.Encode()))
		req = withSettings(req, &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`})
		req = stubValidConsentSession(req, database, userSessionManager, 1)
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID:   testCeremonyID,
			ClientID:     "test-client",
			ResponseMode: "form_post",
			RedirectURI:  "https://example.com/callback",
			State:        "test-state",
		})
		authContext.AuthState = ceremony.AuthStateRequiresConsent
		authContext.UserID = 1
		authContext.Scope = "backend:read"
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		client := &record.Client{ID: 1, ClientIdentifier: "test-client"}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		user := &record.User{ID: 1, Enabled: true}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		permissionChecker.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, "backend:read", user).
			Return("", nil)

		ceremonyStore.On("ClearAuthContext", rr, req, testCeremonyID).
			Return(errors.New("the session store is unreachable"))

		// The clear failed and the server_error response the client is owed cannot be built
		// either, so there is nowhere left to send it. Without this expectation the handler would
		// answer nothing at all and the case would still pass.
		pageRenderer.On("InternalServerError", rr, req, mock.MatchedBy(func(err error) bool {
			return err != nil && strings.Contains(err.Error(), "unable to parse template")
		})).Once()

		handler.ServeHTTP(rr, req)

		assert.Empty(t, rr.Result().Header.Get("Location"))

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	t.Run("A selection the filter empties, unusable form_post template - 500 when the refusal itself cannot be sent", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com/callback")
		auditLogger := handlersmocks.NewAuditLogger(t)

		templateFS := fstest.MapFS{
			"form_post.html": {Data: []byte(`<form action="{{ .redirectURI`)},
		}

		permissionChecker := handlersmocks.NewPermissionChecker(t)

		handler := buildConsentPost(consentPostDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			templateFS:         templateFS,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
		})

		form := url.Values{}
		form.Add("btnSubmit", "submit")
		form.Add(ceremony.IDField, testCeremonyID)
		form.Add("consent0", "backend:read")
		req, _ := http.NewRequest("POST", "/auth/consent", strings.NewReader(form.Encode()))
		req = withSettings(req, &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`})
		req = stubValidConsentSession(req, database, userSessionManager, 1)
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID:   testCeremonyID,
			ClientID:     "test-client",
			ResponseMode: "form_post",
			RedirectURI:  "https://example.com/callback",
			State:        "test-state",
		})
		authContext.AuthState = ceremony.AuthStateRequiresConsent
		authContext.UserID = 1
		authContext.Scope = "backend:read"
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		client := &record.Client{ID: 1, ClientIdentifier: "test-client"}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		user := &record.User{ID: 1, Enabled: true}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		permissionChecker.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, "backend:read", user).
			Return("", nil)

		// The other half of the same family: here the clear succeeds and it is the ordinary
		// access_denied refusal that cannot be committed. This is the site's second and separate
		// 500, pinned on its own so a future edit cannot delete either copy unnoticed.
		ceremonyStore.On("ClearAuthContext", rr, req, testCeremonyID).Return(nil)

		pageRenderer.On("InternalServerError", rr, req, mock.MatchedBy(func(err error) bool {
			return err != nil && strings.Contains(err.Error(), "unable to parse template")
		})).Once()

		handler.ServeHTTP(rr, req)

		assert.Empty(t, rr.Result().Header.Get("Location"))

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	t.Run("No consent given", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com/callback")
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
		req, _ := http.NewRequest("POST", "/auth/consent", strings.NewReader(form.Encode()))
		req = withSettings(req, &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`})
		req = stubValidConsentProof(req, database, userSessionManager, 1)
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID:   testCeremonyID,
			ResponseMode: "query",
			RedirectURI:  "https://example.com/callback",
			State:        "test-state",
		})
		authContext.AuthState = ceremony.AuthStateRequiresConsent
		authContext.UserID = 1
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)
		stubClientProvenanceLookup(database)

		// Same sentinel as the cancel case, for the second refusal in this handler. This one is
		// reached with btnSubmit and no consent boxes ticked rather than with btnCancel.
		const clearedContextCookie = "cleared-auth-context"
		ceremonyStore.On("ClearAuthContext", rr, req, testCeremonyID).Run(func(args mock.Arguments) {
			args.Get(0).(http.ResponseWriter).Header().Set("Set-Cookie", clearedContextCookie)
		}).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusSeeOther, rr.Code)
		assert.Contains(t, rr.Header().Get("Location"), "https://example.com/callback?error=access_denied")

		// The description is pinned here and in "A selection the filter empties is refused", and
		// the pair is what keeps the two access_denied refusals from collapsing into one: this is
		// a user who chose nothing, and that one is a user whose choice was emptied for them.
		location, err := url.Parse(rr.Header().Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, "The user did not provide consent", location.Query().Get("error_description"))

		assert.Equal(t, clearedContextCookie, rr.Result().Header.Get("Set-Cookie"),
			"the auth context must be cleared before the client response is committed")

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
	})

	t.Run("No consent given, failing clear - server_error to the client", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com/callback")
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
		req, _ := http.NewRequest("POST", "/auth/consent", strings.NewReader(form.Encode()))
		req = withSettings(req, &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`})
		req = stubValidConsentProof(req, database, userSessionManager, 1)
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID:   testCeremonyID,
			ResponseMode: "query",
			RedirectURI:  "https://example.com/callback",
			State:        "test-state",
		})
		authContext.AuthState = ceremony.AuthStateRequiresConsent
		authContext.UserID = 1
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)
		stubClientProvenanceLookup(database)

		ceremonyStore.On("ClearAuthContext", rr, req, testCeremonyID).Return(errors.New("the session store is unreachable"))

		handler.ServeHTTP(rr, req)

		// No InternalServerError expectation, so a bare 500 fails the mock instead of passing
		// silently the way it would if the client were simply left unanswered.
		assert.Equal(t, http.StatusSeeOther, rr.Code)
		location := rr.Result().Header.Get("Location")
		assert.Contains(t, location, "error=server_error")
		assert.Contains(t, location, "error_description=Internal+server+error")
		assert.NotContains(t, location, "access_denied")

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
	})

	t.Run("No consent given, failing clear and an unusable form_post template - last-resort 500", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com/callback")
		auditLogger := handlersmocks.NewAuditLogger(t)

		templateFS := fstest.MapFS{
			"form_post.html": {Data: []byte(`<form action="{{ .redirectURI`)},
		}

		permissionChecker := handlersmocks.NewPermissionChecker(t)

		handler := buildConsentPost(consentPostDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			templateFS:         templateFS,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
		})

		form := url.Values{}
		form.Add("btnSubmit", "submit")
		form.Add(ceremony.IDField, testCeremonyID)
		req, _ := http.NewRequest("POST", "/auth/consent", strings.NewReader(form.Encode()))
		req = withSettings(req, &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`})
		req = stubValidConsentProof(req, database, userSessionManager, 1)
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID:   testCeremonyID,
			ResponseMode: "form_post",
			RedirectURI:  "https://example.com/callback",
			State:        "test-state",
		})
		authContext.AuthState = ceremony.AuthStateRequiresConsent
		authContext.UserID = 1
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)
		stubClientProvenanceLookup(database)

		ceremonyStore.On("ClearAuthContext", rr, req, testCeremonyID).Return(errors.New("the session store is unreachable"))

		pageRenderer.On("InternalServerError", rr, req, mock.MatchedBy(func(err error) bool {
			return strings.Contains(err.Error(), "unable to parse template")
		})).Once()

		handler.ServeHTTP(rr, req)

		assert.Empty(t, rr.Result().Header.Get("Location"))

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
	})

	t.Run("No consent given, unusable form_post template - 500 when the refusal itself cannot be sent", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com/callback")
		auditLogger := handlersmocks.NewAuditLogger(t)

		templateFS := fstest.MapFS{
			"form_post.html": {Data: []byte(`<form action="{{ .redirectURI`)},
		}

		permissionChecker := handlersmocks.NewPermissionChecker(t)

		handler := buildConsentPost(consentPostDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			templateFS:         templateFS,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
		})

		form := url.Values{}
		form.Add("btnSubmit", "submit")
		form.Add(ceremony.IDField, testCeremonyID)
		req, _ := http.NewRequest("POST", "/auth/consent", strings.NewReader(form.Encode()))
		req = withSettings(req, &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`})
		req = stubValidConsentProof(req, database, userSessionManager, 1)
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID:   testCeremonyID,
			ResponseMode: "form_post",
			RedirectURI:  "https://example.com/callback",
			State:        "test-state",
		})
		authContext.AuthState = ceremony.AuthStateRequiresConsent
		authContext.UserID = 1
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)
		stubClientProvenanceLookup(database)

		// The clear succeeds here and the ordinary refusal is what cannot be committed, which
		// is this site's pre-existing 500. It is pinned separately from the last-resort one so
		// a future edit cannot delete either copy unnoticed.
		ceremonyStore.On("ClearAuthContext", rr, req, testCeremonyID).Return(nil)

		pageRenderer.On("InternalServerError", rr, req, mock.MatchedBy(func(err error) bool {
			return strings.Contains(err.Error(), "unable to parse template")
		})).Once()

		handler.ServeHTTP(rr, req)

		assert.Empty(t, rr.Result().Header.Get("Location"))

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
	})

	// The consent checkboxes are named positionally, consent0 .. consentN, and the handler used
	// to match them with strings.Contains against one joined string of every submitted key.
	// "consent1" is a substring of "consent10", so a scope the user had unchecked was granted
	// from 11 scopes upwards. These cases pin the exact-key lookup, the body-only source and the
	// refusal gate that decides on matched scopes rather than on submitted keys (#79).
	t.Run("Exact-key consent selection", func(t *testing.T) {

		// Indices 0 to 2 are real OIDC scopes and the rest are resource:permission pairs, which
		// is the shape of a request large enough to collide: eight permissions on top of the
		// three built-in scopes is 11.
		scopeList := func(n int) []string {
			scopes := make([]string, 0, n)
			for i := 0; i < n; i++ {
				switch i {
				case 0:
					scopes = append(scopes, "openid")
				case 1:
					scopes = append(scopes, "profile")
				case 2:
					scopes = append(scopes, "email")
				default:
					scopes = append(scopes, fmt.Sprintf("resource%d:permission%d", i, i))
				}
			}
			return scopes
		}

		allBut := func(n int, denied int) []int {
			indices := make([]int, 0, n-1)
			for i := 0; i < n; i++ {
				if i != denied {
					indices = append(indices, i)
				}
			}
			return indices
		}

		// A submitted body carrying btnSubmit and one key per checked index, which is what the
		// browser sends for consent.html.
		checked := func(indices ...int) url.Values {
			form := url.Values{}
			form.Add("btnSubmit", "submit")
			form.Add(ceremony.IDField, testCeremonyID)
			for _, idx := range indices {
				form.Add(fmt.Sprintf("consent%d", idx), "[on]")
			}
			return form
		}

		type consentCase struct {
			name        string
			scopeCount  int
			query       url.Values // keys in the URL query, never in the body
			body        url.Values // keys in the POST body
			rawBody     string     // wins over body, for orderings url.Values.Encode cannot express
			contentType string     // empty means application/x-www-form-urlencoded
			granted     []int      // indices expected to be granted; nil means the request is refused
			// ceremonyMismatch means the refusal happens at the ceremony gate rather than at the
			// consent gate, so the answer is the 400 page and not access_denied.
			ceremonyMismatch bool
		}

		cases := []consentCase{
			{
				// Two collisions at once: consent1 sits inside consent10..19 and the count
				// crosses 20 as well.
				name: "21 scopes, index 1 denied", scopeCount: 21,
				body: checked(allBut(21, 1)...), granted: allBut(21, 1),
			},
			{
				// The second over-granting pair the probe found: consent2 inside consent20.
				name: "21 scopes, index 2 denied", scopeCount: 21,
				body: checked(allBut(21, 2)...), granted: allBut(21, 2),
			},
			{
				// The control, one below the boundary. It passes under the old match too, and
				// it is here to say where the boundary is rather than to catch anything.
				name: "10 scopes, index 1 denied, below the collision boundary", scopeCount: 10,
				body: checked(allBut(10, 1)...), granted: allBut(10, 1),
			},
			{
				name: "one box checked", scopeCount: 3,
				body: checked(0), granted: []int{0},
			},
			{
				name: "every box checked", scopeCount: 3,
				body: checked(0, 1, 2), granted: []int{0, 1, 2},
			},
			{
				// The granted order comes from the scope list, never from the body.
				name: "indices submitted out of order", scopeCount: 3,
				rawBody: "consent2=%5Bon%5D&consent0=%5Bon%5D&btnSubmit=submit&ceremonyId=" + testCeremonyID,
				granted: []int{0, 2},
			},
			{
				// Fails closed: nothing beginning consent arrived at all.
				name: "no box checked", scopeCount: 11,
				body: url.Values{"btnSubmit": {"submit"}, ceremony.IDField: {testCeremonyID}}, granted: nil,
			},
			{
				// A key naming no index used to pass the refusal gate, persist an empty consent
				// and leave the issuers to fall back to the full requested scope.
				name: "a key naming no index", scopeCount: 3,
				body: checked(99), granted: nil,
			},
			{
				name: "a non-numeric consent key", scopeCount: 3,
				body:    url.Values{"btnSubmit": {"submit"}, "consentX": {"[on]"}, ceremony.IDField: {testCeremonyID}},
				granted: nil,
			},
			{
				// The query cannot grant on its own: this form posts to action="", so r.Form
				// would have merged /auth/consent?consent1=on into the submission.
				name: "a consent key in the query alone", scopeCount: 3,
				query: url.Values{"consent1": {"[on]"}},
				body:  url.Values{"btnSubmit": {"submit"}, ceremony.IDField: {testCeremonyID}}, granted: nil,
			},
			{
				// The other direction: a real submission does not launder the query key
				// travelling alongside it.
				name: "a consent key in the query beside a real submission", scopeCount: 3,
				query: url.Values{"consent1": {"[on]"}},
				body:  checked(0), granted: []int{0},
			},
			{
				// The action controls come from the body too. This is a click on Cancel with every
				// box still checked, which is what the browser posts, on a consent screen reached
				// at /auth/consent?btnSubmit=submit. r.FormValue found the query's btnSubmit where
				// the body carried only btnCancel, so the user's refusal granted all three scopes.
				// No consent write is expected on the database mock, so persisting anything fails
				// this case rather than merely changing the redirect (#79).
				name: "a cancel submission with btnSubmit in the query", scopeCount: 3,
				query: url.Values{"btnSubmit": {"submit"}},
				body: url.Values{
					"btnCancel": {"cancel"}, ceremony.IDField: {testCeremonyID},
					"consent0": {"[on]"}, "consent1": {"[on]"}, "consent2": {"[on]"},
				},
				granted: nil,
			},
			{
				// No browser sends both controls, so a body that does is hand-built. Approval
				// needs the submit control alone and this is refused rather than resolved in
				// favour of granting (#79).
				name: "both action buttons in the body", scopeCount: 3,
				body: url.Values{
					"btnSubmit": {"submit"}, "btnCancel": {"cancel"},
					ceremony.IDField: {testCeremonyID}, "consent0": {"[on]"},
				},
				granted: nil,
			},
			{
				// The value is checked, not merely the key's presence. consent.html sends
				// btnSubmit=submit and nothing else does, so anything carrying the key with
				// another value is hand-built and is refused. Without this case the predicate
				// weakens to PostForm.Has("btnSubmit") and the suite stays green (#79).
				name: "btnSubmit carrying a value no button sends", scopeCount: 3,
				body: url.Values{
					"btnSubmit": {"yes"}, ceremony.IDField: {testCeremonyID}, "consent0": {"[on]"},
				},
				granted: nil,
			},
			{
				// Fails closed on the action too, not only on the selection: a body naming
				// neither control is not a click on anything, so it grants nothing however many
				// boxes it carries. Without this case a predicate that approves when both keys
				// are absent stays green (#79).
				name: "neither action button in the body", scopeCount: 3,
				body: url.Values{
					ceremony.IDField: {testCeremonyID}, "consent0": {"[on]"},
				},
				granted: nil,
			},
			{
				// The mirror of the cancel case above, and the direction that costs a grant
				// rather than leaking one: a crafted /auth/consent?btnCancel=cancel must not
				// turn the user's real click on Submit into a refusal. Reading the cancel
				// control from merged r.Form rather than the body would do exactly that, and
				// nothing else in the table notices (#79).
				name: "a cancel control in the query beside a real submission", scopeCount: 3,
				query:   url.Values{"btnCancel": {"cancel"}},
				body:    checked(0),
				granted: []int{0},
			},
			{
				// An unparsed body leaves r.PostForm empty, so nothing is granted. Since the
				// ceremony binding landed the refusal happens one gate earlier and shows the
				// mismatch page instead of access_denied: the ceremony id is read from the body
				// too, so a body Go will not parse names no ceremony. Both are refusals and the
				// selection's own fail-closed behaviour is still pinned by "no box checked" and
				// "a key naming no index", which do parse (#79).
				name: "a body Go will not parse", scopeCount: 3,
				query: url.Values{"btnSubmit": {"submit"}},
				//nolint:goconst // the body is deliberately spelled out here
				rawBody: "consent0=%5Bon%5D", contentType: "text/plain",
				granted: nil, ceremonyMismatch: true,
			},
		}

		// Every index of an 11-scope request denied in turn, covering the full collision boundary
		// (under the old substring match index 1 was granted anyway because "consent1" sits inside
		// "consent10").
		for denied := 0; denied < 11; denied++ {
			cases = append(cases, consentCase{
				name:       fmt.Sprintf("11 scopes, only index %d denied", denied),
				scopeCount: 11,
				body:       checked(allBut(11, denied)...),
				granted:    allBut(11, denied),
			})
		}

		for _, tc := range cases {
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

				scopes := scopeList(tc.scopeCount)

				target := "/auth/consent"
				if len(tc.query) > 0 {
					target += "?" + tc.query.Encode()
				}
				body := tc.rawBody
				if body == "" {
					body = tc.body.Encode()
				}
				contentType := tc.contentType
				if contentType == "" {
					contentType = "application/x-www-form-urlencoded"
				}
				req, _ := http.NewRequest("POST", target, strings.NewReader(body))
				req = withSettings(req, &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`})
				req.Header.Add("Content-Type", contentType)
				rr := httptest.NewRecorder()

				authContext := ceremony.NewAuthContext(ceremony.Request{
					CeremonyID:   testCeremonyID,
					ClientID:     "test-client",
					ResponseMode: "query",
					RedirectURI:  "https://example.com/callback",
					State:        "test-state",
				})
				authContext.AuthState = ceremony.AuthStateRequiresConsent
				authContext.UserID = 1
				authContext.Scope = strings.Join(scopes, " ")
				if !tc.ceremonyMismatch {
					ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)
				}

				switch {
				case tc.ceremonyMismatch:
					// The real store, whose read of the ceremony the body names is what refuses it.
					heldStore, cookies := holdingCeremony(t, authContext)
					req = withCookies(req, cookies)
					expectCeremonyMismatchOf(t, pageRenderer, auditLogger, rr, req, authContext)

					buildConsentPost(consentPostDeps{
						pageRenderer:       pageRenderer,
						ceremonyStore:      heldStore,
						userSessionManager: userSessionManager,
						database:           database,
						auditLogger:        auditLogger,
						permissionChecker:  permissionChecker,
					}).ServeHTTP(rr, req)

					// Nothing was cleared and nothing was saved: the ceremony is held as it was.
					assert.Empty(t, rr.Header().Get("Location"))
					assertStillHeld(t, heldStore, cookies, authContext)
				case tc.granted == nil:
					req = stubValidConsentProof(req, database, userSessionManager, 1)
					stubClientProvenanceLookup(database)
					// Only this branch emits, so only this branch reaches the emitter's
					// registration read. Stubbing it above the split would leave the approving
					// rows carrying an expectation nothing calls.
					stubRegisteredRedirectURI(database, "https://example.com/callback")
					ceremonyStore.On("ClearAuthContext", rr, req, testCeremonyID).Return(nil)

					handler.ServeHTTP(rr, req)

					assert.Equal(t, http.StatusSeeOther, rr.Code)
					assert.Contains(t, rr.Header().Get("Location"),
						"https://example.com/callback?error=access_denied")
				default:
					req = stubValidConsentSession(req, database, userSessionManager, 1)
					// The counterpart of the stub above: only the approving rows reach the
					// permission re-check, so stubbing it above the split would leave the
					// refusing rows carrying an expectation nothing calls.
					stubUserHoldsEveryScope(permissionChecker)

					grantedScopes := make([]string, 0, len(tc.granted))
					for _, idx := range tc.granted {
						grantedScopes = append(grantedScopes, scopes[idx])
					}
					expectedScope := strings.Join(grantedScopes, " ")

					client := &record.Client{ID: 1, ClientIdentifier: "test-client"}
					database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)
					database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{ID: 1, Enabled: true}, nil)
					datamocks.ExpectRunInTransaction(database, consentSaveTx)
					database.On("GetConsentByUserIDAndClientID", mock.Anything, consentSaveTx, int64(1), int64(1)).Return(nil, nil)

					var persisted *record.UserConsent
					database.On("CreateUserConsent", mock.Anything, consentSaveTx, mock.MatchedBy(func(consent *record.UserConsent) bool {
						persisted = consent
						return true
					})).Return(nil)

					auditLogger.On("Log", mock.Anything, audit.EventSavedConsent, mock.Anything).Return()

					var saved *ceremony.AuthContext
					ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
						saved = ac
						return true
					})).Return(nil)

					handler.ServeHTTP(rr, req)

					assert.Equal(t, http.StatusSeeOther, rr.Code)
					assert.Equal(t, testBaseURL+"/auth/issue?ceremony="+testCeremonyID, rr.Header().Get("Location"))

					if assert.NotNil(t, persisted) {
						assert.Equal(t, expectedScope, persisted.Scope)
						assert.Equal(t, int64(1), persisted.UserID)
						assert.Equal(t, int64(1), persisted.ClientID)
					}
					if assert.NotNil(t, saved) {
						assert.Equal(t, ceremony.AuthStateReadyToIssueCode, saved.AuthState)
						assert.Equal(t, expectedScope, saved.ConsentedScope)
					}
				}

				pageRenderer.AssertExpectations(t)
				ceremonyStore.AssertExpectations(t)
				database.AssertExpectations(t)
				auditLogger.AssertExpectations(t)
			})
		}
	})

	// An existing consent row is replaced by the new selection rather than appended to, which is
	// what the now-deleted consent.Scope = "" blanking used to ensure (#79).
	t.Run("Existing consent is replaced, not appended to", func(t *testing.T) {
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

		stubUserHoldsEveryScope(permissionChecker)

		form := url.Values{}
		form.Add("btnSubmit", "submit")
		form.Add(ceremony.IDField, testCeremonyID)
		form.Add("consent2", "[on]")
		req, _ := http.NewRequest("POST", "/auth/consent", strings.NewReader(form.Encode()))
		req = withSettings(req, &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`})
		req = stubValidConsentSession(req, database, userSessionManager, 1)
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateRequiresConsent
		authContext.UserID = 1
		authContext.Scope = "openid profile email"
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
			Return(&record.Client{ID: 1, ClientIdentifier: "test-client"}, nil)
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{ID: 1, Enabled: true}, nil)
		datamocks.ExpectRunInTransaction(database, consentSaveTx)
		database.On("GetConsentByUserIDAndClientID", mock.Anything, consentSaveTx, int64(1), int64(1)).
			Return(&record.UserConsent{ID: 1, UserID: 1, ClientID: 1, Scope: "openid profile"}, nil)

		database.On("UpdateUserConsent", mock.Anything, consentSaveTx, mock.MatchedBy(func(consent *record.UserConsent) bool {
			return consent.Scope == "email"
		})).Return(nil)

		auditLogger.On("Log", mock.Anything, audit.EventSavedConsent, mock.Anything).Return()

		ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.ConsentedScope == "email"
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusSeeOther, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/issue?ceremony="+testCeremonyID, rr.Header().Get("Location"))

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})
}

// The consent screen's row for authserver:manage-account says in plain words what the scope lets a
// client do, in the request's locale, because after #509 decision 1 that row is what a user reads
// before handing an application their account. The row keeps the scope's name, which the
// template's checkbox carries, and every other resource permission, the other authserver ones
// included, keeps the generic template (decision 4).
func TestHandleConsentGet_DescribesManageAccountInPlainWords(t *testing.T) {
	testCases := []struct {
		name              string
		locale            string
		trustedFirstParty bool
		manageAccount     string
		manageUsers       string
		customRead        string
	}{
		{
			name:   "en/ordinary",
			locale: "en",
			manageAccount: "Manage your profile for you: change your profile, phone, address and picture, " +
				"see the legal documents you accepted, and check whether you have recovery codes.",
			manageUsers: "Permission manage-users on resource authserver",
			customRead:  "Permission read on resource custom",
		},
		{
			name:              "en/trusted-first-party",
			locale:            "en",
			trustedFirstParty: true,
			manageAccount: "Manage your account for you: change your profile, phone, address and picture, " +
				"see and sign out your sessions, view and forget your remembered browsers, and see and disconnect " +
				"the applications connected to your account. With a recent sign-in, it can also change your email, " +
				"sign-in name, password, two-factor authentication and recovery codes, and download your account data.",
			manageUsers: "Permission manage-users on resource authserver",
			customRead:  "Permission read on resource custom",
		},
		{
			name:   "pt-BR/ordinary",
			locale: "pt-BR",
			manageAccount: "Gerenciar seu perfil por você: alterar seu perfil, telefone, endereço e foto, " +
				"ver os documentos legais que você aceitou e verificar se você tem códigos de recuperação.",
			manageUsers: "Permissão manage-users no recurso authserver",
			customRead:  "Permissão read no recurso custom",
		},
		{
			name:              "pt-BR/trusted-first-party",
			locale:            "pt-BR",
			trustedFirstParty: true,
			manageAccount: "Gerenciar sua conta por você: alterar seu perfil, telefone, endereço e foto, ver e " +
				"encerrar suas sessões, ver e esquecer seus navegadores lembrados, e ver e desconectar os aplicativos " +
				"conectados à sua conta. Com um login recente, também pode alterar seu e-mail, nome de usuário, senha, " +
				"autenticação de dois fatores e códigos de recuperação, além de baixar os dados da sua conta.",
			manageUsers: "Permissão manage-users no recurso authserver",
			customRead:  "Permissão read no recurso custom",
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

			req := httptest.NewRequest(http.MethodGet, "/auth/consent?ceremony="+testCeremonyID, nil)
			req = req.WithContext(i18n.WithLocale(req.Context(), true, tc.locale))
			req = withSettings(req, &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`})
			req = stubValidConsentSession(req, database, userSessionManager, 1)
			rr := httptest.NewRecorder()

			authContext := ceremony.NewAuthContext(ceremony.Request{
				CeremonyID: testCeremonyID,
				ClientID:   "portal",
			})
			authContext.AuthState = ceremony.AuthStateRequiresConsent
			authContext.UserID = 1
			authContext.Scope = "openid authserver:manage-account authserver:manage-users custom:read"
			ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)
			database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{ID: 1, Enabled: true}, nil)
			database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "portal").
				Return(&record.Client{ID: 3, ClientIdentifier: "portal", TrustedFirstParty: tc.trustedFirstParty}, nil)
			database.On("GetConsentByUserIDAndClientID", mock.Anything, mock.Anything, int64(1), int64(3)).Return(nil, nil)

			var rendered map[string]interface{}
			pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/consent.html",
				mock.MatchedBy(func(data map[string]interface{}) bool {
					rendered = data
					return true
				})).Return(nil)

			handler.ServeHTTP(rr, req)

			require.NotNil(t, rendered, "the consent screen is rendered")
			scopes, ok := rendered["scopes"].([]authflow.ScopeInfo)
			require.True(t, ok)
			require.Len(t, scopes, 4)
			assert.Equal(t, authflow.ScopeInfo{Scope: "authserver:manage-account", Description: tc.manageAccount}, scopes[1])
			assert.Equal(t, authflow.ScopeInfo{Scope: "authserver:manage-users", Description: tc.manageUsers}, scopes[2])
			assert.Equal(t, authflow.ScopeInfo{Scope: "custom:read", Description: tc.customRead}, scopes[3])
		})
	}
}

// A self-registered client whose name is its own claim: the screen shows that name marked
// unverified, and no description line, since the description is that same self-asserted string and
// would otherwise be printed twice, even with the administrator's "show description" ticked (#108).
func TestHandleConsentGet_ASelfNamedClientIsShownAsAClaim(t *testing.T) {
	pageRenderer := handlersmocks.NewPageRenderer(t)
	ceremonyStore := handlersmocks.NewCeremonyStore(t)
	userSessionManager := handlersmocks.NewUserSessionManager(t)
	database := datamocks.NewDatabase(t)
	handler := buildConsentGet(consentGetDeps{
		pageRenderer:       pageRenderer,
		ceremonyStore:      ceremonyStore,
		userSessionManager: userSessionManager,
		database:           database,
		auditLogger:        handlersmocks.NewAuditLogger(t),
	})

	req := withSettings(httptest.NewRequest(http.MethodGet, "/auth/consent?ceremony="+testCeremonyID, nil),
		&record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`})
	req = stubValidConsentSession(req, database, userSessionManager, 1)
	rr := httptest.NewRecorder()

	authContext := ceremony.NewAuthContext(ceremony.Request{
		CeremonyID: testCeremonyID,
		ClientID:   "dcr_a3f9e1b2",
	})
	authContext.AuthState = ceremony.AuthStateRequiresConsent
	authContext.UserID = 1
	authContext.Scope = "openid"
	ceremonyStore.On("GetAuthContext", req).Return(authContext, nil)
	database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{ID: 1, Enabled: true}, nil)
	database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "dcr_a3f9e1b2").
		Return(&record.Client{
			ID:               7,
			ClientIdentifier: "dcr_a3f9e1b2",
			Description:      "Payroll Portal",
			ShowDescription:  true,
			CreatedViaDCR:    true,
		}, nil)
	database.On("GetConsentByUserIDAndClientID", mock.Anything, mock.Anything, int64(1), int64(7)).Return(nil, nil)

	var rendered map[string]interface{}
	pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/consent.html",
		mock.MatchedBy(func(data map[string]interface{}) bool {
			rendered = data
			return true
		})).Return(nil).Once()

	handler.ServeHTTP(rr, req)

	require.NotNil(t, rendered)
	assert.Equal(t, "Payroll Portal", rendered["clientName"])
	assert.Equal(t, true, rendered["clientNameUnverified"])
	assert.Contains(t, rendered, "clientDescription")
	assert.Empty(t, rendered["clientDescription"])
	assert.Equal(t, true, rendered["showClientSection"])
	assert.Equal(t, testCeremonyID, rendered["ceremonyId"])
	ceremonyStore.AssertNotCalled(t, "SaveAuthContext", mock.Anything, mock.Anything, mock.Anything)
	database.AssertNotCalled(t, "ClientHasLogo", mock.Anything, mock.Anything, mock.Anything)
}

// prompt=consent shows the screen even when the stored consent already covers every scope, as OIDC
// Core 1.0 section 3.1.2.1 requires ("The Authorization Server SHOULD prompt the End-User for
// consent before returning information to the Client"): the ceremony is not saved towards issuance,
// and every row is shown as already consented.
func TestHandleConsentGet_PromptConsentShowsAFullyConsentedScope(t *testing.T) {
	pageRenderer := handlersmocks.NewPageRenderer(t)
	ceremonyStore := handlersmocks.NewCeremonyStore(t)
	userSessionManager := handlersmocks.NewUserSessionManager(t)
	database := datamocks.NewDatabase(t)
	handler := buildConsentGet(consentGetDeps{
		pageRenderer:       pageRenderer,
		ceremonyStore:      ceremonyStore,
		userSessionManager: userSessionManager,
		database:           database,
		auditLogger:        handlersmocks.NewAuditLogger(t),
	})

	req := withSettings(httptest.NewRequest(http.MethodGet, "/auth/consent?ceremony="+testCeremonyID, nil),
		&record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`})
	req = stubValidConsentSession(req, database, userSessionManager, 1)
	rr := httptest.NewRecorder()

	authContext := ceremony.NewAuthContext(ceremony.Request{
		CeremonyID: testCeremonyID,
		ClientID:   "test-client",
		Prompt:     "consent",
	})
	authContext.AuthState = ceremony.AuthStateRequiresConsent
	authContext.UserID = 1
	authContext.Scope = "openid profile"
	ceremonyStore.On("GetAuthContext", req).Return(authContext, nil)
	database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{ID: 1, Enabled: true}, nil)
	database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
		Return(&record.Client{ID: 1, ClientIdentifier: "test-client"}, nil)
	database.On("GetConsentByUserIDAndClientID", mock.Anything, mock.Anything, int64(1), int64(1)).
		Return(&record.UserConsent{ID: 1, UserID: 1, ClientID: 1, Scope: "openid profile"}, nil)

	var rendered map[string]interface{}
	pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/consent.html",
		mock.MatchedBy(func(data map[string]interface{}) bool {
			rendered = data
			return true
		})).Return(nil).Once()

	handler.ServeHTTP(rr, req)

	require.NotNil(t, rendered)
	assert.Equal(t, []authflow.ScopeInfo{
		{Scope: "openid", Description: "Identify you by an ID unique to your account", AlreadyConsented: true},
		{Scope: "profile", Description: "Your profile: name, nickname, username, picture, website, gender, birth date, time zone and language", AlreadyConsented: true},
	}, rendered["scopes"])
	ceremonyStore.AssertNotCalled(t, "SaveAuthContext", mock.Anything, mock.Anything, mock.Anything)
}
