package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/legaldocuments"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

const (
	postCompletionSessionID  = "post-completion-session-id"
	postCompletionGeneration = int64(9)
)

type postCompletionProofFixture struct {
	pageRenderer       *handlersmocks.PageRenderer
	ceremonyStore      *handlersmocks.CeremonyStore
	userSessionManager *handlersmocks.UserSessionManager
	database           *datamocks.Database
	auditLogger        *handlersmocks.AuditLogger
	permissionChecker  *handlersmocks.PermissionChecker
	legalDocuments     *owedRead
	settings           *record.Settings
}

func newPostCompletionProofFixture(t *testing.T, state ceremony.AuthState, level1AuthCompleted bool) *postCompletionProofFixture {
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
		MaxAge:              "60",
		Level1AuthCompleted: level1AuthCompleted,
		AuthStateGeneration: postCompletionGeneration,
	}

	store := handlersmocks.NewCeremonyStore(t)
	store.On("GetAuthContext", mock.Anything).Return(ac, nil)

	owed := &owedRead{
		owed: []legaldocuments.InEffect{{
			Document: record.LegalDocument{ID: 3, ShortName: "terms", Kind: record.LegalDocumentKindMustAccept},
			Current:  record.LegalDocumentVersion{ID: 31, LegalDocumentID: 3, VersionNumber: 1, Title: "Terms"},
		}},
	}

	return &postCompletionProofFixture{
		pageRenderer:       handlersmocks.NewPageRenderer(t),
		ceremonyStore:      store,
		userSessionManager: handlersmocks.NewUserSessionManager(t),
		database:           datamocks.NewDatabase(t),
		auditLogger:        handlersmocks.NewAuditLogger(t),
		permissionChecker:  handlersmocks.NewPermissionChecker(t),
		legalDocuments:     owed,
		settings: &record.Settings{
			AppName:                         "TestApp",
			UserSessionIdleTimeoutInSeconds: 3600,
			UserSessionMaxLifetimeInSeconds: 86400,
		},
	}
}

func (f *postCompletionProofFixture) legalAcceptanceGetHandler() http.HandlerFunc {
	return buildLegalAcceptanceGet(legalAcceptanceDeps{
		pageRenderer:       f.pageRenderer,
		ceremonyStore:      f.ceremonyStore,
		userSessionManager: f.userSessionManager,
		database:           f.database,
		auditLogger:        f.auditLogger,
		permissionChecker:  f.permissionChecker,
		legalDocuments:     f.legalDocuments,
	})
}

func (f *postCompletionProofFixture) legalAcceptancePostHandler() http.HandlerFunc {
	return buildLegalAcceptancePost(legalAcceptanceDeps{
		pageRenderer:       f.pageRenderer,
		ceremonyStore:      f.ceremonyStore,
		userSessionManager: f.userSessionManager,
		database:           f.database,
		auditLogger:        f.auditLogger,
		permissionChecker:  f.permissionChecker,
		legalDocuments:     f.legalDocuments,
	})
}

func (f *postCompletionProofFixture) consentGetHandler() http.HandlerFunc {
	return buildConsentGet(consentGetDeps{
		pageRenderer:       f.pageRenderer,
		ceremonyStore:      f.ceremonyStore,
		userSessionManager: f.userSessionManager,
		database:           f.database,
		auditLogger:        f.auditLogger,
	})
}

func (f *postCompletionProofFixture) consentPostHandler() http.HandlerFunc {
	return buildConsentPost(consentPostDeps{
		pageRenderer:       f.pageRenderer,
		ceremonyStore:      f.ceremonyStore,
		userSessionManager: f.userSessionManager,
		database:           f.database,
		auditLogger:        f.auditLogger,
		permissionChecker:  f.permissionChecker,
	})
}

func (f *postCompletionProofFixture) getRequest(path, sessionID string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, path+"?ceremony="+testCeremonyID, nil)
	ctx := reqctx.WithSettings(req.Context(), f.settings)
	if sessionID != "" {
		ctx = reqctx.WithSessionIdentifier(ctx, sessionID)
	}
	return req.WithContext(ctx)
}

func (f *postCompletionProofFixture) postRequest(path string, form url.Values, sessionID string) *http.Request {
	form.Set(ceremony.IDField, testCeremonyID)
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ctx := reqctx.WithSettings(req.Context(), f.settings)
	if sessionID != "" {
		ctx = reqctx.WithSessionIdentifier(ctx, sessionID)
	}
	return req.WithContext(ctx)
}

// armValidSessionWithoutMaxAge arms a valid user session owned by userID and asserts that
// HasValidUserSession is asked WITHOUT max_age (nil), even when AuthContext carries MaxAge.
func (f *postCompletionProofFixture) armValidSessionWithoutMaxAge(userID int64) *record.UserSession {
	sess := &record.UserSession{
		ID:                42,
		SessionIdentifier: postCompletionSessionID,
		UserID:            userID,
		ACRLevel:          record.ACRLevel1,
	}
	f.database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, postCompletionSessionID).
		Return(sess, nil).Once()
	f.userSessionManager.On("HasValidUserSession", sess,
		f.settings.UserSessionIdleTimeoutInSeconds, f.settings.UserSessionMaxLifetimeInSeconds,
		(*int64)(nil)).Return(true).Once()
	return sess
}

func (f *postCompletionProofFixture) armAdminClientWithRedirect() {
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

type postCompletionStepSpec struct {
	name           string
	state          ceremony.AuthState
	expectedStatus int
	handler        func(f *postCompletionProofFixture) http.HandlerFunc
	request        func(f *postCompletionProofFixture, sessionID string) *http.Request
	assertClean    func(t *testing.T, f *postCompletionProofFixture)
}

func postCompletionSteps() []postCompletionStepSpec {
	return []postCompletionStepSpec{
		{
			name:           "GET /auth/legal-acceptance",
			state:          ceremony.AuthStateRequiresLegalAcceptance,
			expectedStatus: http.StatusFound,
			handler:        func(f *postCompletionProofFixture) http.HandlerFunc { return f.legalAcceptanceGetHandler() },
			request: func(f *postCompletionProofFixture, sessionID string) *http.Request {
				return f.getRequest("/auth/legal-acceptance", sessionID)
			},
			assertClean: func(t *testing.T, f *postCompletionProofFixture) {
				f.pageRenderer.AssertNotCalled(t, "RenderTemplate", mock.Anything, mock.Anything,
					"/layouts/auth_layout.html", "/legal_acceptance.html", mock.Anything)
			},
		},
		{
			name:           "POST /auth/legal-acceptance (accept)",
			state:          ceremony.AuthStateRequiresLegalAcceptance,
			expectedStatus: http.StatusSeeOther,
			handler:        func(f *postCompletionProofFixture) http.HandlerFunc { return f.legalAcceptancePostHandler() },
			request: func(f *postCompletionProofFixture, sessionID string) *http.Request {
				return f.postRequest("/auth/legal-acceptance", url.Values{
					"btnAccept":     {"accept"},
					"shownVersion":  {"31"},
					"legalDocument": {"31"},
				}, sessionID)
			},
			assertClean: func(t *testing.T, f *postCompletionProofFixture) {
				f.database.AssertNotCalled(t, "CreateLegalDocumentAcceptance", mock.Anything, mock.Anything, mock.Anything)
				f.pageRenderer.AssertNotCalled(t, "RenderTemplate", mock.Anything, mock.Anything,
					"/layouts/auth_layout.html", "/legal_acceptance.html", mock.Anything)
			},
		},
		{
			name:           "POST /auth/legal-acceptance (decline)",
			state:          ceremony.AuthStateRequiresLegalAcceptance,
			expectedStatus: http.StatusSeeOther,
			handler:        func(f *postCompletionProofFixture) http.HandlerFunc { return f.legalAcceptancePostHandler() },
			request: func(f *postCompletionProofFixture, sessionID string) *http.Request {
				return f.postRequest("/auth/legal-acceptance", url.Values{
					"btnDecline": {"decline"},
				}, sessionID)
			},
			assertClean: func(t *testing.T, f *postCompletionProofFixture) {
				f.database.AssertNotCalled(t, "CreateLegalDocumentAcceptance", mock.Anything, mock.Anything, mock.Anything)
				f.auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventDeclinedLegalDocuments, mock.Anything)
			},
		},
		{
			name:           "GET /auth/consent",
			state:          ceremony.AuthStateRequiresConsent,
			expectedStatus: http.StatusFound,
			handler:        func(f *postCompletionProofFixture) http.HandlerFunc { return f.consentGetHandler() },
			request: func(f *postCompletionProofFixture, sessionID string) *http.Request {
				return f.getRequest("/auth/consent", sessionID)
			},
			assertClean: func(t *testing.T, f *postCompletionProofFixture) {
				f.database.AssertNotCalled(t, "GetConsentByUserIDAndClientID", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
				f.pageRenderer.AssertNotCalled(t, "RenderTemplate", mock.Anything, mock.Anything,
					"/layouts/auth_layout.html", "/consent.html", mock.Anything)
			},
		},
		{
			name:           "POST /auth/consent (approve)",
			state:          ceremony.AuthStateRequiresConsent,
			expectedStatus: http.StatusSeeOther,
			handler:        func(f *postCompletionProofFixture) http.HandlerFunc { return f.consentPostHandler() },
			request: func(f *postCompletionProofFixture, sessionID string) *http.Request {
				return f.postRequest("/auth/consent", url.Values{
					"btnSubmit": {"submit"},
					"consent0":  {"on"},
					"consent1":  {"on"},
				}, sessionID)
			},
			assertClean: func(t *testing.T, f *postCompletionProofFixture) {
				f.database.AssertNotCalled(t, "CreateUserConsent", mock.Anything, mock.Anything, mock.Anything)
				f.database.AssertNotCalled(t, "UpdateUserConsent", mock.Anything, mock.Anything, mock.Anything)
				f.permissionChecker.AssertNotCalled(t, "FilterOutScopesWhereUserIsNotAuthorized",
					mock.Anything, mock.Anything, mock.Anything)
			},
		},
		{
			name:           "POST /auth/consent (cancel)",
			state:          ceremony.AuthStateRequiresConsent,
			expectedStatus: http.StatusSeeOther,
			handler:        func(f *postCompletionProofFixture) http.HandlerFunc { return f.consentPostHandler() },
			request: func(f *postCompletionProofFixture, sessionID string) *http.Request {
				return f.postRequest("/auth/consent", url.Values{
					"btnCancel": {"cancel"},
				}, sessionID)
			},
			assertClean: func(t *testing.T, f *postCompletionProofFixture) {
				f.database.AssertNotCalled(t, "CreateUserConsent", mock.Anything, mock.Anything, mock.Anything)
				f.database.AssertNotCalled(t, "UpdateUserConsent", mock.Anything, mock.Anything, mock.Anything)
				f.permissionChecker.AssertNotCalled(t, "FilterOutScopesWhereUserIsNotAuthorized",
					mock.Anything, mock.Anything, mock.Anything)
			},
		},
	}
}

// After /auth/completed, every sign-in (both session-backed and password-backed) relies on a valid
// owned session checked WITHOUT max_age. When the session is absent, gone, foreign, or expired,
// legal acceptance (GET, Accept, Decline) and consent (GET, Approve, Cancel) restart from the
// password (302 on GET, 303 on POST) with a warning naming the reason and user_id only, before
// reading the user, rendering anything, recording anything, or answering the client.
func TestPostCompletionSteps_SessionProofFailureRestartsFromPassword(t *testing.T) {
	sessionCases := []struct {
		name       string
		sessionID  string
		wantReason string
		setup      func(f *postCompletionProofFixture)
	}{
		{
			name:       "session identifier absent",
			sessionID:  "",
			wantReason: "session_gone",
			setup:      func(f *postCompletionProofFixture) {},
		},
		{
			name:       "session row gone",
			sessionID:  postCompletionSessionID,
			wantReason: "session_gone",
			setup: func(f *postCompletionProofFixture) {
				f.database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, postCompletionSessionID).
					Return(nil, nil).Once()
			},
		},
		{
			name:       "session belongs to another user",
			sessionID:  postCompletionSessionID,
			wantReason: "session_foreign",
			setup: func(f *postCompletionProofFixture) {
				f.database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, postCompletionSessionID).
					Return(&record.UserSession{ID: 42, SessionIdentifier: postCompletionSessionID, UserID: 999}, nil).Once()
			},
		},
		{
			name:       "session expired (checked without max_age)",
			sessionID:  postCompletionSessionID,
			wantReason: "session_expired",
			setup: func(f *postCompletionProofFixture) {
				sess := &record.UserSession{ID: 42, SessionIdentifier: postCompletionSessionID, UserID: 1}
				f.database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, postCompletionSessionID).
					Return(sess, nil).Once()
				f.userSessionManager.On("HasValidUserSession", sess,
					f.settings.UserSessionIdleTimeoutInSeconds, f.settings.UserSessionMaxLifetimeInSeconds,
					(*int64)(nil)).Return(false).Once()
			},
		},
	}

	for _, step := range postCompletionSteps() {
		for _, mode := range []struct {
			name                string
			level1AuthCompleted bool
		}{
			{name: "session-backed", level1AuthCompleted: false},
			{name: "password-backed", level1AuthCompleted: true},
		} {
			for _, tc := range sessionCases {
				t.Run(step.name+"/"+mode.name+"/"+tc.name, func(t *testing.T) {
					logs := logtest.CaptureSlog(t)
					f := newPostCompletionProofFixture(t, step.state, mode.level1AuthCompleted)
					tc.setup(f)

					var saved *ceremony.AuthContext
					f.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.Anything).
						Run(func(args mock.Arguments) { saved = args.Get(2).(*ceremony.AuthContext) }).
						Return(nil).Once()

					req := step.request(f, tc.sessionID)
					rr := httptest.NewRecorder()
					step.handler(f).ServeHTTP(rr, req)

					assert.Equal(t, step.expectedStatus, rr.Code)
					assert.Equal(t, testBaseURL+"/auth/level1?ceremony="+testCeremonyID, rr.Header().Get("Location"))
					assertRestartedAuthContext(t, saved)
					assertProofRestartWarning(t, logs, tc.wantReason, 1)
					f.database.AssertNotCalled(t, "GetUserByID", mock.Anything, mock.Anything, mock.Anything)
					f.database.AssertNotCalled(t, "GetClientByClientIdentifier", mock.Anything, mock.Anything, mock.Anything)
					f.ceremonyStore.AssertNotCalled(t, "ClearAuthContext", mock.Anything, mock.Anything, mock.Anything)
					f.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
					step.assertClean(t, f)
					f.userSessionManager.AssertExpectations(t)
					f.database.AssertExpectations(t)
					f.ceremonyStore.AssertExpectations(t)
				})
			}
		}
	}
}

// A moved authentication generation restarts both session-backed and password-backed sign-ins at
// every post-completion step (including Decline and Cancel), with 302 on GET and 303 on POST,
// leaving submissions unused and auditing nothing.
func TestPostCompletionSteps_GenerationMovedRestartsFromPassword(t *testing.T) {
	for _, step := range postCompletionSteps() {
		for _, mode := range []struct {
			name                string
			level1AuthCompleted bool
		}{
			{name: "session-backed", level1AuthCompleted: false},
			{name: "password-backed", level1AuthCompleted: true},
		} {
			t.Run(step.name+"/"+mode.name, func(t *testing.T) {
				logs := logtest.CaptureSlog(t)
				f := newPostCompletionProofFixture(t, step.state, mode.level1AuthCompleted)
				f.armValidSessionWithoutMaxAge(1)
				f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
					ID:                  1,
					Email:               "alice@example.com",
					Enabled:             true,
					AuthStateGeneration: postCompletionGeneration + 1,
				}, nil).Once()

				var saved *ceremony.AuthContext
				f.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.Anything).
					Run(func(args mock.Arguments) { saved = args.Get(2).(*ceremony.AuthContext) }).
					Return(nil).Once()

				req := step.request(f, postCompletionSessionID)
				rr := httptest.NewRecorder()
				step.handler(f).ServeHTTP(rr, req)

				assert.Equal(t, step.expectedStatus, rr.Code)
				assert.Equal(t, testBaseURL+"/auth/level1?ceremony="+testCeremonyID, rr.Header().Get("Location"))
				assertRestartedAuthContext(t, saved)
				assertProofRestartWarning(t, logs, "generation_moved", 1)
				f.database.AssertNotCalled(t, "GetClientByClientIdentifier", mock.Anything, mock.Anything, mock.Anything)
				f.ceremonyStore.AssertNotCalled(t, "ClearAuthContext", mock.Anything, mock.Anything, mock.Anything)
				f.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
				step.assertClean(t, f)
				f.userSessionManager.AssertExpectations(t)
				f.database.AssertExpectations(t)
				f.ceremonyStore.AssertExpectations(t)
			})
		}
	}
}

// A disabled account at every post-completion step (including Decline and Cancel) audits
// user_disabled, clears the ceremony, and answers access_denied ("The user account is disabled.")
// through ClientErrorResponder: emitted to an admin client and withheld (refusal page) for a
// self-registered client. Disabled outranks a moved generation.
func TestPostCompletionSteps_DisabledAccountAnsweredThroughResponder(t *testing.T) {
	for _, step := range postCompletionSteps() {
		for _, tc := range []struct {
			name                string
			level1AuthCompleted bool
			withheld            bool
		}{
			{name: "password-backed, emitted to admin client", level1AuthCompleted: true, withheld: false},
			{name: "password-backed, withheld for DCR client", level1AuthCompleted: true, withheld: true},
			{name: "session-backed, emitted to admin client", level1AuthCompleted: false, withheld: false},
		} {
			t.Run(step.name+"/"+tc.name, func(t *testing.T) {
				f := newPostCompletionProofFixture(t, step.state, tc.level1AuthCompleted)
				f.armValidSessionWithoutMaxAge(1)
				f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
					ID:                  1,
					Enabled:             false,
					AuthStateGeneration: postCompletionGeneration + 1, // disabled outranks moved generation
				}, nil).Once()

				var order []string
				f.auditLogger.On("Log", mock.Anything, audit.EventUserDisabled, map[string]interface{}{
					"user_id": int64(1),
				}).Run(func(mock.Arguments) { order = append(order, "audit") }).Return().Once()
				f.ceremonyStore.On("ClearAuthContext", mock.Anything, mock.Anything, testCeremonyID).
					Run(func(mock.Arguments) { order = append(order, "clear") }).Return(nil).Once()

				req := step.request(f, postCompletionSessionID)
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
				f.userSessionManager.AssertExpectations(t)
			})
		}
	}
}

// A missing user row, a failed session read, or a failed user read answers 500 and writes nothing.
func TestPostCompletionSteps_UserMissingOrReadErrorAnswers500(t *testing.T) {
	for _, step := range postCompletionSteps() {
		t.Run(step.name+"/user gone", func(t *testing.T) {
			f := newPostCompletionProofFixture(t, step.state, true)
			f.armValidSessionWithoutMaxAge(1)
			f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(nil, nil).Once()

			req := step.request(f, postCompletionSessionID)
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
			f := newPostCompletionProofFixture(t, step.state, true)
			f.database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, postCompletionSessionID).
				Return(nil, assert.AnError).Once()

			req := step.request(f, postCompletionSessionID)
			rr := httptest.NewRecorder()
			f.pageRenderer.On("InternalServerError", rr, req, isTheError(assert.AnError)).Return().Once()

			step.handler(f).ServeHTTP(rr, req)

			f.database.AssertNotCalled(t, "GetUserByID", mock.Anything, mock.Anything, mock.Anything)
			f.ceremonyStore.AssertNotCalled(t, "SaveAuthContext", mock.Anything, mock.Anything, mock.Anything)
			f.ceremonyStore.AssertNotCalled(t, "ClearAuthContext", mock.Anything, mock.Anything, mock.Anything)
			step.assertClean(t, f)
			f.pageRenderer.AssertExpectations(t)
		})

		t.Run(step.name+"/user read error", func(t *testing.T) {
			f := newPostCompletionProofFixture(t, step.state, true)
			f.armValidSessionWithoutMaxAge(1)
			f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(nil, assert.AnError).Once()

			req := step.request(f, postCompletionSessionID)
			rr := httptest.NewRecorder()
			f.pageRenderer.On("InternalServerError", rr, req, isTheError(assert.AnError)).Return().Once()

			step.handler(f).ServeHTTP(rr, req)

			f.ceremonyStore.AssertNotCalled(t, "SaveAuthContext", mock.Anything, mock.Anything, mock.Anything)
			f.ceremonyStore.AssertNotCalled(t, "ClearAuthContext", mock.Anything, mock.Anything, mock.Anything)
			step.assertClean(t, f)
			f.pageRenderer.AssertExpectations(t)
		})
	}
}

// Proof standing (with a valid session checked without max_age, even when AuthContext carries
// MaxAge) lets each post-completion step proceed normally, for both session-backed and
// password-backed sign-ins, loading the user once.
func TestPostCompletionSteps_ProofStandingProceeds(t *testing.T) {
	for _, mode := range []struct {
		name                string
		level1AuthCompleted bool
	}{
		{name: "session-backed", level1AuthCompleted: false},
		{name: "password-backed", level1AuthCompleted: true},
	} {
		t.Run("GET /auth/legal-acceptance/"+mode.name, func(t *testing.T) {
			f := newPostCompletionProofFixture(t, ceremony.AuthStateRequiresLegalAcceptance, mode.level1AuthCompleted)
			f.armValidSessionWithoutMaxAge(1)
			f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
				ID:                  1,
				Enabled:             true,
				AuthStateGeneration: postCompletionGeneration,
			}, nil).Once()
			f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
				Return(&record.Client{ID: 10, ClientIdentifier: "test-client", Enabled: true}, nil).Once()

			req := f.getRequest("/auth/legal-acceptance", postCompletionSessionID)
			rr := httptest.NewRecorder()
			f.pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/legal_acceptance.html", mock.Anything).
				Return(nil).Once()

			f.legalAcceptanceGetHandler().ServeHTTP(rr, req)

			f.pageRenderer.AssertExpectations(t)
			f.database.AssertExpectations(t)
			f.userSessionManager.AssertExpectations(t)
		})

		t.Run("POST /auth/legal-acceptance (accept)/"+mode.name, func(t *testing.T) {
			f := newPostCompletionProofFixture(t, ceremony.AuthStateRequiresLegalAcceptance, mode.level1AuthCompleted)
			f.armValidSessionWithoutMaxAge(1)
			f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
				ID:                  1,
				Enabled:             true,
				AuthStateGeneration: postCompletionGeneration,
			}, nil).Once()
			f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
				Return(&record.Client{ID: 10, ClientIdentifier: "test-client", Enabled: true}, nil).Once()
			datamocks.ExpectRunInTransaction(f.database, legalAcceptanceTx)
			f.database.On("GetLegalDocumentAcceptancesByUserID", mock.Anything, legalAcceptanceTx, int64(1)).
				Return([]record.LegalDocumentAcceptance{}, nil).Once()
			f.database.On("CreateLegalDocumentAcceptance", mock.Anything, legalAcceptanceTx, mock.Anything).
				Return(nil).Once()
			f.auditLogger.On("Log", mock.Anything, audit.EventAcceptedLegalDocument, mock.Anything).Return().Once()
			stubUserHoldsEveryScope(f.permissionChecker)
			f.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
				return ac.AuthState == ceremony.AuthStateReadyToIssueCode
			})).Return(nil).Once()

			req := f.postRequest("/auth/legal-acceptance", url.Values{
				"btnAccept":     {"accept"},
				"shownVersion":  {"31"},
				"legalDocument": {"31"},
			}, postCompletionSessionID)
			rr := httptest.NewRecorder()
			f.legalAcceptancePostHandler().ServeHTTP(rr, req)

			assert.Equal(t, http.StatusSeeOther, rr.Code)
			assert.Equal(t, testBaseURL+"/auth/issue?ceremony="+testCeremonyID, rr.Header().Get("Location"))
			f.database.AssertExpectations(t)
			f.userSessionManager.AssertExpectations(t)
			f.ceremonyStore.AssertExpectations(t)
		})

		t.Run("POST /auth/legal-acceptance (decline)/"+mode.name, func(t *testing.T) {
			f := newPostCompletionProofFixture(t, ceremony.AuthStateRequiresLegalAcceptance, mode.level1AuthCompleted)
			f.armValidSessionWithoutMaxAge(1)
			f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
				ID:                  1,
				Enabled:             true,
				AuthStateGeneration: postCompletionGeneration,
			}, nil).Once()
			f.armAdminClientWithRedirect()
			f.auditLogger.On("Log", mock.Anything, audit.EventDeclinedLegalDocuments, mock.Anything).Return().Once()
			f.ceremonyStore.On("ClearAuthContext", mock.Anything, mock.Anything, testCeremonyID).Return(nil).Once()

			req := f.postRequest("/auth/legal-acceptance", url.Values{
				"btnDecline": {"decline"},
			}, postCompletionSessionID)
			rr := httptest.NewRecorder()
			f.legalAcceptancePostHandler().ServeHTTP(rr, req)

			assert.Equal(t, http.StatusSeeOther, rr.Code)
			loc, err := url.Parse(rr.Header().Get("Location"))
			require.NoError(t, err)
			assert.Equal(t, "access_denied", loc.Query().Get("error"))
			assert.Equal(t, "The user declined a required legal document", loc.Query().Get("error_description"))
			f.auditLogger.AssertExpectations(t)
			f.ceremonyStore.AssertExpectations(t)
			f.userSessionManager.AssertExpectations(t)
		})

		t.Run("GET /auth/consent/"+mode.name, func(t *testing.T) {
			f := newPostCompletionProofFixture(t, ceremony.AuthStateRequiresConsent, mode.level1AuthCompleted)
			f.armValidSessionWithoutMaxAge(1)
			f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
				ID:                  1,
				Enabled:             true,
				AuthStateGeneration: postCompletionGeneration,
			}, nil).Once()
			f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
				Return(&record.Client{ID: 10, ClientIdentifier: "test-client", Enabled: true, ConsentRequired: true}, nil).Once()
			f.database.On("GetConsentByUserIDAndClientID", mock.Anything, mock.Anything, int64(1), int64(10)).
				Return(nil, nil).Once()

			req := f.getRequest("/auth/consent", postCompletionSessionID)
			rr := httptest.NewRecorder()
			f.pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/consent.html", mock.Anything).
				Return(nil).Once()

			f.consentGetHandler().ServeHTTP(rr, req)

			f.pageRenderer.AssertExpectations(t)
			f.database.AssertExpectations(t)
			f.userSessionManager.AssertExpectations(t)
		})

		t.Run("POST /auth/consent (approve)/"+mode.name, func(t *testing.T) {
			f := newPostCompletionProofFixture(t, ceremony.AuthStateRequiresConsent, mode.level1AuthCompleted)
			f.armValidSessionWithoutMaxAge(1)
			f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
				ID:                  1,
				Enabled:             true,
				AuthStateGeneration: postCompletionGeneration,
			}, nil).Once()
			f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
				Return(&record.Client{ID: 10, ClientIdentifier: "test-client", Enabled: true}, nil).Once()
			stubUserHoldsEveryScope(f.permissionChecker)
			datamocks.ExpectRunInTransaction(f.database, consentSaveTx)
			f.database.On("GetConsentByUserIDAndClientID", mock.Anything, consentSaveTx, int64(1), int64(10)).
				Return(nil, nil).Once()
			f.database.On("CreateUserConsent", mock.Anything, consentSaveTx, mock.Anything).Return(nil).Once()
			f.auditLogger.On("Log", mock.Anything, audit.EventSavedConsent, mock.Anything).Return().Once()
			f.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
				return ac.AuthState == ceremony.AuthStateReadyToIssueCode
			})).Return(nil).Once()

			req := f.postRequest("/auth/consent", url.Values{
				"btnSubmit": {"submit"},
				"consent0":  {"on"},
				"consent1":  {"on"},
			}, postCompletionSessionID)
			rr := httptest.NewRecorder()
			f.consentPostHandler().ServeHTTP(rr, req)

			assert.Equal(t, http.StatusSeeOther, rr.Code)
			assert.Equal(t, testBaseURL+"/auth/issue?ceremony="+testCeremonyID, rr.Header().Get("Location"))
			f.database.AssertExpectations(t)
			f.userSessionManager.AssertExpectations(t)
			f.ceremonyStore.AssertExpectations(t)
		})

		t.Run("POST /auth/consent (cancel)/"+mode.name, func(t *testing.T) {
			f := newPostCompletionProofFixture(t, ceremony.AuthStateRequiresConsent, mode.level1AuthCompleted)
			f.armValidSessionWithoutMaxAge(1)
			f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
				ID:                  1,
				Enabled:             true,
				AuthStateGeneration: postCompletionGeneration,
			}, nil).Once()
			f.armAdminClientWithRedirect()
			f.ceremonyStore.On("ClearAuthContext", mock.Anything, mock.Anything, testCeremonyID).Return(nil).Once()

			req := f.postRequest("/auth/consent", url.Values{
				"btnCancel": {"cancel"},
			}, postCompletionSessionID)
			rr := httptest.NewRecorder()
			f.consentPostHandler().ServeHTTP(rr, req)

			assert.Equal(t, http.StatusSeeOther, rr.Code)
			loc, err := url.Parse(rr.Header().Get("Location"))
			require.NoError(t, err)
			assert.Equal(t, "access_denied", loc.Query().Get("error"))
			assert.Equal(t, "The user did not provide consent", loc.Query().Get("error_description"))
			f.ceremonyStore.AssertExpectations(t)
			f.userSessionManager.AssertExpectations(t)
		})
	}
}
