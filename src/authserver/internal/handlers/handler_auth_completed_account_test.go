package handlers

import (
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/accountlaunch"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/authflow"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/usersession"
	"github.com/leodip/goiabada/authserver/web"
	"github.com/leodip/goiabada/core/i18n"
)

type spyDeletionProofRecorder struct {
	recorded []accountlaunch.DeletionProof
	err      error
}

func (s *spyDeletionProofRecorder) RecordDeletionProof(_ http.ResponseWriter, _ *http.Request, proof accountlaunch.DeletionProof) error {
	if s.err != nil {
		return s.err
	}
	s.recorded = append(s.recorded, proof)
	return nil
}

// TestHandleAuthCompletedGet_InternalAccountRedirectsLocallyAndRecordsDeletionProof verifies that
// /auth/completed redirects an internal account ceremony directly to baseURL + AccountReturnPath
// (without ?ceremony=...) and records the flow-scoped Delete Account proof when AccountFlowID is set.
func TestHandleAuthCompletedGet_InternalAccountRedirectsLocallyAndRecordsDeletionProof(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	freshAt := now.Add(-3 * time.Second)
	flowID, err := accountlaunch.NewFlowID()
	require.NoError(t, err)

	db := datamocks.NewDatabase(t)
	pageRenderer := handlersmocks.NewPageRenderer(t)
	ceremonyStore := handlersmocks.NewCeremonyStore(t)
	sessionMgr := handlersmocks.NewUserSessionManager(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	proofRecorder := &spyDeletionProofRecorder{}

	user := &record.User{ID: 42, Subject: "sub-42", Enabled: true, AuthStateGeneration: 5}
	client := &record.Client{ID: 7, ClientIdentifier: "mobile-app", Enabled: true, AuthorizationCodeEnabled: true}
	existing := &record.UserSession{
		ID:                  10,
		SessionIdentifier:   "sess-1",
		UserID:              42,
		AuthMethods:         "pwd",
		ACRLevel:            record.ACRLevel2Optional,
		AuthTime:            now.Add(-5 * time.Second),
		AuthStateGeneration: 5,
		User:                *user,
	}

	ac := ceremony.NewAuthContext(ceremony.Request{
		CeremonyID:        testCeremonyID,
		ClientID:          "mobile-app",
		IDTokenHintSub:    "sub-42",
		TargetACRLevel:    string(record.ACRLevel2Optional),
		AccountReturnPath: "/account/delete?flow=" + flowID + "&signed_in_again=1",
		RequireFreshAuth:  true,
		AccountFlowID:     flowID,
	})
	ac.AuthState = ceremony.AuthStateAuthenticationCompleted
	ac.UserID = 42
	ac.AuthStateGeneration = 5
	ac.Level1AuthCompleted = true
	ac.AuthMethods = "pwd"
	ac.Level1VerifiedAt = &freshAt
	ac.AuthenticatedAt = &freshAt

	ceremonyStore.On("GetAuthContext", mock.Anything).Return(ac, nil).Once()
	db.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), "sess-1").Return(existing, nil).Once()
	db.On("UserSessionLoadUser", mock.Anything, (*sql.Tx)(nil), existing).Return(nil).Once()
	db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), "mobile-app").Return(client, nil).Once()
	db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(user, nil).Once()
	sessionMgr.On("HasValidUserSession", existing, mock.Anything, mock.Anything, (*int64)(nil)).Return(true).Once()
	sessionMgr.On("BindUserSession", mock.Anything, "sess-1", int64(0), mock.Anything, false, (*int64)(nil), mock.Anything).
		Return(&record.UserSession{
			ID:                  10,
			SessionIdentifier:   "sess-1",
			UserID:              42,
			AuthTime:            freshAt,
			AuthStateGeneration: 5,
		}, nil).Once()
	auditLogger.On("Log", mock.Anything, audit.EventBumpedUserSession, map[string]interface{}{
		"user_id":   int64(42),
		"client_id": int64(7),
	}).Return().Once()
	ceremonyStore.On("ClearAuthContext", mock.Anything, mock.Anything, testCeremonyID).Return(nil).Once()

	rbPolicy := rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))
	handler := HandleAuthCompletedGet(
		testCeremonyBoundary(pageRenderer, ceremonyStore, auditLogger),
		testClientErrorResponder(db, pageRenderer, web.TemplateFS()),
		pageRenderer,
		ceremonyStore,
		NewDeviceCookie(false),
		NewRememberedBrowserCookie(false),
		db,
		authflow.NewCompletion(db, sessionMgr, auditLogger, nil, nil, &recordingLogoutTokens{}, rbPolicy).WithNow(func() time.Time { return now }),
		proofRecorder,
	)

	req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony="+testCeremonyID, nil)
	req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{
		Issuer:                          "https://auth.example.com",
		UserSessionIdleTimeoutInSeconds: 3600,
		UserSessionMaxLifetimeInSeconds: 86400,
		SignInMethodsLevel1:             `["pwd"]`,
		SignInMethodsLevel2:             `["otp"]`,
	}))
	req = req.WithContext(reqctx.WithSessionIdentifier(req.Context(), "sess-1"))
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	require.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, testBaseURL+"/account/delete?flow="+flowID+"&signed_in_again=1", rr.Header().Get("Location"))
	assert.NotContains(t, rr.Header().Get("Location"), "ceremony=")
	require.Len(t, proofRecorder.recorded, 1)
	assert.Equal(t, flowID, proofRecorder.recorded[0].FlowID)
	assert.Equal(t, int64(42), proofRecorder.recorded[0].UserID)
	assert.Equal(t, "sess-1", proofRecorder.recorded[0].SessionIdentifier)
	assert.Equal(t, int64(5), proofRecorder.recorded[0].AuthStateGeneration)
}

func TestHandleAuthCompletedGet_InternalAccountClearAndProofErrors(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	freshAt := now.Add(-3 * time.Second)
	flowID, err := accountlaunch.NewFlowID()
	require.NoError(t, err)

	armCompletedDelete := func(t *testing.T) (
		*datamocks.Database,
		*handlersmocks.PageRenderer,
		*handlersmocks.CeremonyStore,
		*handlersmocks.UserSessionManager,
		*handlersmocks.AuditLogger,
		*http.Request,
	) {
		t.Helper()
		db := datamocks.NewDatabase(t)
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		sessionMgr := handlersmocks.NewUserSessionManager(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		user := &record.User{ID: 42, Subject: "sub-42", Enabled: true, AuthStateGeneration: 5}
		client := &record.Client{ID: 7, ClientIdentifier: "mobile-app", Enabled: true, AuthorizationCodeEnabled: true}
		existing := &record.UserSession{
			ID:                  10,
			SessionIdentifier:   "sess-1",
			UserID:              42,
			AuthMethods:         "pwd",
			ACRLevel:            record.ACRLevel2Optional,
			AuthTime:            now.Add(-5 * time.Second),
			AuthStateGeneration: 5,
			User:                *user,
		}

		ac := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID:        testCeremonyID,
			ClientID:          "mobile-app",
			IDTokenHintSub:    "sub-42",
			TargetACRLevel:    string(record.ACRLevel2Optional),
			AccountReturnPath: "/account/delete?flow=" + flowID + "&signed_in_again=1",
			RequireFreshAuth:  true,
			AccountFlowID:     flowID,
		})
		ac.AuthState = ceremony.AuthStateAuthenticationCompleted
		ac.UserID = 42
		ac.AuthStateGeneration = 5
		ac.Level1AuthCompleted = true
		ac.AuthMethods = "pwd"
		ac.Level1VerifiedAt = &freshAt
		ac.AuthenticatedAt = &freshAt

		ceremonyStore.On("GetAuthContext", mock.Anything).Return(ac, nil).Once()
		db.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), "sess-1").Return(existing, nil).Once()
		db.On("UserSessionLoadUser", mock.Anything, (*sql.Tx)(nil), existing).Return(nil).Once()
		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), "mobile-app").Return(client, nil).Once()
		db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(user, nil).Once()
		sessionMgr.On("HasValidUserSession", existing, mock.Anything, mock.Anything, (*int64)(nil)).Return(true).Once()
		sessionMgr.On("BindUserSession", mock.Anything, "sess-1", int64(0), mock.Anything, false, (*int64)(nil), mock.Anything).
			Return(&record.UserSession{
				ID:                  10,
				SessionIdentifier:   "sess-1",
				UserID:              42,
				AuthTime:            freshAt,
				AuthStateGeneration: 5,
			}, nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventBumpedUserSession, map[string]interface{}{
			"user_id":   int64(42),
			"client_id": int64(7),
		}).Return().Once()

		req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony="+testCeremonyID, nil)
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{
			Issuer:                          "https://auth.example.com",
			UserSessionIdleTimeoutInSeconds: 3600,
			UserSessionMaxLifetimeInSeconds: 86400,
			SignInMethodsLevel1:             `["pwd"]`,
			SignInMethodsLevel2:             `["otp"]`,
		}))
		req = req.WithContext(reqctx.WithSessionIdentifier(req.Context(), "sess-1"))
		return db, pageRenderer, ceremonyStore, sessionMgr, auditLogger, req
	}

	t.Run("ClearAuthContext returning ErrCeremonyReplaced renders ceremony-replaced refusal without redirect or deletion proof", func(t *testing.T) {
		db, pageRenderer, ceremonyStore, sessionMgr, auditLogger, req := armCompletedDelete(t)
		proofRecorder := &spyDeletionProofRecorder{}
		ceremonyStore.On("ClearAuthContext", mock.Anything, mock.Anything, testCeremonyID).
			Return(ceremony.ErrCeremonyReplaced).Once()

		var renderedBind map[string]interface{}
		pageRenderer.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/no_menu_layout.html", "/auth_error.html", mock.Anything).
			Run(func(args mock.Arguments) {
				renderedBind, _ = args.Get(4).(map[string]interface{})
			}).Return(nil).Once()

		rbPolicy := rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))
		handler := HandleAuthCompletedGet(
			testCeremonyBoundary(pageRenderer, ceremonyStore, auditLogger),
			testClientErrorResponder(db, pageRenderer, web.TemplateFS()),
			pageRenderer,
			ceremonyStore,
			NewDeviceCookie(false),
			NewRememberedBrowserCookie(false),
			db,
			authflow.NewCompletion(db, sessionMgr, auditLogger, nil, nil, &recordingLogoutTokens{}, rbPolicy).WithNow(func() time.Time { return now }),
			proofRecorder,
		)

		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		assert.Empty(t, rr.Header().Get("Location"))
		assert.Empty(t, proofRecorder.recorded)
		pageRenderer.AssertExpectations(t)
		require.NotNil(t, renderedBind)
		assert.Equal(t, http.StatusBadRequest, renderedBind["_httpStatus"])
		assert.Equal(t, i18n.T(req.Context(), "auth_error.ceremony_mismatch.title"), renderedBind["title"])
		assert.Equal(t, i18n.T(req.Context(), "auth_error.ceremony_mismatch.message"), renderedBind["error"])
	})

	t.Run("RecordDeletionProof error invokes InternalServerError without redirect", func(t *testing.T) {
		db, pageRenderer, ceremonyStore, sessionMgr, auditLogger, req := armCompletedDelete(t)
		proofErr := errors.New("proof store write failed")
		proofRecorder := &spyDeletionProofRecorder{err: proofErr}
		ceremonyStore.On("ClearAuthContext", mock.Anything, mock.Anything, testCeremonyID).Return(nil).Once()
		pageRenderer.On("InternalServerError", mock.Anything, mock.Anything, proofErr).Return().Once()

		rbPolicy := rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))
		handler := HandleAuthCompletedGet(
			testCeremonyBoundary(pageRenderer, ceremonyStore, auditLogger),
			testClientErrorResponder(db, pageRenderer, web.TemplateFS()),
			pageRenderer,
			ceremonyStore,
			NewDeviceCookie(false),
			NewRememberedBrowserCookie(false),
			db,
			authflow.NewCompletion(db, sessionMgr, auditLogger, nil, nil, &recordingLogoutTokens{}, rbPolicy).WithNow(func() time.Time { return now }),
			proofRecorder,
		)

		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		assert.Empty(t, rr.Header().Get("Location"))
		pageRenderer.AssertExpectations(t)
	})
}

// TestHandleAuthCompletedGet_InternalAccountMismatchRendersLocalRefusalNeverRedirects verifies that
// ExpectedSubject mismatch on an internal account ceremony renders /auth_error.html (403) inside
// /layouts/auth_layout.html with localized wrong-account sign-in copy, client display info, a
// Retry link without signed_in_again, and a Cancel form back to the app — never
// /auth_redirect_blocked.html and never an OAuth redirect (#1287).
func TestHandleAuthCompletedGet_InternalAccountMismatchRendersLocalRefusalNeverRedirects(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	freshAt := now.Add(-3 * time.Second)
	flowID, err := accountlaunch.NewFlowID()
	require.NoError(t, err)

	db := datamocks.NewDatabase(t)
	pageRenderer := handlersmocks.NewPageRenderer(t)
	ceremonyStore := handlersmocks.NewCeremonyStore(t)
	sessionMgr := handlersmocks.NewUserSessionManager(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	user := &record.User{ID: 42, Subject: "wrong-sub", Enabled: true, AuthStateGeneration: 5}
	client := &record.Client{
		ID:                       7,
		ClientIdentifier:         "mobile-app",
		DisplayName:              "Mobile App",
		ShowDisplayName:          true,
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
	}

	ac := ceremony.NewAuthContext(ceremony.Request{
		CeremonyID:        testCeremonyID,
		ClientID:          "mobile-app",
		IDTokenHintSub:    "expected-sub",
		TargetACRLevel:    string(record.ACRLevel2Optional),
		AccountReturnPath: "/account/profile?flow=" + flowID + "&signed_in_again=1",
		RequireFreshAuth:  true,
	})
	ac.AuthState = ceremony.AuthStateAuthenticationCompleted
	ac.UserID = 42
	ac.AuthStateGeneration = 5
	ac.Level1AuthCompleted = true
	ac.AuthMethods = "pwd"
	ac.Level1VerifiedAt = &freshAt
	ac.AuthenticatedAt = &freshAt

	ceremonyStore.On("GetAuthContext", mock.Anything).Return(ac, nil).Once()
	db.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), "").Return(nil, nil).Once()
	db.On("UserSessionLoadUser", mock.Anything, (*sql.Tx)(nil), (*record.UserSession)(nil)).Return(nil).Once()
	db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), "mobile-app").Return(client, nil).Once()
	db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(user, nil).Once()
	sessionMgr.On("HasValidUserSession", (*record.UserSession)(nil), mock.Anything, mock.Anything, (*int64)(nil)).Return(false).Once()
	ceremonyStore.On("ClearAuthContext", mock.Anything, mock.Anything, testCeremonyID).Return(nil).Once()

	var renderedBind map[string]interface{}
	pageRenderer.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/auth_layout.html", "/auth_error.html", mock.Anything).
		Run(func(args mock.Arguments) {
			renderedBind, _ = args.Get(4).(map[string]interface{})
		}).Return(nil).Once()

	rbPolicy := rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))
	handler := HandleAuthCompletedGet(
		testCeremonyBoundary(pageRenderer, ceremonyStore, auditLogger),
		testClientErrorResponder(db, pageRenderer, web.TemplateFS()),
		pageRenderer,
		ceremonyStore,
		NewDeviceCookie(false),
		NewRememberedBrowserCookie(false),
		db,
		authflow.NewCompletion(db, sessionMgr, auditLogger, nil, nil, &recordingLogoutTokens{}, rbPolicy).WithNow(func() time.Time { return now }),
		&spyDeletionProofRecorder{},
	)

	req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony="+testCeremonyID, nil)
	req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{
		Issuer:                          "https://auth.example.com",
		UserSessionIdleTimeoutInSeconds: 3600,
		UserSessionMaxLifetimeInSeconds: 86400,
		SignInMethodsLevel1:             `["pwd"]`,
		SignInMethodsLevel2:             `["otp"]`,
	}))
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	assert.Empty(t, rr.Header().Get("Location"), "internal ceremony mismatch must never redirect")
	pageRenderer.AssertExpectations(t)
	db.AssertNotCalled(t, "GetRedirectURIsByClientID", mock.Anything, mock.Anything, mock.Anything)
	require.NotNil(t, renderedBind)
	assert.Equal(t, http.StatusForbidden, renderedBind["_httpStatus"])
	assert.Equal(t, i18n.T(req.Context(), "account.error.wrong_account_signin_title"), renderedBind["title"])
	assert.Equal(t, i18n.T(req.Context(), "account.error.wrong_account_signin_body"), renderedBind["error"])
	assert.Equal(t, "/account/profile?flow="+flowID, renderedBind["retryURL"])
	assert.Equal(t, "/account/cancel?flow="+flowID, renderedBind["cancelAction"])
	assert.NotContains(t, renderedBind, "hubURL")
	assert.Equal(t, true, renderedBind["layoutShowClientSection"])
	assert.Equal(t, "Mobile App", renderedBind["layoutClientName"])
	_ = usersession.Authentication{}
}

func TestClientErrorResponder_InternalAccountError(t *testing.T) {
	flowID, err := accountlaunch.NewFlowID()
	require.NoError(t, err)

	clientWithLogo := &record.Client{
		ID:               7,
		ClientIdentifier: "portal-app",
		DisplayName:      "Portal App",
		ShowDisplayName:  true,
		ShowLogo:         true,
		Description:      "Customer portal",
		ShowDescription:  true,
		WebsiteURL:       "https://portal.example",
		ShowWebsiteURL:   true,
	}

	tests := []struct {
		name              string
		input             redirectErrorInput
		hubEnabled        bool
		clearErr          error
		expectHasLogoCall bool
		want500           bool
		wantTitleKey      string
		wantBodyKey       string
		wantRetryURL      string
		wantCancelAction  string
		wantHubURL        string
		wantClientSection bool
		wantClientLogo    bool
	}{
		{
			name: "client-launched login_required renders wrong_account_signin with client display, Retry and Cancel",
			input: redirectErrorInput{
				client:            clientWithLogo,
				code:              oidc.ErrorLoginRequired,
				accountReturnPath: "/account/profile?flow=" + flowID + "&signed_in_again=1",
				accountClientID:   "portal-app",
			},
			hubEnabled:        true,
			expectHasLogoCall: true,
			wantTitleKey:      "account.error.wrong_account_signin_title",
			wantBodyKey:       "account.error.wrong_account_signin_body",
			wantRetryURL:      "/account/profile?flow=" + flowID,
			wantCancelAction:  "/account/cancel?flow=" + flowID,
			wantClientSection: true,
			wantClientLogo:    true,
		},
		{
			name: "client-launched login_required without flow omits Cancel but keeps Retry",
			input: redirectErrorInput{
				client:            &record.Client{ID: 8, ClientIdentifier: "portal-app"},
				code:              oidc.ErrorLoginRequired,
				accountReturnPath: "/account/password?signed_in_again=1",
				accountClientID:   "portal-app",
			},
			hubEnabled:        true,
			wantTitleKey:      "account.error.wrong_account_signin_title",
			wantBodyKey:       "account.error.wrong_account_signin_body",
			wantRetryURL:      "/account/password",
			wantClientSection: true,
		},
		{
			name: "client-launched access_denied (disabled account) shows disabled message and Cancel without Retry",
			input: redirectErrorInput{
				client:            &record.Client{ID: 8, ClientIdentifier: "portal-app"},
				code:              "access_denied",
				accountReturnPath: "/account/password?flow=" + flowID + "&signed_in_again=1",
				accountClientID:   "portal-app",
			},
			hubEnabled:        true,
			wantTitleKey:      "auth_error.page_title",
			wantBodyKey:       i18n.ErrCodeLoginAccountDisabled,
			wantCancelAction:  "/account/cancel?flow=" + flowID,
			wantClientSection: true,
		},
		{
			name: "direct Hub access_denied (disabled account) omits Retry, Cancel and Hub link",
			input: redirectErrorInput{
				code:              "access_denied",
				accountReturnPath: "/account/delete?flow=" + flowID + "&signed_in_again=1",
			},
			hubEnabled:   true,
			wantTitleKey: "auth_error.page_title",
			wantBodyKey:  i18n.ErrCodeLoginAccountDisabled,
		},
		{
			name: "direct Hub fallback code with Hub enabled shows reauth_required, Retry and Hub link (no Cancel even with Hub delete flow)",
			input: redirectErrorInput{
				code:              "interaction_required",
				accountReturnPath: "/account/delete?flow=" + flowID + "&signed_in_again=1",
			},
			hubEnabled:   true,
			wantTitleKey: "account.error.reauth_required_title",
			wantBodyKey:  "account.error.reauth_required_body",
			wantRetryURL: "/account/delete?flow=" + flowID,
			wantHubURL:   "/account",
		},
		{
			name: "direct Hub fallback code with Hub disabled omits Hub link",
			input: redirectErrorInput{
				code:              "interaction_required",
				accountReturnPath: "/account/password?signed_in_again=1",
			},
			hubEnabled:   false,
			wantTitleKey: "account.error.reauth_required_title",
			wantBodyKey:  "account.error.reauth_required_body",
			wantRetryURL: "/account/password",
		},
		{
			name: "non-replaced clearErr answers 500 instead of OAuth server_error redirect",
			input: redirectErrorInput{
				client:            &record.Client{ID: 8, ClientIdentifier: "portal-app"},
				code:              oidc.ErrorLoginRequired,
				accountReturnPath: "/account/profile?flow=" + flowID + "&signed_in_again=1",
				accountClientID:   "portal-app",
			},
			clearErr: errors.New("session store write failed"),
			want500:  true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			db := datamocks.NewDatabase(t)
			if tc.expectHasLogoCall {
				db.On("ClientHasLogo", mock.Anything, (*sql.Tx)(nil), tc.input.client.ID).Return(true, nil).Once()
			}
			pageRenderer := handlersmocks.NewPageRenderer(t)

			var gotBind map[string]interface{}
			if tc.want500 {
				pageRenderer.On("InternalServerError", mock.Anything, mock.Anything, tc.clearErr).Return().Once()
			} else {
				pageRenderer.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/auth_layout.html", "/auth_error.html", mock.Anything).
					Run(func(args mock.Arguments) {
						gotBind, _ = args.Get(4).(map[string]interface{})
					}).Return(nil).Once()
			}

			responder := testClientErrorResponder(db, pageRenderer, web.TemplateFS())
			req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony="+testCeremonyID, nil)
			req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{
				AccountHubEnabled: tc.hubEnabled,
			}))
			rr := httptest.NewRecorder()

			responder.answerClientAfterClear(rr, req, tc.input, tc.clearErr)

			pageRenderer.AssertExpectations(t)
			db.AssertExpectations(t)
			db.AssertNotCalled(t, "GetRedirectURIsByClientID", mock.Anything, mock.Anything, mock.Anything)
			assert.Empty(t, rr.Header().Get("Location"))

			if tc.want500 {
				return
			}

			require.NotNil(t, gotBind)
			assert.Equal(t, http.StatusForbidden, gotBind["_httpStatus"])
			assert.Equal(t, i18n.T(req.Context(), tc.wantTitleKey), gotBind["title"])
			assert.Equal(t, i18n.T(req.Context(), tc.wantBodyKey), gotBind["error"])

			if tc.wantRetryURL != "" {
				assert.Equal(t, tc.wantRetryURL, gotBind["retryURL"])
			} else {
				assert.NotContains(t, gotBind, "retryURL")
			}
			if tc.wantCancelAction != "" {
				assert.Equal(t, tc.wantCancelAction, gotBind["cancelAction"])
			} else {
				assert.NotContains(t, gotBind, "cancelAction")
			}
			if tc.wantHubURL != "" {
				assert.Equal(t, tc.wantHubURL, gotBind["hubURL"])
			} else {
				assert.NotContains(t, gotBind, "hubURL")
			}
			if tc.wantClientSection {
				assert.Equal(t, true, gotBind["layoutShowClientSection"])
				if tc.wantClientLogo {
					assert.Equal(t, true, gotBind["layoutHasClientLogo"])
					assert.Equal(t, "/client/logo/portal-app", gotBind["layoutClientLogoUrl"])
					assert.Equal(t, "Customer portal", gotBind["layoutClientDescription"])
					assert.Equal(t, "https://portal.example", gotBind["layoutClientWebsiteUrl"])
				}
			} else {
				assert.NotContains(t, gotBind, "layoutShowClientSection")
			}
		})
	}
}
