package handlers

import (
	"database/sql"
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
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/usersession"
	"github.com/leodip/goiabada/authserver/web"
)

type spyDeletionProofRecorder struct {
	recorded []accountlaunch.DeletionProof
}

func (s *spyDeletionProofRecorder) RecordDeletionProof(_ http.ResponseWriter, _ *http.Request, proof accountlaunch.DeletionProof) error {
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

// TestHandleAuthCompletedGet_InternalAccountMismatchRendersLocalRefusalNeverRedirects verifies that
// ExpectedSubject mismatch on an internal account ceremony renders a local refusal interstitial on
// authserver and never issues an OAuth redirect.
func TestHandleAuthCompletedGet_InternalAccountMismatchRendersLocalRefusalNeverRedirects(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	freshAt := now.Add(-3 * time.Second)

	db := datamocks.NewDatabase(t)
	pageRenderer := handlersmocks.NewPageRenderer(t)
	ceremonyStore := handlersmocks.NewCeremonyStore(t)
	sessionMgr := handlersmocks.NewUserSessionManager(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	user := &record.User{ID: 42, Subject: "wrong-sub", Enabled: true, AuthStateGeneration: 5}
	client := &record.Client{ID: 7, ClientIdentifier: "mobile-app", Enabled: true, AuthorizationCodeEnabled: true}

	ac := ceremony.NewAuthContext(ceremony.Request{
		CeremonyID:        testCeremonyID,
		ClientID:          "mobile-app",
		IDTokenHintSub:    "expected-sub",
		TargetACRLevel:    string(record.ACRLevel2Optional),
		AccountReturnPath: "/account/password?signed_in_again=1",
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
	pageRenderer.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/no_menu_layout.html", "/auth_redirect_blocked.html", mock.Anything).
		Return(nil).Once()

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
	_ = usersession.Authentication{}
}
