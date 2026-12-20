package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/logging/logtest"
)

// The route boundary is built once in the route table, from the values it holds, and every step reads
// them from there. The cases that redirect build it with base URLs no other test uses, so a redirect
// built from anything but the boundary's own fields fails; the others pin the branches the step
// handlers' cases do not reach.

const (
	otherBaseURL = "https://auth.boundary.test"
)

func TestCeremonyBoundary_StepRedirect(t *testing.T) {
	boundary := NewCeremonyBoundary(nil, nil, nil, otherBaseURL)
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/auth/level1?ceremony="+testCeremonyID, nil)

	boundary.stepRedirect(rr, req, "/auth/pwd", ceremony.NewAuthContext(ceremony.Request{CeremonyID: testCeremonyID}))

	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, "https://auth.boundary.test/auth/pwd?ceremony="+testCeremonyID, rr.Header().Get("Location"))
}

func TestCeremonyBoundary_LoadAuthContextRedirectsToAccountHubWhenEnabled(t *testing.T) {
	t.Run("AccountHubEnabled true redirects to authserver Account Hub", func(t *testing.T) {
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		boundary := NewCeremonyBoundary(handlersmocks.NewPageRenderer(t), ceremonyStore,
			handlersmocks.NewAuditLogger(t), otherBaseURL)
		rr := httptest.NewRecorder()
		req := withSettings(renderableRequest("/auth/level1"), &record.Settings{AccountHubEnabled: true})
		ceremonyStore.On("GetAuthContext", req).Return(nil, ceremony.ErrNoAuthContext).Once()

		_, ok := boundary.loadAuthContext(rr, req)

		assert.False(t, ok)
		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, "https://auth.boundary.test/account", rr.Header().Get("Location"))
	})

	t.Run("AccountHubEnabled false renders no longer active page at 400", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		boundary := NewCeremonyBoundary(pageRenderer, ceremonyStore,
			handlersmocks.NewAuditLogger(t), otherBaseURL)
		rr := httptest.NewRecorder()
		req := withSettings(renderableRequest("/auth/level1"), &record.Settings{AccountHubEnabled: false})
		ceremonyStore.On("GetAuthContext", req).Return(nil, ceremony.ErrNoAuthContext).Once()
		expectCeremonyNoLongerActive(t, pageRenderer, rr, req)

		_, ok := boundary.loadAuthContext(rr, req)

		assert.False(t, ok)
		assertAnsweredNoLongerActive(t, rr)
		pageRenderer.AssertExpectations(t)
	})
}

func TestCeremonyBoundary_AnswerStepSaveFailure(t *testing.T) {
	t.Run("a replaced ceremony, however wrapped, is the no longer active page at warn", func(t *testing.T) {
		logged := logtest.CaptureSlog(t)
		pageRenderer := handlersmocks.NewPageRenderer(t)
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/auth/level2?ceremony="+testCeremonyID, nil)
		expectCeremonyNoLongerActive(t, pageRenderer, rr, req)

		testCeremonyBoundary(pageRenderer, nil, nil).answerStepSaveFailure(rr, req,
			errs.Wrap(ceremony.ErrCeremonyReplaced, "saving the auth context"))

		assertAnsweredNoLongerActive(t, rr)
		assertReplacedAnsweredAtWarn(t, logged)
		pageRenderer.AssertNotCalled(t, "InternalServerError", rr, req, mock.Anything)
	})

	t.Run("any other failure is the 500 carrying that error", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/auth/level2?ceremony="+testCeremonyID, nil)
		pageRenderer.On("InternalServerError", rr, req, assert.AnError).Return().Once()

		testCeremonyBoundary(pageRenderer, nil, nil).answerStepSaveFailure(rr, req, assert.AnError)

		pageRenderer.AssertNotCalled(t, "RenderTemplate", rr, req, mock.Anything, mock.Anything, mock.Anything)
	})
}

// The forwarded address the mismatch audit records originates outside the process, so it is bounded:
// the first 100 bytes, whatever arrives.
func TestCeremonyBoundary_RejectCeremonyMismatchBoundsTheAuditedAddress(t *testing.T) {
	pageRenderer := handlersmocks.NewPageRenderer(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/auth/pwd", nil)
	req.RemoteAddr = strings.Repeat("a", 150)

	auditLogger.On("Log", req.Context(), audit.EventAuthCeremonyMismatch, mock.MatchedBy(func(details map[string]interface{}) bool {
		return details["ip"] == strings.Repeat("a", 100)
	})).Return().Once()
	pageRenderer.On("RenderTemplate", rr, req, "/layouts/no_menu_layout.html", "/auth_error.html",
		mock.Anything).Return(nil).Once()

	authContext := ceremony.NewAuthContext(ceremony.Request{ClientID: "test-client"})
	authContext.AuthState = ceremony.AuthStateLevel1Password
	testCeremonyBoundary(pageRenderer, nil, auditLogger).rejectCeremonyMismatch(rr, req,
		authContext)
}

// A "no longer active" page that cannot be rendered is the 500 page, carrying the render's error.
func TestCeremonyBoundary_RenderCeremonyNoLongerActiveFallsBackToThe500(t *testing.T) {
	pageRenderer := handlersmocks.NewPageRenderer(t)
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/auth/level2", nil)
	pageRenderer.On("RenderTemplate", rr, req, "/layouts/no_menu_layout.html", "/auth_error.html",
		mock.Anything).Return(assert.AnError).Once()
	pageRenderer.On("InternalServerError", rr, req, assert.AnError).Return().Once()

	testCeremonyBoundary(pageRenderer, nil, nil).renderCeremonyNoLongerActive(rr, req)
}

// beginStep hands back the request's own settings, the ones middleware.Settings put on its context,
// and the auth context it loaded, once the ceremony id and the state both pass.
func TestCeremonyBoundary_BeginStepHandsBackTheRequestsSettings(t *testing.T) {
	ceremonyStore := handlersmocks.NewCeremonyStore(t)
	boundary := testCeremonyBoundary(handlersmocks.NewPageRenderer(t), ceremonyStore, handlersmocks.NewAuditLogger(t))
	settings := &record.Settings{UserSessionIdleTimeoutInSeconds: 1234}
	req := withSettings(httptest.NewRequest(http.MethodGet, "/auth/level2?ceremony="+testCeremonyID, nil), settings)
	rr := httptest.NewRecorder()
	stored := ceremony.NewAuthContext(ceremony.Request{CeremonyID: testCeremonyID})
	stored.AuthState = ceremony.AuthStateRequiresLevel2
	ceremonyStore.On("GetAuthContext", req).Return(stored, nil).Once()

	gotSettings, gotContext, ok := boundary.beginStep(rr, req, ceremony.AuthStateRequiresLevel2)

	require.True(t, ok)
	assert.Same(t, settings, gotSettings)
	assert.Same(t, stored, gotContext)
	assert.Equal(t, http.StatusOK, rr.Code, "nothing is written when the step may go on")
	assert.Empty(t, rr.Header())
}

// A state the step does not accept stops it at the gate, after the settings and the load.
func TestCeremonyBoundary_BeginStepStopsAtTheStateGate(t *testing.T) {
	pageRenderer := handlersmocks.NewPageRenderer(t)
	ceremonyStore := handlersmocks.NewCeremonyStore(t)
	boundary := testCeremonyBoundary(pageRenderer, ceremonyStore, handlersmocks.NewAuditLogger(t))
	req := withSessionSettings(httptest.NewRequest(http.MethodGet, "/auth/level2?ceremony="+testCeremonyID, nil))
	rr := httptest.NewRecorder()
	authContext := ceremony.NewAuthContext(ceremony.Request{
		CeremonyID: testCeremonyID,
	})
	authContext.AuthState = ceremony.AuthStateLevel2OTP
	ceremonyStore.On("GetAuthContext", req).Return(authContext, nil).Once()
	expectAuthStateMismatch(t, pageRenderer, rr, req)

	gotSettings, gotContext, ok := boundary.beginStep(rr, req, ceremony.AuthStateRequiresLevel2)

	assert.False(t, ok)
	assert.Nil(t, gotSettings)
	assert.Nil(t, gotContext)
	pageRenderer.AssertExpectations(t)
}
