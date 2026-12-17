package handlers

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/PuerkitoBio/goquery"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/render"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/web"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func keepSignedInStepCeremony(pwdAt time.Time) *ceremony.AuthContext {
	ac := ceremony.NewAuthContext(ceremony.Request{
		CeremonyID:     testCeremonyID,
		ClientID:       "my-app",
		RedirectURI:    "https://app.example/cb",
		ResponseType:   "code",
		ResponseMode:   "query",
		State:          "st-1",
		RequestedScope: "openid",
	})
	ac.AuthState = ceremony.AuthStateRequiresKeepSignedIn
	ac.UserID = 1
	ac.Scope = "openid"
	ac.AuthMethods = "pwd"
	ac.Level1AuthCompleted = true
	ac.AuthStateGeneration = 5
	ac.AuthenticatedAt = &pwdAt
	ac.Level1VerifiedAt = &pwdAt
	return ac
}

func keepSignedInTestSettings() *record.Settings {
	return &record.Settings{
		SignInMethodsLevel1:              `["pwd"]`,
		SignInMethodsLevel2:              `["otp"]`,
		AppName:                          "TestApp",
		KeepSignedIn:                     record.KeepSignedInAsk,
		UserSessionIdleTimeoutInSeconds:  7200,
		UserSessionMaxLifetimeInSeconds:  86400,
		KeepSignedInIdleTimeoutInSeconds: 604800,
		KeepSignedInMaxLifetimeInSeconds: 2592000,
	}
}

func TestHandleAuthKeepSignedInGet_RendersConfiguredMaximumAndClientBlock(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	pwdAt := now.Add(-30 * time.Minute) // exactly 30 minutes still qualifies
	ac := keepSignedInStepCeremony(pwdAt)

	pageRenderer := handlersmocks.NewPageRenderer(t)
	ceremonyStore := handlersmocks.NewCeremonyStore(t)
	database := datamocks.NewDatabase(t)
	handler := buildAuthKeepSignedInGet(authKeepSignedInDeps{
		pageRenderer:       pageRenderer,
		ceremonyStore:      ceremonyStore,
		userSessionManager: handlersmocks.NewUserSessionManager(t),
		database:           database,
		templateFS:         fstest.MapFS{},
		auditLogger:        handlersmocks.NewAuditLogger(t),
		now:                func() time.Time { return now },
	})

	req := httptest.NewRequest(http.MethodGet, "/auth/keep-signed-in?ceremony="+testCeremonyID, nil)
	settings := keepSignedInTestSettings()
	settings.KeepSignedInMaxLifetimeInSeconds = 401 * 86400
	req = req.WithContext(reqctx.WithSettings(req.Context(), settings))
	req = req.WithContext(i18n.WithLocale(req.Context(), true, "en"))
	rr := httptest.NewRecorder()

	ceremonyStore.On("GetAuthContext", mock.Anything).Return(ac, nil).Once()
	database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
		ID: 1, Enabled: true, AuthStateGeneration: 5,
	}, nil).Once()
	database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "my-app").Return(&record.Client{
		ID: 10, ClientIdentifier: "my-app", DisplayName: "My App", ShowDisplayName: true,
	}, nil).Once()
	var rendered map[string]interface{}
	pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/auth_keep_signed_in.html",
		mock.MatchedBy(func(data map[string]interface{}) bool { rendered = data; return true })).Return(nil).Once()

	handler.ServeHTTP(rr, req)

	require.NotNil(t, rendered)
	assert.Equal(t, testCeremonyID, rendered["ceremonyId"])
	assert.Equal(t, "Choose Yes to stay signed in after you close the browser, for up to 401 days. This uses a cookie on this browser.", rendered["keepSignedInNote"])
	assert.Equal(t, "My App", rendered["layoutClientName"])
	assert.Equal(t, true, rendered["layoutShowClientSection"])
	assert.NotContains(t, rendered, "error")
	assert.NotContains(t, rendered, "_httpStatus")
	ceremonyStore.AssertNotCalled(t, "SaveAuthContext", mock.Anything, mock.Anything, mock.Anything)
}

func TestHandleAuthKeepSignedInPost_MalformedBodyMatrixReturns400WithoutAdvancing(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	pwdAt := now.Add(-5 * time.Minute)

	for _, tc := range []struct {
		name   string
		target string
		body   string
	}{
		{"absent answer", "/auth/keep-signed-in", "ceremonyId=" + testCeremonyID},
		{"blank answer", "/auth/keep-signed-in", "ceremonyId=" + testCeremonyID + "&answer="},
		{"unknown answer", "/auth/keep-signed-in", "ceremonyId=" + testCeremonyID + "&answer=maybe"},
		{"uppercase answer", "/auth/keep-signed-in", "ceremonyId=" + testCeremonyID + "&answer=YES"},
		{"boolean literal", "/auth/keep-signed-in", "ceremonyId=" + testCeremonyID + "&answer=true"},
		{"repeated identical yes", "/auth/keep-signed-in", "ceremonyId=" + testCeremonyID + "&answer=yes&answer=yes"},
		{"repeated identical no", "/auth/keep-signed-in", "ceremonyId=" + testCeremonyID + "&answer=no&answer=no"},
		{"conflicting yes and no", "/auth/keep-signed-in", "ceremonyId=" + testCeremonyID + "&answer=yes&answer=no"},
		{"conflicting no and yes", "/auth/keep-signed-in", "ceremonyId=" + testCeremonyID + "&answer=no&answer=yes"},
		{"query-only answer ignored", "/auth/keep-signed-in?answer=yes", "ceremonyId=" + testCeremonyID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ac := keepSignedInStepCeremony(pwdAt)
			ceremonyStore := handlersmocks.NewCeremonyStore(t)
			database := datamocks.NewDatabase(t)
			realRenderer := render.New(web.TemplateFS(), web.StaticFS(), nil)

			handler := buildAuthKeepSignedInPost(authKeepSignedInDeps{
				pageRenderer:       realRenderer,
				ceremonyStore:      ceremonyStore,
				userSessionManager: handlersmocks.NewUserSessionManager(t),
				database:           database,
				templateFS:         fstest.MapFS{},
				auditLogger:        handlersmocks.NewAuditLogger(t),
				now:                func() time.Time { return now },
			})

			req := httptest.NewRequest(http.MethodPost, tc.target, strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req = req.WithContext(reqctx.WithSettings(req.Context(), keepSignedInTestSettings()))
			req = req.WithContext(i18n.WithLocale(req.Context(), true, "en"))
			rr := httptest.NewRecorder()

			ceremonyStore.On("GetAuthContext", mock.Anything).Return(ac, nil).Once()
			database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
				ID: 1, Enabled: true, AuthStateGeneration: 5,
			}, nil).Once()
			database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "my-app").Return(&record.Client{
				ID: 10, ClientIdentifier: "my-app",
			}, nil).Once()

			handler.ServeHTTP(rr, req)

			assert.Equal(t, http.StatusBadRequest, rr.Code)
			assert.Empty(t, rr.Header().Get("Location"), "must not redirect")
			assert.Equal(t, "no-store", rr.Header().Get("Cache-Control"))
			assert.Equal(t, ceremony.AuthStateRequiresKeepSignedIn, ac.AuthState, "ceremony stays in requires_keep_signed_in")
			assert.Nil(t, ac.KeepSignedIn, "no answer recorded")
			ceremonyStore.AssertNotCalled(t, "SaveAuthContext", mock.Anything, mock.Anything, mock.Anything)
			ceremonyStore.AssertNotCalled(t, "ClearAuthContext", mock.Anything, mock.Anything, mock.Anything)

			doc, err := goquery.NewDocumentFromReader(strings.NewReader(rr.Body.String()))
			require.NoError(t, err)
			assert.Equal(t, 1, doc.Find(`div.notice.notice-danger[role="alert"]`).Length(), "invalid answer alert rendered")
			assert.Equal(t, testCeremonyID, doc.Find(`form input[type="hidden"][name="ceremonyId"]`).AttrOr("value", ""), "ceremony field intact")
			assert.Equal(t, 1, doc.Find(`form button[type="submit"][name="answer"][value="yes"]`).Length(), "Yes button rendered")
			assert.Equal(t, 1, doc.Find(`form button[type="submit"][name="answer"][value="no"]`).Length(), "No button rendered")
		})
	}
}

func TestHandleAuthKeepSignedInPost_InvalidAnswerRendersAlertAndAllowsImmediateRetry(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	pwdAt := now.Add(-5 * time.Minute)
	ac := keepSignedInStepCeremony(pwdAt)

	ceremonyStore := handlersmocks.NewCeremonyStore(t)
	database := datamocks.NewDatabase(t)
	realRenderer := render.New(web.TemplateFS(), web.StaticFS(), nil)

	handler := buildAuthKeepSignedInPost(authKeepSignedInDeps{
		pageRenderer:       realRenderer,
		ceremonyStore:      ceremonyStore,
		userSessionManager: handlersmocks.NewUserSessionManager(t),
		database:           database,
		templateFS:         fstest.MapFS{},
		auditLogger:        handlersmocks.NewAuditLogger(t),
		now:                func() time.Time { return now },
	})

	// 1. Invalid submission renders HTTP 400 with localized alert above both neutral buttons and intact ceremonyId.
	ceremonyStore.On("GetAuthContext", mock.Anything).Return(ac, nil).Twice()
	database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
		ID: 1, Enabled: true, AuthStateGeneration: 5,
	}, nil).Twice()
	database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "my-app").Return(&record.Client{
		ID: 10, ClientIdentifier: "my-app",
	}, nil).Once()

	badReq := httptest.NewRequest(http.MethodPost, "/auth/keep-signed-in",
		strings.NewReader("ceremonyId="+testCeremonyID+"&answer=invalid"))
	badReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badReq = badReq.WithContext(reqctx.WithSettings(badReq.Context(), keepSignedInTestSettings()))
	badReq = badReq.WithContext(i18n.WithLocale(badReq.Context(), true, "pt-BR"))
	badRR := httptest.NewRecorder()

	handler.ServeHTTP(badRR, badReq)

	require.Equal(t, http.StatusBadRequest, badRR.Code)
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(badRR.Body.String()))
	require.NoError(t, err)

	alert := doc.Find(`div.notice.notice-danger[role="alert"]`)
	require.Equal(t, 1, alert.Length())
	assert.Equal(t, "Não foi possível ler a sua resposta. Escolha Sim ou Não para continuar entrando.", strings.TrimSpace(alert.Text()))
	assert.Equal(t, testCeremonyID, doc.Find(`form input[type="hidden"][name="ceremonyId"]`).AttrOr("value", ""))
	buttons := doc.Find(`form button[type="submit"][name="answer"]`)
	require.Equal(t, 2, buttons.Length())
	buttons.Each(func(_ int, s *goquery.Selection) {
		assert.Equal(t, "button button-block", s.AttrOr("class", ""))
		_, hasAutofocus := s.Attr("autofocus")
		assert.False(t, hasAutofocus)
	})
	bodyHTML := badRR.Body.String()
	assert.Less(t, strings.Index(bodyHTML, `role="alert"`), strings.Index(bodyHTML, `value="yes"`))

	// 2. Immediate valid retry proceeds to /auth/completed with HTTP 303.
	ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.MatchedBy(func(saved *ceremony.AuthContext) bool {
		return saved.AuthState == ceremony.AuthStateAuthenticationCompleted &&
			saved.KeepSignedIn != nil && !*saved.KeepSignedIn
	})).Return(nil).Once()

	retryReq := httptest.NewRequest(http.MethodPost, "/auth/keep-signed-in",
		strings.NewReader("ceremonyId="+testCeremonyID+"&answer=no"))
	retryReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	retryReq = retryReq.WithContext(reqctx.WithSettings(retryReq.Context(), keepSignedInTestSettings()))
	retryRR := httptest.NewRecorder()

	handler.ServeHTTP(retryRR, retryReq)

	assert.Equal(t, http.StatusSeeOther, retryRR.Code)
	assert.Equal(t, testBaseURL+"/auth/completed?ceremony="+testCeremonyID, retryRR.Header().Get("Location"))
}

func TestHandleAuthKeepSignedInPost_QueryParameterCannotOverrideValidBody(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	pwdAt := now.Add(-5 * time.Minute)
	ac := keepSignedInStepCeremony(pwdAt)

	ceremonyStore := handlersmocks.NewCeremonyStore(t)
	database := datamocks.NewDatabase(t)
	handler := buildAuthKeepSignedInPost(authKeepSignedInDeps{
		pageRenderer:       handlersmocks.NewPageRenderer(t),
		ceremonyStore:      ceremonyStore,
		userSessionManager: handlersmocks.NewUserSessionManager(t),
		database:           database,
		templateFS:         fstest.MapFS{},
		auditLogger:        handlersmocks.NewAuditLogger(t),
		now:                func() time.Time { return now },
	})

	ceremonyStore.On("GetAuthContext", mock.Anything).Return(ac, nil).Once()
	database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
		ID: 1, Enabled: true, AuthStateGeneration: 5,
	}, nil).Once()
	var saved *ceremony.AuthContext
	ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.MatchedBy(func(got *ceremony.AuthContext) bool {
		saved = got
		return true
	})).Return(nil).Once()

	form := url.Values{ceremony.IDField: {testCeremonyID}, "answer": {"yes"}}
	req := httptest.NewRequest(http.MethodPost, "/auth/keep-signed-in?answer=no", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req = req.WithContext(reqctx.WithSettings(req.Context(), keepSignedInTestSettings()))
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusSeeOther, rr.Code)
	assert.Equal(t, testBaseURL+"/auth/completed?ceremony="+testCeremonyID, rr.Header().Get("Location"))
	require.NotNil(t, saved)
	require.NotNil(t, saved.KeepSignedIn)
	assert.True(t, *saved.KeepSignedIn, "body yes wins over conflicting query no")
}

func TestHandleAuthKeepSignedInPost_ExpiredProofWithMalformedAnswerRestartsAtLevel1(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 30, 1, 0, time.UTC)
	expiredAt := now.Add(-30*time.Minute - time.Second)
	ac := ceremony.NewAuthContext(ceremony.Request{
		CeremonyID:     testCeremonyID,
		ClientID:       "test-client",
		RedirectURI:    otpProofRedirect,
		ResponseType:   "code",
		ResponseMode:   "query",
		State:          otpProofState,
		RequestedScope: "openid profile",
	})
	ac.AuthState = ceremony.AuthStateRequiresKeepSignedIn
	ac.UserID = 1
	ac.Scope = "openid"
	ac.AuthMethods = "pwd"
	ac.Level1AuthCompleted = true
	ac.AuthStateGeneration = 5
	ac.AuthenticatedAt = &expiredAt
	ac.Level1VerifiedAt = &expiredAt

	ceremonyStore := handlersmocks.NewCeremonyStore(t)
	database := datamocks.NewDatabase(t)
	pageRenderer := handlersmocks.NewPageRenderer(t)
	handler := buildAuthKeepSignedInPost(authKeepSignedInDeps{
		pageRenderer:       pageRenderer,
		ceremonyStore:      ceremonyStore,
		userSessionManager: handlersmocks.NewUserSessionManager(t),
		database:           database,
		templateFS:         fstest.MapFS{},
		auditLogger:        handlersmocks.NewAuditLogger(t),
		now:                func() time.Time { return now },
	})

	ceremonyStore.On("GetAuthContext", mock.Anything).Return(ac, nil).Once()
	database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
		ID: 1, Enabled: true, AuthStateGeneration: 5,
	}, nil).Once()
	expectSaveRestartedAuthContext(t, ceremonyStore)

	req := httptest.NewRequest(http.MethodPost, "/auth/keep-signed-in",
		strings.NewReader("ceremonyId="+testCeremonyID+"&answer=bogus&answer=yes"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req = req.WithContext(reqctx.WithSettings(req.Context(), keepSignedInTestSettings()))
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusSeeOther, rr.Code)
	assert.Equal(t, testBaseURL+"/auth/level1?ceremony="+testCeremonyID, rr.Header().Get("Location"))
	pageRenderer.AssertNotCalled(t, "RenderTemplate", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
}

func TestHandleAuthKeepSignedInPost_ReplacedOrFailedSaveDoesNotRedirect(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	pwdAt := now.Add(-5 * time.Minute)

	t.Run("replaced ceremony answers no longer active at 400", func(t *testing.T) {
		ac := keepSignedInStepCeremony(pwdAt)
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		handler := buildAuthKeepSignedInPost(authKeepSignedInDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: handlersmocks.NewUserSessionManager(t),
			database:           database,
			templateFS:         fstest.MapFS{},
			auditLogger:        handlersmocks.NewAuditLogger(t),
			now:                func() time.Time { return now },
		})

		ceremonyStore.On("GetAuthContext", mock.Anything).Return(ac, nil).Once()
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
			ID: 1, Enabled: true, AuthStateGeneration: 5,
		}, nil).Once()
		ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.Anything).
			Return(ceremony.ErrCeremonyReplaced).Once()

		req := httptest.NewRequest(http.MethodPost, "/auth/keep-signed-in",
			strings.NewReader("ceremonyId="+testCeremonyID+"&answer=yes"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req = req.WithContext(reqctx.WithSettings(req.Context(), keepSignedInTestSettings()))
		rr := httptest.NewRecorder()
		expectCeremonyNoLongerActive(t, pageRenderer, rr, req)

		handler.ServeHTTP(rr, req)
		assertAnsweredNoLongerActive(t, rr)
	})

	t.Run("save error answers 500", func(t *testing.T) {
		ac := keepSignedInStepCeremony(pwdAt)
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		handler := buildAuthKeepSignedInPost(authKeepSignedInDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: handlersmocks.NewUserSessionManager(t),
			database:           database,
			templateFS:         fstest.MapFS{},
			auditLogger:        handlersmocks.NewAuditLogger(t),
			now:                func() time.Time { return now },
		})

		saveErr := errors.New("session store write failed")
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(ac, nil).Once()
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
			ID: 1, Enabled: true, AuthStateGeneration: 5,
		}, nil).Once()
		ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.Anything).
			Return(saveErr).Once()

		req := httptest.NewRequest(http.MethodPost, "/auth/keep-signed-in",
			strings.NewReader("ceremonyId="+testCeremonyID+"&answer=no"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req = req.WithContext(reqctx.WithSettings(req.Context(), keepSignedInTestSettings()))
		rr := httptest.NewRecorder()
		pageRenderer.On("InternalServerError", rr, req, saveErr).Return().Once()

		handler.ServeHTTP(rr, req)
		assert.Empty(t, rr.Header().Get("Location"))
		pageRenderer.AssertExpectations(t)
	})
}
