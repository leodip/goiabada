package render_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/leodip/goiabada/core/oauth"
)

type recordingStepUpPreparer struct {
	prepared oauthclient.PreparedSignIn
	err      error

	calls        int
	client       string
	scope        string
	redirectBack string
	options      oauthclient.SignInOptions
	sawSafeMode  bool
}

func (p *recordingStepUpPreparer) PrepareSignIn(ctx context.Context, clientIdentifier, scope, redirectBack string,
	options oauthclient.SignInOptions) (oauthclient.PreparedSignIn, error) {

	p.calls++
	p.client, p.scope, p.redirectBack, p.options = clientIdentifier, scope, redirectBack, options
	p.sawSafeMode = reqctx.SafeModeFrom(ctx)
	if p.err != nil {
		return oauthclient.PreparedSignIn{}, p.err
	}
	if p.prepared.AuthorizeURL == "" {
		return oauthclient.PreparedSignIn{
			AuthorizeURL:    "https://auth.example.test/auth/authorize?state=prepared",
			HandshakeCookie: &http.Cookie{Name: oauthclient.SignInHandshakeCookie, Value: "sealed", Path: "/"},
		}, nil
	}
	return p.prepared, nil
}

func stepUpRequest(method, target, sub string, settings *api.PublicSettingsResponse, safeMode bool) *http.Request {
	req := httptest.NewRequest(method, target, nil)
	ctx := req.Context()
	jwtInfo := oauthclient.JWTInfo{TokenResponse: oauth.TokenResponse{AccessToken: "tok"}}
	if sub != "" {
		jwtInfo.IDToken = &oauth.JWTToken{Claims: jwt.MapClaims{"sub": sub}}
	}
	ctx = reqctx.WithJWTInfo(ctx, jwtInfo)
	if settings != nil {
		ctx = reqctx.WithSettings(ctx, settings)
	}
	if safeMode {
		ctx = reqctx.WithSafeMode(ctx, true)
	}
	return req.WithContext(ctx)
}

func TestPrepareStepUp_BindsSubjectScopesSafeModeAndCanonicalReturn(t *testing.T) {
	preparer := &recordingStepUpPreparer{}
	req := stepUpRequest(http.MethodPost, "/account/data", "sub-123",
		&api.PublicSettingsResponse{AdminConsoleScopes: abilities.AdminAPIScopes()}, true)

	prepared, err := render.PrepareStepUp(req, preparer, "https://console.example.test/", "/account/data")
	require.NoError(t, err)
	assert.Equal(t, "https://auth.example.test/auth/authorize?state=prepared", prepared.AuthorizeURL)
	require.NotNil(t, prepared.HandshakeCookie)

	assert.Equal(t, 1, preparer.calls)
	assert.Equal(t, "admin-console-client", preparer.client)
	assert.Equal(t, oauthclient.SignInScope(&api.PublicSettingsResponse{AdminConsoleScopes: abilities.AdminAPIScopes()}), preparer.scope)
	assert.Equal(t, "https://console.example.test/account/data?signed_in_again=1", preparer.redirectBack)
	assert.Equal(t, oauthclient.SignInOptions{
		Prompt:          "login",
		ACRValues:       "urn:goiabada:level2_optional",
		ExpectedSubject: "sub-123",
	}, preparer.options)
	assert.True(t, preparer.sawSafeMode)
}

func TestPrepareStepUp_RejectsMissingSubjectAndUnsafeOrOversizeReturn(t *testing.T) {
	t.Run("missing verified subject", func(t *testing.T) {
		preparer := &recordingStepUpPreparer{}
		req := stepUpRequest(http.MethodPost, "/account/data", "", nil, false)

		_, err := render.PrepareStepUp(req, preparer, "https://console.example.test", "/account/data")
		require.ErrorIs(t, err, render.ErrStepUpMissingSubject)
		assert.Zero(t, preparer.calls)
	})

	t.Run("unsafe return path", func(t *testing.T) {
		preparer := &recordingStepUpPreparer{}
		req := stepUpRequest(http.MethodPost, "/account/data", "sub-123", nil, false)

		_, err := render.PrepareStepUp(req, preparer, "https://console.example.test", "https://evil.example/x")
		require.ErrorIs(t, err, render.ErrInvalidStepUpReturnPath)
		assert.Zero(t, preparer.calls)
	})

	t.Run("oversize return path", func(t *testing.T) {
		preparer := &recordingStepUpPreparer{}
		req := stepUpRequest(http.MethodPost, "/account/data", "sub-123", nil, false)
		tooLong := "/admin/users/" + strings.Repeat("a", render.MaxReturnPathLen)

		_, err := render.PrepareStepUp(req, preparer, "https://console.example.test", tooLong)
		require.ErrorIs(t, err, render.ErrInvalidStepUpReturnPath)
		assert.Zero(t, preparer.calls)
	})
}

func TestPrepareStepUp_CodeOnlyForRecentRememberedExceptAccountData(t *testing.T) {
	recentAuthTime := float64(time.Now().Add(-time.Minute).Unix())
	expiredAuthTime := float64(time.Now().Add(-30 * time.Minute).Unix())

	tests := []struct {
		name       string
		returnPath string
		authTime   float64
		wantPrompt string
	}{
		{
			name:       "recent remembered browser on admin settings uses code-only prompt",
			returnPath: "/admin/settings/remember-browser",
			authTime:   recentAuthTime,
			wantPrompt: "",
		},
		{
			name:       "recent remembered browser on account otp uses code-only prompt",
			returnPath: "/account/otp",
			authTime:   recentAuthTime,
			wantPrompt: "",
		},
		{
			name:       "recent remembered browser on account data forces login",
			returnPath: "/account/data",
			authTime:   recentAuthTime,
			wantPrompt: "login",
		},
		{
			name:       "expired remembered browser on admin settings forces login",
			returnPath: "/admin/settings/remember-browser",
			authTime:   expiredAuthTime,
			wantPrompt: "login",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			preparer := &recordingStepUpPreparer{}
			req := stepUpRequest(http.MethodPost, tc.returnPath, "sub-123", nil, false)
			info, _ := reqctx.JWTInfoFrom(req.Context())
			info.IDToken.Claims["amr"] = []any{"pwd", "remembered_browser"}
			info.IDToken.Claims["auth_time"] = tc.authTime

			_, err := render.PrepareStepUp(req, preparer, "https://console.example.test", tc.returnPath)
			require.NoError(t, err)
			assert.Equal(t, 1, preparer.calls)
			assert.Equal(t, tc.wantPrompt, preparer.options.Prompt)
			assert.Equal(t, render.StepUpACRValues, preparer.options.ACRValues)
			assert.Equal(t, "sub-123", preparer.options.ExpectedSubject)
		})
	}
}

func TestHandleStepUpRedirect_StopsRepeatedAutomaticGETChallengeWithManualRetry(t *testing.T) {
	logs := logtest.CaptureSlog(t)
	httpHelper := handlersmocks.NewHTTPHelper(t)
	var bind map[string]interface{}
	httpHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/no_menu_layout.html", "/sign_in_error.html", mock.Anything).
		Run(func(args mock.Arguments) { bind = args.Get(4).(map[string]interface{}) }).Return(nil).Once()

	preparer := &recordingStepUpPreparer{}
	req := stepUpRequest(http.MethodGet, "/account/otp?signed_in_again=1", "sub-123", nil, false)
	rec := httptest.NewRecorder()

	render.HandleStepUpRedirect(httpHelper, rec, req, preparer, "https://console.example.test", "/account/otp")

	assert.Zero(t, preparer.calls, "repeated GET challenge does not start another automatic sign-in")
	assert.Empty(t, rec.Header().Get("Location"))
	assert.Empty(t, rec.Result().Cookies())
	require.NotNil(t, bind)
	assert.Equal(t, http.StatusForbidden, bind["_httpStatus"])
	assert.Equal(t, "adminconsole.sign_in_error.step_up_retry.title", bind["titleKey"])
	assert.Equal(t, "adminconsole.sign_in_error.step_up_retry.body", bind["messageKey"])
	assert.Equal(t, "adminconsole.sign_in_error.try_again", bind["actionKey"])
	assert.Equal(t, "/account/otp", bind["startAgainLink"])
	assert.Equal(t, "/", bind["homeLink"])
	assert.Equal(t, false, bind["serverFault"])
	assert.Len(t, logs.Records(), 1)
}

func TestHandleStepUpRedirect_MissingSubjectShowsLocalized400RefusalWithout500(t *testing.T) {
	logtest.CaptureSlog(t)
	httpHelper := handlersmocks.NewHTTPHelper(t)
	var bind map[string]interface{}
	httpHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/no_menu_layout.html", "/sign_in_error.html", mock.Anything).
		Run(func(args mock.Arguments) { bind = args.Get(4).(map[string]interface{}) }).Return(nil).Once()

	preparer := &recordingStepUpPreparer{}
	req := stepUpRequest(http.MethodPost, "/account/data", "", nil, true)
	rec := httptest.NewRecorder()

	render.HandleStepUpRedirect(httpHelper, rec, req, preparer, "https://console.example.test", "/account/data")

	assert.Zero(t, preparer.calls)
	assert.Empty(t, rec.Header().Get("Location"))
	assert.Empty(t, rec.Result().Cookies())
	require.NotNil(t, bind)
	assert.Equal(t, http.StatusBadRequest, bind["_httpStatus"])
	assert.Equal(t, "adminconsole.sign_in_error.different_user.title", bind["titleKey"])
	assert.Equal(t, "adminconsole.sign_in_error.different_user.body", bind["messageKey"])
	assert.Equal(t, "/?goiabada_safe_mode=true", bind["startAgainLink"])
	assert.Equal(t, false, bind["serverFault"])
}

func TestHandleStepUpRedirect_FirstGETChallengeOffersConfirmation(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	preparer := &recordingStepUpPreparer{}
	httpHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/no_menu_layout.html", "/verify.html", mock.MatchedBy(func(data map[string]interface{}) bool {
		return data["continueURL"] == "https://auth.example.test/auth/authorize?state=prepared" && data["cancelURL"] == "/"
	})).Return(nil).Once()
	req := stepUpRequest(http.MethodGet, "/account/otp", "sub-123", nil, false)
	rec := httptest.NewRecorder()

	render.HandleStepUpRedirect(httpHelper, rec, req, preparer, "https://console.example.test", "/account/otp")

	assert.Equal(t, 1, preparer.calls)
	assert.Empty(t, rec.Header().Get("Location"))
	cookies := rec.Result().Cookies()
	require.Len(t, cookies, 1)
	assert.Equal(t, oauthclient.SignInHandshakeCookie, cookies[0].Name)
}

func TestHandleStepUpRedirect_PreparerFailureAnswers500(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	var answered error
	httpHelper.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) { answered = args.Error(2) }).Return().Once()
	sealErr := errs.New("seal failed")
	preparer := &recordingStepUpPreparer{err: sealErr}
	req := stepUpRequest(http.MethodPost, "/account/data", "sub-123", nil, false)
	rec := httptest.NewRecorder()

	render.HandleStepUpRedirect(httpHelper, rec, req, preparer, "https://console.example.test", "/account/data")

	require.ErrorIs(t, answered, sealErr)
	assert.Empty(t, rec.Header().Get("Location"))
}

func TestHandleStepUpJSON_Writes403JSONWithCookieAndRedirectUrl(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	preparer := &recordingStepUpPreparer{}
	req := stepUpRequest(http.MethodPost, "/account/email-send-verification", "sub-123",
		&api.PublicSettingsResponse{AdminConsoleScopes: abilities.AdminAPIScopes()}, true)
	req = req.WithContext(i18n.WithLocale(req.Context(), true, "pt-BR"))
	rec := httptest.NewRecorder()

	render.HandleStepUpJSON(httpHelper, rec, req, preparer, "https://console.example.test/", "/account/email-verification")

	assert.Equal(t, http.StatusForbidden, rec.Code)
	assert.Equal(t, "application/json", rec.Header().Get("Content-Type"))
	assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	assert.Equal(t, "no-cache", rec.Header().Get("Pragma"))

	cookies := rec.Result().Cookies()
	require.Len(t, cookies, 1)
	assert.Equal(t, oauthclient.SignInHandshakeCookie, cookies[0].Name)

	var body map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	assert.Equal(t, map[string]any{
		"error":             "step_up_required",
		"error_description": "Esta ação exige um login recente. Confirme sua identidade para continuar.",
		"redirectUrl":       "https://auth.example.test/auth/authorize?state=prepared",
	}, body, "must carry redirectUrl alone (no redirect_url alias) with localized error_description")

	assert.Equal(t, 1, preparer.calls)
	assert.Equal(t, "https://console.example.test/account/email-verification?signed_in_again=1", preparer.redirectBack)
	assert.Equal(t, oauthclient.SignInOptions{
		Prompt:          "login",
		ACRValues:       "urn:goiabada:level2_optional",
		ExpectedSubject: "sub-123",
	}, preparer.options)
	assert.True(t, preparer.sawSafeMode)
}

func TestHandleStepUpJSON_RefusesMissingSubjectUnsafeReturnAndPreparerFailure(t *testing.T) {
	t.Run("missing verified subject answers 400 JSON without 500", func(t *testing.T) {
		logtest.CaptureSlog(t)
		httpHelper := handlersmocks.NewHTTPHelper(t)
		var answered error
		httpHelper.On("JSONError", mock.Anything, mock.Anything, mock.Anything).
			Run(func(args mock.Arguments) { answered = args.Error(2) }).Return().Once()
		preparer := &recordingStepUpPreparer{}
		req := stepUpRequest(http.MethodPost, "/account/email-send-verification", "", nil, false)
		rec := httptest.NewRecorder()

		render.HandleStepUpJSON(httpHelper, rec, req, preparer, "https://console.example.test", "/account/email-verification")

		assert.Zero(t, preparer.calls)
		assert.Empty(t, rec.Result().Cookies())
		var detail *oauth.ErrorDetail
		require.ErrorAs(t, answered, &detail)
		assert.Equal(t, http.StatusBadRequest, detail.HTTPStatus())
		assert.Equal(t, "To continue, sign in again with the same account that is currently open. Your current session was not changed.", detail.Description())
	})

	t.Run("submission-only return path answers JSON error without cookie", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		var answered error
		httpHelper.On("JSONError", mock.Anything, mock.Anything, mock.Anything).
			Run(func(args mock.Arguments) { answered = args.Error(2) }).Return().Once()
		preparer := &recordingStepUpPreparer{}
		req := stepUpRequest(http.MethodPost, "/account/email-send-verification", "sub-123", nil, false)
		rec := httptest.NewRecorder()

		render.HandleStepUpJSON(httpHelper, rec, req, preparer, "https://console.example.test", "/account/email-send-verification")

		assert.Zero(t, preparer.calls)
		assert.Empty(t, rec.Result().Cookies())
		require.ErrorIs(t, answered, render.ErrInvalidStepUpReturnPath)
	})

	t.Run("preparer error answers JSON error without cookie", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		var answered error
		httpHelper.On("JSONError", mock.Anything, mock.Anything, mock.Anything).
			Run(func(args mock.Arguments) { answered = args.Error(2) }).Return().Once()
		sealErr := errs.New("seal failed")
		preparer := &recordingStepUpPreparer{err: sealErr}
		req := stepUpRequest(http.MethodPost, "/account/email-send-verification", "sub-123", nil, false)
		rec := httptest.NewRecorder()

		render.HandleStepUpJSON(httpHelper, rec, req, preparer, "https://console.example.test", "/account/email-verification")

		assert.Empty(t, rec.Result().Cookies())
		require.ErrorIs(t, answered, sealErr)
	})
}

func TestCheckConsoleEntry_OffersVerificationAfterPolicyChange(t *testing.T) {
	h := handlersmocks.NewHTTPHelper(t)
	preparer := &recordingStepUpPreparer{}
	req := stepUpRequest(http.MethodGet, "/admin/clients/7/authentication", "user1", &api.PublicSettingsResponse{}, false)
	req = req.WithContext(reqctx.WithAdminVerification(req.Context(), "entry"))
	info, _ := reqctx.JWTInfoFrom(req.Context())
	info.IDToken.Claims["amr"] = []string{"pwd", "remembered_browser"}
	h.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/no_menu_layout.html", "/verify.html", mock.MatchedBy(func(data map[string]interface{}) bool {
		return data["cancelURL"] == "/" && data["verificationReason"] == "adminconsole.step_up.skipped"
	})).Return(nil).Once()
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("must verify before entering the admin area") })
	render.CheckConsoleEntry(h, preparer, "https://console.example.test")(next).ServeHTTP(httptest.NewRecorder(), req)
	assert.Equal(t, "https://console.example.test/admin/clients/7/authentication?signed_in_again=1", preparer.redirectBack)
}

func TestCheckConsoleEntry_RecentSignInMissingCode(t *testing.T) {
	tests := []struct {
		name       string
		policy     string
		authTime   float64
		wantReason string
	}{
		{
			name:       "entry policy recent password-only sign-in",
			policy:     "entry",
			authTime:   float64(time.Now().Unix()),
			wantReason: "adminconsole.step_up.admin",
		},
		{
			name:       "selective policy recent password-only sign-in",
			policy:     "selective",
			authTime:   float64(time.Now().Add(-time.Minute).Unix()),
			wantReason: "adminconsole.step_up.admin",
		},
		{
			name:       "selective policy expired password-only sign-in",
			policy:     "selective",
			authTime:   float64(time.Now().Add(-31 * time.Minute).Unix()),
			wantReason: "adminconsole.step_up.fresh",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := handlersmocks.NewHTTPHelper(t)
			req := stepUpRequest(http.MethodGet, "/admin/settings/sessions", "user1", &api.PublicSettingsResponse{}, false)
			req = req.WithContext(reqctx.WithAdminVerification(req.Context(), tc.policy))
			info, _ := reqctx.JWTInfoFrom(req.Context())
			info.IDToken.Claims["amr"] = []string{"pwd"}
			info.IDToken.Claims["auth_time"] = tc.authTime
			h.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/no_menu_layout.html", "/verify.html", mock.MatchedBy(func(data map[string]interface{}) bool {
				return data["verificationReason"] == tc.wantReason
			})).Return(nil).Once()
			next := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				assert.True(t, reqctx.AnswerAdminChallenge(r.Context(), false))
			})
			render.CheckConsoleEntry(h, &recordingStepUpPreparer{}, "https://console.example.test")(next).ServeHTTP(httptest.NewRecorder(), req)
		})
	}
}

func TestCheckConsoleEntry_ScriptReceivesJSON(t *testing.T) {
	for _, tc := range []struct {
		path string
		xhr  bool
	}{
		{"/admin/clients/generate-new-secret", true},
		{"/admin/clients/7/groups/3/holdings", false},
	} {
		t.Run(tc.path, func(t *testing.T) {
			h := handlersmocks.NewHTTPHelper(t)
			preparer := &recordingStepUpPreparer{}
			req := stepUpRequest(http.MethodGet, tc.path, "user1", &api.PublicSettingsResponse{}, false)
			req = req.WithContext(reqctx.WithAdminVerification(req.Context(), "entry"))
			if tc.xhr {
				req.Header.Set("X-Requested-With", "XMLHttpRequest")
			}
			info, _ := reqctx.JWTInfoFrom(req.Context())
			info.IDToken.Claims["amr"] = []string{"pwd", "remembered_browser"}
			next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("expected entry challenge") })
			rec := httptest.NewRecorder()
			render.CheckConsoleEntry(h, preparer, "https://console.example.test")(next).ServeHTTP(rec, req)
			require.Equal(t, http.StatusForbidden, rec.Code)
			assert.Equal(t, "application/json", rec.Header().Get("Content-Type"))
			assert.Contains(t, rec.Body.String(), "step_up_required")
			assert.Equal(t, "https://console.example.test/admin?signed_in_again=1", preparer.redirectBack)
		})
	}
}

func TestHandleVerifyPost_RefusesQueryAndActionTargets(t *testing.T) {
	for _, path := range []string{
		"", "//other.example.test", "/admin/clients/7/authentication/secret",
		"/admin/clients/7/groups/3/holdings", "/admin/settings/sign-in-methods/confirm", "/admin/settings/remember-browser/confirm", "/account/otp?draft=1",
	} {
		req := stepUpRequest(http.MethodPost, "/auth/verify?return_to=/account/otp", "user1", nil, false)
		req.PostForm = map[string][]string{}
		if path != "" {
			req.PostForm.Set("return_to", path)
		}
		preparer := &recordingStepUpPreparer{}
		rec := httptest.NewRecorder()
		render.HandleVerifyPost(handlersmocks.NewHTTPHelper(t), preparer, "https://console.example.test").ServeHTTP(rec, req)
		assert.Equal(t, 0, preparer.calls, path)
		assert.Equal(t, "/", rec.Header().Get("Location"), path)
	}
}

func TestHandleVerifyPost_ValidReturnMissingSubjectAndPreparerError(t *testing.T) {
	t.Run("valid return_to sets handshake cookie and redirects 303 to AuthorizeURL", func(t *testing.T) {
		req := stepUpRequest(http.MethodPost, "/auth/verify", "user1", nil, false)
		req.PostForm = map[string][]string{"return_to": {"/admin/settings/sessions"}}
		preparer := &recordingStepUpPreparer{}
		rec := httptest.NewRecorder()

		render.HandleVerifyPost(handlersmocks.NewHTTPHelper(t), preparer, "https://console.example.test").ServeHTTP(rec, req)

		assert.Equal(t, http.StatusSeeOther, rec.Code)
		assert.Equal(t, "https://auth.example.test/auth/authorize?state=prepared", rec.Header().Get("Location"))
		assert.Equal(t, 1, preparer.calls)
		assert.Equal(t, "https://console.example.test/admin/settings/sessions?signed_in_again=1", preparer.redirectBack)
		cookies := rec.Result().Cookies()
		require.Len(t, cookies, 1)
		assert.Equal(t, oauthclient.SignInHandshakeCookie, cookies[0].Name)
	})

	t.Run("missing subject redirects 303 to home without calling preparer", func(t *testing.T) {
		req := stepUpRequest(http.MethodPost, "/auth/verify", "", nil, false)
		req.PostForm = map[string][]string{"return_to": {"/admin/settings/sessions"}}
		preparer := &recordingStepUpPreparer{}
		rec := httptest.NewRecorder()

		render.HandleVerifyPost(handlersmocks.NewHTTPHelper(t), preparer, "https://console.example.test").ServeHTTP(rec, req)

		assert.Equal(t, http.StatusSeeOther, rec.Code)
		assert.Equal(t, "/", rec.Header().Get("Location"))
		assert.Zero(t, preparer.calls)
		assert.Empty(t, rec.Result().Cookies())
	})

	t.Run("preparer error answers 500 without redirecting or setting cookie", func(t *testing.T) {
		sealErr := errs.New("seal failed")
		preparer := &recordingStepUpPreparer{err: sealErr}
		h := handlersmocks.NewHTTPHelper(t)
		var answered error
		h.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).
			Run(func(args mock.Arguments) {
				answered = args.Error(2)
				args.Get(0).(http.ResponseWriter).WriteHeader(http.StatusInternalServerError)
			}).Return().Once()
		req := stepUpRequest(http.MethodPost, "/auth/verify", "user1", nil, false)
		req.PostForm = map[string][]string{"return_to": {"/admin/settings/sessions"}}
		rec := httptest.NewRecorder()

		render.HandleVerifyPost(h, preparer, "https://console.example.test").ServeHTTP(rec, req)

		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		require.ErrorIs(t, answered, sealErr)
		assert.Empty(t, rec.Header().Get("Location"))
		assert.Empty(t, rec.Result().Cookies())
	})
}
