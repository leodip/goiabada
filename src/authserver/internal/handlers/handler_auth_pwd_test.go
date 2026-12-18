package handlers

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/PuerkitoBio/goquery"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/authflow"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/render"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/authserver/internal/turnstile"
	"github.com/leodip/goiabada/authserver/web"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/core/requestid"
)

func TestHandleAuthPwdGet(t *testing.T) {
	t.Run("Error when getting GetAuthContext", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)

		auditLogger := handlersmocks.NewAuditLogger(t)
		handler := buildAuthPwdGet(authPwdGetDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		req, err := http.NewRequest("GET", "/auth/pwd?ceremony="+testCeremonyID, nil)
		require.NoError(t, err)
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`}))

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
		handler := buildAuthPwdGet(authPwdGetDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		req, err := http.NewRequest("GET", "/auth/pwd?ceremony="+testCeremonyID, nil)
		require.NoError(t, err)
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`}))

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

	// A browser session no longer prefills the email field. The lookup that did it never loaded the
	// session's user, so the value was always empty, and it is gone rather than repaired (#248 part
	// 3, #436). The session identifier stays on the request so a lookup would have something to
	// look up; the database mock is strict and stubs none, so making one fails the case.
	t.Run("A browser session prefills nothing and is not looked up", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)

		auditLogger := handlersmocks.NewAuditLogger(t)
		handler := buildAuthPwdGet(authPwdGetDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		req, err := http.NewRequest("GET", "/auth/pwd?ceremony="+testCeremonyID, nil)
		require.NoError(t, err)

		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "my-app",
		})
		authContext.AuthState = ceremony.AuthStateLevel1Password
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		sessionIdentifier := "test-session"
		ctx := req.Context()
		ctx = reqctx.WithSessionIdentifier(ctx, sessionIdentifier)
		req = req.WithContext(ctx)

		client := &record.Client{
			ClientIdentifier: "my-app",
			DisplayName:      "",
			ShowLogo:         false,
			ShowDisplayName:  false,
			ShowDescription:  false,
			ShowWebsiteURL:   false,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "my-app").Return(client, nil)

		settings := &record.Settings{
			SignInMethodsLevel1: `["pwd"]`,
			SignInMethodsLevel2: `["otp"]`,
			SMTPEnabled:         true,
		}
		ctx = reqctx.WithSettings(ctx, settings)
		req = req.WithContext(ctx)

		pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/auth_pwd.html", mock.MatchedBy(func(data map[string]interface{}) bool {
			_, hasEmail := data["email"]
			return !hasEmail && data["passwordResetAvailable"] == true &&
				data["layoutShowClientSection"] == true &&
				data["layoutClientName"] == "my-app" && data["layoutHasClientLogo"] == false &&
				data["layoutClientLogoUrl"] == "" && data["layoutClientDescription"] == "" &&
				data["layoutClientWebsiteUrl"] == ""
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		database.AssertNotCalled(t, "GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, mock.Anything)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
	})

	t.Run("Successful rendering without email", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)

		auditLogger := handlersmocks.NewAuditLogger(t)
		handler := buildAuthPwdGet(authPwdGetDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		req, err := http.NewRequest("GET", "/auth/pwd?ceremony="+testCeremonyID, nil)
		require.NoError(t, err)

		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "another-app",
		})
		authContext.AuthState = ceremony.AuthStateLevel1Password
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		client := &record.Client{
			ClientIdentifier: "another-app",
			DisplayName:      "",
			ShowLogo:         false,
			ShowDisplayName:  false,
			ShowDescription:  false,
			ShowWebsiteURL:   false,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "another-app").Return(client, nil)

		settings := &record.Settings{
			SignInMethodsLevel1: `["pwd"]`,
			SignInMethodsLevel2: `["otp"]`,
			SMTPEnabled:         false,
		}
		ctx := req.Context()
		ctx = reqctx.WithSettings(ctx, settings)
		req = req.WithContext(ctx)

		pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/auth_pwd.html", mock.MatchedBy(func(data map[string]interface{}) bool {
			_, hasEmail := data["email"]
			return !hasEmail && data["passwordResetAvailable"] == false &&
				data["layoutShowClientSection"] == true &&
				data["layoutClientName"] == "another-app" && data["layoutHasClientLogo"] == false &&
				data["layoutClientLogoUrl"] == "" && data["layoutClientDescription"] == "" &&
				data["layoutClientWebsiteUrl"] == ""
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
	})

	// The rendered form has to name the ceremony it was rendered for, or every submission of it is
	// refused by HandleAuthPwdPost. Asserted as an equality rather than as "not empty", because the
	// value has to be THIS ceremony's (#79 seam 4).
	t.Run("The render names the ceremony", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)

		auditLogger := handlersmocks.NewAuditLogger(t)
		handler := buildAuthPwdGet(authPwdGetDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		req, err := http.NewRequest("GET", "/auth/pwd?ceremony="+testCeremonyID, nil)
		require.NoError(t, err)

		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "my-app",
		})
		authContext.AuthState = ceremony.AuthStateLevel1Password
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "my-app").
			Return(&record.Client{ClientIdentifier: "my-app"}, nil)

		ctx := reqctx.WithSettings(req.Context(), &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`})
		req = req.WithContext(ctx)

		var rendered map[string]interface{}
		pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/auth_pwd.html",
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

// TestHandleAuthPwd_OffersRegisterOnlyWhileRegistrationIsAvailable: the password form's Register
// link goes to /account/register, which answers the not-found page unless registration is
// available: self-registration on, and either verification off or email on (#526 decision 2). The
// form, and its re-render after a refused submission, carry that for the template to decide by;
// the integration tier's TestAuthorize_ThePasswordPageOffersRegisterOnlyWhileRegistrationIsAvailable
// reads the rendered page.
func TestHandleAuthPwd_OffersRegisterOnlyWhileRegistrationIsAvailable(t *testing.T) {
	for _, tc := range []struct {
		name     string
		settings *record.Settings
		want     bool
	}{
		{"self-registration off", &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`, SelfRegistrationEnabled: false}, false},
		{"verification off and email off", &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`, SelfRegistrationEnabled: true}, true},
		{"verification on and email off", &record.Settings{
			SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`,
			SelfRegistrationEnabled:                   true,
			SelfRegistrationRequiresEmailVerification: true}, false},
		{"verification on and email on", &record.Settings{
			SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`,
			SelfRegistrationEnabled:                   true,
			SelfRegistrationRequiresEmailVerification: true, SMTPEnabled: true}, true},
	} {
		authContext := func() *ceremony.AuthContext {
			ac := ceremony.NewAuthContext(ceremony.Request{
				CeremonyID: testCeremonyID,
				ClientID:   "my-app",
			})
			ac.AuthState = ceremony.AuthStateLevel1Password
			return ac
		}
		settings := tc.settings

		t.Run("the form, "+tc.name, func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			ceremonyStore := handlersmocks.NewCeremonyStore(t)
			database := datamocks.NewDatabase(t)
			handler := buildAuthPwdGet(authPwdGetDeps{
				pageRenderer:  pageRenderer,
				ceremonyStore: ceremonyStore,
				database:      database,
				auditLogger:   handlersmocks.NewAuditLogger(t),
			})

			req, err := http.NewRequest("GET", "/auth/pwd?ceremony="+testCeremonyID, nil)
			require.NoError(t, err)
			req = req.WithContext(reqctx.WithSettings(req.Context(), settings))
			rr := httptest.NewRecorder()

			ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext(), nil)
			database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "my-app").
				Return(&record.Client{ClientIdentifier: "my-app"}, nil)

			var rendered map[string]interface{}
			pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/auth_pwd.html",
				mock.MatchedBy(func(data map[string]interface{}) bool {
					rendered = data
					return true
				})).Return(nil)

			handler.ServeHTTP(rr, req)

			require.NotNil(t, rendered)
			assert.Equal(t, tc.want, rendered["registrationAvailable"])
		})

		t.Run("the re-render after a refusal, "+tc.name, func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			ceremonyStore := handlersmocks.NewCeremonyStore(t)
			database := datamocks.NewDatabase(t)
			handler := buildAuthPwdPost(authPwdPostDeps{
				pageRenderer:  pageRenderer,
				ceremonyStore: ceremonyStore,
				database:      database,
				auditLogger:   handlersmocks.NewAuditLogger(t),
			})

			form := url.Values{}
			form.Add(ceremony.IDField, testCeremonyID)
			form.Add("password", "testpassword")
			req, err := http.NewRequest("POST", "/auth/pwd", strings.NewReader(form.Encode()))
			require.NoError(t, err)
			req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
			req = req.WithContext(reqctx.WithSettings(req.Context(), settings))
			rr := httptest.NewRecorder()

			ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext(), nil)
			database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "my-app").
				Return(&record.Client{ClientIdentifier: "my-app"}, nil)

			var rendered map[string]interface{}
			pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/auth_pwd.html",
				mock.MatchedBy(func(data map[string]interface{}) bool {
					rendered = data
					return true
				})).Return(nil)

			handler.ServeHTTP(rr, req)

			require.NotNil(t, rendered)
			assert.Equal(t, "Email is required.", rendered["error"], "the refusal this case drives")
			assert.Equal(t, tc.want, rendered["registrationAvailable"],
				"a mistyped address must not bring back a link the form left out")
		})
	}
}

// TestHandleAuthPwd_OffersForgotPasswordOnlyWhileEmailResetIsAvailable renders auth_pwd.html
// through the real render.Renderer so layout-level bindings (such as smtpEnabled) cannot override
// the handler's CanResetByEmail decision (#1244). Both GET and a refused POST re-render must omit
// the forgot-password link whenever CanResetByEmail is false, including under username:none with
// SMTP enabled, matching GET /forgot-password answering 404.
func TestHandleAuthPwd_OffersForgotPasswordOnlyWhileEmailResetIsAvailable(t *testing.T) {
	for _, tc := range []struct {
		name     string
		settings *record.Settings
		want     bool
	}{
		{
			name: "email required with SMTP on",
			settings: &record.Settings{
				AppName:             "TestApp",
				SignInMethodsLevel1: `["pwd"]`,
				SignInMethodsLevel2: `["otp"]`,
				SignInIdentifier:    "email",
				EmailCollection:     "required",
				SMTPEnabled:         true,
			},
			want: true,
		},
		{
			name: "email required with SMTP off",
			settings: &record.Settings{
				AppName:             "TestApp",
				SignInMethodsLevel1: `["pwd"]`,
				SignInMethodsLevel2: `["otp"]`,
				SignInIdentifier:    "email",
				EmailCollection:     "required",
				SMTPEnabled:         false,
			},
			want: false,
		},
		{
			name: "username optional email with SMTP on",
			settings: &record.Settings{
				AppName:             "TestApp",
				SignInMethodsLevel1: `["pwd"]`,
				SignInMethodsLevel2: `["otp"]`,
				SignInIdentifier:    "username",
				EmailCollection:     "optional",
				SMTPEnabled:         true,
			},
			want: true,
		},
		{
			name: "email or username optional email with SMTP on",
			settings: &record.Settings{
				AppName:             "TestApp",
				SignInMethodsLevel1: `["pwd"]`,
				SignInMethodsLevel2: `["otp"]`,
				SignInIdentifier:    "email_or_username",
				EmailCollection:     "optional",
				SMTPEnabled:         true,
			},
			want: true,
		},
		{
			name: "username no email with SMTP on",
			settings: &record.Settings{
				AppName:             "TestApp",
				SignInMethodsLevel1: `["pwd"]`,
				SignInMethodsLevel2: `["otp"]`,
				SignInIdentifier:    "username",
				EmailCollection:     "none",
				SMTPEnabled:         true,
			},
			want: false,
		},
		{
			name: "username no email with SMTP off",
			settings: &record.Settings{
				AppName:             "TestApp",
				SignInMethodsLevel1: `["pwd"]`,
				SignInMethodsLevel2: `["otp"]`,
				SignInIdentifier:    "username",
				EmailCollection:     "none",
				SMTPEnabled:         false,
			},
			want: false,
		},
	} {
		authContext := func() *ceremony.AuthContext {
			ac := ceremony.NewAuthContext(ceremony.Request{
				CeremonyID: testCeremonyID,
				ClientID:   "my-app",
			})
			ac.AuthState = ceremony.AuthStateLevel1Password
			return ac
		}
		assertRendered := func(t *testing.T, rr *httptest.ResponseRecorder, wantRefusal string) {
			t.Helper()
			require.Equal(t, http.StatusOK, rr.Code)
			doc, err := goquery.NewDocumentFromReader(strings.NewReader(rr.Body.String()))
			require.NoError(t, err)
			require.Equal(t, 1, doc.Find("input#password").Length(), "password form rendered")
			assert.Equal(t, testCeremonyID, doc.Find(`form input[type="hidden"][name="ceremonyId"]`).AttrOr("value", ""))
			if wantRefusal != "" {
				alert := doc.Find(`div.notice.notice-danger#pwd-error[role="alert"]`)
				require.Equal(t, 1, alert.Length(), "refusal alert rendered")
				assert.Contains(t, alert.Text(), wantRefusal)
			}
			links := doc.Find(`a[href^="/forgot-password"]`)
			if tc.want {
				require.Equal(t, 1, links.Length(), "forgot-password link shown")
				assert.Equal(t, "/forgot-password?ceremony="+testCeremonyID, links.AttrOr("href", ""))
			} else {
				assert.Zero(t, links.Length(), "forgot-password link hidden")
			}
		}

		t.Run("the form, "+tc.name, func(t *testing.T) {
			ceremonyStore := handlersmocks.NewCeremonyStore(t)
			database := datamocks.NewDatabase(t)
			handler := buildAuthPwdGet(authPwdGetDeps{
				pageRenderer:  render.New(web.TemplateFS(), web.StaticFS(), nil),
				ceremonyStore: ceremonyStore,
				database:      database,
				auditLogger:   handlersmocks.NewAuditLogger(t),
			})

			req := httptest.NewRequest(http.MethodGet, "/auth/pwd?ceremony="+testCeremonyID, nil)
			req = req.WithContext(reqctx.WithSettings(req.Context(), tc.settings))
			req = req.WithContext(i18n.WithLocale(req.Context(), true, "en"))
			rr := httptest.NewRecorder()

			ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext(), nil).Once()
			database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "my-app").
				Return(&record.Client{ClientIdentifier: "my-app"}, nil).Once()

			handler.ServeHTTP(rr, req)

			assertRendered(t, rr, "")
		})

		t.Run("the re-render after a refusal, "+tc.name, func(t *testing.T) {
			ceremonyStore := handlersmocks.NewCeremonyStore(t)
			database := datamocks.NewDatabase(t)
			handler := buildAuthPwdPost(authPwdPostDeps{
				pageRenderer:  render.New(web.TemplateFS(), web.StaticFS(), nil),
				ceremonyStore: ceremonyStore,
				database:      database,
				auditLogger:   handlersmocks.NewAuditLogger(t),
			})

			form := url.Values{}
			form.Add(ceremony.IDField, testCeremonyID)
			form.Add("email", "alice")
			req := httptest.NewRequest(http.MethodPost, "/auth/pwd", strings.NewReader(form.Encode()))
			req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
			req = req.WithContext(reqctx.WithSettings(req.Context(), tc.settings))
			req = req.WithContext(i18n.WithLocale(req.Context(), true, "en"))
			rr := httptest.NewRecorder()

			ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext(), nil).Once()
			database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "my-app").
				Return(&record.Client{ClientIdentifier: "my-app"}, nil).Once()

			handler.ServeHTTP(rr, req)

			assertRendered(t, rr, "Password is required.")
		})
	}
}

func TestHandleAuthPwdPost(t *testing.T) {
	t.Run("Error when getting AuthContext", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := buildAuthPwdPost(authPwdPostDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		req, _ := http.NewRequest("POST", "/auth/pwd", nil)
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`}))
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

		handler := buildAuthPwdPost(authPwdPostDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		// The ceremony matches, so the state check is what answers. Without an id in the body the
		// submission would be refused one gate earlier and this case would stop proving anything.
		form := url.Values{}
		form.Add(ceremony.IDField, testCeremonyID)
		req, _ := http.NewRequest("POST", "/auth/pwd", strings.NewReader(form.Encode()))
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`}))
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

	// A login form left open in another tab, submitted after a second /auth/authorize replaced the
	// ceremony it was rendered for. Every one of these is the mismatch page at 400.
	//
	// Every case carries a real email and the correct password, and the database mock is given NO
	// expectations at all. That is the assertion that matters here and it is why the credentials are
	// correct: if the check ever moved below GetUserByEmail or VerifyPasswordHash, the mock would be
	// called and the test would fail. A stale form must not authenticate anybody for anything, and
	// with a client requiring no consent the authorization it would finish is one the user never saw
	// a screen for (#79 decisions 5 and 6).
	t.Run("Stale ceremony", func(t *testing.T) {
		const password = "testpassword"

		staleCases := []struct {
			name string
			// stored is the id the browser's current auth context holds.
			stored string
			// submitted is what the stale page posts; the empty string means the field is absent.
			submitted string
			// inQuery puts submitted in the URL query instead of the body.
			inQuery   bool
			authState ceremony.AuthState
		}{
			{
				// The defect's own shape: the password screen of the request that was replaced.
				name: "a different ceremony's id", stored: testCeremonyID,
				submitted: "another-ceremony-0123456789abcde",
				authState: ceremony.AuthStateLevel1Password,
			},
			{
				// A hand-built body, or a template that lost the hidden input.
				name: "no ceremony field at all", stored: testCeremonyID,
				submitted: "", authState: ceremony.AuthStateLevel1Password,
			},
			{
				// The upgrade case: an auth context written before this change carries no id, so
				// the ceremony is refused once and the user starts again. Refused rather than
				// matched against an empty submission, which is the fail-closed direction.
				name: "an auth context from before the ceremony id existed", stored: "",
				submitted: "", authState: ceremony.AuthStateLevel1Password,
			},
			{
				// The check runs before the AuthState check, so the replaced ceremony's state
				// produces the 400 mismatch page rather than a 500 naming an internal invariant.
				name: "a replaced ceremony that has moved on", stored: testCeremonyID,
				submitted: "another-ceremony-0123456789abcde",
				authState: ceremony.AuthStateRequiresConsent,
			},
			{
				// The id has to come from the body. This form posts to action="", so reading it
				// with r.FormValue would let /auth/pwd?ceremonyId=... supply an id the submission
				// never carried, and a page rendered for no ceremony at all would pass the gate
				// (#79).
				name: "the current id in the query alone", stored: testCeremonyID,
				submitted: testCeremonyID, inQuery: true,
				authState: ceremony.AuthStateLevel1Password,
			},
		}

		for _, tc := range staleCases {
			t.Run(tc.name, func(t *testing.T) {
				pageRenderer := handlersmocks.NewPageRenderer(t)
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				buildHandler := func(ceremonyStore CeremonyStore) http.Handler {
					return buildAuthPwdPost(authPwdPostDeps{
						pageRenderer:  pageRenderer,
						ceremonyStore: ceremonyStore,
						database:      database,
						auditLogger:   auditLogger,
					})
				}

				form := url.Values{}
				form.Add("email", "test@example.com")
				form.Add("password", password)
				target := "/auth/pwd"
				if tc.submitted != "" {
					if tc.inQuery {
						target += "?" + url.Values{ceremony.IDField: {tc.submitted}}.Encode()
					} else {
						form.Add(ceremony.IDField, tc.submitted)
					}
				}
				req, _ := http.NewRequest("POST", target, strings.NewReader(form.Encode()))
				req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
				req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`}))
				rr := httptest.NewRecorder()

				authContext := ceremony.NewAuthContext(ceremony.Request{
					CeremonyID: tc.stored,
					ClientID:   "test-client",
				})
				authContext.AuthState = tc.authState
				ceremonyStore, cookies := holdingCeremony(t, authContext)
				req = withCookies(req, cookies)
				expectCeremonyMismatchOf(t, pageRenderer, auditLogger, rr, req, authContext)

				buildHandler(ceremonyStore).ServeHTTP(rr, req)

				// Nothing was saved and nowhere was redirected to: the auth context is untouched,
				// so the ceremony the user is actually on is still theirs to finish.
				assert.Empty(t, rr.Header().Get("Location"))

				pageRenderer.AssertExpectations(t)
				assertStillHeld(t, ceremonyStore, cookies, authContext)
				database.AssertExpectations(t)
				auditLogger.AssertExpectations(t)
			})
		}
	})

	t.Run("Missing email", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := buildAuthPwdPost(authPwdPostDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		form := url.Values{}
		form.Add(ceremony.IDField, testCeremonyID)
		form.Add("password", "testpassword")
		req, _ := http.NewRequest("POST", "/auth/pwd", strings.NewReader(form.Encode()))
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "my-app",
		})
		authContext.AuthState = ceremony.AuthStateLevel1Password
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		client := &record.Client{
			ClientIdentifier: "my-app",
			DisplayName:      "",
			ShowLogo:         false,
			ShowDisplayName:  false,
			ShowDescription:  false,
			ShowWebsiteURL:   false,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "my-app").Return(client, nil)

		settings := &record.Settings{
			SignInMethodsLevel1: `["pwd"]`,
			SignInMethodsLevel2: `["otp"]`,
			SMTPEnabled:         true,
		}
		ctx := reqctx.WithSettings(req.Context(), settings)
		req = req.WithContext(ctx)

		pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/auth_pwd.html", mock.MatchedBy(func(data map[string]interface{}) bool {
			return data["error"] == "Email is required." && data["errorField"] == "email" &&
				data["layoutShowClientSection"] == true &&
				data["layoutClientName"] == "my-app" && data["layoutHasClientLogo"] == false
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
	})

	t.Run("Missing password", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := buildAuthPwdPost(authPwdPostDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		form := url.Values{}
		form.Add(ceremony.IDField, testCeremonyID)
		form.Add("email", "test@example.com")
		req, _ := http.NewRequest("POST", "/auth/pwd", strings.NewReader(form.Encode()))
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateLevel1Password
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		client := &record.Client{
			ClientIdentifier: "test-client",
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		settings := &record.Settings{
			SignInMethodsLevel1: `["pwd"]`,
			SignInMethodsLevel2: `["otp"]`,
			SMTPEnabled:         true,
		}
		ctx := reqctx.WithSettings(req.Context(), settings)
		req = req.WithContext(ctx)

		// The validation-error re-render is a path no happy-path case sees, and it has to carry the
		// ceremony id: without it a single mistyped password would end the ceremony, because the
		// retry would name no ceremony and be refused (#79 seam 4).
		pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/auth_pwd.html", mock.MatchedBy(func(data map[string]interface{}) bool {
			return data["error"] == "Password is required." && data["errorField"] == "password" &&
				data["ceremonyId"] == testCeremonyID
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
	})

	// An explicitly empty password is still refused as missing, with the client read that draws
	// the form, no user lookup, no audit record, and no credential failure recorded (#719).
	t.Run("Empty password", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		failures := &credentialFailureSpy{}

		handler := buildAuthPwdPost(authPwdPostDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			database:           database,
			auditLogger:        auditLogger,
			credentialFailures: failures,
		})

		form := url.Values{}
		form.Add(ceremony.IDField, testCeremonyID)
		form.Add("email", "test@example.com")
		form.Add("password", "")
		req, _ := http.NewRequest("POST", "/auth/pwd", strings.NewReader(form.Encode()))
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateLevel1Password
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		client := &record.Client{
			ClientIdentifier: "test-client",
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`, SMTPEnabled: true}))

		pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/auth_pwd.html", mock.MatchedBy(func(data map[string]interface{}) bool {
			return data["error"] == "Password is required." && data["errorField"] == "password" &&
				data["ceremonyId"] == testCeremonyID &&
				data["layoutShowClientSection"] == true && data["layoutClientName"] == "test-client"
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Empty(t, failures.requests, "an empty password must record no credential failure")
		database.AssertNotCalled(t, "GetUserByEmail", mock.Anything, mock.Anything, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	// A password made only of whitespace is a password like any other: only an empty value is
	// missing (#719). Spaces, a tab, and Unicode whitespace are all checked so the rule is
	// "not empty" rather than "not only U+0020".
	t.Run("Whitespace-only password signs in when right", func(t *testing.T) {
		cases := []struct {
			name     string
			password string
		}{
			{"15 spaces", "               "},
			{"tab", "\t"},
			{"spaces, tab, and non-breaking space", " \t\u00a0"},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				pageRenderer := handlersmocks.NewPageRenderer(t)
				ceremonyStore := handlersmocks.NewCeremonyStore(t)
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				failures := &credentialFailureSpy{}

				handler := buildAuthPwdPost(authPwdPostDeps{
					pageRenderer:       pageRenderer,
					ceremonyStore:      ceremonyStore,
					database:           database,
					auditLogger:        auditLogger,
					credentialFailures: failures,
				})

				passwordHash, err := passwordhash.Hash(tc.password)
				require.NoError(t, err)

				form := url.Values{}
				form.Add(ceremony.IDField, testCeremonyID)
				form.Add("email", "test@example.com")
				form.Add("password", tc.password)
				req, _ := http.NewRequest("POST", "/auth/pwd", strings.NewReader(form.Encode()))
				req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
				req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`, SMTPEnabled: true}))
				rr := httptest.NewRecorder()

				authContext := ceremony.NewAuthContext(ceremony.Request{
					CeremonyID: testCeremonyID,
					ClientID:   "test-client",
				})
				authContext.AuthState = ceremony.AuthStateLevel1Password
				ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

				user := &record.User{
					ID:           1,
					Email:        "test@example.com",
					PasswordHash: passwordHash,
					Enabled:      true,
				}
				database.On("GetUserByEmail", mock.Anything, mock.Anything, "test@example.com").Return(user, nil).Once()
				auditLogger.On("Log", mock.Anything, audit.EventAuthSuccessPwd, map[string]interface{}{
					"user_id": int64(1),
				}).Return().Once()
				ceremonyStore.On("RegenerateSession", rr, mock.Anything, testCeremonyID, int64(1)).Return(nil).Once()
				ceremonyStore.On("SaveAuthContext", rr, mock.Anything, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
					return ac.UserID == 1 &&
						ac.AuthState == ceremony.AuthStateLevel1Completed &&
						ac.Level1AuthCompleted
				})).Return(nil).Once()

				handler.ServeHTTP(rr, req)

				assert.Equal(t, http.StatusSeeOther, rr.Code)
				assert.Equal(t, testBaseURL+"/auth/level1completed?ceremony="+testCeremonyID, rr.Header().Get("Location"))
				assert.Empty(t, failures.requests)
				database.AssertNotCalled(t, "GetClientByClientIdentifier", mock.Anything, mock.Anything, mock.Anything)
				pageRenderer.AssertExpectations(t)
				ceremonyStore.AssertExpectations(t)
				database.AssertExpectations(t)
				auditLogger.AssertExpectations(t)
			})
		}
	})

	// A wrong whitespace-only password reaches the credential check: it is answered
	// "Authentication failed." (marking neither field), audited, and recorded as a credential
	// failure (#719).
	t.Run("Wrong whitespace-only password is refused as failed authentication", func(t *testing.T) {
		cases := []struct {
			name      string
			stored    string
			submitted string
		}{
			{"15 spaces against a non-whitespace password", "the-right-password", "               "},
			{"14 spaces against a 15-space password", "               ", "              "},
			{"tab against a 15-space password", "               ", "\t"},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				pageRenderer := handlersmocks.NewPageRenderer(t)
				ceremonyStore := handlersmocks.NewCeremonyStore(t)
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				failures := &credentialFailureSpy{}

				handler := buildAuthPwdPost(authPwdPostDeps{
					pageRenderer:       pageRenderer,
					ceremonyStore:      ceremonyStore,
					database:           database,
					auditLogger:        auditLogger,
					credentialFailures: failures,
				})

				passwordHash, err := passwordhash.Hash(tc.stored)
				require.NoError(t, err)

				form := url.Values{}
				form.Add(ceremony.IDField, testCeremonyID)
				form.Add("email", "alice@example.com")
				form.Add("password", tc.submitted)
				req, _ := http.NewRequest("POST", "/auth/pwd", strings.NewReader(form.Encode()))
				req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
				req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`, SMTPEnabled: true}))
				rr := httptest.NewRecorder()

				authContext := ceremony.NewAuthContext(ceremony.Request{
					CeremonyID: testCeremonyID,
					ClientID:   "test-client",
				})
				authContext.AuthState = ceremony.AuthStateLevel1Password
				ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)
				database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
					Return(&record.Client{ClientIdentifier: "test-client"}, nil).Once()

				user := &record.User{
					ID:           31,
					Email:        "alice@example.com",
					PasswordHash: passwordHash,
					Enabled:      true,
				}
				database.On("GetUserByEmail", mock.Anything, mock.Anything, "alice@example.com").Return(user, nil).Once()

				// SHA-256 of "alice@example.com", computed outside this code.
				auditLogger.On("Log", mock.Anything, audit.EventAuthFailedPwd, map[string]interface{}{
					"identifier_digest": "ff8d9819fc0e12bf0d24892e45987e249a28dce836a85cad60e28eaaa8c6d976",
					"user_id":           int64(31),
				}).Return().Once()

				pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/auth_pwd.html", mock.MatchedBy(func(data map[string]interface{}) bool {
					return data["error"] == "Authentication failed." && data["errorField"] == "" &&
						data["ceremonyId"] == testCeremonyID &&
						data["layoutShowClientSection"] == true && data["layoutClientName"] == "test-client"
				})).Return(nil).Once()

				handler.ServeHTTP(rr, req)

				assert.Len(t, failures.requests, 1, "a wrong whitespace-only password must be recorded as one credential failure")
				pageRenderer.AssertExpectations(t)
				ceremonyStore.AssertExpectations(t)
				database.AssertExpectations(t)
				auditLogger.AssertExpectations(t)
			})
		}
	})

	// Identical to "Missing password" except the password rides in the target's query rather
	// than the body, and it must behave the same way. r.FormValue would merge the query behind
	// the body and authenticate on it, putting the password in the browser's history, in the
	// Referer of anything the page loads, and in every proxy log in front of the deployment
	// (#202).
	//
	// datamocks.NewDatabase(t) is given GetClientByClientIdentifier and nothing else, so a
	// GetUserByEmail or VerifyPasswordHash call fails the test on an unexpected call. That
	// absence is the assertion that no credential check ran.
	t.Run("Password in the query alone", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := buildAuthPwdPost(authPwdPostDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		form := url.Values{}
		form.Add(ceremony.IDField, testCeremonyID)
		form.Add("email", "test@example.com")
		target := "/auth/pwd?" + url.Values{"password": {"testpassword"}}.Encode()
		req, _ := http.NewRequest("POST", target, strings.NewReader(form.Encode()))
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateLevel1Password
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		client := &record.Client{
			ClientIdentifier: "test-client",
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		settings := &record.Settings{
			SignInMethodsLevel1: `["pwd"]`,
			SignInMethodsLevel2: `["otp"]`,
			SMTPEnabled:         true,
		}
		ctx := reqctx.WithSettings(req.Context(), settings)
		req = req.WithContext(ctx)

		pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/auth_pwd.html", mock.MatchedBy(func(data map[string]interface{}) bool {
			return data["error"] == "Password is required." && data["errorField"] == "password" &&
				data["ceremonyId"] == testCeremonyID
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	t.Run("User not found", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := buildAuthPwdPost(authPwdPostDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		form := url.Values{}
		form.Add(ceremony.IDField, testCeremonyID)
		form.Add("email", "test@example.com")
		form.Add("password", "testpassword")
		req, _ := http.NewRequest("POST", "/auth/pwd", strings.NewReader(form.Encode()))
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateLevel1Password
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		client := &record.Client{
			ClientIdentifier: "test-client",
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		settings := &record.Settings{
			SignInMethodsLevel1: `["pwd"]`,
			SignInMethodsLevel2: `["otp"]`,
			SMTPEnabled:         true,
		}
		ctx := reqctx.WithSettings(req.Context(), settings)
		// The request id chi's middleware would have put there, so the expectation below can
		// assert which context the handler audited under (#328 seam 3).
		ctx = requestid.NewContext(ctx, "goiabada/req-pwd-1")
		req = req.WithContext(ctx)

		database.On("GetUserByEmail", mock.Anything, mock.Anything, "test@example.com").Return(nil, nil)

		// A handler closure is one of the four call shapes #328 has to reach, and this is that
		// shape pinned: the context has to be the request's, not one the handler reached for.
		// The other 122 handler sites are held by the compiler, which requires a context, and by
		// .golangci.yml's request-path context forbidigo rule, which refuses a Background one here.
		auditLogger.On("Log", mock.MatchedBy(func(ctx context.Context) bool {
			return requestid.FromContext(ctx) == "goiabada/req-pwd-1"
		}), audit.EventAuthFailedPwd, map[string]interface{}{
			// The address typed into the form is recorded only as its digest, and no account
			// is named because none matched (#522 decision 10). The literal is SHA-256 of
			// "test@example.com", computed outside this code.
			"identifier_digest": "973dfe463ec85785f5f95af5ba3906eedb2d931c24e69824a89ea65dba4e813b",
		}).Return()

		pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/auth_pwd.html", mock.MatchedBy(func(data map[string]interface{}) bool {
			// A refusal of the pair marks neither field: which of the two was wrong is not said.
			return data["error"] == "Authentication failed." && data["errorField"] == ""
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	// A wrong password against an account that exists records the account it was tried against
	// beside the digest of what was typed, and still never the address itself (#522 decision 10).
	t.Run("Wrong password", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := buildAuthPwdPost(authPwdPostDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		passwordHash, err := passwordhash.Hash("the-right-password")
		require.NoError(t, err)

		form := url.Values{}
		form.Add(ceremony.IDField, testCeremonyID)
		form.Add("email", "Alice@Example.com")
		form.Add("password", "a-wrong-password")
		req, _ := http.NewRequest("POST", "/auth/pwd", strings.NewReader(form.Encode()))
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateLevel1Password
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
			Return(&record.Client{ClientIdentifier: "test-client"}, nil)
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`, SMTPEnabled: true}))

		user := &record.User{
			ID:           31,
			Email:        "alice@example.com",
			PasswordHash: passwordHash,
			Enabled:      true,
		}
		database.On("GetUserByEmail", mock.Anything, mock.Anything, "alice@example.com").Return(user, nil)

		// SHA-256 of "alice@example.com", computed outside this code.
		auditLogger.On("Log", mock.Anything, audit.EventAuthFailedPwd, map[string]interface{}{
			"identifier_digest": "ff8d9819fc0e12bf0d24892e45987e249a28dce836a85cad60e28eaaa8c6d976",
			"user_id":           int64(31),
		}).Return().Once()

		// The client block is loaded once the guess is refused, and the form shows it as before.
		pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/auth_pwd.html", mock.MatchedBy(func(data map[string]interface{}) bool {
			return data["error"] == "Authentication failed." &&
				data["layoutShowClientSection"] == true && data["layoutClientName"] == "test-client"
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	t.Run("Passwordless account returns generic refusal", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := buildAuthPwdPost(authPwdPostDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		form := url.Values{}
		form.Add(ceremony.IDField, testCeremonyID)
		form.Add("email", "alice@example.com")
		form.Add("password", "a-guessed-password")
		req, _ := http.NewRequest("POST", "/auth/pwd", strings.NewReader(form.Encode()))
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateLevel1Password
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
			Return(&record.Client{ClientIdentifier: "test-client"}, nil)
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`, SMTPEnabled: true}))

		database.On("GetUserByEmail", mock.Anything, mock.Anything, "alice@example.com").Return(&record.User{
			ID:           31,
			Email:        "alice@example.com",
			PasswordHash: "",
			Enabled:      true,
		}, nil)

		// SHA-256 of "alice@example.com", computed outside this code.
		auditLogger.On("Log", mock.Anything, audit.EventAuthFailedPwd, map[string]interface{}{
			"identifier_digest": "ff8d9819fc0e12bf0d24892e45987e249a28dce836a85cad60e28eaaa8c6d976",
			"user_id":           int64(31),
		}).Return().Once()

		pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/auth_pwd.html", mock.MatchedBy(func(data map[string]interface{}) bool {
			return data["error"] == "Authentication failed." && data["errorField"] == ""
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		ceremonyStore.AssertNotCalled(t, "SaveAuthContext", mock.Anything, mock.Anything, mock.Anything)
		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	// The rate limiter keys its per-account tier on strings.ToLower(strings.TrimSpace(email)),
	// so the lookup has to agree or the middleware and the handler disagree about which
	// account a request is and a case variant buys a fresh bucket. It is also a live
	// user-facing fix: mysql and mssql compare email case-insensitively and postgres and
	// sqlite do not, so a stored bob@x.com typed as Bob@x.com used to sign in on two engines
	// and be refused on the other two (#219).
	//
	// The mock's expectation is exact-argument, which is what makes this observable: with
	// the normalization removed the lookup is called with "  Bob@Example.com  " and no
	// expectation matches. The audit entry and the re-rendered form are asserted on the same
	// spelling, which is decision 4's two visible consequences.
	t.Run("The address reaches the lookup, the audit entry and the form normalized", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := buildAuthPwdPost(authPwdPostDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		form := url.Values{}
		form.Add(ceremony.IDField, testCeremonyID)
		form.Add("email", "  Bob@Example.com  ")
		form.Add("password", "testpassword")
		req, _ := http.NewRequest("POST", "/auth/pwd", strings.NewReader(form.Encode()))
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateLevel1Password
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		client := &record.Client{
			ClientIdentifier: "test-client",
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		settings := &record.Settings{
			SignInMethodsLevel1: `["pwd"]`,
			SignInMethodsLevel2: `["otp"]`,
			SMTPEnabled:         true,
		}
		ctx := reqctx.WithSettings(req.Context(), settings)
		req = req.WithContext(ctx)

		database.On("GetUserByEmail", mock.Anything, mock.Anything, "bob@example.com").Return(nil, nil)

		// SHA-256 of "bob@example.com": the digest is of the address as the lookup normalized it.
		auditLogger.On("Log", mock.Anything, audit.EventAuthFailedPwd, map[string]interface{}{
			"identifier_digest": "5ff860bf1190596c7188ab851db691f0f3169c453936e9e1eba2f9a47f7a0018",
		}).Return()

		pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/auth_pwd.html", mock.MatchedBy(func(data map[string]interface{}) bool {
			return data["error"] == "Authentication failed." && data["email"] == "bob@example.com"
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	// A whitespace-only address is still the missing-email error, not a lookup on the
	// empty string: the trim now happens before the check rather than inside it.
	t.Run("A whitespace-only address is refused as missing", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := buildAuthPwdPost(authPwdPostDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		form := url.Values{}
		form.Add(ceremony.IDField, testCeremonyID)
		form.Add("email", "   ")
		form.Add("password", "testpassword")
		req, _ := http.NewRequest("POST", "/auth/pwd", strings.NewReader(form.Encode()))
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateLevel1Password
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		client := &record.Client{
			ClientIdentifier: "test-client",
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		settings := &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`, SMTPEnabled: true}
		req = req.WithContext(reqctx.WithSettings(req.Context(), settings))

		// No GetUserByEmail expectation: the mock fails the test if the lookup is reached.
		pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/auth_pwd.html", mock.MatchedBy(func(data map[string]interface{}) bool {
			return data["error"] == "Email is required."
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
		database.AssertExpectations(t)
	})

	t.Run("Successful authentication", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := buildAuthPwdPost(authPwdPostDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		password := "testpassword"
		passwordHash, err := passwordhash.Hash(password)
		require.NoError(t, err)

		form := url.Values{}
		form.Add(ceremony.IDField, testCeremonyID)
		form.Add("email", "test@example.com")
		form.Add("password", password)
		req, _ := http.NewRequest("POST", "/auth/pwd", strings.NewReader(form.Encode()))
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateLevel1Password
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		settings := &record.Settings{
			SignInMethodsLevel1: `["pwd"]`,
			SignInMethodsLevel2: `["otp"]`,
			SMTPEnabled:         true,
		}
		ctx := reqctx.WithSettings(req.Context(), settings)
		req = req.WithContext(ctx)

		user := &record.User{
			ID:           1,
			Email:        "test@example.com",
			PasswordHash: passwordHash,
			Enabled:      true,
			// Nonzero so the assertion below cannot pass on the zero value if the
			// capture were dropped (#106 decision 11 rule 1).
			AuthStateGeneration: 7,
			// The same trick for the OTP configuration generation, and a different number so
			// the two cannot be crossed (#242).
			Level2Generation: 4,
		}
		database.On("GetUserByEmail", mock.Anything, mock.Anything, "test@example.com").Return(user, nil)

		auditLogger.On("Log", mock.Anything, audit.EventAuthSuccessPwd, mock.MatchedBy(func(details map[string]interface{}) bool {
			return details["user_id"] == int64(1)
		})).Return()

		// The identifier is replaced the instant the password is accepted, and before the
		// auth context recording that acceptance is saved. Asserted here as well as at the
		// integration tier because this is the only place the ordering is visible: the
		// integration case can see that the cookie moved but not that it moved first
		// (#266 decision 20).
		authContextSaved := false
		ceremonyStore.On("RegenerateSession", rr, mock.Anything, testCeremonyID, int64(1)).Return(nil).Once().
			Run(func(mock.Arguments) {
				assert.False(t, authContextSaved,
					"rotation must run before the password-completed auth context is saved: "+
						"saving first and then failing to rotate would leave a planted "+
						"identifier naming a row that is already password-completed, which is "+
						"the state the fixation race needs")
			})

		// mock.Anything for the request: handler_auth_pwd.go refines the
		// localizer to the user's stored locale after the password verifies,
		// onto a fresh *http.Request, so the pointer no longer matches `req`.
		ceremonyStore.On("SaveAuthContext", rr, mock.Anything, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.UserID == 1 &&
				ac.AuthState == ceremony.AuthStateLevel1Completed &&
				ac.AuthMethods == oidc.AuthMethodPassword.String() &&
				ac.AuthenticatedAt != nil && !ac.AuthenticatedAt.IsZero() &&
				// This handler is the only writer of Level1AuthCompleted, so this is the
				// only unit case that fails if the write is dropped. Without it the gate in
				// handler_auth_completed sends every fresh login back to /auth/pwd and only
				// the integration tier notices (#129 decision 15).
				ac.Level1AuthCompleted &&
				// Captured from the user whose credentials were just verified. Thin on
				// purpose: issuance/auth_state_generation_test.go owns the tables.
				ac.AuthStateGeneration == 7 &&
				// The OTP configuration generation is captured here too, so a ceremony that
				// creates a session without passing through /auth/level2 stamps the user's
				// current counter on it rather than 0. It is defence in depth rather than a
				// reachable bypass, since every ceremony whose target is above level 1 goes
				// through /auth/level2 and overwrites this, and it is asserted here for that
				// reason: this is the only place the write is observable at all (#242).
				ac.Level2Generation != nil && *ac.Level2Generation == 4
		})).Return(nil).Run(func(mock.Arguments) { authContextSaved = true })

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusSeeOther, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/level1completed?ceremony="+testCeremonyID, rr.Header().Get("Location"))
		assert.True(t, authContextSaved, "the ceremony must still record that the password was accepted")

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	t.Run("a ceremony replaced before the save answers no longer active", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := buildAuthPwdPost(authPwdPostDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		password := "testpassword"
		passwordHash, err := passwordhash.Hash(password)
		require.NoError(t, err)

		form := url.Values{}
		form.Add(ceremony.IDField, testCeremonyID)
		form.Add("email", "test@example.com")
		form.Add("password", password)
		req, _ := http.NewRequest("POST", "/auth/pwd", strings.NewReader(form.Encode()))
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateLevel1Password
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`, SMTPEnabled: true}))

		database.On("GetUserByEmail", mock.Anything, mock.Anything, "test@example.com").Return(&record.User{
			ID:           1,
			Email:        "test@example.com",
			PasswordHash: passwordHash,
			Enabled:      true,
		}, nil)
		auditLogger.On("Log", mock.Anything, audit.EventAuthSuccessPwd, mock.Anything).Return().Once()
		ceremonyStore.On("RegenerateSession", rr, mock.Anything, testCeremonyID, int64(1)).Return(nil).Once()

		// mock.Anything for the request, as in the successful case: the handler refines the
		// localizer onto a fresh *http.Request after the password verifies.
		ceremonyStore.On("SaveAuthContext", rr, mock.Anything, mock.Anything).Return(ceremony.ErrCeremonyReplaced).Once()
		pageRenderer.On("RenderTemplate", rr, mock.Anything, "/layouts/no_menu_layout.html", "/auth_error.html",
			mock.MatchedBy(func(data map[string]interface{}) bool {
				return data["_httpStatus"] == http.StatusBadRequest &&
					data["title"] == i18n.T(req.Context(), "auth_error.ceremony_mismatch.title") &&
					data["error"] == i18n.T(req.Context(), "auth_error.ceremony_mismatch.message")
			})).Return(nil).Once()

		handler.ServeHTTP(rr, req)

		assertAnsweredNoLongerActive(t, rr)
		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	t.Run("Disabled user account", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := buildAuthPwdPost(authPwdPostDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		password := "testpassword"
		passwordHash, err := passwordhash.Hash(password)
		require.NoError(t, err)

		form := url.Values{}
		form.Add(ceremony.IDField, testCeremonyID)
		form.Add("email", "disabled@example.com")
		form.Add("password", password)
		req, _ := http.NewRequest("POST", "/auth/pwd", strings.NewReader(form.Encode()))
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateLevel1Password
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		client := &record.Client{
			ClientIdentifier: "test-client",
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		settings := &record.Settings{
			SignInMethodsLevel1: `["pwd"]`,
			SignInMethodsLevel2: `["otp"]`,
			SMTPEnabled:         true,
		}
		ctx := reqctx.WithSettings(req.Context(), settings)
		req = req.WithContext(ctx)

		disabledUser := &record.User{
			ID:           2,
			Email:        "disabled@example.com",
			PasswordHash: passwordHash,
			Enabled:      false,
		}
		database.On("GetUserByEmail", mock.Anything, mock.Anything, "disabled@example.com").Return(disabledUser, nil)

		auditLogger.On("Log", mock.Anything, audit.EventUserDisabled, map[string]interface{}{
			"user_id": int64(2),
		}).Return()

		// mock.Anything for the request: the user-locale refinement fires after
		// the password verifies and produces a fresh request, so renderError
		// renders against the refined request, not the original `req` pointer.
		pageRenderer.On("RenderTemplate", rr, mock.Anything, "/layouts/auth_layout.html", "/auth_pwd.html", mock.MatchedBy(func(data map[string]interface{}) bool {
			return data["error"] == "Your user account is disabled."
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})
}

// TestHandleAuthPwdPost_SpendsTheLimiterBudgetOnFailuresOnly is seam 2 for the password
// form: the handler driven through a real middleware.RateLimiter, so what is asserted is the
// limiter's own observable behaviour rather than a spy reporting that a method was called.
//
// Through the middleware rather than directly, and this is the point of the case. Since
// stage 3 the reservation the handler converts is placed by the limiter and lives in the
// request context, so a handler invoked on a bare request has nothing to convert and
// RecordCredentialFailure is a no-op. A case written that way passes while proving nothing.
//
// The budgets themselves are pinned at seam 1 in authserver/internal/middleware. What is new here is the
// wiring: that a wrong password reaches the counter at all, and that a right one does not.
func TestHandleAuthPwdPost_SpendsTheLimiterBudgetOnFailuresOnly(t *testing.T) {
	const tightBudget = 10 // failures per 15 minutes per (account, client block)
	const email = "victim@example.com"

	password := "correct horse battery staple"
	passwordHash, err := passwordhash.Hash(password)
	require.NoError(t, err)

	knownAccount := func() *record.User {
		return &record.User{ID: 1, Enabled: true, Email: email, PasswordHash: passwordHash}
	}

	// newHandler wires one handler and its limiter together, the way routes.go does. The
	// auth context comes back so a case driving repeated sign-ins can reset the state the
	// handler advances, which in production is a fresh ceremony each time.
	//
	// account is what GetUserByEmail answers with. A nil one is the address that names no
	// account, which is its own rejection branch with its own recording call.
	newHandler := func(t *testing.T, account *record.User) (http.Handler, *datamocks.Database, *ceremony.AuthContext) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		authContext := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		authContext.AuthState = ceremony.AuthStateLevel1Password
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)
		ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
		// Only the accepted-password case reaches it, and this table covers both outcomes.
		ceremonyStore.On("RegenerateSession", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
		// Only a refusal reads it, for the form it shows again; this table covers both outcomes.
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
			Return(&record.Client{ClientIdentifier: "test-client"}, nil).Maybe()
		database.On("GetUserByEmail", mock.Anything, mock.Anything, email).Return(account, nil)
		auditLogger.On("Log", mock.Anything, mock.Anything, mock.Anything).Return().Maybe()
		pageRenderer.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/auth_layout.html",
			"/auth_pwd.html", mock.Anything).Return(nil).Maybe()

		rateLimiter := newTestRateLimiter(ceremonyStore)
		handler := buildAuthPwdPost(authPwdPostDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			database:           database,
			auditLogger:        auditLogger,
			credentialFailures: rateLimiter,
		})
		return rateLimiter.LimitPwd(handler), database, authContext
	}

	// post submits one attempt from a fixed host and reports the status.
	post := func(handler http.Handler, submitted string) int {
		form := url.Values{}
		form.Add(ceremony.IDField, testCeremonyID)
		form.Add("email", email)
		form.Add("password", submitted)
		req, _ := http.NewRequest("POST", "/auth/pwd", strings.NewReader(form.Encode()))
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = "203.0.113.7:5000"
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`, SMTPEnabled: true}))
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		return rr.Code
	}

	t.Run("wrong passwords fill the budget and the next attempt is refused", func(t *testing.T) {
		handler, database, _ := newHandler(t, knownAccount())
		for i := 0; i < tightBudget; i++ {
			assert.Equal(t, http.StatusOK, post(handler, "wrong"), "attempt %d should reach the handler", i+1)
		}
		assert.Equal(t, http.StatusTooManyRequests, post(handler, "wrong"),
			"attempt %d should be refused by the limiter", tightBudget+1)
		// The refused request never reached the handler, so it never looked an account
		// up: 10 lookups for 11 attempts.
		database.AssertNumberOfCalls(t, "GetUserByEmail", tightBudget)
	})

	// The unknown-account branch is a separate call site from the wrong-password one above,
	// and it is the branch an attacker enumerating addresses lands on. If it stopped
	// charging, guessing at an address that names no account would cost nothing, which is
	// both an unbounded oracle and a cheaper probe than guessing at one that does (#219).
	t.Run("an address naming no account spends the budget too", func(t *testing.T) {
		handler, database, _ := newHandler(t, nil)
		for i := 0; i < tightBudget; i++ {
			assert.Equal(t, http.StatusOK, post(handler, "wrong"), "attempt %d should reach the handler", i+1)
		}
		assert.Equal(t, http.StatusTooManyRequests, post(handler, "wrong"),
			"attempt %d should be refused by the limiter", tightBudget+1)
		database.AssertNumberOfCalls(t, "GetUserByEmail", tightBudget)
	})

	t.Run("a correct password spends nothing", func(t *testing.T) {
		handler, _, authContext := newHandler(t, knownAccount())
		// Well past the budget. A tier that counted every request would refuse the 11th,
		// which is an account locked out of its own login by using it, and pwd_ip the 31st
		// (#564).
		for i := 0; i < tightBudget*4; i++ {
			authContext.AuthState = ceremony.AuthStateLevel1Password
			assert.Equal(t, http.StatusSeeOther, post(handler, password),
				"sign-in %d should succeed", i+1)
		}
	})

	// A wrong whitespace-only password reaches the credential check and spends the failure
	// budget like any other wrong password (#719).
	t.Run("wrong whitespace-only passwords fill the budget and the next attempt is refused", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			submitted string
		}{
			{"15 spaces", "               "},
			{"tab", "\t"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				handler, database, _ := newHandler(t, knownAccount())
				for i := 0; i < tightBudget; i++ {
					assert.Equal(t, http.StatusOK, post(handler, tc.submitted),
						"attempt %d should reach the handler", i+1)
				}
				assert.Equal(t, http.StatusTooManyRequests, post(handler, tc.submitted),
					"attempt %d should be refused by the limiter", tightBudget+1)
				database.AssertNumberOfCalls(t, "GetUserByEmail", tightBudget)
			})
		}
	})

	// An empty password skips the user lookup and password comparison and spends no
	// credential-failure budget (#719): after tightBudget empty submissions, the full failure
	// budget is still intact for real guesses. (The per-IP request ceiling still counts every
	// request, so this stays well under it.)
	t.Run("an empty password spends none of the failure budget", func(t *testing.T) {
		handler, database, _ := newHandler(t, knownAccount())
		for i := 0; i < tightBudget; i++ {
			assert.Equal(t, http.StatusOK, post(handler, ""),
				"empty attempt %d should be answered by the handler", i+1)
		}
		database.AssertNotCalled(t, "GetUserByEmail", mock.Anything, mock.Anything, mock.Anything)

		for i := 0; i < tightBudget; i++ {
			assert.Equal(t, http.StatusOK, post(handler, "wrong"),
				"wrong attempt %d should still have failure budget left", i+1)
		}
		assert.Equal(t, http.StatusTooManyRequests, post(handler, "wrong"),
			"attempt %d should trip the failure budget", tightBudget+1)
		database.AssertNumberOfCalls(t, "GetUserByEmail", tightBudget)
	})
}

type stubChallengeVerifier struct {
	outcome turnstile.Outcome
}

func (s stubChallengeVerifier) Check(context.Context, *record.Settings, turnstile.Form, string) turnstile.Outcome {
	return s.outcome
}

func TestHandleAuthPwd_RestartsToLevel1WhenPasswordDisallowed(t *testing.T) {
	pwd, ok := signinmethods.Default().Method(signinmethods.IDPassword)
	require.True(t, ok)
	otp, ok := signinmethods.Default().Method(signinmethods.IDOTP)
	require.True(t, ok)
	passkey := signinmethods.Method{
		Protocol: signinmethods.Protocol{ID: "passkey", FactorKinds: signinmethods.FactorPossession, AMRValues: []string{"hwk"}},
		Flow: signinmethods.Flow{
			AllowedLevels:      signinmethods.Level1,
			RequiresEnrollment: true,
			Held:               func(u *record.User) bool { return u != nil },
			Step:               signinmethods.Step{State: "level1_passkey", Path: "/auth/passkey"},
		},
	}
	reg, err := signinmethods.NewRegistryWithDefaults(
		signinmethods.LevelPolicy{Level1: []string{signinmethods.IDPassword}, Level2: []string{signinmethods.IDOTP}},
		pwd, otp, passkey,
	)
	require.NoError(t, err)

	passkeySettings := func(turnstileOn bool) *record.Settings {
		return &record.Settings{
			SignInMethodsLevel1: `["passkey"]`,
			SignInMethodsLevel2: `["otp"]`,
			TurnstileEnabled:    turnstileOn,
		}
	}

	newCeremony := func() *ceremony.AuthContext {
		ac := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID: testCeremonyID,
			ClientID:   "test-client",
		})
		ac.AuthState = ceremony.AuthStateLevel1Password
		return ac
	}

	const wantLocation = testBaseURL + "/auth/level1?ceremony=" + testCeremonyID

	t.Run("GET /auth/pwd restarts to /auth/level1 without rendering", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		ac := newCeremony()
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(ac, nil).Once()
		ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.MatchedBy(func(saved *ceremony.AuthContext) bool {
			return saved.AuthState == ceremony.AuthStateRequiresLevel1
		})).Return(nil).Once()

		boundary := testCeremonyBoundary(pageRenderer, ceremonyStore, auditLogger)
		prompt := authflow.NewPasswordPrompt(database).WithRegistry(reg)
		handler := HandleAuthPwdGet(boundary, pageRenderer, prompt)

		req := httptest.NewRequest(http.MethodGet, "/auth/pwd?ceremony="+testCeremonyID, nil)
		req = req.WithContext(reqctx.WithSettings(req.Context(), passkeySettings(false)))
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, wantLocation, rr.Header().Get("Location"))
		database.AssertNotCalled(t, "GetClientByClientIdentifier", mock.Anything, mock.Anything, mock.Anything)
		pageRenderer.AssertNotCalled(t, "RenderTemplate", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		pageRenderer.AssertNotCalled(t, "InternalServerError", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("POST /auth/pwd empty-input refusal restarts to /auth/level1 without rendering", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		ac := newCeremony()
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(ac, nil).Once()
		ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.MatchedBy(func(saved *ceremony.AuthContext) bool {
			return saved.AuthState == ceremony.AuthStateRequiresLevel1
		})).Return(nil).Once()

		boundary := testCeremonyBoundary(pageRenderer, ceremonyStore, auditLogger)
		prompt := authflow.NewPasswordPrompt(database).WithRegistry(reg)
		submission := authflow.NewPasswordSubmission(database, database, auditLogger).WithRegistry(reg)
		handler := HandleAuthPwdPost(boundary, pageRenderer, ceremonyStore, noCredentialFailures{}, prompt, submission)

		form := url.Values{ceremony.IDField: {testCeremonyID}, "email": {""}, "password": {"secret"}}
		req := httptest.NewRequest(http.MethodPost, "/auth/pwd", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req = req.WithContext(reqctx.WithSettings(req.Context(), passkeySettings(false)))
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusSeeOther, rr.Code)
		assert.Equal(t, wantLocation, rr.Header().Get("Location"))
		database.AssertNotCalled(t, "GetUserByEmail", mock.Anything, mock.Anything, mock.Anything)
		pageRenderer.AssertNotCalled(t, "RenderTemplate", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		pageRenderer.AssertNotCalled(t, "InternalServerError", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("POST /auth/pwd PasswordRestarted restarts to /auth/level1 without rendering or lookup", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		ac := newCeremony()
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(ac, nil).Once()
		ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.MatchedBy(func(saved *ceremony.AuthContext) bool {
			return saved.AuthState == ceremony.AuthStateRequiresLevel1
		})).Return(nil).Once()

		boundary := testCeremonyBoundary(pageRenderer, ceremonyStore, auditLogger)
		prompt := authflow.NewPasswordPrompt(database).WithRegistry(reg)
		submission := authflow.NewPasswordSubmission(database, database, auditLogger).WithRegistry(reg)
		handler := HandleAuthPwdPost(boundary, pageRenderer, ceremonyStore, noCredentialFailures{}, prompt, submission)

		form := url.Values{ceremony.IDField: {testCeremonyID}, "email": {"user@example.com"}, "password": {"secret"}}
		req := httptest.NewRequest(http.MethodPost, "/auth/pwd", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req = req.WithContext(reqctx.WithSettings(req.Context(), passkeySettings(false)))
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusSeeOther, rr.Code)
		assert.Equal(t, wantLocation, rr.Header().Get("Location"))
		database.AssertNotCalled(t, "GetUserByEmail", mock.Anything, mock.Anything, mock.Anything)
		pageRenderer.AssertNotCalled(t, "RenderTemplate", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		pageRenderer.AssertNotCalled(t, "InternalServerError", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("Turnstile-refused POST /auth/pwd restarts to /auth/level1 without rendering", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		ac := newCeremony()
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(ac, nil).Once()
		ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.MatchedBy(func(saved *ceremony.AuthContext) bool {
			return saved.AuthState == ceremony.AuthStateRequiresLevel1
		})).Return(nil).Once()

		boundary := testCeremonyBoundary(pageRenderer, ceremonyStore, auditLogger)
		prompt := authflow.NewPasswordPrompt(database).WithRegistry(reg)
		nextCalled := false
		middleware := RequirePasswordChallenge(boundary, pageRenderer, prompt, stubChallengeVerifier{outcome: turnstile.Refused})
		handler := middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			nextCalled = true
		}))

		form := url.Values{ceremony.IDField: {testCeremonyID}, "email": {"user@example.com"}, "password": {"secret"}}
		req := httptest.NewRequest(http.MethodPost, "/auth/pwd", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req = req.WithContext(reqctx.WithSettings(req.Context(), passkeySettings(true)))
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		assert.False(t, nextCalled)
		assert.Equal(t, http.StatusSeeOther, rr.Code)
		assert.Equal(t, wantLocation, rr.Header().Get("Location"))
		pageRenderer.AssertNotCalled(t, "RenderTemplate", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		pageRenderer.AssertNotCalled(t, "InternalServerError", mock.Anything, mock.Anything, mock.Anything)
	})
}
