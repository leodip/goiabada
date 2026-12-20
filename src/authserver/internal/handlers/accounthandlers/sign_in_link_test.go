package accounthandlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/handlers/accounthandlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
)

// The forgot password and registration pages link back to signing in under their forms. A page whose
// URL names no sign-in links the auth server's Account Hub when AccountHubEnabled is true, and
// omits the link when AccountHubEnabled is false (#812, #1277).
func TestSignInLink_EveryRenderFollowsAccountHubSetting(t *testing.T) {
	unreached := func(t *testing.T) http.Handler {
		return http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			t.Fatal("a refused submission reached the handler")
		})
	}
	withSettings := func(req *http.Request, settings *record.Settings) *http.Request {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return req.WithContext(reqctx.WithSettings(req.Context(), settings))
	}

	for _, hubEnabled := range []bool{true, false} {
		mode := "hub_on"
		wantHubURL := testBaseURL + "/account"
		if !hubEnabled {
			mode = "hub_off"
			wantHubURL = ""
		}
		t.Run(mode, func(t *testing.T) {
			challengeOn := &record.Settings{SMTPEnabled: true, SelfRegistrationEnabled: true,
				TurnstileEnabled: true, TurnstileSiteKey: "1x00000000000000000000AA",
				AccountHubEnabled: hubEnabled}
			overrideHub := func(req *http.Request) *http.Request {
				s, ok := reqctx.SettingsFrom(req.Context())
				if !ok {
					s = &record.Settings{AppName: "TestApp", SMTPEnabled: true, SelfRegistrationEnabled: true}
				}
				cp := *s
				cp.AccountHubEnabled = hubEnabled
				return req.WithContext(reqctx.WithSettings(req.Context(), &cp))
			}

			for _, tc := range []struct {
				name     string
				template string
				serve    func(t *testing.T, pageRenderer *handlersmocks.PageRenderer) (http.Handler, *http.Request)
			}{
				{
					name:     "the forgot password form",
					template: "/forgot_password.html",
					serve: func(t *testing.T, pageRenderer *handlersmocks.PageRenderer) (http.Handler, *http.Request) {
						return HandleForgotPasswordGet(pageRenderer, testBaseURL),
							overrideHub(withEmailOn(httptest.NewRequest(http.MethodGet, "/forgot-password", nil)))
					},
				},
				{
					name:     "the forgot password form beside a refused address",
					template: "/forgot_password.html",
					serve: func(t *testing.T, pageRenderer *handlersmocks.PageRenderer) (http.Handler, *http.Request) {
						auditLogger := handlersmocks.NewAuditLogger(t)
						captureRequestedPasswordReset(auditLogger)
						return HandleForgotPasswordPost(pageRenderer, datamocks.NewDatabase(t), accounthandlersmocks.NewEmailSender(t),
								auditLogger, &heldJobs{}, testDataCipher, testBaseURL),
							overrideHub(forgotPasswordRequest("not-an-address"))
					},
				},
				{
					name:     "the page saying the link was sent",
					template: "/forgot_password.html",
					serve: func(t *testing.T, pageRenderer *handlersmocks.PageRenderer) (http.Handler, *http.Request) {
						database := datamocks.NewDatabase(t)
						database.On("GetUserByEmail", mock.Anything, mock.Anything, "nobody@example.com").Return(nil, nil).Once()
						return HandleForgotPasswordPost(pageRenderer, database, accounthandlersmocks.NewEmailSender(t),
								handlersmocks.NewAuditLogger(t), &heldJobs{}, testDataCipher, testBaseURL),
							overrideHub(forgotPasswordRequest("nobody@example.com"))
					},
				},
				{
					name:     "the forgot password form beside the challenge's refusal",
					template: "/forgot_password.html",
					serve: func(t *testing.T, pageRenderer *handlersmocks.PageRenderer) (http.Handler, *http.Request) {
						return RequireForgotPasswordChallenge(pageRenderer, refusingVerifier{}, testBaseURL)(unreached(t)),
							withSettings(httptest.NewRequest(http.MethodPost, "/forgot-password", strings.NewReader("")), challengeOn)
					},
				},
				{
					name:     "the registration form",
					template: "/account_register.html",
					serve: func(t *testing.T, pageRenderer *handlersmocks.PageRenderer) (http.Handler, *http.Request) {
						return HandleRegisterGet(pageRenderer, heldCeremonies{}, legalDocumentsInEffect{}, testBaseURL),
							overrideHub(registerRequest(http.MethodGet, ""))
					},
				},
				{
					name:     "the registration form beside a refusal",
					template: "/account_register.html",
					serve: func(t *testing.T, pageRenderer *handlersmocks.PageRenderer) (http.Handler, *http.Request) {
						return HandleRegisterPost(pageRenderer, heldCeremonies{}, legalDocumentsInEffect{}, datamocks.NewDatabase(t),
								accounthandlersmocks.NewUserCreator(t), accounthandlersmocks.NewEmailValidator(t),
								accounthandlersmocks.NewPasswordValidator(t), accounthandlersmocks.NewEmailSender(t),
								handlersmocks.NewAuditLogger(t), &heldJobs{}, testDataCipher, testBaseURL),
							overrideHub(registerRequest(http.MethodPost, ""))
					},
				},
				{
					name:     "the registration form beside the challenge's refusal",
					template: "/account_register.html",
					serve: func(t *testing.T, pageRenderer *handlersmocks.PageRenderer) (http.Handler, *http.Request) {
						return RequireRegistrationChallenge(pageRenderer, heldCeremonies{}, legalDocumentsInEffect{},
								refusingVerifier{}, testBaseURL)(unreached(t)),
							withSettings(httptest.NewRequest(http.MethodPost, "/account/register", strings.NewReader("")), challengeOn)
					},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					pageRenderer := handlersmocks.NewPageRenderer(t)
					handler, req := tc.serve(t, pageRenderer)
					var bind map[string]interface{}
					pageRenderer.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/auth_layout.html", tc.template, mock.Anything).
						Run(func(args mock.Arguments) { bind = args.Get(4).(map[string]interface{}) }).Return(nil).Once()

					handler.ServeHTTP(httptest.NewRecorder(), req)

					require.NotNil(t, bind, "the page is drawn")
					assert.Equal(t, wantHubURL, bind["accountHubUrl"])
					assert.Empty(t, bind["ceremonyId"], "the page's URL names no sign-in")
				})
			}
		})
	}
}
