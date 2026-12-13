package accounthandlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
)

// The settings value reqctx carries is api.PublicSettingsResponse, the same four-field
// wire type the console decoded from /api/public/settings, rather than a record.Settings the
// settings-cache middleware filled four fields of and left the other 28 at their zero values
// (#350).
//
// The type is held at compile time by reqctx's typed accessors since #440; what these cases still
// hold is that the page reads the value the middleware wrote rather than one of its own.
//
// Each handler is driven with the flag both ways, so a handler that stopped reading the carrier and
// bound a constant fails too.

// settingsCarrierAPIClient answers the one call these pages make before they read the settings.
type settingsCarrierAPIClient struct {
}

func (settingsCarrierAPIClient) GetAccountProfile(context.Context, string) (*api.UserResponse, error) {
	return &api.UserResponse{ID: 11, Email: "someone@example.com", EmailVerified: true}, nil
}

// The rest of the ports settingsCarrierAPIClient is passed to, which no test here reaches.

func (settingsCarrierAPIClient) SendAccountEmailVerification(context.Context, string) (*api.AccountEmailVerificationSendResponse, error) {
	panic("unexpected call to SendAccountEmailVerification")
}

func (settingsCarrierAPIClient) UpdateAccountEmail(context.Context, string, *api.UpdateAccountEmailRequest) (*api.UserResponse, error) {
	panic("unexpected call to UpdateAccountEmail")
}

func (settingsCarrierAPIClient) CancelAccountPendingEmail(context.Context, string) (*api.UserResponse, error) {
	panic("unexpected call to CancelAccountPendingEmail")
}

func (settingsCarrierAPIClient) VerifyAccountEmail(context.Context, string, *api.VerifyAccountEmailRequest) (*api.UserResponse, error) {
	panic("unexpected call to VerifyAccountEmail")
}

// publicSettings is what the settings-cache middleware puts on the context in production.
func publicSettings(smtpEnabled bool) *api.PublicSettingsResponse {
	return &api.PublicSettingsResponse{
		AppName:     "Goiabada",
		SMTPEnabled: smtpEnabled,
		Issuer:      "https://issuer.example",
	}
}

func TestHandleEmailGet_BindsSMTPEnabledFromTheSettingsCarrier(t *testing.T) {
	for _, smtpEnabled := range []bool{true, false} {
		t.Run(map[bool]string{true: "smtp enabled", false: "smtp disabled"}[smtpEnabled], func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/account_email.html").Once()

			req := handlertest.Request(http.MethodGet, "/account/email",
				handlertest.WithAccessToken(),
				handlertest.WithSettings(publicSettings(smtpEnabled)))

			HandleEmailGet(httpHelper, newFlashTestStore(), settingsCarrierAPIClient{}).
				ServeHTTP(httptest.NewRecorder(), req)

			assert.Equal(t, smtpEnabled, handlertest.Bind(t, httpHelper)["smtpEnabled"],
				"the page's smtpEnabled comes from the carrier the middleware wrote")
		})
	}
}

func TestHandleEmailVerificationGet_BindsSMTPEnabledFromTheSettingsCarrier(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper,
		"/layouts/menu_layout.html", "/account_email_verification.html").Once()

	req := handlertest.Request(http.MethodGet, "/account/email-verification",
		handlertest.WithAccessToken(),
		handlertest.WithSettings(publicSettings(true)))

	HandleEmailVerificationGet(httpHelper, newFlashTestStore(), settingsCarrierAPIClient{}).
		ServeHTTP(httptest.NewRecorder(), req)

	assert.Equal(t, true, handlertest.Bind(t, httpHelper)["smtpEnabled"])
}

// The other arm of the same read: with SMTP off there is nothing to send a verification with, so the
// page isn't there, a 404 as the Account menu that hides it implies, rather than the 500 it answered
// until #542. Without this row the case above is satisfied by a handler that read the carrier once
// and ignored what it said.
func TestHandleEmailVerificationGet_IsNotThereWhenTheCarrierReportsSMTPOff(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	httpHelper.On("NotFound", mock.Anything, mock.Anything).Return().Once()

	req := handlertest.Request(http.MethodGet, "/account/email-verification",
		handlertest.WithAccessToken(),
		handlertest.WithSettings(publicSettings(false)))

	HandleEmailVerificationGet(httpHelper, newFlashTestStore(), settingsCarrierAPIClient{}).
		ServeHTTP(httptest.NewRecorder(), req)

	httpHelper.AssertExpectations(t)
}

// verificationRefusingAPIClient answers the profile the verification page reads first, then
// refuses the code with err.
type verificationRefusingAPIClient struct {
	settingsCarrierAPIClient
	err error
}

func (c verificationRefusingAPIClient) VerifyAccountEmail(context.Context, string, *api.VerifyAccountEmailRequest) (*api.UserResponse, error) {
	return nil, c.err
}

// The rest of the ports verificationRefusingAPIClient is passed to, which no test here reaches.

func (verificationRefusingAPIClient) SendAccountEmailVerification(context.Context, string) (*api.AccountEmailVerificationSendResponse, error) {
	panic("unexpected call to SendAccountEmailVerification")
}

// A page that reads the settings and finds none answers the sentinel reqctx declares instead of
// the panic a type assertion on a nil interface was: every application route is mounted under the
// settings middleware, so only a wiring defect reaches these, and the 500 page with a request id
// is what one is answered with (#440).
func TestAccountEmailPages_AbsentSettingsAreAnsweredWithTheSentinel(t *testing.T) {
	verificationForm := handlertest.WithForm(url.Values{"verificationCode": {"123456"}})
	testCases := []struct {
		name    string
		build   func(httpHelper *handlersmocks.HTTPHelper) http.HandlerFunc
		request *http.Request
	}{
		{
			name: "HandleEmailGet",
			build: func(h *handlersmocks.HTTPHelper) http.HandlerFunc {
				return HandleEmailGet(h, newFlashTestStore(), settingsCarrierAPIClient{})
			},
			request: handlertest.Request(http.MethodGet, "/account/email", handlertest.WithAccessToken()),
		},
		{
			name: "HandleEmailPost",
			build: func(h *handlersmocks.HTTPHelper) http.HandlerFunc {
				return HandleEmailPost(h, settingsCarrierAPIClient{}, &signInRecorder{}, consoleBaseURL)
			},
			request: handlertest.Request(http.MethodPost, "/account/email", handlertest.WithAccessToken(),
				handlertest.WithForm(url.Values{"email": {"new@example.com"}, "emailConfirmation": {"new@example.com"}})),
		},
		{
			name: "HandleEmailPendingCancelPost",
			build: func(h *handlersmocks.HTTPHelper) http.HandlerFunc {
				return HandleEmailPendingCancelPost(h, newFlashTestStore(), settingsCarrierAPIClient{}, &signInRecorder{}, consoleBaseURL)
			},
			request: handlertest.Request(http.MethodPost, "/account/email-cancel-pending", handlertest.WithAccessToken()),
		},
		{
			name: "HandleEmailVerificationGet",
			build: func(h *handlersmocks.HTTPHelper) http.HandlerFunc {
				return HandleEmailVerificationGet(h, newFlashTestStore(), settingsCarrierAPIClient{})
			},
			request: handlertest.Request(http.MethodGet, "/account/email-verification", handlertest.WithAccessToken()),
		},
		{
			name: "HandleEmailVerificationPost, a code the API calls expired",
			build: func(h *handlersmocks.HTTPHelper) http.HandlerFunc {
				return HandleEmailVerificationPost(h, newFlashTestStore(), verificationRefusingAPIClient{
					err: &apiclient.APIError{Code: "INVALID_OR_EXPIRED_VERIFICATION_CODE", Message: "Expired.", StatusCode: http.StatusBadRequest},
				}, &signInRecorder{}, consoleBaseURL)
			},
			request: handlertest.Request(http.MethodPost, "/account/email-verification",
				handlertest.WithAccessToken(), verificationForm),
		},
		{
			name: "HandleEmailVerificationPost, any other refusal",
			build: func(h *handlersmocks.HTTPHelper) http.HandlerFunc {
				return HandleEmailVerificationPost(h, newFlashTestStore(), verificationRefusingAPIClient{
					err: &apiclient.APIError{Code: "SOMETHING_ELSE", Message: "No.", StatusCode: http.StatusBadRequest},
				}, &signInRecorder{}, consoleBaseURL)
			},
			request: handlertest.Request(http.MethodPost, "/account/email-verification",
				handlertest.WithAccessToken(), verificationForm),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			var refusedWith error
			httpHelper.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).
				Run(func(args mock.Arguments) { refusedWith, _ = args.Get(2).(error) }).Once()

			tc.build(httpHelper).ServeHTTP(httptest.NewRecorder(), tc.request)

			require.ErrorIs(t, refusedWith, reqctx.ErrNoSettings, "answered with %v", refusedWith)
			httpHelper.AssertNotCalled(t, "RenderTemplate", mock.Anything, mock.Anything, mock.Anything,
				mock.Anything, mock.Anything)
		})
	}
}
