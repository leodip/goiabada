package accounthandlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/golang-jwt/jwt/v5"
	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/mock"
)

const accountPasswordFormCurrent = "My-Current-P4ss"
const accountPasswordFormNew = "N3w-Pass-word!"

// passwordRecordingAPIClient records the password change the handler sent.
type passwordRecordingAPIClient struct {
	sent []*api.UpdateAccountPasswordRequest
	err  error
}

func (c *passwordRecordingAPIClient) UpdateAccountPassword(_ context.Context, _ string,
	request *api.UpdateAccountPasswordRequest) (*api.UserResponse, error) {
	c.sent = append(c.sent, request)
	if c.err != nil {
		return nil, c.err
	}
	return &api.UserResponse{ID: 7}, nil
}

// TestHandleChangePasswordPost_SendsPasswordsAsTyped holds the console to forwarding
// both passwords whole: surrounding whitespace is part of a password the auth server
// accepts and compares intact (#472), matching the email page (#404).
func TestHandleChangePasswordPost_SendsPasswordsAsTyped(t *testing.T) {
	const current = "  " + accountPasswordFormCurrent + "  "
	const next = "  " + accountPasswordFormNew + "  "
	apiClient := &passwordRecordingAPIClient{}
	form := url.Values{
		"currentPassword":         {current},
		"newPassword":             {next},
		"newPasswordConfirmation": {next},
	}
	req := handlertest.Request(http.MethodPost, "/account/change-password",
		handlertest.WithAccessToken(), handlertest.WithForm(form))
	rr := httptest.NewRecorder()

	HandleChangePasswordPost(handlersmocks.NewHTTPHelper(t), newFlashTestStore(), apiClient, &signInRecorder{}, consoleBaseURL).
		ServeHTTP(rr, req)

	require.Equal(t, http.StatusFound, rr.Code, "a successful change redirects")
	require.Len(t, apiClient.sent, 1)
	assert.Equal(t, current, apiClient.sent[0].CurrentPassword)
	assert.Equal(t, next, apiClient.sent[0].NewPassword)
}

// TestHandleChangePasswordPost_SendsWhitespaceOnlyPasswordsUnchanged verifies that passwords made
// only of whitespace reach the Account API client intact (#719).
func TestHandleChangePasswordPost_SendsWhitespaceOnlyPasswordsUnchanged(t *testing.T) {
	for _, tc := range []struct {
		name    string
		current string
		next    string
	}{
		{"15 spaces", "               ", "               "},
		{"tabs", "\t\t\t", "\t\t\t\t\t\t"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			apiClient := &passwordRecordingAPIClient{}
			form := url.Values{
				"currentPassword":         {tc.current},
				"newPassword":             {tc.next},
				"newPasswordConfirmation": {tc.next},
			}
			req := handlertest.Request(http.MethodPost, "/account/change-password",
				handlertest.WithAccessToken(), handlertest.WithForm(form))
			rr := httptest.NewRecorder()

			HandleChangePasswordPost(handlersmocks.NewHTTPHelper(t), newFlashTestStore(), apiClient, &signInRecorder{}, consoleBaseURL).
				ServeHTTP(rr, req)

			require.Equal(t, http.StatusFound, rr.Code)
			require.Len(t, apiClient.sent, 1)
			assert.Equal(t, tc.current, apiClient.sent[0].CurrentPassword)
			assert.Equal(t, tc.next, apiClient.sent[0].NewPassword)
		})
	}
}

func TestHandleChangePasswordPost_StepUpRedirectsToSignInWithoutFlash(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	apiClient := &passwordRecordingAPIClient{err: stepUpRefusal}
	signIn := &signInRecorder{}
	store := newFlashTestStore()
	form := url.Values{
		"currentPassword":         {accountPasswordFormCurrent},
		"newPassword":             {accountPasswordFormNew},
		"newPasswordConfirmation": {accountPasswordFormNew},
	}
	req := handlertest.Request(http.MethodPost, "/account/change-password",
		handlertest.WithJWTInfo(oauthclient.JWTInfo{
			TokenResponse: oauth.TokenResponse{AccessToken: handlertest.AccessToken},
			IDToken:       &oauth.JWTToken{Claims: jwt.MapClaims{"sub": "user-sub-pwd-1"}},
		}),
		handlertest.WithForm(form))
	rr := httptest.NewRecorder()

	HandleChangePasswordPost(httpHelper, store, apiClient, signIn, consoleBaseURL).ServeHTTP(rr, req)

	require.Equal(t, 1, signIn.calls)
	assert.Equal(t, "admin-console-client", signIn.client)
	assert.Equal(t, consoleBaseURL+"/account/change-password?signed_in_again=1", signIn.redirectBack)
	assert.Equal(t, oauthclient.SignInOptions{
		Prompt:          "login",
		ACRValues:       "urn:goiabada:level2_optional",
		ExpectedSubject: "user-sub-pwd-1",
	}, signIn.options)
	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, "https://auth.example.test/auth/authorize?from=the-helper", rr.Header().Get("Location"))
	cookies := rr.Result().Cookies()
	require.Len(t, cookies, 1)
	assert.Equal(t, oauthclient.SignInHandshakeCookie, cookies[0].Name)

	sess, err := store.Get(req, builtin.AdminConsoleSessionName)
	require.NoError(t, err)
	_, hasFlash := sess.TakeFlash("/account/change-password", "savedSuccessfully")
	assert.False(t, hasFlash, "a challenged password change sets no savedSuccessfully flash")
}

func TestHandleChangePasswordPost_StepUpWithoutVerifiedSubjectRefusesWithout500(t *testing.T) {
	logtest.CaptureSlog(t)
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/no_menu_layout.html", "/sign_in_error.html").Once()
	apiClient := &passwordRecordingAPIClient{err: stepUpRefusal}
	signIn := &signInRecorder{}
	form := url.Values{
		"currentPassword":         {accountPasswordFormCurrent},
		"newPassword":             {accountPasswordFormNew},
		"newPasswordConfirmation": {accountPasswordFormNew},
	}
	req := handlertest.Request(http.MethodPost, "/account/change-password",
		handlertest.WithAccessToken(), handlertest.WithForm(form))
	rr := httptest.NewRecorder()

	HandleChangePasswordPost(httpHelper, newFlashTestStore(), apiClient, signIn, consoleBaseURL).ServeHTTP(rr, req)

	assert.Zero(t, signIn.calls)
	assert.Empty(t, rr.Header().Get("Location"))
	bind := handlertest.Bind(t, httpHelper)
	assert.Equal(t, http.StatusBadRequest, bind["_httpStatus"])
	assert.Equal(t, "adminconsole.sign_in_error.different_user.title", bind["titleKey"])
}

func TestHandleChangePasswordPost_NonStepUp401StillEndsSessionAnd403IsNotStepUp(t *testing.T) {
	t.Run("ordinary 401 invalid_token ends session", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		apiClient := &passwordRecordingAPIClient{err: &apiclient.APIError{
			Code: "invalid_token", Message: "The access token is invalid.", StatusCode: http.StatusUnauthorized,
		}}
		signIn := &signInRecorder{}
		form := url.Values{
			"currentPassword":         {accountPasswordFormCurrent},
			"newPassword":             {accountPasswordFormNew},
			"newPasswordConfirmation": {accountPasswordFormNew},
		}
		req := handlertest.Request(http.MethodPost, "/account/change-password",
			handlertest.WithAccessToken(), handlertest.WithForm(form))
		rr := httptest.NewRecorder()

		HandleChangePasswordPost(httpHelper, newFlashTestStore(), apiClient, signIn, consoleBaseURL).ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, "/auth/session-ended?return_to=%2Faccount%2Fchange-password", rr.Header().Get("Location"))
		assert.Zero(t, signIn.calls)
	})

	t.Run("403 carrying INSUFFICIENT_USER_AUTHENTICATION is not step-up", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		httpHelper.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).Return().Once()
		apiClient := &passwordRecordingAPIClient{err: &apiclient.APIError{
			Code: "INSUFFICIENT_USER_AUTHENTICATION", Message: "no", StatusCode: http.StatusForbidden,
		}}
		signIn := &signInRecorder{}
		form := url.Values{
			"currentPassword":         {accountPasswordFormCurrent},
			"newPassword":             {accountPasswordFormNew},
			"newPasswordConfirmation": {accountPasswordFormNew},
		}
		req := handlertest.Request(http.MethodPost, "/account/change-password",
			handlertest.WithAccessToken(), handlertest.WithForm(form))

		HandleChangePasswordPost(httpHelper, newFlashTestStore(), apiClient, signIn, consoleBaseURL).
			ServeHTTP(httptest.NewRecorder(), req)

		assert.Zero(t, signIn.calls)
	})
}
