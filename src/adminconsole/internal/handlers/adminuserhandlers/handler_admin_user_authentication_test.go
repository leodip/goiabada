package adminuserhandlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/core/api"
)

// authenticationAPIClient answers the user authentication page for a user with two-factor
// authentication on, recording the writes in the order they reach it, and refusing the password
// when refusePassword is set.
type authenticationAPIClient struct {
	refusePassword bool
	otpErr         error
	writes         []string
}

func (*authenticationAPIClient) GetUser(_ context.Context, _ string, userID int64) (*api.GetUserResponse, error) {
	return &api.GetUserResponse{
		User: api.UserResponse{
			ID: userID, Email: "someone@example.com", OTPEnabled: true,
			OTPAuthenticatorDisabled: true,
		},
		CallerCan: api.UserCallerCanResponse{Change: true},
	}, nil
}

func (c *authenticationAPIClient) UpdateUserPassword(_ context.Context, _ string, userID int64,
	_ *api.UpdateUserPasswordRequest) (*api.UserResponse, error) {
	c.writes = append(c.writes, "password")
	if c.refusePassword {
		return nil, &apiclient.APIError{Code: "VALIDATION_ERROR", Message: "The password is too short.",
			StatusCode: http.StatusBadRequest}
	}
	return &api.UserResponse{ID: userID}, nil
}

func (c *authenticationAPIClient) UpdateUserOTP(_ context.Context, _ string, userID int64,
	_ *api.UpdateUserOTPRequest) (*api.UserResponse, error) {
	c.writes = append(c.writes, "otp")
	if c.otpErr != nil {
		return nil, c.otpErr
	}
	return &api.UserResponse{ID: userID}, nil
}

// postAuthentication submits the authentication form with a new password and the two-factor switch
// cleared, which is the way back the console gives for a disabled authenticator (#489).
func postAuthentication(httpHelper *handlersmocks.HTTPHelper, apiClient *authenticationAPIClient) *httptest.ResponseRecorder {
	recorder := httptest.NewRecorder()
	HandleAuthenticationPost(httpHelper, newFlashTestStore(), apiClient, nil, consoleBaseURL).ServeHTTP(recorder,
		handlertest.Request(http.MethodPost, "/admin/users/42/authentication",
			handlertest.WithAccessToken(), handlertest.WithPathValue("userId", "42"),
			handlertest.WithForm(url.Values{"newPassword": {"a-new-password-for-them"}})))
	return recorder
}

// One save sets the new password before it turns two-factor authentication off, so whoever sent
// the codes that disabled the authenticator never holds a password that signs in alone.
func TestHandleAuthenticationPost_SetsThePasswordBeforeTurningTwoFactorOff(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	apiClient := &authenticationAPIClient{}

	recorder := postAuthentication(httpHelper, apiClient)

	assert.Equal(t, []string{"password", "otp"}, apiClient.writes)
	assert.Equal(t, http.StatusFound, recorder.Code)
}

// A refused password leaves two-factor authentication on: the form is drawn again under the
// refusal, and the switch is not written.
func TestHandleAuthenticationPost_ARefusedPasswordLeavesTwoFactorOn(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_users_authentication.html").Once()
	apiClient := &authenticationAPIClient{refusePassword: true}

	postAuthentication(httpHelper, apiClient)

	assert.Equal(t, []string{"password"}, apiClient.writes)
	assert.Equal(t, "The password is too short.", handlertest.Bind(t, httpHelper)["error"])
}

// A refused two-factor removal (such as 403 MANAGE_SCOPE_REQUIRED on an administrator) stays on
// the Authentication tab with the refusal message instead of redirecting or rendering a 500 page
// (#1127 decision 18).
func TestHandleAuthenticationPost_RefusedOTPRemovalStaysOnAuthenticationTab(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_users_authentication.html").Once()
	apiClient := &authenticationAPIClient{
		otpErr: &apiclient.APIError{
			Code:       "MANAGE_SCOPE_REQUIRED",
			Message:    "Only a full administrator can change this user.",
			StatusCode: http.StatusForbidden,
		},
	}

	recorder := httptest.NewRecorder()
	HandleAuthenticationPost(httpHelper, newFlashTestStore(), apiClient, nil, consoleBaseURL).ServeHTTP(recorder,
		handlertest.Request(http.MethodPost, "/admin/users/42/authentication",
			handlertest.WithAccessToken(), handlertest.WithPathValue("userId", "42"),
			handlertest.WithForm(url.Values{})))

	assert.Empty(t, recorder.Header().Get("Location"), "refused OTP removal must stay on the Authentication tab")
	bind := handlertest.Bind(t, httpHelper)
	assert.Contains(t, bind["error"], "authserver:manage")
}
