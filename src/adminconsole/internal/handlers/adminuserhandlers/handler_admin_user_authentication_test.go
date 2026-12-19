package adminuserhandlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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
	removalErr     error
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

func (*authenticationAPIClient) GetUserRecoveryCodes(context.Context, string, int64) (*api.UserRecoveryCodesResponse, error) {
	return &api.UserRecoveryCodesResponse{}, nil
}

func (c *authenticationAPIClient) DeleteUserRecoveryCodes(_ context.Context, _ string, _ int64) error {
	c.writes = append(c.writes, "remove codes")
	return c.removalErr
}

func TestRemoveRecoveryCodes_ReloadsStoredOTPAndShowsOnlyTheRemovalResult(t *testing.T) {
	const path = "/admin/users/42/authentication"
	for _, tc := range []struct {
		name    string
		err     error
		message string
	}{
		{"removed", nil, ""},
		{"already removed", &apiclient.APIError{StatusCode: http.StatusBadRequest, Code: "RECOVERY_CODES_NOT_FOUND", Message: "No codes left."}, "No codes left."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			helper := handlersmocks.NewHTTPHelper(t)
			handlertest.ExpectRender(helper, "/layouts/menu_layout.html", "/admin_users_authentication.html").Once()
			client := &authenticationAPIClient{removalErr: tc.err}
			store := newFlashTestStore()
			post := handlertest.Request(http.MethodPost, path+"/remove-recovery-codes?page=2&query=a%26b", handlertest.WithAccessToken(), handlertest.WithPathValue("userId", "42"))
			post.AddCookie(flashInSession(t, store, path, "savedSuccessfully"))
			rec := httptest.NewRecorder()
			HandleRemoveRecoveryCodesPost(helper, store, client, nil, consoleBaseURL).ServeHTTP(rec, post)
			assert.Equal(t, []string{"remove codes"}, client.writes)
			require.Equal(t, http.StatusFound, rec.Code)
			assert.Equal(t, consoleBaseURL+path+"?page=2&query=a%26b#recoveryCodes", rec.Header().Get("Location"))
			get := handlertest.Request(http.MethodGet, path, handlertest.WithAccessToken(), handlertest.WithPathValue("userId", "42"))
			cookies := rec.Result().Cookies()
			require.NotEmpty(t, cookies)
			get.AddCookie(cookies[0])
			HandleAuthenticationGet(helper, store, client).ServeHTTP(httptest.NewRecorder(), get)
			bind := handlertest.Bind(t, helper)
			assert.Equal(t, true, bind["otpEnabled"])
			assert.Equal(t, false, bind["savedSuccessfully"])
			assert.Equal(t, tc.err == nil, bind["recoveryCodesRemoved"])
			assert.Equal(t, tc.message, bind["recoveryCodesError"])
		})
	}
}
