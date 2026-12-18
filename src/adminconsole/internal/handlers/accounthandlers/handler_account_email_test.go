package accounthandlers

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/oauth"
)

// The account email page asks for the current password, since the auth server refuses the change
// without it (#404). These cases own the console's half: the password is read from the form body
// only, it reaches the API in the request, and no re-render of the form carries it back.

const accountEmailFormPassword = "My-Current-P4ss"

// emailRecordingAPIClient records the email change the handler sent and answers it with refusal,
// or with success when refusal is nil.
type emailRecordingAPIClient struct {
	profile *api.UserResponse
	sent    []*api.UpdateAccountEmailRequest
	refusal error
}

func (c *emailRecordingAPIClient) GetAccountProfile(context.Context, string) (*api.UserResponse, error) {
	if c.profile != nil {
		u := *c.profile
		return &u, nil
	}
	return &api.UserResponse{ID: 11, Email: "old@example.com", EmailVerified: true}, nil
}

func (c *emailRecordingAPIClient) UpdateAccountEmail(_ context.Context, _ string,
	request *api.UpdateAccountEmailRequest) (*api.UserResponse, error) {
	c.sent = append(c.sent, request)
	if c.refusal != nil {
		return nil, c.refusal
	}
	u := &api.UserResponse{ID: 11, Email: "old@example.com", EmailVerified: true}
	if c.profile != nil {
		copyUser := *c.profile
		u = &copyUser
	}
	if request.Email != u.Email {
		u.PendingEmail = request.Email
	}
	return u, nil
}

// requireNoPasswordInBind fails when any value the page was rendered with carries the password.
func requireNoPasswordInBind(t *testing.T, httpHelper *handlersmocks.HTTPHelper) {
	t.Helper()
	for key, value := range handlertest.Bind(t, httpHelper) {
		assert.NotContains(t, fmt.Sprint(value), accountEmailFormPassword,
			"the form was re-rendered with the password under %q", key)
	}
}

func TestHandleEmailPost_SendsTheCurrentPasswordFromTheFormBody(t *testing.T) {
	apiClient := &emailRecordingAPIClient{}
	form := url.Values{
		"email":             {"New@Example.com"},
		"emailConfirmation": {"new@example.com"},
		"currentPassword":   {accountEmailFormPassword},
	}
	req := handlertest.Request(http.MethodPost, "/account/email",
		handlertest.WithAccessToken(), handlertest.WithSettings(publicSettings(true)), handlertest.WithForm(form))
	rr := httptest.NewRecorder()

	HandleEmailPost(handlersmocks.NewHTTPHelper(t), apiClient, &signInRecorder{}, consoleBaseURL).ServeHTTP(rr, req)

	require.Equal(t, http.StatusFound, rr.Code, "a successful change redirects")
	assert.Equal(t, consoleBaseURL+"/account/email-verification", rr.Header().Get("Location"))
	require.Len(t, apiClient.sent, 1)
	assert.Equal(t, "new@example.com", apiClient.sent[0].Email)
	assert.Equal(t, accountEmailFormPassword, apiClient.sent[0].CurrentPassword)
}

// TestHandleEmailPost_SendsTheCurrentPasswordAsTyped holds the console to forwarding the
// password whole: surrounding whitespace is part of a password the auth server accepts and
// compares intact, so a trimmed one would be refused as wrong and charged to the account's budget.
func TestHandleEmailPost_SendsTheCurrentPasswordAsTyped(t *testing.T) {
	const password = "  " + accountEmailFormPassword + "  "
	apiClient := &emailRecordingAPIClient{}
	form := url.Values{
		"email":             {"new@example.com"},
		"emailConfirmation": {"new@example.com"},
		"currentPassword":   {password},
	}
	req := handlertest.Request(http.MethodPost, "/account/email",
		handlertest.WithAccessToken(), handlertest.WithSettings(publicSettings(true)), handlertest.WithForm(form))
	rr := httptest.NewRecorder()

	HandleEmailPost(handlersmocks.NewHTTPHelper(t), apiClient, &signInRecorder{}, consoleBaseURL).ServeHTTP(rr, req)

	require.Equal(t, http.StatusFound, rr.Code, "a successful change redirects")
	require.Len(t, apiClient.sent, 1)
	assert.Equal(t, password, apiClient.sent[0].CurrentPassword)
}

// TestHandleEmailPost_IgnoresACurrentPasswordInTheQuery is the credential rule (#202): a
// password in a request target reaches browser history, Referers and proxy logs, so one there is
// never read. The API then refuses the empty password itself, which is why it is still called.
func TestHandleEmailPost_IgnoresACurrentPasswordInTheQuery(t *testing.T) {
	apiClient := &emailRecordingAPIClient{refusal: &apiclient.APIError{
		StatusCode: http.StatusBadRequest, Code: "VALIDATION_ERROR", Message: "Current password is required."}}
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/account_email.html").Once()
	form := url.Values{"email": {"new@example.com"}, "emailConfirmation": {"new@example.com"}}
	req := handlertest.Request(http.MethodPost, "/account/email?currentPassword="+accountEmailFormPassword,
		handlertest.WithAccessToken(), handlertest.WithSettings(publicSettings(true)), handlertest.WithForm(form))

	HandleEmailPost(httpHelper, apiClient, &signInRecorder{}, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

	require.Len(t, apiClient.sent, 1)
	assert.Empty(t, apiClient.sent[0].CurrentPassword, "a password in the query must not be read")
	assert.Equal(t, "Current password is required.", handlertest.Bind(t, httpHelper)["error"])
}

func TestHandleEmailPost_ARefusedPasswordReRendersWithoutIt(t *testing.T) {
	apiClient := &emailRecordingAPIClient{refusal: &apiclient.APIError{
		StatusCode: http.StatusBadRequest, Code: "AUTHENTICATION_FAILED",
		Message: "That password isn't right. Try again."}}
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/account_email.html").Once()
	form := url.Values{
		"email":             {"new@example.com"},
		"emailConfirmation": {"new@example.com"},
		"currentPassword":   {accountEmailFormPassword},
	}
	req := handlertest.Request(http.MethodPost, "/account/email",
		handlertest.WithAccessToken(), handlertest.WithSettings(publicSettings(true)), handlertest.WithForm(form))

	HandleEmailPost(httpHelper, apiClient, &signInRecorder{}, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

	bind := handlertest.Bind(t, httpHelper)
	assert.Equal(t, "That password isn't right. Try again.", bind["error"])
	assert.Equal(t, "new@example.com", bind["email"], "the address the user typed is kept")
	requireNoPasswordInBind(t, httpHelper)
}

// Too many wrong passwords, or a sixth email change in an hour with the right one (#683), is the
// user's to wait out, RFC 6585 section 4, so the change is drawn again with the console's
// rate-limit sentence rather than the 500 page; the password, again, is not (#562 decision 7,
// #559 decision 10).
func TestHandleEmailPost_TooManyAttemptsReRendersWithTheSentence(t *testing.T) {
	apiClient := &emailRecordingAPIClient{refusal: &apiclient.APIError{
		StatusCode: http.StatusTooManyRequests, Code: "TOO_MANY_REQUESTS",
		Message: "Too many requests. Please wait and try again later."}}
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/account_email.html").Once()
	form := url.Values{
		"email":             {"new@example.com"},
		"emailConfirmation": {"new@example.com"},
		"currentPassword":   {accountEmailFormPassword},
	}
	req := handlertest.Request(http.MethodPost, "/account/email",
		handlertest.WithAccessToken(), handlertest.WithSettings(publicSettings(true)), handlertest.WithForm(form))

	HandleEmailPost(httpHelper, apiClient, &signInRecorder{}, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

	bind := handlertest.Bind(t, httpHelper)
	assert.Equal(t, "Too many requests have come from this browser, or for this account, in a short time. Please wait a few minutes and try again.", bind["error"])
	assert.Equal(t, "new@example.com", bind["email"], "the address the user typed is kept")
	requireNoPasswordInBind(t, httpHelper)
}

func TestHandleEmailPost_AConfirmationMismatchReRendersWithoutThePassword(t *testing.T) {
	apiClient := &emailRecordingAPIClient{}
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/account_email.html").Once()
	form := url.Values{
		"email":             {"new@example.com"},
		"emailConfirmation": {"other@example.com"},
		"currentPassword":   {accountEmailFormPassword},
	}
	req := handlertest.Request(http.MethodPost, "/account/email",
		handlertest.WithAccessToken(), handlertest.WithSettings(publicSettings(true)), handlertest.WithForm(form))

	HandleEmailPost(httpHelper, apiClient, &signInRecorder{}, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

	assert.Empty(t, apiClient.sent, "a mismatch is refused before the API is called")
	requireNoPasswordInBind(t, httpHelper)
}

// TestHandleEmailPost_SendsWhitespaceOnlyCurrentPasswordUnchanged verifies that a whitespace-only
// current password reaches the Account API client intact, and is not marked as an empty required
// field on a VALIDATION_ERROR (#719).
func TestHandleEmailPost_SendsWhitespaceOnlyCurrentPasswordUnchanged(t *testing.T) {
	for _, tc := range []struct {
		name     string
		password string
	}{
		{"15 spaces", "               "},
		{"tab", "\t"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			apiClient := &emailRecordingAPIClient{}
			form := url.Values{
				"email":             {"new@example.com"},
				"emailConfirmation": {"new@example.com"},
				"currentPassword":   {tc.password},
			}
			req := handlertest.Request(http.MethodPost, "/account/email",
				handlertest.WithAccessToken(), handlertest.WithSettings(publicSettings(true)), handlertest.WithForm(form))
			rr := httptest.NewRecorder()

			HandleEmailPost(handlersmocks.NewHTTPHelper(t), apiClient, &signInRecorder{}, consoleBaseURL).ServeHTTP(rr, req)

			require.Equal(t, http.StatusFound, rr.Code)
			require.Len(t, apiClient.sent, 1)
			assert.Equal(t, tc.password, apiClient.sent[0].CurrentPassword)
		})
	}

	t.Run("VALIDATION_ERROR does not mark a whitespace currentPassword as empty", func(t *testing.T) {
		apiClient := &emailRecordingAPIClient{refusal: &apiclient.APIError{
			StatusCode: http.StatusBadRequest, Code: "VALIDATION_ERROR", Message: "Validation failed."}}
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/account_email.html").Once()
		form := url.Values{
			"email":             {"new@example.com"},
			"emailConfirmation": {"new@example.com"},
			"currentPassword":   {"               "},
		}
		req := handlertest.Request(http.MethodPost, "/account/email",
			handlertest.WithAccessToken(), handlertest.WithSettings(publicSettings(true)), handlertest.WithForm(form))

		HandleEmailPost(httpHelper, apiClient, &signInRecorder{}, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

		assert.Empty(t, handlertest.Bind(t, httpHelper)["errorField"])
	})
}

func TestHandleEmailGet_BindsPendingEmail(t *testing.T) {
	apiClient := &emailRecordingAPIClient{
		profile: &api.UserResponse{ID: 11, Email: "old@example.com", EmailVerified: true, PendingEmail: "pending@example.com"},
	}
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/account_email.html").Once()

	req := handlertest.Request(http.MethodGet, "/account/email",
		handlertest.WithAccessToken(), handlertest.WithSettings(publicSettings(true)))

	HandleEmailGet(httpHelper, newFlashTestStore(), apiClient).ServeHTTP(httptest.NewRecorder(), req)

	bind := handlertest.Bind(t, httpHelper)
	assert.Equal(t, "pending@example.com", bind["pendingEmail"])
	assert.Equal(t, "old@example.com", bind["accountEmail"])
}

func TestHandleEmailPost_StaysOnEmailPageWhenSubmittingCurrentAddress(t *testing.T) {
	apiClient := &emailRecordingAPIClient{}
	form := url.Values{
		"email":             {"old@example.com"},
		"emailConfirmation": {"old@example.com"},
		"currentPassword":   {accountEmailFormPassword},
	}
	req := handlertest.Request(http.MethodPost, "/account/email",
		handlertest.WithAccessToken(), handlertest.WithSettings(publicSettings(true)),
		handlertest.WithForm(form))
	rr := httptest.NewRecorder()

	HandleEmailPost(handlersmocks.NewHTTPHelper(t), apiClient, &signInRecorder{}, consoleBaseURL).ServeHTTP(rr, req)

	require.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, consoleBaseURL+"/account/email", rr.Header().Get("Location"))
	assert.Empty(t, rr.Result().Cookies(), "submitting the current address writes no session flash")
}

func TestHandleEmailPost_WithSMTPOffClearsErrorFieldAndKeepsPendingEmail(t *testing.T) {
	// Use a field-mapped refusal (AUTHENTICATION_FAILED maps to currentPassword when SMTP is on)
	// so the !settings.SMTPEnabled guard that clears errorField is actually exercised.
	apiClient := &emailRecordingAPIClient{
		profile: &api.UserResponse{ID: 11, Email: "old@example.com", EmailVerified: true, PendingEmail: "pending@example.com"},
		refusal: &apiclient.APIError{StatusCode: http.StatusBadRequest, Code: "AUTHENTICATION_FAILED", Message: "Current password is incorrect."},
	}
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/account_email.html").Once()
	form := url.Values{
		"email":             {"new@example.com"},
		"emailConfirmation": {"new@example.com"},
		"currentPassword":   {accountEmailFormPassword},
	}
	req := handlertest.Request(http.MethodPost, "/account/email",
		handlertest.WithAccessToken(), handlertest.WithSettings(publicSettings(false)),
		handlertest.WithForm(form))

	HandleEmailPost(httpHelper, apiClient, &signInRecorder{}, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

	bind := handlertest.Bind(t, httpHelper)
	assert.Equal(t, "Current password is incorrect.", bind["error"])
	assert.Empty(t, bind["errorField"])
	assert.Equal(t, false, bind["smtpEnabled"])
	assert.Equal(t, "pending@example.com", bind["pendingEmail"])
}

type emailPendingCancelAPIClient struct {
	profile   *api.UserResponse
	cancelled int
	cancelErr error
}

func (c *emailPendingCancelAPIClient) GetAccountProfile(context.Context, string) (*api.UserResponse, error) {
	if c.profile != nil {
		u := *c.profile
		return &u, nil
	}
	return &api.UserResponse{ID: 11, Email: "old@example.com", EmailVerified: true, PendingEmail: "pending@example.com"}, nil
}

func (c *emailPendingCancelAPIClient) CancelAccountPendingEmail(context.Context, string) (*api.UserResponse, error) {
	c.cancelled++
	if c.cancelErr != nil {
		return nil, c.cancelErr
	}
	return &api.UserResponse{ID: 11, Email: "old@example.com", EmailVerified: true}, nil
}

func TestHandleEmailPendingCancelPost_RedirectsToReturnTargetWithFlash(t *testing.T) {
	for _, tc := range []struct {
		name        string
		smtpEnabled bool
		returnTo    string
		wantPath    string
	}{
		{"from email verification while SMTP on", true, "/account/email-verification", "/account/email-verification"},
		{"from email page while SMTP off", false, "/account/email", "/account/email"},
		{"from email verification after SMTP turned off falls back to email", false, "/account/email-verification", "/account/email"},
		{"unlisted returnTo falls back to email", true, "https://evil.example/phish", "/account/email"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			apiClient := &emailPendingCancelAPIClient{}
			store := newFlashTestStore()
			jar := seedAccountSession(t, store, nil)
			req := jar.send(handlertest.Request(http.MethodPost, "/account/email-cancel-pending",
				handlertest.WithAccessToken(), handlertest.WithSettings(publicSettings(tc.smtpEnabled)),
				handlertest.WithForm(url.Values{"returnTo": {tc.returnTo}})))
			rr := httptest.NewRecorder()

			HandleEmailPendingCancelPost(handlersmocks.NewHTTPHelper(t), store, apiClient, &signInRecorder{}, consoleBaseURL).ServeHTTP(rr, req)
			jar.keep(rr)

			assert.Equal(t, 1, apiClient.cancelled)
			require.Equal(t, http.StatusFound, rr.Code)
			assert.Equal(t, consoleBaseURL+tc.wantPath, rr.Header().Get("Location"))

			sess := readAccountSession(t, store, jar)
			_, cancelled := sess.TakeFlash(tc.wantPath, "emailChangeCancelled")
			assert.True(t, cancelled, "cancellation leaves its flash on %s", tc.wantPath)
		})
	}
}

func TestHandleEmailPendingCancelPost_RefusalRedrawsTargetPage(t *testing.T) {
	for _, tc := range []struct {
		name         string
		smtpEnabled  bool
		returnTo     string
		wantTemplate string
	}{
		{"email verification", true, "/account/email-verification", "/account_email_verification.html"},
		{"email with SMTP off", false, "/account/email", "/account_email.html"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			apiClient := &emailPendingCancelAPIClient{
				cancelErr: &apiclient.APIError{StatusCode: http.StatusConflict, Code: "CONCURRENT_UPDATE", Message: "Your account changed."},
			}
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", tc.wantTemplate).Once()
			req := handlertest.Request(http.MethodPost, "/account/email-cancel-pending",
				handlertest.WithAccessToken(), handlertest.WithSettings(publicSettings(tc.smtpEnabled)),
				handlertest.WithForm(url.Values{"returnTo": {tc.returnTo}}))

			HandleEmailPendingCancelPost(httpHelper, newFlashTestStore(), apiClient, &signInRecorder{}, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

			bind := handlertest.Bind(t, httpHelper)
			assert.Equal(t, "Your account changed.", bind["error"])
			assert.Equal(t, "pending@example.com", bind["pendingEmail"])
			assert.Equal(t, tc.smtpEnabled, bind["smtpEnabled"])
		})
	}
}

func TestHandleEmailPost_StepUpRedirectsToSignInDiscardingInputs(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.ExpectRender(httpHelper, "/layouts/no_menu_layout.html", "/verify.html").Once()
	handlertest.RefuseInternalServerError(t, httpHelper)
	apiClient := &emailRecordingAPIClient{refusal: stepUpRefusal}
	signIn := &signInRecorder{}
	form := url.Values{
		"email":             {"next@example.com"},
		"emailConfirmation": {"next@example.com"},
		"currentPassword":   {accountEmailFormPassword},
	}
	req := handlertest.Request(http.MethodPost, "/account/email",
		handlertest.WithJWTInfo(oauthclient.JWTInfo{
			TokenResponse: oauth.TokenResponse{AccessToken: handlertest.AccessToken},
			IDToken:       &oauth.JWTToken{Claims: jwt.MapClaims{"sub": "user-sub-email-1"}},
		}),
		handlertest.WithSettings(publicSettings(true)),
		handlertest.WithForm(form))
	rr := httptest.NewRecorder()

	HandleEmailPost(httpHelper, apiClient, signIn, consoleBaseURL).ServeHTTP(rr, req)

	require.Equal(t, 1, signIn.calls)
	assert.Equal(t, "admin-console-client", signIn.client)
	assert.Equal(t, consoleBaseURL+"/account/email?signed_in_again=1", signIn.redirectBack)
	assert.Equal(t, oauthclient.SignInOptions{
		Prompt:          "login",
		ACRValues:       "urn:goiabada:level2_optional",
		ExpectedSubject: "user-sub-email-1",
	}, signIn.options)
	assert.Empty(t, rr.Header().Get("Location"))
	cookies := rr.Result().Cookies()
	require.Len(t, cookies, 1)
	assert.Equal(t, oauthclient.SignInHandshakeCookie, cookies[0].Name)
}

func TestHandleEmailPendingCancelPost_StepUpDerivesDestinationFromServerSettings(t *testing.T) {
	for _, tc := range []struct {
		name        string
		smtpEnabled bool
		form        url.Values
		wantReturn  string
	}{
		{"SMTP on with returnTo email-verification", true, url.Values{"returnTo": {"/account/email-verification"}}, "/account/email-verification"},
		{"SMTP on ignores stale returnTo email", true, url.Values{"returnTo": {"/account/email"}}, "/account/email-verification"},
		{"SMTP on ignores arbitrary returnTo", true, url.Values{"returnTo": {"https://evil.example/x"}}, "/account/email-verification"},
		{"SMTP on with returnTo omitted", true, url.Values{}, "/account/email-verification"},
		{"SMTP off ignores returnTo email-verification", false, url.Values{"returnTo": {"/account/email-verification"}}, "/account/email"},
		{"SMTP off with returnTo email", false, url.Values{"returnTo": {"/account/email"}}, "/account/email"},
		{"SMTP off with returnTo omitted", false, url.Values{}, "/account/email"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.ExpectRender(httpHelper, "/layouts/no_menu_layout.html", "/verify.html").Once()
			handlertest.RefuseInternalServerError(t, httpHelper)
			apiClient := &emailPendingCancelAPIClient{cancelErr: stepUpRefusal}
			signIn := &signInRecorder{}
			store := newFlashTestStore()
			jar := seedAccountSession(t, store, nil)
			req := jar.send(handlertest.Request(http.MethodPost, "/account/email-cancel-pending",
				handlertest.WithJWTInfo(oauthclient.JWTInfo{
					TokenResponse: oauth.TokenResponse{AccessToken: handlertest.AccessToken},
					IDToken:       &oauth.JWTToken{Claims: jwt.MapClaims{"sub": "user-sub-cancel-1"}},
				}),
				handlertest.WithSettings(publicSettings(tc.smtpEnabled)),
				handlertest.WithForm(tc.form)))
			rr := httptest.NewRecorder()

			HandleEmailPendingCancelPost(httpHelper, store, apiClient, signIn, consoleBaseURL).ServeHTTP(rr, req)

			require.Equal(t, 1, signIn.calls)
			assert.Equal(t, consoleBaseURL+tc.wantReturn+"?signed_in_again=1", signIn.redirectBack)
			assert.Equal(t, oauthclient.SignInOptions{
				Prompt:          "login",
				ACRValues:       "urn:goiabada:level2_optional",
				ExpectedSubject: "user-sub-cancel-1",
			}, signIn.options)
			assert.Empty(t, rr.Header().Get("Location"))

			sess := readAccountSession(t, store, jar)
			_, hasFlash := sess.TakeFlash(tc.wantReturn, "emailChangeCancelled")
			assert.False(t, hasFlash, "challenged cancellation must not set emailChangeCancelled flash")
		})
	}
}

type emailRemovalAPIClient struct {
	removed   int
	removeErr error
}

func (c *emailRemovalAPIClient) RemoveAccountEmail(context.Context, string, *api.RemoveEmailRequest) error {
	c.removed++
	return c.removeErr
}

func TestHandleEmailRemovePost_FlashesEmailRemovedOnceAndReportsRefusal(t *testing.T) {
	t.Run("successful removal binds emailRemoved once on GET and clears on reload", func(t *testing.T) {
		store := newFlashTestStore()
		jar := seedAccountSession(t, store, nil)
		removeAPI := &emailRemovalAPIClient{}
		getAPI := &emailRecordingAPIClient{profile: &api.UserResponse{ID: 11, Username: "alice"}}

		postReq := jar.send(handlertest.Request(http.MethodPost, "/account/email-remove",
			handlertest.WithAccessToken(),
			handlertest.WithSettings(publicSettings(true)),
			handlertest.WithForm(url.Values{"currentPassword": {accountEmailFormPassword}})))
		postRR := httptest.NewRecorder()
		HandleEmailRemovePost(handlersmocks.NewHTTPHelper(t), store, removeAPI, &signInRecorder{}, consoleBaseURL).ServeHTTP(postRR, postReq)
		jar.keep(postRR)

		require.Equal(t, http.StatusFound, postRR.Code)
		assert.Equal(t, consoleBaseURL+"/account/email", postRR.Header().Get("Location"))
		assert.Equal(t, 1, removeAPI.removed)

		firstHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, firstHelper)
		handlertest.ExpectRender(firstHelper, "/layouts/menu_layout.html", "/account_email.html").Once()
		getReq := jar.send(handlertest.Request(http.MethodGet, "/account/email",
			handlertest.WithAccessToken(), handlertest.WithSettings(publicSettings(true))))
		getRR := httptest.NewRecorder()
		HandleEmailGet(firstHelper, store, getAPI).ServeHTTP(getRR, getReq)
		jar.keep(getRR)

		firstBind := handlertest.Bind(t, firstHelper)
		assert.Equal(t, true, firstBind["emailRemoved"])
		assert.Empty(t, firstBind["identifierError"])

		secondHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, secondHelper)
		handlertest.ExpectRender(secondHelper, "/layouts/menu_layout.html", "/account_email.html").Once()
		reloadReq := jar.send(handlertest.Request(http.MethodGet, "/account/email",
			handlertest.WithAccessToken(), handlertest.WithSettings(publicSettings(true))))
		HandleEmailGet(secondHelper, store, getAPI).ServeHTTP(httptest.NewRecorder(), reloadReq)

		assert.Equal(t, false, handlertest.Bind(t, secondHelper)["emailRemoved"], "flash must be consumed on first GET")
	})

	t.Run("refusal flashes identifierError without emailRemoved", func(t *testing.T) {
		store := newFlashTestStore()
		jar := seedAccountSession(t, store, nil)
		removeAPI := &emailRemovalAPIClient{
			removeErr: &apiclient.APIError{StatusCode: http.StatusBadRequest, Code: "AUTHENTICATION_FAILED", Message: "That password isn't right."},
		}
		getAPI := &emailRecordingAPIClient{profile: &api.UserResponse{ID: 11, Username: "alice", Email: "alice@example.com"}}

		postReq := jar.send(handlertest.Request(http.MethodPost, "/account/email-remove",
			handlertest.WithAccessToken(),
			handlertest.WithSettings(publicSettings(true)),
			handlertest.WithForm(url.Values{"currentPassword": {"wrong"}})))
		postRR := httptest.NewRecorder()
		HandleEmailRemovePost(handlersmocks.NewHTTPHelper(t), store, removeAPI, &signInRecorder{}, consoleBaseURL).ServeHTTP(postRR, postReq)
		jar.keep(postRR)

		require.Equal(t, http.StatusFound, postRR.Code)

		helper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, helper)
		handlertest.ExpectRender(helper, "/layouts/menu_layout.html", "/account_email.html").Once()
		getReq := jar.send(handlertest.Request(http.MethodGet, "/account/email",
			handlertest.WithAccessToken(), handlertest.WithSettings(publicSettings(true))))
		HandleEmailGet(helper, store, getAPI).ServeHTTP(httptest.NewRecorder(), getReq)

		bind := handlertest.Bind(t, helper)
		assert.Equal(t, "That password isn't right.", bind["identifierError"])
		assert.Equal(t, false, bind["emailRemoved"])
	})
}

type noCallAccountEmailAPI struct {
	calls int
}

func (a *noCallAccountEmailAPI) GetAccountProfile(context.Context, string) (*api.UserResponse, error) {
	a.calls++
	return nil, nil
}

func (a *noCallAccountEmailAPI) UpdateAccountEmail(context.Context, string, *api.UpdateAccountEmailRequest) (*api.UserResponse, error) {
	a.calls++
	return nil, nil
}

type noCallAccountEmailCancelAPI struct {
	calls int
}

func (a *noCallAccountEmailCancelAPI) GetAccountProfile(context.Context, string) (*api.UserResponse, error) {
	a.calls++
	return nil, nil
}

func (a *noCallAccountEmailCancelAPI) CancelAccountPendingEmail(context.Context, string) (*api.UserResponse, error) {
	a.calls++
	return nil, nil
}

func TestAccountEmailHandlers_NotFoundWhenEmailCollectionNone(t *testing.T) {
	settings := &api.PublicSettingsResponse{
		AppName:          "Goiabada",
		SMTPEnabled:      true,
		SignInIdentifier: "username",
		EmailCollection:  "none",
	}

	t.Run("HandleEmailGet", func(t *testing.T) {
		apiClient := &noCallAccountEmailAPI{}
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		httpHelper.On("NotFound", mock.Anything, mock.Anything).Return().Once()

		req := handlertest.Request(http.MethodGet, "/account/email",
			handlertest.WithAccessToken(), handlertest.WithSettings(settings))
		HandleEmailGet(httpHelper, newFlashTestStore(), apiClient).ServeHTTP(httptest.NewRecorder(), req)

		httpHelper.AssertExpectations(t)
		assert.Zero(t, apiClient.calls, "must not call Account API when EmailCollection is none")
	})

	t.Run("HandleEmailPost", func(t *testing.T) {
		apiClient := &noCallAccountEmailAPI{}
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		httpHelper.On("NotFound", mock.Anything, mock.Anything).Return().Once()

		req := handlertest.Request(http.MethodPost, "/account/email",
			handlertest.WithAccessToken(),
			handlertest.WithSettings(settings),
			handlertest.WithForm(url.Values{
				"email":             {"new@example.com"},
				"emailConfirmation": {"new@example.com"},
				"currentPassword":   {accountEmailFormPassword},
			}))
		HandleEmailPost(httpHelper, apiClient, &signInRecorder{}, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

		httpHelper.AssertExpectations(t)
		assert.Zero(t, apiClient.calls, "must not call Account API when EmailCollection is none")
	})

	t.Run("HandleEmailPendingCancelPost", func(t *testing.T) {
		apiClient := &noCallAccountEmailCancelAPI{}
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		httpHelper.On("NotFound", mock.Anything, mock.Anything).Return().Once()

		req := handlertest.Request(http.MethodPost, "/account/email-cancel-pending",
			handlertest.WithAccessToken(),
			handlertest.WithSettings(settings),
			handlertest.WithForm(url.Values{"returnTo": {"/account/email-verification"}}))
		HandleEmailPendingCancelPost(httpHelper, newFlashTestStore(), apiClient, &signInRecorder{}, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

		httpHelper.AssertExpectations(t)
		assert.Zero(t, apiClient.calls, "must not call Account API when EmailCollection is none")
	})

	t.Run("HandleEmailVerificationGet", func(t *testing.T) {
		apiClient := &emailVerificationStubAPI{
			profile: &api.UserResponse{ID: 11, Username: "alice"},
		}
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		httpHelper.On("NotFound", mock.Anything, mock.Anything).Return().Once()

		req := handlertest.Request(http.MethodGet, "/account/email-verification",
			handlertest.WithAccessToken(), handlertest.WithSettings(settings))
		HandleEmailVerificationGet(httpHelper, newFlashTestStore(), apiClient).ServeHTTP(httptest.NewRecorder(), req)

		httpHelper.AssertExpectations(t)
		httpHelper.AssertNotCalled(t, "RenderTemplate", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})
}
