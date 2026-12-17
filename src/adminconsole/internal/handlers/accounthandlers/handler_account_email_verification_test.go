package accounthandlers

import (
	"context"
	"encoding/json"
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

// A refused code is drawn on the verification form with its sentence and the code as typed,
// whatever refused it: the code itself, email switched off since the page was drawn, or too many
// attempts, which is the user's to wait out (RFC 6585 section 4), answered the 500 page until
// #562 decision 7, and is drawn with the console's rate-limit sentence (#559 decision 10). The page is told whether email is on, so it can draw the form or not; the
// sentence is drawn either way (the template's half is in renderintegration).
func TestHandleEmailVerificationPost_ARefusalIsDrawnWithItsSentence(t *testing.T) {
	testCases := []struct {
		name        string
		smtpEnabled bool
		refusal     *apiclient.APIError
		// want is the sentence drawn, the API's own when empty.
		want string
	}{
		{
			name:        "a code the API calls expired",
			smtpEnabled: true,
			refusal:     &apiclient.APIError{Code: "INVALID_OR_EXPIRED_VERIFICATION_CODE", Message: "That code isn't right, or it has expired. Send a new one if you need to.", StatusCode: http.StatusBadRequest},
		},
		{
			name:        "email switched off since the page was drawn",
			smtpEnabled: false,
			refusal:     &apiclient.APIError{Code: "SMTP_NOT_ENABLED", Message: "SMTP is not enabled", StatusCode: http.StatusBadRequest},
		},
		{
			name:        "too many attempts",
			smtpEnabled: true,
			refusal:     &apiclient.APIError{Code: "TOO_MANY_REQUESTS", Message: "Too many requests. Please wait and try again later.", StatusCode: http.StatusTooManyRequests},
			want:        "Too many requests have come from this browser, or for this account, in a short time. Please wait a few minutes and try again.",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/account_email_verification.html").Once()

			rec := httptest.NewRecorder()
			HandleEmailVerificationPost(httpHelper, newFlashTestStore(), verificationRefusingAPIClient{err: tc.refusal}, &signInRecorder{}, consoleBaseURL).
				ServeHTTP(rec, handlertest.Request(http.MethodPost, "/account/email-verification",
					handlertest.WithAccessToken(), handlertest.WithSettings(publicSettings(tc.smtpEnabled)),
					handlertest.WithForm(url.Values{"verificationCode": {"ABC123"}})))

			bind := handlertest.Bind(t, httpHelper)
			want := tc.want
			if want == "" {
				want = tc.refusal.Message
			}
			assert.Equal(t, want, bind["error"])
			assert.Equal(t, "ABC123", bind["verificationCode"], "the code as typed")
			assert.Equal(t, tc.smtpEnabled, bind["smtpEnabled"])
			assert.Empty(t, rec.Header().Get("Location"), "drawn again, not redirected")
		})
	}
}

type emailVerificationStubAPI struct {
	profile      *api.UserResponse
	profiles     []*api.UserResponse
	profileCalls int
	sendResp     *api.AccountEmailVerificationSendResponse
	sendErr      error
	verifyResp   *api.UserResponse
	verifyErr    error
}

func (c *emailVerificationStubAPI) GetAccountProfile(context.Context, string) (*api.UserResponse, error) {
	c.profileCalls++
	if len(c.profiles) > 0 {
		idx := c.profileCalls - 1
		if idx >= len(c.profiles) {
			idx = len(c.profiles) - 1
		}
		u := *c.profiles[idx]
		return &u, nil
	}
	u := *c.profile
	return &u, nil
}

func (c *emailVerificationStubAPI) SendAccountEmailVerification(context.Context, string) (*api.AccountEmailVerificationSendResponse, error) {
	if c.sendErr != nil {
		return nil, c.sendErr
	}
	if c.sendResp != nil {
		return c.sendResp, nil
	}
	panic("unexpected call to SendAccountEmailVerification")
}

func (c *emailVerificationStubAPI) VerifyAccountEmail(context.Context, string, *api.VerifyAccountEmailRequest) (*api.UserResponse, error) {
	if c.verifyErr != nil {
		return nil, c.verifyErr
	}
	if c.verifyResp != nil {
		u := *c.verifyResp
		return &u, nil
	}
	u := *c.profile
	if u.PendingEmail != "" {
		u.Email = u.PendingEmail
		u.PendingEmail = ""
	}
	u.EmailVerified = true
	return &u, nil
}

func TestHandleEmailVerificationGet_BindsPendingEmail(t *testing.T) {
	apiClient := &emailVerificationStubAPI{
		profile: &api.UserResponse{ID: 11, Email: "old@example.com", EmailVerified: true, PendingEmail: "new@example.com"},
	}
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/account_email_verification.html").Once()

	req := handlertest.Request(http.MethodGet, "/account/email-verification",
		handlertest.WithAccessToken(), handlertest.WithSettings(publicSettings(true)))

	HandleEmailVerificationGet(httpHelper, newFlashTestStore(), apiClient).ServeHTTP(httptest.NewRecorder(), req)

	bind := handlertest.Bind(t, httpHelper)
	assert.Equal(t, "old@example.com", bind["email"])
	assert.Equal(t, true, bind["emailVerified"])
	assert.Equal(t, "new@example.com", bind["pendingEmail"])
}

func TestHandleEmailVerificationPost_PendingChangeKeepsCodeFieldErrorWhenCurrentEmailIsVerified(t *testing.T) {
	apiClient := &emailVerificationStubAPI{
		profile: &api.UserResponse{ID: 11, Email: "old@example.com", EmailVerified: true, PendingEmail: "new@example.com"},
		verifyErr: &apiclient.APIError{
			StatusCode: http.StatusBadRequest,
			Code:       "INVALID_OR_EXPIRED_VERIFICATION_CODE",
			Message:    "That code isn't right, or it has expired. Send a new one if you need to.",
		},
	}
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/account_email_verification.html").Once()

	req := handlertest.Request(http.MethodPost, "/account/email-verification",
		handlertest.WithAccessToken(), handlertest.WithSettings(publicSettings(true)),
		handlertest.WithForm(url.Values{"verificationCode": {"WRONG123"}}))

	HandleEmailVerificationPost(httpHelper, newFlashTestStore(), apiClient, &signInRecorder{}, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

	bind := handlertest.Bind(t, httpHelper)
	assert.Equal(t, "verificationCode", bind["errorField"], "the code form is drawn for a pending change even when current email is verified")
	assert.Equal(t, "new@example.com", bind["pendingEmail"])
	assert.Equal(t, "WRONG123", bind["verificationCode"])
}

func TestHandleEmailVerificationPost_EmailAlreadyExistsClearsPendingEmailAndCode(t *testing.T) {
	apiClient := &emailVerificationStubAPI{
		profiles: []*api.UserResponse{
			{ID: 11, Email: "old@example.com", EmailVerified: true, PendingEmail: "taken@example.com"},
			{ID: 11, Email: "old@example.com", EmailVerified: true, PendingEmail: ""},
		},
		verifyErr: &apiclient.APIError{
			StatusCode: http.StatusConflict,
			Code:       "EMAIL_ALREADY_EXISTS",
			Message:    "Apologies, but this email address is already registered.",
		},
	}
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/account_email_verification.html").Once()

	req := handlertest.Request(http.MethodPost, "/account/email-verification",
		handlertest.WithAccessToken(), handlertest.WithSettings(publicSettings(true)),
		handlertest.WithForm(url.Values{"verificationCode": {"GOOD1234"}}))

	HandleEmailVerificationPost(httpHelper, newFlashTestStore(), apiClient, &signInRecorder{}, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

	bind := handlertest.Bind(t, httpHelper)
	assert.Equal(t, "Apologies, but this email address is already registered.", bind["error"])
	assert.Empty(t, bind["errorField"])
	assert.Empty(t, bind["pendingEmail"], "a confirmation refused as taken drops the pending change")
	assert.Empty(t, bind["verificationCode"], "the code for the dropped change is cleared")
}

func TestHandleEmailVerificationPost_EmailAlreadyExistsPreservesReplacementFromFreshProfile(t *testing.T) {
	apiClient := &emailVerificationStubAPI{
		profiles: []*api.UserResponse{
			{ID: 11, Email: "old@example.com", EmailVerified: true, PendingEmail: "taken@example.com"},
			{ID: 11, Email: "old@example.com", EmailVerified: true, PendingEmail: "replacement@example.com"},
		},
		verifyErr: &apiclient.APIError{
			StatusCode: http.StatusConflict,
			Code:       "EMAIL_ALREADY_EXISTS",
			Message:    "Apologies, but this email address is already registered.",
		},
	}
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/account_email_verification.html").Once()

	req := handlertest.Request(http.MethodPost, "/account/email-verification",
		handlertest.WithAccessToken(), handlertest.WithSettings(publicSettings(true)),
		handlertest.WithForm(url.Values{"verificationCode": {"GOOD1234"}}))

	HandleEmailVerificationPost(httpHelper, newFlashTestStore(), apiClient, &signInRecorder{}, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

	bind := handlertest.Bind(t, httpHelper)
	assert.Equal(t, "Apologies, but this email address is already registered.", bind["error"])
	assert.Empty(t, bind["errorField"])
	assert.Equal(t, "replacement@example.com", bind["pendingEmail"], "a replacement pending change preserved by the API must stay shown")
	assert.Empty(t, bind["verificationCode"], "the submitted code for the rejected change is cleared")
	assert.Equal(t, 2, apiClient.profileCalls, "must re-read the profile after EMAIL_ALREADY_EXISTS")
}

func TestHandleEmailVerificationPost_CancelledPendingChangeReturning200DoesNotFlashChanged(t *testing.T) {
	apiClient := &emailVerificationStubAPI{
		profile:    &api.UserResponse{ID: 11, Email: "old@example.com", EmailVerified: true, PendingEmail: "new@example.com"},
		verifyResp: &api.UserResponse{ID: 11, Email: "old@example.com", EmailVerified: true, PendingEmail: ""},
	}
	store := newFlashTestStore()
	jar := seedAccountSession(t, store, nil)
	req := jar.send(handlertest.Request(http.MethodPost, "/account/email-verification",
		handlertest.WithAccessToken(), handlertest.WithSettings(publicSettings(true)),
		handlertest.WithForm(url.Values{"verificationCode": {"GOOD1234"}})))
	rr := httptest.NewRecorder()

	HandleEmailVerificationPost(handlersmocks.NewHTTPHelper(t), store, apiClient, &signInRecorder{}, consoleBaseURL).ServeHTTP(rr, req)
	jar.keep(rr)

	require.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, consoleBaseURL+"/account/email-verification", rr.Header().Get("Location"))

	sess := readAccountSession(t, store, jar)
	_, emailChanged := sess.TakeFlash("/account/email-verification", "emailChanged")
	_, savedSuccessfully := sess.TakeFlash("/account/email-verification", "savedSuccessfully")
	assert.False(t, emailChanged, "a cancelled pending change returning 200 with the original address must not flash emailChanged")
	assert.False(t, savedSuccessfully, "an already-verified account whose pending change was cancelled must not flash savedSuccessfully")
}

func TestHandleEmailVerificationPost_ConfirmingPendingChangeSetsEmailChangedFlash(t *testing.T) {
	apiClient := &emailVerificationStubAPI{
		profile: &api.UserResponse{ID: 11, Email: "old@example.com", EmailVerified: true, PendingEmail: "new@example.com"},
	}
	store := newFlashTestStore()
	jar := seedAccountSession(t, store, nil)
	req := jar.send(handlertest.Request(http.MethodPost, "/account/email-verification",
		handlertest.WithAccessToken(), handlertest.WithSettings(publicSettings(true)),
		handlertest.WithForm(url.Values{"verificationCode": {"GOOD1234"}})))
	rr := httptest.NewRecorder()

	HandleEmailVerificationPost(handlersmocks.NewHTTPHelper(t), store, apiClient, &signInRecorder{}, consoleBaseURL).ServeHTTP(rr, req)
	jar.keep(rr)

	require.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, consoleBaseURL+"/account/email-verification", rr.Header().Get("Location"))

	sess := readAccountSession(t, store, jar)
	_, emailChanged := sess.TakeFlash("/account/email-verification", "emailChanged")
	_, savedSuccessfully := sess.TakeFlash("/account/email-verification", "savedSuccessfully")
	assert.True(t, emailChanged, "confirming a pending change sets the emailChanged flash")
	assert.False(t, savedSuccessfully)
}

func TestHandleEmailSendVerificationPost_StepUpAnswers403JSONWithRedirectUrl(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	apiClient := &emailVerificationStubAPI{sendErr: stepUpRefusal}
	signIn := &signInRecorder{}
	req := handlertest.Request(http.MethodPost, "/account/email-send-verification",
		handlertest.WithJWTInfo(oauthclient.JWTInfo{
			TokenResponse: oauth.TokenResponse{AccessToken: handlertest.AccessToken},
			IDToken:       &oauth.JWTToken{Claims: jwt.MapClaims{"sub": "user-sub-send-1"}},
		}),
		handlertest.WithSettings(publicSettings(true)))
	rr := httptest.NewRecorder()

	HandleEmailSendVerificationPost(httpHelper, apiClient, signIn, consoleBaseURL).ServeHTTP(rr, req)

	assert.Equal(t, http.StatusForbidden, rr.Code)
	assert.Equal(t, "application/json", rr.Header().Get("Content-Type"))
	assert.Equal(t, "no-store", rr.Header().Get("Cache-Control"))
	assert.Equal(t, "no-cache", rr.Header().Get("Pragma"))

	var body map[string]any
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
	assert.Equal(t, map[string]any{
		"error":             "step_up_required",
		"error_description": "This action requires a recent sign-in. Verify your identity to continue.",
		"redirectUrl":       "https://auth.example.test/auth/authorize?from=the-helper",
	}, body)

	require.Equal(t, 1, signIn.calls)
	assert.Equal(t, consoleBaseURL+"/account/email-verification?signed_in_again=1", signIn.redirectBack)
	assert.Equal(t, oauthclient.SignInOptions{
		Prompt:          "login",
		ACRValues:       "urn:goiabada:level2_optional",
		ExpectedSubject: "user-sub-send-1",
	}, signIn.options)
	cookies := rr.Result().Cookies()
	require.Len(t, cookies, 1)
	assert.Equal(t, oauthclient.SignInHandshakeCookie, cookies[0].Name)
}

func TestHandleEmailSendVerificationPost_NonStepUp401StillAnswersSessionEnded(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	var answered error
	httpHelper.On("JSONError", mock.Anything, mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) { answered = args.Error(2) }).Return().Once()
	apiClient := &emailVerificationStubAPI{sendErr: &apiclient.APIError{
		Code: "invalid_token", Message: "Session terminated", StatusCode: http.StatusUnauthorized,
	}}
	signIn := &signInRecorder{}
	req := handlertest.Request(http.MethodPost, "/account/email-send-verification",
		handlertest.WithAccessToken())

	HandleEmailSendVerificationPost(httpHelper, apiClient, signIn, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

	assert.Zero(t, signIn.calls)
	var detail *oauth.ErrorDetail
	require.ErrorAs(t, answered, &detail)
	assert.Equal(t, http.StatusForbidden, detail.HTTPStatus())
	assert.Equal(t, "session_ended", detail.Code())
}

func TestHandleEmailVerificationPost_StepUpRedirectsToSignInWithoutFlashOrReRead(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.ExpectRender(httpHelper, "/layouts/no_menu_layout.html", "/verify.html").Once()
	handlertest.RefuseInternalServerError(t, httpHelper)
	apiClient := &emailVerificationStubAPI{
		profile:   &api.UserResponse{ID: 11, Email: "old@example.com", EmailVerified: true, PendingEmail: "new@example.com"},
		verifyErr: stepUpRefusal,
	}
	signIn := &signInRecorder{}
	store := newFlashTestStore()
	jar := seedAccountSession(t, store, nil)
	req := jar.send(handlertest.Request(http.MethodPost, "/account/email-verification",
		handlertest.WithJWTInfo(oauthclient.JWTInfo{
			TokenResponse: oauth.TokenResponse{AccessToken: handlertest.AccessToken},
			IDToken:       &oauth.JWTToken{Claims: jwt.MapClaims{"sub": "user-sub-verify-1"}},
		}),
		handlertest.WithSettings(publicSettings(true)),
		handlertest.WithForm(url.Values{"verificationCode": {"GOOD1234"}})))
	rr := httptest.NewRecorder()

	HandleEmailVerificationPost(httpHelper, store, apiClient, signIn, consoleBaseURL).ServeHTTP(rr, req)

	require.Equal(t, 1, signIn.calls)
	assert.Equal(t, 1, apiClient.profileCalls, "must not re-read profile after step-up refusal")
	assert.Equal(t, consoleBaseURL+"/account/email-verification?signed_in_again=1", signIn.redirectBack)
	assert.Equal(t, oauthclient.SignInOptions{
		Prompt:          "login",
		ACRValues:       "urn:goiabada:level2_optional",
		ExpectedSubject: "user-sub-verify-1",
	}, signIn.options)
	assert.Empty(t, rr.Header().Get("Location"))

	sess := readAccountSession(t, store, jar)
	_, emailChanged := sess.TakeFlash("/account/email-verification", "emailChanged")
	_, savedSuccessfully := sess.TakeFlash("/account/email-verification", "savedSuccessfully")
	assert.False(t, emailChanged)
	assert.False(t, savedSuccessfully)
}
