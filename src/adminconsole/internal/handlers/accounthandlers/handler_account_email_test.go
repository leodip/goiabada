package accounthandlers

import (
	"context"
	"fmt"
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

// The account email page asks for the current password, since the auth server refuses the change
// without it (#404). These cases own the console's half: the password is read from the form body
// only, it reaches the API in the request, and no re-render of the form carries it back.

const accountEmailFormPassword = "My-Current-P4ss"

// emailRecordingAPIClient records the email change the handler sent and answers it with refusal,
// or with success when refusal is nil.
type emailRecordingAPIClient struct {
	sent    []*api.UpdateAccountEmailRequest
	refusal error
}

func (*emailRecordingAPIClient) GetAccountProfile(context.Context, string) (*api.UserResponse, error) {
	return &api.UserResponse{ID: 11, Email: "old@example.com", EmailVerified: true}, nil
}

func (c *emailRecordingAPIClient) UpdateAccountEmail(_ context.Context, _ string,
	request *api.UpdateAccountEmailRequest) (*api.UserResponse, error) {
	c.sent = append(c.sent, request)
	if c.refusal != nil {
		return nil, c.refusal
	}
	return &api.UserResponse{ID: 11, Email: request.Email}, nil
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
		handlertest.WithAccessToken(), handlertest.WithForm(form))
	rr := httptest.NewRecorder()

	HandleEmailPost(handlersmocks.NewHTTPHelper(t), newFlashTestStore(), apiClient, consoleBaseURL).ServeHTTP(rr, req)

	require.Equal(t, http.StatusFound, rr.Code, "a successful change redirects")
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
		handlertest.WithAccessToken(), handlertest.WithForm(form))
	rr := httptest.NewRecorder()

	HandleEmailPost(handlersmocks.NewHTTPHelper(t), newFlashTestStore(), apiClient, consoleBaseURL).ServeHTTP(rr, req)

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
		handlertest.WithAccessToken(), handlertest.WithForm(form))

	HandleEmailPost(httpHelper, newFlashTestStore(), apiClient, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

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
		handlertest.WithAccessToken(), handlertest.WithForm(form))

	HandleEmailPost(httpHelper, newFlashTestStore(), apiClient, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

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
		handlertest.WithAccessToken(), handlertest.WithForm(form))

	HandleEmailPost(httpHelper, newFlashTestStore(), apiClient, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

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
		handlertest.WithAccessToken(), handlertest.WithForm(form))

	HandleEmailPost(httpHelper, newFlashTestStore(), apiClient, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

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
				handlertest.WithAccessToken(), handlertest.WithForm(form))
			rr := httptest.NewRecorder()

			HandleEmailPost(handlersmocks.NewHTTPHelper(t), newFlashTestStore(), apiClient, consoleBaseURL).ServeHTTP(rr, req)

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
			handlertest.WithAccessToken(), handlertest.WithForm(form))

		HandleEmailPost(httpHelper, newFlashTestStore(), apiClient, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

		assert.Empty(t, handlertest.Bind(t, httpHelper)["errorField"])
	})
}
