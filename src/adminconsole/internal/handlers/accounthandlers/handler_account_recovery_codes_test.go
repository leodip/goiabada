package accounthandlers

import (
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
	"github.com/leodip/goiabada/core/api"
)

func recoveryPostRequest(form url.Values) *http.Request {
	return handlertest.Request(http.MethodPost, recoveryCodesPath, handlertest.WithAccessToken(), handlertest.WithForm(form))
}

func TestHandleRecoveryCodesGet_StatusWithoutPlaintext(t *testing.T) {
	h := handlersmocks.NewHTTPHelper(t)
	handlertest.ExpectRender(h, "/layouts/menu_layout.html", "/account_recovery_codes.html").Once()
	client := newStubAPIClient(true)
	client.remaining = 7
	HandleRecoveryCodesGet(h, client).ServeHTTP(httptest.NewRecorder(), handlertest.Request(http.MethodGet, recoveryCodesPath, handlertest.WithAccessToken()))
	bind := handlertest.Bind(t, h)
	assert.Equal(t, &api.AccountRecoveryCodesResponse{Eligible: true, Total: 10, Remaining: 7}, bind["status"])
	assert.Empty(t, bind["recoveryCodes"])
}

func TestHandleRecoveryCodesPost_DeleteAndStaleDeleteReload(t *testing.T) {
	for _, refusal := range []error{nil, apiError("RECOVERY_CODES_NOT_FOUND")} {
		h := handlersmocks.NewHTTPHelper(t)
		client := newStubAPIClient(true)
		client.deleteErr = refusal
		rr := httptest.NewRecorder()
		HandleRecoveryCodesPost(h, client, nil, consoleBaseURL).ServeHTTP(rr, recoveryPostRequest(url.Values{"action": {"delete"}, "password": {" secret "}}))
		require.Equal(t, http.StatusSeeOther, rr.Code)
		assert.Equal(t, consoleBaseURL+recoveryCodesPath, rr.Header().Get("Location"))
		assert.Equal(t, &api.ChangeAccountRecoveryCodesRequest{Password: " secret "}, client.deleteReq)
		assert.Nil(t, client.newSetReq)
	}
}

func TestHandleRecoveryCodesPost_ANewSetOfRecoveryCodesIsShownOnce(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/account_recovery_codes.html").Once()

	client := newStubAPIClient(true)
	client.newSet = testRecoveryCodes

	rr := httptest.NewRecorder()
	HandleRecoveryCodesPost(httpHelper, client, &signInRecorder{}, consoleBaseURL).ServeHTTP(rr,
		recoveryPostRequest(url.Values{"action": {"generate"}, "password": {"P4ss!word"}}))

	assert.Empty(t, rr.Header().Get("Location"), "the page is the answer, not a redirect to one")
	require.NotNil(t, client.newSetReq)
	assert.JSONEq(t, `{"password":"P4ss!word"}`, mustJSON(t, client.newSetReq))
	assert.Nil(t, client.updateReq, "a new set leaves the authenticator as it is")
	bind := handlertest.Bind(t, httpHelper)
	assert.Equal(t, testRecoveryCodes, bind["recoveryCodes"], "the new set, in its order")

	assert.Equal(t, 10, bind["status"].(*api.AccountRecoveryCodesResponse).Remaining, "all ten of the new set are unused")
	assert.Empty(t, bind["recoveryCodesError"])
	assert.Empty(t, bind["deleteError"])
	assert.Zero(t, client.remainingGET, "the displayed codes are sufficient to render the page")
}

func TestHandleRecoveryCodesPost_WrongPasswordStaysOnTheSubmittedForm(t *testing.T) {
	for _, tc := range []struct{ action, field, other string }{
		{"generate", "recoveryCodesError", "deleteError"},
		{"delete", "deleteError", "recoveryCodesError"},
	} {
		t.Run(tc.action, func(t *testing.T) {
			h := handlersmocks.NewHTTPHelper(t)
			handlertest.ExpectRender(h, "/layouts/menu_layout.html", "/account_recovery_codes.html").Once()
			client := newStubAPIClient(true)
			client.remaining = 3
			refused := &apiclient.APIError{Code: "AUTHENTICATION_FAILED",
				Message: "That password isn't right. Try again.", StatusCode: http.StatusBadRequest}
			client.newSetErr, client.deleteErr = refused, refused
			HandleRecoveryCodesPost(h, client, &signInRecorder{}, consoleBaseURL).ServeHTTP(httptest.NewRecorder(),
				recoveryPostRequest(url.Values{"action": {tc.action}, "password": {"wrong"}}))
			bind := handlertest.Bind(t, h)
			assert.Equal(t, refused.Message, bind[tc.field])
			assert.Empty(t, bind[tc.other])
			assert.Equal(t, 3, bind["status"].(*api.AccountRecoveryCodesResponse).Remaining)
			assert.Empty(t, bind["recoveryCodes"])
		})
	}
}

// A rate limit on the new set is the console's own sentence, in the page's language.
func TestHandleRecoveryCodesPost_ANewSetRateLimitedIsShownOnItsForm(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/account_recovery_codes.html").Once()

	client := newStubAPIClient(true)
	client.newSetErr = &apiclient.APIError{Code: "TOO_MANY_REQUESTS",
		Message: "Too many requests. Please try again later.", StatusCode: http.StatusTooManyRequests}

	HandleRecoveryCodesPost(httpHelper, client, &signInRecorder{}, consoleBaseURL).ServeHTTP(httptest.NewRecorder(),
		recoveryPostRequest(url.Values{"action": {"generate"}, "password": {"wrong"}}))

	bind := handlertest.Bind(t, httpHelper)
	assert.Equal(t,
		"Too many requests have come from this browser, or for this account, in a short time. Please wait a few minutes and try again.",
		bind["recoveryCodesError"])
}

// A new-set form posted after two-factor authentication was turned off in another tab is stale: the
// page reloads and draws the account as it is now.
func TestHandleRecoveryCodesPost_ANewSetWithoutTwoFactorReloads(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)

	client := newStubAPIClient(false)
	rr := httptest.NewRecorder()
	HandleRecoveryCodesPost(httpHelper, client, &signInRecorder{}, consoleBaseURL).ServeHTTP(rr,
		recoveryPostRequest(url.Values{"action": {"generate"}, "password": {"P4ss!word"}}))

	assert.Equal(t, http.StatusSeeOther, rr.Code)
	assert.Equal(t, consoleBaseURL+recoveryCodesPath, rr.Header().Get("Location"))
	httpHelper.AssertNotCalled(t, "RenderTemplate",
		mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
}
