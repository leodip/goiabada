package render

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// These tests came here from the handlers package with the classifiers, unchanged, when the six
// child handler packages stopped reaching their parent for them (#440).
//
// They own what HandleAPIErrorJSON forwards, which is the only observable half of #251's admin
// console change. The modal itself is sendAjaxRequest in utils.js, unchanged, and no test in this
// repository drives a browser, so this is where "the administrator reads the API's sentence rather
// than a request id" is pinned. The distinction it tests is invisible at runtime unless you read the
// screen: both branches call JSONError, and only the argument differs.
//
// handlersmocks.HTTPHelper is the handlers package's mock. Its method set is a superset of
// ErrorWriter, so it satisfies it without a hand-written stub.

// captureJSONError registers JSONError and returns a pointer to the error it was handed.
func captureJSONError(httpHelper *handlersmocks.HTTPHelper) *error {
	var captured error
	httpHelper.On("JSONError", mock.Anything, mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) {
			captured, _ = args.Get(2).(error)
		}).Return().Once()
	return &captured
}

// TestHandleAPIErrorJSON_ForwardsConflict is #251's case. A 409 from the auth server API says
// another rotation won the race, which is a fact about the administrator's own request, so its code,
// description and status reach the browser instead of "An unexpected server error has occurred".
func TestHandleAPIErrorJSON_ForwardsConflict(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	captured := captureJSONError(httpHelper)

	HandleAPIErrorJSON(httpHelper, httptest.NewRecorder(),
		httptest.NewRequest(http.MethodPost, "/admin/settings/keys/rotate", nil),
		&apiclient.APIError{
			Code:       "ROTATION_IN_PROGRESS",
			Message:    "Another key rotation is in progress",
			StatusCode: http.StatusConflict,
		})

	var detail *oauth.ErrorDetail
	ok := errors.As(*captured, &detail)
	require.True(t, ok, "expected an *oauth.ErrorDetail, got %T", *captured)
	assert.Equal(t, "ROTATION_IN_PROGRESS", detail.Code())
	assert.Equal(t, "Another key rotation is in progress", detail.Description())
	assert.Equal(t, http.StatusConflict, detail.HTTPStatus())
}

// TestHandleAPIErrorJSON_ForwardsBadRequest pins the behaviour #122 established. It is here so that
// adding 409 to the condition cannot quietly replace 400 rather than join it.
func TestHandleAPIErrorJSON_ForwardsBadRequest(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	captured := captureJSONError(httpHelper)

	HandleAPIErrorJSON(httpHelper, httptest.NewRecorder(),
		httptest.NewRequest(http.MethodPost, "/admin/clients/1/redirect-uris", nil),
		&apiclient.APIError{
			Code:       "VALIDATION_ERROR",
			Message:    "Invalid redirect URI",
			StatusCode: http.StatusBadRequest,
		})

	var detail *oauth.ErrorDetail
	ok := errors.As(*captured, &detail)
	require.True(t, ok, "expected an *oauth.ErrorDetail, got %T", *captured)
	assert.Equal(t, "VALIDATION_ERROR", detail.Code())
	assert.Equal(t, "Invalid redirect URI", detail.Description())
	assert.Equal(t, http.StatusBadRequest, detail.HTTPStatus())
}

// TestHandleAPIErrorJSON_GenericBranchForOtherStatuses is the other side of the boundary. A 500 from
// the API is a server fault, so it keeps going to the log with a request id on screen rather than
// having its English text shown to an administrator who can do nothing with it.
func TestHandleAPIErrorJSON_GenericBranchForOtherStatuses(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	captured := captureJSONError(httpHelper)

	apiErr := &apiclient.APIError{
		Code:       "INTERNAL_ERROR",
		Message:    "Failed to rotate signing keys",
		StatusCode: http.StatusInternalServerError,
	}
	HandleAPIErrorJSON(httpHelper, httptest.NewRecorder(),
		httptest.NewRequest(http.MethodPost, "/admin/settings/keys/rotate", nil), apiErr)

	assert.Same(t, apiErr, *captured,
		"a status outside the forwarded set must reach JSONError unwrapped, for its generic branch")
}

// TestHandleAPIErrorJSON_ForwardsAWrappedAPIError is decision 6's regression guard at this helper.
// The three tests above hand it the *APIError itself, which is what the api client returns today, so
// they pass against a bare type assertion as well as against errors.As. This one does not: the
// moment anything between the api client and the handler adds context to the error, the assertion
// stops seeing the 409 and the administrator gets "An unexpected server error has occurred" for a
// race they could have retried (#279).
func TestHandleAPIErrorJSON_ForwardsAWrappedAPIError(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	captured := captureJSONError(httpHelper)

	HandleAPIErrorJSON(httpHelper, httptest.NewRecorder(),
		httptest.NewRequest(http.MethodPost, "/admin/settings/keys/rotate", nil),
		errs.Wrap(&apiclient.APIError{
			Code:       "ROTATION_IN_PROGRESS",
			Message:    "Another key rotation is in progress",
			StatusCode: http.StatusConflict,
		}, "unable to rotate the signing keys"))

	var detail *oauth.ErrorDetail
	ok := errors.As(*captured, &detail)
	require.True(t, ok, "expected an *oauth.ErrorDetail, got %T", *captured)
	assert.Equal(t, "ROTATION_IN_PROGRESS", detail.Code())
	assert.Equal(t, "Another key rotation is in progress", detail.Description())
	assert.Equal(t, http.StatusConflict, detail.HTTPStatus())
}

// TestHandleAPIErrorWithCallback_RendersAWrappedBadRequest is the same guard on the form path, which
// routes on the same type through its own assertion. A 400 here is the API telling the administrator
// what is wrong with the form they just submitted, so a wrap losing it replaces that sentence with a
// 500 page and discards the form.
func TestHandleAPIErrorWithCallback_RendersAWrappedBadRequest(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)

	rendered := ""
	HandleAPIErrorWithCallback(httpHelper, httptest.NewRecorder(),
		httptest.NewRequest(http.MethodPost, "/admin/clients/1/settings", nil),
		errs.Wrap(&apiclient.APIError{
			Code:       "VALIDATION_ERROR",
			Message:    "Invalid client identifier",
			StatusCode: http.StatusBadRequest,
		}, "unable to save the client"),
		func(message string) { rendered = message })

	assert.Equal(t, "Invalid client identifier", rendered)
}

// The 404 arm is the one decision 11 is actually about. The console's own `if resp == nil` guards
// were written for a (nil, nil) the api client never returns: every method funnels a non-2xx through
// parseAPIError, so an administrator following a link to a deleted client arrives here holding a 404
// *APIError, and before this arm existed the answer was a 500 page with a stack in the log.
//
// The table runs both HTML helpers over the same statuses, because the 404 has to join the form
// path's 400 rather than displace it, and everything else has to stay a 500 (#279 decision 11).
func TestHandleAPIError_RoutesOnStatus(t *testing.T) {
	testCases := []struct {
		name             string
		err              error
		wantNotFound     bool
		wantSessionEnded bool
	}{
		// #427 decision 17: the admin API refused the console's access token, so the administrator
		// is signed out and told why, rather than shown the 500 page.
		{
			name:             "an invalid_token 401 sends the browser to the session-ended route",
			err:              &apiclient.APIError{Code: "invalid_token", Message: "Session has been terminated", StatusCode: http.StatusUnauthorized},
			wantSessionEnded: true,
		},
		{
			name:             "a wrapped invalid_token 401 still sends the browser to the session-ended route",
			err:              errs.Wrap(&apiclient.APIError{Code: "invalid_token", Message: "Session has expired", StatusCode: http.StatusUnauthorized}, "unable to load the client"),
			wantSessionEnded: true,
		},
		{
			name:         "a 404 is answered with the 404 page",
			err:          &apiclient.APIError{Code: "NOT_FOUND", Message: "Client not found", StatusCode: http.StatusNotFound},
			wantNotFound: true,
		},
		{
			name:         "a wrapped 404 is still answered with the 404 page",
			err:          errs.Wrap(&apiclient.APIError{Code: "NOT_FOUND", Message: "Client not found", StatusCode: http.StatusNotFound}, "unable to load the client"),
			wantNotFound: true,
		},
		{
			name: "a 500 from the API stays a 500",
			err:  &apiclient.APIError{Code: "INTERNAL_SERVER_ERROR", Message: "the database is on fire", StatusCode: http.StatusInternalServerError},
		},
		{
			name: "a 403 from the API stays a 500",
			err:  &apiclient.APIError{Code: "FORBIDDEN", Message: "insufficient permissions", StatusCode: http.StatusForbidden},
		},
		{
			name: "a 400 from the API stays a 500 on this helper, which has no form to re-render",
			err:  &apiclient.APIError{Code: "VALIDATION_ERROR", Message: "Invalid client identifier", StatusCode: http.StatusBadRequest},
		},
		{
			name: "a 409 from the API stays a 500 on this helper, for the same reason",
			err:  &apiclient.APIError{Code: "EMAIL_ALREADY_EXISTS", Message: "This email address is already registered", StatusCode: http.StatusConflict},
		},
		// #559 decision 10 answers a 429 the way each path answers a 400, and this one has no form
		// to redraw: no page reaches it with a call the limiter counts.
		{
			name: "a 429 from the API stays a 500 on this helper, as a 400 does",
			err:  &apiclient.APIError{Code: "TOO_MANY_REQUESTS", Message: "Too many requests", StatusCode: http.StatusTooManyRequests},
		},
		{
			name: "a transport error stays a 500",
			err:  errs.New("connection refused"),
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			switch {
			case testCase.wantSessionEnded:
				// No expectation: the mock fails on any page writer.
			case testCase.wantNotFound:
				httpHelper.On("NotFound", mock.Anything, mock.Anything).Return().Once()
			default:
				httpHelper.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).Return().Once()
			}

			w := httptest.NewRecorder()
			HandleAPIError(httpHelper, w,
				httptest.NewRequest(http.MethodGet, "/admin/clients/42/settings", nil), testCase.err)

			httpHelper.AssertExpectations(t)
			assertSessionEndedRedirect(t, w, testCase.wantSessionEnded)
		})
	}
}

// assertSessionEndedRedirect asserts that w is the redirect to the session-ended route exactly when
// want says it should be.
func assertSessionEndedRedirect(t *testing.T, w *httptest.ResponseRecorder, want bool) {
	t.Helper()
	loc := w.Header().Get("Location")
	if want {
		assert.Equal(t, http.StatusFound, w.Code)
		assert.Equal(t, "/auth/session-ended?return_to=%2Fadmin%2Fclients%2F42%2Fsettings", loc)
		return
	}
	assert.NotContains(t, loc, "/auth/session-ended",
		"only a 401 that IsSessionEnded reports signs the administrator out")
}

// The form path's own table. A 400 still re-renders the form with the API's sentence, which is what
// #122 established; a 404 means the thing the form edits is gone, so there is no form to re-render.
func TestHandleAPIErrorWithCallback_RoutesOnStatus(t *testing.T) {
	testCases := []struct {
		name             string
		err              error
		wantNotFound     bool
		wantSessionEnded bool
		wantRendered     string
	}{
		// No resubmission can succeed with a token the admin API refused, so an invalid_token 401
		// never reaches the form (#427 decision 17).
		{
			name:             "an invalid_token 401 sends the browser to the session-ended route and never reaches the form",
			err:              &apiclient.APIError{Code: "invalid_token", Message: "Session has been terminated", StatusCode: http.StatusUnauthorized},
			wantSessionEnded: true,
		},
		{
			name:             "a wrapped invalid_token 401 still sends the browser to the session-ended route",
			err:              errs.Wrap(&apiclient.APIError{Code: "invalid_token", Message: "Session has expired", StatusCode: http.StatusUnauthorized}, "unable to save the client"),
			wantSessionEnded: true,
		},
		{
			name:         "a 404 is answered with the 404 page and never reaches the form",
			err:          &apiclient.APIError{Code: "NOT_FOUND", Message: "Client not found", StatusCode: http.StatusNotFound},
			wantNotFound: true,
		},
		{
			name:         "a 400 still re-renders the form with the API's sentence",
			err:          &apiclient.APIError{Code: "VALIDATION_ERROR", Message: "Invalid client identifier", StatusCode: http.StatusBadRequest},
			wantRendered: "Invalid client identifier",
		},
		// A conflict is the administrator's to resolve and resubmit, RFC 9110 section 15.5.10: an
		// email address another account took between the form's check and its write. It answered
		// the 500 page before #425, discarding the form.
		{
			name:         "a 409 re-renders the form with the API's sentence",
			err:          &apiclient.APIError{Code: "EMAIL_ALREADY_EXISTS", Message: "This email address is already registered", StatusCode: http.StatusConflict},
			wantRendered: "This email address is already registered",
		},
		{
			name:         "a wrapped 409 still re-renders the form",
			err:          errs.Wrap(&apiclient.APIError{Code: "EMAIL_ALREADY_EXISTS", Message: "This email address is already registered", StatusCode: http.StatusConflict}, "unable to update the email"),
			wantRendered: "This email address is already registered",
		},
		{
			name: "a 500 from the API stays a 500",
			err:  &apiclient.APIError{Code: "INTERNAL_SERVER_ERROR", Message: "the database is on fire", StatusCode: http.StatusInternalServerError},
		},
		{
			name: "a 403 from the API stays a 500",
			err:  &apiclient.APIError{Code: "FORBIDDEN", Message: "insufficient permissions", StatusCode: http.StatusForbidden},
		},
		{
			name: "a transport error stays a 500",
			err:  errs.New("connection refused"),
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			switch {
			case testCase.wantSessionEnded:
				// No expectation: the mock fails on any page writer.
			case testCase.wantNotFound:
				httpHelper.On("NotFound", mock.Anything, mock.Anything).Return().Once()
			case testCase.wantRendered == "":
				httpHelper.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).Return().Once()
			}

			rendered := ""
			w := httptest.NewRecorder()
			HandleAPIErrorWithCallback(httpHelper, w,
				httptest.NewRequest(http.MethodPost, "/admin/clients/42/settings", nil), testCase.err,
				func(message string) { rendered = message })

			assert.Equal(t, testCase.wantRendered, rendered)
			httpHelper.AssertExpectations(t)
			assertSessionEndedRedirect(t, w, testCase.wantSessionEnded)
		})
	}
}

// TestHandleAPIErrorJSON_AnswersNotFound is decision 11's AJAX half. Until it existed, an
// administrator clicking a row another administrator had just deleted was told the server had
// broken: a 404 from the API fell past the forwarded set into the generic arm, so it answered 500
// with a stack and a request id. It answers the console's own 404 sentence rather than forwarding
// the API's, which is what the page beside it shows.
func TestHandleAPIErrorJSON_AnswersNotFound(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	captured := captureJSONError(httpHelper)

	HandleAPIErrorJSON(httpHelper, httptest.NewRecorder(),
		httptest.NewRequest(http.MethodPost, "/admin/users/42/attributes/7/remove", nil),
		&apiclient.APIError{
			Code:       "NOT_FOUND",
			Message:    "User not found",
			StatusCode: http.StatusNotFound,
		})

	var detail *oauth.ErrorDetail
	ok := errors.As(*captured, &detail)
	require.True(t, ok, "expected an *oauth.ErrorDetail, got %T", *captured)
	assert.Equal(t, http.StatusNotFound, detail.HTTPStatus())
	assert.Equal(t, "not_found", detail.Code())
	assert.NotContains(t, detail.Description(), "User not found",
		"the API's own sentence is not forwarded; the console shows the sentence its 404 page shows")
}

// #427 decisions 17 and 18, the AJAX half. An admin API 401 that ends the session is answered
// 403, since the console has no WWW-Authenticate challenge a 401 would owe, with the code the
// browser's three fetch sites follow to the session-ended route and the console's own sentence in
// the request's locale. The API's sentence is not forwarded: it names which of the auth server's
// checks refused the token.
func TestHandleAPIErrorJSON_AnswersA401AsTheSessionEnded(t *testing.T) {
	testCases := []struct {
		name     string
		err      error
		locale   string
		wantText string
	}{
		{
			name:     "a 401, in English",
			err:      &apiclient.APIError{Code: "invalid_token", Message: "Session has been terminated", StatusCode: http.StatusUnauthorized},
			locale:   "en",
			wantText: "Your sign-in has ended. Sign in again.",
		},
		{
			name:     "a wrapped 401, in the request's locale",
			err:      errs.Wrap(&apiclient.APIError{Code: "invalid_token", Message: "Session has expired", StatusCode: http.StatusUnauthorized}, "unable to upload the picture"),
			locale:   "pt-BR",
			wantText: "Seu acesso terminou. Entre novamente.",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			captured := captureJSONError(httpHelper)

			req := httptest.NewRequest(http.MethodPost, "/account/picture", nil)
			req = req.WithContext(i18n.WithLocale(req.Context(), true, testCase.locale))
			HandleAPIErrorJSON(httpHelper, httptest.NewRecorder(), req, testCase.err)

			var detail *oauth.ErrorDetail
			ok := errors.As(*captured, &detail)
			require.True(t, ok, "expected an *oauth.ErrorDetail, got %T", *captured)
			assert.Equal(t, http.StatusForbidden, detail.HTTPStatus())
			assert.Equal(t, "session_ended", detail.Code())
			assert.Equal(t, testCase.wantText, detail.Description())
		})
	}
}

// The browser signs the administrator out on the code alone, so no other status may carry it: a 403
// from the API is a missing permission, and signing out over it would lose the page for nothing.
func TestHandleAPIErrorJSON_NoOtherStatusCarriesTheSessionEndedCode(t *testing.T) {
	for _, status := range []int{
		http.StatusBadRequest, http.StatusForbidden, http.StatusNotFound, http.StatusConflict,
		http.StatusInternalServerError, http.StatusBadGateway,
	} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			captured := captureJSONError(httpHelper)

			HandleAPIErrorJSON(httpHelper, httptest.NewRecorder(),
				httptest.NewRequest(http.MethodPost, "/account/picture", nil),
				&apiclient.APIError{Code: "SOME_CODE", Message: "a sentence", StatusCode: status})

			var detail *oauth.ErrorDetail
			if errors.As(*captured, &detail) {
				assert.NotEqual(t, "session_ended", detail.Code())
			}
		})
	}
}

// IsSessionEnded is what the pages reading something optional ask before carrying on without it, so
// it is held on its own as well as through the three helpers: the admin API's 401 that ends the
// session, found through any wrapping, and nothing else, not even the step-up 401 (#427 decision
// 17, final review round 2).
func TestIsSessionEnded(t *testing.T) {
	testCases := []struct {
		name string
		err  error
		want bool
	}{
		{"the admin API's 401", &apiclient.APIError{Code: "invalid_token", StatusCode: http.StatusUnauthorized}, true},
		{"the same 401 wrapped", errs.Wrap(&apiclient.APIError{Code: "invalid_token", StatusCode: http.StatusUnauthorized}, "unable to read the logo"), true},
		{"the step-up 401", stepUpRefusal, false},
		{"the step-up 401 wrapped", errs.Wrap(stepUpRefusal, "unable to download the data"), false},
		{"a 403", &apiclient.APIError{Code: "FORBIDDEN", StatusCode: http.StatusForbidden}, false},
		{"a 400", &apiclient.APIError{Code: "VALIDATION_ERROR", StatusCode: http.StatusBadRequest}, false},
		{"a 500", &apiclient.APIError{Code: "INTERNAL_ERROR", StatusCode: http.StatusInternalServerError}, false},
		{"an error that is not the API's", errs.New("the auth server is unreachable"), false},
		{"no error", nil, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, IsSessionEnded(tc.err))
		})
	}
}

// stepUpRefusal is the auth server's RFC 9470 refusal, from RequireRecentAuthentication, as the
// console's client parses it.
var stepUpRefusal = &apiclient.APIError{Code: "INSUFFICIENT_USER_AUTHENTICATION",
	Message:    "The download needs a sign-in within the last 300 seconds at urn:goiabada:level2_optional.",
	StatusCode: http.StatusUnauthorized}

// IsStepUpRequired is the step-up refusal, found through any wrapping: the 401 with its code, which
// RFC 9470 section 3 answers with 401 alone, and nothing else (#782).
func TestIsStepUpRequired(t *testing.T) {
	testCases := []struct {
		name string
		err  error
		want bool
	}{
		{"the step-up 401", stepUpRefusal, true},
		{"the same 401 wrapped", errs.Wrap(stepUpRefusal, "unable to download the data"), true},
		{"any other 401", &apiclient.APIError{Code: "invalid_token", StatusCode: http.StatusUnauthorized}, false},
		{"lowercase code on 401", &apiclient.APIError{Code: "insufficient_user_authentication", StatusCode: http.StatusUnauthorized}, false},
		{"empty code on 401", &apiclient.APIError{Code: "", StatusCode: http.StatusUnauthorized}, false},
		{"the code on a 403", &apiclient.APIError{Code: "INSUFFICIENT_USER_AUTHENTICATION", StatusCode: http.StatusForbidden}, false},
		{"an error that is not the API's", errs.New("the auth server is unreachable"), false},
		{"no error", nil, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, IsStepUpRequired(tc.err))
		})
	}
}

func TestClassifiers_ReportFailureToClearRefusedTokens(t *testing.T) {
	fault := errs.New("session store unavailable")
	ctx := reqctx.WithClearRefusedTokens(t.Context(), func() error { return fault })
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/admin/clients", nil)
	refusal := &apiclient.APIError{StatusCode: http.StatusUnauthorized, Code: "invalid_token"}

	t.Run("page", func(t *testing.T) {
		helper := handlersmocks.NewHTTPHelper(t)
		helper.On("InternalServerError", mock.Anything, req, fault).Return().Once()
		w := httptest.NewRecorder()
		HandleAPIError(helper, w, req, refusal)
		assert.Empty(t, w.Header().Get("Location"))
	})
	t.Run("script", func(t *testing.T) {
		helper := handlersmocks.NewHTTPHelper(t)
		answered := captureJSONError(helper)
		HandleAPIErrorJSON(helper, httptest.NewRecorder(), req, refusal)
		assert.ErrorIs(t, *answered, fault)
	})
}

// A step-up refusal reaches a classifier only from a page that did not answer it first, and the
// session behind it is still good: each classifier answers it with the 500 writer, naming what the
// page should have checked, and none sends the browser to the session-ended route or redraws the
// form (#782).
func TestClassifiers_AnswerAnUnhandledStepUpRefusalWithThe500Writer(t *testing.T) {
	assertNamesTheFix := func(t *testing.T, answered error) {
		t.Helper()
		require.Error(t, answered)
		var apiErr *apiclient.APIError
		require.ErrorAs(t, answered, &apiErr, "the refusal is kept as the cause")
		assert.Contains(t, answered.Error(), "render.IsStepUpRequired")
	}

	for name, err := range map[string]error{
		"the refusal":         stepUpRefusal,
		"the refusal wrapped": errs.Wrap(stepUpRefusal, "unable to download the data"),
	} {
		t.Run(name+"/HandleAPIError", func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			var answered error
			httpHelper.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).
				Run(func(args mock.Arguments) { answered = args.Error(2) }).Return().Once()
			w := httptest.NewRecorder()

			HandleAPIError(httpHelper, w, httptest.NewRequest(http.MethodPost, "/account/data", nil), err)

			assertNamesTheFix(t, answered)
			assert.Empty(t, w.Header().Get("Location"))
		})

		t.Run(name+"/HandleAPIErrorWithCallback", func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			var answered error
			httpHelper.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).
				Run(func(args mock.Arguments) { answered = args.Error(2) }).Return().Once()
			w := httptest.NewRecorder()

			HandleAPIErrorWithCallback(httpHelper, w, httptest.NewRequest(http.MethodPost, "/account/data", nil), err,
				func(message string) { t.Errorf("the form was redrawn with %q", message) })

			assertNamesTheFix(t, answered)
			assert.Empty(t, w.Header().Get("Location"))
		})

		t.Run(name+"/HandleAPIErrorJSON", func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			captured := captureJSONError(httpHelper)

			HandleAPIErrorJSON(httpHelper, httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/account/data", nil), err)

			assertNamesTheFix(t, *captured)
			var detail *oauth.ErrorDetail
			assert.NotErrorAs(t, *captured, &detail,
				"an *oauth.ErrorDetail is forwarded with its own status and code, where this takes JSONError's 500 branch")
		})
	}
}

// The console's three JSON refusals reach its modal dialog in the language the page is rendered in,
// beside the API refusals the same dialog shows: English with no language on the request, word for
// word what they said before, and Portuguese under pt-BR. Their codes and statuses do not change
// (#559 decision 7).
func TestJSONRefusals_AreInThePagesLanguage(t *testing.T) {
	testCases := []struct {
		name       string
		write      func(ErrorWriter, http.ResponseWriter, *http.Request)
		code       string
		status     int
		english    string
		portuguese string
	}{
		{
			name:       "JSONNotFound",
			write:      JSONNotFound,
			code:       "not_found",
			status:     http.StatusNotFound,
			english:    "Sorry, the item you are looking for could not be found. It may have been deleted, or the address may be incorrect.",
			portuguese: "Desculpe, não foi possível encontrar o item solicitado. Ele pode ter sido excluído, ou o endereço pode estar incorreto.",
		},
		{
			name:       "JSONConflict",
			write:      JSONConflict,
			code:       "concurrent_update",
			status:     http.StatusConflict,
			english:    "This item was changed after the page was loaded. Reload the page and try again.",
			portuguese: "Este item foi alterado depois que a página foi carregada. Recarregue a página e tente novamente.",
		},
		{
			name:       "JSONBadRequestBody",
			write:      JSONBadRequestBody,
			code:       "invalid_request_body",
			status:     http.StatusBadRequest,
			english:    "The request body is not valid JSON, or is missing information this endpoint requires.",
			portuguese: "O corpo da requisição não é um JSON válido, ou não contém informações que este endpoint exige.",
		},
	}

	for _, testCase := range testCases {
		for _, language := range []struct{ name, tag, want string }{
			{"with no language", "", testCase.english},
			{"in pt-BR", "pt-BR", testCase.portuguese},
		} {
			t.Run(testCase.name+" "+language.name, func(t *testing.T) {
				httpHelper := handlersmocks.NewHTTPHelper(t)
				captured := captureJSONError(httpHelper)

				req := httptest.NewRequest(http.MethodPost, "/admin/users/42/attributes/7/remove", nil)
				if language.tag != "" {
					req = req.WithContext(i18n.WithLocale(req.Context(), true, language.tag))
				}
				testCase.write(httpHelper, httptest.NewRecorder(), req)

				var detail *oauth.ErrorDetail
				require.ErrorAs(t, *captured, &detail, "expected an *oauth.ErrorDetail, got %T", *captured)
				assert.Equal(t, testCase.status, detail.HTTPStatus())
				assert.Equal(t, testCase.code, detail.Code())
				assert.Equal(t, language.want, detail.Description())
			})
		}
	}
}

// The auth server allows five wrong passwords per user per 15 minutes on the account API's
// password, email and two-factor authentication changes, and limits the email verification code
// the same way, and answers the next 429 TOO_MANY_REQUESTS. Five mistyped passwords is ordinary
// use, so the form and AJAX paths answer a 429 as they answer a 400: the form redrawn, or the
// dialog opened, with the console's own rate-limit sentence in the page's language, never the
// API's English one (#559 decision 10). It answered the 500 page before, blaming the server for
// the limit doing its job.
const (
	rateLimitedEnglish    = "Too many requests have come from this browser, or for this account, in a short time. Please wait a few minutes and try again."
	rateLimitedPortuguese = "Chegaram muitas solicitações deste navegador, ou para esta conta, em pouco tempo. Aguarde alguns minutos e tente novamente."
)

func rateLimitedAPIError() error {
	return errs.Wrap(&apiclient.APIError{
		Code:       "TOO_MANY_REQUESTS",
		Message:    "Too many requests. Please try again later.",
		StatusCode: http.StatusTooManyRequests,
	}, "unable to change the password")
}

func TestHandleAPIErrorWithCallback_AnswersA429WithTheConsolesSentence(t *testing.T) {
	for _, language := range []struct{ name, tag, want string }{
		{"with no language", "", rateLimitedEnglish},
		{"in pt-BR", "pt-BR", rateLimitedPortuguese},
	} {
		t.Run(language.name, func(t *testing.T) {
			// No expectation: the mock fails on any page writer.
			httpHelper := handlersmocks.NewHTTPHelper(t)

			req := httptest.NewRequest(http.MethodPost, "/account/change-password", nil)
			if language.tag != "" {
				req = req.WithContext(i18n.WithLocale(req.Context(), true, language.tag))
			}
			rendered := ""
			w := httptest.NewRecorder()
			HandleAPIErrorWithCallback(httpHelper, w, req, rateLimitedAPIError(),
				func(message string) { rendered = message })

			assert.Equal(t, language.want, rendered)
			assertSessionEndedRedirect(t, w, false)
		})
	}
}

func TestHandleAPIErrorJSON_AnswersA429WithTheConsolesSentence(t *testing.T) {
	for _, language := range []struct{ name, tag, want string }{
		{"with no language", "", rateLimitedEnglish},
		{"in pt-BR", "pt-BR", rateLimitedPortuguese},
	} {
		t.Run(language.name, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			captured := captureJSONError(httpHelper)

			req := httptest.NewRequest(http.MethodPost, "/account/email-verification/send", nil)
			if language.tag != "" {
				req = req.WithContext(i18n.WithLocale(req.Context(), true, language.tag))
			}
			HandleAPIErrorJSON(httpHelper, httptest.NewRecorder(), req, rateLimitedAPIError())

			// The status is what keeps JSONError silent and the dialog's title "Error" rather than
			// "Server error": a detail with no status is answered 500, with a stack in the log.
			var detail *oauth.ErrorDetail
			require.ErrorAs(t, *captured, &detail, "expected an *oauth.ErrorDetail, got %T", *captured)
			assert.Equal(t, http.StatusTooManyRequests, detail.HTTPStatus())
			assert.Equal(t, "too_many_requests", detail.Code())
			assert.Equal(t, language.want, detail.Description())
		})
	}
}

// #1127 decision 18: the classifiers recognize the Admin API's two 403 refusals a partial
// administrator can meet (INSUFFICIENT_SCOPE and MANAGE_SCOPE_REQUIRED), leaving every other 403
// as a 500. A page redirects to /unauthorized carrying the bounded console path; a form redraws
// with the console's localized refusal sentence; a script gets a 403 JSON refusal.
func TestClassifiers_HandleAdminAPIAccessRefusals(t *testing.T) {
	const (
		insufficientEN = "You don't have permission to perform this action."
		manageEN       = "Only a person who holds authserver:manage can make this change."
	)

	t.Run("HandleAPIError redirects INSUFFICIENT_SCOPE and MANAGE_SCOPE_REQUIRED to unauthorized with return_to", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			err  error
		}{
			{"INSUFFICIENT_SCOPE", &apiclient.APIError{Code: "INSUFFICIENT_SCOPE", Message: "Insufficient scope.", StatusCode: http.StatusForbidden}},
			{"wrapped MANAGE_SCOPE_REQUIRED", errs.Wrap(&apiclient.APIError{Code: "MANAGE_SCOPE_REQUIRED", Message: "This operation requires the authserver:manage scope.", StatusCode: http.StatusForbidden}, "unable to load")},
		} {
			t.Run(tc.name, func(t *testing.T) {
				httpHelper := handlersmocks.NewHTTPHelper(t)
				w := httptest.NewRecorder()
				req := httptest.NewRequest(http.MethodGet, "/admin/users/7/details?tab=1", nil)
				HandleAPIError(httpHelper, w, req, tc.err)

				assert.Equal(t, http.StatusFound, w.Code)
				assert.Equal(t, "/unauthorized?return_to=%2Fadmin%2Fusers%2F7%2Fdetails%3Ftab%3D1", w.Header().Get("Location"))
				httpHelper.AssertExpectations(t)
			})
		}
	})

	t.Run("HandleAPIErrorWithCallback redraws the form with the localized refusal sentence", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			err      error
			locale   string
			wantText string
		}{
			{"INSUFFICIENT_SCOPE", &apiclient.APIError{Code: "INSUFFICIENT_SCOPE", Message: "Insufficient scope.", StatusCode: http.StatusForbidden}, "en", insufficientEN},
			{"SELF_CHANGE_REQUIRES_ACCOUNT", &apiclient.APIError{Code: "SELF_CHANGE_REQUIRES_ACCOUNT", StatusCode: http.StatusForbidden}, "en", "Use Account to change your own email address, password or two-factor authentication."},
			{"MANAGE_SCOPE_REQUIRED", &apiclient.APIError{Code: "MANAGE_SCOPE_REQUIRED", Message: "This operation requires the authserver:manage scope.", StatusCode: http.StatusForbidden}, "en", manageEN},
			{"wrapped MANAGE_SCOPE_REQUIRED in pt-BR", errs.Wrap(&apiclient.APIError{Code: "MANAGE_SCOPE_REQUIRED", Message: "api msg", StatusCode: http.StatusForbidden}, "save failed"), "pt-BR", "Somente quem possui authserver:manage pode fazer esta alteração."},
		} {
			t.Run(tc.name, func(t *testing.T) {
				httpHelper := handlersmocks.NewHTTPHelper(t)
				rendered := ""
				w := httptest.NewRecorder()
				req := httptest.NewRequest(http.MethodPost, "/admin/users/7/details", nil)
				req = req.WithContext(i18n.WithLocale(req.Context(), true, tc.locale))
				HandleAPIErrorWithCallback(httpHelper, w, req, tc.err, func(msg string) { rendered = msg })

				assert.Equal(t, tc.wantText, rendered)
				assert.Empty(t, w.Header().Get("Location"))
				httpHelper.AssertExpectations(t)
			})
		}
	})

	t.Run("HandleAPIErrorJSON answers 403 JSON with localized refusal sentence", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			err      error
			locale   string
			wantCode string
			wantText string
		}{
			{"INSUFFICIENT_SCOPE", &apiclient.APIError{Code: "INSUFFICIENT_SCOPE", Message: "Insufficient scope.", StatusCode: http.StatusForbidden}, "en", "insufficient_scope", insufficientEN},
			{"INSUFFICIENT_SCOPE in pt-BR", &apiclient.APIError{Code: "INSUFFICIENT_SCOPE", Message: "Insufficient scope.", StatusCode: http.StatusForbidden}, "pt-BR", "insufficient_scope", "Você não tem permissão para realizar esta ação."},
			{"MANAGE_SCOPE_REQUIRED", &apiclient.APIError{Code: "MANAGE_SCOPE_REQUIRED", Message: "This operation requires the authserver:manage scope.", StatusCode: http.StatusForbidden}, "en", "manage_scope_required", manageEN},
		} {
			t.Run(tc.name, func(t *testing.T) {
				httpHelper := handlersmocks.NewHTTPHelper(t)
				captured := captureJSONError(httpHelper)
				req := httptest.NewRequest(http.MethodPost, "/admin/users/7/permissions", nil)
				req = req.WithContext(i18n.WithLocale(req.Context(), true, tc.locale))
				HandleAPIErrorJSON(httpHelper, httptest.NewRecorder(), req, tc.err)

				var detail *oauth.ErrorDetail
				require.ErrorAs(t, *captured, &detail, "expected an *oauth.ErrorDetail, got %T", *captured)
				assert.Equal(t, http.StatusForbidden, detail.HTTPStatus())
				assert.Equal(t, tc.wantCode, detail.Code())
				assert.Equal(t, tc.wantText, detail.Description())
			})
		}
	})
}

// #1127 decision 20: when an Admin API 401 ends the session, the redirect to /auth/session-ended
// carries the console page path (the page itself for GET, or the same-origin Referer page for a
// refused submit) within the return-path bound, and drops foreign or overlong paths.
func TestClassifiers_SessionEndedRedirectCarriesConsolePagePath(t *testing.T) {
	endedErr := &apiclient.APIError{Code: "invalid_token", Message: "Session terminated", StatusCode: http.StatusUnauthorized}

	t.Run("GET page carries its path and query", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/admin/users/7/details?page=2", nil)
		HandleAPIError(httpHelper, w, req, endedErr)

		assert.Equal(t, http.StatusFound, w.Code)
		assert.Equal(t, "/auth/session-ended?return_to=%2Fadmin%2Fusers%2F7%2Fdetails%3Fpage%3D2", w.Header().Get("Location"))
	})

	t.Run("refused submit prefers same-origin Referer page over action path", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "https://console.example.test/admin/settings/keys/rotate", nil)
		req.Header.Set("Referer", "https://console.example.test/admin/settings/keys")
		HandleAPIErrorWithCallback(httpHelper, w, req, endedErr, func(string) { t.Error("must not redraw form") })

		assert.Equal(t, http.StatusFound, w.Code)
		assert.Equal(t, "/auth/session-ended?return_to=%2Fadmin%2Fsettings%2Fkeys", w.Header().Get("Location"))
	})

	t.Run("refused submit ignores cross-origin Referer and falls back to console path", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "https://console.example.test/admin/clients/42/settings", nil)
		req.Header.Set("Referer", "https://evil.example/phish")
		HandleAPIErrorWithCallback(httpHelper, w, req, endedErr, func(string) { t.Error("must not redraw form") })

		assert.Equal(t, http.StatusFound, w.Code)
		assert.Equal(t, "/auth/session-ended?return_to=%2Fadmin%2Fclients%2F42%2Fsettings", w.Header().Get("Location"))
	})
}
