package render

import (
	"context"
	"errors"
	"net/http"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/oauth"
)

// sessionEndedPath carries the notice home after the API refusal cleared the tokens.
const sessionEndedPath = "/auth/session-ended"

// sessionEndedCode is the error code SessionEndedError carries. Every fetch site under web/static
// keys on this literal, not on the 403 status, to navigate to sessionEndedPath; every other 403
// keeps its modal and signs nobody out.
const sessionEndedCode = "session_ended"

// scriptRequestHeader and scriptRequestValue mark a request one of the console's page scripts sent:
// utils.js's scriptRequestHeaders sets them on every fetch, and a navigation cannot carry a header
// a page chose. Keep these equal to utils.js's scriptRequestHeaders.
const (
	scriptRequestHeader = "X-Requested-With"
	scriptRequestValue  = "XMLHttpRequest"
)

// IsScriptRequest reports whether one of the console's page scripts sent r, rather than the browser
// navigating to it. A script cannot follow an answer meant for a navigation: fetch follows a
// redirect without showing it, and a redirect to the auth server's sign-in fails as a cross-origin
// request, leaving the script with nothing it can read. Such a request is answered with JSON the
// script acts on instead.
func IsScriptRequest(r *http.Request) bool {
	return r.Header.Get(scriptRequestHeader) == scriptRequestValue
}

// SessionEndedError is the JSON answer to a script's request whose sign-in has ended, for
// ErrorWriter.JSONError: 403 with sessionEndedCode and the console's own "sign-in has ended"
// sentence, which the script follows to sessionEndedPath. HandleAPIErrorJSON answers it when the
// admin API refuses the console's access token, and the JWT middleware when the session holds no
// tokens any more, as after a refused refresh, rather than sending the script to sign in.
//
// Not 401: RFC 9110 section 15.5.2 says a 401 "MUST send a WWW-Authenticate header field", and the
// console signs in with a cookie and has no challenge to send; with 403 the client "MAY repeat the
// request with new or different credentials", section 15.5.4, which is what signing in again is
// (#427 decision 18).
func SessionEndedError(ctx context.Context) error {
	return oauth.NewErrorDetailWithHTTPStatus(sessionEndedCode,
		i18n.T(ctx, "adminconsole.session_ended.message"), http.StatusForbidden)
}

// stepUpRequiredCode is the auth server's code for RFC 9470 section 3's refusal,
// insufficient_user_authentication, which RequireRecentAuthentication answers 401 with (#782).
const stepUpRequiredCode = "INSUFFICIENT_USER_AUTHENTICATION"

// Known Admin API refusals. Unknown 403 responses remain unexpected server errors.
const (
	insufficientScopeCode   = "INSUFFICIENT_SCOPE"
	manageScopeRequiredCode = "MANAGE_SCOPE_REQUIRED"
	selfChangeCode          = "SELF_CHANGE_REQUIRES_ACCOUNT"
)

// ForbiddenError is the JSON answer when a page's script is refused by its console route's ability
// or scope check (#1127 decision 18): 403 with insufficient_scope and the console's localized
// refusal sentence.
func ForbiddenError(ctx context.Context) error {
	return oauth.NewErrorDetailWithHTTPStatus("insufficient_scope",
		i18n.T(ctx, "adminconsole.refusal.insufficient_scope"), http.StatusForbidden)
}

// IsInsufficientScope reports whether the Admin API refused the call with 403 INSUFFICIENT_SCOPE.
func IsInsufficientScope(err error) bool {
	var apiErr *apiclient.APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusForbidden && apiErr.Code == insufficientScopeCode
}

// IsManageScopeRequired reports whether the Admin API refused the call with 403
// MANAGE_SCOPE_REQUIRED (a change only authserver:manage may make).
func IsManageScopeRequired(err error) bool {
	var apiErr *apiclient.APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusForbidden && apiErr.Code == manageScopeRequiredCode
}

func isSelfChange(err error) bool {
	var apiErr *apiclient.APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusForbidden && apiErr.Code == selfChangeCode
}

// IsAccessRefused recognizes the Admin API's permission and self-service refusals.
func IsAccessRefused(err error) bool {
	return IsInsufficientScope(err) || IsManageScopeRequired(err) || isSelfChange(err)
}

// IsPageStopAPIError reports whether err is an authentication, authorization, or missing-resource
// API error that must stop page rendering through HandleAPIError rather than degrading an optional
// or independent page section (#1170 decision 7).
func IsPageStopAPIError(err error) bool {
	if IsStepUpRequired(err) || IsSessionEnded(err) || IsAccessRefused(err) {
		return true
	}
	var apiErr *apiclient.APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound
}

func accessRefusedDetail(ctx context.Context, err error) (code string, message string) {
	if isSelfChange(err) {
		return "self_change_requires_account", i18n.T(ctx, "adminconsole.refusal.self_change_requires_account")
	}
	if IsManageScopeRequired(err) {
		return "manage_scope_required", i18n.T(ctx, "adminconsole.refusal.manage_scope_required")
	}
	return "insufficient_scope", i18n.T(ctx, "adminconsole.refusal.insufficient_scope")
}

// ErrorWriter is what the classifiers below answer through: the two pages and the JSON writer
// Renderer provides. The classifiers came here from the handlers package with the name helpers,
// so that a child handler package can take them, and embed this port in its own, without
// importing its parent (#440).
type ErrorWriter interface {
	NotFound(w http.ResponseWriter, r *http.Request)
	InternalServerError(w http.ResponseWriter, r *http.Request, err error)
	JSONError(w http.ResponseWriter, r *http.Request, err error)
}

// IsSessionEnded reports whether the admin API refused the console's access token. The step-up
// refusal is a 401 too, but not this one (see IsStepUpRequired).
//
// RFC 6750 section 3.1: invalid_token is answered 401 when the token "is expired, revoked,
// malformed, or invalid for other reasons". The admin API's RequireValidSession answers it for an
// unexpired token whenever the account is disabled or its session has ended, idled out, outlived
// its maximum lifetime or been superseded, and the console's refresh token is bound to the same
// session, so a refresh and a retry would meet the same refusal. The administrator is signed out
// and told why instead of being shown the 500 page every 401 answered before (#427 decision 17).
//
// Exported for a read a page can do without, such as the client logo or the theme list redrawn
// beside a refused form. The page may carry on past any other failure of such a read, but not
// past this one, since every later call with the same token meets the same refusal: it hands the
// error to HandleAPIError, which signs the administrator out.
func IsSessionEnded(err error) bool {
	var apiErr *apiclient.APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusUnauthorized && apiErr.Code != stepUpRequiredCode
}

// IsStepUpRequired reports whether the API refused the call under its step-up guard: the sign-in
// behind the token is older than the operation allows, below the level it asks for, marked
// remembered_browser in amr, or carries malformed amr, answered 401
// INSUFFICIENT_USER_AUTHENTICATION (RFC 9470 section 3). The token and its session are still good,
// so it is not IsSessionEnded: this operation refused the sign-in behind the token, and every other
// call is still answered by its own checks.
//
// The page in front of a guarded operation checks it before handing the error to a classifier and
// hands off to HandleStepUpRedirect (for navigations and form posts) or HandleStepUpJSON (for page
// scripts, which answer 403 JSON carrying step_up_required and redirectUrl), binding the sign-in
// to the current verified subject and sending the browser through the console's sign-in with
// StepUpACRValues. For ordinary admin reads CheckConsoleEntry supplies the fallback.
// Outside that group an unhandled refusal is a wiring error (stepUpUnhandled).
func IsStepUpRequired(err error) bool {
	var apiErr *apiclient.APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusUnauthorized && apiErr.Code == stepUpRequiredCode
}

// stepUpUnhandled is what the classifiers hand the 500 writer for a step-up refusal, which reaches
// them only from a page that did not check IsStepUpRequired first. The stack and the request id
// point the developer at that page; the user stays signed in.
func stepUpUnhandled(err error) error {
	return errs.Wrap(err, "the page does not answer the API's step-up refusal: check render.IsStepUpRequired before the classifier and sign the user in again")
}

// IsRateLimited reports whether the admin API refused the call under its rate limit.
//
// The auth server allows five wrong passwords per user per 15 minutes on the account API's
// password, email and two-factor authentication changes, whatever its rate limiter switch says,
// and limits the email verification code the same way. It also refuses the email change after
// five changes per user an hour, whatever the password, since past the password the change mails
// a verification code to whatever address the user asks for (#683, #947 decision 7). Past any of
// these limits it answers 429
// TOO_MANY_REQUESTS. Five mistyped passwords is ordinary use, so a page whose call the limiter can
// refuse answers it the way it answers a 400, with RateLimitedMessage, rather than with the 500
// page, which blamed the server for the limit doing its job (#559 decision 10). Exported for the
// two-factor authentication page, which routes its refusals on code rather than through
// HandleAPIErrorWithCallback.
func IsRateLimited(err error) bool {
	var apiErr *apiclient.APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusTooManyRequests
}

// RateLimitedMessage is the console's own sentence for a 429 from the admin API, in the page's
// language: the catalog's rate-limit message, the one the auth server's sign-in pages show. The
// API's own 429 description is English and stays so, since its 429 text is not translated, so it
// is never forwarded (#559 decision 10).
func RateLimitedMessage(ctx context.Context) string {
	return i18n.T(ctx, "auth_error.rate_limited.message")
}

// Clear tokens on the request whose API call was refused, before the browser navigates.
// The notice URL is also reachable on its own, without any refusal (#1208).
func redirectAfterTokenRefusal(httpHelper ErrorWriter, w http.ResponseWriter, r *http.Request) {
	if err := reqctx.ClearRefusedTokens(r.Context()); err != nil {
		httpHelper.InternalServerError(w, r, err)
		return
	}
	http.Redirect(w, r, SessionEndedURL(ReturnPathFromRequest(r)), http.StatusFound)
}

// HandleAPIError - for simple operations without forms (delete, etc.)
//
// A 404 is answered with the 404 page. This is the console's live "the entity is gone" path and
// the only one that fires: every apiclient method funnels a non-2xx through parseAPIError, so the
// admin API's NOT_FOUND arrives here as an *apiclient.APIError rather than as the (nil, nil) the
// callers' own `== nil` guards were written for. Until this arm existed, following a stale link or
// a bookmark to a deleted user told the administrator the server had broken, and spent a stack, a
// log record and a request id saying so (#279).
//
// A 401 sends the browser to sessionEndedPath carrying the console page path (see IsSessionEnded),
// except a step-up refusal, which uses the admin challenge when mounted.
//
// A known 403 refusal redirects to the unauthorized page carrying the
// console page path (#1127 decisions 18 and 19); any other 403 stays a 500.
func HandleAPIError(httpHelper ErrorWriter, w http.ResponseWriter, r *http.Request, err error) {
	if IsStepUpRequired(err) {
		if reqctx.AnswerAdminChallenge(r.Context(), false) {
			return
		}
		httpHelper.InternalServerError(w, r, stepUpUnhandled(err))
		return
	}
	if IsSessionEnded(err) {
		redirectAfterTokenRefusal(httpHelper, w, r)
		return
	}
	if IsAccessRefused(err) {
		http.Redirect(w, r, UnauthorizedURL(ReturnPathFromRequest(r)), http.StatusFound)
		return
	}
	var apiErr *apiclient.APIError
	if errors.As(err, &apiErr) {
		if apiErr.StatusCode == http.StatusNotFound {
			httpHelper.NotFound(w, r)
			return
		}
		httpHelper.InternalServerError(w, r, errs.Errorf("API error: %s (Code: %s, StatusCode: %d)", apiErr.Message, apiErr.Code, apiErr.StatusCode))
	} else {
		httpHelper.InternalServerError(w, r, err)
	}
}

// HandleAPIErrorWithCallback - for form operations that can show validation errors.
//
// Routes on HTTP status: 400 Bad Request is treated as a user-correctable
// validation failure and surfaced back to the form via renderErrorFunc; 404 Not Found means the
// thing the form edits no longer exists, so there is no form to re-render and the 404 page is the
// answer (#279); anything else escalates to InternalServerError. The English description
// from the API response is surfaced verbatim.
//
// 409 Conflict joins 400, as it does in HandleAPIErrorJSON. RFC 9110 section 15.5.10 uses it where
// "the user might be able to resolve the conflict and resubmit the request": an email address
// another account took between the form's check and its write is exactly that, and the 500 page
// this answered before threw the form away and blamed the server (#425).
//
// A 401 sends the browser to sessionEndedPath, as HandleAPIError does: no resubmission of the form
// can succeed with a token the admin API has refused. Step-up uses the same admin challenge.
//
// A 429 re-renders the form too, with RateLimitedMessage rather than the API's sentence (see
// IsRateLimited).
//
// A known 403 refusal re-renders the form with the console's own
// localized refusal sentence so what the administrator typed is kept (#1127 decision 18); any
// other 403 stays a 500.
func HandleAPIErrorWithCallback(httpHelper ErrorWriter, w http.ResponseWriter, r *http.Request, err error, renderErrorFunc func(string)) {
	if IsStepUpRequired(err) {
		if reqctx.AnswerAdminChallenge(r.Context(), false) {
			return
		}
		httpHelper.InternalServerError(w, r, stepUpUnhandled(err))
		return
	}
	if IsSessionEnded(err) {
		redirectAfterTokenRefusal(httpHelper, w, r)
		return
	}
	if IsRateLimited(err) {
		renderErrorFunc(RateLimitedMessage(r.Context()))
		return
	}
	if IsAccessRefused(err) {
		_, message := accessRefusedDetail(r.Context(), err)
		renderErrorFunc(message)
		return
	}
	var apiErr *apiclient.APIError
	if errors.As(err, &apiErr) {
		if apiErr.StatusCode == http.StatusBadRequest || apiErr.StatusCode == http.StatusConflict {
			renderErrorFunc(apiErr.Message)
			return
		}
		if apiErr.StatusCode == http.StatusNotFound {
			httpHelper.NotFound(w, r)
			return
		}
		httpHelper.InternalServerError(w, r, errs.Errorf("API error: %s (Code: %s, StatusCode: %d)", apiErr.Message, apiErr.Code, apiErr.StatusCode))
	} else {
		httpHelper.InternalServerError(w, r, err)
	}
}

// HandleAPIErrorJSON - the AJAX counterpart of HandleAPIErrorWithCallback, for handlers
// that answer with JSON rather than a rendered form.
//
// Routes on HTTP status the same way: 400 Bad Request from the auth server API is a
// user-correctable validation failure, so its status and English description are forwarded
// to the browser. 409 Conflict is forwarded for the same reason: it says another operation
// won a race, which is a fact about the administrator's own request rather than a server
// fault, and it names an action they should not repeat. Anything else, including an error
// that is not an *apiclient.APIError, falls through to JSONError's other branch: HTTP 500,
// the detail in the server log, and a request id on screen.
//
// This exists because JSONError preserves a status and a description only for
// *oauth.ErrorDetail. An *apiclient.APIError handed to it directly takes the generic
// branch, so an administrator who typed a value the API refused is told "An unexpected
// server error has occurred", and the sentence naming the offending value goes to the log
// instead of to the screen (#122).
//
// Whatever renders the forwarded description must show it as text: it can carry the caller's
// own input echoed back by the API. sendAjaxRequest in adminconsole's utils.js hands it to
// showModalDialog as a plain message, which the dialog shows as text (#120).
// 404 joins them, and is the AJAX half of what HandleAPIError answers with the 404 page: every
// apiclient method funnels a non-2xx through parseAPIError, so "the row is gone" reaches this
// function as an *apiclient.APIError and nothing else. It answers the console's own 404 sentence
// rather than forwarding the API's, matching what the page beside it shows (#279 decision 11).
//
// A 401 is answered with SessionEndedError, which the browser follows to sessionEndedPath (see
// IsSessionEnded). The admin challenge answers a step-up refusal with step_up_required.
//
// A 429 opens the dialog too, answered 429 with the console's own code and RateLimitedMessage
// rather than the API's sentence (see IsRateLimited). The status keeps JSONError silent and the
// dialog's title "Error" rather than "Server error".
//
// A known 403 refusal answers 403 JSON with the console's own
// localized refusal sentence (#1127 decision 18); any other 403 stays a 500.
func HandleAPIErrorJSON(httpHelper ErrorWriter, w http.ResponseWriter, r *http.Request, err error) {
	if IsStepUpRequired(err) {
		if reqctx.AnswerAdminChallenge(r.Context(), true) {
			return
		}
		httpHelper.JSONError(w, r, stepUpUnhandled(err))
		return
	}
	if IsSessionEnded(err) {
		if clearErr := reqctx.ClearRefusedTokens(r.Context()); clearErr != nil {
			httpHelper.JSONError(w, r, clearErr)
			return
		}
		httpHelper.JSONError(w, r, SessionEndedError(r.Context()))
		return
	}
	if IsRateLimited(err) {
		httpHelper.JSONError(w, r, oauth.NewErrorDetailWithHTTPStatus("too_many_requests",
			RateLimitedMessage(r.Context()), http.StatusTooManyRequests))
		return
	}
	if IsAccessRefused(err) {
		code, message := accessRefusedDetail(r.Context(), err)
		httpHelper.JSONError(w, r, oauth.NewErrorDetailWithHTTPStatus(code, message, http.StatusForbidden))
		return
	}
	var apiErr *apiclient.APIError
	if errors.As(err, &apiErr) {
		if apiErr.StatusCode == http.StatusNotFound {
			JSONNotFound(httpHelper, w, r)
			return
		}
		if apiErr.StatusCode == http.StatusBadRequest || apiErr.StatusCode == http.StatusConflict {
			httpHelper.JSONError(w, r, oauth.NewErrorDetailWithHTTPStatus(
				apiErr.Code, apiErr.Message, apiErr.StatusCode))
			return
		}
	}
	httpHelper.JSONError(w, r, err)
}

// JSONNotFound is the AJAX counterpart of ErrorWriter.NotFound, and answers the same three
// conditions with the same status and the same silence: a URL id the router never bound, one that
// does not parse, and an id the API says names nothing.
//
// An AJAX request has the same relationship to its target URI as the page beside it does -- RFC
// 9110 section 15.5.5, 404 "indicates that the origin server did not find a current representation
// for the target resource" -- so only the representation differs, JSON rather than the 404 page.
// Before this, 54 such sites answered 500: a stack, a log record and a request id spent telling an
// administrator that the server had broken when what had actually happened is that somebody else
// deleted the row while their page was open (#279).
//
// It is silent because JSONError does not log an *ErrorDetail, which is the property that makes it
// the counterpart of NotFound rather than a differently spelled 500.
//
// Its sentence comes from the catalog in the page's language, as JSONConflict's and
// JSONBadRequestBody's do: the console's dialog shows them beside the API's refusals, which arrive
// in that language too, and the console answers nobody but its own pages (#559 decision 7).
func JSONNotFound(httpHelper ErrorWriter, w http.ResponseWriter, r *http.Request) {
	httpHelper.JSONError(w, r, oauth.NewErrorDetailWithHTTPStatus("not_found",
		i18n.T(r.Context(), "adminconsole.refusal.not_found"),
		http.StatusNotFound))
}

// JSONConflict answers a click on a page loaded before another administrator's change: granting
// what the page showed as not held when it is held now, or revoking what the page showed as held
// when it is not. Another change won between the load and the click, which is what the auth
// server's own list saves answer 409 CONCURRENT_UPDATE for (#428), and RFC 9110 section 15.5.10
// uses 409 where "the user might be able to resolve the conflict and resubmit the request" --
// here, by reloading. Neither side is at fault, so nothing is logged (#440 decision 6).
func JSONConflict(httpHelper ErrorWriter, w http.ResponseWriter, r *http.Request) {
	httpHelper.JSONError(w, r, oauth.NewErrorDetailWithHTTPStatus("concurrent_update",
		i18n.T(r.Context(), "adminconsole.refusal.concurrent_update"),
		http.StatusConflict))
}

// JSONBadRequestBody answers a request whose body did not arrive, did not decode, or decoded
// without something the endpoint requires.
//
// RFC 9110 section 15.5.1: 400 "indicates that the server cannot or will not process the request
// due to something that is perceived to be a client error (e.g., malformed request syntax, invalid
// request message framing...)". All four routes to it are that: json.Decoder.Decode and
// json.Unmarshal reject the syntax, io.ReadAll(r.Body) fails when the framing is broken or the
// client went away mid-request, and a decoded map missing its id is a body the console's own
// script should never have sent. None is a server fault, and answering 500 logged a stack for each
// of them (#279 decision 12).
func JSONBadRequestBody(httpHelper ErrorWriter, w http.ResponseWriter, r *http.Request) {
	httpHelper.JSONError(w, r, oauth.NewErrorDetailWithHTTPStatus("invalid_request_body",
		i18n.T(r.Context(), "adminconsole.refusal.invalid_request_body"),
		http.StatusBadRequest))
}
