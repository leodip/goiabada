package apihandlers

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/errcode"

	"github.com/leodip/goiabada/authserver/internal/apiresponse"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/liveness"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/oauth"
)

// writeJSONError emits the admin/account API error envelope with the
// caller-supplied UPPER_SNAKE code and English message. Consumers route
// on the HTTP status code, not on the body, so this helper is the only
// thing every callsite needs.
//
// i18n surface: C — admin/account API. Callers pass a stable English
// message for a refusal only a malformed request can produce. A refusal a
// person can reach goes through one of the two localizing wrappers:
// writeValidationError for a validator's error, writeLocalizedError for a
// sentence whose code the caller names.
func writeJSONError(w http.ResponseWriter, message, code string, statusCode int) {
	apiresponse.WriteError(w, message, code, statusCode)
}

// writeLocalizedError emits the admin/account API error envelope for a refusal a person reaches
// through the admin console: error_description is message rendered in the request's language, from
// ui_locales or Accept-Language, and in English when the request names neither or its language has
// no entry for the sentence; error_code and the status are the ones the caller names, whatever the
// language. The console sends the language its page is rendered in, so the refusal it shows is in
// that language too (#559 decision 3).
//
// It is writeValidationError's sibling for a refusal whose code is not its catalog key: the
// VALIDATION_ERROR sentences and the 409s keep the code a caller may route on and translate only
// the sentence a person reads (#559 decision 2). Call sites write the code as a literal from
// apiErrorCodes in error_codes_docs_test.go.
//
// i18n surface: C — admin/account API.
func writeLocalizedError(w http.ResponseWriter, r *http.Request, message *i18n.LocalizedError, code string, statusCode int) {
	writeJSONError(w, message.Localize(r.Context()), code, statusCode)
}

// writeJSON is the one JSON writer on this surface: it buffers the encode before the header, so a
// failure answers a real 500 instead of a superfluous WriteHeader on a body already half on the
// wire (#279 decision 8).
func writeJSON(w http.ResponseWriter, r *http.Request, status int, v any) {
	apiresponse.WriteJSON(w, r, status, v)
}

// writeInternalServerError is the one 500 on this surface: one structured log record with the
// stack, the request id and the caller's own attributes, and one envelope naming
// INTERNAL_SERVER_ERROR and that request id. It replaced seven per-site codes, of which 194 sites
// logged nothing at all (#279 decision 7).
func writeInternalServerError(w http.ResponseWriter, r *http.Request, err error, attrs ...any) {
	apiresponse.WriteInternalServerError(w, r, err, attrs...)
}

// writeInternalServerErrorWithCode is writeInternalServerError for a 500 whose error_code a caller
// acts on and which therefore cannot flatten to INTERNAL_SERVER_ERROR. It keeps that code and the
// sentence the OpenAPI document promises, and takes the half of decision 7 that has nothing to do
// with the code: one structured record with the stack, and the same request id in the body, so an
// operator can join a caller's report to a log line.
//
// Key rotation's KEY_SET_INCOMPLETE is the only such 500 on this surface. It answered with neither
// half, which made it the one 500 here that was invisible in the log and uncorrelated on the wire
// (#279 decision 7).
func writeInternalServerErrorWithCode(w http.ResponseWriter, r *http.Request, err error, message, code string) {
	requestID := apiresponse.LogInternalServerError(r, err)
	writeJSONError(w, fmt.Sprintf("%s. Request ID: %v", message, requestID), code,
		http.StatusInternalServerError)
}

// writeEmailTakenOrInternalServerError answers a failed user write: 409 EMAIL_ALREADY_EXISTS when
// the engine refused it on a unique key, which on the users table means the email, and the one 500
// otherwise. RFC 9110 section 15.5.10: a conflict "with the current state of the target
// resource" the user "might be able to resolve" and resubmit.
//
// Each caller checks the address before it writes, and that check answers the ordinary duplicate.
// This is the race the check cannot close, where a concurrent request takes the address between
// the read and the write; the data layer tags the refusal on every engine, so matching the
// sentinel is enough. Subject is the table's only other unique key, and no caller here writes one
// another row could hold: a create mints a fresh UUID and an email change keeps the row's own.
// Serves user creation, the administrator's email PUT, and self-service pending email change
// confirmation (#414 item 1, #425, #947 decision 6).
func writeEmailTakenOrInternalServerError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, data.ErrUniqueViolation) {
		writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.EmailAlreadyExists, nil), "EMAIL_ALREADY_EXISTS", http.StatusConflict)
		return
	}
	writeInternalServerError(w, r, err)
}

// errListChanged is what a list save's transaction returns when the stored list is not the one the
// caller says it loaded. writeListSaveFailure answers it 409 CONCURRENT_UPDATE, and nothing has
// been written by then: the comparison runs on the rows read inside the transaction, before any
// delete or insert (#428).
var errListChanged = errors.New("the stored list differs from the list the caller loaded")

// writeListSaveFailure answers a failed save of a whole list, one answer for every such save.
//
// 409 CONCURRENT_UPDATE for the two conflicts a caller resolves by reading the list again and
// retrying, per RFC 9110 section 15.5.10: errListChanged, where the caller's loaded list is
// outdated, and data.ErrUniqueViolation, where the engine refused an insert on a unique key. Most
// list saves serialize under a lock — the administrators' lock (AcquireManagePermissionRow, plus
// GetClientByIDForUpdate for client introspection resources) or the legal document's row
// (AcquireLegalDocumentRow for legal document apps) — so an otherwise permitted overlapping Admin
// API save waits for the lock and hits errListChanged when its expected set differs on reread.
// Resource permissions take no row lock, so overlapping saves merge item by item and can hit
// data.ErrUniqueViolation when distinct rows are created or renamed onto the same
// (permission_identifier, resource_id); mapping data.ErrUniqueViolation here handles that unlocked
// race and keeps the same 409 response if a unique-key error ever reaches a locked list save (for
// example from an out-of-band write or injected fault). The same sentinel and status as the email
// race, writeEmailTakenOrInternalServerError. Every other failure is the one 500, with the
// caller's attributes (#428, #1135).
func writeListSaveFailure(w http.ResponseWriter, r *http.Request, err error, attrs ...any) {
	if errors.Is(err, errListChanged) {
		writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.ListSaveChangedSinceLoaded, nil), "CONCURRENT_UPDATE", http.StatusConflict)
		return
	}
	if errors.Is(err, data.ErrUniqueViolation) {
		writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.ListSaveChangedConcurrently, nil), "CONCURRENT_UPDATE", http.StatusConflict)
		return
	}
	writeInternalServerError(w, r, err, attrs...)
}

// writeValidationError emits a 400 Bad Request envelope from a validation
// error. For *i18n.LocalizedError (the canonical UI/API path), error_code
// is the catalog key and error_description is the message localized to
// the request's locale. For legacy *oauth.ErrorDetail, the code is
// the constant "VALIDATION_ERROR" and the description is the English text
// already on the error. Consumers route on the HTTP status code.
//
// i18n surface: C — admin/account API.
//
// Two errors.As tests rather than a type switch, in the switch's own order, so a validator's error
// keeps its code and its localized text after anything on the way up has wrapped it. A type switch
// reads only the outermost value, so a single wrap sent the whole thing to the default arm, where
// the code flattens to VALIDATION_ERROR and the description becomes the wrapped Error() string
// with the wrapper's prefix on it (#279 decision 6).
//
// A refusal made with refusalAt also names the member of the request body it is about, as
// error_field (#814 decision 10).
func writeValidationError(w http.ResponseWriter, r *http.Request, err error) {
	var coded *codedRefusal
	if errors.As(err, &coded) {
		var at *fieldRefusal
		field := ""
		if errors.As(err, &at) {
			field = at.pointer
		}
		apiresponse.WriteErrorAt(w, coded.message.Localize(r.Context()), coded.code, field, http.StatusBadRequest)
		return
	}
	var localizedErr *i18n.LocalizedError
	if errors.As(err, &localizedErr) {
		var at *fieldRefusal
		field := ""
		if errors.As(err, &at) {
			field = at.pointer
		}
		apiresponse.WriteErrorAt(w, localizedErr.Localize(r.Context()), localizedErr.Code, field, http.StatusBadRequest)
		return
	}
	var errorDetail *oauth.ErrorDetail
	if errors.As(err, &errorDetail) {
		writeJSONError(w, errorDetail.Description(), "VALIDATION_ERROR", http.StatusBadRequest)
		return
	}
	writeJSONError(w, err.Error(), "VALIDATION_ERROR", http.StatusBadRequest)
}

// codedRefusal is a localized validation refusal whose wire error_code is another catalog key than
// the sentence it renders: for example, a carried-back plain-http URI with userinfo keeps the
// list's insecure_http wire code while rendering a sentence that omits the URI (#712 decision 19).
type codedRefusal struct {
	code    string
	message *i18n.LocalizedError
}

func (e *codedRefusal) Error() string { return e.message.Error() }

// fieldRefusal is a validator's refusal about one member of the request body, which
// writeValidationError answers with that member as error_field: a JSON Pointer into the body, as a
// script applies it to the body it sent (#814 decision 10). A brand's footer links, its palette
// (#815 decision 2) and its custom CSS, and an email template's text and brandId, are refused
// this way.
type fieldRefusal struct {
	refusal *i18n.LocalizedError
	pointer string
}

func (e *fieldRefusal) Error() string { return e.refusal.Error() }

func (e *fieldRefusal) Unwrap() error { return e.refusal }

// refusalAt is refusal about the member the reference tokens name, from the body's root down, such
// as "footerLinks", "1", "url" for /footerLinks/1/url. Each token is escaped as RFC 6901 section 3
// says: "~" as "~0" and "/" as "~1", in that order, so a language tag holding either still points
// at its member.
func refusalAt(refusal *i18n.LocalizedError, tokens ...string) error {
	var pointer strings.Builder
	for _, token := range tokens {
		pointer.WriteString("/")
		pointer.WriteString(strings.ReplaceAll(strings.ReplaceAll(token, "~", "~0"), "/", "~1"))
	}
	return &fieldRefusal{refusal: refusal, pointer: pointer.String()}
}

// callerSubject is the `sub` of the access token this request authenticated with, and it is
// what an audit row's "logged_in_user" names: the administrator who performed the action.
//
// Every handler in this package sits behind JWTAuthorizationHeaderToContext and a scope
// middleware, so the token is on the context whenever the request got this far; the empty
// string is what a caller with no validated token would have recorded anyway, which is the
// same fallback the admin handlers that read the token inline carry. The account handlers act
// as the caller rather than record them, so they read the caller through accountCaller, which
// refuses instead of falling back.
//
// This replaced AuthHelper.GetLoggedInSubject, which read the admin console's session key
// ContextKeyJwtInfo. Nothing in this process writes that key -- the auth server installs the
// bearer middleware, not the JWT session middleware -- so every row audited through it named
// nobody. Do not reintroduce a session read here: this surface is authenticated by bearer
// token and has no browser session to read (#385).
func callerSubject(r *http.Request) string {
	subject, _ := reqctx.ValidatedSubject(r.Context())
	return subject
}

// adminActorSource returns the remembered-browser audit actor_source for an Admin API request
// (#1170 decision 12): "administrator" for a user-bound token (even when acting on oneself) and
// "client" for a machine grant (client credentials token).
func adminActorSource(r *http.Request) string {
	if _, hasActingUser := reqctx.ActingUserIDFrom(r.Context()); hasActingUser {
		return audit.RememberedBrowserActorSourceAdministrator
	}
	if token, ok := reqctx.ValidatedTokenFrom(r.Context()); ok && liveness.IsUserBoundToken(token) {
		return audit.RememberedBrowserActorSourceAdministrator
	}
	return audit.RememberedBrowserActorSourceClient
}

// accountCaller is the validated access token of an account API request and its subject, the
// user every /api/v1/account/* handler acts as. ok false means the answer is already written.
//
// Every route in that group runs the bearer middleware first, which refuses a request with no
// token as ACCESS_TOKEN_REQUIRED and a user token whose subject is empty as INVALID_TOKEN, so no
// request a client can send arrives here without both. One that does came through a route
// mounted without that middleware: a wiring fault, answered as the API's 500 and logged as an
// error, so it fails loudly instead of running the request as an empty user. This replaced 35
// inline checks that answered such a request 401 with INVALID_SUBJECT or UNAUTHORIZED, codes
// nothing else wrote (#522 decision 4).
//
// The subject is reqctx.ValidatedSubject's, trimmed, which is the one the bearer middleware looked
// the user up by and the per-subject rate limiter counted against, so a handler acts as the user
// those two checked. Every handler takes it from here rather than reading the token's sub again.
func accountCaller(w http.ResponseWriter, r *http.Request) (oauth.JWTToken, string, bool) {
	jwtToken, ok := reqctx.ValidatedTokenFrom(r.Context())
	if !ok {
		writeInternalServerError(w, r, errs.New("an account API request reached its handler with no validated access token"))
		return oauth.JWTToken{}, "", false
	}
	subject, ok := reqctx.ValidatedSubject(r.Context())
	if !ok {
		writeInternalServerError(w, r, errs.New("an account API request reached its handler with a token whose subject is empty"))
		return oauth.JWTToken{}, "", false
	}
	return jwtToken, subject, true
}
