package handlers

import (
	"context"
	"database/sql"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/backchannel"
	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/idtokenhint"
	"github.com/leodip/goiabada/authserver/internal/issuance"
	"github.com/leodip/goiabada/authserver/internal/parkedrequest"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/render"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/revocation"
	"github.com/leodip/goiabada/authserver/internal/sessionkeys"
	"github.com/leodip/goiabada/authserver/internal/urlmatch"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/loopback"
	"github.com/leodip/goiabada/core/sessionstore"
)

// logoutDatabase is what the logout ceremony needs: the session it ends, the clients it
// must notify, the deletes that end it, and the client's sign-out redirect URIs a target is
// matched against. Its redirect URIs are read only to describe a refused target (#147 decision 9).
// The session's row, its apps and its user are read for the logout tokens a sign-out sends (#784).
// The departing client's session-bound grants are revoked through revocation.ClientPartDatabase
// (#135 decision 9).
type logoutDatabase interface {
	backchannel.SessionDatabase
	revocation.ClientPartDatabase

	ClientLoadPostLogoutRedirectURIs(ctx context.Context, tx *sql.Tx, client *record.Client) error
	ClientLoadRedirectURIs(ctx context.Context, tx *sql.Tx, client *record.Client) error
	GetClientByClientIdentifier(ctx context.Context, tx *sql.Tx, clientIdentifier string) (*record.Client, error)
	GetUserByID(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	GetUserBySubject(ctx context.Context, tx *sql.Tx, subject string) (*record.User, error)
}

// logoutGetDatabase adds parked-request consumption for GET /auth/logout?request_handle=… (#948).
type logoutGetDatabase interface {
	logoutDatabase
	parkedrequest.Consuming
}

// logoutPostDatabase adds parked-request storage for a hinted POST /auth/logout (#948).
type logoutPostDatabase interface {
	logoutDatabase
	parkedrequest.Parking
}

// logoutParkedParameters are the five parameters /auth/logout reads and the only ones a hinted POST
// stores for its GET. Everything else the browser sent is dropped rather than stored, and a
// request_handle sent beside any of these is unusable (#948 decisions 1 and 2).
var logoutParkedParameters = []string{
	"id_token_hint",
	"client_id",
	"post_logout_redirect_uri",
	"state",
	"ui_locales",
}

// logoutRequestParameters holds the five parameters /auth/logout acts on, either read directly from
// the incoming HTTP request or restored from a parked request consumed by GET /auth/logout (#948
// decision 2).
type logoutRequestParameters struct {
	idTokenHint           string
	idTokenHintPresent    bool
	clientID              string
	clientIDPresent       bool
	postLogoutRedirectURI string
	state                 string
	statePresent          bool
	uiLocales             string
}

// readLogoutParameters reads the five sign-out parameters with the endpoint's query-beats-body
// precedence, the same extractor the origin-check exemption reads id_token_hint with (#109, #948).
func readLogoutParameters(r *http.Request) logoutRequestParameters {
	hint, hintPresent := render.LookupQueryOrFormValue(r, "id_token_hint")
	clientID, clientIDPresent := render.LookupQueryOrFormValue(r, "client_id")
	state, statePresent := render.LookupQueryOrFormValue(r, "state")
	return logoutRequestParameters{
		idTokenHint:           hint,
		idTokenHintPresent:    hintPresent,
		clientID:              clientID,
		clientIDPresent:       clientIDPresent,
		postLogoutRedirectURI: render.QueryOrFormValue(r, "post_logout_redirect_uri"),
		state:                 state,
		statePresent:          statePresent,
		uiLocales:             render.QueryOrFormValue(r, "ui_locales"),
	}
}

// parkedForm builds the url.Values stored in parked_requests for a hinted POST: only the five
// parameters the GET reads, keeping an empty state apart from an absent one and leaving an
// encrypted hint encrypted (#948 decision 2).
func (p logoutRequestParameters) parkedForm() url.Values {
	form := make(url.Values, len(logoutParkedParameters))
	if p.idTokenHintPresent {
		form.Set("id_token_hint", p.idTokenHint)
	}
	if p.clientIDPresent {
		form.Set("client_id", p.clientID)
	}
	if len(p.postLogoutRedirectURI) > 0 {
		form.Set("post_logout_redirect_uri", p.postLogoutRedirectURI)
	}
	if p.statePresent {
		form.Set("state", p.state)
	}
	if len(p.uiLocales) > 0 {
		form.Set("ui_locales", p.uiLocales)
	}
	return form
}

// logoutParametersFromParked restores the five sign-out parameters from a consumed parked_requests
// row.
func logoutParametersFromParked(form url.Values) logoutRequestParameters {
	return logoutRequestParameters{
		idTokenHint:           form.Get("id_token_hint"),
		idTokenHintPresent:    form.Has("id_token_hint"),
		clientID:              form.Get("client_id"),
		clientIDPresent:       form.Has("client_id"),
		postLogoutRedirectURI: form.Get("post_logout_redirect_uri"),
		state:                 form.Get("state"),
		statePresent:          form.Has("state"),
		uiLocales:             form.Get("ui_locales"),
	}
}

// resolveParkedLogout checks whether a GET to /auth/logout carries a request_handle and, when it
// does, consumes the parked logout request and returns its stored parameters (#948 decisions 1 and
// 2). A handle sent more than once or beside any of the five sign-out parameters is refused before
// Consume runs, so a valid handle is not spent by a mixed request.
func resolveParkedLogout(r *http.Request, database parkedrequest.Consuming) (params logoutRequestParameters, hasHandle bool, usable bool, err error) {
	handles, inQuery := r.URL.Query()[parkedrequest.HandleParameter]
	if !inQuery {
		return logoutRequestParameters{}, false, false, nil
	}
	if len(handles) != 1 {
		return logoutRequestParameters{}, true, false, nil
	}
	for _, name := range logoutParkedParameters {
		if _, present := render.LookupQueryOrFormValue(r, name); present {
			return logoutRequestParameters{}, true, false, nil
		}
	}

	form, found, err := parkedrequest.Consume(r.Context(), database, parkedrequest.EndpointLogout, handles[0])
	if err != nil {
		return logoutRequestParameters{}, true, false, err
	}
	if !found {
		return logoutRequestParameters{}, true, false, nil
	}
	return logoutParametersFromParked(form), true, true, nil
}

// logoutTokenSender tells the apps whose part of a session ended, with the logout tokens the end
// collected, once it has committed (#784). *backchannel.Sender satisfies it; issuer is the tokens'
// iss, the request's issuer setting.
type logoutTokenSender interface {
	Send(ctx context.Context, issuer string, deliveries []backchannel.Delivery)
}

// HandleLogoutGet and HandleLogoutPost serve /auth/logout, the OpenID Connect RP-Initiated
// Logout 1.0 endpoint that discovery advertises as end_session_endpoint. Section 2: "The OP MUST
// support the use of the HTTP GET and POST methods", so every parameter is read through
// render's query-then-form functions, the ones the CSRF middleware reads id_token_hint with.
//
// A hinted POST parks its request under a one-time handle and answers 303 See Other to a GET here,
// where the browser sends its SameSite=Lax session cookie so the server can compare the hint's sid
// with the browser's session (#948 decision 1). HandleLogoutGet consumes that handle, restores the
// five stored parameters before choosing the page's language and checking the hint again in full,
// and answers an unusable handle with the "Do you want to sign out?" page and no return to the app.
func HandleLogoutGet(
	pageRenderer PageRenderer,
	httpSession sessionstore.Store,
	database logoutGetDatabase,
	tokenParser TokenParser,
	auditLogger AuditLogger,
	dataCipher *encryption.DataCipher,
	logoutTokens logoutTokenSender,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			pageRenderer.InternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}

		params, hasHandle, usable, err := resolveParkedLogout(r, database)
		if err != nil {
			pageRenderer.InternalServerError(w, r, err)
			return
		}
		if hasHandle && !usable {
			renderLogoutConsent(w, r, pageRenderer, logoutRequestParameters{}, hintAbsent)
			return
		}
		if !hasHandle {
			params = readLogoutParameters(r)
		}

		r = refineLogoutLocale(r, params.uiLocales)
		doLogout(w, r, settings, params, pageRenderer, httpSession, database, tokenParser, auditLogger, dataCipher, logoutTokens)
	}
}

// logoutFormPath is where the logout consent form posts. It duplicates the route registered in
// internal/server/routes.go on purpose: the form needs the path WITHOUT the query string that
// served it, so it cannot use action="" (see the comment in logout_consent.html), and taking it
// from r.URL.Path would silently start posting somewhere else the day anything rewrites the path.
const logoutFormPath = "/auth/logout"

// logoutDeclinedPath is where the consent page's declining control leads when there is no history
// to go back to, or no script to go back with. It duplicates the route registered in
// internal/server/routes.go for the same reason logoutFormPath does (#152).
const logoutDeclinedPath = "/auth/logout/declined"

// refineLogoutLocale honours a ui_locales the RP sent, which the global locale middleware cannot
// see for itself. resolveLocale in core/i18n reads r.URL.Query() only, above a comment explaining
// that it must not call ParseForm because that would consume the request body, so it cannot read a
// form body or a parked request restored on GET. Passing rawUILocales from the resolved logout
// parameters covers every shape /auth/logout has: a GET carrying ?ui_locales, a GET that restored a
// parked POST request (#948 decision 2), the consent form posting it back as a hidden field, and an
// RP posting it in a body.
//
// Without this, a consent page rendered in the locale the RP asked for would be followed by a
// signed-out page in a different one, because the confirming POST carries the parameter in its body
// (#109). Same pattern as HandleAuthorizeGet, and the return value must be assigned. The page
// language of the browser's signed-in user, which the page-language middleware applied, wins over it
// (#631 decision 4): i18n.WithLocale leaves a page language alone.
func refineLogoutLocale(r *http.Request, rawUILocales string) *http.Request {
	if uiLocales := i18n.SanitizeUILocales(rawUILocales); len(uiLocales) > 0 {
		return r.WithContext(i18n.WithLocale(r.Context(), true, uiLocales...))
	}
	return r
}

// renderLogoutConsent renders the logout consent page, carrying forward the parameters the
// confirming POST needs and NOT the id_token_hint. See logout_consent.html for why the hint is
// dropped and why state is treated differently from the other three.
//
// hint says how the request's id_token_hint was classified, and it decides one thing: whether
// client_id survives the hop. It does when no hint was supplied, because client_id is then the only
// thing that can authorize a post-logout redirect and doing so is its documented primary purpose. It
// must NOT when a hint was supplied and rejected: the confirming POST is hintless by design, so a
// surviving client_id would authorize the redirect that the rejected hint was specifically denied,
// and the detected error would become a redirect after all. RP-Initiated Logout 1.0 section 4 forbids
// that twice, once as "any operations requiring the information that failed to correctly validate
// MUST be aborted", and once as "the OP MUST not perform post-logout redirection to an RP" upon
// detecting errors (#109).
func renderLogoutConsent(w http.ResponseWriter, r *http.Request, pageRenderer PageRenderer, params logoutRequestParameters, hint hintState) {
	clientID := ""
	if hint == hintAbsent {
		clientID = params.clientID
	}

	bind := map[string]interface{}{
		"formAction":            logoutFormPath,
		"declineHref":           logoutDeclineHref(params.uiLocales, clientID),
		"postLogoutRedirectUri": params.postLogoutRedirectURI,
		"clientId":              clientID,
		"state":                 params.state,
		"statePresent":          params.statePresent,
		"uiLocales":             params.uiLocales,
	}

	err := pageRenderer.RenderTemplate(w, r, "/layouts/auth_layout.html", "/logout_consent.html", bind)
	if err != nil {
		pageRenderer.InternalServerError(w, r, err)
	}
}

// logoutDeclineHref is the declining control's destination: the declined page, carrying the
// End-User's language, and clientID, the client_id the consent page carries, so the declined page
// is drawn in that client's brand (#812 decision 5). clientID is empty when a hint was rejected, so
// that page stays in the default brand as the others do. A decline is not a logout, so it hands the
// RP nothing: no post_logout_redirect_uri or state, and never the id_token_hint (RP-Initiated
// Logout 1.0 sections 2 and 3, #152); the declined page reads client_id for its look alone.
func logoutDeclineHref(uiLocales, clientID string) string {
	query := url.Values{}
	if len(uiLocales) > 0 {
		query.Set("ui_locales", uiLocales)
	}
	if len(clientID) > 0 {
		query.Set("client_id", clientID)
	}
	if len(query) > 0 {
		return logoutDeclinedPath + "?" + query.Encode()
	}
	return logoutDeclinedPath
}

// HandleLogoutDeclinedGet renders the page an End-User lands on after declining to sign out with
// no history to go back to, or with no script to go back with: they are still signed in and can
// close the page. It reads no session and writes nothing. It honours two parameters: ui_locales, so
// the page is in the language the RP asked for (#152), and client_id, so it is drawn in that
// client's brand, which is all client_id is read for here (#812 decision 5). A client_id that names
// no client draws the page in the default brand.
func HandleLogoutDeclinedGet(pageRenderer PageRenderer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r = refineLogoutLocale(r, render.QueryOrFormValue(r, "ui_locales"))
		reqctx.NamePageClient(r.Context(), render.QueryOrFormValue(r, "client_id"))
		err := pageRenderer.RenderTemplate(w, r, "/layouts/auth_layout.html", "/logout_declined.html", map[string]interface{}{})
		if err != nil {
			pageRenderer.InternalServerError(w, r, err)
		}
	}
}

// renderLoggedOut renders the terminal page for a logout that completed without redirecting the
// End-User anywhere. Every shape that tears down but has no redirect target ends here: a hinted
// request that sent no post_logout_redirect_uri, a hintless confirmation, and a target the spec
// forbids redirecting to.
//
// redirectDeclined adds one sentence, and only when a target was supplied and refused. It names no
// failed check, so it tells the End-User why they are looking at Goiabada instead of their
// application without disclosing which URIs are registered (#109).
func renderLoggedOut(w http.ResponseWriter, r *http.Request, pageRenderer PageRenderer, redirectDeclined bool) {
	bind := map[string]interface{}{
		"redirectDeclined": redirectDeclined,
	}

	err := pageRenderer.RenderTemplate(w, r, "/layouts/auth_layout.html", "/logged_out.html", bind)
	if err != nil {
		pageRenderer.InternalServerError(w, r, err)
	}
}

// isEncryptedIDTokenHint reports whether the hint is a compact JWE (5
// dot-separated segments) rather than a compact JWS (3 segments). An encrypted
// hint must be decrypted with the client's key before validation; a plain
// signed hint is validated as-is. See OpenID Connect Core 1.0 §2 (an encrypted
// ID Token is a Nested JWT).
func isEncryptedIDTokenHint(hint string) bool {
	return strings.Count(hint, ".") == 4
}

// decryptIDTokenHint decrypts a JWE-encrypted id_token_hint. The token is a JWE
// (dir + A256GCM) whose key is derived from the client secret, per the scheme
// documented in reference/endpoints/logout.mdx and implemented in
// idtokenhint.Decrypt. client_id selects which client's secret to
// use, as required by RP-Initiated Logout for symmetrically-encrypted hints.
//
// The returned error is for the server log and never for the End-User. Every failure here means the
// hint cannot be confirmed, and the spec's answer to a hint the OP cannot confirm is to ask the
// End-User rather than to show them a diagnostic about a request their relying party built (#109).
func decryptIDTokenHint(ctx context.Context, idTokenHint, clientID string, database logoutDatabase,
	dataCipher *encryption.DataCipher) (string, error) {
	client, err := database.GetClientByClientIdentifier(ctx, nil, clientID)
	if err != nil {
		slog.ErrorContext(ctx, "unable to look up the client an id_token_hint names, so the hint cannot be decrypted",
			"client_identifier", clientID, "error", err)
		return "", errs.Wrap(err, "unable to look up the client named by client_id")
	}
	if client == nil {
		// Warn, not Error: a client_id naming no client is a request refused and handled,
		// and the caller treats the logout as hintless. Nothing here is the server failing
		// to do what it was asked (#320 decision 5).
		slog.WarnContext(ctx, "client_id names no client, so an id_token_hint cannot be decrypted",
			"client_identifier", clientID)
		return "", errs.New("client_id names no client")
	}

	clientSecret, err := dataCipher.Decrypt(client.ClientSecretEncrypted)
	if err != nil {
		slog.ErrorContext(ctx, "unable to decrypt the client secret, so an id_token_hint cannot be decrypted",
			"error", err)
		return "", errs.Wrap(err, "unable to decrypt the client secret")
	}

	decryptedToken, err := idtokenhint.Decrypt(idTokenHint, clientSecret)
	if err != nil {
		// Warn for the same reason as the no-client branch: the hint is a value the relying
		// party chose, and one this server cannot open is refused rather than failed on.
		slog.WarnContext(ctx, "unable to decrypt the id_token_hint", "error", err)
		return "", errs.Wrap(err, "unable to decrypt the id_token_hint")
	}

	return decryptedToken, nil
}

// hintState is what classifyIDTokenHint decided about a request's id_token_hint, and it has three
// values rather than two on purpose. Collapsing "supplied and rejected" into "absent" is what let a
// detected client_id/aud mismatch go on to authorize a post-logout redirect: the rejected hint
// vanished, the unauthenticated client_id beside it survived, and client_id then chose the target.
// OpenID Connect RP-Initiated Logout 1.0 section 4 forbids that twice over, once as "any operations
// requiring the information that failed to correctly validate MUST be aborted and the information
// that failed to validate MUST NOT be used", and once as "the OP MUST not perform post-logout
// redirection to an RP" upon detecting errors (#109).
type hintState int

const (
	// hintRejected is the zero value deliberately. A classification nobody filled in then asks the
	// End-User and earns no redirect, which is the fail-safe direction of the three: the worst it can
	// do is show a consent page to somebody who need not have seen one.
	hintRejected hintState = iota
	hintAbsent
	hintConfirmed
)

func (h hintState) String() string {
	switch h {
	case hintAbsent:
		return "absent"
	case hintConfirmed:
		return "confirmed"
	default:
		return "rejected"
	}
}

// hintClassification is classifyIDTokenHint's answer. client and sessionIdentifier are populated for
// hintConfirmed and left empty otherwise, so a caller that forgets to check the state still cannot
// scope a teardown or authorize a redirect from a hint that failed to validate.
type hintClassification struct {
	state             hintState
	client            *record.Client
	sessionIdentifier string
	// subject is the hint's sub, which the ownership gate found to be the session's user's whenever
	// the session is there: the logout token's sub (#784).
	subject string
	// browserSignedInToHintSession reports whether the browser currently holds a live session
	// (within its idle timeout and maximum lifetime under settings) matching the session the
	// confirmed hint names. Only then does a hinted sign-out clear the browser's session or return
	// the browser to a self-registered client (#948 decisions 3, 4 and 6).
	browserSignedInToHintSession bool
}

// rejectIDTokenHint is the one answer for a hint classifyIDTokenHint refuses: the record every
// refusal writes, and the classification the caller falls back to a hintless logout on. The gate
// rides as an attribute rather than inside the message, so the twenty rejections are one greppable
// message a collector can group and count, and Warn rather than Error because every one of them is
// a hint refused and handled (#320 decisions 4 and 5).
//
// A package function rather than a closure in classifyIDTokenHint, which it was until the review
// of #320: sloglint reads the attribute keys at a call site only for a function it can name, and a
// closure has no name to give it. It is registered under custom-funcs in .golangci.yml and in
// slogSpreadSites in core/guard, which together are what let it spread attrs below.
func rejectIDTokenHint(ctx context.Context, gate string, args ...any) (hintClassification, error) {
	attrs := make([]any, 0, len(args)+2)
	attrs = append(attrs, "gate", gate)
	attrs = append(attrs, args...)
	slog.WarnContext(ctx, "id_token_hint rejected", attrs...)
	return hintClassification{state: hintRejected}, nil
}

// classifyIDTokenHint decides whether a request's id_token_hint can be trusted, and returns which of
// the three states it is in along with the client and session a confirmed hint names.
//
// The error return is reserved for the two lookups that decide whether the hint's session may be
// trusted: the session the hint's sid names, and the user its sub names. Every other failure is a
// rejection, because a hint the OP cannot confirm is not an error to report, it is a reason to ask
// the End-User. RP-Initiated Logout 1.0 section 2: "the OP MUST ask the End-User this question if an
// id_token_hint was not provided or if the supplied ID Token does not belong to the current OP
// session with the RP and/or currently logged in End-User".
//
// Three properties are worth stating because losing any of them turns this into a hole rather than a
// bug.
//
// The hint is read for PRESENCE, not for a value. An id_token_hint supplied empty is Rejected rather
// than Absent, because the CSRF middleware exempts a cross-site POST on presence and cannot judge
// validity. If this helper read "id_token_hint=" as no hint at all, an exempted POST would take the
// no-hint branch, which tears the whole session down without consent (#109 decision 13).
//
// The claims are checked BY HAND, all of them, because the parse deliberately runs with the
// library's claims validation off. That flag is jwt.WithoutClaimsValidation() rather than an exp
// switch, so it disables every claim check the library performs; the signature survives it, since a
// signature is not a claim. Turning it off is what lets an expired hint reach the tolerance gate
// below instead of being refused before the OP has looked at the session, per RP-Initiated Logout
// 1.0 section 2: "The OP SHOULD accept ID Tokens when the RP identified by the ID Token's aud claim
// and/or sid claim has a current session or had a recent session at the OP, even when the exp time
// has passed."
//
// A confirmed hint's sub OWNS the session its sid names. Confirming one that does not lets a hint
// signed for one user tear down another user's session, silently, because the confirmed branch is the
// one that skips the consent page. That is the ownership gate at the bottom, and it is the reason the
// session is now looked up whether or not the hint has expired (#133).
//
// settings carries this OP's issuer and session lifetimes, which doLogout reads from the context
// and passes down, so this helper has no failure of its own to answer when settings are missing
// (#433, #948 decision 6).
func classifyIDTokenHint(
	r *http.Request,
	settings *record.Settings,
	database logoutDatabase,
	tokenParser TokenParser,
	dataCipher *encryption.DataCipher,
) (hintClassification, error) {
	sessionIdentifier, _ := reqctx.SessionIdentifierFrom(r.Context())
	return classifyIDTokenHintParams(r.Context(), readLogoutParameters(r), sessionIdentifier, settings, database, tokenParser, dataCipher)
}

// classifyIDTokenHintParams runs the hint classification over params and browserSessionIdentifier.
// Passing an empty browserSessionIdentifier leaves out the comparison with the browser's session:
// HandleLogoutPost does this when deciding whether to park a hinted POST, because a cross-site POST
// arrives without the SameSite=Lax session cookie and the redirected GET runs the full comparison
// against the browser's session (#948 decision 1).
func classifyIDTokenHintParams(
	ctx context.Context,
	params logoutRequestParameters,
	browserSessionIdentifier string,
	settings *record.Settings,
	database logoutDatabase,
	tokenParser TokenParser,
	dataCipher *encryption.DataCipher,
) (hintClassification, error) {

	hint, present := params.idTokenHint, params.idTokenHintPresent
	if !present {
		return hintClassification{state: hintAbsent}, nil
	}
	if len(hint) == 0 {
		return rejectIDTokenHint(ctx, "presence", "reason", "id_token_hint was supplied with an empty value")
	}

	// Presence-aware, like the hint above and for the same reason: the client_id gate further down
	// fires when the parameter is PRESENT, and a value-only read cannot tell "client_id=" from no
	// client_id at all. See the comment on that gate for why the difference matters (#109).
	clientID, clientIDPresent := params.clientID, params.clientIDPresent

	// An encrypted hint is a Nested JWT (OpenID Connect Core 1.0 section 2) and must be decrypted
	// before anything can be read from it. The key derives from a client secret, so client_id is what
	// says whose. This one reads the value rather than the presence, correctly: an empty client_id
	// selects no key whether it was supplied empty or left out.
	if isEncryptedIDTokenHint(hint) {
		if len(clientID) == 0 {
			return rejectIDTokenHint(ctx, "JWE key selection", "reason", "an encrypted id_token_hint needs client_id to select the key")
		}
		decrypted, err := decryptIDTokenHint(ctx, hint, clientID, database, dataCipher)
		if err != nil {
			// decryptIDTokenHint has already logged which half failed.
			return rejectIDTokenHint(ctx, "JWE decryption")
		}
		hint = decrypted
	}

	idToken, err := tokenParser.DecodeAndValidateTokenString(ctx, hint, false)
	if err != nil || idToken == nil {
		return rejectIDTokenHint(ctx, "parse and signature", "error", err)
	}

	// Is this an ID Token at all? Without this gate a session-bound ACCESS token satisfies every
	// other check here whenever a resource identifier happens to equal a client identifier, which
	// nothing in the product prevents: client identifiers are checked for uniqueness against clients
	// and resource identifiers against resources, and no code compares the two namespaces. An access
	// token carries iss, sub, iat, nbf, exp and a session-bound sid, and its aud is the resource
	// identifier, so GetClientByClientIdentifier resolves it under the collision. Confirming it would
	// skip the consent page entirely and end that client's half of the session (#109).
	//
	// The JOSE header must be an ID Token's too: a logout token carries no typ claim, is signed with
	// the same key and names sub, sid and aud, so every claim gate below would take it for an ID
	// Token, and an access token's header says at+jwt (#784 decision 12).
	if typ, _ := idToken.Header["typ"].(string); !issuance.HasIDTokenHeader(idToken.Header) {
		return rejectIDTokenHint(ctx, "ID-Token shape", "reason", "the JOSE header typ is not an ID Token's", "header_typ", typ)
	}
	if typ := idToken.StringClaim("typ"); issuance.IsNotIDTokenTyp(typ) {
		return rejectIDTokenHint(ctx, "ID-Token shape", "reason", "typ names a token that is not an ID Token", "typ", typ)
	}

	// sub and iat are REQUIRED on an ID Token by OpenID Connect Core 1.0 section 2, and RP-Initiated
	// Logout 1.0 section 2 defines this parameter as an "ID Token previously issued by the OP", so
	// establishing ID-Token shape belongs here. They do not close the access-token hole above on
	// their own, since an access token carries both.
	//
	// Kept rather than measured and discarded: the ownership gate at the bottom compares it against
	// the owner of the session sid names.
	subject := idToken.StringClaim("sub")
	if len(subject) == 0 {
		return rejectIDTokenHint(ctx, "ID-Token shape", "reason", "sub is missing or empty")
	}
	if _, ok := idToken.IntClaim("iat"); !ok {
		return rejectIDTokenHint(ctx, "ID-Token shape", "reason", "iat is missing or is not an integral number")
	}

	hintIssuer := idToken.StringClaim("iss")
	if len(hintIssuer) == 0 {
		return rejectIDTokenHint(ctx, "iss", "reason", "iss is missing")
	}
	if hintIssuer != settings.Issuer {
		return rejectIDTokenHint(ctx, "iss", "reason", "iss is not this server", "iss", hintIssuer)
	}

	// StringClaim yields "" for an aud that arrived as an array, which is right for a hint: an ID
	// Token this server issues has exactly one audience, the client identifier.
	clientIdentifier := idToken.StringClaim("aud")
	if len(clientIdentifier) == 0 {
		return rejectIDTokenHint(ctx, "aud", "reason", "aud is missing, or is not a single string")
	}

	// RP-Initiated Logout 1.0 section 2: "When both client_id and id_token_hint are present, the OP
	// MUST verify that the Client Identifier matches the one used when issuing the ID Token."
	//
	// PRESENT, not non-empty. "client_id=" is a parameter the request carried, and an empty string is
	// not a Client Identifier valid at this server, so it fails the check and rejects the hint exactly
	// as a wrong client_id does. Reading it as absent would skip a MUST on a parameter that arrived.
	// RP-Initiated Logout is silent on empty-valued parameters; RFC 6749 section 3.1's "Parameters
	// sent without a value MUST be treated as if they were omitted from the request" is stated for the
	// OAuth authorization endpoint and is not carried into this one, which serializes per OpenID
	// Connect Core's Query String and Form Serialization instead.
	//
	// What it costs a caller who sends "client_id=" beside an otherwise good hint: a consent page
	// instead of a silent logout, a whole-session teardown instead of a per-client one, and no
	// post-logout redirect. That is the same price any non-matching client_id already pays here, and
	// the fail-safe direction of both (#109).
	//
	// Compared before the lookup so a mismatch costs no query.
	if clientIDPresent && clientID != clientIdentifier {
		return rejectIDTokenHint(ctx, "client_id", "reason", "client_id does not match the aud the hint is signed over",
			"client_identifier", clientID, "aud", clientIdentifier)
	}

	client, err := database.GetClientByClientIdentifier(ctx, nil, clientIdentifier)
	if err != nil {
		// Rejected rather than propagated, unlike the expiry lookup below. This runs before any
		// teardown, so a 500 here would put the End-User on a terminal page while still signed in,
		// which is the defect #109 exists to remove. Rejecting instead widens the teardown from
		// per-client to whole-session and forbids the redirect, which is the fail-safe direction.
		return rejectIDTokenHint(ctx, "aud", "reason", "the client lookup failed", "aud", clientIdentifier, "error", err)
	}
	if client == nil {
		return rejectIDTokenHint(ctx, "aud", "reason", "aud names no client", "aud", clientIdentifier)
	}

	now := time.Now().UTC()

	// nbf is optional on an ID Token, but a present one still binds. Raw map presence rather than a
	// zero-value test, so a present-but-malformed nbf is refused instead of read as absent.
	if _, hasNbf := idToken.Claims["nbf"]; hasNbf {
		nbf, ok := idToken.IntClaim("nbf")
		if !ok {
			return rejectIDTokenHint(ctx, "nbf", "reason", "nbf is present and is not an integral number")
		}
		if time.Unix(nbf, 0).After(now) {
			return rejectIDTokenHint(ctx, "nbf", "reason", "nbf is in the future")
		}
	}

	// exp must still be THERE. Decision 14 tolerates a past exp, not a missing one: a hint with no
	// expiry at all is an indefinitely replayable forced-logout token, which is what the tolerance
	// below is bounded to avoid becoming.
	exp, ok := idToken.IntClaim("exp")
	if !ok {
		return rejectIDTokenHint(ctx, "exp", "reason", "exp is missing or is not an integral number")
	}

	sid := idToken.StringClaim("sid")
	if len(sid) == 0 {
		return rejectIDTokenHint(ctx, "sid", "reason", "sid is missing")
	}

	// Check whether the browser is currently signed in to another session, which conflicts with the
	// hint and requires asking the user (RP-Initiated Logout 1.0 section 2). A session past its idle
	// timeout or maximum lifetime counts as not signed in: it is no current sign-in to conflict with
	// (#948 decision 6).
	if len(browserSessionIdentifier) > 0 && sid != browserSessionIdentifier {
		browserSession, browserErr := database.GetUserSessionBySessionIdentifier(ctx, nil, browserSessionIdentifier)
		if browserErr != nil {
			return hintClassification{}, browserErr
		}
		if sessionLive(settings, browserSession) {
			// Not an error and not a 500, which is what it used to be. The spec's answer to a hint
			// that does not belong to the current session is to ask the End-User, and a user whose
			// session was reaped or replaced between signing in and logging out reaches this with
			// nobody at fault.
			return rejectIDTokenHint(ctx, "sid", "reason", "sid names a different session than the browser's")
		}
	}

	// One lookup, read by the browser-session check below, the expiry-tolerance branch and the
	// ownership gate after it. It used to sit inside the expiry branch, so a hint that had not
	// expired never loaded the session at all and there was nothing to compare its sub against.
	userSession, err := database.GetUserSessionBySessionIdentifier(ctx, nil, sid)
	if err != nil {
		// Propagated rather than read as "no such session". A database failure and a row that is
		// not there have different answers, and conflating them would decide whether an expired
		// hint is honoured, and whether an ownership mismatch is seen, on the database's health. The
		// caller surfaces this as a 500, and the teardown reads the same row through the same call,
		// so it would have failed anyway.
		return hintClassification{}, err
	}

	if time.Unix(exp, 0).Before(now) {
		if userSession == nil {
			return rejectIDTokenHint(ctx, "expiry tolerance", "reason", "exp has passed and sid names no live session")
		}
		// "Recent session" has exactly one meaning in this codebase: the row is still there.
		slog.InfoContext(ctx, "accepting an expired id_token_hint because its session is still live",
			"aud", clientIdentifier)
	}

	// Does the session this hint names belong to the End-User the hint is signed over? An artifact
	// carrying both a user identity and a session identifier may act on that session only when the
	// two agree, and until this gate existed nothing here compared them: sub was read for presence
	// and sid was read for whether it matched the browser's cookie, never for whose it was.
	//
	// Rejecting is the required outcome and not merely the cautious one. RP-Initiated Logout 1.0
	// section 2: "the OP MUST ask the End-User this question if an id_token_hint was not provided or
	// if the supplied ID Token does not belong to the current OP session with the RP and/or currently
	// logged in End-User". A hint signed for one user over another user's session is exactly that,
	// and hintConfirmed is the one branch that does not ask. The same section adds that a sid not
	// corresponding to a session at the OP SHOULD be treated as suspect.
	//
	// A session row that is not there skips the gate, deliberately. Ownership cannot be decided
	// without it, sessions are swept after hours while the grants naming them last far longer, and a
	// swept session is the ordinary state of a healthy older hint (#133).
	//
	// Nothing legitimate reaches the refusal: a code's user and the owner of the session it names
	// always agree once the ceremony is bound to a session it owns, and session ownership never
	// changes afterwards, so only an artifact issued before that rule existed can disagree.
	if userSession != nil {
		user, err := database.GetUserBySubject(ctx, nil, subject)
		if err != nil {
			// Propagated, like the session lookup above and unlike the client lookup further up. Both
			// of these decide whether the hint's session may be trusted at all, and answering that on
			// the database's health is what the comment above refuses to do.
			return hintClassification{}, err
		}
		if user == nil || user.ID != userSession.UserID {
			return rejectIDTokenHint(ctx, "session ownership", "reason", "sid names a session that does not belong to sub")
		}
	}

	// The browser is signed in to the session the hint names only when its session cookie names
	// this same sid and the session row is still within its idle timeout and maximum lifetime
	// (#948 decisions 3 and 6).
	browserSignedInToHintSession := len(browserSessionIdentifier) > 0 &&
		browserSessionIdentifier == sid &&
		sessionLive(settings, userSession)

	return hintClassification{
		state:                        hintConfirmed,
		client:                       client,
		sessionIdentifier:            sid,
		subject:                      subject,
		browserSignedInToHintSession: browserSignedInToHintSession,
	}, nil
}

// handleExistingSessionOnLogout performs the per-client teardown a CONFIRMED id_token_hint earns:
// delete this client's row on the session, and the session row itself when that client was the last
// one on it, and revoke this client's session-bound grants from the session, its refresh tokens and
// its codes not yet redeemed, whether or not other clients share it (#135 decision 9). The sign-out's
// existing entries are written as before, and revoked_sign_out_grants beside them.
//
// Per-client rather than whole-session, because #129 decided that logging one client out must not
// stop the session-bound tokens of the other clients sharing that session, and #135 kept that: the
// client's offline grants and every other client's grants are untouched.
//
// The sid guard this used to open with is gone. Whether the hint names the browser's session is part
// of whether the hint can be confirmed at all, and classifyIDTokenHint decides that before anything
// reaches here. It used to be decided here, by returning an error the caller turned into a 500, which
// is what a user whose session had merely been reaped or replaced saw (#109 decision 11).
//
// A lookup or delete failure is returned so the caller can surface a 500. A session row that is not
// there is nothing to tear down rather than a failure, and those two used to be one branch returning
// a variable that was sometimes nil to mean both (#109 item 4).
//
// The client whose part ended is told with a logout token naming the user and the session, after the
// audit events, when the session was still valid under settings; the other apps on the session are
// told nothing, since their part did not end (#784 decisions 1 and 2). Whether it was the session's
// last app is read under the session's row (revocation.EndClientPartTx), so an app a sign-in adds to
// the session at the same moment keeps the session rather than being deleted with it untold.
func handleExistingSessionOnLogout(
	r *http.Request,
	settings *record.Settings,
	hint hintClassification,
	database logoutDatabase,
	auditLogger AuditLogger,
	logoutTokens logoutTokenSender,
) error {
	end, err := revocation.EndClientPartTx(r.Context(), database, hint.sessionIdentifier, hint.client.ClientIdentifier)
	if err != nil {
		return err
	}
	if end.Ended == nil {
		return nil
	}
	userSession, sessionClient := end.Session, end.Ended

	// "" rather than a subject, and the key stays: /auth/logout carries no bearer token --
	// authHeaderToContext is mounted on /userinfo and the /api/ groups and nowhere else -- so there
	// is no caller identity to read here, and "" is what this row has always carried. The actor is
	// this event's own user_id, which is where an auditor reads it (#385).
	auditLogger.Log(r.Context(), audit.EventDeletedUserSessionClient, map[string]interface{}{
		"user_id":         userSession.UserID,
		"user_session_id": userSession.ID,
		"client_id":       sessionClient.Client.ID,
		"logged_in_user":  "",
	})
	revocation.LogRevokedSignOutGrants(r.Context(), auditLogger, end)

	if end.SessionDeleted {
		// "" for the reason given above: no bearer token reaches /auth/logout, and the actor is this
		// event's own user_id. The session went, so it is recorded as every other deletion of one is,
		// with the reason the sign-out without a hint gives (#564).
		auditLogger.Log(r.Context(), audit.EventDeletedUserSession, map[string]interface{}{
			"user_session_id": userSession.ID,
			"user_id":         userSession.UserID,
			"logged_in_user":  "",
			"reason":          audit.DeletedUserSessionSignedOut,
		})
		auditLogger.Log(r.Context(), audit.EventLogout, map[string]interface{}{
			"user_id":            userSession.UserID,
			"session_identifier": hint.sessionIdentifier,
			"logged_in_user":     "",
		})
	}

	if sessionLive(settings, userSession) {
		if delivery, tells := backchannel.SessionClientDelivery(&sessionClient.Client, userSession, hint.subject); tells {
			logoutTokens.Send(r.Context(), settings.Issuer, []backchannel.Delivery{delivery})
		}
	}

	return nil
}

// sessionLive reports whether userSession exists and is still within its idle timeout and maximum
// lifetime under settings: only then does ending it, or an app's part of it, tell its apps (#784
// decision 1), and only then do /auth/logout's browser-side rules count the browser as signed in
// to it (#948 decision 6).
func sessionLive(settings *record.Settings, userSession *record.UserSession) bool {
	if userSession == nil {
		return false
	}
	return revocation.LiveUnder(settings.UserSessionIdleTimeoutInSeconds, settings.UserSessionMaxLifetimeInSeconds)(userSession)
}

// HandleLogoutPost serves POST /auth/logout.
//
// A hintless POST is the confirmation of the "Do you want to sign out?" page: the origin check
// required it to come from this origin, so doLogout runs it directly.
//
// A POST carrying an id_token_hint is cross-site-exempt and arrives without the browser's
// SameSite=Lax session cookie, so it ends nothing and writes nothing to the browser's session (#948
// decisions 1 and 7). It checks the hint without comparing it to the browser's session and answers
// in one of three ways: a passing hint is parked under a one-time handle for five minutes and
// answered 303 See Other to GET /auth/logout?request_handle=… (with Cache-Control: no-store); a
// failing hint keeps the 303 to GET /auth/logout without the hint or client_id; a database failure
// in the session/user lookups or the park answers 500.
func HandleLogoutPost(
	pageRenderer PageRenderer,
	httpSession sessionstore.Store,
	database logoutPostDatabase,
	tokenParser TokenParser,
	auditLogger AuditLogger,
	dataCipher *encryption.DataCipher,
	logoutTokens logoutTokenSender,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			pageRenderer.InternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}

		params := readLogoutParameters(r)
		r = refineLogoutLocale(r, params.uiLocales)

		if !params.idTokenHintPresent {
			doLogout(w, r, settings, params, pageRenderer, httpSession, database, tokenParser, auditLogger, dataCipher, logoutTokens)
			return
		}

		hint, err := classifyIDTokenHintParams(r.Context(), params, "", settings, database, tokenParser, dataCipher)
		if err != nil {
			pageRenderer.InternalServerError(w, r, err)
			return
		}
		if hint.state != hintConfirmed {
			redirectToHintlessLogout(w, r, params)
			return
		}

		reqctx.NamePageClient(r.Context(), hint.client.ClientIdentifier)
		handle, err := parkedrequest.Park(r.Context(), database, parkedrequest.EndpointLogout, params.parkedForm())
		if err != nil {
			pageRenderer.InternalServerError(w, r, err)
			return
		}

		w.Header().Set("Cache-Control", "no-store")
		location := logoutFormPath + "?" + url.Values{parkedrequest.HandleParameter: {handle}}.Encode()
		http.Redirect(w, r, location, http.StatusSeeOther)
	}
}

// doLogout runs a sign-out for GET /auth/logout (directly or after consuming a parked handle) and
// for a hintless confirming POST /auth/logout. Four steps, and the design is in keeping them
// independent:
//
//  1. Classify the id_token_hint into confirmed, absent or rejected.
//  2. Decide whether the End-User has to be asked.
//  3. Resolve the redirect target, which is only ever a question about the RESPONSE.
//  4. Tear down and respond, reading nothing step 3 produced.
//
// Step 4 not reading step 3 is the fix for #109's first item and its six siblings at once. Every
// error path in this endpoint used to return before both the database teardown and the cookie wipe,
// so a request the OP considered malformed rendered a page saying so and left the user signed in.
// Hint validity now decides only whether the End-User is asked, redirect-target validity decides only
// whether a redirect happens, and neither decides whether the logout happens.
func doLogout(
	w http.ResponseWriter,
	r *http.Request,
	settings *record.Settings,
	params logoutRequestParameters,
	pageRenderer PageRenderer,
	httpSession sessionstore.Store,
	database logoutDatabase,
	tokenParser TokenParser,
	auditLogger AuditLogger,
	dataCipher *encryption.DataCipher,
	logoutTokens logoutTokenSender,
) {
	// 1. Classify.
	browserSessionID, _ := reqctx.SessionIdentifierFrom(r.Context())
	hint, err := classifyIDTokenHintParams(r.Context(), params, browserSessionID, settings, database, tokenParser, dataCipher)
	if err != nil {
		// Classification propagates a failure instead of rejecting for one narrow reason: a database
		// fault in either of the two lookups that decide whether the hint's session may be trusted,
		// the session its sid names and the user its sub names. Everything else is a rejection,
		// because a hint the OP cannot confirm is a reason to ask rather than an error to report.
		pageRenderer.InternalServerError(w, r, err)
		return
	}

	// The sign-out's pages are drawn in the brand of the client the request names: the one a
	// confirmed hint was issued to, or with no hint the one client_id names, which is trusted for the
	// look alone, as an authorization request's is. A rejected hint names none, so every page of it
	// is drawn in the default brand, as the consent page it renders drops client_id (#812 decision 5).
	// A client_id that names no client draws the pages in the default brand too.
	switch hint.state {
	case hintConfirmed:
		reqctx.NamePageClient(r.Context(), hint.client.ClientIdentifier)
	case hintAbsent:
		reqctx.NamePageClient(r.Context(), params.clientID)
	}

	// 2. Decide whether to ask. RP-Initiated Logout 1.0 section 2: "the OP MUST ask the End-User this
	// question if an id_token_hint was not provided or if the supplied ID Token does not belong to the
	// current OP session with the RP and/or currently logged in End-User".
	switch {
	case hint.state == hintConfirmed:
		// The hint names a client and a session and validates, so there is nobody to ask.

	case hint.state == hintAbsent && r.Method == http.MethodPost:
		// The confirming submission of the consent page. A hintless POST is not CSRF-exempt, so it
		// had to pass the origin check, so it was submitted by a document served from this origin.
		// That is what makes it consent rather than a cross-site request, and it is why the consent
		// form drops the hint (#109 decision 13). It used to be a CSRF token that carried this
		// argument; #155 replaced the token with the origin check, and the conclusion is unchanged.

	default:
		// Absent on GET, or rejected on GET. Ask.
		renderLogoutConsent(w, r, pageRenderer, params, hint.state)
		return
	}

	// 3. Resolve the redirect target, independently of step 2 above and of step 4 below.
	postLogoutRedirectURI := params.postLogoutRedirectURI
	location := ""
	if len(postLogoutRedirectURI) > 0 {
		// A confirmed hint carries its own client, resolved from the aud it is signed over. Only step
		// 2's second row reaches here with no hint, and there the sole thing that can authorize a
		// target is client_id, which is that parameter's documented primary purpose: RP-Initiated
		// Logout 1.0 section 2, "The most common use case for this parameter is to specify the Client
		// Identifier when post_logout_redirect_uri is used but id_token_hint is not". That is the
		// "other means of confirming the legitimacy of the post-logout redirection target" section 3
		// requires before an OP may redirect.
		//
		// A rejected hint never arrives here at all, because step 2 always asks first, and the consent
		// page it renders drops client_id. That is how a detected error is kept from becoming a
		// redirect (#109 decision 15).
		//
		// A self-registered client earns a post-logout redirect only when the browser is currently
		// signed in to the live session the confirmed hint names: an ID token alone proves that
		// somebody signed in to the client, not that the person at this browser did (RFC 9700
		// section 4.11.2, #948 decision 4).
		client := hint.client
		if hint.state == hintAbsent {
			client = clientForPostLogoutRedirect(r.Context(), params.clientID, database)
		} else if client != nil && client.CreatedViaDCR && !hint.browserSignedInToHintSession {
			slog.WarnContext(r.Context(), "id_token_hint names a self-registered client and the browser is not signed in to the hinted session, not redirecting",
				"client_identifier", client.ClientIdentifier)
			client = nil
		}
		location = postLogoutRedirectLocation(r, database, client, params)
	}

	// 4. Tear down, which the step above cannot prevent.
	if hint.state == hintConfirmed {
		// Scoped to the client the hint's SIGNED aud names. client_id is never allowed to scope a
		// teardown, because it is unauthenticated and a caller could name any client; it is trusted
		// only for deciding whether a supplied URI is registered to the client it names, which is
		// self-limiting (#109).
		if err := handleExistingSessionOnLogout(r, settings, hint, database, auditLogger, logoutTokens); err != nil {
			// A failed teardown is the one thing here that does deserve a 500: the End-User is still
			// signed in and saying otherwise would be a lie. Contrast the redirect resolution above,
			// whose failures deliberately degrade to "no redirect".
			pageRenderer.InternalServerError(w, r, err)
			return
		}
		// EventLogout is emitted inside, and only when the session row itself goes, which is what this
		// path did before the rewrite and what decision 3 keeps.
	} else {
		// No client to scope to, so the whole session goes (#109 decision 2).
		sessionIdentifier, _ := reqctx.SessionIdentifierFrom(r.Context())

		userID := int64(0)
		if len(sessionIdentifier) > 0 {
			var err error
			userID, err = deleteWholeUserSession(r, settings, sessionIdentifier, database, auditLogger, logoutTokens)
			if err != nil {
				pageRenderer.InternalServerError(w, r, err)
				return
			}
		}

		// Unconditional, as before, so a logout with no usable session still records the attempt.
		// There being no session to end is not a failure: it may have been reaped or ended from
		// another device, and the End-User asking to leave has got what they asked for either way.
		// "" rather than a subject, and the key stays: /auth/logout carries no bearer token,
		// so there is no caller identity to read, and "" is what this row has always
		// carried. The actor is this event's own user_id (#385).
		auditLogger.Log(r.Context(), audit.EventLogout, map[string]interface{}{
			"user_id":            userID,
			"session_identifier": sessionIdentifier,
			"logged_in_user":     "",
		})
	}

	// 5. Respond.
	// A sign-out with a confirmed hint clears the browser's session only when the browser is signed
	// in to the session the hint names (#948 decisions 3, 6 and 7). A hintless confirming POST
	// always clears the browser's session.
	clearBrowserSession := hint.state != hintConfirmed || hint.browserSignedInToHintSession
	finishLogout(w, r, pageRenderer, httpSession, location, len(postLogoutRedirectURI) > 0, clearBrowserSession)
}

// redirectToHintlessLogout answers a POST whose id_token_hint could not be confirmed with a 303 back
// to the GET binding, carrying what the consent page still needs and dropping the two parameters it
// must not have.
//
// Why a redirect rather than simply rendering the consent page here. The original reason has
// expired and is worth recording, because it is the kind that looks live until someone checks it.
// The CSRF exemption the POST binding needs keys on the hint being PRESENT, since middleware cannot
// judge whether a hint is genuine. gorilla/csrf returned from its handler on that skip flag before
// saving its cookie and attaching its token, so a consent page rendered on such a request carried an
// empty token field while its own confirming POST was hintless, therefore not exempt, therefore
// refused: an End-User stranded on a page they could not submit while still signed in. There is no
// token now (#155). Protection is the origin check, a page served from here is a document at our own
// origin whichever binding produced it, and its confirming POST is same-origin either way, so the
// trap is gone.
//
// The redirect stays because it is the behaviour #109 landed and what the tests pin, and because it
// keeps an independent property: the End-User ends on a GET, so a reload or a back-navigation does
// not resubmit the failed POST. Do not read the exemption as the reason for it any more (#109, #155).
//
// id_token_hint is dropped, and not to prevent a loop: the follow-up is a GET, and the switch above
// sends a rejected hint on any method but POST to the consent page, so sending the hint back would
// terminate rather than return here. It is dropped because carrying it puts an ID token in the
// address bar of a top-level navigation, its history and its referrers, which is the exposure the
// POST binding exists to avoid, and because feeding input already judged unusable into the next
// request gives that request nothing it can act on anyway.
// client_id is dropped because the follow-up GET is then the hint-absent shape, where client_id is
// what authorizes a post-logout redirect: keeping it would hand the request the redirect authority a
// rejected hint is specifically denied. With no client_id nothing validates the target, so the
// End-User is signed out and lands on the signed-out page with the "we could not return you" note,
// which is the intended outcome for a hint that failed to validate (#109 decision 15).
func redirectToHintlessLogout(w http.ResponseWriter, r *http.Request, params logoutRequestParameters) {
	query := url.Values{}
	if len(params.postLogoutRedirectURI) > 0 {
		query.Set("post_logout_redirect_uri", params.postLogoutRedirectURI)
	}
	// Presence-aware, so a state supplied empty survives as "state=" and an absent one stays absent,
	// which is the contract the consent form's hidden field keeps too (#109 decision 16).
	if params.statePresent {
		query.Set("state", params.state)
	}
	if len(params.uiLocales) > 0 {
		query.Set("ui_locales", params.uiLocales)
	}

	location := logoutFormPath
	if encoded := query.Encode(); len(encoded) > 0 {
		location += "?" + encoded
	}

	w.Header().Set("Cache-Control", "no-store")
	// 303 rather than 302, because the browser must re-request by GET and that is what the status
	// means: RFC 7231 section 6.4.4, "the user agent ... performing a retrieval request on the
	// alternate URI ... using the GET method".
	http.Redirect(w, r, location, http.StatusSeeOther)
}

// deleteWholeUserSession ends the whole OP session named by the browser's cookie and returns the
// user it belonged to, or 0 when there was no such row.
//
// Whole-session, not per-client, because a request that named no client has nothing to scope a
// per-client teardown to. Deleting the row is what stops the session-bound refresh tokens
// immediately, since RequireValidSession resolves it; offline grants survive, which is OIDC Core
// section 11's reading and the one #129 adopted for the hinted path. The child rows in
// user_session_clients go with the parent on every engine, on the fk_user_sessions_clients cascade
// that revocation.TerminateUserSessionTx already relies on.
//
// A lookup or delete failure is returned so the caller can surface a 500; a row that is simply not
// there is not an error, it is nothing to tear down. Those two used to be one branch returning a
// variable that was sometimes nil to mean both (#109 item 4).
//
// A session still valid under settings tells every app on it with a back-channel logout URI, after
// the audit event (#784 decisions 1 and 2). Its apps are read in the deletion's own transaction,
// under the session's row and before the deletion takes their rows with it, so an app a ceremony
// adds to the session at the same moment is either told or finds the session gone. The user's
// subject is read before the transaction, which then reads no users row while holding a session's.
func deleteWholeUserSession(
	r *http.Request,
	settings *record.Settings,
	sessionIdentifier string,
	database logoutDatabase,
	auditLogger AuditLogger,
	logoutTokens logoutTokenSender,
) (int64, error) {
	userSession, err := database.GetUserSessionBySessionIdentifier(r.Context(), nil, sessionIdentifier)
	if err != nil {
		return 0, err
	}
	if userSession == nil {
		return 0, nil
	}

	var deliveries []backchannel.Delivery
	if sessionLive(settings, userSession) {
		deliveries, err = endLiveUserSession(r.Context(), database, userSession)
	} else {
		err = database.DeleteUserSession(r.Context(), nil, userSession.ID)
	}
	if err != nil {
		return 0, err
	}

	// "" rather than a subject, and the key stays: /auth/logout carries no bearer token, so
	// there is no caller identity to read, and "" is what this row has always carried. The
	// actor is this event's own user_id, the session's user (#385, #780).
	auditLogger.Log(r.Context(), audit.EventDeletedUserSession, map[string]interface{}{
		"user_session_id": userSession.ID,
		"user_id":         userSession.UserID,
		"logged_in_user":  "",
		"reason":          audit.DeletedUserSessionSignedOut,
	})
	logoutTokens.Send(r.Context(), settings.Issuer, deliveries)

	return userSession.UserID, nil
}

// endLiveUserSession deletes userSession and answers the logout tokens for the apps it served, read
// under its row before the deletion. A row already gone, ended by someone else meanwhile, names no
// app: that end tells them. A user already gone names nobody either, since deleting a user takes
// their sessions with it.
func endLiveUserSession(ctx context.Context, database logoutDatabase, userSession *record.UserSession) ([]backchannel.Delivery, error) {
	user, err := database.GetUserByID(ctx, nil, userSession.UserID)
	if err != nil {
		return nil, err
	}

	var deliveries []backchannel.Delivery
	err = database.RunInTransaction(ctx, func(tx *sql.Tx) error {
		deliveries = nil
		held, acquireErr := database.AcquireUserSessionRow(ctx, tx, userSession.SessionIdentifier)
		if acquireErr != nil {
			return acquireErr
		}
		if !held {
			return nil
		}
		if user != nil {
			read, readErr := backchannel.SessionDeliveries(ctx, database, tx, userSession, user.Subject)
			if readErr != nil {
				return readErr
			}
			deliveries = read
		}
		return database.DeleteUserSession(ctx, tx, userSession.ID)
	})
	if err != nil {
		return nil, err
	}
	return deliveries, nil
}

// clientForPostLogoutRedirect resolves the client whose registered URIs may authorize a post-logout
// redirect for a request that carried no confirmable id_token_hint. Returns nil for a client_id that
// is absent, unknown or unreadable, or that names a self-registered client, and nil means no redirect.
//
// client_id is unauthenticated, so a caller can name any client. It is trusted for exactly one
// thing, deciding whether a supplied URI is registered to the client it names, which is
// self-limiting because the URI has to be in that client's set already. It is never allowed to
// scope a teardown: only an id_token_hint, whose aud is signed, does that.
//
// A database failure here returns nil rather than propagating, which is deliberate. This runs before
// the teardown, so turning it into a 500 would put the End-User back on a terminal page while still
// signed in, which is the defect #109 exists to remove. Losing a redirect is the safe direction; the
// reason is logged.
func clientForPostLogoutRedirect(ctx context.Context, clientID string, database logoutDatabase) *record.Client {
	if len(clientID) == 0 {
		// RP-Initiated Logout 1.0 section 3: "if it is not supplied with post_logout_redirect_uri,
		// the OP MUST NOT perform post-logout redirection unless the OP has other means of
		// confirming the legitimacy of the post-logout redirection target". With neither a hint nor
		// a client_id there are no such means.
		slog.WarnContext(ctx, "post_logout_redirect_uri supplied with no id_token_hint and no client_id, not redirecting")
		return nil
	}

	client, err := database.GetClientByClientIdentifier(ctx, nil, clientID)
	if err != nil {
		slog.ErrorContext(ctx, "unable to look up the client named by client_id, not redirecting",
			"client_identifier", clientID, "error", err)
		return nil
	}
	if client == nil {
		slog.WarnContext(ctx, "client_id names no client, not redirecting", "client_identifier", clientID)
		return nil
	}
	if client.CreatedViaDCR {
		// A self-registered client's URIs confirm nothing about a target: whoever registered the
		// client chose them, with no account, so honouring one here would make this server's own
		// sign-out page a redirector to a host the caller picked. RFC 9700 section 4.11.2 is the
		// same reason ClientErrorResponder.RedirectWillBeEmitted never redirects an error to such a
		// client. A confirmed hint earns the redirect only when the browser is currently signed in
		// to the live session the hint names, enforced in doLogout (#682, #948 decision 4).
		slog.WarnContext(ctx, "client_id names a self-registered client and there is no id_token_hint, not redirecting",
			"client_identifier", clientID)
		return nil
	}

	return client
}

// postLogoutRedirectLocation returns the Location value for the post-logout redirect, or "" when the
// request has not earned one. A nil client always returns "", which is how a rejected id_token_hint
// is denied a redirect however valid the client_id beside it looks.
//
// The match is exact, as OpenID Connect RP-Initiated Logout 1.0 section 2 requires ("The OP also
// MUST NOT perform post-logout redirection if the post_logout_redirect_uri value supplied does not
// exactly match one of the previously registered post_logout_redirect_uris values") and as RFC 9700
// section 2.1 requires of redirect URIs generally.
//
// The set matched against is the client's sign-out redirect URIs, its post_logout_redirect_uris,
// and only that set: its redirect URIs are not sign-out targets, so a sign-out landing page never has
// to be a place an authorization code can be delivered (#147 decision 1). There is no loopback port
// flexibility here, unlike at the authorization endpoint (decision 3).
//
// A registered URI that is not an absolute URI earns no redirect either, which is the third way of
// returning "" and one of the two where the request is otherwise in order. The admin API refuses such
// an entry, but this endpoint does not depend on every stored row having passed it: emitted
// verbatim, a scheme-relative value, or one with a scheme and no authority, is a Location the user
// agent resolves against a host nobody registered (#122). The other is a registered URI that is plain
// http off the loopback interface, which would send the redirect in the clear (#590).
func postLogoutRedirectLocation(
	r *http.Request,
	database logoutDatabase,
	client *record.Client,
	params logoutRequestParameters,
) string {
	if client == nil {
		return ""
	}
	postLogoutRedirectURI := params.postLogoutRedirectURI

	// Ahead of the load, so a value that can never be redirected to costs no query. The reason is
	// its own line rather than a reuse of the "is not registered" warning below: this URI may well
	// be registered, and telling an operator it is not would send them to fix the wrong thing. The
	// URI itself is not logged, for the reason decision 4 gives at the authorization endpoint: it is
	// unbounded caller-controlled input, and the client identifier is the bounded value that finds
	// the offending row (#122).
	if !urlmatch.IsAbsoluteRedirectURI(postLogoutRedirectURI) {
		slog.WarnContext(r.Context(), "post_logout_redirect_uri is not an absolute URI, not redirecting",
			"client_identifier", client.ClientIdentifier)
		return ""
	}

	// A target that is plain http on a host other than the loopback interface would carry the
	// redirect, and the state the RP checks it with, over an unencrypted connection, which RFC 9700
	// section 2.6 forbids of an authorization response; RFC 8252 section 7.3's loopback exception is
	// what keeps http to 127.0.0.1, [::1] and localhost working. Such a row can still be registered:
	// intake refuses the shape (#575), but migration 000072 moved the admin console's bare base URL
	// here from its redirect URIs as it stood, so this is decided here and not by the match below.
	// Its own line for the reason the absolute-URI one is, naming the client and never the URI (#590
	// decision 13).
	if loopback.IsPlainHTTPOff(postLogoutRedirectURI) {
		slog.WarnContext(r.Context(), "post_logout_redirect_uri uses plain http off the loopback interface, not redirecting",
			"client_identifier", client.ClientIdentifier)
		return ""
	}

	if err := database.ClientLoadPostLogoutRedirectURIs(r.Context(), nil, client); err != nil {
		slog.ErrorContext(r.Context(), "unable to load the client's sign-out redirect URIs, not redirecting",
			"client_identifier", client.ClientIdentifier, "error", err)
		return ""
	}

	registered := false
	for _, uri := range client.PostLogoutRedirectURIs {
		if uri.URI == postLogoutRedirectURI {
			registered = true
			break
		}
	}
	if !registered {
		logUnregisteredPostLogoutRedirectURI(r.Context(), database, client, postLogoutRedirectURI)
		return ""
	}

	// Presence-aware, because "state=" and no state at all are different requests and the RP can
	// tell the difference in what comes back.
	location, err := buildPostLogoutRedirect(postLogoutRedirectURI, params.state, params.statePresent)
	if err != nil {
		slog.ErrorContext(r.Context(), "unable to build the post-logout redirect, not redirecting",
			"client_identifier", client.ClientIdentifier, "error", err)
		return ""
	}

	return location
}

// logUnregisteredPostLogoutRedirectURI writes the record for a target that is not one of the
// client's sign-out redirect URIs.
//
// A target that is one of the client's redirect URIs is the case the rule before #147 honored, so its
// record says so and names the URI: each such record is one address an operator adds to that
// client's Sign-out redirect URIs tab (#147 decision 9). The URI is logged in this case only,
// because it then equals a registered value, bounded by the column's width; every other target is
// unbounded caller input and stays off the record, as at the authorization endpoint (#122).
//
// The redirect URIs are read here, on a refused target, and never on a sign-out that is honored. A
// failure to read them loses only the precise record: the general one is written instead.
func logUnregisteredPostLogoutRedirectURI(ctx context.Context, database logoutDatabase, client *record.Client,
	postLogoutRedirectURI string) {

	if err := database.ClientLoadRedirectURIs(ctx, nil, client); err != nil {
		slog.ErrorContext(ctx, "unable to load the client's redirect URIs to describe a refused post_logout_redirect_uri",
			"client_identifier", client.ClientIdentifier, "error", err)
	} else {
		for _, uri := range client.RedirectURIs {
			if uri.URI == postLogoutRedirectURI {
				slog.WarnContext(ctx, "post_logout_redirect_uri is a redirect URI of the client but not one of its sign-out redirect URIs, not redirecting",
					"client_identifier", client.ClientIdentifier, "post_logout_redirect_uri", postLogoutRedirectURI)
				return
			}
		}
	}

	slog.WarnContext(ctx, "post_logout_redirect_uri is not registered for this client, not redirecting",
		"client_identifier", client.ClientIdentifier)
}

// finishLogout writes the terminal response and, when clearBrowserSession is true, clears the OP
// session cookie.
//
// For a hintless confirming POST, or a confirmed hint whose session the browser is currently signed
// in to, clearBrowserSession is true and the whole browser session is cleared even when the
// database teardown was scoped to one client: the cookie IS the OP session, so leaving the session
// identifier in it would keep the user signed in at the OP right after they signed out. For a
// confirmed hint when the browser is not signed in to that session (no cookie, only sign-ins in
// progress, a dead pointer, or a session past its idle timeout or maximum lifetime),
// clearBrowserSession is false: the sign-out writes nothing to the browser's session, leaving any
// sign-ins in progress intact while pageChain's shared upkeep continues as on every page (#948
// decisions 3, 6 and 7).
//
// redirectDeclined is passed through rather than derived from location being empty, so the signed-out
// page can tell "no target was asked for" from "a target was asked for and refused".
func finishLogout(
	w http.ResponseWriter,
	r *http.Request,
	pageRenderer PageRenderer,
	httpSession sessionstore.Store,
	location string,
	targetSupplied bool,
	clearBrowserSession bool,
) {
	if clearBrowserSession {
		sess, err := httpSession.Get(r, sessionkeys.AuthServerSessionName)
		if err != nil {
			pageRenderer.InternalServerError(w, r, err)
			return
		}
		sess.Values = make(map[string]any)

		// MaxAge below zero is what makes the save a deletion rather than a rewrite. Emptying
		// the values was enough when the session WAS the cookie, because an empty cookie is an
		// empty session; against a server-side store it would leave a live row holding an
		// empty blob, and the identifier naming it would keep working. Logging out has to
		// invalidate both halves, which is OWASP's "active actions ... when the user actively
		// logs out" (#266).
		sess.Options.MaxAge = -1

		if err := httpSession.Save(r, w, sess); err != nil {
			pageRenderer.InternalServerError(w, r, err)
			return
		}
	}

	if len(location) > 0 {
		//nolint:gosec // G710: a redirect URI registered on the client and matched exactly
		http.Redirect(w, r, location, http.StatusFound)
		return
	}

	renderLoggedOut(w, r, pageRenderer, targetSupplied)
}

// buildPostLogoutRedirect returns the Location value for a post-logout redirect: the
// registered URI with the RP's state written into its query, properly escaped. Building
// it by string concatenation instead is what let a state containing "+", "/", "=", "#"
// or "&" reach the RP altered or truncated, and let a registered URI that already
// carried a query gain a second "?" (#109).
//
// The construction itself is writeResponseParams, which every emitter in this package now
// shares. Its comment carries why the registered query is copied field by field rather
// than decoded and re-encoded. Keeping a second copy here is what produced #146: #109
// fixed this site and left the authorization emitters running the broken shape, so the
// defect outlived its own fix by one file.
//
// Two properties are this site's own, so changing either back is a behaviour change
// rather than a tidy-up:
//
//   - No TrimSpace. OpenID Connect RP-Initiated Logout 1.0 section 2 calls state an
//     "Opaque value used by the RP to maintain state between the logout request and the
//     callback", so the OP has no licence to alter it. Trimming would turn a
//     whitespace-only state into no state at all.
//   - statePresent, rather than a len(state) > 0 guard, is what keeps three cases
//     distinct: a state that was absent writes nothing, a state supplied empty comes back
//     as "state=", and a whitespace-only state survives byte-identical. That differs from
//     the authorization endpoint on purpose. RFC 6749 section 3.1 makes a valueless
//     parameter an omitted one there, while RP-Initiated Logout 1.0 carries no such rule
//     anywhere in the document, so the two endpoints answer "?state=" differently because
//     their two specifications do (#146).
//
// With statePresent false nothing is written, so a registered post-logout "?state=fixed"
// is kept rather than filtered: an empty params replaces no field, and the nil reserved-name
// set reserves none. That is the behaviour this function had before it delegated, preserved
// deliberately, and it is where this site parts company with the authorization emitters:
// they pass authorizationResponseParamNames and drop a registered "state" whether or not
// they emit one, because a client that sent no state should not read one back off the
// redirect carrying its authorization code. Here there is no such redirect and no such
// code, and RP-Initiated Logout 1.0 says only "If included in the logout request, the OP
// passes this value back to the RP", so a fixed post-logout state is a client's to keep
// (#146).
func buildPostLogoutRedirect(registeredURI string, state string, statePresent bool) (string, error) {
	var params []responseParam
	if statePresent {
		params = []responseParam{{"state", state}}
	}

	location, err := writeResponseParams(registeredURI, params, nil)
	if err != nil {
		return "", errs.Wrap(err, "unable to parse post-logout redirect URI")
	}

	return location, nil
}
