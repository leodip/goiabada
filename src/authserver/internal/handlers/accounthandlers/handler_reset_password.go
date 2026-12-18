package accounthandlers

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/errs"

	"github.com/leodip/goiabada/authserver/internal/accountnotice"
	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/authflow"
	"github.com/leodip/goiabada/authserver/internal/emaillinks"
	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/revocation"
	"github.com/leodip/goiabada/core/hashutil"
	"github.com/leodip/goiabada/core/i18n"
)

// forgotPasswordCodeLifetime bounds how long a password reset code stays usable
// after it is issued by HandleForgotPasswordPost, emaillinks.ResetLinkLifetime.
const forgotPasswordCodeLifetime = emaillinks.ResetLinkLifetime

// setupLinkLifetime bounds the same code while the account has no password: the link an
// administrator's "send an email to set the password" sends, emaillinks.SetupLinkLifetime.
const setupLinkLifetime = emaillinks.SetupLinkLifetime

// codeLifetime is how long the code user holds stays usable: setupLinkLifetime while the account
// has no password, which is every account created with the setup email until its user sets one, and
// forgotPasswordCodeLifetime once it has one.
func codeLifetime(user *record.User) time.Duration {
	if user.PasswordHash == "" {
		return setupLinkLifetime
	}
	return forgotPasswordCodeLifetime
}

// The reasons a reset request is refused, as recorded in the audit entry.
//
// The whole vocabulary changed with #112, because the states the handler can distinguish
// changed. It used to emit missing_code_or_email, unknown_email, no_code_issued,
// code_mismatch and code_expired, all read off ?email= and ?code=. The link now carries the
// code alone, the code is validated once on the first hop, and every later step arrives on a
// URL with no query at all, so four of those five are no longer determinable and naming them
// would have the entry assert causes the handler cannot know.
//
// Four more live on emaillinks.LinkMarkerRejection (marker_missing, marker_wrong_flow,
// marker_expired, and continuation_in_flight), which is what emaillinks.GetLinkMarker and
// emaillinks.SaveLinkMarker return, so the handler records what the helper decided rather
// than re-deriving it from the same state.
const (
	// auditReasonUnknownCode is a code that resolves to no outstanding reset. Emitted on
	// the first hop only, which after this change is the only request where an
	// attacker-controlled credential arrives at all, and so the only place a burst of bad
	// codes is visible.
	auditReasonUnknownCode = "unknown_code"
	// auditReasonCodeExpired is the code's own 5-minute lifetime having passed. The one
	// name carried over from the old vocabulary, with exactly its old meaning, so no
	// existing log reader is misled by it.
	auditReasonCodeExpired = "code_expired"
	// auditReasonCodeNoLongerOutstanding is a marker whose code hash no longer resolves to
	// a user. It does NOT specifically mean replay: the reset may have completed, a newer
	// code may have been issued, an unrelated password change may have cleared it, or the
	// user row may be gone. All are answered identically.
	auditReasonCodeNoLongerOutstanding = "code_no_longer_outstanding"
	// auditReasonClaimLost is the conditional password write matching no row, which is the
	// same imprecision one step later: a concurrent submission won, the code stopped being
	// outstanding, or the account was disabled, between the lookup and the write.
	auditReasonClaimLost = "claim_lost"
	// auditReasonContinuationMismatch is a submitted form naming a continuation other than
	// the one the session now holds, which is what refuses a page rendered for one account
	// from acting on another. Determinable and distinct from every other rejection, so it
	// gets its own name rather than being folded into one of them.
	auditReasonContinuationMismatch = "continuation_mismatch"
	// auditReasonAccountDisabled is a link, or a marker, resolving to an account an
	// administrator has disabled. Refused at every step with the same response every other
	// dead link gets, so a reset link stops working the moment its account is disabled
	// (#404 decision 2). Emitted only once the link has resolved to the account, so the
	// entry always names it.
	auditReasonAccountDisabled = "account_disabled"
)

// continuationIDField is the hidden form field carrying the continuation id, and its name
// is duplicated in reset_password.html because a template cannot read a Go constant. A
// rename in one place alone renders a form whose every submission is refused, which the
// integration cases catch: they read the field out of the rendered page rather than
// building the form themselves.
const continuationIDField = "continuationId"

// errResetPasswordClaimLost is returned out of the revocation.RevokeUserAuthStateTx callback when the
// conditional password write claims no row. It is not a server fault: it rolls the whole
// transaction back, including the revocation sweep, and the handler then takes the ordinary
// indistinguishable rejection path rather than a 500.
var errResetPasswordClaimLost = errors.New("the forgot password code was no longer outstanding when the password write claimed it")

// isForgotPasswordCodeExpired reports whether the reset code issued to this user
// is past its lifetime, codeLifetime's.
//
// Consulted on the FIRST hop, where the emailed code arrives. The two steps after the
// redirect deliberately do not re-apply it: they are bounded by the marker's own window,
// which starts when the code was validated, so a user who clicked at 4:59 still has five
// minutes to type a password (#112 decision 7). Worst-case total exposure is therefore the
// code's lifetime plus the marker's 5 minutes, and what refuses a request after that is the marker
// expiring and the code hash no longer being outstanding.
//
// A user with no code issued has a zero ForgotPasswordCodeIssuedAt and is
// therefore treated as expired, which fails closed.
func isForgotPasswordCodeExpired(user *record.User) bool {
	return user.ForgotPasswordCodeIssuedAt.Time.Add(codeLifetime(user)).Before(time.Now().UTC())
}

// emailedCodeMatches compares a supplied emailed-link code, a reset code or an activation
// code, against the stored one in constant time, the same way client secrets are compared in
// protocolvalidation.ValidateTokenRequest. A plain string comparison stops at the first
// differing byte, which in principle leaks how much of a guessed code was right. Activation
// compared its code with a plain != until #207 decision 12, the one outlier.
//
// Still the authority even though the row is now found by an unsalted SHA-256 of the same
// code: the index locates a candidate row, and this decides whether the code presented is
// really the one stored. An index match that this rejects is answered as an unknown code.
//
// This is not constant time with respect to length: inputs of differing lengths
// are rejected immediately. Both flows' codes are fixed length, so that difference
// carries nothing useful.
func emailedCodeMatches(storedCode string, suppliedCode string) bool {
	return subtle.ConstantTimeCompare([]byte(storedCode), []byte(suppliedCode)) == 1
}

// continuationMatches reports whether a submitted form belongs to the continuation the
// session currently holds.
//
// This is what binds a rendered page to the account whose link authorized it, and it is
// needed on top of emaillinks.SaveLinkMarker's first-writer-wins rule because that rule
// governs writes and this refusal is about a page that is already on screen. A marker may be
// replaced legitimately once it expires, so a form rendered at t=0 and submitted at
// t=5min would otherwise act on whatever marker the session holds by then (#112).
//
// An empty stored id is refused rather than matched against an empty submission: only a
// marker written by an older binary can carry one, and treating "" as equal to "" would
// make such a marker accept a form that names no continuation at all.
func continuationMatches(markerContinuationID string, submitted string) bool {
	if markerContinuationID == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(markerContinuationID), []byte(submitted)) == 1
}

// renderResetPasswordCodeInvalid renders the reset form in its "invalid or
// expired" state.
//
// Every condition attributable to the link goes through here: an unknown or expired code, or
// another continuation already in flight, on the first hop, and a missing, expired or
// wrong-flow marker, a code hash that no longer resolves, a form naming a continuation the
// session no longer holds, or a lost claim on the two steps after it. Because they all produce the same
// response, the endpoint cannot be used to work out which of them happened, and in
// particular cannot be used to discover whether an email address has an account.
//
// httpStatus is applied only when non-zero. The GET passes zero so that simply
// viewing a dead link keeps rendering with the 200 it has always used: the page
// itself was served successfully, and reset links are fetched by mail scanners
// and link previewers that treat a 4xx as a broken link. The POST passes 400,
// because there a submission was genuinely refused.
//
// Genuine server faults must NOT come here. A stored code that will not decrypt,
// a database failure, or a session store that cannot be read, stays an
// InternalServerError so it keeps its stack trace and keeps alerting.
//
// The page's Request a new link names the sign-in the request's URL names, when it is well formed
// (registrationCeremonyID), so the forgot password page it opens, and the new link mailed from it,
// carry that sign-in on as the refused link did (#812). The id is echoed without being read against
// the browser, as the forgot password page's own links echo it, so the page depends on the URL
// alone and still reads the same for every cause.
func renderResetPasswordCodeInvalid(pageRenderer PageRenderer, w http.ResponseWriter, r *http.Request, httpStatus int) {
	bind := map[string]interface{}{
		"codeInvalidOrExpired": true,
		"resetUnavailable":     resetUnavailable(r),
		"ceremonyId":           registrationCeremonyID(r),
	}
	if httpStatus != 0 {
		bind["_httpStatus"] = httpStatus
	}

	if err := pageRenderer.RenderTemplate(w, r, "/layouts/auth_layout.html", "/reset_password.html", bind); err != nil {
		pageRenderer.InternalServerError(w, r, err)
	}
}

// auditFailedResetPasswordCode records a refused reset request.
//
// The response is identical for every reason (see renderResetPasswordCodeInvalid),
// so this audit entry is the only place the actual cause is visible. That is
// deliberate: the detail is available to an administrator, who needs it to spot
// probing, and withheld from the caller, who would otherwise learn whether an
// address has an account.
//
// It records the client IP rather than the address, because there is no longer an address
// anywhere in the request to record and putting one back would undo half of what #112 and
// #201 removed. user_id is written only when the lookup actually resolved a user; on the
// other branches the key is absent rather than zero, since a payload naming user 0 asserts a
// row that does not exist.
//
// The IP is truncated for the same reason the address used to be; auditedClientIP says why.
func auditFailedResetPasswordCode(auditLogger AuditLogger, r *http.Request, userID int64, reason string) {
	details := map[string]interface{}{
		"ip":     auditedClientIP(r),
		"reason": reason,
	}
	if userID != 0 {
		details["user_id"] = userID
	}

	auditLogger.Log(r.Context(), audit.EventFailedResetPasswordCode, details)
}

// rejectResetPassword audits the cause and renders the one indistinguishable response. The
// branches are kept separate only so the audit entry can name the reason.
func rejectResetPassword(pageRenderer PageRenderer, auditLogger AuditLogger, w http.ResponseWriter,
	r *http.Request, userID int64, reason string, httpStatus int) {

	auditFailedResetPasswordCode(auditLogger, r, userID, reason)
	renderResetPasswordCodeInvalid(pageRenderer, w, r, httpStatus)
}

// resetPasswordDatabase is what the reset password page needs: the code it consumes.
//
// It embeds the revocation port because a completed reset revokes the credentials issued under
// the old password.
type resetPasswordDatabase interface {
	signInClientReader
	revocation.Database

	GetUserByForgotPasswordCodeHash(ctx context.Context, tx *sql.Tx, codeHash string) (*record.User, error)
	AcquireUserRow(ctx context.Context, tx *sql.Tx, userID int64) error
	GetUserByID(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	TryConsumeForgotPasswordCode(ctx context.Context, tx *sql.Tx, userID int64, codeHash string, passwordHash string) (bool, error)
}

// resolveResetPasswordMarker is what both steps after the redirect run before anything else:
// read the session marker, then re-resolve the code hash it names.
//
// Re-resolving is defence in depth rather than the whole boundary, and it used to be the
// whole boundary. The session was a client-side encrypted cookie, so clearing the marker
// replaced the browser's copy and could not invalidate one an attacker captured; the
// session is a database row now, and clearing it reaches every copy (#266).
//
// It stays because it answers a question clearing does not. A marker trusted on its own
// would outlive the password write, a newly issued code and every other password change
// within a session nobody cleared, where today the write NULLs the code and a replayed
// link simply fails. Resolving the hash is what keeps that true (#112, #266).
//
// Returns (nil, nil) when the request was refused, having already audited and responded.
func resolveResetPasswordMarker(pageRenderer PageRenderer, httpSession linkMarkerSessionStore,
	database resetPasswordDatabase, auditLogger AuditLogger, w http.ResponseWriter, r *http.Request,
	httpStatus int) (*emaillinks.LinkMarker, *record.User) {

	marker, rejection, err := emaillinks.GetLinkMarker(httpSession, r, emaillinks.LinkMarkerFlowResetPassword)
	if err != nil {
		pageRenderer.InternalServerError(w, r, err)
		return nil, nil
	}
	if rejection != "" {
		// No userID: a rejected marker was not resolved against any row, and the id it
		// carries is a label rather than something this request established.
		rejectResetPassword(pageRenderer, auditLogger, w, r, 0, string(rejection), httpStatus)
		return nil, nil
	}

	user, err := database.GetUserByForgotPasswordCodeHash(r.Context(), nil, marker.CodeHash)
	if err != nil {
		pageRenderer.InternalServerError(w, r, err)
		return nil, nil
	}
	if user == nil {
		rejectResetPassword(pageRenderer, auditLogger, w, r, 0, auditReasonCodeNoLongerOutstanding, httpStatus)
		return nil, nil
	}
	if !user.Enabled {
		rejectResetPassword(pageRenderer, auditLogger, w, r, user.ID, auditReasonAccountDisabled, httpStatus)
		return nil, nil
	}

	return marker, user
}

// withResetUsersPageLanguage draws the reset page in the page language of the user the link names,
// over the browser's and over the signed-in session's user the page-language middleware applied
// (#631 decision 5), and on Automatic in the language the request asks for, not the session user's
// choice: the link's holder received an email in that user's language, so it discloses nothing
// new. Applied only once the marker has resolved to an enabled account, so a refused link keeps the
// one indistinguishable response, in the request's language.
func withResetUsersPageLanguage(r *http.Request, user *record.User) *http.Request {
	return r.WithContext(i18n.WithPageLanguage(r.Context(), user.PageLanguage))
}

// HandleResetPasswordGet serves both halves of the reset link's journey.
//
// A request carrying ?code= is the emailed link being followed: it validates the code, marks
// the session and answers 303 to the same path without the code, so the credential does not
// remain in the address bar, in browser history, or in the Referer of anything the page then
// loads (#201, absorbed by #112 decision 1). A request with no code is that redirect landing,
// and renders the form from the marker alone; the only query it keeps is the sign-in a reset
// requested from an app's sign-in came from, which the form posts back (#812 decision 9).
//
// The link deliberately does NOT carry the address any more, which is what removes #112's
// defect class: a '+' or a '%xx' in an address was mangled by form-urlencoded query parsing
// and those users could never reset a password. The code's alphabet is entirely RFC 3986
// unreserved, so there is no encoding step left to get wrong.
func HandleResetPasswordGet(
	pageRenderer PageRenderer,
	httpSession linkMarkerSessionStore,
	database resetPasswordDatabase,
	auditLogger AuditLogger,
	dataCipher *encryption.DataCipher,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		if code := r.URL.Query().Get("code"); len(code) > 0 {
			handleResetPasswordLinkFollowed(pageRenderer, httpSession, database, auditLogger, dataCipher, w, r, code)
			return
		}

		marker, user := resolveResetPasswordMarker(pageRenderer, httpSession, database, auditLogger, w, r, 0)
		if user == nil {
			return
		}
		r = withResetUsersPageLanguage(r, user)

		// The form carries the continuation id back, which is what ties this rendering to
		// the marker that produced it once the session moves on.
		bind := map[string]interface{}{
			"email":          resetLabel(r, user),
			"continuationId": marker.ContinuationID,
			"passwordRules":  passwordRulesHint(r),
		}

		err := pageRenderer.RenderTemplate(w, r, "/layouts/auth_layout.html", "/reset_password.html", bind)
		if err != nil {
			pageRenderer.InternalServerError(w, r, err)
			return
		}
	}
}

// handleResetPasswordLinkFollowed is the first hop: the emailed link, carrying the code.
//
// It validates but does not consume the code (#112 decision 7). A mail scanner or link
// previewer that prefetches the URL therefore writes a marker into its own throwaway cookie
// jar and leaves the code usable for the real user; consuming here would let any prefetching
// gateway burn the code before the user ever saw the message.
func handleResetPasswordLinkFollowed(pageRenderer PageRenderer, httpSession linkMarkerSessionStore,
	database resetPasswordDatabase, auditLogger AuditLogger, dataCipher *encryption.DataCipher,
	w http.ResponseWriter, r *http.Request, code string) {

	codeHash := hashutil.HashString(code)

	user, err := database.GetUserByForgotPasswordCodeHash(r.Context(), nil, codeHash)
	if err != nil {
		pageRenderer.InternalServerError(w, r, err)
		return
	}

	// A code matching no row, and a row carrying a hash but no encrypted code, are answered
	// exactly as a wrong code is.
	if user == nil || len(user.ForgotPasswordCodeEncrypted) == 0 {
		rejectResetPassword(pageRenderer, auditLogger, w, r, 0, auditReasonUnknownCode, 0)
		return
	}

	storedCode, err := dataCipher.Decrypt(user.ForgotPasswordCodeEncrypted)
	if err != nil {
		pageRenderer.InternalServerError(w, r, errs.Wrap(err, "unable to decrypt forgot password code"))
		return
	}

	// The index found a candidate; this decides. No user_id is audited on this branch: the
	// row matched a hash the supplied code does not reproduce, so nothing about it is
	// established as the subject of the request.
	if !emailedCodeMatches(storedCode, code) {
		rejectResetPassword(pageRenderer, auditLogger, w, r, 0, auditReasonUnknownCode, 0)
		return
	}

	if isForgotPasswordCodeExpired(user) {
		rejectResetPassword(pageRenderer, auditLogger, w, r, user.ID, auditReasonCodeExpired, 0)
		return
	}

	// Enabled and not verified: a link issued by the administrator's setup email goes to an
	// address nobody has verified yet, and must keep working (#404 decision 1).
	if !user.Enabled {
		rejectResetPassword(pageRenderer, auditLogger, w, r, user.ID, auditReasonAccountDisabled, 0)
		return
	}

	// The marker names the code hash, not only the user: see resolveResetPasswordMarker for
	// why a marker naming a durable id alone would be weaker than the flow it replaces.
	rejection, err := emaillinks.SaveLinkMarker(httpSession, w, r,
		emaillinks.LinkMarkerFlowResetPassword, user.ID, codeHash)
	if err != nil {
		pageRenderer.InternalServerError(w, r, err)
		return
	}

	// A second, different reset link followed while one is still live. The first
	// continuation keeps the session and this one is refused, because one session holds one
	// marker and the form does not name the marker that rendered it: replacing here would
	// let a form already on screen write its password into this account instead. The userID
	// is this link's, which resolved; the account holding the live marker is not named.
	//
	// Audited rather than silently rendered, because a burst of these is what someone
	// pinning a victim's session looks like, and this response is otherwise identical to
	// every other refusal. Status zero, like the other first-hop rejections: the page was
	// served, it is the link that was refused.
	if rejection != "" {
		rejectResetPassword(pageRenderer, auditLogger, w, r, user.ID, string(rejection), 0)
		return
	}

	// 303 rather than 302, so the browser is required to follow with a GET regardless of
	// what this request was, and the code is gone from the request target from here on. The
	// sign-in the link names, when it names one of the right shape, stays on it, where the form
	// posts it back (#812 decision 9): it is not a credential, and the password page's own URL
	// carries it.
	//nolint:gosec // G710: a fixed path, and an id whose shape is checked, encoded as its query
	http.Redirect(w, r, emaillinks.ResetPasswordContinuation(registrationCeremonyID(r)), http.StatusSeeOther)
}

// HandleResetPasswordPost is the reset form's submission: it sets the password the link authorizes,
// signs the user out everywhere, consumes the code and mails the account its notice.
//
// A reset requested from an app's sign-in carries that sign-in on (#812 decision 10): the link names
// it, and the first hop keeps it in the URL this form posts to. When the browser holds it at the
// password step, the password just set is recorded as proven on it (carryOnSignIn), through the one
// operation the password page, registration and activation use, and the browser goes on into the app.
// The reset itself is the same either way. Everywhere else it ends on its page as it always has, and
// when the link named a sign-in, the page tells the person to go back to the application they were
// signing in to and sign in with the new password, with My Account as a secondary link.
func HandleResetPasswordPost(
	pageRenderer PageRenderer,
	httpSession linkMarkerSessionStore,
	ceremonies signInCeremonies,
	database resetPasswordDatabase,
	passwordValidator PasswordValidator,
	auditLogger AuditLogger,
	baseURL string,
	adminConsoleBaseURL string,
	notifier AccountNotifier,
	logoutTokens logoutTokenSender,
) http.HandlerFunc {

	proof := authflow.NewPasswordProof(auditLogger)

	return func(w http.ResponseWriter, r *http.Request) {

		// The credential comes from the session marker, not the query: template/reset-form
		// has an empty action, so this POST re-submits to the clean URL the first hop
		// redirected to, and there is nothing in it to read.
		//
		// Resolved before the password is looked at, so a link that is refused, a disabled
		// account's included, is refused whatever was typed into the form, rather than
		// answered with another form to fill in (#404 decision 2).
		marker, user := resolveResetPasswordMarker(pageRenderer, httpSession, database, auditLogger,
			w, r, http.StatusBadRequest)
		if user == nil {
			return
		}
		r = withResetUsersPageLanguage(r, user)

		// renderError redraws the form with message, marking the field it names, by its form name,
		// invalid.
		renderError := func(field, message string) {
			bind := map[string]interface{}{
				"email":         resetLabel(r, user),
				"error":         message,
				"errorField":    field,
				"passwordRules": passwordRulesHint(r),
				// Echoed from the submission rather than read from the marker, because
				// these rejections happen before the continuation is checked against it. A
				// mistyped confirmation must not cost the user their continuation, and
				// echoing is safe: the value authorizes nothing until it is checked against
				// the marker on the next submission.
				"continuationId": r.PostFormValue(continuationIDField),
			}

			err := pageRenderer.RenderTemplate(w, r, "/layouts/auth_layout.html", "/reset_password.html", bind)
			if err != nil {
				pageRenderer.InternalServerError(w, r, err)
			}
		}

		// r.PostFormValue rather than r.FormValue throughout this handler, including the
		// continuation id it reads twice: r.Form merges the URL query behind the body, so
		// /reset-password?password=... would set a password from a request target, where it
		// reaches the browser's history, the Referer of anything the page loads, and the
		// access log of every proxy in front of the deployment. The form posts to action="",
		// so only the submitted body is ever a submission (#202).
		password := r.PostFormValue("password")
		passwordConfirmation := r.PostFormValue("passwordConfirmation")

		// i18n surface: A — browser-flow form rerender.
		if len(password) == 0 {
			renderError("password", i18n.NewLocalizedError(i18n.ErrCodeHandlerPasswordRequired, nil).Localize(r.Context()))
			return
		}

		if password != passwordConfirmation {
			renderError("passwordConfirmation", i18n.NewLocalizedError(i18n.ErrCodeHandlerPasswordConfirmationMismatch, nil).Localize(r.Context()))
			return
		}

		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			pageRenderer.InternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}
		err := passwordValidator.ValidatePassword(settings.PasswordPolicy, password,
			accountvalidation.AccountWords{Email: user.Email, Username: user.Username, AppName: settings.AppName})
		if err != nil {
			// i18n surface: A — browser-flow form rerender.
			var locErr *i18n.LocalizedError
			if errors.As(err, &locErr) {
				renderError("password", locErr.Localize(r.Context()))
			} else {
				renderError("password", err.Error())
			}
			return
		}

		// The form names the marker that rendered it, and this refuses a form rendered for
		// one account from writing into another. Reachable whenever the session's marker
		// changed between the rendering and the submit: the previous marker expired and a
		// newer link took the slot, the reset that rendered this form already completed and
		// cleared it, or two first hops left the browser at once and the later Set-Cookie
		// won. emaillinks.SaveLinkMarker cannot cover any of those, because they act after
		// the write.
		//
		// The user_id audited is the marker's, which resolved: it names the account this
		// submission would have written into, which is the useful half of the entry.
		if !continuationMatches(marker.ContinuationID, r.PostFormValue(continuationIDField)) {
			rejectResetPassword(pageRenderer, auditLogger, w, r, user.ID,
				auditReasonContinuationMismatch, http.StatusBadRequest)
			return
		}

		passwordHash, err := passwordhash.Hash(password)
		if err != nil {
			pageRenderer.InternalServerError(w, r, err)
			return
		}

		// The write claims the code hash in the same conditional UPDATE that sets the
		// password, so a marker replayed after the reset completes, after a newer code is
		// issued, or after any other password change matches no row. Two concurrent copies
		// of one marker produce exactly one winner, for the reason MarkCodeAsUsed and
		// TryConsumeUserOTPStep record: a read followed by an unconditional write lets both
		// believe they made the transition.
		//
		// Narrow rather than a full-row UpdateUser: this handler holds a user model loaded
		// before the password was validated, so writing every column back would undo a
		// concurrent admin disable (#106 decision 14). The claim also requires the account
		// to be enabled, so a disable landing after the check above refuses the reset rather
		// than setting a password (#404 decision 2).
		//
		// Reset revokes everything, with no exceptSid: whoever is resetting a forgotten
		// password is not necessarily the person holding the live sessions, which is the
		// stolen-laptop case this issue exists for.
		//
		// The same read under the user's row decides the notice after the response: whether the
		// account had a password is read from the row the claim replaces, so a password set while
		// this request waited can't leave the answer stale (#724 decision 6).
		//
		// Every session of the user ends and none is kept, so every app that knew the user is told
		// (#784 decision 3).
		var wasVerified bool
		var replaced *record.User
		notice := revocation.LogoutNotice{Subject: user.Subject, UserWide: true,
			Live: revocation.LiveUnder(settings)}
		result, err := revocation.RevokeUserAuthStateTx(r.Context(), database, user.ID, "", notice, func(tx *sql.Tx) error {
			// The claim below also marks the address verified, and whether that verified it, the
			// verified_email entry, is read here, under the user's row: taken first, as a
			// credential change takes it, so an administrator's edit of the same address can't
			// land between this read and the claim. Read from the row the handler loaded before
			// the transaction, it could: an unverify meanwhile left a verification with no entry,
			// a verify meanwhile two entries. Assigned on every attempt, since a deadlock reruns
			// the body.
			if acquireErr := database.AcquireUserRow(r.Context(), tx, user.ID); acquireErr != nil {
				return acquireErr
			}
			current, readErr := database.GetUserByID(r.Context(), tx, user.ID)
			if readErr != nil {
				return readErr
			}
			wasVerified = current == nil || current.EmailVerified
			replaced = current

			claimed, consumeErr := database.TryConsumeForgotPasswordCode(r.Context(), tx, user.ID, marker.CodeHash, passwordHash)
			if consumeErr != nil {
				return consumeErr
			}
			if !claimed {
				// Rolls the revocation sweep back with it: a reset that did not write a
				// password must not terminate the user's sessions either.
				return errResetPasswordClaimLost
			}
			return nil
		})
		if errors.Is(err, errResetPasswordClaimLost) {
			rejectResetPassword(pageRenderer, auditLogger, w, r, user.ID, auditReasonClaimLost,
				http.StatusBadRequest)
			return
		}
		if err != nil {
			pageRenderer.InternalServerError(w, r, err)
			return
		}

		// After commit, per decision 5. This is also the first audit event this handler emits
		// on SUCCESS: until now it logged only failures (auditFailedResetPasswordCode).
		revocation.LogRevokedUserAuthState(r.Context(), auditLogger, user.ID, revocation.ReasonPasswordReset, "", result)
		rememberedbrowser.LogOwnerForgotten(r.Context(), auditLogger, rememberedbrowser.OwnerForgottenAudit{
			UserID:        user.ID,
			Reason:        audit.RememberedBrowserReasonPasswordReset,
			AffectedCount: result.ForgottenRememberedBrowserCount,
			ActorSource:   audit.RememberedBrowserActorSourcePasswordReset,
		})
		logoutTokens.Send(r.Context(), settings.Issuer, result.LogoutDeliveries)

		// The claim also marked the address verified: the link went to it, and dies when it
		// changes. That changes something only for the link an administrator emails a new
		// user, whose address isn't verified yet; a forgot-password link only goes to a
		// verified one. It is recorded as the account page's verification is, so the audit log
		// says when and how an address became verified, from the state the transaction read.
		if !wasVerified {
			auditLogger.Log(r.Context(), audit.EventVerifiedEmail, map[string]interface{}{
				"user_id": user.ID,
			})
		}

		// Hygiene, and not the thing that makes the marker single-use: the claim above is.
		// A failure here is logged rather than answered with a 500, because the password has
		// already changed and telling the caller the reset failed would be false. The stale
		// marker it leaves behind resolves to nothing on its next use.
		if clearLinkMarkerErr := emaillinks.ClearLinkMarker(httpSession, w, r, marker.ContinuationID); clearLinkMarkerErr != nil {
			slog.ErrorContext(r.Context(), "unable to clear the reset password link marker after a completed reset",
				"user_id", user.ID, "error", clearLinkMarkerErr)
		}

		ceremonyID := registrationCeremonyID(r)
		if !carryOnReset(w, r, ceremonies, database, proof, baseURL, ceremonyID, replaced, result.NewGeneration, passwordHash) {
			bind := map[string]interface{}{
				"passwordReset":       true,
				"email":               resetLabel(r, user),
				"adminConsoleBaseUrl": adminConsoleBaseURL,
				// The reset came from an app's sign-in this browser does not hold at its password
				// step: opened in another browser, after that sign-in ended or went on, or lost
				// before the save landed. The person goes back to the app.
				"returnToApp": ceremonyID != "",
			}

			err = pageRenderer.RenderTemplate(w, r, "/layouts/auth_layout.html", "/reset_password.html", bind)
			if err != nil {
				pageRenderer.InternalServerError(w, r, err)
			}
		}

		// The account's address is told its password was reset, after the commit and the page, or
		// the redirect into the app (#724), so a user whose mailbox someone else reads learns of it. The setup link an
		// administrator emails a new user sets the account's first password, which replaces
		// nothing and tells nobody (decision 6). The claim marked the address verified, so the
		// notice goes to it as the verified address it now is. The notifier sends only with SMTP
		// on; a reset refused or rolled back above returned before this.
		if replaced != nil && replaced.PasswordHash != "" {
			to := accountnotice.To(replaced)
			to.EmailVerified = true
			notifier.Send(r, accountnotice.PasswordReset, to)
		}
	}
}

// carryOnReset carries on the sign-in a reset's link named (#812 decision 10), as carryOnSignIn
// carries on registration's and activation's, and reports whether it answered. replaced is the
// account as the reset read it under its own lock, before the claim, so whether it is enabled is
// what the reset decided on, never a read made after it; a row the reset found gone or disabled
// carries nothing on. The proof is recorded for the account as the reset left it: with the password
// just set, passwordHash, and newGeneration, the authentication generation the reset advanced to
// when it signed the user out everywhere, so the sign-in it carries on is not itself refused for the
// generation it replaced.
func carryOnReset(w http.ResponseWriter, r *http.Request, ceremonies signInCeremonies, database signInClientReader,
	proof *authflow.PasswordProof, baseURL string, ceremonyID string, replaced *record.User,
	newGeneration int64, passwordHash string) bool {

	if replaced == nil || !replaced.Enabled {
		return false
	}
	proven := *replaced
	proven.PasswordHash = passwordHash
	proven.AuthStateGeneration = newGeneration
	return carryOnSignIn(w, r, ceremonies, database, proof, baseURL, ceremonyID, &proven)
}

func resetLabel(r *http.Request, user *record.User) string {
	settings, ok := reqctx.SettingsFrom(r.Context())
	if !ok {
		return user.Email
	}
	return settings.Identity().Label(user.Email, user.Username, user.Subject)
}

func resetUnavailable(r *http.Request) bool {
	settings, ok := reqctx.SettingsFrom(r.Context())
	return ok && !settings.CanResetByEmail()
}
