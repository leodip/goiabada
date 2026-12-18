package accounthandlers

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/errs"

	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/authflow"
	"github.com/leodip/goiabada/authserver/internal/emaillinks"
	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/usercreation"
	"github.com/leodip/goiabada/core/hashutil"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/identity"
)

// The reasons an activation link is refused, as recorded in the audit entry. They are the reset
// flow's names for the same states, so one audit query reads both emailed-link flows. The marker's
// own rejections (marker_missing, marker_wrong_flow, marker_expired, continuation_in_flight) pass
// through as emaillinks decided them, as they do on the reset side (#425).
const (
	// activationReasonUnknownCode is a code that resolves to no pre-registration, or to one whose
	// stored code it does not reproduce. The first hop only, where the credential arrives.
	activationReasonUnknownCode = "unknown_code"
	// activationReasonCodeExpired is the code's own lifetime having passed.
	activationReasonCodeExpired = "code_expired"
	// activationReasonCodeNoLongerOutstanding is a marker whose code hash no longer resolves: the
	// activation completed, the code expired and was deleted, or the row is otherwise gone.
	activationReasonCodeNoLongerOutstanding = "code_no_longer_outstanding"
	// activationReasonContinuationMismatch is a submitted form naming a continuation other than
	// the one the session holds, so a page rendered for one pending registration cannot activate
	// another. The reset flow's name for the same refusal.
	activationReasonContinuationMismatch = "continuation_mismatch"
	// activationReasonAddressTaken is a pending registration whose address has meanwhile gained
	// an account: an administrator created it, registration without verification ran for it, or
	// another pending registration for it activated first. Checked at the form and again at its
	// POST, and also what an insert that loses the race on the unique email index is (#207
	// decision 10). The pending registration is deleted with it, since it can never complete.
	activationReasonAddressTaken = "address_taken"
)

// refuseActivationLink is every activation refusal: one audit entry naming the reason, then the
// one rendering, at 200 on a GET and 400 on the POST.
//
// 200 and not a 4xx on a GET, for the reason renderResetPasswordCodeInvalid gives: activation links
// are fetched by mail scanners and link previewers that treat a 4xx as a broken link, and the page
// itself was served. The POST passes 400, because there a submission was genuinely refused, as the
// reset form's POST answers its own. The response is otherwise the same for every reason, so the
// entry is the only place the cause is visible. An unknown code used to answer the 500 page with an error-level stack,
// which paged an operator for a user clicking an old link (#425 decision 5).
//
// Audited rather than logged, as a refused reset link is, so an administrator sees probing of
// activation links where they see it for reset links; a Warn record reached the console alone
// until #435. pre_registration_id is written only when the lookup resolved a pre-registration the
// code matched; on the other branches the key is absent rather than zero, since a payload naming
// row 0 asserts a row that does not exist.
//
// Genuine server faults must NOT come here: a stored code that will not decrypt, a database
// failure and a session store that cannot be read stay InternalServerError.
func refuseActivationLink(pageRenderer PageRenderer, auditLogger AuditLogger, w http.ResponseWriter,
	r *http.Request, preRegistrationID int64, reason string, httpStatus int) {

	details := map[string]interface{}{
		"ip":     auditedClientIP(r),
		"reason": reason,
	}
	if preRegistrationID != 0 {
		details["pre_registration_id"] = preRegistrationID
	}

	auditLogger.Log(r.Context(), audit.EventFailedAccountActivationCode, details)
	renderActivationLinkExpired(pageRenderer, w, r, httpStatus)
}

// renderActivationLinkExpired renders the "this link is no longer usable, register again"
// state of the activation result page. Reached only through refuseActivationLink.
//
// Every refusal attributable to the link comes here. On the two steps after the redirect: no
// marker, a marker left by the reset flow, an expired marker, a marker whose code hash no longer
// resolves to a pre-registration, and an address that has meanwhile gained an account; on the
// POST, also a form naming another continuation. A hash that no longer resolves is what refuses a
// marker whose code has since been consumed, which clearing the session does not answer even now
// that clearing it reaches every copy (#266). On the first hop: an unknown code, a code its row's
// stored code does not match, an expired code, and a link followed while another continuation is
// still live.
//
// It is an existing rendering rather than a new state on purpose: the page already tells the
// reader to register again, which is the right instruction for every one of them (#112), an
// address with an account included, since registering again leads to the notice that it has one.
//
// The page links to the registration form only while registration is available: with
// verification required and email off the form answers not-found, while the link that led here
// still works (#526 decision 2).
//
// httpStatus is applied only when non-zero, as renderResetPasswordCodeInvalid applies it.
func renderActivationLinkExpired(pageRenderer PageRenderer, w http.ResponseWriter, r *http.Request, httpStatus int) {
	settings, ok := reqctx.SettingsFrom(r.Context())
	if !ok {
		pageRenderer.InternalServerError(w, r, reqctx.ErrNoSettings)
		return
	}
	bind := map[string]interface{}{
		"linkHasExpired":        true,
		"registrationAvailable": settings.IsSelfRegistrationAvailable(),
	}
	if httpStatus != 0 {
		bind["_httpStatus"] = httpStatus
	}

	if err := pageRenderer.RenderTemplate(w, r, "/layouts/auth_layout.html", "/account_register_activation_result.html", bind); err != nil {
		pageRenderer.InternalServerError(w, r, err)
	}
}

// accountActivateDatabase is what the self-registration activation pages need: the pre-
// registration they consume, and the account its address may have gained meanwhile.
type accountActivateDatabase interface {
	GetUserByUsername(context.Context, *sql.Tx, string) (*record.User, error)
	signInClientReader
	DeletePreRegistration(ctx context.Context, tx *sql.Tx, preRegistrationID int64) error
	DeletePreRegistrationHoldingCode(ctx context.Context, tx *sql.Tx, preRegistrationID int64, codeHash string) (bool, error)
	GetPreRegistrationByVerificationCodeHash(ctx context.Context, tx *sql.Tx, codeHash string) (*record.PreRegistration, error)
	GetUserByEmail(ctx context.Context, tx *sql.Tx, email string) (*record.User, error)
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
}

// errActivationNoLongerOutstanding is the activation transaction's own refusal: the pending
// registration no longer holds the code the marker resolved it by, because it was swept or
// deleted between the lookup and the transaction. Returned from the body so the account
// it inserted rolls back with it.
var errActivationNoLongerOutstanding = errors.New("the pending registration no longer holds the activation code")

// HandleActivateGet serves both halves of the activation link's journey that a GET reaches.
//
// A request carrying ?code= is the emailed link being followed: it validates the code, marks
// the session and answers 303 to the same path without the code, so the credential does not
// remain in the address bar, in browser history, or in the Referer of anything the page then
// loads (#201, absorbed by #112 decision 1). A request with no code is that redirect landing,
// and renders the "choose your password" form from the marker alone; the only query it keeps is the
// sign-in a registration from an app came from, which the form posts back (#622 decision 9).
//
// The link deliberately does NOT carry the address any more, which is what removes #112's
// defect class: a '+' or a '%xx' in an address was mangled by form-urlencoded query parsing,
// so the pre-registration was never found and those users could not register at all. The
// code's alphabet is entirely RFC 3986 unreserved, so there is no encoding step left to get
// wrong.
//
// Neither hop creates the account, and this handler is given no UserCreator to do it with: only
// the form's POST does, HandleActivatePost (#207 decision 1). The account used to be created on
// the clean GET, so a mail scanner or link previewer that fetched the link created it with no
// click, with the password whoever registered the address had chosen. RFC 9110 section 9.2.1 asks
// that a safe method change nothing the client did not ask for, and that resource owners not
// expose unsafe actions to prefetching or automatic link analysis; now a fetch renders a form, and
// whoever proves control of the mailbox chooses the password.
//
// Both hops refuse while self-registration is off, the way the register pages do: a link mailed
// while registration was on must not create an account after an administrator has turned it off
// (#425 decision 6).
func HandleActivateGet(
	pageRenderer PageRenderer,
	httpSession linkMarkerSessionStore,
	database accountActivateDatabase,
	auditLogger AuditLogger,
	dataCipher *encryption.DataCipher,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			pageRenderer.InternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}
		if !settings.SelfRegistrationEnabled {
			refuseSelfRegistrationDisabled(pageRenderer, w, r)
			return
		}

		if code := r.URL.Query().Get("code"); len(code) > 0 {
			handleActivationLinkFollowed(pageRenderer, httpSession, database, auditLogger, dataCipher, w, r, code)
			return
		}

		marker, preRegistration := resolveActivationMarker(pageRenderer, httpSession, database, auditLogger, w, r, 0)
		if preRegistration == nil {
			return
		}

		// The form carries the continuation id back, which is what ties this rendering to the
		// marker that produced it once the session moves on, as the reset form's does.
		bind := map[string]interface{}{
			"email":          preRegistration.Email,
			"continuationId": marker.ContinuationID,
			"passwordRules":  passwordRulesHint(r),
		}

		if settings.Identity().Mode == identity.Username {
			bind["needUsername"] = true
			bind["username"] = strings.TrimSpace(r.PostFormValue("username"))
		}
		err := pageRenderer.RenderTemplate(w, r, "/layouts/auth_layout.html", "/account_activate_password.html", bind)
		if err != nil {
			pageRenderer.InternalServerError(w, r, err)
		}
	}
}

// handleActivationLinkFollowed is the first hop: the emailed link, carrying the code.
//
// It validates but does not consume the code (#112 decision 7). A mail scanner that prefetches
// the URL writes a marker into its own throwaway cookie jar and leaves the code usable for the
// real user.
func handleActivationLinkFollowed(pageRenderer PageRenderer, httpSession linkMarkerSessionStore,
	database accountActivateDatabase, auditLogger AuditLogger, dataCipher *encryption.DataCipher,
	w http.ResponseWriter, r *http.Request, code string) {

	codeHash := hashutil.HashString(code)

	preRegistration, err := database.GetPreRegistrationByVerificationCodeHash(r.Context(), nil, codeHash)
	if err != nil {
		pageRenderer.InternalServerError(w, r, err)
		return
	}

	// An unknown code is also a consumed one: the activation deletes the row, so a link clicked
	// twice lands here.
	if preRegistration == nil {
		refuseActivationLink(pageRenderer, auditLogger, w, r, 0, activationReasonUnknownCode, 0)
		return
	}

	verificationCode, err := dataCipher.Decrypt(preRegistration.VerificationCodeEncrypted)
	if err != nil {
		pageRenderer.InternalServerError(w, r, errs.Wrap(err, "unable to decrypt verification code"))
		return
	}

	// The index found a candidate; this decides, in constant time, with the comparison the reset
	// flow's code check uses, so no code comparison in either emailed-link flow stops at the first
	// differing byte (#207 decision 12). Reachable only through a SHA-256 collision now that the
	// row is located by hash, and kept so the comparison stays load-bearing rather than
	// decorative. Answered as an unknown code, as the reset twin answers its own mismatch, and
	// with no preRegistrationID for the reason it gives: nothing about the row is established.
	if !emailedCodeMatches(verificationCode, code) {
		refuseActivationLink(pageRenderer, auditLogger, w, r, 0, activationReasonUnknownCode, 0)
		return
	}

	if isVerificationCodeExpired(preRegistration) {
		// The code has expired: delete the pre-registration and ask the user to register again.
		// Only while the row still holds this code: a registration for the address may have
		// replaced it with a fresh one since the lookup, keeping the row's id, and a delete by id
		// alone would take the fresh link with it (#207 decision 6). Either way this link is
		// refused alike, so whether the delete took effect is not looked at.
		if _, deletePreRegistrationErr := database.DeletePreRegistrationHoldingCode(r.Context(), nil,
			preRegistration.ID, codeHash); deletePreRegistrationErr != nil {
			pageRenderer.InternalServerError(w, r, deletePreRegistrationErr)
			return
		}

		refuseActivationLink(pageRenderer, auditLogger, w, r, preRegistration.ID, activationReasonCodeExpired, 0)
		return
	}

	// The marker names the code hash, not only the pre-registration id: a marker naming a
	// durable id alone would still resolve after the row was deleted, where the hash stops
	// resolving the moment the activation completes. See resolveActivationMarker.
	rejection, err := emaillinks.SaveLinkMarker(httpSession, w, r, emaillinks.LinkMarkerFlowAccountActivate,
		preRegistration.ID, codeHash)
	if err != nil {
		pageRenderer.InternalServerError(w, r, err)
		return
	}

	// A second, different link followed while one is still live, of either flow. The first
	// continuation keeps the session and this one is refused: replacing here would let the form
	// the first link rendered, or the redirect already in flight, activate this registration
	// instead of the one that authorized it. Audited as the reset side audits the same refusal,
	// naming this link's pre-registration, which resolved; the one holding the live marker is not
	// named.
	if rejection != "" {
		refuseActivationLink(pageRenderer, auditLogger, w, r, preRegistration.ID, string(rejection), 0)
		return
	}

	// 303 rather than 302, so the browser is required to follow with a GET regardless of what
	// this request was, and the code is gone from the request target from here on. The sign-in the
	// link names, when it names one of the right shape, stays on it, where the form posts it back
	// (#622 decision 9): it is not a credential, and the password page's own URL carries it.
	//nolint:gosec // G710: a fixed path, and an id whose shape is checked, encoded as its query
	http.Redirect(w, r, emaillinks.AccountActivateContinuation(registrationCeremonyID(r)), http.StatusSeeOther)
}

// isVerificationCodeExpired reports whether the activation code issued for this
// pre-registration is past its lifetime. A row with no issued-at is treated as expired, which
// fails closed.
func isVerificationCodeExpired(preRegistration *record.PreRegistration) bool {
	return preRegistration.VerificationCodeIssuedAt.Time.Add(emaillinks.ActivationCodeLifetime).Before(time.Now().UTC())
}

// resolveActivationMarker is what both steps after the redirect run before anything else: read
// the session marker, re-resolve the code hash it names, and check the address has no account.
//
// Re-resolving the marker's code hash is what refuses a replayed marker, for the reason
// resolveResetPasswordMarker gives on the reset side: the POST deletes the row the hash names in
// the transaction that creates the account, so a second attempt resolves to nothing. Clearing the
// session now reaches every copy of the marker, since the session is a database row rather than a
// browser cookie, so this is defence in depth rather than the whole boundary it was written as
// (#112, #266).
//
// The address check comes before the password is looked at, so an address that has meanwhile
// gained an account is refused whatever was typed into the form rather than answered with another
// form to fill in, as the reset flow refuses a disabled account (#207 decision 10).
//
// Returns (nil, nil) when the request was refused, having already audited and responded.
func resolveActivationMarker(pageRenderer PageRenderer, httpSession linkMarkerSessionStore,
	database accountActivateDatabase, auditLogger AuditLogger, w http.ResponseWriter, r *http.Request,
	httpStatus int) (*emaillinks.LinkMarker, *record.PreRegistration) {

	marker, rejection, err := emaillinks.GetLinkMarker(httpSession, r, emaillinks.LinkMarkerFlowAccountActivate)
	if err != nil {
		pageRenderer.InternalServerError(w, r, err)
		return nil, nil
	}
	if rejection != "" {
		// No preRegistrationID: a rejected marker was not resolved against any row, and the id
		// it carries is a label rather than something this request established.
		refuseActivationLink(pageRenderer, auditLogger, w, r, 0, string(rejection), httpStatus)
		return nil, nil
	}

	// The resolved row is the authority for which registration this is, not marker.ID: the
	// marker travels in a cookie, so the id it carries is a label rather than something this
	// request established.
	preRegistration, err := database.GetPreRegistrationByVerificationCodeHash(r.Context(), nil, marker.CodeHash)
	if err != nil {
		pageRenderer.InternalServerError(w, r, err)
		return nil, nil
	}
	if preRegistration == nil {
		refuseActivationLink(pageRenderer, auditLogger, w, r, 0, activationReasonCodeNoLongerOutstanding, httpStatus)
		return nil, nil
	}

	user, err := database.GetUserByEmail(r.Context(), nil, preRegistration.Email)
	if err != nil {
		pageRenderer.InternalServerError(w, r, err)
		return nil, nil
	}
	if user != nil {
		refuseActivationAddressTaken(pageRenderer, database, auditLogger, w, r, preRegistration.ID, httpStatus)
		return nil, nil
	}

	return marker, preRegistration
}

// refuseActivationAddressTaken refuses a pending registration whose address already has an
// account, and deletes it, since it can never complete: registering again then reaches whatever
// registration tells an address that has an account (#207 decision 10). A delete that fails is a
// server fault, answered as one, as the expired code's delete on the first hop is.
func refuseActivationAddressTaken(pageRenderer PageRenderer, database accountActivateDatabase,
	auditLogger AuditLogger, w http.ResponseWriter, r *http.Request, preRegistrationID int64, httpStatus int) {

	if err := database.DeletePreRegistration(r.Context(), nil, preRegistrationID); err != nil {
		pageRenderer.InternalServerError(w, r, err)
		return
	}

	refuseActivationLink(pageRenderer, auditLogger, w, r, preRegistrationID, activationReasonAddressTaken, httpStatus)
}

// HandleActivatePost is the "choose your password" form's submission, and the one request that
// creates the account: with the password typed here, the address marked verified, and the pending
// registration consumed (#207 decision 1).
//
// It refuses as the reset form's POST does. The marker is resolved first, so a refused link is
// refused whatever was typed, at 400 with the one refusal page; a missing password, a
// confirmation that differs, or a password the configured policy refuses redraws the form with the
// reason; a form naming a continuation other than the one the session holds is refused as
// continuation_mismatch, so a page rendered for one pending registration cannot activate another.
//
// The account, its default permission and the consumption of the pending registration are written
// in one transaction, and created_user and activated_account recorded after it commits, so a
// failure anywhere leaves the pending registration and no account (docs/development/data.md, Multi-row writes and list saves). The
// account used to commit on its own first, so a failed consumption answered the 500 page over a
// verified, enabled account.
//
// Of two concurrent submissions of one activation, or of two pending registrations for one
// address, exactly one creates the account: the other loses on the unique index on users.email,
// which the data layer reports as data.ErrUniqueViolation, and is refused as address_taken like
// an address the lookup found taken. It used to answer the 500 page with an error-level stack. A
// pending registration deleted between the lookup and the transaction, swept or refused
// elsewhere, is found there by the fenced consumption and refused as code_no_longer_outstanding.
//
// An activation from the link a registration from an app's sign-in was mailed carries that sign-in on
// (#622 decision 9): the link names it, and the first hop keeps it in the URL this form posts to.
// When the browser holds it at the password step, the account just created is signed into it with
// the password just chosen (carryOnSignIn), and the browser goes on into the app. When it does not,
// the account is activated all the same, and the page tells the person to go back to the application
// they were signing in to and sign in with their new password, with My Account as a secondary link.
// An activation from a registration reached from anywhere else answers the page as it always has.
func HandleActivatePost(
	pageRenderer PageRenderer,
	httpSession linkMarkerSessionStore,
	ceremonies signInCeremonies,
	database accountActivateDatabase,
	userCreator TransactionalUserCreator,
	passwordValidator PasswordValidator,
	auditLogger AuditLogger,
	baseURL string,
	adminConsoleBaseURL string,
) http.HandlerFunc {

	proof := authflow.NewPasswordProof(auditLogger)

	return func(w http.ResponseWriter, r *http.Request) {

		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			pageRenderer.InternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}
		if !settings.SelfRegistrationEnabled {
			refuseSelfRegistrationDisabled(pageRenderer, w, r)
			return
		}

		// The credential comes from the session marker, not the query: the form has an empty
		// action, so this POST re-submits to the clean URL the first hop redirected to.
		marker, preRegistration := resolveActivationMarker(pageRenderer, httpSession, database, auditLogger,
			w, r, http.StatusBadRequest)
		if preRegistration == nil {
			return
		}

		// renderError redraws the form with message, marking the field it names, by its form name,
		// invalid.
		renderError := func(field, message string) {
			bind := map[string]interface{}{
				"email":         preRegistration.Email,
				"error":         message,
				"errorField":    field,
				"passwordRules": passwordRulesHint(r),
				// Echoed from the submission rather than read from the marker, because these
				// rejections happen before the continuation is checked against it, as the reset
				// form echoes it: a mistyped confirmation must not cost the continuation.
				"continuationId": r.PostFormValue(continuationIDField),
			}

			if settings.Identity().Mode == identity.Username {
				bind["needUsername"] = true
				bind["username"] = strings.TrimSpace(r.PostFormValue("username"))
			}
			err := pageRenderer.RenderTemplate(w, r, "/layouts/auth_layout.html", "/account_activate_password.html", bind)
			if err != nil {
				pageRenderer.InternalServerError(w, r, err)
			}
		}

		// r.PostFormValue rather than r.FormValue throughout, the continuation id included: r.Form
		// merges the URL query behind the body, so /account/activate?password=... would set a
		// password from a request target, where it reaches the browser's history, the Referer of
		// anything the page loads, and the access log of every proxy in front of the deployment
		// (#202).
		var username string
		if settings.Identity().Mode == identity.Username {
			username = strings.TrimSpace(r.PostFormValue("username"))
			if !identity.ValidUsername(username) {
				renderError("username", i18n.NewLocalizedError(i18n.ErrCodeProfileUsernameInvalid, nil).Localize(r.Context()))
				return
			}
		}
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

		// Check the password against the registered address, the chosen username when required, and
		// the app name (#550 decision 6, #674).
		err := passwordValidator.ValidatePassword(settings.PasswordPolicy, password,
			accountvalidation.AccountWords{Email: preRegistration.Email, Username: username, AppName: settings.AppName})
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

		// The form names the marker that rendered it. Reachable whenever the session's marker
		// changed between the rendering and the submit, which the reset POST describes. The
		// pending registration audited is the marker's, which resolved.
		if !continuationMatches(marker.ContinuationID, r.PostFormValue(continuationIDField)) {
			refuseActivationLink(pageRenderer, auditLogger, w, r, preRegistration.ID,
				activationReasonContinuationMismatch, http.StatusBadRequest)
			return
		}

		passwordHash, err := passwordhash.Hash(password)
		if err != nil {
			pageRenderer.InternalServerError(w, r, err)
			return
		}

		// The body is safe to rerun after a deadlock: the inserts and the delete are rolled back
		// with the attempt, and created is assigned only once the body has done everything.
		var created *usercreation.Result
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			result, createUserErr := userCreator.CreateUserInTransaction(r.Context(), tx, &usercreation.Input{
				Username: username, SelfRegistration: true,
				Email:         preRegistration.Email,
				EmailVerified: true,
				PasswordHash:  passwordHash,
			})
			if createUserErr != nil {
				return createUserErr
			}

			// What makes the marker one-shot: after this the hash it names resolves to nothing,
			// so a replayed copy lands on the refusal page. Fenced by the code the marker
			// resolved, so a row deleted or replaced since the lookup declines, and the account
			// inserted above rolls back with the refusal.
			consumed, consumeErr := database.DeletePreRegistrationHoldingCode(r.Context(), tx, preRegistration.ID,
				preRegistration.VerificationCodeHash)
			if consumeErr != nil {
				return consumeErr
			}
			if !consumed {
				return errs.WithStack(errActivationNoLongerOutstanding)
			}

			created = result
			return nil
		})
		if errors.Is(err, errActivationNoLongerOutstanding) || errors.Is(err, usercreation.ErrIdentifierPolicy) {
			refuseActivationLink(pageRenderer, auditLogger, w, r, 0, activationReasonCodeNoLongerOutstanding,
				http.StatusBadRequest)
			return
		}
		if errors.Is(err, data.ErrUniqueViolation) {
			if username != "" {
				owner, readErr := database.GetUserByUsername(r.Context(), nil, username)
				if readErr != nil {
					pageRenderer.InternalServerError(w, r, readErr)
					return
				}
				if owner != nil {
					renderError("username", i18n.NewLocalizedError(i18n.ErrCodeProfileUsernameTaken, nil).Localize(r.Context()))
					return
				}
			}
			refuseActivationAddressTaken(pageRenderer, database, auditLogger, w, r, preRegistration.ID, http.StatusBadRequest)
			return
		}
		if err != nil {
			pageRenderer.InternalServerError(w, r, err)
			return
		}
		createdUser := created.User

		// The account is named by its id and its address only by its digest, so the entries keep
		// no address once the account is deleted (#779 decision 1). created_user also records the
		// direct default roles and group memberships granted inside the transaction; activated_account
		// keeps its own distinct payload (#1122 decision 6).
		emailDigest := hashutil.HashString(createdUser.Email)
		auditLogger.Log(r.Context(), audit.EventCreatedUser, created.AuditDetails())
		auditLogger.Log(r.Context(), audit.EventActivatedAccount, map[string]interface{}{
			"user_id":      createdUser.ID,
			"email_digest": emailDigest,
		})

		// Hygiene, and not the thing that makes the marker single-use: the deletion above is. A
		// failure here is logged rather than answered with a 500, because the account has already
		// been created and telling the caller the activation failed would be false.
		if clearLinkMarkerErr := emaillinks.ClearLinkMarker(httpSession, w, r, marker.ContinuationID); clearLinkMarkerErr != nil {
			slog.ErrorContext(r.Context(), "unable to clear the account activation link marker after a completed activation",
				"user_id", createdUser.ID, "error", clearLinkMarkerErr)
		}

		ceremonyID := registrationCeremonyID(r)
		if carryOnSignIn(w, r, ceremonies, database, proof, baseURL, ceremonyID, createdUser) {
			return
		}

		bind := map[string]interface{}{
			"email":               settings.Identity().Label(createdUser.Email, createdUser.Username, createdUser.Subject),
			"adminConsoleBaseUrl": adminConsoleBaseURL,
			// The registration came from an app's sign-in this browser does not hold: opened in
			// another browser, or after that sign-in ended. The person goes back to the app.
			"returnToApp": ceremonyID != "",
		}

		err = pageRenderer.RenderTemplate(w, r, "/layouts/auth_layout.html", "/account_register_activation_result.html", bind)
		if err != nil {
			pageRenderer.InternalServerError(w, r, err)
		}
	}
}
