package accounthandlers

import (
	"context"
	"database/sql"
	"github.com/leodip/goiabada/authserver/internal/afterresponse"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/emaildelivery"
	"github.com/leodip/goiabada/authserver/internal/emaillinks"
	"github.com/leodip/goiabada/authserver/internal/emailtemplate"
	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/authserver/internal/turnstile"
	"github.com/leodip/goiabada/core/hashutil"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/identity"
	"github.com/leodip/goiabada/core/personname"
	"github.com/leodip/goiabada/core/securerandom"
)

// ForgotPasswordRequiresEmail fronts both forgot-password routes, answering every request as a page
// that isn't there while email is off, which the sign-in page already implies by showing no Forgot
// password? link. Without email no link can reach anyone, so the form issued a code nobody received,
// answered that a link was sent, and wrote an Error record for every anonymous visitor who posted
// it, the mail failing to dial an SMTP host that turning email off had emptied (#542).
//
// It is middleware, mounted ahead of the routes' rate limiter, rather than a check in the handlers:
// behind the limiter, a refused request still spent its address's budget and was answered 429 once
// that ran out, and the page said 404.
func ForgotPasswordRequiresEmail(pageRenderer PageRenderer) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			settings, ok := reqctx.SettingsFrom(r.Context())
			if !ok {
				pageRenderer.InternalServerError(w, r, reqctx.ErrNoSettings)
				return
			}
			if !settings.CanResetByEmail() {
				slog.WarnContext(r.Context(), "forgot-password request refused because email is not set up")
				pageRenderer.NotFound(w, r)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func HandleForgotPasswordGet(
	pageRenderer PageRenderer,
	adminConsoleBaseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			pageRenderer.InternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}
		renderForgotPasswordForm(w, r, pageRenderer, adminConsoleBaseURL, settings, "", "", "")
	}
}

// renderForgotPasswordForm draws the forgot-password form, beside refusal and with email in its
// field when there is one, marking the address field invalid when field names it, the refusal
// being about the address; a refusal about anything else, the challenge's, marks nothing. Every
// render of the form, its first and each beside a refusal, carries a
// fresh Turnstile widget while the challenge is on (#642 decision 2); the page answering a request,
// which has no form, carries none. adminConsoleBaseURL is for the page's sign-in link when its URL
// names no sign-in (registrationCeremonyID).
func renderForgotPasswordForm(w http.ResponseWriter, r *http.Request, pageRenderer PageRenderer,
	adminConsoleBaseURL string, settings *record.Settings, email, refusal, field string) {

	bind := map[string]interface{}{
		"email":               email,
		"error":               refusal,
		"errorField":          field,
		"ceremonyId":          registrationCeremonyID(r),
		"adminConsoleBaseUrl": adminConsoleBaseURL,
	}
	bind["signInIdentifier"] = settings.Identity().Mode
	err := turnstile.WithWidget(pageRenderer, settings).RenderTemplate(w, r, "/layouts/auth_layout.html", "/forgot_password.html", bind)
	if err != nil {
		pageRenderer.InternalServerError(w, r, err)
	}
}

// forgotPasswordDatabase is what the forgot password page needs: the user it stamps with a reset
// code.
type forgotPasswordDatabase interface {
	signinmethods.AccountLookupDatabase
	TryStoreForgotPasswordCode(ctx context.Context, tx *sql.Tx, userID int64, email string, codeEncrypted []byte,
		codeHash string, issuedAt time.Time) (bool, error)
}

// canRecoverPassword reports whether forgot-password may mail a reset link to this account:
// only to an address the account has proven, and only while it is enabled (#404 decisions 1
// and 2). Every other account is answered exactly as an address with no account is.
//
// Only issuance reads verification. Redeeming a link checks the account is enabled and not
// whether its address is verified, so the administrator's setup link, issued to a new user's
// possibly unverified address, keeps working.
func canRecoverPassword(user *record.User) bool {
	return user.Enabled && user.Email != "" && user.EmailVerified
}

// The outcomes a forgot-password request is recorded with, one per request, in the
// requested_password_reset entry (#404 decision 6). Every well-formed request is answered with the
// same page whichever of these it was, so the entry is the only place the difference is visible.
const (
	// recoveryOutcomeCodeIssued is a code stored for a verified, enabled account. It says
	// the code was stored, not that the mail went out: the entry is written before the send, and
	// a send failure is an Error log line on the same request id.
	recoveryOutcomeCodeIssued = "code_issued"
	// recoveryOutcomeUnknownAddress is an address with no account.
	recoveryOutcomeUnknownAddress = "unknown_address"
	// recoveryOutcomeUnverifiedAddress is an enabled account whose address was never
	// verified, to which decision 1 sends nothing. Named so an administrator can see why.
	recoveryOutcomeUnverifiedAddress = "unverified_address"
	// recoveryOutcomeAccountDisabled is a disabled account, verified or not: disabled is
	// what an administrator did, and verifying the address would not change the answer.
	recoveryOutcomeAccountDisabled = "account_disabled"
	// recoveryOutcomeAccountChanged is the conditional store declining: the account was
	// disabled, unverified or re-addressed between the lookup and the write.
	recoveryOutcomeAccountChanged = "account_changed"
	// recoveryOutcomeInvalidAddress is a submission the format check refused, which is
	// answered with its own error page and looks nothing up.
	recoveryOutcomeInvalidAddress = "invalid_address"
	// recoveryOutcomeServerError is a request the server failed before deciding it: the lookup,
	// the code's encryption or its store. The cause is the Error log line on the same request
	// id; the entry is what keeps the request in the catalog with its digest. It names an
	// account only when the lookup found one, which a failed lookup did not.
	recoveryOutcomeServerError = "server_error"
)

// ineligibleRecoveryOutcome names why canRecoverPassword refused an account.
func ineligibleRecoveryOutcome(user *record.User) string {
	if !user.Enabled {
		return recoveryOutcomeAccountDisabled
	}
	return recoveryOutcomeUnverifiedAddress
}

// auditRequestedPasswordReset writes the one requested_password_reset entry a request leaves.
//
// The address is digested rather than recorded, because the table would otherwise collect every
// address typed into an unauthenticated form, attacker-chosen or mistyped; the digest still lets
// attempts on one address be correlated, and checked against a known one. It is of the address
// as the lookup was given it, so it is the same for every spelling the lookup treats as one.
// user_id is absent, not zero, when no account matched (#404 decision 6).
//
// It takes the context rather than the request because a well-formed request's entry is written
// by the job after its response, under the job's context, which keeps the request's id; the
// client IP is read off the request before the handler returns.
func auditRequestedPasswordReset(ctx context.Context, auditLogger AuditLogger, clientIP string, email string,
	userID int64, outcome string) {
	details := map[string]interface{}{
		"ip":                clientIP,
		"identifier_digest": hashutil.HashString(email),
		"outcome":           outcome,
	}
	if userID != 0 {
		details["user_id"] = userID
	}
	auditLogger.Log(ctx, audit.EventRequestedPasswordReset, details)
}

// HandleForgotPasswordPost answers every well-formed request after the format check and the
// lookup alone, with the one "link sent" page, and hands everything else to a job that runs after
// the response: the conditional code store, the audit entry, the render and the send. A live
// account therefore costs the response nothing an address with no account does not, and a mail
// that fails to send is an Error record on the request's id rather than a 500 only a live account
// could get (#404 decisions 7 and 8). A malformed address is answered, and audited, at once, since
// its error page is visibly different anyway, and so is a lookup that failed, whose 500 says
// nothing about the address.
func HandleForgotPasswordPost(
	pageRenderer PageRenderer,
	database forgotPasswordDatabase,
	emailSender EmailSender,
	auditLogger AuditLogger,
	afterResponse AfterResponse,
	dataCipher *encryption.DataCipher,
	baseURL string,
	adminConsoleBaseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			pageRenderer.InternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}
		raw := r.PostFormValue("email")
		email := signinmethods.NormalizeSignInIdentifier(raw)
		clientIP := auditedClientIP(r)
		policy := settings.Identity()
		username := policy.UsesUsername(raw)
		if (username && !identity.ValidUsername(strings.TrimSpace(raw))) || (!username && strings.Count(email, "@") != 1) {
			auditRequestedPasswordReset(r.Context(), auditLogger, clientIP, email, 0, recoveryOutcomeInvalidAddress)
			code := i18n.ErrCodeEmailInvalidFormat
			if username {
				code = i18n.ErrCodeProfileUsernameInvalid
			}
			renderForgotPasswordForm(w, r, pageRenderer, adminConsoleBaseURL, settings, raw, i18n.NewLocalizedError(code, nil).Localize(r.Context()), "email")
			return
		}

		user, err := signinmethods.Resolve(r.Context(), database, policy, raw)
		if err != nil {
			auditRequestedPasswordReset(r.Context(), auditLogger, clientIP, email, 0, recoveryOutcomeServerError)
			pageRenderer.InternalServerError(w, r, err)
			return
		}

		renderForgotPasswordLinkSent(pageRenderer, w, r, adminConsoleBaseURL, email, policy)

		afterResponse.Go(r.Context(), afterresponse.ClassRecovery, func(ctx context.Context) {
			if policy.Mode == identity.Mixed && user != nil && canRecoverPassword(user) && !reqctx.AllowReset(ctx, user.Subject) {
				auditRequestedPasswordReset(ctx, auditLogger, clientIP, email, user.ID, "rate_limited")
				return
			}
			finishForgotPassword(ctx, r, database, emailSender, auditLogger, pageRenderer, dataCipher, baseURL,
				clientIP, email, user)
		})
	}
}

// finishForgotPassword is the work after a well-formed request's response: it decides what
// becomes of the request, records that, and for a verified, enabled account stores a code and
// mails the link. ctx is the job's, detached from the request's cancellation and carrying its id,
// so every failure here is an Error record on that id: the requester has already been answered,
// and is told nothing different (#404 decision 8).
//
// r is the request the job was started from, read for nothing but the renderer's inputs. Its
// context is replaced by ctx before anything reads it, since the request's own is cancelled once
// the response has gone.
func finishForgotPassword(
	ctx context.Context,
	r *http.Request,
	database forgotPasswordDatabase,
	emailSender EmailSender,
	auditLogger AuditLogger,
	pageRenderer PageRenderer,
	dataCipher *encryption.DataCipher,
	baseURL string,
	clientIP string,
	email string,
	user *record.User,
) {
	switch {
	case user == nil:
		auditRequestedPasswordReset(ctx, auditLogger, clientIP, email, 0, recoveryOutcomeUnknownAddress)
		return
	case !canRecoverPassword(user):
		auditRequestedPasswordReset(ctx, auditLogger, clientIP, email, user.ID, ineligibleRecoveryOutcome(user))
		return
	}

	verificationCode := securerandom.String(32)
	verificationCodeEncrypted, err := dataCipher.Encrypt(verificationCode)
	if err != nil {
		slog.ErrorContext(ctx, "unable to encrypt the password reset code", "user_id", user.ID, "error", err)
		auditRequestedPasswordReset(ctx, auditLogger, clientIP, email, user.ID, recoveryOutcomeServerError)
		return
	}

	// The hash is how the reset link finds this row again, since the link carries the code and no
	// email address (#112). The encryption above stays: it is what proves a submitted code
	// matches, where the hash only locates the row.
	verificationCodeHash := hashutil.HashString(verificationCode)

	// Narrow and conditional rather than writing back the row loaded by the lookup, which carried
	// enabled and would re-enable an account an administrator disabled meanwhile. The store takes
	// effect only while the account is still enabled and its address still verified and still the
	// one looked up; when it declines, nothing is mailed (#404 decision 2).
	stored, err := database.TryStoreForgotPasswordCode(ctx, nil, user.ID, user.Email,
		verificationCodeEncrypted, verificationCodeHash, time.Now().UTC())
	if err != nil {
		slog.ErrorContext(ctx, "unable to store the password reset code", "user_id", user.ID, "error", err)
		auditRequestedPasswordReset(ctx, auditLogger, clientIP, email, user.ID, recoveryOutcomeServerError)
		return
	}
	if !stored {
		auditRequestedPasswordReset(ctx, auditLogger, clientIP, email, user.ID, recoveryOutcomeAccountChanged)
		return
	}
	auditRequestedPasswordReset(ctx, auditLogger, clientIP, email, user.ID, recoveryOutcomeCodeIssued)

	// The link names the sign-in this page's URL named, when the id is well formed, so a reset in
	// the browser holding it carries it on (#812 decision 9). The id is echoed, never looked up: the
	// answer to the request was the same whatever it named, and so is what is decided here. The
	// email says how long the reset accepts the link, which is a setup link's lifetime while the
	// account has no password (codeLifetime), and greets a user with no name by their address (#818
	// decisions 4 and 15).
	values := emailtemplate.Values{
		Name:   emailtemplate.RecipientName(personname.FullName(user.GivenName, user.MiddleName, user.FamilyName), user.Email),
		Link:   emaillinks.ResetPasswordLink(baseURL, verificationCode, registrationCeremonyID(r)),
		Expiry: codeLifetime(user),
	}
	emailReq := r.WithContext(i18n.WithRecipientLanguage(ctx, user.PageLanguage, user.Locale))
	message, err := pageRenderer.RenderEmail(emailReq, emailtemplate.PasswordResetLink, values)
	if err != nil {
		slog.ErrorContext(ctx, "unable to render the password reset email", "user_id", user.ID, "error", err)
		return
	}

	settings, ok := reqctx.SettingsFrom(ctx)
	if !ok {
		slog.ErrorContext(ctx, "unable to send the password reset email", "user_id", user.ID, "error", reqctx.ErrNoSettings)
		return
	}
	input := &emaildelivery.SendEmailInput{
		To:       user.Email,
		Subject:  message.Subject,
		HTMLBody: message.HTML,
	}
	if _, err := emailSender.SendEmail(ctx, emaildelivery.SMTPConfigFromSettings(settings), input); err != nil {
		slog.ErrorContext(ctx, "unable to send the password reset email", "user_id", user.ID, "error", err)
	}
}

// renderForgotPasswordLinkSent is the one answer to a well-formed request, whatever became of it,
// so the page itself does not tell an address with no account from one that was mailed. It names
// the address as it was typed, which tells the person nothing they did not say.
func renderForgotPasswordLinkSent(pageRenderer PageRenderer, w http.ResponseWriter, r *http.Request,
	adminConsoleBaseURL string, email string, policy identity.Policy) {
	bind := map[string]interface{}{
		"signInIdentifier":    policy.Mode,
		"linkSent":            true,
		"email":               email,
		"ceremonyId":          registrationCeremonyID(r),
		"adminConsoleBaseUrl": adminConsoleBaseURL,
	}

	if err := pageRenderer.RenderTemplate(w, r, "/layouts/auth_layout.html", "/forgot_password.html", bind); err != nil {
		pageRenderer.InternalServerError(w, r, err)
	}
}
