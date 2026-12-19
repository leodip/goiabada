package render

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/identity"
	"github.com/leodip/goiabada/core/oauth"
)

// StepUpACRValues is the ACR level every console step-up requests: password plus authenticator code
// for users with two-factor authentication. Sent as acr_values (with prompt=login except on a
// recent remembered-browser skip outside /account/data, so SSO can request only the missing code),
// it raises the console client's configured level without ever lowering a higher one (#782
// decision 1, #1171 decision 5, #1233).
const StepUpACRValues = "urn:goiabada:level2_optional"

// SignedInAgainParam is the query parameter carried on canonical GET returns after step-up, set to
// "1". It shows localized retry guidance and lets GET handlers stop repeated automatic step-up
// redirects with a visible manual retry (#782 decision 6, #1171 decision 5).
const SignedInAgainParam = "signed_in_again"

// StepUpScriptErrorCode is the JSON error code HandleStepUpJSON writes on HTTP 403 so console
// page scripts recognize a step-up challenge and navigate the full page to redirectUrl (#1171
// decision 6). Keep equal to utils.js's STEP_UP_REQUIRED_CODE.
const StepUpScriptErrorCode = "step_up_required"

var (
	// ErrStepUpMissingSubject is returned by PrepareStepUp when the request carries no verified
	// user subject to bind the step-up handshake to.
	ErrStepUpMissingSubject = errors.New("step-up requires a verified user subject")

	// ErrInvalidStepUpReturnPath is returned by PrepareStepUp when the requested return path is
	// unsafe, non-canonical, or exceeds MaxReturnPathLen once signed_in_again=1 is added.
	ErrInvalidStepUpReturnPath = errors.New("step-up return path is unsafe or oversize")
)

// StepUpPreparer prepares a sealed sign-in handshake and authorization URL without writing to an
// HTTP response. *oauthclient.AuthHelper satisfies it.
type StepUpPreparer interface {
	PrepareSignIn(
		ctx context.Context,
		clientIdentifier string,
		scope string,
		redirectBack string,
		options oauthclient.SignInOptions,
	) (oauthclient.PreparedSignIn, error)
}

// StepUpRenderer is the narrow rendering port HandleStepUpRedirect needs when a step-up refuses a
// missing verified subject, stops a repeated GET loop, or fails to prepare the handshake.
type StepUpRenderer interface {
	RenderTemplate(w http.ResponseWriter, r *http.Request, layoutName string, templateName string, data map[string]interface{}) error
	InternalServerError(w http.ResponseWriter, r *http.Request, err error)
}

// StepUpJSONWriter is the narrow JSON error writer HandleStepUpJSON needs when a step-up refusal
// cannot be prepared (missing verified subject, invalid return path, or handshake failure).
type StepUpJSONWriter interface {
	JSONError(w http.ResponseWriter, r *http.Request, err error)
}

// IsSignedInAgain reports whether r carries the signed_in_again=1 return marker.
func IsSignedInAgain(r *http.Request) bool {
	return r != nil && r.URL != nil && r.URL.Query().Get(SignedInAgainParam) == "1"
}

// StepUpReturnURL validates returnPath as a canonical local GET destination within
// MaxReturnPathLen and returns the full console URL carrying ?signed_in_again=1.
func StepUpReturnURL(baseURL, returnPath string) (string, error) {
	base := strings.TrimRight(baseURL, "/")
	if base == "" {
		return "", errs.Wrap(ErrInvalidStepUpReturnPath, "console base URL is empty")
	}
	safe := SafeStepUpReturnPath(returnPath)
	if safe == "" {
		return "", errs.Wrapf(ErrInvalidStepUpReturnPath, "invalid return path %q", returnPath)
	}
	return base + safe + signedInAgainQuery, nil
}

// PrepareStepUp prepares a subject-bound step-up sign-in for r returning to returnPath (with
// ?signed_in_again=1), without writing to an HTTP response (#1171 decisions 5 and 6).
//
// It binds the handshake to the verified ID token's subject, computes ordinary console scopes from
// the request's public settings, and asks for StepUpACRValues (omitting max_age
// so an over-age session is not replaced and other apps stay signed in). Safe mode propagates via
// the preparer's context hook.
func PrepareStepUp(r *http.Request, preparer StepUpPreparer, baseURL, returnPath string) (oauthclient.PreparedSignIn, error) {
	if r == nil {
		return oauthclient.PreparedSignIn{}, ErrStepUpMissingSubject
	}
	jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
	subject := ""
	if ok && jwtInfo.IDToken != nil {
		subject = jwtInfo.IDToken.StringClaim("sub")
	}
	if subject == "" {
		return oauthclient.PreparedSignIn{}, ErrStepUpMissingSubject
	}

	redirectBack, err := StepUpReturnURL(baseURL, returnPath)
	if err != nil {
		return oauthclient.PreparedSignIn{}, err
	}

	settings, _ := reqctx.SettingsFrom(r.Context())
	signInScope := oauthclient.SignInScope(settings)
	prompt := "login"
	// Explicit level 2 prevents another remembered skip. With a recent password
	// the issuer can adopt the live SSO session and request only the missing code.
	if jwtInfo.IDToken.HasAuthMethod("remembered_browser") && jwtInfo.IDToken.WithinAdminVerificationWindow(time.Now()) && returnPath != "/account/data" {
		prompt = ""
	}
	return preparer.PrepareSignIn(
		r.Context(),
		builtin.AdminConsoleClientIdentifier,
		signInScope,
		redirectBack,
		oauthclient.SignInOptions{
			Prompt:          prompt,
			ACRValues:       StepUpACRValues,
			ExpectedSubject: subject,
		},
	)
}

// HandleStepUpRedirect answers an API step-up challenge (401 INSUFFICIENT_USER_AUTHENTICATION) for
// a browser navigation or form submission (#1171 decision 5):
//   - On a repeated GET challenge (?signed_in_again=1 already present), it stops automatic
//     redirects and renders a visible manual retry page pointing at the clean canonical GET path.
//   - When the request lacks a verified user subject, it renders a localized 400 refusal without a
//     500 and leaves the console session untouched.
//   - Otherwise it offers Continue and Cancel, keeping the form out of the handshake.
func HandleStepUpRedirect(
	httpHelper StepUpRenderer,
	w http.ResponseWriter,
	r *http.Request,
	preparer StepUpPreparer,
	baseURL string,
	returnPath string,
) {
	offerVerification(httpHelper, w, r, preparer, baseURL, returnPath, false)
}

func offerVerification(httpHelper StepUpRenderer, w http.ResponseWriter, r *http.Request, preparer StepUpPreparer, baseURL, returnPath string, entryChallenge bool) {
	safePath := SafeStepUpReturnPath(returnPath)
	if safePath == "" {
		httpHelper.InternalServerError(w, r, errs.Wrapf(ErrInvalidStepUpReturnPath, "invalid step-up return path %q", returnPath))
		return
	}

	if r.Method == http.MethodGet && IsSignedInAgain(r) {
		slog.WarnContext(r.Context(), "stopping repeated automatic step-up redirect on GET", "return_path", safePath)
		bind := map[string]interface{}{
			"titleKey":       "adminconsole.sign_in_error.step_up_retry.title",
			"messageKey":     "adminconsole.sign_in_error.step_up_retry.body",
			"actionKey":      "adminconsole.sign_in_error.try_again",
			"serverFault":    false,
			"startAgainLink": safePath,
			"_httpStatus":    http.StatusForbidden,
		}
		if safePath != "/" {
			bind["homeLink"] = "/"
		}
		if err := httpHelper.RenderTemplate(w, r, "/layouts/no_menu_layout.html", "/sign_in_error.html", bind); err != nil {
			httpHelper.InternalServerError(w, r, err)
		}
		return
	}

	prepared, err := PrepareStepUp(r, preparer, baseURL, safePath)
	if err != nil {
		if errors.Is(err, ErrStepUpMissingSubject) {
			slog.WarnContext(r.Context(), "step-up refused: verified user subject is missing")
			startAgainLink := "/"
			if reqctx.SafeModeFrom(r.Context()) {
				startAgainLink += "?" + oauthclient.SafeModeParameter + "=true"
			}
			bind := map[string]interface{}{
				"titleKey":       "adminconsole.sign_in_error.different_user.title",
				"messageKey":     "adminconsole.sign_in_error.different_user.body",
				"serverFault":    false,
				"startAgainLink": startAgainLink,
				"_httpStatus":    http.StatusBadRequest,
			}
			if renderErr := httpHelper.RenderTemplate(w, r, "/layouts/no_menu_layout.html", "/sign_in_error.html", bind); renderErr != nil {
				httpHelper.InternalServerError(w, r, renderErr)
			}
			return
		}
		httpHelper.InternalServerError(w, r, errs.Wrap(err, "unable to prepare step-up sign-in"))
		return
	}

	http.SetCookie(w, prepared.HandshakeCookie)
	cancelPath := safePath
	// Cancelling a challenged GET must not immediately request the same guarded page.
	if entryChallenge || r.Method == http.MethodGet || (reqctx.AdminVerificationFrom(r.Context()) == "entry" && strings.HasPrefix(safePath, "/admin/")) {
		cancelPath = "/"
	}
	data := map[string]interface{}{
		"continueURL":        prepared.AuthorizeURL,
		"cancelURL":          cancelPath,
		"verificationReason": verificationReason(r, safePath, false),
	}
	if err := httpHelper.RenderTemplate(w, r, "/layouts/no_menu_layout.html", "/verify.html", data); err != nil {
		httpHelper.InternalServerError(w, r, err)
	}
}

// HandleStepUpJSON answers an API step-up challenge (401 INSUFFICIENT_USER_AUTHENTICATION) for a
// console page script (#1171 decision 6):
//   - When returnPath is unsafe, non-canonical or oversize, it answers 500 JSON without setting any
//     cookie.
//   - When the request lacks a verified user subject, it answers 400 JSON with the localized
//     same-account refusal without a 500 and leaves the console session untouched.
//   - Otherwise it writes the sealed handshake cookie and answers 403 JSON (RFC 9110 section
//     15.5.4) carrying error="step_up_required", localized error_description, and redirectUrl from
//     the trusted sign-in builder to the configured authorization endpoint.
func HandleStepUpJSON(
	httpHelper StepUpJSONWriter,
	w http.ResponseWriter,
	r *http.Request,
	preparer StepUpPreparer,
	baseURL string,
	returnPath string,
) {
	handleStepUpJSON(httpHelper, w, r, preparer, baseURL, returnPath, false)
}

// HandleClientSecretStepUpJSON names both secret actions only when the console
// can replace the stored secret. System clients rotate their secrets elsewhere.
func HandleClientSecretStepUpJSON(h StepUpJSONWriter, w http.ResponseWriter, r *http.Request, preparer StepUpPreparer, baseURL, returnPath string, canReplace bool) {
	handleStepUpJSON(h, w, r, preparer, baseURL, returnPath, canReplace)
}

func handleStepUpJSON(httpHelper StepUpJSONWriter, w http.ResponseWriter, r *http.Request, preparer StepUpPreparer, baseURL, returnPath string, verifyClientSecret bool) {
	safePath := SafeStepUpReturnPath(returnPath)
	if safePath == "" {
		httpHelper.JSONError(w, r, errs.Wrapf(ErrInvalidStepUpReturnPath, "invalid step-up return path %q", returnPath))
		return
	}

	prepared, err := PrepareStepUp(r, preparer, baseURL, safePath)
	if err != nil {
		if errors.Is(err, ErrStepUpMissingSubject) {
			slog.WarnContext(r.Context(), "step-up JSON refused: verified user subject is missing")
			httpHelper.JSONError(w, r, oauth.NewErrorDetailWithHTTPStatus(
				"step_up_subject_missing",
				i18n.T(r.Context(), "adminconsole.sign_in_error.different_user.body"),
				http.StatusBadRequest,
			))
			return
		}
		httpHelper.JSONError(w, r, errs.Wrap(err, "unable to prepare step-up sign-in"))
		return
	}

	if prepared.AuthorizeURL == "" || prepared.HandshakeCookie == nil {
		httpHelper.JSONError(w, r, errs.New("prepared step-up sign-in is incomplete"))
		return
	}

	body, err := json.Marshal(struct {
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
		RedirectURL      string `json:"redirectUrl"`
	}{
		Error:            StepUpScriptErrorCode,
		ErrorDescription: i18n.T(r.Context(), verificationReason(r, safePath, verifyClientSecret)),
		RedirectURL:      prepared.AuthorizeURL,
	})
	if err != nil {
		httpHelper.JSONError(w, r, errs.Wrap(err, "unable to encode step-up JSON response"))
		return
	}

	http.SetCookie(w, prepared.HandshakeCookie)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write(body)
}

// CheckConsoleEntry runs after the route's abilities. The early check handles
// remembered sessions on pages without API reads. The live API can also challenge
// a previously valid session after enrollment or a policy change on another replica.
func CheckConsoleEntry(h interface {
	StepUpRenderer
	StepUpJSONWriter
}, preparer StepUpPreparer, baseURL string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			challenge := func(script bool) {
				path := "/admin"
				if script {
					// A script endpoint is never a page to return to by GET.
					HandleStepUpJSON(h, w, r, preparer, baseURL, path)
					return
				}
				if page := SafeStepUpReturnPath(r.URL.Path); page != "" {
					path = page
				}
				offerVerification(h, w, r, preparer, baseURL, path, true)
			}
			info, _ := reqctx.JWTInfoFrom(r.Context())
			if r.Method == http.MethodGet && reqctx.AdminVerificationFrom(r.Context()) == "entry" && info.IDToken != nil && info.IDToken.HasAuthMethod("remembered_browser") {
				challenge(IsScriptRequest(r) || adminScriptGET(r.URL.Path))
				return
			}
			next.ServeHTTP(w, r.WithContext(reqctx.WithAdminChallenge(r.Context(), challenge)))
		})
	}
}

// HandleVerifyPost starts verification on request before the user edits a form.
// It accepts only a local page, never a draft or the form being edited.
func HandleVerifyPost(h StepUpRenderer, preparer StepUpPreparer, baseURL string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		path := SafeStepUpReturnPath(r.PostFormValue(ReturnToParam))
		if path == "" {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		prepared, err := PrepareStepUp(r, preparer, baseURL, path)
		if errors.Is(err, ErrStepUpMissingSubject) {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		if err != nil {
			h.InternalServerError(w, r, err)
			return
		}
		http.SetCookie(w, prepared.HandshakeCookie)
		http.Redirect(w, r, prepared.AuthorizeURL, http.StatusSeeOther)
	}
}

// An advance notice is optional. No request has been refused yet.
func verificationNotice(token *oauth.JWTToken, verifyClientSecret bool) string {
	if !token.HasAuthMethod("remembered_browser") {
		return "adminconsole.step_up.advance"
	}
	if verifyClientSecret {
		return "adminconsole.step_up.secret"
	}
	return "adminconsole.step_up.advance_skipped"
}

func verificationReason(r *http.Request, path string, verifyClientSecret bool) string {
	info, ok := reqctx.JWTInfoFrom(r.Context())
	if ok && info.IDToken != nil && info.IDToken.HasAuthMethod("remembered_browser") {
		if verifyClientSecret {
			return "adminconsole.step_up.secret"
		}
		return "adminconsole.step_up.skipped"
	}
	// The live API can require a code after enrollment even on a recent sign-in.
	if path == "/admin" || strings.HasPrefix(path, "/admin/") {
		recent := ok && info.IDToken != nil && info.IDToken.WithinAdminVerificationWindow(time.Now())
		if reqctx.AdminVerificationFrom(r.Context()) != "selective" || recent {
			return "adminconsole.step_up.admin"
		}
	}
	return "adminconsole.step_up.fresh"
}

// These hints are advisory. The API judges the live policy again on every action.
func verificationHint(r *http.Request, policy string, token *oauth.JWTToken, held abilities.Set, verifyCredentials bool) bool {
	path := SafeStepUpReturnPath(r.URL.Path)
	if path == "" || token == nil || r.Method != http.MethodGet {
		return false
	}
	skipped := token.HasAuthMethod("remembered_browser")
	switch path {
	case "/account/otp", "/account/recovery-codes", "/account/change-password", "/account/delete", "/account/email", "/account/email-verification":
		return skipped
	case "/account/profile":
		return skipped && IdentifierPolicy(r.Context()).Mode != identity.Email
	}
	if !strings.HasPrefix(path, "/admin/") || policy != "selective" || (!skipped && token.WithinAdminVerificationWindow(time.Now())) {
		return false
	}
	switch path {
	case "/admin/settings/general":
		return held.Has(abilities.SettingsWrite) || held.Has(abilities.NewUserDefaultsWrite)
	case "/admin/settings/email", "/admin/settings/audit-logs":
		return held.Has(abilities.FullAdministrator)
	case "/admin/settings/keys":
		return held.Has(abilities.KeysWrite)
	case "/admin/settings/turnstile", "/admin/settings/sessions", "/admin/settings/sign-in-methods", "/admin/settings/remember-browser", "/admin/settings/tokens":
		return held.Has(abilities.SettingsWrite)
	case "/admin/clients/new", "/admin/roles/new":
		return true
	}
	parts := strings.Split(path, "/")
	if len(parts) < 5 {
		return false
	}
	switch parts[2] {
	case "clients":
		switch parts[4] {
		case "authentication":
			return verifyCredentials
		case "backchannel-logout":
			return held.Has(abilities.ClientsWrite) && verifyCredentials
		case "settings", "tokens", "oauth2-flows", "redirect-uris", "sign-out-redirect-uris", "account-return-uris", "web-origins", "permissions", "roles", "groups", "introspection", "delete":
			return held.Has(abilities.ClientsWrite) && len(parts) == 5
		}
	case "resources":
		switch parts[4] {
		case "users-with-permission":
			return held.Has(abilities.UsersAccessWrite)
		case "groups-with-permission":
			return held.Has(abilities.GroupsAccessWrite)
		}
	case "users":
		switch parts[4] {
		case "authentication", "email":
			return verifyCredentials
		case "profile":
			return verifyCredentials && IdentifierPolicy(r.Context()).Mode != identity.Email
		case "details":
			return held.Has(abilities.UsersSupport)
		case "roles", "permissions", "groups":
			return held.Has(abilities.UsersAccessWrite)
		case "delete":
			return held.Has(abilities.UsersWrite)
		}
	case "groups":
		switch parts[4] {
		case "members":
			return held.Has(abilities.GroupsAccessWrite) || held.Has(abilities.ClientsWrite)
		case "permissions", "roles":
			return held.Has(abilities.GroupsAccessWrite)
		case "delete":
			return held.Has(abilities.GroupsWrite)
		}
	case "roles":
		switch parts[4] {
		case "users":
			return held.Has(abilities.UsersAccessWrite)
		case "clients":
			return held.Has(abilities.ClientsWrite)
		case "groups":
			return held.Has(abilities.GroupsAccessWrite)
		case "permissions", "delete":
			return held.Has(abilities.RolesWrite)
		}
	}
	return false
}
