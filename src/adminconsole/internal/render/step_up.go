package render

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/oauth"
)

// StepUpACRValues is the ACR level every console step-up requests: password plus authenticator code
// for users with two-factor authentication. Sent as acr_values beside prompt=login, it raises the
// console client's configured level without ever lowering a higher one (#782 decision 1, #1171
// decision 5).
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
// the request's public settings, and asks for prompt=login and StepUpACRValues (omitting max_age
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
	return preparer.PrepareSignIn(
		r.Context(),
		builtin.AdminConsoleClientIdentifier,
		signInScope,
		redirectBack,
		oauthclient.SignInOptions{
			Prompt:          "login",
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
//   - Otherwise it writes the sealed handshake cookie and redirects 302 to the auth server's
//     authorize endpoint.
func HandleStepUpRedirect(
	httpHelper StepUpRenderer,
	w http.ResponseWriter,
	r *http.Request,
	preparer StepUpPreparer,
	baseURL string,
	returnPath string,
) {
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
	http.Redirect(w, r, prepared.AuthorizeURL, http.StatusFound)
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
		ErrorDescription: i18n.T(r.Context(), "adminconsole.step_up.required"),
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
