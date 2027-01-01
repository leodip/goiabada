package handlers

import (
	"net/http"
	"slices"

	"github.com/leodip/goiabada/authserver/internal/authflow"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/authserver/internal/turnstile"
	"github.com/leodip/goiabada/core/i18n"
)

// HandleAuthPwdGet is GET /auth/pwd, which renders the single or shared form
// with the client block authflow.PasswordPrompt returns.
func HandleAuthPwdGet(
	boundary *CeremonyBoundary,
	pageRenderer PageRenderer,
	prompt *authflow.PasswordPrompt,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		settings, authContext, ok := boundary.beginStep(w, r, ceremony.AuthStateLevel1Password, ceremony.AuthStateLevel1Choice)
		if !ok {
			return
		}

		result, err := prompt.Run(r.Context(), newBrowserSession(w, r, boundary.ceremonyStore), settings, authContext)
		if err != nil {
			pageRenderer.InternalServerError(w, r, err)
			return
		}
		if result.NextStep != "" {
			boundary.redirectAfterSave(w, r, authContext, result.NextStep, result.SaveErr)
			return
		}

		renderLevel1Form(w, r, pageRenderer, settings, authContext, result.Display, result.Choices, nil, "", "")
	}
}

// HandleAuthPwdPost is POST /auth/pwd, which accepts the dedicated state or a named password choice. It reads the form, refuses a
// missing address or password itself, and runs authflow.PasswordSubmission on the rest, then answers
// what it did: the form again beside a refusal, with the client block authflow.PasswordPrompt loads
// for it, or the redirect to /auth/level1completed.
//
// The boundary refuses a submission naming another ceremony before the state gate and before the
// credentials are read, so a login form left open in another tab gets the "no longer active" page
// and cannot authenticate anybody for anything (#79).
func HandleAuthPwdPost(
	boundary *CeremonyBoundary,
	pageRenderer PageRenderer,
	ceremonyStore CeremonyStore,
	credentialFailures CredentialFailureRecorder,
	prompt *authflow.PasswordPrompt,
	submission *authflow.PasswordSubmission,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		settings, authContext, ok := boundary.beginStep(w, r, ceremony.AuthStateLevel1Password, ceremony.AuthStateLevel1Choice)
		if !ok {
			return
		}

		if !boundary.acceptEntry(w, r, authContext, signinmethods.IDPassword) {
			return
		}
		// Normalized through the shared sign-in rule (trimmed and lowercased) so the form, rate
		// limiter, lookup and audit digest agree on which account a request names, and mysql and
		// mssql do not differ from postgres and sqlite (#219, #1109 decision 8).
		email := signinmethods.NormalizeSignInIdentifier(r.PostFormValue("email"))

		// The body alone: a credential in the request target reaches the browser's history, the
		// Referer and every proxy's access log (#202).
		password := r.PostFormValue("password")

		// renderRefusal reads r when it is called, so a refusal after the password was verified is
		// worded in the page language the user switched r to. It loads the client block then and only then:
		// an accepted submission redirects, and has no form to show it in. A failed read, or a client
		// not found, answers 500, as it does on the GET. field names the one field the refusal is
		// about, by its form name, and is empty for a refusal of the pair.
		renderRefusal := func(code, field string) {
			promptResult, err := prompt.Run(r.Context(), newBrowserSession(w, r, ceremonyStore), settings, authContext)
			if err != nil {
				pageRenderer.InternalServerError(w, r, err)
				return
			}
			if promptResult.NextStep != "" {
				boundary.redirectAfterSave(w, r, authContext, promptResult.NextStep, promptResult.SaveErr)
				return
			}
			renderLevel1Form(w, r, pageRenderer, settings, authContext, promptResult.Display, promptResult.Choices,
				i18n.NewLocalizedError(code, nil), field, email)
		}

		// Empty inputs skip the user lookup and password comparison and spend no credential-failure
		// budget: a form that verifies nothing must not spend an account's failure budget (#219).
		// A password made only of whitespace is still a password, so only an empty one counts as
		// missing (#719).
		if len(email) == 0 {
			code := i18n.ErrCodeLoginEmailRequired
			if settings.Identity().Mode != "email" {
				code = i18n.ErrCodeIdentifierRequired
			}
			renderRefusal(code, "email")
			return
		}
		if len(password) == 0 {
			renderRefusal(i18n.ErrCodeLoginPasswordRequired, "password")
			return
		}

		result, err := submission.Run(r.Context(),
			newCredentialCheckingBrowserSession(w, r, ceremonyStore, credentialFailures),
			settings, authContext, r.PostFormValue("email"), password)
		if err != nil {
			pageRenderer.InternalServerError(w, r, err)
			return
		}

		if result.Answer == authflow.PasswordRestarted {
			boundary.redirectAfterSave(w, r, authContext, result.NextStep, result.SaveErr)
			return
		}
		if result.Answer == authflow.PasswordRefused {
			renderRefusal(i18n.ErrCodeLoginAuthFailed, "")
			return
		}

		// The password is verified, so the user's page language discloses nothing any more. It wins
		// over the browser session's user the page-language middleware applied, being the person
		// signing in now; on Automatic the page follows the language the request asks for, not the
		// session user's choice (#631 decisions 2 and 5).
		r = r.WithContext(i18n.WithPageLanguage(r.Context(), result.UserPageLanguage))

		if result.Answer == authflow.PasswordAccountDisabled {
			renderRefusal(i18n.ErrCodeLoginAccountDisabled, "")
			return
		}
		boundary.redirectAfterSave(w, r, authContext, result.NextStep, result.SaveErr)
	}
}

// renderLevel1Form renders the shared sign-in form for the ceremony, with a refusal, the field it is
// about, and the address the user typed when it is shown again. The form names its ceremony, so the
// boundary reads the submission as that ceremony's, and refuses it once the browser no longer holds
// it (#79, #246).
func renderLevel1Form(w http.ResponseWriter, r *http.Request, pageRenderer PageRenderer,
	settings *record.Settings, authContext *ceremony.AuthContext, displayInfo *authflow.ClientDisplayInfo,
	choices []signinmethods.Level1Selection, refusal *i18n.LocalizedError, errorField, email string) {

	bind := map[string]interface{}{
		"error":      nil,
		"ceremonyId": authContext.Request().CeremonyID,
		// The Forgot your password? link goes to a page that answers not-found unless email reset
		// is available, so the form offers it only then (#1244). Using its own key avoids colliding
		// with the renderer's layout-level smtpEnabled binding.
		"passwordResetAvailable": settings.CanResetByEmail(),
		"signInIdentifier":       settings.Identity().Mode,
		// The Create an account link goes to a page that answers not-found unless registration is available,
		// so the form offers it only then (#526 decision 2).
		"registrationAvailable":   settings.IsSelfRegistrationAvailable(),
		"layoutShowClientSection": displayInfo.ShowSection,
		"layoutClientName":        displayInfo.ClientName,
		"layoutHasClientLogo":     displayInfo.HasLogo,
		"layoutClientLogoUrl":     displayInfo.LogoURL,
		"layoutClientDescription": displayInfo.Description,
		"layoutClientWebsiteUrl":  displayInfo.WebsiteURL,
	}
	if len(choices) > 0 {
		bind["entries"] = choices
		bind["registrationAvailable"] = settings.IsSelfRegistrationAvailable() && slices.ContainsFunc(choices, func(c signinmethods.Level1Selection) bool { return c.Method.ID() == signinmethods.IDPassword })
	}
	if refusal != nil {
		bind["error"] = refusal.Localize(r.Context())
		bind["errorField"] = errorField
		bind["email"] = email
	}
	// Every render, the form's first and each one beside a refusal, carries a fresh widget while
	// the challenge is on (#642 decision 2).
	err := turnstile.WithWidget(pageRenderer, settings).RenderTemplate(w, r, "/layouts/auth_layout.html", "/auth_pwd.html", bind)
	if err != nil {
		pageRenderer.InternalServerError(w, r, err)
	}
}

// acceptEntry binds a named submitter to its route. Single-method forms
// still submit without a button name, including when sent by older pages.
func (b *CeremonyBoundary) acceptEntry(w http.ResponseWriter, r *http.Request, ac *ceremony.AuthContext, id string) bool {
	value := r.PostFormValue("method")
	values := r.PostForm["method"]
	if len(values) == 0 && ac.AuthState != ceremony.AuthStateLevel1Choice || len(values) == 1 && value == id {
		return true
	}
	b.rejectStep(w, r)
	return false
}
