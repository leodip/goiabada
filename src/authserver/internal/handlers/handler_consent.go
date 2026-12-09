package handlers

import (
	"net/http"

	"github.com/leodip/goiabada/authserver/internal/authflow"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
)

// HandleConsentGet is GET /auth/consent, which accepts requires_consent and runs
// authflow.ConsentPrompt (checking first that the sign-in's bound session and credential still
// stand, #945 decisions 1 and 2), then renders the consent screen it returns, answers access_denied
// for a disabled account, restarts at /auth/level1 (302), or sends the browser to /auth/issue when
// the scope is already consented.
func HandleConsentGet(
	boundary *CeremonyBoundary,
	responder *ClientErrorResponder,
	pageRenderer PageRenderer,
	ceremonyStore CeremonyStore,
	prompt *authflow.ConsentPrompt,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		settings, authContext, ok := boundary.beginStep(w, r, ceremony.AuthStateRequiresConsent)
		if !ok {
			return
		}

		sessionIdentifier, _ := reqctx.SessionIdentifierFrom(r.Context())
		result, err := prompt.Run(r.Context(), newBrowserSession(w, r, ceremonyStore), settings,
			authContext, sessionIdentifier)
		if err != nil {
			pageRenderer.InternalServerError(w, r, err)
			return
		}

		if result.ClientError != nil {
			answerClientAfterStepClear(w, r, boundary, responder,
				redirectErrorFromAuthContext(authContext, result.ClientError.Client,
					result.ClientError.Code, result.ClientError.Description),
				result.ClearErr)
			return
		}
		if result.Screen == nil {
			boundary.redirectAfterSave(w, r, authContext, result.NextStep, result.SaveErr)
			return
		}

		screen := result.Screen
		bind := map[string]interface{}{
			"showClientSection":    screen.ShowClientSection,
			"clientName":           screen.ClientName,
			"clientNameUnverified": screen.ClientNameUnverified,
			"clientDescription":    screen.ClientDescription,
			"clientLogoUrl":        screen.LogoURL,
			"clientWebsiteUrl":     screen.WebsiteURL,
			// The client's own documents, linked whenever set (#622 decision 12).
			"clientPrivacyPolicyUrl":  screen.PrivacyPolicyURL,
			"clientTermsOfServiceUrl": screen.TermsOfServiceURL,
			"hasLogo":                 screen.HasLogo,
			"scopes":                  screen.Scopes,
			// The form names the ceremony that rendered it, and the boundary refuses a submission
			// naming any other: the checkbox indices mean something only against this ceremony's
			// scope list (#79).
			"ceremonyId": authContext.Request().CeremonyID,
		}

		err = pageRenderer.RenderTemplate(w, r, "/layouts/auth_layout.html", "/consent.html", bind)
		if err != nil {
			pageRenderer.InternalServerError(w, r, err)
		}
	}
}

// HandleConsentPost is POST /auth/consent, which accepts requires_consent and runs
// authflow.ConsentSubmission (checking first that the sign-in's bound session and credential still
// stand before using the submission, Cancel included, #945 decisions 1 and 2), then answers what it
// did: a restart at /auth/level1 (303), access_denied to the client for a disabled account or a
// refused submission, or the redirect to /auth/issue for a recorded consent.
//
// The boundary refuses a submission naming another ceremony before the state gate and before the
// submission is read, so a form left open in another tab gets the "no longer active" page, and its
// cancel cannot clear the ceremony that is current (#79).
func HandleConsentPost(
	boundary *CeremonyBoundary,
	responder *ClientErrorResponder,
	pageRenderer PageRenderer,
	ceremonyStore CeremonyStore,
	submission *authflow.ConsentSubmission,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		settings, authContext, ok := boundary.beginStep(w, r, ceremony.AuthStateRequiresConsent)
		if !ok {
			return
		}

		// r.PostForm, the body alone: r.Form would merge the URL query in (#79). The store's read of
		// the ceremony the body names parsed it already, and parsing it here keeps the submission
		// from depending on that. Its error is not read, as r.PostFormValue reads none: a body that
		// would not parse named no ceremony and was refused above, and a malformed query is no part
		// of the submission.
		_ = r.ParseForm()
		sessionIdentifier, _ := reqctx.SessionIdentifierFrom(r.Context())
		result, err := submission.Run(r.Context(), newBrowserSession(w, r, ceremonyStore), settings,
			authContext, sessionIdentifier, r.PostForm)
		if err != nil {
			pageRenderer.InternalServerError(w, r, err)
			return
		}

		if result.ClientError != nil {
			answerClientAfterStepClear(w, r, boundary, responder,
				redirectErrorFromAuthContext(authContext, result.ClientError.Client,
					result.ClientError.Code, result.ClientError.Description),
				result.ClearErr)
			return
		}
		boundary.redirectAfterSave(w, r, authContext, result.NextStep, result.SaveErr)
	}
}
