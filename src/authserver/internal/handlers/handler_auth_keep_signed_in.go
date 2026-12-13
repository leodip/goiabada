package handlers

import (
	"net/http"

	"github.com/leodip/goiabada/authserver/internal/authflow"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/render"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/i18n"
)

// keepSignedInAnswerField is the POST body field carrying the user's Yes or No choice on
// /auth/keep-signed-in (#1167 decision 7).
const keepSignedInAnswerField = "answer"

// HandleAuthKeepSignedInGet is GET /auth/keep-signed-in, which accepts requires_keep_signed_in,
// checks first that the sign-in's pre-binding proof still stands (restarting at /auth/level1 with
// 302 or answering access_denied for a disabled account), and renders the branded "Stay signed in
// on this browser?" question (#1167).
func HandleAuthKeepSignedInGet(
	boundary *CeremonyBoundary,
	responder *ClientErrorResponder,
	pageRenderer PageRenderer,
	ceremonyStore CeremonyStore,
	prompt *authflow.KeepSignedInPrompt,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		settings, authContext, ok := boundary.beginStep(w, r, ceremony.AuthStateRequiresKeepSignedIn)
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
		if result.NextStep != "" {
			boundary.redirectAfterSave(w, r, authContext, result.NextStep, result.SaveErr)
			return
		}

		renderKeepSignedInForm(w, r, pageRenderer, settings, authContext, result.Display, false)
	}
}

// HandleAuthKeepSignedInPost is POST /auth/keep-signed-in, which accepts requires_keep_signed_in.
// It reads all "answer" values from the POST body alone (never the query string), passes them to
// authflow.KeepSignedInSubmission (which checks pre-binding proof before inspecting the answer),
// and either re-renders the same branded question at HTTP 400 with an inline alert on invalid
// input or redirects 303 to /auth/completed after saving the answer (#1167).
func HandleAuthKeepSignedInPost(
	boundary *CeremonyBoundary,
	responder *ClientErrorResponder,
	pageRenderer PageRenderer,
	ceremonyStore CeremonyStore,
	submission *authflow.KeepSignedInSubmission,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		settings, authContext, ok := boundary.beginStep(w, r, ceremony.AuthStateRequiresKeepSignedIn)
		if !ok {
			return
		}

		// Read all "answer" values from the POST body alone (r.PostForm, never r.Form or the URL
		// query string), so a query parameter can neither supply nor override an answer and
		// repeated or conflicting body values are preserved for strict rejection (#1167 decision 7).
		_ = r.ParseForm()
		answers := r.PostForm[keepSignedInAnswerField]

		sessionIdentifier, _ := reqctx.SessionIdentifierFrom(r.Context())
		result, err := submission.Run(r.Context(), newBrowserSession(w, r, ceremonyStore), settings,
			authContext, sessionIdentifier, answers)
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
		if result.InvalidAnswer {
			renderKeepSignedInForm(w, r, pageRenderer, settings, authContext, result.Display, true)
			return
		}
		boundary.redirectAfterSave(w, r, authContext, result.NextStep, result.SaveErr)
	}
}

// renderKeepSignedInForm renders the branded "Stay signed in on this browser?" question. On an
// invalid POST answer it renders the same page at HTTP 400 with an inline alert above both
// equally weighted buttons so the user can retry immediately while proof stands (#1167).
func renderKeepSignedInForm(w http.ResponseWriter, r *http.Request, pageRenderer PageRenderer,
	settings *record.Settings, authContext *ceremony.AuthContext, displayInfo *authflow.ClientDisplayInfo,
	invalidAnswer bool) {

	bind := map[string]interface{}{
		"ceremonyId":              authContext.Request().CeremonyID,
		"keepSignedInNote":        render.KeepSignedInNote(r.Context(), settings.KeepSignedInMaxLifetimeInSeconds),
		"layoutShowClientSection": displayInfo.ShowSection,
		"layoutClientName":        displayInfo.ClientName,
		"layoutHasClientLogo":     displayInfo.HasLogo,
		"layoutClientLogoUrl":     displayInfo.LogoURL,
		"layoutClientDescription": displayInfo.Description,
		"layoutClientWebsiteUrl":  displayInfo.WebsiteURL,
	}
	if invalidAnswer {
		bind["error"] = i18n.T(r.Context(), "auth.keep_signed_in.invalid_answer", nil)
		bind["_httpStatus"] = http.StatusBadRequest
	}
	if err := pageRenderer.RenderTemplate(w, r, "/layouts/auth_layout.html", "/auth_keep_signed_in.html", bind); err != nil {
		pageRenderer.InternalServerError(w, r, err)
	}
}
