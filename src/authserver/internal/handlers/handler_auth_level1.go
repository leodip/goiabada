package handlers

import (
	"net/http"

	"github.com/leodip/goiabada/authserver/internal/authflow"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
)

// HandleAuthLevel1Get is GET /auth/level1, which renders the available entries
// or redirects to the sole remaining method. Reloads resolve the policy again.
func HandleAuthLevel1Get(
	boundary *CeremonyBoundary,
	pageRenderer PageRenderer,
	ceremonyStore CeremonyStore,
	level1Selection *authflow.Level1Selection,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		settings, authContext, ok := boundary.beginStep(w, r, ceremony.AuthStateRequiresLevel1, ceremony.AuthStateLevel1Choice)
		if !ok {
			return
		}

		result, err := level1Selection.Run(r.Context(), newBrowserSession(w, r, ceremonyStore), settings, authContext)
		if err != nil {
			pageRenderer.InternalServerError(w, r, err)
			return
		}
		if len(result.Choices) > 0 && result.SaveErr == nil {
			renderLevel1Form(w, r, pageRenderer, settings, authContext, result.Display, result.Choices, nil, "", "")
			return
		}
		boundary.redirectAfterSave(w, r, authContext, result.NextStep, result.SaveErr)
	}
}

// HandleAuthLevel1CompletedGet is GET /auth/level1completed, which accepts
// level1_password_completed and level1_existing_session and runs authflow.Level1Completion. It
// checks first that the sign-in's level 1 proof still stands (restarting at /auth/level1 or
// answering access_denied for a disabled account, #945 decisions 1 and 2), then answers a parked
// error to the client, or sends the browser to /auth/level2 or /auth/completed.
func HandleAuthLevel1CompletedGet(
	boundary *CeremonyBoundary,
	responder *ClientErrorResponder,
	pageRenderer PageRenderer,
	ceremonyStore CeremonyStore,
	rememberedBrowserCookie *RememberedBrowserCookie,
	level1Completion *authflow.Level1Completion,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		settings, authContext, ok := boundary.beginStep(w, r,
			ceremony.AuthStateLevel1Completed, ceremony.AuthStateLevel1ExistingSession)
		if !ok {
			return
		}

		sessionIdentifier, _ := reqctx.SessionIdentifierFrom(r.Context())
		result, err := level1Completion.Run(r.Context(), newRememberedBrowserReadingBrowserSession(w, r, ceremonyStore, rememberedBrowserCookie), settings,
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
		boundary.redirectAfterSave(w, r, authContext, result.NextStep, result.SaveErr)
	}
}
