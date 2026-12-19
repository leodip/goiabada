package handlers

import (
	"net/http"

	"github.com/leodip/goiabada/authserver/internal/authflow"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
)

// HandleAuthLevel2 handles initial GET and explicit POST selections through
// authflow.Level2Selection. It checks first that the sign-in's level 1 proof still stands
// (restarting at /auth/level1 or answering access_denied for a disabled account, #945 decisions 1
// and 2), then shows the setup choices, redirects to a selected step or skips
// optional verification when the user has no eligible method.
func HandleAuthLevel2(
	boundary *CeremonyBoundary,
	responder *ClientErrorResponder,
	pageRenderer PageRenderer,
	ceremonyStore CeremonyStore,
	rememberedBrowserCookie *RememberedBrowserCookie,
	level2Selection *authflow.Level2Selection,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		states := []ceremony.AuthState{ceremony.AuthStateRequiresLevel2}
		var readChoice func() string
		if r.Method == http.MethodPost {
			states = level2Selection.ChoiceStates()
			readChoice = func() string {
				value := r.PostFormValue("method")
				if len(r.PostForm["method"]) != 1 {
					return ""
				}
				return value
			}
		}
		settings, authContext, ok := boundary.beginStep(w, r, states...)
		if !ok {
			return
		}

		sessionIdentifier, _ := reqctx.SessionIdentifierFrom(r.Context())
		result, err := level2Selection.Select(r.Context(),
			newRememberedBrowserReadingBrowserSession(w, r, ceremonyStore, rememberedBrowserCookie),
			settings, authContext, sessionIdentifier, readChoice)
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
		if result.Refused {
			boundary.rejectStep(w, r)
			return
		}
		if len(result.Choices) > 0 {
			bind := level2FormBind(authContext, result.Display, result.Choices, nil)
			if err := pageRenderer.RenderTemplate(w, r, "/layouts/auth_layout.html", "/auth_level2.html", bind); err != nil {
				pageRenderer.InternalServerError(w, r, err)
			}
			return
		}
		boundary.redirectAfterSave(w, r, authContext, result.NextStep, result.SaveErr)
	}
}
