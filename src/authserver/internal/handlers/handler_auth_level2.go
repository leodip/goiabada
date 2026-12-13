package handlers

import (
	"net/http"

	"github.com/leodip/goiabada/authserver/internal/authflow"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
)

// HandleAuthLevel2Get is GET /auth/level2, which accepts requires_level_2 and runs
// authflow.Level2Selection. It checks first that the sign-in's level 1 proof still stands
// (restarting at /auth/level1 or answering access_denied for a disabled account, #945 decisions 1
// and 2), then sends the browser to /auth/otp or, for a level2_optional ceremony whose user has no
// authenticator, to /auth/completed.
func HandleAuthLevel2Get(
	boundary *CeremonyBoundary,
	responder *ClientErrorResponder,
	pageRenderer PageRenderer,
	ceremonyStore CeremonyStore,
	rememberedBrowserCookie *RememberedBrowserCookie,
	level2Selection *authflow.Level2Selection,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		settings, authContext, ok := boundary.beginStep(w, r, ceremony.AuthStateRequiresLevel2)
		if !ok {
			return
		}

		sessionIdentifier, _ := reqctx.SessionIdentifierFrom(r.Context())
		result, err := level2Selection.Run(r.Context(),
			newRememberedBrowserReadingBrowserSession(w, r, ceremonyStore, rememberedBrowserCookie),
			settings, authContext, sessionIdentifier)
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
