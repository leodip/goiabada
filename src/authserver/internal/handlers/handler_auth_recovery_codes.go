package handlers

import (
	"net/http"

	"github.com/leodip/goiabada/authserver/internal/authflow"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
)

// HandleAuthRecoveryCodesGet is GET /auth/recovery-codes, which accepts level2_recovery_codes,
// checks first that the sign-in's level 1 proof still stands (restarting at /auth/level1 with 302
// or answering access_denied for a disabled account, #945 decisions 1 and 2), and otherwise renders
// the page authflow.RecoveryCodesPrompt prepared: the set of recovery codes the authenticator set
// up during this sign-in came with, the first time, and the page saying they were already shown on
// every render after it. Both carry the Continue form (#257 decision 14).
//
// The page is drawn only once the conditional write taking the set off the ceremony has landed, and
// shows only the set that write took, so a set is shown at most once, overlapping loads included; a
// write that failed is answered as any step's save is.
func HandleAuthRecoveryCodesGet(
	boundary *CeremonyBoundary,
	responder *ClientErrorResponder,
	pageRenderer PageRenderer,
	ceremonyStore CeremonyStore,
	prompt *authflow.RecoveryCodesPrompt,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		settings, authContext, ok := boundary.beginStep(w, r, ceremony.AuthStateLevel2RecoveryCodes)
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
		if result.SaveErr != nil {
			boundary.answerStepSaveFailure(w, r, result.SaveErr)
			return
		}

		bind := level2FormBind(authContext, result.Display, nil, nil)
		bind["recoveryCodes"] = result.RecoveryCodes
		if err := pageRenderer.RenderTemplate(w, r, "/layouts/auth_layout.html", "/auth_recovery_codes.html", bind); err != nil {
			pageRenderer.InternalServerError(w, r, err)
		}
	}
}

// HandleAuthRecoveryCodesPost is POST /auth/recovery-codes, which accepts level2_recovery_codes:
// the page's Continue. It checks first that the sign-in's level 1 proof still stands (restarting at
// /auth/level1 with 303 or answering access_denied for a disabled account, #945 decisions 1 and 2),
// and otherwise runs authflow.RecoveryCodesContinuation and answers 303 to /auth/completed. It
// reads no credential, so it is behind no limiter.
func HandleAuthRecoveryCodesPost(
	boundary *CeremonyBoundary,
	responder *ClientErrorResponder,
	pageRenderer PageRenderer,
	ceremonyStore CeremonyStore,
	continuation *authflow.RecoveryCodesContinuation,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		settings, authContext, ok := boundary.beginStep(w, r, ceremony.AuthStateLevel2RecoveryCodes)
		if !ok {
			return
		}

		sessionIdentifier, _ := reqctx.SessionIdentifierFrom(r.Context())
		result, err := continuation.Run(r.Context(), newBrowserSession(w, r, ceremonyStore), settings,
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
