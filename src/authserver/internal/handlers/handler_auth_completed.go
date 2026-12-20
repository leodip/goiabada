package handlers

import (
	"net/http"

	"github.com/leodip/goiabada/authserver/internal/accountlaunch"
	"github.com/leodip/goiabada/authserver/internal/authflow"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/middleware"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
)

// deletionProofRecorder is the narrow port HandleAuthCompletedGet uses to store a flow-scoped
// Delete Account fresh-authentication proof when an internal Delete Account ceremony finishes.
type deletionProofRecorder interface {
	RecordDeletionProof(w http.ResponseWriter, r *http.Request, proof accountlaunch.DeletionProof) error
}

// HandleAuthCompletedGet is GET /auth/completed, which accepts authentication_completed and runs
// authflow.Completion, then answers what it did: the redirect to /auth/level1 on a restart, or to
// /auth/consent or /auth/issue once the ceremony is bound to a session; a local redirect to the
// account return path (recording any Delete Account confirmation proof) for an internal account
// step-up ceremony; an error to the client, access_denied or the hint's login_required (rendered
// locally via /auth_error.html with retry/cancel actions for internal account ceremonies, #1287);
// or the "no longer active" page for a bind a newer sign-in made stale (#538) or a ceremony the
// browser session no longer holds (#579).
//
// deviceCookie is the device cookie the per-request adapter reads the browser's device from and
// writes once the create arm has bound a new session to the browser session.
func HandleAuthCompletedGet(
	boundary *CeremonyBoundary,
	responder *ClientErrorResponder,
	pageRenderer PageRenderer,
	ceremonyStore CeremonyStore,
	deviceCookie *DeviceCookie,
	rememberedBrowserCookie *RememberedBrowserCookie,
	rememberedBrowserCleanupDB rememberedBrowserCleanupDatabase,
	completion *authflow.Completion,
	accountLaunches deletionProofRecorder,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		settings, authContext, ok := boundary.beginStep(w, r, ceremony.AuthStateAuthenticationCompleted)
		if !ok {
			return
		}

		sessionIdentifier, _ := reqctx.SessionIdentifierFrom(r.Context())
		result, err := completion.Run(r.Context(),
			newSessionStartingBrowserSession(w, r, ceremonyStore, deviceCookie, rememberedBrowserCookie, rememberedBrowserCleanupDB),
			settings, authContext, sessionIdentifier, middleware.ClientIP(r))
		if err != nil {
			pageRenderer.InternalServerError(w, r, err)
			return
		}

		switch {
		case result.Stale:
			// A newer sign-in's authentication has reached the session since this ceremony adopted
			// it, so this one is answered as no longer active and writes nothing (#538). It is not
			// restarted: a restart verifies the password itself and would replace the session's
			// authentication (#537), asking an SSO ceremony for a password nobody requested.
			boundary.renderCeremonyNoLongerActive(w, r)
		case result.Replaced:
			boundary.answerCeremonyReplaced(w, r)
		case result.ClientError != nil:
			answerClientAfterStepClear(w, r, boundary, responder,
				redirectErrorFromAuthContext(authContext, result.ClientError.Client,
					result.ClientError.Code, result.ClientError.Description),
				result.ClearErr)
		case result.AccountReturnPath != "":
			if result.ClearErr != nil {
				boundary.answerStepSaveFailure(w, r, result.ClearErr)
				return
			}
			if result.AccountDeletionProof != nil && accountLaunches != nil {
				proof := result.AccountDeletionProof
				if err := accountLaunches.RecordDeletionProof(w, r, accountlaunch.DeletionProof{
					FlowID:              proof.FlowID,
					UserID:              proof.UserID,
					SessionIdentifier:   proof.SessionIdentifier,
					AuthStateGeneration: proof.AuthStateGeneration,
					VerifiedAt:          proof.VerifiedAt,
				}); err != nil {
					pageRenderer.InternalServerError(w, r, err)
					return
				}
			}
			http.Redirect(w, r, boundary.baseURL+result.AccountReturnPath, http.StatusFound)
		default:
			boundary.redirectAfterSave(w, r, authContext, result.NextStep, result.SaveErr)
		}
	}
}
