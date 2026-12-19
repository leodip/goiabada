package handlers

import (
	"net/http"

	"github.com/leodip/goiabada/authserver/internal/accountnotice"
	"github.com/leodip/goiabada/authserver/internal/authflow"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/errcode"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/i18n"
)

const recoveryCodeField = "recoveryCode"

// HandleAuthRecoveryCodeGet renders the selected Level 2 fallback.
func HandleAuthRecoveryCodeGet(boundary *CeremonyBoundary, responder *ClientErrorResponder,
	renderer PageRenderer, store CeremonyStore, prompt *authflow.RecoveryCodePrompt) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		settings, ac, ok := boundary.beginStep(w, r, ceremony.AuthStateLevel2RecoveryCode)
		if !ok {
			return
		}
		sessionID, _ := reqctx.SessionIdentifierFrom(r.Context())
		result, err := prompt.Run(r.Context(), newBrowserSession(w, r, store), settings, ac, sessionID)
		if err != nil {
			renderer.InternalServerError(w, r, err)
			return
		}
		answerRecoveryCode(w, r, boundary, responder, renderer, ac, result)
	}
}

// HandleAuthRecoveryCodePost reads the code only after proof validation and
// sends any notice after answering, including when the session save fails.
func HandleAuthRecoveryCodePost(boundary *CeremonyBoundary, responder *ClientErrorResponder,
	renderer PageRenderer, store CeremonyStore, failures CredentialFailureRecorder,
	submission *authflow.RecoveryCodeSubmission, notifier AccountNotifier) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		settings, ac, ok := boundary.beginStep(w, r, ceremony.AuthStateLevel2RecoveryCode)
		if !ok {
			return
		}
		sessionID, _ := reqctx.SessionIdentifierFrom(r.Context())
		browser := newCredentialCheckingBrowserSession(w, r, store, failures)
		result, err := submission.Run(r.Context(), browser, settings, ac, sessionID, func() string { return r.PostFormValue(recoveryCodeField) })
		if err != nil {
			renderer.InternalServerError(w, r, err)
			return
		}
		answerRecoveryCode(w, r, boundary, responder, renderer, ac, result)
		if result.NoticeTo != nil {
			to := accountnotice.To(result.NoticeTo)
			if result.Disabled {
				notifier.Send(r, accountnotice.RecoveryCodesLockout, to)
			} else {
				notifier.SendRecoveryCodeUsed(r, to, result.Remaining)
			}
		}
	}
}

func answerRecoveryCode(w http.ResponseWriter, r *http.Request, boundary *CeremonyBoundary, responder *ClientErrorResponder,
	renderer PageRenderer, ac *ceremony.AuthContext, result authflow.RecoveryCodeResult) {
	if result.ClientError != nil {
		answerClientAfterStepClear(w, r, boundary, responder,
			redirectErrorFromAuthContext(ac, result.ClientError.Client, result.ClientError.Code, result.ClientError.Description),
			result.ClearErr)
		return
	}
	if result.NextStep != "" {
		boundary.redirectAfterSave(w, r, ac, result.NextStep, result.SaveErr)
		return
	}
	var message any
	if result.Missing {
		message = i18n.NewLocalizedError(errcode.OTPRecoveryCodeRequired, nil).Localize(r.Context())
	}
	if result.Refused {
		message = i18n.NewLocalizedError(errcode.OTPIncorrectRecoveryCode, nil).Localize(r.Context())
	}
	bind := level2FormBind(ac, result.Display, result.Choices, message)
	if err := renderer.RenderTemplate(w, r, "/layouts/auth_layout.html", "/auth_recovery_code.html", bind); err != nil {
		renderer.InternalServerError(w, r, err)
	}
}
