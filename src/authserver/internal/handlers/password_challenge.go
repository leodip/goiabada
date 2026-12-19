package handlers

import (
	"context"
	"net/http"

	"github.com/leodip/goiabada/authserver/internal/errcode"

	"github.com/leodip/goiabada/authserver/internal/authflow"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/authserver/internal/turnstile"
	"github.com/leodip/goiabada/core/i18n"
)

// ChallengeVerifier checks the Turnstile token a form's submission carries, under the secret key
// the settings store, and counts the check. *turnstile.Verifier satisfies it.
type ChallengeVerifier interface {
	Check(ctx context.Context, settings *record.Settings, form turnstile.Form, token string) turnstile.Outcome
}

// RequirePasswordChallenge is the Turnstile challenge on POST /auth/pwd, mounted ahead of the
// sign-in form's rate limiter (#642 decision 5). With the challenge off it passes every request on
// untouched. With it on, a submission whose token the verifier refuses, or that carries none, is
// answered with the form again, beside the challenge's message and with the address typed, before
// any tier of the limiter counts it and before any password is compared. A pass, and every way the
// check fails open, go on to the limiter and the handler exactly as with the challenge off.
//
// The ceremony boundary runs first, so a submission naming a ceremony the browser no longer holds
// still gets the "no longer active" page and is never checked (#79). The token is read from the
// body alone, as every ceremony form marker is.
func RequirePasswordChallenge(boundary *CeremonyBoundary, pageRenderer PageRenderer,
	prompt *authflow.PasswordPrompt, verifier ChallengeVerifier) func(http.Handler) http.Handler {

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if settings, ok := reqctx.SettingsFrom(r.Context()); !ok || !settings.TurnstileEnabled {
				next.ServeHTTP(w, r)
				return
			}

			settings, authContext, ok := boundary.beginStep(w, r, ceremony.AuthStateLevel1Password, ceremony.AuthStateLevel1Choice)
			if !ok {
				return
			}

			if !boundary.acceptEntry(w, r, authContext, signinmethods.IDPassword) {
				return
			}
			outcome := verifier.Check(r.Context(), settings, turnstile.FormLogin, r.PostFormValue(turnstile.ResponseField))
			if !outcome.Refuses() {
				next.ServeHTTP(w, r)
				return
			}

			promptResult, err := prompt.Run(r.Context(), newBrowserSession(w, r, boundary.ceremonyStore), settings, authContext)
			if err != nil {
				pageRenderer.InternalServerError(w, r, err)
				return
			}
			if promptResult.NextStep != "" {
				boundary.redirectAfterSave(w, r, authContext, promptResult.NextStep, promptResult.SaveErr)
				return
			}
			// Normalized through the shared sign-in rule so the address shown again matches what a
			// refusal by the password check shows (#1109 decision 8).
			email := signinmethods.NormalizeSignInIdentifier(r.PostFormValue("email"))
			renderLevel1Form(w, r, pageRenderer, settings, authContext, promptResult.Display, promptResult.Choices,
				i18n.NewLocalizedError(errcode.ChallengeFailed, nil), "", email)
		})
	}
}
