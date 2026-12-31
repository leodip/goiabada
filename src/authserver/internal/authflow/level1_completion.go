package authflow

import (
	"context"
	"time"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
)

// level1CompletionDatabase is what Level1Completion reads: the browser's user session when the
// ceremony relies on one, the ceremony's user, the client, and any remembered-browser entry
// matching a presented cookie digest for optional SSO reuse routing. data.Database satisfies it.
type level1CompletionDatabase interface {
	stepProofDatabase
	rememberedBrowserLookupDatabase
}

// sessionValidity is the check of a user session against the idle timeout, the maximum lifetime and
// the request's max_age. *usersession.Manager satisfies it.
type sessionValidity interface {
	HasValidUserSession(userSession *record.UserSession, idleTimeoutInSeconds int, maxLifetimeInSeconds int,
		requestedMaxAgeInSeconds *int64) bool
}

// level1CompletionBrowser is the browser-session reads and writes Level1Completion makes: the save
// of its next state (including a restart), the clear that ends a ceremony delivering a parked error
// or a disabled-account refusal, and read-only inspection of any presented
// __Host-authserver_remembered cookie for optional SSO reuse routing.
type level1CompletionBrowser interface {
	stepProofBrowser
	ReadRememberedBrowserCookie() (rememberedbrowser.Secret, bool)
}

// Level1Completion is GET /auth/level1completed, reached once level 1 is done, by a verified
// password (level1_password_completed) or by the SSO shortcut (level1_existing_session). The route
// table builds one.
type Level1Completion struct {
	database        level1CompletionDatabase
	sessions        sessionValidity
	auditLogger     auditLogger
	rememberBrowser rememberbrowser.SignInPolicy
	registry        *signinmethods.Registry
	now             func() time.Time
}

// NewLevel1Completion builds the operation over the database it reads, the session validity check,
// the audit logger its proof check writes, and the trusted remembered-browser sign-in policy.
func NewLevel1Completion(database level1CompletionDatabase, sessions sessionValidity,
	auditLogger auditLogger, rememberBrowser rememberbrowser.SignInPolicy) *Level1Completion {
	return &Level1Completion{
		database:        database,
		sessions:        sessions,
		auditLogger:     auditLogger,
		rememberBrowser: rememberBrowser,
		registry:        signinmethods.Default(),
	}
}

// WithRegistry configures the sign-in method registry; nil uses signinmethods.Default().
func (o *Level1Completion) WithRegistry(registry *signinmethods.Registry) *Level1Completion {
	if registry == nil {
		registry = signinmethods.Default()
	}
	o.registry = registry
	o.rememberBrowser = o.rememberBrowser.WithRegistry(registry)
	return o
}

func (o *Level1Completion) registryOrDefault() *signinmethods.Registry {
	if o.registry == nil {
		return signinmethods.Default()
	}
	return o.registry
}

// WithNow configures the clock checkStepProof reads; nil uses time.Now().UTC().
func (o *Level1Completion) WithNow(now func() time.Time) *Level1Completion {
	o.now = now
	return o
}

// Level1CompletionResult is what Level1Completion.Run did. Exactly one of NextStep and ClientError
// is set when Run returns a nil error.
type Level1CompletionResult struct {
	// NextStep is the route the ceremony was saved to go to: /auth/level1 when the sign-in's proof
	// no longer stands, /auth/level2 when a step-up is owed, or /auth/completed otherwise.
	NextStep string
	// SaveErr is the save's failure, ceremony.ErrCeremonyReplaced when the browser session no longer
	// holds the ceremony. The handler redirects to NextStep only when it is nil.
	SaveErr error

	// ClientError is the error the handler answers the client with: access_denied when the account
	// is disabled, or the error /auth/authorize parked. The ceremony ends with it: it was cleared,
	// and no session was created or touched.
	ClientError *ClientError
	// ClearErr is the clear's failure: ceremony.ErrCeremonyReplaced, which answers the "no longer
	// active" page and nothing to the client, or any other, which answers the client server_error
	// in place of ClientError (#141).
	ClearErr error
}

// Run, in order:
//
//  1. Checks that the sign-in's level 1 proof still stands (checkStepProof): a session-backed
//     ceremony (!Level1AuthCompleted) whose session is gone, foreign or invalid (with max_age),
//     any ceremony whose user's authentication generation moved on, a password-backed ceremony
//     whose password is missing a timestamp or more than 30 minutes old, or a ceremony whose
//     freshly proved method is no longer accepted by the active policy (method_disallowed),
//     restarts from /auth/level1; a disabled account audits user_disabled, clears the ceremony and
//     answers access_denied (#945 decisions 1, 2 and 5, #1110). This runs before a parked error is
//     delivered (RFC 9700 section 4.11.2) and restarts an SSO ceremony with no valid session
//     instead of sending it to level 2.
//  2. A parked error: reads the client's provenance (clientProvenance), clears the ceremony and
//     returns ClientError. Nothing past this is read.
//  3. Loads the client and checks that any freshly proved method remains accepted under the
//     client-narrowed policy (restarting with method_disallowed if not); a failed read or a client
//     not found is returned as an error, and nothing is saved.
//  4. Decides whether a step-up is owed (ceremony.StepUpOwed) against the validated session the
//     ceremony may reuse (the session checkStepProof loaded for an SSO ceremony, or nil for a
//     ceremony that verified the password itself).
//  5. Saves the ceremony in requires_level_2 or in authentication_completed, and returns the route.
//
// settings are the request's, for the session's idle timeout and maximum lifetime.
//
// A parked error is delivered here because RFC 9700 4.11.2 requires the server to "always
// authenticate the user first ... before redirecting the user", and this is the first step reached
// once level 1 is verified. Level 2 is about the ACR of a token, and none is issued on this path, so
// a visitor is not taken through OTP for a request already known to be invalid (#213 decision 2).
// Either accepted state delivers it once its proof stands, although only level1_password_completed
// can carry one: the SSO shortcut is reached only with a valid session, and that request was
// answered at /auth/authorize.
//
// Only a ceremony that did not verify the password itself (Level1AuthCompleted false) reuses a
// session's level: one that did — prompt=login over a valid session, an id_token_hint naming
// someone else, or a restart — is a new authentication (OIDC Core 1.0 section 3.1.2.3 and section
// 2) and owes every factor its target needs, so a session's code never counts towards it (#537).
// For an SSO ceremony, checkStepProof already confirmed that the session exists, belongs to this
// user (#133), and is valid for these settings and the request's max_age.
func (o *Level1Completion) Run(ctx context.Context, browser level1CompletionBrowser, settings *record.Settings,
	authContext *ceremony.AuthContext, sessionIdentifier string) (Level1CompletionResult, error) {

	now := nowUTC(o.now)
	registry := o.registryOrDefault()
	proof, err := checkStepProof(ctx, o.database, o.sessions, o.auditLogger, browser, settings, authContext,
		sessionIdentifier, now, registry)
	if err != nil {
		return Level1CompletionResult{}, err
	}
	if proof.Restart {
		return Level1CompletionResult{
			NextStep: "/auth/level1",
			SaveErr:  proof.SaveErr,
		}, nil
	}
	if proof.ClientError != nil {
		return Level1CompletionResult{
			ClientError: proof.ClientError,
			ClearErr:    proof.ClearErr,
		}, nil
	}

	req := authContext.Request()
	if req.DeferredErrorCode != "" {
		client := clientProvenance(ctx, o.database, req.ClientID)
		return Level1CompletionResult{
			ClientError: &ClientError{
				Client:      client,
				Code:        req.DeferredErrorCode,
				Description: req.DeferredErrorDescription,
			},
			ClearErr: browser.ClearAuthContext(req.CeremonyID),
		}, nil
	}

	client, err := proof.stepClient(ctx, o.database, authContext)
	if err != nil {
		return Level1CompletionResult{}, err
	}
	if !proof.applyClient(registry, client, authContext) {
		restart := restartStepProof(ctx, browser, authContext, "method_disallowed")
		return Level1CompletionResult{NextStep: "/auth/level1", SaveErr: restart.SaveErr}, nil
	}
	targetACRLevel := stepTargetACRLevel(authContext, client)

	var reusableSession *record.UserSession
	if proof.UserSession != nil {
		// Copy the session with the user proof already loaded, so StepUpOwed's OTP configuration
		// comparison costs no second query and sees the same user snapshot.
		sessionCopy := *proof.UserSession
		sessionCopy.User = *proof.User
		reusableSession = &sessionCopy
	}

	rememberedBrowserReuseAllowed := false
	if !req.IsInternalAccount() && ceremony.NeedsRememberedBrowserReuseCheck(targetACRLevel, reusableSession) {
		presentedSecret, hasCookie := browser.ReadRememberedBrowserCookie()
		rememberedBrowserReuseAllowed = evaluateRememberedBrowserReuseReadOnly(ctx, o.database, o.rememberBrowser,
			settings, client, authContext, proof.User, reusableSession, presentedSecret, hasCookie, now)
	}

	var stepUp ceremony.StepUp
	if authContext.Level1AuthCompleted && registry.Level1ProofCompletesLevel2WithPolicy(proof.Policy, freshLevel1MethodOf(registry, authContext)) {
		stepUp = ceremony.StepUpNone
	} else {
		var stepUpErr error
		stepUp, stepUpErr = ceremony.StepUpOwedWithPolicy(registry, proof.Policy, targetACRLevel, reusableSession, rememberedBrowserReuseAllowed)
		if stepUpErr != nil {
			return Level1CompletionResult{}, stepUpErr
		}
	}

	if stepUp == ceremony.StepUpLevel1Method {
		restart := restartStepProof(ctx, browser, authContext, "level1_method_disallowed")
		return Level1CompletionResult{NextStep: "/auth/level1", SaveErr: restart.SaveErr}, nil
	}
	transition := captureRememberedBrowserTransition(authContext)
	nextStep := "/auth/completed"
	authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
	if stepUp != ceremony.StepUpNone {
		nextStep = "/auth/level2"
		authContext.AuthState = ceremony.AuthStateRequiresLevel2
	}
	return Level1CompletionResult{
		NextStep: nextStep,
		SaveErr:  saveStepTransition(browser, transition, authContext),
	}, nil
}
