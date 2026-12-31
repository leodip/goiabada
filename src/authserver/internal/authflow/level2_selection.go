package authflow

import (
	"context"
	"database/sql"
	"log/slog"
	"slices"
	"time"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
)

// level2SelectionDatabase is what Level2Selection reads: the browser's user session when the
// ceremony relies on one, the user whose authenticator decides the arm, the client for the
// ceremony's target level (or provenance when the account is disabled), and any remembered-browser
// entry matching a presented cookie digest for eligible fresh-password skip selection.
// data.Database satisfies it.
type level2SelectionDatabase interface {
	recoveryCodeCounter
	stepProofDatabase
	clientDisplayDatabase
	GetRememberedBrowserBySecretHash(ctx context.Context, tx *sql.Tx, secretHash record.RememberedBrowserSecretHash) (*record.RememberedBrowser, error)
}

// level2SelectionBrowser is what Level2Selection reads and writes through the handler's
// per-request adapter: proof-check saves/clears plus read-only inspection of any presented
// __Host-authserver_remembered cookie (#1169 decision 2, #1172 decision 5).
type level2SelectionBrowser interface {
	stepProofBrowser
	ReadRememberedBrowserCookie() (rememberedbrowser.Secret, bool)
}

// Level2Selection handles initial selection and explicit choices at /auth/level2.
type Level2Selection struct {
	database        level2SelectionDatabase
	sessions        sessionValidity
	auditLogger     auditLogger
	rememberBrowser rememberbrowser.SignInPolicy
	registry        *signinmethods.Registry
	now             func() time.Time
}

// NewLevel2Selection builds the operation over the database it reads, the session validity check,
// the audit logger its proof check writes, and the trusted remembered-browser sign-in policy.
func NewLevel2Selection(database level2SelectionDatabase, sessions sessionValidity,
	auditLogger auditLogger, rememberBrowser rememberbrowser.SignInPolicy) *Level2Selection {
	return &Level2Selection{
		database:        database,
		sessions:        sessions,
		auditLogger:     auditLogger,
		rememberBrowser: rememberBrowser,
		registry:        signinmethods.Default(),
	}
}

// WithRegistry configures the sign-in method registry; nil uses signinmethods.Default().
func (o *Level2Selection) WithRegistry(registry *signinmethods.Registry) *Level2Selection {
	if registry == nil {
		registry = signinmethods.Default()
	}
	o.registry = registry
	o.rememberBrowser = o.rememberBrowser.WithRegistry(registry)
	return o
}

func (o *Level2Selection) registryOrDefault() *signinmethods.Registry {
	if o.registry == nil {
		return signinmethods.Default()
	}
	return o.registry
}

// WithNow configures the clock checkStepProof reads; nil uses time.Now().UTC().
func (o *Level2Selection) WithNow(now func() time.Time) *Level2Selection {
	o.now = now
	return o
}

// Level2SelectionResult directs a redirect, setup picker, or refusal.
type Level2SelectionResult struct {
	Choices []signinmethods.Level2Selection
	Display *ClientDisplayInfo
	Refused bool
	// NextStep is the route the ceremony was saved to go to: /auth/level1 when the sign-in's proof
	// no longer stands, the selected method step, or /auth/completed when a level2_optional ceremony's user has no
	// authenticator.
	NextStep string
	// SaveErr is the save's failure, ceremony.ErrCeremonyReplaced when the browser session no longer
	// holds the ceremony. The handler redirects to NextStep only when it is nil.
	SaveErr error

	// ClientError is set when the account is disabled (access_denied, "The user account is
	// disabled."). The ceremony was cleared; ClearErr is that clear's failure.
	ClientError *ClientError
	ClearErr    error
}

// Run, in order:
//
//  1. checks that the sign-in's level 1 proof still stands (checkStepProof): a session-backed
//     ceremony (!Level1AuthCompleted) whose session is gone, foreign or invalid (with max_age),
//     any ceremony whose user's authentication generation moved on, a password-backed ceremony
//     whose password is missing a timestamp or more than 30 minutes old, or a ceremony whose
//     freshly proved method is no longer accepted by the active policy (method_disallowed),
//     restarts from /auth/level1; a missing user is a 500 (#242 decision 5); a disabled account
//     audits user_disabled, clears the ceremony and answers access_denied (#945 decisions 1, 2 and
//     5, #1110);
//  2. loads the client and checks that any freshly proved method remains accepted under the
//     client-narrowed policy (restarting with method_disallowed if not); a failed read or a client
//     not found is returned as an error, and nothing is saved;
//  3. decides the arm from the active policy, target level and the user's enrolled level-2
//     methods (Level2Choices), an error for a target that never reaches this step;
//  4. returns the setup picker if a choice is needed. Otherwise captures the
//     user's level-2 generation and saves the selected state.
//
// The generation is captured on every arm, the skip included. A level2_optional ceremony for a user
// who removed their authenticator is answered by skipping the code, and that skip has to count:
// without it every session of the user would stay behind its generation and prompt=none would
// answer interaction_required for the rest of each session's life. Nothing is written to the
// session here; the value rides on the auth context and /auth/completed promotes it, so a ceremony
// abandoned at the code form discharges nothing (#242 decision 3).
func (o *Level2Selection) Run(ctx context.Context, browser level2SelectionBrowser, settings *record.Settings,
	authContext *ceremony.AuthContext, sessionIdentifier string) (Level2SelectionResult, error) {

	return o.Select(ctx, browser, settings, authContext, sessionIdentifier, nil)
}

// ChoiceStates lists only initial verification and setup states. In particular,
// viewing the new recovery codes is already beyond method selection.
func (o *Level2Selection) ChoiceStates() []ceremony.AuthState {
	states := []ceremony.AuthState{ceremony.AuthStateRequiresLevel2}
	for _, m := range o.registryOrDefault().Methods() {
		if m.AllowsLevel(signinmethods.Level2) && !m.Flow.Step.IsZero() {
			states = append(states, ceremony.AuthState(m.Flow.Step.State))
			if !m.Flow.SetupStep.IsZero() && m.Flow.SetupStep != m.Flow.Step {
				states = append(states, ceremony.AuthState(m.Flow.SetupStep.State))
			}
		}
	}
	return states
}

// Select reads an explicit choice only after validating the proof and client.
// A nil reader is the initial GET.
func (o *Level2Selection) Select(ctx context.Context, browser level2SelectionBrowser, settings *record.Settings, authContext *ceremony.AuthContext, sessionIdentifier string, readChoice func() string) (Level2SelectionResult, error) {
	now := nowUTC(o.now)
	registry := o.registryOrDefault()
	proof, err := checkStepProof(ctx, o.database, o.sessions, o.auditLogger, browser, settings, authContext,
		sessionIdentifier, now, registry)
	if err != nil {
		return Level2SelectionResult{}, err
	}
	if proof.Restart {
		return Level2SelectionResult{
			NextStep: "/auth/level1",
			SaveErr:  proof.SaveErr,
		}, nil
	}
	if proof.ClientError != nil {
		return Level2SelectionResult{
			ClientError: proof.ClientError,
			ClearErr:    proof.ClearErr,
		}, nil
	}

	client, err := proof.stepClient(ctx, o.database, authContext)
	if err != nil {
		return Level2SelectionResult{}, err
	}
	if !proof.applyClient(registry, client, authContext) {
		restart := restartStepProof(ctx, browser, authContext, "method_disallowed")
		return Level2SelectionResult{NextStep: "/auth/level1", SaveErr: restart.SaveErr}, nil
	}
	user := proof.User
	targetACRLevel := stepTargetACRLevel(authContext, client)
	choices, err := registry.Level2Choices(proof.Policy, targetACRLevel, user)
	if err != nil {
		return Level2SelectionResult{}, err
	}
	selection := choices[0]
	if readChoice != nil {
		id := readChoice()
		if id == signinmethods.IDRecoveryCode {
			choices, err = withRecoveryCode(ctx, o.database, registry, user, choices)
			if err != nil {
				return Level2SelectionResult{}, err
			}
		}
		var found bool
		for _, c := range choices {
			if id != "" && c.Method.ID() == id {
				selection = c
				found = true
				break
			}
		}
		if !found || ceremony.AuthState(selection.Step.State) == authContext.AuthState {
			return Level2SelectionResult{Refused: true}, nil
		}
	} else if selection.Outcome == signinmethods.Level2Setup && len(choices) > 1 {
		return Level2SelectionResult{Choices: choices, Display: getClientDisplayInfo(ctx, o.database, client)}, nil
	}
	transition := captureRememberedBrowserTransition(authContext)
	if readChoice != nil {
		authContext.OTPKeyURL = ""
		authContext.RememberBrowserOffer = nil
	}
	level2Generation := user.Level2Generation
	authContext.Level2Generation = &level2Generation
	nextState, nextStep := level2Destination(selection)
	if selection.Outcome == signinmethods.Level2Skip {
		// An SSO ceremony that adopted a marked session before authenticator removal must not
		// carry remembered_browser forward once the user holds no accepted level 2 method (#1172 decision 7).
		authContext.ClearRememberedBrowserMethod()
	}
	if readChoice == nil && targetACRLevel == record.ACRLevel2Optional &&
		selection.Outcome == signinmethods.Level2Verify &&
		selection.Method.ID() == signinmethods.IDOTP {
		if skip := o.selectRememberedBrowserSkip(ctx, browser, settings, client, authContext, user, now); skip != nil {
			authContext.RememberBrowserSkip = skip
			nextState = ceremony.AuthStateAuthenticationCompleted
			nextStep = "/auth/completed"
		}
	}
	authContext.AuthState = nextState
	return Level2SelectionResult{
		NextStep: nextStep,
		SaveErr:  saveStepTransition(browser, transition, authContext),
	}, nil
}

// selectRememberedBrowserSkip performs read-only remembered-browser skip selection after this
// attempt's fresh password proof (#1169 decision 6, #1172 decisions 3, 4 and 5). It writes
// nothing to remembered_browsers, never touches last_used_at, and falls back to ordinary level 2
// on non-fresh-password step-up, prior skip attempt in this attempt, absent/malformed/
// foreign/stale/expired/revoked cookies, policy refusals, or lookup errors (logged redacted).
func (o *Level2Selection) selectRememberedBrowserSkip(ctx context.Context, browser level2SelectionBrowser,
	settings *record.Settings, client *record.Client, authContext *ceremony.AuthContext,
	user *record.User, now time.Time) *ceremony.RememberBrowserSkip {

	if settings == nil || authContext == nil || user == nil || client == nil {
		return nil
	}
	if !authContext.Level1AuthCompleted || authContext.RememberBrowserRevision == "" ||
		authContext.RememberBrowserSkipAttempted ||
		authContext.RememberBrowserSpent ||
		authContext.RememberBrowserSkip != nil ||
		authContext.RememberBrowserOptIn != nil ||
		authContext.RememberBrowserOffer != nil {
		return nil
	}
	presentedSecret, hasCookie := browser.ReadRememberedBrowserCookie()
	if !hasCookie || presentedSecret.IsZero() {
		return nil
	}

	preDecision := o.rememberBrowser.Evaluate(rememberbrowser.EvaluationInput{
		Purpose:          rememberbrowser.PurposeNewSkip,
		Now:              now,
		Settings:         settings,
		Client:           client,
		AuthContext:      authContext,
		User:             user,
		OTPSetupRequired: false,
		Entry: rememberbrowser.EntryEvidence{
			Present: true,
			Valid:   true,
			UserID:  user.ID,
		},
	})
	if !preDecision.Allowed {
		return nil
	}
	if authContext.Level1VerifiedAt == nil || authContext.Level1VerifiedAt.IsZero() {
		return nil
	}

	policy := rememberedbrowser.Policy{
		Enabled:      settings.RememberBrowserEnabled,
		LifetimeDays: settings.RememberBrowserLifetimeDays,
	}
	if policy.Validate() != nil {
		return nil
	}

	ref, err := rememberedbrowser.SelectSkipCandidate(ctx, o.database, rememberedbrowser.SkipSelectionRequest{
		UserID:          user.ID,
		PresentedSecret: presentedSecret,
		Policy:          policy,
		ClientAllowed:   client != nil && client.AllowRememberedBrowser,
		Proof: rememberedbrowser.SkipProof{
			Purpose:             rememberedbrowser.SkipPurposeOptionalTOTPSignIn,
			Ceremony:            rememberedbrowser.CeremonyActive,
			PasswordVerifiedAt:  *authContext.Level1VerifiedAt,
			OTPSetupRequired:    false,
			AuthStateGeneration: authContext.Level1AuthStateGeneration,
			Level2Generation:    authContext.Level1Level2Generation,
		},
		Now: now,
	})
	if err != nil {
		slog.WarnContext(ctx, "unable to look up remembered-browser skip candidate, continuing to ordinary level 2",
			"user_id", authContext.UserID, "error", err)
		return nil
	}
	if !ref.IsSelected() {
		return nil
	}

	decision := o.rememberBrowser.Evaluate(rememberbrowser.EvaluationInput{
		Purpose:          rememberbrowser.PurposeNewSkip,
		Now:              now,
		Settings:         settings,
		Client:           client,
		AuthContext:      authContext,
		User:             user,
		OTPSetupRequired: false,
		Entry: rememberbrowser.EntryEvidence{
			Present: ref.IsSelected(),
			Valid:   ref.IsSelected(),
			UserID:  user.ID,
		},
	})
	if !decision.Allowed {
		return nil
	}

	opaqueRef, err := ceremony.NewOpaqueSkipReference(ref)
	if err != nil {
		slog.WarnContext(ctx, "unable to encode remembered-browser skip reference, continuing to ordinary level 2",
			"user_id", authContext.UserID, "error", err)
		return nil
	}
	skip, ok := ceremony.NewRememberBrowserSkip(opaqueRef)
	if !ok || !skip.ValidForContext(authContext) {
		return nil
	}
	return skip
}

func level2Destination(selection signinmethods.Level2Selection) (ceremony.AuthState, string) {
	if selection.Outcome == signinmethods.Level2Skip {
		return ceremony.AuthStateAuthenticationCompleted, "/auth/completed"
	}
	return ceremony.AuthState(selection.Step.State), selection.Step.Path
}

type recoveryCodeCounter interface {
	CountUnusedUserRecoveryCodes(context.Context, *sql.Tx, int64) (int, error)
}

// Only a held primary in the effective policy can offer recovery. Neither
// lockout changes the choices, and the fallback never becomes the default.
func withRecoveryCode(ctx context.Context, db recoveryCodeCounter, registry *signinmethods.Registry,
	user *record.User, choices []signinmethods.Level2Selection) ([]signinmethods.Level2Selection, error) {
	method, ok := registry.Method(signinmethods.IDRecoveryCode)
	if !ok || !method.Flow.AccountFallback || method.Flow.Step.IsZero() || choices[0].Outcome != signinmethods.Level2Verify {
		return choices, nil
	}
	count, err := db.CountUnusedUserRecoveryCodes(ctx, nil, user.ID)
	if err != nil {
		return nil, err
	}
	if count > 0 {
		choices = append(choices, signinmethods.Level2Selection{Method: method, Step: method.Flow.Step, Outcome: signinmethods.Level2Verify})
	}
	return choices, nil
}

// Recompute alternatives on every render, including after a refused code.
func otherLevel2Choices(ctx context.Context, db recoveryCodeCounter, registry *signinmethods.Registry,
	policy signinmethods.LevelPolicy, ac *ceremony.AuthContext, client *record.Client, user *record.User) ([]signinmethods.Level2Selection, error) {
	choices, err := registry.Level2Choices(policy, stepTargetACRLevel(ac, client), user)
	if err != nil {
		return nil, nil
	}
	choices, err = withRecoveryCode(ctx, db, registry, user, choices)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(choices, func(c signinmethods.Level2Selection) bool {
		return c.Outcome == signinmethods.Level2Skip || ceremony.AuthState(c.Step.State) == ac.AuthState
	}), nil
}
