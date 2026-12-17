package authflow

import (
	"context"
	"database/sql"
	"log/slog"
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
	stepProofDatabase
	GetRememberedBrowserBySecretHash(ctx context.Context, tx *sql.Tx, secretHash record.RememberedBrowserSecretHash) (*record.RememberedBrowser, error)
}

// level2SelectionBrowser is what Level2Selection reads and writes through the handler's
// per-request adapter: proof-check saves/clears plus read-only inspection of any presented
// __Host-authserver_remembered cookie (#1169 decision 2, #1172 decision 5).
type level2SelectionBrowser interface {
	stepProofBrowser
	ReadRememberedBrowserCookie() (rememberedbrowser.Secret, bool)
}

// Level2Selection is GET /auth/level2, the choice of level 2 method for a ceremony in
// requires_level_2. The route table builds one.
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

// Level2SelectionResult is what Level2Selection.Run did. Exactly one of NextStep and ClientError is
// set when Run returns a nil error.
type Level2SelectionResult struct {
	// NextStep is the route the ceremony was saved to go to: /auth/level1 when the sign-in's proof
	// no longer stands, /auth/otp, or /auth/completed when a level2_optional ceremony's user has no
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
//     any ceremony whose user's authentication generation moved on, or a password-backed ceremony
//     whose password is missing a timestamp or more than 30 minutes old, restarts from the password
//     (/auth/level1); a missing user is a 500 (#242 decision 5); a disabled account audits
//     user_disabled, clears the ceremony and answers access_denied (#945 decisions 1, 2 and 5);
//  2. loads the client; a failed read or a client not found is returned as an error, and nothing is
//     saved;
//  3. captures the user's OTP configuration generation on the auth context;
//  4. decides the arm from the active policy, target level and the user's enrolled level-2
//     methods (decideLevel2ArmWithPolicy), an error for a target that never reaches this step;
//  5. saves the ceremony in the arm's state.
//
// The generation is captured on every arm, the skip included. A level2_optional ceremony for a user
// who removed their authenticator is answered by skipping the code, and that skip has to count:
// without it every session of the user would stay behind its generation and prompt=none would
// answer interaction_required for the rest of each session's life. Nothing is written to the
// session here; the value rides on the auth context and /auth/completed promotes it, so a ceremony
// abandoned at the code form discharges nothing (#242 decision 3).
func (o *Level2Selection) Run(ctx context.Context, browser level2SelectionBrowser, settings *record.Settings,
	authContext *ceremony.AuthContext, sessionIdentifier string) (Level2SelectionResult, error) {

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
	level2Generation := user.Level2Generation
	authContext.Level2Generation = &level2Generation

	targetACRLevel := authContext.GetTargetACRLevel(client.DefaultACRLevel)
	selection, nextState, nextStep, err := decideLevel2ArmWithPolicy(registry, proof.Policy, targetACRLevel, user)
	if err != nil {
		return Level2SelectionResult{}, err
	}

	transition := captureRememberedBrowserTransition(authContext)
	if selection.Outcome == signinmethods.Level2Skip {
		// An SSO ceremony that adopted a marked session before authenticator removal must not
		// carry remembered_browser forward once the user holds no accepted level 2 method (#1172 decision 7).
		authContext.ClearRememberedBrowserMethod()
	}
	if targetACRLevel == record.ACRLevel2Optional &&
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
		ClientAllowed:   client.AllowRememberedBrowser,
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

// decideLevel2Arm is /auth/level2's choice of second factor under the registry's default policy.
func decideLevel2Arm(registry *signinmethods.Registry, target record.ACRLevel,
	user *record.User) (signinmethods.Level2Selection, ceremony.AuthState, string, error) {
	if registry == nil {
		registry = signinmethods.Default()
	}
	return decideLevel2ArmWithPolicy(registry, registry.DefaultPolicy(), target, user)
}

// decideLevel2ArmWithPolicy is /auth/level2's choice of second factor under policy:
//
//   - a held accepted primary level-2 method whose account needs are met is selected for verification;
//   - otherwise level2_optional skips to /auth/completed (authentication_completed);
//   - otherwise level2_mandatory selects the first accepted enrollable primary for setup;
//   - any other target never reaches this step and is answered with an error.
//
// The sign-in table on the docs' acr-and-amr page documents this function's arms (#1109, #1110
// decision 1).
func decideLevel2ArmWithPolicy(registry *signinmethods.Registry, policy signinmethods.LevelPolicy,
	target record.ACRLevel, user *record.User) (signinmethods.Level2Selection, ceremony.AuthState, string, error) {
	if registry == nil {
		registry = signinmethods.Default()
	}
	selection, err := registry.SelectLevel2WithPolicy(policy, target, user)
	if err != nil {
		return signinmethods.Level2Selection{}, "", "", err
	}
	if selection.Outcome == signinmethods.Level2Skip {
		return selection, ceremony.AuthStateAuthenticationCompleted, "/auth/completed", nil
	}
	return selection, ceremony.AuthState(selection.Step.State), selection.Step.Path, nil
}
