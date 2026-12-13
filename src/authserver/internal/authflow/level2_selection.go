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
	"github.com/leodip/goiabada/core/errs"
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
	}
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
//  4. decides the arm from the target level and the user's authenticator (decideLevel2Arm), an
//     error for a target that never reaches this step;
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
	proof, err := checkStepProof(ctx, o.database, o.sessions, o.auditLogger, browser, settings, authContext,
		sessionIdentifier, now)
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

	clientID := authContext.Request().ClientID
	client, err := o.database.GetClientByClientIdentifier(ctx, nil, clientID)
	if err != nil {
		return Level2SelectionResult{}, err
	}
	if client == nil {
		return Level2SelectionResult{}, errs.Errorf("client %v not found", clientID)
	}

	user := proof.User
	otpConfigGeneration := user.OTPConfigGeneration
	authContext.OTPConfigGeneration = &otpConfigGeneration

	targetACRLevel := authContext.GetTargetACRLevel(client.DefaultACRLevel)
	nextState, nextStep, err := decideLevel2Arm(targetACRLevel, user.OTPEnabled)
	if err != nil {
		return Level2SelectionResult{}, err
	}

	transition := captureRememberedBrowserTransition(authContext)
	if !user.OTPEnabled && nextState == ceremony.AuthStateAuthenticationCompleted {
		// An SSO ceremony that adopted a marked session before authenticator removal must not
		// carry remembered_browser forward once the user has no authenticator (#1172 decision 7).
		authContext.ClearRememberedBrowserMethod()
	}
	if targetACRLevel == record.ACRLevel2Optional && user.OTPEnabled && nextState == ceremony.AuthStateLevel2OTP {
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
// attempt's fresh password proof (#1169 decision 6, #1172 decisions 1, 3, 4 and 5). It writes
// nothing to remembered_browsers, never touches last_used_at, and falls back to ordinary level 2
// on closed gate, non-fresh-password step-up, prior skip attempt in this attempt, absent/malformed/
// foreign/stale/expired/revoked cookies, policy refusals, or lookup errors (logged redacted).
func (o *Level2Selection) selectRememberedBrowserSkip(ctx context.Context, browser level2SelectionBrowser,
	settings *record.Settings, client *record.Client, authContext *ceremony.AuthContext,
	user *record.User, now time.Time) *ceremony.RememberBrowserSkip {

	if !o.rememberBrowser.Enabled() || settings == nil || authContext == nil || user == nil || client == nil {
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
	if authContext.PasswordVerifiedAt == nil || authContext.PasswordVerifiedAt.IsZero() {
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
			PasswordVerifiedAt:  *authContext.PasswordVerifiedAt,
			OTPSetupRequired:    false,
			AuthStateGeneration: authContext.PasswordAuthStateGeneration,
			OTPConfigGeneration: authContext.PasswordOTPConfigGeneration,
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

// decideLevel2Arm is /auth/level2's choice of second factor, from the ceremony's target and whether
// the user has an authenticator: the state the ceremony moves to and the route it goes to. OTP is
// the one second factor.
//
//   - level2_optional asks for OTP when the user has it enabled, and otherwise skips it, which is
//     the one path that bypasses /auth/otp entirely.
//   - level2_mandatory always asks; a user with no authenticator enrols at /auth/otp.
//   - Any other target never reaches this step, since /auth/level1completed sends only a target
//     above level 1 here, and is answered with an error.
//
// The sign-in table on the docs' acr-and-amr page documents this function's arms.
func decideLevel2Arm(target record.ACRLevel, userHasOTP bool) (ceremony.AuthState, string, error) {
	switch target {
	case record.ACRLevel2Optional:
		if userHasOTP {
			return ceremony.AuthStateLevel2OTP, "/auth/otp", nil
		}
		return ceremony.AuthStateAuthenticationCompleted, "/auth/completed", nil
	case record.ACRLevel2Mandatory:
		return ceremony.AuthStateLevel2OTP, "/auth/otp", nil
	default:
		return "", "", errs.New("invalid targetAcrLevel: " + target.String())
	}
}
