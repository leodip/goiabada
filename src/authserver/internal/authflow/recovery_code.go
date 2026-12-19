package authflow

import (
	"context"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/recoverycode"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
)

type recoveryPromptDatabase interface {
	stepProofDatabase
	clientDisplayDatabase
}

// RecoveryCodePrompt checks the same proof and client policy before either
// showing the recovery form or reading a submitted code.
type RecoveryCodePrompt struct {
	database    recoveryPromptDatabase
	sessions    sessionValidity
	auditLogger auditLogger
	registry    *signinmethods.Registry
	now         func() time.Time
}

func NewRecoveryCodePrompt(db recoveryPromptDatabase, sessions sessionValidity, logger auditLogger) *RecoveryCodePrompt {
	return &RecoveryCodePrompt{database: db, sessions: sessions, auditLogger: logger, registry: signinmethods.Default()}
}

func (p *RecoveryCodePrompt) WithRegistry(registry *signinmethods.Registry) *RecoveryCodePrompt {
	if registry == nil {
		registry = signinmethods.Default()
	}
	p.registry = registry
	return p
}

func (p *RecoveryCodePrompt) WithNow(now func() time.Time) *RecoveryCodePrompt {
	p.now = now
	return p
}

// RecoveryCodeResult carries either a form, a redirect after saving, or a client error.
// NoticeTo is the locked recipient of a committed claim or lockout, even if saving fails.
type RecoveryCodeResult struct {
	Choices          []signinmethods.Level2Selection
	Display          *ClientDisplayInfo
	Missing, Refused bool
	NextStep         string
	SaveErr          error
	ClientError      *ClientError
	ClearErr         error
	NoticeTo         *record.User
	Disabled         bool
	Remaining        int
}

func (p *RecoveryCodePrompt) check(ctx context.Context, browser stepProofBrowser,
	settings *record.Settings, ac *ceremony.AuthContext, sessionID string) (stepProofResult, error) {
	proof, err := checkStepProof(ctx, p.database, p.sessions, p.auditLogger, browser, settings, ac, sessionID, nowUTC(p.now), p.registry)
	if err != nil || proof.Restart || proof.ClientError != nil {
		return proof, err
	}
	client, err := proof.stepClient(ctx, p.database, ac)
	if err != nil {
		return stepProofResult{}, err
	}
	if !ceremony.TargetRequiresSecondFactor(ac.GetTargetACRLevel(client.DefaultACRLevel)) ||
		!proof.applyClient(p.registry, client, ac) ||
		!p.registry.AcceptsProofForUser(proof.Policy, signinmethods.Level2, signinmethods.IDRecoveryCode, proof.User) {
		return restartStepProof(ctx, browser, ac, "method_disallowed"), nil
	}
	proof.client = client
	return proof, nil
}

func (p *RecoveryCodePrompt) form(ctx context.Context, proof stepProofResult, ac *ceremony.AuthContext) RecoveryCodeResult {
	if proof.Restart {
		return RecoveryCodeResult{NextStep: "/auth/level1", SaveErr: proof.SaveErr}
	}
	if proof.ClientError != nil {
		return RecoveryCodeResult{ClientError: proof.ClientError, ClearErr: proof.ClearErr}
	}
	// A recovery step requires a held primary. Only those primaries are return choices.
	// check verified both the target and a held primary, so setup and skip are unreachable.
	choices, _ := p.registry.Level2Choices(proof.Policy, ac.GetTargetACRLevel(proof.client.DefaultACRLevel), proof.User)
	return RecoveryCodeResult{Display: getClientDisplayInfo(ctx, p.database, proof.client), Choices: choices}
}

func (p *RecoveryCodePrompt) Run(ctx context.Context, browser stepProofBrowser,
	settings *record.Settings, ac *ceremony.AuthContext, sessionID string) (RecoveryCodeResult, error) {
	proof, err := p.check(ctx, browser, settings, ac, sessionID)
	if err != nil {
		return RecoveryCodeResult{}, err
	}
	return p.form(ctx, proof, ac), nil
}

// RecoveryCodeSubmission verifies a single-use code after method selection.
// A set exhausted or replaced since selection gives the ordinary refusal.
type RecoveryCodeSubmission struct {
	database recoverycode.RecoveryCodeDatabase
	prompt   *RecoveryCodePrompt
}

func NewRecoveryCodeSubmission(db recoverycode.RecoveryCodeDatabase, prompt *RecoveryCodePrompt) *RecoveryCodeSubmission {
	return &RecoveryCodeSubmission{database: db, prompt: prompt}
}

func (o *RecoveryCodeSubmission) Run(ctx context.Context, browser codeSubmissionBrowser,
	settings *record.Settings, ac *ceremony.AuthContext, sessionID string, readCode func() string) (RecoveryCodeResult, error) {
	p := o.prompt
	proof, err := p.check(ctx, browser, settings, ac, sessionID)
	if err != nil {
		return RecoveryCodeResult{}, err
	}
	if proof.Restart || proof.ClientError != nil {
		return p.form(ctx, proof, ac), nil
	}
	code := readCode()
	if recoverycode.IsBlankRecoveryCode(code) {
		result := p.form(ctx, proof, ac)
		result.Missing = true
		return result, nil
	}
	user := proof.User
	used, err := recoverycode.UseRecoveryCode(ctx, o.database, user, code, p.registry, proof.Policy)
	if err != nil {
		return RecoveryCodeResult{}, err
	}
	if used.Outcome != recoverycode.RecoveryCodeAccepted {
		browser.RecordCredentialFailure()
		if used.Outcome == recoverycode.RecoveryCodeReplayed {
			p.auditLogger.Log(ctx, audit.EventRecoveryCodeReplayDetected, map[string]any{"user_id": user.ID})
		}
		p.registry.LogAttempt(ctx, p.auditLogger, signinmethods.IDRecoveryCode, false, user.ID, "", nil)
		result := p.form(ctx, proof, ac)
		result.Refused = true
		if used.Disabled {
			p.auditLogger.Log(ctx, audit.EventRecoveryCodesDisabled, map[string]any{"user_id": user.ID})
			result.Disabled = true
			result.NoticeTo = used.Current
		}
		return result, nil
	}
	p.registry.LogAttempt(ctx, p.auditLogger, signinmethods.IDRecoveryCode, true, user.ID, "", map[string]any{"remaining": used.Remaining})
	result := RecoveryCodeResult{NextStep: "/auth/completed", NoticeTo: used.Current, Remaining: used.Remaining}
	transition := captureRememberedBrowserTransition(ac)
	ac.RecordRecoveryCodeVerified(nowUTC(p.now), used.Current.Level2Generation)
	if result.SaveErr = browser.RegenerateSession(ac.Request().CeremonyID, ac.UserID); result.SaveErr == nil {
		result.SaveErr = saveStepTransition(browser, transition, ac)
	}
	return result, nil
}
