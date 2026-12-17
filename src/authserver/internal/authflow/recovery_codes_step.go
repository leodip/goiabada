package authflow

import (
	"context"
	"time"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
)

// The sign-in setup's recovery-codes step (#257 decision 14). An authenticator set up during a
// sign-in comes with a set of recovery codes, and the user sees them on one page after the accepted
// setup code, before the sign-in goes on: OTPSubmission saves the ceremony in level2_recovery_codes
// holding the set, RecoveryCodesPrompt shows it once, and RecoveryCodesContinuation moves the
// ceremony on to authentication_completed.
//
// The set rides on the ceremony, in the sealed browser-session row, only until that page first
// renders: the prompt takes it off in one conditional write before the page is drawn, reading the
// ceremony as stored then rather than as its request loaded it, so of two overlapping loads only one
// shows it, and a reload, a second tab or a failure after the write shows it no more. The step is
// its own state rather than the setup POST's answer, so the POST answers 303 as every sign-in POST
// does (RFC 9700 section 4.12), and a reload of the page draws it again without a "resubmit the
// form?" prompt.
//
// Both methods check first that the sign-in's level 1 proof still stands (checkStepProof): when it
// does not, the ceremony restarts from the password (which clears any held recovery codes) without
// showing the codes or advancing to /auth/completed, and a disabled account ends the sign-in with
// access_denied (#945 decisions 1 and 2).

// recoveryCodesStep is the route of the page that shows the set.
const recoveryCodesStep = "/auth/recovery-codes"

// holdRecoveryCodes leaves the set on the ceremony for the page that shows it, and moves the
// ceremony to that page's state. The caller has recorded the code that set up the authenticator.
func holdRecoveryCodes(authContext *ceremony.AuthContext, codes []string) {
	authContext.RecoveryCodes = append([]string(nil), codes...)
	authContext.AuthState = ceremony.AuthStateLevel2RecoveryCodes
}

// recoveryCodesPromptDatabase is what RecoveryCodesPrompt reads: the proof check's session, user
// and client provenance, plus the client display block. data.Database satisfies it.
type recoveryCodesPromptDatabase interface {
	stepProofDatabase
	ceremonyClientDisplayDatabase
}

// recoveryCodesPromptBrowser is what RecoveryCodesPrompt writes: taking the codes off the ceremony,
// saving a restarted ceremony, or clearing it for a disabled account.
type recoveryCodesPromptBrowser interface {
	recoveryCodesTaker
	stepProofBrowser
}

// RecoveryCodesPrompt is GET /auth/recovery-codes in level2_recovery_codes: it checks that the
// sign-in's level 1 proof still stands, then takes the set of recovery codes off the ceremony for
// the page to show once. The route table builds one.
type RecoveryCodesPrompt struct {
	database    recoveryCodesPromptDatabase
	sessions    sessionValidity
	auditLogger auditLogger
	registry    *signinmethods.Registry
	now         func() time.Time
}

// NewRecoveryCodesPrompt builds the operation over the database it reads, the session validity
// check, and the audit logger its proof check writes.
func NewRecoveryCodesPrompt(database recoveryCodesPromptDatabase, sessions sessionValidity,
	auditLogger auditLogger) *RecoveryCodesPrompt {
	return &RecoveryCodesPrompt{database: database, sessions: sessions, auditLogger: auditLogger, registry: signinmethods.Default()}
}

// WithRegistry configures the sign-in method registry; nil uses signinmethods.Default().
func (p *RecoveryCodesPrompt) WithRegistry(registry *signinmethods.Registry) *RecoveryCodesPrompt {
	if registry == nil {
		registry = signinmethods.Default()
	}
	p.registry = registry
	return p
}

func (p *RecoveryCodesPrompt) registryOrDefault() *signinmethods.Registry {
	if p.registry == nil {
		return signinmethods.Default()
	}
	return p.registry
}

// WithNow configures the clock checkStepProof reads; nil uses time.Now().UTC().
func (p *RecoveryCodesPrompt) WithNow(now func() time.Time) *RecoveryCodesPrompt {
	p.now = now
	return p
}

// RecoveryCodesPromptResult is what RecoveryCodesPrompt.Run prepared. When NextStep is non-empty
// the ceremony was restarted towards NextStep; when ClientError is non-nil the ceremony was cleared
// for a disabled account; otherwise Display and RecoveryCodes describe the page to render.
type RecoveryCodesPromptResult struct {
	Display *ClientDisplayInfo
	// RecoveryCodes is the set to show, as drawn, and nil when the ceremony held none: the set was
	// already shown, and the page says so.
	RecoveryCodes []string

	// NextStep is /auth/level1 when the sign-in's level 1 proof no longer stands and the ceremony
	// was restarted from the password.
	NextStep string
	// SaveErr is the failure of the write that took the set off the ceremony, or of the save that
	// persisted a restart: ceremony.ErrCeremonyReplaced when the browser session no longer holds
	// the ceremony. The handler renders the page or redirects only when it is nil, so a set is
	// never shown without that write having landed.
	SaveErr error

	// ClientError is set when the account is disabled (access_denied, "The user account is
	// disabled."). The ceremony was cleared; ClearErr is that clear's failure.
	ClientError *ClientError
	ClearErr    error
}

// Run prepares the page. In order:
//
//  1. Checks that the sign-in's level 1 proof still stands (checkStepProof): a session-backed
//     ceremony (!Level1AuthCompleted) whose session is gone, foreign or invalid (with max_age),
//     any ceremony whose user's authentication generation moved on, or a password-backed ceremony
//     whose password is missing a timestamp or more than 30 minutes old, restarts from the password
//     (clearing the held recovery codes with AuthContext.Restart) without taking or showing any
//     codes; a disabled account audits user_disabled, clears the ceremony and answers access_denied
//     (#945 decisions 1, 2 and 5).
//  2. Loads the client block (loadClientDisplay); a failure is returned as an error, and the set
//     stays on the ceremony for the next render.
//  3. A ceremony its request loaded holding no set: the page that says the codes were already
//     shown. Nothing is written.
//  4. Otherwise takes the set off the ceremony as the browser session stores it now
//     (recoveryCodesTaker), leaving it in level2_recovery_codes, so the page's Continue still works,
//     and returns the set that write took. A request that loaded the set but whose write finds it
//     taken by another meanwhile returns none, and draws the already-shown page.
func (p *RecoveryCodesPrompt) Run(ctx context.Context, browser recoveryCodesPromptBrowser,
	settings *record.Settings, authContext *ceremony.AuthContext,
	sessionIdentifier string) (RecoveryCodesPromptResult, error) {

	proof, err := checkStepProof(ctx, p.database, p.sessions, p.auditLogger, browser, settings, authContext,
		sessionIdentifier, nowUTC(p.now), p.registryOrDefault())
	if err != nil {
		return RecoveryCodesPromptResult{}, err
	}
	if proof.Restart {
		return RecoveryCodesPromptResult{
			NextStep: "/auth/level1",
			SaveErr:  proof.SaveErr,
		}, nil
	}
	if proof.ClientError != nil {
		return RecoveryCodesPromptResult{
			ClientError: proof.ClientError,
			ClearErr:    proof.ClearErr,
		}, nil
	}

	display, err := loadClientDisplay(ctx, p.database, authContext)
	if err != nil {
		return RecoveryCodesPromptResult{}, err
	}

	if len(authContext.RecoveryCodes) == 0 {
		return RecoveryCodesPromptResult{Display: display}, nil
	}

	codes, takeErr := browser.TakeRecoveryCodes(authContext.Request().CeremonyID)
	authContext.RecoveryCodes = nil
	if takeErr != nil {
		return RecoveryCodesPromptResult{Display: display, SaveErr: takeErr}, nil
	}
	return RecoveryCodesPromptResult{Display: display, RecoveryCodes: codes}, nil
}

// RecoveryCodesContinuation is POST /auth/recovery-codes, the page's Continue: it checks that the
// sign-in's level 1 proof still stands, then moves the ceremony to authentication_completed,
// holding no set, and saves it. The route table builds one.
type RecoveryCodesContinuation struct {
	database    stepProofDatabase
	sessions    sessionValidity
	auditLogger auditLogger
	registry    *signinmethods.Registry
	now         func() time.Time
}

// NewRecoveryCodesContinuation builds the operation over the database it reads, the session
// validity check, and the audit logger its proof check writes.
func NewRecoveryCodesContinuation(database stepProofDatabase, sessions sessionValidity,
	auditLogger auditLogger) *RecoveryCodesContinuation {
	return &RecoveryCodesContinuation{database: database, sessions: sessions, auditLogger: auditLogger, registry: signinmethods.Default()}
}

// WithRegistry configures the sign-in method registry; nil uses signinmethods.Default().
func (c *RecoveryCodesContinuation) WithRegistry(registry *signinmethods.Registry) *RecoveryCodesContinuation {
	if registry == nil {
		registry = signinmethods.Default()
	}
	c.registry = registry
	return c
}

func (c *RecoveryCodesContinuation) registryOrDefault() *signinmethods.Registry {
	if c.registry == nil {
		return signinmethods.Default()
	}
	return c.registry
}

// WithNow configures the clock checkStepProof reads; nil uses time.Now().UTC().
func (c *RecoveryCodesContinuation) WithNow(now func() time.Time) *RecoveryCodesContinuation {
	c.now = now
	return c
}

// RecoveryCodesContinuationResult is what RecoveryCodesContinuation.Run did. Exactly one of
// NextStep and ClientError is set when Run returns a nil error.
type RecoveryCodesContinuationResult struct {
	// NextStep is the route the ceremony was saved to go to: /auth/completed, or /auth/level1 when
	// the sign-in's level 1 proof no longer stands and the ceremony was restarted from the password.
	NextStep string
	// SaveErr is the save's failure, ceremony.ErrCeremonyReplaced when the browser session no longer
	// holds the ceremony. The handler redirects to NextStep only when it is nil.
	SaveErr error

	// ClientError is set when the account is disabled (access_denied, "The user account is
	// disabled."). The ceremony was cleared; ClearErr is that clear's failure.
	ClientError *ClientError
	ClearErr    error
}

// Run checks first that the sign-in's level 1 proof still stands (checkStepProof): when it does
// not, the ceremony restarts from the password (/auth/level1), and a disabled account audits
// user_disabled, clears the ceremony and answers access_denied (#945 decisions 1 and 2). Otherwise
// it moves the ceremony to authentication_completed, holding no set, whether or not the page was
// ever drawn, and saves it, and the handler sends the browser to /auth/completed.
func (c *RecoveryCodesContinuation) Run(ctx context.Context, browser stepProofBrowser,
	settings *record.Settings, authContext *ceremony.AuthContext,
	sessionIdentifier string) (RecoveryCodesContinuationResult, error) {

	proof, err := checkStepProof(ctx, c.database, c.sessions, c.auditLogger, browser, settings, authContext,
		sessionIdentifier, nowUTC(c.now), c.registryOrDefault())
	if err != nil {
		return RecoveryCodesContinuationResult{}, err
	}
	if proof.Restart {
		return RecoveryCodesContinuationResult{
			NextStep: "/auth/level1",
			SaveErr:  proof.SaveErr,
		}, nil
	}
	if proof.ClientError != nil {
		return RecoveryCodesContinuationResult{
			ClientError: proof.ClientError,
			ClearErr:    proof.ClearErr,
		}, nil
	}

	authContext.RecoveryCodes = nil
	authContext.AuthState = ceremony.AuthStateAuthenticationCompleted
	return RecoveryCodesContinuationResult{
		NextStep: "/auth/completed",
		SaveErr:  browser.SaveAuthContext(authContext),
	}, nil
}
