package authflow

import (
	"context"
	"time"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
)

// The post-authentication "Stay signed in on this browser?" step (#1167). When the deployment's
// Keep users signed in mode is Let each user choose (ask), a non-administrator who proved or chose
// a password in this ceremony and has not answered yet pauses at Completion before any session is
// bound, rotated or replaced: Completion saves the ceremony in requires_keep_signed_in and sends
// the browser to /auth/keep-signed-in.
//
// Both methods run checkStepProof before displaying the question or inspecting an answer (even a
// malformed one): when the proof no longer stands (moved generation, missing/zero/expired password
// past 30 minutes, or a session-backed proof gone/foreign/expired), the ceremony restarts at
// /auth/level1 with the attempt discarded; a disabled account audits user_disabled, clears the
// ceremony and answers access_denied.
//
// On a valid POST answer (exactly one literal "yes" or "no" from the body), KeepSignedInSubmission
// records the answer through AuthContext.RecordKeepSignedInAnswer, saves the ceremony in
// authentication_completed, and returns to /auth/completed. On an invalid answer with valid proof,
// it leaves the ceremony in requires_keep_signed_in with no save so the handler can re-render the
// branded question at HTTP 400 with an inline alert for immediate retry.

// keepSignedInStep is the route of the post-authentication "Stay signed in on this browser?" page.
const keepSignedInStep = "/auth/keep-signed-in"

// keepSignedInDatabase is what KeepSignedInPrompt and KeepSignedInSubmission read: the proof
// check's session, user and client provenance, plus the client display block. data.Database
// satisfies it.
type keepSignedInDatabase interface {
	stepProofDatabase
	ceremonyClientDisplayDatabase
}

// KeepSignedInPrompt is GET /auth/keep-signed-in in requires_keep_signed_in: it checks that the
// sign-in's pre-binding proof still stands, then loads the client display block for the branded
// question. The route table builds one.
type KeepSignedInPrompt struct {
	database    keepSignedInDatabase
	sessions    sessionValidity
	auditLogger auditLogger
	registry    *signinmethods.Registry
	now         func() time.Time
}

// NewKeepSignedInPrompt builds the operation over the database it reads, the session validity
// check, and the audit logger its proof check writes.
func NewKeepSignedInPrompt(database keepSignedInDatabase, sessions sessionValidity,
	auditLogger auditLogger) *KeepSignedInPrompt {
	return &KeepSignedInPrompt{database: database, sessions: sessions, auditLogger: auditLogger, registry: signinmethods.Default()}
}

// WithRegistry configures the sign-in method registry; nil uses signinmethods.Default().
func (p *KeepSignedInPrompt) WithRegistry(registry *signinmethods.Registry) *KeepSignedInPrompt {
	if registry == nil {
		registry = signinmethods.Default()
	}
	p.registry = registry
	return p
}

func (p *KeepSignedInPrompt) registryOrDefault() *signinmethods.Registry {
	if p.registry == nil {
		return signinmethods.Default()
	}
	return p.registry
}

// WithNow configures the clock checkStepProof reads; nil uses time.Now().UTC().
func (p *KeepSignedInPrompt) WithNow(now func() time.Time) *KeepSignedInPrompt {
	p.now = now
	return p
}

// KeepSignedInPromptResult is what KeepSignedInPrompt.Run prepared. Exactly one of Display,
// NextStep and ClientError is set when Run returns a nil error.
type KeepSignedInPromptResult struct {
	Display *ClientDisplayInfo

	// NextStep is /auth/level1 when the sign-in's proof no longer stands and the ceremony was
	// restarted from the password.
	NextStep string
	SaveErr  error

	// ClientError is set when the account is disabled (access_denied, "The user account is
	// disabled."). The ceremony was cleared; ClearErr is that clear's failure.
	ClientError *ClientError
	ClearErr    error
}

// Run checks that the sign-in's pre-binding proof still stands (checkStepProof), then loads the
// client display block for the page. It writes nothing on a normal render.
func (p *KeepSignedInPrompt) Run(ctx context.Context, browser stepProofBrowser,
	settings *record.Settings, authContext *ceremony.AuthContext,
	sessionIdentifier string) (KeepSignedInPromptResult, error) {

	proof, err := checkStepProof(ctx, p.database, p.sessions, p.auditLogger, browser, settings, authContext,
		sessionIdentifier, nowUTC(p.now), p.registryOrDefault())
	if err != nil {
		return KeepSignedInPromptResult{}, err
	}
	if proof.Restart {
		return KeepSignedInPromptResult{
			NextStep: "/auth/level1",
			SaveErr:  proof.SaveErr,
		}, nil
	}
	if proof.ClientError != nil {
		return KeepSignedInPromptResult{
			ClientError: proof.ClientError,
			ClearErr:    proof.ClearErr,
		}, nil
	}

	display, err := loadClientDisplay(ctx, p.database, authContext)
	if err != nil {
		return KeepSignedInPromptResult{}, err
	}
	return KeepSignedInPromptResult{Display: display}, nil
}

// KeepSignedInSubmission is POST /auth/keep-signed-in in requires_keep_signed_in: it checks that
// the sign-in's pre-binding proof still stands, validates that the POST body carried exactly one
// literal "yes" or "no" answer, and either renders the branded question again on invalid input or
// records the choice and returns the ceremony to /auth/completed. The route table builds one.
type KeepSignedInSubmission struct {
	database    keepSignedInDatabase
	sessions    sessionValidity
	auditLogger auditLogger
	registry    *signinmethods.Registry
	now         func() time.Time
}

// NewKeepSignedInSubmission builds the operation over the database it reads, the session validity
// check, and the audit logger its proof check writes.
func NewKeepSignedInSubmission(database keepSignedInDatabase, sessions sessionValidity,
	auditLogger auditLogger) *KeepSignedInSubmission {
	return &KeepSignedInSubmission{database: database, sessions: sessions, auditLogger: auditLogger, registry: signinmethods.Default()}
}

// WithRegistry configures the sign-in method registry; nil uses signinmethods.Default().
func (s *KeepSignedInSubmission) WithRegistry(registry *signinmethods.Registry) *KeepSignedInSubmission {
	if registry == nil {
		registry = signinmethods.Default()
	}
	s.registry = registry
	return s
}

func (s *KeepSignedInSubmission) registryOrDefault() *signinmethods.Registry {
	if s.registry == nil {
		return signinmethods.Default()
	}
	return s.registry
}

// WithNow configures the clock checkStepProof reads; nil uses time.Now().UTC().
func (s *KeepSignedInSubmission) WithNow(now func() time.Time) *KeepSignedInSubmission {
	s.now = now
	return s
}

// KeepSignedInSubmissionResult is what KeepSignedInSubmission.Run did. Exactly one of
// InvalidAnswer (with Display), NextStep and ClientError is set when Run returns a nil error.
type KeepSignedInSubmissionResult struct {
	// InvalidAnswer is true when the proof stood but the submitted answer values were absent,
	// blank, unknown, duplicated or conflicting. Display holds the client block for re-rendering
	// the branded question at HTTP 400; the ceremony stays in requires_keep_signed_in with no save.
	InvalidAnswer bool
	Display       *ClientDisplayInfo

	// NextStep is /auth/completed when a valid answer was recorded and saved, or /auth/level1
	// when the sign-in's proof no longer stands and the ceremony was restarted.
	NextStep string
	SaveErr  error

	// ClientError is set when the account is disabled (access_denied, "The user account is
	// disabled."). The ceremony was cleared; ClearErr is that clear's failure.
	ClientError *ClientError
	ClearErr    error
}

// Run checks first that the sign-in's pre-binding proof still stands (checkStepProof), even when
// answers is malformed. When proof stands, it accepts exactly one literal "yes" or "no" in
// answers: an invalid submission loads the client block and returns InvalidAnswer without saving
// or mutating the ceremony; a valid submission calls AuthContext.RecordKeepSignedInAnswer, saves
// the ceremony in authentication_completed, and returns NextStep "/auth/completed".
func (s *KeepSignedInSubmission) Run(ctx context.Context, browser stepProofBrowser,
	settings *record.Settings, authContext *ceremony.AuthContext,
	sessionIdentifier string, answers []string) (KeepSignedInSubmissionResult, error) {

	proof, err := checkStepProof(ctx, s.database, s.sessions, s.auditLogger, browser, settings, authContext,
		sessionIdentifier, nowUTC(s.now), s.registryOrDefault())
	if err != nil {
		return KeepSignedInSubmissionResult{}, err
	}
	if proof.Restart {
		return KeepSignedInSubmissionResult{
			NextStep: "/auth/level1",
			SaveErr:  proof.SaveErr,
		}, nil
	}
	if proof.ClientError != nil {
		return KeepSignedInSubmissionResult{
			ClientError: proof.ClientError,
			ClearErr:    proof.ClearErr,
		}, nil
	}

	answer, valid := parseKeepSignedInAnswer(answers)
	if !valid {
		display, err := loadClientDisplay(ctx, s.database, authContext)
		if err != nil {
			return KeepSignedInSubmissionResult{}, err
		}
		return KeepSignedInSubmissionResult{
			InvalidAnswer: true,
			Display:       display,
		}, nil
	}

	transition := captureRememberedBrowserTransition(authContext)
	authContext.RecordKeepSignedInAnswer(answer)
	return KeepSignedInSubmissionResult{
		NextStep: "/auth/completed",
		SaveErr:  saveStepTransition(browser, transition, authContext),
	}, nil
}

// parseKeepSignedInAnswer accepts exactly one literal "yes" or "no" value from the POST body.
// Absent, blank, unknown, repeated identical or conflicting values are all rejected so neither
// choice is ever inferred (#1167 decision 7).
func parseKeepSignedInAnswer(answers []string) (bool, bool) {
	if len(answers) != 1 {
		return false, false
	}
	switch answers[0] {
	case "yes":
		return true, true
	case "no":
		return false, true
	default:
		return false, false
	}
}
