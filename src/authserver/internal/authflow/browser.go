package authflow

import (
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/core/errs"
)

// stepSaver is the browser-session write a step makes to move its ceremony on: the auth context
// saved with its next state. The save lands only while the browser session still holds the step's
// ceremony, and otherwise answers ceremony.ErrCeremonyReplaced and writes nothing (#579). The
// handler's per-request adapter satisfies it, over ceremony.Store.
type stepSaver interface {
	SaveAuthContext(authContext *ceremony.AuthContext) error
}

// rememberedBrowserSaver is the conditional browser-session write for transitions affecting
// remembered-browser work or participating attempts: it saves authContext only while the fresh
// stored ceremony still holds expected's CeremonyID, Stage, remembered-browser Kind, Key, and
// Revision, advancing the revision on non-restart transitions (#1172 decision 4).
type rememberedBrowserSaver interface {
	SaveAuthContextIfExpected(expected ceremony.RememberBrowserExpectation, authContext *ceremony.AuthContext) error
}

// rememberedBrowserWorkConsumer is the atomic single-use consume write at binding: inside
// ChangeAndSave it verifies expected's CeremonyID, Stage, Kind, Key, and Revision, takes the
// matching pending opt-in or skip once, marks the attempt spent, and advances the revision
// (#1172 decision 4).
type rememberedBrowserWorkConsumer interface {
	ConsumeRememberedBrowserWork(expected ceremony.RememberBrowserExpectation) (ceremony.ConsumedRememberedBrowserWork, error)
}

// stepTransitionBrowser is the narrow write surface for steps that save either an ordinary
// ceremony through SaveAuthContext (#579) or a participating/remembered-browser ceremony through
// SaveAuthContextIfExpected (#1172 decision 4).
type stepTransitionBrowser interface {
	stepSaver
	rememberedBrowserSaver
}

// rememberedBrowserTransition holds the pre-mutation expectation captured before a step modifies
// authContext. When tracked is true, saveStepTransition requires the conditional write to succeed
// (failing closed to ceremony.ErrCeremonyReplaced if the loaded remembered-browser state was
// corrupt or missing a revision); otherwise it preserves #579's ordinary SaveAuthContext write.
type rememberedBrowserTransition struct {
	tracked  bool
	valid    bool
	expected ceremony.RememberBrowserExpectation
}

func captureRememberedBrowserTransition(authContext *ceremony.AuthContext) rememberedBrowserTransition {
	if !authContext.HasRememberedBrowserState() {
		return rememberedBrowserTransition{}
	}
	expected, ok := authContext.RememberBrowserExpectation()
	return rememberedBrowserTransition{
		tracked:  true,
		valid:    ok,
		expected: expected,
	}
}

func saveStepTransition(browser stepTransitionBrowser, transition rememberedBrowserTransition,
	authContext *ceremony.AuthContext) error {
	if !transition.tracked {
		return browser.SaveAuthContext(authContext)
	}
	if !transition.valid {
		return errs.WithStack(ceremony.ErrCeremonyReplaced)
	}
	return browser.SaveAuthContextIfExpected(transition.expected, authContext)
}

// recoveryCodesTaker is the browser-session write that takes the set of recovery codes off a
// ceremony: read afresh and cleared in one conditional write, answering the set the write took, none
// when the ceremony as stored holds none, and ceremony.ErrCeremonyReplaced, with nothing written,
// when the browser session no longer holds it (#257 decision 14). The handler's per-request adapter
// satisfies it, over ceremony.Store.
type recoveryCodesTaker interface {
	TakeRecoveryCodes(ceremonyID string) ([]string, error)
}

// ceremonyClearer is the browser-session write that ends a ceremony: its auth context cleared, only
// while the browser session still holds it, and otherwise ceremony.ErrCeremonyReplaced with nothing
// written (#579). The handler's per-request adapter satisfies it, over ceremony.Store.
type ceremonyClearer interface {
	ClearAuthContext(ceremonyID string) error
}

// sessionRotator is the browser-session write that replaces the session's identifier at a privilege
// change, keeping its contents: the instant a password or a code is accepted, and on
// /auth/completed's reuse arm when the bind raises the session, so an identifier planted before the
// sign-in names nothing the sign-in produced (#266). It lands only while the browser session still
// holds the ceremony, and otherwise answers ceremony.ErrCeremonyReplaced and writes nothing (#579).
// It keeps no ceremony held for a user other than userID, the user the ceremony has authenticated
// (#246). The handler's per-request adapter satisfies it, over ceremony.Store.
type sessionRotator interface {
	RegenerateSession(ceremonyID string, userID int64) error
}

// credentialFailureRecorder charges a refused credential to the rate limiter, against the
// reservation the limiter placed on this request before the handler ran, so the operation names no
// bucket and no key (#219). The handler's per-request adapter satisfies it, over the rate limiter.
type credentialFailureRecorder interface {
	RecordCredentialFailure()
}
