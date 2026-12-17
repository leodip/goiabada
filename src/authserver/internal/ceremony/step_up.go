package ceremony

import (
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
)

// StepUp is what a ceremony still owes before a session satisfies its target level, and why.
type StepUp int

const (
	// StepUpNone means the session satisfies the target: no second factor is asked.
	StepUpNone StepUp = iota
	// StepUpLevel means the target is above the level the session reached, or there is no session
	// to reuse and the target is above level 1.
	StepUpLevel
	// StepUpLevel2GenerationChanged means the session reached the target's level, but the user's
	// level-2 configuration generation has changed since the session last answered the level 2
	// question, and the target asks that question.
	StepUpLevel2GenerationChanged
	// StepUpLevel2MethodMissing means the target is urn:goiabada:level2_mandatory and the session
	// reached it, but the user holds no accepted level-2 method now: they or an administrator
	// removed it since. The user must set one up, as at a sign-in with no session.
	StepUpLevel2MethodMissing
	// StepUpRememberedBrowser means the session holds a remembered_browser marker (canonical or
	// malformed) that does not earn credit for this target under current destination policy, so
	// the ceremony owes a genuine second factor even at equal optional ACR (#1172 decision 6).
	StepUpRememberedBrowser
)

// TargetRequiresSecondFactor reports whether a ceremony aiming at target has to answer the level 2
// question, which is every level above level 1. A level outside the three answers false, as
// IsHigherThan ranks it below level 1.
func TargetRequiresSecondFactor(target record.ACRLevel) bool {
	return target.IsHigherThan(record.ACRLevel1)
}

// NeedsRememberedBrowserReuseCheck reports whether StepUpOwed's answer for (target, session)
// depends on evaluating remembered-browser reuse permission (#1172 decision 6). Callers use this
// to avoid reading the remembered-browser cookie or entry when the session does not rely on a
// canonical remembered-browser skip (or already owes step-up for level, missing authenticator, or
// changed OTP configuration).
func NeedsRememberedBrowserReuseCheck(target record.ACRLevel, session *record.UserSession) bool {
	if session == nil || target != record.ACRLevel2Optional {
		return false
	}
	if session.ACRLevel != record.ACRLevel2Optional {
		return false
	}
	if session.Level2Generation != session.User.Level2Generation {
		return false
	}
	return IsCanonicalRememberedBrowserMethods(session.AuthMethods)
}

// StepUpOwed is the one "does this session satisfy the target level" rule, read by
// /auth/level1completed to decide whether to go to /auth/level2 and by prompt=none to decide
// whether to answer interaction_required. Both used to write it out, and /auth/completed's promotion
// gate a third copy of its level test (#437).
//
// session is the session the ceremony may reuse, with its User loaded by UserSessionLoadUser, or nil
// when there is none: no session at all, one that is not valid, or one that belongs to another user.
// A session belonging to anyone else must be passed as nil, or this would decide one user's step-up
// from another's ACR (#133).
//
// rememberedBrowserReuseAllowed reports whether current destination policy and the presented
// remembered-browser entry authorize reusing a canonical remembered-browser marked session for
// urn:goiabada:level2_optional (#1172 decision 6). Level 1 targets never require an entry, genuine
// stronger or unenrolled sessions never depend on it, and non-canonical (repeated, reversed, mixed,
// or malformed) remembered_browser markers earn no credit even when true.
//
// The OTP configuration check compares the session's snapshot with its user's counter, and != rather
// than <, so a snapshot somehow ahead of the counter asks again too: the fail-closed answer, and
// what makes migration 000031's -1 seed work with no special case. It writes nothing. The obligation
// stands until /auth/completed records that a ceremony answered it, so an abandoned ceremony spends
// no re-prompt (#242 decision 1).
//
// A session ACR that does not parse is returned as an error; each caller decides what that answers.
func StepUpOwed(target record.ACRLevel, session *record.UserSession, rememberedBrowserReuseAllowed bool) (StepUp, error) {
	return StepUpOwedWithRegistry(signinmethods.Default(), target, session, rememberedBrowserReuseAllowed)
}

// StepUpOwedWithRegistry evaluates StepUpOwed using registry's default policy to determine whether
// session.User currently holds an accepted level-2 method for a mandatory target (#1109). A nil
// registry uses signinmethods.Default().
func StepUpOwedWithRegistry(registry *signinmethods.Registry, target record.ACRLevel, session *record.UserSession, rememberedBrowserReuseAllowed bool) (StepUp, error) {
	if registry == nil {
		registry = signinmethods.Default()
	}
	return StepUpOwedWithPolicy(registry, registry.DefaultPolicy(), target, session, rememberedBrowserReuseAllowed)
}

// StepUpOwedWithPolicy evaluates StepUpOwed using registry and the active deployment policy to
// determine whether session.User currently holds an accepted level-2 method for a mandatory target
// (#1109, #1110 decision 1). A nil registry uses signinmethods.Default().
func StepUpOwedWithPolicy(registry *signinmethods.Registry, policy signinmethods.LevelPolicy, target record.ACRLevel, session *record.UserSession, rememberedBrowserReuseAllowed bool) (StepUp, error) {
	if registry == nil {
		registry = signinmethods.Default()
	}
	if session == nil {
		if TargetRequiresSecondFactor(target) {
			return StepUpLevel, nil
		}
		return StepUpNone, nil
	}

	sessionACRLevel, err := record.ACRLevelFromString(session.ACRLevel.String())
	if err != nil {
		return StepUpNone, err
	}
	if target.IsHigherThan(sessionACRLevel) {
		return StepUpLevel, nil
	}
	// Checked apart from the generation, because a level 2 optional ceremony answers a changed
	// generation by skipping the code when the user has no authenticator, and promotes it. Keyed on
	// the generation alone, a session at level 3 whose user then removed their authenticator went
	// on answering level 3 after any such sign-in, with no authenticator to answer it, while
	// prompt=none refused the same request.
	if target == record.ACRLevel2Mandatory && !registry.HoldsAnyAtLevelWithPolicy(policy, signinmethods.Level2, &session.User) {
		return StepUpLevel2MethodMissing, nil
	}
	if session.Level2Generation != session.User.Level2Generation && TargetRequiresSecondFactor(target) {
		return StepUpLevel2GenerationChanged, nil
	}
	if TargetRequiresSecondFactor(target) && HasRememberedBrowserMethod(session.AuthMethods) {
		if target != record.ACRLevel2Optional ||
			sessionACRLevel != record.ACRLevel2Optional ||
			!IsCanonicalRememberedBrowserMethods(session.AuthMethods) ||
			!rememberedBrowserReuseAllowed {
			return StepUpRememberedBrowser, nil
		}
	}
	return StepUpNone, nil
}
