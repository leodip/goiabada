package ceremony

import (
	"strings"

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
	// StepUpLevel1Method requires a new authentication, even for an equal or lower target.
	StepUpLevel1Method
	// StepUpLevel2Method keeps the first proof but requires an accepted second method.
	StepUpLevel2Method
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

// StepUpOwedWithPolicy tests the session's recorded methods against the requesting
// client's effective policy. A nil registry uses signinmethods.Default().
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
	if !registry.FreshLevel1ProofAllowed(policy, "", session.AuthMethods, &session.User) {
		return StepUpLevel1Method, nil
	}
	if target.IsHigherThan(sessionACRLevel) {
		return StepUpLevel, nil
	}
	// Checked apart from the generation, because a level 2 optional ceremony answers a changed
	// generation by skipping the code when the user has no authenticator, and promotes it. Keyed on
	// the generation alone, a session at level 3 whose user then removed their authenticator went
	// on answering level 3 after any such sign-in, with no authenticator to answer it, while
	// prompt=none refused the same request.
	if target == record.ACRLevel2Mandatory && !registry.HoldsAnyAtLevelWithPolicy(policy, signinmethods.Level2, &session.User) &&
		!standaloneFirstProof(registry, policy, session.AuthMethods) {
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
	} else if MissingSecondProof(registry, policy, target, session.AuthMethods, &session.User) {
		return StepUpLevel2Method, nil
	}
	return StepUpNone, nil
}

// MissingSecondProof is also checked when binding and issuing, since the policy
// can change after level 1 completion. Marked sessions have their own locked check.
func MissingSecondProof(registry *signinmethods.Registry, policy signinmethods.LevelPolicy, target record.ACRLevel, methods string, user *record.User) bool {
	if !TargetRequiresSecondFactor(target) || HasRememberedBrowserMethod(methods) {
		return false
	}
	if target != record.ACRLevel2Mandatory && !registry.HoldsAnyAtLevelWithPolicy(policy, signinmethods.Level2, user) {
		return false
	}
	return !sessionCompletesLevel2(registry, policy, methods)
}

func standaloneFirstProof(registry *signinmethods.Registry, policy signinmethods.LevelPolicy, methods string) bool {
	for _, id := range strings.Fields(methods) {
		if registry.Level1ProofCompletesLevel2WithPolicy(policy, id) {
			return true
		}
	}
	return false
}

func sessionCompletesLevel2(registry *signinmethods.Registry, policy signinmethods.LevelPolicy, methods string) bool {
	// A single method allowed at both levels cannot supply both proofs on its own.
	if standaloneFirstProof(registry, policy, methods) {
		return true
	}
	ids := strings.Fields(methods)
	for _, first := range ids {
		if !registry.AcceptsProofAtLevelWithPolicy(policy, signinmethods.Level1, first) {
			continue
		}
		for _, second := range ids {
			if first != second && registry.AcceptsProofAtLevelWithPolicy(policy, signinmethods.Level2, second) {
				return true
			}
		}
	}
	return false
}

// SessionForGrant projects only the proofs this destination accepts. Keep the original
// session for the fit decision, the bind's ordering check and future requests. In
// particular a disallowed second factor cannot make the first one look more recent
// for max_age or earn a stronger acr (#1111, OIDC Core sections 2 and 3.1.2.1).
func SessionForGrant(registry *signinmethods.Registry, policy signinmethods.LevelPolicy, session *record.UserSession) *record.UserSession {
	if session == nil || HasRememberedBrowserMethod(session.AuthMethods) {
		// Never normalize a malformed remembered-browser marker into a valid one.
		return session
	}
	// Authorization first checks max_age before loading the session's user.
	// Once loaded, a recovery proof needs a held primary accepted by this client.
	var user *record.User
	if session.User.ID != 0 {
		user = &session.User
	}
	methods := AcceptedSessionMethods(registry, policy, session.AuthMethods, user)
	filtered := methods != session.AuthMethods
	// Only a mandatory ACR promises a second proof. Leave malformed
	// claims that never named one intact for issuance to refuse (#199).
	if !filtered && (session.ACRLevel != record.ACRLevel2Mandatory || registry.LevelClaimsUnnamedFactor(session.ACRLevel, methods)) {
		return session
	}
	// Even with every ID retained, a dual-level method may now count only at level 1.
	earnsLevel2 := sessionCompletesLevel2(registry, policy, methods)
	if !filtered && earnsLevel2 {
		return session
	}
	grant := *session
	grant.AuthMethods = methods
	// The list is in first-use order. Repeating a method advances AuthTime
	// without moving its ID, so any removal makes the last proof uncertain.
	// Older sessions will still need this fallback once proofs have individual times.
	if filtered {
		grant.AuthTime = session.Level1AuthTime
	}
	if !earnsLevel2 {
		grant.ACRLevel = record.ACRLevel1
	}
	return &grant
}

// AcceptedSessionMethods filters the adopted proof before evidence checks and AMR
// projection. A step-up can add an accepted proof while the session keeps both.
func AcceptedSessionMethods(registry *signinmethods.Registry, policy signinmethods.LevelPolicy, methods string, user *record.User) string {
	if HasRememberedBrowserMethod(methods) {
		return methods
	}
	ids := strings.Fields(methods)
	accepted := ids[:0]
	for _, id := range ids {
		if registry.AcceptsProofAtLevelWithPolicy(policy, signinmethods.Level1, id) ||
			registry.AcceptsProofForUser(policy, signinmethods.Level2, id, user) {
			accepted = append(accepted, id)
		}
	}
	if len(accepted) == len(ids) {
		return methods
	}
	return strings.Join(accepted, " ")
}
