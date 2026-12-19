package accountlaunch

import (
	"strings"
	"time"

	"github.com/leodip/goiabada/authserver/internal/authproof"
	"github.com/leodip/goiabada/authserver/internal/record"
)

// CardGuardDecision is what a card GET freshness check decides.
type CardGuardDecision int

const (
	// CardGuardAllow means the live session satisfies the card's freshness, ACR, AMR, and
	// subject requirements and the card may render directly.
	CardGuardAllow CardGuardDecision = iota

	// CardGuardStepUp means the caller should start an internal account step-up ceremony
	// before rendering the card.
	CardGuardStepUp

	// CardGuardLoopStopped means freshness still failed immediately after an internal step-up
	// ceremony returned (?signed_in_again=1), so the card must stop automatic redirects and
	// render a visible manual retry or refusal page.
	CardGuardLoopStopped
)

// CardGuardOutcome combines the guard decision with the freshness verdict so the internal
// ceremony starter can decide whether to prompt at level 1 or adopt a recent live session.
type CardGuardOutcome struct {
	Decision         CardGuardDecision
	Freshness        authproof.RecentAuthResult
	RequireFreshAuth bool
}

// SessionProof extracts the plain authproof.Proof fields from a UserSession record.
func SessionProof(session *record.UserSession) authproof.Proof {
	if session == nil {
		return authproof.Proof{}
	}
	return authproof.Proof{
		AuthTime:      session.AuthTime.Unix(),
		AuthTimeValid: !session.AuthTime.IsZero(),
		ACR:           session.ACRLevel,
		AMR:           strings.Fields(session.AuthMethods),
		AMRMalformed:  false,
	}
}

// EvaluateSessionFreshness judges whether a live UserSession satisfies the recency window,
// minimum ACR floor, and absence of remembered_browser via the shared internal/authproof rule.
// Fails closed when session is nil.
func EvaluateSessionFreshness(
	session *record.UserSession,
	now time.Time,
	maxAge time.Duration,
	minACR record.ACRLevel,
) authproof.RecentAuthResult {
	if session == nil {
		return authproof.RecentAuthResult{}
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return authproof.EvaluateRecentAuthentication(SessionProof(session), now, maxAge, minACR)
}

// SessionSatisfiesNoRememberedBrowser reports whether a live UserSession carries no
// remembered_browser AMR marker via the shared internal/authproof rule.
// Fails closed when session is nil.
func SessionSatisfiesNoRememberedBrowser(session *record.UserSession) bool {
	if session == nil {
		return false
	}
	return authproof.SatisfiesNoRememberedBrowser(strings.Fields(session.AuthMethods), false)
}

// EvaluateCardAccess evaluates a card GET request against its live session (if any), optional
// expectedSubject, recency window (maxAge <= 0 means no age cap, only NoRememberedBrowser + minACR),
// minACR floor, whether the card always demands a fresh ceremony proof (e.g. Delete Account when no
// valid flow proof exists yet), and whether signed_in_again=1 is already present on the URL.
func EvaluateCardAccess(
	session *record.UserSession,
	expectedSubject string,
	sessionUserSubject string,
	now time.Time,
	maxAge time.Duration,
	minACR record.ACRLevel,
	requireFreshFlowProof bool,
	signedInAgain bool,
) CardGuardOutcome {
	// Missing session or wrong user always requires fresh level-1 authentication.
	subjectMismatch := expectedSubject != "" && sessionUserSubject != expectedSubject
	if session == nil || subjectMismatch {
		if signedInAgain {
			return CardGuardOutcome{
				Decision:         CardGuardLoopStopped,
				RequireFreshAuth: true,
			}
		}
		return CardGuardOutcome{
			Decision:         CardGuardStepUp,
			RequireFreshAuth: true,
		}
	}

	var freshness authproof.RecentAuthResult
	if maxAge > 0 {
		freshness = EvaluateSessionFreshness(session, now, maxAge, minACR)
	} else {
		proof := SessionProof(session)
		strong := proof.ACR.Priority() > 0 && minACR.Priority() > 0 && proof.ACR.Priority() >= minACR.Priority()
		remembered, malformed := authproof.CheckAMR(proof.AMR, proof.AMRMalformed)
		freshness = authproof.RecentAuthResult{
			Satisfied:         strong && !remembered && !malformed,
			Recent:            true,
			Strong:            strong,
			RememberedBrowser: remembered,
			AMRMalformed:      malformed,
		}
	}

	if freshness.Satisfied && !requireFreshFlowProof {
		return CardGuardOutcome{
			Decision:  CardGuardAllow,
			Freshness: freshness,
		}
	}

	// Freshness failed (or a flow-scoped Delete Account proof is still required).
	// Require fresh level 1 whenever Recent failed or a fresh flow proof is needed;
	// adopt the live session only when Recent holds and the gap is RememberedBrowser or Strong.
	requireFresh := requireFreshFlowProof || !freshness.Recent
	if signedInAgain {
		return CardGuardOutcome{
			Decision:         CardGuardLoopStopped,
			Freshness:        freshness,
			RequireFreshAuth: requireFresh,
		}
	}
	return CardGuardOutcome{
		Decision:         CardGuardStepUp,
		Freshness:        freshness,
		RequireFreshAuth: requireFresh,
	}
}
