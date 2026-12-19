// Package authproof evaluates pure authentication freshness, ACR, and AMR
// predicates over plain values.
//
// Both the API bearer step-up middleware (internal/middleware) and
// browser-session account guards evaluate the exact same rule here so
// freshness, ACR floor, and remembered-browser refusal invariants cannot drift.
package authproof

import (
	"time"

	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
)

// Proof carries the plain authentication-proof attributes of an access token or
// browser session for pure freshness and AMR/ACR evaluation.
type Proof struct {
	AuthTime      int64
	AuthTimeValid bool
	ACR           record.ACRLevel
	AMR           []string
	AMRMalformed  bool
}

// RecentAuthResult reports the outcome of EvaluateRecentAuthentication along
// with each constituent check so callers can log refusal reasons without
// re-evaluating any rule.
type RecentAuthResult struct {
	Satisfied         bool
	Recent            bool
	Strong            bool
	RememberedBrowser bool
	AMRMalformed      bool
}

// ParseAMRClaim extracts the amr claim from a JWT claims map (#1171 decision 2).
//
// An absent amr claim returns (nil, false). A present null, typed nil slice, or
// non-array returns (nil, true). A []any array with any non-string member sets
// malformed=true while still returning any string elements found so callers can
// observe remembered_browser alongside malformed=true.
func ParseAMRClaim(claims map[string]any) (amr []string, malformed bool) {
	raw, present := claims["amr"]
	if !present {
		return nil, false
	}
	switch items := raw.(type) {
	case []any:
		if items == nil {
			return nil, true
		}
		values := make([]string, 0, len(items))
		for _, item := range items {
			s, ok := item.(string)
			if !ok {
				malformed = true
				continue
			}
			values = append(values, s)
		}
		return values, malformed
	case []string:
		if items == nil {
			return nil, true
		}
		return items, false
	default:
		return nil, true
	}
}

// CheckAMR inspects plain AMR values and a malformed flag (#1171 decision 2).
//
// It reports remembered=true when any element equals oidc.AMRRememberedBrowser
// (exact case-sensitive whole element, anywhere in the slice, even alongside
// otp, recovery_code, or mfa). It preserves amrMalformed as malformed.
func CheckAMR(amr []string, amrMalformed bool) (remembered, malformed bool) {
	for _, method := range amr {
		if method == oidc.AMRRememberedBrowser {
			remembered = true
			break
		}
	}
	return remembered, amrMalformed
}

// CheckAMRClaim parses and evaluates the amr claim of a JWT claims map.
func CheckAMRClaim(claims map[string]any) (remembered, malformed bool) {
	amr, amrMalformed := ParseAMRClaim(claims)
	return CheckAMR(amr, amrMalformed)
}

// SatisfiesNoRememberedBrowser reports whether amr carries neither
// oidc.AMRRememberedBrowser nor a malformed marker.
func SatisfiesNoRememberedBrowser(amr []string, amrMalformed bool) bool {
	remembered, malformed := CheckAMR(amr, amrMalformed)
	return !remembered && !malformed
}

// EvaluateRecentAuthentication judges whether proof satisfies a recency bound,
// minimum ACR level, and absence of remembered_browser/malformed AMR.
//
// The age comparison is inclusive (now - auth_time <= maxAge). Both proof.ACR
// and minimum must be recognized ACR levels (Priority > 0), failing closed on
// unknown or missing inputs.
func EvaluateRecentAuthentication(proof Proof, now time.Time, maxAge time.Duration, minimum record.ACRLevel) RecentAuthResult {
	recent := proof.AuthTimeValid && now.Sub(time.Unix(proof.AuthTime, 0)) <= maxAge
	strong := proof.ACR.Priority() > 0 && minimum.Priority() > 0 && proof.ACR.Priority() >= minimum.Priority()
	remembered, malformed := CheckAMR(proof.AMR, proof.AMRMalformed)
	return RecentAuthResult{
		Satisfied:         recent && strong && !remembered && !malformed,
		Recent:            recent,
		Strong:            strong,
		RememberedBrowser: remembered,
		AMRMalformed:      malformed,
	}
}

// SatisfiesRecentAuthentication reports whether proof meets the freshness, ACR
// floor, and AMR rules of EvaluateRecentAuthentication.
func SatisfiesRecentAuthentication(proof Proof, now time.Time, maxAge time.Duration, minimum record.ACRLevel) bool {
	return EvaluateRecentAuthentication(proof, now, maxAge, minimum).Satisfied
}
