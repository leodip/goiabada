// Package signinmethodadvice evaluates shared informational hints, warnings and confirmation
// diffs over sign-in method registration metadata for both the auth server and the admin console
// (#1110 decisions 5, 6 and 9).
package signinmethodadvice

import (
	"slices"
	"strings"
)

const (
	// KindKnowledge, KindPossession and KindInherence are the canonical authentication factor
	// kind wire names, always emitted in this stable order.
	KindKnowledge  = "knowledge"
	KindPossession = "possession"
	KindInherence  = "inherence"

	// NeedEmailDelivery, NeedEmailAddress, NeedVerifiedPhone and NeedJavaScript are the wire names
	// for deployment, account and browser method prerequisites.
	NeedEmailDelivery = "emailDelivery"
	NeedEmailAddress  = "emailAddress"
	NeedVerifiedPhone = "verifiedPhone"
	NeedJavaScript    = "javaScript"

	// CodeRestrictedLevel1 and CodeSharedFactorKind are the advice codes shared between hints and
	// warnings.
	CodeRestrictedLevel1 = "restricted_level1"
	CodeSharedFactorKind = "shared_factor_kind"

	// DiagnosticInvalidStoredMethods and DiagnosticNoUsableMethod are the stored-policy diagnostic
	// codes reported to settings readers.
	DiagnosticInvalidStoredMethods = "invalid_stored_methods"
	DiagnosticNoUsableMethod       = "no_usable_method"

	// MethodIDPassword is the stable identifier of the built-in password method, used by the
	// password-only level-1 hint rule (#1110 decision 9).
	MethodIDPassword = "pwd"
)

// Method carries the registration metadata needed to compute deployment policy advice without
// importing auth-server internals.
type Method struct {
	ID                 string
	Kinds              []string
	AllowedLevels      []int
	RequiresEnrollment bool
	Fallback           bool
	FallbackOf         string
	Needs              []string
	Available          bool
}

// Advice is one hint or warning produced for a deployment sign-in method policy.
type Advice struct {
	Code  string
	Level int
	Kinds []string
}

// Result holds the separate hints and warnings for a deployment sign-in method policy.
type Result struct {
	Hints    []Advice
	Warnings []Advice
}

// CanonicalKinds returns the three factor kind wire names in stable order.
func CanonicalKinds() []string {
	return []string{KindKnowledge, KindPossession, KindInherence}
}

// LevelFieldPointer returns the canonical JSON Pointer field for authentication level 1 or 2
// (#1110 decisions 6 and 13). Unknown levels return "".
func LevelFieldPointer(level int) string {
	switch level {
	case 1:
		return "/level1"
	case 2:
		return "/level2"
	default:
		return ""
	}
}

// LevelFromFieldPointer returns the authentication level (1 or 2) named by a JSON Pointer
// pointing at /level1, /level2, or one of their array elements (e.g. /level2/0) (#1110 decision 13).
func LevelFromFieldPointer(pointer string) (int, bool) {
	switch {
	case pointer == "/level1" || strings.HasPrefix(pointer, "/level1/"):
		return 1, true
	case pointer == "/level2" || strings.HasPrefix(pointer, "/level2/"):
		return 2, true
	default:
		return 0, false
	}
}

// Evaluate computes the hints and warnings for selected level1 and level2 primary method IDs
// against method metadata (#1110 decisions 5, 6 and 9).
//
// Only registered, selectable (non-fallback), level-permitted and currently available primaries
// are evaluated. Advice is emitted in level order with non-nil slices throughout.
func Evaluate(methods []Method, level1, level2 []string) Result {
	byID := make(map[string]Method, len(methods))
	for _, m := range methods {
		byID[m.ID] = m
	}

	usableL1 := usablePrimaries(byID, level1, 1)
	usableL2 := usablePrimaries(byID, level2, 2)

	hints := []Advice{}
	warnings := []Advice{}

	if len(usableL1) > 0 && allLevel1Restricted(usableL1) {
		adv := Advice{
			Code:  CodeRestrictedLevel1,
			Level: 1,
			Kinds: []string{},
		}
		if isPasswordOnlyEnrollmentHint(usableL1) {
			hints = append(hints, adv)
		} else {
			warnings = append(warnings, adv)
		}
	}

	if len(usableL1) > 0 && len(usableL2) > 0 {
		shared := sharedFactorKinds(usableL1, usableL2)
		if len(shared) > 0 {
			warnings = append(warnings, Advice{
				Code:  CodeSharedFactorKind,
				Level: 2,
				Kinds: shared,
			})
		}
	}

	return Result{
		Hints:    hints,
		Warnings: warnings,
	}
}

// NewWarnings returns the warnings introduced by proposedWarnings relative to savedWarnings,
// comparing by code, level and shared kinds (#1110 decision 9).
//
// For a shared_factor_kind warning whose (code, level) already exists in savedWarnings, only
// newly introduced kinds are returned. Removing a kind, reordering without adding a kind,
// keeping existing warnings, hints alone and restoring defaults return an empty slice.
func NewWarnings(savedWarnings, proposedWarnings []Advice) []Advice {
	added := []Advice{}
	for _, proposed := range proposedWarnings {
		if len(proposed.Kinds) == 0 {
			if !hasAdviceCodeAndLevel(savedWarnings, proposed.Code, proposed.Level) {
				added = append(added, Advice{
					Code:  proposed.Code,
					Level: proposed.Level,
					Kinds: []string{},
				})
			}
			continue
		}

		savedKinds := collectKindsForCodeAndLevel(savedWarnings, proposed.Code, proposed.Level)
		newKinds := orderKindsExcluding(proposed.Kinds, savedKinds)
		if len(newKinds) > 0 {
			added = append(added, Advice{
				Code:  proposed.Code,
				Level: proposed.Level,
				Kinds: newKinds,
			})
		}
	}
	return added
}

// RequiresConfirmation reports whether proposedWarnings introduces any warning not already
// covered by savedWarnings (#1110 decision 9).
func RequiresConfirmation(savedWarnings, proposedWarnings []Advice) bool {
	return len(NewWarnings(savedWarnings, proposedWarnings)) > 0
}

func usablePrimaries(byID map[string]Method, ids []string, level int) []Method {
	seen := make(map[string]struct{}, len(ids))
	out := make([]Method, 0, len(ids))
	for _, id := range ids {
		if _, dup := seen[id]; dup {
			continue
		}
		m, ok := byID[id]
		if !ok || m.Fallback || m.FallbackOf != "" || !m.Available || !slices.Contains(m.AllowedLevels, level) {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, m)
	}
	return out
}

func hasAccountOrBrowserNeed(m Method) bool {
	for _, need := range m.Needs {
		switch need {
		case NeedEmailAddress, NeedVerifiedPhone, NeedJavaScript:
			return true
		}
	}
	return false
}

func isLevel1Restricted(m Method) bool {
	return m.RequiresEnrollment || hasAccountOrBrowserNeed(m)
}

func allLevel1Restricted(methods []Method) bool {
	for _, m := range methods {
		if !isLevel1Restricted(m) {
			return false
		}
	}
	return true
}

func isPasswordOnlyEnrollmentHint(usableL1 []Method) bool {
	return len(usableL1) == 1 &&
		usableL1[0].ID == MethodIDPassword &&
		usableL1[0].RequiresEnrollment &&
		!hasAccountOrBrowserNeed(usableL1[0])
}

func sharedFactorKinds(level1, level2 []Method) []string {
	l1Kinds := make(map[string]struct{}, 3)
	for _, m := range level1 {
		for _, k := range m.Kinds {
			l1Kinds[k] = struct{}{}
		}
	}
	l2Kinds := make(map[string]struct{}, 3)
	for _, m := range level2 {
		for _, k := range m.Kinds {
			l2Kinds[k] = struct{}{}
		}
	}

	shared := []string{}
	for _, kind := range CanonicalKinds() {
		_, in1 := l1Kinds[kind]
		_, in2 := l2Kinds[kind]
		if in1 && in2 {
			shared = append(shared, kind)
		}
	}
	return shared
}

func hasAdviceCodeAndLevel(list []Advice, code string, level int) bool {
	for _, item := range list {
		if item.Code == code && item.Level == level {
			return true
		}
	}
	return false
}

func collectKindsForCodeAndLevel(list []Advice, code string, level int) map[string]struct{} {
	kinds := make(map[string]struct{})
	for _, item := range list {
		if item.Code == code && item.Level == level {
			for _, k := range item.Kinds {
				kinds[k] = struct{}{}
			}
		}
	}
	return kinds
}

func orderKindsExcluding(proposed []string, exclude map[string]struct{}) []string {
	present := make(map[string]struct{}, len(proposed))
	for _, k := range proposed {
		if _, skip := exclude[k]; !skip {
			present[k] = struct{}{}
		}
	}
	if len(present) == 0 {
		return nil
	}

	out := make([]string, 0, len(present))
	emitted := make(map[string]struct{}, len(present))
	for _, kind := range CanonicalKinds() {
		if _, ok := present[kind]; ok {
			out = append(out, kind)
			emitted[kind] = struct{}{}
		}
	}
	for _, kind := range proposed {
		if _, ok := present[kind]; !ok {
			continue
		}
		if _, done := emitted[kind]; done {
			continue
		}
		out = append(out, kind)
		emitted[kind] = struct{}{}
	}
	return out
}
