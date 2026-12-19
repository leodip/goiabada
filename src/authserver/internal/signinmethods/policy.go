package signinmethods

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/signinmethodadvice"
)

// ErrUnusablePolicy is returned when the active deployment sign-in method policy has no usable
// primary method at level 1 or level 2 (#1110 decision 2).
var ErrUnusablePolicy = errors.New("sign-in methods policy has no usable method for one or more levels")

// ErrFreshProofDisallowed is returned when a sign-in method proved freshly in the current ceremony
// is no longer accepted under the active deployment policy (#1110 decision 1).
var ErrFreshProofDisallowed = errors.New("a sign-in method proved in this ceremony is no longer accepted")

// ParseReason is a bounded reason code logged when stored sign-in method settings contain invalid
// content (#1110 decision 2). Raw stored text and method values are never logged.
type ParseReason string

const (
	ParseReasonMalformedJSON   ParseReason = "malformed_json"
	ParseReasonInvalidShape    ParseReason = "invalid_shape"
	ParseReasonNonStringItem   ParseReason = "non_string_item"
	ParseReasonUnknownMethod   ParseReason = "unknown_method"
	ParseReasonReservedMethod  ParseReason = "reserved_method"
	ParseReasonFallbackMethod  ParseReason = "fallback_method"
	ParseReasonWrongLevel      ParseReason = "wrong_level"
	ParseReasonDuplicateMethod ParseReason = "duplicate_method"
)

// PolicyParseIssue records one bounded parse problem observed for a stored level column.
type PolicyParseIssue struct {
	Level  int
	Reason ParseReason
}

// Diagnostic reports a stored-policy problem to settings readers (#1110 decisions 2 and 6).
type Diagnostic struct {
	Code  string
	Level int
}

// DeploymentPolicy is the parsed active deployment sign-in method policy derived from settings
// and a registry (#1110 decisions 1 and 2).
type DeploymentPolicy struct {
	Configured    LevelPolicy
	Usable        LevelPolicy
	InvalidLevels []int
	Issues        []PolicyParseIssue
	Diagnostics   []Diagnostic
}

// IsUsable reports whether both authentication levels have at least one usable primary method.
// If either usable list is empty, sign-in is refused wherever this policy is required, even for
// optional level 2 (#1110 decision 2).
func (p DeploymentPolicy) IsUsable() bool {
	return len(p.Usable.Level1) > 0 && len(p.Usable.Level2) > 0
}

// LogWarnings emits one bounded Warn record per invalid stored-policy issue without raw values.
func (p DeploymentPolicy) LogWarnings(ctx context.Context) {
	for _, issue := range p.Issues {
		slog.WarnContext(ctx, "ignoring invalid stored sign-in methods",
			"level", issue.Level,
			"reason", string(issue.Reason))
	}
}

// LevelIsInvalid reports whether stored data for level (1 or 2) contained invalid content.
func (p DeploymentPolicy) LevelIsInvalid(level int) bool {
	return slices.Contains(p.InvalidLevels, level)
}

// ValidationReason is a bounded reason code explaining why a proposed LevelPolicy was refused.
type ValidationReason string

const (
	ValidationReasonEmpty              ValidationReason = "empty"
	ValidationReasonUnknownMethod      ValidationReason = "unknown_method"
	ValidationReasonReservedMethod     ValidationReason = "reserved_method"
	ValidationReasonFallbackMethod     ValidationReason = "fallback_method"
	ValidationReasonWrongLevel         ValidationReason = "wrong_level"
	ValidationReasonUnavailableMethod  ValidationReason = "unavailable_method"
	ValidationReasonDuplicateMethod    ValidationReason = "duplicate_method"
	ValidationReasonNoLevel2SetupRoute ValidationReason = "no_level2_setup_route"
)

// ValidationError describes the first policy refusal found when validating a proposed LevelPolicy.
// It never echoes raw submitted values (#1110 decisions 3 and 6).
type ValidationError struct {
	Level        int
	Index        int
	Reason       ValidationReason
	MissingNeeds []string
}

// Error implements error without echoing raw submitted values.
func (e *ValidationError) Error() string {
	if e == nil {
		return ""
	}
	if e.Index >= 0 {
		return fmt.Sprintf("sign-in methods level %d[%d]: %s", e.Level, e.Index, e.Reason)
	}
	return fmt.Sprintf("sign-in methods level %d: %s", e.Level, e.Reason)
}

// MethodDescriptor projects a registered method and its current deployment availability for the
// Admin API and shared advice evaluation (#1110 decisions 3 and 6).
type MethodDescriptor struct {
	ID                 string
	Kinds              []string
	AllowedLevels      []int
	RequiresEnrollment bool
	Fallback           bool
	FallbackOf         string
	Needs              []string
	MissingNeeds       []string
	Available          bool
}

// EncodeLevelMethods encodes an ordered list of method IDs as a compact JSON array of strings.
func EncodeLevelMethods(ids []string) (string, error) {
	if ids == nil {
		ids = []string{}
	}
	encoded, err := json.Marshal(ids)
	if err != nil {
		return "", errs.Wrap(err, "unable to encode sign-in methods")
	}
	return string(encoded), nil
}

// EncodePolicy encodes both levels of a LevelPolicy as compact JSON arrays of strings.
func EncodePolicy(policy LevelPolicy) (string, string, error) {
	l1, err := EncodeLevelMethods(policy.Level1)
	if err != nil {
		return "", "", err
	}
	l2, err := EncodeLevelMethods(policy.Level2)
	if err != nil {
		return "", "", err
	}
	return l1, l2, nil
}

// Names returns the set factor kinds in canonical order: knowledge, possession, inherence.
func (fk FactorKind) Names() []string {
	out := []string{}
	if fk.Has(FactorKnowledge) {
		out = append(out, signinmethodadvice.KindKnowledge)
	}
	if fk.Has(FactorPossession) {
		out = append(out, signinmethodadvice.KindPossession)
	}
	if fk.Has(FactorInherence) {
		out = append(out, signinmethodadvice.KindInherence)
	}
	return out
}

// Numbers returns the allowed level integers in ascending order (1 and/or 2).
func (l Level) Numbers() []int {
	out := []int{}
	if l.Has(Level1) {
		out = append(out, 1)
	}
	if l.Has(Level2) {
		out = append(out, 2)
	}
	return out
}

// Names returns all declared need wire names in canonical order.
func (n Needs) Names() []string {
	out := []string{}
	if n.EmailDelivery {
		out = append(out, signinmethodadvice.NeedEmailDelivery)
	}
	if n.EmailAddress {
		out = append(out, signinmethodadvice.NeedEmailAddress)
	}
	if n.VerifiedPhone {
		out = append(out, signinmethodadvice.NeedVerifiedPhone)
	}
	if n.JavaScript {
		out = append(out, signinmethodadvice.NeedJavaScript)
	}
	return out
}

// MissingDeploymentNeeds returns the unmet deployment need wire names under settings.
// Only deployment needs (currently emailDelivery via settings.SMTPEnabled) count as missing
// or affect availability (#1110 decisions 3 and 6).
func (n Needs) MissingDeploymentNeeds(settings *record.Settings) []string {
	if n.EmailDelivery && (settings == nil || !settings.SMTPEnabled) {
		return []string{signinmethodadvice.NeedEmailDelivery}
	}
	return []string{}
}

// DeploymentNeedsMet reports whether every deployment prerequisite in n is satisfied by settings.
func (n Needs) DeploymentNeedsMet(settings *record.Settings) bool {
	return len(n.MissingDeploymentNeeds(settings)) == 0
}

// AccountNeedsMet reports whether user satisfies every account prerequisite declared in n.
// Passing user == nil tests whether n has no account prerequisites.
func (n Needs) AccountNeedsMet(user *record.User) bool {
	if n.EmailAddress {
		if user == nil || strings.TrimSpace(user.Email) == "" {
			return false
		}
	}
	if n.VerifiedPhone {
		if user == nil || !user.PhoneNumberVerified || strings.TrimSpace(user.PhoneNumber) == "" {
			return false
		}
	}
	return true
}

func isReservedMethodID(id string) bool {
	return id == oidc.AMRRememberedBrowser || id == amrSummaryMFA
}

// ParsePolicy parses stored settings into a DeploymentPolicy without logging or rewriting
// (#1110 decision 2).
func (r *Registry) ParsePolicy(settings *record.Settings) DeploymentPolicy {
	if r == nil {
		r = Default()
	}

	var rawL1, rawL2 string
	if settings != nil {
		rawL1 = settings.SignInMethodsLevel1
		rawL2 = settings.SignInMethodsLevel2
	}

	cfg1, usable1, issues1, invalid1 := r.parseStoredLevel(Level1, 1, rawL1, settings)
	cfg2, usable2, issues2, invalid2 := r.parseStoredLevel(Level2, 2, rawL2, settings)

	var invalidLevels []int
	diagnostics := []Diagnostic{}

	if invalid1 {
		invalidLevels = append(invalidLevels, 1)
		diagnostics = append(diagnostics, Diagnostic{
			Code:  signinmethodadvice.DiagnosticInvalidStoredMethods,
			Level: 1,
		})
	}
	if len(usable1) == 0 {
		diagnostics = append(diagnostics, Diagnostic{
			Code:  signinmethodadvice.DiagnosticNoUsableMethod,
			Level: 1,
		})
	}
	if invalid2 {
		invalidLevels = append(invalidLevels, 2)
		diagnostics = append(diagnostics, Diagnostic{
			Code:  signinmethodadvice.DiagnosticInvalidStoredMethods,
			Level: 2,
		})
	}
	if len(usable2) == 0 {
		diagnostics = append(diagnostics, Diagnostic{
			Code:  signinmethodadvice.DiagnosticNoUsableMethod,
			Level: 2,
		})
	}

	issues := make([]PolicyParseIssue, 0, len(issues1)+len(issues2))
	issues = append(issues, issues1...)
	issues = append(issues, issues2...)

	return DeploymentPolicy{
		Configured: LevelPolicy{
			Level1: cfg1,
			Level2: cfg2,
		},
		Usable: LevelPolicy{
			Level1: usable1,
			Level2: usable2,
		},
		InvalidLevels: invalidLevels,
		Issues:        issues,
		Diagnostics:   diagnostics,
	}
}

// ResolvePolicy parses stored settings into a DeploymentPolicy and emits bounded Warn records for
// invalid stored choices (#1110 decisions 1 and 2).
func (r *Registry) ResolvePolicy(ctx context.Context, settings *record.Settings) DeploymentPolicy {
	policy := r.ParsePolicy(settings)
	policy.LogWarnings(ctx)
	return policy
}

// ResolveUsablePolicy parses stored settings, emits bounded Warn records for invalid stored
// choices, and returns ErrUnusablePolicy when either level has no usable primary method (#1110
// decisions 1 and 2).
func (r *Registry) ResolveUsablePolicy(ctx context.Context, settings *record.Settings) (DeploymentPolicy, error) {
	policy := r.ResolvePolicy(ctx, settings)
	if !policy.IsUsable() {
		return policy, errs.WithStack(ErrUnusablePolicy)
	}
	return policy, nil
}

func (r *Registry) parseStoredLevel(level Level, levelNum int, raw string, settings *record.Settings) (
	configured, usable []string, issues []PolicyParseIssue, invalid bool) {

	configured = []string{}
	usable = []string{}
	seenReasons := make(map[ParseReason]struct{})
	addReason := func(reason ParseReason) {
		invalid = true
		if _, dup := seenReasons[reason]; dup {
			return
		}
		seenReasons[reason] = struct{}{}
		issues = append(issues, PolicyParseIssue{Level: levelNum, Reason: reason})
	}

	if strings.TrimSpace(raw) == "" {
		addReason(ParseReasonMalformedJSON)
		return configured, usable, issues, invalid
	}

	var decoded any
	if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
		addReason(ParseReasonMalformedJSON)
		return configured, usable, issues, invalid
	}

	arr, ok := decoded.([]any)
	if !ok {
		addReason(ParseReasonInvalidShape)
		return configured, usable, issues, invalid
	}

	items := make([]string, len(arr))
	for i, elem := range arr {
		s, isStr := elem.(string)
		if !isStr {
			addReason(ParseReasonNonStringItem)
			return []string{}, []string{}, issues, true
		}
		items[i] = s
	}

	seenIDs := make(map[string]struct{}, len(items))
	for _, id := range items {
		if isReservedMethodID(id) {
			addReason(ParseReasonReservedMethod)
			continue
		}
		m, exists := r.lookup(id)
		if !exists {
			addReason(ParseReasonUnknownMethod)
			continue
		}
		if m.IsFallback() {
			addReason(ParseReasonFallbackMethod)
			continue
		}
		if !m.AllowsLevel(level) {
			addReason(ParseReasonWrongLevel)
			continue
		}
		if _, dup := seenIDs[id]; dup {
			addReason(ParseReasonDuplicateMethod)
			continue
		}
		seenIDs[id] = struct{}{}
		configured = append(configured, id)
		if m.Flow.Needs.DeploymentNeedsMet(settings) {
			usable = append(usable, id)
		}
	}

	return configured, usable, issues, invalid
}

// ValidateLevel validates a single proposed ordered method list for level (Level1 or Level2)
// against the registry and current deployment settings, returning the first *ValidationError in
// item order (#1110 decisions 3 and 6).
func (r *Registry) ValidateLevel(level Level, ids []string, settings *record.Settings) error {
	if r == nil {
		r = Default()
	}
	levelNum := 1
	if level == Level2 {
		levelNum = 2
	}
	return r.validateLevel(level, levelNum, ids, settings)
}

// ValidatePolicy validates a proposed ordered LevelPolicy against the registry and current
// deployment settings, returning the first *ValidationError in level and item order (#1110
// decisions 3 and 6).
func (r *Registry) ValidatePolicy(policy LevelPolicy, settings *record.Settings) error {
	if r == nil {
		r = Default()
	}

	if err := r.validateLevel(Level1, 1, policy.Level1, settings); err != nil {
		return err
	}
	if err := r.validateLevel(Level2, 2, policy.Level2, settings); err != nil {
		return err
	}

	hasSetupRoute := false
	for _, id := range policy.Level2 {
		if r.HasUniversalLevel2SetupRoute(id, settings) {
			hasSetupRoute = true
			break
		}
	}
	if !hasSetupRoute {
		return errs.WithStack(&ValidationError{
			Level:  2,
			Index:  -1,
			Reason: ValidationReasonNoLevel2SetupRoute,
		})
	}

	return nil
}

func (r *Registry) validateLevel(level Level, levelNum int, ids []string, settings *record.Settings) error {
	if len(ids) == 0 {
		return errs.WithStack(&ValidationError{
			Level:  levelNum,
			Index:  -1,
			Reason: ValidationReasonEmpty,
		})
	}

	seen := make(map[string]struct{}, len(ids))
	for i, id := range ids {
		if isReservedMethodID(id) {
			return errs.WithStack(&ValidationError{
				Level:  levelNum,
				Index:  i,
				Reason: ValidationReasonReservedMethod,
			})
		}
		m, exists := r.lookup(id)
		if !exists {
			return errs.WithStack(&ValidationError{
				Level:  levelNum,
				Index:  i,
				Reason: ValidationReasonUnknownMethod,
			})
		}
		if m.IsFallback() {
			return errs.WithStack(&ValidationError{
				Level:  levelNum,
				Index:  i,
				Reason: ValidationReasonFallbackMethod,
			})
		}
		if !m.AllowsLevel(level) {
			return errs.WithStack(&ValidationError{
				Level:  levelNum,
				Index:  i,
				Reason: ValidationReasonWrongLevel,
			})
		}
		if missing := m.Flow.Needs.MissingDeploymentNeeds(settings); len(missing) > 0 {
			return errs.WithStack(&ValidationError{
				Level:        levelNum,
				Index:        i,
				Reason:       ValidationReasonUnavailableMethod,
				MissingNeeds: missing,
			})
		}
		if _, dup := seen[id]; dup {
			return errs.WithStack(&ValidationError{
				Level:  levelNum,
				Index:  i,
				Reason: ValidationReasonDuplicateMethod,
			})
		}
		seen[id] = struct{}{}
	}
	return nil
}

// HasUniversalLevel2SetupRoute reports whether methodID provides a usable level-2 enrollment route
// independent of any pre-existing holding or special account attribute under settings (#1110
// decision 3). Shares its setup-step decision with mandatory level-2 selection.
func (r *Registry) HasUniversalLevel2SetupRoute(methodID string, settings *record.Settings) bool {
	if r == nil {
		r = Default()
	}
	m, ok := r.lookup(methodID)
	if !ok {
		return false
	}
	_, ok = m.level2SetupStep(settings, nil, true)
	return ok
}

// MethodDescriptors returns every registered method in registry order with its current deployment
// availability under settings (#1110 decisions 3 and 6).
func (r *Registry) MethodDescriptors(settings *record.Settings) []MethodDescriptor {
	if r == nil {
		r = Default()
	}
	out := make([]MethodDescriptor, len(r.ordered))
	for i, m := range r.ordered {
		missing := m.Flow.Needs.MissingDeploymentNeeds(settings)
		out[i] = MethodDescriptor{
			ID:                 m.ID(),
			Kinds:              m.Protocol.FactorKinds.Names(),
			AllowedLevels:      m.Flow.AllowedLevels.Numbers(),
			RequiresEnrollment: m.Flow.RequiresEnrollment,
			Fallback:           m.IsFallback(),
			FallbackOf:         m.Flow.FallbackOf,
			Needs:              m.Flow.Needs.Names(),
			MissingNeeds:       missing,
			Available:          len(missing) == 0,
		}
	}
	return out
}

// AdviceForPolicy computes hints and warnings for policy under settings through the shared core
// metadata rule (#1110 decisions 5 and 9).
func (r *Registry) AdviceForPolicy(policy LevelPolicy, settings *record.Settings) signinmethodadvice.Result {
	descs := r.MethodDescriptors(settings)
	meta := make([]signinmethodadvice.Method, len(descs))
	for i, d := range descs {
		meta[i] = signinmethodadvice.Method{
			ID:                 d.ID,
			Kinds:              d.Kinds,
			AllowedLevels:      d.AllowedLevels,
			RequiresEnrollment: d.RequiresEnrollment,
			Fallback:           d.Fallback,
			FallbackOf:         d.FallbackOf,
			Needs:              d.Needs,
			Available:          d.Available,
		}
	}
	return signinmethodadvice.Evaluate(meta, policy.Level1, policy.Level2)
}
