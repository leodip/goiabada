package signinmethods

import (
	"math/bits"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
)

const (
	// IDPassword is the stable identifier of the password sign-in method.
	IDPassword = "pwd"
	// IDOTP is the stable identifier of the time-based one-time password authenticator method.
	IDOTP = "otp"
	// IDRecoveryCode is the stable identifier of the account recovery-code fallback method.
	IDRecoveryCode = "recovery_code"

	// amrSummaryMFA is RFC 8176's multi-factor summary value, reserved so no individual method
	// registration can collide with it.
	amrSummaryMFA = "mfa"
)

// FactorKind classifies an authentication factor (knowledge, possession, inherence) and may
// combine multiple kinds on one method.
type FactorKind uint8

const (
	FactorKnowledge FactorKind = 1 << iota
	FactorPossession
	FactorInherence

	allValidFactorKinds = FactorKnowledge | FactorPossession | FactorInherence
)

// Has reports whether fk includes every bit set in kind.
func (fk FactorKind) Has(kind FactorKind) bool {
	return kind != 0 && fk&kind == kind
}

// Count returns how many distinct valid factor kinds are set in fk.
func (fk FactorKind) Count() int {
	return bits.OnesCount8(uint8(fk & allValidFactorKinds))
}

// Level identifies a sign-in stage a method can be placed at.
type Level uint8

const (
	Level1 Level = 1 << iota
	Level2

	allValidLevels = Level1 | Level2
)

// Has reports whether l includes every bit set in target.
func (l Level) Has(target Level) bool {
	return target != 0 && l&target == target
}

// Needs declares the deployment capabilities and account attributes a method requires.
type Needs struct {
	EmailDelivery bool
	EmailAddress  bool
	VerifiedPhone bool
	JavaScript    bool
}

// IsZero reports whether the method has no extra deployment or account needs.
func (n Needs) IsZero() bool {
	return !n.EmailDelivery && !n.EmailAddress && !n.VerifiedPhone && !n.JavaScript
}

// Step identifies the ceremony state and route path that executes a selected sign-in method.
type Step struct {
	State string
	Path  string
}

// IsZero reports whether both State and Path are empty.
func (s Step) IsZero() bool {
	return s.State == "" && s.Path == ""
}

func (s Step) isComplete() bool {
	return s.State != "" && s.Path != ""
}

// Protocol describes a sign-in method's protocol and assurance metadata, kept separate from ceremony
// flow wiring.
type Protocol struct {
	ID                    string
	FactorKinds           FactorKind
	StandaloneMultiFactor bool
	PhishingResistant     bool
	AMRValues             []string
}

// Flow describes how the auth server places, checks and routes a sign-in method during a ceremony.
type Flow struct {
	EntryPartial       string            // level-1 block on the shared form
	ChoiceLabel        string            // end-user translation key for level-2 choices
	Credential         *CredentialLimits // nil for methods that check no credential
	AllowedLevels      Level
	RequiresEnrollment bool
	Held               func(*record.User) bool
	Needs              Needs
	FallbackOf         string
	AccountFallback    bool // stands in for any held, accepted Level 2 primary
	Step               Step
	SetupStep          Step
}

// Method is one registered sign-in method combining its protocol identity and ceremony flow wiring.
type Method struct {
	Protocol Protocol
	Flow     Flow
}

// ID returns the method's stable identifier.
func (m Method) ID() string {
	return m.Protocol.ID
}

// IsFallback reports whether this method is a fallback rather than an
// independently selectable primary.
func (m Method) IsFallback() bool {
	return m.Flow.AccountFallback || m.Flow.FallbackOf != ""
}

// IsSelectable reports whether this method can be independently selected at sign-in.
func (m Method) IsSelectable() bool {
	return !m.IsFallback()
}

// AllowsLevel reports whether this method is placed at level.
func (m Method) AllowsLevel(level Level) bool {
	return m.Flow.AllowedLevels.Has(level)
}

func (m Method) setupStep() Step {
	if !m.Flow.SetupStep.IsZero() {
		return m.Flow.SetupStep
	}
	return m.Flow.Step
}

// level2SetupStep is the single mandatory level-2 enrollment eligibility decision shared by
// deployment policy validation and mandatory level-2 selection (#1110 decision 3). Passing
// user == nil requires the method to have no account prerequisites (emailAddress or verifiedPhone),
// guaranteeing a universal enrollment route for newcomers. An incomplete SetupStep never falls
// back to Step and yields no route; a zero SetupStep shares the complete ordinary Step.
func (m Method) level2SetupStep(settings *record.Settings, user *record.User, checkSettings bool) (Step, bool) {
	if !m.IsSelectable() || !m.AllowsLevel(Level2) || !m.Flow.RequiresEnrollment {
		return Step{}, false
	}
	if checkSettings && !m.Flow.Needs.DeploymentNeedsMet(settings) {
		return Step{}, false
	}
	if !m.Flow.Needs.AccountNeedsMet(user) {
		return Step{}, false
	}
	step := m.setupStep()
	if !step.isComplete() {
		return Step{}, false
	}
	return step, true
}

func cloneMethod(m Method) Method {
	if m.Flow.Credential != nil {
		limits := *m.Flow.Credential
		m.Flow.Credential = &limits
	}
	m.Protocol.AMRValues = slices.Clone(m.Protocol.AMRValues)
	return m
}

// LevelPolicy names the ordered primary method identifiers accepted at each authentication level.
// Fallbacks are never independently selectable.
type LevelPolicy struct {
	Level1 []string
	Level2 []string
}

// Clone returns a copy of p whose slices share no backing arrays with p.
func (p LevelPolicy) Clone() LevelPolicy {
	return LevelPolicy{
		Level1: slices.Clone(p.Level1),
		Level2: slices.Clone(p.Level2),
	}
}

// Level1Selection is the method and ceremony step chosen at /auth/level1.
type Level1Selection struct {
	Method Method
	Step   Step
}

// Level2Outcome is the decision made at /auth/level2.
type Level2Outcome int

const (
	// Level2Verify means the user holds an accepted primary level-2 method and should verify with it.
	Level2Verify Level2Outcome = iota + 1
	// Level2Skip means the target is optional and the user holds no accepted primary level-2 method.
	Level2Skip
	// Level2Setup means the target is mandatory, the user holds no accepted primary level-2 method,
	// and should enroll the selected setup-capable primary method.
	Level2Setup
)

// Level2Selection is the outcome, method and step chosen at /auth/level2.
type Level2Selection struct {
	Outcome Level2Outcome
	Method  Method
	Step    Step
}

// Registry is an immutable, ordered collection of registered sign-in methods and their default
// per-level accepted policy.
type Registry struct {
	ordered       []Method
	byID          map[string]int
	defaultPolicy LevelPolicy
}

var defaultRegistry = sync.OnceValue(func() *Registry {
	otpTier := FailureTier{"otp", 5, 15 * time.Minute}
	reg, err := NewRegistryWithDefaults(
		LevelPolicy{
			Level1: []string{IDPassword},
			Level2: []string{IDOTP},
		},
		Method{
			Protocol: Protocol{
				ID:          IDPassword,
				FactorKinds: FactorKnowledge,
				AMRValues:   []string{oidc.AuthMethodPassword.String()},
			},
			Flow: Flow{
				EntryPartial: "sign_in_pwd",
				Credential: &CredentialLimits{
					Failure: FailureTier{"pwd_account", 100, time.Hour},
					Network: FailureTier{"pwd_account_net", 10, 15 * time.Minute},
					IP:      FailureTier{"pwd_ip", 30, time.Minute},
				},
				AllowedLevels:      Level1,
				RequiresEnrollment: true,
				Held: func(u *record.User) bool {
					return u != nil && u.PasswordHash != ""
				},
				Step: Step{State: "level1_password", Path: "/auth/pwd"},
			},
		},
		Method{
			Protocol: Protocol{
				ID:          IDOTP,
				FactorKinds: FactorPossession,
				AMRValues:   []string{oidc.AuthMethodOTP.String()},
			},
			Flow: Flow{
				ChoiceLabel:        "auth.otp.method",
				Credential:         &CredentialLimits{Failure: otpTier, Consecutive: record.OTPConsecutiveFailureLimit},
				AllowedLevels:      Level2,
				RequiresEnrollment: true,
				Held: func(u *record.User) bool {
					return u != nil && u.OTPEnabled
				},
				Step:      Step{State: "level2_otp", Path: "/auth/otp"},
				SetupStep: Step{State: "level2_otp", Path: "/auth/otp"},
			},
		},
		Method{
			Protocol: Protocol{
				ID:          IDRecoveryCode,
				FactorKinds: FactorPossession,
				AMRValues:   []string{oidc.AuthMethodRecoveryCode.String()},
			},
			Flow: Flow{
				Credential: &CredentialLimits{
					Failure:     FailureTier{"recovery_code", 5, 15 * time.Minute},
					Consecutive: record.RecoveryCodeConsecutiveFailureLimit,
				},
				AllowedLevels:      Level2,
				RequiresEnrollment: true,
				AccountFallback:    true,
				Step:               Step{State: "level2_recovery_code", Path: "/auth/recovery-code"},
				ChoiceLabel:        "auth.otp.use_recovery_code",
			},
		},
	)
	if err != nil {
		panic("invalid default sign-in method registry: " + err.Error())
	}
	return reg
})

// Default returns the auth server's fixed sign-in method registry containing pwd, otp and
// recovery_code.
func Default() *Registry {
	return defaultRegistry()
}

// NewRegistry constructs a validated ordered registry whose default policy accepts every
// registered primary method in registration order at its allowed levels.
func NewRegistry(methods ...Method) (*Registry, error) {
	var defaults LevelPolicy
	for _, m := range methods {
		if m.IsFallback() {
			continue
		}
		if m.AllowsLevel(Level1) {
			defaults.Level1 = append(defaults.Level1, m.ID())
		}
		if m.AllowsLevel(Level2) {
			defaults.Level2 = append(defaults.Level2, m.ID())
		}
	}
	return NewRegistryWithDefaults(defaults, methods...)
}

// NewRegistryWithDefaults constructs a validated ordered registry with an explicit default policy.
func NewRegistryWithDefaults(defaults LevelPolicy, methods ...Method) (*Registry, error) {
	ordered := make([]Method, len(methods))
	byID := make(map[string]int, len(methods))

	for i, raw := range methods {
		m := cloneMethod(raw)
		id := m.Protocol.ID
		if id == "" || containsWhitespace(id) {
			return nil, errs.Errorf("invalid sign-in method id %q", id)
		}
		if id == oidc.AMRRememberedBrowser || id == amrSummaryMFA {
			return nil, errs.Errorf("reserved sign-in method id %q", id)
		}
		if _, exists := byID[id]; exists {
			return nil, errs.Errorf("duplicate sign-in method id %q", id)
		}
		if m.Protocol.FactorKinds == 0 || m.Protocol.FactorKinds&^allValidFactorKinds != 0 {
			return nil, errs.Errorf("sign-in method %q has invalid factor kinds", id)
		}
		if len(m.Protocol.AMRValues) == 0 {
			return nil, errs.Errorf("sign-in method %q must declare at least one AMR value", id)
		}
		for _, amr := range m.Protocol.AMRValues {
			if amr == "" || containsWhitespace(amr) {
				return nil, errs.Errorf("sign-in method %q has invalid AMR value %q", id, amr)
			}
		}

		switch {
		case m.Flow.AccountFallback:
			if m.Flow.FallbackOf != "" || m.Flow.AllowedLevels != Level2 || !m.Flow.SetupStep.IsZero() ||
				(!m.Flow.Step.IsZero() && !m.Flow.Step.isComplete()) {
				return nil, errs.Errorf("invalid Level 2 account fallback %q", id)
			}
		case m.IsFallback():
			if !m.Flow.Step.IsZero() || !m.Flow.SetupStep.IsZero() {
				return nil, errs.Errorf("fallback sign-in method %q must not declare a step", id)
			}
			if m.Flow.AllowedLevels&^allValidLevels != 0 {
				return nil, errs.Errorf("fallback sign-in method %q has invalid allowed levels", id)
			}
		default:
			if m.Flow.AllowedLevels == 0 || m.Flow.AllowedLevels&^allValidLevels != 0 {
				return nil, errs.Errorf("sign-in method %q has invalid allowed levels", id)
			}
			if !m.Flow.Step.isComplete() {
				return nil, errs.Errorf("sign-in method %q must declare a complete step", id)
			}
			if !m.Flow.SetupStep.IsZero() && !m.Flow.SetupStep.isComplete() {
				return nil, errs.Errorf("sign-in method %q has incomplete setup step", id)
			}
		}

		if c := m.Flow.Credential; c != nil && !c.valid(m) {
			return nil, errs.Errorf("invalid credential failure limits for %q", id)
		}
		ordered[i] = m
		byID[id] = i
	}

	// Second pass: resolve fallback linkage so a linked fallback inherits placement, enrollment
	// requirement and holding predicate from its primary method.
	for i := range ordered {
		if ordered[i].Flow.FallbackOf == "" {
			continue
		}
		primaryIdx, ok := byID[ordered[i].Flow.FallbackOf]
		if !ok {
			return nil, errs.Errorf("fallback sign-in method %q references unknown primary %q",
				ordered[i].ID(), ordered[i].Flow.FallbackOf)
		}
		primary := ordered[primaryIdx]
		if primary.IsFallback() {
			return nil, errs.Errorf("fallback sign-in method %q cannot target fallback %q",
				ordered[i].ID(), primary.ID())
		}
		if ordered[i].Flow.AllowedLevels != 0 && ordered[i].Flow.AllowedLevels != primary.Flow.AllowedLevels {
			return nil, errs.Errorf("fallback sign-in method %q allowed levels do not match primary %q",
				ordered[i].ID(), primary.ID())
		}
		if c := ordered[i].Flow.Credential; c != nil {
			// A credential fallback shares one failure tier. Password checks
			// reserve a composite budget across account, network and IP tiers.
			if primary.ID() == IDPassword {
				return nil, errs.Errorf("fallback %q cannot share the composite password budget", ordered[i].ID())
			}
			shared := primary.Flow.Credential
			if shared == nil || shared.Failure != c.Failure {
				return nil, errs.Errorf("fallback %q must share the failure tier of %q", ordered[i].ID(), primary.ID())
			}
		}
		ordered[i].Flow.AllowedLevels = primary.Flow.AllowedLevels
		ordered[i].Flow.RequiresEnrollment = primary.Flow.RequiresEnrollment
		if ordered[i].Flow.Held == nil {
			ordered[i].Flow.Held = primary.Flow.Held
		}
	}

	return &Registry{
		ordered:       ordered,
		byID:          byID,
		defaultPolicy: defaults.Clone(),
	}, nil
}

func containsWhitespace(s string) bool {
	return strings.IndexFunc(s, unicode.IsSpace) >= 0
}

func (r *Registry) lookup(id string) (Method, bool) {
	if r == nil {
		return Method{}, false
	}
	idx, ok := r.byID[id]
	if !ok {
		return Method{}, false
	}
	return r.ordered[idx], true
}

func (r *Registry) isHeld(m Method, user *record.User) bool {
	if m.Flow.AccountFallback {
		return r.HoldsAnyRegisteredAtLevel(Level2, user)
	}
	if m.Flow.Held == nil {
		return false
	}
	return m.Flow.Held(user)
}

// Methods returns a defensive copy of all registered methods in registration order.
func (r *Registry) Methods() []Method {
	if r == nil {
		return nil
	}
	out := make([]Method, len(r.ordered))
	for i, m := range r.ordered {
		out[i] = cloneMethod(m)
	}
	return out
}

// Method looks up a registered method by its stable identifier and returns a defensive copy.
func (r *Registry) Method(id string) (Method, bool) {
	m, ok := r.lookup(id)
	if !ok {
		return Method{}, false
	}
	return cloneMethod(m), true
}

// DefaultPolicy returns a defensive copy of the registry's fixed default accepted policy.
func (r *Registry) DefaultPolicy() LevelPolicy {
	if r == nil {
		return LevelPolicy{}
	}
	return r.defaultPolicy.Clone()
}

// AcceptsAtLevel reports whether methodID is an accepted selectable primary method at level in
// the registry's default policy.
func (r *Registry) AcceptsAtLevel(level Level, methodID string) bool {
	if r == nil {
		return false
	}
	return r.AcceptsAtLevelWithPolicy(r.defaultPolicy, level, methodID)
}

// AcceptsAtLevelWithPolicy reports whether methodID is an accepted selectable primary method at
// level in policy (#1110 decision 1).
func (r *Registry) AcceptsAtLevelWithPolicy(policy LevelPolicy, level Level, methodID string) bool {
	if r == nil {
		return false
	}
	m, ok := r.lookup(methodID)
	if !ok || !m.IsSelectable() || !m.AllowsLevel(level) {
		return false
	}
	switch level {
	case Level1:
		return slices.Contains(policy.Level1, methodID)
	case Level2:
		return slices.Contains(policy.Level2, methodID)
	default:
		return false
	}
}

// AcceptsProofAtLevelWithPolicy reports whether methodID is an accepted primary method or a
// fallback of an accepted primary method at level in policy (#1110 decision 1).
func (r *Registry) AcceptsProofAtLevelWithPolicy(policy LevelPolicy, level Level, methodID string) bool {
	if r == nil {
		return false
	}
	m, ok := r.lookup(methodID)
	if !ok || !m.AllowsLevel(level) {
		return false
	}
	if m.Flow.AccountFallback {
		for _, id := range policy.Level2 {
			if primary, ok := r.lookup(id); ok && primary.IsSelectable() && primary.AllowsLevel(Level2) {
				return true
			}
		}
		return false
	}
	if m.IsFallback() {
		return r.AcceptsAtLevelWithPolicy(policy, level, m.Flow.FallbackOf)
	}
	return r.AcceptsAtLevelWithPolicy(policy, level, m.ID())
}

// MethodAccountNeedsMet reports whether user satisfies the account prerequisites declared for
// methodID (following its primary method when methodID is a fallback) (#1110 decision 3).
func (r *Registry) MethodAccountNeedsMet(methodID string, user *record.User) bool {
	if r == nil {
		return false
	}
	m, ok := r.lookup(methodID)
	if !ok {
		return false
	}
	if m.Flow.FallbackOf != "" {
		primary, primaryOK := r.lookup(m.Flow.FallbackOf)
		if !primaryOK || !primary.Flow.Needs.AccountNeedsMet(user) {
			return false
		}
	}
	return m.Flow.Needs.AccountNeedsMet(user)
}

// AcceptsProofForUser reports whether methodID is accepted at level under policy and its account
// prerequisites are met by user (when user is non-nil) (#1110 decisions 1 and 3).
func (r *Registry) AcceptsProofForUser(policy LevelPolicy, level Level, methodID string, user *record.User) bool {
	if !r.AcceptsProofAtLevelWithPolicy(policy, level, methodID) {
		return false
	}
	if user == nil {
		return true
	}
	m, _ := r.lookup(methodID)
	if m.Flow.AccountFallback && !r.HoldsAnyAtLevelWithPolicy(policy, Level2, user) {
		return false
	}
	return r.MethodAccountNeedsMet(methodID, user)
}

// FreshLevel1ProofAllowed reports whether a ceremony's fresh level-1 proof is still accepted at
// level 1 under policy and usable by user. When freshMethod is set (written by
// AuthContext.RecordLevel1Verified), that exact method is checked; otherwise (for in-flight
// ceremonies written before this field existed) authMethods must name an accepted level-1 proof
// method (#1110 decision 1).
func (r *Registry) FreshLevel1ProofAllowed(policy LevelPolicy, freshMethod string, authMethods string, user *record.User) bool {
	if r == nil {
		r = Default()
	}
	if freshMethod != "" {
		return r.AcceptsProofForUser(policy, Level1, freshMethod, user)
	}
	for _, token := range strings.Fields(authMethods) {
		if r.AcceptsProofForUser(policy, Level1, token, user) {
			return true
		}
	}
	return false
}

// FreshLevel2Methods returns the level-2 method identifier(s) proved freshly in a ceremony:
// freshLevel2Method when recorded, or, for a fresh-level-1 ceremony without that field (in-flight
// across upgrades or manually built in tests), any level-2-placed token in authMethods other than
// freshLevel1Method (#1110 decision 1).
func (r *Registry) FreshLevel2Methods(freshLevel1Method string, freshLevel2Method string, level1AuthCompleted bool, authMethods string) []string {
	if r == nil {
		r = Default()
	}
	if freshLevel2Method != "" {
		return []string{freshLevel2Method}
	}
	if !level1AuthCompleted {
		return nil
	}
	var out []string
	for _, token := range strings.Fields(authMethods) {
		m, ok := r.lookup(token)
		if !ok || !m.AllowsLevel(Level2) {
			continue
		}
		if freshLevel1Method != "" && token == freshLevel1Method && m.AllowsLevel(Level1) {
			continue
		}
		out = append(out, token)
	}
	return out
}

// IsHeld reports whether user holds methodID according to its registered holding predicate
// (any Level 2 primary for an account fallback).
func (r *Registry) IsHeld(methodID string, user *record.User) bool {
	m, ok := r.lookup(methodID)
	if !ok {
		return false
	}
	return r.isHeld(m, user)
}

// HoldsAnyAtLevel reports whether user holds at least one accepted selectable primary method at
// level in the registry's default policy whose account prerequisites user satisfies.
func (r *Registry) HoldsAnyAtLevel(level Level, user *record.User) bool {
	if r == nil {
		return false
	}
	return r.HoldsAnyAtLevelWithPolicy(r.defaultPolicy, level, user)
}

// HoldsAnyAtLevelWithPolicy reports whether user holds at least one accepted selectable primary
// method at level in policy whose account prerequisites user satisfies (#1110 decisions 1 and 3).
func (r *Registry) HoldsAnyAtLevelWithPolicy(policy LevelPolicy, level Level, user *record.User) bool {
	if r == nil {
		return false
	}
	var ids []string
	switch level {
	case Level1:
		ids = policy.Level1
	case Level2:
		ids = policy.Level2
	default:
		return false
	}
	for _, id := range ids {
		m, ok := r.lookup(id)
		if !ok || !m.IsSelectable() || !m.AllowsLevel(level) {
			continue
		}
		if r.isHeld(m, user) && m.Flow.Needs.AccountNeedsMet(user) {
			return true
		}
	}
	return false
}

// HoldsAnyRegisteredAtLevel reports whether user holds at least one registered selectable primary
// method placed at level, independent of selection policy, lockout or skip markers (#1109 decision 7).
func (r *Registry) HoldsAnyRegisteredAtLevel(level Level, user *record.User) bool {
	if r == nil || user == nil {
		return false
	}
	for _, m := range r.ordered {
		if !m.IsSelectable() || !m.AllowsLevel(level) {
			continue
		}
		if r.isHeld(m, user) {
			return true
		}
	}
	return false
}

// SelectLevel1 chooses the level-1 method and step using the registry's default policy.
// Holdings are not checked at level 1 because the account is unknown at selection.
func (r *Registry) SelectLevel1() (Level1Selection, error) {
	if r == nil {
		return Level1Selection{}, errs.New("no selectable level 1 sign-in method configured")
	}
	return r.SelectLevel1WithPolicy(r.defaultPolicy)
}

// SelectLevel1WithPolicy chooses the first accepted selectable primary method placed at level 1.
func (r *Registry) SelectLevel1WithPolicy(policy LevelPolicy) (Level1Selection, error) {
	choices := r.Level1Choices(policy)
	if len(choices) == 0 {
		return Level1Selection{}, errs.New("no selectable level 1 sign-in method configured")
	}
	return choices[0], nil
}

// Level1Choices follows deployment order without consulting an account.
func (r *Registry) Level1Choices(policy LevelPolicy) []Level1Selection {
	var out []Level1Selection
	for _, id := range policy.Level1 {
		if m, ok := r.Method(id); ok && m.IsSelectable() && m.AllowsLevel(Level1) {
			out = append(out, Level1Selection{Method: m, Step: m.Flow.Step})
		}
	}
	return out
}

// SelectLevel2 chooses the level-2 outcome, method and step for target and user using the
// registry's default policy.
func (r *Registry) SelectLevel2(target record.ACRLevel, user *record.User) (Level2Selection, error) {
	if r == nil {
		return Level2Selection{}, errs.New("invalid targetAcrLevel: " + target.String())
	}
	return r.SelectLevel2WithPolicy(r.defaultPolicy, target, user)
}

// SelectLevel2WithPolicy chooses the level-2 outcome, method and step for target and user under
// policy: a held accepted primary is selected for verification; otherwise an optional target skips
// level 2 and a mandatory target offers setup for the first accepted enrollable primary.
func (r *Registry) SelectLevel2WithPolicy(policy LevelPolicy, target record.ACRLevel, user *record.User) (Level2Selection, error) {
	choices, err := r.Level2Choices(policy, target, user)
	if err != nil {
		return Level2Selection{}, err
	}
	return choices[0], nil
}

// Level2Choices offers verification whenever possible. Only a mandatory
// request without a held choice may enter setup. A skip has no method.
func (r *Registry) Level2Choices(policy LevelPolicy, target record.ACRLevel, user *record.User) ([]Level2Selection, error) {
	if target != record.ACRLevel2Optional && target != record.ACRLevel2Mandatory {
		return nil, errs.New("invalid targetAcrLevel: " + target.String())
	}
	var choices []Level2Selection
	for _, id := range policy.Level2 {
		m, ok := r.Method(id)
		if ok && m.IsSelectable() && m.AllowsLevel(Level2) && r.isHeld(m, user) && m.Flow.Needs.AccountNeedsMet(user) {
			choices = append(choices, Level2Selection{Outcome: Level2Verify, Method: m, Step: m.Flow.Step})
		}
	}
	if len(choices) > 0 {
		return choices, nil
	}
	if target == record.ACRLevel2Optional {
		return []Level2Selection{{Outcome: Level2Skip}}, nil
	}
	for _, id := range policy.Level2 {
		m, ok := r.Method(id)
		if !ok {
			continue
		}
		if step, ok := m.level2SetupStep(nil, user, false); ok {
			choices = append(choices, Level2Selection{Outcome: Level2Setup, Method: m, Step: step})
		}
	}
	if len(choices) == 0 {
		return nil, errs.New("no enrollable level 2 sign-in method configured")
	}
	return choices, nil
}

// ClaimsLevel2Method reports whether authMethods, split on any Unicode whitespace, names at least
// one registered method placed at level 2 (including fallbacks whose primary is placed at level 2).
// Unknown names, case mismatches, substrings and non-proof markers (such as remembered_browser)
// return false.
func (r *Registry) ClaimsLevel2Method(authMethods string) bool {
	for _, token := range strings.Fields(authMethods) {
		m, ok := r.lookup(token)
		if ok && m.AllowsLevel(Level2) {
			return true
		}
	}
	return false
}

// MethodCompletesLevel2 reports whether methodID is a registered method placed at level 2
// (including fallbacks) or marked StandaloneMultiFactor.
func (r *Registry) MethodCompletesLevel2(methodID string) bool {
	m, ok := r.lookup(methodID)
	if !ok {
		return false
	}
	return m.AllowsLevel(Level2) || m.Protocol.StandaloneMultiFactor
}

// ProofCompletesLevel2 reports whether authMethods, split on any Unicode whitespace, names at least
// one registered method that completes level 2 (placed at level 2 or StandaloneMultiFactor).
func (r *Registry) ProofCompletesLevel2(authMethods string) bool {
	for _, token := range strings.Fields(authMethods) {
		if r.MethodCompletesLevel2(token) {
			return true
		}
	}
	return false
}

// ProofCompletesLevel2WithPolicy reports whether authMethods, split on any Unicode whitespace,
// names at least one method accepted under policy that completes level 2 (an accepted level-2
// method/fallback, or a StandaloneMultiFactor method accepted at level 1 or level 2) (#1110
// decision 1).
func (r *Registry) ProofCompletesLevel2WithPolicy(policy LevelPolicy, authMethods string) bool {
	for _, token := range strings.Fields(authMethods) {
		m, ok := r.lookup(token)
		if !ok {
			continue
		}
		if m.AllowsLevel(Level2) && r.AcceptsProofAtLevelWithPolicy(policy, Level2, token) {
			return true
		}
		if m.Protocol.StandaloneMultiFactor && (r.AcceptsProofAtLevelWithPolicy(policy, Level1, token) || r.AcceptsProofAtLevelWithPolicy(policy, Level2, token)) {
			return true
		}
	}
	return false
}

// Level1ProofCompletesLevel2WithPolicy reports whether methodID, verified as a fresh level-1
// step, satisfies level 2 on its own under policy. Only a StandaloneMultiFactor method accepted at
// level 1 under policy earns level-2 credit without a separate second step; a single-factor method
// merely allowed at both levels does not (#1110 decisions 1 and 3).
func (r *Registry) Level1ProofCompletesLevel2WithPolicy(policy LevelPolicy, methodID string) bool {
	if r == nil {
		r = Default()
	}
	m, ok := r.lookup(methodID)
	if !ok {
		return false
	}
	return m.Protocol.StandaloneMultiFactor && r.AcceptsProofAtLevelWithPolicy(policy, Level1, methodID)
}

// LevelClaimsUnnamedFactor reports whether acrLevel requires level-2 evidence that authMethods,
// split on literal ASCII spaces as in migration 000097, does not name.
//
// Only record.ACRLevel2Mandatory requires level-2 evidence: an exact registered method identifier
// placed at level 2 (including a fallback) or marked StandaloneMultiFactor. Neither lower level
// requires second-factor evidence. Unknown names, case mismatches, substrings, non-space
// whitespace (such as tabs) and non-proof markers (such as remembered_browser) earn nothing.
func (r *Registry) LevelClaimsUnnamedFactor(acrLevel record.ACRLevel, authMethods string) bool {
	if acrLevel != record.ACRLevel2Mandatory {
		return false
	}
	for _, token := range strings.Split(authMethods, " ") {
		if r.MethodCompletesLevel2(token) {
			return false
		}
	}
	return true
}

// Level2RemovalLoweringTarget is the registry-derived session state that remains when level-2
// credentials are removed: the remaining level-1 method list and the highest ACR level reachable
// without level-2 proof (#1109 decision 6).
type Level2RemovalLoweringTarget struct {
	RemainingAuthMethods string
	ReachableACRLevel    record.ACRLevel
}

// Level2RemovalLoweringTarget returns the remaining auth_methods and reachable ACR level used to
// lower a user's sessions atomically after level-2 removal (#1109 decision 6).
//
// Atomic one-statement session lowering assumes every session starts with the single registered
// independent level-1 method. It returns an error when zero or more than one independent level-1
// method is registered (requiring per-session filtering once a second first method exists), or
// when that method is StandaloneMultiFactor (which would still earn level2_mandatory on its own).
func (r *Registry) Level2RemovalLoweringTarget() (Level2RemovalLoweringTarget, error) {
	if r == nil {
		return Level2RemovalLoweringTarget{}, errs.New("sign-in method registry is required for session lowering")
	}
	var level1Methods []Method
	for _, m := range r.ordered {
		if m.IsSelectable() && m.AllowsLevel(Level1) {
			level1Methods = append(level1Methods, m)
		}
	}
	if len(level1Methods) == 0 {
		return Level2RemovalLoweringTarget{}, errs.New("no independent level 1 sign-in method registered for session lowering")
	}
	if len(level1Methods) > 1 {
		return Level2RemovalLoweringTarget{}, errs.Errorf(
			"session lowering requires exactly one independent level 1 sign-in method, found %d", len(level1Methods))
	}
	first := level1Methods[0]
	if first.Protocol.StandaloneMultiFactor {
		return Level2RemovalLoweringTarget{}, errs.Errorf(
			"level 1 sign-in method %q is standalone multi-factor and cannot be lowered to %s",
			first.ID(), record.ACRLevel2Optional)
	}
	return Level2RemovalLoweringTarget{
		RemainingAuthMethods: first.ID(),
		ReachableACRLevel:    record.ACRLevel2Optional,
	}, nil
}

// ProjectAMR expands a whitespace-separated list of proved sign-in method identifiers into the
// ordered amr claim values for a new authorization (#1109 decision 4):
//   - Incoming literal "mfa" tokens are discarded before deriving the summary.
//   - Registered methods expand in order to their declared Protocol.AMRValues, preserving order
//     and multiplicity, and contribute their FactorKinds and StandaloneMultiFactor credit.
//   - Unknown tokens and non-proof markers (such as remembered_browser) pass through unchanged
//     with zero credit.
//   - "mfa" is appended once at the end when the proved registered methods span at least two
//     distinct factor kinds or at least one is marked StandaloneMultiFactor.
//   - Returns nil when no values remain (callers omit an empty amr claim).
func (r *Registry) ProjectAMR(authMethods string) []string {
	tokens := strings.Fields(authMethods)
	if len(tokens) == 0 {
		return nil
	}

	var (
		out              []string
		seenKinds        FactorKind
		hasStandaloneMFA bool
	)
	for _, token := range tokens {
		if token == amrSummaryMFA {
			continue
		}
		m, ok := r.lookup(token)
		if !ok {
			out = append(out, token)
			continue
		}
		out = append(out, m.Protocol.AMRValues...)
		seenKinds |= m.Protocol.FactorKinds
		if m.Protocol.StandaloneMultiFactor {
			hasStandaloneMFA = true
		}
	}
	if len(out) == 0 {
		return nil
	}
	if hasStandaloneMFA || seenKinds.Count() >= 2 {
		out = append(out, amrSummaryMFA)
	}
	return out
}

// ProjectAMRString returns ProjectAMR formatted as single-space-separated words for storage in
// codes.auth_methods, or "" when no AMR values remain (#1109 decision 4).
func (r *Registry) ProjectAMRString(authMethods string) string {
	return strings.Join(r.ProjectAMR(authMethods), " ")
}
