// Package rememberbrowser holds the side-effect-free remembered-browser sign-in policy (#1168
// decisions 6-8, #1172 decision 8): freezing the immutable authorization ceiling
// (RememberBrowserMaxDays) after request validation and evaluating eligibility with typed reasons
// across the five purposes (offer, create, new skip, reuse, and bound-skip issuance).
package rememberbrowser

import (
	"slices"
	"strings"
	"time"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/protocolvalidation"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/core/builtin"
)

const (
	// MinLifetimeDays and MaxLifetimeDays are the valid inclusive bounds for a deployment's
	// remembered-browser lifetime and an authorization request's frozen ceiling (#1168 decisions 2, 3 and 6).
	MinLifetimeDays = 1
	MaxLifetimeDays = 90
)

// IsValidLifetimeDays reports whether days lies within the permitted 1-90 whole-day range.
func IsValidLifetimeDays(days int) bool {
	return days >= MinLifetimeDays && days <= MaxLifetimeDays
}

// Purpose names which remembered-browser decision a caller is evaluating (#1168 decision 8).
// The zero value is intentionally unknown so an omitted purpose fails closed.
type Purpose int

const (
	PurposeOffer Purpose = iota + 1
	PurposeCreate
	PurposeNewSkip
	PurposeReuse
	PurposeIssueBoundSkip
)

// String returns a stable label for the purpose, or "" for an unknown value.
func (p Purpose) String() string {
	switch p {
	case PurposeOffer:
		return "offer"
	case PurposeCreate:
		return "create"
	case PurposeNewSkip:
		return "new_skip"
	case PurposeReuse:
		return "reuse"
	case PurposeIssueBoundSkip:
		return "issue_bound_skip"
	default:
		return ""
	}
}

// Reason is the typed outcome of a remembered-browser ceiling or eligibility decision.
type Reason int

const (
	ReasonUnspecified Reason = iota
	ReasonAllowed

	ReasonUnknownPurpose
	ReasonMissingTime
	ReasonMissingAuthContext

	ReasonNotAllowedAtAuthorization
	ReasonInvalidFrozenMaxDays

	ReasonInsecureTransport
	ReasonDeploymentDisabled
	ReasonInvalidLifetime
	ReasonClientDisabled
	ReasonClientMismatch
	ReasonAuthorizationCodeDisabled
	ReasonClientDisallowed
	ReasonMethodsNotAccepted
	ReasonForcedStepUp

	ReasonDeferredError
	ReasonResponseTypeNotCodeOnly
	ReasonTargetSnapshotInvalid
	ReasonTargetNotOptional
	ReasonClientDefaultNotOptional
	ReasonExplicitLevel2Requested
	ReasonPromptLogin
	ReasonMaxAgeRequested
	ReasonPromptNone

	ReasonUserMissing
	ReasonUserDisabled
	ReasonUserMismatch
	ReasonIDTokenHintMismatch
	ReasonOTPNotEnabled
	ReasonOTPSecretMissing
	ReasonOTPAuthenticatorDisabled
	ReasonOTPSetupRequired

	ReasonInvalidAuthState
	ReasonPasswordNotVerifiedInAttempt
	ReasonPasswordProofExpired
	ReasonAuthStateGenerationMismatch
	ReasonOTPConfigGenerationMismatch

	ReasonNotOptedIn
	ReasonTOTPNotVerified
	ReasonTOTPNotAfterPassword
	ReasonEnrollmentNotEligible
	ReasonRecoveryCodeNotEligible
	ReasonPreviousSkipNotEligible

	ReasonFreshPasswordAttempt
	ReasonSessionMissing
	ReasonSessionForeignOwner
	ReasonSessionInvalid
	ReasonSessionNotOptional
	ReasonSessionNotMarkedRememberedBrowser
	ReasonAdoptedSessionStale
	ReasonBoundSkipMissing
	ReasonBoundSkipMismatch

	ReasonEntryMissing
	ReasonEntryInvalid
	ReasonEntryUserMismatch
	ReasonSessionBindingMismatch
)

// String returns a stable snake_case name for the reason.
func (r Reason) String() string {
	switch r {
	case ReasonAllowed:
		return "allowed"
	case ReasonUnknownPurpose:
		return "unknown_purpose"
	case ReasonMissingTime:
		return "missing_time"
	case ReasonMissingAuthContext:
		return "missing_auth_context"
	case ReasonNotAllowedAtAuthorization:
		return "not_allowed_at_authorization"
	case ReasonInvalidFrozenMaxDays:
		return "invalid_frozen_max_days"
	case ReasonInsecureTransport:
		return "insecure_transport"
	case ReasonDeploymentDisabled:
		return "deployment_disabled"
	case ReasonInvalidLifetime:
		return "invalid_lifetime"
	case ReasonClientDisabled:
		return "client_disabled"
	case ReasonClientMismatch:
		return "client_mismatch"
	case ReasonAuthorizationCodeDisabled:
		return "authorization_code_disabled"
	case ReasonClientDisallowed:
		return "client_disallowed"
	case ReasonMethodsNotAccepted:
		return "methods_not_accepted"
	case ReasonForcedStepUp:
		return "forced_step_up"
	case ReasonDeferredError:
		return "deferred_error"
	case ReasonResponseTypeNotCodeOnly:
		return "response_type_not_code_only"
	case ReasonTargetSnapshotInvalid:
		return "target_snapshot_invalid"
	case ReasonTargetNotOptional:
		return "target_not_optional"
	case ReasonClientDefaultNotOptional:
		return "client_default_not_optional"
	case ReasonExplicitLevel2Requested:
		return "explicit_level2_requested"
	case ReasonPromptLogin:
		return "prompt_login"
	case ReasonMaxAgeRequested:
		return "max_age_requested"
	case ReasonPromptNone:
		return "prompt_none"
	case ReasonUserMissing:
		return "user_missing"
	case ReasonUserDisabled:
		return "user_disabled"
	case ReasonUserMismatch:
		return "user_mismatch"
	case ReasonIDTokenHintMismatch:
		return "id_token_hint_mismatch"
	case ReasonOTPNotEnabled:
		return "otp_not_enabled"
	case ReasonOTPSecretMissing:
		return "otp_secret_missing"
	case ReasonOTPAuthenticatorDisabled:
		return "otp_authenticator_disabled"
	case ReasonOTPSetupRequired:
		return "otp_setup_required"
	case ReasonInvalidAuthState:
		return "invalid_auth_state"
	case ReasonPasswordNotVerifiedInAttempt:
		return "password_not_verified_in_attempt"
	case ReasonPasswordProofExpired:
		return "password_proof_expired"
	case ReasonAuthStateGenerationMismatch:
		return "auth_state_generation_mismatch"
	case ReasonOTPConfigGenerationMismatch:
		return "otp_config_generation_mismatch"
	case ReasonNotOptedIn:
		return "not_opted_in"
	case ReasonTOTPNotVerified:
		return "totp_not_verified"
	case ReasonTOTPNotAfterPassword:
		return "totp_not_after_password"
	case ReasonEnrollmentNotEligible:
		return "enrollment_not_eligible"
	case ReasonRecoveryCodeNotEligible:
		return "recovery_code_not_eligible"
	case ReasonPreviousSkipNotEligible:
		return "previous_skip_not_eligible"
	case ReasonFreshPasswordAttempt:
		return "fresh_password_attempt"
	case ReasonSessionMissing:
		return "session_missing"
	case ReasonSessionForeignOwner:
		return "session_foreign_owner"
	case ReasonSessionInvalid:
		return "session_invalid"
	case ReasonSessionNotOptional:
		return "session_not_optional"
	case ReasonSessionNotMarkedRememberedBrowser:
		return "session_not_marked_remembered_browser"
	case ReasonAdoptedSessionStale:
		return "adopted_session_stale"
	case ReasonBoundSkipMissing:
		return "bound_skip_missing"
	case ReasonBoundSkipMismatch:
		return "bound_skip_mismatch"
	case ReasonEntryMissing:
		return "entry_missing"
	case ReasonEntryInvalid:
		return "entry_invalid"
	case ReasonEntryUserMismatch:
		return "entry_user_mismatch"
	case ReasonSessionBindingMismatch:
		return "session_binding_mismatch"
	default:
		return "unspecified"
	}
}

// MethodAcceptance reports whether the deployment and client currently accept password and TOTP
// for sign-in (#1168 decisions 1, 6 and 8). The zero value fails closed; callers using today's
// fixed method availability pass DefaultMethodAcceptance().
type MethodAcceptance struct {
	DeploymentAcceptsPassword bool
	DeploymentAcceptsTOTP     bool
	ClientAcceptsPassword     bool
	ClientAcceptsTOTP         bool
}

// MethodAcceptanceFromRegistry derives default deployment and client password/TOTP acceptance from
// registry's default level-1 and level-2 policies (#1109). A nil registry fails closed (zero
// MethodAcceptance). Remembered-browser eligibility stays specific to password at level 1 and TOTP
// at level 2: other registered methods do not broaden acceptance.
func MethodAcceptanceFromRegistry(registry *signinmethods.Registry) MethodAcceptance {
	if registry == nil {
		return MethodAcceptance{}
	}
	acceptsPassword := registry.AcceptsAtLevel(signinmethods.Level1, signinmethods.IDPassword)
	acceptsTOTP := registry.AcceptsAtLevel(signinmethods.Level2, signinmethods.IDOTP)
	return MethodAcceptance{
		DeploymentAcceptsPassword: acceptsPassword,
		DeploymentAcceptsTOTP:     acceptsTOTP,
		ClientAcceptsPassword:     acceptsPassword,
		ClientAcceptsTOTP:         acceptsTOTP,
	}
}

// DefaultMethodAcceptance returns the fixed method availability derived from signinmethods.Default()
// (#1109): password at level 1 and TOTP at level 2 are accepted by both the deployment and the
// client. Explicit deployment and client acceptance flags remain separate so future settings and
// client overrides can veto independently.
func DefaultMethodAcceptance() MethodAcceptance {
	return MethodAcceptanceFromRegistry(signinmethods.Default())
}

// MethodAcceptanceFromSettings derives deployment password/TOTP acceptance from settings and
// registry's active deployment policy (#1110 decision 1). A nil registry or nil settings fails
// closed (zero MethodAcceptance). Remembered-browser eligibility stays specific to password at
// level 1 and TOTP at level 2: other configured or registered methods do not broaden acceptance,
// and methods whose deployment prerequisites are unmet are excluded via DeploymentPolicy.Usable.
func MethodAcceptanceFromSettings(registry *signinmethods.Registry, settings *record.Settings) MethodAcceptance {
	if registry == nil || settings == nil {
		return MethodAcceptance{}
	}
	return methodAcceptanceForClient(registry, settings, nil)
}

func methodAcceptanceForClient(registry *signinmethods.Registry, settings *record.Settings, client *record.Client) MethodAcceptance {
	if registry == nil || settings == nil {
		return MethodAcceptance{}
	}
	policy := registry.ParsePolicy(settings)
	accepted := policy.Usable.ForClient(client)
	acceptsPassword := registry.AcceptsAtLevelWithPolicy(policy.Usable, signinmethods.Level1, signinmethods.IDPassword)
	acceptsTOTP := registry.AcceptsAtLevelWithPolicy(policy.Usable, signinmethods.Level2, signinmethods.IDOTP)
	return MethodAcceptance{
		DeploymentAcceptsPassword: acceptsPassword,
		DeploymentAcceptsTOTP:     acceptsTOTP,
		ClientAcceptsPassword:     registry.AcceptsAtLevelWithPolicy(accepted, signinmethods.Level1, signinmethods.IDPassword),
		ClientAcceptsTOTP:         registry.AcceptsAtLevelWithPolicy(accepted, signinmethods.Level2, signinmethods.IDOTP),
	}
}

// DeploymentMethodsAcceptRememberedBrowser reports whether settings and registry's active
// deployment policy accept both password at level 1 and TOTP at level 2 for remembered browsers
// (#1110 decisions 1 and 10). A nil registry defaults to signinmethods.Default(); nil settings
// fail closed (false).
func DeploymentMethodsAcceptRememberedBrowser(registry *signinmethods.Registry, settings *record.Settings) bool {
	if registry == nil {
		registry = signinmethods.Default()
	}
	return MethodAcceptanceFromSettings(registry, settings).AllowsPasswordAndTOTP()
}

// AdminEntryVerificationBlocksRememberedBrowser reports whether the deployment's administrator
// verification policy blocks remembered browsers for client: true only when client is the built-in
// admin console client and settings require verification at entry (#1171, #1110 decision 10).
func AdminEntryVerificationBlocksRememberedBrowser(settings *record.Settings, client *record.Client) bool {
	return settings != nil &&
		client != nil &&
		client.ClientIdentifier == builtin.AdminConsoleClientIdentifier &&
		settings.AdminVerification == record.AdminVerifyAtEntry
}

// PolicyBlocksRememberedBrowser reports whether standing sign-in policy blocks remembered browsers
// for client independently of the global remembered-browser switch and client participation flag
// (#1110 decision 10, #1111): true when settings and client exclusions do not accept both password
// at level 1 and TOTP at level 2, or when client is the built-in admin console client under
// verify-at-entry administrator verification.
func PolicyBlocksRememberedBrowser(registry *signinmethods.Registry, settings *record.Settings, client *record.Client) bool {
	if registry == nil {
		registry = signinmethods.Default()
	}
	return !methodAcceptanceForClient(registry, settings, client).AllowsPasswordAndTOTP() ||
		AdminEntryVerificationBlocksRememberedBrowser(settings, client)
}

// AllowsPasswordAndTOTP reports whether both deployment and client accept password and TOTP.
func (m MethodAcceptance) AllowsPasswordAndTOTP() bool {
	return m.DeploymentAcceptsPassword &&
		m.DeploymentAcceptsTOTP &&
		m.ClientAcceptsPassword &&
		m.ClientAcceptsTOTP
}

// Compose combines m with additional trusted method restrictions so either vetoes (#1172
// decision 11): a method stays accepted only when both allow it.
func (m MethodAcceptance) Compose(other MethodAcceptance) MethodAcceptance {
	return MethodAcceptance{
		DeploymentAcceptsPassword: m.DeploymentAcceptsPassword && other.DeploymentAcceptsPassword,
		DeploymentAcceptsTOTP:     m.DeploymentAcceptsTOTP && other.DeploymentAcceptsTOTP,
		ClientAcceptsPassword:     m.ClientAcceptsPassword && other.ClientAcceptsPassword,
		ClientAcceptsTOTP:         m.ClientAcceptsTOTP && other.ClientAcceptsTOTP,
	}
}

// TrustedInputs holds the trusted transport, method-acceptance, and forced-step-up facts shared
// across authorization ceiling freezing, selection, offer, creation, reuse, and locked checks
// (#1172 decision 11). The zero value fails closed.
type TrustedInputs struct {
	CookieSecure bool
	Methods      MethodAcceptance
	ForcedStepUp bool
}

// DefaultTrustedInputs returns the single source of trusted policy facts for the fixed-method
// sign-in flow on this base (#1172 decision 11): cookieSecure from trusted server configuration
// (AuthServerConfig.IsCookieSecure), DefaultMethodAcceptance, and ForcedStepUp false (no
// invented risk signal).
func DefaultTrustedInputs(cookieSecure bool) TrustedInputs {
	return TrustedInputs{
		CookieSecure: cookieSecure,
		Methods:      DefaultMethodAcceptance(),
		ForcedStepUp: false,
	}
}

// Compose combines t with additional trusted restrictions so either vetoes (#1172 decision 11):
// CookieSecure and each method flag stay true only when both allow them, and ForcedStepUp is
// true if either requires step-up.
func (t TrustedInputs) Compose(other TrustedInputs) TrustedInputs {
	return TrustedInputs{
		CookieSecure: t.CookieSecure && other.CookieSecure,
		Methods:      t.Methods.Compose(other.Methods),
		ForcedStepUp: t.ForcedStepUp || other.ForcedStepUp,
	}
}

// AuthorizationCeiling builds AuthorizationCeilingInput from t and the validated request facts.
func (t TrustedInputs) AuthorizationCeiling(settings *record.Settings, client *record.Client,
	req ceremony.Request) AuthorizationCeilingInput {
	return AuthorizationCeilingInput{
		CookieSecure: t.CookieSecure,
		Settings:     settings,
		Client:       client,
		Request:      req,
		Methods:      t.Methods,
		ForcedStepUp: t.ForcedStepUp,
	}
}

// SignInPolicy holds the trusted transport, method-acceptance, and forced-step-up facts for a
// server's sign-in flow (#1172 decision 11, #1173 decision 1, #1110 decision 1).
//
// The zero value fails closed (insecure transport, no accepted methods). Normal auth server
// builds construct it with NewSignInPolicy(DefaultTrustedInputs(cfg.AuthServer.IsCookieSecure())).
type SignInPolicy struct {
	inputs   TrustedInputs
	registry *signinmethods.Registry
}

// NewSignInPolicy builds a SignInPolicy from trusted inputs.
func NewSignInPolicy(inputs TrustedInputs) SignInPolicy {
	return SignInPolicy{
		inputs: inputs,
	}
}

// TrustedInputs returns the trusted transport, method-acceptance, and forced-step-up facts.
func (p SignInPolicy) TrustedInputs() TrustedInputs {
	return p.inputs
}

// WithRegistry returns a copy of p configured to derive active deployment method acceptance from
// settings using registry; nil uses signinmethods.Default() (#1110 decision 1).
func (p SignInPolicy) WithRegistry(registry *signinmethods.Registry) SignInPolicy {
	p.registry = registry
	return p
}

// WithDefaultRegistry returns a copy of p using registry only when p has not already been bound to
// an explicit registry.
func (p SignInPolicy) WithDefaultRegistry(registry *signinmethods.Registry) SignInPolicy {
	if p.registry == nil {
		p.registry = registry
	}
	return p
}

func (p SignInPolicy) registryOrDefault() *signinmethods.Registry {
	if p.registry != nil {
		return p.registry
	}
	return signinmethods.Default()
}

// WithRestrictions returns a copy of p whose trusted inputs are composed with extra so either
// vetoes (#1172 decision 11). It can only narrow restrictions.
func (p SignInPolicy) WithRestrictions(extra TrustedInputs) SignInPolicy {
	return SignInPolicy{
		inputs:   p.inputs.Compose(extra),
		registry: p.registry,
	}
}

// WithDeploymentPolicy returns a copy of p narrowed by the active deployment sign-in method policy
// derived from settings and p's registry (#1110 decision 1). It can only narrow eligibility.
func (p SignInPolicy) WithDeploymentPolicy(settings *record.Settings) SignInPolicy {
	return p.WithRestrictions(TrustedInputs{
		CookieSecure: true,
		Methods:      MethodAcceptanceFromSettings(p.registryOrDefault(), settings),
	})
}

// FreezeMaxDays freezes the authorization ceiling using p's trusted inputs and the active
// deployment method policy derived from settings and p's registry (#1110 decision 1).
func (p SignInPolicy) FreezeMaxDays(settings *record.Settings, client *record.Client,
	req ceremony.Request) Decision {
	in := p.inputs.AuthorizationCeiling(settings, client, req)
	in.Registry = p.registryOrDefault()
	return FreezeMaxDays(in)
}

// Evaluate evaluates in using p's trusted transport, method-acceptance, forced-step-up facts, and
// the active deployment method policy derived from in.Settings and p's registry (#1172 decision 11,
// #1110 decision 1). A caller-supplied ForcedStepUp=true still vetoes; caller-supplied
// CookieSecure and Methods are replaced by p's trusted inputs.
func (p SignInPolicy) Evaluate(in EvaluationInput) Decision {
	in.CookieSecure = p.inputs.CookieSecure
	in.Methods = p.inputs.Methods
	in.ForcedStepUp = p.inputs.ForcedStepUp || in.ForcedStepUp
	in.Registry = p.registryOrDefault()
	return Evaluate(in)
}

// SecondFactorProof names the trusted outcome of the second-factor step performed in this attempt
// after password verification (#1168 decision 8). The zero value fails closed.
type SecondFactorProof int

const (
	// SecondFactorProofNone means no second factor was successfully verified in this attempt
	// (including missing, wrong, replayed, or clock-ahead codes).
	SecondFactorProofNone SecondFactorProof = iota
	// SecondFactorProofEnrolledTOTP means an already enrolled TOTP code was verified in this
	// attempt after this attempt's password.
	SecondFactorProofEnrolledTOTP
	// SecondFactorProofEnrollment means a new TOTP authenticator was enrolled in this attempt.
	SecondFactorProofEnrollment
	// SecondFactorProofRecoveryCode means a recovery code was verified in place of TOTP.
	SecondFactorProofRecoveryCode
	// SecondFactorProofPreviousSkip means this attempt skipped level 2 via a remembered browser.
	SecondFactorProofPreviousSkip
)

// EntryEvidence carries trusted facts about a presented remembered-browser entry, supplied by
// entry storage and session binding verification (#1169 and #1172). The zero value fails closed.
type EntryEvidence struct {
	Present               bool
	Valid                 bool
	UserID                int64
	MatchesSessionBinding bool
}

// Decision is the result of FreezeMaxDays or Evaluate.
type Decision struct {
	Allowed      bool
	Reason       Reason
	LifetimeDays int
}

// AuthorizationCeilingInput holds the trusted inputs evaluated once at /auth/authorize after
// request validation succeeds to freeze ceremony.Request.RememberBrowserMaxDays (#1168 decisions 6-7).
type AuthorizationCeilingInput struct {
	CookieSecure bool
	Settings     *record.Settings
	Client       *record.Client
	Request      ceremony.Request
	Methods      MethodAcceptance
	ForcedStepUp bool
	// Registry configures the sign-in method registry used to derive active deployment method
	// acceptance from Settings; nil uses signinmethods.Default() (#1110 decision 1).
	Registry *signinmethods.Registry
}

func (in AuthorizationCeilingInput) registryOrDefault() *signinmethods.Registry {
	if in.Registry != nil {
		return in.Registry
	}
	return signinmethods.Default()
}

// EvaluationInput holds the trusted inputs for the shared side-effect-free remembered-browser
// policy decision (#1168 decisions 6-8).
type EvaluationInput struct {
	Purpose      Purpose
	Now          time.Time
	CookieSecure bool
	Settings     *record.Settings
	Client       *record.Client
	AuthContext  *ceremony.AuthContext
	User         *record.User
	Session      *record.UserSession
	Methods      MethodAcceptance
	ForcedStepUp bool
	// Registry configures the sign-in method registry used to derive active deployment method
	// acceptance from Settings and check TOTP holdings; nil uses signinmethods.Default() (#1110 decision 1).
	Registry *signinmethods.Registry

	OTPSetupRequired       bool
	OptIn                  bool
	SecondFactorProof      SecondFactorProof
	SecondFactorVerifiedAt time.Time
	Entry                  EntryEvidence
}

func (in EvaluationInput) registryOrDefault() *signinmethods.Registry {
	if in.Registry != nil {
		return in.Registry
	}
	return signinmethods.Default()
}

func deny(reason Reason) Decision {
	return Decision{Allowed: false, Reason: reason, LifetimeDays: 0}
}

// FreezeMaxDays computes the immutable RememberBrowserMaxDays ceiling for an accepted
// authorization request (#1168 decisions 6-7). It returns LifetimeDays in 1-90 when every
// deployment, transport, client, method-acceptance, and request condition holds, or 0 with a
// typed refusal reason otherwise.
func FreezeMaxDays(in AuthorizationCeilingInput) Decision {
	if !in.CookieSecure {
		return deny(ReasonInsecureTransport)
	}
	if in.Settings == nil || !in.Settings.RememberBrowserEnabled {
		return deny(ReasonDeploymentDisabled)
	}
	if !IsValidLifetimeDays(in.Settings.RememberBrowserLifetimeDays) {
		return deny(ReasonInvalidLifetime)
	}
	if in.Client == nil || !in.Client.Enabled {
		return deny(ReasonClientDisabled)
	}
	if in.Request.ClientID == "" || in.Request.ClientID != in.Client.ClientIdentifier {
		return deny(ReasonClientMismatch)
	}
	if !in.Client.AuthorizationCodeEnabled {
		return deny(ReasonAuthorizationCodeDisabled)
	}
	if !in.Client.AllowRememberedBrowser || AdminEntryVerificationBlocksRememberedBrowser(in.Settings, in.Client) {
		return deny(ReasonClientDisallowed)
	}
	methods := in.Methods.Compose(methodAcceptanceForClient(in.registryOrDefault(), in.Settings, in.Client))
	if !methods.AllowsPasswordAndTOTP() {
		return deny(ReasonMethodsNotAccepted)
	}
	if in.ForcedStepUp {
		return deny(ReasonForcedStepUp)
	}
	if in.Request.DeferredErrorCode != "" {
		return deny(ReasonDeferredError)
	}
	if !protocolvalidation.ParseResponseType(in.Request.ResponseType).IsCodeOnly() {
		return deny(ReasonResponseTypeNotCodeOnly)
	}

	targetACR, err := record.ACRLevelFromString(in.Request.TargetACRLevel)
	if err != nil {
		return deny(ReasonTargetSnapshotInvalid)
	}
	if targetACR != record.ACRLevel2Optional {
		return deny(ReasonTargetNotOptional)
	}
	if in.Client.DefaultACRLevel != record.ACRLevel2Optional {
		return deny(ReasonClientDefaultNotOptional)
	}
	if in.Request.RequestsExplicitLevel2ACR() {
		return deny(ReasonExplicitLevel2Requested)
	}
	if in.Request.HasPromptValue("login") {
		return deny(ReasonPromptLogin)
	}
	if in.Request.MaxAge != "" {
		return deny(ReasonMaxAgeRequested)
	}

	return Decision{
		Allowed:      true,
		Reason:       ReasonAllowed,
		LifetimeDays: in.Settings.RememberBrowserLifetimeDays,
	}
}

// Evaluate decides whether the named remembered-browser purpose is allowed from trusted current
// facts and the frozen authorization request (#1168 decisions 6-8). It performs no I/O and
// mutates no state; callers receive a typed reason and, for PurposeOffer and PurposeCreate, the
// bounded lifetime min(frozen, current) in whole days. PurposeNewSkip, PurposeReuse, and
// PurposeIssueBoundSkip always return LifetimeDays 0 because none creates or extends an entry.
func Evaluate(in EvaluationInput) Decision {
	switch in.Purpose {
	case PurposeOffer, PurposeCreate, PurposeNewSkip, PurposeReuse, PurposeIssueBoundSkip:
	default:
		return deny(ReasonUnknownPurpose)
	}

	if in.Now.IsZero() {
		return deny(ReasonMissingTime)
	}
	if in.AuthContext == nil {
		return deny(ReasonMissingAuthContext)
	}

	req := in.AuthContext.Request()
	if req.RememberBrowserMaxDays <= 0 {
		return deny(ReasonNotAllowedAtAuthorization)
	}
	if req.RememberBrowserMaxDays > MaxLifetimeDays {
		return deny(ReasonInvalidFrozenMaxDays)
	}

	base := FreezeMaxDays(AuthorizationCeilingInput{
		CookieSecure: in.CookieSecure,
		Settings:     in.Settings,
		Client:       in.Client,
		Request:      req,
		Methods:      in.Methods,
		ForcedStepUp: in.ForcedStepUp,
		Registry:     in.Registry,
	})
	if !base.Allowed {
		return base
	}

	if req.HasPromptValue("none") && in.Purpose != PurposeReuse {
		return deny(ReasonPromptNone)
	}

	if in.User == nil || in.User.ID == 0 {
		return deny(ReasonUserMissing)
	}
	if !in.User.Enabled {
		return deny(ReasonUserDisabled)
	}
	if req.IDTokenHintSub != "" && in.User.Subject != req.IDTokenHintSub {
		return deny(ReasonIDTokenHintMismatch)
	}
	if !in.registryOrDefault().IsHeld(signinmethods.IDOTP, in.User) {
		return deny(ReasonOTPNotEnabled)
	}
	if len(in.User.OTPSecretEncrypted) == 0 {
		return deny(ReasonOTPSecretMissing)
	}
	if in.User.OTPAuthenticatorDisabled() {
		return deny(ReasonOTPAuthenticatorDisabled)
	}
	if in.OTPSetupRequired || in.AuthContext.OTPKeyURL != "" {
		return deny(ReasonOTPSetupRequired)
	}

	boundedDays := min(req.RememberBrowserMaxDays, in.Settings.RememberBrowserLifetimeDays)

	switch in.Purpose {
	case PurposeOffer:
		if in.AuthContext.AuthState != ceremony.AuthStateLevel2OTP {
			return deny(ReasonInvalidAuthState)
		}
		if reason := checkAttemptPasswordProof(in); reason != ReasonAllowed {
			return deny(reason)
		}
		if in.SecondFactorProof == SecondFactorProofPreviousSkip || ceremony.HasRememberedBrowserMethod(in.AuthContext.AuthMethods) {
			return deny(ReasonPreviousSkipNotEligible)
		}
		return Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: boundedDays}

	case PurposeCreate:
		if in.AuthContext.AuthState != ceremony.AuthStateLevel2OTP {
			return deny(ReasonInvalidAuthState)
		}
		if reason := checkAttemptPasswordProof(in); reason != ReasonAllowed {
			return deny(reason)
		}
		if ceremony.HasRememberedBrowserMethod(in.AuthContext.AuthMethods) {
			return deny(ReasonPreviousSkipNotEligible)
		}
		if hasAMRToken(in.AuthContext.AuthMethods, signinmethods.IDRecoveryCode) {
			return deny(ReasonRecoveryCodeNotEligible)
		}
		switch in.SecondFactorProof {
		case SecondFactorProofEnrolledTOTP:
		case SecondFactorProofEnrollment:
			return deny(ReasonEnrollmentNotEligible)
		case SecondFactorProofRecoveryCode:
			return deny(ReasonRecoveryCodeNotEligible)
		case SecondFactorProofPreviousSkip:
			return deny(ReasonPreviousSkipNotEligible)
		default:
			return deny(ReasonTOTPNotVerified)
		}
		if in.SecondFactorVerifiedAt.IsZero() || in.SecondFactorVerifiedAt.UTC().Before(in.AuthContext.Level1VerifiedAt.UTC()) {
			return deny(ReasonTOTPNotAfterPassword)
		}
		if !in.OptIn {
			return deny(ReasonNotOptedIn)
		}
		return Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: boundedDays}

	case PurposeNewSkip:
		if !in.AuthContext.InState(
			ceremony.AuthStateLevel1Completed,
			ceremony.AuthStateRequiresLevel2,
			ceremony.AuthStateAuthenticationCompleted,
		) {
			return deny(ReasonInvalidAuthState)
		}
		if reason := checkAttemptPasswordProof(in); reason != ReasonAllowed {
			return deny(reason)
		}
		if reason := checkEntryOwnership(in.Entry, in.User.ID); reason != ReasonAllowed {
			return deny(reason)
		}
		return Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 0}

	case PurposeReuse:
		if in.AuthContext.Level1AuthCompleted {
			return deny(ReasonFreshPasswordAttempt)
		}
		if in.Session == nil {
			return deny(ReasonSessionMissing)
		}
		if in.Session.UserID == 0 || in.Session.UserID != in.User.ID {
			return deny(ReasonSessionForeignOwner)
		}
		adopted := hasAdoptedSession(in.AuthContext)
		if adopted && !in.AuthContext.OwnsSession(in.Session) {
			return deny(ReasonSessionForeignOwner)
		}
		if in.Session.AuthTime.IsZero() {
			return deny(ReasonSessionInvalid)
		}
		idleTimeout, maxLifetime := in.Settings.UserSessionLifetimes(in.Session)
		if !in.Session.IsValid(in.Now, idleTimeout, maxLifetime, nil) {
			return deny(ReasonSessionInvalid)
		}
		if in.Session.AuthStateGeneration != in.User.AuthStateGeneration {
			return deny(ReasonAuthStateGenerationMismatch)
		}
		if in.Session.Level2Generation != in.User.Level2Generation {
			return deny(ReasonOTPConfigGenerationMismatch)
		}
		if adopted {
			if in.AuthContext.AuthStateGeneration != in.User.AuthStateGeneration {
				return deny(ReasonAuthStateGenerationMismatch)
			}
			if in.AuthContext.Level2EvidenceGeneration == nil || *in.AuthContext.Level2EvidenceGeneration != in.User.Level2Generation {
				return deny(ReasonOTPConfigGenerationMismatch)
			}
		}
		if in.Session.ACRLevel != record.ACRLevel2Optional {
			return deny(ReasonSessionNotOptional)
		}
		if !ceremony.IsCanonicalRememberedBrowserMethods(in.Session.AuthMethods) {
			return deny(ReasonSessionNotMarkedRememberedBrowser)
		}
		if adopted {
			if in.AuthContext.AdoptedSessionAuthTime == nil ||
				in.AuthContext.AdoptedSessionAuthTime.IsZero() ||
				!sameAuthInstant(in.Session.AuthTime, *in.AuthContext.AdoptedSessionAuthTime) ||
				(in.AuthContext.AuthenticatedAt != nil &&
					(in.AuthContext.AuthenticatedAt.IsZero() || !sameAuthInstant(in.Session.AuthTime, *in.AuthContext.AuthenticatedAt))) ||
				in.AuthContext.ACRLevel != record.ACRLevel2Optional ||
				!ceremony.IsCanonicalRememberedBrowserMethods(in.AuthContext.AuthMethods) ||
				in.AuthContext.AuthMethods != in.Session.AuthMethods {
				return deny(ReasonAdoptedSessionStale)
			}
		}
		if reason := checkEntryOwnership(in.Entry, in.User.ID); reason != ReasonAllowed {
			return deny(reason)
		}
		if !in.Entry.MatchesSessionBinding {
			return deny(ReasonSessionBindingMismatch)
		}
		return Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 0}

	case PurposeIssueBoundSkip:
		if in.AuthContext.AuthState != ceremony.AuthStateReadyToIssueCode {
			return deny(ReasonInvalidAuthState)
		}
		if in.AuthContext.UserID == 0 || in.AuthContext.UserID != in.User.ID {
			return deny(ReasonUserMismatch)
		}
		if !in.AuthContext.Level1AuthCompleted {
			return deny(ReasonPasswordNotVerifiedInAttempt)
		}
		bound := in.AuthContext.RememberBrowserBoundSkip
		if bound == nil {
			return deny(ReasonBoundSkipMissing)
		}
		if in.Session == nil {
			return deny(ReasonSessionMissing)
		}
		if in.Session.UserID == 0 || in.Session.UserID != in.User.ID || !in.AuthContext.OwnsSession(in.Session) {
			return deny(ReasonSessionForeignOwner)
		}
		if in.Session.AuthTime.IsZero() || in.Session.Level1AuthTime.IsZero() {
			return deny(ReasonSessionInvalid)
		}
		idleTimeout, maxLifetime := in.Settings.UserSessionLifetimes(in.Session)
		if !in.Session.IsValid(in.Now, idleTimeout, maxLifetime, nil) {
			return deny(ReasonSessionInvalid)
		}
		if in.Session.AuthStateGeneration != in.User.AuthStateGeneration ||
			in.AuthContext.AuthStateGeneration != in.User.AuthStateGeneration ||
			in.AuthContext.Level1AuthStateGeneration == nil ||
			*in.AuthContext.Level1AuthStateGeneration != in.User.AuthStateGeneration ||
			bound.AuthStateGeneration == nil ||
			*bound.AuthStateGeneration != in.User.AuthStateGeneration {
			return deny(ReasonAuthStateGenerationMismatch)
		}
		if in.Session.Level2Generation != in.User.Level2Generation ||
			in.AuthContext.Level2Generation == nil ||
			*in.AuthContext.Level2Generation != in.User.Level2Generation ||
			in.AuthContext.Level1Level2Generation == nil ||
			*in.AuthContext.Level1Level2Generation != in.User.Level2Generation ||
			bound.Level2Generation == nil ||
			*bound.Level2Generation != in.User.Level2Generation {
			return deny(ReasonOTPConfigGenerationMismatch)
		}
		if in.Session.ACRLevel != record.ACRLevel2Optional {
			return deny(ReasonSessionNotOptional)
		}
		if !ceremony.IsCanonicalRememberedBrowserMethods(in.Session.AuthMethods) {
			return deny(ReasonSessionNotMarkedRememberedBrowser)
		}
		if !in.AuthContext.RememberBrowserSpent ||
			in.AuthContext.RememberBrowserOffer != nil ||
			in.AuthContext.RememberBrowserOptIn != nil ||
			in.AuthContext.RememberBrowserSkip != nil ||
			!bound.ValidForContext(in.AuthContext) ||
			bound.UserID != in.User.ID ||
			bound.SessionIdentifier != in.Session.SessionIdentifier ||
			!in.Session.RememberedBrowserManagementID.Valid ||
			in.Session.RememberedBrowserManagementID.String != bound.ManagementID ||
			!sameAuthInstant(in.Session.Level1AuthTime, bound.PasswordVerifiedAt) ||
			!sameAuthInstant(in.Session.AuthTime, bound.AuthenticatedAt) {
			return deny(ReasonBoundSkipMismatch)
		}
		if reason := checkEntryOwnership(in.Entry, in.User.ID); reason != ReasonAllowed {
			return deny(reason)
		}
		if !in.Entry.MatchesSessionBinding {
			return deny(ReasonSessionBindingMismatch)
		}
		return Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 0}
	}

	return deny(ReasonUnknownPurpose)
}

func checkAttemptPasswordProof(in EvaluationInput) Reason {
	if in.AuthContext.UserID == 0 || in.AuthContext.UserID != in.User.ID {
		return ReasonUserMismatch
	}
	if !in.AuthContext.Level1AuthCompleted || !hasAMRToken(in.AuthContext.AuthMethods, signinmethods.IDPassword) {
		return ReasonPasswordNotVerifiedInAttempt
	}
	if in.AuthContext.Level1AuthStateGeneration == nil ||
		*in.AuthContext.Level1AuthStateGeneration != in.User.AuthStateGeneration ||
		in.AuthContext.AuthStateGeneration != in.User.AuthStateGeneration {
		return ReasonAuthStateGenerationMismatch
	}
	if in.AuthContext.Level1Level2Generation == nil ||
		*in.AuthContext.Level1Level2Generation != in.User.Level2Generation ||
		in.AuthContext.Level2Generation == nil ||
		*in.AuthContext.Level2Generation != in.User.Level2Generation {
		return ReasonOTPConfigGenerationMismatch
	}
	if in.AuthContext.Level1ProofExpired(in.Now) {
		return ReasonPasswordProofExpired
	}
	return ReasonAllowed
}

// authTimePrecision matches the user_sessions.auth_time column precision across engines (#538).
const authTimePrecision = time.Microsecond

func sameAuthInstant(a, b time.Time) bool {
	return a.Sub(b).Abs() < authTimePrecision
}

func hasAdoptedSession(ac *ceremony.AuthContext) bool {
	return ac.UserID != 0 ||
		ac.AdoptedSessionAuthTime != nil ||
		ac.ACRLevel != "" ||
		ac.AuthMethods != "" ||
		ac.Level2EvidenceGeneration != nil
}

func checkEntryOwnership(entry EntryEvidence, userID int64) Reason {
	if !entry.Present {
		return ReasonEntryMissing
	}
	if !entry.Valid {
		return ReasonEntryInvalid
	}
	if entry.UserID == 0 || entry.UserID != userID {
		return ReasonEntryUserMismatch
	}
	return ReasonAllowed
}

func hasAMRToken(authMethods string, target string) bool {
	return slices.Contains(strings.Fields(authMethods), target)
}
