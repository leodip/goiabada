package signinmethods

import (
	"fmt"
	"slices"

	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
)

// AdminAccessReason is a bounded reason code explaining why a saving administrator would not be
// able to sign back in and reach the sign-in methods setting under a proposed policy (#1110
// decisions 4 and 13).
type AdminAccessReason string

const (
	AdminAccessReasonUserUnavailable          AdminAccessReason = "user_unavailable"
	AdminAccessReasonConsoleClientUnavailable AdminAccessReason = "console_client_unavailable"
	AdminAccessReasonLevel1Unusable           AdminAccessReason = "level1_unusable"
	AdminAccessReasonSelectiveRequiresPwd     AdminAccessReason = "selective_requires_pwd" //nolint:gosec // G101: a reason code constant, not a credential
	AdminAccessReasonLevel2Unusable           AdminAccessReason = "level2_unusable"
	AdminAccessReasonVerificationRequiresOTP  AdminAccessReason = "verification_requires_otp"
)

// AdminAccessError identifies the first authentication level (1 or 2) that prevents the saving
// administrator from regaining access to the admin console and this setting (#1110 decisions 4
// and 13).
type AdminAccessError struct {
	Level  int
	Reason AdminAccessReason
}

// Error implements error without exposing personal attributes or raw credentials.
func (e *AdminAccessError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("administrator access blocked at level %d: %s", e.Level, e.Reason)
}

// ValidateAdminSignInAccess verifies that user can sign back in to the built-in admin console
// client and satisfy administrator verification to reach PUT /api/v1/admin/settings/sign-in-methods
// under policy and settings (#1110 decisions 4 and 13).
//
// It evaluates real selection and verification rules — all offered choices,
// deployment and account prerequisites, client default ACR, verify-at-entry floor, optional skip,
// mandatory setup, and standalone multi-factor credit — while ignoring temporary lockout status,
// remembered-browser skips and existing sessions. Refusals point at the first blocked level (1 or
// 2).
func (r *Registry) ValidateAdminSignInAccess(
	policy LevelPolicy,
	settings *record.Settings,
	user *record.User,
	consoleClient *record.Client,
) error {
	if r == nil {
		r = Default()
	}

	if user == nil || !user.Enabled {
		return errs.WithStack(&AdminAccessError{
			Level:  1,
			Reason: AdminAccessReasonUserUnavailable,
		})
	}

	if !isUsableAdminConsoleClient(consoleClient) {
		return errs.WithStack(&AdminAccessError{
			Level:  1,
			Reason: AdminAccessReasonConsoleClientUnavailable,
		})
	}

	policy = policy.ForClient(consoleClient)
	// Any complete path suffices. Report the furthest point reached.
	reason := &AdminAccessError{Level: 1, Reason: AdminAccessReasonLevel1Unusable}
	for _, choice := range r.Level1Choices(policy) {
		if !r.canCompleteLevel1Method(choice.Method, settings, user) {
			continue
		}
		err := r.checkAdminPath(policy, settings, user, consoleClient, choice.Method)
		if err == nil {
			return nil
		}
		if err.Level >= reason.Level {
			reason = err
		}
	}
	return errs.WithStack(reason)
}

func (r *Registry) checkAdminPath(policy LevelPolicy, settings *record.Settings, user *record.User, consoleClient *record.Client, l1Method Method) *AdminAccessError {
	adminVerification := ""
	if settings != nil {
		adminVerification = settings.AdminVerification
	}

	// Under selective verification, RequireAdminVerification requires fresh password proof
	// (amr containing "pwd") within the 30-minute window.
	if adminVerification == record.AdminSelective && !methodEmitsAMR(l1Method, oidc.AuthMethodPassword.String()) {
		return &AdminAccessError{
			Level:  1,
			Reason: AdminAccessReasonSelectiveRequiresPwd,
		}
	}

	// Simulate fresh console entry sign-in (client default raised to level2_optional under entry).
	entryTarget := consoleClient.DefaultACRLevel
	if adminVerification == record.AdminVerifyAtEntry && entryTarget.Priority() < record.ACRLevel2Optional.Priority() {
		entryTarget = record.ACRLevel2Optional
	}
	entryHasOTPFamily, ok := r.simulateConsoleSignInLevel2(policy, settings, user, l1Method, entryTarget)
	if !ok {
		return &AdminAccessError{
			Level:  2,
			Reason: AdminAccessReasonLevel2Unusable,
		}
	}

	// Trust adds no extra verification proof beyond signing in to the console.
	if adminVerification == record.AdminTrust {
		return nil
	}

	if adminVerification == record.AdminVerifyAtEntry {
		if user.OTPEnabled && !entryHasOTPFamily {
			return &AdminAccessError{
				Level:  2,
				Reason: AdminAccessReasonVerificationRequiresOTP,
			}
		}
		return nil
	}

	// Selective (and fail-safe for any unrecognized non-trust mode) challenges PUT with
	// acr_values=urn:goiabada:level2_optional, so a step-up sign-in runs at
	// max(client.DefaultACRLevel, level2_optional) and requires genuine otp/recovery_code proof
	// whenever the administrator has OTP enabled.
	stepUpTarget := record.ACRMax(consoleClient.DefaultACRLevel, record.ACRLevel2Optional)
	stepUpHasOTPFamily, ok := r.simulateConsoleSignInLevel2(policy, settings, user, l1Method, stepUpTarget)
	if !ok {
		return &AdminAccessError{
			Level:  2,
			Reason: AdminAccessReasonLevel2Unusable,
		}
	}
	if user.OTPEnabled && !stepUpHasOTPFamily {
		return &AdminAccessError{
			Level:  2,
			Reason: AdminAccessReasonVerificationRequiresOTP,
		}
	}

	return nil
}

func isUsableAdminConsoleClient(client *record.Client) bool {
	return client != nil &&
		client.ClientIdentifier == builtin.AdminConsoleClientIdentifier &&
		client.Enabled &&
		client.AuthorizationCodeEnabled &&
		client.DefaultACRLevel.Priority() > 0
}

func (r *Registry) canCompleteLevel1Method(m Method, settings *record.Settings, user *record.User) bool {
	if !m.Flow.Needs.DeploymentNeedsMet(settings) || !m.Flow.Needs.AccountNeedsMet(user) {
		return false
	}
	if m.Flow.RequiresEnrollment {
		return r.isHeld(m, user)
	}
	return true
}

// simulateConsoleSignInLevel2 simulates the level-2 stage of a fresh sign-in after l1Method
// succeeded for targetACR, reporting whether sign-in completes and whether the resulting AMR
// proof can include genuine otp or recovery_code proof.
func (r *Registry) simulateConsoleSignInLevel2(
	policy LevelPolicy,
	settings *record.Settings,
	user *record.User,
	l1Method Method,
	targetACR record.ACRLevel,
) (hasOTPFamily bool, ok bool) {
	l1HasOTPFamily := r.methodOrFallbackHasOTPFamily(l1Method, false)
	if targetACR == record.ACRLevel1 {
		return l1HasOTPFamily, true
	}

	// Standalone multi-factor level-1 proof completes level 2 without running /auth/level2
	// (matching authflow/level1_completion.go).
	if l1Method.Protocol.StandaloneMultiFactor {
		return l1HasOTPFamily, true
	}

	choices, err := r.Level2Choices(policy, targetACR, user)
	if err != nil {
		return false, false
	}
	for _, choice := range choices {
		if choice.Outcome == Level2Skip {
			return l1HasOTPFamily, true
		}
		if !choice.Method.Flow.Needs.DeploymentNeedsMet(settings) {
			continue
		}
		ok = true
		if l1HasOTPFamily || r.methodOrFallbackHasOTPFamily(choice.Method, choice.Outcome == Level2Verify) {
			return true, true
		}
	}
	return false, ok
}

func methodEmitsAMR(m Method, amr string) bool {
	return slices.Contains(m.Protocol.AMRValues, amr)
}

func (r *Registry) methodOrFallbackHasOTPFamily(m Method, verifyLevel2 bool) bool {
	if methodEmitsAMR(m, oidc.AuthMethodOTP.String()) || methodEmitsAMR(m, oidc.AuthMethodRecoveryCode.String()) {
		return true
	}
	for _, candidate := range r.ordered {
		if candidate.Flow.FallbackOf == m.ID() || (verifyLevel2 && candidate.Flow.AccountFallback) {
			if methodEmitsAMR(candidate, oidc.AuthMethodOTP.String()) || methodEmitsAMR(candidate, oidc.AuthMethodRecoveryCode.String()) {
				return true
			}
		}
	}
	return false
}
