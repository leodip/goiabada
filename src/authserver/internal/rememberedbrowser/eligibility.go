package rememberedbrowser

import (
	"errors"
	"time"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/core/errs"
)

const (
	// MinPolicyLifetimeDays and MaxPolicyLifetimeDays bound valid remembered-browser lifetimes in
	// whole elapsed 24-hour days (#1169 decision 4).
	MinPolicyLifetimeDays = 1
	MaxPolicyLifetimeDays = 90
)

var (
	// ErrInvalidPolicy is returned when a remembered-browser policy carries a lifetime outside
	// 1–90 days (#1169 decision 4).
	ErrInvalidPolicy = errors.New("remembered-browser policy lifetime must be between 1 and 90 days")

	// ErrMissingEligibilityFacts is returned when an eligibility, lock acquisition, or management
	// operation is called without required inputs such as a valid owner ID, transaction, or
	// evaluation instant.
	ErrMissingEligibilityFacts = errors.New("missing required remembered-browser eligibility facts")

	// ErrOwnerNotFound is returned when a listing requires the owner to exist and the locked user
	// row is absent (#1170 decision 2).
	ErrOwnerNotFound = errors.New("remembered-browser owner not found")
)

// Policy is the explicit trusted deployment policy for remembered browsers, populated from
// Settings.RememberBrowserEnabled and Settings.RememberBrowserLifetimeDays (#1169 decisions 1 and 4).
type Policy struct {
	Enabled      bool
	LifetimeDays int
}

// Validate reports whether p has a valid lifetime in [1, 90] days.
func (p Policy) Validate() error {
	if p.LifetimeDays < MinPolicyLifetimeDays || p.LifetimeDays > MaxPolicyLifetimeDays {
		return errs.WithStack(ErrInvalidPolicy)
	}
	return nil
}

// Lifetime returns the policy lifetime as elapsed 24-hour days, independent of daylight-saving
// transitions (#1169 decision 4).
func (p Policy) Lifetime() time.Duration {
	return time.Duration(p.LifetimeDays) * 24 * time.Hour
}

// policyFromSettings derives and validates the current deployment remembered-browser Policy from
// a locked settings row (#1169 decisions 4 and 7).
func policyFromSettings(settings *record.Settings) (Policy, error) {
	p := Policy{
		Enabled:      settings.RememberBrowserEnabled,
		LifetimeDays: settings.RememberBrowserLifetimeDays,
	}
	if err := p.Validate(); err != nil {
		return Policy{}, err
	}
	return p, nil
}

// restrictPolicy combines the current locked deployment policy with any stricter request-level
// policy restriction without allowing a stale request to enable the feature or extend the
// lifetime (#1169 decisions 4, 7 and 10).
func restrictPolicy(lockedPolicy, reqPolicy Policy) Policy {
	return Policy{
		Enabled:      lockedPolicy.Enabled && reqPolicy.Enabled,
		LifetimeDays: min(lockedPolicy.LifetimeDays, reqPolicy.LifetimeDays),
	}
}

// ActiveEntry is the safe owner-scoped metadata returned when listing active remembered browsers
// (#1169 decision 7). It carries no secret, digest, internal numeric primary key, or session
// association.
type ActiveEntry struct {
	ManagementID string
	BrowserName  string
	BrowserOS    string
	CreatedAt    time.Time
	LastUsedAt   *time.Time
	ExpiresAt    time.Time
}

// IsUserEligible reports whether user currently qualifies to hold or use remembered-browser
// entries (#1169 decision 4):
//   - user exists and is enabled
//   - user has an enrolled TOTP authenticator (OTPEnabled) with a present encrypted secret
//   - the enrolled authenticator is not locked out (!user.OTPAuthenticatorDisabled())
//
// OTPEnabled alone is insufficient because consecutive-failure lockout leaves OTPEnabled true
// while disabling the authenticator until rebound.
func IsUserEligible(user *record.User) bool {
	if user == nil {
		return false
	}
	if !user.Enabled {
		return false
	}
	if !signinmethods.Default().IsHeld(signinmethods.IDOTP, user) || len(user.OTPSecretEncrypted) == 0 {
		return false
	}
	if user.OTPAuthenticatorDisabled() {
		return false
	}
	return true
}

// EffectiveExpiresAt returns the server-enforced UTC microsecond deadline for entry under policy:
// the earlier of the stored ExpiresAt and CreatedAt + policy.LifetimeDays elapsed 24-hour days
// (#1169 decision 4). It returns (time.Time{}, false) when entry is nil, timestamps are zero, or
// policy is disabled or invalid.
func EffectiveExpiresAt(entry *record.RememberedBrowser, policy Policy) (time.Time, bool) {
	if entry == nil || !policy.Enabled || policy.Validate() != nil {
		return time.Time{}, false
	}
	if entry.CreatedAt.IsZero() || entry.ExpiresAt.IsZero() {
		return time.Time{}, false
	}
	createdAt := entry.CreatedAt.UTC().Truncate(time.Microsecond)
	storedExpiresAt := entry.ExpiresAt.UTC().Truncate(time.Microsecond)
	policyCap := createdAt.Add(policy.Lifetime())
	effective := storedExpiresAt
	if policyCap.Before(effective) {
		effective = policyCap
	}
	return effective, true
}

// EvaluateEntryActive reports whether entry is currently active for user under policy at now and
// returns its safe owner-scoped metadata projection (#1169 decisions 4 and 7).
//
// Expiry is enforced at UTC microsecond precision against both the stored deadline and the current
// policy cap, and equality is expired (effectiveExpiresAt must be strictly after now).
func EvaluateEntryActive(entry *record.RememberedBrowser, user *record.User, policy Policy, now time.Time) (ActiveEntry, bool) {
	if entry == nil || user == nil || now.IsZero() {
		return ActiveEntry{}, false
	}
	if !IsUserEligible(user) {
		return ActiveEntry{}, false
	}
	if entry.UserID != user.ID {
		return ActiveEntry{}, false
	}
	if !record.IsCanonicalRememberedBrowserManagementID(entry.ManagementID) {
		return ActiveEntry{}, false
	}
	if entry.AuthStateGeneration != user.AuthStateGeneration || entry.Level2Generation != user.Level2Generation {
		return ActiveEntry{}, false
	}

	effectiveExpiresAt, ok := EffectiveExpiresAt(entry, policy)
	if !ok {
		return ActiveEntry{}, false
	}
	nowUTC := now.UTC().Truncate(time.Microsecond)
	if !effectiveExpiresAt.After(nowUTC) {
		return ActiveEntry{}, false
	}

	active := ActiveEntry{
		ManagementID: entry.ManagementID,
		BrowserName:  entry.BrowserName,
		BrowserOS:    entry.BrowserOS,
		CreatedAt:    entry.CreatedAt.UTC().Truncate(time.Microsecond),
		ExpiresAt:    effectiveExpiresAt,
	}
	if entry.LastUsedAt.Valid {
		lastUsed := entry.LastUsedAt.Time.UTC().Truncate(time.Microsecond)
		active.LastUsedAt = &lastUsed
	}
	return active, true
}
