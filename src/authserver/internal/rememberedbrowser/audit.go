package rememberedbrowser

import (
	"context"

	"github.com/leodip/goiabada/authserver/internal/audit"
)

// AuditLogger is the narrow port for emitting committed remembered-browser audit events (#1170
// decisions 5 and 12).
type AuditLogger interface {
	Log(ctx context.Context, auditEvent string, details map[string]interface{})
}

// LogPolicyTransition emits one global remembered-browser effect summary (without a user_id) after
// a global policy save commits and actually deleted rows or capped deadlines (#1170 decisions 5
// and 12).
//
// Callers must pass only the committing transaction attempt's PolicyTransitionResult (resetting
// captured attempt state on every retry) and never invoke this on rollback or uncertain commit.
// Zero-count, unchanged, or non-Admin actor inputs emit nothing.
func LogPolicyTransition(ctx context.Context, auditLogger AuditLogger, actorSource string, loggedInUser string, result PolicyTransitionResult) {
	if auditLogger == nil || !result.Changed || result.AffectedCount <= 0 {
		return
	}
	if actorSource != audit.RememberedBrowserActorSourceAdministrator && actorSource != audit.RememberedBrowserActorSourceClient {
		return
	}

	var eventName, reason string
	switch result.Reason {
	case ChangeReasonPolicyDisabled:
		eventName = audit.EventRememberedBrowserForgotten
		reason = audit.RememberedBrowserReasonPolicyDisabled
	case ChangeReasonPolicyShortened:
		eventName = audit.EventRememberedBrowserExpiryShortened
		reason = audit.RememberedBrowserReasonPolicyShortened
	default:
		return
	}

	auditLogger.Log(ctx, eventName, map[string]interface{}{
		"reason":         reason,
		"affected_count": result.AffectedCount,
		"actor_source":   actorSource,
		"logged_in_user": loggedInUser,
	})
}

// OwnerForgottenAudit describes a committed owner-scoped removal of one or more remembered
// browsers for auditing (#1170 decisions 5 and 12).
//
// Callers construct this only after their transaction commits with a positive AffectedCount.
// LoggedInUser is included for API actor sources (self, administrator, client); Command is
// included for operator recovery (recovery_command); password_reset carries neither.
type OwnerForgottenAudit struct {
	UserID        int64
	Reason        string
	AffectedCount int64
	ActorSource   string
	LoggedInUser  string
	Command       string
}

// LogOwnerForgotten emits one owner-scoped remembered_browser_forgotten event for a committed
// positive removal count (#1170 decisions 5 and 12). Never carries management IDs, display labels,
// session identifiers, cookies, digests, or raw user agents.
func LogOwnerForgotten(ctx context.Context, auditLogger AuditLogger, entry OwnerForgottenAudit) {
	if auditLogger == nil || entry.UserID <= 0 || entry.AffectedCount <= 0 {
		return
	}
	if !isOwnerForgottenReason(entry.Reason) {
		return
	}

	details := map[string]interface{}{
		"user_id":        entry.UserID,
		"reason":         entry.Reason,
		"affected_count": entry.AffectedCount,
		"actor_source":   entry.ActorSource,
	}

	switch entry.ActorSource {
	case audit.RememberedBrowserActorSourceSelf,
		audit.RememberedBrowserActorSourceAdministrator,
		audit.RememberedBrowserActorSourceClient:
		details["logged_in_user"] = entry.LoggedInUser
	case audit.RememberedBrowserActorSourceRecoveryCommand:
		if entry.Command != "" {
			details["command"] = entry.Command
		}
	case audit.RememberedBrowserActorSourcePasswordReset:
		// Tokenless reset has no bearer token subject and no CLI command.
	default:
		return
	}

	auditLogger.Log(ctx, audit.EventRememberedBrowserForgotten, details)
}

func isOwnerForgottenReason(reason string) bool {
	switch reason {
	case audit.RememberedBrowserReasonForgotten,
		audit.RememberedBrowserReasonForgottenAll,
		audit.RememberedBrowserReasonPasswordChange,
		audit.RememberedBrowserReasonPasswordReset,
		audit.RememberedBrowserReasonAdminPasswordSet,
		audit.RememberedBrowserReasonAccountDisabled,
		audit.RememberedBrowserReasonRecoveryCommand,
		audit.RememberedBrowserReasonAuthenticatorRemoved,
		audit.RememberedBrowserReasonAccountDeleted,
		audit.RememberedBrowserReasonUserRevoked:
		return true
	default:
		return false
	}
}

// SignInOptInAudit carries the post-commit outcome of a remembered-browser opt-in sign-in for
// auditing (#1170 decisions 5 and 12, #1172 decision 9).
//
// Callers invoke LogSignInOptInOutcome only after the binding transaction commits (never on
// rollback, retry, or uncertain commit):
//   - Committed replacements and cap evictions in Result.AuditRemovals stand and are audited even
//     when BrowserSaved or CookiePublished is false, summarized per (owner, cause) with positive
//     affected_count.
//   - Cross-owner replacements are attributed to the displaced owner (user_id) with
//     initiating_user_id set to UserID; both personal-data downloads strip initiating_user_id.
//   - Creation (remembered_browser_created, reason: opt_in) is audited only when Result.Created,
//     BrowserSaved, and CookiePublished are all true, and stays free of cross-account links.
type SignInOptInAudit struct {
	UserID          int64
	ClientID        int64
	Result          OptInResult
	BrowserSaved    bool
	CookiePublished bool
}

// LogSignInOptInOutcome emits the committed sign-in opt-in remembered-browser audit events for the
// shared #1172 sign-in contract (#1170 decisions 5 and 12, #1172 decision 9).
func LogSignInOptInOutcome(ctx context.Context, auditLogger AuditLogger, outcome SignInOptInAudit) {
	if auditLogger == nil || outcome.ClientID <= 0 {
		return
	}

	type removalKey struct {
		userID int64
		reason ChangeReason
	}
	var order []removalKey
	counts := make(map[removalKey]int64, len(outcome.Result.AuditRemovals))
	for _, removal := range outcome.Result.AuditRemovals {
		if removal.UserID <= 0 {
			continue
		}
		if removal.Reason != ChangeReasonReplaced && removal.Reason != ChangeReasonEvicted {
			continue
		}
		key := removalKey{userID: removal.UserID, reason: removal.Reason}
		if _, seen := counts[key]; !seen {
			order = append(order, key)
		}
		counts[key]++
	}

	for _, key := range order {
		count := counts[key]
		if count <= 0 {
			continue
		}
		var reason string
		switch key.reason {
		case ChangeReasonReplaced:
			reason = audit.RememberedBrowserReasonReplaced
		case ChangeReasonEvicted:
			reason = audit.RememberedBrowserReasonEvicted
		default:
			continue
		}
		details := map[string]interface{}{
			"user_id":        key.userID,
			"client_id":      outcome.ClientID,
			"reason":         reason,
			"affected_count": count,
			"actor_source":   audit.RememberedBrowserActorSourceSignIn,
		}
		if key.reason == ChangeReasonReplaced && outcome.UserID > 0 && key.userID != outcome.UserID {
			details["initiating_user_id"] = outcome.UserID
		}
		auditLogger.Log(ctx, audit.EventRememberedBrowserForgotten, details)
	}

	if outcome.Result.Created && outcome.BrowserSaved && outcome.CookiePublished && outcome.UserID > 0 {
		auditLogger.Log(ctx, audit.EventRememberedBrowserCreated, map[string]interface{}{
			"user_id":        outcome.UserID,
			"client_id":      outcome.ClientID,
			"reason":         audit.RememberedBrowserReasonOptIn,
			"affected_count": int64(1),
			"actor_source":   audit.RememberedBrowserActorSourceSignIn,
		})
	}
}

// SignInSkipAudit carries the post-commit outcome of a confirmed new remembered-browser TOTP skip
// for auditing (#1170 decisions 5 and 12, #1172 decision 9).
//
// Callers invoke LogSignInSkipOutcome only after the binding transaction commits (never on
// rollback, retry, uncertain commit, refusal, abandonment, or SSO reuse). BrowserSaved must be
// true; post-save last-use bookkeeping failure does not suppress auditing a completed new skip.
// SSO reuse (ConfirmSkipReuseTx / SkipReuseResult) emits no remembered_browser_used event.
type SignInSkipAudit struct {
	UserID       int64
	ClientID     int64
	Result       NewSkipResult
	BrowserSaved bool
}

// LogSignInSkipOutcome emits remembered_browser_used (reason: code_skipped) for a confirmed new
// skip whose browser session save succeeded (#1170 decisions 5 and 12, #1172 decision 9).
func LogSignInSkipOutcome(ctx context.Context, auditLogger AuditLogger, outcome SignInSkipAudit) {
	if auditLogger == nil || !outcome.Result.Confirmed || !outcome.BrowserSaved || outcome.UserID <= 0 || outcome.ClientID <= 0 {
		return
	}

	auditLogger.Log(ctx, audit.EventRememberedBrowserUsed, map[string]interface{}{
		"user_id":        outcome.UserID,
		"client_id":      outcome.ClientID,
		"reason":         audit.RememberedBrowserReasonCodeSkipped,
		"affected_count": int64(1),
		"actor_source":   audit.RememberedBrowserActorSourceSignIn,
	})
}
