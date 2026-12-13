package rememberedbrowser

import (
	"context"

	"github.com/leodip/goiabada/authserver/internal/audit"
)

// AuditLogger records one security event for remembered-browser sign-in operations.
// Callers satisfy this port with *audit.Logger (or a test double) without coupling this package
// to HTTP or handler packages.
type AuditLogger interface {
	Log(ctx context.Context, auditEvent string, details map[string]interface{})
}

// LogCreated emits remembered_browser_created after cookie publication (#1172 decision 9).
// It omits logged_in_user (tokenless sign-in), carries no cross-owner link, and writes no entry
// handle, label, session ID, raw user agent, cookie material or digest.
func LogCreated(ctx context.Context, auditLogger AuditLogger, userID, clientID int64) {
	if auditLogger == nil || userID <= 0 || clientID <= 0 {
		return
	}
	auditLogger.Log(ctx, audit.EventRememberedBrowserCreated, map[string]interface{}{
		"actor_source":   audit.RememberedBrowserActorSourceSignIn,
		"user_id":        userID,
		"reason":         audit.RememberedBrowserReasonOptIn,
		"affected_count": int64(1),
		"client_id":      clientID,
	})
}

// LogUsed emits remembered_browser_used once after a confirmed new skip commits and the browser
// session save succeeds, even when last-use bookkeeping fails (#1172 decision 9).
// It omits logged_in_user (tokenless sign-in) and writes no entry handle, label, session ID, raw
// user agent, cookie material or digest.
func LogUsed(ctx context.Context, auditLogger AuditLogger, userID, clientID int64) {
	if auditLogger == nil || userID <= 0 || clientID <= 0 {
		return
	}
	auditLogger.Log(ctx, audit.EventRememberedBrowserUsed, map[string]interface{}{
		"actor_source":   audit.RememberedBrowserActorSourceSignIn,
		"user_id":        userID,
		"reason":         audit.RememberedBrowserReasonCodeSkipped,
		"affected_count": int64(1),
		"client_id":      clientID,
	})
}

type signInRemovalGroupKey struct {
	userID int64
	reason ChangeReason
}

type signInRemovalGroup struct {
	key   signInRemovalGroupKey
	count int64
}

// LogSignInRemovals emits remembered_browser_forgotten once per affected owner and sign-in cause
// (replaced or evicted) for committed removals, even when a subsequent browser save fails (#1172
// decision 9).
//
// Each event is attributed to the affected (or displaced) owner via user_id with
// actor_source="sign_in" and no logged_in_user. Only cross-account replacement
// (reason="replaced" with initiatingUserID > 0 and initiatingUserID != displacedOwnerUserID)
// includes initiating_user_id in its internal details; same-owner replacement and eviction omit
// it. Management IDs, labels, session IDs, raw user agents, cookie material and digests are never
// written.
func LogSignInRemovals(ctx context.Context, auditLogger AuditLogger, initiatingUserID, clientID int64, removals []Removal) {
	if auditLogger == nil || clientID <= 0 || len(removals) == 0 {
		return
	}

	var groups []signInRemovalGroup
	indexByKey := make(map[signInRemovalGroupKey]int, len(removals))

	for _, removal := range removals {
		if removal.UserID <= 0 {
			continue
		}
		if removal.Reason != ChangeReasonReplaced && removal.Reason != ChangeReasonEvicted {
			continue
		}
		key := signInRemovalGroupKey{userID: removal.UserID, reason: removal.Reason}
		if idx, ok := indexByKey[key]; ok {
			groups[idx].count++
			continue
		}
		indexByKey[key] = len(groups)
		groups = append(groups, signInRemovalGroup{key: key, count: 1})
	}

	for _, group := range groups {
		var reason string
		switch group.key.reason {
		case ChangeReasonReplaced:
			reason = audit.RememberedBrowserReasonReplaced
		case ChangeReasonEvicted:
			reason = audit.RememberedBrowserReasonEvicted
		default:
			continue
		}

		details := map[string]interface{}{
			"actor_source":   audit.RememberedBrowserActorSourceSignIn,
			"user_id":        group.key.userID,
			"reason":         reason,
			"affected_count": group.count,
			"client_id":      clientID,
		}
		if group.key.reason == ChangeReasonReplaced && initiatingUserID > 0 && initiatingUserID != group.key.userID {
			details["initiating_user_id"] = initiatingUserID
		}
		auditLogger.Log(ctx, audit.EventRememberedBrowserForgotten, details)
	}
}
